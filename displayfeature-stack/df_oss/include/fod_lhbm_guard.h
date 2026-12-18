// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Strict FOD/LHBM isolation guard and `YasStcLutGuard` state machine.
// Ensures optical FOD accuracy on Onyx by freezing non-essential DSPP updates
// and clamping PCC to exact identity `diag(1.0, 1.0, 1.0)` whenever LHBM is active.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "yasvara_df_dsp_abi.h"

namespace yasvara::df {

// ABI-compatible with `sdm-stack`'s `YasStcLutGuard` (32 bytes).
inline constexpr uint8_t kStcActionCommit = 0u;
inline constexpr uint8_t kStcActionHoldLastGoodLut = 1u;
inline constexpr uint8_t kStcActionRejectPcc = 2u;
inline constexpr uint8_t kStcActionHoldBoth = 3u;
inline constexpr uint32_t kStcMaxHoldFrames = 4u;

struct YasStcLutGuard {
    uint64_t last_good_lut_hash = 0;
    uint64_t last_good_mode_key = 0;
    uint32_t held_lut_count = 0;
    uint32_t rejected_pcc_count = 0;
    uint32_t consecutive_missing = 0;
    uint8_t has_valid_lut = 0;
    uint8_t in_calibration_mode = 0;
    uint8_t _pad[2] = {0, 0};
};

static_assert(sizeof(YasStcLutGuard) == 32, "YasStcLutGuard ABI size mismatch");

struct YasStcFrameObs {
    uint64_t mode_key = 0;
    uint64_t lut_hash = 0;
    float pcc_r = 1.0f;
    float pcc_g = 1.0f;
    float pcc_b = 1.0f;
    uint8_t gamut_present = 0;
    uint8_t gamut_enabled = 0;
    uint8_t pcc_present = 0;
    uint8_t is_native_mode = 0;
};

void yasStcGuardInit(YasStcLutGuard* guard);
void yasStcGuardSetCalibration(YasStcLutGuard* guard, bool in_calibration);
uint64_t yasStcHashLut(const uint8_t* data, size_t len);
uint8_t yasStcGuardEval(YasStcLutGuard* guard,
                        const YasStcFrameObs& obs,
                        bool lhbm_active);

// Fills `out_4x4` with exact 4x4 identity matrix (`diag(1, 1, 1, 1)`).
void fillIdentityPcc4x4(double out_4x4[16]);
void fillIdentityPccResult(DfPccResult* out);
bool isIdentityPcc4x4(const double matrix_4x4[16], double eps = 1e-6);

// Tracks LHBM/FOD active state, freezes non-essential DSPP updates, clamps PCC
// to identity while active, and remembers deferred state for clean restoration.
class FodLhbmGuard {
public:
    FodLhbmGuard();

    // Returns true if LHBM state changed.
    bool setLhbmActive(bool active);
    bool isLhbmActive() const { return lhbm_active_; }

    // Interprets `MI_DISP_EVENT_FOD` / `fod_ui_ready` bitmask.
    // Ignores transient `LOCAL_HBM_NEED_UPDATE_TO_FOD_FPS` (BIT(4)) frames.
    bool updateFromFodEventBits(uint32_t fod_bits);

    // Evaluates whether non-essential DSPP updates (PA HSIC, IGC, GC, 3D LUT,
    // custom LUT, IGC dither) are permitted right now.
    bool allowNonEssentialDspp() const { return !lhbm_active_; }

    // Clamps `pcc` to exact identity if LHBM is active; otherwise records it as
    // the last requested non-LHBM PCC for restore upon exit.
    void filterPcc(DfPccResult* pcc);

    // Records deferred DSPP updates attempted while LHBM was active.
    void markDeferredPaHsic(const DfHsicResult& hsic,
                            int32_t display_id = 0,
                            int32_t mode_id = 12);
    void markDeferredLut(int32_t lut_id, int32_t mode, int32_t flags, int32_t display_id = 0);
    void markDeferredKelirLut(int32_t display_id, const DfKelirParams& params, int32_t mode_id);
    void markDeferredDisplayMode(int32_t display_id,
                                 int32_t pp_mode_id,
                                 bool notify_color_mode,
                                 int32_t color_mode_id);

    bool hasRestorePcc() const { return has_saved_pcc_; }
    const DfPccResult& savedPcc() const { return saved_pcc_; }

    bool hasDeferredPaHsic() const { return has_deferred_hsic_; }
    const DfHsicResult& deferredPaHsic() const { return deferred_hsic_; }
    int32_t deferredPaHsicDisplayId() const { return deferred_hsic_display_id_; }
    int32_t deferredPaHsicModeId() const { return deferred_hsic_mode_id_; }
    void clearDeferredPaHsic() { has_deferred_hsic_ = false; }

    bool hasDeferredLut() const { return has_deferred_lut_; }
    void getDeferredLut(int32_t* lut_id, int32_t* mode, int32_t* flags) const;
    int32_t deferredLutDisplayId() const { return deferred_lut_display_id_; }
    bool hasDeferredKelirParams() const { return has_deferred_kelir_params_; }
    const DfKelirParams& deferredKelirParams() const { return deferred_kelir_params_; }
    void clearDeferredLut() {
        has_deferred_lut_ = false;
        has_deferred_kelir_params_ = false;
    }

    bool hasDeferredDisplayMode() const { return has_deferred_display_mode_; }
    void getDeferredDisplayMode(int32_t* display_id,
                                int32_t* pp_mode_id,
                                bool* notify_color_mode,
                                int32_t* color_mode_id) const;
    void clearDeferredDisplayMode() { has_deferred_display_mode_ = false; }

    YasStcLutGuard& stcGuard() { return stc_guard_; }
    const YasStcLutGuard& stcGuard() const { return stc_guard_; }

    uint32_t frozenUpdateCount() const { return frozen_update_count_; }
    void noteFrozenUpdate() { ++frozen_update_count_; }

private:
    bool lhbm_active_ = false;
    bool has_saved_pcc_ = false;
    DfPccResult saved_pcc_{};
    bool has_deferred_hsic_ = false;
    DfHsicResult deferred_hsic_{};
    int32_t deferred_hsic_display_id_ = 0;
    int32_t deferred_hsic_mode_id_ = 12;
    bool has_deferred_lut_ = false;
    int32_t deferred_lut_display_id_ = 0;
    int32_t deferred_lut_id_ = 0;
    int32_t deferred_lut_mode_ = 0;
    int32_t deferred_lut_flags_ = 0;
    bool has_deferred_kelir_params_ = false;
    DfKelirParams deferred_kelir_params_{};
    bool has_deferred_display_mode_ = false;
    int32_t deferred_dm_display_id_ = 0;
    int32_t deferred_dm_pp_mode_ = 0;
    bool deferred_dm_notify_color_mode_ = false;
    int32_t deferred_dm_color_mode_ = 0;
    uint32_t frozen_update_count_ = 0;
    YasStcLutGuard stc_guard_{};
};

}  // namespace yasvara::df
