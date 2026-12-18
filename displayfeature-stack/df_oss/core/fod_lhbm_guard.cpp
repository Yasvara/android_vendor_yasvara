// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "fod_lhbm_guard.h"

#include <cmath>
#include <cstring>

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
#include <arm_acle.h>
#endif

#include "mi_disp_ioctl.h"

namespace yasvara::df {

namespace {

constexpr float kPccMinSafeGain = 0.05f;
constexpr float kPccMaxSafeGain = 2.0f;

bool isPccPlausible(float r, float g, float b) {
    if (!std::isfinite(r) || !std::isfinite(g) || !std::isfinite(b)) {
        return false;
    }
    return r >= kPccMinSafeGain && r <= kPccMaxSafeGain &&
           g >= kPccMinSafeGain && g <= kPccMaxSafeGain &&
           b >= kPccMinSafeGain && b <= kPccMaxSafeGain;
}

bool isPccNonIdentity(float r, float g, float b) {
    return std::fabs(r - 1.0f) > 1e-4f ||
           std::fabs(g - 1.0f) > 1e-4f ||
           std::fabs(b - 1.0f) > 1e-4f;
}

}  // namespace

void yasStcGuardInit(YasStcLutGuard* guard) {
    if (guard == nullptr) {
        return;
    }
    *guard = YasStcLutGuard{};
}

void yasStcGuardSetCalibration(YasStcLutGuard* guard, bool in_calibration) {
    if (guard == nullptr) {
        return;
    }
    guard->in_calibration_mode = in_calibration ? 1u : 0u;
}

uint64_t yasStcHashLut(const uint8_t* data, size_t len) {
    // Fast zero-alloc 64-bit hash for internal 3D-LUT change detection.
    if (data == nullptr) {
        return 14695981039346656037ULL;
    }
#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
    // Dual-lane ARM64 hardware CRC32C (16 bytes/iter via __crc32cd).
    uint32_t crc_lo = 0xFFFFFFFFu;
    uint32_t crc_hi = 0x9E3779B9u;
    size_t i = 0;
    while (i + 16 <= len) {
        uint64_t w0 = 0;
        uint64_t w1 = 0;
        std::memcpy(&w0, data + i, sizeof(w0));
        std::memcpy(&w1, data + i + 8, sizeof(w1));
        crc_lo = __crc32cd(crc_lo, w0);
        crc_hi = __crc32cd(crc_hi, w1);
        i += 16;
    }
    if (i + 8 <= len) {
        uint64_t w = 0;
        std::memcpy(&w, data + i, sizeof(w));
        crc_lo = __crc32cd(crc_lo, w);
        i += 8;
    }
    if (i + 4 <= len) {
        uint32_t w = 0;
        std::memcpy(&w, data + i, sizeof(w));
        crc_lo = __crc32cw(crc_lo, w);
        i += 4;
    }
    if (i + 2 <= len) {
        uint16_t h = 0;
        std::memcpy(&h, data + i, sizeof(h));
        crc_lo = __crc32ch(crc_lo, h);
        i += 2;
    }
    if (i < len) {
        crc_lo = __crc32cb(crc_lo, data[i]);
    }
    crc_hi = __crc32cd(crc_hi, static_cast<uint64_t>(len));
    const uint64_t hash =
        (static_cast<uint64_t>(~crc_hi) << 32) | static_cast<uint64_t>(~crc_lo);
    return hash != 0u ? hash : 1u;
#else
    // Scalar FNV-1a 64-bit fallback (host / non-CRC32 builds).
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        hash ^= static_cast<uint64_t>(data[i]);
        hash *= 1099511628211ULL;
    }
    return hash;
#endif
}

uint8_t yasStcGuardEval(YasStcLutGuard* guard,
                        const YasStcFrameObs& obs,
                        bool lhbm_active) {
    if (guard == nullptr) {
        return kStcActionCommit;
    }

    uint8_t action = kStcActionCommit;

    // 1. Strict FOD/LHBM PCC protection: reject any non-identity PCC while LHBM is active,
    // or any NaN/out-of-range PCC gain at all times.
    if (obs.pcc_present != 0u) {
        const bool bad_pcc = !isPccPlausible(obs.pcc_r, obs.pcc_g, obs.pcc_b) ||
                             (lhbm_active && isPccNonIdentity(obs.pcc_r, obs.pcc_g, obs.pcc_b));
        if (bad_pcc) {
            ++guard->rejected_pcc_count;
            action |= kStcActionRejectPcc;
        }
    }

    // 2. 3D-LUT transient-drop protection (mirrors sdm-stack YasStcLutGuard).
    if (guard->in_calibration_mode != 0u || obs.is_native_mode != 0u) {
        guard->consecutive_missing = 0;
        return action;
    }

    if (obs.gamut_present != 0u && obs.gamut_enabled != 0u && obs.lut_hash != 0u) {
        guard->last_good_lut_hash = obs.lut_hash;
        guard->last_good_mode_key = obs.mode_key;
        guard->has_valid_lut = 1u;
        guard->consecutive_missing = 0u;
    } else if (guard->has_valid_lut != 0u && obs.mode_key == guard->last_good_mode_key) {
        if (lhbm_active) {
            // While LHBM is active, hold last-good LUT without advancing expiry.
            ++guard->held_lut_count;
            action |= kStcActionHoldLastGoodLut;
        } else if (guard->consecutive_missing < kStcMaxHoldFrames) {
            ++guard->consecutive_missing;
            ++guard->held_lut_count;
            action |= kStcActionHoldLastGoodLut;
        } else {
            // Genuine LUT disable after >4 frames.
            guard->has_valid_lut = 0u;
            guard->consecutive_missing = 0u;
        }
    }

    return action;
}

void fillIdentityPcc4x4(double out_4x4[16]) {
    if (out_4x4 == nullptr) {
        return;
    }
    static constexpr double kIdentity[16] = {
        1.0, 0.0, 0.0, 0.0,
        0.0, 1.0, 0.0, 0.0,
        0.0, 0.0, 1.0, 0.0,
        0.0, 0.0, 0.0, 1.0,
    };
    std::memcpy(out_4x4, kIdentity, sizeof(kIdentity));
}

void fillIdentityPccResult(DfPccResult* out) {
    if (out == nullptr) {
        return;
    }
    std::memset(out, 0, sizeof(*out));
    out->matrix[0] = 1.0;
    out->matrix[4] = 1.0;
    out->matrix[8] = 1.0;
    out->matrix_q15[0] = DF_PCC_Q15_ONE;
    out->matrix_q15[4] = DF_PCC_Q15_ONE;
    out->matrix_q15[8] = DF_PCC_Q15_ONE;
    out->is_identity = 1u;
}

bool isIdentityPcc4x4(const double matrix_4x4[16], double eps) {
    if (matrix_4x4 == nullptr) {
        return false;
    }
    for (int r = 0; r < 4; ++r) {
        for (int c = 0; c < 4; ++c) {
            const double expected = (r == c) ? 1.0 : 0.0;
            if (std::fabs(matrix_4x4[r * 4 + c] - expected) > eps) {
                return false;
            }
        }
    }
    return true;
}

FodLhbmGuard::FodLhbmGuard() {
    yasStcGuardInit(&stc_guard_);
    fillIdentityPccResult(&saved_pcc_);
}

bool FodLhbmGuard::setLhbmActive(bool active) {
    if (lhbm_active_ == active) {
        return false;
    }
    lhbm_active_ = active;
    return true;
}

bool FodLhbmGuard::updateFromFodEventBits(uint32_t fod_bits) {
    // Match `UdfpsHandler.cpp`: kernel sets BIT(4) while waiting for FOD FPS switch
    // with ready bit clear; do not treat that intermediate event as LHBM turning off.
    if ((fod_bits & kFodNeedUpdateFpsBit) != 0u) {
        return false;
    }
    const bool active = ((fod_bits & kFodLocalHbmUiReadyBit) != 0u) ||
                        ((fod_bits & kFodGlobalHbmOverlayBit) != 0u);
    return setLhbmActive(active);
}

void FodLhbmGuard::filterPcc(DfPccResult* pcc) {
    if (pcc == nullptr) {
        return;
    }
    // Always record the desired non-LHBM PCC (including identity) for restore upon exit.
    saved_pcc_ = *pcc;
    has_saved_pcc_ = true;
    if (lhbm_active_) {
        fillIdentityPccResult(pcc);
    }
}

void FodLhbmGuard::markDeferredPaHsic(const DfHsicResult& hsic,
                                      int32_t display_id,
                                      int32_t mode_id) {
    deferred_hsic_ = hsic;
    deferred_hsic_display_id_ = display_id;
    deferred_hsic_mode_id_ = mode_id;
    has_deferred_hsic_ = true;
    ++frozen_update_count_;
}

void FodLhbmGuard::markDeferredLut(int32_t lut_id,
                                   int32_t mode,
                                   int32_t flags,
                                   int32_t display_id) {
    deferred_lut_display_id_ = display_id;
    deferred_lut_id_ = lut_id;
    deferred_lut_mode_ = mode;
    deferred_lut_flags_ = flags;
    has_deferred_kelir_params_ = false;
    has_deferred_lut_ = true;
    ++frozen_update_count_;
}

void FodLhbmGuard::markDeferredKelirLut(int32_t display_id,
                                        const DfKelirParams& params,
                                        int32_t mode_id) {
    deferred_lut_display_id_ = display_id;
    deferred_lut_id_ = static_cast<int32_t>(params.primaries);
    deferred_lut_mode_ = mode_id;
    deferred_lut_flags_ = 0;
    deferred_kelir_params_ = params;
    has_deferred_kelir_params_ = true;
    has_deferred_lut_ = true;
    ++frozen_update_count_;
}

void FodLhbmGuard::getDeferredLut(int32_t* lut_id, int32_t* mode, int32_t* flags) const {
    if (lut_id != nullptr) *lut_id = deferred_lut_id_;
    if (mode != nullptr) *mode = deferred_lut_mode_;
    if (flags != nullptr) *flags = deferred_lut_flags_;
}

void FodLhbmGuard::markDeferredDisplayMode(int32_t display_id,
                                           int32_t pp_mode_id,
                                           bool notify_color_mode,
                                           int32_t color_mode_id) {
    deferred_dm_display_id_ = display_id;
    deferred_dm_pp_mode_ = pp_mode_id;
    deferred_dm_notify_color_mode_ = notify_color_mode;
    deferred_dm_color_mode_ = color_mode_id;
    has_deferred_display_mode_ = true;
    ++frozen_update_count_;
}

void FodLhbmGuard::getDeferredDisplayMode(int32_t* display_id,
                                          int32_t* pp_mode_id,
                                          bool* notify_color_mode,
                                          int32_t* color_mode_id) const {
    if (display_id != nullptr) *display_id = deferred_dm_display_id_;
    if (pp_mode_id != nullptr) *pp_mode_id = deferred_dm_pp_mode_;
    if (notify_color_mode != nullptr) *notify_color_mode = deferred_dm_notify_color_mode_;
    if (color_mode_id != nullptr) *color_mode_id = deferred_dm_color_mode_;
}

}  // namespace yasvara::df
