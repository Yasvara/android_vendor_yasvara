// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Internal C++ engine definition shared by `df_engine.cpp`, `df_hal_shim.cpp`,
// and host unit tests (`specs/test_df_oss.cpp`).

#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "fod_lhbm_guard.h"
#include "mi_disp_ioctl.h"
#include "mistc_client.h"
#include "yasvara_df_dsp_abi.h"
#include "yasvara_df_engine.h"

namespace yasvara::df {

struct ShadowDiffEntry {
    std::string operation;
    int32_t display_id = 0;
    int32_t case_id = 0;
    int32_t mode_id = 0;
    uint32_t mapped_pp_mode = 0;
    double pcc_diag[3] = {1.0, 1.0, 1.0};
    bool lhbm_active = false;
};

class DfEngineImpl {
public:
    DfEngineImpl(IMiDispTransport* mi_disp_transport = nullptr,
                 IMiStcTransport* mistc_transport = nullptr,
                 PanelVendor vendor = PanelVendor::kTianmaO10u);
    ~DfEngineImpl() = default;

    DfEngineImpl(const DfEngineImpl&) = delete;
    DfEngineImpl& operator=(const DfEngineImpl&) = delete;

    YasvaraDfBackendMode backendMode() const;
    void setBackendMode(YasvaraDfBackendMode mode);

    int32_t setFeature(int32_t display_id, int32_t case_id, int32_t mode_id, int32_t cookie);
    int32_t setFunction(int32_t display_id, int32_t case_id, int32_t mode_id, int32_t cookie);
    int32_t sendMessage(int32_t index, int32_t value, const char* cmd);
    int32_t setGameName(int32_t display_id, int32_t case_id, int32_t mode_id, const char* pkg_name);
    void setListener(YasvaraDfListenerFn listener);

    int32_t notifyLhbmState(bool active);
    bool isLhbmActive() const;

    std::string dump(bool dump_all) const;

    // Inspection helpers for diagnostics & host tests.
    const FodLhbmGuard& fodGuard() const { return fod_guard_; }
    const DfPccResult& lastAppliedPcc() const { return last_pcc_; }
    const DfHsicResult& lastAppliedHsic() const { return last_hsic_; }
    const std::vector<ShadowDiffEntry>& shadowDiffs() const { return shadow_diffs_; }
    void clearShadowDiffs() {
        std::lock_guard<std::mutex> lock(lock_);
        shadow_diffs_.clear();
    }
    int32_t currentBrightness() const { return brightness_; }
    const std::string& currentGamePkg() const { return game_pkg_; }

private:
    void syncTransportDryRunLocked();
    int32_t handleLhbmTransitionLocked(std::unique_lock<std::mutex>& guard, bool active);
    int32_t applyPccLocked(std::unique_lock<std::mutex>& guard,
                           int32_t display_id,
                           const DfPccParams& params,
                           int32_t case_id,
                           int32_t mode_id,
                           bool set_display_mode = false,
                           bool notify_color_mode = false);
    int32_t applyPaHsicLocked(std::unique_lock<std::mutex>& guard,
                              int32_t display_id,
                              const DfHsicParams& params,
                              int32_t case_id,
                              int32_t mode_id);
    int32_t applySdr2HdrLocked(std::unique_lock<std::mutex>& guard,
                               int32_t display_id,
                               const DfSdr2HdrParams& params,
                               int32_t mode_id);
    int32_t applyKelirLutLocked(std::unique_lock<std::mutex>& guard,
                                int32_t display_id,
                                const DfKelirParams& params,
                                int32_t mode_id);
    void recordShadowDiffLocked(const char* op, int32_t display_id, int32_t case_id,
                                int32_t mode_id, uint32_t pp_mode, const double diag[3]);

    mutable std::mutex lock_;
    MiDispIoctlClient mi_disp_;
    MiStcClient mistc_;
    FodLhbmGuard fod_guard_;

    YasvaraDfBackendMode backend_mode_ = YAS_DF_BACKEND_STOCK;
    YasvaraDfListenerFn listener_ = nullptr;

    DfPccParams pcc_params_{};
    DfPccResult last_pcc_{};
    DfHsicParams hsic_params_{};
    DfHsicResult last_hsic_{};
    int32_t last_hsic_display_id_ = kMiDispPrimary;
    int32_t last_hsic_mode_id_ = 12;

    int32_t active_color_mode_ = YAS_DF_CASE_STANDARD;
    uint32_t active_pp_mode_ = 0x100u;
    int32_t brightness_ = 0;
    int32_t display_state_ = 0;
    int32_t hdr_state_ = 0;
    std::string game_pkg_;

    std::vector<ShadowDiffEntry> shadow_diffs_;
};

}  // namespace yasvara::df

// Opaque C struct wraps the C++ implementation.
struct YasvaraDfEngine {
    yasvara::df::DfEngineImpl impl;

    explicit YasvaraDfEngine(yasvara::df::IMiDispTransport* mi_disp_transport = nullptr,
                             yasvara::df::IMiStcTransport* mistc_transport = nullptr,
                             yasvara::df::PanelVendor vendor = yasvara::df::PanelVendor::kTianmaO10u)
        : impl(mi_disp_transport, mistc_transport, vendor) {}
};
