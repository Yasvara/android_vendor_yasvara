// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "yasvara-df-engine"

#include "df_engine_internal.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <sstream>

#ifdef __ANDROID__
#include <cutils/properties.h>
#include <log/log.h>
#else
#define ALOGD(...) ((void)0)
#define ALOGI(...) ((void)0)
#define ALOGW(...) ((void)0)
#define ALOGE(...) ((void)0)
#endif

namespace yasvara::df {

namespace {

constexpr size_t kMaxShadowLogEntries = 64u;

YasvaraDfBackendMode readBackendModeProperty() {
#ifdef __ANDROID__
    char prop[PROPERTY_VALUE_MAX] = {};
    property_get(YAS_DF_BACKEND_PROP, prop, "stock");
    return yasvara_df_parse_backend_mode(prop);
#else
    return YAS_DF_BACKEND_STOCK;
#endif
}

const char* backendModeName(YasvaraDfBackendMode mode) {
    switch (mode) {
        case YAS_DF_BACKEND_STOCK:
            return "stock";
        case YAS_DF_BACKEND_SHADOW:
            return "shadow";
        case YAS_DF_BACKEND_OSS:
            return "oss";
    }
    return "unknown";
}

}  // namespace

DfEngineImpl::DfEngineImpl(IMiDispTransport* mi_disp_transport,
                           IMiStcTransport* mistc_transport,
                           PanelVendor vendor)
    : mi_disp_(mi_disp_transport, vendor),
      mistc_(mistc_transport),
      backend_mode_(readBackendModeProperty()) {
    pcc_params_.expert_rgb_gain[0] = 1.0f;
    pcc_params_.expert_rgb_gain[1] = 1.0f;
    pcc_params_.expert_rgb_gain[2] = 1.0f;
    pcc_params_.color_temp_kelvin = 6500.0f;
    pcc_params_.normalize_max_row = 1u;
    hsic_params_.ambient_lux = -1.0f;
    fillIdentityPccResult(&last_pcc_);
    syncTransportDryRunLocked();

    // Check initial FOD UI state if sysfs is readable.
    bool live_lhbm = false;
    if (mi_disp_.queryFodUiReady(&live_lhbm) && live_lhbm) {
        fod_guard_.setLhbmActive(true);
    }
}

void DfEngineImpl::syncTransportDryRunLocked() {
    const bool dry = (backend_mode_ != YAS_DF_BACKEND_OSS);
    mi_disp_.setDryRun(dry);
    mistc_.setDryRun(dry);
}

YasvaraDfBackendMode DfEngineImpl::backendMode() const {
    std::lock_guard<std::mutex> guard(lock_);
    return backend_mode_;
}

void DfEngineImpl::setBackendMode(YasvaraDfBackendMode mode) {
    std::lock_guard<std::mutex> guard(lock_);
    backend_mode_ = mode;
    syncTransportDryRunLocked();
}

void DfEngineImpl::recordShadowDiffLocked(const char* op,
                                          int32_t display_id,
                                          int32_t case_id,
                                          int32_t mode_id,
                                          uint32_t pp_mode,
                                          const double diag[3]) {
    if (backend_mode_ != YAS_DF_BACKEND_SHADOW) {
        return;
    }
    ShadowDiffEntry entry{};
    entry.operation = (op != nullptr) ? op : "";
    entry.display_id = display_id;
    entry.case_id = case_id;
    entry.mode_id = mode_id;
    entry.mapped_pp_mode = pp_mode;
    if (diag != nullptr) {
        entry.pcc_diag[0] = diag[0];
        entry.pcc_diag[1] = diag[1];
        entry.pcc_diag[2] = diag[2];
    }
    entry.lhbm_active = fod_guard_.isLhbmActive();

    if (shadow_diffs_.size() >= kMaxShadowLogEntries) {
        shadow_diffs_.erase(shadow_diffs_.begin());
    }
    shadow_diffs_.push_back(entry);

    ALOGI("SHADOW_DIFF op=%s disp=%d case=%d mode=%d pp=0x%x pcc=[%.4f,%.4f,%.4f] lhbm=%d",
          entry.operation.c_str(), display_id, case_id, mode_id, pp_mode,
          entry.pcc_diag[0], entry.pcc_diag[1], entry.pcc_diag[2],
          entry.lhbm_active ? 1 : 0);
}

int32_t DfEngineImpl::applyPccLocked(std::unique_lock<std::mutex>& guard,
                                     int32_t display_id,
                                     const DfPccParams& params,
                                     int32_t case_id,
                                     int32_t mode_id,
                                     bool set_display_mode,
                                     bool notify_color_mode) {
    DfPccResult result{};
    const bool lhbm = fod_guard_.isLhbmActive();

    // Always compute the desired non-LHBM PCC so `saved_pcc_` stays synchronized
    // (including transitions back to identity) even while LHBM is active.
    if (df_dsp_compute_pcc(&params, false, &result) != DF_DSP_OK) {
        fillIdentityPccResult(&result);
    }
    fod_guard_.filterPcc(&result);

    YasStcFrameObs obs{};
    obs.mode_key = active_pp_mode_;
    obs.pcc_r = static_cast<float>(result.matrix[0]);
    obs.pcc_g = static_cast<float>(result.matrix[4]);
    obs.pcc_b = static_cast<float>(result.matrix[8]);
    obs.pcc_present = 1u;
    const uint8_t guard_action = yasStcGuardEval(&fod_guard_.stcGuard(), obs, lhbm);
    if ((guard_action & kStcActionRejectPcc) != 0u) {
        fillIdentityPccResult(&result);
    }

    last_pcc_ = result;
    const double diag[3] = {
        result.matrix[0],
        result.matrix[4],
        result.matrix[8],
    };

    if (lhbm) {
        if (set_display_mode) {
            fod_guard_.markDeferredDisplayMode(display_id, static_cast<int32_t>(active_pp_mode_),
                                               notify_color_mode, mode_id);
        }
        if (backend_mode_ == YAS_DF_BACKEND_SHADOW) {
            recordShadowDiffLocked("setPcc", display_id, case_id, mode_id, active_pp_mode_, diag);
        }
        // Hardware PCC is already clamped to identity during LHBM; skip redundant IPC/refresh.
        return 0;
    }

    if (backend_mode_ == YAS_DF_BACKEND_SHADOW) {
        recordShadowDiffLocked("setPcc", display_id, case_id, mode_id, active_pp_mode_, diag);
        return 0;
    }
    if (backend_mode_ == YAS_DF_BACKEND_STOCK) {
        return 0;
    }

    double matrix_4x4[16] = {};
    df_pcc_result_to_4x4(&result, matrix_4x4);
    const int32_t pp_mode = static_cast<int32_t>(active_pp_mode_);
    guard.unlock();

    if (set_display_mode) {
        (void)mistc_.setDisplayMode(display_id, pp_mode);
        if (notify_color_mode) {
            (void)mi_disp_.setFeature(static_cast<uint32_t>(display_id),
                                      kDispFeatureColorModeNotify, mode_id);
        }
    }
    int ret = mistc_.setPcc(display_id, matrix_4x4);
    if (ret == 0) {
        (void)mistc_.forceScreenRefresh(display_id);
    }
    return ret;
}

int32_t DfEngineImpl::applyPaHsicLocked(std::unique_lock<std::mutex>& guard,
                                        int32_t display_id,
                                        const DfHsicParams& params,
                                        int32_t case_id,
                                        int32_t mode_id) {
    DfHsicResult result{};
    (void)df_dsp_compute_pa_hsic(&params, &result);

    if (!fod_guard_.allowNonEssentialDspp()) {
        fod_guard_.markDeferredPaHsic(result, display_id, mode_id);
        recordShadowDiffLocked("deferPaHsic", display_id, case_id, mode_id, active_pp_mode_,
                               nullptr);
        return 0;
    }

    last_hsic_ = result;
    last_hsic_display_id_ = display_id;
    last_hsic_mode_id_ = mode_id;
    if (backend_mode_ == YAS_DF_BACKEND_SHADOW) {
        recordShadowDiffLocked("setPaHsic", display_id, case_id, mode_id, active_pp_mode_, nullptr);
        return 0;
    }
    if (backend_mode_ == YAS_DF_BACKEND_STOCK) {
        return 0;
    }

    guard.unlock();
    if (result.flags == 0u) {
        return mistc_.disablePa(display_id);
    }
    return mistc_.setPaHsic(display_id, mode_id, result.hw_hue, result.saturation,
                            result.value, result.contrast, 0.0f);
}

int32_t DfEngineImpl::applySdr2HdrLocked(std::unique_lock<std::mutex>& guard,
                                         int32_t display_id,
                                         const DfSdr2HdrParams& params,
                                         int32_t mode_id) {
    if (!fod_guard_.allowNonEssentialDspp()) {
        fod_guard_.noteFrozenUpdate();
        recordShadowDiffLocked("deferSdr2Hdr", display_id, YAS_DF_CASE_SDR2HDR, mode_id,
                               active_pp_mode_, nullptr);
        return 0;
    }

    if (backend_mode_ == YAS_DF_BACKEND_SHADOW) {
        recordShadowDiffLocked("setSdr2HdrIgc", display_id, YAS_DF_CASE_SDR2HDR, mode_id,
                               active_pp_mode_, nullptr);
        return 0;
    }
    if (backend_mode_ == YAS_DF_BACKEND_STOCK) {
        return 0;
    }

    if (mode_id == 0) {
        guard.unlock();
        return mistc_.disableIgc(display_id);
    }

    const DfSdr2HdrParams params_copy = params;
    guard.unlock();

    static_assert(sizeof(int32_t) == sizeof(uint32_t), "IGC LUT element size mismatch");
    std::vector<int32_t> packed(DF_IGC_LEVELS * DF_IGC_ENTRIES, 0);
    auto* igc_lut = reinterpret_cast<uint32_t (*)[DF_IGC_ENTRIES]>(packed.data());
    (void)df_dsp_compute_sdr2hdr_igc(&params_copy, igc_lut);
    return mistc_.setCustomLut(display_id, 0, 1, std::move(packed));
}

int32_t DfEngineImpl::applyKelirLutLocked(std::unique_lock<std::mutex>& guard,
                                          int32_t display_id,
                                          const DfKelirParams& params,
                                          int32_t mode_id) {
    if (!fod_guard_.allowNonEssentialDspp()) {
        fod_guard_.markDeferredKelirLut(display_id, params, mode_id);
        recordShadowDiffLocked("deferKelirLut", display_id, YAS_DF_CASE_KELIR_LUT, mode_id,
                               active_pp_mode_, nullptr);
        return 0;
    }

    if (mode_id == 0) {
        if (backend_mode_ == YAS_DF_BACKEND_SHADOW) {
            recordShadowDiffLocked("disableKelirLut", display_id, YAS_DF_CASE_KELIR_LUT, mode_id,
                                   active_pp_mode_, nullptr);
            return 0;
        }
        if (backend_mode_ == YAS_DF_BACKEND_STOCK) {
            return 0;
        }
        guard.unlock();
        return mistc_.disable3dLut(display_id);
    }

    if (backend_mode_ == YAS_DF_BACKEND_STOCK) {
        return 0;
    }

    static_assert(sizeof(int32_t) == sizeof(uint32_t), "Kelir LUT element size mismatch");
    std::vector<int32_t> packed(DF_KELIR_LUT_ENTRIES * 3u, 0);
    (void)df_dsp_bake_kelir_lut17(&params, reinterpret_cast<uint32_t (*)[3]>(packed.data()));

    const uint64_t lut_hash =
        yasStcHashLut(reinterpret_cast<const uint8_t*>(packed.data()),
                      packed.size() * sizeof(int32_t));
    YasStcFrameObs obs{};
    obs.mode_key = active_pp_mode_;
    obs.lut_hash = lut_hash;
    obs.gamut_present = 1u;
    obs.gamut_enabled = 1u;
    (void)yasStcGuardEval(&fod_guard_.stcGuard(), obs, fod_guard_.isLhbmActive());

    if (backend_mode_ == YAS_DF_BACKEND_SHADOW) {
        recordShadowDiffLocked("setKelirLut17", display_id, YAS_DF_CASE_KELIR_LUT, mode_id,
                               active_pp_mode_, nullptr);
        return 0;
    }

    const int32_t primaries = static_cast<int32_t>(params.primaries);
    guard.unlock();
    return mistc_.setCustomLut(display_id, primaries, mode_id, std::move(packed));
}

int32_t DfEngineImpl::setFeature(int32_t display_id,
                                 int32_t case_id,
                                 int32_t mode_id,
                                 int32_t cookie) {
    // Refresh live LHBM state from sysfs outside lock_ before routing.
    bool live_lhbm = false;
    const bool has_live_lhbm = mi_disp_.queryFodUiReady(&live_lhbm);

    std::unique_lock<std::mutex> guard(lock_);

    if (has_live_lhbm && live_lhbm != fod_guard_.isLhbmActive()) {
        (void)handleLhbmTransitionLocked(guard, live_lhbm);
    }

    switch (case_id) {
        case YAS_DF_CASE_AUTO_COLOR: {
            // Warm=1 (5800K), Normal=2 (6500K), Cold=3 (7500K)
            if (mode_id == 1) {
                pcc_params_.color_temp_kelvin = 5800.0f;
            } else if (mode_id == 3) {
                pcc_params_.color_temp_kelvin = 7500.0f;
            } else {
                pcc_params_.color_temp_kelvin = 6500.0f;
            }
            active_color_mode_ = case_id;
            active_pp_mode_ = yasvara_df_map_color_mode_to_pp(mode_id);
            return applyPccLocked(guard, display_id, pcc_params_, case_id, mode_id,
                                  /*set_display_mode=*/true, /*notify_color_mode=*/false);
        }

        case YAS_DF_CASE_INCREASED_CONTRAST:
        case YAS_DF_CASE_STANDARD: {
            active_color_mode_ = case_id;
            active_pp_mode_ = yasvara_df_map_color_mode_to_pp(mode_id);
            pcc_params_.color_temp_kelvin = 6500.0f;
            return applyPccLocked(guard, display_id, pcc_params_, case_id, mode_id,
                                  /*set_display_mode=*/true, /*notify_color_mode=*/true);
        }

        case YAS_DF_CASE_EYECARE:
        case YAS_DF_CASE_NIGHT_MODE: {
            const float strength =
                (mode_id <= 0) ? 0.0f : std::clamp(static_cast<float>(cookie) / 255.0f, 0.0f, 1.0f);
            if (case_id == YAS_DF_CASE_EYECARE) {
                pcc_params_.paper_desat = strength * 0.25f;
                pcc_params_.eyecare_strength = strength;
            } else {
                pcc_params_.eyecare_strength = strength;
            }
            return applyPccLocked(guard, display_id, pcc_params_, case_id, mode_id);
        }

        case YAS_DF_CASE_SUNLIGHT: {
            // Real HBM on Onyx Tianma o10u goes through DISP_FEATURE_HBM_BACKLIGHT (22).
            if (backend_mode_ == YAS_DF_BACKEND_SHADOW) {
                recordShadowDiffLocked("sunlightHbm", display_id, case_id, mode_id, active_pp_mode_,
                                       nullptr);
                return 0;
            }
            if (backend_mode_ == YAS_DF_BACKEND_STOCK) {
                return 0;
            }
            const int32_t hbm_val = mode_id > 0 ? cookie : 0;
            guard.unlock();
            return mi_disp_.setFeature(static_cast<uint32_t>(display_id), kDispFeatureHbm, hbm_val);
        }

        case YAS_DF_CASE_DC_BACKLIGHT: {
            if (backend_mode_ == YAS_DF_BACKEND_SHADOW) {
                recordShadowDiffLocked("dcBacklight", display_id, case_id, mode_id, active_pp_mode_,
                                       nullptr);
                return 0;
            }
            if (backend_mode_ == YAS_DF_BACKEND_STOCK) {
                return 0;
            }
            guard.unlock();
            return mi_disp_.setFeature(static_cast<uint32_t>(display_id), kDispFeatureDc, mode_id);
        }

        case YAS_DF_CASE_EXPERT: {
            hsic_params_.expert_hue_deg =
                static_cast<float>(static_cast<int8_t>((cookie >> 8) & 0xFF));
            hsic_params_.expert_saturation = static_cast<float>(cookie & 0xFF) / 100.0f;
            hsic_params_.bypass = (mode_id == 9) ? 1u : 0u;
            return applyPaHsicLocked(guard, display_id, hsic_params_, case_id, mode_id);
        }

        case YAS_DF_CASE_TRUE_TONE: {
            if (mode_id > 0) {
                pcc_params_.color_temp_shift =
                    std::clamp(static_cast<float>(cookie - 128) / 128.0f, -1.0f, 1.0f);
            } else {
                pcc_params_.color_temp_shift = 0.0f;
            }
            return applyPccLocked(guard, display_id, pcc_params_, case_id, mode_id);
        }

        case YAS_DF_CASE_SDR2HDR: {
            DfSdr2HdrParams sdr{};
            sdr.strength = (mode_id > 0) ? 0.75f : 0.0f;
            sdr.shadow_lift = 0.25f;
            sdr.highlight_boost = 0.35f;
            sdr.bit_depth = 12u;
            return applySdr2HdrLocked(guard, display_id, sdr, mode_id);
        }

        case YAS_DF_CASE_GAME_CONTRAST: {
            active_pp_mode_ = yasvara_df_map_color_mode_to_pp(mode_id);
            hsic_params_.game_contrast = std::clamp(static_cast<float>(cookie) / 100.0f, 0.0f, 1.0f);
            hsic_params_.bypass = 0u;
            return applyPaHsicLocked(guard, display_id, hsic_params_, case_id, mode_id);
        }

        case YAS_DF_CASE_KELIR_LUT: {
            active_pp_mode_ = yasvara_df_map_color_mode_to_pp(case_id);
            DfKelirParams kelir{};
            kelir.primaries = (cookie != 0) ? DF_KELIR_PRIMARIES_P3 : DF_KELIR_PRIMARIES_SRGB;
            kelir.bit_depth = 12u;
            kelir.bypass = (mode_id == 0) ? 1u : 0u;
            if (mode_id > 0) {
                kelir.step_count = 1u;
                kelir.steps[0].kind = DF_KELIR_KIND_COLOR;
                kelir.steps[0].intensity = 0.25f;
                kelir.steps[0].v[0] = 0.20f;
            }
            return applyKelirLutLocked(guard, display_id, kelir, mode_id);
        }

        default: {
            active_pp_mode_ = yasvara_df_map_color_mode_to_pp(mode_id);
            if (!fod_guard_.allowNonEssentialDspp()) {
                fod_guard_.markDeferredDisplayMode(display_id, static_cast<int32_t>(active_pp_mode_),
                                                   false, mode_id);
                recordShadowDiffLocked("deferDisplayMode", display_id, case_id, mode_id,
                                       active_pp_mode_, nullptr);
                return 0;
            }
            if (backend_mode_ == YAS_DF_BACKEND_SHADOW) {
                recordShadowDiffLocked("setFeatureDefault", display_id, case_id, mode_id,
                                       active_pp_mode_, nullptr);
                return 0;
            }
            if (backend_mode_ == YAS_DF_BACKEND_OSS) {
                const int32_t pp_mode = static_cast<int32_t>(active_pp_mode_);
                guard.unlock();
                return mistc_.setDisplayMode(display_id, pp_mode);
            }
            return 0;
        }
    }
}

int32_t DfEngineImpl::setFunction(int32_t display_id,
                                  int32_t case_id,
                                  int32_t mode_id,
                                  int32_t cookie) {
    return setFeature(display_id, case_id, mode_id, cookie);
}

int32_t DfEngineImpl::sendMessage(int32_t index, int32_t value, const char* /*cmd*/) {
    std::unique_lock<std::mutex> guard(lock_);
    const int32_t display_id = (index >> 16) & 0xFFFF;
    const int32_t msg_id = index & 0xFF;

    switch (msg_id) {
        case YAS_DF_MSG_BRIGHTNESS:
            brightness_ = value;
            return 0;

        case YAS_DF_MSG_HDR:
            hdr_state_ = value;
            return 0;

        case YAS_DF_MSG_DISPLAY_STATE:
            display_state_ = value;
            return 0;

        case YAS_DF_MSG_DITHER:
            if (!fod_guard_.allowNonEssentialDspp()) {
                fod_guard_.noteFrozenUpdate();
                return 0;
            }
            if (backend_mode_ == YAS_DF_BACKEND_OSS) {
                guard.unlock();
                return mistc_.setIgcDither(display_id, value > 0 ? 1 : 0, value);
            }
            recordShadowDiffLocked("setIgcDither", display_id, msg_id, value, active_pp_mode_,
                                   nullptr);
            return 0;

        case YAS_DF_MSG_LHBM_STATE:
            return handleLhbmTransitionLocked(guard, value != 0);

        default:
            return 0;
    }
}

int32_t DfEngineImpl::setGameName(int32_t display_id,
                                  int32_t case_id,
                                  int32_t mode_id,
                                  const char* pkg_name) {
    {
        std::lock_guard<std::mutex> guard(lock_);
        game_pkg_ = (pkg_name != nullptr) ? pkg_name : "";
    }
    return setFeature(display_id, case_id, mode_id, 0);
}

void DfEngineImpl::setListener(YasvaraDfListenerFn listener) {
    std::lock_guard<std::mutex> guard(lock_);
    listener_ = listener;
}

int32_t DfEngineImpl::handleLhbmTransitionLocked(std::unique_lock<std::mutex>& guard, bool active) {
    const bool changed = fod_guard_.setLhbmActive(active);
    if (!changed && !active) {
        return 0;
    }

    const YasvaraDfBackendMode backend = backend_mode_;

    if (active) {
        // Immediately clamp PCC to exact identity diag(1.0, 1.0, 1.0) so optical FOD
        // accuracy is never degraded by active color temperature / night / eyecare PCC.
        DfPccResult identity{};
        fillIdentityPccResult(&identity);
        last_pcc_ = identity;
        double id_4x4[16] = {};
        df_pcc_result_to_4x4(&identity, id_4x4);

        bool need_disable_pa = false;
        int32_t pa_display_id = last_hsic_display_id_;
        if (last_hsic_.flags != 0u) {
            if (!fod_guard_.hasDeferredPaHsic()) {
                fod_guard_.markDeferredPaHsic(last_hsic_, last_hsic_display_id_,
                                              last_hsic_mode_id_);
            }
            last_hsic_ = {};
            need_disable_pa = true;
        }

        const double diag[3] = {1.0, 1.0, 1.0};
        if (backend == YAS_DF_BACKEND_SHADOW) {
            recordShadowDiffLocked("lhbmClampIdentityPcc", kMiDispPrimary, 0, 1, active_pp_mode_,
                                   diag);
            return 0;
        }
        if (backend != YAS_DF_BACKEND_OSS) {
            return 0;
        }

        guard.unlock();
        int32_t ret = mistc_.setPcc(kMiDispPrimary, id_4x4);
        if (need_disable_pa) {
            (void)mistc_.disablePa(pa_display_id);
        }
        (void)mistc_.forceScreenRefresh(kMiDispPrimary);
        guard.lock();
        return ret;
    }

    // LHBM turned off: snapshot restore state under lock_, then replay IPCs unlocked.
    const bool has_restore_pcc = fod_guard_.hasRestorePcc();
    double saved_4x4[16] = {};
    if (has_restore_pcc) {
        last_pcc_ = fod_guard_.savedPcc();
        df_pcc_result_to_4x4(&last_pcc_, saved_4x4);
        const double diag[3] = {
            last_pcc_.matrix[0],
            last_pcc_.matrix[4],
            last_pcc_.matrix[8],
        };
        if (backend == YAS_DF_BACKEND_SHADOW) {
            recordShadowDiffLocked("lhbmRestorePcc", kMiDispPrimary, 0, 0, active_pp_mode_, diag);
        }
    }

    const bool has_deferred_dm = fod_guard_.hasDeferredDisplayMode();
    int32_t dm_disp = kMiDispPrimary;
    int32_t dm_pp_mode = 0;
    bool dm_notify = false;
    int32_t dm_color_mode = 0;
    if (has_deferred_dm) {
        fod_guard_.getDeferredDisplayMode(&dm_disp, &dm_pp_mode, &dm_notify, &dm_color_mode);
        fod_guard_.clearDeferredDisplayMode();
    }

    const bool has_deferred_hsic = fod_guard_.hasDeferredPaHsic();
    DfHsicResult deferred_hsic{};
    int32_t hsic_disp = kMiDispPrimary;
    int32_t hsic_mode = 12;
    if (has_deferred_hsic) {
        deferred_hsic = fod_guard_.deferredPaHsic();
        hsic_disp = fod_guard_.deferredPaHsicDisplayId();
        hsic_mode = fod_guard_.deferredPaHsicModeId();
        fod_guard_.clearDeferredPaHsic();
        last_hsic_ = deferred_hsic;
        last_hsic_display_id_ = hsic_disp;
        last_hsic_mode_id_ = hsic_mode;
    }

    const bool has_deferred_lut = fod_guard_.hasDeferredLut();
    int32_t lut_disp = kMiDispPrimary;
    int32_t lut_id = 0;
    int32_t lut_mode = 0;
    int32_t lut_flags = 0;
    bool has_kelir_params = false;
    DfKelirParams kelir_params{};
    if (has_deferred_lut) {
        lut_disp = fod_guard_.deferredLutDisplayId();
        fod_guard_.getDeferredLut(&lut_id, &lut_mode, &lut_flags);
        has_kelir_params = fod_guard_.hasDeferredKelirParams();
        if (has_kelir_params) {
            kelir_params = fod_guard_.deferredKelirParams();
        }
        fod_guard_.clearDeferredLut();
    }

    if (backend != YAS_DF_BACKEND_OSS) {
        return 0;
    }

    guard.unlock();

    int32_t ret = 0;
    if (has_deferred_dm) {
        (void)mistc_.setDisplayMode(dm_disp, dm_pp_mode);
        if (dm_notify) {
            (void)mi_disp_.setFeature(static_cast<uint32_t>(dm_disp),
                                      kDispFeatureColorModeNotify, dm_color_mode);
        }
    }

    if (has_restore_pcc) {
        ret = mistc_.setPcc(kMiDispPrimary, saved_4x4);
    }

    if (has_deferred_hsic) {
        if (deferred_hsic.flags != 0u) {
            (void)mistc_.setPaHsic(hsic_disp, hsic_mode, deferred_hsic.hw_hue,
                                   deferred_hsic.saturation, deferred_hsic.value,
                                   deferred_hsic.contrast, 0.0f);
        } else {
            (void)mistc_.disablePa(hsic_disp);
        }
    }

    if (has_deferred_lut) {
        if (lut_mode == 0) {
            (void)mistc_.disable3dLut(lut_disp);
        } else if (has_kelir_params) {
            std::vector<int32_t> packed(DF_KELIR_LUT_ENTRIES * 3u, 0);
            (void)df_dsp_bake_kelir_lut17(&kelir_params,
                                          reinterpret_cast<uint32_t (*)[3]>(packed.data()));
            (void)mistc_.setCustomLut(lut_disp, static_cast<int32_t>(kelir_params.primaries),
                                      lut_mode, std::move(packed));
        } else {
            (void)mistc_.set3dLut(lut_disp, lut_id, lut_mode, lut_flags);
        }
    }

    (void)mistc_.forceScreenRefresh(kMiDispPrimary);
    guard.lock();
    return ret;
}

int32_t DfEngineImpl::notifyLhbmState(bool active) {
    std::unique_lock<std::mutex> guard(lock_);
    return handleLhbmTransitionLocked(guard, active);
}

bool DfEngineImpl::isLhbmActive() const {
    std::lock_guard<std::mutex> guard(lock_);
    return fod_guard_.isLhbmActive();
}

std::string DfEngineImpl::dump(bool dump_all) const {
    std::lock_guard<std::mutex> guard(lock_);
    std::ostringstream oss;
    oss << "Yasvara DisplayFeature OSS Engine\n"
        << "  backend=" << backendModeName(backend_mode_) << "\n"
        << "  lhbm_active=" << (fod_guard_.isLhbmActive() ? 1 : 0) << "\n"
        << "  frozen_dspp_updates=" << fod_guard_.frozenUpdateCount() << "\n"
        << "  stc_held_lut=" << fod_guard_.stcGuard().held_lut_count
        << " stc_rejected_pcc=" << fod_guard_.stcGuard().rejected_pcc_count << "\n"
        << "  color_mode=" << active_color_mode_ << " pp_mode=0x" << std::hex << active_pp_mode_
        << std::dec << "\n"
        << "  brightness=" << brightness_ << " hdr=" << hdr_state_
        << " display_state=" << display_state_ << "\n"
        << "  pcc_diag=[" << last_pcc_.matrix[0] << ", " << last_pcc_.matrix[4] << ", "
        << last_pcc_.matrix[8] << "] is_identity=" << static_cast<int>(last_pcc_.is_identity)
        << "\n";
    if (dump_all) {
        oss << "  game_pkg=" << game_pkg_ << "\n"
            << "  shadow_diffs=" << shadow_diffs_.size() << "\n";
    }
    return oss.str();
}

}  // namespace yasvara::df

// ============================================================================
// Exported C ABI (`libyasvara_df_engine`)
// ============================================================================
extern "C" {

YasvaraDfEngine* getDisplayFeatureInstance(void) {
    static YasvaraDfEngine sInstance;
    return &sInstance;
}

YasvaraDfBackendMode yasvara_df_parse_backend_mode(const char* value) {
    if (value == nullptr || value[0] == '\0') {
        return YAS_DF_BACKEND_STOCK;
    }
    if (std::strcmp(value, "shadow") == 0) {
        return YAS_DF_BACKEND_SHADOW;
    }
    if (std::strcmp(value, "stock") == 0) {
        return YAS_DF_BACKEND_STOCK;
    }
    if (std::strcmp(value, "oss") == 0) {
        return YAS_DF_BACKEND_OSS;
    }
    return YAS_DF_BACKEND_STOCK;
}

YasvaraDfBackendMode yasvara_df_get_backend_mode(const YasvaraDfEngine* engine) {
    if (engine == nullptr) {
        return YAS_DF_BACKEND_STOCK;
    }
    return engine->impl.backendMode();
}

void yasvara_df_set_backend_mode(YasvaraDfEngine* engine, YasvaraDfBackendMode mode) {
    if (engine != nullptr) {
        engine->impl.setBackendMode(mode);
    }
}

int32_t yasvara_df_set_feature(YasvaraDfEngine* engine,
                               int32_t display_id,
                               int32_t case_id,
                               int32_t mode_id,
                               int32_t cookie) {
    if (engine == nullptr) {
        return -EINVAL;
    }
    return engine->impl.setFeature(display_id, case_id, mode_id, cookie);
}

int32_t yasvara_df_set_function(YasvaraDfEngine* engine,
                                int32_t display_id,
                                int32_t case_id,
                                int32_t mode_id,
                                int32_t cookie) {
    if (engine == nullptr) {
        return -EINVAL;
    }
    return engine->impl.setFunction(display_id, case_id, mode_id, cookie);
}

int32_t yasvara_df_send_message(YasvaraDfEngine* engine,
                                int32_t index,
                                int32_t value,
                                const char* cmd) {
    if (engine == nullptr) {
        return -EINVAL;
    }
    return engine->impl.sendMessage(index, value, cmd);
}

int32_t yasvara_df_set_game_name(YasvaraDfEngine* engine,
                                 int32_t display_id,
                                 int32_t case_id,
                                 int32_t mode_id,
                                 const char* pkg_name) {
    if (engine == nullptr) {
        return -EINVAL;
    }
    return engine->impl.setGameName(display_id, case_id, mode_id, pkg_name);
}

void yasvara_df_set_listener(YasvaraDfEngine* engine, YasvaraDfListenerFn listener) {
    if (engine != nullptr) {
        engine->impl.setListener(listener);
    }
}

int32_t yasvara_df_notify_lhbm_state(YasvaraDfEngine* engine, bool lhbm_active) {
    if (engine == nullptr) {
        return -EINVAL;
    }
    return engine->impl.notifyLhbmState(lhbm_active);
}

bool yasvara_df_is_lhbm_active(const YasvaraDfEngine* engine) {
    if (engine == nullptr) {
        return false;
    }
    return engine->impl.isLhbmActive();
}

// Exact color mode -> SDE PP mode mapping verified from Ghidra `libmi_dspp.so`.
uint32_t yasvara_df_map_color_mode_to_pp(int32_t color_mode) {
    switch (color_mode) {
        case 2:
            return 0x100u;
        case 4:
        case 0x26:
            return 0x101u;
        case 0x29:
        case 0x4d:
            return 0x0u;
        case 0x2a:
            return 0x102u;
        case 0x2b:
            return 0x107u;
        case 0x2c:
            return 0x108u;
        case 0x2d:
            return 0x109u;
        case 0x33:
            return 0x10au;
        case 0x34:
            return 0x10bu;
        case 0x35:
            return 0x10cu;
        case 0x36:
            return 0x10du;
        case 0x37:
            return 0x103u;
        case 0x38:
            return 0x104u;
        case 0x39:
            return 0x105u;
        case 0x3a:
            return 0x106u;
        case 0x3b:
            return 0x10eu;
        case 0x3c:
            return 0x10fu;
        case 0x3d:
            return 0x110u;
        case 0x41:
            return 0x119u;
        case 0x42:
            return 0x11fu;
        case 0x43:
            return 0x11au;
        case 0x44:
            return 0x11bu;
        case 0x45:
            return 0x11cu;
        case 0x46:
            return 0x11du;
        case 0x47:
            return 0x11eu;
        case 0x49:
            return 0x120u;
        case 0x4a:
            return 0x111u;
        case 0x4b:
            return 0x112u;
        case 0x4c:
            return 0x113u;
        case 0x4f:
            return 0x118u;
        case 0x53:
            return 0x125u;
        default:
            return 0x100u;
    }
}

size_t yasvara_df_dump(const YasvaraDfEngine* engine,
                       bool dump_all,
                       char* out_buf,
                       size_t out_buf_len) {
    if (engine == nullptr || out_buf == nullptr || out_buf_len == 0) {
        return 0;
    }
    const std::string text = engine->impl.dump(dump_all);
    const size_t copy_len = std::min(text.size(), out_buf_len - 1);
    std::memcpy(out_buf, text.data(), copy_len);
    out_buf[copy_len] = '\0';
    return copy_len;
}

}  // extern "C"
