// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Host unit tests for DisplayFeature Tahap 2 (`df_oss`):
//   1. FOD/LHBM identity clamping & non-essential DSPP freeze/restore
//   2. `YasStcLutGuard` 32-byte ABI & transient-drop hold / PCC rejection
//   3. `mi_disp` ioctl payload framing, Tianma o10u filtering, & 0x0E rejection
//   4. `mistcservice` & `qservice` Binder payload framing
//   5. Backend mode routing (`oss` vs `shadow` vs `stock`) & color mode map
//   6. C ABI entry points & libhardware `HMI` / `df_device_t` shim

#include <cassert>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

#include "df_engine_internal.h"
#include "fod_lhbm_guard.h"
#include "mi_disp_ioctl.h"
#include "mistc_client.h"
#include "yasvara_df_dsp_abi.h"
#include "yasvara_df_engine.h"

namespace {

using namespace yasvara::df;

struct RecordedIoctl {
    unsigned long request = 0;
    DispFeatureReq feature_req{};
    DispDozeBrightnessReq doze_req{};
    DispEventReq event_req{};
    DispCountInfoReq count_req{};
};

class MockMiDispTransport final : public IMiDispTransport {
public:
    bool isOpen() const override { return true; }

    int ioctlCall(unsigned long request, void* arg) override {
        RecordedIoctl rec{};
        rec.request = request;
        if (request == kMiDispIoctlSetFeature) {
            std::memcpy(&rec.feature_req, arg, sizeof(DispFeatureReq));
        } else if (request == kMiDispIoctlSetDozeBrightness ||
                   request == kMiDispIoctlGetDozeBrightness) {
            std::memcpy(&rec.doze_req, arg, sizeof(DispDozeBrightnessReq));
            if (request == kMiDispIoctlGetDozeBrightness) {
                static_cast<DispDozeBrightnessReq*>(arg)->doze_brightness = 1;
            }
        } else if (request == kMiDispIoctlGetPanelInfo) {
            auto* pi = static_cast<DispPanelInfo*>(arg);
            if (pi->info != nullptr && pi->info_len > 0) {
                std::snprintf(pi->info, pi->info_len, "%s", panel_info_.c_str());
            }
        } else if (request == kMiDispIoctlRegisterEvent ||
                   request == kMiDispIoctlDeregisterEvent) {
            std::memcpy(&rec.event_req, arg, sizeof(DispEventReq));
        } else if (request == kMiDispIoctlSetCountInfo) {
            std::memcpy(&rec.count_req, arg, sizeof(DispCountInfoReq));
        }
        ioctls.push_back(rec);
        return 0;
    }

    int writeSysfs(const char* path, const std::string& value) override {
        sysfs_writes.emplace_back(path, value);
        sysfs_files_[path] = value;
        return 0;
    }

    int readSysfs(const char* path, std::string* out_value) override {
        auto it = sysfs_files_.find(path);
        if (it == sysfs_files_.end()) {
            return -ENOENT;
        }
        *out_value = it->second;
        return 0;
    }

    void setPanelInfo(const std::string& info) { panel_info_ = info; }
    void setSysfs(const std::string& path, const std::string& value) { sysfs_files_[path] = value; }

    std::vector<RecordedIoctl> ioctls;
    std::vector<std::pair<std::string, std::string>> sysfs_writes;

private:
    std::string panel_info_ = "panel_name=dsi_n16t_36_02_0a_dsc_vdo_tianma_o10u";
    std::unordered_map<std::string, std::string> sysfs_files_;
};

struct RecordedBinderTx {
    std::string service;
    uint32_t code = 0;
    MiStcPayload payload;
};

class MockMiStcTransport final : public IMiStcTransport {
public:
    int transactMiStc(uint32_t code, const MiStcPayload& payload) override {
        txs.push_back({kMiStcServiceName, code, payload});
        return 0;
    }

    int transactQService(uint32_t code, const MiStcPayload& payload) override {
        txs.push_back({kQServiceName, code, payload});
        return 0;
    }

    std::vector<RecordedBinderTx> txs;
};

void testIoctlFramingAndTianmaRules() {
    // Verify exact Ghidra-matched ioctl command numbers for 64-bit Linux/AArch64.
    assert(kMiDispIoctlSetFeature == 0xc0304401UL);
    assert(kMiDispIoctlSetDozeBrightness == 0x400c4402UL);
    assert(kMiDispIoctlGetDozeBrightness == 0x800c4403UL);
    assert(kMiDispIoctlGetPanelInfo == 0xc0184404UL);
    assert(kMiDispIoctlGetWpInfo == 0xc0184405UL);
    assert(kMiDispIoctlGetFps == 0x801c4406UL);
    assert(kMiDispIoctlRegisterEvent == 0x400c4407UL);
    assert(kMiDispIoctlDeregisterEvent == 0x400c4408UL);
    assert(kMiDispIoctlWriteDsiCmd == 0x40284409UL);
    assert(kMiDispIoctlSetCountInfo == 0xc030440dUL);

    MockMiDispTransport mock;
    MiDispIoctlClient client(&mock, PanelVendor::kUnknown);
    assert(client.panelVendor() == PanelVendor::kTianmaO10u);
    mock.ioctls.clear();

    // 1. Forbidden 0x0E (SET_LOCAL_HBM) must ALWAYS be rejected with -EPERM.
    struct DummyLhbmReq {
        DispBase base;
        uint32_t val;
    } dummy{};
    const unsigned long forbidden_cmd = _IOW('D', 0x0E, DummyLhbmReq);
    assert(client.rawIoctl(forbidden_cmd, &dummy) == -EPERM);
    assert(client.setFeature(kMiDispPrimary, kDispFeatureLocalHbm, 1) == -EPERM);
    assert(mock.ioctls.empty());

    // 2. Tianma o10u must ignore DISP_FEATURE_DIMMING (0) and CSOT-only DISP_FEATURE_DBI (20).
    assert(client.setFeature(kMiDispPrimary, kDispFeatureDimming, 1) == 0);
    assert(client.setFeature(kMiDispPrimary, kDispFeatureDbi, 30) == 0);
    assert(mock.ioctls.empty());

    // 3. Real HBM on Tianma o10u must route to DISP_FEATURE_HBM_BACKLIGHT (22).
    assert(client.setFeature(kMiDispPrimary, kDispFeatureHbm, 3072) == 0);
    assert(mock.ioctls.size() == 1);
    assert(mock.ioctls[0].request == kMiDispIoctlSetFeature);
    assert(mock.ioctls[0].feature_req.feature_id == kDispFeatureHbmBacklight);
    assert(mock.ioctls[0].feature_req.feature_val == 3072);

    // 4. Explicit HBM backlight + sysfs write.
    assert(client.setHbmBacklight(kMiDispPrimary, 4095, true) == 0);
    assert(mock.sysfs_writes.size() == 1);
    assert(mock.sysfs_writes[0].first == kPanel0BacklightPath);
    assert(mock.sysfs_writes[0].second == "4095");

    // 5. CSOT panel allows DISP_FEATURE_DBI (20).
    client.setPanelVendor(PanelVendor::kCsot);
    mock.ioctls.clear();
    assert(client.setFeature(kMiDispPrimary, kDispFeatureDbi, 35) == 0);
    assert(mock.ioctls.size() == 1);
    assert(mock.ioctls[0].feature_req.feature_id == kDispFeatureDbi);

    std::printf("[PASS] testIoctlFramingAndTianmaRules\n");
}

void testFodLhbmIdentityClampingAndFreeze() {
    MockMiDispTransport disp_mock;
    MockMiStcTransport stc_mock;
    YasvaraDfEngine engine(&disp_mock, &stc_mock, PanelVendor::kTianmaO10u);
    yasvara_df_set_backend_mode(&engine, YAS_DF_BACKEND_OSS);

    // Apply Night Mode (strong warm PCC) in normal state.
    assert(yasvara_df_set_feature(&engine, 0, YAS_DF_CASE_NIGHT_MODE, 1, 255) == 0);
    double pcc4[16] = {};
    df_pcc_result_to_4x4(&engine.impl.lastAppliedPcc(), pcc4);
    assert(!isIdentityPcc4x4(pcc4));
    assert(engine.impl.lastAppliedPcc().matrix[8] < 0.7);

    // Apply active Expert PA HSIC with negative sign-extended hue (-5 deg = 0xFB) + saturation.
    assert(yasvara_df_set_feature(&engine, 1, YAS_DF_CASE_EXPERT, 15, 0xFB32) == 0);
    assert(engine.impl.lastAppliedHsic().hue_deg < -4.0f);
    assert(engine.impl.lastAppliedHsic().flags != 0u);

    // Apply GameContrast: must preserve persisted Expert hue/saturation in hsic_params_.
    assert(yasvara_df_set_feature(&engine, 1, YAS_DF_CASE_GAME_CONTRAST, 0x46, 50) == 0);
    assert(engine.impl.lastAppliedHsic().hue_deg < -4.0f);
    assert(engine.impl.lastAppliedHsic().contrast > 0.4f);

    stc_mock.txs.clear();

    // Activate LHBM (FOD pressed): PCC clamps to diag(1,1,1), active PA is disabled, and refresh is forced.
    assert(yasvara_df_notify_lhbm_state(&engine, true) == 0);
    assert(yasvara_df_is_lhbm_active(&engine));
    df_pcc_result_to_4x4(&engine.impl.lastAppliedPcc(), pcc4);
    assert(isIdentityPcc4x4(pcc4));
    assert(engine.impl.lastAppliedPcc().is_identity == 1u);
    assert(stc_mock.txs.size() == 3);
    assert(stc_mock.txs[0].service == kMiStcServiceName && stc_mock.txs[0].code == kMiStcTxPcc);
    assert(stc_mock.txs[0].payload.doubles.size() == 16);
    assert(isIdentityPcc4x4(stc_mock.txs[0].payload.doubles.data()));
    assert(stc_mock.txs[1].service == kMiStcServiceName && stc_mock.txs[1].code == kMiStcTxPaHsic);
    assert(stc_mock.txs[1].payload.int32s.size() >= 2 && stc_mock.txs[1].payload.int32s[1] == 0);
    assert(stc_mock.txs[2].service == kQServiceName && stc_mock.txs[2].code == kQServiceTxRefresh);
    assert(stc_mock.txs[2].payload.int32s.size() == 1 && stc_mock.txs[2].payload.int32s[0] == 0);

    stc_mock.txs.clear();
    disp_mock.ioctls.clear();

    // While LHBM is active, non-essential DSPP updates (Expert PA HSIC, SDR2HDR, Kelir LUT,
    // IGC Dither, DisplayMode/ColorModeNotify) must be frozen (zero hardware Binder/ioctl transactions).
    assert(yasvara_df_set_feature(&engine, 1, YAS_DF_CASE_EXPERT, 14, 0x0532) == 0);
    assert(yasvara_df_set_feature(&engine, 0, YAS_DF_CASE_SDR2HDR, 1, 500) == 0);
    assert(yasvara_df_set_feature(&engine, 0, YAS_DF_CASE_KELIR_LUT, 1, 7) == 0);
    assert(yasvara_df_send_message(&engine, YAS_DF_MSG_DITHER, 1, "") == 0);
    assert(yasvara_df_set_feature(&engine, 0, YAS_DF_CASE_STANDARD, 2, 0) == 0);
    assert(stc_mock.txs.empty());
    assert(disp_mock.ioctls.empty());
    assert(engine.impl.fodGuard().frozenUpdateCount() >= 5u);

    // Even if a new EyeCare PCC request arrives during LHBM, output stays identity
    // with zero redundant IPC, while saved_pcc_ tracks the new desired PCC.
    assert(yasvara_df_set_feature(&engine, 0, YAS_DF_CASE_EYECARE, 1, 200) == 0);
    assert(stc_mock.txs.empty());
    df_pcc_result_to_4x4(&engine.impl.lastAppliedPcc(), pcc4);
    assert(isIdentityPcc4x4(pcc4));
    const double expected_b = 1.0 - 0.40 * (200.0 / 255.0);

    stc_mock.txs.clear();
    disp_mock.ioctls.clear();

    // Deactivate LHBM (FOD released): saved PCC + deferred DisplayMode + PA HSIC + Kelir Custom LUT restore.
    assert(yasvara_df_notify_lhbm_state(&engine, false) == 0);
    assert(!yasvara_df_is_lhbm_active(&engine));
    df_pcc_result_to_4x4(&engine.impl.lastAppliedPcc(), pcc4);
    assert(!isIdentityPcc4x4(pcc4));
    assert(std::fabs(engine.impl.lastAppliedPcc().matrix[8] - expected_b) < 1e-6);

    bool saw_dm = false, saw_pcc = false, saw_pa = false, saw_lut = false, saw_refresh = false;
    for (const auto& tx : stc_mock.txs) {
        if (tx.service == kQServiceName && tx.code == kQServiceTxSetMode) saw_dm = true;
        if (tx.service == kMiStcServiceName && tx.code == kMiStcTxPcc) saw_pcc = true;
        if (tx.service == kMiStcServiceName && tx.code == kMiStcTxPaHsic) {
            saw_pa = true;
            assert(tx.payload.int32s[0] == 1 && tx.payload.int32s[2] == 14);
        }
        if (tx.service == kMiStcServiceName && tx.code == kMiStcTxCustomLut &&
            tx.payload.int32_vec.size() == DF_KELIR_LUT_ENTRIES * 3u) {
            saw_lut = true;
        }
        if (tx.service == kQServiceName && tx.code == kQServiceTxRefresh) saw_refresh = true;
    }
    assert(saw_dm && saw_pcc && saw_pa && saw_lut && saw_refresh);
    assert(disp_mock.ioctls.size() == 1);
    assert(disp_mock.ioctls[0].feature_req.feature_id == kDispFeatureColorModeNotify);

    // Kelir LUT disable (mode_id == 0) early-returns disable3dLut without baking custom LUT.
    stc_mock.txs.clear();
    assert(yasvara_df_set_feature(&engine, 0, YAS_DF_CASE_KELIR_LUT, 0, 0) == 0);
    assert(stc_mock.txs.size() == 1);
    assert(stc_mock.txs[0].code == kMiStcTx3dLut && stc_mock.txs[0].payload.int32s[1] == 0);

    // Sysfs-detected live_lhbm transition in setFeature() clamps on entry and restores on exit.
    stc_mock.txs.clear();
    disp_mock.setSysfs(kFodUiReadySysfsPath, "8");  // BIT(3) = LOCAL_HBM_UI_READY
    assert(yasvara_df_set_feature(&engine, 0, YAS_DF_CASE_EYECARE, 1, 180) == 0);
    assert(yasvara_df_is_lhbm_active(&engine));
    assert(engine.impl.lastAppliedPcc().is_identity == 1u);
    assert(!stc_mock.txs.empty() && stc_mock.txs[0].code == kMiStcTxPcc);

    stc_mock.txs.clear();
    disp_mock.setSysfs(kFodUiReadySysfsPath, "0");
    assert(yasvara_df_set_feature(&engine, 0, YAS_DF_CASE_DC_BACKLIGHT, 1, 0) == 0);
    assert(!yasvara_df_is_lhbm_active(&engine));
    assert(engine.impl.lastAppliedPcc().is_identity == 0u);
    assert(!stc_mock.txs.empty() && stc_mock.txs[0].code == kMiStcTxPcc);

    std::printf("[PASS] testFodLhbmIdentityClampingAndFreeze\n");
}

void testYasStcLutGuard() {
    YasStcLutGuard g{};
    yasStcGuardInit(&g);

    const uint8_t sample_lut[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    const uint64_t hash = yasStcHashLut(sample_lut, sizeof(sample_lut));
    assert(hash != 0);

    // Frame 1: valid LUT -> commit and remember.
    YasStcFrameObs obs{};
    obs.mode_key = 0x100;
    obs.lut_hash = hash;
    obs.gamut_present = 1;
    obs.gamut_enabled = 1;
    obs.pcc_present = 1;
    obs.pcc_r = 0.9f;
    obs.pcc_g = 0.95f;
    obs.pcc_b = 0.85f;
    assert(yasStcGuardEval(&g, obs, false) == kStcActionCommit);
    assert(g.has_valid_lut == 1u);

    // Frame 2..5: transient missing LUT -> held for up to 4 frames.
    obs.gamut_present = 0;
    obs.gamut_enabled = 0;
    obs.lut_hash = 0;
    for (int i = 0; i < 4; ++i) {
        assert(yasStcGuardEval(&g, obs, false) == kStcActionHoldLastGoodLut);
    }
    assert(g.held_lut_count == 4u);

    // Frame 6: 5th missing frame -> genuine disable, commit.
    assert(yasStcGuardEval(&g, obs, false) == kStcActionCommit);
    assert(g.has_valid_lut == 0u);

    // Non-identity PCC while LHBM active -> rejected.
    obs.pcc_present = 1;
    obs.pcc_r = 0.8f;
    assert((yasStcGuardEval(&g, obs, true) & kStcActionRejectPcc) != 0u);
    assert(g.rejected_pcc_count == 1u);

    // Identity PCC while LHBM active -> accepted.
    obs.pcc_r = 1.0f;
    obs.pcc_g = 1.0f;
    obs.pcc_b = 1.0f;
    assert((yasStcGuardEval(&g, obs, true) & kStcActionRejectPcc) == 0u);

    std::printf("[PASS] testYasStcLutGuard\n");
}

void testMistcBinderFraming() {
    MockMiStcTransport stc_mock;
    MiStcClient client(&stc_mock);

    double id4[16] = {};
    fillIdentityPcc4x4(id4);
    assert(client.setPcc(0, id4) == 0);
    assert(client.setPaHsic(0, 12, 15, 0.25f, 0.0f, 0.1f, 0.0f) == 0);
    assert(client.setIgc(0, 2, 1) == 0);
    assert(client.setGc(0, 3, 1) == 0);
    assert(client.set3dLut(0, 5, 1, 0) == 0);
    assert(client.setCustomLut(0, 0, 1, {10, 20, 30}) == 0);
    assert(client.setIgcDither(0, 1, 2) == 0);
    assert(client.setDisplayMode(0, 0x101) == 0);
    assert(client.forceScreenRefresh() == 0);

    assert(stc_mock.txs.size() == 9);
    assert(stc_mock.txs[0].code == 3 && stc_mock.txs[0].payload.doubles.size() == 16);
    assert(stc_mock.txs[1].code == 4 && stc_mock.txs[1].payload.floats.size() == 4);
    assert(stc_mock.txs[2].code == 5);
    assert(stc_mock.txs[3].code == 6);
    assert(stc_mock.txs[4].code == 7);
    assert(stc_mock.txs[5].code == 8 && stc_mock.txs[5].payload.has_int32_vec &&
           stc_mock.txs[5].payload.int32_vec.size() == 3);
    assert(stc_mock.txs[6].code == 14);
    assert(stc_mock.txs[7].service == kQServiceName && stc_mock.txs[7].code == 36);
    assert(stc_mock.txs[8].service == kQServiceName && stc_mock.txs[8].code == 5 &&
           stc_mock.txs[8].payload.int32s.size() == 1 && stc_mock.txs[8].payload.int32s[0] == 0);

    std::printf("[PASS] testMistcBinderFraming\n");
}

void testBackendModeRoutingAndShadowDiffs() {
    assert(yasvara_df_parse_backend_mode(nullptr) == YAS_DF_BACKEND_STOCK);
    assert(yasvara_df_parse_backend_mode("") == YAS_DF_BACKEND_STOCK);
    assert(yasvara_df_parse_backend_mode("oss") == YAS_DF_BACKEND_OSS);
    assert(yasvara_df_parse_backend_mode("shadow") == YAS_DF_BACKEND_SHADOW);
    assert(yasvara_df_parse_backend_mode("stock") == YAS_DF_BACKEND_STOCK);

    // Color mode -> PP mode mapping checks (from Ghidra libmi_dspp.so).
    assert(yasvara_df_map_color_mode_to_pp(2) == 0x100u);
    assert(yasvara_df_map_color_mode_to_pp(4) == 0x101u);
    assert(yasvara_df_map_color_mode_to_pp(0x26) == 0x101u);
    assert(yasvara_df_map_color_mode_to_pp(0x29) == 0x0u);
    assert(yasvara_df_map_color_mode_to_pp(0x46) == 0x11du);
    assert(yasvara_df_map_color_mode_to_pp(0x53) == 0x125u);

    MockMiDispTransport disp_mock;
    MockMiStcTransport stc_mock;
    YasvaraDfEngine engine(&disp_mock, &stc_mock, PanelVendor::kTianmaO10u);
    disp_mock.ioctls.clear();

    // Shadow mode: compute & log diffs, ZERO hardware writes!
    yasvara_df_set_backend_mode(&engine, YAS_DF_BACKEND_SHADOW);
    assert(yasvara_df_get_backend_mode(&engine) == YAS_DF_BACKEND_SHADOW);
    assert(yasvara_df_set_feature(&engine, 0, YAS_DF_CASE_AUTO_COLOR, 1, 0) == 0);
    assert(yasvara_df_set_feature(&engine, 0, YAS_DF_CASE_SUNLIGHT, 1, 3500) == 0);
    assert(yasvara_df_set_feature(&engine, 0, YAS_DF_CASE_KELIR_LUT, 1, 2) == 0);

    assert(disp_mock.ioctls.empty());
    assert(stc_mock.txs.empty());
    assert(engine.impl.shadowDiffs().size() == 3);
    assert(engine.impl.shadowDiffs()[0].operation == "setPcc");
    assert(engine.impl.shadowDiffs()[1].operation == "sunlightHbm");
    assert(engine.impl.shadowDiffs()[2].operation == "setKelirLut17");

    // Dump formatting sanity check.
    char dump_buf[1024] = {};
    const size_t n = yasvara_df_dump(&engine, true, dump_buf, sizeof(dump_buf));
    assert(n > 0);
    assert(std::strstr(dump_buf, "backend=shadow") != nullptr);

    // Singleton entry point check.
    YasvaraDfEngine* singleton = getDisplayFeatureInstance();
    assert(singleton != nullptr);
    assert(singleton == getDisplayFeatureInstance());

    std::printf("[PASS] testBackendModeRoutingAndShadowDiffs\n");
}

}  // namespace

int main() {
    testIoctlFramingAndTianmaRules();
    testFodLhbmIdentityClampingAndFreeze();
    testYasStcLutGuard();
    testMistcBinderFraming();
    testBackendModeRoutingAndShadowDiffs();
    std::printf("All DisplayFeature Tahap 2 host tests passed!\n");
    return 0;
}
