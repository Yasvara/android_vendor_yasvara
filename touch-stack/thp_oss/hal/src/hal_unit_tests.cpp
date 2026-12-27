// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Host unit tests for libtouchreport_hal_oss (Novatek NT38771 decoder,
// indentation-tree INI parser on real onyx TM/CSOT configs, ioctl/mmap
// report buffer with stylus release fix & FOD AOD Slot 9 isolation,
// report rate controller, hot_area_strategy, and C ABI vtable).

#include "thp_hal_novatek.h"

#include <fcntl.h>
#include <linux/input.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_tests_run = 0;
int g_tests_failed = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__,   \
                         #cond);                                               \
            ++g_tests_failed;                                                  \
            return;                                                            \
        }                                                                      \
    } while (0)

template <typename T>
void WriteLe(uint8_t* dst, T v) {
    std::memcpy(dst, &v, sizeof(v));
}

// Builds a synthetic, bit-exact 5216-byte Novatek NT38771 tp_frame.
std::vector<uint8_t> BuildSyntheticNovatekFrame(bool include_ext,
                                                uint8_t hdr0_magic = 0xAA) {
    std::vector<uint8_t> tp(kTpFrameSize, 0);

    // 24-byte kernel wrapper header (tp_frame[0x00..0x17])
    WriteLe<uint64_t>(tp.data() + 0x00, 1700000123ULL);
    WriteLe<uint64_t>(tp.data() + 0x08, 987654321ULL);
    WriteLe<uint64_t>(tp.data() + 0x10, 0xCAFEBABE00000042ULL);

    uint8_t* spi = tp.data() + kKernelWrapperSize;
    spi[0x00] = hdr0_magic;
    spi[0x18] = 0x04;              // sets is_mode_4 = true
    spi[0x38] = kFrameTypeNormal;  // 0x01
    const uint8_t status_len = 16;
    spi[0x3B] = status_len;
    WriteLe<uint16_t>(spi + 0x3C, include_ext ? 1 : 0);

    // 1. Mutual-cap: 18 x 39 = 702 int16 LE at spi + 0x40 (tp + 0x58)
    size_t pos = kSpiHeaderSize;
    for (size_t r = 0; r < kNovaRows; ++r) {
        for (size_t c = 0; c < kNovaCols; ++c) {
            const size_t idx = r * kNovaCols + c;
            const int16_t val = static_cast<int16_t>(
                (idx % 2 == 0) ? static_cast<int32_t>(idx + 100)
                               : -static_cast<int32_t>(idx + 1));
            WriteLe<int16_t>(spi + pos + idx * 2U, val);
        }
    }
    pos += kNovaMutualNodes * sizeof(int16_t);  // 0x5BC

    // 2. Self-cap: 57 int16 LE at spi + 0x5BC (tp + 0x5D4)
    for (size_t i = 0; i < kNovaSelfNodes; ++i) {
        const int16_t val = static_cast<int16_t>(1000 - static_cast<int32_t>(i) * 30);
        WriteLe<int16_t>(spi + pos + i * 2U, val);
    }
    pos += kNovaSelfNodes * sizeof(int16_t);  // 0x62E

    // 3. Status bytes at spi + 0x62E (tp + 0x646)
    for (size_t i = 0; i < status_len; ++i) {
        spi[pos + i] = static_cast<uint8_t>(0xA0U + i);
    }
    pos += status_len;

    // 4. Extended block
    if (include_ext) {
        WriteLe<uint16_t>(spi + pos, 0x1234U);
        WriteLe<int16_t>(spi + pos + 2U, 12);
        pos += 4U;
        for (size_t i = 0; i < 12; ++i) {
            spi[pos + i] = static_cast<uint8_t>(0x30U + i);
        }
        pos += 12U;

        // 43-byte telemetry block
        spi[pos + 0x00] = 0x55;
        spi[pos + 0x01] = 0x66;
        spi[pos + 0x02] = 0x77;  // skipped in out_frame
        WriteLe<uint16_t>(spi + pos + 0x03, 0xBEEFU);
        WriteLe<int16_t>(spi + pos + 0x29, static_cast<int16_t>(kNovaNoiseNodes));
        pos += kExtTelemetryWireBytes;

        // 156 x int16 noise nodes
        for (size_t i = 0; i < kNovaNoiseNodes; ++i) {
            WriteLe<int16_t>(spi + pos + i * 2U,
                             static_cast<int16_t>(-500 + static_cast<int32_t>(i) * 7));
        }
        pos += kNovaNoiseNodes * sizeof(int16_t);

        // Secondary self-cap (10 nodes)
        WriteLe<int16_t>(spi + pos, 10);
        pos += 2U;
        for (size_t i = 0; i < 10; ++i) {
            WriteLe<int16_t>(spi + pos + i * 2U,
                             static_cast<int16_t>(200 + static_cast<int32_t>(i)));
        }
        pos += 10U * sizeof(int16_t);

        // 2-byte gap + 16-byte footer + tail_len + tail bytes
        pos += kExtFooterGapBytes;
        WriteLe<uint64_t>(spi + pos, 0x1122334455667788ULL);
        WriteLe<uint64_t>(spi + pos + 8U, 0x99AABBCCDDEEFF00ULL);
        pos += kExtFooterBytes;

        const int16_t tail_len = 8;
        WriteLe<int16_t>(spi + pos, tail_len);
        pos += 2U;
        for (int i = 0; i < tail_len; ++i) {
            spi[pos + static_cast<size_t>(i)] = static_cast<uint8_t>(0xE0 + i);
        }
        pos += static_cast<size_t>(tail_len);
    }

    // Align checksummed payload length to 4-byte boundary.
    const size_t payload_bytes = ((pos - kChecksumStartOffset) + 3U) & ~size_t{3U};
    const int32_t len_u32 = static_cast<int32_t>(payload_bytes / 4U);
    WriteLe<int32_t>(spi + 0x08, len_u32);

    uint32_t sum = 0;
    const size_t word_count = static_cast<size_t>(len_u32) * 2U;
    for (size_t i = 0; i < word_count; ++i) {
        uint16_t w = 0;
        std::memcpy(&w, spi + kChecksumStartOffset + i * 2U, sizeof(w));
        sum += w;
    }
    const uint16_t checksum = static_cast<uint16_t>((0U - sum) & 0xFFFFU);
    WriteLe<uint16_t>(spi + 0x04, checksum);

    return tp;
}

void TestNovatekValidFrameAndNeonPadding() {
    ++g_tests_run;
    auto tp = BuildSyntheticNovatekFrame(true);
    thp::hal::NovatekDecodedFrame out{};
    // Pre-poison mutual_padded with non-zero values to verify col 39 is zeroed!
    std::memset(out.mutual_padded, 0x5A, sizeof(out.mutual_padded));

    auto status = thp::hal::DecodeNovatekTpFrame(
        tp.data(), tp.size(), thp::hal::kO10uNovaDims, out);
    CHECK(status == thp::hal::DecodeStatus::kOk);
    CHECK(out.ts_sec == 1700000123ULL);
    CHECK(out.ts_nsec == 987654321ULL);
    CHECK(out.frame_meta == 0xCAFEBABE00000042ULL);
    CHECK(out.frame_type == kFrameTypeNormal);
    CHECK(out.is_valid_type);
    CHECK(out.is_mode_4);
    CHECK(!out.checksum_bypassed);
    CHECK(out.mutual_count == kNovaMutualNodes);
    CHECK(out.self_count == kNovaSelfNodes);
    CHECK(out.status_len == 16);

    // Verify every mutual-cap element and NEON col 39 zero-padding.
    for (size_t r = 0; r < kNovaRows; ++r) {
        for (size_t c = 0; c < kNovaCols; ++c) {
            const size_t idx = r * kNovaCols + c;
            const int16_t expected = static_cast<int16_t>(
                (idx % 2 == 0) ? static_cast<int32_t>(idx + 100)
                               : -static_cast<int32_t>(idx + 1));
            CHECK(out.mutual_raw[idx] == expected);
            CHECK(out.mutual_padded[r * kNovaColsPadded + c] == expected);
        }
        CHECK(out.mutual_padded[r * kNovaColsPadded + 39] == 0);
    }

    // Verify self-cap, status, and extended nnode/snode2/footer/tail.
    CHECK(out.self_cap[0] == 1000);
    CHECK(out.self_cap[56] == 1000 - 56 * 30);
    CHECK(out.status_buf[0] == 0xA0);
    CHECK(out.status_buf[15] == 0xAF);
    CHECK(out.has_extended);
    CHECK(out.ext_sub_hdr == 0x1234U);
    CHECK(out.ext_sub_len == 12);
    CHECK(out.ext_sub_buf[0] == 0x30);
    CHECK(out.ext_telemetry[0] == 0x55);
    CHECK(out.ext_telemetry[1] == 0x66);
    CHECK(out.ext_telemetry[2] == 0x00);
    CHECK(out.nnode_cnt == static_cast<int16_t>(kNovaNoiseNodes));
    CHECK(out.nnode_buf[0] == -500);
    CHECK(out.nnode_buf[155] == -500 + 155 * 7);
    CHECK(out.snode2_cnt == 10);
    CHECK(out.snode2_buf[9] == 209);
    CHECK(out.ext_footer[0] == 0x1122334455667788ULL);
    CHECK(out.ext_footer[1] == 0x99AABBCCDDEEFF00ULL);
    CHECK(out.tail_len == 8);
    CHECK(out.tail_buf[7] == 0xE7);

    // Also verify stock C ABI bridge novatek_decode_frame_data_core.
    thp_decoded_frame_t stock{};
    std::vector<int16_t> mc(kNovaMutualNodes, 0);
    std::vector<int16_t> sc(kNovaSelfNodes, 0);
    std::vector<uint8_t> st(kMaxStatusBytes, 0);
    std::vector<int16_t> nn(kNovaNoiseNodes, 0);
    std::vector<int16_t> sc2(kNovaSelfNodes, 0);
    std::vector<uint8_t> tail(kMaxTailBytes, 0);
    int16_t* p_mc = mc.data();
    int16_t* p_sc = sc.data();
    uint8_t* p_st = st.data();
    int16_t* p_nn = nn.data();
    int16_t* p_sc2 = sc2.data();
    uint8_t* p_tail = tail.data();
    std::memcpy(&stock.mutual_buf, &p_mc, sizeof(p_mc));
    std::memcpy(&stock.self_buf, &p_sc, sizeof(p_sc));
    std::memcpy(&stock.status_buf, &p_st, sizeof(p_st));
    std::memcpy(&stock.nnode_buf, &p_nn, sizeof(p_nn));
    std::memcpy(&stock.snode2_buf, &p_sc2, sizeof(p_sc2));
    std::memcpy(&stock.tail_buf, &p_tail, sizeof(p_tail));

    CHECK(novatek_decode_frame_data_core(&stock, tp.data() + kKernelWrapperSize,
                                         &thp::hal::kO10uNovaDims) == 1);
    CHECK(mc[0] == 100);
    CHECK(sc[0] == 1000);
    CHECK(nn[155] == -500 + 155 * 7);
    CHECK(tail[7] == 0xE7);

    // Non-extended frame decoded into the same slot must reset all ext_* lengths.
    auto tp_no_ext = BuildSyntheticNovatekFrame(false);
    CHECK(novatek_decode_frame_data_core(&stock,
                                         tp_no_ext.data() + kKernelWrapperSize,
                                         &thp::hal::kO10uNovaDims) == 1);
    uint16_t ext_sub_hdr = 0xFFFF;
    int16_t ext_sub_len = -1, nnode_cnt = -1, snode2_cnt = -1, tail_len = -1;
    std::memcpy(&ext_sub_hdr, &stock.ext_sub_hdr, sizeof(ext_sub_hdr));
    std::memcpy(&ext_sub_len, &stock.ext_sub_len, sizeof(ext_sub_len));
    std::memcpy(&nnode_cnt, &stock.nnode_cnt, sizeof(nnode_cnt));
    std::memcpy(&snode2_cnt, &stock.snode2_cnt, sizeof(snode2_cnt));
    std::memcpy(&tail_len, &stock.tail_len, sizeof(tail_len));
    CHECK(ext_sub_hdr == 0 && ext_sub_len == 0 && nnode_cnt == 0 &&
          snode2_cnt == 0 && tail_len == 0);
}

void TestNovatekCorruptionAndBoundsGuards() {
    ++g_tests_run;
    auto tp = BuildSyntheticNovatekFrame(true);
    thp::hal::NovatekDecodedFrame out{};

    // 1. Single-bit flip in mutual-cap must fail checksum.
    auto bad_crc = tp;
    bad_crc[0x58 + 10] ^= 0x01;
    CHECK(thp::hal::DecodeNovatekTpFrame(bad_crc.data(), bad_crc.size(),
                                         thp::hal::kO10uNovaDims, out) ==
          thp::hal::DecodeStatus::kChecksumMismatch);

    // 2. hdr0 == 0xFF bypasses checksum mismatch.
    bad_crc[kKernelWrapperSize] = kChecksumBypassMagic;
    CHECK(thp::hal::DecodeNovatekTpFrame(bad_crc.data(), bad_crc.size(),
                                         thp::hal::kO10uNovaDims, out) ==
          thp::hal::DecodeStatus::kOk);
    CHECK(out.checksum_bypassed);

    // 3. Truncated buffer must fail safely.
    CHECK(thp::hal::DecodeNovatekTpFrame(tp.data(), 500,
                                         thp::hal::kO10uNovaDims, out) !=
          thp::hal::DecodeStatus::kOk);

    // 4. Malicious len_u32 overflow must fail checksum bounds check.
    auto bad_len = tp;
    WriteLe<int32_t>(bad_len.data() + kKernelWrapperSize + 0x08, 100000);
    CHECK(thp::hal::DecodeNovatekTpFrame(bad_len.data(), bad_len.size(),
                                         thp::hal::kO10uNovaDims, out) ==
          thp::hal::DecodeStatus::kChecksumMismatch);

    // 5. Malicious nnode_cnt = 9999 with 0xFF bypass must fail kBoundsOverflow.
    auto bad_nnode = BuildSyntheticNovatekFrame(true, kChecksumBypassMagic);
    const size_t nnode_cnt_off =
        kKernelWrapperSize + kSpiHeaderSize + kNovaMutualNodes * 2 +
        kNovaSelfNodes * 2 + 16 + 4 + 12 + 0x29;
    WriteLe<int16_t>(bad_nnode.data() + nnode_cnt_off, 9999);
    CHECK(thp::hal::DecodeNovatekTpFrame(bad_nnode.data(), bad_nnode.size(),
                                         thp::hal::kO10uNovaDims, out) ==
          thp::hal::DecodeStatus::kBoundsOverflow);
}

void TestRealOnyxIniConfigs() {
    ++g_tests_run;
    const std::string fw_dir =
        "src/vendor/xiaomi/onyx/proprietary/odm/firmware";

    // Tianma panel config (project_vendor_id = 25, point_filter_small_thd = 450)
    thp::hal::ThpConfigTree tm_tree;
    std::string tm_resolved;
    CHECK(tm_tree.LoadByPanelConfigName("o10u_nova_tm_thp_config.ini",
                                        &tm_resolved, nullptr, {fw_dir}));
    auto tm = tm_tree.ExtractHalParams();
    CHECK(tm.project_vendor_id == kPanelVendorTianma);
    CHECK(tm.ic_vendor_id == kIcVendorNovatek);
    CHECK(tm.frame_data_type == kFrameDataTypeNovatekV2);
    CHECK(tm.ini_file_version[0] == 2025 && tm.ini_file_version[1] == 4 &&
          tm.ini_file_version[2] == 25 && tm.ini_file_version[3] == 1);
    CHECK(tm.dims.hal_row_num == 18);
    CHECK(tm.dims.hal_col_num == 39);
    CHECK(tm.dims.hal_node_num == 702);
    CHECK(tm.dims.hal_snode_num == 57);
    CHECK(tm.dims.hal_nnode_num == 156);
    CHECK(tm.point_filter_small_thd == 450);
    CHECK(tm.ic_rate_normal == 240 && tm.rate_normal == 240 &&
          tm.ic_rate_game == 240 && tm.rate_game == 240 &&
          tm.rate_game_super == 480 && tm.ic_rate_vsync == 240);

    // CSOT panel config (project_vendor_id = 5, point_filter_small_thd = 400)
    thp::hal::ThpConfigTree csot_tree;
    std::string csot_resolved;
    CHECK(csot_tree.LoadByPanelConfigName("o10u_nova_csot_thp_config.ini",
                                          &csot_resolved, nullptr, {fw_dir}));
    auto csot = csot_tree.ExtractHalParams();
    CHECK(csot.project_vendor_id == kPanelVendorCsot);
    CHECK(csot.ic_vendor_id == kIcVendorNovatek);
    CHECK(csot.frame_data_type == kFrameDataTypeNovatekV2);
    CHECK(csot.ini_file_version[0] == 2025 && csot.ini_file_version[1] == 3 &&
          csot.ini_file_version[2] == 12 && csot.ini_file_version[3] == 1);
    CHECK(csot.point_filter_small_thd == 400);

    // Verify vendor overlay filename derivation.
    CHECK(thp::hal::MakeVendorOverlayFilename("o10u_nova_tm_thp_config.ini") ==
          "o10u_nova_tm_thp_config_vendor.ini");

    // Verify C ABI config_file_interface_t lookups.
    const auto* ops = get_config_file_interface();
    CHECK(ops != nullptr);
    CHECK(ops->get_int_config(tm_tree.raw_root(),
                              "project_infor.project_vendor_id", -1) == 25);
    int32_t ver_len = 4;
    int32_t ver_buf[4]{};
    CHECK(ops->get_int_array_config(csot_tree.raw_root(),
                                    "project_infor.ini_file_version",
                                    &ver_len, ver_buf) == 0);
    CHECK(ver_buf[0] == 2025 && ver_buf[1] == 3 && ver_buf[2] == 12);
}

void TestIniParserEdgeCases() {
    ++g_tests_run;
    thp::hal::ThpConfigTree tree;

    // Valid comments, tab indent, and '\' continuation.
    const char* valid_cfg =
        "# top comment\n"
        "root_sec\n"
        "    arr = {10, 20, \\\n"
        "        30, 40}\n"
        "\tsub_sec\n"
        "\t\tval = -42 # trailing comment\n";
    CHECK(tree.LoadFromString(valid_cfg));
    CHECK(tree.GetInt("root_sec.sub_sec.val", 0) == -42);
    std::vector<int32_t> arr;
    CHECK(tree.GetIntArray("root_sec.arr", arr));
    CHECK(arr.size() == 4 && arr[0] == 10 && arr[3] == 40);

    // Invalid indent (2 spaces, not multiple of 4) must be rejected.
    CHECK(!tree.LoadFromString("sec\n  bad_indent=1\n"));
    // Duplicate sibling key must be rejected.
    CHECK(!tree.LoadFromString("sec\n    k=1\n    k=2\n"));
}

void TestReportBufferStylusBugFixAndFodSlot9() {
    ++g_tests_run;
    hal_report_piont_t backing[kMaxReportPointCount]{};
    uint8_t last_commit_count = 0;
    int commit_calls = 0;
    int fod_events = 0;
    bool last_fod_pressed = false;

    thp::hal::ReportPointBuffer buf;
    buf.AttachBuffer(
        backing, kMaxReportPointCount,
        [&](uint8_t count) -> int {
            last_commit_count = count;
            ++commit_calls;
            return 0;
        },
        [&](bool pressed) {
            ++fod_events;
            last_fod_pressed = pressed;
        });

    // 1. FOD AOD Slot 9 isolation: no active UI slots => suppress tracking ID!
    CHECK(FINGER_FOD_FLAG == 6);
    CHECK(FINGER_AOD_SLOT9 == 8);
    CHECK(buf.PushFinger(9, 640, 2518, 20, 20, ACTION_DOWN, true, true));
    CHECK(buf.last_fod_suppressed_tracking_id());
    CHECK(buf.queued_count() == 0);
    CHECK(fod_events == 1 && last_fod_pressed);

    // 1b. Normal finger with FOD flag sets prop[6] (not prop[3])
    CHECK(buf.PushFinger(0, 64000, 251800, 20, 20, ACTION_DOWN, true, false));
    CHECK(backing[0].finger.prop[FINGER_FOD_FLAG] == 1);
    CHECK(backing[0].finger.prop[FINGER_ORIENTATION] == 0);
    CHECK(backing[0].finger.prop[FINGER_AOD_SLOT9] == 0);
    CHECK(buf.ReleaseAll(true) == 0);
    commit_calls = 0;
    last_commit_count = 0;

    // 2. Stylus release bug fix: stylus-only active, ReleaseAll() must commit count == 1!
    CHECK(buf.PushStylus(0, 500, 600, 1024, 0, 10, -5, ACTION_DOWN));
    CHECK(buf.Commit() == 0);
    CHECK(commit_calls == 1 && last_commit_count == 1);
    CHECK(buf.stylus_active());
    CHECK(buf.active_finger_mask() == 0);

    CHECK(buf.ReleaseAll(true) == 0);
    CHECK(commit_calls == 2);
    CHECK(last_commit_count == 1);  // Stock bug passed 0 here!
    CHECK(!buf.stylus_active());
}

void TestReportRateAndHotAreaAndAbi() {
    ++g_tests_run;
    thp::hal::HalConfigParams cfg{};
    int32_t sent_ic = 0;
    int32_t sent_thp = 0;
    thp::hal::ReportRateController ctrl(
        cfg, [&](int32_t ic, int32_t thp) {
            sent_ic = ic;
            sent_thp = thp;
            return 0;
        });

    ctrl.SetVsyncState(true, 5);
    ctrl.SetDisplayFps(60);
    CHECK(sent_ic == 240 && sent_thp == 240);

    ctrl.SetGameMode(true);
    CHECK(sent_ic == 240 && sent_thp == 240);

    // Explicit opt-in super report lifts THP rate to 480 Hz while keeping IC locked at 240 Hz.
    ctrl.SetSuperReport(true);
    CHECK(sent_ic == 240 && sent_thp == 480);

    // Exiting game mode resets super report back to pure 240 Hz (1x).
    ctrl.SetGameMode(false);
    CHECK(sent_ic == 240 && sent_thp == 240);

    ctrl.SetPowerSave(true);
    ctrl.SetCameraRateMode(0x101);
    CHECK(sent_ic == 240 && sent_thp == 240);

    ctrl.Reset();
    CHECK(sent_ic == 240 && sent_thp == 240);

    // HotAreaStrategy Mode 1 JSON + glove pause/recover
    thp::hal::HotAreaStrategy hot;
    const char* json =
        R"([{"AS":1,"AT":"JY","SZ":[0.0,0.5,0.4,1.0]},{"AS":2,"AT":"SF","SZ":[0.6,0.5,1.0,1.0]}])";
    CHECK(hot.ParseAppJsonAreas(json, 1280, 2772));
    CHECK(hot.area_count() == 2);
    CHECK(hot.ProcessTouch(0, ACTION_DOWN, 200, 2000, 1000) == 3);  // JY
    CHECK(hot.ProcessTouch(1, ACTION_DOWN, 1000, 2000, 1000) == 5); // SF

    hot.UpdateAlgInfo(1, 0, 0, 0);  // glove ON -> pauses
    CHECK(hot.is_paused());
    CHECK(hot.ProcessTouch(0, ACTION_DOWN, 200, 2000, 2000) == 0);

    hot.UpdateAlgInfo(0, 0, 0, 0);  // recover
    CHECK(!hot.is_paused());
    CHECK(hot.ProcessTouch(0, ACTION_DOWN, 200, 2000, 3000) == 3);

    // Ioctl encoding verification
    CHECK(thp::hal::EncodeXiaomiIoctl(IOCTL_SELECT_TOUCH_ID, 0, 1) == 0x40005403U);
    CHECK(thp::hal::EncodeXiaomiIoctl(IOCTL_HARDWARE_PARAM_CMD, 0xD6, 2) ==
          0x80D65401U);
    CHECK(thp::hal::EncodeXiaomiIoctl(IOCTL_UPDATE_REPORT_POINT, 0, 1) ==
          0x40005406U);

    // C ABI register_hal_module vtable check
    hal_module_t* mod = register_hal_module(nullptr);
    CHECK(mod != nullptr);
    CHECK(std::strcmp(mod->name, "hal") == 0);
    CHECK(mod->get_version != nullptr);
    CHECK(std::strstr(mod->get_version(), "hal-26.01.28.001") != nullptr);
    CHECK(mod->init != nullptr && mod->exit != nullptr &&
          mod->set_power_state != nullptr &&
          mod->suspend_resume != nullptr &&
          mod->receive_common_data != nullptr &&
          mod->parse_config != nullptr &&
          mod->report_point != nullptr &&
          mod->send_to_driver != nullptr &&
          mod->get_dump_data != nullptr &&
          mod->get_frame_data != nullptr &&
          mod->register_timer != nullptr &&
          mod->save_log_0 != nullptr);

    // Verify get_dump_data & get_frame_data ABI signatures (out_frame first, out_diff second)
    uint32_t dump_len = 42;
    CHECK(mod->get_dump_data(nullptr, nullptr, &dump_len, 0) == 0);
    CHECK(dump_len == 0);
    void* out_frame = nullptr;
    void* out_diff = nullptr;
    CHECK(mod->get_frame_data(&out_frame, &out_diff) == -1);
    CHECK(mod->get_frame_data(nullptr, &out_diff) == -1);

    // Verify RESET_MODE only resets rate controller for game/report-rate modes
    common_data_t pkt{};
    pkt.cmd = SET_CUR_VALUE;
    pkt.mode = MODE_GAME_MODE;
    pkt.data_len = 1;
    pkt.data_buf[0] = 1;
    int fwd = 0;
    CHECK(mod->receive_common_data(&pkt, &fwd) == 0);
    pkt.cmd = RESET_MODE;
    pkt.mode = MODE_PALM_SENSOR;  // unrelated mode must NOT reset game rate
    CHECK(mod->receive_common_data(&pkt, &fwd) == 0);
    pkt.mode = MODE_GAME_MODE;    // game mode reset is allowed
    CHECK(mod->receive_common_data(&pkt, &fwd) == 0);
}

void TestV1EvdevReportingAndReleaseAll() {
    ++g_tests_run;
    int fds[2]{-1, -1};
    CHECK(::pipe(fds) == 0);

    thp::hal::XiaomiTouchDriver drv;
    drv.AttachV1FdForTest(fds[1]);
    CHECK(drv.is_report_v1());

    auto make_finger = [](int32_t slot, int32_t x, int32_t y,
                          point_action_t action) {
        hal_report_piont_t pt{};
        pt.input_style = INPUT_STYLE_FINGER;
        pt.finger.x = x;
        pt.finger.y = y;
        pt.finger.prop[FINGER_SLOT] = slot;
        pt.finger.prop[FINGER_MAJOR] = 42;
        pt.finger.prop[FINGER_MINOR] = 24;
        pt.finger.point_action = action;
        return pt;
    };

    auto read_events = [&](size_t expected_count) {
        std::vector<struct input_event> out(expected_count);
        uint8_t* dst = reinterpret_cast<uint8_t*>(out.data());
        size_t rem = expected_count * sizeof(struct input_event);
        while (rem > 0) {
            ssize_t r = ::read(fds[0], dst, rem);
            if (r <= 0) {
                out.clear();
                break;
            }
            dst += r;
            rem -= static_cast<size_t>(r);
        }
        return out;
    };

    // 1. First finger DOWN on slot 0 -> 9 events (no TOUCH_MAJOR / TOUCH_MINOR)
    hal_report_piont_t down0 = make_finger(0, 1234, 5678, ACTION_DOWN);
    CHECK(drv.CommitV1EvdevPoints(&down0, 1) == 0);
    auto evs1 = read_events(9);
    CHECK(evs1.size() == 9);
    for (const auto& e : evs1) {
        CHECK(e.input_event_sec == 0 && e.input_event_usec == 0);
        CHECK(!(e.type == EV_ABS &&
                (e.code == ABS_MT_TOUCH_MAJOR || e.code == ABS_MT_TOUCH_MINOR)));
    }
    CHECK(evs1[0].type == EV_ABS && evs1[0].code == ABS_MT_SLOT && evs1[0].value == 0);
    CHECK(evs1[1].type == EV_ABS && evs1[1].code == ABS_MT_TOOL_TYPE && evs1[1].value == MT_TOOL_FINGER);
    CHECK(evs1[2].type == EV_KEY && evs1[2].code == BTN_TOUCH && evs1[2].value == 1);
    CHECK(evs1[3].type == EV_KEY && evs1[3].code == BTN_TOOL_FINGER && evs1[3].value == 1);
    CHECK(evs1[4].type == EV_ABS && evs1[4].code == ABS_MT_TRACKING_ID && evs1[4].value == 100);
    CHECK(evs1[5].type == EV_ABS && evs1[5].code == ABS_MT_PRESSURE && evs1[5].value == 1);
    CHECK(evs1[6].type == EV_ABS && evs1[6].code == ABS_MT_POSITION_X && evs1[6].value == 1234);
    CHECK(evs1[7].type == EV_ABS && evs1[7].code == ABS_MT_POSITION_Y && evs1[7].value == 5678);
    CHECK(evs1[8].type == EV_SYN && evs1[8].code == SYN_REPORT && evs1[8].value == 0);

    // 2. Slot 0 MOVE (same slot & pressure -> delta compressed to X, Y) + Slot 1 DOWN -> 2 + 5 + 1 = 8 events
    hal_report_piont_t batch2[2] = {
        make_finger(0, 1300, 5700, ACTION_MOVE),
        make_finger(1, 2400, 6800, ACTION_DOWN),
    };
    CHECK(drv.CommitV1EvdevPoints(batch2, 2) == 0);
    auto evs2 = read_events(8);
    CHECK(evs2.size() == 8);
    CHECK(evs2[0].code == ABS_MT_POSITION_X && evs2[0].value == 1300);
    CHECK(evs2[1].code == ABS_MT_POSITION_Y && evs2[1].value == 5700);
    CHECK(evs2[2].code == ABS_MT_SLOT && evs2[2].value == 1);
    CHECK(evs2[3].code == ABS_MT_TRACKING_ID && evs2[3].value == 101);
    CHECK(evs2[4].code == ABS_MT_PRESSURE && evs2[4].value == 1);
    CHECK(evs2[5].code == ABS_MT_POSITION_X && evs2[5].value == 2400);
    CHECK(evs2[6].code == ABS_MT_POSITION_Y && evs2[6].value == 6800);
    CHECK(evs2[7].type == EV_SYN && evs2[7].code == SYN_REPORT && evs2[7].value == 0);

    // 3. count == 0 triggers ReleaseAllV1() -> SLOT 0/-1, SLOT 1/-1, BTN_TOUCH=0, BTN_TOOL_FINGER=0, SYN_REPORT
    CHECK(drv.CommitV1EvdevPoints(nullptr, 0) == 0);
    auto evs3 = read_events(7);
    CHECK(evs3.size() == 7);
    CHECK(evs3[0].code == ABS_MT_SLOT && evs3[0].value == 0);
    CHECK(evs3[1].code == ABS_MT_TRACKING_ID && evs3[1].value == -1);
    CHECK(evs3[2].code == ABS_MT_SLOT && evs3[2].value == 1);
    CHECK(evs3[3].code == ABS_MT_TRACKING_ID && evs3[3].value == -1);
    CHECK(evs3[4].type == EV_KEY && evs3[4].code == BTN_TOUCH && evs3[4].value == 0);
    CHECK(evs3[5].type == EV_KEY && evs3[5].code == BTN_TOOL_FINGER && evs3[5].value == 0);
    CHECK(evs3[6].type == EV_SYN && evs3[6].code == SYN_REPORT && evs3[6].value == 0);

    // 4. FOD AOD resume (slot == 9 && prev_bitmap == 0): skips ONLY ABS_MT_TRACKING_ID -> 8 events
    hal_report_piont_t fod9_down = make_finger(9, 6400, 25180, ACTION_DOWN);
    CHECK(drv.CommitV1EvdevPoints(&fod9_down, 1) == 0);
    auto evs4 = read_events(8);
    CHECK(evs4.size() == 8);
    CHECK(evs4[0].type == EV_ABS && evs4[0].code == ABS_MT_SLOT && evs4[0].value == 9);
    CHECK(evs4[1].type == EV_ABS && evs4[1].code == ABS_MT_TOOL_TYPE && evs4[1].value == MT_TOOL_FINGER);
    CHECK(evs4[2].type == EV_KEY && evs4[2].code == BTN_TOUCH && evs4[2].value == 1);
    CHECK(evs4[3].type == EV_KEY && evs4[3].code == BTN_TOOL_FINGER && evs4[3].value == 1);
    CHECK(evs4[4].type == EV_ABS && evs4[4].code == ABS_MT_PRESSURE && evs4[4].value == 1);
    CHECK(evs4[5].type == EV_ABS && evs4[5].code == ABS_MT_POSITION_X && evs4[5].value == 6400);
    CHECK(evs4[6].type == EV_ABS && evs4[6].code == ABS_MT_POSITION_Y && evs4[6].value == 25180);
    CHECK(evs4[7].type == EV_SYN && evs4[7].code == SYN_REPORT && evs4[7].value == 0);

    // 5. ACTION_UP on slot 9 transitions active_bitmap non-zero -> 0 -> 5 events
    hal_report_piont_t fod9_up = make_finger(9, 6400, 25180, ACTION_UP);
    CHECK(drv.CommitV1EvdevPoints(&fod9_up, 1) == 0);
    auto evs5 = read_events(5);
    CHECK(evs5.size() == 5);
    CHECK(evs5[0].code == ABS_MT_SLOT && evs5[0].value == 9);
    CHECK(evs5[1].code == ABS_MT_TRACKING_ID && evs5[1].value == -1);
    CHECK(evs5[2].type == EV_KEY && evs5[2].code == BTN_TOUCH && evs5[2].value == 0);
    CHECK(evs5[3].type == EV_KEY && evs5[3].code == BTN_TOOL_FINGER && evs5[3].value == 0);
    CHECK(evs5[4].type == EV_SYN && evs5[4].code == SYN_REPORT && evs5[4].value == 0);

    drv.Close();
    ::close(fds[0]);
}

void TestV1ActionDownRecoveryWrapAndBatching() {
    ++g_tests_run;
    int fds[2]{-1, -1};
    CHECK(::pipe(fds) == 0);

    thp::hal::XiaomiTouchDriver drv;
    drv.AttachV1FdForTest(fds[1]);

    auto make_finger = [](int32_t slot, int32_t x, int32_t y,
                          point_action_t action) {
        hal_report_piont_t pt{};
        pt.input_style = INPUT_STYLE_FINGER;
        pt.finger.x = x;
        pt.finger.y = y;
        pt.finger.prop[FINGER_SLOT] = slot;
        pt.finger.point_action = action;
        return pt;
    };

    auto read_events = [&](size_t expected_count) {
        std::vector<struct input_event> out(expected_count);
        uint8_t* dst = reinterpret_cast<uint8_t*>(out.data());
        size_t rem = expected_count * sizeof(struct input_event);
        while (rem > 0) {
            ssize_t r = ::read(fds[0], dst, rem);
            if (r <= 0) {
                out.clear();
                break;
            }
            dst += r;
            rem -= static_cast<size_t>(r);
        }
        return out;
    };

    // 1. TrackingId wraparound at 65535 -> 100
    drv.SetV1NextTrackingIdForTest(65534);
    hal_report_piont_t d0 = make_finger(0, 100, 200, ACTION_DOWN);
    CHECK(drv.CommitV1EvdevPoints(&d0, 1) == 0);
    auto ev_w0 = read_events(9);
    CHECK(ev_w0.size() == 9);
    CHECK(ev_w0[4].code == ABS_MT_TRACKING_ID && ev_w0[4].value == 65534);

    // 2. ACTION_DOWN on already-active slot 0 (sole finger):
    //    Frame 1 (5 events): SLOT=0, TID=-1, BTN_TOUCH=0, BTN_TOOL_FINGER=0, SYN_REPORT
    //    Frame 2 (9 events): SLOT=0, TOOL_TYPE, BTN_TOUCH=1, BTN_TOOL_FINGER=1,
    //                        TID=65535, PRESSURE=1, X=150, Y=250, SYN_REPORT
    hal_report_piont_t d0_again = make_finger(0, 150, 250, ACTION_DOWN);
    CHECK(drv.CommitV1EvdevPoints(&d0_again, 1) == 0);
    auto ev_rec1 = read_events(14);
    CHECK(ev_rec1.size() == 14);
    CHECK(ev_rec1[0].code == ABS_MT_SLOT && ev_rec1[0].value == 0);
    CHECK(ev_rec1[1].code == ABS_MT_TRACKING_ID && ev_rec1[1].value == -1);
    CHECK(ev_rec1[2].type == EV_KEY && ev_rec1[2].code == BTN_TOUCH && ev_rec1[2].value == 0);
    CHECK(ev_rec1[3].type == EV_KEY && ev_rec1[3].code == BTN_TOOL_FINGER && ev_rec1[3].value == 0);
    CHECK(ev_rec1[4].type == EV_SYN && ev_rec1[4].code == SYN_REPORT);
    CHECK(ev_rec1[5].code == ABS_MT_SLOT && ev_rec1[5].value == 0);
    CHECK(ev_rec1[6].code == ABS_MT_TOOL_TYPE && ev_rec1[6].value == MT_TOOL_FINGER);
    CHECK(ev_rec1[7].type == EV_KEY && ev_rec1[7].code == BTN_TOUCH && ev_rec1[7].value == 1);
    CHECK(ev_rec1[8].type == EV_KEY && ev_rec1[8].code == BTN_TOOL_FINGER && ev_rec1[8].value == 1);
    CHECK(ev_rec1[9].code == ABS_MT_TRACKING_ID && ev_rec1[9].value == 65535);
    CHECK(ev_rec1[11].code == ABS_MT_POSITION_X && ev_rec1[11].value == 150);
    CHECK(ev_rec1[12].code == ABS_MT_POSITION_Y && ev_rec1[12].value == 250);
    CHECK(ev_rec1[13].type == EV_SYN && ev_rec1[13].code == SYN_REPORT);

    // 3. Add slot 1 DOWN -> TrackingId wraps to 100! (6 events: SLOT=1, TID=100, P, X, Y, SYN)
    hal_report_piont_t d1 = make_finger(1, 300, 400, ACTION_DOWN);
    CHECK(drv.CommitV1EvdevPoints(&d1, 1) == 0);
    auto ev_w2 = read_events(6);
    CHECK(ev_w2.size() == 6);
    CHECK(ev_w2[0].code == ABS_MT_SLOT && ev_w2[0].value == 1);
    CHECK(ev_w2[1].code == ABS_MT_TRACKING_ID && ev_w2[1].value == 100);
    CHECK(ev_w2[5].type == EV_SYN && ev_w2[5].code == SYN_REPORT);

    // 4. ACTION_DOWN on already-active slot 0 while slot 1 is still active:
    //    Frame 1 (3 events): SLOT=0, TID=-1, SYN_REPORT (no BTN_TOUCH=0)
    //    Frame 2 (6 events): SLOT=0, TID=101, PRESSURE=1, X=160, Y=260, SYN_REPORT
    hal_report_piont_t d0_multi = make_finger(0, 160, 260, ACTION_DOWN);
    CHECK(drv.CommitV1EvdevPoints(&d0_multi, 1) == 0);
    auto ev_rec2 = read_events(9);
    CHECK(ev_rec2.size() == 9);
    CHECK(ev_rec2[0].code == ABS_MT_SLOT && ev_rec2[0].value == 0);
    CHECK(ev_rec2[1].code == ABS_MT_TRACKING_ID && ev_rec2[1].value == -1);
    CHECK(ev_rec2[2].type == EV_SYN && ev_rec2[2].code == SYN_REPORT);
    CHECK(ev_rec2[3].code == ABS_MT_SLOT && ev_rec2[3].value == 0);
    CHECK(ev_rec2[4].code == ABS_MT_TRACKING_ID && ev_rec2[4].value == 101);
    CHECK(ev_rec2[8].type == EV_SYN && ev_rec2[8].code == SYN_REPORT);

    // Release slot 1 so only slot 0 is active
    hal_report_piont_t u1 = make_finger(1, 300, 400, ACTION_UP);
    CHECK(drv.CommitV1EvdevPoints(&u1, 1) == 0);
    auto ev_u1 = read_events(3);
    CHECK(ev_u1.size() == 3);
    CHECK(drv.v1_active_mask_for_test() == 0x1U);

    // 5. Batched ACTION_UP (clearing mask to 0) + ACTION_DOWN in one call:
    //    Must flush SYN_REPORT after BTN_TOUCH=0 before emitting BTN_TOUCH=1!
    hal_report_piont_t up_then_down[2] = {
        make_finger(0, 160, 260, ACTION_UP),
        make_finger(2, 500, 600, ACTION_DOWN),
    };
    CHECK(drv.CommitV1EvdevPoints(up_then_down, 2) == 0);
    auto ev_batched = read_events(14);
    CHECK(ev_batched.size() == 14);
    // Frame 1: SLOT=0, TID=-1, BTN_TOUCH=0, BTN_TOOL_FINGER=0, SYN_REPORT
    CHECK(ev_batched[0].code == ABS_MT_SLOT && ev_batched[0].value == 0);
    CHECK(ev_batched[1].code == ABS_MT_TRACKING_ID && ev_batched[1].value == -1);
    CHECK(ev_batched[2].type == EV_KEY && ev_batched[2].code == BTN_TOUCH && ev_batched[2].value == 0);
    CHECK(ev_batched[3].type == EV_KEY && ev_batched[3].code == BTN_TOOL_FINGER && ev_batched[3].value == 0);
    CHECK(ev_batched[4].type == EV_SYN && ev_batched[4].code == SYN_REPORT);
    // Frame 2: SLOT=2, TOOL_TYPE, BTN_TOUCH=1, BTN_TOOL_FINGER=1, TID=102, P, X, Y, SYN_REPORT
    CHECK(ev_batched[5].code == ABS_MT_SLOT && ev_batched[5].value == 2);
    CHECK(ev_batched[7].type == EV_KEY && ev_batched[7].code == BTN_TOUCH && ev_batched[7].value == 1);
    CHECK(ev_batched[9].code == ABS_MT_TRACKING_ID && ev_batched[9].value == 102);
    CHECK(ev_batched[13].type == EV_SYN && ev_batched[13].code == SYN_REPORT);
    CHECK(drv.v1_active_mask_for_test() == (1U << 2));

    // 6. Atomic state commit on write() failure: close read-end so write gets EPIPE
    std::signal(SIGPIPE, SIG_IGN);
    ::close(fds[0]);
    hal_report_piont_t u2 = make_finger(2, 500, 600, ACTION_UP);
    CHECK(drv.CommitV1EvdevPoints(&u2, 1) < 0);
    CHECK(drv.v1_active_mask_for_test() == (1U << 2));
    CHECK(drv.ReleaseAllV1() < 0);
    CHECK(drv.v1_active_mask_for_test() == (1U << 2));

    drv.Close();
}

void TestV1ConcurrentWritesThreadSafety() {
    ++g_tests_run;
    int fds[2]{-1, -1};
    CHECK(::pipe(fds) == 0);

    thp::hal::XiaomiTouchDriver drv;
    drv.AttachV1FdForTest(fds[1]);

    constexpr int kNumThreads = 4;
    constexpr int kItersPerThread = 200;

    std::atomic<bool> reader_ok{true};
    std::atomic<size_t> syn_count{0};

    std::thread reader([&]() {
        std::vector<struct input_event> frame;
        struct input_event ev{};
        uint8_t* dst = reinterpret_cast<uint8_t*>(&ev);
        size_t have = 0;
        while (true) {
            ssize_t r = ::read(fds[0], dst + have, sizeof(ev) - have);
            if (r == 0) {
                break;
            }
            if (r < 0) {
                if (errno == EINTR) {
                    continue;
                }
                reader_ok.store(false);
                break;
            }
            have += static_cast<size_t>(r);
            if (have < sizeof(ev)) {
                continue;
            }
            have = 0;
            if (ev.type == EV_ABS && ev.code == ABS_MT_TRACKING_ID) {
                if (ev.value != -1 && (ev.value < 100 || ev.value > 65535)) {
                    reader_ok.store(false);
                }
            }
            frame.push_back(ev);
            if (ev.type == EV_SYN && ev.code == SYN_REPORT) {
                // Verify BTN_TOUCH=0 and BTN_TOUCH=1 never appear in the same frame
                bool saw_touch_0 = false;
                bool saw_touch_1 = false;
                for (const auto& fe : frame) {
                    if (fe.type == EV_KEY && fe.code == BTN_TOUCH) {
                        if (fe.value == 0) saw_touch_0 = true;
                        if (fe.value == 1) saw_touch_1 = true;
                    }
                }
                if (saw_touch_0 && saw_touch_1) {
                    reader_ok.store(false);
                }
                frame.clear();
                syn_count.fetch_add(1, std::memory_order_relaxed);
            }
        }
        if (have != 0 || !frame.empty()) {
            reader_ok.store(false);
        }
    });

    std::vector<std::thread> writers;
    writers.reserve(kNumThreads);
    std::atomic<bool> writers_ok{true};
    for (int t = 0; t < kNumThreads; ++t) {
        writers.emplace_back([&, t]() {
            for (int iter = 0; iter < kItersPerThread; ++iter) {
                hal_report_piont_t pt{};
                pt.input_style = INPUT_STYLE_FINGER;
                pt.finger.prop[FINGER_SLOT] = t;
                pt.finger.x = 100 + iter;
                pt.finger.y = 200 + t * 50;
                pt.finger.point_action = ACTION_DOWN;
                if (drv.CommitV1EvdevPoints(&pt, 1) != 0) {
                    writers_ok.store(false);
                }
                pt.finger.point_action = ACTION_MOVE;
                pt.finger.x += 5;
                if (drv.CommitV1EvdevPoints(&pt, 1) != 0) {
                    writers_ok.store(false);
                }
                if ((iter % 17) == 0) {
                    if (drv.ReleaseAllV1() != 0) {
                        writers_ok.store(false);
                    }
                } else {
                    pt.finger.point_action = ACTION_UP;
                    if (drv.CommitV1EvdevPoints(&pt, 1) != 0) {
                        writers_ok.store(false);
                    }
                }
            }
        });
    }

    for (auto& w : writers) {
        w.join();
    }
    CHECK(drv.ReleaseAllV1() == 0);
    CHECK(drv.v1_active_mask_for_test() == 0);
    drv.Close();  // closes fds[1], signaling EOF to reader
    reader.join();
    ::close(fds[0]);

    CHECK(writers_ok.load());
    CHECK(reader_ok.load());
    CHECK(syn_count.load() >= static_cast<size_t>(kNumThreads * kItersPerThread));
}

void TestV1EvdevMoveDeltaCompression() {
    ++g_tests_run;
    int fds[2]{-1, -1};
    CHECK(::pipe(fds) == 0);

    thp::hal::XiaomiTouchDriver drv;
    drv.AttachV1FdForTest(fds[1]);

    auto make_finger = [](int32_t slot, int32_t x, int32_t y,
                          point_action_t action) {
        hal_report_piont_t pt{};
        pt.input_style = INPUT_STYLE_FINGER;
        pt.finger.x = x;
        pt.finger.y = y;
        pt.finger.prop[FINGER_SLOT] = slot;
        pt.finger.point_action = action;
        return pt;
    };

    auto read_events = [&](size_t expected_count) {
        std::vector<struct input_event> out(expected_count);
        uint8_t* dst = reinterpret_cast<uint8_t*>(out.data());
        size_t rem = expected_count * sizeof(struct input_event);
        while (rem > 0) {
            ssize_t r = ::read(fds[0], dst, rem);
            if (r <= 0) {
                out.clear();
                break;
            }
            dst += r;
            rem -= static_cast<size_t>(r);
        }
        return out;
    };

    // 1. Finger DOWN on slot 0 -> 9 events (anchors slot=0, x=1000, y=2000, p=1)
    hal_report_piont_t down0 = make_finger(0, 1000, 2000, ACTION_DOWN);
    CHECK(drv.CommitV1EvdevPoints(&down0, 1) == 0);
    auto ev_down = read_events(9);
    CHECK(ev_down.size() == 9);

    // 2. 1-finger ACTION_MOVE (both X and Y changed) -> minimal 3 events (72 B): X, Y, SYN_REPORT
    hal_report_piont_t move_xy = make_finger(0, 1010, 2020, ACTION_MOVE);
    CHECK(drv.CommitV1EvdevPoints(&move_xy, 1) == 0);
    auto ev_xy = read_events(3);
    CHECK(ev_xy.size() == 3);
    CHECK(ev_xy[0].type == EV_ABS && ev_xy[0].code == ABS_MT_POSITION_X && ev_xy[0].value == 1010);
    CHECK(ev_xy[1].type == EV_ABS && ev_xy[1].code == ABS_MT_POSITION_Y && ev_xy[1].value == 2020);
    CHECK(ev_xy[2].type == EV_SYN && ev_xy[2].code == SYN_REPORT && ev_xy[2].value == 0);

    // 3. 1-finger ACTION_MOVE (only X changed) -> 2 events (48 B): X, SYN_REPORT
    hal_report_piont_t move_x = make_finger(0, 1025, 2020, ACTION_MOVE);
    CHECK(drv.CommitV1EvdevPoints(&move_x, 1) == 0);
    auto ev_x = read_events(2);
    CHECK(ev_x.size() == 2);
    CHECK(ev_x[0].type == EV_ABS && ev_x[0].code == ABS_MT_POSITION_X && ev_x[0].value == 1025);
    CHECK(ev_x[1].type == EV_SYN && ev_x[1].code == SYN_REPORT && ev_x[1].value == 0);

    // 4. Redundant ACTION_MOVE (identical X and Y) -> 0 events, write() skipped completely!
    hal_report_piont_t move_dup = make_finger(0, 1025, 2020, ACTION_MOVE);
    CHECK(drv.CommitV1EvdevPoints(&move_dup, 1) == 0);

    // Verify pipe had zero bytes from move_dup by issuing a Y-only move -> 2 events
    hal_report_piont_t move_y = make_finger(0, 1025, 2050, ACTION_MOVE);
    CHECK(drv.CommitV1EvdevPoints(&move_y, 1) == 0);
    auto ev_y = read_events(2);
    CHECK(ev_y.size() == 2);
    CHECK(ev_y[0].type == EV_ABS && ev_y[0].code == ABS_MT_POSITION_Y && ev_y[0].value == 2050);
    CHECK(ev_y[1].type == EV_SYN && ev_y[1].code == SYN_REPORT && ev_y[1].value == 0);

    // 5. Slot switch: slot 1 DOWN, then slot 0 MOVE emits ABS_MT_SLOT=0 + X + SYN (3 events)
    hal_report_piont_t down1 = make_finger(1, 3000, 4000, ACTION_DOWN);
    CHECK(drv.CommitV1EvdevPoints(&down1, 1) == 0);
    auto ev_d1 = read_events(6);
    CHECK(ev_d1.size() == 6);

    hal_report_piont_t move0_after_s1 = make_finger(0, 1030, 2050, ACTION_MOVE);
    CHECK(drv.CommitV1EvdevPoints(&move0_after_s1, 1) == 0);
    auto ev_sw = read_events(3);
    CHECK(ev_sw.size() == 3);
    CHECK(ev_sw[0].type == EV_ABS && ev_sw[0].code == ABS_MT_SLOT && ev_sw[0].value == 0);
    CHECK(ev_sw[1].type == EV_ABS && ev_sw[1].code == ABS_MT_POSITION_X && ev_sw[1].value == 1030);
    CHECK(ev_sw[2].type == EV_SYN && ev_sw[2].code == SYN_REPORT && ev_sw[2].value == 0);

    // 6. ReleaseAllV1 resets delta cache; subsequent DOWN at same coordinates emits full 9 events
    CHECK(drv.ReleaseAllV1() == 0);
    auto ev_rel = read_events(7);
    CHECK(ev_rel.size() == 7);

    hal_report_piont_t down0_again = make_finger(0, 1030, 2050, ACTION_DOWN);
    CHECK(drv.CommitV1EvdevPoints(&down0_again, 1) == 0);
    auto ev_down2 = read_events(9);
    CHECK(ev_down2.size() == 9);

    drv.Close();
    ::close(fds[0]);
}

void TestShmSinkLifecycleAndUrgentWake() {
    ++g_tests_run;

    int fds[2]{-1, -1};
    CHECK(::pipe(fds) == 0);
    const int fl = ::fcntl(fds[0], F_GETFL, 0);
    CHECK(fl >= 0 && ::fcntl(fds[0], F_SETFL, fl | O_NONBLOCK) == 0);

    thp::hal::XiaomiTouchDriver drv;
    drv.AttachV1FdForTest(fds[1]);

    // Hold a V1 finger down before attaching SHM so we verify ReleaseAllV1() runs first.
    hal_report_piont_t down0{};
    down0.input_style = INPUT_STYLE_FINGER;
    down0.finger.x = 500;
    down0.finger.y = 900;
    down0.finger.prop[FINGER_SLOT] = 0;
    down0.finger.prop[FINGER_MAJOR] = 12;
    down0.finger.prop[FINGER_MINOR] = 10;
    down0.finger.point_action = ACTION_DOWN;
    CHECK(drv.CommitV1EvdevPoints(&down0, 1) == 0);
    CHECK(drv.v1_active_mask_for_test() == 0x1U);

    // Attach SHM consumer.
    int memfd = -1;
    int efd = -1;
    uint32_t ring_bytes = 0;
    uint32_t max_x = 0;
    uint32_t max_y = 0;
    uint32_t rate_hz = 0;
    uint32_t gen = 0;
    drv.SetShmTargetRateHz(480u);
    drv.SetShmActiveProfile(1u);
    CHECK(drv.AttachShmConsumer(&memfd, &efd, &ring_bytes, &max_x, &max_y,
                                &rate_hz, &gen) == 0);
    CHECK(memfd >= 0 && efd >= 0);
    CHECK(ring_bytes == THP_SHM_MMAP_BYTES);
    CHECK(rate_hz == 480u);
    CHECK(gen == 1u);
    // AttachShmConsumer must have released active V1 fingers!
    CHECK(drv.v1_active_mask_for_test() == 0U);
    CHECK(drv.IsShmConsumerAttached());

    // Verify memfd size & seals.
    struct stat st {};
    CHECK(::fstat(memfd, &st) == 0);
    CHECK(static_cast<uint32_t>(st.st_size) == THP_SHM_MMAP_BYTES);
#ifdef F_GET_SEALS
    const int seals = ::fcntl(memfd, F_GET_SEALS);
    CHECK((seals & (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL)) ==
          (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL));
#endif

    // Map consumer view of the ring.
    void* map_ptr = ::mmap(nullptr, THP_SHM_MMAP_BYTES, PROT_READ | PROT_WRITE,
                           MAP_SHARED, memfd, 0);
    CHECK(map_ptr != MAP_FAILED);
    auto* ring = static_cast<ThpShmRing*>(map_ptr);
    CHECK(ring->header.magic == THP_SHM_MAGIC);
    CHECK(ring->header.version == THP_SHM_VERSION);
    CHECK(ring->header.capacity == THP_SHM_CAP);
    CHECK(ring->header.generation == 1u);
    CHECK(ring->header.target_rate_hz == 480u);
    CHECK(ring->header.active_profile == 1u);
    CHECK(ring->header.consumer_attached.load(std::memory_order_acquire) == 1u);
    CHECK(ring->header.write_seq.load(std::memory_order_acquire) == 0ULL);

    // 1. Push ACTION_DOWN -> URGENT_EDGE set + immediate eventfd wake.
    CHECK(drv.CommitShmPoints(&down0, 1) == 0);
    CHECK(ring->header.write_seq.load(std::memory_order_acquire) == 1ULL);
    CHECK(ring->slots[0].count == 1u);
    CHECK((ring->slots[0].flags & THP_SHM_SLOT_FLAG_URGENT_EDGE) != 0u);
    CHECK(ring->slots[0].ts_ns > 0ULL);
    CHECK(ring->slots[0].points[0].slot == 0u);
    CHECK(ring->slots[0].points[0].action == THP_SHM_ACTION_DOWN);
    CHECK(ring->slots[0].points[0].x == 500);
    CHECK(ring->slots[0].points[0].y == 900);
    CHECK(ring->slots[0].points[0].tracking_id >= 100);
    uint64_t wakes = 0;
    CHECK(::read(efd, &wakes, sizeof(wakes)) == static_cast<ssize_t>(sizeof(wakes)));
    CHECK(wakes >= 1ULL);

    // 2. Push ACTION_MOVE while consumer_sleeping == 0 -> no eventfd wake.
    hal_report_piont_t move0 = down0;
    move0.finger.x = 510;
    move0.finger.point_action = ACTION_MOVE;
    CHECK(drv.CommitShmPoints(&move0, 1) == 0);
    CHECK(ring->header.write_seq.load(std::memory_order_acquire) == 2ULL);
    CHECK((ring->slots[1].flags & THP_SHM_SLOT_FLAG_URGENT_EDGE) == 0u);
    CHECK(ring->slots[1].points[0].action == THP_SHM_ACTION_MOVE);
    CHECK(::read(efd, &wakes, sizeof(wakes)) < 0);

    // 3. Push ACTION_MOVE while consumer_sleeping == 1 -> immediate eventfd wake.
    ring->header.consumer_sleeping.store(1u, std::memory_order_release);
    move0.finger.x = 520;
    CHECK(drv.CommitShmPoints(&move0, 1) == 0);
    CHECK(ring->header.write_seq.load(std::memory_order_acquire) == 3ULL);
    wakes = 0;
    CHECK(::read(efd, &wakes, sizeof(wakes)) == static_cast<ssize_t>(sizeof(wakes)));
    CHECK(wakes >= 1ULL);

    // 4. Push ACTION_UP -> URGENT_EDGE set + tracking_id == -1 + wake.
    ring->header.consumer_sleeping.store(0u, std::memory_order_release);
    hal_report_piont_t up0 = move0;
    up0.finger.point_action = ACTION_UP;
    CHECK(drv.CommitShmPoints(&up0, 1) == 0);
    CHECK(ring->header.write_seq.load(std::memory_order_acquire) == 4ULL);
    CHECK((ring->slots[3].flags & THP_SHM_SLOT_FLAG_URGENT_EDGE) != 0u);
    CHECK(ring->slots[3].points[0].action == THP_SHM_ACTION_UP);
    CHECK(ring->slots[3].points[0].tracking_id == -1);
    wakes = 0;
    CHECK(::read(efd, &wakes, sizeof(wakes)) == static_cast<ssize_t>(sizeof(wakes)));
    CHECK(wakes >= 1ULL);

    // 4b. Verify mult > 1 paced sub-steps remain strictly monotonic and never
    //     overtake the next hardware frame's capture_ts_ns (zero inversion / dt > 0).
    // Sleep 10 ms so synthetic capture_ts_ns timestamps are strictly after Step 4's
    // wall-clock timestamp while still in the past relative to current CLOCK_MONOTONIC.
    ::usleep(10000);
    struct timespec mono_ts {};
    CHECK(::clock_gettime(CLOCK_MONOTONIC, &mono_ts) == 0);
    const uint64_t t_now =
        static_cast<uint64_t>(mono_ts.tv_sec) * 1000000000ULL +
        static_cast<uint64_t>(mono_ts.tv_nsec);
    const uint64_t t_frame1 = (t_now > 6000000ULL) ? (t_now - 6000000ULL) : t_now;
    const uint64_t t_frame2 = t_frame1 + 4166667ULL;  // next 240 Hz hardware frame
    drv.SetShmTargetRateHz(960u);
    hal_report_piont_t m_hw1 = down0;
    m_hw1.finger.point_action = ACTION_DOWN;
    m_hw1.finger.x = 600;
    CHECK(drv.CommitShmPoints(&m_hw1, 1, t_frame1) == 0);
    const uint64_t ts_s0 = ring->slots[4].ts_ns;
    CHECK(ts_s0 == t_frame1);
    CHECK(ring->slots[4].sub_step == 0u);

    m_hw1.finger.point_action = ACTION_MOVE;
    uint64_t prev_ts = ts_s0;
    for (int sub = 1; sub <= 3; ++sub) {
        m_hw1.finger.x = 600 + sub * 10;
        CHECK(drv.CommitShmPoints(&m_hw1, 1, t_frame1) == 0);
        const uint64_t ts_sub = ring->slots[4 + sub].ts_ns;
        CHECK(ts_sub > prev_ts);
        CHECK(ts_sub < t_frame2);
        CHECK(ring->slots[4 + sub].sub_step == static_cast<uint16_t>(sub));
        prev_ts = ts_sub;
    }
    // Next hardware frame arrives at t_frame2: exact capture_ts_ns preserved, zero dt=0!
    m_hw1.finger.x = 640;
    CHECK(drv.CommitShmPoints(&m_hw1, 1, t_frame2) == 0);
    const uint64_t ts_hw2 = ring->slots[8].ts_ns;
    CHECK(ts_hw2 == t_frame2);
    CHECK(ts_hw2 > prev_ts);
    CHECK(ring->slots[8].sub_step == 0u);

    // 5. Detach -> consumer_attached == 0, V1 evdev resumes cleanly.
    drv.DetachShmConsumer();
    CHECK(!drv.IsShmConsumerAttached());
    CHECK(ring->header.consumer_attached.load(std::memory_order_acquire) == 0u);
    CHECK(drv.v1_active_mask_for_test() == 0U);
    CHECK(drv.CommitV1EvdevPoints(&down0, 1) == 0);
    CHECK(drv.v1_active_mask_for_test() == 0x1U);

    ::munmap(map_ptr, THP_SHM_MMAP_BYTES);
    ::close(efd);
    ::close(memfd);
    drv.Close();
    ::close(fds[0]);
}

}  // namespace

int main() {
    TestNovatekValidFrameAndNeonPadding();
    TestNovatekCorruptionAndBoundsGuards();
    TestRealOnyxIniConfigs();
    TestIniParserEdgeCases();
    TestReportBufferStylusBugFixAndFodSlot9();
    TestReportRateAndHotAreaAndAbi();
    TestV1EvdevReportingAndReleaseAll();
    TestV1ActionDownRecoveryWrapAndBatching();
    TestV1ConcurrentWritesThreadSafety();
    TestV1EvdevMoveDeltaCompression();
    TestShmSinkLifecycleAndUrgentWake();

    if (g_tests_failed == 0) {
        std::printf("[PASS] All %d libtouchreport_hal_oss unit test suites passed.\n",
                    g_tests_run);
        return 0;
    }
    std::fprintf(stderr, "[FAIL] %d assertion(s) failed across %d suites.\n",
                 g_tests_failed, g_tests_run);
    return 1;
}
