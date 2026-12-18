// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace yasvara::thp {

// File format constants
inline constexpr uint32_t kThpcapMagic = 0x43504854U;  // "THPC" little-endian
inline constexpr uint16_t kThpcapVersion = 1U;
inline constexpr uint32_t kTpFrameBytes = 5216U;

// POCO F7 (onyx / o10u) Novatek NT38771 panel constants
inline constexpr uint16_t kPanelRows = 18U;
inline constexpr uint16_t kPanelCols = 39U;
inline constexpr uint16_t kMutualNodes = kPanelRows * kPanelCols;  // 702
inline constexpr uint16_t kSelfNodes = kPanelRows + kPanelCols;    // 57
inline constexpr uint16_t kNoiseNodes = 156U;
inline constexpr uint16_t kDisplayW = 1280U;
inline constexpr uint16_t kDisplayH = 2772U;
inline constexpr uint16_t kSuperRes = 100U;
inline constexpr uint32_t kMaxX100 = static_cast<uint32_t>(kDisplayW) * kSuperRes - 1U;  // 127999
inline constexpr uint32_t kMaxY100 = static_cast<uint32_t>(kDisplayH) * kSuperRes - 1U;  // 277199
inline constexpr size_t kMaxSlots = 10U;

// Panel vendor IDs (o10u_nova_{csot,tm}_thp_config.ini)
inline constexpr uint16_t kPanelVendorCsot = 5U;
inline constexpr uint16_t kPanelVendorTm = 25U;

// Novatek NT38771 tp_frame byte offsets (Spec 02: 02_hal_novatek.md)
inline constexpr size_t kKernelHdrBytes = 0x18U;       // 24 bytes
inline constexpr size_t kSpiHdrBytes = 0x40U;          // 64 bytes
inline constexpr size_t kMutualOffset = 0x58U;         // 0x18 + 0x40
inline constexpr size_t kMutualBytes = kMutualNodes * sizeof(int16_t);  // 1404 bytes
inline constexpr size_t kSelfOffset = kMutualOffset + kMutualBytes;     // 0x5D4
inline constexpr size_t kSelfBytes = kSelfNodes * sizeof(int16_t);      // 114 bytes
inline constexpr size_t kStatusOffset = kSelfOffset + kSelfBytes;       // 0x646
inline constexpr uint8_t kNovatekFrameTypeTouch = 0x01U;

// Optical FOD geometry (Spec 05: 05_alg_edge_fod_modes_interp.md)
inline constexpr int32_t kFodMinX = 535;
inline constexpr int32_t kFodMaxX = 745;
inline constexpr int32_t kFodMinY = 2413;
inline constexpr int32_t kFodMaxY = 2623;
inline constexpr int32_t kFodCenterX = 640;
inline constexpr int32_t kFodCenterY = 2518;
inline constexpr int32_t kFodRxMin = 8;
inline constexpr int32_t kFodRxMax = 9;
inline constexpr int32_t kFodTxMin = 33;
inline constexpr int32_t kFodTxMax = 36;
inline constexpr int16_t kFodPeakThd = 150;
inline constexpr int32_t kFodMinActiveNodes = 4;  // >= 40% of 8 nodes

// Per-frame expectation flags for automated pass-gate checking
enum ThpcapFrameFlags : uint32_t {
    kFrameFlagNone = 0U,
    kFrameFlagHasStockRef = 1U << 0,
    kFrameFlagExpectIdle = 1U << 1,
    kFrameFlagExpectPalm = 1U << 2,
    kFrameFlagExpectEdgeBlocked = 1U << 3,
    kFrameFlagExpectBackSwipe = 1U << 4,
    kFrameFlagExpectFod = 1U << 5,
    kFrameFlagExpectNoFod = 1U << 6,
    kFrameFlagCheckInterpOvershoot = 1U << 7,
};

// Normalized reported point matching /dev/input/event7 & HAL report slot
struct HalReportPoint {
    int32_t tracking_id;  // 0..65535, or -1 if inactive
    int32_t x_100;        // 0..127999 (ABS_MT_POSITION_X)
    int32_t y_100;        // 0..277199 (ABS_MT_POSITION_Y)
    uint16_t touch_major; // 0..255    (ABS_MT_TOUCH_MAJOR)
    uint8_t status;       // 0=UP/INACTIVE, 1=DOWN, 2=MOVE
    uint8_t pressure;     // 0 or 1    (ABS_MT_PRESSURE)
    uint8_t fod_flag;     // 0 or 1    (KEY 0x0152 / BTN_INFO)
    uint8_t palm_flag;    // 0 or 1    (palm_sensor)
    uint8_t edge_flag;    // 0 or 1    (held/rejected by edge filter)
    uint8_t reserved;
};
static_assert(sizeof(HalReportPoint) == 20U, "HalReportPoint must be 20 bytes");

// 64-byte .thpcap file header
struct ThpcapHeader {
    uint32_t magic;              // kThpcapMagic ("THPC")
    uint16_t version;            // kThpcapVersion (1)
    uint16_t header_bytes;       // sizeof(ThpcapHeader) == 64
    uint32_t frame_bytes;        // kTpFrameBytes == 5216
    uint16_t panel_vendor_id;    // 25 (TM) or 5 (CSOT)
    uint16_t rows;               // 18
    uint16_t cols;               // 39
    uint16_t self_nodes;         // 57
    uint16_t display_w;          // 1280
    uint16_t display_h;          // 2772
    uint16_t resolution_factor;  // 100
    uint16_t scenario_id;        // 1..8 (0 = live capture)
    uint32_t ic_scan_hz;         // 120 or 240
    uint32_t report_hz;          // 120, 240, 480, 720, 960, 1920
    uint8_t gamespace_edge;      // 0..3
    uint8_t gamespace_grip;      // 0..3
    uint8_t orientation;         // 0..3
    uint8_t flags;               // bit0: charger, bit1: aod, bit2: game_mode
    char ini_version[24];        // e.g. "2025.04.25.001"
};
static_assert(sizeof(ThpcapHeader) == 64U, "ThpcapHeader must be 64 bytes");

// Fixed-size per-frame record in .thpcap
struct ThpcapFrameRecord {
    uint64_t seq;
    uint64_t timestamp_ns;
    uint32_t flags;
    uint8_t stock_active_count;
    uint8_t fod_state;
    uint8_t palm_state;
    uint8_t reserved0;
    uint64_t stock_proc_ns;
    HalReportPoint stock_points[kMaxSlots];  // 200 bytes
    uint8_t tp_frame[kTpFrameBytes];         // 5216 bytes
};
static_assert(sizeof(ThpcapFrameRecord) == 32U + 200U + kTpFrameBytes,
              "ThpcapFrameRecord size mismatch");

// ---------------------------------------------------------------------------
// Novatek NT38771 Checksum & Frame Decoder Helpers (Spec 02 Section 2.2-2.5)
// ---------------------------------------------------------------------------

inline uint16_t load_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8U);
}

inline int32_t load_le32s(const uint8_t* p) {
    uint32_t v = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8U) |
                 (static_cast<uint32_t>(p[2]) << 16U) | (static_cast<uint32_t>(p[3]) << 24U);
    return static_cast<int32_t>(v);
}

inline uint64_t load_le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (8U * static_cast<unsigned>(i));
    }
    return v;
}

inline void store_le16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
}

inline void store_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

inline void store_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8U * static_cast<unsigned>(i))) & 0xFFU);
    }
}

// Checksum covers len_u32 * 4 bytes starting at spi_buf + 0x14 (tp_frame + 0x2C),
// summed as unsigned 16-bit LE words, negated with two's complement (-sum & 0xFFFF).
inline uint16_t compute_novatek_checksum(const uint8_t* spi_buf, int32_t len_u32) {
    if (len_u32 <= 0) {
        return 0U;
    }
    const size_t word_count = static_cast<size_t>(len_u32) * 2U;
    const uint8_t* p = spi_buf + 0x14U;
    uint32_t sum = 0U;
    for (size_t i = 0; i < word_count; ++i) {
        sum += load_le16(p + i * 2U);
    }
    return static_cast<uint16_t>((0U - sum) & 0xFFFFU);
}

inline bool verify_novatek_frame(const uint8_t* tp_frame, size_t len) {
    if (tp_frame == nullptr || len < kSelfOffset + kSelfBytes) {
        return false;
    }
    const uint8_t* spi_buf = tp_frame + kKernelHdrBytes;
    const size_t spi_len = len - kKernelHdrBytes;
    const int8_t hdr0 = static_cast<int8_t>(spi_buf[0x00]);
    const uint16_t expected = load_le16(spi_buf + 0x04);
    const int32_t len_u32 = load_le32s(spi_buf + 0x08);
    if (len_u32 < 0 || static_cast<size_t>(len_u32) * 4U + 0x14U > spi_len) {
        return false;
    }
    const uint16_t computed = compute_novatek_checksum(spi_buf, len_u32);
    return (computed == expected) || (hdr0 == -1);
}

inline bool decode_novatek_frame(const uint8_t* tp_frame, int16_t mutual_out[kMutualNodes],
                                 int16_t self_out[kSelfNodes], uint64_t* ts_ns_out,
                                 uint8_t* frame_type_out) {
    if (!verify_novatek_frame(tp_frame, kTpFrameBytes)) {
        return false;
    }
    const uint64_t tv_sec = load_le64(tp_frame + 0x00);
    const uint64_t tv_nsec = load_le64(tp_frame + 0x08);
    if (ts_ns_out != nullptr) {
        *ts_ns_out = tv_sec * 1000000000ULL + tv_nsec;
    }
    const uint8_t frame_type = tp_frame[kKernelHdrBytes + 0x38U];
    if (frame_type_out != nullptr) {
        *frame_type_out = frame_type;
    }
    std::memcpy(mutual_out, tp_frame + kMutualOffset, kMutualBytes);
    std::memcpy(self_out, tp_frame + kSelfOffset, kSelfBytes);
    return true;
}

// Synthetic scenario bundle & I/O helpers (implemented in synthetic_scenarios.cpp)
struct ThpcapStream {
    std::string name;
    ThpcapHeader header{};
    std::vector<ThpcapFrameRecord> frames;
};

ThpcapStream generate_synthetic_scenario(uint16_t scenario_id, uint16_t panel_vendor_id);
bool write_thpcap_file(const std::string& path, const ThpcapStream& stream);
bool read_thpcap_file(const std::string& path, ThpcapStream& stream_out);

}  // namespace yasvara::thp
