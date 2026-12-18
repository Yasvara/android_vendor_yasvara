// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "thpcap_format.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace yasvara::thp {
namespace {

// Deterministic SplitMix64 PRNG for repeatable synthetic test vectors
struct Rng {
    uint64_t state;
    explicit Rng(uint64_t seed) : state(seed) {}

    uint64_t next_u64() {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31U);
    }

    int16_t range_i16(int16_t lo, int16_t hi) {
        const uint64_t span = static_cast<uint64_t>(static_cast<int32_t>(hi) - lo + 1);
        return static_cast<int16_t>(lo + static_cast<int32_t>(next_u64() % span));
    }
};

// Exact default_mapping_x / default_mapping_y node centers from Spec 04 (04_alg_peak_cluster_track.md)
// rx in [0..17] -> x in [34..1246] px; tx in [0..38] -> y in [35..2738] px
constexpr double kMapX0 = 34.0;
constexpr double kMapX1 = 1246.0;
constexpr double kMapY0 = 35.0;
constexpr double kMapY1 = 2738.0;

inline double px_to_rx(double x_px) {
    return (x_px - kMapX0) * static_cast<double>(kPanelRows - 1U) / (kMapX1 - kMapX0);
}

inline double px_to_tx(double y_px) {
    return (y_px - kMapY0) * static_cast<double>(kPanelCols - 1U) / (kMapY1 - kMapY0);
}

inline int32_t clamp_x100(double x_px) {
    const double v = std::clamp(x_px * static_cast<double>(kSuperRes), 0.0,
                                static_cast<double>(kMaxX100));
    return static_cast<int32_t>(std::llround(v));
}

inline int32_t clamp_y100(double y_px) {
    const double v = std::clamp(y_px * static_cast<double>(kSuperRes), 0.0,
                                static_cast<double>(kMaxY100));
    return static_cast<int32_t>(std::llround(v));
}

// Add a realistic 2D Gaussian finger touch blob to mutual-cap [18][39] and self-cap [57]
void add_gaussian_blob(int16_t mutual[kMutualNodes], int16_t self_cap[kSelfNodes],
                       double x_px, double y_px, double peak_amp, double sigma_rx,
                       double sigma_tx) {
    const double r0 = px_to_rx(x_px);
    const double c0 = px_to_tx(y_px);
    const double inv_2sr2 = 0.5 / (sigma_rx * sigma_rx);
    const double inv_2st2 = 0.5 / (sigma_tx * sigma_tx);

    for (uint16_t r = 0; r < kPanelRows; ++r) {
        const double dr = static_cast<double>(r) - r0;
        const double er = std::exp(-dr * dr * inv_2sr2);
        if (er < 1e-4) continue;
        for (uint16_t c = 0; c < kPanelCols; ++c) {
            const double dc = static_cast<double>(c) - c0;
            const double val = peak_amp * er * std::exp(-dc * dc * inv_2st2);
            if (val >= 1.0) {
                const size_t idx = static_cast<size_t>(r) * kPanelCols + c;
                const int32_t acc = static_cast<int32_t>(mutual[idx]) +
                                    static_cast<int32_t>(std::llround(val));
                mutual[idx] = static_cast<int16_t>(std::clamp(acc, -32000, 32000));
            }
        }
    }

    // Self-cap projections (rows 0..17, cols 18..56)
    for (uint16_t r = 0; r < kPanelRows; ++r) {
        const double dr = static_cast<double>(r) - r0;
        const double val = (peak_amp * 0.65) * std::exp(-dr * dr * inv_2sr2);
        const int32_t acc = static_cast<int32_t>(self_cap[r]) +
                            static_cast<int32_t>(std::llround(val));
        self_cap[r] = static_cast<int16_t>(std::clamp(acc, -32000, 32000));
    }
    for (uint16_t c = 0; c < kPanelCols; ++c) {
        const double dc = static_cast<double>(c) - c0;
        const double val = (peak_amp * 0.65) * std::exp(-dc * dc * inv_2st2);
        const int32_t acc = static_cast<int32_t>(self_cap[kPanelRows + c]) +
                            static_cast<int32_t>(std::llround(val));
        self_cap[kPanelRows + c] = static_cast<int16_t>(std::clamp(acc, -32000, 32000));
    }
}

void add_thermal_noise(int16_t mutual[kMutualNodes], int16_t self_cap[kSelfNodes],
                       Rng& rng, int16_t amplitude) {
    for (size_t i = 0; i < kMutualNodes; ++i) {
        const int32_t v = static_cast<int32_t>(mutual[i]) + rng.range_i16(-amplitude, amplitude);
        mutual[i] = static_cast<int16_t>(std::clamp(v, -32000, 32000));
    }
    for (size_t i = 0; i < kSelfNodes; ++i) {
        const int32_t v = static_cast<int32_t>(self_cap[i]) + rng.range_i16(-amplitude, amplitude);
        self_cap[i] = static_cast<int16_t>(std::clamp(v, -32000, 32000));
    }
}

// Pack mutual[702] + self[57] into a spec-compliant 5216-byte Novatek NT38771 tp_frame
// with valid 16-bit two's-complement checksum (Spec 02 Section 2.2-2.5).
void pack_novatek_tp_frame(uint8_t tp_frame[kTpFrameBytes], uint64_t seq, uint64_t ts_ns,
                           const int16_t mutual[kMutualNodes],
                           const int16_t self_cap[kSelfNodes], uint8_t ic_status_byte) {
    std::memset(tp_frame, 0, kTpFrameBytes);

    // 24-byte kernel wrapper header (tp_frame[0x00..0x17])
    store_le64(tp_frame + 0x00, ts_ns / 1000000000ULL);
    store_le64(tp_frame + 0x08, ts_ns % 1000000000ULL);
    store_le64(tp_frame + 0x10, seq);

    // 64-byte Novatek SPI header (spi_buf = tp_frame + 0x18)
    uint8_t* spi_buf = tp_frame + kKernelHdrBytes;
    spi_buf[0x00] = 0x5AU;                   // Normal valid frame magic (NOT 0xFF bypass)
    spi_buf[0x01] = 0xA5U;
    spi_buf[0x18] = ic_status_byte;          // Status/mode byte
    store_le16(spi_buf + 0x1A, static_cast<uint16_t>(seq & 0xFFFFU));
    spi_buf[0x38] = kNovatekFrameTypeTouch;  // frame_type = 0x01 (normal touch)
    spi_buf[0x3B] = 16U;                     // status_len = 16 bytes
    store_le16(spi_buf + 0x3C, 0U);          // ext_len = 0

    // Payload: mutual-cap [702 * 2 = 1404 B] + self-cap [57 * 2 = 114 B] + status [16 B]
    std::memcpy(tp_frame + kMutualOffset, mutual, kMutualBytes);
    std::memcpy(tp_frame + kSelfOffset, self_cap, kSelfBytes);

    // Checksummed region starts at spi_buf + 0x14 (len_u32 * 4 bytes).
    // Bytes from spi_buf+0x14 to end of status = (0x40 - 0x14) + 1404 + 114 + 16 = 1578 -> pad to 1580 (395 u32s)
    constexpr int32_t kLenU32 = 395;
    store_le32(spi_buf + 0x08, static_cast<uint32_t>(kLenU32));
    const uint16_t csum = compute_novatek_checksum(spi_buf, kLenU32);
    store_le16(spi_buf + 0x04, csum);
}

void init_empty_record(ThpcapFrameRecord& rec, uint64_t seq, uint64_t ts_ns, uint32_t flags) {
    std::memset(&rec, 0, sizeof(rec));
    rec.seq = seq;
    rec.timestamp_ns = ts_ns;
    rec.flags = flags;
    for (size_t s = 0; s < kMaxSlots; ++s) {
        rec.stock_points[s].tracking_id = -1;
    }
}

void set_ref_point(ThpcapFrameRecord& rec, size_t slot, int32_t tracking_id, double x_px,
                   double y_px, uint8_t status, uint8_t fod_flag = 0) {
    HalReportPoint& pt = rec.stock_points[slot];
    pt.tracking_id = tracking_id;
    pt.x_100 = clamp_x100(x_px);
    pt.y_100 = clamp_y100(y_px);
    pt.touch_major = 28U;
    pt.status = status;
    pt.pressure = 1U;
    pt.fod_flag = fod_flag;
    pt.palm_flag = 0U;
    pt.edge_flag = 0U;
    rec.stock_active_count++;
}

ThpcapHeader make_header(uint16_t scenario_id, uint16_t panel_vendor_id, uint32_t ic_hz,
                         uint32_t report_hz, uint8_t edge, uint8_t grip, uint8_t orient,
                         uint8_t flags) {
    ThpcapHeader hdr{};
    hdr.magic = kThpcapMagic;
    hdr.version = kThpcapVersion;
    hdr.header_bytes = sizeof(ThpcapHeader);
    hdr.frame_bytes = kTpFrameBytes;
    hdr.panel_vendor_id = panel_vendor_id;
    hdr.rows = kPanelRows;
    hdr.cols = kPanelCols;
    hdr.self_nodes = kSelfNodes;
    hdr.display_w = kDisplayW;
    hdr.display_h = kDisplayH;
    hdr.resolution_factor = kSuperRes;
    hdr.scenario_id = scenario_id;
    hdr.ic_scan_hz = ic_hz;
    hdr.report_hz = report_hz;
    hdr.gamespace_edge = edge;
    hdr.gamespace_grip = grip;
    hdr.orientation = orient;
    hdr.flags = flags;
    const char* ver = (panel_vendor_id == kPanelVendorCsot) ? "2025.03.12.001" : "2025.04.25.001";
    std::strncpy(hdr.ini_version, ver, sizeof(hdr.ini_version) - 1U);
    return hdr;
}

}  // namespace

ThpcapStream generate_synthetic_scenario(uint16_t scenario_id, uint16_t panel_vendor_id) {
    ThpcapStream stream;
    Rng rng(0x5941535641524100ULL ^ static_cast<uint64_t>(scenario_id) * 0x9E3779B9ULL);
    int16_t mutual[kMutualNodes];
    int16_t self_cap[kSelfNodes];

    switch (scenario_id) {
        case 1: {
            // Scenario 1: Idle + charger common-mode noise + single-node EMI spikes -> 0 false touches
            stream.name = "S1_idle_charger_noise";
            stream.header = make_header(1, panel_vendor_id, 120, 120, 0, 0, 0, 0x01);
            constexpr uint64_t kFrames = 240;
            constexpr uint64_t kStepNs = 8333333ULL;
            stream.frames.resize(kFrames);
            for (uint64_t f = 0; f < kFrames; ++f) {
                std::memset(mutual, 0, sizeof(mutual));
                std::memset(self_cap, 0, sizeof(self_cap));
                add_thermal_noise(mutual, self_cap, rng, 10);

                // Periodic charger common-mode row ripple (sub-threshold after row noise filter)
                const double phase = static_cast<double>(f) * 0.45;
                for (uint16_t r = 0; r < kPanelRows; ++r) {
                    const int16_t ripple = static_cast<int16_t>(
                        std::llround(48.0 * std::sin(phase + static_cast<double>(r) * 0.7)));
                    for (uint16_t c = 0; c < kPanelCols; ++c) {
                        mutual[static_cast<size_t>(r) * kPanelCols + c] += ripple;
                    }
                }
                // Inject periodic isolated 1-node EMI spike (must be rejected by small-point/noise filter)
                if ((f % 17U) == 5U) {
                    const size_t sr = static_cast<size_t>(rng.range_i16(2, 15));
                    const size_t sc = static_cast<size_t>(rng.range_i16(3, 35));
                    mutual[sr * kPanelCols + sc] = 175;
                }

                auto& rec = stream.frames[f];
                init_empty_record(rec, f, f * kStepNs,
                                  kFrameFlagHasStockRef | kFrameFlagExpectIdle);
                pack_novatek_tp_frame(rec.tp_frame, f, rec.timestamp_ns, mutual, self_cap, 0x00);
            }
            break;
        }

        case 2: {
            // Scenario 2: 1-finger tap + edge-to-edge linear & curved drag
            stream.name = "S2_1finger_tap_and_drag";
            stream.header = make_header(2, panel_vendor_id, 120, 120, 0, 0, 0, 0x00);
            constexpr uint64_t kFrames = 240;
            constexpr uint64_t kStepNs = 8333333ULL;
            stream.frames.resize(kFrames);
            for (uint64_t f = 0; f < kFrames; ++f) {
                std::memset(mutual, 0, sizeof(mutual));
                std::memset(self_cap, 0, sizeof(self_cap));
                add_thermal_noise(mutual, self_cap, rng, 2);

                auto& rec = stream.frames[f];
                init_empty_record(rec, f, f * kStepNs, kFrameFlagHasStockRef);

                if (f >= 15 && f < 35) {
                    // Center tap
                    const double x = 640.0;
                    const double y = 1386.0;
                    add_gaussian_blob(mutual, self_cap, x, y, 650.0, 0.90, 0.90);
                    set_ref_point(rec, 0, 1, x, y, (f == 15) ? 1U : 2U);
                } else if (f >= 50 && f < 220) {
                    // Edge-to-edge linear + curved drag inside active sensing core
                    const double u = static_cast<double>(f - 50) / 169.0;
                    const double x = 120.0 + u * 1040.0;
                    const double y = 300.0 + u * 2100.0 + 180.0 * std::sin(u * 6.28318530718);
                    add_gaussian_blob(mutual, self_cap, x, y, 680.0, 0.90, 0.90);
                    set_ref_point(rec, 0, 2, x, y, (f == 50) ? 1U : 2U);
                } else {
                    rec.flags |= kFrameFlagExpectIdle;
                }

                pack_novatek_tp_frame(rec.tp_frame, f, rec.timestamp_ns, mutual, self_cap, 0x00);
            }
            break;
        }

        case 3: {
            // Scenario 3: 2-finger pinch & close-proximity crossing (0 ID swaps)
            stream.name = "S3_2finger_pinch_cross";
            stream.header = make_header(3, panel_vendor_id, 120, 120, 0, 0, 0, 0x00);
            constexpr uint64_t kFrames = 240;
            constexpr uint64_t kStepNs = 8333333ULL;
            stream.frames.resize(kFrames);
            for (uint64_t f = 0; f < kFrames; ++f) {
                std::memset(mutual, 0, sizeof(mutual));
                std::memset(self_cap, 0, sizeof(self_cap));
                add_thermal_noise(mutual, self_cap, rng, 2);

                auto& rec = stream.frames[f];
                init_empty_record(rec, f, f * kStepNs, kFrameFlagHasStockRef);

                if (f >= 15 && f < 220) {
                    const double u = static_cast<double>(f - 15) / 204.0;
                    // Smooth pinch inward to ~220 px separation (~3.1 nodes), rotate 180 deg, spread out
                    const double radius = 420.0 - 200.0 * std::sin(u * 3.14159265359);
                    const double angle = u * 3.14159265359;
                    const double cx = 640.0;
                    const double cy = 1386.0;
                    const double x0 = cx - radius * std::cos(angle);
                    const double y0 = cy - radius * std::sin(angle);
                    const double x1 = cx + radius * std::cos(angle);
                    const double y1 = cy + radius * std::sin(angle);

                    add_gaussian_blob(mutual, self_cap, x0, y0, 680.0, 0.80, 0.80);
                    add_gaussian_blob(mutual, self_cap, x1, y1, 680.0, 0.80, 0.80);
                    const uint8_t st = (f == 15) ? 1U : 2U;
                    set_ref_point(rec, 0, 10, x0, y0, st);
                    set_ref_point(rec, 1, 11, x1, y1, st);
                } else {
                    rec.flags |= kFrameFlagExpectIdle;
                }

                pack_novatek_tp_frame(rec.tp_frame, f, rec.timestamp_ns, mutual, self_cap, 0x00);
            }
            break;
        }

        case 4: {
            // Scenario 4: 5-finger gaming simultaneous holds + fast flicks (240 Hz IC / 480 Hz report)
            stream.name = "S4_5finger_gaming";
            stream.header = make_header(4, panel_vendor_id, 240, 480, 2, 2, 1, 0x04);
            constexpr uint64_t kFrames = 360;
            constexpr uint64_t kStepNs = 4166667ULL;
            stream.frames.resize(kFrames);
            for (uint64_t f = 0; f < kFrames; ++f) {
                std::memset(mutual, 0, sizeof(mutual));
                std::memset(self_cap, 0, sizeof(self_cap));
                add_thermal_noise(mutual, self_cap, rng, 2);

                auto& rec = stream.frames[f];
                init_empty_record(rec, f, f * kStepNs, kFrameFlagHasStockRef);

                if (f >= 15 && f < 340) {
                    const double u = static_cast<double>(f - 15) / 324.0;
                    const uint8_t st = (f == 15) ? 1U : 2U;
                    // 5 well-separated simultaneous gaming touches
                    const double pts[5][2] = {
                        {260.0 + 40.0 * std::cos(u * 12.0), 520.0 + 40.0 * std::sin(u * 12.0)},  // Joystick
                        {980.0 + 120.0 * std::sin(u * 18.0), 1980.0 + 140.0 * std::cos(u * 9.0)}, // Fast aim
                        {260.0, 2240.0},                                                          // L-trigger
                        {980.0, 520.0},                                                           // R-trigger
                        {640.0 + 60.0 * std::sin(u * 25.0), 1320.0},                              // Claw finger
                    };
                    for (size_t s = 0; s < 5; ++s) {
                        add_gaussian_blob(mutual, self_cap, pts[s][0], pts[s][1], 690.0, 0.80, 0.80);
                        set_ref_point(rec, s, static_cast<int32_t>(20 + s), pts[s][0], pts[s][1], st);
                    }
                } else {
                    rec.flags |= kFrameFlagExpectIdle;
                }

                pack_novatek_tp_frame(rec.tp_frame, f, rec.timestamp_ns, mutual, self_cap, 0x00);
            }
            break;
        }

        case 5: {
            // Scenario 5: Large palm resting on screen -> suppress + cleanly release all slots!
            stream.name = "S5_palm_resting";
            stream.header = make_header(5, panel_vendor_id, 120, 120, 0, 0, 0, 0x00);
            constexpr uint64_t kFrames = 180;
            constexpr uint64_t kStepNs = 8333333ULL;
            stream.frames.resize(kFrames);
            for (uint64_t f = 0; f < kFrames; ++f) {
                std::memset(mutual, 0, sizeof(mutual));
                std::memset(self_cap, 0, sizeof(self_cap));
                add_thermal_noise(mutual, self_cap, rng, 2);

                auto& rec = stream.frames[f];
                init_empty_record(rec, f, f * kStepNs, kFrameFlagHasStockRef);

                if (f >= 10 && f < 35) {
                    // Clean single finger active before palm arrives
                    add_gaussian_blob(mutual, self_cap, 640.0, 1386.0, 660.0, 0.85, 0.85);
                    set_ref_point(rec, 0, 30, 640.0, 1386.0, (f == 10) ? 1U : 2U);
                } else if (f >= 35 && f < 115) {
                    // Large palm covers > 140 mutual nodes (10x16 region > palm_area_num_level1=110)
                    add_gaussian_blob(mutual, self_cap, 640.0, 1400.0, 720.0, 4.2, 6.0);
                    rec.palm_state = 1U;
                    rec.flags |= kFrameFlagExpectPalm;
                } else if (f >= 145 && f < 168) {
                    // Post-palm recovery tap (after bigarea_retaining_timeout=20 frames)
                    add_gaussian_blob(mutual, self_cap, 640.0, 1100.0, 660.0, 0.85, 0.85);
                    set_ref_point(rec, 0, 31, 640.0, 1100.0, (f == 145) ? 1U : 2U);
                } else {
                    rec.flags |= kFrameFlagExpectIdle;
                }

                pack_novatek_tp_frame(rec.tp_frame, f, rec.timestamp_ns, mutual, self_cap, 0x00);
            }
            break;
        }

        case 6: {
            // Scenario 6: Edge grip (blocked) vs intentional Android back-swipe (passes!)
            stream.name = "S6_edge_grip_vs_back_swipe";
            stream.header = make_header(6, panel_vendor_id, 120, 120, 2, 2, 0, 0x00);
            constexpr uint64_t kFrames = 240;
            constexpr uint64_t kStepNs = 8333333ULL;
            stream.frames.resize(kFrames);
            for (uint64_t f = 0; f < kFrames; ++f) {
                std::memset(mutual, 0, sizeof(mutual));
                std::memset(self_cap, 0, sizeof(self_cap));
                add_thermal_noise(mutual, self_cap, rng, 2);

                auto& rec = stream.frames[f];
                init_empty_record(rec, f, f * kStepNs, kFrameFlagHasStockRef);

                if (f >= 15 && f < 95) {
                    // Phase A: Stationary thumb grip along left bezel (x ~ 25 px, inside [0, 60] edge strip)
                    add_gaussian_blob(mutual, self_cap, 34.0, 1450.0, 620.0, 0.90, 2.20);
                    rec.flags |= kFrameFlagExpectEdgeBlocked;
                } else if (f >= 115 && f < 185) {
                    // Phase B: Intentional Android back-swipe starting at left edge (x=34) -> x=380 px
                    const double u = static_cast<double>(f - 115) / 69.0;
                    const double x = 34.0 + u * 346.0;
                    const double y = 1400.0;
                    add_gaussian_blob(mutual, self_cap, x, y, 660.0, 0.85, 0.85);
                    if (x > 220.0) {
                        // Past edge_filting_move_distance (150 px) -> MUST pass through!
                        set_ref_point(rec, 0, 40, x, y, 2U);
                        rec.flags |= kFrameFlagExpectBackSwipe;
                    }
                } else {
                    rec.flags |= kFrameFlagExpectIdle;
                }

                pack_novatek_tp_frame(rec.tp_frame, f, rec.timestamp_ns, mutual, self_cap, 0x00);
            }
            break;
        }

        case 7: {
            // Scenario 7: Optical FOD press in [535,745]x[2413,2623] (rx 8..9, tx 33..36, >=4 nodes > 150)
            stream.name = "S7_optical_fod_press";
            stream.header = make_header(7, panel_vendor_id, 120, 120, 0, 0, 0, 0x00);
            constexpr uint64_t kFrames = 180;
            constexpr uint64_t kStepNs = 8333333ULL;
            stream.frames.resize(kFrames);
            for (uint64_t f = 0; f < kFrames; ++f) {
                std::memset(mutual, 0, sizeof(mutual));
                std::memset(self_cap, 0, sizeof(self_cap));
                add_thermal_noise(mutual, self_cap, rng, 2);

                auto& rec = stream.frames[f];
                init_empty_record(rec, f, f * kStepNs, kFrameFlagHasStockRef);

                if (f >= 10 && f < 45) {
                    // Phase A: Swipe starting far outside FOD entry box crossing over FOD -> MUST NOT arm/fire FOD!
                    const double u = static_cast<double>(f - 10) / 34.0;
                    const double x = 180.0 + u * 920.0;
                    const double y = 2518.0;
                    add_gaussian_blob(mutual, self_cap, x, y, 650.0, 0.85, 0.85);
                    set_ref_point(rec, 0, 50, x, y, (f == 10) ? 1U : 2U, 0U);
                    rec.flags |= kFrameFlagExpectNoFod;
                } else if (f >= 65 && f < 135) {
                    // Phase B: Direct optical FOD press centered at (640, 2518) energizing rx 8..9, tx 33..36
                    add_gaussian_blob(mutual, self_cap, static_cast<double>(kFodCenterX),
                                      static_cast<double>(kFodCenterY), 760.0, 1.15, 1.45);
                    set_ref_point(rec, 0, 51, static_cast<double>(kFodCenterX),
                                  static_cast<double>(kFodCenterY), (f == 65) ? 1U : 2U, 1U);
                    rec.fod_state = 1U;
                    rec.flags |= kFrameFlagExpectFod;
                } else {
                    rec.flags |= kFrameFlagExpectIdle | kFrameFlagExpectNoFod;
                }

                pack_novatek_tp_frame(rec.tp_frame, f, rec.timestamp_ns, mutual, self_cap, 0x00);
            }
            break;
        }

        case 8:
        default: {
            // Scenario 8: Fast flick-stop & zig-zag interpolation stress test (240/480/720/960/1920 Hz)
            stream.name = "S8_fast_flick_stop_zigzag";
            stream.header = make_header(8, panel_vendor_id, 240, 1920, 0, 0, 0, 0x04);
            constexpr uint64_t kFrames = 240;
            constexpr uint64_t kStepNs = 4166667ULL;
            stream.frames.resize(kFrames);
            for (uint64_t f = 0; f < kFrames; ++f) {
                std::memset(mutual, 0, sizeof(mutual));
                std::memset(self_cap, 0, sizeof(self_cap));
                add_thermal_noise(mutual, self_cap, rng, 2);

                auto& rec = stream.frames[f];
                init_empty_record(rec, f, f * kStepNs,
                                  kFrameFlagHasStockRef | kFrameFlagCheckInterpOvershoot);

                if (f >= 10 && f < 220) {
                    double x = 640.0;
                    double y = 1386.0;
                    if (f < 50) {
                        // High-velocity flick (~2800 px/s -> ~11.7 px/frame @ 240 Hz)
                        x = 200.0 + static_cast<double>(f - 10) * 18.0;
                        y = 900.0 + static_cast<double>(f - 10) * 10.0;
                    } else if (f < 85) {
                        // Abrupt dead-stop at (920, 1300)
                        x = 920.0;
                        y = 1300.0;
                    } else if (f < 175) {
                        // Sharp 180-degree zig-zag reversals every 10 frames
                        const uint64_t z = f - 85;
                        const uint64_t seg = z / 10;
                        const double t = static_cast<double>(z % 10) / 10.0;
                        const bool rev = (seg % 2U) == 1U;
                        x = rev ? (920.0 - 220.0 * t) : (700.0 + 220.0 * t);
                        y = 1300.0 + static_cast<double>(z) * 5.0;
                    } else {
                        // Smooth 45-degree circular arc
                        const double a = static_cast<double>(f - 175) * 0.08;
                        x = 640.0 + 260.0 * std::cos(a);
                        y = 1600.0 + 260.0 * std::sin(a);
                    }
                    add_gaussian_blob(mutual, self_cap, x, y, 700.0, 0.85, 0.85);
                    set_ref_point(rec, 0, 60, x, y, (f == 10) ? 1U : 2U);
                } else {
                    rec.flags |= kFrameFlagExpectIdle;
                }

                pack_novatek_tp_frame(rec.tp_frame, f, rec.timestamp_ns, mutual, self_cap, 0x00);
            }
            break;
        }
    }

    return stream;
}

bool write_thpcap_file(const std::string& path, const ThpcapStream& stream) {
    FILE* fp = std::fopen(path.c_str(), "wb");
    if (fp == nullptr) {
        return false;
    }
    const bool ok_hdr = (std::fwrite(&stream.header, sizeof(ThpcapHeader), 1, fp) == 1);
    const bool ok_frames =
        stream.frames.empty() ||
        (std::fwrite(stream.frames.data(), sizeof(ThpcapFrameRecord), stream.frames.size(), fp) ==
         stream.frames.size());
    std::fclose(fp);
    return ok_hdr && ok_frames;
}

bool read_thpcap_file(const std::string& path, ThpcapStream& stream_out) {
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (fp == nullptr) {
        return false;
    }
    ThpcapHeader hdr{};
    if (std::fread(&hdr, sizeof(ThpcapHeader), 1, fp) != 1) {
        std::fclose(fp);
        return false;
    }
    if (hdr.magic != kThpcapMagic || hdr.version != kThpcapVersion ||
        hdr.frame_bytes != kTpFrameBytes) {
        std::fclose(fp);
        return false;
    }

    stream_out.name = path;
    stream_out.header = hdr;
    stream_out.frames.clear();

    ThpcapFrameRecord rec{};
    while (std::fread(&rec, sizeof(ThpcapFrameRecord), 1, fp) == 1) {
        stream_out.frames.push_back(rec);
    }
    std::fclose(fp);
    return !stream_out.frames.empty();
}

}  // namespace yasvara::thp
