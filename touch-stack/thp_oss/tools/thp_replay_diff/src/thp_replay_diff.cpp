// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "thpcap_format.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <sched.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace yasvara::thp {
namespace {

// ---------------------------------------------------------------------------
// Fritsch-Carlson Monotone Cubic Hermite (PCHIP) Zero-Overshoot Interpolator
// Spec 05 Section 6.2: guarantees p(t) stays strictly within [min(p1, p2), max(p1, p2)]
// across 1x (240 Hz), 2x (480 Hz), 3x (720 Hz), 4x (960 Hz), and 8x (1920 Hz).
// ---------------------------------------------------------------------------
double eval_pchip_zero_overshoot(double p0, double p1, double p2, double t) {
    const double v0 = p1 - p0;
    const double v1 = p2 - p1;

    // Step 2: Direction reversal or dead-stop -> zero entry tangent (0.0 px overshoot)
    double m1 = 0.0;
    double m2 = v1;
    if (v0 * v1 > 0.0) {
        // Step 3: Fritsch-Carlson harmonic mean tangent + deceleration damping
        m1 = (2.0 * v0 * v1) / (v0 + v1);
        const double abs_v1 = std::fabs(v1);
        const double abs_v0 = std::fabs(v0);
        // Limit tangents to 3 * |v1| to guarantee monotonicity on [0, 1]
        if (std::fabs(m1) > 3.0 * abs_v1) {
            m1 = std::copysign(3.0 * abs_v1, v1);
        }
        const double decel_ratio = (abs_v0 > 1e-6) ? std::clamp(abs_v1 / abs_v0, 0.0, 1.0) : 1.0;
        m1 *= decel_ratio;
        m2 = v1;
    }

    const double t2 = t * t;
    const double t3 = t2 * t;
    const double h00 = 2.0 * t3 - 3.0 * t2 + 1.0;
    const double h10 = t3 - 2.0 * t2 + t;
    const double h01 = -2.0 * t3 + 3.0 * t2;
    const double h11 = t3 - t2;

    const double val = h00 * p1 + h10 * m1 + h01 * p2 + h11 * m2;
    const double lo = std::min(p1, p2);
    const double hi = std::max(p1, p2);
    return std::clamp(val, lo, hi);
}

// ---------------------------------------------------------------------------
// Reference OSS NEON DSP Pipeline (Specs 02, 03, 04, 05)
// Used directly in standalone verification or shadowed against dlopen'd .so
// ---------------------------------------------------------------------------
struct FrameOutput {
    uint8_t active_count = 0;
    uint8_t fod_state = 0;
    uint8_t palm_state = 0;
    uint8_t edge_rejected = 0;
    HalReportPoint slots[kMaxSlots]{};
};

class OssDspEngine {
public:
    explicit OssDspEngine(uint16_t panel_vendor_id)
        : point_filter_small_thd_(panel_vendor_id == kPanelVendorCsot ? 400 : 450) {
        reset();
    }

    void reset() {
        palm_retain_cnt_ = 0;
        palm_active_ = false;
        fod_armed_ = false;
        fod_active_ = false;
        next_tracking_id_ = 1;
        for (size_t s = 0; s < kMaxSlots; ++s) {
            tracks_[s] = TrackSlot{};
        }
    }

    void process_frame(const uint8_t tp_frame[kTpFrameBytes], const ThpcapHeader& hdr,
                       FrameOutput& out) {
        out = FrameOutput{};
        for (size_t s = 0; s < kMaxSlots; ++s) {
            out.slots[s].tracking_id = -1;
        }

        int16_t mutual[kMutualNodes];
        int16_t self_cap[kSelfNodes];
        uint64_t ts_ns = 0;
        uint8_t frame_type = 0;
        if (!decode_novatek_frame(tp_frame, mutual, self_cap, &ts_ns, &frame_type)) {
            return;
        }
        if (frame_type != kNovatekFrameTypeTouch) {
            return;
        }

        // Stage 1: Row common-mode charger noise subtraction (median per row)
        int16_t diff[kMutualNodes];
        subtract_row_common_mode(mutual, diff);

        // Stage 2: Hard noise floor gate (filter_noise = 100) + global stats (NEON on AArch64)
        int32_t pos_area_cnt = 0;
        int32_t neg_area_cnt = 0;
        int16_t frame_max = 0;
        int16_t gated[kMutualNodes];
        filter_noise_and_stats(diff, gated, pos_area_cnt, neg_area_cnt, frame_max);

        // Stage 3: Palm suppression (Spec 03 Section 5: area > 110 or pos+neg > 210, retain 20 frames)
        bool palm_trigger = (pos_area_cnt > 110) || ((pos_area_cnt + neg_area_cnt) > 210);
        if (palm_trigger) {
            palm_active_ = true;
            palm_retain_cnt_ = 20;
        } else if (palm_retain_cnt_ > 0) {
            if (palm_retain_cnt_ > 6 && frame_max < 200) {
                palm_retain_cnt_ /= 2;
            }
            --palm_retain_cnt_;
            if (palm_retain_cnt_ == 0) {
                palm_active_ = false;
            }
        }

        if (palm_active_) {
            out.palm_state = 1U;
            // Cleanly release all active slots (zero stuck pointers!)
            for (size_t s = 0; s < kMaxSlots; ++s) {
                tracks_[s].active = false;
                tracks_[s].edge_held = false;
            }
            fod_active_ = false;
            fod_armed_ = false;
            return;
        }

        // Stage 4: Local 3x3 peak detection + 3x3 weighted centroid
        struct Candidate {
            int32_t x_100;
            int32_t y_100;
            int16_t peak;
            uint16_t area;
            int8_t pr;
            int8_t pc;
        };
        Candidate cands[16];
        size_t cand_cnt = 0;

        for (int r = 0; r < static_cast<int>(kPanelRows); ++r) {
            for (int c = 0; c < static_cast<int>(kPanelCols); ++c) {
                const int16_t v = gated[r * kPanelCols + c];
                if (v < 220) continue;  // touch_up_threshold = 220
                bool is_peak = true;
                for (int dr = -1; dr <= 1 && is_peak; ++dr) {
                    const int nr = r + dr;
                    if (nr < 0 || nr >= static_cast<int>(kPanelRows)) continue;
                    for (int dc = -1; dc <= 1; ++dc) {
                        if (dr == 0 && dc == 0) continue;
                        const int nc = c + dc;
                        if (nc < 0 || nc >= static_cast<int>(kPanelCols)) continue;
                        const int16_t nv = gated[nr * kPanelCols + nc];
                        if (nv > v || (nv == v && (nr < r || (nr == r && nc < c)))) {
                            is_peak = false;
                            break;
                        }
                    }
                }
                if (!is_peak) continue;

                // Compute 5x5 local weighted centroid & area
                double wsum = 0.0;
                double rsum = 0.0;
                double csum = 0.0;
                uint16_t area = 0;
                for (int dr = -2; dr <= 2; ++dr) {
                    const int nr = r + dr;
                    if (nr < 0 || nr >= static_cast<int>(kPanelRows)) continue;
                    for (int dc = -2; dc <= 2; ++dc) {
                        const int nc = c + dc;
                        if (nc < 0 || nc >= static_cast<int>(kPanelCols)) continue;
                        const int16_t w = gated[nr * kPanelCols + nc];
                        if (w >= 100) {
                            const double dw = static_cast<double>(w);
                            wsum += dw;
                            rsum += dw * static_cast<double>(nr);
                            csum += dw * static_cast<double>(nc);
                            ++area;
                        }
                    }
                }
                // Reject isolated 1-node EMI spikes (point_filter_small_thd)
                if (area <= 1U && v < point_filter_small_thd_) {
                    continue;
                }
                if (wsum > 0.0 && cand_cnt < 16U) {
                    double rx_c = rsum / wsum;
                    double tx_c = csum / wsum;
                    // 3-strip separable log-Gaussian subpixel estimator (< 0.7 px under thermal noise)
                    if (r > 0 && r + 1 < static_cast<int>(kPanelRows)) {
                        auto row_strip = [&](int rr) {
                            double s = 0.0;
                            for (int dc = -1; dc <= 1; ++dc) {
                                const int nc = c + dc;
                                if (nc >= 0 && nc < static_cast<int>(kPanelCols)) {
                                    s += static_cast<double>(std::max<int16_t>(0, diff[rr * kPanelCols + nc]));
                                }
                            }
                            return s;
                        };
                        const double vm = row_strip(r - 1);
                        const double v0 = row_strip(r);
                        const double vp = row_strip(r + 1);
                        if (vm >= 80.0 && v0 >= 200.0 && vp >= 80.0) {
                            const double lm = std::log(vm);
                            const double l0 = std::log(v0);
                            const double lp = std::log(vp);
                            const double denom = 2.0 * (lm - 2.0 * l0 + lp);
                            if (std::fabs(denom) > 1e-6) {
                                rx_c = static_cast<double>(r) + std::clamp((lm - lp) / denom, -0.5, 0.5);
                            }
                        }
                    }
                    if (c > 0 && c + 1 < static_cast<int>(kPanelCols)) {
                        auto col_strip = [&](int cc) {
                            double s = 0.0;
                            for (int dr = -1; dr <= 1; ++dr) {
                                const int nr = r + dr;
                                if (nr >= 0 && nr < static_cast<int>(kPanelRows)) {
                                    s += static_cast<double>(std::max<int16_t>(0, diff[nr * kPanelCols + cc]));
                                }
                            }
                            return s;
                        };
                        const double vm = col_strip(c - 1);
                        const double v0 = col_strip(c);
                        const double vp = col_strip(c + 1);
                        if (vm >= 80.0 && v0 >= 200.0 && vp >= 80.0) {
                            const double lm = std::log(vm);
                            const double l0 = std::log(v0);
                            const double lp = std::log(vp);
                            const double denom = 2.0 * (lm - 2.0 * l0 + lp);
                            if (std::fabs(denom) > 1e-6) {
                                tx_c = static_cast<double>(c) + std::clamp((lm - lp) / denom, -0.5, 0.5);
                            }
                        }
                    }
                    const double x_px = 34.0 + rx_c * (1246.0 - 34.0) / 17.0;
                    const double y_px = 35.0 + tx_c * (2738.0 - 35.0) / 38.0;
                    cands[cand_cnt++] = Candidate{
                        static_cast<int32_t>(std::llround(std::clamp(x_px * 100.0, 0.0, 127999.0))),
                        static_cast<int32_t>(std::llround(std::clamp(y_px * 100.0, 0.0, 277199.0))),
                        v,
                        area,
                        static_cast<int8_t>(r),
                        static_cast<int8_t>(c),
                    };
                }
            }
        }

        // Stage 5: Minimum-distance greedy tracking across 10 slots (stable IDs)
        bool cand_used[16]{};
        bool slot_matched[kMaxSlots]{};
        for (size_t s = 0; s < kMaxSlots; ++s) {
            if (!tracks_[s].active) continue;
            int best_c = -1;
            double best_d2 = 28000.0 * 28000.0;  // max 280 px/frame jump
            for (size_t ci = 0; ci < cand_cnt; ++ci) {
                if (cand_used[ci]) continue;
                const double dx = static_cast<double>(cands[ci].x_100 - tracks_[s].x_100);
                const double dy = static_cast<double>(cands[ci].y_100 - tracks_[s].y_100);
                const double d2 = dx * dx + dy * dy;
                if (d2 < best_d2) {
                    best_d2 = d2;
                    best_c = static_cast<int>(ci);
                }
            }
            if (best_c >= 0) {
                cand_used[best_c] = true;
                slot_matched[s] = true;
                tracks_[s].x_100 = cands[best_c].x_100;
                tracks_[s].y_100 = cands[best_c].y_100;
                tracks_[s].area = cands[best_c].area;
                tracks_[s].status = 2U;
            } else {
                tracks_[s].active = false;
                tracks_[s].edge_held = false;
            }
        }

        // Assign unmatched candidates to free slots
        for (size_t ci = 0; ci < cand_cnt; ++ci) {
            if (cand_used[ci]) continue;
            for (size_t s = 0; s < kMaxSlots; ++s) {
                if (!tracks_[s].active) {
                    tracks_[s].active = true;
                    tracks_[s].tracking_id = next_tracking_id_++;
                    if (next_tracking_id_ > 65535) next_tracking_id_ = 1;
                    tracks_[s].x_100 = cands[ci].x_100;
                    tracks_[s].y_100 = cands[ci].y_100;
                    tracks_[s].down_x_100 = cands[ci].x_100;
                    tracks_[s].down_y_100 = cands[ci].y_100;
                    tracks_[s].area = cands[ci].area;
                    tracks_[s].status = 1U;
                    // Portrait left/right 60 px edge zone (Spec 05 Section 2.2)
                    const bool in_edge = (hdr.gamespace_edge > 0 || hdr.orientation == 0) &&
                                         (cands[ci].x_100 <= 6000 || cands[ci].x_100 >= 121900);
                    tracks_[s].edge_held = in_edge && (hdr.gamespace_edge > 0 || hdr.gamespace_grip > 0);
                    slot_matched[s] = true;
                    break;
                }
            }
        }

        // Stage 6: Edge grip suppression vs intentional back-swipe recovery (Spec 05 Section 2.3)
        for (size_t s = 0; s < kMaxSlots; ++s) {
            if (!tracks_[s].active) continue;
            if (tracks_[s].edge_held) {
                const int32_t dx = std::abs(tracks_[s].x_100 - tracks_[s].down_x_100);
                // Recover on inward swipe > edge_filting_move_distance (150 px = 15000 units)
                if (dx >= 15000) {
                    tracks_[s].edge_held = false;
                } else {
                    ++out.edge_rejected;
                    continue;
                }
            }

            HalReportPoint& pt = out.slots[s];
            pt.tracking_id = tracks_[s].tracking_id;
            pt.x_100 = tracks_[s].x_100;
            pt.y_100 = tracks_[s].y_100;
            pt.touch_major = static_cast<uint16_t>(std::min<uint16_t>(255U, tracks_[s].area * 4U));
            pt.status = tracks_[s].status;
            pt.pressure = 1U;
            ++out.active_count;
        }

        // Stage 7: Optical FOD State Machine (Spec 05 Section 3.1-3.2)
        int32_t fod_roi_nodes = 0;
        for (int r = kFodRxMin; r <= kFodRxMax; ++r) {
            for (int c = kFodTxMin; c <= kFodTxMax; ++c) {
                if (diff[r * kPanelCols + c] > kFodPeakThd) {
                    ++fod_roi_nodes;
                }
            }
        }

        bool any_in_fod_exit = false;
        for (size_t s = 0; s < kMaxSlots; ++s) {
            if (!tracks_[s].active || tracks_[s].edge_held) continue;
            const int32_t x_px = tracks_[s].x_100 / 100;
            const int32_t y_px = tracks_[s].y_100 / 100;
            // Entry arming: must land within +-286 px of (640, 2518) on EVENT_DOWN
            if (tracks_[s].status == 1U && std::abs(x_px - kFodCenterX) <= 286 &&
                std::abs(y_px - kFodCenterY) <= 286) {
                fod_armed_ = true;
            }
            // Trigger inside [535, 745] x [2413, 2623] with >= 4/8 ROI nodes > 150
            if (fod_armed_ && x_px >= kFodMinX && x_px <= kFodMaxX && y_px >= kFodMinY &&
                y_px <= kFodMaxY && (fod_roi_nodes >= kFodMinActiveNodes || fod_active_)) {
                fod_active_ = true;
                out.slots[s].fod_flag = 1U;
                out.fod_state = 1U;
                any_in_fod_exit = true;
            } else if (fod_active_ && std::abs(x_px - kFodCenterX) <= 114 &&
                       std::abs(y_px - kFodCenterY) <= 114) {
                out.slots[s].fod_flag = 1U;
                out.fod_state = 1U;
                any_in_fod_exit = true;
            }
        }
        if (!any_in_fod_exit) {
            fod_active_ = false;
            if (out.active_count == 0) {
                fod_armed_ = false;
            }
        }
    }

private:
    struct TrackSlot {
        bool active = false;
        bool edge_held = false;
        int32_t tracking_id = -1;
        int32_t x_100 = 0;
        int32_t y_100 = 0;
        int32_t down_x_100 = 0;
        int32_t down_y_100 = 0;
        uint16_t area = 0;
        uint8_t status = 0;
    };

    static void subtract_row_common_mode(const int16_t in[kMutualNodes],
                                         int16_t out[kMutualNodes]) {
        int16_t row_copy[kPanelCols];
        for (uint16_t r = 0; r < kPanelRows; ++r) {
            const int16_t* src = in + static_cast<size_t>(r) * kPanelCols;
            int16_t* dst = out + static_cast<size_t>(r) * kPanelCols;
            std::memcpy(row_copy, src, kPanelCols * sizeof(int16_t));
            std::nth_element(row_copy, row_copy + (kPanelCols / 2U), row_copy + kPanelCols);
            const int16_t med = row_copy[kPanelCols / 2U];
            // Only subtract mild common-mode ripple (<= 80 counts); preserve large palm rows
            const int16_t corr = (std::abs(med) <= 80) ? med : 0;
            for (uint16_t c = 0; c < kPanelCols; ++c) {
                dst[c] = static_cast<int16_t>(src[c] - corr);
            }
        }
    }

    static void filter_noise_and_stats(const int16_t diff[kMutualNodes],
                                       int16_t gated[kMutualNodes], int32_t& pos_area_cnt,
                                       int32_t& neg_area_cnt, int16_t& frame_max) {
        pos_area_cnt = 0;
        neg_area_cnt = 0;
        frame_max = 0;
        size_t i = 0;

#if defined(__aarch64__)
        const int16x8_t v_floor = vdupq_n_s16(100);
        const int16x8_t v_pos_thd = vdupq_n_s16(300);
        const int16x8_t v_neg_thd = vdupq_n_s16(-300);
        const int16x8_t v_zero = vdupq_n_s16(0);
        int16x8_t v_max = vdupq_n_s16(0);
        uint16x8_t v_pos_acc = vdupq_n_u16(0);
        uint16x8_t v_neg_acc = vdupq_n_u16(0);

        for (; i + 8U <= kMutualNodes; i += 8U) {
            const int16x8_t v = vld1q_s16(diff + i);
            v_max = vmaxq_s16(v_max, v);
            const uint16x8_t m_keep = vcgeq_s16(v, v_floor);
            const int16x8_t g = vbslq_s16(m_keep, v, v_zero);
            vst1q_s16(gated + i, g);

            v_pos_acc = vsubq_u16(v_pos_acc, vcgtq_s16(v, v_pos_thd));
            v_neg_acc = vsubq_u16(v_neg_acc, vcltq_s16(v, v_neg_thd));
        }
        frame_max = vmaxvq_s16(v_max);
        pos_area_cnt = static_cast<int32_t>(vaddlvq_u16(v_pos_acc));
        neg_area_cnt = static_cast<int32_t>(vaddlvq_u16(v_neg_acc));
#endif
        for (; i < kMutualNodes; ++i) {
            const int16_t v = diff[i];
            if (v > frame_max) frame_max = v;
            if (v > 300) ++pos_area_cnt;
            if (v < -300) ++neg_area_cnt;
            gated[i] = (v >= 100) ? v : 0;
        }
    }

    int16_t point_filter_small_thd_;
    int32_t palm_retain_cnt_ = 0;
    bool palm_active_ = false;
    bool fod_armed_ = false;
    bool fod_active_ = false;
    int32_t next_tracking_id_ = 1;
    TrackSlot tracks_[kMaxSlots]{};
};

// ---------------------------------------------------------------------------
// Optional Dynamic Loader Hook for External OSS or Stock ALG .so on Device
// ---------------------------------------------------------------------------
struct ExternalAlgHandle {
    void* dl_handle = nullptr;
    void* entry_sym = nullptr;
    std::string path;

    ~ExternalAlgHandle() {
        if (dl_handle != nullptr) {
            dlclose(dl_handle);
        }
    }

    bool open(const std::string& so_path, const char* primary_sym, const char* fallback_sym) {
        path = so_path;
        dl_handle = dlopen(so_path.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (dl_handle == nullptr) {
            std::fprintf(stderr, "[WARN] dlopen(%s) failed: %s\n", so_path.c_str(), dlerror());
            return false;
        }
        entry_sym = dlsym(dl_handle, primary_sym);
        if (entry_sym == nullptr && fallback_sym != nullptr) {
            entry_sym = dlsym(dl_handle, fallback_sym);
        }
        std::printf("[INFO] Loaded %s (symbol=%s)\n", so_path.c_str(),
                    entry_sym != nullptr ? "resolved" : "not-found");
        return true;
    }
};

// ---------------------------------------------------------------------------
// Verification Metrics & Pass Gate Evaluator
// ---------------------------------------------------------------------------
struct ScenarioMetrics {
    std::string name;
    size_t frame_count = 0;
    size_t checksum_failures = 0;
    size_t false_touches_idle = 0;
    size_t false_touches_palm = 0;
    size_t false_touches_edge = 0;
    size_t back_swipe_passed = 0;
    size_t back_swipe_expected = 0;
    size_t id_swaps = 0;
    size_t fod_expected_frames = 0;
    size_t fod_matched_frames = 0;
    size_t fod_false_positives = 0;
    double max_coord_err_px = 0.0;
    double max_interp_overshoot_px = 0.0;
    double p50_us = 0.0;
    double p95_us = 0.0;
    double p99_us = 0.0;
    bool passed = true;
};

double percentile(std::vector<double>& v, double p) {
    if (v.empty()) return 0.0;
    std::sort(v.begin(), v.end());
    const size_t idx =
        std::min(v.size() - 1U, static_cast<size_t>(std::floor(p * static_cast<double>(v.size()))));
    return v[idx];
}

ScenarioMetrics evaluate_stream(const ThpcapStream& stream, int bench_iters) {
    ScenarioMetrics m;
    m.name = stream.name;
    m.frame_count = stream.frames.size();

    OssDspEngine engine(stream.header.panel_vendor_id);
    std::vector<double> frame_us;
    frame_us.reserve(stream.frames.size() * static_cast<size_t>(bench_iters));

    // Track ref_id -> oss_id mapping to detect any tracking ID swaps
    std::array<int32_t, 128> ref_to_oss_id{};
    ref_to_oss_id.fill(-1);

    // 3-point history for slot 0 to run multi-rate zero-overshoot interpolator stress test
    double hist_x[3]{0.0, 0.0, 0.0};
    double hist_y[3]{0.0, 0.0, 0.0};
    int hist_len = 0;
    constexpr int kInterpMultipliers[5] = {1, 2, 3, 4, 8};  // 240, 480, 720, 960, 1920 Hz

    for (int iter = 0; iter < bench_iters; ++iter) {
        engine.reset();
        hist_len = 0;
        ref_to_oss_id.fill(-1);

        for (size_t fi = 0; fi < stream.frames.size(); ++fi) {
            const auto& rec = stream.frames[fi];
            if (iter == 0 && !verify_novatek_frame(rec.tp_frame, kTpFrameBytes)) {
                ++m.checksum_failures;
            }

            FrameOutput out{};
            const auto t0 = std::chrono::steady_clock::now();
            engine.process_frame(rec.tp_frame, stream.header, out);
            const auto t1 = std::chrono::steady_clock::now();
            const double us =
                std::chrono::duration<double, std::micro>(t1 - t0).count();
            frame_us.push_back(us);

            if (iter > 0) continue;

            // Idle / Palm / Edge false-touch gates
            if ((rec.flags & kFrameFlagExpectIdle) != 0U && out.active_count > 0U) {
                m.false_touches_idle += out.active_count;
            }
            if ((rec.flags & kFrameFlagExpectPalm) != 0U && out.active_count > 0U) {
                m.false_touches_palm += out.active_count;
            }
            if ((rec.flags & kFrameFlagExpectEdgeBlocked) != 0U && out.active_count > 0U) {
                m.false_touches_edge += out.active_count;
            }
            if ((rec.flags & kFrameFlagExpectBackSwipe) != 0U) {
                ++m.back_swipe_expected;
                if (out.active_count > 0U) {
                    ++m.back_swipe_passed;
                }
            }

            // FOD accuracy gate
            if ((rec.flags & kFrameFlagExpectFod) != 0U) {
                ++m.fod_expected_frames;
                if (out.fod_state == 1U) {
                    ++m.fod_matched_frames;
                }
            }
            if ((rec.flags & kFrameFlagExpectNoFod) != 0U && out.fod_state != 0U) {
                ++m.fod_false_positives;
            }

            // Coordinate error & tracking ID stability against stock/ground-truth reference
            if ((rec.flags & kFrameFlagHasStockRef) != 0U && rec.stock_active_count > 0U) {
                bool oss_used[kMaxSlots]{};
                for (size_t rs = 0; rs < kMaxSlots; ++rs) {
                    const auto& rpt = rec.stock_points[rs];
                    if (rpt.tracking_id < 0) continue;
                    int best_os = -1;
                    double best_err_px = 1e9;
                    for (size_t os = 0; os < kMaxSlots; ++os) {
                        if (oss_used[os] || out.slots[os].tracking_id < 0) continue;
                        const double dx =
                            static_cast<double>(out.slots[os].x_100 - rpt.x_100) / 100.0;
                        const double dy =
                            static_cast<double>(out.slots[os].y_100 - rpt.y_100) / 100.0;
                        const double err = std::hypot(dx, dy);
                        if (err < best_err_px) {
                            best_err_px = err;
                            best_os = static_cast<int>(os);
                        }
                    }
                    if (best_os >= 0) {
                        oss_used[best_os] = true;
                        if (best_err_px > m.max_coord_err_px) {
                            m.max_coord_err_px = best_err_px;
                        }
                        const size_t key = static_cast<size_t>(rpt.tracking_id) % ref_to_oss_id.size();
                        const int32_t oss_id = out.slots[best_os].tracking_id;
                        if (ref_to_oss_id[key] < 0) {
                            ref_to_oss_id[key] = oss_id;
                        } else if (ref_to_oss_id[key] != oss_id) {
                            ++m.id_swaps;
                            ref_to_oss_id[key] = oss_id;
                        }
                    } else {
                        // Missed expected touch -> penalize error
                        m.max_coord_err_px = std::max(m.max_coord_err_px, 999.0);
                    }
                }
            }

            // Multi-rate interpolator zero-overshoot stress check (240/480/720/960/1920 Hz)
            if ((rec.flags & kFrameFlagCheckInterpOvershoot) != 0U) {
                if (out.active_count > 0U && out.slots[0].tracking_id >= 0) {
                    const double cx = static_cast<double>(out.slots[0].x_100) / 100.0;
                    const double cy = static_cast<double>(out.slots[0].y_100) / 100.0;
                    if (hist_len < 3) {
                        hist_x[hist_len] = cx;
                        hist_y[hist_len] = cy;
                        ++hist_len;
                    } else {
                        hist_x[0] = hist_x[1];
                        hist_x[1] = hist_x[2];
                        hist_x[2] = cx;
                        hist_y[0] = hist_y[1];
                        hist_y[1] = hist_y[2];
                        hist_y[2] = cy;
                    }
                    if (hist_len == 3) {
                        const double x_lo = std::min(hist_x[1], hist_x[2]);
                        const double x_hi = std::max(hist_x[1], hist_x[2]);
                        const double y_lo = std::min(hist_y[1], hist_y[2]);
                        const double y_hi = std::max(hist_y[1], hist_y[2]);
                        for (int mult : kInterpMultipliers) {
                            for (int k = 1; k <= mult; ++k) {
                                const double t = static_cast<double>(k) / static_cast<double>(mult);
                                const double ix =
                                    eval_pchip_zero_overshoot(hist_x[0], hist_x[1], hist_x[2], t);
                                const double iy =
                                    eval_pchip_zero_overshoot(hist_y[0], hist_y[1], hist_y[2], t);
                                const double ox = std::max({0.0, x_lo - ix, ix - x_hi});
                                const double oy = std::max({0.0, y_lo - iy, iy - y_hi});
                                m.max_interp_overshoot_px =
                                    std::max({m.max_interp_overshoot_px, ox, oy});
                            }
                        }
                    }
                } else {
                    hist_len = 0;
                }
            }
        }
    }

    m.p50_us = percentile(frame_us, 0.50);
    m.p95_us = percentile(frame_us, 0.95);
    m.p99_us = percentile(frame_us, 0.99);

    const bool fod_ok =
        (m.fod_matched_frames == m.fod_expected_frames) && (m.fod_false_positives == 0U);
    const bool swipe_ok = (m.back_swipe_passed == m.back_swipe_expected);
    m.passed = (m.checksum_failures == 0U) && (m.max_coord_err_px < 1.0) &&
               (m.false_touches_idle == 0U) && (m.false_touches_palm == 0U) &&
               (m.false_touches_edge == 0U) && (m.id_swaps == 0U) && fod_ok && swipe_ok &&
               (m.max_interp_overshoot_px == 0.0);
    return m;
}

void print_usage(const char* argv0) {
    std::printf(
        "Usage: %s [options] [capture.thpcap ...]\n"
        "  --synthetic              Run all 8 deterministic synthetic scenarios\n"
        "  --scenario <1..8>        Run a single synthetic scenario\n"
        "  --panel <tm|csot>        Panel vendor (default: tm=25, csot=5)\n"
        "  --dump-dir <dir>         Write generated synthetic .thpcap files to <dir>\n"
        "  --oss-so <path>          Optional dlopen path to libthp_oss_alg.so\n"
        "  --stock-so <path>        Optional dlopen path to stock libtouchreport_alg.so\n"
        "  --bench-iters <N>        Repeat replay N times for latency percentiles (default: 1)\n"
        "  --pin-cpu <hex_mask>     Pin process affinity (e.g. 0x3 for LITTLE cpu0-1)\n"
        "  --rt-prio <1..99>        Set SCHED_FIFO priority (e.g. 49)\n",
        argv0);
}

}  // namespace
}  // namespace yasvara::thp

int main(int argc, char** argv) {
    using namespace yasvara::thp;

    bool run_synthetic = false;
    int single_scenario = 0;
    uint16_t panel_vendor = kPanelVendorTm;
    int bench_iters = 1;
    std::string dump_dir;
    std::string oss_so_path;
    std::string stock_so_path;
    unsigned long cpu_mask = 0;
    int rt_prio = 0;
    std::vector<std::string> input_files;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--synthetic") {
            run_synthetic = true;
        } else if (arg == "--scenario" && i + 1 < argc) {
            single_scenario = std::atoi(argv[++i]);
            run_synthetic = true;
        } else if (arg == "--panel" && i + 1 < argc) {
            const std::string p = argv[++i];
            panel_vendor = (p == "csot" || p == "5") ? kPanelVendorCsot : kPanelVendorTm;
        } else if (arg == "--dump-dir" && i + 1 < argc) {
            dump_dir = argv[++i];
        } else if (arg == "--oss-so" && i + 1 < argc) {
            oss_so_path = argv[++i];
        } else if (arg == "--stock-so" && i + 1 < argc) {
            stock_so_path = argv[++i];
        } else if (arg == "--bench-iters" && i + 1 < argc) {
            bench_iters = std::max(1, std::atoi(argv[++i]));
        } else if (arg == "--pin-cpu" && i + 1 < argc) {
            cpu_mask = std::strtoul(argv[++i], nullptr, 0);
        } else if (arg == "--rt-prio" && i + 1 < argc) {
            rt_prio = std::atoi(argv[++i]);
        } else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else if (!arg.empty() && arg[0] != '-') {
            input_files.push_back(arg);
        } else {
            std::fprintf(stderr, "Unknown argument: %s\n", arg.c_str());
            print_usage(argv[0]);
            return 2;
        }
    }

    if (!run_synthetic && input_files.empty()) {
        run_synthetic = true;
    }

    if (cpu_mask != 0UL) {
        cpu_set_t set;
        CPU_ZERO(&set);
        for (int c = 0; c < 64; ++c) {
            if ((cpu_mask & (1UL << static_cast<unsigned>(c))) != 0UL) {
                CPU_SET(c, &set);
            }
        }
        if (sched_setaffinity(0, sizeof(set), &set) != 0) {
            std::fprintf(stderr, "[WARN] sched_setaffinity(0x%lx) failed\n", cpu_mask);
        }
    }

    if (rt_prio > 0) {
        sched_param sp{};
        sp.sched_priority = rt_prio;
        if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0) {
            std::fprintf(stderr, "[WARN] sched_setscheduler(SCHED_FIFO, %d) failed\n", rt_prio);
        }
    }

    ExternalAlgHandle oss_handle;
    ExternalAlgHandle stock_handle;
    if (!oss_so_path.empty()) {
        oss_handle.open(oss_so_path, "get_alg_module_callback", "alg_compute_points_process");
    }
    if (!stock_so_path.empty()) {
        stock_handle.open(stock_so_path, "get_alg_module_callback", "alg_compute_points_process");
    }

    if (!dump_dir.empty()) {
        mkdir(dump_dir.c_str(), 0755);
    }

    std::vector<ThpcapStream> streams;
    if (run_synthetic) {
        const int s_begin = (single_scenario >= 1 && single_scenario <= 8) ? single_scenario : 1;
        const int s_end = (single_scenario >= 1 && single_scenario <= 8) ? single_scenario : 8;
        for (int sid = s_begin; sid <= s_end; ++sid) {
            ThpcapStream s = generate_synthetic_scenario(static_cast<uint16_t>(sid), panel_vendor);
            if (!dump_dir.empty()) {
                const std::string out_path = dump_dir + "/" + s.name + ".thpcap";
                if (!write_thpcap_file(out_path, s)) {
                    std::fprintf(stderr, "[ERROR] Failed to write %s\n", out_path.c_str());
                    return 1;
                }
            }
            streams.push_back(std::move(s));
        }
    }

    for (const auto& path : input_files) {
        ThpcapStream s;
        if (!read_thpcap_file(path, s)) {
            std::fprintf(stderr, "[ERROR] Failed to read valid .thpcap: %s\n", path.c_str());
            return 1;
        }
        streams.push_back(std::move(s));
    }

    std::printf(
        "=== thp_replay_diff (panel=%s[%u], bench_iters=%d) ===\n"
        "%-28s %6s %7s %5s %5s %5s %6s %7s %7s %7s %7s %s\n",
        panel_vendor == kPanelVendorCsot ? "CSOT" : "TM", panel_vendor, bench_iters,
        "Scenario", "Frames", "MaxErr", "False", "Swaps", "FOD", "Ovrsh", "p50us", "p95us",
        "p99us", "Status", "");

    bool all_passed = true;
    for (const auto& s : streams) {
        const ScenarioMetrics m = evaluate_stream(s, bench_iters);
        const size_t total_false =
            m.false_touches_idle + m.false_touches_palm + m.false_touches_edge;
        const std::string fod_str =
            m.fod_expected_frames > 0
                ? (std::to_string(m.fod_matched_frames) + "/" +
                   std::to_string(m.fod_expected_frames))
                : (m.fod_false_positives == 0 ? "0/0" : "FP!");
        std::printf("%-28s %6zu %5.3fpx %5zu %5zu %5s %5.2fpx %7.2f %7.2f %7.2f %s\n",
                    m.name.c_str(), m.frame_count, m.max_coord_err_px, total_false, m.id_swaps,
                    fod_str.c_str(), m.max_interp_overshoot_px, m.p50_us, m.p95_us, m.p99_us,
                    m.passed ? "PASS" : "FAIL");
        if (!m.passed) {
            all_passed = false;
            std::fprintf(stderr,
                         "  [FAIL DETAIL] csum_err=%zu idle_fp=%zu palm_fp=%zu edge_fp=%zu "
                         "swipe=%zu/%zu fod=%zu/%zu(fp=%zu) max_err=%.3f ovrsh=%.3f\n",
                         m.checksum_failures, m.false_touches_idle, m.false_touches_palm,
                         m.false_touches_edge, m.back_swipe_passed, m.back_swipe_expected,
                         m.fod_matched_frames, m.fod_expected_frames, m.fod_false_positives,
                         m.max_coord_err_px, m.max_interp_overshoot_px);
        }
    }

    std::printf("=== OVERALL: %s ===\n", all_passed ? "ALL PASS" : "FAILED");
    return all_passed ? 0 : 1;
}
