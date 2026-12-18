# Spec 04 — `libtouchreport_alg.so` Peak Detection, Connected Domains, Centroid & Tracking

- **Target Device**: Xiaomi POCO F7 (`onyx`, SM8735 / Snapdragon 8s Gen 4, ARM64-v8.2-A NEON)
- **Panel Profile**: `o10u_nova_csot_thp_config.ini` (`ini_file_version = 2025-03-12-001`, Novatek `ic_vendor_id = 5`, CSOT OLED, `18 × 39` mutual-cap matrix = `702` nodes, `57` self-cap nodes, `1280 × 2772` display, `super_resolution = 100` → `0..127999` × `0..277199`)
- **Primary Reference Binary**: `libtouchreport_alg.so` (`THP_BUILD_VERSION = 2024.07.30-0001-0001`), cross-checked against `libtouchreport_hal.so`
- **Scope**: Clean-room specification of the core touch coordinate pipeline in `thp_oss` — from filtered mutual/self-capacitance differential frame to final multi-touch `hal_report_piont_t` array, with complete `.ini` parameter mapping and ARM64 NEON vectorization kernels.

---

## 1. End-to-End Pipeline Architecture (`alg_compute_points_core`)

### 1.1 Context & Buffer Layout

`alg_pass_hwinfo_core` allocates a single `0x84ce8`-byte (`543,976` bytes) zero-initialized algorithm context (`alg_ctx`, stored at `DAT_001942d0`). All config parameters parsed by `alg_read_config_param_core` reside in a global config struct anchored at `cfg_base = 0x001937bc`, referenced via `alg_ctx->cfg` (`*(void **)(alg_ctx + 0x40)`).

| `alg_ctx` Offset | Type / Size | Role |
|---|---|---|
| `+0x10` | `int32_t` | `tx_num` (`hal_col_num = 39`, note: `alg_init_param` maps `col` → `+0x10`, `row` → `+0x14`) |
| `+0x14` | `int32_t` | `rx_num` (`hal_row_num = 18`) |
| `+0x18` / `+0x1c` | `int32_t[2]` | `major_res` / `minor_res` (ordered display resolution × `resolution_factor`) |
| `+0x20` / `+0x24` | `int32_t[2]` | `x_res_scaled = 128000`, `y_res_scaled = 277200` |
| `+0x2c` | `int32_t` | `resolution_factor` (`super_resolution = 100`) |
| `+0x30..+0x32` | `uint8_t[3]` | `x_flip` (`0`), `y_flip` (`0`), `xy_flip` (`0`) |
| `+0x34` / `+0x38` | `float[2]` | Node pitch: `x_pitch = major_res / (tx - 1)`, `y_pitch = minor_res / (rx - 1)` |
| `+0x40` | `alg_cfg_t*` | Pointer to parsed `.ini` config block (`cfg_base = 0x001937bc`) |
| `+0x48` | `int16_t[3600]` | **Active filtered diff matrix** `diff_filt[rx * tx_num + tx]` (noise-gated by `filter_noise`) |
| `+0x1c68` | `int16_t[3600]` | **Previous-frame diff matrix** `diff_prev[rx * tx_num + tx]` |
| `+0x3888` | `int16_t[3600]` | **Pre-noise-gate raw diff matrix** `diff_raw[rx * tx_num + tx]` (used by centroid & defer filters) |
| `+0x70c8` | `int16_t[...]` | Raw mutual-cap frame copied from IC packet (`parse_data_package`) |
| `+0xe41a` / `+0x104ec` | `int16_t[...]` | Self-cap RX/TX raw and secondary self-cap arrays |
| `+0x31df0` | `domain_t[32]` | Connected domains array (stride `0x300` = `768` bytes, count at `+0x47288`) |
| `+0x3ddf0` | `block_t[32]` | Peak-derived touch blocks (stride `0x138` = `312` bytes, count at `+0x472a0`) |
| `+0x404f0` | `peak_t[32]` | Positive MC peaks (stride `0x38` = `56` bytes, count at `+0x41c10`, max `31`) |
| `+0x412f0` | `peak_t[32]` | Negative MC peaks (stride `0x38` = `56` bytes, count at `+0x41c14`, max `31`) |
| `+0x41c18..+0x41c3c` | `int32_t[10]` | Frame max/min peak `(rx, tx, val)`, positive/negative area counts (`+0x41c30`, `+0x41c34`) |
| `+0x41c4c..+0x41c4d` | `uint8_t[2]` | Hold-state hysteresis active flag (`+0x41c4c`) and edge-hold flag (`+0x41c4d`) |
| `+0x47278` | `int32_t*` | `domain_label_map[rx * tx]` (heap-allocated in `memory_init`, values `1..32`) |
| `+0x47290` | `int32_t*` | `block_label_map[rx * tx]` (values `1..12` for body, `101..112` for peak seed) |
| `+0x532c8` | `track_slot_t[12]` | Raw tracking state & 40-frame ring buffer per slot (stride `0x1ff0` = `8176` bytes) |
| `+0x6b208` | `uint64_t` | Active finger bitmask (bits `0..11`) |
| `+0x6b210` / `+0x6b214` | `int32_t[2]` | `cur_finger_cnt` / `last_finger_cnt` |
| `+0x6b21c` | `uint8_t` | `has_pending_delay_finger` (forces domain/peak stage execution even if `mc_peak_cnt == 0`) |
| `+0x6b220` | `report_hist_t[12]` | Post-filter reported history per slot (stride `0x1f60` = `8032` bytes) |

### 1.2 Exact Stage Execution Order

`alg_compute_points_process` wraps `alg_compute_points_core`, followed by FOD, edge-filter, palm notify, doze check, and finally `alg_report_point_process` emits `hal_report_piont_t[]`.

```text
Raw IC Frame (frame_data_t)
  │
  ├─► 0. FOD / Resume Baseline Guard (alg_fod_get_poweron_base)
  ├─► 1. parse_data_package()         ── Copy MC/SC buffers, frame counter, scan rate, flags
  ├─► 2. get_base_delta()             ── Subtract baseline (or pass-through when use_diff_frame=1)
  ├─► 3. alg_threshold_check_core()   ── Adaptive LGM / game / glove / water threshold selection
  ├─► 4. Pre-filtering & Signal Conditioning
  │      ├─ [use_diff_frame == 1 (onyx)]:
  │      │    row_noise_diff_filter() [ic_vendor_id==5] → global_diff_gaussian_filter()
  │      │    → sc_diff_iir_filter() → delta_iir_filter()
  │      └─ [use_diff_frame == 0]:
  │           raw_noise_filter() → synaptics_noise_reduce() → brightness_noise_filter()
  │           → global_diff_gaussian_filter() → sc_diff_iir_filter() → delta_iir_filter()
  │           → (after peak/env check) base_compensate()
  ├─► 5. search_mc_peak_point()       ── 3×3 local maxima/minima + dynamic hold hysteresis
  ├─► 6. search_sc_peak_point() → sc_diff_min_max() → touch_environment_check()
  ├─► 7. raw_normalize_check() → water_sts_check() → water_node_simulate() → diff_bending_filter()
  ├─► 8. palm_process(ctx, stage=0)   ── Pre-domain palm / big-area detection
  ├─► 9. filter_noise(diff, tx, rx, filter_noise=100) → filter_water_noise_by_sc()
  │
  ├─► [IF mc_peak_cnt > 0 OR has_pending_delay_finger != 0]:
  │     ├─ 10. filter_peak_by_touchthd(ctx, 32)  ── Sort peaks desc, break equal-value adjacent ties
  │     ├─ 11. search_connected_domain(ctx)      ── 8-connected BFS flood-fill (diff > domain_noise)
  │     ├─ 12. palm_process(ctx, stage=1)        ── Post-domain palm classification
  │     ├─ 13. match_peak_with_domain(ctx)       ── Assign each positive peak to its BFS domain
  │     ├─ 14. domain_merge_process(ctx)         ── Merge peakless/satellite domains
  │     ├─ 15. float_proc(ctx)                   ── Floating-ground / projection split (disabled: float_proc_en=0)
  │     ├─ 16. check_domain_shape(ctx)           ── 4-axis two-finger blob split (TX/RX/POSI/NEG)
  │     ├─ 17. search_block_from_peak(ctx)       ── Peak-seeded block growth & island_th merging
  │     ├─ 18. findout_peak(ctx)                 ── Finalize block bboxes, peak seeds, edge/corner sums, spilt_block()
  │     ├─ 19. caculate_coordinates(ctx)         ── Weighted centroid (super_resolution=100) + caculate_angle()
  │     ├─ 20. mapping_axis(ctx)                 ── Edge/border bias compensation (0..127999, 0..277199)
  │     └─ 21. [optional] mark_insufficient_sens_block(ctx)
  │
  ├─► 22. abnormity_process(ctx)      ── Flying-line / ghost / water-film anomaly guards
  ├─► 23. process_finger(ctx)         ── Hungarian (Kuhn-Munkres) ID matching across 12 slots
  ├─► 24. alg_check_glove_status(ctx)
  ├─► 25. curve_smooth(ctx)           ── Point defer filters, down/up debounce, IIR, Kalman, Jitter, raw_to_report()
  ├─► 26. backup_last_info(ctx)       ── Snapshot diff_prev, block history, finger count
  └─► 27. alg_input_report(ctx)       ── Populate 12-slot internal report table (0xb0 stride)
            │
            ▼ (caller: alg_compute_points_process)
          fod_check_report() → alg_edge_filter_check() → palm_check_notify_process()
            │
            ▼ (caller: alg_report_point_process)
          hal_report_piont_t[10] (56 bytes each, max 10 active fingers)
```

### 1.3 Output ABI: `hal_report_piont_t` (56 Bytes)

Verified from `alg_report_point_process` (`DAT_00185900`, stride `0xe * 4 = 0x38` bytes) and `libtouchreport_hal.so` (`hal_report_init` / `hal_finger_event_report`):

```c
typedef enum {
    HAL_EVENT_DOWN = 0,   // mapped from internal alg_input_report status == 1
    HAL_EVENT_MOVE = 1,   // mapped from internal alg_input_report status == 2
    HAL_EVENT_UP   = 2,   // mapped from internal alg_input_report status == 0
} hal_event_type_t;

typedef struct __attribute__((packed)) {
    int32_t tool_type;    // +0x00: 0 = BTN_TOOL_FINGER, 1 = stylus
    int32_t x;            // +0x04: 0 .. 127999 (display_x_resolution * super_resolution - 1)
    int32_t y;            // +0x08: 0 .. 277199 (display_y_resolution * super_resolution - 1)
    int32_t id;           // +0x0c: finger slot ID 0..9 (-1 when unused)
    int32_t major;        // +0x10: ellipse major axis (from fitting_ellipse, scaled)
    int32_t minor;        // +0x14: ellipse minor axis (from fitting_ellipse, scaled)
    int32_t orientation;  // +0x18: ellipse angle in degrees (-90..90)
    int32_t pressure;     // +0x1c: peak/weighted pressure (v1 HAL forces ABS_MT_PRESSURE = 1)
    int32_t area;         // +0x20: active node count in block
    int32_t reserved[4];  // +0x24..+0x30: stylus tilt_x, tilt_y, hover, flags
    int32_t event_type;   // +0x34: 0 = DOWN, 1 = MOVE, 2 = UP
} hal_report_piont_t;     // sizeof == 0x38 (56 bytes); max 10 fingers (slots 0..9)
```

> **Note**: Internally `alg_input_report` maintains 12 slots (`0..11`, stride `0xb0 = 176` bytes at `DAT_001ce868`, total count at `+0x930` / `DAT_001cf198`), while `alg_report_point_process` packs active slots up to 11 iterations (`10 < iVar9` break) and `hal_finger_event_report` strictly enforces `id <= 9` (`if (9 < iVar1) return;`) for 10-finger Linux Input MT Protocol B reporting.

---

## 2. Peak Detection (`search_mc_peak_point`, `filter_peak_by_touchthd`, `findout_peak`)

Peak detection is split across three coordinated stages:

### 2.1 Stage A — 3×3 Local Maxima & Hold Hysteresis (`search_mc_peak_point`)

1. **Dynamic Threshold & Touch-Hold Hysteresis**:
   - Base positive threshold: `peak_thd = cfg->mc_peak_thd` (`220`); negative threshold: `neg_thd = cfg->mc_neg_peak_thd` (`-220`).
   - If low-sensitivity mode flag `param_2 & 1` is set (`cfg + 0x600`), both thresholds halve (`peak_thd >>= 1`, clamped to `>= 100`; `neg_thd >>= 1`, clamped to `<= -100`).
   - **Touch-Hold Hysteresis State Machine** (`DAT_001cf1d8` confirm counter, `DAT_001cf1dc` hold timer, `alg_ctx + 0x41c4c` hold active flag):
     - While `last_finger_cnt > 0`, if an active tracked finger has persisted for at least `ic_rate / 2` frames (`ic_rate / 4` in game mode) and its peak sits in the hysteresis band `touch_up_threshold < peak < touch_up_threshold_max` (`220 < peak < 300`), the confirm counter increments (`+1`, or `+2` if already in hold state) up to `uVar24 = 6` (or `1`/`3` on panel edges).
     - Once confirmed, `hold_active = 1` and `hold_timer = 5 * uVar24` frames. While `hold_active == 1` (and `max_diff <= 700` and `last_finger_cnt > 0`), the effective peak threshold drops by `step = (touch_up_threshold_max - touch_up_threshold_min) >> 2` (`(300 - 150) >> 2 = 37`):
       - Interior hold: `peak_thd = mc_peak_thd - step` (`220 - 37 = 183`).
       - Edge hold (`+0x41c4d == 1`): `peak_thd = touch_up_threshold_min - step` (`150 - 37 = 113`).
     - In `process_finger`, the same `hold_active` flag lowers the active finger lift threshold `touch_up_thd` by `step` (`220 - 37 = 183` interior, `150 - 37 = 113` edge), preventing micro-lifts when holding a finger lightly.
     - In glove mode (`cfg + 0x233 == 1`), hysteresis is bypassed and `peak_thd = mc_peak_thd`, `neg_thd = -mc_peak_thd`.

2. **3×3 8-Neighbor Local Extrema Test**:
   - Scans `diff_filt` (`alg_ctx + 0x48`) over `rx ∈ [0, 17]`, `tx ∈ [0, 38]` (702 nodes).
   - For each node `(rx, tx)` with value `v`:
     - Tracks frame global maximum `(max_rx, max_tx, max_val)` and global minimum `(min_rx, min_tx, min_val)`.
     - Counts area metrics: `pos_area_cnt += (v > mc_area_thd)` (`300`), `neg_area_cnt += (v < mc_neg_area_thd)` (`-300`).
     - **Positive Peak Condition**: `v >= peak_thd` AND `v >= diff[rx+dr, tx+dc]` for all in-bounds `(dr, dc) ∈ {-1, 0, +1}^2 \ {(0,0)}`.
     - **Negative Peak Condition**: `v <= neg_thd` AND `v <= diff[rx+dr, tx+dc]` for all in-bounds 8-neighbors.
     - Up to **31** positive peaks (`alg_ctx + 0x404f0`, stride `0x38`) and **31** negative peaks (`alg_ctx + 0x412f0`, stride `0x38`) are recorded, storing `(rx, tx, val, orig_val, valid=1, id, active=1, is_edge)` where `is_edge = (rx == 0 || rx == rx_num-1 || tx == 0 || tx == tx_num-1)`.

### 2.2 Stage B — Sorting & Minimum Peak Separation (`filter_peak_by_touchthd`)

1. **Descending Peak Sort**: Sorts `pos_peaks[0..mc_peak_cnt-1]` by `val` descending (in-place `O(N^2)` swap on `0x38`-byte entries).
2. **Equal-Value Adjacent Tie-Breaking (Minimum Separation `L1 < 2`)**:
   - Because the 3×3 test uses `>=` (non-strict), a flat 2-node plateau produces two adjacent peaks with identical `val`.
   - For consecutive sorted peaks with `val[k] == val[k-1]` and Manhattan distance `|rx_a - rx_b| + |tx_a - tx_b| < 2`:
     - Computes the mean of positive 4-connected neighbors (plus self) for each peak: `mean_a = sum_pos_4n(a) / cnt_a`, `mean_b = sum_pos_4n(b) / cnt_b`.
     - Marks the lower-mean peak inactive (`active = 0` at offset `+0x32`).
3. **Weak Satellite Suppression (TDDI / multi-finger guard)**:
   - On TDDI panels (`ic_vendor_id == 4`), suppresses weaker peaks within Manhattan distance `< 5` (or `< 7` under high noise) when `weak_val < 301 && 2 * weak_val < strong_val`.

### 2.3 Stage C — Block Finalization & Edge/Corner Energy (`findout_peak` & `spilt_block`)

Despite its name, `findout_peak` runs **after** `search_block_from_peak` has populated `block_label_map` (`alg_ctx + 0x47290`, where `label ∈ 1..12` marks body nodes and `label > 100` marks `100 + block_id` peak seeds):

1. Initializes 32 `block_t` records (`alg_ctx + 0x3ddf0`, stride `0x138`) with `min_tx = min_rx = INT_MAX`, `max_tx = max_rx = 0`.
2. Scans `block_label_map[rx * tx_num + tx]`:
   - Maps `bid = (label > 100) ? (label - 100) : label` (for `1 <= bid <= 12`).
   - Accumulates `block[bid-1].node_cnt` (`+0x20`), `block[bid-1].diff_sum` (`+0x24`), bounding box `[min_tx, min_rx, max_tx, max_rx]` (`+0x00..+0x0c`).
   - When `label > 100`, records peak value (`+0x28`, falling back to `diff_raw` if `diff_filt == 0`), `(peak_tx, peak_rx)` (`+0x2c..+0x30`), and owning `domain_id` (`+0x3c`).
3. Calls `spilt_block(ctx)`: checks if a low-speed edge touch split across frames (`cur_blocks < prev_blocks` and `< 6` blocks) has >= 2 previous blocks overlapping `>= 50%` of their nodes with the merged block, compacting valid blocks.
4. **Border Ring Sums**: Scans outer rings (`tx ∈ {0, 1, tx_num-2, tx_num-1}` and `rx ∈ {0, 1, rx_num-2, rx_num-1}`) for nodes `>= edge_area_peak_thd` (`100`) to populate outer/inner border counts & sums (`+0x58..+0x78`), plus corner-specific ring sums for corner touch compensation and edge rejection.

---

## 3. Connected Domains, Blob Splitting & Noise Rejection

### 3.1 8-Connected BFS Flood-Fill (`search_connected_domain`)

- **Threshold**: `diff_filt[rx, tx] > domain_noise` (`cfg + 0x195`, value `100` in `o10u_nova_csot_thp_config.ini`).
- **Connectivity**: 8-connected neighbor table (`dx[8]` at `0x10ea90`, `dy[8]` at `0x10eab0`: `{(-1,-1),(0,-1),(1,-1),(-1,0),(1,0),(-1,1),(0,1),(1,1)}`).
- **Limits**: Up to `32` domains (`alg_ctx + 0x31df0`, stride `0x300` bytes); stack-allocated BFS queue `auStack_1c2a0` bounded by `rx_num * tx_num` (`702`).
- **Per-Domain Attributes**:
  - Bounding box `[min_tx, min_rx, max_tx, max_rx]` (`+0x00..+0x0c`), `node_cnt` (`+0x10`), `width = max_tx - min_tx + 1`, `height = max_rx - min_rx + 1`, `domain_id = 1..32` (`+0x1c`).
  - **Edge/Corner Flags** (`+0xf4` `is_edge_domain`, `+0xf5` `is_corner_domain`): finds the row/column with the maximum active node count; if it lies on border `0` or `max-1`, marks `is_edge_domain = 1` and tests whether both adjacent border spans cover `>= width-1` and `>= height-1` to flag `is_corner_domain = 1`.
  - Optional principal-axis diameter, perpendicular thickness, fill ratio `area / d_max^2`, and orientation `atan2(dy, dx) * 57.29579` when `cfg + 0x5c4 == 1`.

### 3.2 Peak-Domain Association & Merging (`match_peak_with_domain`, `domain_merge_process`)

- `match_peak_with_domain`: Iterates all active positive peaks; if `domain_label_map[peak_rx, peak_tx] == domain_id`, appends the peak index to `domain.peak_indices[]` (`+0x20`), sets its bit in `domain.peak_mask` (`+0xa0`), increments `domain.peak_cnt` (`+0xa8`), and tracks the domain's strongest and weakest peak values and coordinates.
- `domain_merge_process`: Handles domains with `peak_cnt == 0` (e.g., shoulder lobes separated by a 1-node noise dip below `domain_noise` or suppressed by `filter_peak_by_touchthd`), merging small satellite domains into adjacent peak-bearing domains and re-running `match_peak_with_domain`.

### 3.3 Splitting Merged Two-Finger Blobs (`check_domain_shape` & `search_block_from_peak`)

When two fingers approach within ~8–12 mm, their capacitive footprints merge into a single 8-connected domain with either 2 peaks or a single elongated saddle plateau.

1. **`check_domain_shape` (4-Axis Saddle / Valley Splitting)**:
   - Evaluates domains exceeding single-finger size/elongation criteria along **four candidate cut axes**:
     - `SPLIT_TX`: vertical cut along TX columns
     - `SPLIT_RX`: horizontal cut along RX rows
     - `SPLIT_POSI`: `+45°` diagonal cut
     - `SPLIT_NEG`: `-45°` diagonal cut
   - For each candidate cut line separating two lobes `(A, B)`, computes valley-to-peak ratios (`valley_sum / min(lobe_sum)` and `valley_max / min(lobe_max)`) and compares against the `shape_check` thresholds:
     - **Global gate**: `sep_thd_min = 0.39`, `sep_thd_sum = 1.1`, `sep_thd_max = 1.1`.
     - **Co-axial (same row/col)**: default `(0.30, 0.30)` (`sep_cox_deft_sum/max`), standard `(0.60, 0.72)` (`sep_cox_sum/max`).
     - **Orthogonal RX/TX**: normal `(0.52, 0.59)` (`sep_rxtx_sum/max`), thumb `(0.45, 0.50)` (`sep_rxtx_thmb_sum/max`).
     - **Diagonal (`SPLIT_POSI`/`SPLIT_NEG`)**: normal `(0.40, 0.45)` (`sep_diag_sum/max`), thumb `(0.35, 0.39)` (`sep_diag_thmb_sum/max`), special `(0.42, 0.38)` (`sep_diag_spec_sum/max`).
   - If the valley ratio satisfies the split threshold for the winning axis, `check_domain_shape` partitions `domain_label_map` along the minimum-energy valley line and synthesizes/splits peaks so each finger yields an independent domain.

2. **`search_block_from_peak` (Peak-Seeded Block Growth & `island_th` Merge)**:
   - Uses 8-connectivity in normal mode (`local_3a6c = 8`) or 4-connectivity in water/special mode (`cfg + 0x341 == 1`).
   - Checks peak pairs sharing a domain via `peak_merge_check_near_diff` and `cfg->island_th` (`200`, `cfg + 0x19d`): if the saddle node between two peaks does **not** dip by at least `island_th` below the weaker peak (and they are not confirmed as distinct fingers by `multi_finger_detect`), the weaker peak is merged into the stronger peak's block.
   - Otherwise, grows independent `block_label_map` regions (`1..12`, with seed nodes marked `100 + id`) by BFS/watershed assignment to the nearest/highest-gradient peak, capping total blocks at 12 (`alg_ctx + 0x472a0`).

### 3.4 Rejecting Thin, Noisy & Small Domains (`point_filter_defer`)

Runs in `curve_smooth` on newly landed (`status == 1`) slots before touch-down confirmation. Uses `point_filter.point_filter` and `point_filter.abnormal_point_filter` thresholds:

1. **Single-Column / Small-Area Weak Domain Rejection**:
   - Rejects (defers by `1` frame, clearing active bit and setting `status = 0`) any interior peak (`0 < tx < tx_num-1`, `0 < rx < rx_num-1`) where:
     - `(min_tx == max_tx && area < 4 && peak_val < point_filter_small_thd [400])`, OR
     - `(area == 1 && peak_val < point_filter_thd [500])`.
2. **Multi-Peak Tail / Shoulder Ghost Rejection (`defer = 2` frames)**:
   - Computes dynamic threshold `dyn_thd = min(point_filter_thd [500], (point_filter_coef [4] * frame_max_diff) / 10)` (raised to `point_filter_big_thd = 650` near panel edges `rx < 1 || rx > rx_num-2 || tx < 2 || tx > tx_num-3`).
   - Compares the candidate peak against other peaks in the same frame within `|Δrx| < 3` or `|Δtx| < 3` (with `peak_val < 2/3 * other_peak`). If TX-neighbor ratios exceed `tail_abnormal_coef_{min,middle,max}` (`7/10, 8/10, 9/10`), or if `area >= point_filter_area_max (7)` with `peak_val < 500`, or `area <= 4` with `peak_val < point_filter_small_thd (400)`, defers the point by `2` frames.
3. **Negative-Dip / Noise-Floor Rejection**:
   - Checks the 4-connected raw neighbors of `(peak_tx, peak_rx)` in `diff_raw`; if any neighbor `< abnormal_value (-100)`, sets `defer = 1` (gated by `get_syna_nf_noise_status` on Synaptics/Novatek).
4. **Thin Elongated Strip Rejection** (non-Novatek/non-Goodix fallback):
   - Rejects strips with `Δtx >= abnormal_point_delta_tx_middle (5)` and `Δrx < abnormal_point_delta_rx_middle (3)` and `peak_val < abnormal_point_value (500)`, or `Δtx >= 6 && Δrx < 4` near edges.

---

## 4. Weighted Centroid, Edge Bias Compensation & Contact Geometry

### 4.1 Weighted Centroid Formula (`caculate_coordinates`)

For each finalized block `b ∈ [0, block_cnt - 1]` with bounding box `[min_tx, max_tx] × [min_rx, max_rx]`:

1. **Reduce-Level Selection** (`reduce_level`):
   - Default: `reduce_level = cfg->coor_cal_reduce_level` (`25`, `cfg + 0x141`).
   - In game mode (`cfg + 0x113 != 0`), if `long_block_judge` detects an elongated or hollow block (`width/height >= 5/3` for `h>=3`, `>= 5/2` for `h>=2`, symmetric for `height/width`, or `area >= 10 && 100 * area / (w * h) < 61`), `reduce_level` is elevated to `cfg->filter_noise` (`100`) to sharpen the centroid core.
   - In water mode (`cfg + 0x341 == 1`), `reduce_level = (cfg->filter_noise * 3) >> 1` (`150`).

2. **1-Node Expanded Halo Accumulation**:
   - Iterates over the expanded window:
     $$tx \in [\max(0, \text{min\_tx}-1),\; \min(\text{tx\_num}-1, \text{max\_tx}+1)], \quad rx \in [\max(0, \text{min\_rx}-1),\; \min(\text{rx\_num}-1, \text{max\_rx}+1)]$$
   - A node `idx = rx * tx_num + tx` is included if:
     - `block_label_map[idx] == bid` or `block_label_map[idx] == bid + 100`, **OR**
     - `block_label_map[idx] == 0` AND `diff_raw[idx] > reduce_level` AND at least one 4-connected neighbor belongs to `bid` (or `bid + 100`).
   - Using the **pre-noise-gate** `diff_raw` buffer (`alg_ctx + 0x3888`) preserves sub-`filter_noise` skirt gradients (between `25` and `100`) for sub-pixel accuracy:
     $$w_i = \max\!\big(0,\; \text{diff\_raw}[i] - \text{reduce\_level}\big)$$
     $$X_{\text{raw}} = \frac{\sum_i \big(w_i \cdot R_f \cdot M_x[i]\big)}{\sum_i w_i}, \qquad Y_{\text{raw}} = \frac{\sum_i \big(w_i \cdot R_f \cdot M_y[i]\big)}{\sum_i w_i}$$
     where:
     - $R_f = \text{resolution\_factor} = \text{super\_resolution} = 100$ (`alg_ctx + 0x2c`).
     - $M_x[i] = \text{default\_mapping\_x}[i]$ (18 rows × 39 cols: `{34, 106, 177, 248, ..., 1171, 1246}`, step `71 px`, outer inset `34 px` from `0` and `1280`).
     - $M_y[i] = \text{default\_mapping\_y}[i]$ (18 rows × 39 cols: `{35, 106, 177, 248, ..., 2662, 2738}`, step `71 px`, outer inset `35 px` / `34 px` from `0` and `2772`).
   - Also accumulates `weighted_node_cnt` (`+0x98`) and `weighted_diff_sum` (`+0x9c`).
   - Applies `x_flip`, `y_flip`, `xy_flip` (all `0` on `onyx`), rounds `+ 0.5f`, and clamps to integer coordinates:
     $$x \in [0,\; 127999], \qquad y \in [0,\; 277199]$$

### 4.2 Edge / Border Bias Compensation (`mapping_axis`)

Because `default_mapping_x` starts at `34` and ends at `1246` (and `default_mapping_y` starts at `35` and ends at `2738`), a pure weighted centroid can never reach `0` or `127999`/`277199` at the physical screen borders. `mapping_axis` runs immediately after `caculate_coordinates` using the `edge_limit` parameters (all pre-multiplied by `R_f = 100` in `alg_read_config_param_core`):

- `B = cfg_lcd_base_edge * 100 = 25600`
- `X_L = cfg_lcd_x_l_edge * 100 = 7000`, `X_R = cfg_lcd_x_r_edge * 100 = 7000`
- `K_XL = cfg_k_x_l_edge * 100 = 51000`, `K_XR = cfg_k_x_r_edge * 100 = 51000`
- `Y_U = cfg_lcd_y_u_edge * 100 = 7200`, `Y_D = cfg_lcd_y_d_edge * 100 = 7200`
- `W = 128000`, `H = 277200`

1. **X-Axis Linear Border Stretch** (gain $K_X / B = 510 / 256 \approx 1.992\times$):
   - **Left border** (`x < X_L`, i.e., `x < 7000`):
     $$\Delta_x = \min\!\left(X_L - 1,\; \left\lfloor \frac{K_{XL} \cdot (X_L - x)}{B} \right\rfloor\right), \qquad x' = X_L - \Delta_x - 1$$
     *Verification*: At the outermost TX center `x = 3400`, $\Delta_x = \lfloor 51000 \times 3600 / 25600 \rfloor = 7171 \to \text{clamped to } 6999 \implies x' = 7000 - 6999 - 1 = \mathbf{0}$.
   - **Right border** (`x > W - X_R`, i.e., `x > 121000`):
     $$\Delta_x = \min\!\left(X_R - 1,\; \left\lfloor \frac{K_{XR} \cdot (x - (W - X_R))}{B} \right\rfloor\right), \qquad x' = (W - X_R) + \Delta_x$$
     *Verification*: At the outermost TX center `x = 124600`, $\Delta_x = \lfloor 51000 \times 3600 / 25600 \rfloor = 7171 \to \text{clamped to } 6999 \implies x' = 121000 + 6999 = \mathbf{127999}$.

2. **Y-Axis Quadratic Border Stretch** (implemented directly in `mapping_axis` with `B = 25600`; note `cfg_k_y_u/d_edge` are parsed but unused in this formula):
   - **Top border** (`y < Y_U`, i.e., `y < 7200`, let $d = Y_U - y$):
     $$\Delta_y = \min\!\left(Y_U - 1,\; \left\lfloor \frac{(B + 8d) \cdot d}{B} \right\rfloor\right), \qquad y' = Y_U - \Delta_y$$
     *Verification*: At the outermost RX center `y = 3500`, $d = 3700$, $\Delta_y = \lfloor (25600 + 29600) \times 3700 / 25600 \rfloor = 7978 \to \text{clamped to } 7199 \implies y' = 7200 - 7199 = 1$ (and clean-room `thp_oss` should subtract `1` symmetrically like X: `Y_U - delta_y - 1` to reach exact `0`).
   - **Bottom border** (`y > H - Y_D`, i.e., `y > 270000`, let $d = y - (H - Y_D)$):
     $$\Delta_y = \min\!\left(Y_D - 1,\; \left\lfloor \frac{(B + 8d) \cdot d}{B} \right\rfloor\right), \qquad y' = (H - Y_D) + \Delta_y$$
     *Verification*: At the outermost RX center `y = 273800`, $d = 3800$, $\Delta_y = \lfloor (25600 + 30400) \times 3800 / 25600 \rfloor = 8312 \to \text{clamped to } 7199 \implies y' = 270000 + 7199 = \mathbf{277199}$.

### 4.3 Major, Minor, Orientation, Pressure & Area (`caculate_angle`, `cal_edge_coordinate`, `fitting_ellipse`)

1. **Normalized Patch**: `caculate_angle` normalizes `diff_filt[rx, tx] / block.peak_val` into a `float32` patch using 8-wide NEON `SCVTF` + divide.
2. **Sub-Node Contour Extraction (`cal_edge_coordinate`)**:
   - Scans each column `tx` and row `rx` of the block bbox, finds the slice maximum `m` at index `idx_max`, integrates normalized mass above/below `idx_max` to synthesize two boundary points `(idx_max + 0.5 - sum_lo - 0.5*m, idx_max + 0.5 + 0.5*m + sum_hi)`, and emits valid contour pairs `(cx[k], cy[k])` where `m > 0.9` or span ratio `> 0.6`.
3. **2nd-Moment PCA Ellipse Fit (`fitting_ellipse`)**:
   - Computes contour centroid $(\bar{u}, \bar{v})$ and second central moments $M_{uu} = \sum (u_k - \bar{u})^2$, $M_{vv} = \sum (v_k - \bar{v})^2$, $M_{uv} = \sum (u_k - \bar{u})(v_k - \bar{v})$.
   - **Orientation**:
     $$\theta = \frac{1}{2} \arctan\!\left(\frac{2 M_{uv}}{M_{vv} - M_{uu}}\right) \;\; (+ \tfrac{\pi}{2}\text{ if } M_{vv} > M_{uu} \land \theta < 0,\; - \tfrac{\pi}{2}\text{ if } M_{vv} > M_{uu} \land \theta > 0)$$
     Stored in degrees: `orientation = (int)(theta * 180.0f / 3.1415927f)` (`+0x84`).
   - **Eigenvalues & Axes**:
     $$\lambda_{\pm} = \frac{M_{uu} + M_{vv}}{2} \pm \frac{1}{2}\sqrt{4 M_{uv}^2 + (M_{uu} - M_{vv})^2}$$
     $$\text{major} = \left\lfloor 1.2 \cdot Y_U \cdot \sqrt{\lambda_+ / N} + 0.5 \right\rfloor, \qquad \text{minor} = \left\lfloor 1.2 \cdot X_L \cdot \sqrt{\lambda_- / N} + 0.5 \right\rfloor$$
     Stored at `+0x8c` (`major`), `+0x90` (`minor`), and aspect ratio `major / minor` at `+0x94`.
4. **Area & Pressure**:
   - `area`: active node count `block.node_cnt` (`+0x20`).
   - `pressure`: `block.peak_val` (`+0x28`, or weighted diff sum `+0x9c`); note that `libtouchreport_hal.so` v1 forces `ABS_MT_PRESSURE = 1` on Linux evdev while preserving `peak_val`/`area` for gesture/FOD/edge filters.

---

## 5. Multi-Touch ID Tracking, Debounce & Smoothing

### 5.1 Hungarian (Kuhn-Munkres) Multi-Touch Matching (`process_finger`)

`process_finger` tracks up to **12 internal slots** (`0..11`, bitmask at `alg_ctx + 0x6b208`; top 10 reported to HAL):

1. **Cold Start (`active_mask == 0`)**:
   - Every candidate block whose `peak_val > touch_down_threshold` (`300`, optionally overridden by hot-area callback) is assigned sequentially to slots `0, 1, ...` with `status = 1` (DOWN).
2. **Active Frame Matching (`active_mask != 0 && block_cnt > 0`)**:
   - **Square Bipartite Matrix**: Dimension $N = \max(\text{active\_slots}, \text{valid\_blocks}) \le 12$, padded with sentinel cost `-4000 * R_f = -400000`.
   - **Bounding-Box Overlap Pre-Lock** (normal mode): If a candidate block's `[min_tx..max_tx, min_rx..max_rx]` overlaps an existing slot's previous bounding box (with velocity-dependent margin `0` to `4` nodes based on `moving_speed_th * dt_ms`), the candidate records `overlap_slot_id` (`koutput + 0x180`) to bypass the distance gate even on sudden jumps.
   - **Velocity-Extrapolated Prediction**: For tracks with `frame_cnt >= 4`, if previous-step displacement `>= 50 * R_f` (`5000`, i.e., `50 px`) and `last_finger_cnt <= 3`, the expected position is linearly extrapolated by $2/3$:
     $$\hat{p}_k = p_{k-1} + \frac{2}{3}(p_{k-1} - p_{k-2})$$
   - **Edge Weight (Negative Cost) Matrix** $W[i][j]$ between track $i$ and candidate $j$:
     - Maximum allowed jump radius `max_dis`:
       - If previous speed `>= flying_line_th` (`20 * 100 = 2000`): `max_dis = min(12.0 * speed, max_fly_th_per_frame_min * dt_ms)`.
       - Else: `max_dis = min((max_fly_th_per_frame_min + max_fly_th_per_frame_max) / 2, max_fly_th_per_frame_min * dt_ms)` (`max_fly_th_per_frame_min = 18000`, `max_fly_th_per_frame_max = 48000`).
     - Directional cross-product penalty: $D_{\text{dir}} = \sqrt{|(\hat{x}_i - x_j) \cdot \Delta y_i + (y_j - \hat{y}_i) \cdot \Delta x_i|}$.
     - Total edge weight:
       $$W[i][j] = \begin{cases} -\text{dist}(\hat{p}_i, p_j) - D_{\text{dir}} & \text{if } \text{dist} + D_{\text{dir}} \le \text{max\_dis} \;\lor\; \text{overlap\_slot\_id}[j] == i \\ -400000 & \text{otherwise} \end{cases}$$
   - **Kuhn-Munkres (Hungarian) Solver**: Runs $O(N^3)$ BFS alternating-tree augmentation (`DAT_001ce708..DAT_001ce784`, slack initialized to `0x7ffffff`) to find the globally optimal maximum-weight (minimum total distance + direction penalty) assignment.
   - **State Transitions**:
     - **Matched** track $i \leftrightarrow$ candidate $j$: if `peak_val > touch_up_thd` (`220`, or `183`/`113` under hold hysteresis), slot transitions to `status = 2` (MOVE); otherwise transitions to `status = 0` (UP).
     - **Unmatched existing track $i$**: transitions to `status = 0` (UP).
     - **Unmatched candidate $j$**: if `peak_val > touch_down_thd` (`300`), allocated to the lowest free slot `0..11` with `status = 1` (DOWN).

### 5.2 Touch-Down & Touch-Up Debounce (`down_delay_filter_process`, `up_filter_process`)

1. **Touch-Down Debounce (`judge_down_delay_or_filter`, `get_down_confirm_count`, `down_delay_filter_process`)**:
   - Base delay frames: `skip_first_frame_num = 1` (`cfg + 0xea`), doubled in glove mode (`<< (glove_mode == 1)`), plus `1` → default `2` frames (`confirm_cnt = 2`).
   - **Zero-Delay Fast Path (`confirm_cnt = 0`)**: Immediately reports DOWN on frame 1 (zero added latency!) when **any** of the following hold:
     - `one_point_edge_judge` triggers on a single-finger edge gesture (`edge_gesture_optimize_en = 1`, `edge_pixel = 100`, `edge_value = 360`, `edge_channel = 6`).
     - A strong interior touch satisfies `peak_val > center_value (400)` AND `area > center_area (7)` AND `Δtx < center_channel (10)` AND spans at least `3×2` or `2×3` nodes.
     - Single-finger rapid rise where a node in the bbox already had `diff_prev > diff_cur / 3` and `diff_cur > mc_peak_thd (220)`.
   - **Weak / Noisy Touch Deferral**: `judge_down_delay_or_filter` inspects `remedy_*` thresholds (`remedy_value_min=400`, `remedy_value_middle=500`, `remedy_value_max=650`, `remedy_delta_tx_middle=5`, `remedy_delta_tx_max=6`, `remedy_delta_rx_min=2`) and self-cap RX confirmation (`sc_diff > sc_touch_thd / 2`); if a candidate fails remedy checks, `down_delay_filter_process` suppresses reporting while setting `has_pending_delay_finger = 1` (`alg_ctx + 0x6b21c`) until confirmed or dropped.

2. **Touch-Up Debounce (`get_up_confirm_count`, `up_filter_process`)**:
   - Default `up_confirm_count = 0` on non-TDDI OLED (`ic_vendor_id = 5`), unless overridden by a hot-area zone callback (`hot_area_enable = 2`).
   - When `up_confirm_count > 0`, a slot transitioning to `status = 0` holds its last coordinates as `status = 2` (MOVE) for `up_confirm_count` frames before emitting UP, preventing accidental tap-breaks during brief capacitive dips.

### 5.3 Coordinate Smoothing Stack (`curve_smooth`)

Active flags in `o10u_nova_csot_thp_config.ini`: `coor_iir_en = 1`, `kalman_filter_smooth_en = 1`, `jitter_filter_en = 1` (`ai_predict_en = 0`, `alpha_filter_en = 0`, `kalman_predict_en = 0`).

#### Stage 1 — Speed-Adaptive IIR Pre-Filter (`coor_iir`)
- On `status == 1` (DOWN): initializes `iir_x = x`, `iir_y = y`.
- On `status == 2` (MOVE): computes weight $\alpha_{\text{iir}} \in [0, 100]$ from `get_iir_param` (returns `0` for first 2 frames or fast motion; up to `40` at low speed `speed_level < 31`):
  $$x_{\text{iir}} = \frac{(100 - \alpha_{\text{iir}}) \cdot x + \alpha_{\text{iir}} \cdot x_{\text{iir,prev}}}{100}$$

#### Stage 2 — 4-State Adaptive Strong-Tracking Kalman Filter (`kalman_filter_smooth`)
Decoupled 2D constant-velocity Kalman filter with state $\mathbf{x}_k = [x_k, v_{x,k}, y_k, v_{y,k}]^T$, transition matrix $F = \text{diag}\!\left(\begin{bmatrix}1 & 1 \\ 0 & 1\end{bmatrix}, \begin{bmatrix}1 & 1 \\ 0 & 1\end{bmatrix}\right)$, observation $H = \begin{bmatrix}1 & 0 & 0 & 0 \\ 0 & 0 & 1 & 0\end{bmatrix}$, measurement noise $R = I_2$:
1. **Init (`status == 1`)**: $\mathbf{x}_0 = [x_0, 0, y_0, 0]^T$, $P_0 = \text{diag}(10, 2, 10, 2)$, $q_0 = 0.01$, $\lambda_0 = 1.0$.
2. **Predict**:
   $$\hat{\mathbf{x}}_{k|k-1} = F \mathbf{x}_{k-1}, \qquad P_{k|k-1} = \lambda_{k-1} \cdot (F P_{k-1} F^T) + 0.125 \cdot Q_k$$
   where $Q_k = \text{diag}(q_k, q_k/10, q_k, q_k/10)$.
3. **Update**:
   - Innovation $\mathbf{e}_k = \mathbf{z}_k - H \hat{\mathbf{x}}_{k|k-1}$.
   - Scalarized 2×2 Kalman gains for X and Y: $K_{x,0} = \frac{P_{00}}{P_{00} + R_x}$, $K_{x,1} = \frac{P_{10}}{P_{00} + R_x}$ (and identically for Y with $P_{22}, P_{32}, R_y$).
   - $\mathbf{x}_k = \hat{\mathbf{x}}_{k|k-1} + K \mathbf{e}_k$, $P_k = (I - KH) P_{k|k-1}$.
4. **Adaptive Process Noise (`update_Qk`) & Forgetting Factor (`update_lamda`)**:
   - `get_kalman_para` selects `(q_div, lamda_div)` dynamically from speed history (`speed_level` over last 3 frames, edge/game/noise state, hot-area multiplier) spanning:
     - `q_div ∈ [finger_kalman_q_div_min (25), finger_kalman_q_div_max (5000)]`
     - `lamda_div ∈ [finger_kalman_lamda_div_min (100), finger_kalman_lamda_div_max (20000)]`
   - Adaptive $q_k$:
     $$q_k = \frac{\sqrt{\|\mathbf{p}_k - \mathbf{p}_{k-1}\|_2 \cdot \|\mathbf{e}_k\|_2}}{q_{\text{div}}}$$
   - Adaptive fading factor $\lambda_k$ (EWMA residual variance $\bar{e}^2_k = (e_k^2 + 0.95 \bar{e}^2_{k-1}) / 1.95$):
     $$\lambda_k = \text{clamp}\!\left(\text{slew}_{[-0.10, +0.02]}\!\left(\frac{\bar{e}^2_{x,k} - (q_k + R_x^2) + \bar{e}^2_{y,k} - (q_k + R_y^2)}{(FPF^T)_{00} + (FPF^T)_{22}} \cdot \frac{1}{\lambda_{\text{div}}}\right),\; 1.0,\; 1.6\right)$$
   - *Clean-room Note*: Because `alpha_filter_en = 0` and `kalman_filter_smooth_en = 1`, `thp_oss` should implement this exact 4-state adaptive Kalman filter as the primary smoother; a One-Euro filter ($f_{c,\min}, \beta$) may be exposed only as an optional diagnostic fallback mode.

#### Stage 3 — Multi-State Circular Deadzone Jitter Filter (`jitter_filter`, `get_lock_dis`, `jitter_filter_move`)
Eliminates sub-pixel stationary tremor while preserving crisp drag responsiveness using a dynamic circular deadzone radius `lock_dis` (all `.ini` values scaled by `R_f = 100`):

| State | Normal Mode (`lock_dis`) | Game Mode (`lock_dis`) | Trigger Condition |
|---|---|---|---|
| **Initial Press Lock** | `3200` (`32 px`) | `1500` (`15 px`) | `is_first_locked == 1` and `frame_cnt < first_jitter_stable_frame (18)` (+`500` during frames `0..5` in normal mode) |
| **Post-Stable Lock** | `1000` (`10 px`) | `500` (`5 px`) | `is_first_locked == 1` and `frame_cnt >= 18` |
| **Big-Thumb Lock** | `7500` (`75 px`) | `7500` (`75 px`) | `area >= big_thumb_area_thd (23)` (halved to `3750` after `18` frames) |
| **Active Move Deadzone** | `300` (`3 px`) | `200..600` (`2..6 px`) | `is_first_locked == 0` (unlocked & moving); scaled `1.5×`/`2×` under charger/noise |
| **Slow Lift Lock** | `3000` (`30 px`) | `3000` (`30 px`) | `finger_slow_up_judge == 2` (`1500` when `== 1`) to stop lift-off drift |

- **Deadzone Pull-Out Law (`jitter_filter_move`)**:
  - Computes Euclidean distance $d = \|p_{\text{in}} - p_{\text{last}}\|_2$ (with offset subtraction once unlocked to avoid a step jump when breaking out of the initial deadzone).
  - If $d \le \text{lock\_dis}$: holds `p_out = p_last` (with a tiny `R_f / 10 = 10` micro-creep on single-finger slow drift when unlocked).
  - If $d > \text{lock\_dis}$: pulls `p_out` toward `p_in` by `d - lock_dis`:
    $$r = \left\lfloor \frac{100 \cdot \text{lock\_dis}}{d} \right\rfloor, \qquad p_{\text{out}} = p_{\text{in}} - \left\lfloor \frac{r \cdot (p_{\text{in}} - p_{\text{last}})}{100} \right\rfloor$$
    On first breakout (`is_first_locked: 1 → 0`), saves `(dx_offset, dy_offset)` to seamlessly compensate subsequent frames.

---

## 6. Complete `.ini` Parameter Mapping (`o10u_nova_csot_thp_config.ini`)

All `alg_cfg` offsets are relative to `cfg_base = 0x001937bc` (`alg_ctx->cfg` at `alg_ctx + 0x40`). Values marked `(×100)` are multiplied by `super_resolution = 100` during `alg_read_config_param_core`.

| `.ini` Section & Key | `alg_cfg` Offset | `o10u_nova_csot` Value | Runtime Value | Consuming Function |
|---|---:|---:|---:|---|
| `project_infor.super_resolution` | `alg_ctx + 0x2c` | `100` | `100` | `caculate_coordinates`, `alg_read_config_param_core` |
| `project_infor.use_diff_frame` | `+0xa8` | `1` | `true` | `alg_compute_points_core` |
| `project_infor.ic_vendor_id` | `+0xb5` | `5` (Novatek) | `5` | `alg_compute_points_core`, `row_noise_diff_filter` |
| `hw.hal_row_num` / `hal_col_num` | `alg_ctx + 0x14/0x10` | `18` / `39` | `18` / `39` | All matrix scans (`702` nodes) |
| `hw.display_x_resolution` / `y` | `alg_ctx + 0x20/0x24` | `1280` / `2772` | `128000` / `277200` (×100) | `caculate_coordinates`, `mapping_axis` |
| `threshold1.filter_noise` | `+0x18d` | `100` | `100` | `filter_noise`, `caculate_coordinates` |
| `threshold1.domain_noise` | `+0x195` | `100` | `100` | `search_connected_domain` |
| `threshold1.skip_first_frame_num` | `+0xea` | `1` | `1` | `get_down_confirm_count` |
| `threshold1.coor_cal_reduce_level` | `+0x141` | `25` | `25` | `caculate_coordinates` |
| `threshold1.mc_peak_thd` | `+0x16d` | `220` | `220` | `search_mc_peak_point` |
| `threshold1.mc_neg_peak_thd` | `+0x175` | `-220` | `-220` | `search_mc_peak_point` |
| `threshold1.sc_touch_thd` | `+0x179` | `200` | `200` | `search_sc_peak_point`, `judge_down_delay_or_filter` |
| `threshold3.touch_down_threshold` | `+0x1a9` | `300` | `300` | `process_finger` |
| `threshold3.touch_up_threshold` | `+0x1b9` | `220` | `220` | `process_finger`, `search_mc_peak_point` |
| `threshold3.touch_up_threshold_max` | `+0x1bd` | `300` | `300` | `search_mc_peak_point` (hysteresis band) |
| `threshold3.touch_up_threshold_min` | `+0x1c1` | `150` | `150` | `search_mc_peak_point` (edge hold floor) |
| `threshold3.island_th` | `+0x19d` | `200` | `200` | `search_block_from_peak` (peak merge) |
| `big_area_param.mc_area_thd` / `neg` | `+0x185` / `+0x189` | `300` / `-300` | `300` / `-300` | `search_mc_peak_point` |
| `edge.edge_area_peak_thd` | `+0x1a1` | `100` | `100` | `findout_peak` (border ring sums) |
| `edge_limit.cfg_lcd_base_edge` | `+0x3f7` | `256` | `25600` (×100) | `mapping_axis` |
| `edge_limit.cfg_lcd_x_l/r_edge` | `+0x3fb` / `+0x3ff` | `70` / `70` | `7000` / `7000` (×100) | `mapping_axis`, `fitting_ellipse` |
| `edge_limit.cfg_k_x_l/r_edge` | `+0x403` / `+0x407` | `510` / `510` | `51000` / `51000` (×100) | `mapping_axis` |
| `edge_limit.cfg_lcd_y_u/d_edge` | `+0x40b` / `+0x40f` | `72` / `72` | `7200` / `7200` (×100) | `mapping_axis`, `fitting_ellipse` |
| `shape_check.sep_thd_{min,sum,max}` | compiled/shape tbl | `0.39, 1.1, 1.1` | `0.39, 1.1, 1.1` | `check_domain_shape` |
| `shape_check.sep_{cox,rxtx,diag}_*` | compiled/shape tbl | `0.30..0.72` | `0.30..0.72` | `check_domain_shape` (4-axis split) |
| `point_filter.point_filter_coef` | `+0x4b7` | `4` | `4` | `point_filter_defer` |
| `point_filter.point_filter_area_max` | `+0x4bb` | `7` | `7` | `point_filter_defer` |
| `point_filter.point_filter_small_thd` | `+0x4c7` | `400` | `400` | `point_filter_defer` |
| `point_filter.point_filter_thd` | `+0x4cb` | `500` | `500` | `point_filter_defer` |
| `point_filter.point_filter_big_thd` | `+0x4cf` | `650` | `650` | `point_filter_defer` |
| `point_filter.abnormal_value` | `+0x4b3` | `-100` | `-100` | `point_filter_defer` |
| `point_filter.skip_first_frame.*` | `+0x44f..+0x467` | `en=1, px=100, val=360/400` | `px=10000` (×100) | `get_down_confirm_count` |
| `point_filter.function_en.*` | `+0x145..+0x15d` | `iir=1, kf=1, jitter=1` | `1, 1, 1` | `curve_smooth` |
| `point_filter.kalman_filter.*` | `+0x2f0..+0x2fc` | `λ:100..20000, q:25..5000` | raw ints | `get_kalman_para`, `kalman_filter_smooth` |
| `jitter.first_jitter_lock_dis` / `game` | `+0x280` / `+0x284` | `32` / `15` | `3200` / `1500` (×100) | `get_lock_dis` |
| `jitter.first_jitter_stable_frame` | `+0x294` / `+0x29c` | `18` / `18` | `18` / `18` | `get_lock_dis` |
| `jitter.stable_jitter_lock_dis` / `game` | `+0x2a0` / `+0x2a4` | `10` / `5` | `1000` / `500` (×100) | `get_lock_dis` |
| `jitter.up_jitter_lock_dis` | `+0x2ac` | `30` | `3000` (×100) | `get_lock_dis` |
| `jitter.big_thumb_lock_dis` / `area` | `+0x2b0` / `+0x2b4` | `75` / `23` | `7500` (×100) / `23` | `get_lock_dis` |
| `jitter.move_jitter_lock_dis` | `+0x2b8` | `3` (min `2`, max `6`) | `300` (×100) | `get_lock_dis` |
| `flying_param.max_fly_th_per_frame*` | `+0x55d..+0x565` | `180 / 200 / 480` | `18000 / 20000 / 48000` | `process_finger` (Hungarian gate) |
| `mapping.default_mapping_x` / `y` | `DAT_00193fc0/c8` | `702` `int32_t` LUT | `702` entries each | `caculate_coordinates` |

---

## 7. ARM64 NEON Vectorization Blueprint (SM8735 / Cortex-X4 & A720)

The `18 × 39` (`702`-node) matrix is small enough to reside entirely in L1d cache (`1,404` bytes for `int16_t` diff, `2,808` bytes each for `mapping_x/y`). Padding each row to `40` elements (`5` × `int16x8_t` vectors, `80` bytes/row) with a 1-element `INT16_MIN` (or `INT16_MAX` for negative peaks) sentinel border eliminates **all** interior boundary branches.

### 7.1 NEON 3×3 Local Maxima Scan (`search_mc_peak_point` / `findout_peak`)

Process 8 columns (`int16x8_t`) per iteration across rows `r = 0..17` using a 3-row sliding pointer `(prev_row, curr_row, next_row)` padded with `INT16_MIN` sentinels:

```c
#include <arm_neon.h>
#include <stdint.h>

// Padded matrix: (RX + 2) rows x 48 cols (aligned to 16B; col 0 and col TX+1 = INT16_MIN)
// Returns positive peaks (val >= peak_thd and val >= all 8 neighbors) and tracks global max.
int neon_find_peaks_3x3(const int16_t *__restrict padded_diff, // stride = 48
                        int rx_num, int tx_num, int16_t peak_thd,
                        peak_t *__restrict out_peaks, int max_peaks,
                        int16_t *out_max_val) {
    const int stride = 48;
    const int16x8_t v_thd = vdupq_n_s16(peak_thd);
    int16x8_t v_gmax = vdupq_n_s16(INT16_MIN);
    int peak_cnt = 0;

    // Bitmask weights for extracting 8 lanes into a uint8_t mask in 2 instructions
    static const uint16_t kBitWeights[8] = {1, 2, 4, 8, 16, 32, 64, 128};
    const uint16x8_t v_bits = vld1q_u16(kBitWeights);

    for (int r = 0; r < rx_num; ++r) {
        const int16_t *p_top = padded_diff + (r + 0) * stride + 1;
        const int16_t *p_mid = padded_diff + (r + 1) * stride + 1;
        const int16_t *p_bot = padded_diff + (r + 2) * stride + 1;

        for (int c = 0; c < tx_num; c += 8) {
            // Unaligned loads are single-cycle on Cortex-X4/A720 within L1d
            int16x8_t tl = vld1q_s16(p_top + c - 1);
            int16x8_t tc = vld1q_s16(p_top + c);
            int16x8_t tr = vld1q_s16(p_top + c + 1);

            int16x8_t ml = vld1q_s16(p_mid + c - 1);
            int16x8_t mc = vld1q_s16(p_mid + c);
            int16x8_t mr = vld1q_s16(p_mid + c + 1);

            int16x8_t bl = vld1q_s16(p_bot + c - 1);
            int16x8_t bc = vld1q_s16(p_bot + c);
            int16x8_t br = vld1q_s16(p_bot + c + 1);

            v_gmax = vmaxq_s16(v_gmax, mc);

            // Max of all 8 neighbors in 7 vmaxq_s16 instructions (tree-reduced for ILP)
            int16x8_t m_top = vmaxq_s16(vmaxq_s16(tl, tc), tr);
            int16x8_t m_bot = vmaxq_s16(vmaxq_s16(bl, bc), br);
            int16x8_t m_lr  = vmaxq_s16(ml, mr);
            int16x8_t m_8n  = vmaxq_s16(vmaxq_s16(m_top, m_bot), m_lr);

            // Peak condition: (mc >= peak_thd) && (mc >= m_8n)
            uint16x8_t cmp = vandq_u16(vcgeq_s16(mc, v_thd), vcgeq_s16(mc, m_8n));
            uint16_t mask = vaddvq_u16(vandq_u16(cmp, v_bits));

            // Mask off tail lanes past tx_num (for c=32..38, valid lanes = 7)
            if (c + 8 > tx_num) {
                mask &= (uint16_t)((1u << (tx_num - c)) - 1u);
            }

            while (mask && peak_cnt < max_peaks) {
                int lane = __builtin_ctz(mask);
                mask &= (uint16_t)(mask - 1);
                int col = c + lane;
                out_peaks[peak_cnt++] = (peak_t){
                    .rx = r, .tx = col, .val = p_mid[col],
                    .is_edge = (r == 0 || r == rx_num - 1 || col == 0 || col == tx_num - 1),
                    .active = 1
                };
            }
        }
    }
    *out_max_val = vmaxvq_s16(v_gmax);
    return peak_cnt;
}
```

- **Performance**: `18 rows × 5 vector iterations = 90` loop iterations total (~1,100 instructions, **< 0.4 µs** on a Cortex-A720 @ 2.0 GHz, vs. ~12 µs scalar with 8-way nested border checks).

### 7.2 NEON Weighted Centroid Accumulation (`caculate_coordinates`)

Inside a block's 1-node-expanded bounding box `[tx0..tx1] × [rx0..rx1]` (typically `5×5` to `8×8` nodes), precompute a `uint8_t mask[idx]` (`0xFF` if node belongs to `bid` or is a valid 4-adjacent halo node, else `0x00`), then vectorize 4 nodes per step (`int32x4_t` / `float32x4_t`) matching `caculate_coordinates`'s exact `float32` accumulation:

```c
void neon_accumulate_centroid(const int16_t *__restrict diff_raw,
                              const uint8_t *__restrict block_mask,
                              const int32_t *__restrict map_x,
                              const int32_t *__restrict map_y,
                              int tx_num, int rx0, int rx1, int tx0, int tx1,
                              int16_t reduce_level, int32_t res_factor,
                              float *out_x, float *out_y,
                              int32_t *out_wsum, int32_t *out_cnt) {
    const int32x4_t v_red  = vdupq_n_s32((int32_t)reduce_level);
    const int32x4_t v_zero = vdupq_n_s32(0);
    const int32x4_t v_rf   = vdupq_n_s32(res_factor);

    float32x4_t acc_x = vdupq_n_f32(0.0f);
    float32x4_t acc_y = vdupq_n_f32(0.0f);
    int32x4_t   acc_w = vdupq_n_s32(0);
    int32x4_t   acc_n = vdupq_n_s32(0);

    for (int r = rx0; r <= rx1; ++r) {
        int base = r * tx_num;
        int c = tx0;
        for (; c + 4 <= tx1 + 1; c += 4) {
            int idx = base + c;
            // Load 4 int16 diffs and widen to int32x4
            int16x4_t d16 = vld1_s16(diff_raw + idx);
            int32x4_t d32 = vmovl_s16(d16);

            // Load 4 mask bytes -> 0xFFFFFFFF / 0x00000000 per lane
            uint32_t m4;
            __builtin_memcpy(&m4, block_mask + idx, 4);
            uint8x8_t  m8  = vreinterpret_u8_u32(vdup_n_u32(m4));
            uint16x8_t m16 = vmovl_u8(m8);
            uint32x4_t m32 = vmovl_u16(vget_low_u16(m16));
            uint32x4_t active = vtstq_u32(m32, m32); // non-zero -> all 1s

            // w = active ? max(0, diff - reduce_level) : 0
            int32x4_t w = vmaxq_s32(vsubq_s32(d32, v_red), v_zero);
            w = vandq_s32(w, vreinterpretq_s32_u32(active));

            int32x4_t w_scaled = vmulq_s32(w, v_rf);
            int32x4_t mx = vld1q_s32(map_x + idx);
            int32x4_t my = vld1q_s32(map_y + idx);

            acc_x = vaddq_f32(acc_x, vcvtq_f32_s32(vmulq_s32(w_scaled, mx)));
            acc_y = vaddq_f32(acc_y, vcvtq_f32_s32(vmulq_s32(w_scaled, my)));
            acc_w = vaddq_s32(acc_w, w);
            acc_n = vsubq_s32(acc_n, vreinterpretq_s32_u32(active)); // active is -1
        }
        // Scalar tail for remaining 1..3 columns
        for (; c <= tx1; ++c) {
            int idx = base + c;
            if (!block_mask[idx]) continue;
            int32_t w = diff_raw[idx] - reduce_level;
            if (w < 0) w = 0;
            int32_t ws = w * res_factor;
            acc_x = vsetq_lane_f32(vgetq_lane_f32(acc_x, 0) + (float)(ws * map_x[idx]), acc_x, 0);
            acc_y = vsetq_lane_f32(vgetq_lane_f32(acc_y, 0) + (float)(ws * map_y[idx]), acc_y, 0);
            acc_w = vsetq_lane_s32(vgetq_lane_s32(acc_w, 0) + w, acc_w, 0);
            acc_n = vsetq_lane_s32(vgetq_lane_s32(acc_n, 0) + 1, acc_n, 0);
        }
    }

    int32_t wsum = vaddvq_s32(acc_w);
    *out_wsum = wsum;
    *out_cnt  = vaddvq_s32(acc_n);
    if (wsum > 0) {
        float inv_w = 1.0f / (float)wsum;
        *out_x = vaddvq_f32(acc_x) * inv_w;
        *out_y = vaddvq_f32(acc_y) * inv_w;
    } else {
        *out_x = 0.0f;
        *out_y = 0.0f;
    }
}
```

- **Overflow Guard**: Maximum `w_scaled * map_y` is `(4095 * 100) * 2738 ≈ 1.12 × 10^9 < INT32_MAX (2.14 × 10^9)`, so `vmulq_s32` is overflow-safe for 12-bit Novatek diff frames (matching `libtouchreport_alg.so`'s `NEON_scvtf` path). For >12-bit synthetic inputs, promote `w_scaled` and `map_x/y` to `float32x4_t` before `vfmaq_f32`.

---

## 8. Verification & Acceptance Criteria

1. **Bit-Exact NEON vs. Scalar Parity**: Replay 1,000 captured/synthetic `18 × 39` frames through both scalar and NEON `search_mc_peak_point` and `caculate_coordinates`; assert `0` peak mismatches and `|Δx|, |Δy| <= 1` (`0.01 px`) across all blocks.
2. **Edge Reachability**: Place synthetic 3×3 Gaussian fingers centered on `(tx=0, rx=0)` and `(tx=38, rx=17)`; verify `mapping_axis` outputs exact `(0, 0)` (or `(0, 1)` in strict legacy Y mode) and `(127999, 277199)`.
3. **Two-Finger Merge/Split Sweep**: Sweep two Gaussian fingers (`peak = 600`) from `2.0` to `4.5` node separation along TX, RX, `+45°`, and `-45°`; verify `check_domain_shape` splits cleanly into 2 distinct blocks once valley ratios drop below `sep_rxtx_sum=0.52` / `sep_diag_sum=0.40`.
4. **Noise & Small-Domain Rejection**: Inject single-node spikes (`peak = 390`, `area = 1`) and 1-column thin streaks (`peak = 380`, `area = 3`); verify `point_filter_defer` suppresses them with zero false `HAL_EVENT_DOWN` emissions.
5. **10-Finger Crossing & Debounce**: Simulate 10 simultaneous fingers with 2 crossing trajectories at `240 Hz`; verify Kuhn-Munkres preserves all 10 IDs without swaps, `get_down_confirm_count` achieves `0`-frame latency for strong touches (`peak > 400`, `area > 7`), and stationary jitter stays locked within `32 px` (`15 px` game mode) on landing and `3 px` during drag.
6. **Latency Budget**: Full `alg_compute_points_core` (stages 1–27) executes in **< 150 µs** P99 on SM8735 little/mid cores (`cpu_mask = 3`), maintaining >10× headroom at `480 Hz` (`2.08 ms` period).
