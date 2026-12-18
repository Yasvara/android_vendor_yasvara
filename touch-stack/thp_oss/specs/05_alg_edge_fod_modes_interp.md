# Tahap 3 Spec C: `libtouchreport_alg.so` Edge Filter, FOD, Mode Dispatch & Zero-Overshoot Adaptive Interpolator

- **Target Device**: POCO F7 (`onyx` / `o10u`, SM8735, Novatek + CSOT panel `o10u_nova_csot`)
- **Primary Sources**:
  - `decompiled_libtouchreport_alg.c` (79,969 lines, `libtouchreport_alg.so`)
  - `decompiled_libtouchreport_hal.c` (26,196 lines, `libtouchreport_hal.so`)
  - `o10u_nova_csot_thp_config.ini` (version `{2025, 03, 12, 001}`)
- **Target Component**: `vendor/yasvara/touch-stack/thp_oss`

---

## 1. Panel & Coordinate System Baseline (`o10u_nova_csot_thp_config.ini`)

All edge, FOD, jitter, and interpolation coordinates inside `libtouchreport_alg.so` and `libtouchreport_hal.so` operate in a scaled internal coordinate space defined by `super_resolution`:

| Parameter | INI Key | Value | Internal Scaled Value |
| :--- | :--- | :---: | :---: |
| Mutual-cap RX rows | `hal_row_num` | `18` | 18 |
| Mutual-cap TX cols | `hal_col_num` | `39` | 39 |
| Total mutual nodes | `hal_node_num` | `702` | 702 (`18 × 39`) |
| Self-cap nodes | `hal_snode_num` | `57` | 57 (`18 + 39`) |
| Display X resolution | `display_x_resolution` | `1280` px | `128000` (`× 100`) |
| Display Y resolution | `display_y_resolution` | `2772` px | `277200` (`× 100`) |
| Internal coordinate scale | `project_infor.super_resolution` | `100` | `1 px = 100 units` |
| Normal output super-res | `normal_super_resolution` | `1` | `1280 × 2772` |
| Game output super-res | `game_super_resolution_default` | `16` | `20480 × 44352` (`{8, 8, 16, 16}` for steps `0..3`) |
| Max slots | — | `10` | Slots `0..9` (`hal_report_piont_t` stride `0xb0` = 176 B) |

---

## 2. Edge & Palm Grip Rejection (`report_point_edge_filter`)

### 2.1 Architecture & Zone Priority Table

The edge rejection subsystem lives across `alg_edge_filter_check`, `update_normal_edgefilter` (`FUN_00115cbc`), `update_game_edgefilter` (`FUN_0011634c`), `report_point_edge_filter`, `FUN_00169b0c` (per-slot state machine), and `release_check_add_point` (`FUN_00169118`).

Active rejection zones are stored in a 12-entry table (`DAT_001d5358`, 24 bytes/entry: `{uint32 type, int32 x0, int32 y0, int32 x1, int32 y1, uint32 orient}`). Zones are inserted sorted by ascending `type` via `add_zone_range` (`FUN_0016e174`) and queried in **reverse order** by `get_point_zone_type` so higher-type (more specific) zones take precedence over broader lower-type zones.

| Zone Type | Meaning | Behavior Summary |
| :---: | :--- | :--- |
| `0` | Corner | Strictest grip filter; supports quick-tap (`16–500 ms`) & long-press (`>500 ms`) recovery |
| `1` | Edge | Side/perimeter strip; supports swipe-inward recovery & quick-tap (`25–500 ms`) |
| `2` | Game New Corner | Inner `100 × 100` px landscape game corner sub-zone (when `pad_edge_suppression_en == 0`) |
| `3` | Suppressed Corner | Restrained corner (`zone_type_dead_point_filter`); requires displacement `>= edge_filting_move_distance` (`150` px, doubled to `300` px if palm-flagged) |
| `4` | Big-Area Palm | Large-contact palm zone; requires displacement `> big_area_edge_filting_move_distance` (`300` px) or `4/3 × 300 = 400` px along major axis |
| `5` | Extended Edge / Palm Margin | Secondary margin; requires `2 × edge_filting_move_distance` (`300` px) + dynamic area penalty (`+ 20 × max_span` px) |
| `6` | System Gesture Strip | Back/home swipe strip (portrait bottom `y ∈ [H-100, H-44]`; landscape `y ∈ [55, 100]` or `[H-100, H-55]`); recovers immediately on `|Δy| > 20` px and anchors down point to screen rim |
| `7` | Edge Water | Water-contaminated edge zone; holds until point exits to `zone 8` |
| `8` | Normal (Unfiltered) | Center screen; immediate pass-through (`state = 1`) |

### 2.2 `Edge_Filter` Mode 7 Levels & Portrait vs. Landscape Zones

All INI dimensions in `[edge]` / `[edge_filter]` are multiplied by `super_resolution` (`100`) in `alg_read_config_param_core`. On `onyx` (`W = 1280`, `H = 2772`, `edge_panel_type = 2`, `pad_edge_suppression_en = 0`):

- **Mode 7 (`Touch_Edge_Filter`, alias `10004` / `0x2714`)** writes `edge_param+0x161` and triggers `update_game_edgefilter` (`FUN_0011634c`) **only when `game_mode != 0`**:

| Mode 7 Level | INI Key | `filter_value` (`fv`) | Effect in Landscape Game Mode |
| :---: | :--- | :---: | :--- |
| `0` | — | `0` px | Disables corner grip squares (edge strips remain active) |
| `1` | `cornerfilter_area_step1` | `150` px | Small corner rejection (`150 × 150` px) |
| `2` (default) | `cornerfilter_area_step2` | `280` px | Medium corner rejection (`280 × 280` px) |
| `3` | `cornerfilter_area_step3` | `400` px | Large corner rejection (`400 × 400` px) |

- **Custom Framework Zones (`mode 15`, `type = 7`, `user_cmd_set_long_value`)**: When `game_mode == 0`, Android framework may push custom multi-rect edge zones directly; input zone types map `0 -> 0`, `1 -> 1`, `2 -> 3`, else `8`.

#### Exact Rejection Rectangles (in display pixels, `W = 1280`, `H = 2772`)

1. **Normal Mode — Portrait (`orient 0`, `update_normal_edgefilter` + `alg_edge_filter_check`)**:
   - Bottom-left corner (`type 0`): `x ∈ [0, 180]`, `y ∈ [2371, 2771]` *(width = `250 × 18 / 25 = 180` px, height = `400` px)*
   - Bottom-right corner (`type 0`): `x ∈ [1099, 1279]`, `y ∈ [2371, 2771]`
   - Left edge (`type 1`): `x ∈ [0, 60]`, `y ∈ [0, 2771]` (`game_long_side_for_vertical = 60` px)
   - Right edge (`type 1`): `x ∈ [1219, 1279]`, `y ∈ [0, 2771]`
   - Top & bottom perimeter strips (`type 1`, appended by `alg_edge_filter_check`): `20` px thick (`y ∈ [0, 20]` and `[2751, 2771]`; expands to `40` px + `150 × 150` px top corners when camera mode `tp_param+0x12d != 0`).
   - Portrait `orient 2` (180°): mirrors bottom corners to top (`y ∈ [0, 400]`).

2. **Game Mode — Portrait (`orient 0`, `update_game_edgefilter`)**:
   - Bottom-left corner (`type 0`): `x ∈ [0, 250]`, `y ∈ [2371, 2771]` (`game_corner_short_size_for_vertical = 250`, `game_corner_long_size_for_vertical = 400`)
   - Bottom-right corner (`type 0`): `x ∈ [1029, 1279]`, `y ∈ [2371, 2771]`
   - Left/Right edges (`type 1`): `60` px wide (`x ∈ [0, 60]` and `[1219, 1279]`).

3. **Game Mode — Landscape (`orient 1` = 90° CCW, `orient 3` = 270° CW)**:
   - Bottom-held corner squares (`type 0`, size `fv × fv` from Mode 7):
     - `orient 1`: `x ∈ [0, fv]` at `y ∈ [0, fv]` and `y ∈ [H-1-fv, H-1]`
     - `orient 3`: `x ∈ [W-1-fv, W-1]` at `y ∈ [0, fv]` and `y ∈ [H-1-fv, H-1]`
   - Inner game corner sub-zones (`type 2`, `game_new_corner_size = 100` px): same two corners with `100 × 100` px box (active since `pad_edge_suppression_en == 0`).
   - Perimeter edge bands (`type 1`):
     - Left/Right (`x` axis, `game_long_side_for_horizon = 60` px): `x ∈ [0, 60]` and `[1219, 1279]`
     - Top/Bottom (`y` axis, `game_short_size_for_horizon = 70` px): `y ∈ [0, 70]` and `[2701, 2771]`
   - Dead short rim (`game_dead_short_size_for_horizon = 7` px): outermost `7` px rim flagged as hard dead-zone for palm grip.

### 2.3 Per-Slot State Machine: Dead-Zone vs. Active-Swipe & Edge-Tap Recovery

Each touch slot `s ∈ [0..9]` tracks state `slot_state[s]` (`DAT_001d4e08[s]`), initial down position `(down_x[s], down_y[s])` (`DAT_001d4e38`, `DAT_001d4e68`), down timestamp `down_ts[s]` (`DAT_001d51f8`), and two palm-contamination flags:
- `palm_flag[s]` (`DAT_001d4ef8`): set when `edge_long_grab_process`, `edge_horizontal_grab_process`, `camera_corner_grab_process`, or peak-count/span checks (`edge_area_peak_thd=100`, `edge_area_peak_num_thd=9`, `edge_area_axis_thd=100`) detect a resting palm/grip.
- `trend_palm_flag[s]` (`DAT_001d4f28`): set when edge contact area (`edge_trend_area_min=3`, `middle=9`, `max=10`) and frame-to-frame growth (`edge_trend_delta_min=3..20`) match a rolling palm edge rather than a fingertip.

```
         ┌──────────────────────────────────────────────────────────────┐
         │                    [0: IDLE / NEW]                           │
         └──────────────┬────────────────────────────────┬──────────────┘
          zone == 8     │                                │ zone ∈ {0..7}
          (Normal)      ▼                                ▼
         ┌──────────────────────┐              ┌─────────────────────────┐
         │  [1: PASS-THROUGH]   │◄── long-press│   [3: HELD / BUFFERED]  │
         │  (Reported live)     │   >500ms     │   (Not yet reported)    │
         └──────────────────────┘   clean z=0  └────┬───────────────┬────┘
                        ▲                           │               │
         distance < 3px │       active swipe /      │               │ finger UP
         or step == N   │       exit to zone 8      ▼               │ (clean tap)
         ┌──────────────┴───────────────┐   ┌───────────────┐       ▼
         │  [4: ACTIVE-SWIPE CATCHING]  │◄──┤ Emit down_xy, │  release_check_add_point()
         │  Lerp down_xy -> cur_xy over │   │ N=clamp(cnt,  │  Emit synthetic 2-3 frame
         │  N ∈ [5..20] frames          │   │   5, 20)      │  DOWN -> UP tap
         └──────────────────────────────┘   └───────────────┘
```

#### Key Recovery Guarantees (Why Back-Gestures & Edge Taps Never Break)

1. **System Back-Gesture & Inward Swipe Recovery (`state 3 -> 4`)**:
   - Triggered whenever a held finger either exits into `zone 8` (center) or moves beyond the zone's displacement threshold (`150` px in `zone 1`/`3`, `300` px in `zone 4`/`5`, or `> 20` px vertical in `zone 6` gesture strip).
   - **Zero-jump catch-up (`case 4` in `FUN_00169b0c`)**: On the recovery frame, the algorithm emits the saved `(down_x, down_y)` (so Android's `EdgeBackGestureHandler` receives the true screen-edge start coordinate!). Over subsequent frames, it interpolates from `(down_x, down_y)` to `(cur_x, cur_y)` with step counter `k` over `N = clamp(held_frames, edge_catching_count_min=5, edge_catching_count_max=20)`:
     - Fast-swipe boost: if frame displacement `> edge_catching_dis_max (20 px)` and `k < N - 5`, advance `k += 6`; else if `> edge_catching_dis_min (10 px)` and `k < N - 2`, advance `k += 3`; else `k += 1`.
     - Linear blend: `p_out = round(p_cur * (k / N) + p_down * (1 - k / N))`.
     - Completion: transitions `4 -> 1` as soon as `dist(p_cur, p_out) < 3 px` (`3 * super_resolution`) or `k == N`.
2. **Edge Tap / Quick-Click Recovery (`FUN_00169118` `release_check_add_point`)**:
   - On finger lift (`status == 0`) while still in `state 3`, if **both** `palm_flag[s] == 0` and `trend_palm_flag[s] == 0`:
     - **Corner (`zone 0`)**: if `16001 µs <= (t_up - t_down) <= 500000 µs` (`zone_corner_report_time_limit`) and `FUN_0016e47c` passes (not inside the extreme `3` px rim unless time since last normal touch `> 200 ms`), synthesizes a clean `DOWN` event at `(down_x, down_y)` for 2–3 frames followed by `UP`.
     - **Edge (`zone 1`)**: if `25001 µs <= (t_up - t_down) < 500000 µs` (`zone_edge_long_press_time_limit`) and `|t_down - last_release_ts| >= 30001 µs` (`zone_edge_report_time_limit_after`), synthesizes `DOWN` then `UP`.
3. **Long-Press Recovery**:
   - In `report_point_edge_filter`, a clean `zone 0` touch (`palm_flag == 0 && trend_palm_flag == 0`) held longer than `zone_corner_report_time_limit` (`500 ms`) automatically transitions `3 -> 1`.
4. **Palm Grip Blocking**:
   - Any contact with `palm_flag == 1` or `trend_palm_flag == 1` is permanently blocked from quick-tap and long-press recovery, and requires exceeding the doubled/big-area displacement threshold (`300–400` px) before it can ever escape `state 3`.

---

## 3. Optical FOD Detection & Reporting (`fod_check_report`)

### 3.1 Exact FOD Geometry & Mutual-Cap Sensor ROI

From `[fod_param]` in `o10u_nova_csot_thp_config.ini` and `alg_read_config_param_core`:

| Parameter | INI Value | Internal Scaled / Computed Value |
| :--- | :---: | :--- |
| FOD Top-Left (`fod_lx`, `fod_ly`) | `(535, 2413)` px | `(53500, 241300)` |
| FOD Box Size (`fod_x_size`, `fod_y_size`) | `210 × 210` px | `21000 × 21000` |
| FOD Bounding Box (`[x0, x1] × [y0, y1]`) | `[535, 745] × [2413, 2623]` px | Center = `(640, 2518)` px (`(64000, 251800)`) |
| Entry Arming Box (`r_in = size * 30 / 22`) | `±286` px around `(640, 2518)` | `[354, 926] × [2232, 2804]` px |
| Exit Hysteresis Box (`r_exit = size * 12 / 22`) | `±114` px around `(640, 2518)` | `[526, 754] × [2404, 2632]` px |
| Mutual-Cap Sensor ROI (`fod_rx`, `fod_tx`) | `rx ∈ [8, 9]`, `tx ∈ [33, 36]` | `2 × 4 = 8` mutual-cap nodes |
| Node Peak Threshold (`fod_peak_thd`) | `150` | `diff[rx][tx] > 150` |
| Area Overlap Threshold (`fod_area_overlap`) | `40` (%) | `active_nodes * 100 >= 40 * 8` → **`>= 4` of 8 nodes** |

### 3.2 Normal Screen-On FOD State Machine

`fod_check_report` runs every frame after coordinate generation:

1. **Guards**: Returns early if `tp_param+0x338 != 0` (FOD disabled/inhibited), `tp_param+0xc1 != 0` (suspend flag), or (`fod_mode (+0x330) ∈ {0, 3}` AND `fod_slot_mask (+0x328) == 0`).
2. **Entry Arming**: On `EVENT_DOWN` (`status == 1`), if `(x, y)` lies inside the expanded entry box (`±286` px from center), sets `fod_armed = 1` (`DAT_001d5dc8 = 1`). This prevents a finger that started far away and swiped across the FOD icon from accidentally triggering HBM illumination.
3. **Trigger Condition (FOD DOWN)**:
   - Finger is inside the exact FOD bounding box `[535, 745] × [2413, 2623]` px.
   - Scan mutual-cap diff matrix (`alg_get_diff_core(0)`) over `rx ∈ [8..9]`, `tx ∈ [33..36]`, counting `active_nodes` where `diff > 150`.
   - Require `(active_nodes * 100 >= 40 * 8 || (fod_slot_mask & (1 << slot))) && fod_armed == 1`.
   - **Action on Trigger**:
     - `fod_slot_mask |= (1 << slot)` (`tp_param+0x328`)
     - `fod_active = 1` (`tp_param+0x336`)
     - `hal_report_piont_t.point[slot].fod_flag = 1` (byte offset `slot * 0xb0 + 0x51`)
     - Invoke `alg_module_callback->fod_status_notify(1)` (callback vtable offset `+0x10`).
4. **Release Condition (FOD UP)**:
   - Finger lifts (`status == 0`), OR moves outside the hysteresis exit box (`|x - 640| > 114` or `|y - 2518| > 114` px).
   - **Action on Release**:
     - Invoke `alg_module_callback->fod_status_notify(0)`
     - Clear `fod_slot_mask &= ~(1 << slot)`, `fod_active = 0`, `point[slot].fod_flag = 0`.

### 3.3 Resume / AOD FOD (Slot 9 Isolation Protocol)

When waking from suspend/AOD (`frame_hdr+0x34 != 0`, first 3 frames after resume, `tp_param+0x334`/`+0x335`):

1. `fod_check_report` relaxes the bounding box to `1.2×` (or `1.3×` if mutual-cap overlap `>= 40%`), selects the single finger closest to `(640, 2518)`, and suppresses all other slots.
2. It remaps that finger into **reserved Slot 9** (`point[9]`, `id = 9`, `*(uint16_t*)(point[9] + 0x50) = 0x0101`, setting both `status` and `fod_flag = 1`).
3. In `hal_finger_event_report` (`decompiled_libtouchreport_hal.c:10665`), when `slot == 9 && active_ui_slot_mask == 0`, HAL **intentionally skips emitting `ABS_MT_TRACKING_ID`** (`"resume fod press, don't set tracking id!"`).
   - **Why this is critical for `thp_oss`**: The kernel/display/fingerprint HAL receives the FOD down notification (`fod_status_notify(1)` → `xiaomi_touch_ioctl` / `BTN_INFO` / `KEY_GOTO` / UDFPS HBM trigger) for instant optical unlock, while Android `InputReader` never sees a spurious `ACTION_DOWN` tap on the lockscreen UI underneath!

### 3.4 `thp_oss` FOD Delivery Contract

To guarantee 100% reliable optical fingerprint unlock on Yasvara CLO Android 17:
- `thp_oss` MUST preserve the exact `fod_flag` (`+0x51`) + `fod_status_notify(0|1)` callback contract AND forward state transitions immediately (bypassing any interpolator or VSync delay!) to `/dev/xiaomi-touch` (ioctl) / `uinput` `BTN_INFO` (`0x152`) + `ABS_MT_WIDTH_MAJOR`/`MINOR` as expected by `vendor.xiaomi.hardware.fingerprintextension` and the kernel `xiaomi_touch` driver.
- During AOD/suspend resume, `thp_oss` MUST honor the Slot 9 non-tracking-ID isolation rule so lockscreen taps are never injected.

---

## 4. Mode Dispatch (`alg_receive_common_data` & `alg_read_config_param_core`)

### 4.1 Parameter Derivation Formulas (`alg_read_config_param_core`)

On `onyx`, `game_mode_step_num = 3`, so `step_div = game_mode_step_num - 1 = 2` for jitter/alpha parameters, whereas `touch_up_threshold` uses `>> 2` (`/ 4`):

| Parameter | INI Min / Default / Max | Step Formula | `onyx` Step |
| :--- | :---: | :--- | :---: |
| `touch_up_threshold` (`+0x1b9`) | `150` / `220` / `300` | `(max - min) / 4` | `37` |
| `first_jitter_lock_dis` (`+0x284`) | `20` / `32` (`game: 30`) / `32` | `(max - min) / (step_num - 1)` | `6` px |
| `move_jitter_lock_dis` (`+0x2b8`) | `2` / `6` / `6` | `(max - min) / (step_num - 1)` | `2` px |
| `alpha_angle_const` (`+0x2dc`) | `20` / `90` / `200` | `(max - min) / (step_num - 1)` | `90` |

### 4.2 Complete Mode Table (`alg_receive_common_data` + `libtouchreport_hal.so`)

| Mode (Dec) | Mode (Hex) | Name | Handler Location | Exact Effect on Algorithm / HAL Parameters |
| :---: | :---: | :--- | :--- | :--- |
| **`0`** | `0x00` | `Game_Mode` | `alg` + `hal` + IC (`*param_2 = 1`) | Sets `tp_param+0x113 = (val != 0)`. Updates `idle_time (+0x589)` & `idle_baseline_time (+0x5a7)`: off → `500 / 400`, on → `10000 / 9500` (or `20000 / 900` if mode `203/0xcb` performance flag is active). Exiting clears `expert_mode (+0x114) = 0`. In HAL, switches IC rate to `240 Hz` (or `480 Hz` if `0xca` super-report is on) and disables VSync throttling. |
| **`1`** | `0x01` | `Touch_Active_MODE` | `alg` | Updates `idle_time` / `idle_baseline_time` identically to mode `0` (gated by `!hot_area_active`). |
| **`2`** | `0x02` | `Touch_UP_THRESHOLD` | `alg` (GET only; SET is no-op) | **GET**: Returns `(up_max - cur_up_thd) / up_step` from `tp_param+0x1b9`. **SET**: Intentionally falls through as a no-op in stock `alg_receive_common_data` (lines 1126–1215) because `touch_up_threshold (+0x1b9)` is dynamically driven by `alg_touch_sensor_result` (film/water/charger state machines). *In `thp_oss`, expose optional direct override if user tuning is desired, while keeping film/water dynamic scaling.* |
| **`3`** | `0x03` | `Touch_Tolerance` (Follow-Through) | `alg` | Sets `alpha_angle_const (+0x2dc) = max(min=20, max=200 - 90 * val)` and adjusts `stable_jitter_lock_dis_game (+0x2a4) = (move_max + stable_default - move_min) - move_step * val` (gated by `!hot_area_active`). Higher `val` = less smoothing, faster response. |
| **`4`** | `0x04` | `Touch_Aim_Sensitivity` (Click-Move) | `alg` | Sets `move_jitter_lock_dis (+0x2b8) = max(min=2, max=6 - 2 * val)` (gated by `!hot_area_active`). Higher `val` = smaller movement deadband (`6 -> 4 -> 2` px). |
| **`5`** | `0x05` | `Touch_Tap_Stability` | `alg` | Sets `first_jitter_lock_dis_game (+0x284) = clamp(min=20 + 6 * val, 20, 32)`. Higher `val` = tighter initial tap lock (`20 -> 26 -> 32` px) to prevent micro-drift on tap. |
| **`6`** | `0x06` | `Touch_Expert_Mode` | `alg` | Sets `tp_param+0x114 = (val != 0)`. Enables per-segment expert smoothing table `touch_smooth_threshold_expert` (`{90×10}`). Cleared on Game Mode exit. |
| **`7`** | `0x07` | `Touch_Edge_Filter` (alias `10004` / `0x2714`) | `alg` | Sets `edge_param+0x161 = val` (`0..3`) and calls `update_game_edgefilter` (`fv = 0 / 150 / 280 / 400` px in landscape game mode). |
| **`8`** | `0x08` | `Touch_Panel_Orientation` | `alg` | Sets `tp_param+0x10b = val` (`0`: 0°, `1`: 90° CCW, `2`: 180°, `3`: 270° CW) and rebuilds edge filter zones via `update_game_edgefilter` (and `update_normal_edgefilter` if `pad_edge_suppression_en == 1`). |
| **`10`** | `0x0a` | `Touch_Fod_Enable` | `alg` + IC (`*param_2 = 1`) | Sets `fod_mode (+0x330) = val` (`0..3`). Enables/disables `fod_check_report` and forwards to IC. |
| **`15`** | `0x0f` | `Touch_Custom_Long_Cmd` | `alg` | With `type == 7` and `game_mode == 0`, loads framework-defined edge filter rectangles into `DAT_001d5358`. |
| **`202`** | `0xca` | `Touch_Super_Report` | `hal` | Enables `480 Hz` 2× interpolation when `game_mode == 1` and `display_fps > low_fps_limit (70)`. |
| **`203`** | `0xcb` | `Touch_Game_Perf_Mode` | `alg` | Sets `tp_param+0xc6 = (val != 0)`; switches game idle/baseline timers to `20000 / 900` (`doze_time_game_performance`). |
| **`1011`** | `0x3f3` | `THP_Report_Rate_Hz` | `alg` (GET) + `hal` (`xiaomi_touch_ioctl`) | **GET (`alg`)**: Returns `tp_param+0x135` (current IC/THP report rate in Hz). **SET (`hal`)**: HAL issues `xiaomi_touch_ioctl` mode `0x3f3` to kernel/IC whenever `set_report_rate()` transitions IC scan rate (`60 / 120 / 240 Hz`). |
| **`1051..1055`** | `0x41b..0x41f` | Reserved / Legacy / Kernel-Only | `alg` (explicit no-op) | Verified in `decompiled_libtouchreport_alg.c:844–848`: all five cases fall directly through to `switchD_001143a8_caseD_2` with zero state mutation, and do not appear in `libtouchreport_hal.c`. In `thp_oss`, acknowledge cleanly (return `0`) without mutating algorithm state. |
| **`1085`** | `0x43d` | `Touch_VSync_Report` (`TouchScheduler`) | `hal` (`hal_report_pointer_timer_common_data`) | Sets `vsync_enable = (val != 0)` (`DAT_0014b6b4`) and `vsync_active = (!game_mode && val != 0)` (`DAT_0014b6b5`). Aligns report emission to display VSync with `vsync_offset = 4000000 ns` (`4 ms`), gated by `vsync_60fps_only = 1`. |
| **`1110`** | `0x456` | `Touch_Hot_Area_Scale` | `alg` | When `val > 0`, scales hot-area algorithm step parameters by `1.5×` (`(x * 3) >> 1`); `val == 0` resets to defaults. |
| **`1116`** | `0x45c` | `THP_FORCE_H_Report_Rate` | `hal` | Forces `240 Hz` high report rate outside normal game-mode gating. |
| **`10100`** | `0x2774` | `Touch_Honor_Of_Kings_Mode` | `alg` | Sets `tp_param+0x101 = (val != 0)` (`"honor of kings status"`). Activates MOBA-specific minimap/skill-wheel touch tuning inside the algorithm core. |

---

## 5. Stock 480 Hz 2× Interpolation Analysis (`libtouchreport_hal.so`)

### 5.1 Timer & Emission Mechanism

In `decompiled_libtouchreport_hal.c` (`report_point_timer_init`, `add_report_point_to_timer_buf`, `FUN_0011fc4c`, `update_report_rate`):

1. **RT Emission Thread**: `report_point_timer_init` creates a dedicated thread `"touch-report-point"` driven by a POSIX `timer_t` (`DAT_0014b6e8`).
2. **Rate Selection (`update_report_rate`)**:
   - Normal: `ic_rate = 120 Hz`, `thp_rate = 120 Hz` (`1×`).
   - Game: `ic_rate = 240 Hz`, `thp_rate = 240 Hz` (`1×`).
   - Game + Super Report (`0xca`) + `display_fps > low_fps_limit (70)`: `ic_rate = 240 Hz`, `thp_rate = 480 Hz` (`2×`, `max_interp_ticks = (int)(480.0 / 240.0 + 0.5) = 2`).
   - Low-FPS VSync (`vsync_60fps_only = 1`): `ic_rate = 60 Hz`, `thp_rate = 60 Hz`.
3. **Emission Pipeline**: When an IC frame arrives at `240 Hz` ($\Delta T = 4.167\text{ ms}$), `add_report_point_to_timer_buf` pushes the frame into a 3-frame ring buffer (`last2`, `last1`, `cur`) and arms the POSIX timer for sub-tick emission at $\Delta T / 2 = 2.083\text{ ms}$.

### 5.2 Stock Lagrange Quadratic Formula & Overshoot Defect

`FUN_00131b14` (`0x131b14`) evaluates a 3-point Lagrange quadratic polynomial through $(-1, p_{\text{last2}})$, $(0, p_{\text{last1}})$, $(1, p_{\text{cur}})$:

$$p(t) = (1 - t^2)\,p_{\text{last1}} + \frac{t(t+1)}{2}\,p_{\text{cur}} - \frac{t(1-t)}{2}\,p_{\text{last2}}, \qquad t \in [0, 1]$$

At the midpoint $t = 0.5$, the exact weights match `[report_rate]` in `o10u_nova_csot_thp_config.ini` (`cof_max = 1000`):

$$p(0.5) = \frac{375\,p_{\text{cur}} + 750\,p_{\text{last1}} - 125\,p_{\text{last2}}}{1000} = 0.375\,p_{\text{cur}} + 0.750\,p_{\text{last1}} - 0.125\,p_{\text{last2}}$$

**Why the stock interpolator overshoots (and fails above 2×)**:
1. **Unbounded negative weight (`-0.125`)**: Whenever a finger decelerates sharply or reverses direction (e.g., `last2 = 0, last1 = 100, cur = 80`), $p(0.5) = 0.375(80) + 0.75(100) - 0.125(0) = \mathbf{105}$, which **overshoots past the turning point `100` in the wrong direction**!
2. **Hardcoded 2× heuristic guard**: Stock only checks `t ∈ [0.49, 0.51]` and `|last1 - last2| > 3 * |cur - last1|`. It completely misses:
   - Direction reversals (`sign(cur - last1) != sign(last1 - last2)`),
   - Moderate decelerations (`1.5×–3×` speed drop),
   - Generalized sub-step ratios (`t = 1/3, 2/3, 1/4, 3/4, 1/8..7/8`) required for `720 / 960 / 1920 / 2000 Hz`.
3. **1-frame buffered latency**: Interpolating on `[last1, cur]` delays the true `cur` sample by one full IC period (`4.17 ms` at 240 Hz).

---

## 6. Zero-Overshoot Adaptive Interpolator Design (`1×` to `8×`)

### 6.1 Supported Rate Profiles

All profiles run on the native `240 Hz` IC scan rate ($\Delta T_{\text{ic}} = 4166.67\ \mu\text{s}$), with an exact `500 µs` (`2000 Hz`) cadence option:

| Profile | Multiplier $M$ | Target Rate | Sub-Tick Period $\Delta t_{\text{sub}}$ | Sub-Steps per IC Frame ($k = 1 \dots M$) | Primary Use Case |
| :---: | :---: | :---: | :---: | :---: | :--- |
| **`1×`** | `1` | `240 Hz` | `4166.7 µs` (pass-through) | `t = {1.0}` (no timer) | Native raw, zero interpolation overhead |
| **`2×`** | `2` | `480 Hz` | `2083.3 µs` | `t = {0.5, 1.0}` | Stock-compatible super-report (zero overshoot) |
| **`3×`** | `3` | `720 Hz` | `1388.9 µs` | `t = {1/3, 2/3, 1.0}` | High-refresh `120/144 Hz` FPS aim tracking |
| **`4×`** | `4` | `960 Hz` | `1041.7 µs` | `t = {0.25, 0.50, 0.75, 1.0}` | Competitive FPS / rhythm games |
| **`8×`** | `8` | `1920 Hz` (or `2000 Hz` @ `500 µs`) | `520.8 µs` (`500.0 µs` exact) | `t = {1/8, 2/8, ..., 1.0}` | Ultra-high-frequency synthetic touch stream |

> **2000 Hz Exact Cadence Note**: In `2000 Hz` mode, the sub-tick timer runs at `500 µs` (`8` ticks per `4000 µs`, with the final tick synchronized and phase-locked to the actual IC IRQ arrival so drift never accumulates).

### 6.2 Mathematical Formulation (Per-Axis, Per-Slot)

To guarantee **strictly zero overshoot** (`p(t)` never leaves the monotone envelope `[min(p_1, p_2), max(p_1, p_2)]` on deceleration or reversal) while preserving $C^1$ smoothness on curved arcs, `thp_oss` implements a **Fritsch–Carlson Monotone Cubic Hermite (PCHIP) + Velocity/Acceleration-Damped Adaptive Interpolator**.

Given the last three IC samples for slot $s$ along axis $x$ (identical for $y$): $p_0 = p_{\text{last2}}$, $p_1 = p_{\text{last1}}$, $p_2 = p_{\text{cur}}$, with uniform normalized step $h = 1$:

#### Step 1: Compute Secant Velocities & Acceleration
$$v_0 = p_1 - p_0, \qquad v_1 = p_2 - p_1, \qquad a = v_1 - v_0$$

#### Step 2: Direction Reversal & Dead-Stop Automatic Clamp
Check for sign reversal or zero-crossing:
$$\text{is\_reversal} = (v_0 \cdot v_1 \le 0)$$
- If `is_reversal` is **true**, set the entry tangent $m_1 = 0$ immediately! This guarantees the curve has zero velocity at the turning point $p_1$ and **cannot overshoot** past $p_1$.

#### Step 3: Fritsch–Carlson Harmonic Mean Tangent + Deceleration Damping
When `v_0 * v_1 > 0` (same direction), compute the weighted harmonic mean tangent at $p_1$:
$$m_1^{\text{pchip}} = \frac{2\,v_0\,v_1}{v_0 + v_1}$$
Apply **velocity/acceleration deceleration damping** when the finger is slowing down ($|v_1| < |v_0|$):
$$\rho = \frac{|v_1|}{|v_0|} \in (0, 1), \qquad \gamma_{\text{damp}} = \text{clamp}(\rho^2,\, 0.0,\, 1.0)$$
$$m_1 = \gamma_{\text{damp}} \cdot m_1^{\text{pchip}}$$
For the exit tangent $m_2$ at $p_2$, use a damped finite-difference estimate clamped to the Fritsch–Carlson monotonicity bound ($\alpha, \beta \le 3$):
$$m_2^{\text{raw}} = v_1 + 0.5\,\lambda_a\,a, \qquad \lambda_a = \begin{cases} 0.35 & \text{if } |v_1| \ge |v_0| \text{ (accelerating)} \\ 0.0 & \text{if } |v_1| < |v_0| \text{ or reversal (decelerating)} \end{cases}$$
$$m_1 \leftarrow \text{sign}(v_1)\cdot \min(|m_1|,\ 2.5\,|v_1|), \qquad m_2 \leftarrow \text{sign}(v_1)\cdot \min(|m_2^{\text{raw}}|,\ 2.5\,|v_1|)$$
*(Note: clamping $|m_1|, |m_2| \le 2.5\,|v_1|$ stays strictly inside the Fritsch–Carlson monotonicity circle $\alpha^2 + \beta^2 \le 9$, proving mathematically that $p'(t)$ never changes sign on $t \in [0, 1]$.)*

#### Step 4: Cubic Hermite Evaluation at $t_k = k / M \in (0, 1]$
$$h_{00}(t) = 2t^3 - 3t^2 + 1, \quad h_{10}(t) = t^3 - 2t^2 + t, \quad h_{01}(t) = -2t^3 + 3t^2, \quad h_{11}(t) = t^3 - t^2$$
$$p(t) = h_{00}(t)\,p_1 + h_{10}(t)\,m_1 + h_{01}(t)\,p_2 + h_{11}(t)\,m_2$$

#### Step 5: Hard Envelope Safety Clamp (Invariant Guarantee)
As a final branchless safeguard against floating-point rounding:
$$p_{\text{out}}(t) = \text{clamp}\!\left(\text{round}(p(t)),\ \min(p_1, p_2),\ \max(p_1, p_2)\right)$$

#### Numerical Proof on the Stock Failure Case
Take the reversal case `p0 = 0, p1 = 100, p2 = 80` ($v_0 = +100, v_1 = -20$):
- **Stock Lagrange (`t = 0.5`)**: $p(0.5) = \mathbf{105}$ (**+5 px overshoot in wrong direction**).
- **Zero-Overshoot Adaptive (`t = 0.5`)**: `is_reversal = true` → $m_1 = 0$, $\lambda_a = 0 \implies m_2 = -20$.
  $p(0.5) = 0.5(100) + 0.125(0) + 0.5(80) - 0.125(-20) = \mathbf{92.5}$ (smoothly accelerating back from `100` toward `80`, **0.0 px overshoot**!).

### 6.3 Optional Zero-Added-Latency Mode (Causal Forward Micro-Prediction)

For competitive FPS players who prefer **0 ms buffering** over 1-frame buffered interpolation (`4.17 ms`), `thp_oss` can optionally enable `interp_causal_predict = 1`:
- On IC arrival, emit $p_{\text{cur}}$ immediately at $k = 0$.
- For sub-ticks $k = 1 \dots M-1$ ($t_k = k / M$):
  - Compute exponentially damped velocity $\hat{v} = v_1 + 0.25\,\lambda_a\,a$ with decay $\beta(t) = t \cdot e^{-1.2\,t}$ and hard step cap $|\Delta p| \le 0.75\,|v_1|$.
  - On direction reversal ($v_0 \cdot v_1 \le 0$) or low velocity ($|v_1| < 3\text{ px}$), force $\hat{v} = 0$ (hold $p_{\text{cur}}$ — zero overshoot!).
  - When the next real IC frame arrives, blend out any residual prediction error over 1 sub-tick using the monotone Hermite envelope.

### 6.4 Mandatory Bypass & Lifecycle Rules

1. **Zero-Latency `EVENT_DOWN` & `EVENT_UP` Bypass**:
   - On any slot's `DOWN` (first frame) or `UP` (lift frame), **bypass the interpolator completely** and flush the event immediately to `uinput` / kernel `EV_SYN`. Never buffer or delay finger-down or finger-up transitions.
2. **FOD Bypass**:
   - Any frame with `fod_flag == 1` or FOD state transition bypasses interpolation and emits immediately.
3. **Stationary Deduplication (Power & CPU Saving)**:
   - If $\forall\text{ active slots } s:\ |p_2 - p_1| == 0$ (or sub-pixel change `< 1` unit in output resolution), skip redundant intermediate `EV_SYN` emissions at `720–2000 Hz` so `InputReader` / `SurfaceFlinger` CPU wakeups stay minimal while holding still.
4. **RT Timer Scheduling (`CLOCK_MONOTONIC`)**:
   - Use `timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC)` (or `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, ...)`) on a `SCHED_FIFO` priority-50 thread pinned to performance/mid cores, rather than POSIX `SIGEV_THREAD` (`timer_t`) which adds signal/thread-pool jitter at `500 µs` (`2000 Hz`).
   - Re-anchor the absolute wake timestamp `t_next = t_ic_irq + k * dt_sub` on every IC frame arrival so timer jitter never accumulates.

### 6.5 Implementation-Ready C++20 Reference Core (`thp_oss`)

```cpp
struct InterpSlotHistory {
    bool active = false;
    uint8_t sample_count = 0; // 0: empty, 1: has p2, 2: has p1,p2, >=3: full
    int32_t x0 = 0, y0 = 0;   // last2 (scaled x100)
    int32_t x1 = 0, y1 = 0;   // last1
    int32_t x2 = 0, y2 = 0;   // cur
};

static inline int32_t eval_monotone_hermite_1d(int32_t p0, int32_t p1, int32_t p2,
                                               uint8_t sample_count, float t) {
    if (sample_count < 2 || p1 == p2) return p2;
    if (sample_count == 2) {
        // Linear on second frame (no p0 yet)
        return static_cast<int32_t>(std::lround(p1 + t * static_cast<float>(p2 - p1)));
    }

    const float v0 = static_cast<float>(p1 - p0);
    const float v1 = static_cast<float>(p2 - p1);
    const float a  = v1 - v0;
    const float abs_v0 = std::fabs(v0);
    const float abs_v1 = std::fabs(v1);

    float m1 = 0.0f;
    float m2 = v1;

    if (v0 * v1 > 0.0f) {
        // Same direction: Fritsch-Carlson harmonic mean + deceleration damping
        const float pchip = (2.0f * v0 * v1) / (v0 + v1);
        float damp = 1.0f;
        if (abs_v1 < abs_v0 && abs_v0 > 1e-3f) {
            const float rho = abs_v1 / abs_v0;
            damp = rho * rho; // quadratic damping on deceleration
        }
        m1 = damp * pchip;

        // Acceleration-aware exit tangent (zero accel contribution when slowing down)
        const float lambda_a = (abs_v1 >= abs_v0) ? 0.35f : 0.0f;
        m2 = v1 + 0.5f * lambda_a * a;

        // Strict monotonicity bound: |m| <= 2.5 * |v1|
        const float max_slope = 2.5f * abs_v1;
        m1 = std::copysign(std::min(std::fabs(m1), max_slope), v1);
        m2 = std::copysign(std::min(std::fabs(m2), max_slope), v1);
    } else {
        // Direction reversal or dead-stop: zero entry tangent, pure damped exit
        m1 = 0.0f;
        m2 = v1;
    }

    const float t2 = t * t;
    const float t3 = t2 * t;
    const float h00 =  2.0f * t3 - 3.0f * t2 + 1.0f;
    const float h10 =         t3 - 2.0f * t2 + t;
    const float h01 = -2.0f * t3 + 3.0f * t2;
    const float h11 =         t3 -        t2;

    const float val = h00 * p1 + h10 * m1 + h01 * p2 + h11 * m2;
    const int32_t lo = std::min(p1, p2);
    const int32_t hi = std::max(p1, p2);
    return std::clamp(static_cast<int32_t>(std::lround(val)), lo, hi);
}
```

---

## 7. Verification Checklist for `thp_oss` Implementation

1. **Edge Filter**:
   - Portrait left/right edge inward swipe (`> 150` px or entering `zone 8`) emits original edge `(down_x, down_y)` and catches up smoothly in `5..20` frames (Android back-gesture works 100%).
   - Clean edge/corner tap (`25–500 ms` edge, `16–500 ms` corner) with `palm_flag == 0` synthesizes `DOWN -> UP`; resting palm grip with `palm_flag == 1` stays silently suppressed.
   - Game mode landscape `Edge_Filter` (mode `7`) switches corner squares cleanly across `0 / 150 / 280 / 400` px.
2. **Optical FOD**:
   - Finger down in `[535, 745] × [2413, 2623]` px with `>= 4/8` mutual-cap nodes (`rx 8..9`, `tx 33..36`) above `150` fires `fod_status_notify(1)` immediately (bypassing interpolation), and holds until lift or exit beyond `±114` px hysteresis box.
   - Screen-off/AOD wake FOD uses Slot 9 without `ABS_MT_TRACKING_ID` when no UI slots are active.
3. **Mode Dispatch**:
   - Modes `0, 3, 4, 5, 6, 7, 8, 10, 15, 202, 203, 1011, 1085, 1110, 1116, 10100` match exact parameter updates; `1051..1055` return `0` cleanly.
4. **Zero-Overshoot Adaptive Interpolator**:
   - Unit test across `1× / 2× / 3× / 4× / 8× (1920/2000 Hz)` on: (a) sharp 180° reversal (`0 -> 100 -> 80`), (b) hard stop (`0 -> 100 -> 100`), (c) 45° circular arc, and (d) `DOWN`/`UP` immediate flush latency (`< 200 µs`). Zero samples may ever violate `p_out ∈ [min(p1, p2), max(p1, p2)]`.
