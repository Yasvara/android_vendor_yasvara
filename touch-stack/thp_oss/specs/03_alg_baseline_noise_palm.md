# Spec 03 — `libtouchreport_alg.so` False-Touch Prevention: Baseline, Noise, Water & Palm

> **Target Device:** POCO F7 (`onyx`, SM8735 / Snapdragon 8s Gen 4) — Novatek NT36xxx THP (`ic_vendor_id=5`, `18×39` mutual-cap matrix = `702` nodes, `57` self-cap channels)
> **Panels:** CSOT (`project_vendor_id=5`, `o10u_nova_csot_thp_config.ini`) and Tianma / TM (`project_vendor_id=25`, `o10u_nova_tm_thp_config.ini`)
> **Primary RE Source:** `decompiled_libtouchreport_alg.c` (Ghidra AArch64 decompilation, `alg_config_t` base `0x001937bc`, `touch_ctx_t` global `DAT_001942d0`)
> **Scope:** Open-source THP algorithm specification (`thp_oss`) covering false-touch, ghost-touch, stuck-touch, wet-screen, and palm rejection stages, full INI parameter mapping, and bit-exact ARM64 NEON (`18×40` padded `int16x8_t`) vectorization.

---

## 1. Frame Pipeline & Onyx Runtime Topology

In `alg_compute_points_core()` (`0x001282f0`), every incoming IC frame (`18` RX rows × `39` TX columns, `int16_t` mutual-cap + `57` `int16_t` self-cap `[18 RX | 39 TX]`) traverses the false-touch prevention pipeline in strict order:

```
parse_data_package()
  └─► get_base_delta()                     [diff = raw (use_diff_frame=1) OR base[freq] - raw (use_diff_frame=0)]
        └─► alg_threshold_check_core()     [LGM/glove/film dynamic threshold update]
              ├─ [use_diff_frame == 0]:
              │     raw_noise_filter() -> reduce_noise() -> synaptics_noise_reduce() -> brightness_noise_filter()
              │     -> global_diff_gaussian_filter() -> sc_diff_iir_filter() -> delta_iir_filter()
              │     -> search_mc_peak_point() -> search_sc_peak_point() -> sc_diff_min_max()
              │     -> touch_environment_check() -> base_compensate()
              └─ [use_diff_frame == 1]  ◄── ACTIVE ON ONYX (Novatek NT36xxx)
                    if (ic_vendor_id == 5) row_noise_diff_filter()
                    -> global_diff_gaussian_filter() -> sc_diff_iir_filter() -> delta_iir_filter()
                    -> search_mc_peak_point() -> search_sc_peak_point() -> sc_diff_min_max()
                    -> touch_environment_check()
  └─► raw_normalize_check()
  └─► water_sts_check()                    [wet-screen state machine + dynamic LGM/film water thresholds]
  └─► water_node_simulate() -> diff_bending_filter()
  └─► palm_process(ctx, stage=0)           [early exit if 0 peaks or water_mode==1]
  └─► filter_noise(mc_diff, 39, 18, 100)   [hard floor gate: diff < filter_noise -> 0]
  └─► filter_water_noise_by_sc()           [zeroes MC nodes with negative SC RX/TX dips in water mode]
  └─► [if surviving peaks > 0]:
        filter_peak_by_touchthd() -> search_connected_domain()
        -> palm_process(ctx, stage=1)      [large-area & connected-domain palm suppression]
        -> match_peak_with_domain() -> domain_merge_process() -> float_proc() -> check_domain_shape()
        -> search_block_from_peak() -> findout_peak() -> caculate_coordinates() -> mapping_axis()
  └─► abnormity_process()                  [esd_block_filter, water_block_filter, nf_filter_defer,
                                            dorp_frame_noise, point_filter_defer, misc_point_filter_defer,
                                            water_point_filter]
  └─► process_finger() -> alg_check_glove_status() -> curve_smooth() -> backup_last_info()
  └─► alg_input_report()                   [clean Touch-Up release of all active slots on palm/zero-peak]
  └─► [if is_disconnect_detect != 0]: finger_disconnect_detect_pro()
```

### Key `touch_ctx_t` (`param_1`) Buffer Layout (Verified from `decompiled_libtouchreport_alg.c`)

| Offset | Type | Meaning |
| :--- | :--- | :--- |
| `+0x00` | `uint8_t` | `touch_down_flag` (0 = no active finger, 1 = touch active) |
| `+0x10` | `uint32_t` | `tx_num` (`hal_col_num = 39`, inner contiguous row width) |
| `+0x14` | `uint32_t` | `rx_num` (`hal_row_num = 18`, outer row count) |
| `+0x40` | `alg_config_t*` | Pointer to parsed INI config struct (base `0x001937bc`) |
| `+0x48` | `int16_t[18×39]` | `mc_diff` — working mutual-cap diff matrix (stride `0x1c20` bytes) |
| `+0x3888` | `int16_t[18×39]` | `mc_diff_copy1` — pre-`filter_noise` / pre-Gaussian reference diff |
| `+0x54a8` | `int16_t[18×39]` | `mc_diff_raw` — unfiltered diff used by `base_compensate` IIR |
| `+0x70c8` | `int16_t[18×39]` | `mc_raw` — raw mutual-cap frame from IC |
| `+0x8ce8` | `int16_t[18×39]` | `mc_diff_prev` — previous frame diff for `delta_iir_filter` |
| `+0xa908 + f*0x1c20` | `int16_t[4][18×39]` | `mc_base[freq]` — per-frequency mutual-cap baseline (`f = freq_idx`) |
| `+0xe148 + f` | `uint8_t[4]` | `mc_base_ready[freq]` — baseline initialized flag per frequency |
| `+0xe14a` | `int16_t[57]` | `sc_diff_0` — primary self-cap diff (`[0..17]` RX, `[18..56]` TX) |
| `+0xe41a` / `+0xe50a+f*0xf0` | `int16_t[57]` | `sc_raw_0` and `sc_base_0[freq]` |
| `+0x1021c` / `+0x105dc+f*0xf0` | `int16_t[57]` | `sc_diff_1` and `sc_base_1[freq]` |
| `+0x12314` | `int32_t` | `freq_idx` — active scan frequency index (`0 .. scan_freq_num - 1`) |
| `+0x12318` | `uint16_t` | `ic_freq_id` — IC-reported scan frequency / status word |
| `+0x1231a` | `uint16_t` | `ic_noise_status` — IC noise bitmask (bit 7 = all-freq noisy) |
| `+0x12320..0x12326` | `int16_t[4]` | `ic_freq_noise[0..3]` — IC per-frequency noise levels (`r0..r3`) |
| `+0x1232c` | `uint16_t` | `nf_noise_level` — resolved noise tier (`0..3`) |
| `+0x15b9c` | `uint8_t` | `sc_enabled` — self-cap active flag |
| `+0x404f0` | `peak_t[32]` | `mc_pos_peaks[]` (stride `0x38`: `row`, `col`, `val`, ..., `+0x32` valid) |
| `+0x412f0` | `peak_t[32]` | `mc_neg_peaks[]` (stride `0x38`) |
| `+0x41c10` / `+0x41c14` | `uint32_t` / `int32_t` | `mc_pos_peak_num` / `mc_neg_peak_num` |
| `+0x41c20` / `+0x41c2c` | `int32_t` | `mc_max_pos_val` / `mc_min_neg_val` |
| `+0x41c30` / `+0x41c34` | `int32_t` | `mc_pos_area_cnt` (`> mc_area_thd`) / `mc_neg_area_cnt` (`< mc_neg_area_thd`) |
| `+0x41c38` / `+0x41c3c` | `int32_t` | `mc_frame_max` / `mc_frame_min` |
| `+0x41c44` | `uint32_t` | `mc_valid_peak_num` (active touch peaks above threshold) |
| `+0x44368` / `+0x44374` | `uint8_t` / `uint32_t` | `palm_active_flag` / `palm_retain_cnt` |
| `+0x47288` | `uint32_t` | `domain_num` (connected components in `ctx+0x31df0`, stride `0x300`) |

---

## 2. Baseline Management & Drift Compensation (`get_base_delta` & `base_compensate`)

### 2.1 Hardware-Diff Mode vs. Host-Baseline Mode (`use_diff_frame`)

- **Onyx Production Path (`use_diff_frame=1`, `base_mode=0`):**
  The Novatek NT36xxx firmware maintains the raw baseline on-chip and streams signed mutual-cap and self-cap diff frames directly. In `get_base_delta()` (`0x0012270c`):
  1. Copies `mc_raw` (`+0x70c8`) verbatim into `mc_diff` (`+0x48`), `mc_diff_copy1` (`+0x3888`), and `mc_diff_raw` (`+0x54a8`).
  2. Copies `sc_raw_0` and `sc_raw_1` into `sc_diff_0`, `sc_diff_1`, and their shadow copies.
  3. `alg_compute_points_core()` **bypasses `base_compensate()`** and runs `row_noise_diff_filter()` instead.
  4. **Critical `thp_oss` requirement:** Even though Onyx boots with `use_diff_frame=1`, `thp_oss` MUST implement the full host-side `base_compensate()` engine so that raw-frame debug/fallback mode (`use_diff_frame=0`, `base_mode ∈ {1,2,3,4}`) and ESD/resume baseline recovery operate identically.

- **Host-Baseline Initialization (`use_diff_frame=0`):**
  On first frame per frequency `f = freq_idx` (when `mc_base_ready[f] == 0`), or after resume (`alg_fod_get_poweron_base` resets `mc_base_ready` on resume / TDDI fail):
  - `mc_base[f] = mc_raw`, `sc_base_0[f] = sc_raw_0`, `sc_base_1[f] = sc_raw_1`, `mc_base_ready[f] = 1`.
  - If `base_mode == 3`: fills `mc_base[f]` and `sc_base[f]` with constant `10000` (`0x2710`) (IC-managed baseline offset).
  - Computes signed diff:
    $$\text{diff}[r, c] = \begin{cases} \text{base}[f][r, c] - \text{raw}[r, c] & \text{if } \text{dif\_base\_mode} == 0 \\ \text{raw}[r, c] - \text{base}[f][r, c] & \text{if } \text{dif\_base\_mode} \neq 0 \end{cases}$$

### 2.2 Re-Baseline (Full Refresh) Triggers (`base_compensate`, `0x0012082c`)

A full baseline refresh (`base_refresh`: overwrites `mc_base[f] = mc_raw`, `sc_base[f] = sc_raw`, zeroes all diff buffers, updates `DAT_00194284 = ic_freq_id`) is armed by `base_process_data` bit 8 and gated by a consecutive-frame debounce counter `DAT_00194288 >= base_refresh_cnt` (`+0x1d9`, INI `base_refresh_cnt=8`; halved to `4` in glove mode or single/double negative-peak recovery, and bypassed to `0` on `base_mode=2` severe flatness faults):

| `base_mode` | Trigger Condition | False-Touch / Failure Mode Prevented |
| :---: | :--- | :--- |
| **1** | **(1a) Freq/status shift:** `ic_freq_id != prev_freq_id`, `!get_nf_drop_frame_status()`, `touch_down == 0`, `mc_valid_peak_num == 0`. | Frequency-hop DC step causing ghost touches. |
| **1** | **(1b) Abnormal spatial delta (`abnormal_rawdata_check`, `0x001204a0`):** Computes 2nd-order horizontal gradient `g[r,c] = |raw[r,c+2]-raw[r,c]| + |raw[r,c+3]-raw[r,c+1]|` for both `raw` (`S_raw = DAT_00194290`) and `base` (`S_base = DAT_0019428c`), then sums vertical gradient excess above `consis_noise_thd` (`15`, interior) or `consis_noise_edge_thd` (`30`, border cols/rows; border rows weighted `×2`). Triggers if `S_raw + base_raw_refresh_abnormal_thd (700) < S_base` **and** `S_raw < (2/3) * S_base`. | Stuck negative/positive baseline imprint after a finger was present during boot/resume calibration. |
| **1** | **(1c) Negative pit (`negtive_pit_check`):** `DAT_00194260 == 1`. | Residual negative-capacitance pit after object lift. |
| **2** | **(2a) Flatness divergence (SC-assisted):** Compares `raw_flatness` (`ctx+0x12350`) vs `base_flatness` (`ctx+0x1234c`, column-wise sample std-dev sum `((int)sum_std * 2) / 7`). Dynamic margin `M = 140` (`raw_flat < 401`), linear `140 + (372*(raw_flat - 400))/1600` (`401..2000`), `512` (`> 2000`), or `30` if `glove_ghost_point_check()`. Triggers if `(max_pos < mc_peak_thd && base_flat > raw_flat + 56)` OR `(base_flat > raw_flat + M)`. | Temperature drift, charger noise, or lifted conductive object leaving a ghost baseline. |
| **2** | **(2b) Pure negative peaks:** `1 <= mc_neg_peak_num <= 2`, `mc_pos_peak_num == 0`, `base_flat > raw_flat`. | Water/finger-at-boot negative pit. |
| **2** | **(2c) Iron-ruler / idle-brightness / water-reset:** `iron_ruler_ghost_point_check()`, `idle_brightness_change_check()`, or water-mode large bipolar swing (`max > touch_up_thd && min < -touch_up_thd`). | ESD, OLED brightness transition step, metallic contact. |
| **3** | IC-controlled refresh (`param_1[0x12310] == 0x0e`). | Hardware-initiated re-calibration. |
| **4** | **(4a)** `mc_neg_peak_num > 0 && mc_pos_peak_num == 0`. **(4b)** Deep negative pit: `min_neg <= -501 && |min_neg| > max_pos + 50 && neg_area_cnt >= 5`. **(4c)** Wide negative sag: `min_neg <= -111`, edge peak, and `count(mc_diff < -80) > 300`. | ESD / inverted baseline recovery on TDDI panels. |

### 2.3 Adaptive IIR Baseline Tracking & Touch-Hold Freeze

Tracking runs ONLY when `mc_valid_peak_num == 0 && touch_down_flag == 0` (touch-hold baseline freeze: any active touch immediately freezes tracking and resets `DAT_00194294 = 0`), except when a ghost-recovery flag forces partial tracking.

1. **Time-Gate (`base_trace_time_judge`, `0x00120434`):**
   - Uses `interval_ms = cfg->base_trace_frame_interval` (`+0x1f1`, INI `base_trace_frame_interval=16`; halved to `8` ms in glove mode `cfg+0x233 == 1`).
   - Allows a tracking step when `now_us - last_trace_us > interval_ms * 1000` (or on wrap/idle `cfg+0xe6 == 0`).
2. **Dynamic Tracking Rate (`rate`):**
   Starting from `mc_base_trace_rate` (`+0x1ed`, INI `mc_base_trace_rate=12`), the divisor accelerates when frame-wide drift (`max_pos = ctx+0x41c20`, `min_neg = ctx+0x41c2c`) grows:
   ```c
   int rate = cfg->mc_base_trace_rate;          // default 12
   if (max_pos >= 61 || min_neg <= -61)         rate = 2;   // fastest convergence
   else if (max_pos >= 41 || min_neg <= -41)    rate = 3;
   else if (max_pos >= 21 || min_neg <= -21)    rate = 4;
   ```
3. **Row-Level Touch-Hold Freeze Guard:**
   - Standard row guard window: `lo_lim = -(3 * mc_peak_thd) / 2` (`-330`), `hi_lim = mc_peak_thd` (`+220`).
   - For each RX row `r ∈ [0, 17]`: scan all `39` TX columns in `mc_diff_raw[r, :]`. If **any** node satisfies `diff > hi_lim || diff < lo_lim`, **skip updating the entire row `r`** (prevents a resting finger's skirt from being absorbed into the baseline).
4. **Sub-LSB Convergent Per-Node IIR Update:**
   For every node in a non-frozen row `r`:
   ```c
   int d = mc_diff_raw[r][c];
   int step = d / rate;
   if (abs(step) < 4) {
       // Prevents integer-division deadzone when |d| < rate
       step = (5 * d) / (rate + abs(d));
   }
   mc_base[freq][r][c] += (cfg->base_mode == 4) ? (int16_t)step : (int16_t)(-step);
   ```
   Self-cap baselines (`sc_base_0[freq]`, `sc_base_1[freq]`) update with `sc_base[i] += sc_diff[i] / rate` whenever `sc_enabled != 0`.

---

## 3. Noise Estimation, Spatial/Temporal Filtering & Frequency Hopping

### 3.1 Mutual-Cap Row/Column Common-Mode Noise Reduction

#### A. `row_noise_diff_filter()` (`0x0013ee5c`) — **Active on Onyx (`use_diff_frame=1, ic_vendor_id=5`)**
Targets charger/display common-mode column interference along TX lines without attenuating real fingers:
- **Preconditions:** `ic_noise_status > 1`, `sc_enabled != 0`, `water_mode_flag == 0`.
- **Per-TX-column (`c = 0..38`) RMS Estimator:**
  ```c
  int cnt = 0, sum_sq = 0;
  for (int r = 0; r < 18; r++) {
      int16_t v = mc_diff[r][c];
      if (v >= 51) {                // 0x33 threshold
          cnt++;
          sum_sq += (int)v * (int)v;
      }
  }
  int rms = min((int)sqrt((double)(sum_sq / 18)), 150);  // cap at 0x96 = 150
  ```
- **Self-Cap Cross-Check & Subtraction:**
  If `cnt * 2 > 18` (more than half the column exceeds 50 — signature of line-wide common-mode noise) **AND** `sc_diff_0[18 + c] < 25` (`0x19` — confirms no real grounded finger on TX line `c`):
  ```c
  for (int r = 0; r < 18; r++) {
      if (mc_diff[r][c] > 120)      // 0x78
          mc_diff[r][c] -= (int16_t)rms;
  }
  ```

#### B. `reduce_noise()` (`0x0013cd50`) — **Host-Raw-Mode Row Detrending (`use_diff_frame=0, base_mode=1`)**
1. Calls `reduce_noise_method_select(ctx, r)` for each RX row `r = 0..17`, assigning `method[r] ∈ {1, 2, 3, 4, 5, 10}`.
2. **3-Row Majority Override:** If `method[r] == 4` and both adjacent rows (or next two rows at boundaries `r=0, r=17`) have `method == 1`, promote `method[r] = 1`.
3. **Edge-Column Pre-Smooth:** `mc_diff[r][0] = (3 * mc_diff[r][0] + mc_diff[r][1]) / 4`.
4. **Per-Row Execution:**
   - **Case 1 & Case 4 (Ordinary Least-Squares Linear Detrend):** Computes $\sum 1, \sum x, \sum x^2, \sum y, \sum xy$ over non-touch background nodes (`mask[r][c] == 1`) on `mc_diff` (Case 1) or `denoise_buf` (Case 4), solves slope $a$ and intercept $b$:
     $$D = N\sum x^2 - (\sum x)^2, \quad a = \frac{N\sum xy - (\sum x)(\sum y)}{D}, \quad b = \frac{(\sum y)(\sum x^2) - (\sum xy)(\sum x)}{D}$$
     and subtracts `(int16_t)(int)(b + a * (float)c)` from every node in row `r`.
   - **Case 3 & Case 5:** Calls `filter_noise_use_model()` with a reference spatial template (`DAT_0010eb20`).
   - **Case 2 / Case 10:** Calls median/notch helper `FUN_0013e460` / `FUN_0013d5c0`.
5. Mirrors denoised `mc_diff` back to `mc_diff_copy1`.

### 3.2 Spatial 3×3 Gaussian, Temporal IIR & Hard Floor Gating

1. **`global_diff_gaussian_filter()` (`0x0012f304`):**
   - Active in water mode (`water_mode == 1`, `cfg+0x3c1 == 0`, `glove_mode != 1`).
   - For every node `(r, c)` where `mc_diff_copy1[r][c] >= 100`: computes a clamped 3×3 weighted average with center weight `W_c = cfg->gaussian_kernel_core` (`8` in INI) and all valid 8-connected neighbor weights `= 1`:
     $$\text{mc\_diff}[r, c] = \frac{W_c \cdot x_{r,c} + \sum_{(dr,dc)\neq(0,0)} x_{r+dr, c+dc}}{W_c + N_{\text{nbr}}}$$
     Denominator is `16` (interior, exact `>> 4` shift!), `13` (edges), `11` (corners).
2. **`sc_diff_iir_filter()` (`0x0012f1a8`):**
   - Active in water mode (`water_mode == 1`, `cfg+0x3c1 == 0`): applies 75%/25% temporal IIR across all `57` self-cap channels:
     $$\text{sc}[i] = \text{trunc}\!\left(\frac{75 \cdot \text{sc}_{\text{curr}}[i] + 25 \cdot \text{sc}_{\text{prev}}[i]}{100}\right)$$
3. **`delta_iir_filter()` (`0x0013f34c`):**
   - When `alpha = get_delta_iir_param() > 0` (0–99): blends `mc_diff[i] = trunc(((100 - alpha) * curr[i] + alpha * prev[i]) / 100)` across all `702` nodes.
4. **`filter_noise()` (`0x0013b170`):**
   - Unconditional hard noise-floor gate across all `702` nodes:
     ```c
     if (mc_diff[r][c] < cfg->filter_noise)  // INI: filter_noise = 100
         mc_diff[r][c] = 0;
     else
         nonzero_cnt++;
     ```

### 3.3 Multi-Frequency Noise Tiers, Hopping & Frame-Drop (`nf_filter_defer`, `dorp_frame_noise`)

Onyx configures `scan_freq_num=4` (`r0, r1, r2, r3`). In `nf_filter_defer()` (`0x00145eb8`, `ic_vendor_id == 5` shares case 4/5):
1. **Per-Frequency Noise Tier (`nf_noise_level ∈ {0, 1, 2, 3}`):**
   Using active frequency index `f = ic_freq_id ∈ {0..3}` and IC-reported noise `N = ic_freq_noise[f]`:
   - `f == 0`: `>= nf_noise_level3_r0 (600)` → Tier 3; `>= nf_noise_level2_r0 (300)` → Tier 2; `>= nf_noise_level1_r0 (100)` → Tier 1; else 0.
   - `f == 1`: `>= nf_noise_level3_r1 (600)` → Tier 3; `>= nf_noise_level2_r1 (300)` → Tier 2; `>= nf_noise_level2_r1_min (100)` → Tier 1; else 0.
   - `f == 2`: `>= nf_noise_level3_r2 (600)` → Tier 3; `>= nf_noise_level2_r2 (300)` → Tier 2; `>= nf_noise_level2_r2_min (100)` → Tier 1; else 0.
   - `f == 3`: `>= nf_noise_level3_r3 (600)` → Tier 3; `>= nf_noise_level2_r3 (300)` → Tier 2; `>= nf_noise_level1_r3 (100)` → Tier 1; else 0.
2. **All-Frequency Noisy Event & Hysteresis:**
   - If bit 7 of `ic_noise_status` (`ctx+0x1231a`) is set, emits `THP_abnormal_event` (`0x10000`) to notify the HAL/IC ("all frequency become noisy").
   - Accumulates `noise_acc += tier`; once `noise_acc > 8`, latches `nf_high_noise_active = 1` for `3 * ic_rate` frames (`360` frames @ 120 Hz / `720` @ 240 Hz).
   - While `nf_high_noise_active == 1`, any newly-down finger sharing a TX band with an existing finger is **deferred for `nf_noise_level` frames (1–3 frames)**, and small-area peaks (`area > 3 && peak < nf_filter_thd (550)`) are flagged for suppression.
3. **Hop-Transient Drop Frame (`get_nf_drop_frame_status`, `0x00145aa8` & `dorp_frame_noise`, `0x00145bc0`):**
   - For `ic_vendor_id == 5` (Novatek), `ic_freq_noise[f] == -2` on active frequency `f ∈ {0..3}` flags a frequency-hop transition frame so `base_compensate` does not mis-trigger a re-baseline.
   - `dorp_frame_noise()` replaces `mc_diff` with the previous frame buffer (`ctx+0x1c68`) when a sudden single-frame spike (`max_pos > 500` or `> 391` with asymmetric negative dip) occurs during a frequency-noise burst (`ic_freq_noise[f] >= 121` or `nf_noise_level >= 2`).

---

## 4. Wet-Screen & Water-Droplet Rejection (`water_sts_check`, `filter_water_noise_by_sc`, `water_point_filter`)

### 4.1 Entry Detection (`water_sts_check`, `0x0015f1c0`)

Skipped if `water_check_thd == 0`, or during severe noise (`ic_noise_status & 0x0e != 0` or `nf_noise_level == 3`), or stylus mode. Otherwise evaluates five complementary water signatures on `mc_diff_copy1`:

1. **8-Neighbor Dipole / Narrow-Ridge Signature (`water_check_thd=100`, `water_peak_sum_thd=1000`):**
   For every interior node `(r, c)` with `|v| >= water_check_thd (100)`:
   - Computes 3×3 neighborhood sum `S_3x3 = v + sum(8 neighbors)`.
   - **Positive water spike (`pos_water_cnt`):** `v > 100 && S_3x3 < 1000` AND either (a) `v >= nbr + 100` for all 8 neighbors, (b) all 4 cardinal neighbors `<= 100`, or (c) `v > all 8 neighbors` with `S_3x3 + v/3 < 0` (strong negative moat surrounding a droplet!).
   - **Negative water pit (`neg_water_cnt`):** `v < -100 && S_3x3 > -1000` AND symmetric minimum conditions.
   - **Entry condition:** `neg_water_cnt >= 1 && pos_water_cnt >= 2 && min_neg < max(mc_neg_peak_thd (-220), -max_pos / 2)` (with collinearity anti-false-trigger guard).
2. **Negative-Dip Cross-Sum Around Peaks (`water_check_by_puresc=0` path):**
   Around every node `> 299`, sums negative nodes `<= -150` (`-0x96`) along four directional arms; if any arm sum `< -1500` (`-0x5dc`), flags water.
3. **High Spatial Gradient Count:**
   Counts 4-connected neighbor pairs where `v >= water_check_thd (100)` and `v - nbr > 500`; if `grad_cnt > 80` (`0x50`), flags water.
4. **Elongated Water Streak / Puddle Morphology:**
   Flood-fills regions `> 400` (`0x190`): triggers if bounding span `width > 8 || height > 8` and sparse (`count(<400) > 2 * count(>400)`), OR if a single elongated region (`> 115`) has half-sum ratio `> 3.6×`.
5. **Self-Cap vs. Mutual-Cap Ratio Check (Optional, `water_check_by_sc_en=0` on Onyx):**
   When enabled (`water_check_by_sc_en=1`), counts interior MC peaks `< 7 * water_check_thd` where `sc_tx[c] <= water_sc_tx_thd/2 (20)` OR `sc_rx[r] <= water_sc_rx_thd/2 (17)` (droplets couple strongly to mutual-cap without grounding to self-cap!), combined with interior negative MC peaks (`>= 12` frames debounce).

### 4.2 Hysteresis State Machine & Dynamic Water Thresholds

- **Entry Debounce:** Requires `3` consecutive frames (`6` if all positive peaks are isolated droplets) to set `water_mode = 1` (`cfg+0x341`) and load retention timer `water_timer = 300` frames. Notifies HAL via callback (`0x30001`, payload `300 + water_mode`).
- **Heavy-Water Flag (`cfg+0x3c3`):** Latched for `50` frames (`0x32`) if `neg_water_cnt >= 6 && pos_water_cnt >= 6` (or `>= 8`) for 5 consecutive frames; suppresses film-offset lowering and forces 3-frame touch-down deferral.
- **Exit Decay (`water_timer`):** Decrements per frame when water signatures clear:
  - `-6` (or `-3`) on rapid negative-rebound clear; `-5` when `max_pos < 50 && min_neg > -50`; `-2` when `|max|,|min| < 100`; `-1` when `< 200` and zero water spikes.
  - **Dry-Finger Fast-Exit Boost (`+5` extra decay):** If `max_pos > 400`, single peak, `min_neg > -100`, AND `sc_tx_max > 2 * water_sc_tx_thd (80)` AND `sc_rx_max > 2 * water_sc_rx_thd (70)` (clear grounded human finger).
- **LGM & Film Hysteresis in Water Mode:**
  - **LGM (Low Ground Mode) Switch:** Enters LGM (`cfg+0x3b1 = 1`) when `mc_frame_max < water_lgm_lower_thd (570)`; exits when `> water_lgm_upper_thd (680)`. Selects normal (`water_peak_thd=350`, `water_dynamic_high_thd=480`, `water_dynamic_low_thd=370`, `finger_touch_thd=610`, `water_sc_dynamic_thd_ratio=18`) vs `_lgm` (`270 / 330 / 280 / 580 / 18`).
  - **Screen-Protector Film Offset:** Enters (`cfg+0x3b2 = 1`) when `mc_frame_max < water_film_lower_thd (320)` (exits `> water_film_upper_thd (420)`, disabled in heavy water); subtracts `70` (`0x46`) from the active `_lgm` thresholds.

### 4.3 Downstream Water False-Touch Suppression

1. **Peak Pruning (end of `water_sts_check`):** Invalidates any `mc_pos_peak` with `val < active_water_peak_thd` (`350` normal / `270` LGM).
2. **`filter_water_noise_by_sc()` (`0x0015eccc`):** Runs immediately after `filter_noise()` whenever `sc_enabled && water_mode == 1 && glove_mode != 1`. For every node `(r, c)`:
   ```c
   int16_t rx_sc = sc_diff_0[r];
   int16_t tx_sc = sc_diff_0[18 + c];
   if (tx_sc < -20 || rx_sc < -20 || (tx_sc < 0 && rx_sc < 0))
       mc_diff[r][c] = 0;   // kills droplet mutual-cap signal where self-cap dips negative
   ```
3. **`water_point_filter()` (`0x0016446c`):**
   - For active slots in `water_mode == 1`: ramps threshold `dyn_thd = water_dynamic_high_thd_lgm (330) + frame_age * ((480 - 330) / 10)` over the first 10 frames. Drops the slot if `peak < dyn_thd && max_peak_seen < dyn_thd + water_check_thd (100) && max_travel < 200 * super_res`.
   - On new touch-down (`state == 1`): defers reporting for `2` frames (`3` frames at `>= 181 Hz` game rate, heavy water, or edge touch with `area < 4`) if `peak < finger_touch_thd (610 / 580 LGM)`.

---

## 5. Palm, Cheek & Large-Area Suppression (`palm_process` & Clean Slot Release)

`palm_process(ctx, stage)` (`0x00141bb8`) is called twice per frame: `stage=0` (early cleanup if `mc_pos_peak_num == 0` or `water_mode == 1`) and `stage=1` (after `search_connected_domain()`).

- **Water-Mode Mutual Exclusion:** If `water_mode == 1`, `palm_process` clears `palm_status = 0` and returns immediately so wet-screen diffusion does not lock out touch.
- **Trigger A — 4-Quadrant Peak-Flooded Large Area:**
  For each positive peak `(r, c, val)` where `val >= max(mc_frame_max / 2, palm_peak_thd_min (300))`:
  - Sets flood threshold `thr = max(palm_big_area_thd_min (200), (palm_info_coe_filter (6) * val) / 10)`.
  - Floods all 4 quadrants around `(r, c)` on `mc_diff_copy1` counting nodes in `(thr, val]` and tracking TX span `[x_min, x_max]`.
  - Count threshold: `cnt_thd = (mc_frame_max > 700) ? palm_info_cnt_filter (49) : (49 + 10 = 59)` (minus `8` in call/proximity mode `cfg+0x118 != 0`).
  - **Triggers palm** if `(x_max - x_min) > 3 && flooded_cnt >= cnt_thd`.
- **Trigger B — Global Positive/Negative Area Balance:**
  Computes `ratio_lim = (18 * 39 * palm_pos_area_sum_radio (3)) / 10 = 210` nodes.
  **Triggers palm** if `(mc_pos_area_cnt + mc_neg_area_cnt) > 210` **OR** `(mc_pos_area_cnt > palm_area_num_level1 (110) && mc_neg_area_cnt > palm_neg_area_num_level1 (30))`.
- **Trigger C — Connected-Domain Area & Bounding Box (`palm_mode=0` phone profile on Onyx):**
  For each connected domain `d` (`width = x_max - x_min`, `height = y_max - y_min`, `area = d.node_cnt`):
  - **Triggers palm** if `area > 110` (`120` when `ic_noise_status > 1 && cfg+0x131 != 0`).
  - **Triggers palm** (`palm_mode == 0`) if `mc_frame_max < 750 && area > 95 && width > 7 && height > 7`.
  *(Note: `palm_mode == 1` enables tablet/pad multi-tier coarse-palm aspect-ratio & overlap-history classification.)*
- **Retention Timer (`bigarea_retaining_timeout=20`):**
  On trigger, sets `palm_active_flag = 1` and `palm_retain_cnt = 20`. When no trigger fires, decrements `palm_retain_cnt` by 1/frame (halved immediately if `palm_retain_cnt > 6 && mc_frame_max < 200` for fast recovery after palm lift) until `0` clears `palm_active_flag`.
- **Clean Release of All Active Slots:**
  While `palm_active_flag == 1`:
  1. `palm_process()` sets `ctx->mc_pos_peak_num = 0`, `ctx->domain_num = 0`, `cfg->palm_status = 1` (`+0x120`), and returns `0`.
  2. Downstream `process_finger()` receives 0 domains/peaks and clears all active finger slots.
  3. `alg_input_report()` (`0x0014db98`) sees `active_finger_cnt == 0`, iterates over all `12` MT slots (`0..11`), and for every previously pressed slot emits a clean **Touch Up** event (`report[slot].valid = 1, report[slot].state = 0`), resets slot state to `0`, sets `all_up = 1`, and notifies palm status (`DAT_001cf1a8`) so Android InputReader never sees stuck pointers.

---

## 6. Anti-Ghost, Panel-Specific (`CSOT` vs `TM`) & Disconnect Detection

### 6.1 Panel-Specific `point_filter_small_thd` (`CSOT=400` vs `TM=450`)

Diffing `o10u_nova_csot_thp_config.ini` and `o10u_nova_tm_thp_config.ini` reveals **only 3 differing lines**:
1. `ini_file_version`: `{2025, 03, 12, 001}` (CSOT) vs `{2025, 04, 25, 001}` (TM)
2. `project_vendor_id`: `5` (CSOT) vs `25` (`0x19`, TM)
3. `point_filter.point_filter.point_filter_small_thd`: **`400`** (CSOT) vs **`450`** (TM)

In `decompiled_libtouchreport_alg.c`, `point_filter_small_thd` (`cfg+0x4c7`) is used in **three** false-touch suppression filters:
1. **`esd_block_filter()` (`0x00150400`, L49477) — Direct `project_vendor_id == 25` (TM) Ghost-Block Suppression:**
   When `cfg->project_vendor_id == 25` (Tianma panel) and `< 3` active fingers exist, any interior candidate block (`peak_x ∈ [2, 36]`, `peak_y ∈ [1, 16]`) within `|dx| < 3` of a stronger block (`peak < other_peak / 2`) with `raw_node < filter_noise (100)`, `area < 6`, and **`peak < point_filter_small_thd (450)`** is **immediately deleted** (zeroed out before coordinate calculation). This directly eliminates Tianma's stronger inter-TX parasitic ghost coupling.
2. **`misc_point_filter_defer()` (`0x00145100`, L41345):**
   Defers newly-down points for `2` frames when adjacent (`|dx| < 3`) to another block and `peak < point_filter_small_thd` (`400` CSOT / `450` TM) or `(area < point_filter_area_max (7) && peak < point_filter_thd (500))`.
3. **`point_filter_defer()` (`0x001446e4`, L40865):**
   For non-Novatek ICs (`(1 << ic_vendor_id) & 0x34 == 0`), defers 1-row/small-area (`area < 4`) interior points with `peak < point_filter_small_thd` (`400`/`450`) for 1 frame; for all ICs (including Novatek `ic_vendor_id == 5`), also checks 4-neighbor negative dips `< abnormal_value (-100)` (`+0x4b3`) to defer ESD/ground-bounce ghosts by 1 frame.

### 6.2 `finger_disconnect_detect_pro()` (`0x0016fac8`)

Gated by `disconnect_param.is_disconnect_detect` (`cfg+0x600`, INI `= 0` by default, dynamically toggleable via `alg_receive_common_data()`):
1. **Large-Area Cooldown Guard:** Counts nodes `>= touch_up_threshold (220)` in each block; if any single block has `> 35` (`0x23`) nodes or total `> 78` (`0x4e`) nodes (or `> 12` blocks), loads cooldown timer `DAT_001da518 = ic_rate` frames to prevent palm/multi-finger false triggers.
2. **Unmatched Raw-Block Hungarian (Kuhn-Munkres) Tracking:**
   - Identifies raw blocks that were **not** promoted to reported touch slots (e.g., dropped mid-swipe due to broken ground, charger noise, or dry finger dipping below `touch_up_threshold`).
   - Runs Kuhn-Munkres assignment (`FUN_00173278`) on negative Euclidean distance `-point_dis()` between previous-frame and current-frame unmatched blocks (`block_kinput` / `block_koutput`, max 12×12).
3. **Two Disconnect Classifiers:**
   - **`finger_delta_disconnect_detect` (Phase `7` / `17` in water):** Fires when a touch disappears while `base_refresh` just occurred (`DAT_00194282 != 0`) and `mc_frame_max > touch_up_threshold (220)` — catches premature baseline-refresh cutoffs.
   - **`finger_point_disconnect_detect` (Phase `2/3` or `12/13` in water):** Detects a finger slot `id[A]` disappearing and re-appearing as `id[B]` along a kinematically consistent trajectory (velocity extrapolated from last 3 frames: `v_est = (3*v0 + 2*v1 + v2)/6`, `v_actual` within `1.8×` of `v_est`, gap distance `> clamp(20 * v_est, min_thd, max_thd)`), logging exact diagnostic telemetry and flagging `cfg+0x619 = 1` for HAL/diagnostic reporting via `set_disconnect_type_result()`.

---

## 7. Complete INI Parameter Mapping (`CSOT` vs `TM`)

| INI Section & Key | `alg_config_t` Offset | C Default | Onyx CSOT | Onyx TM | Consuming Function(s) |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `project_infor.project_vendor_id` | `+0x0b1` | `2` | **`5`** | **`25`** | `esd_block_filter` (`== 25` TM ghost filter) |
| `project_infor.ic_vendor_id` | `+0x0b5` | `2` | `5` | `5` | `alg_compute_points_core`, `nf_filter_defer`, `get_nf_drop_frame_status` |
| `project_infor.use_diff_frame` | `+0x0a8` | `0` | `1` | `1` | `get_base_delta`, `alg_compute_points_core` |
| `project_infor.dif_base_mode` | `+0x102` | `0` | `0` | `0` | `get_base_delta` (`base-raw` vs `raw-base`) |
| `hw.hal_row_num` / `hal_col_num` | `+0x775` / `+0x776` | `18` / `40` | `18` / `39` | `18` / `39` | All matrix loops (`rx_num=18, tx_num=39`) |
| `hw.hal_node_num` / `hal_snode_num` | `+0x778` / `+0x77a` | `720` / `58` | `702` / `57` | `702` / `57` | Buffer sizing & self-cap loops |
| `hw.scan_freq_num` | `+0x7da` | `3` | `4` | `4` | `nf_filter_defer`, `get_nf_drop_frame_status` |
| `threshold1.filter_noise` | `+0x18d` | `100` | `100` | `100` | `filter_noise`, `esd_block_filter` |
| `threshold1.domain_noise` | `+0x195` | `100` | `100` | `100` | `search_connected_domain` |
| `threshold1.mc_peak_thd` | `+0x16d` | `220` | `220` | `220` | `base_compensate`, `water_sts_check` |
| `threshold1.mc_neg_peak_thd` | `+0x175` | `-220` | `-220` | `-220` | `water_sts_check`, `search_mc_peak_point` |
| `threshold1.sc_touch_thd` | `+0x179` | `200` | `200` | `200` | `search_sc_peak_point` |
| `threshold1.sc_rx_peak_thd` / `sc_tx_peak_thd` | `+0x17d` / `+0x181` | `80` / `70` | `80` / `80` | `80` / `80` | `search_sc_peak_point`, `focal_nf_drop_frame_data_process` |
| `threshold1.water_filter_sc_peak_threshold` | `+0x3c7` | `300` | `300` | `300` | `water_block_filter` |
| `threshold1.water_filter_mc_peak_threshold` | `+0x3cb` | `300` | `300` | `300` | `water_block_filter` |
| `threshold3.touch_down_threshold` | `+0x1a9` | `300` | `300` | `300` | `finger_disconnect_detect_pro`, peak/slot down |
| `threshold3.touch_up_threshold` | `+0x1b9` | `220` | `220` | `220` | `base_compensate`, `finger_disconnect_detect_pro` |
| `base_trace.base_mode` | `+0x1d5` | `2` | `0` | `0` | `base_compensate`, `get_base_delta` |
| `base_trace.base_refresh_cnt` | `+0x1d9` | `8` | `8` | `8` | `base_compensate` (re-baseline debounce) |
| `base_trace.base_raw_abnormal_thd` | `+0x1dd` | `2000` | `2000` | `2000` | `abnormal_rawdata_check` / ghost checks |
| `base_trace.base_raw_refresh_abnormal_thd` | `+0x1e1` | `700` | `700` | `700` | `base_compensate` (`base_mode == 1`) |
| `base_trace.consis_noise_thd` / `edge_thd` | `+0x1e5` / `+0x1e9` | `15` / `30` | `15` / `30` | `15` / `30` | `abnormal_rawdata_check` |
| `base_trace.mc_base_trace_rate` | `+0x1ed` | `12` | `12` | `12` | `base_compensate` (IIR divisor) |
| `base_trace.base_trace_frame_interval` | `+0x1f1` | `83` | `16` | `16` | `base_trace_time_judge` (ms) |
| `base_trace.mc_ghost_point_thd` | `+0x1f5` | `500` | `500` | `500` | `ghost_point_check*` |
| `point_filter.point_filter_small_thd` | `+0x4c7` | `400` | **`400`** | **`450`** | `esd_block_filter` (TM), `point_filter_defer`, `misc_point_filter_defer` |
| `point_filter.point_filter_thd` / `big_thd` | `+0x4cb` / `+0x4cf` | `500` / `650` | `500` / `650` | `500` / `650` | `point_filter_defer`, `misc_point_filter_defer` |
| `point_filter.point_filter_area_max` / `coef` | `+0x4bb` / `+0x4b7` | `7` / `4` | `7` / `4` | `7` / `4` | `point_filter_defer`, `misc_point_filter_defer` |
| `point_filter.abnormal_value` | `+0x4b3` | `-100` | `-100` | `-100` | `point_filter_defer` (4-nbr negative dip check) |
| `point_filter.nf_noise_level3_r{0..3}` | `+0x50f..+0x503` | `60` | `600` | `600` | `nf_filter_defer` (Tier 3 threshold) |
| `point_filter.nf_noise_level2_r{0..3}` | `+0x527..+0x513` | `11..60` | `300` | `300` | `nf_filter_defer` (Tier 2 threshold) |
| `point_filter.nf_noise_level1_r{0,3}` / `r{1,2}_min` | `+0x52f..+0x51f` | `20..60` | `100` | `100` | `nf_filter_defer` (Tier 1 threshold) |
| `point_filter.nf_filter_thd` | `+0x533` | `550` | `550` | `550` | `nf_filter_defer` (weak-peak gate) |
| `disconnect_param.is_disconnect_detect` | `+0x600` | `0` | `0` | `0` | `finger_disconnect_detect_pro` |
| `water_check.water_check_thd` | `+0x371` | `100` | `100` | `100` | `water_sts_check`, `water_point_filter` |
| `water_check.water_peak_thd` / `_lgm` | `+0x349` / `+0x34d` | `350` / `280` | `350` / `270` | `350` / `270` | `water_sts_check` (peak prune) |
| `water_check.water_dynamic_high_thd` / `_lgm` | `+0x355` / `+0x359` | `500` / `450` | `480` / `330` | `480` / `330` | `water_point_filter` |
| `water_check.water_dynamic_low_thd` / `_lgm` | `+0x361` / `+0x365` | `400` / `350` | `370` / `280` | `370` / `280` | `water_point_filter` / `water_block_filter` |
| `water_check.finger_touch_thd` / `_lgm` | `+0x375` / `+0x379` | `700` / `620` | `610` / `580` | `610` / `580` | `water_point_filter` (down deferral) |
| `water_check.water_peak_sum_thd` | `+0x381` | `2000` | `1000` | `1000` | `water_sts_check` (3×3 dipole sum) |
| `water_check.water_check_by_sc_en` | `+0x3c2` | `0` | `0` | `0` | `water_sts_check` (SC ratio path) |
| `water_check.water_sc_tx_thd` / `rx_thd` | `+0x385` / `+0x389` | `70` / `80` | `40` / `35` | `40` / `35` | `water_sts_check` (SC exit & ratio) |
| `water_check.gaussian_kernel_core` | `+0x39d` | `8` | `8` | `8` | `global_diff_gaussian_filter` |
| `water_check.water_lgm_upper_thd` / `lower_thd` | `+0x3a1` / `+0x3a5` | `800` / `650` | `680` / `570` | `680` / `570` | `water_sts_check` (LGM hysteresis) |
| `water_check.water_film_upper_thd` / `lower_thd` | `+0x3a9` / `+0x3ad` | `800` / `650` | `420` / `320` | `420` / `320` | `water_sts_check` (film `-70` offset) |
| `big_area_param.palm_mode` | `+0x121` | `0` | `0` | `0` | `palm_process` (`0`=phone, `1`=pad) |
| `big_area_param.bigarea_retaining_timeout` | `+0x41b` | `20` | `20` | `20` | `palm_process` (hold frames) |
| `big_area_param.mc_area_thd` / `mc_neg_area_thd` | `+0x185` / `+0x189` | `300` / `-300` | `300` / `-300` | `300` / `-300` | `search_mc_peak_point` / `water_sts_check` |
| `big_area_param.palm_info_cnt_filter` / `nofilter` | `+0x41f` / `+0x423` | `52` / `95` | `49` / `95` | `49` / `95` | `palm_process` (flood area threshold) |
| `big_area_param.palm_info_coe_filter` | `+0x427` | `6` | `6` | `6` | `palm_process` (`(6 * peak)/10`) |
| `big_area_param.palm_big_area_thd_min` | `+0x42b` | `200` | `200` | `200` | `palm_process` (flood floor) |
| `big_area_param.palm_peak_thd_min` | `+0x42f` | `500` | `300` | `300` | `palm_process` (peak seed floor) |
| `big_area_param.palm_area_num_level1` / `neg` | `+0x433` / `+0x437` | `110` / `30` | `110` / `30` | `110` / `30` | `palm_process` (global area trigger) |
| `big_area_param.palm_pos_area_sum_radio` | `+0x43b` | `3` | `3` | `3` | `palm_process` (`(702*3)/10 = 210`) |

---

## 8. Hot-Loop Identification & ARM64 NEON Vectorization (`18×40` Padded Layout)

### 8.1 Memory Layout: `18×39` → `18×40` Aligned Padded Matrix

In the stock binary, every `18×39` row (`78` bytes) is misaligned for 128-bit NEON loads and forces a **7-element scalar tail** (`39 = 4×8 + 7`) on every row — wasting ~18% of iterations in scalar fallback.

In `thp_oss`, store all `18×39` matrices in a **16-byte aligned `18×40` buffer** (`alignas(16) int16_t buf[18][40]`, `1440` bytes = `90` `int16x8_t` vectors, fitting inside 23 L1 cache lines):
- **5 `int16x8_t` vectors per row** (`v0: [0..7]`, `v1: [8..15]`, `v2: [16..23]`, `v3: [24..31]`, `v4: [32..39]`).
- **Sentinel lane (`col = 39`):** Always kept `0` (or masked with `kTailMask = {0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x0000}` on `v4` before stores/reductions) so reductions, min/max, and counts are **bit-identical** to the `18×39` scalar reference.
- **Self-cap vectors (`57` elements):** Pad `sc_rx[18]` → `24` (`3` vectors) and `sc_tx[39]` → `40` (`5` vectors), aligned to 16 bytes.

### 8.2 Hot Loops & Exact Bit-Preserving NEON Kernels

| Hot Function | Iterations / Frame | Stock Bottleneck | NEON `18×40` Strategy & Precision Guarantee |
| :--- | :---: | :--- | :--- |
| **`get_base_delta()`** | `702` nodes (`×3` buffers) | 8-wide unaligned copy + 7-elem scalar tail | `vld1q_s16` + `vsubq_s16` (host-base) or `vst1q_s16` (diff-frame), 90 vectors total; zero rounding error. |
| **`filter_noise()`** | `702` nodes (every frame) | Unaligned loads + scalar tail + 8-lane branchy count | `vcgeq_s16(v, v_thr)` → `vandq_s16(v, mask)` → accumulate `vsubq_s16(cnt, vreinterpretq_s16_u16(mask))` (since `0xFFFF == -1`, subtracting adds `+1` per lane!), mask lane 7 of `v4` before `vaddvq_s16`. |
| **`filter_water_noise_by_sc()`** | `702` nodes (water mode) | Broadcast `sc_rx[r]` + 7-elem scalar tail | Broadcast `v_rx = vdupq_n_s16(sc_rx[r])`; per vector `v_tx = vld1q_s16(&sc_tx[c])`: `zero_mask = vorrq_u16(vorrq_u16(vcltq_s16(v_tx, v_m20), vcltq_s16(v_rx, v_m20)), vandq_u16(vcltzq_s16(v_tx), vcltzq_s16(v_rx)))`; `vbicq_s16(v_mc, vreinterpretq_s16_u16(zero_mask))`. Exact bit-for-bit match. |
| **`delta_iir_filter()`** & **`sc_diff_iir_filter()`** | `702` / `57` nodes | 4-wide scalar `/ 100` magic multiply | Widen `vmovl_s16` (`int32x4_t`), compute `acc = vmlal_n_s16(vmull_n_s16(curr, 100 - a), prev, a)`, then exact truncating `/ 100` via `vqdmulhq_n_s32` / `smull` with `0x51eb851f` + sign-bit correction `(acc >> 31)` so negative values truncate toward zero identically to C `/`! |
| **`global_diff_gaussian_filter()`** | `702` nodes (water mode) | Scalar 3×3 loop + integer division | For interior rows `r ∈ [1, 16]` and interior cols `c ∈ [1, 37]`, `W_c + N_nbr == 8 + 8 == 16`! Compute `sum = 8*c + ul + u + ur + l + r + dl + d + dr` in `int32x4_t` (no overflow since `|x| < 32768`), apply C truncating `/ 16`: `(sum + ((sum >> 31) & 15)) >> 4`, and blend only where `center >= 100` via `vbslq_s16`. Handle 1-pixel border (`112` nodes) with exact `/ 13` and `/ 11` scalar loop. |
| **`row_noise_diff_filter()`** | `18×39` (noisy frames, Onyx) | Column-strided (`+39` shorts) scalar loop | Process **8 TX columns in parallel** across `r = 0..17` (5 column-groups of 8 columns = 40 cols): load row `r` contiguously (`vld1q_s16`), mask `v >= 51`, accumulate `cnt[8]` in `int16x8_t` and `sum_sq[8]` in two `int32x4_t` via `vmlal_s16`! Eliminates all strided cache misses and guarantees exact `int32_t` sum-of-squares before `sqrt()`. |
| **`base_compensate()`** | `18×39` (host-base mode) | Row freeze scan + scalar IIR | Row freeze check: `vmaxvq_s16` / `vminvq_s16` over the 5 vectors (`v4` masked) checks the entire row in 10 cycles! If not frozen, vectorize `d / rate` using precomputed reciprocal table for `rate ∈ {2,3,4,12}` and fallback to `(5*d)/(rate+|d|)` only on lanes where `|step| < 4` (using `vbslq_s16`). |
| **`abnormal_rawdata_check()`** | `18×36` (host-base `mode=1`) | Unaligned 8-wide `abs(x[c+2]-x[c])` | Use `vextq_s16(v_curr, v_next, 2)` and `vabdq_s16` to compute `g[r,c] = |x[c+2]-x[c]| + |x[c+3]-x[c+1]|` with zero unaligned loads, then `vsubq_s16` + `vmaxq_s16(0)` against `consis_noise_thd` (`15`/`30`) and `vaddlvq_s16` reduction. |

### 8.3 Reference NEON Implementation Pattern (`filter_noise` & `row_noise_diff_filter`)

```cpp
// Bit-exact ARM64 NEON filter_noise on 18x40 padded matrix (col 39 = 0)
int filter_noise_neon(int16_t (*__restrict mc_diff)[40], int16_t thr) {
    const int16x8_t v_thr = vdupq_n_s16(thr);
    const uint16x8_t v_tail_mask = {0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x0000};
    int16x8_t v_neg_cnt = vdupq_n_s16(0);

    for (int r = 0; r < 18; ++r) {
        int16_t* row = mc_diff[r];
        for (int blk = 0; blk < 5; ++blk) {
            int16x8_t v = vld1q_s16(row + blk * 8);
            uint16x8_t keep = vcgeq_s16(v, v_thr);
            if (blk == 4) keep = vandq_u16(keep, v_tail_mask);
            int16x8_t out = vandq_s16(v, vreinterpretq_s16_u16(keep));
            vst1q_s16(row + blk * 8, out);
            // Non-zero surviving lanes (also handles thr <= 0 identically to stock)
            uint16x8_t nz = vcgtq_s16(out, vdupq_n_s16(0)); // or vmvnq_u16(vceqq_s16(out, 0))
            if (thr <= 0) nz = vandq_u16(vmvnq_u16(vceqq_s16(out, vdupq_n_s16(0))), keep);
            v_neg_cnt = vaddq_s16(v_neg_cnt, vreinterpretq_s16_u16(nz));
        }
    }
    return -static_cast<int>(vaddvq_s16(v_neg_cnt));
}
```

### 8.4 Verification & Acceptance Criteria for `thp_oss`

1. **Bit-Exact Differential Test:** Replay captured raw/diff frame dumps (dry multi-finger, fast-charger noise, wet screen/droplets, palm/cheek press, and CSOT vs TM ghost-block scenarios) through both stock `libtouchreport_alg.so` and `thp_oss` NEON kernels; assert `0` LSB difference across `mc_diff[18][39]`, `sc_diff[57]`, `water_mode`, `palm_status`, and `filter_noise()` return counts.
2. **Stuck-Touch Invariant:** Whenever `palm_status` transitions `0 → 1`, verify all active MT slots emit `ABS_MT_TRACKING_ID = -1` (Touch Up) on the exact same frame with zero residual ghost pointers.
3. **Latency Budget:** Total false-touch prevention pipeline (`get_base_delta` + `row_noise_diff_filter` + `global_diff_gaussian_filter` + `sc_diff_iir_filter` + `delta_iir_filter` + `water_sts_check` + `palm_process` + `filter_noise` + `filter_water_noise_by_sc`) must execute in `< 120 µs` on SM8735 little/mid cores (`cpu_mask=3`) to comfortably sustain `480 Hz` game report rate (`2.08 ms` frame budget).
