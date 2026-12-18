# Spec 06: Live POCO F7 Ground Truth & Shadow-Mode Verification Plan

- **Device**: POCO F7 (`onyx`, SM8735 / Snapdragon 8s Gen 4, adb serial `cf49eff5`)
- **Build**: `yasvara_onyx-userdebug` (`POCO/onyx_global/onyx:17/CP2A.260605.016/OS4.0.2.0.XOLMIXM`)
- **Captured**: 2026-12-15 (read-only live device inspection; live `touchfeature-service` untouched)
- **Target**: Replace proprietary THP processing (`libtouchreport*.so` + `libtensorflowlite_touch_c.so`) with OSS NEON DSP (`thp_oss`) only after passing frame-accurate shadow-mode and replay verification.

---

## 1. Live POCO F7 (`cf49eff5`) Ground Truth

### 1.1 Active Panel Vendor & Loaded THP `.ini`

| Field | Live Value | Source |
| :--- | :--- | :--- |
| **Active Panel Vendor** | **Tianma (TM)** (`project_vendor_id=25`) | `/proc/tp_lockdown_info` + `/odm/firmware/o10u_nova_tm_thp_config.ini` |
| **Display Panel Name** | `mdss_dsi_o10u_36_02_0b_dsc_vid` | `/sys/class/mi_display/disp-DSI-0/panel_info`, `/proc/cmdline` |
| **Panel Cell / Build ID** | `W52AP8028B0510` / `PC0` | `ro.boot.panel_cell_id`, `/sys/class/mi_display/disp-DSI-0/panel_build_id` |
| **Touch IC** | Novatek **NT38771** (`nvt_pid: 0x5999`, `fw_ver: 0x35`, `fw_type: 0x01`) | `/proc/tp_lockdown_info`, `/odm/firmware/o10u/novatek_nt38771_o10u_fw_tm.bin` |
| **Lockdown Info** | `0x46,0x36,0x32,0x30,0x10,0x75,0x31,0x00` | `/proc/tp_lockdown_info` |
| **Sysfs Vendor Tags** | `panel_vendor=F` (`vendor.panel.vendor=16`), `panel_display=6` (`vendor.panel.display=6`), `panel_color=2` (`BLACK`), `touch_vendor=4` | `/sys/class/touch/touch_dev/*`, `getprop` |
| **Driver / HAL Versions** | `driver: nvt_version_2025.08.28-001`, `xiaomi-touch: 2024.08.30-01`, `hal: core-25.04.25.001;hal-26.01.28.001;alg-26.01.28.001;sensor-25.01.23.01;ini-2025.04.25.001` | `/proc/tp_lockdown_info` |
| **Exact Loaded `.ini`** | **`/odm/firmware/o10u_nova_tm_thp_config.ini`** (`18,276` B, `ini_file_version={2025, 04, 25, 001}`) | Confirmed by `ini-2025.04.25.001` in `/proc/tp_lockdown_info` |

**CSOT (`5`) vs TM (`25`) `.ini` Diff Verification**:
Only two `.ini` files exist under `/odm/firmware/`: `o10u_nova_csot_thp_config.ini` (`18,275` B) and `o10u_nova_tm_thp_config.ini` (`18,276` B). A `diff -u` confirms they differ in exactly 3 keys:

| Key | CSOT (`o10u_nova_csot_thp_config.ini`) | TM (`o10u_nova_tm_thp_config.ini`, **active**) |
| :--- | :--- | :--- |
| `project_infor.ini_file_version` | `{2025, 03, 12, 001}` | `{2025, 04, 25, 001}` |
| `project_infor.project_vendor_id` | `5` | `25` |
| `point_filter_small_thd` | `400` | `450` |

**Key Active Geometry & Scan Parameters (`o10u_nova_tm_thp_config.ini`)**:
- Sensing matrix: `hal_row_num=18`, `hal_col_num=39`, `hal_node_num=702` (`18 x 39`), `hal_snode_num=57` (`18 + 39` self-cap), `hal_nnode_num=156` (noise nodes).
- Frame format: `frame_data_type=8`, `use_diff_frame=1`, `use_vendor_so=0`, `dif_base_mode=0`, `tp_frame` size `5216` bytes.
- Display / scaling: `display_x_resolution=1280`, `display_y_resolution=2772`, `super_resolution=100` (`resolution_factor=100`), `normal_super_resolution=1`, `game_super_resolution_default=16` (`0/1: 8`, `2/3: 16`).
- Scan / report rates: normal `120 Hz / 120 Hz`, game `240 Hz / 480 Hz`, game_super `240 Hz / 480 Hz`, vsync `60 Hz / 60 Hz`.
- Thread pinning: `cpu_mask=3` (CPUs `0-1`).

---

### 1.2 `libtensorflowlite_touch_c.so` Dependency Audit (`readelf -d`)

Exhaustive `readelf -d` (`DT_NEEDED`) and binary string scan across `/odm/lib64/`, `/vendor/lib64/`, `/odm/bin/`, `/odm/bin/hw/`, `/vendor/bin/`, and `/vendor/bin/hw/`:

| Binary | Size (B) | `DT_NEEDED` on `libtensorflowlite_touch_c.so`? | Direct Touch Stack `DT_NEEDED` |
| :--- | ---: | :---: | :--- |
| `/odm/lib64/libtouchreport_sensor.so` | `34,336` | **YES (SOLE CONSUMER)** | `libtensorflowlite_touch_c.so`, `libdl.so`, `liblog.so`, `libc.so`, `libm.so` |
| `/odm/bin/hw/vendor.xiaomi.hw.touchfeature-service` | — | No | `libbinder_ndk.so`, `libcutils.so`, `liblog.so`, `vendor.xiaomi.hw.touchfeature-V1-ndk.so`, `libc++.so`, `libc.so`, `libm.so`, `libdl.so` |
| `/odm/lib64/libtouchreport.so` | `62,232` | No | `libdl.so`, `liblog.so`, `libc.so`, `libm.so` |
| `/odm/lib64/libtouchreport_alg.so` | `515,784` | No | `libdl.so`, `liblog.so`, `libc.so`, `libm.so` |
| `/odm/lib64/libtouchreport_hal.so` | `218,696` | No | `libcutils.so`, `libdl.so`, `liblog.so`, `libc.so`, `libm.so` |
| `/odm/lib64/sensors.touch.detect.so` | `52,120` | No | `android.hardware.sensors@1.0/2.0.so`, `libhidlbase.so`, `libutils.so`, `libc++.so`, `libc.so`, `libm.so`, `libdl.so` |
| All other `/odm/lib64/*`, `/vendor/lib64/*`, `/odm/bin/*`, `/vendor/bin/*` | — | **No (0 matches)** | *(Note: `/vendor/lib64/libtensorflowlite_c_vendor.so` is an independent library)* |

**Conclusion**: **`libtouchreport_sensor.so` is the ONLY binary on the device that links `libtensorflowlite_touch_c.so` (`2,923,544` B).** Replacing `libtouchreport_sensor.so` in `thp_oss` cleanly eliminates the entire 2.9 MB TFLite touch blob with zero impact on any other HAL or service.

---

### 1.3 `/dev/input/event7` Exact Input Capabilities (`getevent -lp`)

- **Device**: `/dev/input/event7` (`NVTCapacitiveTouchScreen`, `Bus=001c`, `Phys=input/ts`, `Sysfs=/devices/virtual/input/input8`, `Handlers=event7 cpufreq xiaomitouch kgsl`)
- **Input Properties**: `INPUT_PROP_DIRECT` (`PROP=2`)
- **Event Bitmasks**: `EV=b` (`EV_SYN`, `EV_KEY`, `EV_ABS`), `ABS=661800000000000`

#### `ABS_MT_*` Axes (Must Match Bit-for-Bit)

| Hex | Code Name | Default | Min | Max | Fuzz | Flat | Resolution | Notes |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `0x002f` | `ABS_MT_SLOT` | `0` | `0` | `9` | `0` | `0` | `0` | 10 simultaneous touch slots (`0..9`) |
| `0x0030` | `ABS_MT_TOUCH_MAJOR` | `0` | `0` | `255` | `0` | `0` | `0` | Contact major axis / area proxy |
| `0x0035` | `ABS_MT_POSITION_X` | `0` | `0` | `127999` | `0` | `0` | `0` | `1280 * 100 - 1` (`resolution_factor=100`, 0.01 px units) |
| `0x0036` | `ABS_MT_POSITION_Y` | `0` | `0` | `277199` | `0` | `0` | `0` | `2772 * 100 - 1` (`resolution_factor=100`, 0.01 px units) |
| `0x0039` | `ABS_MT_TRACKING_ID` | `0` | `0` | `65535` | `0` | `0` | `0` | Monotonic contact ID (`-1` on lift) |
| `0x003a` | `ABS_MT_PRESSURE` | `0` | `0` | `1` | `0` | `0` | `0` | Binary pressure / FOD active flag (`0` or `1`) |

#### `KEY_*` & FOD Event Codes

| Hex | Decimal | Linux Name | Role on POCO F7 |
| :---: | :---: | :--- | :--- |
| `0x0074` | `116` | `KEY_POWER` | Power / wake key |
| `0x008f` | `143` | `KEY_WAKEUP` | Double-tap / single-tap wake gesture |
| `0x0145` | `325` | `BTN_TOOL_FINGER` | Single-finger presence indicator |
| `0x014a` | `330` | `BTN_TOUCH` | Global touch down (`1`) / all-up (`0`) |
| `0x0152` | `338` | `BTN_INFO` *(printed as `0152`)* | **Xiaomi FOD press down (`1`) / release (`0`)** |

*(Auxiliary input node `/dev/input/event1` `uinput-xiaomi` carries virtual keys `KEY_HOME`, `KEY_POWER`, `KEY_MENU`, `KEY_BACK`, `BTN_C` and is separate from `event7`.)*

---

### 1.4 Sysfs, Device Nodes & SELinux Contexts (`ls -laZ`)

| Path | Mode | Owner | SELinux Context | Current Value / Notes |
| :--- | :---: | :---: | :--- | :--- |
| `/dev/xiaomi-touch` | `0666` | `system:system` | `u:object_r:touchfeature_device:s0` | Char `10:270`; ioctl `SELECT_TOUCH_ID` (`0x40005403`), `COMMON_DATA` (`0xc4085400`, 1032 B) |
| `/dev/input/event7` | `0660` | `root:input` | `u:object_r:input_device:s0` | Char `13:71`; `NVTCapacitiveTouchScreen` |
| `/dev/xiaomi-fp` | `0666` | `system:system` | `u:object_r:vendor_fingerprint_device:s0` | Char `492:0`; Goodix FOD HAL (`goodix_fod`) |
| `/proc/tp_lockdown_info` | `0664` | `system:system` | `u:object_r:proc_tp_lockdown:s0` | Panel lockdown + active driver/HAL/ini version string |
| `/proc/tp_fw_version` | `0664` | `system:system` | `u:object_r:proc_tp_file:s0` | NT38771 firmware version |
| `/sys/class/touch/touch_dev/gamespace_touch_profile` | `0664` | `system:system` | `u:object_r:sysfs_gamespace_touch:s0` | `edge_filter=0 grip_suppression=0 orientation=0` |
| `/sys/class/touch/touch_dev/gamespace_touch_capabilities` | `0644` | `system:system` | `u:object_r:sysfs_gamespace_touch:s0` | `version=1 edge_filter=0-3 grip_suppression=0-3 orientation=0-3 scope=initial_contact` |
| `/sys/class/touch/touch_dev/gamespace_touch_stats` | `0644` | `system:system` | `u:object_r:sysfs_gamespace_touch:s0` | `edge_rejected=0 grip_rejected=0` |
| `/sys/class/touch/touch_dev/enable_touch_raw` | `0664` | `system:system` | `u:object_r:sysfs_touch_hostprocess:s0` | `1` (THP raw frame mode active) |
| `/sys/class/touch/touch_dev/resolution_factor` | `0664` | `system:system` | `u:object_r:sysfs_touch_hostprocess:s0` | `100` |
| `/sys/class/touch/touch_dev/{abnormal_event,touch_doze_analysis,touch_finger_status,touch_ic_buffer,touch_thp_ic_cmd,touch_thp_ic_cmd_data}` | `0664` | `system:system` | `u:object_r:sysfs_touch_hostprocess:s0` | THP host-processing control/status nodes |
| `/sys/class/touch/touch_dev/fod_press_status` | `0664` | `system:system` | `u:object_r:sysfs_tp_fodstatus:s0` | `0` (also `gesture_double_tap_state`, `gesture_single_tap_state`) |
| `/sys/class/touch/touch_dev/{fod_longpress_gesture_enabled,gesture_double_tap_enabled,gesture_single_tap_enabled}` | `0660` | `system:system` | `u:object_r:vendor_sysfs_sensors:s0` | `fod_longpress_gesture_enabled=1` |
| `/sys/class/touch/touch_dev/palm_sensor` | `0664` | `system:system` | `u:object_r:sysfs_tp_virtual_prox:s0` | `0` |
| `/sys/class/touch/touch_dev/{single_tap_to_wake,touch_nonui_mode}` | `0660` | `system:system` | `u:object_r:sysfs_wake_gesture:s0` | Wake / pocket non-UI mode |
| `/sys/class/touch/touch_dev/{panel_vendor,panel_display,panel_color,touch_vendor,fod_test,touch_log_level}` | `0664` | `root:root` | `u:object_r:sysfs:s0` | Read-only panel identity & debug |

*(All `/sys/class/touch/touch_dev/*` symlinks resolve to `/sys/devices/virtual/touch/touch_dev/`. Platform device `/sys/devices/platform/soc/soc:xiaomi_touch` is labeled `u:object_r:sysfs:s0`.)*

---

### 1.5 Live `touchfeature-service` Threads, RT Priorities & CPU Affinity

- **Process**: `/odm/bin/hw/vendor.xiaomi.hw.touchfeature-service` (live PID `1668`, `user=system`, `group=system input`, `capabilities=SYS_NICE`, `ioprio rt 4`).
- **SM8735 CPU Topology**: `cpu0-1` = 2.016 GHz (LITTLE), `cpu2-4` = 3.0144 GHz (Big), `cpu5-6` = 2.8032 GHz (Big), `cpu7` = 3.2064 GHz (Prime).
- **Loaded Touch Maps**: `libtouchreport.so`, `libtouchreport_hal.so`, `libtouchreport_alg.so`, `libtouchreport_sensor.so`, `libtensorflowlite_touch_c.so`, `vendor.xiaomi.hw.touchfeature-V1-ndk.so`.

| TID | Thread Name (`comm`) | Policy | RT Priority | Nice | Affinity Mask | CPUs | Blocking `WCHAN` (Idle) | Role |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| `1668` | `vendor.xiaomi.h` | `SCHED_OTHER` | `0` | `0` | `0xff` | `0-7` | `binder_ioctl` | AIDL `ITouchFeature/default` binder loop |
| `1675` | `touch-main-loop` | **`SCHED_FIFO`** | **`49`** | `-20` | **`0x3`** | `0-1` | `futex_wait` | THP main DSP & frame dispatch loop |
| `1923` | `touch-report-po` | **`SCHED_FIFO`** | **`49`** | `-20` | **`0x3`** | `0-1` | `do_sigtimedwait` | Timed input report / 480 Hz interpolation |
| `1934` | `touch-timer-thr` | `SCHED_OTHER` | `0` | `0` | **`0x3`** | `0-1` | `do_sigtimedwait` | Watchdog & housekeeping timers |
| `1935` | `touch-frame-fi` | **`SCHED_FIFO`** | **`49`** | `-20` | **`0x3`** | `0-1` | `do_sys_poll` | Polls `/dev/xiaomi-touch` for `5216` B raw frames |
| `1936` | `touch-cmd-fi` | **`SCHED_FIFO`** | **`49`** | `-20` | **`0x3`** | `0-1` | `do_sys_poll` | Polls driver command/event FIFO |
| `1937` | `touch-cmd-fo` | **`SCHED_FIFO`** | **`49`** | `-20` | **`0x3`** | `0-1` | `futex_wait` | Processes `thp_daemon_cmd_process` queue |
| `1938` | `touch-socket-se` | `SCHED_OTHER` | `0` | `0` | **`0x3`** | `0-1` | `skb_recv_datagram` | Debug/dump local socket server |

**Open File Descriptors (17 total)**: `/dev/binderfs/binder`, 2× `/dev/xiaomi-touch`, `/dev/input/event7`, 2× `/sys/kernel/tracing/trace_marker`, `abnormal_event`, `touch_finger_status`, `touch_thp_ic_cmd_data`, 2× `eventfd`, 2× Unix sockets, `/dev/null` (0/1/2).

**Design Mandate for `thp_oss`**: Replicate the exact `SCHED_FIFO` priority `49` and `cpu_mask=3` (`0x3`, LITTLE cores `0-1`) on the frame-reader, DSP, and report-point threads, keeping all I/O logging and binder traffic on `SCHED_OTHER`.

---

## 2. Shadow-Mode & Replay Verification Harness Design

### 2.1 Architecture Overview

Before flipping `/odm/lib64/libtouchreport*.so` to `thp_oss`, we validate our OSS NEON DSP in two non-destructive phases:

1. **Phase A — Deterministic Capture & Offline Differential Replay (`thp_capture` + `thp_replay_diff`)**:
   - Record real `5216`-byte `tp_frame` streams plus synchronized `/dev/input/event7` ground truth on the live POCO F7 across 8 canonical scenarios.
   - Replay the exact `.thpcap` byte streams on-device (`adb shell`) through **both** stock `/odm/lib64/libtouchreport_alg.so` and candidate `libthp_oss_alg.so` in the same process, pinned to `cpu0-1` (`taskset 0x3`) at `SCHED_FIFO 49`.
2. **Phase B — Live Shadow-Mode Co-Execution (`persist.vendor.thp.shadow=1`)**:
   - Stock `libtouchreport_alg.so` remains authoritative and drives `/dev/input/event7`.
   - Each incoming `5216`-byte `tp_frame` is copied into a lock-free SPSC ring buffer (`64` slots × `5248` B = `336` KB, zero heap allocations) consumed by a `SCHED_OTHER` shadow worker running `thp_oss`.
   - Every frame's output is compared in real time against stock; only summary histograms and divergence frames (if any) are written to `/data/vendor/touch/shadow_stats.json`.

---

### 2.2 Capture Format (`.thpcap`)

Binary little-endian stream stored under `/data/vendor/touch/captures/<scenario>_<ts>.thpcap` (pulled to host via `adb pull` for archival and regression CI):

```c
// File Header (64 bytes)
struct thpcap_header_t {
    uint32_t magic;              // 0x50414354 ("TCAP")
    uint16_t version;            // 1
    uint16_t header_bytes;       // 64
    uint32_t frame_bytes;        // 5216 (sizeof(tp_frame))
    uint16_t panel_vendor_id;    // 25 (TM) or 5 (CSOT)
    uint16_t rows;               // 18
    uint16_t cols;               // 39
    uint16_t self_nodes;         // 57
    uint16_t display_w;          // 1280
    uint16_t display_h;          // 2772
    uint16_t resolution_factor;  // 100
    uint16_t scenario_id;        // 1..8 (see Section 2.4)
    uint32_t ic_scan_hz;         // 120 or 240
    uint32_t report_hz;          // 120 or 480
    uint8_t  gamespace_edge;     // 0..3
    uint8_t  gamespace_grip;     // 0..3
    uint8_t  orientation;        // 0..3
    uint8_t  flags;              // bit0: charger_connected, bit1: aod_doze, bit2: glove
    char     ini_version[20];    // "2025.04.25.001"
};

// Per-Frame Record (5280 bytes = 64 B meta + 5216 B raw tp_frame)
struct thpcap_frame_t {
    uint64_t seq;                // Monotonic frame counter
    uint64_t boottime_ns;        // CLOCK_BOOTTIME at frame dequeue
    uint32_t active_slots_mask;  // Snapshot of event7 active slots (bits 0..9)
    uint8_t  fod_key_state;      // Snapshot of event7 KEY 0x0152 (0 or 1)
    uint8_t  fod_press_status;   // Snapshot of sysfs fod_press_status (0 or 1)
    uint8_t  palm_sensor_state;  // Snapshot of sysfs palm_sensor (0 or 1)
    uint8_t  reserved0;
    uint32_t stock_event_count;  // Number of EV_ABS/EV_KEY events emitted by stock for this frame
    uint64_t stock_proc_ns;      // Measured stock alg_compute_points_process() duration
    uint8_t  reserved1[24];
    uint8_t  tp_frame[5216];     // Exact raw 5216-byte frame from /dev/xiaomi-touch
};
```

A companion `<scenario>_<ts>.evlog` binary log captures raw `struct input_event` packets from `/dev/input/event7` (via read-only `O_RDONLY` open — never `EVIOCGRAB`) tagged with `CLOCK_BOOTTIME` for end-to-end verification against kernel input delivery.

---

### 2.3 Non-Destructive Live Capture Paths

To guarantee **zero disruption** to the live touch service during capture:
1. **Primary (Userspace Tap in `yasvara_touchfeature_service` / `libtouchreport_tap.so`)**:
   - Intercepts the `tp_frame` pointer right before `alg_compute_points_process()` when `persist.vendor.thp.capture_path` is set.
   - Performs a single `memcpy` (`5216` B, ~0.4 µs on A720/A520) into a lock-free SPSC ring buffer (`drop_count` atomic incremented if disk writer lags — never blocks the `SCHED_FIFO 49` thread).
   - Dedicated `SCHED_OTHER` writer thread flushes 64 KB batches to `/data/vendor/touch/captures/`.
2. **Fallback (Kernel / Existing Raw Dump Tap)**:
   - Uses existing `xiaomi_touch` raw dump interface (`/sys/class/touch/touch_dev/enable_touch_raw` + `/data/vendor/touch/raw.dat` / `save_frame_data` callback) for quick sanity captures when modifying the userspace service is undesired.

---

### 2.4 Required 8-Scenario Capture Matrix & Acceptance Gates

All 8 scenarios are captured on the live TM panel (`o10u_nova_tm_thp_config.ini`), and re-verified on CSOT (`project_vendor_id=5`, `point_filter_small_thd=400`) via config override test.

| # | Scenario | Capture Protocol & Duration | Scan / Report Hz | Frames (approx.) | Pass / Fail Acceptance Gate |
| :-: | :--- | :--- | :---: | :---: | :--- |
| **1** | **Idle / Baseline** | 60 s untouched on flat desk (30 s unplugged + 30 s charging) | 120 / 120 | 7,200 | **0 false touches**, **0 false FOD**, baseline drift delta matches stock within `±2` ADC counts |
| **2** | **1-Finger Tap & Slow Drag** | 20 taps (center, 4 corners, 4 edges) + slow diagonal & circular drag (30 s) | 120 / 120 & 240 / 480 | 5,400 | Max Euclidean error **`< 1.0 px`** (`< 100` in `100x` subpixel units), `0` missed down/up, latency delta `<= 1` frame |
| **3** | **2-Finger Pinch & Crossing** | Pinch-in/out down to 12 mm spacing, 90° rotation, parallel drag (30 s) | 120 / 120 | 3,600 | Max error **`< 1.0 px`** on both slots, **`0` tracking ID swaps**, `0` false merge/split |
| **4** | **5-Finger Gaming** | 5 simultaneous contacts (left thumb joystick + right aim + 3 claw triggers), `gamespace_touch_profile` active (`edge_filter=2 grip_suppression=2 orientation=1`) (45 s) | 240 / 480 | 10,800 | Max error **`< 1.0 px`** across slots `0..4`, `0` dropped slots, `gamespace_touch_stats` parity |
| **5** | **Palm Resting** | Full flat palm rest, heel-of-hand rest, and palm+index-finger combo (30 s) | 120 / 120 | 3,600 | **`0` false touches** leaked to `event7`, `100%` `palm_sensor` state parity |
| **6** | **Edge Grip** | One-handed bezel grip (portrait `0` & landscape `1/3`, `edge_filter=0..3`, `grip_suppression=0..3`) + valid center taps & edge back-swipe (45 s) | 120 / 120 & 240 / 480 | 7,200 | **`0` false edge touches**, `100%` valid center tap pass-through, edge slide-in gesture preserved |
| **7** | **FOD Press** | 30 FOD presses (10 lockscreen ON, 10 AOD/doze, 10 light/firm/rapid) over optical FOD zone (45 s) | 120 / 120 | 5,400 | **`100%` FOD match** (`KEY 0x0152`, `ABS_MT_PRESSURE` `0/1`, `fod_press_status`), FOD center error **`< 1.0 px`**, press-to-key latency `<= stock` |
| **8** | **Fast Flick-Stop** | 25 ballistic swipes (`> 2000 px/s`) with abrupt finger halt on screen + 10 rapid flick-lifts (30 s) | 240 / 480 | 7,200 | Max error **`< 1.0 px`**, **`0` flying-line/overshoot spikes** (`fly_abnormal_edge_thd=300`, `max_fly_th_per_frame=200`), clean settle within `<= 2` frames |

---

### 2.5 Differential Replay Runner (`thp_replay_diff`) & NEON Microbenchmark

Built as a standalone Android vendor test binary (`/data/local/tmp/thp_replay_diff`, compiled with `-O3 -march=armv9-a+simd+dotprod`):

1. **Dual-Engine Lockstep Execution**:
   - Dynamically loads stock `/odm/lib64/libtouchreport_alg.so` (`dlopen` + `get_alg_module_callback`) with the active `/odm/firmware/o10u_nova_tm_thp_config.ini`.
   - Instantiates `thp_oss::DspPipeline` with the exact same `.ini` parameters.
   - Feeds every `thpcap_frame_t::tp_frame[5216]` sequentially to both engines and collects normalized per-frame output:
     ```c
     struct thp_point_out_t {
         int32_t tracking_id;   // 0..65535, -1 if inactive
         int32_t x_100;         // 0..127999 (ABS_MT_POSITION_X)
         int32_t y_100;         // 0..277199 (ABS_MT_POSITION_Y)
         int32_t touch_major;   // 0..255    (ABS_MT_TOUCH_MAJOR)
         int32_t pressure;      // 0..1      (ABS_MT_PRESSURE)
     };
     struct thp_frame_out_t {
         uint8_t active_count;
         uint8_t fod_down;      // KEY 0x0152 state
         uint8_t palm_active;   // palm_sensor state
         uint8_t edge_rejected; // count rejected by edge/grip filter
         struct thp_point_out_t slots[10];
     };
     ```
2. **Per-Frame Comparison Metrics**:
   - **Coordinate Error**: Minimum-cost bipartite matching between active stock and OSS contacts; Euclidean distance `hypot(dx, dy) / 100.0` in physical pixels. Report `mean`, `p95`, `p99`, and `max` (gate: **`max < 1.00 px`** on all matched frames).
   - **False Positives / False Negatives**: Unmatched OSS contacts on idle/palm/edge frames (gate: **`0`**); missed contacts on tap/multi-touch frames (gate: **`0`**).
   - **Tracking Stability**: Count of `ABS_MT_TRACKING_ID` swaps or unexpected resets while a finger stays down (gate: **`0`**).
   - **FOD Exact Match**: Frame-by-frame agreement on `fod_down` (`KEY 0x0152`) and `ABS_MT_PRESSURE` within `±1` frame of edge transition, with `0` missed presses and `0` false presses (**`100%` match**).
3. **NEON Frame-Time Benchmark (Pinned to Live Execution Environment)**:
   - Executed via `adb -s cf49eff5 shell 'su -c "taskset 0x3 chrt -f 49 /data/local/tmp/thp_replay_diff --bench /data/vendor/touch/captures/*.thpcap"'`.
   - Warmup: 1,000 frames; timed pass: full 50,400+ frames using `CLOCK_MONOTONIC_RAW` / `cntvct_el0`.
   - Reports per-stage breakdown (`diff_decode`, `baseline_update`, `neon_3x3_filter`, `blob_cca`, `subpixel_centroid`, `kalman_iir`, `palm_edge_fod`) and compares `p50 / p95 / p99 / p99.9 / max` (µs) directly against stock `libtouchreport_alg.so`.
   - **Performance Gate on SM8735 LITTLE `cpu0-1` (2.016 GHz)**:
     - Target OSS NEON `p50 <= 120 µs`, **`p99 <= 250 µs`**, **`max <= 600 µs`** (well under `4,167 µs` @ 240 Hz IC scan and `2,083 µs` @ 480 Hz interpolated report, and strictly faster than stock).

---

### 2.6 Staged Switchover & Rollback Gate

No live switch happens until all 3 stages pass in order:

1. **Gate 1 — Offline Replay (`thp_replay_diff`)**: All 8 scenarios pass `< 1.0 px` max error, `0` false touches (idle/palm/edge), `100%` FOD match, and `p99 <= 250 µs` NEON frame time on `cpu0-1`.
2. **Gate 2 — 24h Live Shadow-Mode (`persist.vendor.thp.shadow=1`)**: Run stock as authoritative while `thp_oss` shadows every live frame during normal daily usage + gaming. Pass requires `0` crashes, `0` ring drops, `< 0.01%` frames exceeding `1.0 px` divergence, and `0` FOD mismatches.
3. **Gate 3 — Reversible Live Cutover (`persist.vendor.thp.backend=oss`)**:
   - `yasvara_touchfeature_service` selects `libthp_oss.so` when `persist.vendor.thp.backend=oss`, defaulting to stock on any load failure or watchdog timeout (`> 500 ms` stalled frame loop).
   - Instant rollback via `adb shell setprop persist.vendor.thp.backend stock` (no reflash required).
   - Once validated across both TM (`25`) and CSOT (`5`) panels, remove proprietary `libtouchreport*.so` and `libtensorflowlite_touch_c.so` from the product makefiles.
