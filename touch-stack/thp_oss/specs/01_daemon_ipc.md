# Spec A (`01_daemon_ipc.md`): `libtouchreport.so` Daemon, Threading & Kernel IPC Specification

**Status:** Implementation-Ready Reference (Tahap 2 — THP OSS Clean-Room Replacement)  
**Target Artifact:** Drop-in replacement for `/odm/lib64/libtouchreport.so` (and its `/dev/xiaomi-touch` IPC contract shared with `libtouchreport_hal.so`)  
**Primary Sources Verified:**
- Decompiled `libtouchreport.so` (`core-25.04.25.001`, 199 functions / 37 exported symbols)
- Decompiled `libtouchreport_hal.so` (`hal-26.01.28.001`, `/dev/xiaomi-touch` fd, `mmap`, `poll`, `ioctl`, thread manager, report v2)
- Decompiled `libtouchreport_alg.so` (`alg_pass_suspend_state_core`, `alg_cmd_pass_suspend_state`)
- Kernel driver UAPI & implementation (`src/kernel/xiaomi/sm8735-modules/qcom/opensource/touch-drivers/`):
  - `include/uapi/touch/xiaomi_touch.h`
  - `xiaomi/xiaomi_touch.h`
  - `xiaomi/xiaomi_touch_type_common.h`
  - `xiaomi/xiaomi_touch_operations.c`
  - `xiaomi/xiaomi_touch_device.c`
  - `xiaomi/xiaomi_touch_mode.c`
  - `xiaomi/xiaomi_touch_evdev.c`
- Yasvara AIDL HAL host (`src/vendor/yasvara/touch-stack/cpp/yasvara_touchfeature_service.cpp`, `rust/src/uapi.rs`)

---

## 1. Architectural Overview & Module Split

Stock Xiaomi Touch Host Processing (THP) splits userspace into a 4-slot plugin architecture orchestrated by `libtouchreport.so` (`DAT_00116d38[0..3]`):

| Slot | Global Pointer | Shared Library (`touch_id == 0` / `touch_id > 0`) | Registration Symbol | Role |
|---|---|---|---|---|
| 0 | `submodules[0]` (`0x116d38`) | `libtouchreport_hal.so` / `libtouchreport%d_hal.so` | `register_hal_module` | Owns `/dev/xiaomi-touch` fd, `ioctl`/`mmap`/`poll`, thread creation, timers, frame decode, point reporting (`UPDATE_REPORT_POINT`) |
| 1 | `submodules[1]` (`0x116d40`) | `libtouchreport_alg.so` / `libtouchreport%d_alg.so` (or INI `project_infor.alg_1_so_name`) | `register_alg_module` | Stage-1 frame preprocessing (`+0x58`: `update_frame_data`) & Stage-2 coordinate computation (`+0x60`: `update_diff_data`) when `alg_2` absent |
| 2 | `submodules[2]` (`0x116d48`) | `libtouchreport_alg_2.so` / `libtouchreport%d_alg_2.so` (or INI `project_infor.alg_2_so_name`) | `register_alg_module` | Optional Stage-2 coordinate algorithm (`+0x60`: `update_diff_data`) |
| 3 | `submodules[3]` (`0x116d50`) | `libtouchreport_sensor.so` / `libtouchreport%d_sensor.so` | `register_sensor_module` | Optional sensorhub / IMU / attitude / palm helper |

`dlopen(..., RTLD_NOW)` search order in `open_so_file` (`FUN_001092f8`):
1. `/odm/lib64/<name>`
2. `/vendor/lib64/<name>`
3. Direct `<name>` (linker default namespace)

**OSS Consolidation Note:** In `thp_oss`, `libtouchreport.so` may either preserve the 4-slot dynamic plugin ABI or statically link the HAL/ALG/Sensor stages into a single `libtouchreport.so` while preserving the exact exported C ABI consumed by `vendor.xiaomi.hw.touchfeature-service` and diagnostic CLI tools.

---

## 2. Exact Exported C ABI of `libtouchreport.so`

### 2.1 Primary Entry Points Called by `touchfeature-service`

`yasvara_touchfeature_service.cpp` (`runThpDaemon`) resolves three symbols via `dlsym` after `dlopen("/odm/lib64/libtouchreport.so", RTLD_NOW)`:

```c
#ifdef __cplusplus
extern "C" {
#endif

/*
 * Primary daemon entry point (preferred by touchfeature-service).
 * Sets global touch_id (int8_t), configures log tag "[THP%d]", and enters thp_daemon_main().
 * Blocks until signal/shutdown.
 * Return: 0 on clean exit, -1 (0xffffffff) on submodule init failure.
 */
int thp_daemon_main_for_touch_id(int touch_id);

/*
 * Legacy daemon entry point (uses previously set touch_id, default 0).
 * Blocks until signal/shutdown.
 * Return: 0 on clean exit, -1 (0xffffffff) on submodule init failure.
 */
int thp_daemon_main(void);

/*
 * Synchronous command router invoked by:
 *   1. touchfeature-service::dispatchTouchIoctl() (in-process)
 *   2. Unix abstract socket client handler (touch-socket-client)
 *   3. HAL driver-command consumer thread (touch-cmd-fo, via callback +0x08)
 *
 * Parameters:
 *   data              - Pointer to common_data_t (1032 bytes / 0x408).
 *                       Must match daemon touch_id (data->touch_id == current_touch_id),
 *                       otherwise returns 0 immediately without routing.
 *   forward_to_kernel - In/out flag (int*). Caller initializes to 1 (from HAL/touchfeature)
 *                       or 0 (from socket). Submodules may clear to 0 to suppress kernel
 *                       ioctl forwarding, or set to 1 to require kernel forwarding.
 *
 * Return:
 *   0 on success or ignored; negative error code or queried mode value on GET_* cmds
 *   (last non-zero return value across submodules[0..3] wins).
 */
int thp_daemon_cmd_process(common_data_t *data, int *forward_to_kernel);

#ifdef __cplusplus
}
#endif
```

> **ABI Compatibility Note on `dispatchTouchIoctl`:**
> `yasvara_touchfeature_service.cpp` initializes `int forward_to_kernel = 1;` and calls `thp_rc = cmd_fn(req, &forward_to_kernel);` when `touch_id == 0`. If `forward_to_kernel != 0` (or `req->mode > 10000 && (uint32_t)(req->data_buf[0] - 101) < 26`), it forwards `req` to `/dev/xiaomi-touch` via `COMMON_DATA_CMD`. Otherwise, for `cmd` in `[GET_CUR_VALUE (1) .. GET_MODE_VALUE (5)]`, it stores `req->data_buf[0] = thp_rc`.

### 2.2 Complete Exported Symbol Table (`libtouchreport.so`, 37 Exports)

All 37 exported symbols verified from `symbols.txt` and `decompiled_libtouchreport.c`:

| Symbol | Address | Exact C Signature | Return / Behavior |
|---|---|---|---|
| `thp_daemon_main_for_touch_id` | `0x106be8` | `int thp_daemon_main_for_touch_id(int touch_id)` | Sets `touch_id`, calls `log_set_touch_id()`, runs `thp_daemon_main()`. |
| `thp_daemon_main` | `0x10684c` | `int thp_daemon_main(void)` | Main daemon lifecycle; returns `0` or `-1`. |
| `thp_daemon_cmd_process` | `0x1062a4` | `int thp_daemon_cmd_process(common_data_t *data, int *forward_to_kernel)` | Routes `common_data_t` commands to core + submodules `[0..3]`. |
| `start_main_loop` | `0x108bb4` | `void start_main_loop(void)` | Runs blocking frame acquisition -> ALG stage 1 -> ALG stage 2 loop. |
| `get_submodule_interface` | `0x106298` | `void **get_submodule_interface(void)` | Returns pointer to `submodules[4]` array (`0x116d38`). |
| `hal_module_export_func_init` | `0x109110` | `void **hal_module_export_func_init(int8_t touch_id)` | `dlopen`s HAL `.so` and resolves `register_hal_module`. |
| `other_module_export_func_init` | `0x1094c0` | `void **other_module_export_func_init(const char *alg1_so, const char *alg2_so)` | `dlopen`s ALG1, ALG2, Sensor `.so`s and resolves their register functions. |
| `module_export_func_exit` | `0x1097f4` | `void module_export_func_exit(void)` | `dlclose`s all loaded submodule handles and nulls function pointers. |
| `get_hal_module_callback` | `0x1084c0` | `void *get_hal_module_callback(void)` | Populates and returns HAL callback vtable (`0x1172a0`). |
| `get_alg_module_callback` | `0x107354` | `void *get_alg_module_callback(void)` | Populates and returns ALG callback vtable (`0x117188`). |
| `get_sensor_module_callback` | `0x108e00` | `void *get_sensor_module_callback(void)` | Populates and returns Sensor callback vtable (`0x1172e8`). |
| `start_socket_thread` | `0x105794` | `int start_socket_thread(int touch_id)` | Spawns `touch-socket-server` thread; returns `0` or `-1`. |
| `stop_socket_thread` | `0x105cc8` | `void stop_socket_thread(void)` | Sets stop flag, self-connects to wake `accept()`, joins server thread, closes fds. |
| `send_socket_data_to_client` | `0x1056c8` | `void send_socket_data_to_client(int client_fd, const void *buf)` | `sendto(..., 0x408)` to `client_fd` if `>= 0`, else broadcasts to all 10 active client slots. |
| `fun_log_printf_en` | `0x106fc8` | `void fun_log_printf_en(void)` | Enables stdout `printf` mirroring (used by CLI `main()`). |
| `fun_get_log_printf_en` | `0x106fd8` | `uint8_t fun_get_log_printf_en(void)` | Returns `1` if stdout printf logging is enabled, else `0`. |
| `log_set_touch_id` | `0x106fe4` | `void log_set_touch_id(uint32_t touch_id)` | Formats global Android log tag as `"[THP%d]"` (max 7 bytes). |
| `common_log` | `0x107090` | `void common_log(const char *mod, uint32_t level, const char *fmt, va_list *ap)` | Formats into 1024 B buffer, calls HAL save-log hook (`+0xd0`), emits `ANDROID_LOG_INFO` (`4`) with level char `"AEWIDO"[level]`. |
| `core_log` | `0x1071c8` | `void core_log(uint32_t level, const char *fmt, ...)` | Logs with module `"CORE"` if `level <= core_log_level`. |
| `set_core_log_level` | `0x107288` | `void set_core_log_level(uint32_t level)` | Sets global `core_log_level` (`0..5`). |
| `all_log_set_level` | `0x107284` | `void all_log_set_level(void)` | No-op stub. |
| `alg_hot_area_strategy_check_callback` | `0x107294` | `int alg_hot_area_strategy_check_callback(void *arg1, uint32_t arg2)` | Forwards to `HAL->vtable[+0xb0]`; returns `0xff` if absent. |
| `update_alg_hot_area_param_interfaces` | `0x1072f8` | `int update_alg_hot_area_param_interfaces(void *iface)` | Forwards to `HAL->vtable[+0xa8]`; returns `0xff` if absent. |
| `check_cnt_infor_core` | `0x107b78` | `void check_cnt_infor_core(uint8_t update, const void *frame_hdr)` | Frame counter / drop / delta-time (`0.1 ms`) diagnostic logger. |
| `check_cnt_infor_process` | `0x107d2c` | `void check_cnt_infor_process(void)` | No-op stub. |
| `get_ini_version` | `0x107d30` | `const char *get_ini_version(void)` | Returns `"ini-%04d.%02d.%02d.%03d"` string buffer (`0x117248`). |
| `save_frame_data` | `0x107d3c` | `int save_frame_data(uint16_t *out_buf, int *out_len)` | Serializes active frame header (`0x510` B) + MC/SC/debug buffers for dump. |
| `hal_save_dump_start_callback` | `0x107ff0` | `int hal_save_dump_start_callback(uint16_t *out_buf)` | Collects TLV (`mod_id`, `0x65`, `u32 len`, payload) header from submodules `[0..3]`. |
| `hal_save_dump_callback` | `0x1081ec` | `int hal_save_dump_callback(uint8_t *out_buf)` | Collects per-frame TLV dump blocks from submodules `[0..3]` + frame block (`mod=100, param=100`). |
| `main` | `0x106c2c` | `int main(int argc, char **argv)` | Standalone CLI multiplexer (`<id>`, `touch_report`, `raw`, `test_read`, `socket`, `touch_raw`, `touch_uat`, `-h`). |
| `raw_main` | `0x10987c` | `int raw_main(int argc, char **argv)` | Offline `/data/vendor/touch/raw.dat` -> `raw.dat.csv` + `diff.dat.csv` converter. |
| `read_dump_main` | `0x10b084` | `int read_dump_main(int argc, char **argv)` | Interactive offline replay of `raw.dat` through ALG stage 1 & 2 (`-alg` flag supported). |
| `socket_main` | `0x10c320` | `int socket_main(uint32_t argc, char **argv)` | Abstract Unix socket CLI client (`socket <id> [start-dump|stop-dump]` or interactive `cmd mode len vals...`). |
| `touch_raw_main` | `0x10cb3c` | `int touch_raw_main(int argc, char **argv)` | Live raw frame viewer via `/dev/xiaomi-touch` mmap area 2 + `POLLRDBAND` (`-pm`, `-ps`, `-pa`, `-pt`, `-os`, `-cs`, `-v`). |
| `touch_uat_main` | `0x10d854` | `int touch_uat_main(int argc, char **argv)` | Automated UAT replay of `raw.dat` at 8 ms (`usleep(8000)`) cadence. |
| `entry`, `_FINI_0` | `0x10568c`, `0x10569c` | CRT hooks | Standard ELF entry/fini thunks. |

---

## 3. Kernel UAPI Structs, IOCTL Numbers & Mmap Areas

### 3.1 IOCTL Encoding (`/dev/xiaomi-touch`)

Magic byte: `'T'` (`0x54`). Kernel `xiaomi_touch_dev_ioctl()` validates `_IOC_TYPE(cmd) == 'T'` and dispatches on `_IOC_NR(cmd)`.
- `_IOC_DIR(cmd)` is **only** inspected for `RAW_DATA_INDEX` (`_IOC_WRITE` = producer advance + notify; `_IOC_READ` = consumer pop).
- `_IOC_SIZE(cmd)` is strictly validated for `COMMON_DATA_CMD` (`1032` B) and `HARDWARE_PARAM_CMD` (`214` B).

| `enum ioctl_cmd` | NR | HAL Helper Call `xiaomi_touch_ioctl(nr, sz, arg, dir)` | Exact 32-bit Request Code | `arg` Type / Meaning | Kernel Return |
|---|---|---|---|---|---|
| `COMMON_DATA_CMD` | `0` | `(0, 0x408, &cd, 1\|2)` | `0x44085400` (`_IOW`), `0x84085400` (`_IOR`), `0xc4085400` (`_IOWR`) | `common_data_t *` | `0` on success, `-EINVAL`/`-1` on error |
| `HARDWARE_PARAM_CMD` | `1` | `ioctl(fd, 0x80d65401, &hp)` | `0x80d65401` (`_IOR`, HAL) / `0x40d65401` (`_IOW`, `touch_raw_main`) | `hardware_param_t *` (214 B) | `0` (`copy_to_user` uncopied bytes) or `-EINVAL`/`-1` |
| `SELECT_MMAP_CMD` | `2` | `(2, 0, area, 1)` | `0x40005402` (`_IOW`) | `unsigned long area` (`1..4`) | `0` |
| `SELECT_TOUCH_ID` | `3` | `ioctl(fd, 0x40005403, touch_id)` | `0x40005403` (`_IOW`) | `unsigned long touch_id` (`0` or `1`) | `0` or `-1` (idempotent once set; ignores re-select) |
| `GET_FRAME_DATA_INDEX` | `4` | `(4, 0, 0, 2)` | `0x80005404` (`_IOR`) | `0` (unused) | Ring index `[0 .. frame_data_buf_size - 1]`, or `-1` if empty |
| `RAW_DATA_INDEX` | `5` | `(5, 0, 0, 1)` write / `(5, 0, 0, 2)` read | `0x40005405` (`_IOW`) / `0x80005405` (`_IOR`) | `0` (unused) | Write: `0`; Read: index `[0 .. raw_data_buf_size - 1]` or `-1` if empty |
| `UPDATE_REPORT_POINT` | `6` | `(6, 0, count, 1)` | `0x40005406` (`_IOW`) | `unsigned long event_count` (`u8`, clamped to `73`) | `0` |

### 3.2 Exact C Struct Layouts (LP64 / AArch64)

#### `common_data_t` — **1032 bytes (`0x408`)**
```c
#define CMD_DATA_BUF_SIZE 256

typedef struct common_data {
    int8_t   touch_id;                    /* +0x000 (1 B) */
    uint8_t  cmd;                         /* +0x001 (1 B) enum common_data_cmd (0..11) */
    uint16_t mode;                        /* +0x002 (2 B) enum common_data_mode */
    uint16_t data_len;                    /* +0x004 (2 B) element count (or byte len for strings) */
    /* 2 bytes implicit alignment padding at +0x006..+0x007 */
    int32_t  data_buf[CMD_DATA_BUF_SIZE]; /* +0x008 (1024 B) */
} common_data_t;
_Static_assert(sizeof(common_data_t) == 0x408, "common_data_t ABI mismatch");
```

#### `hardware_param_t` — **214 bytes (`0xd6`)**
```c
typedef struct hardware_param {
    uint16_t x_resolution;                /* +0x00 */
    uint16_t y_resolution;                /* +0x02 */
    uint16_t rx_num;                      /* +0x04 */
    uint16_t tx_num;                      /* +0x06 */
    uint8_t  super_resolution_factor;     /* +0x08 */
    uint8_t  frame_data_page_size;        /* +0x09 (pages per frame slot) */
    uint8_t  frame_data_buf_size;         /* +0x0a (ring slot count) */
    uint8_t  raw_data_page_size;          /* +0x0b (pages per raw slot) */
    uint8_t  raw_data_buf_size;           /* +0x0c (ring slot count) */
    uint8_t  lockdown_info[8];            /* +0x0d..+0x14 */
    char     config_file_name[64];        /* +0x15..+0x54 */
    char     driver_version[64];          /* +0x55..+0x94 */
    char     fw_version[64];              /* +0x95..+0xd4 */
    uint8_t  temp_change_value;           /* +0xd5 */
} hardware_param_t;
_Static_assert(sizeof(hardware_param_t) == 0xd6, "hardware_param_t ABI mismatch");
```

#### `hal_report_piont_t` — **56 bytes (`0x38`)** (kernel typo `piont` preserved)
```c
typedef enum {
    ACTION_DOWN  = 0,
    ACTION_MOVE  = 1,
    ACTION_UP    = 2,
    ACTION_HOVER = 3,
} point_action_t;

typedef enum {
    INPUT_STYLE_FINGER  = 0,
    INPUT_STYLE_STYLUS  = 1,
    INPUT_STYLE_INVALID = 2,
} input_style_t;

typedef enum {
    FINGER_SLOT  = 0,
    FINGER_MAJOR = 1,
    FINGER_MINOR = 2,
    MAX_FINGER_POINT_PROP = 10,
} finger_point_prop_t;

typedef enum {
    STYLUS_SLOT     = 0,
    STYLUS_TILT_X   = 1,
    STYLUS_TILT_Y   = 2,
    STYLUS_DISTANCE = 3,
    STYLUS_PRESSURE = 4,
    MAX_STYLUS_POINT_PROP = 10,
} stylus_point_prop_t;

typedef struct hal_report_piont {
    input_style_t input_style;            /* +0x00 (4 B) */
    union {
        struct {
            int32_t        x;             /* +0x04 (4 B) */
            int32_t        y;             /* +0x08 (4 B) */
            int32_t        prop[10];      /* +0x0c..+0x33 (40 B) */
            point_action_t point_action;  /* +0x34 (4 B) */
        } finger;
        struct {
            int32_t        x;             /* +0x04 (4 B) */
            int32_t        y;             /* +0x08 (4 B) */
            int32_t        prop[10];      /* +0x0c..+0x33 (40 B) */
            point_action_t point_action;  /* +0x34 (4 B) */
        } stylus;
    };
} hal_report_piont_t;
_Static_assert(sizeof(hal_report_piont_t) == 0x38, "hal_report_piont_t ABI mismatch");
```

### 3.3 Mmap Areas `1..4` (`SELECT_MMAP_CMD` + `mmap()`)

Kernel `xiaomi_touch_dev_mmap()` maps physical pages via `remap_pfn_range(..., PAGE_SHARED)` based on the last `SELECT_MMAP_CMD` value stored in `file->private_data->mmap_area`. `SELECT_TOUCH_ID` **must** precede `mmap()` for areas 1, 2, and 4 (area 3 is global across touch IDs).

| Area | `SELECT_MMAP_CMD` arg | Kernel Backing Buffer | Userspace `mmap()` Size | `prot` / `flags` | Direction & Consumer |
|---|---|---|---|---|---|
| **1** | `1` | `xiaomi_touch_data->frame_data_mmap_phy_base` | `hp.frame_data_page_size * hp.frame_data_buf_size * 4096` | `PROT_READ` (`1`), `MAP_SHARED` (`1`) | Kernel -> HAL (`touch-frame-fi`): raw SPI/IC frame ring; slot `i` at `base + i * frame_data_page_size * 4096`. |
| **2** | `2` | `xiaomi_touch_data->raw_data_mmap_phy_base` | `hp.raw_data_page_size * hp.raw_data_buf_size * 4096` | `PROT_READ \| PROT_WRITE` (`3`) in HAL; `PROT_READ` (`1`) in `touch_raw_main`; `MAP_SHARED` (`1`) | HAL -> `touch_raw_main`: decoded MC/SC + `touch_frame_key_infor` + `tp_key_debug_infor` ring; slot `i` at `base + i * raw_data_page_size * 4096`. |
| **3** | `3` | `xiaomi_touch->input_event_time_line_phy_base` | `45 * 4096` (`184320` B) | `PROT_READ`, `MAP_SHARED` | Optional input-event latency timeline (allocated on `write(fd, "enable_input_timeline1", 22)`). |
| **4** | `4` | `report_point_phy_base` (`xiaomi_touch_device.c`) | `4096` (`PAGE_SIZE`, holds up to `4096 / 56 = 73` structs) | `PROT_WRITE` (`2`), `MAP_SHARED` (`1`) | HAL -> Kernel: `hal_report_piont_t[0..N-1]` written before `ioctl(UPDATE_REPORT_POINT, N)`. |

> **Important:** `mmap_area` is per-`struct file` (`private_data_t`), NOT per-thread. If multiple threads share one `/dev/xiaomi-touch` fd, `SELECT_MMAP_CMD` + `mmap()` must be serialized during startup before worker threads run.

---

## 4. Exact Startup Sequence, Thread Topology & Priorities

### 4.1 Caller Bootstrap (`touchfeature-service`)

1. Spawns daemon thread (`std::thread`), sets thread name `"touch-report"` (`prctl(PR_SET_NAME)`).
2. Calls `setpriority(PRIO_PROCESS, 0, -20)`.
3. Calls `sched_setscheduler(0, SCHED_FIFO, { .sched_priority = sched_get_priority_max(SCHED_FIFO) / 2 })` (priority `49` on Linux where `max == 99`).
4. `dlopen("/odm/lib64/libtouchreport.so", RTLD_NOW)` and resolves `thp_daemon_cmd_process`, `thp_daemon_main_for_touch_id`, `thp_daemon_main`.
5. Publishes `thp_cmd_fn_` with release ordering, then invokes `thp_daemon_main_for_touch_id(touch_id)`.

### 4.2 Daemon Initialization Sequence (`thp_daemon_main`)

1. **Signal Handlers:** Installs `thp_daemon_signal_callback` (`FUN_00106b28`) on `SIGINT (2)` and `SIGHUP (1)`. When `daemon_running == 1`, the handler invokes each active submodule's stop/exit hook (`vtable[+0x30]`).
2. **HAL Submodule Load & Init Loop** (retries every `sleep(2)` until success):
   - `hal_module_export_func_init(touch_id)` -> `dlopen` HAL -> `dlsym("register_hal_module")`.
   - Calls `register_hal_module(get_hal_module_callback())` -> populates `submodules[0]`.
   - Calls `HAL->init(touch_id)` (`FUN_0010f560`):
     a. **Open `/dev/xiaomi-touch`:** Loops `access("/dev/xiaomi-touch", R_OK)` + `open("/dev/xiaomi-touch", O_RDWR)` with `usleep(100000)` retry (logs every 50 attempts = 5 s).
     b. **`SELECT_TOUCH_ID`:** `ioctl(fd, 0x40005403, (unsigned long)touch_id)`. On failure, `sleep(1)` and retry.
     c. **`HARDWARE_PARAM_CMD`:** `ioctl(fd, 0x80d65401, &hw_param)`. On failure, `sleep(1)` and retry.
     d. **Init 10 HAL internal sub-components** (`DAT_0013cf70[0..9]`):
        - `send_to_driver`
        - `read_config_param` -> parses panel INI (`hw_param.config_file_name`), invokes `config_param_callback` (`FUN_00108680`) in `libtouchreport.so`:
          - Reads `project_infor.alg_1_so_name` (default `"libtouchreport_alg.so"`) and `project_infor.alg_2_so_name` (default `"libtouchreport_alg_2.so"`).
          - Loads `ALG1`, `ALG2` (optional), and `SENSOR` (optional) in a retry loop (`sleep(2)` until `ALG1 != NULL`).
          - Broadcasts parsed config (`vtable[+0x70]`) to all loaded submodules `[0..3]`.
          - Reads `project_infor.ini_file_version` -> formats `"ini-%04d.%02d.%02d.%03d"`.
          - **CPU Affinity Pinning:** Reads `hw.cpu_mask` from INI (default `0xe` = CPUs 1, 2, 3), builds `cpu_set_t`, calls `sched_setaffinity(0, 128, &cpuset)`.
        - `report` (`FUN_00121c6c`): `SELECT_MMAP_CMD(4)` -> `mmap(NULL, 4096, PROT_WRITE, MAP_SHARED, fd, 0)`. Initializes `prop[FINGER_SLOT] = -1` for slots `0..9` (offsets `0x0c, 0x44, ..., 0x204`). Spawns `touch-report-point` (RT).
        - `get_frame_data` (`FUN_00113d2c`): `SELECT_MMAP_CMD(1)` -> `mmap(NULL, frame_data_page_size * frame_data_buf_size * 4096, PROT_READ, MAP_SHARED, fd, 0)`. Initializes mutex/condvar, registers main & frame watchdog timers, spawns `touch-frame-fi` (RT).
        - `get_cmd`: Registers cmd watchdog timers, spawns `touch-cmd-fi` (RT) and `touch-cmd-fo` (RT).
        - `raw_data` (`FUN_0011c1e0`): `SELECT_MMAP_CMD(2)` -> `mmap(NULL, raw_data_page_size * raw_data_buf_size * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)`. Drains `RAW_DATA_INDEX` to sync producer index.
        - `dump`, `save_log`, `hot_area`, `stylus_hopping`.
3. **Other Submodules Init:** Calls `submodules[1]->init(touch_id)`, `submodules[2]->init(touch_id)`, `submodules[3]->init(touch_id)` (non-zero return aborts `thp_daemon_main` with `-1`).
4. **Notify Kernel Ready & Version:**
   - Calls `HAL->send_to_driver(5, &one, 1)` -> `COMMON_DATA_CMD` (`SET_CUR_VALUE`, mode `THP_HAL_INIT_READY` = `1004` / `0x3ec`, `data_buf[0] = 1`).
   - Builds combined version string (`core-25.04.25.001` + submodule versions + `ini-...`) and sends via `HAL->send_to_driver(6, ver_buf, len)` (`THP_HAL_BUILD_VERSION` = `1005`).
5. **Rename Main Thread & Start Socket Server:**
   - `prctl(PR_SET_NAME, "touch-main-loop")`.
   - `start_socket_thread(touch_id)` -> spawns `touch-socket-server` (abstract Unix `AF_UNIX`/`SOCK_STREAM` socket `\0thp_socket` / `\0thp_socket%d`, `listen(fd, 10)`).
   - Binds atrace function pointers from `HAL->get_utils()` (`+0xe8`).
6. **Enter Main Frame Loop:** Sets `daemon_running = 1` (`DAT_00116d80`), calls `start_main_loop()`.
7. **Teardown:** On exit, clears `daemon_running = 0`, calls `stop_socket_thread()`, calls `module_export_func_exit()`.

### 4.3 Thread Inventory & Scheduling

HAL's `create_thread(name, routine, arg, is_rt)` maintains a fixed table of 15 thread slots (`0..14`) with 5 retries on `pthread_create` failure.

| Thread Name (`prctl`) | Creator | `is_rt` / Scheduling | Primary Role |
|---|---|---|---|
| `touch-main-loop` (was `touch-report`) | `touchfeature-service` | `SCHED_FIFO` prio 49, `nice -20`, pinned to `hw.cpu_mask` (default `0xe` = CPUs 1-3) | Main frame consumer: waits on decoded frame, runs `ALG1->update_frame_data()` + `ALG1/2->update_diff_data()` |
| `touch-frame-fi` | HAL `get_frame_data` | `is_rt = 1` (inherits RT policy from caller) | `poll(POLLPRI)` on `/dev/xiaomi-touch` + exit `eventfd`; calls `GET_FRAME_DATA_INDEX`; decodes SPI frame; signals `touch-main-loop` |
| `touch-report-point` | HAL `report` | `is_rt = 1` | Point interpolation & commit to mmap area 4 + `ioctl(UPDATE_REPORT_POINT)` |
| `touch-cmd-fi` | HAL `get_cmd` | `is_rt = 1` | `poll(POLLRDNORM)` on `/dev/xiaomi-touch` + exit `eventfd`; `pread(fd, slot, 0x408, 0)` into 8-slot ring; signals `touch-cmd-fo` |
| `touch-cmd-fo` | HAL `get_cmd` | `is_rt = 1` | Pops `common_data_t` from 8-slot ring; calls `thp_daemon_cmd_process(&cd, &fwd)` |
| `touch-socket-server` | `start_socket_thread` | `is_rt = 0` | `accept()` loop on abstract Unix socket; spawns up to 10 `touch-socket-client` threads |
| `touch-socket-client` | `touch-socket-server` | `is_rt = 0` | `recvfrom(..., 0x408)` -> `thp_daemon_cmd_process` -> `sendto(..., 0x408)` reply |
| `touch-dump` | HAL `dump` | `is_rt = 0` | Async raw/diff frame ring dump writer (15,000-frame ring) |
| `touch-timer-thread` | HAL `register_timer` | `is_rt = 0` | POSIX timer / watchdog monitor for main, frame, and cmd threads |

---

## 5. Exact Frame Processing Loop

### 5.1 End-to-End Pipeline

```text
[Touch IC IRQ / SPI DMA]
        │  kernel copies raw frame into mmap area 1 slot[frame_data_buf_index],
        │  advances frame_data_buf_index, wakes poll_wait_queue_head_for_frame
        ▼
[touch-frame-fi]  (HAL)
  1. poll({ {touch_fd, POLLPRI}, {exit_efd, POLLIN} }, 2, -1)
  2. Check exit_efd; if readable, break & exit thread
  3. idx = ioctl(touch_fd, GET_FRAME_DATA_INDEX (0x80005404), 0)
     - If idx < 0: spurious wake / empty ring -> re-poll
     - Note: kernel ring has NO backpressure; if writer laps reader, frame is silently overwritten
  4. Read raw SPI packet from mmap_area_1[idx] (offset = idx * frame_data_page_size * 4096)
  5. IC-specific decode (MC matrix, SC RX/TX, timestamp, frame_cnt, ic_head_cnt, debug_buf)
  6. Store decoded frame & signal condvar to wake touch-main-loop
        │
        ▼
[touch-main-loop] (start_main_loop in libtouchreport.so)
  while (HAL->get_frame(&frame_ptr, &diff_ptr) == 0):
    1. rc = ALG1->update_frame_data(frame_ptr)      // vtable +0x58
    2. if (rc == 0):
         stage2->update_diff_data(diff_ptr, frame_ptr)  // vtable +0x60 (ALG2 if present, else ALG1)
       else:
         core_log(DEBUG, "alg1 return a illegal value: %d", rc)
        │  (ALG computes final finger/stylus coordinates, palm/edge/water/jitter/Kalman filters,
        │   then invokes HAL report callback)
        ▼
[HAL Report Stage] (FUN_00121e54 / FUN_0012231c / touch-report-point)
  1. For each finger event (slot 0..9, input_style = INPUT_STYLE_FINGER):
     - Update active finger bitmask (`u16` at report_ctx+4): set bit `slot` on DOWN/MOVE, clear on UP
     - Find matching `slot` or first `-1` slot in mmap area 4 (`hal_report_piont_t[0..9]`)
     - Copy 56-byte `hal_report_piont_t` into `mmap_area_4[entry_idx]`
     - Increment `finger_event_count` (`report_ctx+6`) if newly allocated slot
  2. For stylus event (input_style = INPUT_STYLE_STYLUS):
     - Copy 56-byte `hal_report_piont_t` into `mmap_area_4[...]`
  3. Commit frame to kernel input subsystem:
     - `ioctl(touch_fd, UPDATE_REPORT_POINT (0x40005406), event_count)`
     - Reset all 10 `mmap_area_4[i].finger.prop[FINGER_SLOT] = -1` and `event_count = 0`
        │
        ▼
[Kernel xiaomi_touch_device.c: report_touch_event(touch_id, event_count)]
  1. Clamp `event_count` to `MAX_REPORT_POINT_COUNT` (73)
  2. Lock `ts_report_mutex[touch_id]`
  3. For `i = 0 .. event_count - 1`:
     - `INPUT_STYLE_FINGER`: validate `0 <= slot < 10`, apply `xiaomi_touch_filter_should_suppress()`,
       emit `BTN_TOUCH`/`BTN_TOOL_FINGER`/`ABS_MT_SLOT`/`MT_TOOL_FINGER`/`ABS_MT_POSITION_X,Y`/
       `ABS_MT_TOUCH_MAJOR,MINOR`; clear `BTN_TOUCH`/`BTN_TOOL_FINGER` when active slot bitmap == 0
     - `INPUT_STYLE_STYLUS`: emit `BTN_TOUCH`/`BTN_TOOL_PEN`/`ABS_X,Y,PRESSURE,DISTANCE,TILT_X,Y`
  4. `input_sync(input_dev)` if any finger reported; `input_sync(stylus_input_dev)` if any stylus reported
  5. Unlock `ts_report_mutex[touch_id]`
```

### 5.2 Kernel `poll()` Event Demultiplexing

`xiaomi_touch_dev_poll()` uses the exact `pollfd.events` bitmask to pick a dedicated waitqueue so threads do not thunder-herd each other:

| `pollfd.events` | Kernel Waitqueue | Readiness Condition | Consumer |
|---|---|---|---|
| `POLLPRI` (`0x0002`) | `poll_wait_queue_head_for_frame` | `client->frame_data_index != dev->frame_data_buf_index` | `touch-frame-fi` |
| `POLLRDNORM` (`0x0040`) | `poll_wait_queue_head_for_cmd` | `client->common_data_index != dev->common_data_buf_index` | `touch-cmd-fi` |
| `POLLRDBAND` (`0x0080`) | `poll_wait_queue_head_for_raw` | `client->raw_data_index != dev->raw_data_buf_index` | `touch_raw_main` |
| Any combination | `poll_wait_queue_head` | Any of the above | Generic pollers |

> **OSS Rule:** Always poll each channel with its single exact event bit (`POLLPRI` for frames, `POLLRDNORM` for commands, `POLLRDBAND` for raw) to stay on the dedicated waitqueue.

---

## 6. Exact Command Routing (`thp_daemon_cmd_process` & `COMMON_DATA_CMD`)

### 6.1 `enum common_data_cmd` (`0..11`) Semantics

| Value | Name | Kernel `xiaomi_touch_mode()` Behavior | Userspace / Socket Handling |
|---|---|---|---|
| `0` | `SET_CUR_VALUE` | Sets mode value (`xiaomi_touch_set_mode_value`); if `mode == 10001` & `val in 101..126`, sends netlink msg. | Routed to all submodules; `mode == Touch_Debug_Level (18)` also sets `core_log_level`. |
| `1` | `GET_CUR_VALUE` | Reads current mode value into `data_buf[0]` (`copy_to_user`). | Socket preserves `data_len` on reply (`cmd - 1 <= 4`). |
| `2` | `GET_DEF_VALUE` | Reads default mode value into `data_buf[0]`. | Same as `GET_CUR_VALUE`. |
| `3` | `GET_MIN_VALUE` | Reads minimum mode value into `data_buf[0]`. | Same as `GET_CUR_VALUE`. |
| `4` | `GET_MAX_VALUE` | Reads maximum mode value into `data_buf[0]`. | Same as `GET_CUR_VALUE`. |
| `5` | `GET_MODE_VALUE` | Reads `[cur, def, min, max]` (4 ints) into `data_buf[0..3]`. | Same as `GET_CUR_VALUE`. |
| `6` | `RESET_MODE` | Resets mode to default (`xiaomi_touch_reset_mode`). | Routed to submodules; socket clears `data_len = 0` on reply. |
| `7` | `SET_LONG_VALUE` | Multi-word payload (`data_len` ints); `Touch_Thp_Gesture_Type (32)` takes lockless fast path (`xiaomi_touch_set_mode_value_non_lock`). | Routed to submodules; socket clears `data_len = 0` on reply. |
| `8` | `SET_THP_IC_CUR_VALUE` | Invokes `hardware_operation.htc_ic_setModeValue(&common_data)` directly on touch IC (`enum THP_IC_MODE_TYPE`, `3000+`). | Issued by HAL `send_to_driver` (`ioctl(0, 0x408, &cd, 1)`). |
| `9` | `GET_THP_IC_CUR_VALUE` | Invokes `htc_ic_getModeValue`, updates cached value, `copy_to_user`. | Socket preserves `data_len` and prints hex bytes on reply. |
| `10` | `SET_CMD_FOR_THP` | Enqueues `common_data` into kernel `common_data_buf[10]` ring as `SET_CUR_VALUE` and wakes `POLLRDNORM`. | Received asynchronously by `touch-cmd-fi` -> `touch-cmd-fo` -> `thp_daemon_cmd_process`. |
| `11` | `SET_CMD_FOR_DRIVER` | Handles `Touch_Palm_Sensor (26)` -> `update_palm_sensor_value(data_buf[0])`. | Issued by HAL `send_to_driver(0, &val, 1)` to push palm sensor state to kernel. |

### 6.2 `thp_daemon_cmd_process(common_data_t *data, int *forward_to_kernel)` Exact Logic

1. **Touch ID Filter:** If `data->touch_id != current_touch_id`, return `0` immediately.
2. **Log Level Selection:** Logs `type (cmd), mode, size (data_len), value[0]` at level `4` (DEBUG) for noisy modes `Touch_Hand_Detect_Result (28 / 0x1c)`, `Touch_Thp_Gesture_Type (32 / 0x20)`, `1086 (0x43e)`, `1088 (0x440)`; level `3` (INFO) for all others.
3. **Version Query Fast-Path (`mode == 1005 / 0x3ed` [`THP_HAL_BUILD_VERSION`] or `mode == 1018 / 0x3fa` [`THP_PRINT_RUN_INFOR`]):**
   - Formats `"begin1 %d %s end1"` into `data->data_buf` (max `0x400` B) with combined core + submodule + INI version string.
   - Sets `data->data_len` to formatted byte length and returns `0` immediately (does NOT call submodules).
4. **Screen On/Off & Suspend/Resume Intercept (`mode == Touch_Suspend (27 / 0x1b)`):**
   - Kernel `enum suspend_state` values in `data->data_buf[0]`:
     - `0`: `XIAOMI_TOUCH_RESUME` -> screen ON / active
     - `1`: `XIAOMI_TOUCH_SUSPEND` -> screen OFF / suspend
     - `2`: `XIAOMI_TOUCH_LP1` -> low-power / AOD 1
     - `3`: `XIAOMI_TOUCH_LP2` -> low-power / AOD 2
     - `4`: `XIAOMI_TOUCH_SENSORHUB_ENABLE` -> **SKIPPED**
     - `5`: `XIAOMI_TOUCH_SENSORHUB_DISABLE` -> **SKIPPED**
     - `6`: `XIAOMI_TOUCH_SENSORHUB_NONUIENABLE` -> **SKIPPED**
   - **Exact check:** `if ((uint32_t)(data->data_buf[0] - 4) < 3)` -> logs `"skip sensorhub state change"` and returns `0` without notifying submodules.
   - **Otherwise:** Computes `bool is_suspended = (data->data_buf[0] != 0)` and invokes `submodules[i]->suspend_resume(is_suspended)` (`vtable[+0x48]`) in strict order `i = 0 (HAL), 1 (ALG1), 2 (ALG2), 3 (SENSOR)` for every loaded & initialized (`+0x20 != 0`) submodule. Returns `0`.
   - **Note:** `Touch_Suspend` does NOT fall through to `vtable[+0x50]` (`receive_common_data`).
5. **Core Debug Level Intercept (`mode == Touch_Debug_Level (18 / 0x12)` and `cmd == SET_CUR_VALUE (0)`):**
   - If `(uint32_t)data->data_buf[0] < 6`, calls `set_core_log_level(data->data_buf[0])`.
   - Sets `*forward_to_kernel = 1`.
   - Falls through to submodule dispatch so HAL/ALG/Sensor also update their own log levels.
6. **Submodule Broadcast (`vtable[+0x50]` = `receive_common_data(data, forward_to_kernel)`):**
   - Calls `submodules[0..3]->receive_common_data(data, forward_to_kernel)` sequentially for each active (`+0x20 != 0`) submodule.
   - Tracks `ret`: initialized to `submodules[0]`'s return value (or `0`); overwritten by any subsequent submodule returning non-zero.
   - Returns `ret`.

### 6.3 Kernel-to-Daemon Async Command Path (`touch-cmd-fi` -> `touch-cmd-fo`)

When the kernel calls `add_common_data_to_buf()` (e.g., on display blank/unblank `Touch_Suspend`, charging status, temperature, VSYNC/FPS, or `SET_CMD_FOR_THP`):
1. Kernel writes `common_data_t` into `xiaomi_touch_data->common_data_buf[10]` (circular buffer of 10 slots) and wakes `poll_wait_queue_head_for_cmd` (`POLLRDNORM`).
2. `touch-cmd-fi` wakes from `poll({ {touch_fd, POLLRDNORM}, {exit_efd, POLLIN} }, 2, -1)`, arms a 50 s watchdog timer, calls `pread(touch_fd, &ring[write_idx], 0x408, 0)`.
3. Pushes into an 8-slot userspace ring buffer (`DAT_0013d628`, indices `0..7`). If full, locks `DAT_0013d600`, drops the oldest unread slot (`read_idx = (read_idx + 1) % 8`), logs `"common data buf full, skip old index %d"`.
4. Signals `pthread_cond_signal` to wake `touch-cmd-fo`, which pops and calls `thp_daemon_cmd_process(&slot, &fwd)` with `fwd = 1`.

### 6.4 Abstract Unix Socket Protocol (`touch-socket-server` / `socket_main`)

- Socket type: `socket(AF_UNIX, SOCK_STREAM, 0)`.
- Address: Linux abstract namespace (`sun_path[0] = '\0'`, `sun_path[1..]` = `"thp_socket"` for `touch_id == 0`, `"thp_socket<id>"` for `touch_id > 0`; `addrlen = 3 + strlen(name)`).
- Wire frame: Fixed **1032 bytes (`0x408`)** = raw `common_data_t`.
- Server reads in a loop until all `0x408` bytes arrive, verifies `buf.touch_id == daemon_touch_id` (closes client on mismatch), calls `thp_daemon_cmd_process(&buf, &fwd)` with `fwd = 0`:
  - If `cmd` is not in `[1..5]` and `cmd != 9`, sets `buf.data_len = 0`.
  - If `thp_daemon_cmd_process` returns `< 0`, sets `buf.data_len = 0xffff` (`-1`).
  - Sends `0x408`-byte `buf` back via `sendto()`.

---

## 7. Critical Edge Cases & Failure Modes (Hung Touch / False Touch on Wake/Sleep)

An OSS implementation **must** guard against the following failure modes observed in the stock daemon and kernel driver:

### 7.1 Stuck Contacts / Ghost Touches Across Sleep/Wake (`Touch_Suspend`)
- **Mechanism:** If a finger is down when `Touch_Suspend` transitions `0 -> 1/2/3`, failing to synthesize `ACTION_UP` for all active slots before suspending leaves `finger_report_point_bitmap[touch_id]` non-zero in the kernel and `BTN_TOUCH=1` in Android `InputReader`, causing hung touch or instant false drag on wake.
- **Required Mitigation:**
  1. On `suspend_resume(true)`, HAL report stage **must** call `hal_finger_release_all(force=true)` and `hal_stylus_release_all(force=true)`, flushing `ACTION_UP` via `UPDATE_REPORT_POINT` before halting frame delivery.
  2. On `suspend_resume(true)` and `suspend_resume(false)`, ALG **must** reset baseline tracking (`alg_pass_suspend_state_core` sets baseline-reinit flag, clears edge-filter state, clears multi-frame debounce/prediction/Kalman history, and resets idle rate).
  3. **Fix Stock Stylus Release Bug:** In stock `libtouchreport_hal.so` (`FUN_00122414`), `hal_stylus_release_all` sets `stylus_count = 1` (`+8`) but erroneously passes `finger_count` (`+6`, which is `0`) to `ioctl(UPDATE_REPORT_POINT, count)`. In `thp_oss`, pass the actual queued event count (finger + stylus combined) to `UPDATE_REPORT_POINT` so stylus contacts are never stranded on sleep.

### 7.2 Sensorhub State Change (`4, 5, 6`) Misrouting
- **Mechanism:** Kernel emits `Touch_Suspend` with values `4` (`SENSORHUB_ENABLE`), `5` (`SENSORHUB_DISABLE`), `6` (`SENSORHUB_NONUIENABLE`). Treating any non-zero value as `is_suspended = true` without first filtering `value in {4, 5, 6}` will spuriously suspend the THP pipeline while the screen is waking or active.
- **Required Mitigation:** Strictly filter `(uint32_t)(val - 4) < 3` as a no-op before calling `suspend_resume(val != 0)`.

### 7.3 Frame Ring Lapping / Silent Frame Drop (No Kernel Backpressure)
- **Mechanism:** `xiaomi_touch_operations.c` advances `frame_data_buf_index` on every SPI IRQ without waiting for `client->frame_data_index`. If `touch-frame-fi` or `touch-main-loop` is preempted or blocked by I/O, the kernel overwrites the mmap slot being read, producing corrupted raw frames or dropped finger-UP events (causing stuck fingers).
- **Required Mitigation:**
  1. Keep `touch-main-loop`, `touch-frame-fi`, `touch-report-point`, `touch-cmd-fi`, and `touch-cmd-fo` on `SCHED_FIFO` (never run blocking disk/dump I/O or synchronous `fsync` on these threads).
  2. Pin `touch-main-loop` to the performance/mid CPU mask (`hw.cpu_mask`, default `0xe`), never core 0 where heavy IRQ/ksoftirq storms land.
  3. Drain all pending indices (`while ((idx = ioctl(fd, GET_FRAME_DATA_INDEX, 0)) >= 0)`) or track `ic_frame_cnt` discontinuities; on frame-counter jump, do not extrapolate stale velocity.

### 7.4 Command Ring Overflow Dropping `Touch_Suspend` / Resume Events
- **Mechanism:** Both kernel (`COMMON_DATA_BUF_SIZE = 10`) and stock HAL (`touch-cmd-fi`, 8 slots) drop oldest commands if `touch-cmd-fo` stalls. Dropping a `Touch_Suspend = 0` (resume) leaves ALG permanently suspended -> **complete hung touch after wake**.
- **Required Mitigation:**
  1. Never block `thp_daemon_cmd_process` on locks held by `touch-main-loop` during slow operations.
  2. Use a larger userspace command queue (e.g., 32 slots) and coalesce or prioritize state-critical commands (`Touch_Suspend`, `Touch_Power_Status`) so a burst of `THP_HAL_DISPLAY_FPS` / `THP_BASE_STATUS` events can never evict a resume transition.

### 7.5 `SELECT_TOUCH_ID` Re-Selection & `mmap` Race
- **Mechanism:** Kernel `SELECT_TOUCH_ID` is write-once per `fd` (`if (client_private_data->touch_id < 0)`), and `mmap()` relies on the mutable `client_private_data->mmap_area` field. Calling `SELECT_MMAP_CMD` concurrently from two threads on the same `fd` causes one thread to `mmap` the wrong physical buffer (e.g., mapping area 1 frame buffer as area 4 report buffer -> immediate kernel/input corruption or crash).
- **Required Mitigation:** Perform all `SELECT_MMAP_CMD` + `mmap()` calls sequentially during single-threaded startup before spawning worker threads, or guard `(SELECT_MMAP_CMD, mmap)` with a mutex.

### 7.6 `UPDATE_REPORT_POINT` Batching & Empty-Slot Hazard
- **Mechanism:** Kernel `report_touch_event()` loops `0 .. event_count - 1` and drops any entry with `slot < 0 || slot >= 10`. If `event_count` exceeds the number of populated entries, kernel reads stale `-1` slots (logging errors) or stale previous-frame points (causing phantom touches).
- **Required Mitigation:** Pack all events for a frame contiguously into `mmap_area_4[0 .. count - 1]`, execute a store memory barrier (`__atomic_thread_fence(__ATOMIC_RELEASE)`) before `ioctl(fd, UPDATE_REPORT_POINT, count)`, and reset `count = 0` and slot sentinels to `-1` immediately after the ioctl returns.

### 7.7 Socket Client Leak & Shutdown Deadlock (`stop_socket_thread`)
- **Mechanism:** Stock `stop_socket_thread()` has a copy-paste bug: slots `1..9` all call `close(slot[0].fd)` (`DAT_00116c3c`) instead of closing their own `slot[i].fd`, leaking client sockets on restart. Additionally, `accept()` blocks indefinitely until woken by a self-connect.
- **Required Mitigation:** Use `poll()` with an `eventfd` alongside the listening socket in `touch-socket-server` (mirroring `touch-cmd-fi` and `touch-frame-fi`), and iterate `for (i = 0; i < 10; i++)` closing `clients[i].fd` properly on shutdown.

### 7.8 `touchfeature-service` Restart / Early Boot Race
- **Mechanism:** At early boot, `/dev/xiaomi-touch` may not yet exist or the touch driver may not have finished probing `hardware_param_t` when `touchfeature-service` starts `thp_daemon_main_for_touch_id(0)`.
- **Required Mitigation:** Preserve the retry loops (`access` + `open` every `100 ms`; `SELECT_TOUCH_ID` and `HARDWARE_PARAM_CMD` every `1 s`) and emit `THP_HAL_INIT_READY = 1` **only after** all mmaps and worker threads are initialized, so the kernel driver knows userspace THP is live and ready to accept frames.
