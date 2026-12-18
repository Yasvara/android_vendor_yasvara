// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Clean-room C/C++20 ABI contract for `thp_oss` (drop-in replacement for
// Xiaomi Touch Host Processing `libtouchreport.so` and its submodules).
// Verified against `thp_oss/specs/01_daemon_ipc.md`, `02_hal_novatek.md`,
// `06_live_capture_and_testplan.md`, and `uapi/touch/xiaomi_touch.h`.

#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#define THP_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define THP_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

// ============================================================================
// 1. Kernel Device & IOCTL Contract (`/dev/xiaomi-touch`, magic 'T' = 0x54)
// ============================================================================

#define THP_DEV_PATH "/dev/xiaomi-touch"
#define THP_CMD_DATA_BUF_SIZE 256u
#define THP_MAX_FINGER_SLOTS 10u
#define THP_MAX_REPORT_POINTS 73u  // PAGE_SIZE (4096) / sizeof(hal_report_piont_t) (56)
#define THP_PAGE_SIZE 4096u
#define THP_TIMELINE_PAGES 45u
#define THP_DECODED_FRAME_HDR_BYTES 0x510u  // 1296 bytes stock decoded frame slot

// Mmap area selectors for THP_IOCTL_SELECT_MMAP (per-fd mutable selector).
#define THP_MMAP_AREA_FRAME 1u
#define THP_MMAP_AREA_RAW 2u
#define THP_MMAP_AREA_TIMELINE 3u
#define THP_MMAP_AREA_REPORT 4u

// Exact 32-bit ioctl request codes for `/dev/xiaomi-touch`.
#define THP_IOCTL_COMMON_DATA_W 0x44085400u      // _IOW('T', 0, common_data_t)
#define THP_IOCTL_COMMON_DATA_R 0x84085400u      // _IOR('T', 0, common_data_t)
#define THP_IOCTL_COMMON_DATA_RW 0xc4085400u     // _IOWR('T', 0, common_data_t)
#define THP_IOCTL_HARDWARE_PARAM_W 0x40d65401u   // _IOW('T', 1, hardware_param_t)
#define THP_IOCTL_HARDWARE_PARAM_R 0x80d65401u   // _IOR('T', 1, hardware_param_t)
#define THP_IOCTL_SELECT_MMAP 0x40005402u        // _IOW('T', 2, 0)
#define THP_IOCTL_SELECT_TOUCH_ID 0x40005403u    // _IOW('T', 3, 0)
#define THP_IOCTL_GET_FRAME_INDEX 0x80005404u    // _IOR('T', 4, 0)
#define THP_IOCTL_RAW_DATA_INDEX_W 0x40005405u   // _IOW('T', 5, 0)
#define THP_IOCTL_RAW_DATA_INDEX_R 0x80005405u   // _IOR('T', 5, 0)
#define THP_IOCTL_UPDATE_REPORT_POINT 0x40005406u  // _IOW('T', 6, 0)

// ============================================================================
// 2. Kernel UAPI Structs (LP64 / AArch64 Bit-Exact Layouts)
// ============================================================================

typedef enum thp_common_data_cmd {
    THP_CMD_SET_CUR_VALUE = 0,
    THP_CMD_GET_CUR_VALUE = 1,
    THP_CMD_GET_DEF_VALUE = 2,
    THP_CMD_GET_MIN_VALUE = 3,
    THP_CMD_GET_MAX_VALUE = 4,
    THP_CMD_GET_MODE_VALUE = 5,
    THP_CMD_RESET_MODE = 6,
    THP_CMD_SET_LONG_VALUE = 7,
    THP_CMD_SET_THP_IC_CUR_VALUE = 8,
    THP_CMD_GET_THP_IC_CUR_VALUE = 9,
    THP_CMD_SET_CMD_FOR_THP = 10,
    THP_CMD_SET_CMD_FOR_DRIVER = 11,
} thp_common_data_cmd_t;

typedef enum thp_suspend_state {
    THP_SUSPEND_RESUME = 0,
    THP_SUSPEND_OFF = 1,
    THP_SUSPEND_LP1 = 2,
    THP_SUSPEND_LP2 = 3,
    THP_SUSPEND_SENSORHUB_ENABLE = 4,
    THP_SUSPEND_SENSORHUB_DISABLE = 5,
    THP_SUSPEND_SENSORHUB_NONUIENABLE = 6,
} thp_suspend_state_t;

typedef enum thp_common_data_mode {
    THP_MODE_GAME = 0,
    THP_MODE_ACTIVE = 1,
    THP_MODE_UP_THRESHOLD = 2,
    THP_MODE_TOLERANCE = 3,
    THP_MODE_AIM_SENSITIVITY = 4,
    THP_MODE_TAP_STABILITY = 5,
    THP_MODE_EXPERT = 6,
    THP_MODE_EDGE_FILTER = 7,
    THP_MODE_PANEL_ORIENTATION = 8,
    THP_MODE_REPORT_RATE = 9,
    THP_MODE_FOD_ENABLE = 10,
    THP_MODE_AOD_ENABLE = 11,
    THP_MODE_DOUBLETAP = 14,
    THP_MODE_GRIP = 15,
    THP_MODE_NONUI = 17,
    THP_MODE_DEBUG_LEVEL = 18,
    THP_MODE_PALM_SENSOR = 26,
    THP_MODE_SUSPEND = 27,
    THP_MODE_HAND_DETECT_RESULT = 28,
    THP_MODE_THP_GESTURE_TYPE = 32,
    THP_MODE_POWER_STATUS = 34,
    THP_MODE_HAL_INIT_READY = 1004,
    THP_MODE_HAL_BUILD_VERSION = 1005,
    THP_MODE_HAL_CHARGING = 1010,
    THP_MODE_HAL_REPORT_RATE = 1011,
    THP_MODE_HAL_DISPLAY_FPS = 1012,
    THP_MODE_PRINT_RUN_INFOR = 1018,
    THP_MODE_VSYNC_ENABLE = 1085,
    THP_MODE_VSYNC_TICK = 1086,
    THP_MODE_FRAME_SYNC = 1088,
    THP_MODE_APP_AREA_INFO = 1097,
    THP_MODE_FORCE_HIGH_REPORT_RATE = 1116,

    // Reserved Yasvara custom THP control modes (20000..20015).
    // Non-colliding with stock modes (0..10102); handled in userspace without
    // forwarding to the stock kernel driver.
    THP_MODE_YASVARA_BASE = 20000,
    THP_MODE_YASVARA_INTERP_HZ = 20000,
    THP_MODE_YASVARA_PRED_DAMPING = 20001,
    THP_MODE_YASVARA_TELEMETRY_FLAGS = 20002,
    YAS_TOUCH_MODE_YASVARA_PROFILE = 20002,
    THP_MODE_YASVARA_MAX = 20015,
} thp_common_data_mode_t;

// Telemetry flag bits for THP_MODE_YASVARA_TELEMETRY_FLAGS (mode 20002).
#define THP_TELEMETRY_SHADOW_DIFF_LOG (1u << 0)
#define THP_TELEMETRY_LATENCY_HIST (1u << 1)
#define THP_TELEMETRY_FRAME_STATS (1u << 2)
#define THP_TELEMETRY_RESET_RING (1u << 15)

// Mirrors kernel `struct common_data` (1032 bytes / 0x408).
typedef struct common_data {
    int8_t touch_id;                        // +0x000
    uint8_t cmd;                            // +0x001 (thp_common_data_cmd_t)
    uint16_t mode;                          // +0x002 (thp_common_data_mode_t)
    uint16_t data_len;                      // +0x004
    uint16_t reserved_pad;                  // +0x006 (explicit 2 B ABI alignment padding)
    int32_t data_buf[THP_CMD_DATA_BUF_SIZE];  // +0x008 (1024 B)
} common_data_t;
THP_STATIC_ASSERT(sizeof(common_data_t) == 0x408, "common_data_t must be 1032 bytes");
THP_STATIC_ASSERT(offsetof(common_data_t, data_buf) == 0x08, "common_data_t.data_buf offset");

// Mirrors kernel `struct hardware_param` (214 bytes / 0xd6, zero padding).
typedef struct hardware_param {
    uint16_t x_resolution;            // +0x00
    uint16_t y_resolution;            // +0x02
    uint16_t rx_num;                  // +0x04
    uint16_t tx_num;                  // +0x06
    uint8_t super_resolution_factor;  // +0x08
    uint8_t frame_data_page_size;     // +0x09
    uint8_t frame_data_buf_size;      // +0x0a
    uint8_t raw_data_page_size;       // +0x0b
    uint8_t raw_data_buf_size;        // +0x0c
    uint8_t lockdown_info[8];         // +0x0d..+0x14
    char config_file_name[64];        // +0x15..+0x54
    char driver_version[64];          // +0x55..+0x94
    char fw_version[64];              // +0x95..+0xd4
    uint8_t temp_change_value;        // +0xd5
} hardware_param_t;
THP_STATIC_ASSERT(sizeof(hardware_param_t) == 0xd6, "hardware_param_t must be 214 bytes");
THP_STATIC_ASSERT(offsetof(hardware_param_t, config_file_name) == 0x15, "config_file_name offset");
THP_STATIC_ASSERT(offsetof(hardware_param_t, temp_change_value) == 0xd5, "temp_change_value offset");

typedef enum point_action {
    ACTION_DOWN = 0,
    ACTION_MOVE = 1,
    ACTION_UP = 2,
    ACTION_HOVER = 3,
} point_action_t;

typedef enum input_style {
    INPUT_STYLE_FINGER = 0,
    INPUT_STYLE_STYLUS = 1,
    INPUT_STYLE_INVALID = 2,
} input_style_t;

typedef enum finger_point_prop {
    FINGER_SLOT = 0,
    FINGER_MAJOR = 1,
    FINGER_MINOR = 2,
    MAX_FINGER_POINT_PROP = 10,
} finger_point_prop_t;

typedef enum stylus_point_prop {
    STYLUS_SLOT = 0,
    STYLUS_TILT_X = 1,
    STYLUS_TILT_Y = 2,
    STYLUS_DISTANCE = 3,
    STYLUS_PRESSURE = 4,
    MAX_STYLUS_POINT_PROP = 10,
} stylus_point_prop_t;

// Mirrors kernel `hal_report_piont_t` (56 bytes / 0x38; kernel typo preserved).
typedef struct hal_report_piont {
    int32_t input_style;          // +0x00 (input_style_t)
    union {
        struct {
            int32_t x;            // +0x04
            int32_t y;            // +0x08
            int32_t prop[10];     // +0x0c..+0x33
            int32_t point_action; // +0x34 (point_action_t)
        } finger;
        struct {
            int32_t x;            // +0x04
            int32_t y;            // +0x08
            int32_t prop[10];     // +0x0c..+0x33
            int32_t point_action; // +0x34 (point_action_t)
        } stylus;
    };
} hal_report_piont_t;
THP_STATIC_ASSERT(sizeof(hal_report_piont_t) == 56, "hal_report_piont_t must be 56 bytes");
THP_STATIC_ASSERT(offsetof(hal_report_piont_t, finger.prop) == 0x0c, "finger.prop offset");
THP_STATIC_ASSERT(offsetof(hal_report_piont_t, finger.point_action) == 0x34, "point_action offset");

// ============================================================================
// 3. Decoded Frame View (Zero-Copy Shared Representation for OSS HAL/ALG)
// ============================================================================

typedef struct thp_frame_view {
    uint16_t rows;                // Sensing rows (e.g., 18 on o10u_nova)
    uint16_t cols;                // Sensing cols (e.g., 39 on o10u_nova)
    uint32_t mc_count;            // rows * cols (e.g., 702)
    uint32_t sc_count;            // rows + cols (e.g., 57)
    uint32_t nnode_count;         // Noise nodes (e.g., 156)
    uint8_t frame_type;           // 0x01 = normal touch, 0x1d = stylus
    uint8_t is_valid_type;        // Matches stock out_frame+0x164 bitmask
    uint8_t status_flag;          // Matches stock out_frame+0x166
    uint8_t reserved0;
    uint64_t timestamp_sec;       // Kernel wrapper +0x00 -> out_frame+0x24
    uint64_t timestamp_nsec;      // Kernel wrapper +0x08 -> out_frame+0x2c
    uint64_t kernel_meta;         // Kernel wrapper +0x10 -> out_frame+0x34
    uint32_t frame_seq;           // Monotonic frame counter
    uint16_t ic_frame_cnt;        // IC header frame counter (out_frame+0x58)
    uint16_t status_len;          // Bytes valid in status_buf (0..255)
    const int16_t* mc_data;       // Mutual-cap matrix (mc_count elements)
    const int16_t* sc_data;       // Self-cap vector (sc_count elements)
    const int16_t* nnode_data;    // Noise node vector (optional, may be NULL)
    const uint8_t* status_buf;    // Status/reserved bytes (optional, may be NULL)
    const void* raw_stock_frame;  // Pointer to stock 0x510-byte decoded frame slot
    void* diff_buf;               // Pointer to stage-1/stage-2 diff buffer
} thp_frame_view_t;

// ============================================================================
// 4. Stock-Compatible Submodule Vtable & Callback Contracts
// ============================================================================

typedef struct thp_config_ops {
    void* reserved_00;                                                  // +0x00
    int32_t (*get_int)(const void* tree, const char* key, int32_t def); // +0x08
    int32_t (*get_int_array)(const void* tree, const char* key,
                             int32_t* count_inout, int32_t* out_vals);  // +0x10
    int32_t (*get_string)(const void* tree, const char* key,
                          char* out_buf, size_t buf_len,
                          const char* def);                             // +0x18
} thp_config_ops_t;
THP_STATIC_ASSERT(offsetof(thp_config_ops_t, get_int) == 0x08, "config_ops.get_int");
THP_STATIC_ASSERT(offsetof(thp_config_ops_t, get_int_array) == 0x10, "config_ops.get_int_array");
THP_STATIC_ASSERT(offsetof(thp_config_ops_t, get_string) == 0x18, "config_ops.get_string");

// Unified 240-byte (0xF0) submodule vtable matching stock HAL/ALG/Sensor layouts.
typedef struct thp_module_ops {
    char name[32];                                                      // +0x00
    uint8_t initialized;                                                // +0x20
    uint8_t pad_21[7];                                                  // +0x21..+0x27
    int (*init)(uint8_t touch_id);                                      // +0x28
    int (*exit_fn)(void);                                               // +0x30
    int (*on_finger_count_changed)(uint32_t bitmask, int count);        // +0x38
    int (*send_status)(int type, int level);                            // +0x40
    int (*suspend_resume)(uint32_t is_suspended);                       // +0x48
    int (*receive_common_data)(common_data_t* data, int* fwd_kernel);   // +0x50
    int (*update_frame_data)(void* frame_ptr);                          // +0x58 (ALG1 stage 1)
    int (*update_diff_data)(void* diff_ptr, void* frame_ptr);           // +0x60 (ALG1/2 stage 2)
    int (*process_aux)(const void* data);                               // +0x68 (HAL raw / Sensor)
    int (*parse_config)(void* panel_info, void* cfg_tree,
                        void* ini_ops, int vendor_fd,
                        uint32_t max_x, uint32_t max_y,
                        uint16_t p3, uint16_t p2);                      // +0x70
    int (*report_point)(const hal_report_piont_t* pts, int count);      // +0x78
    const char* (*get_version)(void);                                   // +0x80
    int (*send_to_driver)(int cmd_id, const void* buf, int len);        // +0x88
    int (*get_dump_data)(void* ctx, void* buf, uint32_t* out_len,
                         uint32_t mask);                                // +0x90
    int64_t (*send_dump_data)(const void* data, uint64_t p2,
                              uint64_t p3, int64_t p4, uint32_t mask);  // +0x98
    void* reserved_a0;                                                  // +0xa0
    int (*update_hot_area_param)(void* iface);                          // +0xa8
    int (*hot_area_strategy_check)(void* arg1, uint32_t arg2);          // +0xb0
    int (*get_frame_data)(void** out_frame, void** out_diff);           // +0xb8
    int (*register_timer)(void* wd, void* cb);                          // +0xc0
    void* (*create_thread)(const char* name, void* fn, void* arg,
                           int is_rt);                                  // +0xc8
    void (*save_log_0)(const char* msg, int len);                       // +0xd0
    union {
        void (*save_log_1)(void* arg);                                  // +0xd8
        void (*check_user_type)(void);                                  // +0xd8 (HAL post-init)
    };
    int (*update_mqs_data)(void* arg, int len);                         // +0xe0
    void* (*get_utils)(void);                                           // +0xe8
} thp_module_ops_t;

THP_STATIC_ASSERT(offsetof(thp_module_ops_t, initialized) == 0x20, "ops.initialized");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, init) == 0x28, "ops.init");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, exit_fn) == 0x30, "ops.exit_fn");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, on_finger_count_changed) == 0x38, "ops+0x38");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, send_status) == 0x40, "ops+0x40");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, suspend_resume) == 0x48, "ops.suspend_resume");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, receive_common_data) == 0x50, "ops.receive_common_data");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, update_frame_data) == 0x58, "ops.update_frame_data");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, update_diff_data) == 0x60, "ops.update_diff_data");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, parse_config) == 0x70, "ops.parse_config");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, report_point) == 0x78, "ops.report_point");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, get_version) == 0x80, "ops.get_version");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, send_to_driver) == 0x88, "ops.send_to_driver");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, get_frame_data) == 0xb8, "ops.get_frame_data");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, create_thread) == 0xc8, "ops.create_thread");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, check_user_type) == 0xd8, "ops+0xd8");
THP_STATIC_ASSERT(offsetof(thp_module_ops_t, get_utils) == 0xe8, "ops.get_utils");
THP_STATIC_ASSERT(sizeof(thp_module_ops_t) == 0xf0, "thp_module_ops_t must be 240 bytes");

// Callback vtable passed to `register_hal_module(const thp_hal_callback_t*)`.
typedef struct thp_hal_callback {
    uint8_t is_replay_mode;                                             // +0x00
    uint8_t is_alg_replay;                                              // +0x01
    uint8_t pad_02[6];                                                  // +0x02..+0x07
    int (*on_cmd_received)(common_data_t* data);                        // +0x08
    void (*on_finger_count_changed)(uint32_t bitmask);                  // +0x10
    void (*on_config_loaded)(void* panel_info, void* cfg_tree,
                             void* ini_ops, int vendor_fd,
                             uint32_t max_x, uint32_t max_y,
                             uint16_t p3, uint16_t p2);                 // +0x18
    void (*log_va)(uint32_t level, const char* fmt, ...);               // +0x20
    void (*log_hal)(uint32_t level, const char* fmt, ...);              // +0x28
    int (*save_dump_frame)(uint8_t* out_buf);                           // +0x30
    int (*save_dump_start)(uint16_t* out_buf);                          // +0x38
} thp_hal_callback_t;
THP_STATIC_ASSERT(offsetof(thp_hal_callback_t, on_cmd_received) == 0x08, "hal_cb+0x08");
THP_STATIC_ASSERT(offsetof(thp_hal_callback_t, on_finger_count_changed) == 0x10, "hal_cb+0x10");
THP_STATIC_ASSERT(offsetof(thp_hal_callback_t, on_config_loaded) == 0x18, "hal_cb+0x18");
THP_STATIC_ASSERT(offsetof(thp_hal_callback_t, save_dump_frame) == 0x30, "hal_cb+0x30");
THP_STATIC_ASSERT(offsetof(thp_hal_callback_t, save_dump_start) == 0x38, "hal_cb+0x38");

// Callback vtable passed to `register_alg_module(const thp_alg_callback_t*)`.
typedef struct thp_alg_callback {
    void (*report_point)(const hal_report_piont_t* pts, int count);     // +0x00
    int (*send_to_driver)(int cmd_id, const void* buf, int len);        // +0x08
    void (*log_alg)(uint32_t level, const char* fmt, ...);              // +0x10
    int (*register_timer)(void* wd, void* cb);                          // +0x18
    void* (*create_thread)(const char* name, void* fn, void* arg,
                           int is_rt);                                  // +0x20
    void (*all_log_set_level)(void);                                    // +0x28
    int (*send_socket_data)(int client_fd, const void* buf);            // +0x30
    int (*update_mqs_data)(void* arg, int len);                         // +0x38
    int (*process_sensor_frame)(const void* frame);                     // +0x40
    void (*sensor_notify_event)(uint32_t type, uint32_t val);           // +0x48
    void (*sensor_smooth_predict)(const float* in, int32_t* out);       // +0x50
    void* (*get_utils)(void);                                           // +0x58
    void (*check_cnt_infor)(uint8_t update, const void* frame_hdr);     // +0x60
    int (*hot_area_strategy_check)(void* arg1, uint32_t arg2);          // +0x68
    int (*update_hot_area_param)(void* iface);                          // +0x70
    void (*save_log_0)(const char* msg, int len);                       // +0x78
    void (*save_log_1)(void* arg);                                      // +0x80
    uint8_t instance_idx;                                               // +0x88
    uint8_t pad_89[7];                                                  // +0x89..+0x8f
} thp_alg_callback_t;
THP_STATIC_ASSERT(offsetof(thp_alg_callback_t, report_point) == 0x00, "alg_cb+0x00");
THP_STATIC_ASSERT(offsetof(thp_alg_callback_t, send_to_driver) == 0x08, "alg_cb+0x08");
THP_STATIC_ASSERT(offsetof(thp_alg_callback_t, hot_area_strategy_check) == 0x68, "alg_cb+0x68");
THP_STATIC_ASSERT(offsetof(thp_alg_callback_t, update_hot_area_param) == 0x70, "alg_cb+0x70");
THP_STATIC_ASSERT(offsetof(thp_alg_callback_t, instance_idx) == 0x88, "alg_cb+0x88");

// Callback vtable passed to `register_sensor_module(const thp_sensor_callback_t*)`.
typedef struct thp_sensor_callback {
    uint8_t flags;                                                      // +0x00
    uint8_t pad_01[7];                                                  // +0x01..+0x07
    void (*log_sensor)(int level, const char* fmt, ...);                // +0x08
    int (*send_status)(int type, int level);                            // +0x10
    int (*register_watchdog)(void* wd, void* cb);                       // +0x18
    void* (*get_utils)(void);                                           // +0x20
    void* (*create_thread)(const char* name, void* fn, void* arg,
                           int is_rt);                                  // +0x28
} thp_sensor_callback_t;
THP_STATIC_ASSERT(offsetof(thp_sensor_callback_t, log_sensor) == 0x08, "sensor_cb+0x08");
THP_STATIC_ASSERT(offsetof(thp_sensor_callback_t, send_status) == 0x10, "sensor_cb+0x10");
THP_STATIC_ASSERT(offsetof(thp_sensor_callback_t, get_utils) == 0x20, "sensor_cb+0x20");

typedef thp_module_ops_t* (*thp_register_hal_fn)(const thp_hal_callback_t*);
typedef thp_module_ops_t* (*thp_register_alg_fn)(const thp_alg_callback_t*);
typedef thp_module_ops_t* (*thp_register_sensor_fn)(const thp_sensor_callback_t*);

// ============================================================================
// 5. 3-Mode Backend & Shadow-Mode Differential Telemetry
// ============================================================================

typedef enum thp_backend_mode {
    THP_BACKEND_STOCK = 0,
    THP_BACKEND_SHADOW = 1,
    THP_BACKEND_OSS = 2,
    THP_BACKEND_AOSP = 3,
} thp_backend_mode_t;

typedef struct thp_shadow_frame_diff {
    uint64_t frame_seq;
    uint64_t timestamp_ns;
    uint32_t stock_point_count;
    uint32_t oss_point_count;
    uint32_t max_coord_delta;     // Max |dx| or |dy| in 0.01 px units across matched slots
    uint32_t false_touch_count;   // Active in OSS, absent in stock
    uint32_t missed_touch_count;  // Active in stock, absent in OSS
    uint32_t fod_mismatch_count;  // FOD down/up state mismatch between stock and OSS
    uint32_t stock_latency_us;
    uint32_t oss_latency_us;      // NEON OSS DSP processing time in microseconds
} thp_shadow_frame_diff_t;

typedef struct thp_shadow_summary {
    uint64_t total_frames;
    uint64_t total_false_touches;
    uint64_t total_missed_touches;
    uint64_t total_fod_mismatches;
    uint32_t peak_coord_delta;
    uint32_t peak_oss_latency_us;
    uint32_t avg_oss_latency_us;
    uint32_t avg_stock_latency_us;
    uint32_t watchdog_fallbacks;
    uint32_t active_backend;      // thp_backend_mode_t
} thp_shadow_summary_t;

// ============================================================================
// 6. Exported C ABI of `libtouchreport.so` / `libtouchreport_oss.so`
// ============================================================================

int thp_daemon_main_for_touch_id(int touch_id);
int thp_daemon_main(void);
int thp_daemon_cmd_process(common_data_t* data, int* forward_to_kernel);
void start_main_loop(void);

int start_socket_thread(int touch_id);
void stop_socket_thread(void);
void send_socket_data_to_client(int client_fd, const void* buf);

int raw_main(int argc, char** argv);
int read_dump_main(int argc, char** argv);
int socket_main(uint32_t argc, char** argv);
int touch_raw_main(int argc, char** argv);
int touch_uat_main(int argc, char** argv);

void** get_submodule_interface(void);
void** hal_module_export_func_init(int8_t touch_id);
void** other_module_export_func_init(const char* alg1_so, const char* alg2_so);
void module_export_func_exit(void);

void* get_hal_module_callback(void);
void* get_alg_module_callback(void);
void* get_sensor_module_callback(void);

void fun_log_printf_en(void);
uint8_t fun_get_log_printf_en(void);
void log_set_touch_id(uint32_t touch_id);
void common_log(const char* mod, uint32_t level, const char* fmt, va_list* ap);
void core_log(uint32_t level, const char* fmt, ...);
void set_core_log_level(uint32_t level);
void all_log_set_level(void);

int alg_hot_area_strategy_check_callback(void* arg1, uint32_t arg2);
int update_alg_hot_area_param_interfaces(void* iface);
void check_cnt_infor_core(uint8_t update, const void* frame_hdr);
void check_cnt_infor_process(void);
const char* get_ini_version(void);
int save_frame_data(uint16_t* out_buf, int* out_len);
int hal_save_dump_start_callback(uint16_t* out_buf);
int hal_save_dump_callback(uint8_t* out_buf);

// OSS shadow-mode telemetry query helper.
void thp_oss_get_shadow_summary(thp_shadow_summary_t* out_summary);

// Lock-free SHM transport consumer attach/detach (forwards to HAL).
int thp_shm_attach_consumer(int* out_memfd, int* out_efd,
                            uint32_t* out_ring_bytes,
                            uint32_t* out_max_x, uint32_t* out_max_y,
                            uint32_t* out_rate_hz, uint32_t* out_gen);
void thp_shm_detach_consumer(void);

#ifdef __cplusplus
}  // extern "C"
#endif
