// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Open-source C++20 HAL for Novatek NT38771 (o10u_nova / POCO F7 onyx).
// ABI-compatible with /dev/xiaomi-touch UAPI and libtouchreport.so loader.

#ifndef YASVARA_THP_HAL_NOVATEK_H_
#define YASVARA_THP_HAL_NOVATEK_H_

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================================
// 1. /dev/xiaomi-touch Kernel UAPI Constants & Packed Structs
// ============================================================================

inline constexpr uint32_t kXiaomiTouchIoctlMagic = 'T';  // 0x54
inline constexpr size_t kCmdDataBufSize = 256;
inline constexpr size_t kMaxReportPointCount = 73;  // 4096 / 56
inline constexpr size_t kMaxFingerSlots = 10;
inline constexpr int32_t kFodAodReservedSlot = 9;
inline constexpr size_t kReportMmapSize = 4096;
inline constexpr size_t kTimelineMmapSize = 45 * 4096;

enum xiaomi_ioctl_cmd : uint32_t {
    IOCTL_COMMON_DATA_CMD = 0,
    IOCTL_HARDWARE_PARAM_CMD = 1,
    IOCTL_SELECT_MMAP_CMD = 2,
    IOCTL_SELECT_TOUCH_ID = 3,
    IOCTL_GET_FRAME_DATA_INDEX = 4,
    IOCTL_RAW_DATA_INDEX = 5,
    IOCTL_UPDATE_REPORT_POINT = 6,
};

enum xiaomi_mmap_area : unsigned long {
    MMAP_AREA_FRAME_DATA = 1,
    MMAP_AREA_RAW_DATA = 2,
    MMAP_AREA_INPUT_TIMELINE = 3,
    MMAP_AREA_REPORT_POINT = 4,
};

enum common_data_cmd : uint8_t {
    SET_CUR_VALUE = 0,
    GET_CUR_VALUE = 1,
    GET_DEF_VALUE = 2,
    GET_MIN_VALUE = 3,
    GET_MAX_VALUE = 4,
    GET_MODE_VALUE = 5,
    RESET_MODE = 6,
    SET_LONG_VALUE = 7,
    SET_THP_IC_CUR_VALUE = 8,
    GET_THP_IC_CUR_VALUE = 9,
    SET_CMD_FOR_THP = 10,
    SET_CMD_FOR_DRIVER = 11,
};

enum common_data_mode : uint16_t {
    MODE_GAME_MODE = 0x0000,
    MODE_GLOVE_MODE = 0x0001,
    MODE_STYLUS_FH = 0x0016,
    MODE_IME_CAMERA = 0x0019,
    MODE_PALM_SENSOR = 0x001A,
    MODE_TOUCH_SUSPEND = 0x001B,
    MODE_POWER_SAVE = 0x0022,
    MODE_FIRST_TOUCH_DOWN = 0x00C8,
    MODE_SUPER_REPORT = 0x00CA,
    MODE_GAME_PERF_DOZE = 0x00CB,
    MODE_GAME_IDLE_THD_CMD = 0x00CC,
    MODE_THP_HAL_MODE_1000 = 1000,      // 0x03E8
    MODE_THP_HAL_MODE_1001 = 1001,      // 0x03E9
    MODE_THP_HAL_INIT_READY = 1004,     // 0x03EC
    MODE_THP_HAL_BUILD_VERSION = 1005,  // 0x03ED
    MODE_CHARGING = 1010,               // 0x03F2
    MODE_THP_HAL_REPORT_RATE = 1011,    // 0x03F3
    MODE_DISPLAY_FPS = 1012,            // 0x03F4
    MODE_THP_HAL_MODE_1016 = 1016,      // 0x03F8
    MODE_THP_HAL_MODE_1071 = 1071,      // 0x042F
    MODE_DUMP_STATUS = 1076,            // 0x0434
    MODE_GAME_IDLE_THD = 1084,          // 0x043C
    MODE_VSYNC_ENABLE = 1085,           // 0x043D
    MODE_VSYNC_TICK = 1086,             // 0x043E
    MODE_THP_FORCE_H_REPORT_RATE = 1116, // 0x045C
    MODE_VENDOR_IC_CMD = 3045,          // 0x0BE5
    MODE_YASVARA_INTERP_HZ = 20000,     // 0x4E20
    MODE_YASVARA_PRED_DAMPING = 20001,  // 0x4E21
    MODE_YASVARA_PROFILE = 20002,       // 0x4E22
};

typedef struct common_data {
    int8_t touch_id;                      // +0x000
    uint8_t cmd;                          // +0x001
    uint16_t mode;                        // +0x002
    uint16_t data_len;                    // +0x004
    uint16_t reserved;                    // +0x006
    int32_t data_buf[kCmdDataBufSize];    // +0x008 (1024 B)
} common_data_t;
static_assert(sizeof(common_data_t) == 0x408, "common_data_t ABI mismatch");

typedef struct __attribute__((packed)) hardware_param {
    uint16_t x_resolution;             // +0x00
    uint16_t y_resolution;             // +0x02
    uint16_t rx_num;                   // +0x04
    uint16_t tx_num;                   // +0x06
    uint8_t super_resolution_factor;   // +0x08
    uint8_t frame_data_page_size;      // +0x09
    uint8_t frame_data_buf_size;       // +0x0A
    uint8_t raw_data_page_size;        // +0x0B
    uint8_t raw_data_buf_size;         // +0x0C
    uint8_t lockdown_info[8];          // +0x0D..+0x14
    char config_file_name[64];         // +0x15..+0x54
    char driver_version[64];           // +0x55..+0x94
    char fw_version[64];               // +0x95..+0xD4
    uint8_t temp_change_value;         // +0xD5
} hardware_param_t;
static_assert(sizeof(hardware_param_t) == 0xD6, "hardware_param_t ABI mismatch");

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
    FINGER_ORIENTATION = 3,
    FINGER_PRESSURE = 4,
    FINGER_AREA = 5,
    FINGER_FOD_FLAG = 6,
    FINGER_PALM_FLAG = 7,
    FINGER_AOD_SLOT9 = 8,
    FINGER_RESERVED = 9,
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

// Kernel spelling "piont" preserved for ABI clarity.
typedef struct hal_report_piont {
    input_style_t input_style;  // +0x00 (4 B)
    union {
        struct {
            int32_t x;                    // +0x04
            int32_t y;                    // +0x08
            int32_t prop[10];             // +0x0C..+0x33
            point_action_t point_action;  // +0x34
        } finger;
        struct {
            int32_t x;                    // +0x04
            int32_t y;                    // +0x08
            int32_t prop[10];             // +0x0C..+0x33
            point_action_t point_action;  // +0x34
        } stylus;
    };
} hal_report_piont_t;
static_assert(sizeof(hal_report_piont_t) == 0x38, "hal_report_piont_t ABI mismatch");

// ============================================================================
// 2. Novatek NT38771 Wire & Decoded Frame Constants / Structs
// ============================================================================

inline constexpr size_t kTpFrameSize = 5216;
inline constexpr size_t kKernelWrapperSize = 0x18;   // 24 bytes
inline constexpr size_t kSpiHeaderSize = 0x40;       // 64 bytes
inline constexpr size_t kChecksumStartOffset = 0x14; // relative to spi_buf
inline constexpr uint8_t kChecksumBypassMagic = 0xFF;

inline constexpr uint8_t kFrameTypeNormal = 0x01;
inline constexpr uint8_t kFrameTypeStylus = 0x1D;
inline constexpr uint16_t kValidFrameTypeMask = 0xC01B;  // {1,2,4,5,15,16}

inline constexpr size_t kNovaRows = 18;
inline constexpr size_t kNovaCols = 39;
inline constexpr size_t kNovaColsPadded = 40;  // 8-lane NEON int16 stride (col 39 = 0)
inline constexpr size_t kNovaMutualNodes = kNovaRows * kNovaCols;        // 702
inline constexpr size_t kNovaMutualPadded = kNovaRows * kNovaColsPadded; // 720
inline constexpr size_t kNovaSelfNodes = 57;   // 18 TX + 39 RX
inline constexpr size_t kNovaNoiseNodes = 156;
inline constexpr size_t kMaxStatusBytes = 0xFF; // 255
inline constexpr size_t kMaxExtSubBytes = 100;
inline constexpr size_t kExtTelemetryWireBytes = 0x2B;  // 43
inline constexpr size_t kExtFooterGapBytes = 2;
inline constexpr size_t kExtFooterBytes = 16;
inline constexpr size_t kMaxTailBytes = 0x1FE;  // 510

inline constexpr int32_t kPanelVendorCsot = 5;
inline constexpr int32_t kPanelVendorTianma = 25;
inline constexpr int32_t kIcVendorNovatek = 5;
inline constexpr int32_t kFrameDataTypeNovatekV2 = 8;

typedef struct __attribute__((packed)) hal_dims {
    int32_t hal_node_num;     // +0x00 (702)
    int32_t hal_snode_num;    // +0x04 (57)
    int32_t hal_nnode_num;    // +0x08 (156)
    uint8_t hal_col_num;      // +0x0C (39)
    uint8_t hal_row_num;      // +0x0D (18)
    uint8_t stylus_num_col1;  // +0x0E (8)
    uint8_t stylus_num_row1;  // +0x0F (60)
    uint8_t stylus_num_col2;  // +0x10 (40)
    uint8_t stylus_num_row2;  // +0x11 (12)
} hal_dims_t;
static_assert(sizeof(hal_dims_t) == 0x12, "hal_dims_t ABI mismatch");

// Exact 0x510-byte (1296 B) stock packed decoded frame slot.
typedef struct __attribute__((packed)) thp_decoded_frame {
    uint8_t ring_hdr[0x24];       // +0x000..+0x023
    uint64_t ts_sec;              // +0x024
    uint64_t ts_nsec;             // +0x02C
    uint64_t frame_meta;          // +0x034 (copied when frame_type == 0x01)
    uint8_t spi_hdr[0x40];        // +0x03C..+0x07B (frame_type at +0x74, status_len +0x77, ext_len +0x78)
    int16_t* mutual_buf;          // +0x07C
    int16_t* self_buf;            // +0x084
    int16_t* self_aux_buf;        // +0x08C
    uint8_t* status_buf;          // +0x094
    uint16_t ext_sub_hdr;         // +0x09C
    int16_t ext_sub_len;          // +0x09E
    uint8_t* ext_sub_buf;         // +0x0A0 (points to inline_scratch at +0x170)
    uint8_t ext_telemetry[0x29];  // +0x0A8..+0x0D0 (41 bytes; byte 2 skipped -> +0xAA is FH byte)
    int16_t nnode_cnt;            // +0x0D1
    int16_t* nnode_buf;           // +0x0D3
    int16_t snode2_cnt;           // +0x0DB
    int16_t* snode2_buf;          // +0x0DD
    uint8_t ext_footer[16];       // +0x0E5..+0x0F4
    int16_t tail_len;             // +0x0F5
    uint8_t* tail_buf;            // +0x0F7
    uint8_t reserved_ff[0x0A];    // +0x0FF..+0x108
    uint8_t stylus_hdr[0x24];     // +0x109..+0x12C
    void* stylus_mat[4];          // +0x12D..+0x14C
    uint8_t stylus_footer[20];    // +0x14D..+0x160
    uint8_t stylus_mc_ready;      // +0x161
    uint16_t stylus_magic;        // +0x162 (0x0101 for stylus, 0x0000 otherwise)
    uint8_t is_valid_type;        // +0x164 (bitmask 0xC01B)
    uint8_t reserved_165;         // +0x165
    uint8_t is_mode_4;            // +0x166 (spi_buf[0x18] == 0x04)
    uint8_t reserved_167[9];      // +0x167..+0x16F
    uint8_t inline_scratch[0x3A0]; // +0x170..+0x50F (928 B)
} thp_decoded_frame_t;
static_assert(sizeof(thp_decoded_frame_t) == 0x510, "thp_decoded_frame_t ABI mismatch");
static_assert(offsetof(thp_decoded_frame_t, spi_hdr) == 0x3C);
static_assert(offsetof(thp_decoded_frame_t, mutual_buf) == 0x7C);
static_assert(offsetof(thp_decoded_frame_t, nnode_cnt) == 0xD1);
static_assert(offsetof(thp_decoded_frame_t, nnode_buf) == 0xD3);
static_assert(offsetof(thp_decoded_frame_t, snode2_buf) == 0xDD);
static_assert(offsetof(thp_decoded_frame_t, tail_buf) == 0xF7);
static_assert(offsetof(thp_decoded_frame_t, is_valid_type) == 0x164);
static_assert(offsetof(thp_decoded_frame_t, is_mode_4) == 0x166);
static_assert(offsetof(thp_decoded_frame_t, inline_scratch) == 0x170);

// ============================================================================
// 3. Stock Config Tree & Module C ABI Structs
// ============================================================================

typedef struct config_node {
    int32_t line_num;            // +0x00
    int32_t indent;              // +0x04
    char* key;                   // +0x08
    char* str_val;               // +0x10
    int32_t arr_len;             // +0x18
    int32_t pad_1c;              // +0x1C
    int32_t* arr_val;            // +0x20
    struct config_node* parent;  // +0x28
    struct config_node* next_sibling; // +0x30
    struct config_node* first_child;  // +0x38
} config_node_t;
static_assert(sizeof(config_node_t) == 0x40, "config_node_t ABI mismatch");

typedef struct config_file_interface {
    const config_node_t* (*get_node)(const config_node_t* tree, const char* path);
    int32_t (*get_int_config)(const config_node_t* tree, const char* path, int32_t default_val);
    int32_t (*get_int_array_config)(const config_node_t* tree, const char* path,
                                    int32_t* expected_len, int32_t* out_buf);
    int32_t (*get_string_config)(const config_node_t* tree, const char* path,
                                 char* out_buf, size_t buf_len, const char* default_str);
} config_file_interface_t;

typedef struct hal_module_callback {
    uint8_t is_replay_mode;                                             // +0x00
    uint8_t is_alg_replay;                                              // +0x01
    uint8_t pad_02[6];                                                  // +0x02..+0x07
    int (*on_cmd_received)(common_data_t* data);                        // +0x08
    void (*on_finger_count_changed)(int count);                         // +0x10
    void (*on_config_loaded)(void* panel_info, void* cfg_tree,
                             void* ini_ops, int vendor_fd,
                             uint32_t max_x, uint32_t max_y,
                             uint16_t p3, uint16_t p2);                 // +0x18
    void (*log_va)(uint32_t level, const char* fmt, ...);               // +0x20
    void (*log_hal)(uint32_t level, const char* fmt, ...);              // +0x28
    int (*save_dump_frame)(uint8_t* out_buf);                           // +0x30
    int (*save_dump_start)(uint16_t* out_buf);                          // +0x38
} hal_module_callback_t;
static_assert(offsetof(hal_module_callback_t, on_cmd_received) == 0x08, "hal_cb+0x08");
static_assert(offsetof(hal_module_callback_t, on_config_loaded) == 0x18, "hal_cb+0x18");
static_assert(offsetof(hal_module_callback_t, save_dump_frame) == 0x30, "hal_cb+0x30");
static_assert(offsetof(hal_module_callback_t, save_dump_start) == 0x38, "hal_cb+0x38");
static_assert(sizeof(hal_module_callback_t) == 0x40, "hal_module_callback_t ABI mismatch");

// Exact 0xF0-byte (240 B) hal_module_t returned by register_hal_module(),
// aligned bit-for-bit with `thp_module_ops_t` in `thp_oss_abi.h`.
typedef struct hal_module {
    char name[0x20];                                                    // +0x00 ("hal\0")
    uint8_t initialized;                                                // +0x20
    uint8_t pad_21[7];                                                  // +0x21..+0x27
    int (*init)(uint8_t touch_id);                                      // +0x28
    int (*exit)(void);                                                  // +0x30
    int (*set_power_state)(void* arg, int state);                       // +0x38
    void* reserved_40;                                                  // +0x40
    int (*suspend_resume)(uint32_t is_suspended);                       // +0x48
    int (*receive_common_data)(common_data_t* data, int* fwd_kernel);   // +0x50
    int (*update_frame_data)(void* frame_ptr);                          // +0x58
    int (*update_diff_data)(void* diff_ptr, void* frame_ptr);           // +0x60
    int (*process_aux)(const void* data);                               // +0x68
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
    void* reserved_a0;                                                  // +0xA0
    int (*update_hot_area_param)(void* iface);                          // +0xA8
    int (*hot_area_strategy_check)(void* arg1, uint32_t arg2);          // +0xB0
    int (*get_frame_data)(void** out_frame, void** out_diff);           // +0xB8
    int (*register_timer)(void* wd, void* cb);                          // +0xC0
    void* (*create_thread)(const char* name, void* fn, void* arg,
                           int is_rt);                                  // +0xC8
    void (*save_log_0)(const char* msg, int len);                       // +0xD0
    void (*save_log_1)(void* arg);                                      // +0xD8
    int (*update_mqs_data)(void* arg, int len);                         // +0xE0
    void* (*get_utils)(void);                                           // +0xE8
} hal_module_t;
static_assert(sizeof(hal_module_t) == 0xF0, "hal_module_t ABI mismatch");
static_assert(offsetof(hal_module_t, initialized) == 0x20);
static_assert(offsetof(hal_module_t, init) == 0x28);
static_assert(offsetof(hal_module_t, exit) == 0x30);
static_assert(offsetof(hal_module_t, set_power_state) == 0x38);
static_assert(offsetof(hal_module_t, suspend_resume) == 0x48);
static_assert(offsetof(hal_module_t, receive_common_data) == 0x50);
static_assert(offsetof(hal_module_t, parse_config) == 0x70);
static_assert(offsetof(hal_module_t, report_point) == 0x78);
static_assert(offsetof(hal_module_t, get_version) == 0x80);
static_assert(offsetof(hal_module_t, send_to_driver) == 0x88);
static_assert(offsetof(hal_module_t, get_dump_data) == 0x90);
static_assert(offsetof(hal_module_t, get_frame_data) == 0xB8);
static_assert(offsetof(hal_module_t, register_timer) == 0xC0);
static_assert(offsetof(hal_module_t, create_thread) == 0xC8);
static_assert(offsetof(hal_module_t, save_log_0) == 0xD0);
static_assert(offsetof(hal_module_t, get_utils) == 0xE8);

// Exported C ABI entry points
__attribute__((visibility("default")))
hal_module_t* register_hal_module(const hal_module_callback_t* cb);

__attribute__((visibility("default")))
int novatek_decode_frame_data_core(thp_decoded_frame_t* out_frame,
                                   const uint8_t* spi_buf,
                                   const hal_dims_t* dims);

__attribute__((visibility("default")))
config_node_t* open_and_decode_config_file(const char* path);

__attribute__((visibility("default")))
void free_config_tree(config_node_t* root);

__attribute__((visibility("default")))
const config_file_interface_t* get_config_file_interface(void);

__attribute__((visibility("default")))
int xiaomi_touch_ioctl(uint32_t cmd, int size, void* arg, int dir);

__attribute__((visibility("default")))
int hot_area_strategy(int slot, int action, int x, int y, uint64_t ts_us);

__attribute__((visibility("default")))
int hal_shm_attach_consumer(int* out_memfd, int* out_efd,
                            uint32_t* out_ring_bytes,
                            uint32_t* out_max_x, uint32_t* out_max_y,
                            uint32_t* out_rate_hz, uint32_t* out_gen);

__attribute__((visibility("default")))
void hal_shm_detach_consumer(void);

#ifdef __cplusplus
}  // extern "C"
#endif

// ============================================================================
// 3b. Lock-Free SHM Ring ABI (`frameworks/native/libs/thp_shm_ring`)
// ============================================================================

#ifdef __cplusplus
#include <thp_shm_ring.h>
#endif

// ============================================================================
// 4. Modern C++20 Safe API (namespace thp::hal)
// ============================================================================

#ifdef __cplusplus
namespace thp::hal {

enum class DecodeStatus : int32_t {
    kOk = 0,
    kInvalidArgs = -1,
    kBufferTooShort = -2,
    kChecksumMismatch = -3,
    kInvalidDimensions = -4,
    kBoundsOverflow = -5,
};

struct alignas(16) NovatekDecodedFrame {
    // Kernel 24-byte wrapper metadata
    uint64_t ts_sec = 0;
    uint64_t ts_nsec = 0;
    uint64_t frame_meta = 0;

    // Verbatim 64-byte SPI header
    uint8_t spi_hdr[kSpiHeaderSize]{};
    uint8_t frame_type = 0;
    uint8_t status_len = 0;
    uint16_t ext_len = 0;
    bool is_valid_type = false;
    bool is_mode_4 = false;
    bool checksum_bypassed = false;

    // Mutual-cap unpacked into 18x40 NEON-padded row buffer (col 39 always zeroed)
    alignas(16) int16_t mutual_padded[kNovaMutualPadded]{};
    // Contiguous 18x39 mutual-cap view for stock ABI interop
    int16_t mutual_raw[kNovaMutualNodes]{};
    size_t mutual_count = 0;

    // Self-cap (57 x int16 LE, wire order)
    int16_t self_cap[kNovaSelfNodes]{};
    size_t self_count = 0;

    // Status / reserved bytes (up to 255 B)
    uint8_t status_buf[kMaxStatusBytes]{};

    // Extended block (when frame_type == 0x01 && ext_len > 0)
    bool has_extended = false;
    uint16_t ext_sub_hdr = 0;
    int16_t ext_sub_len = 0;
    uint8_t ext_sub_buf[kMaxExtSubBytes]{};
    size_t ext_sub_copied = 0;

    uint8_t ext_telemetry[0x29]{};
    int16_t nnode_cnt = 0;
    int16_t nnode_buf[kNovaNoiseNodes]{};

    int16_t snode2_cnt = 0;
    int16_t snode2_buf[kNovaSelfNodes]{};

    uint64_t ext_footer[2]{};
    int16_t tail_len = 0;
    uint8_t tail_buf[kMaxTailBytes]{};
};

// Default dimensions for POCO F7 (o10u_nova)
inline constexpr hal_dims_t kO10uNovaDims = {
    .hal_node_num = static_cast<int32_t>(kNovaMutualNodes),
    .hal_snode_num = static_cast<int32_t>(kNovaSelfNodes),
    .hal_nnode_num = static_cast<int32_t>(kNovaNoiseNodes),
    .hal_col_num = static_cast<uint8_t>(kNovaCols),
    .hal_row_num = static_cast<uint8_t>(kNovaRows),
    .stylus_num_col1 = 8,
    .stylus_num_row1 = 60,
    .stylus_num_col2 = 40,
    .stylus_num_row2 = 12,
};

// Bit-exact Novatek checksum verifier with strict bounds checking.
bool VerifyNovatekChecksum(const uint8_t* spi_buf, size_t spi_len,
                           bool* bypassed_out = nullptr);

// Bit-exact Novatek frame decoder from full tp_frame (including 24 B kernel wrapper).
DecodeStatus DecodeNovatekTpFrame(const uint8_t* tp_frame, size_t tp_frame_len,
                                  const hal_dims_t& dims,
                                  NovatekDecodedFrame& out);

// Decodes directly from spi_buf (tp_frame + 0x18) into NovatekDecodedFrame.
DecodeStatus DecodeNovatekSpiFrame(const uint8_t* spi_buf, size_t spi_len,
                                   const hal_dims_t& dims,
                                   NovatekDecodedFrame& out);

// Decodes directly from spi_buf into a pre-wired packed thp_decoded_frame_t
// slot without intermediate stack allocation or double-copy.
DecodeStatus DecodeNovatekSpiFrameToSlot(thp_decoded_frame_t* out_frame,
                                         const uint8_t* spi_buf,
                                         size_t spi_len,
                                         const hal_dims_t& dims);

// ============================================================================
// 5. Config Parser & Panel Parameters
// ============================================================================

struct HalConfigParams {
    int32_t ini_file_version[4]{0, 0, 0, 0};
    int32_t project_vendor_id = 0;   // 5 = CSOT, 25 = Tianma
    int32_t ic_vendor_id = 0;        // 5 = Novatek
    int32_t frame_data_type = 2;     // 8 = novatek_operation_v2
    int32_t point_filter_small_thd = 400;  // 400 (CSOT) vs 450 (Tianma)

    hal_dims_t dims = kO10uNovaDims;
    int32_t display_x_resolution = 1280;
    int32_t display_y_resolution = 2772;
    int32_t scan_freq_num = 3;
    int32_t kb_raw_normalize = 0;
    int32_t big_little_convert = 0;
    int32_t cpu_mask = 0xE;

    int32_t ic_rate_normal = 240;
    int32_t rate_normal = 240;
    int32_t ic_rate_game = 240;
    int32_t rate_game = 240;
    int32_t ic_rate_game_super = 240;
    int32_t rate_game_super = 480;
    int32_t ic_rate_vsync = 240;
    int32_t rate_vsync = 240;
    int32_t dynamic_fps_report = 0;
    int32_t low_fps_limit = 70;
    int32_t use_report_timer = 1;
    int32_t camera_rate_mode = 0;

    int32_t idle_normal = 500;
    int32_t idle_glove = 2000;
    int32_t idle_game = 500;
    int32_t doze_time_game_performance = 20000;

    int32_t game_idle_thd = 1;
    int32_t set_ic_cmd = 0;
    int32_t get_ic_cmd = 0;
};

class ThpConfigTree {
public:
    ThpConfigTree() = default;
    ~ThpConfigTree();
    ThpConfigTree(const ThpConfigTree&) = delete;
    ThpConfigTree& operator=(const ThpConfigTree&) = delete;
    ThpConfigTree(ThpConfigTree&& other) noexcept;
    ThpConfigTree& operator=(ThpConfigTree&& other) noexcept;

    bool LoadFromFile(const std::string& path);
    bool LoadFromString(std::string_view content);

    // Searches /odm/firmware/<name> -> /vendor/firmware/<name> -> ./<name>
    // (or custom search_dirs if provided). Also resolves <stem>_vendor.<ext>.
    bool LoadByPanelConfigName(std::string_view cfg_name,
                               std::string* resolved_path_out = nullptr,
                               std::string* vendor_overlay_path_out = nullptr,
                               const std::vector<std::string>& search_dirs = {});

    const config_node_t* GetNode(std::string_view dot_path) const;
    int32_t GetInt(std::string_view dot_path, int32_t default_val) const;
    bool GetIntArray(std::string_view dot_path, std::vector<int32_t>& out) const;
    std::string GetString(std::string_view dot_path,
                          std::string_view default_val = "") const;

    HalConfigParams ExtractHalParams() const;
    const config_node_t* raw_root() const { return root_; }
    config_node_t* release_raw();

private:
    config_node_t* root_ = nullptr;
};

std::string MakeVendorOverlayFilename(std::string_view cfg_name);

// ============================================================================
// 6. Report Buffer, Scan Rate Controller, Hot Area Strategy & Ioctl Driver
// ============================================================================

uint32_t EncodeXiaomiIoctl(uint32_t cmd, int size, int dir);

struct ReportRateState {
    int32_t ic_rate = 240;
    int32_t thp_rate = 240;
    bool game_mode = false;
    bool super_report = false;
    bool power_save = false;
    bool camera_rate_active = false;
    bool force_high_rate = false;
    bool vsync_active = false;
    int32_t vsync_state = 1;  // 1=NORMAL, 5..8=active vsync
    int32_t display_fps = 120;
};

class ReportRateController {
public:
    using SendRateFn = std::function<int(int32_t ic_rate, int32_t thp_rate)>;

    explicit ReportRateController(const HalConfigParams& cfg = {},
                                  SendRateFn sender = nullptr);

    void UpdateConfig(const HalConfigParams& cfg);
    void SetSender(SendRateFn sender);

    void SetGameMode(bool enabled);
    void SetSuperReport(bool enabled);
    void SetPowerSave(bool enabled);
    void SetCameraRateMode(int32_t val);
    void SetForceHighRate(bool enabled);
    void SetDisplayFps(int32_t fps);
    void SetVsyncState(bool active, int32_t state = 5);
    void Reset();
    void RetryIfFailed();

    ReportRateState EvaluateAndApply();
    const ReportRateState& state() const { return state_; }
    bool last_send_failed() const { return last_send_failed_; }

private:
    HalConfigParams cfg_{};
    ReportRateState state_{};
    SendRateFn sender_{};
    int32_t last_sent_ic_rate_ = 0;
    int32_t last_sent_thp_rate_ = 0;
    bool last_send_failed_ = false;
};

// Manages mmap Area 4 (4096 B = 73 x hal_report_piont_t) with atomic commit,
// FOD AOD Slot 9 ABS_MT_TRACKING_ID suppression, and fixed stylus release count.
class ReportPointBuffer {
public:
    using CommitFn = std::function<int(uint8_t count)>;
    using FodNotifyFn = std::function<void(bool pressed)>;

    ReportPointBuffer() = default;
    void AttachBuffer(hal_report_piont_t* base, size_t capacity,
                      CommitFn commit_fn, FodNotifyFn fod_fn = nullptr);

    // Resets all slot sentinels to -1 and queued count to 0.
    void ResetFrame();

    // Enqueues a finger event (slots 0..9). Honors FOD AOD Slot 9 isolation:
    // when slot == 9 && fod_resume_press && active_ui_slot_mask == 0,
    // suppresses ABS_MT_TRACKING_ID (does not inject UI touch) and fires FOD notify.
    bool PushFinger(int32_t slot, int32_t x, int32_t y,
                    int32_t major, int32_t minor,
                    point_action_t action, bool fod_flag = false,
                    bool fod_resume_press = false);

    // Enqueues a stylus event.
    bool PushStylus(int32_t slot, int32_t x, int32_t y,
                    int32_t pressure, int32_t distance,
                    int32_t tilt_x, int32_t tilt_y,
                    point_action_t action);

    // Commits contiguous [0..queued_count-1] with release fence & resets buffer.
    int Commit();

    // Releases all active finger AND stylus contacts (fixing stock stylus count bug!).
    int ReleaseAll(bool force = true);

    uint16_t active_finger_mask() const {
        std::lock_guard<std::mutex> lock(mu_);
        return active_finger_mask_;
    }
    bool stylus_active() const {
        std::lock_guard<std::mutex> lock(mu_);
        return stylus_active_;
    }
    size_t queued_count() const {
        std::lock_guard<std::mutex> lock(mu_);
        return queued_count_;
    }
    bool last_fod_suppressed_tracking_id() const {
        std::lock_guard<std::mutex> lock(mu_);
        return last_fod_suppressed_tracking_id_;
    }

private:
    void ResetFrameLocked();
    bool PushFingerLocked(int32_t slot, int32_t x, int32_t y,
                          int32_t major, int32_t minor,
                          point_action_t action, bool fod_flag,
                          bool fod_resume_press);
    bool PushStylusLocked(int32_t slot, int32_t x, int32_t y,
                          int32_t pressure, int32_t distance,
                          int32_t tilt_x, int32_t tilt_y,
                          point_action_t action);
    int CommitLocked();

    mutable std::mutex mu_;
    hal_report_piont_t* buf_ = nullptr;
    size_t capacity_ = 0;
    size_t queued_count_ = 0;
    uint16_t active_finger_mask_ = 0;
    bool stylus_active_ = false;
    int32_t last_stylus_slot_ = 0;
    int32_t last_stylus_x_ = 0;
    int32_t last_stylus_y_ = 0;
    bool last_fod_suppressed_tracking_id_ = false;
    CommitFn commit_fn_{};
    FodNotifyFn fod_fn_{};
};

// Game hot-area strategy (Mode 1 JSON widget areas + Mode 4 adaptive 12-slot tracking).
class HotAreaStrategy {
public:
    static constexpr size_t kMaxRectAreas = 16;
    static constexpr size_t kMaxAdaptiveSlots = 12;
    static constexpr size_t kNumWidgetTypes = 14;
    static constexpr size_t kNumParamLevels = 13;

    struct RectArea {
        int32_t action_shape = 0;   // "AS"
        int32_t widget_type = 0;    // mapped from "AT" (MM/SK/JY/TL/SF -> 1..14)
        float x0 = 0.0f;
        float y0 = 0.0f;
        float x1 = 0.0f;
        float y1 = 0.0f;
    };

    struct AdaptiveSlot {
        bool active = false;
        int32_t start_x = 0;
        int32_t start_y = 0;
        int32_t last_x = 0;
        int32_t last_y = 0;
        uint64_t down_ts_us = 0;
        uint64_t last_ts_us = 0;
        float max_displace_sq = 0.0f;
    };

    using ApplyLevelFn = std::function<void(int slot, int widget_type, int level)>;

    HotAreaStrategy();

    void SetEnabled(bool enabled) { enabled_ = enabled; }
    void SetMode(int mode) { mode_ = mode; }
    void SetApplyCallback(ApplyLevelFn fn) { apply_fn_ = std::move(fn); }

    // Special-state guard: pauses & resets when glove, water, or nf is non-zero.
    void UpdateAlgInfo(uint8_t glove, uint8_t water, uint8_t nf, uint8_t film);
    bool is_paused() const { return paused_; }

    // Mode 1: parses JSON array with "AS", "AT" (MM/SK/JY/TL/SF), "SZ" bounds.
    bool ParseAppJsonAreas(std::string_view json, int32_t display_w, int32_t display_h);

    // Evaluates finger event against Mode 1 areas or Mode 4 adaptive slots.
    // Returns matched widget_type (1..14) or 0 if none / paused.
    int ProcessTouch(int slot, point_action_t action, int32_t x, int32_t y,
                     uint64_t ts_us);

    size_t area_count() const { return area_count_; }
    const RectArea& area(size_t idx) const { return areas_[idx]; }
    int32_t GetParamLevel(int widget_type, size_t param_idx) const;

private:
    bool enabled_ = true;
    int mode_ = 1;
    bool paused_ = false;
    uint8_t film_status_ = 0;
    size_t area_count_ = 0;
    RectArea areas_[kMaxRectAreas]{};
    AdaptiveSlot adaptive_[kMaxAdaptiveSlots]{};
    int32_t slot_widget_[kMaxAdaptiveSlots]{};
    int32_t widget_levels_[kNumWidgetTypes][kNumParamLevels]{};
    ApplyLevelFn apply_fn_{};
};

// Lock-free memfd + eventfd SHM producer sink (SPSC ring -> InputReader).
class ThpShmSink {
public:
    ThpShmSink() = default;
    ~ThpShmSink();
    ThpShmSink(const ThpShmSink&) = delete;
    ThpShmSink& operator=(const ThpShmSink&) = delete;

    bool Init(uint32_t max_x, uint32_t max_y, uint32_t initial_rate_hz = 240u);
    void Close();

    int Attach(int* out_memfd, int* out_efd, uint32_t* out_ring_bytes,
               uint32_t* out_max_x, uint32_t* out_max_y,
               uint32_t* out_rate_hz, uint32_t* out_gen);
    void Detach();

    bool IsAttached() const noexcept {
        return attached_.load(std::memory_order_acquire) && ring_ != nullptr;
    }

    int PushPoints(const hal_report_piont_t* pts, size_t count,
                   uint64_t capture_ts_ns = 0);

    bool has_active_fingers() const noexcept {
        for (size_t i = 0; i < kMaxFingerSlots; ++i) {
            if (tracking_ids_[i] >= 0) {
                return true;
            }
        }
        return false;
    }

    void SetTargetRateHz(uint32_t rate_hz);
    void SetActiveProfile(uint32_t profile);

    uint32_t target_rate_hz() const noexcept {
        return target_rate_hz_.load(std::memory_order_acquire);
    }
    uint32_t active_profile() const noexcept {
        return active_profile_.load(std::memory_order_acquire);
    }
    const ThpShmRing* ring_for_test() const noexcept { return ring_; }

private:
    bool InitLocked(uint32_t max_x, uint32_t max_y, uint32_t initial_rate_hz);

    mutable std::mutex lifecycle_mu_;
    int memfd_ = -1;
    int efd_ = -1;
    ThpShmRing* ring_ = nullptr;
    std::atomic<bool> attached_{false};
    uint32_t max_x_ = 0;
    uint32_t max_y_ = 0;
    uint32_t generation_ = 0;
    std::atomic<uint32_t> target_rate_hz_{240u};
    std::atomic<uint32_t> active_profile_{0u};
    int32_t tracking_ids_[kMaxFingerSlots]{-1, -1, -1, -1, -1, -1, -1, -1, -1, -1};
    int32_t next_tracking_id_ = 100;
    uint64_t last_capture_ts_ns_ = 0;
    uint64_t last_pushed_ts_ns_ = 0;
    uint32_t substep_idx_ = 0;
};

// /dev/xiaomi-touch ioctl + mmap Areas 1..4 manager.
class XiaomiTouchDriver {
public:
    XiaomiTouchDriver() = default;
    ~XiaomiTouchDriver();
    XiaomiTouchDriver(const XiaomiTouchDriver&) = delete;
    XiaomiTouchDriver& operator=(const XiaomiTouchDriver&) = delete;

    bool Open(int touch_id, int max_retries = 1);
    void Close();

    bool FetchHardwareParam(hardware_param_t& out_hp);
    bool MapAllAreas(const hardware_param_t& hp, bool map_timeline = false);

    int DequeueFrameIndex() const;
    int SendCommonData(common_data_t& data, bool is_read = false) const;
    int SendToDriver(int type, void* data, int len) const;

    const uint8_t* FrameSlotPtr(int index) const;
    size_t FrameSlotStride() const { return frame_slot_stride_; }
    size_t FrameSlotCount() const { return frame_slot_count_; }

    ReportPointBuffer& report_buffer() { return report_buffer_; }
    const hardware_param_t& hardware_param() const { return hp_; }
    int fd() const { return fd_; }
    int touch_id() const { return touch_id_; }

    bool is_report_v1() const {
        std::lock_guard<std::mutex> lock(v1_evdev_mu_);
        return v1_input_fd_ >= 0;
    }
    int CommitV1EvdevPoints(const hal_report_piont_t* pts, size_t count);
    int ReleaseAllV1();

    // Lock-free SHM producer sink lifecycle & hot-path commit.
    int AttachShmConsumer(int* out_memfd, int* out_efd,
                          uint32_t* out_ring_bytes,
                          uint32_t* out_max_x, uint32_t* out_max_y,
                          uint32_t* out_rate_hz, uint32_t* out_gen);
    void DetachShmConsumer();
    bool IsShmConsumerAttached() const noexcept { return shm_sink_.IsAttached(); }
    int CommitShmPoints(const hal_report_piont_t* pts, size_t count,
                        uint64_t capture_ts_ns = 0) {
        return shm_sink_.PushPoints(pts, count, capture_ts_ns);
    }
    void NotifyShmFingerQoS(bool has_finger, uint64_t now_ns);
    void SetShmTargetRateHz(uint32_t rate_hz) { shm_sink_.SetTargetRateHz(rate_hz); }
    void SetShmActiveProfile(uint32_t profile) { shm_sink_.SetActiveProfile(profile); }
    ThpShmSink& shm_sink() { return shm_sink_; }

    // Host test hooks: attach a caller-provided fd (e.g. pipe write-end) as
    // the V1 evdev sink, override next tracking ID for wraparound tests, and
    // inspect active slot mask without touching /dev/input.
    void AttachV1FdForTest(int fd);
    void SetV1NextTrackingIdForTest(int32_t next_id);
    uint16_t v1_active_mask_for_test() const;

private:
    void* MapAreaLocked(xiaomi_mmap_area area, size_t length, int prot);
    bool OpenV1InputDevice(const hardware_param_t& hp);
    int CommitV1Evdev(uint8_t count);
    int ReleaseAllV1Locked();
    void ResetV1DeltaCacheLocked();
    int WriteV1Events(const void* evs, size_t num_events,
                      ptrdiff_t* out_write_rc = nullptr,
                      int* out_errno = nullptr);

    int fd_ = -1;
    mutable std::mutex v1_evdev_mu_;
    int v1_input_fd_ = -1;
    int touch_id_ = 0;
    hardware_param_t hp_{};

    void* area1_frame_ = nullptr;
    size_t area1_size_ = 0;
    size_t frame_slot_stride_ = 0;
    size_t frame_slot_count_ = 0;

    void* area2_raw_ = nullptr;
    size_t area2_size_ = 0;

    void* area3_timeline_ = nullptr;
    size_t area3_size_ = 0;

    void* area4_report_ = nullptr;
    size_t area4_size_ = 0;

    hal_report_piont_t v1_report_buf_[kMaxReportPointCount]{};
    int32_t v1_tracking_ids_[kMaxFingerSlots]{};
    int32_t v1_next_tracking_id_ = 100;
    uint16_t v1_active_mask_ = 0;
    int32_t v1_last_slot_ = -1;
    int32_t v1_last_x_[kMaxFingerSlots]{};
    int32_t v1_last_y_[kMaxFingerSlots]{};
    int32_t v1_last_pressure_[kMaxFingerSlots]{};
    int32_t v1_last_major_[kMaxFingerSlots]{};
    bool v1_logged_first_write_ = false;
    uint64_t v1_write_err_count_ = 0;

    ReportPointBuffer report_buffer_{};
    ThpShmSink shm_sink_{};
    bool shm_qos_active_ = false;
    uint64_t shm_last_boost_ns_ = 0;
};

}  // namespace thp::hal
#endif  // __cplusplus

#endif  // YASVARA_THP_HAL_NOVATEK_H_
