// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Zero-dependency OSS replacement for `/odm/lib64/libtouchreport_sensor.so`.
// Implements all 26 dynamic symbols (20 functions + 6 data objects) and exact
// vtable layouts expected by stock `libtouchreport.so`, returning safe no-op /
// inactive states (no-glove, no-water, no-film, pass-through smooth coords)
// without linking TensorFlow Lite (`libtensorflowlite_touch_c.so`).

#include <cstddef>
#include <cstdint>
#include <cstring>

#define SENSOR_EXPORT __attribute__((visibility("default")))

namespace {

constexpr const char kSensorVersion[] = "sensor-25.01.23.01";
constexpr uint32_t kSensorVersionLen = sizeof(kSensorVersion);          // 0x13 (19 bytes incl. NUL)
constexpr uint32_t kSensorDumpTotalLen = 4u + kSensorVersionLen;        // 0x17 (23 bytes)

struct SensorModuleCallback {
    uint8_t flags;
    uint8_t pad[7];
    void (*log_fn)(int level, const char* fmt, ...);
    int (*send_status)(uint32_t type, uint32_t level);
    int (*register_watchdog)(void* wd, void* cb);
    void* (*get_utils)(void);
    void* (*create_thread)(const char* name, void* fn, void* arg, int prio);
};
static_assert(offsetof(SensorModuleCallback, log_fn) == 0x08);
static_assert(offsetof(SensorModuleCallback, send_status) == 0x10);
static_assert(offsetof(SensorModuleCallback, get_utils) == 0x20);

struct SensorModuleOps {
    char name[32];                                                      // +0x00
    uint32_t state;                                                     // +0x20
    uint32_t reserved_24;                                               // +0x24
    int (*init)(uint8_t touch_id);                                      // +0x28
    int (*deinit)(void);                                                // +0x30
    int (*set_power_state)(void* arg, int state);                       // +0x38
    void* reserved_40;                                                  // +0x40
    int (*set_screen_state)(uint32_t state);                            // +0x48
    int (*receive_common_data)(const void* msg, int* handled);          // +0x50
    void* reserved_58;                                                  // +0x58
    void* reserved_60;                                                  // +0x60
    int (*process_frame)(const void* frame);                            // +0x68
    int (*parse_config)(void* a0, void* cfg, void* ini_ops, void* a3,   // +0x70
                        void* a4, void* a5, uint16_t rows, uint16_t cols);
    void* reserved_78;                                                  // +0x78
    const char* (*get_version)(void);                                   // +0x80
    void* reserved_88;                                                  // +0x88
    bool (*get_dump_data)(void* ctx, void* buf, uint32_t* out_len,      // +0x90
                          uint32_t mask);
    int64_t (*send_dump_data)(const int32_t* data, uint64_t p2,         // +0x98
                              uint64_t p3, int64_t p4, uint32_t mask);
    void* reserved_a0;                                                  // +0xa0
    void* reserved_a8;                                                  // +0xa8
    void* reserved_b0;                                                  // +0xb0
    void (*notify_event)(uint32_t type, uint32_t val);                  // +0xb8
    void (*smooth_predict)(const float* in, int32_t* out);              // +0xc0
};
static_assert(offsetof(SensorModuleOps, state) == 0x20);
static_assert(offsetof(SensorModuleOps, init) == 0x28);
static_assert(offsetof(SensorModuleOps, deinit) == 0x30);
static_assert(offsetof(SensorModuleOps, set_power_state) == 0x38);
static_assert(offsetof(SensorModuleOps, set_screen_state) == 0x48);
static_assert(offsetof(SensorModuleOps, receive_common_data) == 0x50);
static_assert(offsetof(SensorModuleOps, process_frame) == 0x68);
static_assert(offsetof(SensorModuleOps, parse_config) == 0x70);
static_assert(offsetof(SensorModuleOps, get_version) == 0x80);
static_assert(offsetof(SensorModuleOps, get_dump_data) == 0x90);
static_assert(offsetof(SensorModuleOps, send_dump_data) == 0x98);
static_assert(offsetof(SensorModuleOps, notify_event) == 0xb8);
static_assert(offsetof(SensorModuleOps, smooth_predict) == 0xc0);
static_assert(sizeof(SensorModuleOps) == 0xc8);

struct TfModelOperationOps {
    void (*deinit)(void);                       // +0x00
    void (*process_frame)(const void* frame);   // +0x08
    void (*set_screen_state)(uint32_t state);   // +0x10
    void (*set_power_state)(uint32_t state);    // +0x18
    void (*set_param)(uint32_t param);          // +0x20
    void (*set_config)(const void* cfg);        // +0x28
    void (*notify_event)(uint32_t type, uint32_t val); // +0x30
};
static_assert(sizeof(TfModelOperationOps) == 0x38);

SensorModuleCallback* g_callback = nullptr;
SensorModuleOps g_module_ops{};
uint8_t g_touch_id = 0;

void tf_op_deinit(void) {}
void tf_op_process_frame(const void* /*frame*/) {}
void tf_op_set_screen_state(uint32_t /*state*/) {}
void tf_op_set_power_state(uint32_t /*state*/) {}
void tf_op_set_param(uint32_t /*param*/) {}
void tf_op_set_config(const void* /*cfg*/) {}
void tf_op_notify_event(uint32_t /*type*/, uint32_t /*val*/) {}

TfModelOperationOps g_tf_ops = {
    .deinit = tf_op_deinit,
    .process_frame = tf_op_process_frame,
    .set_screen_state = tf_op_set_screen_state,
    .set_power_state = tf_op_set_power_state,
    .set_param = tf_op_set_param,
    .set_config = tf_op_set_config,
    .notify_event = tf_op_notify_event,
};

}  // namespace

extern "C" {

// ============================================================================
// Exported global data symbols (exact sizes matching stock .dynsym)
// ============================================================================

SENSOR_EXPORT int32_t sensor_log_level = 3;
SENSOR_EXPORT uint8_t smooth_model[64] = {};
SENSOR_EXPORT void* thp_atrace_print = nullptr;
SENSOR_EXPORT void* thp_atrace_name = nullptr;
SENSOR_EXPORT void* thp_atrace_end = nullptr;
SENSOR_EXPORT void* thp_atrace_int64 = nullptr;

// ============================================================================
// Exported C functions (20 symbols matching stock .dynsym)
// ============================================================================

SENSOR_EXPORT void* get_sensor_module_callback(void) {
    return g_callback;
}

SENSOR_EXPORT bool sensor_get_dump_data(void* /*ctx*/, void* buf,
                                        uint32_t* out_len, uint32_t mask) {
    const bool enabled = (mask & 1u) != 0;
    if (enabled && buf != nullptr) {
        std::memset(buf, 0, kSensorDumpTotalLen);
        std::memcpy(buf, &kSensorVersionLen, sizeof(kSensorVersionLen));
        std::memcpy(static_cast<uint8_t*>(buf) + 4, kSensorVersion, kSensorVersionLen);
        if (out_len != nullptr) {
            *out_len = kSensorDumpTotalLen;
        }
    }
    return enabled;
}

SENSOR_EXPORT int64_t sensor_send_dump_data(const int32_t* /*data*/, uint64_t /*p2*/,
                                            uint64_t /*p3*/, int64_t /*p4*/,
                                            uint32_t /*mask*/) {
    return 0;
}

SENSOR_EXPORT void smooth_model_init(void) {}

SENSOR_EXPORT void smooth_model_exit(void) {}

SENSOR_EXPORT uint8_t smooth_model_invoke(void) {
    return 0;
}

SENSOR_EXPORT void fill_smooth_input(const float* /*input*/) {}

SENSOR_EXPORT uint8_t get_result(const float* /*input*/, int32_t* /*output*/) {
    return 0;
}

SENSOR_EXPORT void* get_touch_tf_model_operation_instance(uint32_t /*rows*/,
                                                          uint32_t /*cols*/) {
    return &g_tf_ops;
}

SENSOR_EXPORT uint32_t send_touch_sensor_status(uint32_t type, uint32_t level) {
    if (g_callback == nullptr || g_callback->send_status == nullptr) {
        return 0;
    }
    const uint32_t ret = static_cast<uint32_t>(g_callback->send_status(type, level));
    return (~ret) >> 31;
}

SENSOR_EXPORT void tf_model_init(void* /*tf_ctx*/, const char* /*model_path*/) {}

SENSOR_EXPORT uint8_t model_invoke(void* /*tf_ctx*/) {
    return 0;
}

SENSOR_EXPORT void alloc_data(void* /*tf_ctx*/) {}

SENSOR_EXPORT uint64_t notify_raw_data_common(void* /*tf_ctx*/, const void* /*raw_data*/) {
    return 0;
}

SENSOR_EXPORT void* get_film_model_interface(const char* /*model_path*/,
                                             uint32_t /*rows*/, uint32_t /*cols*/) {
    return nullptr;
}

SENSOR_EXPORT void* get_finger_live_model_interface(const char* /*model_path*/,
                                                    uint32_t /*rows*/, uint32_t /*cols*/) {
    return nullptr;
}

SENSOR_EXPORT void set_glove_check_frame_cnt(int32_t /*a*/, int32_t /*b*/) {}

SENSOR_EXPORT void* get_glove_model_interface(const char* /*model_path*/,
                                              uint32_t /*rows*/, uint32_t /*cols*/) {
    return nullptr;
}

SENSOR_EXPORT void* get_water_check_model_interface(const char* /*model_path*/,
                                                    uint32_t /*rows*/, uint32_t /*cols*/) {
    return nullptr;
}

namespace {

int sensor_init(uint8_t touch_id) {
    g_touch_id = touch_id;
    if (touch_id >= 0x65) {
        return 0xff;
    }
    if (g_callback != nullptr) {
        if (g_callback->get_utils != nullptr) {
            const auto* utils = static_cast<const uint8_t*>(g_callback->get_utils());
            if (utils != nullptr) {
                std::memcpy(&thp_atrace_print, utils + 0x30, sizeof(void*));
                std::memcpy(&thp_atrace_name, utils + 0x38, sizeof(void*));
                std::memcpy(&thp_atrace_end, utils + 0x40, sizeof(void*));
                std::memcpy(&thp_atrace_int64, utils + 0x48, sizeof(void*));
            }
        }
        if (g_callback->flags == 0) {
            if (g_callback->send_status != nullptr) {
                g_callback->send_status(0, 5);
            }
            g_module_ops.state = 1;
        }
    } else {
        g_module_ops.state = 1;
    }
    return 0;
}

int sensor_deinit(void) {
    g_module_ops.state = 0;
    smooth_model_exit();
    return 0;
}

int sensor_set_power_state(void* /*arg*/, int /*state*/) {
    return 0;
}

int sensor_set_screen_state(uint32_t /*state*/) {
    return 0;
}

int sensor_receive_common_data(const void* msg, int* handled) {
    if (msg == nullptr) {
        return 0;
    }
    const auto* bytes = static_cast<const uint8_t*>(msg);
    if (bytes[0] != g_touch_id) {
        return 0;
    }
    uint16_t cmd = 0;
    int32_t val = 0;
    std::memcpy(&cmd, bytes + 2, sizeof(cmd));
    std::memcpy(&val, bytes + 8, sizeof(val));
    if (cmd == 0x12) {
        if (bytes[1] == 0 && static_cast<uint32_t>(val) <= 5u) {
            sensor_log_level = val;
        }
        if (handled != nullptr) {
            *handled = 1;
        }
    }
    return 0;
}

int sensor_process_frame(const void* frame) {
    return (frame != nullptr) ? 1 : 0;
}

int sensor_parse_config(void* /*a0*/, void* /*cfg*/, void* /*ini_ops*/, void* /*a3*/,
                        void* /*a4*/, void* /*a5*/, uint16_t /*rows*/, uint16_t /*cols*/) {
    return 0;
}

const char* sensor_get_version(void) {
    return kSensorVersion;
}

void sensor_notify_event(uint32_t /*type*/, uint32_t /*val*/) {}

void sensor_smooth_predict(const float* in, int32_t* out) {
    if (get_result(in, out) != 0) {
        return;
    }
    // Exact stock pass-through fallback when smooth.tflite is inactive:
    // converts raw float coords at in[8], in[9] to int32 and duplicates to out[0..3].
    if (in != nullptr && out != nullptr) {
        const int32_t x = static_cast<int32_t>(in[8]);
        const int32_t y = static_cast<int32_t>(in[9]);
        out[0] = x;
        out[1] = y;
        out[2] = x;
        out[3] = y;
    }
}

}  // namespace

SENSOR_EXPORT void* register_sensor_module(void* callback) {
    g_callback = static_cast<SensorModuleCallback*>(callback);
    std::memset(&g_module_ops, 0, sizeof(g_module_ops));
    std::memcpy(g_module_ops.name, "sensor", 7);
    g_module_ops.state = 0;
    g_module_ops.init = sensor_init;
    g_module_ops.deinit = sensor_deinit;
    g_module_ops.set_power_state = sensor_set_power_state;
    g_module_ops.set_screen_state = sensor_set_screen_state;
    g_module_ops.receive_common_data = sensor_receive_common_data;
    g_module_ops.process_frame = sensor_process_frame;
    g_module_ops.parse_config = sensor_parse_config;
    g_module_ops.get_version = sensor_get_version;
    g_module_ops.get_dump_data = sensor_get_dump_data;
    g_module_ops.send_dump_data = sensor_send_dump_data;
    g_module_ops.notify_event = sensor_notify_event;
    g_module_ops.smooth_predict = sensor_smooth_predict;
    return &g_module_ops;
}

}  // extern "C"
