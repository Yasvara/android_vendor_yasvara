// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// libhardware HAL drop-in shim (`HMI` / `df_device_t`) matching the exact ABI
// expected by `displayfeature_aidl_service.cpp` and stock `displayfeature.default.so`.

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include "df_engine_internal.h"
#include "yasvara_df_engine.h"

#ifdef __ANDROID__
#include <hardware/hardware.h>
#else
// Host-compatible minimal libhardware layout matching AOSP 64-bit `hw_device_t` (0x78 bytes).
extern "C" {
struct hw_module_t;
struct hw_device_t {
    uint32_t tag;
    uint32_t version;
    struct hw_module_t* module;
    uint64_t reserved[12];
    int (*close)(struct hw_device_t* device);
};
struct hw_module_methods_t {
    int (*open)(const struct hw_module_t* module, const char* id, struct hw_device_t** device);
};
struct hw_module_t {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char* id;
    const char* name;
    const char* author;
    struct hw_module_methods_t* methods;
    void* dso;
    uint64_t reserved[32 - 7];
};
}
#define HARDWARE_MODULE_TAG 0x48574D54u
#define HARDWARE_DEVICE_TAG 0x48574454u
#define HAL_MODULE_INFO_SYM HMI
#endif

namespace {

using df_function_pointer_t = void (*)();

struct df_device_t {
    hw_device_t common;
    void (*getCapabilities)(df_device_t* device, uint32_t* outCount, int32_t* outCapabilities);
    df_function_pointer_t (*getFunction)(df_device_t* device, int32_t descriptor);
    YasvaraDfEngine* engine;
};

static_assert(offsetof(df_device_t, common.close) == 0x70, "hw_device_t::close ABI mismatch");
static_assert(offsetof(df_device_t, getFunction) == 0x80, "df_device_t::getFunction ABI mismatch");

constexpr int32_t kDfFuncSetFeature = 1;
constexpr int32_t kDfFuncSetFunction = 2;
constexpr int32_t kDfFuncSendMessage = 3;
constexpr int32_t kDfFuncSetListener = 4;
constexpr int32_t kDfFuncDump = 5;
constexpr int32_t kDfFuncSetGameName = 6;

void halSetFeature(df_device_t* dev, int32_t displayId, int32_t caseId,
                   int32_t modeId, int32_t cookie) {
    if (dev != nullptr && dev->engine != nullptr) {
        (void)yasvara_df_set_feature(dev->engine, displayId, caseId, modeId, cookie);
    }
}

void halSetFunction(df_device_t* dev, int32_t displayId, int32_t caseId,
                    int32_t modeId, int32_t cookie) {
    if (dev != nullptr && dev->engine != nullptr) {
        (void)yasvara_df_set_function(dev->engine, displayId, caseId, modeId, cookie);
    }
}

void halSendMessage(df_device_t* dev, int32_t index, int32_t value, const std::string& cmd) {
    if (dev != nullptr && dev->engine != nullptr) {
        (void)yasvara_df_send_message(dev->engine, index, value, cmd.c_str());
    }
}

void halSetListener(df_device_t* dev, YasvaraDfListenerFn listener) {
    if (dev != nullptr && dev->engine != nullptr) {
        yasvara_df_set_listener(dev->engine, listener);
    }
}

void halDump(df_device_t* dev, bool dumpAll, std::string* out) {
    if (dev != nullptr && dev->engine != nullptr && out != nullptr) {
        *out = dev->engine->impl.dump(dumpAll);
    }
}

void halSetGameName(df_device_t* dev, int32_t displayId, int32_t caseId,
                    int32_t modeId, const std::string& pkgName) {
    if (dev != nullptr && dev->engine != nullptr) {
        (void)yasvara_df_set_game_name(dev->engine, displayId, caseId, modeId, pkgName.c_str());
    }
}

void halGetCapabilities(df_device_t* /*device*/, uint32_t* outCount, int32_t* /*outCapabilities*/) {
    if (outCount != nullptr) {
        *outCount = 0;
    }
}

df_function_pointer_t halGetFunction(df_device_t* /*device*/, int32_t descriptor) {
    switch (descriptor) {
        case kDfFuncSetFeature:
            return reinterpret_cast<df_function_pointer_t>(&halSetFeature);
        case kDfFuncSetFunction:
            return reinterpret_cast<df_function_pointer_t>(&halSetFunction);
        case kDfFuncSendMessage:
            return reinterpret_cast<df_function_pointer_t>(&halSendMessage);
        case kDfFuncSetListener:
            return reinterpret_cast<df_function_pointer_t>(&halSetListener);
        case kDfFuncDump:
            return reinterpret_cast<df_function_pointer_t>(&halDump);
        case kDfFuncSetGameName:
            return reinterpret_cast<df_function_pointer_t>(&halSetGameName);
        default:
            return nullptr;
    }
}

int halClose(hw_device_t* device) {
    if (device == nullptr) {
        return -EINVAL;
    }
    delete reinterpret_cast<df_device_t*>(device);
    return 0;
}

int halOpen(const hw_module_t* module, const char* name, hw_device_t** device) {
    if (module == nullptr || name == nullptr || device == nullptr) {
        return -EINVAL;
    }
    if (std::strcmp(name, "displayfeature-color") != 0) {
        return -EINVAL;
    }

    auto* dev = new df_device_t{};
    dev->common.tag = HARDWARE_DEVICE_TAG;
    dev->common.version = (1u << 24) | (0u << 16);
    dev->common.module = const_cast<hw_module_t*>(module);
    dev->common.close = &halClose;
    dev->getCapabilities = &halGetCapabilities;
    dev->getFunction = &halGetFunction;
    dev->engine = getDisplayFeatureInstance();

    *device = &dev->common;
    return 0;
}

hw_module_methods_t gHalModuleMethods = {
    .open = &halOpen,
};

}  // namespace

extern "C" {

__attribute__((visibility("default"))) hw_module_t HAL_MODULE_INFO_SYM = {
    .tag = HARDWARE_MODULE_TAG,
    .module_api_version = 1,
    .hal_api_version = 0,
    .id = "displayfeature",
    .name = "Yasvara DisplayFeature OSS Engine",
    .author = "The Yasvara Project",
    .methods = &gHalModuleMethods,
    .dso = nullptr,
    .reserved = {},
};

}  // extern "C"
