// SPDX-License-Identifier: Apache-2.0
// Yasvara Full-OSS Rust Modem Stack: C++20 ABI bridge for vendor/lib64/libqcrilDataModule.so.
// Provides Ghidra-verified entry points with zero hard proprietary DT_NEEDED dependencies
// (libxiaomi_qcril.so hooks and libqcrildataaidl.so are resolved dynamically via dlopen/dlsym).

#include <android/log.h>
#include <dlfcn.h>
#include <sys/system_properties.h>

#include <atomic>
#include <cstdint>
#include <cstring>

#define YSV_EXPORT __attribute__((visibility("default")))
#define YSV_LOG_TAG "yasvara_qcril_data"

// ---------------------------------------------------------------------------
// Rust FFI backing declarations (exported via libqcrilDataModule.map.txt)
// ---------------------------------------------------------------------------

extern "C" {
int32_t yasvara_data_init(int32_t instance_id);
int32_t yasvara_data_allocate_cid(void);
int32_t yasvara_data_transition(int32_t cid, uint32_t event);
int32_t yasvara_data_is_pdn_throttled(int32_t ce_type, int32_t ce_code);
uint32_t yasvara_data_clamp_mtu(uint32_t mtu, int32_t is_ipv6);
uint64_t yasvara_data_partial_retry_ms(uint32_t retry_count, uint64_t max_retry_secs);
int32_t yasvara_data_is_xiaomi_4_5g_ind(uint16_t msg_id);
int32_t yasvara_data_is_xiaomi_tcp_ka_ind(uint16_t msg_id);
int32_t yasvara_data_active_calls(void);
void yasvara_data_cleanup_all(void);
}

// ---------------------------------------------------------------------------
// RIL error codes
// ---------------------------------------------------------------------------

enum RIL_Errno : int32_t {
    RIL_E_SUCCESS = 0,
    RIL_E_GENERIC_FAILURE = 2,
    RIL_E_REQUEST_NOT_SUPPORTED = 6,
};

// ---------------------------------------------------------------------------
// Dynamic dlopen/dlsym resolution for optional vendor libraries
// Zero hard DT_NEEDED dependencies on libxiaomi_qcril.so or libqcrildataaidl.so
// ---------------------------------------------------------------------------

namespace {

using Xiaomi45gUiV1Fn = void (*)(void* ind_msg);
using Xiaomi45gUiV2Fn = void (*)(void* ind_msg);
using XiaomiAutoTcpKaFn = void (*)(uint32_t msg_id, uint8_t* payload, uint32_t len);
using XiaomiGetInstanceIdFn = uint32_t (*)(void);
using DataAidlInitFn = void (*)(void);

struct DynamicVendorHooks {
    void* xiaomi_qcril_handle = nullptr;
    void* data_aidl_handle = nullptr;

    // 4 libxiaomi_qcril.so hooks
    Xiaomi45gUiV1Fn update_4_5g_ui_v1 = nullptr;
    Xiaomi45gUiV2Fn update_4_5g_ui_v2 = nullptr;
    XiaomiAutoTcpKaFn auto_tcp_ka_ind_helper = nullptr;
    XiaomiGetInstanceIdFn get_ril_instance_id = nullptr;

    // libqcrildataaidl.so entry point
    DataAidlInitFn data_aidl_init = nullptr;
};

DynamicVendorHooks g_hooks;
std::atomic<bool> g_hooks_resolved{false};

void resolve_dynamic_hooks() {
    bool expected = false;
    if (!g_hooks_resolved.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return;
    }

    g_hooks.xiaomi_qcril_handle = dlopen("libxiaomi_qcril.so", RTLD_LAZY | RTLD_LOCAL);
    if (g_hooks.xiaomi_qcril_handle != nullptr) {
        g_hooks.update_4_5g_ui_v1 = reinterpret_cast<Xiaomi45gUiV1Fn>(
            dlsym(g_hooks.xiaomi_qcril_handle,
                  "_Z42xiaomi_qcril_update_four_point_fiveg_unsolP23dsd_ui_info_ind_msg_v01"));
        g_hooks.update_4_5g_ui_v2 = reinterpret_cast<Xiaomi45gUiV2Fn>(dlsym(
            g_hooks.xiaomi_qcril_handle,
            "_Z42xiaomi_qcril_update_four_point_fiveg_unsolP37dsd_get_ui_info_v2_result_ind_msg_v01"));
        g_hooks.auto_tcp_ka_ind_helper = reinterpret_cast<XiaomiAutoTcpKaFn>(dlsym(
            g_hooks.xiaomi_qcril_handle,
            "_ZN21CXiaomiQcrilKeepAlive38xiaomi_qcril_auto_tcp_ka_ind_cd_helperEjPhj"));
        g_hooks.get_ril_instance_id = reinterpret_cast<XiaomiGetInstanceIdFn>(
            dlsym(g_hooks.xiaomi_qcril_handle, "xiaomi_get_ril_process_instance_id"));
    }

    g_hooks.data_aidl_handle = dlopen("libqcrildataaidl.so", RTLD_LAZY | RTLD_LOCAL);
    if (g_hooks.data_aidl_handle != nullptr) {
        g_hooks.data_aidl_init =
            reinterpret_cast<DataAidlInitFn>(dlsym(g_hooks.data_aidl_handle, "dataAidlInit"));
    }
}

bool is_iwlan_legacy_mode() {
    char prop_val[PROP_VALUE_MAX] = {};
    int len = __system_property_get("ro.telephony.iwlan_operation_mode", prop_val);
    return len > 0 && std::strcmp(prop_val, "legacy") == 0;
}

}  // namespace

// ---------------------------------------------------------------------------
// rildata ABI surface
// ---------------------------------------------------------------------------

namespace rildata {

class YSV_EXPORT IDataModule {
  public:
    virtual ~IDataModule() = default;
    virtual int32_t init() = 0;
    virtual void cleanup() = 0;
    static IDataModule* makeModule();
};

class YSV_EXPORT DataModule final : public IDataModule {
  public:
    DataModule() = default;
    ~DataModule() override = default;

    int32_t init() override {
        resolve_dynamic_hooks();
        int32_t instance_id = 0;
        if (g_hooks.get_ril_instance_id != nullptr) {
            instance_id = static_cast<int32_t>(g_hooks.get_ril_instance_id());
        }
        int32_t rc = yasvara_data_init(instance_id);
        if (g_hooks.data_aidl_init != nullptr) {
            g_hooks.data_aidl_init();
        }
        return rc;
    }

    void cleanup() override {
        yasvara_data_cleanup_all();
    }

    void dispatchXiaomi45gInd(uint16_t msg_id, void* ind_msg, bool is_v2) const {
        if (ind_msg == nullptr || yasvara_data_is_xiaomi_4_5g_ind(msg_id) == 0) {
            return;
        }
        if (is_v2 && g_hooks.update_4_5g_ui_v2 != nullptr) {
            g_hooks.update_4_5g_ui_v2(ind_msg);
        } else if (!is_v2 && g_hooks.update_4_5g_ui_v1 != nullptr) {
            g_hooks.update_4_5g_ui_v1(ind_msg);
        }
    }

    void dispatchXiaomiTcpKaInd(uint16_t msg_id, uint8_t* payload, uint32_t len) const {
        if (payload == nullptr || yasvara_data_is_xiaomi_tcp_ka_ind(msg_id) == 0) {
            return;
        }
        if (g_hooks.auto_tcp_ka_ind_helper != nullptr) {
            g_hooks.auto_tcp_ka_ind_helper(static_cast<uint32_t>(msg_id), payload, len);
        }
    }
};

class YSV_EXPORT RadioDataServiceImpl {
  public:
    RadioDataServiceImpl() = default;
    ~RadioDataServiceImpl() = default;

    // Unsupported-method fast path returning RIL_Errno(6) (RIL_E_REQUEST_NOT_SUPPORTED)
    RIL_Errno allocatePduSessionId(int32_t /*serial*/) const {
        return RIL_E_REQUEST_NOT_SUPPORTED;
    }

    RIL_Errno releasePduSessionId(int32_t /*serial*/, int32_t /*id*/) const {
        return RIL_E_REQUEST_NOT_SUPPORTED;
    }

    RIL_Errno startHandover(int32_t /*serial*/, int32_t /*callId*/) const {
        return RIL_E_REQUEST_NOT_SUPPORTED;
    }

    RIL_Errno cancelHandover(int32_t /*serial*/, int32_t /*callId*/) const {
        return RIL_E_REQUEST_NOT_SUPPORTED;
    }
};

class YSV_EXPORT IWlanModule {
  public:
    IWlanModule() = default;
    ~IWlanModule() = default;

    bool isLegacyMode() const {
        return is_iwlan_legacy_mode();
    }
};

static DataModule g_data_module;
static RadioDataServiceImpl g_radio_data_service;
static IWlanModule g_iwlan_module;

YSV_EXPORT DataModule& getDataModule() {
    return g_data_module;
}

YSV_EXPORT IDataModule* IDataModule::makeModule() {
    return &g_data_module;
}

}  // namespace rildata

// ---------------------------------------------------------------------------
// Global C++ module accessors matching libqcrilDataModule.so exports
// ---------------------------------------------------------------------------

YSV_EXPORT rildata::RadioDataServiceImpl* getRadioDataModule() {
    return &rildata::g_radio_data_service;
}

YSV_EXPORT rildata::IWlanModule* getIWlanModule() {
    if (is_iwlan_legacy_mode()) {
        return nullptr;
    }
    return &rildata::g_iwlan_module;
}

// ---------------------------------------------------------------------------
// Library constructor
// ---------------------------------------------------------------------------

__attribute__((constructor)) static void yasvara_data_module_ctor() {
    resolve_dynamic_hooks();
    int32_t rc = yasvara_data_init(0);
    __android_log_print(
        ANDROID_LOG_INFO,
        YSV_LOG_TAG,
        "libqcrilDataModule (Yasvara OSS) initialized rc=%d iwlan_legacy=%d",
        rc,
        is_iwlan_legacy_mode() ? 1 : 0);
}
