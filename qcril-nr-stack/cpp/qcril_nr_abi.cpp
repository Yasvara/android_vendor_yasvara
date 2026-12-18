// SPDX-License-Identifier: Apache-2.0
// Yasvara OSS C++20 ABI bridge for vendor/lib64/libqcrilNr.so.
// Exports all 14 direct consumer UND ∩ DEF symbols with exact Itanium C++ ABI mangling.

#include <android/log.h>
#include <dlfcn.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>

#define YSV_EXPORT __attribute__((visibility("default")))
#define YSV_LOG_TAG "yasvara_qcril_nr"

// ---------------------------------------------------------------------------
// Opaque & ABI-matched forward declarations for exact Itanium C++ mangling
// ---------------------------------------------------------------------------

enum RIL_Errno : int32_t {
    RIL_E_SUCCESS = 0,
    RIL_E_RADIO_NOT_AVAILABLE = 1,
    RIL_E_GENERIC_FAILURE = 2,
    RIL_E_REQUEST_NOT_SUPPORTED = 6,
};

enum IxErrnoType : int32_t {
    E_SUCCESS = 0,
    E_FAILURE = 1,
    E_NOT_AVAILABLE = 2,
};

enum qcril_instance_id_e_type : int32_t {
    QCRIL_DEFAULT_INSTANCE_ID = 0,
    QCRIL_SECOND_INSTANCE_ID = 1,
    QCRIL_THIRD_INSTANCE_ID = 2,
};

enum qcril_qmi_client_e_type : int32_t {
    QCRIL_QMI_CLIENT_FIRST = 0,
    QCRIL_QMI_CLIENT_DMS = 4,
    QCRIL_QMI_CLIENT_MAX = 17,
};

struct qcril_dispatch_tag;
struct RilRequestGetCellInfoListMessage;

// Matches Rust `reqlist::QcrilReqlistPublic` (exact 128-byte C ABI layout on 64-bit).
struct qcril_reqlist_public_struct {
    uint16_t req_id;
    int32_t instance_id;
    int32_t event_id;
    size_t token;
    uint32_t state;
    uint32_t sub_id;
    uint8_t reserved[96];
};
static_assert(sizeof(qcril_reqlist_public_struct) == 128,
              "qcril_reqlist_public_struct must match 128-byte Rust QcrilReqlistPublic");

// Standard Android RIL v15 callback and function tables
typedef void* RIL_Token;
typedef int RIL_RadioState;

struct RIL_Env {
    void (*OnRequestComplete)(RIL_Token t, RIL_Errno e, void* response, size_t responselen);
    void (*OnUnsolicitedResponse)(int unsolResponse, const void* data, size_t datalen);
    void (*RequestTimedCallback)(void (*callback)(void* param), void* param,
                                 const struct timeval* relativeTime);
    void (*OnRequestAck)(RIL_Token t);
};

struct RIL_RadioFunctions {
    int version;
    void (*onRequest)(int request, void* data, size_t datalen, RIL_Token t);
    RIL_RadioState (*onStateRequest)(void);
    int (*supports)(int requestCode);
    void (*onCancel)(RIL_Token t);
    const char* (*getVersion)(void);
};

// ---------------------------------------------------------------------------
// Rust FFI backing declarations (yasvara_nr_*)
// ---------------------------------------------------------------------------

extern "C" {
int32_t yasvara_nr_set_instance_id(int32_t raw_id);
int32_t yasvara_nr_db_init(void);
int32_t yasvara_nr_get_radio_state(void);
void yasvara_nr_set_radio_state(int32_t state);
size_t yasvara_nr_qmi_get_handle(int32_t client_id);
int32_t yasvara_nr_qmi_is_initialized(int32_t client_id);
int32_t yasvara_nr_reqlist_query(uint16_t req_id, qcril_reqlist_public_struct* out_entry);
size_t yasvara_nr_oemhook_construct_raw(uint32_t msg_id, const uint8_t* payload,
                                        size_t payload_len, uint8_t* out_buf, size_t out_cap);
int32_t yasvara_nr_oemhook_decode_generic(const uint8_t* buf, size_t len, uint16_t* out_svc,
                                          uint16_t* out_msg);
size_t yasvara_nr_oemhook_encode_generic_resp(uint16_t svc_id, uint16_t msg_id, int16_t err,
                                              const uint8_t* payload, size_t payload_len,
                                              uint8_t* out_buf, size_t out_cap);
}  // extern "C"

// ---------------------------------------------------------------------------
// Internal runtime state & RIL v15 dispatch callbacks
// ---------------------------------------------------------------------------

namespace {

std::atomic<const RIL_Env*> g_ril_env{nullptr};
std::atomic<int32_t> g_instance_id{0};
std::atomic<void*> g_xiaomi_handle{nullptr};

void ysv_on_request(int /*request*/, void* /*data*/, size_t /*datalen*/, RIL_Token t) {
    if (const RIL_Env* env = g_ril_env.load(std::memory_order_acquire)) {
        if (env->OnRequestComplete != nullptr) {
            env->OnRequestComplete(t, RIL_E_REQUEST_NOT_SUPPORTED, nullptr, 0);
        }
    }
}

RIL_RadioState ysv_on_state_request(void) {
    return static_cast<RIL_RadioState>(yasvara_nr_get_radio_state());
}

int ysv_supports(int /*requestCode*/) {
    return 1;
}

void ysv_on_cancel(RIL_Token /*t*/) {}

const char* ysv_get_version(void) {
    return "yasvara-qcril-nr-2.0.0";
}

constexpr RIL_RadioFunctions kRilRadioFunctions = {
    15,  // RIL_VERSION
    ysv_on_request,
    ysv_on_state_request,
    ysv_supports,
    ysv_on_cancel,
    ysv_get_version,
};

}  // namespace

// ---------------------------------------------------------------------------
// 1. C-linkage exported symbols (4/14)
// ---------------------------------------------------------------------------

extern "C" {

// Symbol 1: ril_service_name
YSV_EXPORT char ril_service_name[6] = "slot1";

// Symbol 2: qcril_reqlist_query_by_req_id
YSV_EXPORT IxErrnoType qcril_reqlist_query_by_req_id(uint16_t req_id,
                                                     qcril_instance_id_e_type* instance_id,
                                                     qcril_reqlist_public_struct* info) {
    qcril_reqlist_public_struct tmp{};
    qcril_reqlist_public_struct* target = (info != nullptr) ? info : &tmp;
    const int32_t rc = yasvara_nr_reqlist_query(req_id, target);
    if (rc == 0) {
        if (instance_id != nullptr) {
            *instance_id = static_cast<qcril_instance_id_e_type>(target->instance_id);
        }
        return E_SUCCESS;
    }
    return E_FAILURE;
}

// Forward declare C++ symbols wired into libxiaomi_qcril.so
}  // extern "C"

YSV_EXPORT void* qcril_qmi_client_get_user_handle(qcril_qmi_client_e_type client_id);
YSV_EXPORT void qcril_send_empty_payload_request_response(qcril_instance_id_e_type instance_id,
                                                          void* token,
                                                          qcril_dispatch_tag* event_id,
                                                          RIL_Errno ril_err);

extern "C" {

// Symbol 3: xiaomi_qcril_init
YSV_EXPORT void xiaomi_qcril_init(void) {
    void* handle = g_xiaomi_handle.load(std::memory_order_acquire);
    if (handle == nullptr) {
        handle = dlopen("libxiaomi_qcril.so", RTLD_NOW | RTLD_LOCAL);
        if (handle == nullptr) {
            __android_log_print(ANDROID_LOG_WARN, YSV_LOG_TAG,
                                "xiaomi_qcril_init: dlopen(libxiaomi_qcril.so) failed: %s",
                                dlerror());
            return;
        }
        g_xiaomi_handle.store(handle, std::memory_order_release);
    }

    using SetChipIdFn = void (*)(uint32_t);
    using SetInstanceIdFn = void (*)(uint32_t);
    using XqInitFn = void (*)(uint8_t);

    if (auto fn = reinterpret_cast<SetChipIdFn>(dlsym(handle, "xiaomi_set_modem_hal_chip_id"))) {
        fn(5u);
    }

    const int32_t inst = g_instance_id.load(std::memory_order_acquire);
    if (auto fn =
            reinterpret_cast<SetInstanceIdFn>(dlsym(handle, "xiaomi_set_ril_process_instance_id"))) {
        fn(static_cast<uint32_t>(inst));
    }

    if (auto cb_slot = reinterpret_cast<void**>(
            dlsym(handle, "g_xiaomi_qcril_qmi_client_get_user_handle_cb"))) {
        *cb_slot = reinterpret_cast<void*>(&qcril_qmi_client_get_user_handle);
    }

    if (auto cb_slot = reinterpret_cast<void**>(
            dlsym(handle, "g_xiaomi_qcril_send_request_response_cb"))) {
        *cb_slot = reinterpret_cast<void*>(&qcril_send_empty_payload_request_response);
    }

    if (auto fn = reinterpret_cast<XqInitFn>(dlsym(handle, "_Z17xiaomi_qcril_inith"))) {
        fn(static_cast<uint8_t>(inst));
    }
}

// Symbol 4: RIL_Init
YSV_EXPORT const RIL_RadioFunctions* RIL_Init(const RIL_Env* env, int argc, char** argv) {
    g_ril_env.store(env, std::memory_order_release);

    int32_t raw_instance = 1;
    if (argv != nullptr) {
        for (int i = 0; i + 1 < argc; ++i) {
            if (argv[i] != nullptr && std::strcmp(argv[i], "-c") == 0 && argv[i + 1] != nullptr) {
                raw_instance = static_cast<int32_t>(std::atoi(argv[i + 1]));
                break;
            }
        }
    }

    const int32_t mapped = yasvara_nr_set_instance_id(raw_instance);
    g_instance_id.store(mapped, std::memory_order_release);
    if (mapped >= 0 && mapped <= 8) {
        ril_service_name[4] = static_cast<char>('1' + mapped);
        ril_service_name[5] = '\0';
    }

    (void)yasvara_nr_db_init();
    xiaomi_qcril_init();
    return &kRilRadioFunctions;
}

}  // extern "C"

// ---------------------------------------------------------------------------
// 2. C++-linkage exported symbols (10/14)
// ---------------------------------------------------------------------------

// Symbol 5: _Z12QCRIL_dbInitv
YSV_EXPORT int32_t QCRIL_dbInit(void) {
    return yasvara_nr_db_init();
}

// Symbol 6: _Z26QCRIL_setProcessInstanceIdi
YSV_EXPORT void QCRIL_setProcessInstanceId(int instance_id) {
    const int32_t mapped = yasvara_nr_set_instance_id(instance_id);
    g_instance_id.store(mapped, std::memory_order_release);
}

// Symbol 7: _Z29qcril_get_current_radio_statev
YSV_EXPORT int32_t qcril_get_current_radio_state(void) {
    return yasvara_nr_get_radio_state();
}

// Symbol 8: _Z32qcril_qmi_client_get_user_handle23qcril_qmi_client_e_type
YSV_EXPORT void* qcril_qmi_client_get_user_handle(qcril_qmi_client_e_type client_id) {
    return reinterpret_cast<void*>(yasvara_nr_qmi_get_handle(static_cast<int32_t>(client_id)));
}

// Symbol 9: _Z38qcril_qmi_client_is_client_initialized23qcril_qmi_client_e_type
YSV_EXPORT int qcril_qmi_client_is_client_initialized(qcril_qmi_client_e_type client_id) {
    return yasvara_nr_qmi_is_initialized(static_cast<int32_t>(client_id));
}

// Symbol 10: _Z36qcril_qmi_nas_get_cell_info_list_nclNSt3__110shared_ptrI32RilRequestGetCellInfoListMessageEE
YSV_EXPORT void qcril_qmi_nas_get_cell_info_list_ncl(
    std::shared_ptr<RilRequestGetCellInfoListMessage> msg) {
    (void)msg;
}

// Symbol 11: _Z41qcril_send_empty_payload_request_response24qcril_instance_id_e_typePvP18qcril_dispatch_tag9RIL_Errno
YSV_EXPORT void qcril_send_empty_payload_request_response(qcril_instance_id_e_type instance_id,
                                                          void* token,
                                                          qcril_dispatch_tag* event_id,
                                                          RIL_Errno ril_err) {
    (void)instance_id;
    (void)event_id;
    if (const RIL_Env* env = g_ril_env.load(std::memory_order_acquire)) {
        if (env->OnRequestComplete != nullptr) {
            env->OnRequestComplete(token, ril_err, nullptr, 0);
        }
    }
}

namespace oemhook {
namespace utils {

// Symbol 12: _ZN7oemhook5utils19constructOemHookRawEPjiPhj
YSV_EXPORT uint8_t* constructOemHookRaw(uint32_t* out_len, int msg_id, uint8_t* payload,
                                        uint32_t payload_len) {
    const size_t cap = static_cast<size_t>(payload_len) + 32u;
    auto* buf = static_cast<uint8_t*>(std::malloc(cap));
    if (buf == nullptr) {
        if (out_len != nullptr) {
            *out_len = 0;
        }
        return nullptr;
    }
    const size_t written = yasvara_nr_oemhook_construct_raw(
        static_cast<uint32_t>(msg_id), payload, static_cast<size_t>(payload_len), buf, cap);
    if (written == 0) {
        std::free(buf);
        if (out_len != nullptr) {
            *out_len = 0;
        }
        return nullptr;
    }
    if (out_len != nullptr) {
        *out_len = static_cast<uint32_t>(written);
    }
    return buf;
}

// Symbol 13: _ZN7oemhook5utils20decodeGenericRequestEPKhjRtS3_RPhRj
YSV_EXPORT int32_t decodeGenericRequest(const uint8_t* data, uint32_t data_len,
                                        uint16_t& service_id, uint16_t& msg_id,
                                        uint8_t*& out_payload, uint32_t& out_payload_len) {
    const int32_t rc = yasvara_nr_oemhook_decode_generic(
        data, static_cast<size_t>(data_len), &service_id, &msg_id);
    if (rc < 0) {
        out_payload = nullptr;
        out_payload_len = 0;
        return rc;
    }
    constexpr uint32_t kHeaderSize = 12u;
    if (data != nullptr && data_len > kHeaderSize) {
        const uint32_t rem = data_len - kHeaderSize;
        auto* copy = static_cast<uint8_t*>(std::malloc(rem));
        if (copy != nullptr) {
            std::memcpy(copy, data + kHeaderSize, rem);
            out_payload = copy;
            out_payload_len = rem;
        } else {
            out_payload = nullptr;
            out_payload_len = 0;
        }
    } else {
        out_payload = nullptr;
        out_payload_len = 0;
    }
    return rc;
}

// Symbol 14: _ZN7oemhook5utils28encodeGenericResponsePayLoadEPKhjttR9RIL_ErrnoRPhRj
YSV_EXPORT int32_t encodeGenericResponsePayLoad(const uint8_t* payload, uint32_t payload_len,
                                                uint16_t service_id, uint16_t msg_id,
                                                RIL_Errno& ril_err, uint8_t*& out_buf,
                                                uint32_t& out_len) {
    const size_t cap = static_cast<size_t>(payload_len) + 32u;
    auto* buf = static_cast<uint8_t*>(std::malloc(cap));
    if (buf == nullptr) {
        out_buf = nullptr;
        out_len = 0;
        return -1;
    }
    const size_t written = yasvara_nr_oemhook_encode_generic_resp(
        service_id, msg_id, static_cast<int16_t>(ril_err), payload,
        static_cast<size_t>(payload_len), buf, cap);
    if (written == 0) {
        std::free(buf);
        out_buf = nullptr;
        out_len = 0;
        return -1;
    }
    out_buf = buf;
    out_len = static_cast<uint32_t>(written);
    return 0;
}

}  // namespace utils
}  // namespace oemhook
