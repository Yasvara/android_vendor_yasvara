//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Ultra-thin non-root (user radio) OSS AIDL stub replacing proprietary qms.
// Uses raw libbinder_ndk with zero dependency on proprietary AIDL headers.
//

#include <android/binder_ibinder.h>
#include <android/binder_manager.h>
#include <android/binder_parcel.h>
#include <android/binder_process.h>
#include <android/binder_stability.h>
#include <android/binder_status.h>
#include <android/log.h>
#include <stdio.h>

#include <array>
#include <cstdint>
#include <string_view>

namespace {

constexpr const char* kLogTag = "qms_yasvara";

// Standard AIDL reserved transaction codes for versioned interfaces.
// INTERFACE_TRANSACTION and PING_TRANSACTION are handled automatically by
// libbinder_ndk (ABBinder::onTransact -> BBinder::onTransact) using the
// interface descriptor registered in AIBinder_Class_define().
constexpr transaction_code_t kTxGetInterfaceVersion = FIRST_CALL_TRANSACTION + 16777214U;
constexpr transaction_code_t kTxGetInterfaceHash = FIRST_CALL_TRANSACTION + 16777213U;
constexpr std::string_view kStubInterfaceHash = "notfrozen";

struct StubDescriptor {
    const char* interface_descriptor;
    const char* instance_name;
    int32_t interface_version;
    bool vintf_stability;
};

constexpr std::array<StubDescriptor, 3> kServices = {{
        {
                .interface_descriptor = "vendor.qti.data.txpwrservice.ITxPwrService",
                .instance_name = "vendor.qti.data.txpwrservice.ITxPwrService/default",
                .interface_version = 7,
                .vintf_stability = true,
        },
        {
                .interface_descriptor = "vendor.qti.data.ntn.IQmsSatelliteService",
                .instance_name = "vendor.qti.data.ntn.IQmsSatelliteService/default",
                .interface_version = 1,
                .vintf_stability = true,
        },
        {
                .interface_descriptor = "vendor.qti.qhcp.IQHDC",
                .instance_name = "vendor.qti.qhcp.IQHDC/default",
                .interface_version = 1,
                .vintf_stability = true,
        },
}};

void* onCreate(void* args) {
    return args;
}

void onDestroy(void* /*user_data*/) {
    // Descriptors live in static storage; nothing to free.
}

binder_status_t onDump(AIBinder* binder, int fd, const char** /*args*/, uint32_t /*num_args*/) {
    const auto* desc = static_cast<const StubDescriptor*>(AIBinder_getUserData(binder));
    if (desc != nullptr && fd >= 0) {
        ::dprintf(fd, "yasvara qms-stub: %s (v%d, OSS non-root stub)\n", desc->instance_name,
                  desc->interface_version);
    }
    return STATUS_OK;
}

binder_status_t writeOkHeader(AParcel* out) {
    AStatus* ok = AStatus_newOk();
    if (ok == nullptr) {
        return STATUS_NO_MEMORY;
    }
    const binder_status_t status = AParcel_writeStatusHeader(out, ok);
    AStatus_delete(ok);
    return status;
}

binder_status_t onTransact(AIBinder* binder, transaction_code_t code, const AParcel* /*in*/,
                           AParcel* out) {
    const auto* desc = static_cast<const StubDescriptor*>(AIBinder_getUserData(binder));
    if (desc == nullptr) {
        return STATUS_UNEXPECTED_NULL;
    }

    if (code == kTxGetInterfaceVersion) {
        if (out == nullptr) {
            return STATUS_OK;
        }
        const binder_status_t hdr = writeOkHeader(out);
        if (hdr != STATUS_OK) {
            return hdr;
        }
        return AParcel_writeInt32(out, desc->interface_version);
    }

    if (code == kTxGetInterfaceHash) {
        if (out == nullptr) {
            return STATUS_OK;
        }
        const binder_status_t hdr = writeOkHeader(out);
        if (hdr != STATUS_OK) {
            return hdr;
        }
        return AParcel_writeString(out, kStubInterfaceHash.data(),
                                   static_cast<int32_t>(kStubInterfaceHash.size()));
    }

    // Return STATUS_OK with a benign EX_UNSUPPORTED_OPERATION AIDL status header
    // on any method call so no binder client ever blocks or sees a dead transaction.
    if (out != nullptr) {
        AStatus* unsupported = AStatus_fromExceptionCodeWithMessage(
                EX_UNSUPPORTED_OPERATION, "qms_yasvara: stub operation not implemented");
        if (unsupported != nullptr) {
            // Ignore STATUS_BAD_VALUE on oneway transactions with no reply parcel.
            (void)AParcel_writeStatusHeader(out, unsupported);
            AStatus_delete(unsupported);
        }
    }
    return STATUS_OK;
}

}  // namespace

int main() {
    ABinderProcess_setThreadPoolMaxThreadCount(1);

    std::array<AIBinder*, kServices.size()> registered = {};
    std::size_t registered_count = 0;

    for (std::size_t i = 0; i < kServices.size(); ++i) {
        const StubDescriptor& desc = kServices[i];

        AIBinder_Class* clazz = AIBinder_Class_define(desc.interface_descriptor, onCreate,
                                                      onDestroy, onTransact);
        if (clazz == nullptr) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag,
                                "Failed to define binder class for %s", desc.interface_descriptor);
            continue;
        }
        AIBinder_Class_setOnDump(clazz, onDump);

        AIBinder* binder = AIBinder_new(clazz, const_cast<StubDescriptor*>(&desc));
        if (binder == nullptr) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag,
                                "Failed to allocate binder for %s", desc.instance_name);
            continue;
        }

        if (desc.vintf_stability) {
            AIBinder_markVintfStability(binder);
        }

        const binder_exception_t add_status =
                AServiceManager_addService(binder, desc.instance_name);
        if (add_status != EX_NONE) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag,
                                "Failed to register %s (exception=%d)", desc.instance_name,
                                static_cast<int>(add_status));
            AIBinder_decStrong(binder);
            continue;
        }

        __android_log_print(ANDROID_LOG_INFO, kLogTag, "Registered OSS AIDL stub %s (v%d)",
                            desc.instance_name, desc.interface_version);
        registered[i] = binder;
        ++registered_count;
    }

    if (registered_count == 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag,
                            "No AIDL stub services registered; exiting");
        return 1;
    }

    ABinderProcess_joinThreadPool();

    for (AIBinder* binder : registered) {
        if (binder != nullptr) {
            AIBinder_decStrong(binder);
        }
    }
    return 0;
}
