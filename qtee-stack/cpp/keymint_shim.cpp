// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Minimal 1:1 ABI factory shim over Qualcomm's libqtikeymint.so.
// Uses exact verified sizes and mangled symbols from libqtikeymint.so
// to construct all 4 AIDL VINTF services with zero header-drift risk:
//   - AndroidKeyMintDevice (0x68 B, SecurityLevel::TRUSTED_ENVIRONMENT = 1)
//   - AndroidSecureClock (0x58 B)
//   - AndroidSharedSecret (0x58 B)
//   - AndroidRemotelyProvisionedComponentDevice (0x60 B)

#include <android/binder_ibinder.h>
#include <android/binder_interface_utils.h>
#include <android/binder_manager.h>
#include <android/log.h>

#include <cstdint>
#include <memory>

#define LOG_TAG "keymint_yasvara"
#define ALOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define ALOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

extern "C" {
void _ZN4aidl7android8hardware8security7keymint20AndroidKeyMintDeviceC1ENS3_13SecurityLevelE(
    void* self, int32_t level);
void _ZN4aidl7android8hardware8security7keymint20AndroidKeyMintDeviceD1Ev(void* self);

void _ZN4aidl7android8hardware8security11secureclock18AndroidSecureClockC1ENSt3__110shared_ptrINS2_7keymint20AndroidKeyMintDeviceEEE(
    void* self, std::shared_ptr<void> keymint);
void _ZN4aidl7android8hardware8security11secureclock18AndroidSecureClockD1Ev(void* self);

void _ZN4aidl7android8hardware8security12sharedsecret19AndroidSharedSecretC1ENSt3__110shared_ptrINS2_7keymint20AndroidKeyMintDeviceEEE(
    void* self, std::shared_ptr<void> keymint);
void _ZN4aidl7android8hardware8security12sharedsecret19AndroidSharedSecretD1Ev(void* self);

void _ZN4aidl7android8hardware8security7keymint41AndroidRemotelyProvisionedComponentDeviceC1ERKNSt3__110shared_ptrINS3_20AndroidKeyMintDeviceEEE(
    void* self, const std::shared_ptr<void>& keymint);
}

static std::shared_ptr<::ndk::SharedRefBase> make_opaque_shared(
    size_t size, void (*ctor)(void*), void (*dtor)(void*)) {
    void* raw = ::operator new(size);
    ctor(raw);
    return std::shared_ptr<::ndk::SharedRefBase>(
        reinterpret_cast<::ndk::SharedRefBase*>(raw),
        [dtor](::ndk::SharedRefBase* p) {
            dtor(static_cast<void*>(p));
            ::operator delete(static_cast<void*>(p));
        });
}

extern "C" int yasvara_keymint_register_all() {
    auto keymint_raw = ::operator new(0x68);
    _ZN4aidl7android8hardware8security7keymint20AndroidKeyMintDeviceC1ENS3_13SecurityLevelE(
        keymint_raw, 1);  // TRUSTED_ENVIRONMENT
    std::shared_ptr<::ndk::SharedRefBase> keymint(
        reinterpret_cast<::ndk::SharedRefBase*>(keymint_raw),
        [](::ndk::SharedRefBase* p) {
            _ZN4aidl7android8hardware8security7keymint20AndroidKeyMintDeviceD1Ev(p);
            ::operator delete(p);
        });
    std::shared_ptr<void> keymint_void = keymint;

    auto clock_raw = ::operator new(0x58);
    _ZN4aidl7android8hardware8security11secureclock18AndroidSecureClockC1ENSt3__110shared_ptrINS2_7keymint20AndroidKeyMintDeviceEEE(
        clock_raw, keymint_void);
    std::shared_ptr<::ndk::SharedRefBase> secure_clock(
        reinterpret_cast<::ndk::SharedRefBase*>(clock_raw),
        [](::ndk::SharedRefBase* p) {
            _ZN4aidl7android8hardware8security11secureclock18AndroidSecureClockD1Ev(p);
            ::operator delete(p);
        });

    auto secret_raw = ::operator new(0x58);
    _ZN4aidl7android8hardware8security12sharedsecret19AndroidSharedSecretC1ENSt3__110shared_ptrINS2_7keymint20AndroidKeyMintDeviceEEE(
        secret_raw, keymint_void);
    std::shared_ptr<::ndk::SharedRefBase> shared_secret(
        reinterpret_cast<::ndk::SharedRefBase*>(secret_raw),
        [](::ndk::SharedRefBase* p) {
            _ZN4aidl7android8hardware8security12sharedsecret19AndroidSharedSecretD1Ev(p);
            ::operator delete(p);
        });

    auto rkp_raw = ::operator new(0x60);
    _ZN4aidl7android8hardware8security7keymint41AndroidRemotelyProvisionedComponentDeviceC1ERKNSt3__110shared_ptrINS3_20AndroidKeyMintDeviceEEE(
        rkp_raw, keymint_void);
    std::shared_ptr<::ndk::SharedRefBase> rkp(
        reinterpret_cast<::ndk::SharedRefBase*>(rkp_raw),
        [](::ndk::SharedRefBase*) {
            // Singleton lives for the lifetime of the daemon.
        });

    // Keep all 4 service shared_ptrs alive for the daemon lifetime.
    static auto* s_keymint = new std::shared_ptr<::ndk::SharedRefBase>(keymint);
    static auto* s_clock = new std::shared_ptr<::ndk::SharedRefBase>(secure_clock);
    static auto* s_secret = new std::shared_ptr<::ndk::SharedRefBase>(shared_secret);
    static auto* s_rkp = new std::shared_ptr<::ndk::SharedRefBase>(rkp);
    (void)s_keymint;
    (void)s_clock;
    (void)s_secret;
    (void)s_rkp;
    (void)&make_opaque_shared;

    struct Entry {
        const char* instance;
        ::ndk::SharedRefBase* obj;
    };
    Entry entries[] = {
        {"android.hardware.security.keymint.IKeyMintDevice/default", keymint.get()},
        {"android.hardware.security.secureclock.ISecureClock/default", secure_clock.get()},
        {"android.hardware.security.sharedsecret.ISharedSecret/default", shared_secret.get()},
        {"android.hardware.security.keymint.IRemotelyProvisionedComponent/default", rkp.get()},
    };

    for (auto& e : entries) {
        ::ndk::SpAIBinder binder = reinterpret_cast<::ndk::ICInterface*>(e.obj)->asBinder();
        if (!binder.get()) {
            ALOGE("Null binder for %s", e.instance);
            return -1;
        }
        binder_status_t st = AServiceManager_addService(binder.get(), e.instance);
        if (st != STATUS_OK) {
            ALOGE("AServiceManager_addService(%s) failed: %d", e.instance, st);
            return st;
        }
        ALOGI("Registered %s", e.instance);
    }
    return 0;
}
