/* SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "qrtr_client_interface.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#define YASVARA_EXPORT __attribute__((visibility("default")))

static_assert(sizeof(sdm::QRTRConfig) == 12,
              "sdm::QRTRConfig ABI size must be 12 bytes");
static_assert(offsetof(sdm::QRTRConfig, server_id) == 0,
              "sdm::QRTRConfig::server_id must be at offset 0");
static_assert(offsetof(sdm::QRTRConfig, server_version) == 4,
              "sdm::QRTRConfig::server_version must be at offset 4");
static_assert(offsetof(sdm::QRTRConfig, server_instance) == 8,
              "sdm::QRTRConfig::server_instance must be at offset 8");

namespace {

struct YasvaraQrtrCallbackOps {
    void (*on_server_ready)(void *ctx);
    void (*on_server_exit)(void *ctx);
    int (*on_response)(void *ctx, void *rsp, size_t rsp_size);
};

extern "C" {
int yasvara_qrtrclient_create(const sdm::QRTRConfig *config,
                              void *cb_ctx,
                              const YasvaraQrtrCallbackOps *cb_ops,
                              void **out_handle);
int yasvara_qrtrclient_destroy(void *handle);
int yasvara_qrtrclient_send(void *handle, void *cmd, size_t cmd_size);
}

void trampoline_on_server_ready(void *ctx) {
    if (ctx != nullptr) {
        static_cast<sdm::QRTRCallbackInterface *>(ctx)->OnServerReady();
    }
}

void trampoline_on_server_exit(void *ctx) {
    if (ctx != nullptr) {
        static_cast<sdm::QRTRCallbackInterface *>(ctx)->OnServerExit();
    }
}

int trampoline_on_response(void *ctx, void *rsp, size_t rsp_size) {
    if (ctx == nullptr) {
        return -EINVAL;
    }
    return static_cast<sdm::QRTRCallbackInterface *>(ctx)->OnResponse(rsp, rsp_size);
}

constexpr YasvaraQrtrCallbackOps kCallbackOps = {
    .on_server_ready = &trampoline_on_server_ready,
    .on_server_exit  = &trampoline_on_server_exit,
    .on_response     = &trampoline_on_response,
};

}  // namespace

namespace sdm {

/* Concrete single-inheritance implementation matching stock Itanium C++ ABI vtable:
 *   slot [0] (+0x00): SendCommand(void*, size_t)
 *   slot [1] (+0x08): ~QRTRClientImpl() D1 (complete destructor)
 *   slot [2] (+0x10): ~QRTRClientImpl() D0 (deleting destructor)
 *
 * Uses class-specific malloc/free operators so the shim compiles with `stl: "none"`
 * (zero libc++ runtime dependency).
 */
class QRTRClientImpl final : public QRTRClientInterface {
public:
    explicit QRTRClientImpl(void *handle) noexcept : handle_(handle) {}

    int SendCommand(void *cmd, size_t cmd_size) override {
        if (handle_ == nullptr) {
            return -ENODEV;
        }
        return yasvara_qrtrclient_send(handle_, cmd, cmd_size);
    }

    ~QRTRClientImpl() override {
        if (handle_ != nullptr) {
            (void)yasvara_qrtrclient_destroy(handle_);
            handle_ = nullptr;
        }
    }

    static void *operator new(size_t sz) noexcept {
        return ::malloc(sz);
    }

    static void operator delete(void *ptr) noexcept {
        ::free(ptr);
    }

    static void operator delete(void *ptr, size_t) noexcept {
        ::free(ptr);
    }

private:
    void *handle_;
};

}  // namespace sdm

extern "C" YASVARA_EXPORT int CreateQrtrClientInterface(
    const sdm::QRTRConfig &qrtr_config,
    sdm::QRTRCallbackInterface *callback,
    sdm::QRTRClientInterface **qrtr_client_intf) {
    if (callback == nullptr || qrtr_client_intf == nullptr) {
        return -EINVAL;
    }

    void *rust_handle = nullptr;
    int err = yasvara_qrtrclient_create(&qrtr_config, callback, &kCallbackOps, &rust_handle);
    if (err != 0) {
        return err;
    }

    auto *impl = new sdm::QRTRClientImpl(rust_handle);
    if (impl == nullptr) {
        (void)yasvara_qrtrclient_destroy(rust_handle);
        return -ENOMEM;
    }

    *qrtr_client_intf = impl;
    return 0;
}

extern "C" YASVARA_EXPORT int DestroyQrtrClientInterface(
    sdm::QRTRClientInterface *qrtr_client_intf) {
    if (qrtr_client_intf == nullptr) {
        return -EINVAL;
    }

    auto *impl = static_cast<sdm::QRTRClientImpl *>(qrtr_client_intf);
    delete impl;
    return 0;
}
