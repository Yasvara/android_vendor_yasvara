/* SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

/* Host C++20 `-fno-exceptions -fno-rtti` ABI layout & vtable slot verification test
 * for `libqrtrclient_yasvara` (`cpp/qrtr_client_shim.cpp` + `include/qrtr_client_interface.h`).
 */

#include "qrtr_client_interface.h"

#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Compile-time ABI checks matching stock Qualcomm SM8735 `libqrtrclient.so`
static_assert(sizeof(sdm::QRTRConfig) == 12, "QRTRConfig must be 12 bytes");
static_assert(alignof(sdm::QRTRConfig) == 4, "QRTRConfig align must be 4");
static_assert(offsetof(sdm::QRTRConfig, server_id) == 0);
static_assert(offsetof(sdm::QRTRConfig, server_version) == 4);
static_assert(offsetof(sdm::QRTRConfig, server_instance) == 8);

namespace {

// Mock Rust backend symbols to exercise `qrtr_client_shim.cpp` directly on host
struct MockCallbackOps {
    void (*on_server_ready)(void *ctx);
    void (*on_server_exit)(void *ctx);
    int (*on_response)(void *ctx, void *rsp, size_t rsp_size);
};

struct MockHandle {
    sdm::QRTRConfig cfg;
    void *cb_ctx;
    MockCallbackOps ops;
    int send_calls;
    size_t last_cmd_size;
};

int g_live_handles = 0;

}  // namespace

extern "C" {

int yasvara_qrtrclient_create(const sdm::QRTRConfig *config,
                              void *cb_ctx,
                              const MockCallbackOps *cb_ops,
                              void **out_handle) {
    if (!config || !cb_ctx || !cb_ops || !out_handle) {
        return -EINVAL;
    }
    auto *h = static_cast<MockHandle *>(std::malloc(sizeof(MockHandle)));
    h->cfg = *config;
    h->cb_ctx = cb_ctx;
    h->ops = *cb_ops;
    h->send_calls = 0;
    h->last_cmd_size = 0;
    ++g_live_handles;
    *out_handle = h;
    return 0;
}

int yasvara_qrtrclient_destroy(void *handle) {
    if (!handle) {
        return -EINVAL;
    }
    --g_live_handles;
    std::free(handle);
    return 0;
}

int yasvara_qrtrclient_send(void *handle, void *cmd, size_t cmd_size) {
    auto *h = static_cast<MockHandle *>(handle);
    ++h->send_calls;
    h->last_cmd_size = cmd_size;
    // Simulate server ready -> response -> exit callback dispatch through C++ vtable!
    h->ops.on_server_ready(h->cb_ctx);
    int rc = h->ops.on_response(h->cb_ctx, cmd, cmd_size);
    h->ops.on_server_exit(h->cb_ctx);
    return rc;
}

}  // extern "C"

namespace {

// Mirrors `sdm::IPCImpl`'s multiple inheritance: `class IPCImpl : public IPCIntf, QRTRCallbackInterface`
class DummyBase {
public:
    virtual ~DummyBase() {}
    virtual int DummyMethod() { return 123; }
    uint64_t pad_ = 0xCAFEBABE;
};

class MockIPCImpl : public DummyBase, public sdm::QRTRCallbackInterface {
public:
    int ready_hits = 0;
    int exit_hits = 0;
    int rsp_hits = 0;
    size_t last_rsp_size = 0;
    uint32_t last_rsp_magic = 0;

    void OnServerReady() override { ++ready_hits; }
    void OnServerExit() override { ++exit_hits; }
    int OnResponse(void *rsp, size_t rsp_size) override {
        ++rsp_hits;
        last_rsp_size = rsp_size;
        if (rsp && rsp_size >= sizeof(uint32_t)) {
            std::memcpy(&last_rsp_magic, rsp, sizeof(uint32_t));
        }
        return 7;
    }
};

}  // namespace

int main() {
    // 1. Default QRTRConfig field values match stock header
    sdm::QRTRConfig def_cfg;
    assert(def_cfg.server_id == -1);
    assert(def_cfg.server_version == 1);
    assert(def_cfg.server_instance == 1);

    // 2. Null parameter checks match stock -EINVAL (-22)
    sdm::QRTRClientInterface *intf = nullptr;
    MockIPCImpl ipc;
    assert(CreateQrtrClientInterface(def_cfg, nullptr, &intf) == -EINVAL);
    assert(CreateQrtrClientInterface(def_cfg, &ipc, nullptr) == -EINVAL);
    assert(DestroyQrtrClientInterface(nullptr) == -EINVAL);

    // 3. Create interface using SDM composer service config (5006, 1, 1)
    sdm::QRTRConfig sdm_cfg;
    sdm_cfg.server_id = 5006;
    sdm_cfg.server_version = 1;
    sdm_cfg.server_instance = 1;
    assert(CreateQrtrClientInterface(sdm_cfg, &ipc, &intf) == 0);
    assert(intf != nullptr);
    assert(g_live_handles == 1);

    // 4. Inspect raw Itanium C++ ABI vtable of returned QRTRClientInterface*
    //    [-2] offset-to-top == 0
    //    [-1] RTTI typeinfo == nullptr (-fno-rtti)
    //    [ 0] SendCommand(void*, size_t)
    //    [ 1] ~D1() complete destructor
    //    [ 2] ~D0() deleting destructor
    void **vtable = *reinterpret_cast<void ***>(intf);
    assert(vtable[-2] == nullptr);
    assert(vtable[-1] == nullptr);
    assert(vtable[0] != nullptr);
    assert(vtable[1] != nullptr);
    assert(vtable[2] != nullptr);
    assert(vtable[1] != vtable[2]);

    // 5. Dispatch directly via raw vtable slot [0] (simulating dlopen/dlsym ABI consumer)
    using SendFn = int (*)(sdm::QRTRClientInterface *, void *, size_t);
    auto raw_send = reinterpret_cast<SendFn>(vtable[0]);
    uint32_t magic = 0x51525452U;
    int rc = raw_send(intf, &magic, sizeof(magic));
    assert(rc == 7);
    assert(ipc.ready_hits == 1);
    assert(ipc.rsp_hits == 1);
    assert(ipc.exit_hits == 1);
    assert(ipc.last_rsp_size == sizeof(magic));
    assert(ipc.last_rsp_magic == magic);

    // 6. Verify QRTRCallbackInterface vtable slots [0..2] directly on adjusted subobject
    sdm::QRTRCallbackInterface *cb_sub = &ipc;
    void **cb_vtable = *reinterpret_cast<void ***>(cb_sub);
    assert(cb_vtable[0] != nullptr);  // OnServerReady
    assert(cb_vtable[1] != nullptr);  // OnServerExit
    assert(cb_vtable[2] != nullptr);  // OnResponse

    // 7. Destroy cleanly and verify zero leaked Rust handles
    assert(DestroyQrtrClientInterface(intf) == 0);
    assert(g_live_handles == 0);

    std::printf("PASS: qrtr_client_abi_test (vtable slots, -fno-rtti, multiple-inheritance cb, lifecycle)\n");
    return 0;
}
