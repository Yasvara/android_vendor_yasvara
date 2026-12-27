// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Phase-1 Drop-In Intercept/Trace Proxy (`libmialgoengine_shim`)
// Exports the sole HAL entry point `getMiaOfflineSessionInstance(std::string)`,
// dlopens `/vendor/lib64/libmialgoengine_real.so`, and wraps the returned
// `std::shared_ptr<MiaOfflineSession>` with a 13-slot shadow vtable that logs
// every virtual invocation, CLOCK_MONOTONIC latency, and raw parameter headers.

#define LOG_TAG "YasvaraMialgoShim"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <memory>
#include <mutex>
#include <string>

#include <log/log.h>

namespace mialgo2 {
class MiaOfflineSession;
}

namespace {

using FactoryFn = std::shared_ptr<mialgo2::MiaOfflineSession> (*)(std::string);
using SetAlgoInfoFn = void (*)(const std::string&);
using DumpAlgoInfoFn = void (*)(int);

constexpr const char* kRealLibPath = "/vendor/lib64/libmialgoengine_real.so";
constexpr const char* kFactorySym =
        "_Z28getMiaOfflineSessionInstanceNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE";
constexpr const char* kSetAlgoSym =
        "_Z11setAlgoInfoRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE";
constexpr const char* kDumpAlgoSym = "_Z12dumpAlgoInfoi";

std::once_flag gInitOnce;
void* gRealHandle = nullptr;
FactoryFn gRealFactory = nullptr;
SetAlgoInfoFn gRealSetAlgo = nullptr;
DumpAlgoInfoFn gRealDumpAlgo = nullptr;
std::atomic<uint64_t> gNextSessionId{1};

void ensureRealLoaded() {
    std::call_once(gInitOnce, []() {
        gRealHandle = dlopen(kRealLibPath, RTLD_NOW | RTLD_LOCAL);
        if (!gRealHandle) {
            ALOGE("dlopen(%s) failed: %s", kRealLibPath, dlerror());
            return;
        }
        gRealFactory = reinterpret_cast<FactoryFn>(dlsym(gRealHandle, kFactorySym));
        gRealSetAlgo = reinterpret_cast<SetAlgoInfoFn>(dlsym(gRealHandle, kSetAlgoSym));
        gRealDumpAlgo = reinterpret_cast<DumpAlgoInfoFn>(dlsym(gRealHandle, kDumpAlgoSym));
        ALOGI("Loaded real engine %s (factory=%p)", kRealLibPath,
              reinterpret_cast<void*>(gRealFactory));
    });
}

inline int64_t nowUs() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000LL + ts.tv_nsec / 1000LL;
}

// 13-slot shadow vtable matching _ZTVN7mialgo217MiaOfflineSessionE + 0x10
struct ProxySession {
    void** vptr;
    std::shared_ptr<mialgo2::MiaOfflineSession> real;
    uint64_t id;
    std::string name;

    inline void* realRaw() const { return real.get(); }
    inline void** realVtbl() const {
        return real ? *reinterpret_cast<void***>(real.get()) : nullptr;
    }
};

void proxyDtorD1(ProxySession* self) {
    if (!self) return;
    ALOGI("[sid=%llu] ~MiaOfflineSession(D1) name=%s",
          static_cast<unsigned long long>(self->id), self->name.c_str());
    self->real.reset();
}

void proxyDtorD0(ProxySession* self) {
    proxyDtorD1(self);
    // Note: owned by shared_ptr custom deleter; do not double-delete here.
}

int proxyOpen(ProxySession* self, void* params) {
    void** vtbl = self ? self->realVtbl() : nullptr;
    if (!vtbl) return -1;
    int64_t t0 = nowUs();
    uint32_t hdr[4] = {};
    uint64_t tail[2] = {};
    if (params) {
        std::memcpy(hdr, params, sizeof(hdr));
        std::memcpy(tail, static_cast<const uint8_t*>(params) + 0x60, sizeof(tail));
    }
    using Fn = int (*)(void*, void*);
    auto fn = reinterpret_cast<Fn>(vtbl[2]);  // +0x10
    int rc = fn(self->realRaw(), params);
    ALOGI("[sid=%llu] open(params=%p hdr=[0x%x,0x%x,0x%x] +0x60=0x%llx +0x68=0x%llx) -> %d (%lld us)",
          static_cast<unsigned long long>(self->id), params, hdr[0], hdr[1], hdr[2],
          static_cast<unsigned long long>(tail[0]),
          static_cast<unsigned long long>(tail[1]),
          rc, static_cast<long long>(nowUs() - t0));
    return rc;
}

int proxyPreProcess(ProxySession* self, void* params) {
    void** vtbl = self ? self->realVtbl() : nullptr;
    if (!vtbl) return -1;
    int64_t t0 = nowUs();
    uint64_t q[7] = {};
    if (params) std::memcpy(q, params, sizeof(q));
    using Fn = int (*)(void*, void*);
    auto fn = reinterpret_cast<Fn>(vtbl[3]);  // +0x18
    int rc = fn(self->realRaw(), params);
    ALOGI("[sid=%llu] preProcess(params=%p q0=0x%llx q2=0x%llx q4=0x%llx q5=0x%llx q6=0x%llx) -> %d (%lld us)",
          static_cast<unsigned long long>(self->id), params,
          static_cast<unsigned long long>(q[0]),
          static_cast<unsigned long long>(q[2]),
          static_cast<unsigned long long>(q[4]),
          static_cast<unsigned long long>(q[5]),
          static_cast<unsigned long long>(q[6]),
          rc, static_cast<long long>(nowUs() - t0));
    return rc;
}

int proxyProcess(ProxySession* self, void* params) {
    void** vtbl = self ? self->realVtbl() : nullptr;
    if (!vtbl) return -1;
    int64_t t0 = nowUs();
    uint64_t q[6] = {};
    if (params) std::memcpy(q, params, sizeof(q));
    using Fn = int (*)(void*, void*);
    auto fn = reinterpret_cast<Fn>(vtbl[4]);  // +0x20
    int rc = fn(self->realRaw(), params);
    ALOGI("[sid=%llu] process(params=%p fnum=%u in=%u inPtr=0x%llx out=%u outPtr=0x%llx q4=0x%llx) -> %d (%lld us)",
          static_cast<unsigned long long>(self->id), params,
          static_cast<uint32_t>(q[0] & 0xffffffffu),
          static_cast<uint32_t>(q[0] >> 32),
          static_cast<unsigned long long>(q[1]),
          static_cast<uint32_t>(q[2] & 0xffffffffu),
          static_cast<unsigned long long>(q[3]),
          static_cast<unsigned long long>(q[4]),
          rc, static_cast<long long>(nowUs() - t0));
    return rc;
}

int proxyPostProcess(ProxySession* self) {
    void** vtbl = self ? self->realVtbl() : nullptr;
    if (!vtbl) return -1;
    int64_t t0 = nowUs();
    using Fn = int (*)(void*);
    auto fn = reinterpret_cast<Fn>(vtbl[5]);  // +0x28
    int rc = fn(self->realRaw());
    ALOGI("[sid=%llu] postProcess() -> %d (%lld us)",
          static_cast<unsigned long long>(self->id), rc,
          static_cast<long long>(nowUs() - t0));
    return rc;
}

int proxyPreFlush(ProxySession* self) {
    void** vtbl = self ? self->realVtbl() : nullptr;
    if (!vtbl) return -1;
    int64_t t0 = nowUs();
    using Fn = int (*)(void*);
    auto fn = reinterpret_cast<Fn>(vtbl[6]);  // +0x30
    int rc = fn(self->realRaw());
    ALOGI("[sid=%llu] preFlush() -> %d (%lld us)",
          static_cast<unsigned long long>(self->id), rc,
          static_cast<long long>(nowUs() - t0));
    return rc;
}

void proxySetActiveState(ProxySession* self, bool active) {
    void** vtbl = self ? self->realVtbl() : nullptr;
    if (!vtbl) return;
    using Fn = void (*)(void*, bool);
    auto fn = reinterpret_cast<Fn>(vtbl[7]);  // +0x38
    fn(self->realRaw(), active);
    ALOGI("[sid=%llu] setActiveState(%d)", static_cast<unsigned long long>(self->id),
          active ? 1 : 0);
}

int proxyFlush(ProxySession* self) {
    void** vtbl = self ? self->realVtbl() : nullptr;
    if (!vtbl) return -1;
    int64_t t0 = nowUs();
    using Fn = int (*)(void*);
    auto fn = reinterpret_cast<Fn>(vtbl[8]);  // +0x40
    int rc = fn(self->realRaw());
    ALOGI("[sid=%llu] flush() -> %d (%lld us)",
          static_cast<unsigned long long>(self->id), rc,
          static_cast<long long>(nowUs() - t0));
    return rc;
}

int proxyQuickFinish(ProxySession* self, std::string pipelineName) {
    void** vtbl = self ? self->realVtbl() : nullptr;
    if (!vtbl) return -1;
    int64_t t0 = nowUs();
    std::string copy = pipelineName;
    using Fn = int (*)(void*, std::string);
    auto fn = reinterpret_cast<Fn>(vtbl[9]);  // +0x48
    int rc = fn(self->realRaw(), std::move(pipelineName));
    ALOGI("[sid=%llu] quickFinish(%s) -> %d (%lld us)",
          static_cast<unsigned long long>(self->id), copy.c_str(), rc,
          static_cast<long long>(nowUs() - t0));
    return rc;
}

int proxyClose(ProxySession* self) {
    void** vtbl = self ? self->realVtbl() : nullptr;
    if (!vtbl) return -1;
    int64_t t0 = nowUs();
    using Fn = int (*)(void*);
    auto fn = reinterpret_cast<Fn>(vtbl[10]);  // +0x50
    int rc = fn(self->realRaw());
    ALOGI("[sid=%llu] close() -> %d (%lld us)",
          static_cast<unsigned long long>(self->id), rc,
          static_cast<long long>(nowUs() - t0));
    return rc;
}

std::string proxyDump(ProxySession* self, bool arg1, bool pretty) {
    void** vtbl = self ? self->realVtbl() : nullptr;
    if (!vtbl) return {};
    using Fn = std::string (*)(void*, bool, bool);
    auto fn = reinterpret_cast<Fn>(vtbl[11]);  // +0x58
    return fn(self->realRaw(), arg1, pretty);
}

void proxyDumpMiviInfo(ProxySession* self) {
    void** vtbl = self ? self->realVtbl() : nullptr;
    if (!vtbl) return;
    using Fn = void (*)(void*);
    auto fn = reinterpret_cast<Fn>(vtbl[12]);  // +0x60
    fn(self->realRaw());
}

// Itanium C++ ABI vtable: [-2] offset-to-top, [-1] RTTI typeinfo, [0..12] virtual slots.
alignas(void*) void* gShadowVtable[15] = {
    nullptr,                                        // -0x10 offset-to-top
    nullptr,                                        // -0x08 RTTI typeinfo
    reinterpret_cast<void*>(&proxyDtorD1),          // +0x00
    reinterpret_cast<void*>(&proxyDtorD0),          // +0x08
    reinterpret_cast<void*>(&proxyOpen),            // +0x10
    reinterpret_cast<void*>(&proxyPreProcess),      // +0x18
    reinterpret_cast<void*>(&proxyProcess),         // +0x20
    reinterpret_cast<void*>(&proxyPostProcess),     // +0x28
    reinterpret_cast<void*>(&proxyPreFlush),        // +0x30
    reinterpret_cast<void*>(&proxySetActiveState),  // +0x38
    reinterpret_cast<void*>(&proxyFlush),           // +0x40
    reinterpret_cast<void*>(&proxyQuickFinish),     // +0x48
    reinterpret_cast<void*>(&proxyClose),           // +0x50
    reinterpret_cast<void*>(&proxyDump),            // +0x58
    reinterpret_cast<void*>(&proxyDumpMiviInfo),    // +0x60
};

}  // namespace

__attribute__((visibility("default")))
std::shared_ptr<mialgo2::MiaOfflineSession> getMiaOfflineSessionInstance(std::string name) {
    ensureRealLoaded();
    if (!gRealFactory) {
        ALOGE("getMiaOfflineSessionInstance(%s): real factory missing", name.c_str());
        return nullptr;
    }
    auto real = gRealFactory(name);
    if (!real) {
        ALOGE("getMiaOfflineSessionInstance(%s): real returned null", name.c_str());
        return nullptr;
    }

    auto* proxy = new ProxySession{
        &gShadowVtable[2],
        std::move(real),
        gNextSessionId.fetch_add(1, std::memory_order_relaxed),
        std::move(name),
    };
    ALOGI("[sid=%llu] getMiaOfflineSessionInstance(%s) -> proxy=%p real=%p",
          static_cast<unsigned long long>(proxy->id), proxy->name.c_str(),
          static_cast<void*>(proxy), proxy->realRaw());

    return std::shared_ptr<mialgo2::MiaOfflineSession>(
            reinterpret_cast<mialgo2::MiaOfflineSession*>(proxy),
            [](mialgo2::MiaOfflineSession* p) {
                delete reinterpret_cast<ProxySession*>(p);
            });
}

__attribute__((visibility("default")))
void setAlgoInfo(const std::string& info) {
    ensureRealLoaded();
    if (gRealSetAlgo) gRealSetAlgo(info);
}

__attribute__((visibility("default")))
void dumpAlgoInfo(int fd) {
    ensureRealLoaded();
    if (gRealDumpAlgo) gRealDumpAlgo(fd);
}
