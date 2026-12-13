#include "orig_loader.h"
#include "yas_utils_factory.h"

#include <dlfcn.h>
#include <log/log.h>
#include <stdlib.h>
#include <sys/system_properties.h>

#include <atomic>
#include <mutex>

#ifndef LOG_TAG
#define LOG_TAG "YasvaraSDM"
#endif

namespace yasvara_sdm {

namespace {
#if !(defined(YAS_DISABLE_ORIG_FALLBACK) && YAS_DISABLE_ORIG_FALLBACK)
constexpr const char *kOrigLibPath = "/vendor/lib64/libsdmextension_orig.so";
std::once_flag g_orig_once;
void *g_orig_handle = nullptr;
#endif
constexpr const char *kPropRustMask = "vendor.display.yasvara_rust_mask";
constexpr const char *kPropIdlePolicy = "vendor.display.yasvara_idle_policy";

std::atomic<uint32_t> g_prop_serial{0xffffffffu};
// Default 199 (0xC7): PU (0x1) + Strategy (0x2) + Precheck (0x4) + ResourcePrepare (0x40) + M2c Lifecycle (0x80)
std::atomic<uint32_t> g_rust_mask{199u};
std::atomic<uint32_t> g_idle_policy{1u};

void RefreshPropsIfNeeded() {
  const uint32_t cur_serial = __system_property_area_serial();
  if (cur_serial == g_prop_serial.load(std::memory_order_acquire)) {
    return;
  }
  char buf[PROP_VALUE_MAX] = {};
  uint32_t mask = 199u;
  if (__system_property_get(kPropRustMask, buf) > 0) {
    mask = static_cast<uint32_t>(strtoul(buf, nullptr, 0));
  }
  uint32_t idle = 1u;
  buf[0] = '\0';
  if (__system_property_get(kPropIdlePolicy, buf) > 0) {
    idle = static_cast<uint32_t>(strtoul(buf, nullptr, 0));
  }
  g_rust_mask.store(mask, std::memory_order_relaxed);
  g_idle_policy.store(idle, std::memory_order_relaxed);
  g_prop_serial.store(cur_serial, std::memory_order_release);
}
}  // namespace

void *GetOrigHandle() {
#if defined(YAS_DISABLE_ORIG_FALLBACK) && YAS_DISABLE_ORIG_FALLBACK
  return nullptr;
#else
  if ((GetRustMask() & 0x100u) != 0) {
    return nullptr;  // Runtime standalone zero-blob mode (rust_mask bit 8)
  }
  std::call_once(g_orig_once, []() {
    g_orig_handle = dlopen(kOrigLibPath, RTLD_NOW | RTLD_LOCAL);
    if (!g_orig_handle) {
      ALOGW("orig lib %s not loaded (%s) — running standalone Rust mode",
            kOrigLibPath, dlerror());
    } else {
      ALOGI("Loaded strangler-fig orig lib: %s", kOrigLibPath);
    }
  });
  return g_orig_handle;
#endif
}

void *ResolveOrigSym(const char *name) {
  void *h = GetOrigHandle();
  if (!h) return nullptr;
  return dlsym(h, name);
}

sdm::DisplayError CreateOrigExtension(uint16_t version, sdm::ExtensionInterface **out) {
  if (!out) {
    return sdm::kErrorParameters;
  }
  using CreateFn = sdm::DisplayError (*)(uint16_t, sdm::ExtensionInterface **);
  auto fn = reinterpret_cast<CreateFn>(ResolveOrigSym("CreateExtensionInterface"));
  if (!fn) {
    *out = nullptr;
    return sdm::kErrorNotSupported;
  }
  return fn(version, out);
}

sdm::DisplayError DestroyOrigExtension(sdm::ExtensionInterface *ext) {
  if (!ext) return sdm::kErrorNone;
  using DestroyFn = sdm::DisplayError (*)(sdm::ExtensionInterface *);
  auto fn = reinterpret_cast<DestroyFn>(ResolveOrigSym("DestroyExtensionInterface"));
  if (!fn) return sdm::kErrorNone;
  return fn(ext);
}

uint32_t GetRustMask() {
  RefreshPropsIfNeeded();
  return g_rust_mask.load(std::memory_order_relaxed);
}

uint32_t GetIdlePolicy() {
  RefreshPropsIfNeeded();
  return g_idle_policy.load(std::memory_order_relaxed);
}

}  // namespace yasvara_sdm

// Forward all 20 cold C factory symbols cleanly to orig lib until replaced in Rust.
#define YAS_FORWARD_FACTORY_RET(RET, SYM)                                 \
  extern "C" __attribute__((visibility("default"))) RET SYM() {           \
    using Fn = RET (*)();                                                 \
    static std::atomic<Fn> cached{nullptr};                               \
    Fn f = cached.load(std::memory_order_acquire);                        \
    if (!f) {                                                             \
      f = reinterpret_cast<Fn>(yasvara_sdm::ResolveOrigSym(#SYM));        \
      if (f) cached.store(f, std::memory_order_release);                  \
    }                                                                     \
    return f ? f() : nullptr;                                             \
  }

#define YAS_FORWARD_FACTORY(SYM) YAS_FORWARD_FACTORY_RET(void *, SYM)
// Unreferenced / dead cold symbols on onyx (0 refs in sdm-stack): return nullptr directly
// without triggering dlopen("libsdmextension_orig.so").
#define YAS_DEAD_FACTORY_RET(RET, SYM)                                      extern "C" __attribute__((visibility("default"))) RET SYM() {               return nullptr;                                                         }
#define YAS_DEAD_FACTORY(SYM) YAS_DEAD_FACTORY_RET(void *, SYM)

// 14 dead cold symbols (0 references in sdm-stack)
YAS_DEAD_FACTORY(GetCpuHintInterface)
// 100% open-source Rust-backed SdmPropUtils factory (eliminates last boot-time orig_loader dep).
extern "C" __attribute__((visibility("default"))) void *GetUtilsFactoryIntf() {
  return static_cast<void *>(yasvara_sdm::GetYasUtilsFactoryIntf());
}
YAS_DEAD_FACTORY(GetPanelFeatureFactoryPrivIntf)
YAS_DEAD_FACTORY(GetDemuraJournalFactoryIntf)
YAS_DEAD_FACTORY(GetDemuraFileHandlerFactoryIntf)
YAS_DEAD_FACTORY(GetDemuraTnIpcUvmFactIntf)
YAS_DEAD_FACTORY(GetDemuraTnEventHandlerFactIntf)
YAS_DEAD_FACTORY(GetDemuraTnTimerFactIntf)
YAS_DEAD_FACTORY(GetDemuraTnCaptureFactoryIntf)
YAS_DEAD_FACTORY(GetChecksumIntf)
YAS_DEAD_FACTORY(GetPaHistFactIntf)
YAS_DEAD_FACTORY(GetDisplayThermalFactoryIntf)
YAS_DEAD_FACTORY(GetDisplayEventFactIntf)

// 6 symbols referenced in sdm-stack (forwarded only when orig fallback is active)
YAS_FORWARD_FACTORY(GetVmFileXferClientFactIntfExtn)
YAS_FORWARD_FACTORY(GetPanelFeatureFactoryIntf)
YAS_FORWARD_FACTORY(GetNoiseAlgoFactoryIntf)
YAS_FORWARD_FACTORY(GetDemuraTnCoreUvmFactoryIntf)
YAS_FORWARD_FACTORY(GetFeatureLicenseFactoryIntf)

namespace sdm {
YAS_DEAD_FACTORY_RET(CwbManagerInterface *, GetCwbManagerInterface)
YAS_FORWARD_FACTORY_RET(DispEventProxyFactIntf *, GetDispEventProxyFactIntf)
}  // namespace sdm
