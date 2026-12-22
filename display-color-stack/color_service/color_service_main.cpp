// SPDX-License-Identifier: Apache-2.0
// Clean-room entrypoint for vendor.qti.hardware.display.color-service
// Matches init .rc:
//   service vendor.qti.hardware.display.color-service /vendor/bin/hw/vendor.qti.hardware.display.color-service
//       interface aidl vendor.qti.hardware.display.color.IDisplayColor/default
//       interface aidl vendor.qti.hardware.display.postproc.IDisplayPostproc/default
//       class hal
//       user system
//       group system
//       oneshot
//       disabled

#include "display_color_impl.h"

#include <atomic>
#include <csignal>
#include <cstdint>
#include <memory>
#include <new>
#include <string>
#include <vector>

#if defined(__linux__) || defined(__unix__) || defined(__ANDROID__)
#include <unistd.h>
#endif

#if defined(YASVARA_HAS_BINDER_NDK)
#include <android/binder_manager.h>
#include <android/binder_process.h>
#endif

#if defined(YASVARA_HAS_AIDL_COLOR_NDK)
#include <aidl/vendor/qti/hardware/display/color/BnDisplayColor.h>
#include <aidl/vendor/qti/hardware/display/postproc/BnDisplayPostproc.h>
#endif

namespace {

using yasvara::display::color::DisplayColorServiceImpl;
using yasvara::display::color::ServiceStatus;
using yasvara::display::color::kAidlColorInstance;
using yasvara::display::color::kAidlPostprocInstance;
using yasvara::display::color::kDefaultThreadPoolSize;
using yasvara::display::color::kHidlColorDescriptors;
using yasvara::display::color::kHidlPostprocDescriptor;
using yasvara::display::color::kLogTag;
using yasvara::display::color::kServiceName;

volatile std::sig_atomic_t g_shutdown_requested = 0;

void HandleShutdownSignal(int /*sig*/) noexcept {
  g_shutdown_requested = 1;
}

void InstallSignalHandlers() noexcept {
#if defined(__linux__) || defined(__unix__) || defined(__ANDROID__)
  struct sigaction sa{};
  sa.sa_handler = HandleShutdownSignal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  (void)::sigaction(SIGTERM, &sa, nullptr);
  (void)::sigaction(SIGINT, &sa, nullptr);
  (void)::signal(SIGPIPE, SIG_IGN);
#endif
}

#if defined(YASVARA_HAS_AIDL_COLOR_NDK)
namespace aidl_color = ::aidl::vendor::qti::hardware::display::color;
namespace aidl_pp = ::aidl::vendor::qti::hardware::display::postproc;

class AidlDisplayColor final : public aidl_color::BnDisplayColor {
 public:
  explicit AidlDisplayColor(std::shared_ptr<DisplayColorServiceImpl> impl)
      : impl_(std::move(impl)) {}

  ::ndk::ScopedAStatus init(int32_t in_flags, int32_t* _aidl_return) override {
    if (!_aidl_return || !impl_) {
      return ::ndk::ScopedAStatus::fromExceptionCode(EX_NULL_POINTER);
    }
    (void)in_flags;
    static std::atomic<int32_t> next_ctx{1};
    const int32_t handle = next_ctx.fetch_add(1, std::memory_order_relaxed);
    *_aidl_return = handle;
    return ::ndk::ScopedAStatus::ok();
  }

  ::ndk::ScopedAStatus deInit(int32_t in_ctxHandle,
                              int32_t in_flags,
                              aidl_color::Result* _aidl_return) override {
    (void)in_ctxHandle;
    (void)in_flags;
    if (_aidl_return) {
      *_aidl_return = aidl_color::Result::OK;
    }
    return ::ndk::ScopedAStatus::ok();
  }

  ::ndk::ScopedAStatus toggleSocketService(bool in_enable) override {
    YASVARA_DC_LOGI("toggleSocketService(%s)", in_enable ? "true" : "false");
    return ::ndk::ScopedAStatus::ok();
  }

  ::ndk::ScopedAStatus getRenderIntentsMap(
      int32_t in_disp_id,
      std::vector<std::string>* out_render_intent_string,
      std::vector<int32_t>* out_render_intent_enum,
      aidl_color::Result* _aidl_return) override {
    (void)in_disp_id;
    if (out_render_intent_string) {
      out_render_intent_string->assign({"colorimetric", "enhance", "native"});
    }
    if (out_render_intent_enum) {
      out_render_intent_enum->assign({1, 2, 0});
    }
    if (_aidl_return) {
      *_aidl_return = aidl_color::Result::OK;
    }
    return ::ndk::ScopedAStatus::ok();
  }

  ::ndk::ScopedAStatus getSPRMode(int32_t in_ctxHandle,
                                  int32_t in_dispId,
                                  aidl_color::SprModeInfo* out_info,
                                  aidl_color::Result* _aidl_return) override {
    (void)in_ctxHandle;
    (void)in_dispId;
    if (out_info) {
      out_info->mode_id = 0;
    }
    if (_aidl_return) {
      *_aidl_return = aidl_color::Result::OK;
    }
    return ::ndk::ScopedAStatus::ok();
  }

  ::ndk::ScopedAStatus setSPRMode(int32_t in_ctxHandle,
                                  int32_t in_dispId,
                                  const aidl_color::SprModeInfo& in_info,
                                  aidl_color::Result* _aidl_return) override {
    (void)in_ctxHandle;
    (void)in_dispId;
    (void)in_info;
    if (_aidl_return) {
      *_aidl_return = aidl_color::Result::OK;
    }
    return ::ndk::ScopedAStatus::ok();
  }

 private:
  std::shared_ptr<DisplayColorServiceImpl> impl_;
};

class AidlDisplayPostproc final : public aidl_pp::BnDisplayPostproc {
 public:
  explicit AidlDisplayPostproc(std::shared_ptr<DisplayColorServiceImpl> impl)
      : impl_(std::move(impl)) {}

  ::ndk::ScopedAStatus sendDPPSCommand(const std::string& in_cmd,
                                       std::string* _aidl_return) override {
    if (!_aidl_return || !impl_) {
      return ::ndk::ScopedAStatus::fromExceptionCode(EX_NULL_POINTER);
    }
    char rx_buf[1024]{};
    const ServiceStatus st = impl_->ExchangeQdcmCommand(
        in_cmd.data(), in_cmd.size(), rx_buf, sizeof(rx_buf) - 1);
    *_aidl_return = (st == ServiceStatus::kOk && rx_buf[0] != '\0')
                        ? std::string(rx_buf)
                        : std::string("OK");
    return ::ndk::ScopedAStatus::ok();
  }

 private:
  std::shared_ptr<DisplayColorServiceImpl> impl_;
};
#endif  // YASVARA_HAS_AIDL_COLOR_NDK

}  // namespace

int main() {
  InstallSignalHandlers();

  YASVARA_DC_LOGI("Starting %s (AIDL: %s, %s; HIDL compat: %zu color + %s)",
                  kServiceName,
                  kAidlColorInstance,
                  kAidlPostprocInstance,
                  kHidlColorDescriptors.size(),
                  kHidlPostprocDescriptor);

  auto service = std::make_shared<DisplayColorServiceImpl>();
  const ServiceStatus init_status = service->Initialize();
  if (init_status != ServiceStatus::kOk) {
    YASVARA_DC_LOGW("Vendor display APIs not ready at boot (%d); continuing in lazy-retry mode",
                    static_cast<int>(init_status));
  }

#if defined(YASVARA_HAS_BINDER_NDK)
  if (!ABinderProcess_setThreadPoolMaxThreadCount(kDefaultThreadPoolSize)) {
    YASVARA_DC_LOGW("ABinderProcess_setThreadPoolMaxThreadCount(%u) failed",
                    kDefaultThreadPoolSize);
  }
#if defined(YASVARA_HAS_AIDL_COLOR_NDK)
  auto color_hal = ::ndk::SharedRefBase::make<AidlDisplayColor>(service);
  auto postproc_hal = ::ndk::SharedRefBase::make<AidlDisplayPostproc>(service);

  const binder_status_t rc_color = AServiceManager_addService(
      color_hal->asBinder().get(), kAidlColorInstance);
  const binder_status_t rc_pp = AServiceManager_addService(
      postproc_hal->asBinder().get(), kAidlPostprocInstance);
  YASVARA_DC_LOGI("Registered AIDL services: IDisplayColor=%d, IDisplayPostproc=%d",
                  static_cast<int>(rc_color), static_cast<int>(rc_pp));
#endif
  ABinderProcess_startThreadPool();
  ABinderProcess_joinThreadPool();
#else
  while (g_shutdown_requested == 0) {
    ::pause();
  }
#endif

  service->Shutdown();
  YASVARA_DC_LOGI("%s stopped cleanly", kServiceName);
  return 0;
}
