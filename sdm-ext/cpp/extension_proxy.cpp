#include "abi_check.hpp"
#include "orig_loader.h"
#include "yas_capabilities.h"
#include "yas_cwb.h"
#include "yas_dpps.h"
#include "yas_partial_update.h"
#include "yas_resource.h"
#include "yas_strategy.h"

#include <atomic>
#include <log/log.h>
#include <private/extension_interface.h>

#ifndef LOG_TAG
#define LOG_TAG "YasvaraSDM"
#endif

namespace yasvara_sdm {

class YasExtensionProxy final : public sdm::ExtensionInterface {
 public:
  explicit YasExtensionProxy(sdm::ExtensionInterface *orig_ext) : orig_ext_(orig_ext) {}

  ~YasExtensionProxy() override {
    if (orig_ext_) {
      DestroyOrigExtension(orig_ext_);
      orig_ext_ = nullptr;
    }
  }

  sdm::DisplayError CreatePartialUpdate(sdm::DisplayId display_id, sdm::SDMDisplayType type,
                                        const std::vector<sdm::HWResourceInfo> &hw_resource_info,
                                        const sdm::DisplayInfoContext &info_ctx,
                                        sdm::PartialUpdateInterface **interface) override {
    if (!interface) return sdm::kErrorParameters;
    *interface = nullptr;

    // Match Qualcomm video-mode behavior: don't instantiate PU on video-mode panels unless orig does.
    sdm::PartialUpdateInterface *orig_pu = nullptr;
    if (orig_ext_) {
      sdm::DisplayError err = orig_ext_->CreatePartialUpdate(display_id, type, hw_resource_info,
                                                             info_ctx, &orig_pu);
      if (err != sdm::kErrorNone || !orig_pu) {
        return err != sdm::kErrorNone ? err : sdm::kErrorNotSupported;
      }
    } else if (info_ctx.hw_panel_info.mode == sdm::kModeVideo ||
               !info_ctx.hw_panel_info.partial_update) {
      return sdm::kErrorNotSupported;
    }

    *interface = new YasPartialUpdate(display_id, type, hw_resource_info, info_ctx,
                                      orig_ext_, orig_pu);
    return sdm::kErrorNone;
  }

  sdm::DisplayError DestroyPartialUpdate(sdm::PartialUpdateInterface *interface) override {
    if (!interface) return sdm::kErrorParameters;
    delete static_cast<YasPartialUpdate *>(interface);
    return sdm::kErrorNone;
  }

  sdm::DisplayError CreateStrategyExtn(sdm::DisplayId display_id, sdm::SDMDisplayType type,
                                       sdm::BufferAllocator *buffer_allocator,
                                       const std::vector<sdm::HWResourceInfo> &hw_resource_info,
                                       const sdm::DisplayInfoContext &info_ctx,
                                       const sdm::DisplayDeviceContext &device_ctx,
                                       sdm::StrategyInterface **interface) override {
    if (!interface) return sdm::kErrorParameters;
    *interface = nullptr;

    sdm::StrategyInterface *orig_strat = nullptr;
    if (orig_ext_) {
      sdm::DisplayError err = orig_ext_->CreateStrategyExtn(
          display_id, type, buffer_allocator, hw_resource_info, info_ctx, device_ctx, &orig_strat);
      if (err != sdm::kErrorNone) {
        ALOGW("orig CreateStrategyExtn returned %d — continuing with Rust-only strategy", err);
        orig_strat = nullptr;
      }
    }

    *interface = new YasStrategy(display_id, type, hw_resource_info, info_ctx, device_ctx,
                                 orig_ext_, orig_strat);
    return sdm::kErrorNone;
  }

  sdm::DisplayError DestroyStrategyExtn(sdm::StrategyInterface *interface) override {
    if (!interface) return sdm::kErrorNone;
    delete static_cast<YasStrategy *>(interface);
    return sdm::kErrorNone;
  }

  // Module 2a: YasResourceProxy (zero-alloc Rust Precheck + strangler-fig delegation)
  sdm::DisplayError CreateResourceExtn(const std::vector<sdm::HWResourceInfo> &hw_resource_info,
                                       sdm::BufferAllocator *buffer_allocator,
                                       sdm::ResourceInterface **interface) override {
    if (!interface) return sdm::kErrorParameters;
    *interface = nullptr;
    sdm::ResourceInterface *orig_res = nullptr;
    if (orig_ext_) {
      sdm::DisplayError err =
          orig_ext_->CreateResourceExtn(hw_resource_info, buffer_allocator, &orig_res);
      if (err != sdm::kErrorNone) {
        ALOGW("orig CreateResourceExtn returned %d — continuing in standalone Rust mode", err);
        orig_res = nullptr;
      }
    }
    *interface = new YasResourceProxy(hw_resource_info, orig_ext_, orig_res);
    return sdm::kErrorNone;
  }

  sdm::DisplayError DestroyResourceExtn(sdm::ResourceInterface *interface) override {
    if (!interface) return sdm::kErrorNone;
    delete static_cast<YasResourceProxy *>(interface);
    return sdm::kErrorNone;
  }

  // Open-source YasDppsControl (100% replaces Qualcomm DppsControlImpl)
  sdm::DisplayError CreateDppsControlExtn(sdm::DppsControlInterface **dpps_control_interface,
                                          sdm::SocketHandler *socket_handler) override {
    if (!dpps_control_interface || !socket_handler) return sdm::kErrorParameters;
    *dpps_control_interface = new YasDppsControl(socket_handler);
    return sdm::kErrorNone;
  }

  sdm::DisplayError DestroyDppsControlExtn(sdm::DppsControlInterface *interface) override {
    if (!interface) return sdm::kErrorNone;
    delete static_cast<YasDppsControl *>(interface);
    return sdm::kErrorNone;
  }

  // Open-source YasCapabilities (100% replaces Qualcomm CapabilitiesImpl; O(1) Rust lookup)
  sdm::DisplayError CreateCapabilitiesExtn(const sdm::HWResourceInfo &hw_res_info,
                                           sdm::CapabilitiesInterface **interface) override {
    if (!interface) return sdm::kErrorParameters;
    *interface = new YasCapabilities(hw_res_info);
    return sdm::kErrorNone;
  }

  sdm::DisplayError DestroyCapabilitiesExtn(sdm::CapabilitiesInterface *interface) override {
    if (!interface) return sdm::kErrorNone;
    delete static_cast<YasCapabilities *>(interface);
    return sdm::kErrorNone;
  }

  // Open-source YasCwbManager (100% replaces Qualcomm CwbManagerImpl via Rust cwb.rs)
  sdm::DisplayError CreateCwbManagerExtn(sdm::CwbCallback *callback,
                                         const std::vector<sdm::HWResourceInfo> &hw_resource_info,
                                         sdm::CwbManagerInterface **interface) override {
    if (!interface) return sdm::kErrorParameters;
    *interface = new YasCwbManager(callback, hw_resource_info);
    SetActiveCwbManager(*interface);
    return sdm::kErrorNone;
  }

  sdm::DisplayError DestroyCwbManagerExtn(sdm::CwbManagerInterface *interface) override {
    SetActiveCwbManager(nullptr);
    if (!interface) return sdm::kErrorNone;
    delete static_cast<YasCwbManager *>(interface);
    return sdm::kErrorNone;
  }

 private:
  sdm::ExtensionInterface *orig_ext_ = nullptr;
};

namespace {
std::atomic<sdm::CwbManagerInterface *> g_cwb_mgr{nullptr};

struct DisplaySyncSlot {
  std::atomic<int32_t> display_id{-1};
  std::atomic<uint32_t> cwb_cooldown{0};
  std::atomic<uint32_t> color_cooldown{0};
  std::atomic<uint64_t> commit_seq{0};
};
constexpr size_t kMaxSyncSlots = 8;
DisplaySyncSlot g_disp_sync[kMaxSyncSlots];

DisplaySyncSlot *GetDisplaySyncSlot(int32_t display_id, bool create) {
  if (display_id < 0) return nullptr;
  for (size_t i = 0; i < kMaxSyncSlots; i++) {
    int32_t cur = g_disp_sync[i].display_id.load(std::memory_order_acquire);
    if (cur == display_id) return &g_disp_sync[i];
  }
  if (!create) return nullptr;
  for (size_t i = 0; i < kMaxSyncSlots; i++) {
    int32_t expected = -1;
    if (g_disp_sync[i].display_id.compare_exchange_strong(
            expected, display_id, std::memory_order_acq_rel, std::memory_order_acquire)) {
      return &g_disp_sync[i];
    }
    if (expected == display_id) return &g_disp_sync[i];
  }
  return nullptr;
}
}  // namespace

void SetActiveCwbManager(sdm::CwbManagerInterface *mgr) {
  g_cwb_mgr.store(mgr, std::memory_order_release);
}

bool HasPendingCwbForDisplay(int32_t display_id) {
  if (display_id < 0) return false;
  auto *mgr = g_cwb_mgr.load(std::memory_order_acquire);
  return mgr != nullptr && mgr->HasPendingCwbRequest(static_cast<uint32_t>(display_id));
}

void SetCwbCooldownForDisplay(int32_t display_id, uint32_t frames) {
  if (DisplaySyncSlot *slot = GetDisplaySyncSlot(display_id, frames > 0)) {
    slot->cwb_cooldown.store(frames, std::memory_order_release);
  }
}

bool IsCwbCoolingDownForDisplay(int32_t display_id) {
  if (DisplaySyncSlot *slot = GetDisplaySyncSlot(display_id, false)) {
    return slot->cwb_cooldown.load(std::memory_order_acquire) > 0;
  }
  return false;
}

void SetColorCooldownForDisplay(int32_t display_id, uint32_t frames) {
  if (DisplaySyncSlot *slot = GetDisplaySyncSlot(display_id, frames > 0)) {
    slot->color_cooldown.store(frames, std::memory_order_release);
  }
}

bool IsColorCoolingDownForDisplay(int32_t display_id) {
  if (DisplaySyncSlot *slot = GetDisplaySyncSlot(display_id, false)) {
    return slot->color_cooldown.load(std::memory_order_acquire) > 0;
  }
  return false;
}

void NotifyDisplayCommitted(int32_t display_id) {
  if (DisplaySyncSlot *slot = GetDisplaySyncSlot(display_id, true)) {
    slot->commit_seq.fetch_add(1, std::memory_order_acq_rel);
  }
}

uint64_t GetDisplayCommitSeq(int32_t display_id) {
  if (DisplaySyncSlot *slot = GetDisplaySyncSlot(display_id, false)) {
    return slot->commit_seq.load(std::memory_order_acquire);
  }
  return 0;
}

}  // namespace yasvara_sdm

extern "C" __attribute__((visibility("default"))) sdm::DisplayError CreateExtensionInterface(
    uint16_t version, sdm::ExtensionInterface **interface) {
  if (!interface) return sdm::kErrorParameters;
  if (version != EXTENSION_VERSION_TAG) {
    ALOGE("Extension version mismatch: got 0x%x expected 0x%x", version, EXTENSION_VERSION_TAG);
    return sdm::kErrorVersion;
  }

  sdm::ExtensionInterface *orig_ext = nullptr;
  yasvara_sdm::CreateOrigExtension(version, &orig_ext);
  *interface = new yasvara_sdm::YasExtensionProxy(orig_ext);
  ALOGI("CreateExtensionInterface v0x%x -> YasExtensionProxy (orig=%p, rust_mask=0x%x, idle_policy=%u)",
        version, orig_ext, yasvara_sdm::GetRustMask(), yasvara_sdm::GetIdlePolicy());
  return sdm::kErrorNone;
}

extern "C" __attribute__((visibility("default"))) sdm::DisplayError DestroyExtensionInterface(
    sdm::ExtensionInterface *interface) {
  if (!interface) return sdm::kErrorParameters;
  delete static_cast<yasvara_sdm::YasExtensionProxy *>(interface);
  return sdm::kErrorNone;
}
