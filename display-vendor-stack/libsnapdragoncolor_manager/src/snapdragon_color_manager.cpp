// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "SnapdragonColorManager"

#include "snapdragon_color_manager.h"

#include <dlfcn.h>
#include <log/log.h>
#include <private/color_params.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string_view>

namespace snapdragoncolor {

namespace {

constexpr const char* kDefaultConfigPath = "/vendor/etc/snapdragon_color_libs_config.xml";
constexpr const char* kGetScIntfSymbol = "GetScPostBlendInterface";
constexpr const char* kModulateHwLibToken = "modulate";
constexpr int32_t kRenderIntentCustomStart = 0x100;

}  // namespace

ScopedDlHandle::~ScopedDlHandle() {
  reset(nullptr);
}

ScopedDlHandle::ScopedDlHandle(ScopedDlHandle&& other) noexcept : handle_(other.handle_) {
  other.handle_ = nullptr;
}

ScopedDlHandle& ScopedDlHandle::operator=(ScopedDlHandle&& other) noexcept {
  if (this != &other) {
    reset(other.handle_);
    other.handle_ = nullptr;
  }
  return *this;
}

void ScopedDlHandle::reset(void* new_handle) {
  if (handle_ != nullptr) {
    ::dlclose(handle_);
  }
  handle_ = new_handle;
}

LoadedScPlugin::~LoadedScPlugin() {
  if (intf != nullptr) {
    if (initialized) {
      intf->DeInit();
      initialized = false;
    }
    delete intf;
    intf = nullptr;
  }
}

SnapdragonColorManager::SnapdragonColorManager(uint32_t major_version, uint32_t minor_version)
    : major_version_(major_version), minor_version_(minor_version) {}

SnapdragonColorManager::~SnapdragonColorManager() {
  DeInit();
}

bool SnapdragonColorManager::ValidatePayload(const ScPayload& payload, uint32_t min_len,
                                             bool require_non_null) {
  if (payload.len < min_len) {
    return false;
  }
  if (require_non_null && payload.payload == 0) {
    return false;
  }
  return true;
}

bool SnapdragonColorManager::HasModulateHwIntent(const ColorModeList& mode_list) {
  for (const auto& mode : mode_list.list) {
    if (mode.intent >= kRenderIntentCustomStart) {
      return true;
    }
  }
  return false;
}

bool SnapdragonColorManager::PluginSupportsMode(const LoadedScPlugin& plugin,
                                                const ColorMode& target) {
  for (const auto& m : plugin.modes.list) {
    if (m.intent == target.intent && m.gamut == target.gamut && m.gamma == target.gamma) {
      return true;
    }
  }
  return false;
}

int SnapdragonColorManager::LoadPluginConfigs(const char* config_path,
                                              std::vector<ScPluginConfig>* out_configs) {
  if (!config_path || !out_configs) {
    return -EINVAL;
  }
  out_configs->clear();

  std::ifstream ifs(config_path);
  if (!ifs.is_open()) {
    ALOGW("Failed to load %s; falling back to libsnapdragoncolor-qdcm.so", config_path);
    out_configs->push_back({"libsnapdragoncolor-qdcm.so", 1});
    return 0;
  }

  std::ostringstream oss;
  oss << ifs.rdbuf();
  std::string xml = oss.str();

  // Strip XML comments <!-- ... -->
  for (size_t pos = xml.find("<!--"); pos != std::string::npos; pos = xml.find("<!--", pos)) {
    size_t end = xml.find("-->", pos + 4);
    if (end == std::string::npos) {
      xml.erase(pos);
      break;
    }
    xml.erase(pos, end - pos + 3);
  }

  auto trim = [](std::string_view sv) -> std::string {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
    return std::string(sv);
  };

  auto extract_tag = [&trim](std::string_view block, std::string_view tag) -> std::string {
    std::string open_tag = "<";
    open_tag.append(tag);
    open_tag.push_back('>');
    std::string close_tag = "</";
    close_tag.append(tag);
    close_tag.push_back('>');
    size_t s = block.find(open_tag);
    if (s == std::string_view::npos) return {};
    s += open_tag.size();
    size_t e = block.find(close_tag, s);
    if (e == std::string_view::npos) return {};
    return trim(block.substr(s, e - s));
  };

  std::string_view view(xml);
  size_t cursor = 0;
  while (cursor < view.size()) {
    size_t open = view.find("<Library", cursor);
    if (open == std::string_view::npos) break;
    size_t close = view.find("</Library>", open);
    if (close == std::string_view::npos) break;

    std::string_view block = view.substr(open, close - open);
    std::string name = extract_tag(block, "Name");
    if (!name.empty()) {
      int32_t order = 1;
      std::string order_str = extract_tag(block, "ProcessingOrder");
      if (order_str.empty()) {
        order_str = extract_tag(block, "Order");
      }
      if (!order_str.empty()) {
        char* endp = nullptr;
        long parsed = std::strtol(order_str.c_str(), &endp, 10);
        if (endp != order_str.c_str()) {
          order = static_cast<int32_t>(parsed);
        }
      }
      out_configs->push_back({std::move(name), order});
    }
    cursor = close + sizeof("</Library>") - 1;
  }

  if (out_configs->empty()) {
    out_configs->push_back({"libsnapdragoncolor-qdcm.so", 1});
  }

  std::stable_sort(out_configs->begin(), out_configs->end(),
                   [](const ScPluginConfig& a, const ScPluginConfig& b) {
                     return a.processing_order < b.processing_order;
                   });
  return 0;
}

int SnapdragonColorManager::LoadAndInitPlugins(const std::vector<ScPluginConfig>& configs,
                                               const std::string& panel_name) {
  plugins_.reserve(configs.size());
  for (const auto& cfg : configs) {
    void* handle = ::dlopen(cfg.name.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
      const char* err = ::dlerror();
      ALOGW("Optional plugin %s unavailable (%s); skipping", cfg.name.c_str(),
            err ? err : "unknown");
      continue;
    }

    auto factory = reinterpret_cast<GetPluginIntfFn>(::dlsym(handle, kGetScIntfSymbol));
    if (!factory) {
      ALOGW("Plugin %s missing %s; skipping", cfg.name.c_str(), kGetScIntfSymbol);
      ::dlclose(handle);
      continue;
    }

    ScPostBlendInterface* intf = factory(major_version_, minor_version_);
    if (!intf) {
      ALOGW("Plugin %s factory returned null for v%u.%u; skipping", cfg.name.c_str(),
            major_version_, minor_version_);
      ::dlclose(handle);
      continue;
    }

    auto plugin = std::make_unique<LoadedScPlugin>();
    plugin->config = cfg;
    plugin->dl_handle.reset(handle);
    plugin->intf = intf;
    plugin->is_modulate_hw = (cfg.name.find(kModulateHwLibToken) != std::string::npos);

    int rc = plugin->intf->Init(panel_name);
    if (rc != 0) {
      ALOGW("Plugin %s Init(%s) failed (%d); skipping", cfg.name.c_str(), panel_name.c_str(), rc);
      continue;
    }
    plugin->initialized = true;

    ScPayload mode_payload{};
    mode_payload.prop = kModeList;
    mode_payload.len = sizeof(ColorModeList);
    mode_payload.payload = reinterpret_cast<uint64_t>(&plugin->modes);
    (void)plugin->intf->GetProperty(&mode_payload);

    if (HasModulateHwIntent(plugin->modes)) {
      plugin->is_modulate_hw = true;
    }

    plugins_.push_back(std::move(plugin));
  }

  return plugins_.empty() ? -ENODEV : 0;
}

void SnapdragonColorManager::UnloadPluginsLocked() {
  plugins_.clear();
  aggregated_modes_.list.clear();
  initialized_ = false;
}

int SnapdragonColorManager::Init(const std::string& panel_name) {
  std::unique_lock<std::shared_mutex> guard(lock_);
  if (initialized_) {
    return 0;
  }

  std::vector<ScPluginConfig> configs;
  int rc = LoadPluginConfigs(kDefaultConfigPath, &configs);
  if (rc != 0) {
    return rc;
  }

  rc = LoadAndInitPlugins(configs, panel_name);
  if (rc != 0) {
    UnloadPluginsLocked();
    return rc;
  }

  panel_name_ = panel_name;
  aggregated_modes_.list.clear();
  size_t total_modes = 0;
  for (const auto& plugin : plugins_) {
    if (plugin && plugin->initialized) {
      total_modes += plugin->modes.list.size();
    }
  }
  aggregated_modes_.list.reserve(total_modes);
  for (const auto& plugin : plugins_) {
    if (!plugin || !plugin->initialized) continue;
    aggregated_modes_.list.insert(aggregated_modes_.list.end(),
                                  plugin->modes.list.begin(),
                                  plugin->modes.list.end());
  }
  initialized_ = true;
  return 0;
}

int SnapdragonColorManager::DeInit() {
  std::unique_lock<std::shared_mutex> guard(lock_);
  UnloadPluginsLocked();
  panel_name_.clear();
  return 0;
}

int SnapdragonColorManager::AggregateModeListLocked(ColorModeList* out_list) {
  if (!out_list) return -EINVAL;
  out_list->list = aggregated_modes_.list;
  return 0;
}

int SnapdragonColorManager::AggregateNeedsUpdateLocked(bool* out_needs_update) {
  if (!out_needs_update) return -EINVAL;
  bool any = false;
  for (const auto& plugin : plugins_) {
    if (!plugin || !plugin->initialized || !plugin->intf) continue;
    bool flag = false;
    ScPayload p{};
    p.prop = kNeedsUpdate;
    p.len = sizeof(bool);
    p.payload = reinterpret_cast<uint64_t>(&flag);
    if (plugin->intf->GetProperty(&p) == 0 && flag) {
      any = true;
    }
  }
  *out_needs_update = any;
  return 0;
}

int SnapdragonColorManager::AggregateSupportToneMapLocked(bool* out_supported) {
  if (!out_supported) return -EINVAL;
  bool any = false;
  for (const auto& plugin : plugins_) {
    if (!plugin || !plugin->initialized || !plugin->intf) continue;
    bool flag = false;
    ScPayload p{};
    p.prop = kSupportToneMap;
    p.len = sizeof(bool);
    p.payload = reinterpret_cast<uint64_t>(&flag);
    if (plugin->intf->GetProperty(&p) == 0 && flag) {
      any = true;
    }
  }
  *out_supported = any;
  return 0;
}

int SnapdragonColorManager::AggregateRenderIntentsLocked(RenderIntentMapList* out_list) {
  if (!out_list) return -EINVAL;
  out_list->list.clear();
  out_list->list.reserve(16);
  for (const auto& plugin : plugins_) {
    if (!plugin || !plugin->initialized || !plugin->intf) continue;
    RenderIntentMapList sub{};
    ScPayload p{};
    p.prop = kGetRenderIntents;
    p.len = sizeof(RenderIntentMapList);
    p.payload = reinterpret_cast<uint64_t>(&sub);
    if (plugin->intf->GetProperty(&p) == 0 && !sub.list.empty()) {
      out_list->list.reserve(out_list->list.size() + sub.list.size());
      out_list->list.insert(out_list->list.end(), sub.list.begin(), sub.list.end());
    }
  }
  return 0;
}

int SnapdragonColorManager::AggregateNumRenderIntentsLocked(uint32_t* out_count) {
  if (!out_count) return -EINVAL;
  uint32_t total = 0;
  for (const auto& plugin : plugins_) {
    if (!plugin || !plugin->initialized || !plugin->intf) continue;
    uint32_t count = 0;
    ScPayload p{};
    p.prop = kGetNumRenderIntents;
    p.len = sizeof(uint32_t);
    p.payload = reinterpret_cast<uint64_t>(&count);
    if (plugin->intf->GetProperty(&p) == 0) {
      if (count > std::numeric_limits<uint32_t>::max() - total) {
        total = std::numeric_limits<uint32_t>::max();
      } else {
        total += count;
      }
    }
  }
  *out_count = total;
  return 0;
}

int SnapdragonColorManager::AggregateGlobalDitherLocked(ScPayload* out_payload) {
  if (!out_payload) return -EINVAL;
  for (const auto& plugin : plugins_) {
    if (!plugin || !plugin->initialized || !plugin->intf) continue;
    if (plugin->intf->GetProperty(out_payload) == 0) {
      return 0;
    }
  }
  return -ENOTSUP;
}

int SnapdragonColorManager::BroadcastSetPropertyLocked(const ScPayload& payload) {
  int first_err = 0;
  bool any_ok = false;
  for (const auto& plugin : plugins_) {
    if (!plugin || !plugin->initialized || !plugin->intf) continue;
    int rc = plugin->intf->SetProperty(payload);
    if (rc == 0) {
      any_ok = true;
    } else if (first_err == 0) {
      first_err = rc;
    }
  }
  return any_ok ? 0 : first_err;
}

int SnapdragonColorManager::SetPPFeatureVersionLocked(const ScPayload& payload) {
  if (!ValidatePayload(payload, sizeof(sdm::PPFeatureVersion), true)) {
    return -EINVAL;
  }
  const auto* pp_ver = reinterpret_cast<const sdm::PPFeatureVersion*>(payload.payload);

  // Match stock StcManager::SetPostBlendInvGammaCaps / SetPostBlendGammaCaps /
  // SetPostBlendGamutCaps so plugins (e.g. libmi-stc-HW-modulate.so, QDCM)
  // configure 385-entry HighPrecMode0 IGC and 1280-entry HighPrecMode PGC.
  PostBlendInverseGammaHwConfig igc_cfg;
  igc_cfg.hw_caps.push_back(std::make_tuple(kIgcDitherCap, true, std::make_pair(0, 16)));
  igc_cfg.hw_caps.push_back(kIgcLegacyMode0);
  if (pp_ver->version[sdm::kGlobalColorFeatureIgc] == sdm::PPFeatureVersion::kSDEIgcV50) {
    igc_cfg.hw_caps.push_back(kIgcHighPrecMode0);
    igc_cfg.num_of_entries = 385;
    igc_cfg.entries_width = 16;
  } else {
    igc_cfg.num_of_entries = 257;
    igc_cfg.entries_width = 12;
  }
  ScPayload igc_pay{};
  igc_pay.prop = kPostBlendInverseGammaHwConfig;
  igc_pay.len = sizeof(igc_cfg);
  igc_pay.payload = reinterpret_cast<uint64_t>(&igc_cfg);

  PostBlendGammaHwConfig gc_cfg;
  gc_cfg.hw_caps.push_back(kGcLegacyMode);
  if (pp_ver->version[sdm::kGlobalColorFeaturePgc] >= sdm::PPFeatureVersion::kSDEPgcV2) {
    gc_cfg.hw_caps.push_back(kGcHighPrecMode);
    gc_cfg.num_of_entries = 1280;
    gc_cfg.entries_width = 10;
  } else {
    gc_cfg.num_of_entries = 1024;
    gc_cfg.entries_width = 10;
  }
  ScPayload gc_pay{};
  gc_pay.prop = kPostBlendGammaHwConfig;
  gc_pay.len = sizeof(gc_cfg);
  gc_pay.payload = reinterpret_cast<uint64_t>(&gc_cfg);

  PostBlendGamutHwConfig gamut_cfg;
  gamut_cfg.num_of_grid_entries = 17;
  gamut_cfg.grid_entries_width = 12;
  ScPayload gamut_pay{};
  gamut_pay.prop = kPostBlendGamutHwConfig;
  gamut_pay.len = sizeof(gamut_cfg);
  gamut_pay.payload = reinterpret_cast<uint64_t>(&gamut_cfg);

  ALOGI("SetPPFeatureVersion: igc_ver=%u (%u/%ub) pgc_ver=%u (%u/%ub) gamut_ver=%u",
        pp_ver->version[sdm::kGlobalColorFeatureIgc], igc_cfg.num_of_entries, igc_cfg.entries_width,
        pp_ver->version[sdm::kGlobalColorFeaturePgc], gc_cfg.num_of_entries, gc_cfg.entries_width,
        pp_ver->version[sdm::kGlobalColorFeatureGamut]);

  for (const auto& plugin : plugins_) {
    if (!plugin || !plugin->initialized || !plugin->intf) continue;
    (void)plugin->intf->SetProperty(igc_pay);
    (void)plugin->intf->SetProperty(gc_pay);
    (void)plugin->intf->SetProperty(gamut_pay);
  }
  (void)BroadcastSetPropertyLocked(payload);
  return 0;
}

int SnapdragonColorManager::SetProperty(const ScPayload& payload) {
  std::shared_lock<std::shared_mutex> guard(lock_);
  if (!initialized_) return -ENODEV;
  if (payload.prop == kSetPPFeatureVersion) {
    return SetPPFeatureVersionLocked(payload);
  }
  return BroadcastSetPropertyLocked(payload);
}

int SnapdragonColorManager::GetProperty(ScPayload* payload) {
  std::shared_lock<std::shared_mutex> guard(lock_);
  if (!initialized_) return -ENODEV;
  if (!payload) return -EINVAL;

  switch (payload->prop) {
    case kModeList:
      if (!ValidatePayload(*payload, sizeof(ColorModeList), true)) return -EINVAL;
      return AggregateModeListLocked(reinterpret_cast<ColorModeList*>(payload->payload));
    case kNeedsUpdate:
      if (!ValidatePayload(*payload, sizeof(bool), true)) return -EINVAL;
      return AggregateNeedsUpdateLocked(reinterpret_cast<bool*>(payload->payload));
    case kSupportToneMap:
      if (!ValidatePayload(*payload, sizeof(bool), true)) return -EINVAL;
      return AggregateSupportToneMapLocked(reinterpret_cast<bool*>(payload->payload));
    case kGetRenderIntents:
      if (!ValidatePayload(*payload, sizeof(RenderIntentMapList), true)) return -EINVAL;
      return AggregateRenderIntentsLocked(reinterpret_cast<RenderIntentMapList*>(payload->payload));
    case kGetNumRenderIntents:
      if (!ValidatePayload(*payload, sizeof(uint32_t), true)) return -EINVAL;
      return AggregateNumRenderIntentsLocked(reinterpret_cast<uint32_t*>(payload->payload));
    default:
      return AggregateGlobalDitherLocked(payload);
  }
}

int SnapdragonColorManager::DispatchProcessOpsLocked(ScOps op, const ScPayload& input,
                                                     ScPayload* output) {
  int rc = -ENODEV;
  for (const auto& plugin : plugins_) {
    if (!plugin || !plugin->initialized || !plugin->intf) continue;
    int sub_rc = plugin->intf->ProcessOps(op, input, output);
    if (sub_rc == 0) {
      rc = 0;
    } else if (rc == -ENODEV) {
      rc = sub_rc;
    }
  }
  return rc;
}

int SnapdragonColorManager::ProcessOps(ScOps op, const ScPayload& input, ScPayload* output) {
  std::shared_lock<std::shared_mutex> guard(lock_);
  if (!initialized_) return -ENODEV;
  if (!output) return -EINVAL;
  return DispatchProcessOpsLocked(op, input, output);
}

}  // namespace snapdragoncolor

extern "C" __attribute__((visibility("default")))
snapdragoncolor::ScPostBlendInterface* GetScPostBlendInterface(uint32_t major_version,
                                                               uint32_t minor_version) {
  if (major_version != 2 || minor_version != 0) {
    ALOGE("Unsupported SnapdragonColorManager ABI version %u.%u", major_version, minor_version);
    return nullptr;
  }
  return new (std::nothrow) snapdragoncolor::SnapdragonColorManager(major_version, minor_version);
}
