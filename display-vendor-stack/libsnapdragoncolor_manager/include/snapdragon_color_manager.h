// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <vector>

#include <private/snapdragon_color_intf.h>

namespace snapdragoncolor {

struct ScPluginConfig {
    std::string name;
    int32_t processing_order = 0;
};

class ScopedDlHandle {
public:
    ScopedDlHandle() = default;
    explicit ScopedDlHandle(void* handle) : handle_(handle) {}
    ~ScopedDlHandle();

    ScopedDlHandle(const ScopedDlHandle&) = delete;
    ScopedDlHandle& operator=(const ScopedDlHandle&) = delete;

    ScopedDlHandle(ScopedDlHandle&& other) noexcept;
    ScopedDlHandle& operator=(ScopedDlHandle&& other) noexcept;

    void* get() const { return handle_; }
    explicit operator bool() const { return handle_ != nullptr; }
    void reset(void* new_handle = nullptr);

private:
    void* handle_ = nullptr;
};

struct LoadedScPlugin {
    ScPluginConfig config;
    ScopedDlHandle dl_handle;
    ScPostBlendInterface* intf = nullptr;
    bool initialized = false;
    bool is_modulate_hw = false;
    ColorModeList modes;

    ~LoadedScPlugin();
    LoadedScPlugin() = default;
    LoadedScPlugin(const LoadedScPlugin&) = delete;
    LoadedScPlugin& operator=(const LoadedScPlugin&) = delete;
    LoadedScPlugin(LoadedScPlugin&&) noexcept = default;
    LoadedScPlugin& operator=(LoadedScPlugin&&) = delete;
};

class SnapdragonColorManager final : public ScPostBlendInterface {
public:
    SnapdragonColorManager(uint32_t major_version, uint32_t minor_version);
    ~SnapdragonColorManager() override;

    SnapdragonColorManager(const SnapdragonColorManager&) = delete;
    SnapdragonColorManager& operator=(const SnapdragonColorManager&) = delete;

    int Init(const std::string& panel_name) override;
    int DeInit() override;

    int SetProperty(const ScPayload& payload) override;
    int GetProperty(ScPayload* payload) override;

    int ProcessOps(ScOps op, const ScPayload& input, ScPayload* output) override;

private:
    using GetPluginIntfFn = ScPostBlendInterface* (*)(uint32_t major_version,
                                                      uint32_t minor_version);

    int LoadPluginConfigs(const char* config_path, std::vector<ScPluginConfig>* out_configs);
    int LoadAndInitPlugins(const std::vector<ScPluginConfig>& configs,
                           const std::string& panel_name);
    void UnloadPluginsLocked();

    static bool ValidatePayload(const ScPayload& payload, uint32_t min_len,
                                bool require_non_null);
    static bool HasModulateHwIntent(const ColorModeList& mode_list);
    static bool PluginSupportsMode(const LoadedScPlugin& plugin, const ColorMode& target);

    int AggregateModeListLocked(ColorModeList* out_list);
    int AggregateNeedsUpdateLocked(bool* out_needs_update);
    int AggregateSupportToneMapLocked(bool* out_supported);
    int AggregateRenderIntentsLocked(RenderIntentMapList* out_list);
    int AggregateNumRenderIntentsLocked(uint32_t* out_count);
    int AggregateGlobalDitherLocked(ScPayload* out_payload);

    int BroadcastSetPropertyLocked(const ScPayload& payload);
    int SetPPFeatureVersionLocked(const ScPayload& payload);
    int DispatchProcessOpsLocked(ScOps op, const ScPayload& input, ScPayload* output);

    uint32_t major_version_ = 0;
    uint32_t minor_version_ = 0;
    bool initialized_ = false;
    std::string panel_name_;
    ColorModeList aggregated_modes_;
    std::vector<std::unique_ptr<LoadedScPlugin>> plugins_;
    mutable std::shared_mutex lock_;
};

}  // namespace snapdragoncolor
