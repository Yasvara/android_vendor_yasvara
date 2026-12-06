// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Rust-backed zero-alloc property parsing for `sdm::Debug` (`libsdmutils.so`).
// Supports both CAF `'x'` and Xiaomi `','` delimiters in GetMixerResolution.

#include <errno.h>
#include <stdlib.h>
#include <utils/constants.h>
#include <utils/debug.h>

#include <algorithm>
#include <cstring>

#include "yasvara_display_rs.h"

namespace sdm {

int Debug::GetSimulationFlag() {
  int value = 0;
  DebugHandler::Get()->GetProperty(COMPOSITION_MASK_PROP, &value);
  return value;
}

bool Debug::GetExternalResolution(char *value) {
  DebugHandler::Get()->GetProperty(HDMI_CONFIG_INDEX_PROP, value);
  return value[0] != '\0';
}

void Debug::GetIdleTimeoutMs(uint32_t *active_ms, uint32_t *inactive_ms) {
  int active_val = IDLE_TIMEOUT_ACTIVE_MS;
  int inactive_val = IDLE_TIMEOUT_INACTIVE_MS;
  DebugHandler::Get()->GetProperty(IDLE_TIME_PROP, &active_val);
  DebugHandler::Get()->GetProperty(IDLE_TIME_INACTIVE_PROP, &inactive_val);
  *active_ms = UINT32(active_val);
  *inactive_ms = UINT32(inactive_val);
}

bool Debug::IsRotatorDownScaleDisabled() {
  int value = 0;
  DebugHandler::Get()->GetProperty(DISABLE_ROTATOR_DOWNSCALE_PROP, &value);
  return value == 1;
}

bool Debug::IsRotatorEnabledForUi() {
  int value = 0;
  DebugHandler::Get()->GetProperty(ENABLE_ROTATOR_UI_PROP, &value);
  return value == 1;
}

bool Debug::IsDecimationDisabled() {
  int value = 0;
  DebugHandler::Get()->GetProperty(DISABLE_DECIMATION_PROP, &value);
  return value == 1;
}

int Debug::GetMaxPipesPerMixer(SDMDisplayType display_type) {
  int value = -1;
  switch (display_type) {
    case kBuiltIn:
      DebugHandler::Get()->GetProperty(PRIMARY_MIXER_STAGES_PROP, &value);
      break;
    case kPluggable:
      DebugHandler::Get()->GetProperty(EXTERNAL_MIXER_STAGES_PROP, &value);
      break;
    case kVirtual:
      DebugHandler::Get()->GetProperty(VIRTUAL_MIXER_STAGES_PROP, &value);
      break;
    default:
      break;
  }
  return value;
}

int Debug::GetMaxUpscale() {
  int value = 0;
  DebugHandler::Get()->GetProperty(MAX_UPSCALE_PROP, &value);
  return value;
}

bool Debug::IsVideoModeEnabled() {
  int value = 0;
  DebugHandler::Get()->GetProperty(VIDEO_MODE_PANEL_PROP, &value);
  return value == 1;
}

bool Debug::IsRotatorUbwcDisabled() {
  int value = 0;
  DebugHandler::Get()->GetProperty(DISABLE_ROTATOR_UBWC_PROP, &value);
  return value == 1;
}

bool Debug::IsRotatorSplitDisabled() {
  int value = 0;
  DebugHandler::Get()->GetProperty(DISABLE_ROTATOR_SPLIT_PROP, &value);
  return value == 1;
}

bool Debug::IsScalarDisabled() {
  int value = 0;
  DebugHandler::Get()->GetProperty(DISABLE_SCALER_PROP, &value);
  return value == 1;
}

bool Debug::IsUbwcTiledFrameBuffer() {
  int ubwc_disabled = 0;
  DebugHandler::Get()->GetProperty(DISABLE_UBWC_PROP, &ubwc_disabled);
  return ubwc_disabled == 0;
}

bool Debug::IsAVRDisabled() {
  int value = 0;
  DebugHandler::Get()->GetProperty(DISABLE_AVR_PROP, &value);
  return value == 1;
}

bool Debug::IsExtAnimDisabled() {
  int value = 0;
  DebugHandler::Get()->GetProperty(DISABLE_EXTERNAL_ANIMATION_PROP, &value);
  return value == 1;
}

bool Debug::IsPartialSplitDisabled() {
  int value = 0;
  DebugHandler::Get()->GetProperty(DISABLE_PARTIAL_SPLIT_PROP, &value);
  return value == 1;
}

bool Debug::IsSrcSplitPreferred() {
  int value = 0;
  DebugHandler::Get()->GetProperty(PREFER_SOURCE_SPLIT_PROP, &value);
  return value == 1;
}

int Debug::GetMixerResolution(uint32_t *width, uint32_t *height) {
  char value[64] = {};
  if (DebugHandler::Get()->GetProperty(MIXER_RESOLUTION_PROP, value) != 0) {
    return -ENOTSUP;
  }
  if (!yas_parse_u32_pair(reinterpret_cast<const uint8_t *>(value), std::strlen(value), width,
                          height)) {
    return -ENOTSUP;
  }
  return 0;
}

int Debug::GetWindowRect(bool primary, float *left, float *top, float *right, float *bottom) {
  char value[64] = {};
  int error = primary ? DebugHandler::Get()->GetProperty(WINDOW_RECT_PROP, value)
                      : DebugHandler::Get()->GetProperty(WINDOW_RECT_PROP_SECONDARY, value);
  if (error != 0) {
    return -EINVAL;
  }
  if (!yas_parse_f32_quad(reinterpret_cast<const uint8_t *>(value), std::strlen(value), left, top,
                          right, bottom)) {
    return -EINVAL;
  }
  return 0;
}

int Debug::GetReducedConfig(uint32_t *num_vig_pipes, uint32_t *num_dma_pipes) {
  char value[64] = {};
  if (DebugHandler::Get()->GetProperty(SIMULATED_CONFIG_PROP, value) != 0) {
    return -ENOTSUP;
  }
  if (!yas_parse_u32_pair(reinterpret_cast<const uint8_t *>(value), std::strlen(value),
                          num_vig_pipes, num_dma_pipes)) {
    return -ENOTSUP;
  }
  return 0;
}

int Debug::GetSecondaryMaxFetchLayers() {
  int max_secondary_fetch_layers = 0;
  DebugHandler::Get()->GetProperty(MAX_SECONDARY_FETCH_LAYERS_PROP, &max_secondary_fetch_layers);
  return std::max(max_secondary_fetch_layers, 2);
}

bool Debug::IsIWEEnabled() {
  int value = 0;
  DebugHandler::Get()->GetProperty(ENABLE_INLINE_WRITEBACK, &value);
  return value == 1;
}

int Debug::GetProperty(const char *property_name, char *value) {
  return DebugHandler::Get()->GetProperty(property_name, value) ? -ENOTSUP : 0;
}

int Debug::GetProperty(const char *property_name, int *value) {
  return DebugHandler::Get()->GetProperty(property_name, value) ? -ENOTSUP : 0;
}

bool Debug::GetPropertyDisableInlineMode() {
  char value[64] = "0";
  Debug::GetProperty(DISABLE_INLINE_ROTATOR_PROP, value);
  return std::atoi(value) == 1;
}

bool Debug::GetPropertyDisableOfflineMode() {
  char value[64] = "0";
  Debug::GetProperty(DISABLE_OFFLINE_ROTATOR_PROP, value);
  return std::atoi(value) == 1;
}

int Debug::GetNullDisplayResolution(uint32_t *width, uint32_t *height) {
  char value[64] = {};
  if (DebugHandler::Get()->GetProperty(NULL_DISPLAY_RESOLUTION_PROP, value) != 0) {
    return -ENOTSUP;
  }
  if (!yas_parse_u32_pair(reinterpret_cast<const uint8_t *>(value), std::strlen(value), width,
                          height)) {
    return -ENOTSUP;
  }
  return 0;
}

bool Debug::IsMirrorModeActive() {
  char value[64] = {};
  if (DebugHandler::Get()->GetProperty(BUILTIN_MIRRORING, value) != 0) {
    return false;
  }
  if (yas_is_str_true(reinterpret_cast<const uint8_t *>(value), std::strlen(value))) {
    if (DebugHandler::Get()->GetProperty(BUILTIN_PRESENTATION, value) == 0) {
      return yas_is_str_false(reinterpret_cast<const uint8_t *>(value), std::strlen(value));
    }
  }
  return false;
}

}  // namespace sdm
