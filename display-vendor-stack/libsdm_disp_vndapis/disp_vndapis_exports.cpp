// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "disp_vndapis_common.h"

#include <cstdint>
#include <cstring>
#include <memory>

#define VNDAPI_EXPORT __attribute__((visibility("default")))

namespace {

#pragma pack(push, 4)
struct DispApiInitIn {
  uint32_t cmd_id;  // 0
  uint32_t flags;
};

struct DispApiDeinitIn {
  uint32_t cmd_id;  // 1
  uint64_t handle;
  uint32_t flags;
};

struct DispApiFbPixelsWire {
  uint32_t cmd_id;  // 0xd4
  uint64_t handle;
  uint32_t disp_id;
  uint32_t param1;
  uint32_t param2;
};

struct DispApiGenericCmd {
  uint32_t cmd_id;
  uint64_t handle;
  uint32_t disp_id;
};
#pragma pack(pop)

inline int32_t DispatchSimpleCmd(uint32_t cmd_id,
                                 uint64_t handle,
                                 uint32_t disp_id,
                                 void* out_buf,
                                 size_t out_size,
                                 const char* name) {
  const DispApiGenericCmd in{cmd_id, handle, disp_id};
  return yasvara::disp_vndapis::DispatchQdcmCommand(
      disp_id, &in, sizeof(in), out_buf, out_size, name);
}

inline int32_t DispatchSetCmd(uint32_t cmd_id,
                              uint64_t handle,
                              uint32_t disp_id,
                              const void* in_buf,
                              size_t in_size,
                              const char* name) {
  if (!yasvara::disp_vndapis::IsValidPayloadRange(in_buf, in_size)) {
    return yasvara::disp_vndapis::kErrFault;
  }
  if (in_size == 0 || in_buf == nullptr) {
    const DispApiGenericCmd hdr{cmd_id, handle, disp_id};
    return yasvara::disp_vndapis::DispatchQdcmCommand(
        disp_id, &hdr, sizeof(hdr), nullptr, 0u, name);
  }
  const size_t total = sizeof(DispApiGenericCmd) + in_size;
  if (total <= 512u) {
    uint8_t stack_buf[512];
    const DispApiGenericCmd hdr{cmd_id, handle, disp_id};
    std::memcpy(stack_buf, &hdr, sizeof(hdr));
    std::memcpy(stack_buf + sizeof(hdr), in_buf, in_size);
    return yasvara::disp_vndapis::DispatchQdcmCommand(
        disp_id, stack_buf, total, nullptr, 0u, name);
  }
  auto heap_buf = std::make_unique<uint8_t[]>(total);
  const DispApiGenericCmd hdr{cmd_id, handle, disp_id};
  std::memcpy(heap_buf.get(), &hdr, sizeof(hdr));
  std::memcpy(heap_buf.get() + sizeof(hdr), in_buf, in_size);
  return yasvara::disp_vndapis::DispatchQdcmCommand(
      disp_id, heap_buf.get(), total, nullptr, 0u, name);
}

}  // namespace

// Exact mangled C++ export:
// _Z31DisplayAPIFileDescriptorHandlerj38disp_api_get_frame_buffer_pixels_inputPi
VNDAPI_EXPORT int32_t DisplayAPIFileDescriptorHandler(
    unsigned int disp_id,
    disp_api_get_frame_buffer_pixels_input input,
    int* out_fd) {
  const DispApiFbPixelsWire wire{
      0xd4u, input.handle, input.disp_id, input.reserved, 0u};
  return yasvara::disp_vndapis::DispatchQdcmCommandFd(
      disp_id, &wire, sizeof(wire), out_fd, "DisplayAPIFileDescriptorHandler");
}

#define DEFINE_DISP_API_DISPATCH(fn_name, cmd_opcode)                          \
  VNDAPI_EXPORT int32_t fn_name(uint64_t handle, uint32_t disp_id,             \
                                void* out_buf, uint32_t out_size) {            \
    return DispatchSimpleCmd((cmd_opcode), handle, disp_id, out_buf, out_size, \
                             #fn_name);                                        \
  }

#define DEFINE_DISP_API_SET_DISPATCH(fn_name, cmd_opcode)                      \
  VNDAPI_EXPORT int32_t fn_name(uint64_t handle, uint32_t disp_id,             \
                                void* in_buf, uint32_t in_size) {              \
    return DispatchSetCmd((cmd_opcode), handle, disp_id, in_buf, in_size,      \
                          #fn_name);                                           \
  }

#define DEFINE_DISP_API_STUB(fn_name)                                          \
  VNDAPI_EXPORT int32_t fn_name(uint64_t /*handle*/, uint32_t /*disp_id*/,     \
                                void* /*arg0*/, uint32_t /*arg1*/) {           \
    return yasvara::disp_vndapis::kErrNotSupported;                            \
  }

extern "C" {

VNDAPI_EXPORT int32_t disp_api_init(uint64_t* client_id, uint32_t flags) {
  if (client_id == nullptr) {
    return yasvara::disp_vndapis::kErrFault;
  }
  const DispApiInitIn in{0u, flags};
  return yasvara::disp_vndapis::DispatchQdcmCommand(
      0u, &in, sizeof(in), client_id, sizeof(*client_id), "disp_api_init");
}

VNDAPI_EXPORT int32_t disp_api_deinit(uint64_t handle, uint32_t flags) {
  const DispApiDeinitIn in{1u, handle, flags};
  return yasvara::disp_vndapis::DispatchQdcmCommand(
      0u, &in, sizeof(in), nullptr, 0u, "disp_api_deinit");
}

VNDAPI_EXPORT int32_t disp_api_get_frame_buffer_pixels(uint64_t handle,
                                                       uint32_t disp_id,
                                                       uint32_t param1,
                                                       int* out_fd,
                                                       uint32_t param2) {
  const DispApiFbPixelsWire wire{0xd4u, handle, disp_id, param1, param2};
  return yasvara::disp_vndapis::DispatchQdcmCommandFd(
      disp_id, &wire, sizeof(wire), out_fd, "disp_api_get_frame_buffer_pixels");
}

DEFINE_DISP_API_DISPATCH(disp_api_get_num_displays, 0x02u)
DEFINE_DISP_API_DISPATCH(disp_api_get_display_info, 0x03u)
DEFINE_DISP_API_DISPATCH(disp_api_get_num_display_modes, 0x08u)
DEFINE_DISP_API_DISPATCH(disp_api_get_display_modes, 0x09u)
DEFINE_DISP_API_DISPATCH(disp_api_get_active_display_mode, 0x0au)
DEFINE_DISP_API_SET_DISPATCH(disp_api_save_display_mode, 0x0bu)
DEFINE_DISP_API_SET_DISPATCH(disp_api_delete_display_mode, 0x0cu)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_default_display_mode, 0x0du)
DEFINE_DISP_API_DISPATCH(disp_api_get_adapt_bl_ql_level, 0x0eu)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_adapt_bl_ql_level, 0x0fu)
DEFINE_DISP_API_DISPATCH(disp_api_get_adapt_bl_scale, 0x10u)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_color_balance_range, 0x11u)
DEFINE_DISP_API_DISPATCH(disp_api_get_sunlight_visibility_strength, 0x12u)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_pa_range, 0x15u)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_pa_config, 0x16u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_pa_config, 0x17u)
DEFINE_DISP_API_DISPATCH(disp_api_get_feature_version, 0x18u)
DEFINE_DISP_API_DISPATCH(disp_api_get_display_id, 0x19u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_six_zone_thresholds, 0x1au)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_six_zone_config, 0x1bu)
DEFINE_DISP_API_DISPATCH(disp_api_get_num_render_intents, 0x1cu)
DEFINE_DISP_API_DISPATCH(disp_api_get_render_intents, 0x1du)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_3dlut_config, 0x1eu)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_3dlut_config, 0x1fu)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_dither_strength_config, 0x20u)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_dither_strength_config, 0x21u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_stop_save_qdcm_modes_procedure, 0x23u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_save_qdcm_mode, 0x24u)
DEFINE_DISP_API_DISPATCH(disp_api_get_attribute_info, 0x25u)
DEFINE_DISP_API_DISPATCH(disp_api_get_composition_layer_info, 0x26u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_color_fill_pattern_config, 0xc9u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_panel_brightness_level, 0xcau)
DEFINE_DISP_API_DISPATCH(disp_api_get_panel_brightness_level, 0xcbu)
DEFINE_DISP_API_DISPATCH(disp_api_get_frame_capture_caps, 0xccu)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_frame_capture, 0xcfu)
DEFINE_DISP_API_DISPATCH(disp_api_get_source_pcc_config, 0xd0u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_source_pcc_config, 0xd1u)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_pa_dither_config, 0xd2u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_pa_dither_config, 0xd3u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_color_balance_config, 0xd5u)
DEFINE_DISP_API_DISPATCH(disp_api_get_source_igclut_config, 0x66u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_source_igclut_config, 0x67u)
DEFINE_DISP_API_DISPATCH(disp_api_get_mixer_gclut_config, 0x68u)
DEFINE_DISP_API_DISPATCH(disp_api_get_source_pa_range, 0x7cu)
DEFINE_DISP_API_DISPATCH(disp_api_get_source_pa_config, 0x7du)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_source_pa_config, 0x80u)
DEFINE_DISP_API_DISPATCH(disp_api_get_source_memory_color_range, 0x81u)
DEFINE_DISP_API_DISPATCH(disp_api_get_source_memory_color_config, 0x82u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_source_memory_color_config, 0x83u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_source_memory_color_protection, 0x84u)
DEFINE_DISP_API_DISPATCH(disp_api_get_source_memory_color_protection, 0x88u)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_gamma, 0x89u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_gamma, 0x8au)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_memory_color_range, 0x8bu)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_memory_color_config, 0x8cu)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_memory_color_config, 0x8du)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_memory_color_config_offset, 0x8eu)
DEFINE_DISP_API_DISPATCH(disp_api_get_source_color_info, 0x8fu)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_de_config, 0x90u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_de_config, 0x91u)
DEFINE_DISP_API_DISPATCH(disp_api_get_global_pcc_config, 0x92u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_global_pcc_config, 0x93u)
DEFINE_DISP_API_DISPATCH(disp_api_get_panel_brightness_info, 0x94u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_panel_brightness_info, 0x95u)
DEFINE_DISP_API_DISPATCH(disp_api_get_hdr_info, 0x96u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_hdr_info, 0x97u)
DEFINE_DISP_API_DISPATCH(disp_api_get_game_blob_info, 0x98u)
DEFINE_DISP_API_SET_DISPATCH(disp_api_set_game_blob_info, 0x99u)
DEFINE_DISP_API_DISPATCH(disp_api_get_spr_caps, 0x9au)
DEFINE_DISP_API_DISPATCH(disp_api_get_spr_config, 0x9bu)
DEFINE_DISP_API_DISPATCH(disp_api_get_spr_mode, 0x9cu)
DEFINE_DISP_API_DISPATCH(disp_api_get_spr_udc_config, 0x9du)
DEFINE_DISP_API_DISPATCH(disp_api_get_igc_gc_lut_cap, 0x9eu)

DEFINE_DISP_API_STUB(disp_api_set_global_color_balance)
DEFINE_DISP_API_STUB(disp_api_set_active_display_mode)
DEFINE_DISP_API_STUB(disp_api_get_global_color_balance)
DEFINE_DISP_API_STUB(disp_api_get_default_display_mode)
DEFINE_DISP_API_STUB(disp_api_get_sunlight_visibility_strength_range)
DEFINE_DISP_API_STUB(disp_api_set_usr_color_balance_config)
DEFINE_DISP_API_STUB(disp_api_get_usr_color_balance_config)
DEFINE_DISP_API_STUB(disp_api_set_usr_ebr_config)
DEFINE_DISP_API_STUB(disp_api_get_usr_ebr_config)
DEFINE_DISP_API_STUB(disp_api_set_sunlight_visibility_strength)
DEFINE_DISP_API_STUB(disp_api_set_target_operating_mode)
DEFINE_DISP_API_STUB(disp_api_get_target_operating_mode)
DEFINE_DISP_API_STUB(disp_api_get_num_composition_active_layers)
DEFINE_DISP_API_STUB(disp_api_get_global_igclut_config)
DEFINE_DISP_API_STUB(disp_api_get_global_gclut_config)
DEFINE_DISP_API_STUB(disp_api_set_mixer_gclut_config)
DEFINE_DISP_API_STUB(disp_api_set_global_igclut_config)
DEFINE_DISP_API_STUB(disp_api_set_global_gclut_config)
DEFINE_DISP_API_STUB(disp_api_set_global_six_zone_protection)
DEFINE_DISP_API_STUB(disp_api_start_save_qdcm_modes_procedure)
DEFINE_DISP_API_STUB(disp_api_set_manual_light_sensor_config)
DEFINE_DISP_API_STUB(disp_api_set_global_memory_color_protection)
DEFINE_DISP_API_STUB(disp_api_get_manual_light_sensor_config)
DEFINE_DISP_API_STUB(disp_api_get_global_memory_color_protection)
DEFINE_DISP_API_STUB(disp_api_set_global_memory_color_range)
DEFINE_DISP_API_STUB(disp_api_set_global_memory_color_config_offset)
DEFINE_DISP_API_STUB(disp_api_set_source_color_info)
DEFINE_DISP_API_STUB(disp_api_get_global_virtual_pcc_config)
DEFINE_DISP_API_STUB(disp_api_set_global_virtual_pcc_config)
DEFINE_DISP_API_STUB(disp_api_set_spr_config)
DEFINE_DISP_API_STUB(disp_api_set_spr_mode)
DEFINE_DISP_API_STUB(disp_api_set_spr_udc_config)

VNDAPI_EXPORT void* display_color_apis_ftables[] = {
    reinterpret_cast<void*>(&disp_api_init),
    reinterpret_cast<void*>(&disp_api_deinit),
    reinterpret_cast<void*>(&disp_api_get_num_displays),
    reinterpret_cast<void*>(&disp_api_get_display_info),
    reinterpret_cast<void*>(&disp_api_get_num_display_modes),
    reinterpret_cast<void*>(&disp_api_get_display_modes),
    reinterpret_cast<void*>(&disp_api_get_active_display_mode),
    reinterpret_cast<void*>(&disp_api_save_display_mode),
    reinterpret_cast<void*>(&disp_api_delete_display_mode),
    reinterpret_cast<void*>(&disp_api_set_active_display_mode),
    reinterpret_cast<void*>(&disp_api_set_default_display_mode),
    reinterpret_cast<void*>(&disp_api_get_default_display_mode),
    reinterpret_cast<void*>(&disp_api_get_global_color_balance_range),
    reinterpret_cast<void*>(&disp_api_set_global_color_balance),
    reinterpret_cast<void*>(&disp_api_get_global_color_balance),
    reinterpret_cast<void*>(&disp_api_get_adapt_bl_ql_level),
    reinterpret_cast<void*>(&disp_api_set_adapt_bl_ql_level),
    reinterpret_cast<void*>(&disp_api_get_adapt_bl_scale),
    reinterpret_cast<void*>(&disp_api_get_sunlight_visibility_strength_range),
    reinterpret_cast<void*>(&disp_api_get_sunlight_visibility_strength),
    reinterpret_cast<void*>(&disp_api_set_sunlight_visibility_strength),
    reinterpret_cast<void*>(&disp_api_get_global_pa_range),
    reinterpret_cast<void*>(&disp_api_get_global_pa_config),
    reinterpret_cast<void*>(&disp_api_set_global_pa_config),
    reinterpret_cast<void*>(&disp_api_get_feature_version),
    reinterpret_cast<void*>(&disp_api_set_usr_color_balance_config),
    reinterpret_cast<void*>(&disp_api_get_usr_color_balance_config),
    reinterpret_cast<void*>(&disp_api_set_usr_ebr_config),
    reinterpret_cast<void*>(&disp_api_get_usr_ebr_config),
    reinterpret_cast<void*>(&disp_api_get_display_id),
    reinterpret_cast<void*>(&disp_api_set_global_six_zone_thresholds),
    reinterpret_cast<void*>(&disp_api_set_global_six_zone_config),
    reinterpret_cast<void*>(&disp_api_set_global_six_zone_protection),
    reinterpret_cast<void*>(&disp_api_get_num_render_intents),
    reinterpret_cast<void*>(&disp_api_get_render_intents),
    reinterpret_cast<void*>(&disp_api_get_global_3dlut_config),
    reinterpret_cast<void*>(&disp_api_set_global_3dlut_config),
    reinterpret_cast<void*>(&disp_api_set_global_dither_strength_config),
    reinterpret_cast<void*>(&disp_api_get_global_dither_strength_config),
    reinterpret_cast<void*>(&disp_api_get_global_pcc_config),
    reinterpret_cast<void*>(&disp_api_set_global_pcc_config),
    reinterpret_cast<void*>(&disp_api_get_mixer_gclut_config),
    reinterpret_cast<void*>(&disp_api_set_mixer_gclut_config),
    reinterpret_cast<void*>(&disp_api_get_global_igclut_config),
    reinterpret_cast<void*>(&disp_api_set_global_igclut_config),
    reinterpret_cast<void*>(&disp_api_get_global_gclut_config),
    reinterpret_cast<void*>(&disp_api_set_global_gclut_config),
    reinterpret_cast<void*>(&disp_api_set_global_memory_color_protection),
    reinterpret_cast<void*>(&disp_api_get_global_memory_color_protection),
    reinterpret_cast<void*>(&disp_api_get_global_memory_color_range),
    reinterpret_cast<void*>(&disp_api_get_global_memory_color_config),
    reinterpret_cast<void*>(&disp_api_set_global_memory_color_config),
    reinterpret_cast<void*>(&disp_api_get_global_memory_color_config_offset),
    reinterpret_cast<void*>(&disp_api_set_global_memory_color_config_offset),
    reinterpret_cast<void*>(&disp_api_set_global_memory_color_range),
    reinterpret_cast<void*>(&disp_api_set_global_color_balance_config),
    reinterpret_cast<void*>(&disp_api_set_global_pa_dither_config),
    reinterpret_cast<void*>(&disp_api_get_global_pa_dither_config),
    reinterpret_cast<void*>(&disp_api_set_global_de_config),
    reinterpret_cast<void*>(&disp_api_get_global_de_config),
    reinterpret_cast<void*>(&disp_api_get_global_virtual_pcc_config),
    reinterpret_cast<void*>(&disp_api_set_global_virtual_pcc_config),
    reinterpret_cast<void*>(&disp_api_get_panel_brightness_info),
    reinterpret_cast<void*>(&disp_api_set_panel_brightness_info),
    reinterpret_cast<void*>(&disp_api_get_hdr_info),
    reinterpret_cast<void*>(&disp_api_set_hdr_info),
    reinterpret_cast<void*>(&disp_api_get_game_blob_info),
    reinterpret_cast<void*>(&disp_api_set_game_blob_info),
    reinterpret_cast<void*>(&disp_api_get_spr_caps),
    reinterpret_cast<void*>(&disp_api_get_spr_config),
    reinterpret_cast<void*>(&disp_api_set_spr_config),
    reinterpret_cast<void*>(&disp_api_get_spr_mode),
    reinterpret_cast<void*>(&disp_api_set_spr_mode),
    reinterpret_cast<void*>(&disp_api_get_spr_udc_config),
    reinterpret_cast<void*>(&disp_api_set_spr_udc_config),
    reinterpret_cast<void*>(&disp_api_get_igc_gc_lut_cap),
    reinterpret_cast<void*>(&disp_api_get_target_operating_mode),
    reinterpret_cast<void*>(&disp_api_set_target_operating_mode),
    reinterpret_cast<void*>(&disp_api_start_save_qdcm_modes_procedure),
    reinterpret_cast<void*>(&disp_api_stop_save_qdcm_modes_procedure),
    reinterpret_cast<void*>(&disp_api_save_qdcm_mode),
    reinterpret_cast<void*>(&disp_api_set_global_color_fill_pattern_config),
    reinterpret_cast<void*>(&disp_api_set_panel_brightness_level),
    reinterpret_cast<void*>(&disp_api_get_panel_brightness_level),
    reinterpret_cast<void*>(&disp_api_get_frame_capture_caps),
    reinterpret_cast<void*>(&disp_api_set_frame_capture),
    reinterpret_cast<void*>(&disp_api_get_frame_buffer_pixels),
    reinterpret_cast<void*>(&disp_api_get_attribute_info),
    reinterpret_cast<void*>(&disp_api_get_num_composition_active_layers),
    reinterpret_cast<void*>(&disp_api_get_composition_layer_info),
    reinterpret_cast<void*>(&disp_api_set_manual_light_sensor_config),
    reinterpret_cast<void*>(&disp_api_get_manual_light_sensor_config),
    reinterpret_cast<void*>(&disp_api_get_source_pcc_config),
    reinterpret_cast<void*>(&disp_api_set_source_pcc_config),
    reinterpret_cast<void*>(&disp_api_get_source_igclut_config),
    reinterpret_cast<void*>(&disp_api_set_source_igclut_config),
    reinterpret_cast<void*>(&disp_api_get_source_pa_range),
    reinterpret_cast<void*>(&disp_api_get_source_pa_config),
    reinterpret_cast<void*>(&disp_api_set_source_pa_config),
    reinterpret_cast<void*>(&disp_api_get_source_memory_color_range),
    reinterpret_cast<void*>(&disp_api_get_source_memory_color_config),
    reinterpret_cast<void*>(&disp_api_set_source_memory_color_config),
    reinterpret_cast<void*>(&disp_api_set_source_memory_color_protection),
    reinterpret_cast<void*>(&disp_api_get_source_memory_color_protection),
    reinterpret_cast<void*>(&disp_api_get_global_gamma),
    reinterpret_cast<void*>(&disp_api_set_global_gamma),
    reinterpret_cast<void*>(&disp_api_get_source_color_info),
    reinterpret_cast<void*>(&disp_api_set_source_color_info),
};

}  // extern "C"

#undef DEFINE_DISP_API_DISPATCH
#undef DEFINE_DISP_API_STUB
