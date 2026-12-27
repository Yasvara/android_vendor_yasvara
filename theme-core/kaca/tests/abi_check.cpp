/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include <cstddef>
#include <cstdio>
#include <type_traits>

#include "yasvara_kaca_ffi.h"

static_assert(std::is_standard_layout_v<YasKacaConfig>);
static_assert(std::is_standard_layout_v<YasKacaPyramidPlan>);
static_assert(std::is_standard_layout_v<YasKacaSurfaceUniforms>);

static_assert(sizeof(YasKacaConfig) == 48);
static_assert(offsetof(YasKacaConfig, backdrop_archetype) == 0);
static_assert(offsetof(YasKacaConfig, surface_archetype) == 4);
static_assert(offsetof(YasKacaConfig, gpu_tier) == 8);
static_assert(offsetof(YasKacaConfig, flags) == 12);
static_assert(offsetof(YasKacaConfig, custom_vibrancy) == 16);
static_assert(offsetof(YasKacaConfig, custom_radius_scale) == 44);

static_assert(sizeof(YasKacaPyramidPlan) == 88);
static_assert(offsetof(YasKacaPyramidPlan, level_low) == 0);
static_assert(offsetof(YasKacaPyramidPlan, output_inv_scale) == 20);
static_assert(offsetof(YasKacaPyramidPlan, level_width) == 24);
static_assert(offsetof(YasKacaPyramidPlan, level_height) == 40);
static_assert(offsetof(YasKacaPyramidPlan, level_clamp_max_x) == 56);
static_assert(offsetof(YasKacaPyramidPlan, level_clamp_max_y) == 72);

static_assert(sizeof(YasKacaSurfaceUniforms) == 116);
static_assert(offsetof(YasKacaSurfaceUniforms, shader_path) == 0);
static_assert(offsetof(YasKacaSurfaceUniforms, needs_sharp_backdrop) == 4);
static_assert(offsetof(YasKacaSurfaceUniforms, mix_factor) == 8);
static_assert(offsetof(YasKacaSurfaceUniforms, dither_lsb) == 108);
static_assert(offsetof(YasKacaSurfaceUniforms, optical_strength) == 112);

int main() {
    YasKacaConfig cfg{};
    yasvara_kaca_default_config(&cfg);
    if (cfg.backdrop_archetype != YAS_KACA_STOCK_AOSP) {
        return 1;
    }
    cfg.backdrop_archetype = YAS_KACA_FROSTED_HAZE;
    cfg.surface_archetype = YAS_KACA_LIQUID_GLASS_REGULAR;

    YasKacaPyramidPlan plan{};
    yasvara_kaca_plan_pyramid(1280, 2772, 48, &cfg, &plan);
    if (plan.level_width[0] != 640 || plan.level_height[0] != 1386) {
        return 2;
    }

    YasKacaSurfaceUniforms u{};
    yasvara_kaca_solve_region(420.0f, 220.0f, 64.0f, 48, 10.0f, true, &cfg, &u);
    if (u.shader_path != YAS_KACA_PATH_LIQUID_GLASS || u.needs_sharp_backdrop != 1) {
        return 3;
    }

    cfg.backdrop_archetype = YAS_KACA_IOS27_PASSCODE;
    cfg.surface_archetype = YAS_KACA_IOS27_GLASS;
    yasvara_kaca_solve_region(360.0f, 180.0f, 48.0f, 45, 10.0f, true, &cfg, &u);
    if (u.shader_path != YAS_KACA_PATH_LIQUID_GLASS || u.needs_sharp_backdrop != 1) {
        return 4;
    }

    size_t spvBytes = 0;
    const uint32_t* spv = yasvara_kaca_get_spv(YAS_KACA_SPV_CRISP_GLASS_FRAG, &spvBytes);
    if (!spv || spvBytes < 64 || spv[0] != 0x07230203u) {
        return 5;
    }

    YasKacaVkQuery vkq{};
    vkq.src_w = 1280;
    vkq.src_h = 2772;
    vkq.level_low = plan.level_low;
    vkq.level_high = plan.level_high;
    vkq.offset_low = plan.offset_low;
    vkq.offset_high = plan.offset_high;
    vkq.octave_blend_weight = plan.octave_blend_weight;
    vkq.want_crisp_glass = 1;
    vkq.crisp_step_px = 2.1f;
    for (int i = 0; i < 4; ++i) {
        vkq.level_width[i] = plan.level_width[i];
        vkq.level_height[i] = plan.level_height[i];
        vkq.level_clamp_max_x[i] = plan.level_clamp_max_x[i];
        vkq.level_clamp_max_y[i] = plan.level_clamp_max_y[i];
    }
    YasKacaVkPlan vkPlan{};
    yasvara_kaca_plan_vk_pyramid(&vkq, &vkPlan);
    if (vkPlan.valid != 1 || vkPlan.has_crisp_glass != 1 ||
        vkPlan.max_slot != YAS_KACA_VK_CRISP_SLOT) {
        return 6;
    }

    std::printf("yasvara_kaca_abi_check: OK (Config=%zu, Plan=%zu, Uniforms=%zu, VkPlan=%zu)\n",
                sizeof(YasKacaConfig), sizeof(YasKacaPyramidPlan), sizeof(YasKacaSurfaceUniforms),
                sizeof(YasKacaVkPlan));
    return 0;
}
