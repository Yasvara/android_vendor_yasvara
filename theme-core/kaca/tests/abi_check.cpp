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

    std::printf("yasvara_kaca_abi_check: OK (Config=%zu, Plan=%zu, Uniforms=%zu)\n",
                sizeof(YasKacaConfig), sizeof(YasKacaPyramidPlan), sizeof(YasKacaSurfaceUniforms));
    return 0;
}
