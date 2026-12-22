// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Shared ABI verification header for Yasvara display-vendor-stack on Poco F7
// (onyx / SM8735, ARMv9.2-A LP64, NO SVE/SVE2).

#ifndef YASVARA_DISPLAY_VENDOR_ABI_H_
#define YASVARA_DISPLAY_VENDOR_ABI_H_

#include <cstddef>
#include <cstdint>
#include <type_traits>

#if !defined(__aarch64__) || !defined(__LP64__)
#error "yasvara display-vendor-stack targets AArch64 LP64 (compile_multilib: \"64\") only"
#endif

namespace yasvara::display_vendor::abi {

inline constexpr uint32_t kAbiVersion = 1U;
inline constexpr uint32_t kVendorModuleCount = 7U;
inline constexpr uint32_t kOdmModuleCount = 3U;
inline constexpr uint32_t kTotalModuleCount = kVendorModuleCount + kOdmModuleCount;

static_assert(kTotalModuleCount == 10U, "Expected exactly 10 managed display/odm DSOs");

enum class Partition : uint32_t {
    kVendor = 0U,
    kOdm = 1U,
};

struct ModuleDescriptor {
    const char* stock_stem;
    const char* yasvara_module;
    Partition partition;
    uint32_t abi_version;
};

static_assert(std::is_standard_layout_v<ModuleDescriptor>,
              "ModuleDescriptor must remain standard-layout for C/Rust FFI");
static_assert(sizeof(void*) == 8U, "LP64 pointer width invariant");
static_assert(sizeof(ModuleDescriptor) == 24U,
              "ModuleDescriptor layout must match LP64 Rust repr(C) struct");
static_assert(offsetof(ModuleDescriptor, stock_stem) == 0U);
static_assert(offsetof(ModuleDescriptor, yasvara_module) == 8U);
static_assert(offsetof(ModuleDescriptor, partition) == 16U);
static_assert(offsetof(ModuleDescriptor, abi_version) == 20U);

struct DisplayQosHint {
    uint32_t display_id;
    uint32_t refresh_rate_hz;
    uint32_t min_bw_kbps;
    uint32_t flags;
};

static_assert(std::is_standard_layout_v<DisplayQosHint>);
static_assert(std::is_trivially_copyable_v<DisplayQosHint>);
static_assert(sizeof(DisplayQosHint) == 16U);
static_assert(alignof(DisplayQosHint) == 4U);

struct BrightnessAwareEntry {
    uint32_t nit_min;
    uint32_t nit_max;
    float gain;
    uint32_t reserved;
};

static_assert(std::is_standard_layout_v<BrightnessAwareEntry>);
static_assert(std::is_trivially_copyable_v<BrightnessAwareEntry>);
static_assert(sizeof(BrightnessAwareEntry) == 16U);
static_assert(offsetof(BrightnessAwareEntry, gain) == 8U);

struct ColorTempState {
    uint32_t mode;
    uint32_t cct_kelvin;
    float rgb_gain[3];
    uint32_t flags;
};

static_assert(std::is_standard_layout_v<ColorTempState>);
static_assert(std::is_trivially_copyable_v<ColorTempState>);
static_assert(sizeof(ColorTempState) == 24U);
static_assert(offsetof(ColorTempState, rgb_gain) == 8U);

struct DisplayCounterSnapshot {
    uint64_t on_time_ms;
    uint64_t hbm_time_ms;
    uint32_t panel_id;
    uint32_t version;
};

static_assert(std::is_standard_layout_v<DisplayCounterSnapshot>);
static_assert(std::is_trivially_copyable_v<DisplayCounterSnapshot>);
static_assert(sizeof(DisplayCounterSnapshot) == 24U);
static_assert(alignof(DisplayCounterSnapshot) == 8U);

}  // namespace yasvara::display_vendor::abi

#endif  // YASVARA_DISPLAY_VENDOR_ABI_H_
