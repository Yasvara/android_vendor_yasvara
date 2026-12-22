// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Shared ABI version, status codes, and constants header for Yasvara
// display-color-stack on Poco F7 (onyx / SM8735, ARMv9.2-A LP64, NO SVE/SVE2).

#ifndef YASVARA_DISPLAY_COLOR_ABI_H_
#define YASVARA_DISPLAY_COLOR_ABI_H_

#include <cstddef>
#include <cstdint>
#include <type_traits>

#if !defined(__aarch64__) || !defined(__LP64__)
#error "yasvara display-color-stack targets AArch64 LP64 (compile_multilib: \"64\") only"
#endif

namespace yasvara::display_color::abi {

inline constexpr uint32_t kAbiVersion = 1U;
inline constexpr uint32_t kSharedLibCount = 6U;
inline constexpr uint32_t kBinaryCount = 2U;
inline constexpr uint32_t kTotalTargetCount = kSharedLibCount + kBinaryCount;

static_assert(kTotalTargetCount == 8U,
              "Expected exactly 8 managed display-color targets");

// Verified runtime constants from stock ELF dumps (qdcmss / color-service).
inline constexpr const char* kQdcmSocketName = "qdcmsocket";
inline constexpr const char* kQdcmSocketServiceProp = "vendor.display.qdcm_socket_service";
inline constexpr const char* kVndBinderDevice = "/dev/vndbinder";
inline constexpr const char* kVendorDisplayDataDir = "/data/vendor/display";
inline constexpr const char* kPersistDisplayDir = "/mnt/vendor/persist/display";

enum class TargetKind : uint32_t {
    kSharedLibrary = 0U,
    kVendorBinary = 1U,
    kVendorHalService = 2U,
};

enum class Status : int32_t {
    kOk = 0,
    kInvalidArg = -1,
    kNotSupported = -2,
    kNoMemory = -3,
    kIoError = -4,
    kNotInitialized = -5,
    kBadState = -6,
    kPermissionDenied = -7,
    kTimeout = -8,
    kInternalError = -9,
};

struct ModuleDescriptor {
    const char* stock_stem;
    const char* yasvara_module;
    TargetKind kind;
    uint32_t abi_version;
};

static_assert(std::is_standard_layout_v<ModuleDescriptor>,
              "ModuleDescriptor must remain standard-layout for C/Rust FFI");
static_assert(sizeof(void*) == 8U, "LP64 pointer width invariant");
static_assert(sizeof(ModuleDescriptor) == 24U,
              "ModuleDescriptor layout must match LP64 Rust repr(C) struct");
static_assert(offsetof(ModuleDescriptor, stock_stem) == 0U);
static_assert(offsetof(ModuleDescriptor, yasvara_module) == 8U);
static_assert(offsetof(ModuleDescriptor, kind) == 16U);
static_assert(offsetof(ModuleDescriptor, abi_version) == 20U);

struct ColorApiVersion {
    uint16_t major;
    uint16_t minor;
    uint32_t flags;
};

static_assert(std::is_standard_layout_v<ColorApiVersion>);
static_assert(std::is_trivially_copyable_v<ColorApiVersion>);
static_assert(sizeof(ColorApiVersion) == 8U);
static_assert(alignof(ColorApiVersion) == 4U);

}  // namespace yasvara::display_color::abi

#endif  // YASVARA_DISPLAY_COLOR_ABI_H_
