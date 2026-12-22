// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Shared ABI verification header for Yasvara OS 17 gralloc-stack on Poco F7
// (onyx / SM8735, ARMv9.2-A, NO SVE/SVE2).

#ifndef YASVARA_GRALLOC_ABI_H_
#define YASVARA_GRALLOC_ABI_H_

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include <cutils/native_handle.h>
#include <QtiGrallocMetadata.h>
#include <QtiGrallocPriv.h>

#ifdef __has_include
#if __has_include(<android/hardware/graphics/mapper/IMapper.h>)
#include <android/hardware/graphics/mapper/IMapper.h>
#define YASVARA_HAS_AIMAPPER_V5_HEADER 1
#endif
#endif

namespace yasvara::gralloc::abi {

// Required compile-time feature gates to match stock onyx private_handle_t (124 B).
#ifndef GRALLOC_HANDLE_HAS_RESERVED_SIZE
#error "GRALLOC_HANDLE_HAS_RESERVED_SIZE must be defined for onyx ABI parity (124 B)"
#endif
#ifndef GRALLOC_HANDLE_HAS_CUSTOM_CONTENT_MD_RESERVED_SIZE
#error "GRALLOC_HANDLE_HAS_CUSTOM_CONTENT_MD_RESERVED_SIZE must be defined for onyx ABI parity (124 B)"
#endif
#ifndef GRALLOC_HANDLE_HAS_UBWCP_FORMAT
#error "GRALLOC_HANDLE_HAS_UBWCP_FORMAT must be defined for onyx ABI parity (124 B)"
#endif

// -----------------------------------------------------------------------------
// 1. native_handle_t & qtigralloc::private_handle_t invariants (AArch64 LP64)
// -----------------------------------------------------------------------------
static_assert(sizeof(native_handle_t) == 12, "native_handle_t size mismatch");
static_assert(qtigralloc::private_handle_t::kNumFds == 2, "kNumFds must be 2");
static_assert(qtigralloc::private_handle_t::kMagic == 'gmsm', "kMagic must be 'gmsm'");
static_assert(sizeof(qtigralloc::private_handle_t) == 124,
              "private_handle_t must be exactly 124 B for stock onyx IPC parity");
static_assert(((sizeof(qtigralloc::private_handle_t) - sizeof(native_handle_t)) / sizeof(int)) -
                      qtigralloc::private_handle_t::kNumFds ==
                  26,
              "private_handle_t::NumInts() must be 26 (12 + (2+26)*4 = 124)");

static_assert(offsetof(qtigralloc::private_handle_t, fd) == 12);
static_assert(offsetof(qtigralloc::private_handle_t, fd_metadata) == 16);
static_assert(offsetof(qtigralloc::private_handle_t, magic) == 20);
static_assert(offsetof(qtigralloc::private_handle_t, flags) == 24);
static_assert(offsetof(qtigralloc::private_handle_t, width) == 28);
static_assert(offsetof(qtigralloc::private_handle_t, height) == 32);
static_assert(offsetof(qtigralloc::private_handle_t, unaligned_width) == 36);
static_assert(offsetof(qtigralloc::private_handle_t, unaligned_height) == 40);
static_assert(offsetof(qtigralloc::private_handle_t, format) == 44);
static_assert(offsetof(qtigralloc::private_handle_t, buffer_type) == 48);
static_assert(offsetof(qtigralloc::private_handle_t, layer_count) == 52);
static_assert(offsetof(qtigralloc::private_handle_t, id) == 56);
static_assert(offsetof(qtigralloc::private_handle_t, usage) == 64);
static_assert(offsetof(qtigralloc::private_handle_t, size) == 72);
static_assert(offsetof(qtigralloc::private_handle_t, offset) == 76);
static_assert(offsetof(qtigralloc::private_handle_t, offset_metadata) == 80);
static_assert(offsetof(qtigralloc::private_handle_t, base) == 84);
static_assert(offsetof(qtigralloc::private_handle_t, base_metadata) == 92);
static_assert(offsetof(qtigralloc::private_handle_t, gpuaddr) == 100);
static_assert(offsetof(qtigralloc::private_handle_t, reserved_size) == 108);
static_assert(offsetof(qtigralloc::private_handle_t, custom_content_md_reserved_size) == 112);
static_assert(offsetof(qtigralloc::private_handle_t, linear_size) == 116);
static_assert(offsetof(qtigralloc::private_handle_t, ubwcp_format) == 120);

// -----------------------------------------------------------------------------
// 2. MetaData_t invariants (AArch64 LP64 natural alignment)
// -----------------------------------------------------------------------------
static_assert(sizeof(ColorMetaData) == 2804, "ColorMetaData size drift");
static_assert(sizeof(UBWCStats) == 136, "UBWCStats size drift");
static_assert(sizeof(GraphicsMetadata) == 16388, "GraphicsMetadata size drift");
static_assert(sizeof(VideoHistogramMetadata) == 4168, "VideoHistogramMetadata size drift");
static_assert(sizeof(CVPMetadata) == 1072, "CVPMetadata size drift");
static_assert(sizeof(ReservedRegion) == 4100, "ReservedRegion size drift");
static_assert(sizeof(VideoTimestampInfo) == 16, "VideoTimestampInfo size drift");
static_assert(sizeof(VideoTranscodeStatsMetadata) == 132,
              "VideoTranscodeStatsMetadata size drift");

static_assert(sizeof(MetaData_t) == 30600,
              "MetaData_t must be exactly 30,600 B for stock onyx parity");
static_assert(alignof(MetaData_t) == 8, "MetaData_t alignment must be 8");

static_assert(offsetof(MetaData_t, operation) == 0);
static_assert(offsetof(MetaData_t, vtTimeStamp) == 32);
static_assert(offsetof(MetaData_t, color) == 40);
static_assert(offsetof(MetaData_t, ubwcCRStats) == 2844);
static_assert(offsetof(MetaData_t, isVideoPerfMode) == 3116);
static_assert(offsetof(MetaData_t, graphics_metadata) == 3120);
static_assert(offsetof(MetaData_t, video_histogram_stats) == 19508);
static_assert(offsetof(MetaData_t, cvpMetadata) == 23676);
static_assert(offsetof(MetaData_t, crop) == 24748);
static_assert(offsetof(MetaData_t, blendMode) == 24764);
static_assert(offsetof(MetaData_t, name) == 24768);
static_assert(offsetof(MetaData_t, reservedRegion) == 25024);
static_assert(offsetof(MetaData_t, isStandardMetadataSet) == 29124);
static_assert(offsetof(MetaData_t, isVendorMetadataSet) == 29636);
static_assert(offsetof(MetaData_t, reservedSize) == 30152);
static_assert(offsetof(MetaData_t, videoTsInfo) == 30160);
static_assert(offsetof(MetaData_t, bufferPerm) == 30176);
static_assert(offsetof(MetaData_t, memHandle) == 30184);
static_assert(offsetof(MetaData_t, timedRendering) == 30192);
static_assert(offsetof(MetaData_t, video_transcode_stats) == 30196);
static_assert(offsetof(MetaData_t, videoEarlyNotifyLineCount) == 30328);
static_assert(offsetof(MetaData_t, heapName) == 30332);
static_assert(offsetof(MetaData_t, bufferDequeueDuration) == 30592);

// -----------------------------------------------------------------------------
// 3. AIMapper v5 entry-point / struct invariants
// -----------------------------------------------------------------------------
#ifdef YASVARA_HAS_AIMAPPER_V5_HEADER
static_assert(AIMAPPER_VERSION_5 == 5, "AIMAPPER_VERSION_5 must equal 5");
static_assert(std::is_standard_layout_v<AIMapperV5>,
              "AIMapperV5 must be standard-layout for C ABI");
static_assert(std::is_standard_layout_v<AIMapper>,
              "AIMapper must be standard-layout for C ABI");
static_assert(offsetof(AIMapper, version) == 0,
              "AIMapper::version must sit at offset 0");
#endif

}  // namespace yasvara::gralloc::abi

#endif  // YASVARA_GRALLOC_ABI_H_
