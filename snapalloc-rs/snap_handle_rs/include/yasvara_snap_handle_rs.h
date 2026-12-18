// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_SNAP_HANDLE_RS_H_
#define YASVARA_SNAP_HANDLE_RS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Handle validation error codes (negative on failure; >= 1 returns view count N).
#define YAS_SNAP_HANDLE_ERR_NULL (-1)
#define YAS_SNAP_HANDLE_ERR_BAD_MAGIC (-2)
#define YAS_SNAP_HANDLE_ERR_BAD_FDS (-3)
#define YAS_SNAP_HANDLE_ERR_BAD_INTS (-4)
#define YAS_SNAP_HANDLE_ERR_BOUNDS (-5)
#define YAS_SNAP_HANDLE_ERR_BAD_FD_VALUE (-6)
#define YAS_SNAP_HANDLE_ERR_BAD_SIZE (-7)

// Format trait & classification bitflags.
#define YAS_SNAP_FMT_RGB (1u << 0)
#define YAS_SNAP_FMT_YUV (1u << 1)
#define YAS_SNAP_FMT_TILE_RENDERED (1u << 2)
#define YAS_SNAP_FMT_GPU_DEPTH_STENCIL (1u << 3)
#define YAS_SNAP_FMT_ASTC (1u << 4)
#define YAS_SNAP_FMT_UBWC_SUPPORTED (1u << 5)
#define YAS_SNAP_FMT_WIDTH_EVEN (1u << 6)
#define YAS_SNAP_FMT_HEIGHT_EVEN (1u << 7)
#define YAS_SNAP_FMT_TEN_BIT (1u << 8)
#define YAS_SNAP_FMT_FP16 (1u << 9)
#define YAS_SNAP_FMT_COMPRESSED (1u << 10)
#define YAS_SNAP_FMT_IN_TRAITS_MAP (1u << 11)

// Chroma subsampling codes.
#define YAS_SNAP_SUBSAMPLING_NONE 0u
#define YAS_SNAP_SUBSAMPLING_420 1u
#define YAS_SNAP_SUBSAMPLING_422 2u
#define YAS_SNAP_SUBSAMPLING_444 3u

// Semantic usage classification bitflags.
#define YAS_SNAP_USAGE_CPU_READ (1u << 0)
#define YAS_SNAP_USAGE_CPU_WRITE (1u << 1)
#define YAS_SNAP_USAGE_GPU_TEXTURE (1u << 2)
#define YAS_SNAP_USAGE_GPU_RENDER_TARGET (1u << 3)
#define YAS_SNAP_USAGE_COMPOSER_OVERLAY (1u << 4)
#define YAS_SNAP_USAGE_COMPOSER_CLIENT (1u << 5)
#define YAS_SNAP_USAGE_PROTECTED (1u << 6)
#define YAS_SNAP_USAGE_VIDEO_ENCODER (1u << 7)
#define YAS_SNAP_USAGE_VIDEO_DECODER (1u << 8)
#define YAS_SNAP_USAGE_CAMERA_OUTPUT (1u << 9)
#define YAS_SNAP_USAGE_CAMERA_INPUT (1u << 10)
#define YAS_SNAP_USAGE_HW_IMAGE_ENCODER (1u << 11)
#define YAS_SNAP_USAGE_UBWC (1u << 12)
#define YAS_SNAP_USAGE_UNCACHED (1u << 13)
#define YAS_SNAP_USAGE_TEN_BIT (1u << 14)
#define YAS_SNAP_USAGE_SECURE_DISPLAY (1u << 15)
#define YAS_SNAP_USAGE_FRONT_BUFFER (1u << 16)
#define YAS_SNAP_USAGE_UBWC_PI (1u << 17)
#define YAS_SNAP_USAGE_CDSP (1u << 18)
#define YAS_SNAP_USAGE_WFD (1u << 19)
#define YAS_SNAP_USAGE_VIDEO_HW (1u << 20)
#define YAS_SNAP_USAGE_TRUSTED_VM (1u << 21)
#define YAS_SNAP_USAGE_UBWC_4R (1u << 22)
#define YAS_SNAP_USAGE_UBWC_L_2_TO_1 (1u << 23)
#define YAS_SNAP_USAGE_MULTI_VIEW (1u << 24)
#define YAS_SNAP_USAGE_UBWC_L_8_TO_5 (1u << 25)

// ABI-compatible header layout matching `vendor::qti::hardware::display::snapalloc::SnapHandle`.
struct YasSnapHandleHeader {
  int32_t version;
  int32_t num_fds;
  int32_t num_ints;
};

// Descriptor of handle fields for full validation and CRC32C fingerprinting.
struct YasSnapHandleSanity {
  int32_t fd;
  int32_t fd_metadata;
  int32_t aligned_width_in_bytes;
  int32_t aligned_width_in_pixels;
  int32_t aligned_height;
  int32_t unaligned_width;
  int32_t unaligned_height;
  uint32_t format;
  uint32_t layer_count;
  uint32_t size;
  uint32_t reserved_size;
  uint32_t custom_content_md_reserved_size;
  uint64_t id;
  uint64_t usage;
  uint64_t pixel_format_modifier;
};

// ABI-compatible layout matching `vendor_qti_hardware_display_common_KeyValuePair`.
struct YasSnapKeyValuePair {
  char key[256];
  uint64_t value;
};

// O(1) format classification result.
struct YasSnapFormatInfo {
  uint32_t format;
  uint16_t flags;
  uint8_t subsampling;
  uint8_t bpp_bits;
};

// --- Handle validation, view resolution & NEON header/properties helpers ---

int32_t yas_snap_handle_validate_header(const struct YasSnapHandleHeader *hdr,
                                        int32_t expected_version,
                                        int32_t expected_fds_per_view,
                                        int32_t expected_ints_per_view,
                                        bool check_version);

int32_t yas_snap_handle_validate_full(const struct YasSnapHandleHeader *hdr,
                                      int32_t expected_version,
                                      int32_t expected_fds_per_view,
                                      int32_t expected_ints_per_view,
                                      const struct YasSnapHandleSanity *sanity);

int32_t yas_snap_handle_get_n(int32_t num_fds, int32_t fds_per_view);

int32_t yas_snap_handle_resolve_view(int32_t num_fds, int32_t fds_per_view, uint32_t view_mask);

bool yas_snap_handle_init_header(struct YasSnapHandleHeader *hdr, int32_t version, int32_t num_fds,
                                 int32_t num_ints);

void yas_snap_handle_copy_neon(void *dst, const void *src, size_t len);

void yas_snap_handle_zero_neon(void *dst, size_t len);

// --- HW CRC32C fingerprinting & hashing ---

uint32_t yas_snap_crc32c(uint32_t seed, const uint8_t *data, size_t len);

uint64_t yas_snap_handle_fingerprint(const struct YasSnapHandleHeader *hdr,
                                     const struct YasSnapHandleSanity *sanity);

size_t yas_snap_hash_format_descriptor(uint32_t format, uint32_t modifier);

// --- O(1) format classification & constraint checks ---

bool yas_snap_format_classify(uint32_t format, struct YasSnapFormatInfo *out);

bool yas_snap_format_lookup_traits(uint32_t format, uint16_t *out_flags);

// Tri-state return for SnapUtils.cpp parity: 1 = true, 0 = false, -1 = format not in traits map.
int32_t yas_snap_format_is_ubwc_supported(uint32_t format);
int32_t yas_snap_format_is_tile_rendered(uint32_t format);
int32_t yas_snap_format_is_astc(uint32_t format);
int32_t yas_snap_format_is_rgb(uint32_t format);
int32_t yas_snap_format_is_yuv(uint32_t format);
int32_t yas_snap_format_is_gpu_depth_stencil(uint32_t format);

bool yas_snap_format_is_10bit(uint32_t format);
bool yas_snap_format_is_fp16(uint32_t format);
bool yas_snap_format_is_compressed(uint32_t format);
uint8_t yas_snap_format_bpp_bits(uint32_t format);
uint8_t yas_snap_format_subsampling(uint32_t format);

// Tri-state return: 1 = valid, 0 = odd dimension rejected, -1 = format not in traits map.
int32_t yas_snap_check_width_constraints(uint32_t format, int32_t width);
int32_t yas_snap_check_height_constraints(uint32_t format, int32_t height);

// --- Usage flag mapping & descriptor options ---

bool yas_snap_usage_cpu_can_read(uint64_t usage);
bool yas_snap_usage_cpu_can_write(uint64_t usage);
bool yas_snap_usage_cpu_can_access(uint64_t usage);
uint32_t yas_snap_usage_classify(uint64_t usage);
uint32_t yas_snap_usage_to_priv_flags(uint64_t usage, uint32_t format, bool ubwc_enabled);

uint64_t yas_snap_find_pixel_format_modifier(const struct YasSnapKeyValuePair *opts, size_t count);

#ifdef __cplusplus
}
#endif

#endif  // YASVARA_SNAP_HANDLE_RS_H_
