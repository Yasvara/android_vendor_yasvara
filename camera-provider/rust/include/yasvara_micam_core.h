// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Inline FPSChecker storage (1024 bytes <= stock 1188 bytes).
typedef struct __attribute__((aligned(16))) YasvaraFpsState {
    int64_t last_timestamp_ns;
    int64_t expected_duration_ns;
    uint64_t total_drops;
    int32_t camera_id;
    int32_t stream_id;
    int32_t app_module;
    uint32_t skip_frames;
    uint32_t initialized;
    uint32_t _pad[3];
    uint32_t capture_ring[240];
} YasvaraFpsState;

// Cache-line isolated LSE atomic Lazy HAL state.
typedef struct __attribute__((aligned(64))) YasvaraLazyState {
    uint64_t packed;
} YasvaraLazyState;

// NEON + ARMv8 CRC32C hot-path kernels
int32_t yasvara_micam_find_meta_tag_neon(const uint32_t* tags, size_t len, uint32_t needle);
int32_t yasvara_micam_bufcache_find_neon(const int64_t* ids, size_t len, int64_t needle);
void yasvara_micam_memcpy_neon(uint8_t* dst, const uint8_t* src, size_t len);
uint32_t yasvara_micam_crc32c(const uint8_t* data, size_t len, uint32_t init);

// FPSChecker Rust core
void yasvara_micam_fps_init(YasvaraFpsState* state, int32_t camera_id, int32_t stream_id,
                            int32_t app_module, float default_fps);
void yasvara_micam_fps_mark_capture(YasvaraFpsState* state, uint32_t frame_number);
void yasvara_micam_fps_update_duration(YasvaraFpsState* state, int64_t duration_ns);
void yasvara_micam_fps_skip(YasvaraFpsState* state);
uint32_t yasvara_micam_fps_check_drop(YasvaraFpsState* state, uint32_t frame_number,
                                      int64_t now_ns);

// Lock-free LSE Lazy HAL controller & NEON service-name matcher
void yasvara_micam_lazy_init(YasvaraLazyState* state);
uint64_t yasvara_micam_lazy_on_clients_changed(const YasvaraLazyState* state, bool has_clients);
uint64_t yasvara_micam_lazy_snapshot(const YasvaraLazyState* state);
bool yasvara_micam_lazy_should_exit(const YasvaraLazyState* state, uint64_t observed_packed);
bool yasvara_micam_is_lazy_service_name_neon(const uint8_t* instance, size_t len);

// 64-byte boot-scoped hardware EEPROM cache header & ARMv8 CRC32C/NEON validator
typedef struct __attribute__((aligned(16))) YasvaraEepromHeader {
    uint8_t magic[4];
    uint32_t version;
    uint32_t payload_size;
    uint32_t payload_crc32c;
    uint8_t boot_id[36];
    uint32_t num_maps;
    uint32_t header_crc32c;
    uint32_t _pad;
} YasvaraEepromHeader;

bool yasvara_micam_eeprom_build_header(YasvaraEepromHeader* out_hdr, const uint8_t* boot_id_36,
                                       uint32_t num_maps, const uint8_t* payload,
                                       size_t payload_len);
uint32_t yasvara_micam_eeprom_validate_image(const uint8_t* file_buf, size_t file_len,
                                             const uint8_t* expected_boot_id_36,
                                             uint32_t expected_num_maps);

#ifdef __cplusplus
}  // extern "C"
#endif
