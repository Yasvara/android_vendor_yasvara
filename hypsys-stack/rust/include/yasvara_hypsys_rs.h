// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_HYPSYS_RS_H_
#define YASVARA_HYPSYS_RS_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Status codes returned by the `#![no_std]` Rust core.
#define YAS_HYPSYS_OK 0
#define YAS_HYPSYS_ERR_INVALID_PATH (-1)
#define YAS_HYPSYS_ERR_EMPTY_ARG (-2)
#define YAS_HYPSYS_ERR_SIZE (-22)

// Stock-compatible size limits.
#define YAS_HYPSYS_MAX_PATH 4096u
#define YAS_HYPSYS_MAX_LIST_FILES 1024u
#define YAS_HYPSYS_MAX_READ_BUFFER (512u * 1024u)        // 0x80000 (512 KiB)
#define YAS_HYPSYS_MAX_ASHMEM_SIZE (128u * 1024u * 1024u) // 0x8000000 (128 MiB)

// Joins `dir` and optional `name` into NUL-terminated `out` (matching stock
// `MiSysImpl::handlePath` semantics while guarding against embedded NULs and
// buffer overflow). Rejects `name` starting with '/'.
int32_t yas_hypsys_join_path(const char* dir, size_t dir_len, const char* name, size_t name_len,
                             char* out, size_t out_cap, size_t* out_len);

// Validates that `size` is in `[1, max_bytes]`.
int32_t yas_hypsys_validate_size(int64_t size, int64_t max_bytes);

// Sanitizes a directory mode bitmask (defaults to 0755 when `mode <= 0`).
uint32_t yas_hypsys_sanitize_mode(int32_t mode);

#ifdef __cplusplus
}
#endif

#endif  // YASVARA_HYPSYS_RS_H_
