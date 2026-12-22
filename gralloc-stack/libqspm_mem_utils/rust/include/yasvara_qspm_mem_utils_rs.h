// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct YasQspmMemView {
  uint64_t size;
  int32_t prot;
  int32_t fd;
  uint64_t offset;
} YasQspmMemView;

int yas_qspm_alloc_mem(YasQspmMemView* view, const char* name, uint32_t size,
                       int* out_old_fd, uint8_t* out_old_close_failed);
int yas_qspm_free_mem(int fd);
void* yas_qspm_map_mem(const YasQspmMemView* view);
int yas_qspm_unmap_mem(void* ptr, uint64_t size);

#ifdef __cplusplus
}
#endif
