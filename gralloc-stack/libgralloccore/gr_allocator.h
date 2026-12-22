// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#ifndef __GR_ALLOCATOR_H__
#define __GR_ALLOCATOR_H__

#include <memory>
#include <vector>

#include "gr_alloc_interface.h"
#include "gr_buf_descriptor.h"
#include "gr_utils.h"

namespace gralloc {

class Allocator {
 public:
  void SetProperties(gralloc::GrallocProperties props);
  int MapBuffer(void **base, unsigned int size, unsigned int offset, int fd);
  int ImportBuffer(int fd);
  int FreeBuffer(void *base, unsigned int size, unsigned int offset, int fd, int handle);
  int CleanBuffer(void *base, unsigned int size, unsigned int offset, int handle, int op, int fd);
  int AllocateMem(AllocData *data, uint64_t usage, int format);
  bool CheckForBufferSharing(uint32_t num_descriptors,
                             const std::vector<std::shared_ptr<BufferDescriptor>> &descriptors,
                             ssize_t *max_index);
  int SetBufferPermission(int fd, BufferPermission *buffer_perm, int64_t *mem_hdl);

 private:
  bool use_system_heap_for_sensors_ = true;
};

}  // namespace gralloc

#endif  // __GR_ALLOCATOR_H__
