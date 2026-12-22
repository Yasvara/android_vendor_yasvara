// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#ifndef __GR_ALLOC_INTERFACE_H__
#define __GR_ALLOC_INTERFACE_H__

#include <cstdint>
#include <string>
#include <vector>

#include "QtiGrallocMetadata.h"

namespace gralloc {

enum { CACHE_CLEAN = 0x1, CACHE_INVALIDATE, CACHE_CLEAN_AND_INVALIDATE, CACHE_READ_DONE };

struct AllocData {
  void *base = nullptr;
  int fd = -1;
  int ion_handle = -1;
  unsigned int offset = 0;
  unsigned int size = 0;
  unsigned int align = 1;
  uintptr_t handle = 0;
  bool uncached = false;
  unsigned int flags = 0x0;
  std::string heap_name = "";
  std::vector<std::string> vm_names;
  unsigned int alloc_type = 0x0;
};

class AllocInterface {
 public:
  static AllocInterface *GetInstance();

  virtual int AllocBuffer(AllocData *data) = 0;
  virtual int FreeBuffer(void *base, unsigned int size, unsigned int offset, int fd,
                         int handle) = 0;
  virtual int MapBuffer(void **base, unsigned int size, unsigned int offset, int fd) = 0;
  virtual int CleanBuffer(void *base, unsigned int size, unsigned int offset, int handle, int op,
                          int fd) = 0;
  virtual int ImportBuffer(int fd) = 0;
  virtual int SecureMemPerms(AllocData *data) = 0;
  virtual void GetHeapInfo(uint64_t usage, bool sensor_flag, int format, std::string *heap_name,
                           std::vector<std::string> *vm_names, unsigned int *alloc_type,
                           unsigned int *flags, unsigned int *alloc_size) = 0;
  virtual int SetBufferPermission(int fd, BufferPermission *buffer_perm, int64_t *mem_hdl) = 0;

 protected:
  virtual ~AllocInterface() {}
};

}  // namespace gralloc

#endif  // __GR_ALLOC_INTERFACE_H__
