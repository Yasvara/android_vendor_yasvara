// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Thin C++ ABI shim for libqspm-mem-utils-vendor.so (POCO F7 / SM8735).
// Matches exact Itanium C++ ABI mangled exports and ParcelableMemory layout
// verified against vendor/lib64/libqspm-mem-utils-vendor.so.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <errno.h>
#include <string>
#include <syslog.h>

#include "yasvara_qspm_mem_utils_rs.h"

namespace aidl {
namespace vendor {
namespace qti {
namespace qspmhal {

struct ParcelableMemory {
  uint64_t size;
  int32_t prot;
  int32_t fd;
  uint64_t offset;
  std::string name;
};

static_assert(offsetof(ParcelableMemory, size) == 0x00, "ParcelableMemory::size offset mismatch");
static_assert(offsetof(ParcelableMemory, prot) == 0x08, "ParcelableMemory::prot offset mismatch");
static_assert(offsetof(ParcelableMemory, fd) == 0x0c, "ParcelableMemory::fd offset mismatch");
static_assert(offsetof(ParcelableMemory, offset) == 0x10, "ParcelableMemory::offset offset mismatch");
static_assert(offsetof(ParcelableMemory, name) == 0x18, "ParcelableMemory::name offset mismatch");

}  // namespace qspmhal
}  // namespace qti
}  // namespace vendor
}  // namespace aidl

using aidl::vendor::qti::qspmhal::ParcelableMemory;

__attribute__((visibility("default"))) int allocMem(ParcelableMemory& mem, unsigned int size,
                                                    std::string& err) {
  YasQspmMemView view{mem.size, mem.prot, mem.fd, mem.offset};
  int old_fd = -1;
  uint8_t close_failed = 0;
  const int rc = yas_qspm_alloc_mem(&view, mem.name.c_str(), size, &old_fd, &close_failed);
  if (close_failed) {
    syslog(LOG_ERR, "Could not close FD %d: %s", old_fd, strerror(errno));
  }
  mem.fd = view.fd;
  if (rc != 0) {
    err = "failed to allocate memory";
    return rc;
  }
  mem.size = view.size;
  return 0;
}

__attribute__((visibility("default"))) int freeMem(const ParcelableMemory& mem, std::string& err) {
  const int rc = yas_qspm_free_mem(mem.fd);
  if (rc != 0) {
    err = "couldn't free ashmem: ";
    err.append(strerror(errno));
    return rc;
  }
  return 0;
}

__attribute__((visibility("default"))) void* mapMem(const ParcelableMemory& mem, std::string& err) {
  const YasQspmMemView view{mem.size, mem.prot, mem.fd, mem.offset};
  void* ptr = yas_qspm_map_mem(&view);
  if (!ptr) {
    err = "failed to map mem: ";
    err.append(strerror(errno));
    return nullptr;
  }
  return ptr;
}

__attribute__((visibility("default"))) int unmapMem(const ParcelableMemory& mem, void* ptr,
                                                    std::string& err) {
  const int rc = yas_qspm_unmap_mem(ptr, mem.size);
  if (rc != 0) {
    err = "Failed to unmap shared memory: ";
    err.append(strerror(errno));
    return rc;
  }
  return 0;
}
