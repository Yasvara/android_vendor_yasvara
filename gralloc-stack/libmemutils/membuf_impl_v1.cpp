// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define __CLASS__ "MemBufImplV1"

#include "membuf_impl_v1.h"

#include <debug_handler.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/ioctl.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace {

constexpr char kMemBufDevicePath[] = "/dev/membuf";

// ABI-exact 72-byte (0x48) payload matching ioctl 0xc0484d00 observed in
// SM8735 vendor/lib64/libmemutils.so (MemBufImplV1::TransferHeap).
struct MemBufAclEntry {
  uint32_t vmid;
  uint32_t perms;
};

struct MemBufAllocationData {
  uint64_t size;            // offset 0x00
  uint64_t acl_list;        // offset 0x08 (pointer to MemBufAclEntry[])
  uint64_t nr_acl_entries;  // offset 0x10
  uint64_t src_data;        // offset 0x18 (pointer to uint32_t src_heap_id)
  uint32_t dst_mem_type;    // offset 0x20
  int32_t mem_buf_fd;       // offset 0x24 (out)
  uint64_t dst_data;        // offset 0x28 (pointer to uint32_t dst_heap_id)
  uint64_t reserved[3];     // offset 0x30..0x47 (zeroed)
};

static_assert(sizeof(MemBufAllocationData) == 0x48,
              "MemBufAllocationData must be 72 bytes to match ioctl 0xc0484d00");

constexpr unsigned long kMemBufIocAlloc =
    _IOWR('M', 0x00, MemBufAllocationData);  // 0xc0484d00
constexpr uint32_t kAclVmidTrusted = 1;
constexpr uint32_t kAclPermRw = 3;
constexpr uint32_t kSrcHeapId = 0x800;    // 2048
constexpr uint32_t kDstHeapId = 0x10000;  // 65536

}  // namespace

MemBuf *MemBufImplV1::mem_buf_ = nullptr;

MemBuf *MemBufImplV1::GetInstance() {
  auto *impl = new MemBufImplV1();
  mem_buf_ = impl;
  int ret = impl->Init();
  if (ret != 0) {
    DLOGE("Init failed!! %d", ret);
    delete mem_buf_;
    mem_buf_ = nullptr;
    return nullptr;
  }
  return mem_buf_;
}

int MemBufImplV1::Init() {
  mem_buf_fd_ = open(kMemBufDevicePath, O_RDONLY | O_CLOEXEC);
  if (mem_buf_fd_ < 0) {
    DLOGE("Mem buf device  open fails!!");
    return -EINVAL;
  }
  return 0;
}

void MemBufImplV1::Deinit() {
  if (mem_buf_fd_ != -1) {
    close(mem_buf_fd_);
    mem_buf_fd_ = -1;
  }
}

int MemBufImplV1::TransferHeap(const UsageHints &hints, uint32_t size, int *heap_fd) {
  if (!heap_fd) {
    return -EINVAL;
  }
  if (!hints.trusted_ui) {
    DLOGE("Invalid usage hints %x", static_cast<unsigned int>(hints.hints));
    return -EINVAL;
  }

  MemBufAclEntry acl = {kAclVmidTrusted, kAclPermRw};
  uint32_t src_heap_id = kSrcHeapId;
  uint32_t dst_heap_id = kDstHeapId;

  MemBufAllocationData alloc_data = {};
  alloc_data.size = size;
  alloc_data.acl_list = reinterpret_cast<uint64_t>(&acl);
  alloc_data.nr_acl_entries = 1;
  alloc_data.src_data = reinterpret_cast<uint64_t>(&src_heap_id);
  alloc_data.dst_mem_type = 0;
  alloc_data.mem_buf_fd = 0;
  alloc_data.dst_data = reinterpret_cast<uint64_t>(&dst_heap_id);

  int ret = ioctl(mem_buf_fd_, kMemBufIocAlloc, &alloc_data);
  if (ret < 0) {
    DLOGE("membuf allocation failed rc: %d", ret);
    return ret;
  }

  *heap_fd = alloc_data.mem_buf_fd;
  return 0;
}

void MemBufImplV1::ReturnHeap(int heap_fd) {
  if (heap_fd > 0) {
    close(heap_fd);
  }
}

int MemBufImplV1::Export(int /*buf_fd*/, int * /*export_fd*/, int64_t * /*memparcel_hdl*/) {
  DLOGE("No support for MEM_BUF_IOC_EXPORT");
  return -EOPNOTSUPP;
}

int MemBufImplV1::Import(int64_t /*memparcel_hdl*/, int * /*import_fd*/) {
  DLOGE("No support for MEM_BUF_IOC_IMPORT");
  return -EOPNOTSUPP;
}
