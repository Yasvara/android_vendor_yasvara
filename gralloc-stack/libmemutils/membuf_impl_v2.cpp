// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define __CLASS__ "MemBufImplV2"

#include "membuf_impl_v2.h"

#include <debug_handler.h>
#include <errno.h>
#include <inttypes.h>
#include <unistd.h>

#include <string>

namespace {

constexpr char kPrimaryVmName[] = "qcom,hlos";
constexpr char kTrustedVmName[] = "qcom,trusted_vm";
constexpr char kCpPixelVmName[] = "qcom,cp_pixel";
constexpr char kSrcHeapSystem[] = "qcom,system";
constexpr char kDstHeapTui[] = "qcom,tui";
constexpr char kDstHeapTuiDemura[] = "qcom,tui_demura";

}  // namespace

MemBuf *MemBufImplV2::mem_buf_ = nullptr;
std::unique_ptr<VmMem> MemBufImplV2::vm_mem_ = nullptr;

MemBuf *MemBufImplV2::GetInstance() {
  auto *impl = new MemBufImplV2();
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

int MemBufImplV2::Init() {
  vm_mem_ = VmMem::CreateVmMem();
  if (!vm_mem_) {
    DLOGE("Create Vm memory failed");
    return -ENOMEM;
  }
  return 0;
}

int MemBufImplV2::TransferHeap(const UsageHints &hints, uint32_t size, int *heap_fd) {
  if (!heap_fd) {
    return -EINVAL;
  }

  std::string src_heap;
  std::string dst_heap;
  if (hints.trusted_ui) {
    src_heap = kSrcHeapSystem;
    dst_heap = kDstHeapTui;
  } else if (hints.tui_demura) {
    src_heap = kSrcHeapSystem;
    dst_heap = kDstHeapTuiDemura;
  } else {
    DLOGE("Invalid usage hints %x", static_cast<unsigned int>(hints.hints));
    return -EINVAL;
  }

  VmHandle trusted_vm = vm_mem_->FindVmByName(kTrustedVmName);
  if (trusted_vm < 0) {
    DLOGE("Unable to find trusted vm");
    return -ENOENT;
  }

  VmPerm perm = {{trusted_vm, VMMEM_READ | VMMEM_WRITE}};
  int fd = vm_mem_->RemoteAllocDmabuf(size, perm, src_heap, dst_heap);
  if (fd < 0) {
    DLOGE("Remote alloc dma buf failed with fd %d", fd);
    return -EINVAL;
  }

  *heap_fd = fd;
  return 0;
}

void MemBufImplV2::ReturnHeap(int heap_fd) {
  if (heap_fd > 0) {
    close(heap_fd);
  }
}

int MemBufImplV2::Export(int buf_fd, int *export_fd, int64_t *memparcel_hdl) {
  if (buf_fd < 0 || !export_fd || !memparcel_hdl) {
    return -EINVAL;
  }

  DLOGI("Input buffer fd to be exported %d", buf_fd);

  VmHandle trusted_vm = vm_mem_->FindVmByName(kTrustedVmName);
  if (trusted_vm < 0) {
    DLOGE("Unable to find trusted vm");
    return -ENOENT;
  }

  VmPerm perm = {{trusted_vm, VMMEM_READ | VMMEM_WRITE}};
  int ret = vm_mem_->LendDmabuf(buf_fd, perm, memparcel_hdl);
  if (ret != 0) {
    DLOGE("Lend Dma buffer failed with ret %d", ret);
    return ret;
  }

  *export_fd = dup(buf_fd);
  DLOGI("export fd: %d handle: %lu", *export_fd, static_cast<unsigned long>(*memparcel_hdl));
  return 0;
}

int MemBufImplV2::Import(int64_t memparcel_hdl, int *import_fd) {
  if (memparcel_hdl < 0 || !import_fd) {
    return -EINVAL;
  }

  VmHandle primary_vm = vm_mem_->FindVmByName(kPrimaryVmName);
  if (primary_vm < 0) {
    DLOGE("Unable to find primary vm");
    return -ENOENT;
  }

  VmHandle trusted_vm = vm_mem_->FindVmByName(kTrustedVmName);
  if (trusted_vm < 0) {
    DLOGE("Unable to find trusted vm");
    return -ENOENT;
  }

  VmPerm perm = {{trusted_vm, VMMEM_READ | VMMEM_WRITE}};
  DLOGI("Input memparcel_hdl to be imported %d", static_cast<int>(memparcel_hdl));

  int fd = vm_mem_->RetrieveDmabuf(primary_vm, perm, memparcel_hdl);
  if (fd < 0) {
    DLOGE("Vm Mem import buffer failed with fd %d", fd);
    return -EINVAL;
  }

  DLOGI("import fd: %d", fd);
  *import_fd = fd;
  return 0;
}

int MemBufImplV2::Export(int buf_fd, const VmParams &vm_params, bool share,
                         int64_t *memparcel_hdl) {
  if (buf_fd < 0 || !memparcel_hdl) {
    return -EINVAL;
  }

  DLOGI("Input buffer fd to be exported %d", buf_fd);
  *memparcel_hdl = -1;

  VmPerm perm_list;
  for (const auto &entry : vm_params) {
    std::string vm_name;
    if (GetVmString(entry.first, &vm_name) != 0) {
      continue;
    }

    VmHandle handle = vm_mem_->FindVmByName(vm_name);
    if (handle < 0) {
      DLOGE("Unable to find %s", vm_name.c_str());
      return -ENOENT;
    }

    perm_list.emplace_back(handle, GetVmMemPermission(entry.second));
  }

  if (perm_list.empty()) {
    return 0;
  }

  int ret = 0;
  if (share) {
    ret = vm_mem_->ShareDmabuf(buf_fd, perm_list, memparcel_hdl);
    if (ret != 0) {
      DLOGE("Share Dma buffer failed with ret %d", ret);
      return ret;
    }
  } else {
    ret = vm_mem_->LendDmabuf(buf_fd, perm_list, memparcel_hdl);
    if (ret != 0) {
      DLOGE("Vm Mem export buffer failed with ret %d", ret);
      return ret;
    }
  }

  DLOGI("mem_handle: %lu", static_cast<unsigned long>(*memparcel_hdl));
  return 0;
}

int MemBufImplV2::Import(int64_t memparcel_hdl, const VmParams &vm_params, int *import_fd) {
  if (memparcel_hdl < 0 || !import_fd) {
    return -EINVAL;
  }

  VmPerm perm_list;
  for (const auto &entry : vm_params) {
    std::string vm_name;
    if (GetVmString(entry.first, &vm_name) != 0) {
      continue;
    }

    VmHandle handle = vm_mem_->FindVmByName(vm_name);
    if (handle < 0) {
      DLOGE("Unable to find %s", vm_name.c_str());
      return -ENOENT;
    }

    perm_list.emplace_back(handle, GetVmMemPermission(entry.second));
  }

  if (perm_list.empty()) {
    return 0;
  }

  VmHandle primary_vm = vm_mem_->FindVmByName(kPrimaryVmName);
  if (primary_vm < 0) {
    DLOGE("Unable to find primary vm");
    return -ENOENT;
  }

  int fd = vm_mem_->RetrieveDmabuf(primary_vm, perm_list, memparcel_hdl);
  if (fd < 0) {
    DLOGE("Vm Mem import buffer failed with fd %d", fd);
    return -EINVAL;
  }

  *import_fd = fd;
  return 0;
}

int MemBufImplV2::MemorySizeHint(uint64_t /*size*/, const std::string & /*name*/) {
  DLOGW("MemorySizeHint is not supported on this target, psi daemon is used to allocate memory!");
  return -EOPNOTSUPP;
}

int MemBufImplV2::GetVmString(VmType vm_type, std::string *vm_name) {
  switch (vm_type) {
    case kVmTypePrimary:
      *vm_name = kPrimaryVmName;
      return 0;
    case kVmTypeTrusted:
      *vm_name = kTrustedVmName;
      return 0;
    case kVmTypeCpPixel:
      *vm_name = kCpPixelVmName;
      return 0;
    default:
      return -EINVAL;
  }
}

uint32_t MemBufImplV2::GetVmMemPermission(std::bitset<kVmPermissionMax> perm) {
  return static_cast<uint32_t>(perm.to_ulong() & 0x7UL);
}
