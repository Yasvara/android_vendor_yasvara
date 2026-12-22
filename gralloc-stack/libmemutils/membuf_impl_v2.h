// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef __MEMBUF_IMPL_V2_H__
#define __MEMBUF_IMPL_V2_H__

#include <bitset>
#include <cstdint>
#include <memory>
#include <string>

#include <vmmem.h>

#include "include/membuf_wrapper.h"

class MemBufImplV2 : public MemBuf {
 public:
  static MemBuf *GetInstance();

  int Init();

  int TransferHeap(const UsageHints &hints, uint32_t size, int *heap_fd) override;
  void ReturnHeap(int heap_fd) override;
  int Export(int buf_fd, int *export_fd, int64_t *memparcel_hdl) override;
  int Import(int64_t memparcel_hdl, int *import_fd) override;
  int Export(int buf_fd, const VmParams &vm_params, bool share,
             int64_t *memparcel_hdl) override;
  int Import(int64_t memparcel_hdl, const VmParams &vm_params, int *import_fd) override;
  int MemorySizeHint(uint64_t size, const std::string &name) override;

  ~MemBufImplV2() override = default;

  // Virtual helpers matching SM8735 MemBufImplV2 vtable layout.
  virtual int GetVmString(VmType vm_type, std::string *vm_name);
  virtual uint32_t GetVmMemPermission(std::bitset<kVmPermissionMax> perm);

  static MemBuf *mem_buf_;
  static std::unique_ptr<VmMem> vm_mem_;
};

#endif  // __MEMBUF_IMPL_V2_H__
