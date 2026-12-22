// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef __MEMBUF_IMPL_V1_H__
#define __MEMBUF_IMPL_V1_H__

#include <errno.h>

#include "include/membuf_wrapper.h"

class MemBufImplV1 : public MemBuf {
 public:
  static MemBuf *GetInstance();

  int Init();
  void Deinit();

  int TransferHeap(const UsageHints &hints, uint32_t size, int *heap_fd) override;
  void ReturnHeap(int heap_fd) override;
  int Export(int buf_fd, int *export_fd, int64_t *memparcel_hdl) override;
  int Import(int64_t memparcel_hdl, int *import_fd) override;

  int Export(int /*buf_fd*/, const VmParams & /*vm_params*/, bool /*share*/,
             int64_t * /*memparcel_hdl*/) override {
    return -EOPNOTSUPP;
  }

  int Import(int64_t /*memparcel_hdl*/, const VmParams & /*vm_params*/,
             int * /*import_fd*/) override {
    return -EOPNOTSUPP;
  }

  int MemorySizeHint(uint64_t /*size*/, const std::string & /*name*/) override {
    return -EOPNOTSUPP;
  }

  ~MemBufImplV1() override { Deinit(); }

  static MemBuf *mem_buf_;

 private:
  int mem_buf_fd_ = -1;
};

#endif  // __MEMBUF_IMPL_V1_H__
