// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include <errno.h>

#include "include/membuf_wrapper.h"
#include "membuf_impl_v1.h"
#include "membuf_impl_v2.h"

int MemBuf::GetInstance(MemBuf **mem_buf_hnd) {
  if (!mem_buf_hnd) {
    return -EINVAL;
  }
  MemBuf *inst = MemBufImplV2::GetInstance();
  if (!inst) {
    inst = MemBufImplV1::GetInstance();
    if (!inst) {
      return -ENOMEM;
    }
  }
  *mem_buf_hnd = inst;
  return 0;
}

void MemBuf::PutInstance() {}

extern "C" int CreateMemBufInterface(MemBuf **mem_buf_hnd) {
  return MemBuf::GetInstance(mem_buf_hnd);
}

extern "C" int DestroyMemBufInterface() {
  MemBuf::PutInstance();
  return 0;
}
