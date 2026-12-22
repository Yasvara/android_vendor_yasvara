// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
// Clean-room ABI-locked header matching SM8735 / SM8750 libmemutils.so.

#ifndef __MEMBUF_WRAPPER_H__
#define __MEMBUF_WRAPPER_H__

#include <bitset>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>

using std::mutex;

struct UsageHints {
  union {
    struct {
      uint32_t trusted_ui : 1;
      uint32_t tui_demura : 2;
    };
    uint64_t hints;
  };
};

enum VmType {
  kVmTypePrimary = 0,
  kVmTypeTrusted = 1,
  kVmTypeCpPixel = 2,
  kVmTypeMax = 3,
};

enum VmPermission {
  kVmPermissionRead = 0,
  kVmPermissionWrite = 1,
  kVmPermissionExecute = 2,
  kVmPermissionMax = 3,
};

typedef std::map<VmType, std::bitset<kVmPermissionMax>> VmParams;

class MemBuf {
 public:
  virtual int TransferHeap(const UsageHints &hints, uint32_t size, int *heap_fd) = 0;
  virtual void ReturnHeap(int heap_fd) = 0;
  virtual int Export(int buf_fd, int *export_fd, int64_t *memparcel_hdl) = 0;
  virtual int Import(int64_t memparcel_hdl, int *import_fd) = 0;
  virtual int Export(int buf_fd, const VmParams &vm_params, bool share,
                     int64_t *memparcel_hdl) = 0;
  virtual int Import(int64_t memparcel_hdl, const VmParams &vm_params, int *import_fd) = 0;
  virtual int MemorySizeHint(uint64_t size, const std::string &name) = 0;
  virtual ~MemBuf() {}

  static int GetInstance(MemBuf **mem_buf_hnd);
  static void PutInstance();
};

#endif  // __MEMBUF_WRAPPER_H__
