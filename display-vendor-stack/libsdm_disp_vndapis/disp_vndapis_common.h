// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <binder/Parcel.h>
#include <utils/RefBase.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <unistd.h>

// Exact struct name in global namespace for ABI mangled symbol parity:
// _Z31DisplayAPIFileDescriptorHandlerj38disp_api_get_frame_buffer_pixels_inputPi
struct disp_api_get_frame_buffer_pixels_input {
  uint64_t handle;
  uint32_t disp_id;
  uint32_t reserved;
};

int32_t DisplayAPIFileDescriptorHandler(
    unsigned int disp_id,
    disp_api_get_frame_buffer_pixels_input input,
    int* out_fd);

namespace yasvara::disp_vndapis {

constexpr int32_t kErrFault = -EFAULT;       // -14
constexpr int32_t kErrInvalid = -EINVAL;     // -22
constexpr int32_t kErrNotSupported = -ENOTSUP;
constexpr uint32_t kQdcmSvcCmdsTx = 24;      // IQService::QDCM_SVC_CMDS (0x18)
constexpr size_t kMaxPayloadBytes = 16u * 1024u * 1024u;

class UniqueFd {
 public:
  UniqueFd() noexcept = default;
  explicit UniqueFd(int fd) noexcept : fd_(fd) {}
  ~UniqueFd() { Reset(); }

  UniqueFd(const UniqueFd&) = delete;
  UniqueFd& operator=(const UniqueFd&) = delete;
  UniqueFd(UniqueFd&& o) noexcept : fd_(o.Release()) {}
  UniqueFd& operator=(UniqueFd&& o) noexcept {
    if (this != &o) Reset(o.Release());
    return *this;
  }

  int get() const noexcept { return fd_; }
  int Release() noexcept {
    const int tmp = fd_;
    fd_ = -1;
    return tmp;
  }
  void Reset(int new_fd = -1) noexcept {
    if (fd_ >= 0) ::close(fd_);
    fd_ = new_fd;
  }

 private:
  int fd_ = -1;
};

inline bool IsValidPayloadRange(const void* ptr, size_t size) noexcept {
  if (size == 0) return true;
  if (ptr == nullptr) return false;
  if (size > kMaxPayloadBytes) return false;
  return size <= static_cast<size_t>(std::numeric_limits<int32_t>::max());
}

int32_t DispatchQdcmCommand(uint32_t disp_id,
                            const void* in_data,
                            size_t in_size,
                            void* out_data,
                            size_t out_size,
                            const char* caller_name);

int32_t DispatchQdcmCommandFd(uint32_t disp_id,
                              const void* in_data,
                              size_t in_size,
                              int* out_fd,
                              const char* caller_name);

}  // namespace yasvara::disp_vndapis
