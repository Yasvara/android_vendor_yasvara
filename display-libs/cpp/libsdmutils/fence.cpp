// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Zero-alloc merged fence name formatting (`libsdmutils.so`).

#include <assert.h>
#include <core/sdm_types.h>
#include <debug_handler.h>
#include <utils/fence.h>

#include <string>
#include <vector>

#include "yasvara_display_rs.h"

#define __CLASS__ "Fence"

namespace sdm {

#define ASSERT_IF_NO_BUFFER_SYNC(x) \
  if (!x) {                         \
    assert(false);                  \
  }

BufferSyncHandler *Fence::g_buffer_sync_handler_ = nullptr;
std::vector<std::weak_ptr<Fence>> Fence::wps_;

Fence::Fence(int fd, const string &name) : fd_(fd), name_(name) {}

Fence::~Fence() {
  close(fd_);
}

void Fence::Set(BufferSyncHandler *buffer_sync_handler) {
  g_buffer_sync_handler_ = buffer_sync_handler;
}

shared_ptr<Fence> Fence::Create(int fd, const string &name) {
  if (fd < 0) {
    return nullptr;
  }
  shared_ptr<Fence> fence(new Fence(fd, name));
  if (!fence) {
    close(fd);
  }
  return fence;
}

int Fence::Dup(const shared_ptr<Fence> &fence) {
  return fence ? dup(fence->fd_) : -1;
}

int Fence::Get(const shared_ptr<Fence> &fence) {
  return fence ? fence->fd_ : -1;
}

shared_ptr<Fence> Fence::Merge(const shared_ptr<Fence> &fence1, const shared_ptr<Fence> &fence2) {
  ASSERT_IF_NO_BUFFER_SYNC(g_buffer_sync_handler_);

  int fd1 = fence1 ? fence1->fd_ : -1;
  int fd2 = fence2 ? fence2->fd_ : -1;
  int merged = -1;
  g_buffer_sync_handler_->SyncMerge(fd1, fd2, &merged);
  if (merged < 0) {
    return nullptr;
  }

  // Fits within libc++ 22-byte SSO — eliminates 5 temporary std::string heap allocs per merge.
  char buf[32];
  size_t len = yas_format_merged_fence(fd1, fd2, reinterpret_cast<uint8_t *>(buf), sizeof(buf));
  std::string name(buf, len);
  return Create(merged, name);
}

shared_ptr<Fence> Fence::Merge(const std::vector<shared_ptr<Fence>> &fences, bool ignore_signaled) {
  ASSERT_IF_NO_BUFFER_SYNC(g_buffer_sync_handler_);

  shared_ptr<Fence> merged_fence = nullptr;
  for (const auto &fence : fences) {
    if (ignore_signaled && (Fence::Wait(fence, 0) == kErrorNone)) {
      continue;
    }
    merged_fence = Fence::Merge(fence, merged_fence);
  }
  return merged_fence;
}

int Fence::Wait(const shared_ptr<Fence> &fence) {
  ASSERT_IF_NO_BUFFER_SYNC(g_buffer_sync_handler_);
  return g_buffer_sync_handler_->SyncWait(Fence::Get(fence), 1000);
}

int Fence::Wait(const shared_ptr<Fence> &fence, int timeout) {
  ASSERT_IF_NO_BUFFER_SYNC(g_buffer_sync_handler_);
  return g_buffer_sync_handler_->SyncWait(Fence::Get(fence), timeout);
}

Fence::Status Fence::GetStatus(const shared_ptr<Fence> &fence) {
  ASSERT_IF_NO_BUFFER_SYNC(g_buffer_sync_handler_);
  if (!fence) {
    return Fence::Status::kSignaled;
  }
  return (g_buffer_sync_handler_->SyncWait(Fence::Get(fence), 0) == -ETIME)
             ? Fence::Status::kPending
             : Fence::Status::kSignaled;
}

string Fence::GetStr(const shared_ptr<Fence> &fence) {
  return std::to_string(Fence::Get(fence));
}

void Fence::Dump(std::ostringstream *os) {
  ASSERT_IF_NO_BUFFER_SYNC(g_buffer_sync_handler_);
  *os << "\n------------Active Fences Info---------";
  *os << "\n---------------------------------------\n";
}

Fence::ScopedRef::~ScopedRef() {
  for (int dup_fd : dup_fds_) {
    close(dup_fd);
  }
}

int Fence::ScopedRef::Get(const shared_ptr<Fence> &fence) {
  int dup_fd = Fence::Dup(fence);
  if (dup_fd >= 0) {
    dup_fds_.push_back(dup_fd);
  }
  return dup_fd;
}

uint64_t Fence::GetSignalTime(const shared_ptr<Fence> &fence) {
  ASSERT_IF_NO_BUFFER_SYNC(g_buffer_sync_handler_);
  return g_buffer_sync_handler_->GetSignalTime(Fence::Get(fence));
}

}  // namespace sdm
