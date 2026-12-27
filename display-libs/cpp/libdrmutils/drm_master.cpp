// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Rust-backed `drm_utils::DRMMaster` (`libdrmutils.so`).
// Uses `#![no_std]` `yas_drm_pack_fb_cmd2` and O(1) direct core_id cache.

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utils/sys.h>
#include <xf86drm.h>
#include <xf86drmMode.h>
// Intentionally included after xf86 headers to avoid kernel drm.h "virtual" keyword.
#include <display/drm/sde_drm.h>
#include <drm/msm_drm.h>

#include <chrono>
#include <cstddef>
#include <cstdio>
#include <thread>

#include "drm_master.h"
#include "yasvara_display_rs.h"

#define __CLASS__ "DRMMaster"

using std::lock_guard;
using std::mutex;

namespace drm_utils {

static_assert(sizeof(DRMBuffer) == 0x40, "DRMBuffer sizeof mismatch");
static_assert(offsetof(DRMBuffer, fd) == 0x00, "DRMBuffer::fd mismatch");
static_assert(offsetof(DRMBuffer, drm_format) == 0x0c, "DRMBuffer::drm_format mismatch");
static_assert(offsetof(DRMBuffer, num_planes) == 0x38, "DRMBuffer::num_planes mismatch");
static_assert(sizeof(YasDrmFbCmd2) == sizeof(struct drm_mode_fb_cmd2),
              "YasDrmFbCmd2 layout mismatch");

sdm::MultiCoreInstance<uint32_t, DRMMaster *> DRMMaster::s_instance;
mutex DRMMaster::s_lock;

int DRMMaster::GetInstance(DRMMaster **master, uint32_t core_id) {
  lock_guard<mutex> obj(s_lock);

  auto iter = s_instance.Find(core_id);
  if (iter == s_instance.End()) {
    DRMMaster *new_master = new DRMMaster();
    if (new_master->Init(core_id) < 0) {
      delete new_master;
      return -ENODEV;
    }
    s_instance[core_id] = new_master;
    *master = new_master;
  } else {
    *master = iter->second;
  }
  return 0;
}

void DRMMaster::DestroyInstance(uint32_t core_id) {
  lock_guard<mutex> obj(s_lock);

  auto iter = s_instance.Find(core_id);
  if (iter != s_instance.End()) {
    delete iter->second;
    s_instance.Erase(iter);
  }
}

int DRMMaster::Init(uint32_t core_id) {
  lock_guard<mutex> obj(lock_);
  uint8_t retry = 0;
  do {
    if (core_id == 0) {
      dev_fd_ = drmOpen("msm_drm", nullptr);
      if (dev_fd_ < 0) {
        DRM_LOGW("drmOpen failed with error %d, retry %d", dev_fd_, retry);
        if (retry >= MAX_RETRY) {
          return -ENODEV;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
      }
      continue;
    }

    snprintf(path_, sizeof(path_), "/dev/dri/card%d", core_id);
    int fd = sdm::Sys::open_(path_, O_RDWR | O_CLOEXEC, 0);
    if (fd < 0) {
      DRM_LOGI("drmOpen failed with error %d for card %d, retry %d", fd, core_id, retry);
      if (retry >= MAX_RETRY) {
        return -ENODEV;
      }
    } else {
      dev_fd_ = fd;
      core_id_ = core_id;
    }
  } while (dev_fd_ < 0 && retry++ < MAX_RETRY);

  return 0;
}

DRMMaster::~DRMMaster() {
  drmClose(dev_fd_);
  dev_fd_ = -1;
}

int DRMMaster::CreateFbId(const DRMBuffer &drm_buffer, uint32_t *fb_id) {
  lock_guard<mutex> obj(s_lock);
  uint32_t gem_handle = 0;
  int ret = drmPrimeFDToHandle(dev_fd_, drm_buffer.fd, &gem_handle);
  if (ret) {
    DRM_LOGE("drmPrimeFDToHandle failed with error %d", ret);
    return ret;
  }

  struct drm_mode_fb_cmd2 cmd2;
  yas_drm_pack_fb_cmd2(drm_buffer.width, drm_buffer.height, drm_buffer.drm_format,
                       drm_buffer.drm_format_modifier, drm_buffer.num_planes, gem_handle,
                       drm_buffer.stride, drm_buffer.offset,
                       reinterpret_cast<YasDrmFbCmd2 *>(&cmd2));

  if ((ret = drmIoctl(dev_fd_, DRM_IOCTL_MODE_ADDFB2, &cmd2))) {
    DRM_LOGE("DRM_IOCTL_MODE_ADDFB2 failed with error %d", ret);
  } else {
    *fb_id = cmd2.fb_id;
  }

  struct drm_gem_close gem_close = {};
  gem_close.handle = gem_handle;
  int ret1 = drmIoctl(dev_fd_, DRM_IOCTL_GEM_CLOSE, &gem_close);
  if (ret1) {
    DRM_LOGE("drmIoctl::DRM_IOCTL_GEM_CLOSE failed with error %d", ret1);
    if (!ret && cmd2.fb_id) {
#ifdef DRM_IOCTL_MSM_RMFB2
      int rm_ret = drmIoctl(dev_fd_, DRM_IOCTL_MSM_RMFB2, &cmd2.fb_id);
      if (rm_ret) {
        DRM_LOGE("Cleanup DRM_IOCTL_MSM_RMFB2 failed for fb_id %u err %d", cmd2.fb_id, errno);
      }
#endif
      *fb_id = 0;
    }
    return ret1;
  }
  return ret;
}

int DRMMaster::RemoveFbId(uint32_t fb_id) {
  lock_guard<mutex> obj(s_lock);
  int ret = 0;
#ifdef DRM_IOCTL_MSM_RMFB2
  ret = drmIoctl(dev_fd_, DRM_IOCTL_MSM_RMFB2, &fb_id);
  if (ret) {
    DRM_LOGE("drmIoctl::DRM_IOCTL_MSM_RMFB2 failed for fb_id %d with error %d", fb_id, errno);
  }
#else
  DRM_LOGE("drmModeRmFB is no longer used. DRM_IOCTL_MSM_RMFB2 not found");
#endif
  return ret;
}

bool DRMMaster::IsRmFbRefCounted() {
#ifdef DRM_IOCTL_MSM_RMFB2
  return true;
#else
  return false;
#endif
}

void DRMMaster::CreateEventHandle(int *fd) {
  if (core_id_ == 0) {
    *fd = drmOpen("msm_drm", nullptr);
  } else {
    *fd = open(path_, O_RDWR | O_CLOEXEC, 0);
  }
}

}  // namespace drm_utils
