/*
 * Copyright (c) 2016-2020 The Linux Foundation. All rights reserved.
 * Not a Contribution.
 *
 * Copyright 2015 The Android Open Source Project
 *
 * Copyright (c) 2022 Qualcomm Innovation Center, Inc. All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "EGLImageWrapper.h"
#include <cutils/native_handle.h>
#include <QtiGralloc.h>
#include <QtiGrallocPriv.h>
#include <ui/GraphicBuffer.h>
#include <fcntl.h>
#include <cstdint>
#include <cstring>
#include <sys/stat.h>

#if defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>
#endif

using aidl::android::hardware::graphics::common::StandardMetadataType;
using private_handle_t = qtigralloc::private_handle_t;

//-----------------------------------------------------------------------------
static inline uint64_t fallback_dev_ino_key(int fd)
//-----------------------------------------------------------------------------
{
  if (fd < 0) {
    return 0;
  }
  struct stat st;
  if (fstat(fd, &st) != 0) {
    return 0;
  }
  uint64_t key = (static_cast<uint64_t>(st.st_dev) << 32) ^ static_cast<uint64_t>(st.st_ino);
  return (key != 0) ? key : 1;
}

//-----------------------------------------------------------------------------
static inline int find_slot(const uint64_t* keys, uint32_t cap, uint64_t target_key)
//-----------------------------------------------------------------------------
{
#if defined(__aarch64__) && defined(__ARM_NEON)
  const uint64x2_t needle = vdupq_n_u64(target_key);
  for (uint32_t i = 0; i < cap; i += 8) {
    const uint64x2_t c0 = vceqq_u64(vld1q_u64(&keys[i + 0]), needle);
    const uint64x2_t c1 = vceqq_u64(vld1q_u64(&keys[i + 2]), needle);
    const uint64x2_t c2 = vceqq_u64(vld1q_u64(&keys[i + 4]), needle);
    const uint64x2_t c3 = vceqq_u64(vld1q_u64(&keys[i + 6]), needle);
    const uint64x2_t any = vorrq_u64(vorrq_u64(c0, c1), vorrq_u64(c2, c3));
    if (vmaxvq_u32(vreinterpretq_u32_u64(any)) != 0) {
      if (vgetq_lane_u64(c0, 0)) return static_cast<int>(i + 0);
      if (vgetq_lane_u64(c0, 1)) return static_cast<int>(i + 1);
      if (vgetq_lane_u64(c1, 0)) return static_cast<int>(i + 2);
      if (vgetq_lane_u64(c1, 1)) return static_cast<int>(i + 3);
      if (vgetq_lane_u64(c2, 0)) return static_cast<int>(i + 4);
      if (vgetq_lane_u64(c2, 1)) return static_cast<int>(i + 5);
      if (vgetq_lane_u64(c3, 0)) return static_cast<int>(i + 6);
      if (vgetq_lane_u64(c3, 1)) return static_cast<int>(i + 7);
    }
  }
  return -1;
#else
  for (uint32_t i = 0; i < cap; ++i) {
    if (keys[i] == target_key) {
      return static_cast<int>(i);
    }
  }
  return -1;
#endif
}

//-----------------------------------------------------------------------------
EGLImageWrapper::EGLImageWrapper()
//-----------------------------------------------------------------------------
{
  Init();
}

//-----------------------------------------------------------------------------
EGLImageWrapper::~EGLImageWrapper()
//-----------------------------------------------------------------------------
{
  Deinit();
}

//-----------------------------------------------------------------------------
void EGLImageWrapper::Init()
//-----------------------------------------------------------------------------
{
  std::memset(keys_, 0, sizeof(keys_));
  std::memset(imgs_, 0, sizeof(imgs_));
  std::memset(epochs_, 0, sizeof(epochs_));
  clock_ = 0;
}

//-----------------------------------------------------------------------------
void EGLImageWrapper::Deinit()
//-----------------------------------------------------------------------------
{
  for (uint32_t i = 0; i < kCacheCap; ++i) {
    if (imgs_[i] != nullptr) {
      delete imgs_[i];
      imgs_[i] = nullptr;
    }
    keys_[i] = 0;
    epochs_[i] = 0;
  }
  clock_ = 0;
}

//-----------------------------------------------------------------------------
static EGLImageBuffer *L_wrap(const private_handle_t *src)
//-----------------------------------------------------------------------------
{
  EGLImageBuffer* result = 0;

  uint32_t unaligned_width = src->unaligned_width;
  uint32_t unaligned_height = src->unaligned_height;
  uint32_t stride = src->width;
  native_handle_t *native_handle = const_cast<private_handle_t *>(src);

  CropRectangle_t crop = {};
  if (gralloc::GetMetaDataValue(const_cast<private_handle_t *>(src),
                                (int64_t)StandardMetadataType::CROP,
                                &crop) == gralloc::Error::NONE &&
      crop.right > 0 && crop.bottom > 0) {
    unaligned_width = crop.right;
    unaligned_height = crop.bottom;
    uint32_t aligned_height = 0;
    gralloc::BufferInfo info(unaligned_width, unaligned_height, src->format, src->usage);
    gralloc::GetAlignedWidthAndHeight(info, &stride, &aligned_height);
  }

  int flags = android::GraphicBuffer::USAGE_HW_TEXTURE |
              android::GraphicBuffer::USAGE_SW_READ_NEVER |
              android::GraphicBuffer::USAGE_SW_WRITE_NEVER;

  if (src->flags & qtigralloc::PRIV_FLAGS_SECURE_BUFFER) {
    flags |= android::GraphicBuffer::USAGE_PROTECTED;
  }

  android::sp<android::GraphicBuffer> graphicBuffer =
    new android::GraphicBuffer(unaligned_width, unaligned_height, src->format,
                               1,  // Layer count
                               flags, stride /*src->stride*/,
                               native_handle, false);

  result = new EGLImageBuffer(graphicBuffer);

  return result;
}

//-----------------------------------------------------------------------------
EGLImageBuffer *EGLImageWrapper::wrap(const void *pvt_handle)
//-----------------------------------------------------------------------------
{
  if (pvt_handle == nullptr) {
    return nullptr;
  }
  const private_handle_t *src = static_cast<const private_handle_t *>(pvt_handle);
  if (src->fd < 0) {
    ALOGE("Could not provide an eglImage for fd = %d, EGLImageWrapper = %p", src->fd, this);
    return nullptr;
  }

  const uint64_t key = (src->id != 0) ? src->id : fallback_dev_ino_key(src->fd);
  if (key == 0) {
    ALOGE("Could not provide an eglImage for fd = %d, EGLImageWrapper = %p", src->fd, this);
    return nullptr;
  }

  const int hit = find_slot(keys_, kCacheCap, key);
  if (hit >= 0 && imgs_[hit] != nullptr) {
    epochs_[hit] = ++clock_;
    return imgs_[hit];
  }

  EGLImageBuffer* eglImage = L_wrap(src);
  uint32_t victim = 0;
  uint32_t max_age = 0;
  bool found_empty = false;
  for (uint32_t i = 0; i < kCacheCap; ++i) {
    if (imgs_[i] == nullptr) {
      victim = i;
      found_empty = true;
      break;
    }
    const uint32_t age = clock_ - epochs_[i];
    if (age >= max_age) {
      max_age = age;
      victim = i;
    }
  }

  if (!found_empty && imgs_[victim] != nullptr) {
    delete imgs_[victim];
  }

  keys_[victim] = key;
  imgs_[victim] = eglImage;
  epochs_[victim] = ++clock_;
  return eglImage;
}
