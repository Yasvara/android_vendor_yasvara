// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear

#include <cstring>
#include <dlfcn.h>
#include <mutex>

#include <cutils/properties.h>
#include <log/log.h>

#include "gr_ubwcp_utils.h"
#include "yasvara_snap_ubwc_rs.h"

namespace gralloc {

namespace {

struct ScopedUbwcpSession {
  void *session = nullptr;
  void (*destroy)(void *) = nullptr;

  ScopedUbwcpSession(void *(*create)(void), void (*d)(void *))
      : session(create ? create() : nullptr), destroy(d) {}

  ~ScopedUbwcpSession() {
    if (session && destroy) {
      destroy(session);
    }
  }

  ScopedUbwcpSession(const ScopedUbwcpSession &) = delete;
  ScopedUbwcpSession &operator=(const ScopedUbwcpSession &) = delete;
  explicit operator bool() const { return session != nullptr; }
};

}  // namespace

UbwcpUtils *UbwcpUtils::s_instance = nullptr;

UbwcpUtils *UbwcpUtils::GetInstance() {
  static std::mutex s_lock;
  std::lock_guard<std::mutex> guard(s_lock);
  if (!s_instance) {
    s_instance = new UbwcpUtils();
  }
  return s_instance;
}

UbwcpUtils::UbwcpUtils() {
  libUbwcpUtils_ = ::dlopen("libubwcp.so", RTLD_NOW);
  if (!libUbwcpUtils_) {
    ALOGW("Failed to load libubwcp.so");
    return;
  }

  LINK_UBWCPLib_create_session = reinterpret_cast<void *(*)(void)>(
      ::dlsym(libUbwcpUtils_, "UBWCPLib_create_session"));
  LINK_UBWCPLib_destroy_session = reinterpret_cast<void (*)(void *)>(
      ::dlsym(libUbwcpUtils_, "UBWCPLib_destroy_session"));
#ifdef TARGET_USES_UBWCP
  LINK_UBWCPLib_get_stride_alignment =
      reinterpret_cast<int (*)(void *, UBWCPLib_Image_Format, size_t *)>(
          ::dlsym(libUbwcpUtils_, "UBWCPLib_get_stride_alignment"));
  LINK_UBWCPLib_validate_stride =
      reinterpret_cast<int (*)(void *, unsigned int, UBWCPLib_Image_Format, unsigned int)>(
          ::dlsym(libUbwcpUtils_, "UBWCPLib_validate_stride"));
  LINK_UBWCPLib_set_buf_attrs =
      reinterpret_cast<int (*)(void *, unsigned int, UBWCPLib_buf_attrs *)>(
          ::dlsym(libUbwcpUtils_, "UBWCPLib_set_buf_attrs"));
#endif
}

UbwcpUtils::~UbwcpUtils() {
  if (libUbwcpUtils_) {
    ::dlclose(libUbwcpUtils_);
    libUbwcpUtils_ = nullptr;
  }
}

#ifdef TARGET_USES_UBWCP
UBWCPLib_Image_Format UbwcpUtils::GetUbwcpPixelFormat(int hal_format) {
  int32_t mapped = yas_ubwcp_map_hal_format(hal_format);
  if (mapped == YAS_UBWCP_FMT_NUM_FORMATS) {
    ALOGE("%s: No map for format: 0x%x", __FUNCTION__, hal_format);
  }
  return static_cast<UBWCPLib_Image_Format>(mapped);
}

bool UbwcpUtils::IsStrideAligned(int hal_format, int width) {
  if (!LINK_UBWCPLib_create_session || !LINK_UBWCPLib_get_stride_alignment ||
      !LINK_UBWCPLib_destroy_session) {
    ALOGW("UBWCPLib stride alignment APIs unavailable");
    return false;
  }

  ScopedUbwcpSession guard(LINK_UBWCPLib_create_session, LINK_UBWCPLib_destroy_session);
  if (!guard) {
    ALOGW("Unable to create UBWCPLib session");
    return false;
  }

  UBWCPLib_Image_Format ubwcp_format = GetUbwcpPixelFormat(hal_format);
  size_t stride_req = 0;
  if (LINK_UBWCPLib_get_stride_alignment(guard.session, ubwcp_format, &stride_req) != 0) {
    ALOGW("UBWCPLib_get_stride_alignment failed for format: 0x%x", hal_format);
    return false;
  }

  if (yas_ubwcp_is_stride_aligned(width, stride_req)) {
    return true;
  }

  ALOGW("Stride is not aligned for format: %d width:%d stride_requirement: %zu",
        hal_format, width, stride_req);
  return false;
}
#endif

void UbwcpUtils::ConfigUBWCPAttributes(private_handle_t const *handle) {
#ifdef TARGET_USES_UBWCP
  if (!handle) {
    return;
  }
  if (!LINK_UBWCPLib_create_session || !LINK_UBWCPLib_set_buf_attrs ||
      !LINK_UBWCPLib_destroy_session) {
    ALOGW("UBWCPLib buf attrs APIs unavailable");
    return;
  }

  private_handle_t *hnd = const_cast<private_handle_t *>(handle);
  if (!IsUBwcPEnabled(hnd->format, hnd->usage)) {
    return;
  }

  BufferInfo info(hnd->unaligned_width, hnd->unaligned_height, hnd->format,
                  hnd->usage | GRALLOC_USAGE_PRIVATE_NO_UBWC_P);

  hnd->ubwcp_format = true;
  ScopedUbwcpSession guard(LINK_UBWCPLib_create_session, LINK_UBWCPLib_destroy_session);
  if (!guard) {
    ALOGW("Unable to create UBWCPLib session");
    return;
  }

  UBWCPLib_buf_attrs attrsUBWCP;
  std::memset(&attrsUBWCP, 0, sizeof(attrsUBWCP));

  int plane_count = 0;
  gralloc::PlaneLayoutInfo plane_layout[8] = {};
  const bool is_yuv = gralloc::IsYuvFormat(handle->format);
  if (is_yuv) {
    gralloc::GetYUVPlaneInfo(info, handle->format, handle->unaligned_width,
                             handle->unaligned_height, handle->flags, &plane_count, plane_layout,
                             handle);
  } else {
    gralloc::GetRGBPlaneInfo(info, handle->format, handle->unaligned_width,
                             handle->unaligned_height, handle->flags, &plane_count, plane_layout);
  }

  uint32_t planar_padding_u32 = 0;
  uint32_t linear_size_u32 = 0;
  if (!yas_ubwcp_compute_planar_attrs(handle->format, is_yuv, plane_layout[0].offset,
                                      plane_layout[0].size, plane_layout[1].offset,
                                      plane_layout[1].size, plane_layout[3].offset,
                                      &planar_padding_u32, &linear_size_u32)) {
    ALOGE("%s: Invalid UBWCP planar layout for format: 0x%x", __FUNCTION__, handle->format);
    return;
  }

  attrsUBWCP.planar_padding = planar_padding_u32;
  hnd->linear_size = linear_size_u32;
  attrsUBWCP.image_format = GetUbwcpPixelFormat(hnd->format);
  attrsUBWCP.width = hnd->unaligned_width;
  attrsUBWCP.height = hnd->unaligned_height;
  attrsUBWCP.stride = plane_layout[0].stride_bytes;
  attrsUBWCP.scanlines = plane_layout[0].scanlines;

  ALOGD("attrsUBWCP f:0x%x, w: %d, h: %d stride: %d scan_lines: %d planar_padding: %u size:%u",
        attrsUBWCP.image_format, attrsUBWCP.width, attrsUBWCP.height, attrsUBWCP.stride,
        attrsUBWCP.scanlines, attrsUBWCP.planar_padding, hnd->linear_size);

  int ret = LINK_UBWCPLib_set_buf_attrs(guard.session, hnd->fd, &attrsUBWCP);
  if (ret != 0) {
    ALOGE("UBWCPLib_set_buf_attrs failed and ret is %d", ret);
  }
#else
  (void)handle;
#endif
}

}  // namespace gralloc
