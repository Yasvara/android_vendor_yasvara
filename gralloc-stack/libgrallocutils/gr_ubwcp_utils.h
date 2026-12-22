// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
#ifndef __GR_UBWCP_UTILS_H__
#define __GR_UBWCP_UTILS_H__

#include "gr_utils.h"
#ifdef TARGET_USES_UBWCP
#include "UBWCPLib.h"
#endif

namespace gralloc {

class UbwcpUtils {
 public:
  void ConfigUBWCPAttributes(private_handle_t const *handle);
  static UbwcpUtils *GetInstance();

 private:
  UbwcpUtils();
  ~UbwcpUtils();

  void *(*LINK_UBWCPLib_create_session)(void) = nullptr;
  void (*LINK_UBWCPLib_destroy_session)(void *) = nullptr;
#ifdef TARGET_USES_UBWCP
  int (*LINK_UBWCPLib_get_stride_alignment)(void *, UBWCPLib_Image_Format, size_t *) = nullptr;
  int (*LINK_UBWCPLib_validate_stride)(void *, unsigned int, UBWCPLib_Image_Format,
                                       unsigned int) = nullptr;
  int (*LINK_UBWCPLib_set_buf_attrs)(void *, unsigned int, UBWCPLib_buf_attrs *) = nullptr;

  UBWCPLib_Image_Format GetUbwcpPixelFormat(int hal_format);
#endif

  bool IsStrideAligned(int hal_format, int width);

  void *libUbwcpUtils_ = nullptr;

  static UbwcpUtils *s_instance;
};

}  // namespace gralloc

#endif  // __GR_UBWCP_UTILS_H__
