// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef __DRM_UTILS_H__
#define __DRM_UTILS_H__

#include <xf86drm.h>
#include <xf86drmMode.h>

#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "yasvara_drm_rs.h"

namespace sde_drm {

enum struct DRMStatus {
  FREE,
  BUSY,
};

void ParseFormats(const std::string &line, std::vector<std::pair<uint32_t, uint64_t>> *formats);
void Tokenize(const std::string &str, std::vector<std::string> *tokens, char delim);
void AddProperty(drmModeAtomicReqPtr req, uint32_t object_id, uint32_t property_id, uint64_t value,
                 bool cache, std::unordered_map<uint32_t, uint64_t> &prop_val_map);

// common to plane and crtc
inline std::pair<uint32_t, uint32_t> alpha_range_ = {0, UINT16_MAX};

static inline void AddCachedProperty(drmModeAtomicReqPtr req, uint32_t object_id,
                                     uint32_t property_id, uint64_t value, bool cache,
                                     YasPropCache &prop_cache) {
#ifndef SDM_VIRTUAL_DRIVER
  if (yas_prop_cache_check_and_set(&prop_cache, property_id, value, cache ? 1 : 0)) {
    drmModeAtomicAddProperty(req, object_id, property_id, value);
  }
#else
  (void)cache;
  (void)prop_cache;
  drmModeAtomicAddProperty(req, object_id, property_id, value);
#endif
}

static inline void AddCachedRect4(drmModeAtomicReqPtr req, uint32_t object_id, uint32_t p0,
                                  uint32_t p1, uint32_t p2, uint32_t p3, uint64_t v0, uint64_t v1,
                                  uint64_t v2, uint64_t v3, YasPropCache &prop_cache) {
#ifndef SDM_VIRTUAL_DRIVER
  const uint32_t pids[4] = {p0, p1, p2, p3};
  const uint64_t vals[4] = {v0, v1, v2, v3};
  const uint8_t emit = yas_prop_cache_batch_rect(&prop_cache, pids, vals);
  if (emit & 0x1) drmModeAtomicAddProperty(req, object_id, p0, v0);
  if (emit & 0x2) drmModeAtomicAddProperty(req, object_id, p1, v1);
  if (emit & 0x4) drmModeAtomicAddProperty(req, object_id, p2, v2);
  if (emit & 0x8) drmModeAtomicAddProperty(req, object_id, p3, v3);
#else
  (void)prop_cache;
  drmModeAtomicAddProperty(req, object_id, p0, v0);
  drmModeAtomicAddProperty(req, object_id, p1, v1);
  drmModeAtomicAddProperty(req, object_id, p2, v2);
  drmModeAtomicAddProperty(req, object_id, p3, v3);
#endif
}

}  // namespace sde_drm

#endif  // __DRM_UTILS_H__
