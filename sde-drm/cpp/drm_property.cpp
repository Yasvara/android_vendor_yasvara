// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "drm_property.h"

#include <cstring>

#include "yasvara_drm_rs.h"

namespace sde_drm {

DRMProperty DRMPropertyManager::GetPropertyEnum(const std::string &name) const {
  return static_cast<DRMProperty>(
      yas_drm_property_from_name(reinterpret_cast<const uint8_t *>(name.data()), name.size()));
}

DRMProperty DRMPropertyManager::GetPropertyEnum(const char *name) const {
  if (!name) {
    return DRMProperty::INVALID;
  }
  return static_cast<DRMProperty>(
      yas_drm_property_from_name(reinterpret_cast<const uint8_t *>(name), std::strlen(name)));
}

}  // namespace sde_drm
