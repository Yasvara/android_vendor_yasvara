// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#include "gr_alloc_interface.h"

#include <cutils/properties.h>
#include <log/log.h>
#include <utils/debug.h>
#include <utils/utils.h>

#include "gr_dma_legacy_mgr.h"
#include "gr_dma_mgr.h"

namespace gralloc {

AllocInterface *AllocInterface::GetInstance() {
  static AllocInterface *const instance = []() -> AllocInterface * {
    char property[PROPERTY_VALUE_MAX];
    if (property_get(USE_DMA_BUF_HEAPS_PROP, property, nullptr) > 0) {
      return DmaManager::GetInstance();
    }
    return DmaLegacyManager::GetInstance();
  }();
  return instance;
}

}  // namespace gralloc
