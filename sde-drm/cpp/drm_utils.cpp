// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "drm_utils.h"

#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "yasvara_drm_rs.h"

namespace sde_drm {

void ParseFormats(const std::string &line, std::vector<std::pair<uint32_t, uint64_t>> *formats) {
  if (!formats || line.empty()) {
    return;
  }
  constexpr size_t kStackCap = 256;
  YasDrmFormat buf[kStackCap];
  size_t n = yas_parse_formats(reinterpret_cast<const uint8_t *>(line.data()), line.size(), buf,
                               kStackCap);
  formats->reserve(formats->size() + n);
  for (size_t i = 0; i < n; i++) {
    formats->emplace_back(buf[i].fourcc, buf[i].modifier);
  }
}

void Tokenize(const std::string &str, std::vector<std::string> *tokens, char delim) {
  size_t pos = 0;
  std::string str_temp(str);

  while ((pos = str_temp.find(delim)) != std::string::npos && delim != ' ') {
    str_temp.replace(pos, 1, 1, ' ');
  }

  std::stringstream ss(str_temp);
  while (ss >> str_temp) {
    tokens->push_back(str_temp);
  }
}

void AddProperty(drmModeAtomicReqPtr req, uint32_t object_id, uint32_t property_id, uint64_t value,
                 bool cache, std::unordered_map<uint32_t, uint64_t> &prop_val_map) {
#ifndef SDM_VIRTUAL_DRIVER
  auto it = prop_val_map.find(property_id);
  if (it == prop_val_map.end() || it->second != value)
#endif
    drmModeAtomicAddProperty(req, object_id, property_id, value);
#ifndef SDM_VIRTUAL_DRIVER
  if (cache) prop_val_map[property_id] = value;
#endif
}

}  // namespace sde_drm
