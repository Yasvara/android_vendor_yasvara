// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "ba_parser_imp.h"

#include <debug_handler.h>
#include <errno.h>
#include <sys/stat.h>
#include <yasvara_display_vendor_rs.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <vector>

#define __CLASS__ "BAParserImp"

namespace sdm {

namespace {

static_assert(sizeof(BrightnessAwareLutEntry) == 24, "LUT entry size mismatch");
static_assert(sizeof(BrightnessAwareLutData) == 0x1cca8, "BrightnessAwareLutData ABI mismatch");
static_assert(offsetof(BrightnessAwareLutData, entries) == 16,
              "BrightnessAwareLutData::entries offset mismatch");
static_assert(std::is_trivially_copyable_v<BrightnessAwareLutData>,
              "BrightnessAwareLutData must remain trivially copyable for fast copy");

constexpr size_t kMaxConfigFileBytes = 16u * 1024u * 1024u;  // 16 MiB cap
constexpr uint32_t kColorPrimarySRGB = 1;
constexpr uint32_t kColorPrimaryP3 = 12;
constexpr uint32_t kColorPrimaryMax = 255;
constexpr uint32_t kTransferSRGB = 1;
constexpr uint32_t kTransferP22 = 4;
constexpr uint32_t kTransferMax = 255;
constexpr uint32_t kBALutChannelMax16Bit = 0xFFFFu;

void CopyLutMapFast(std::map<uint32_t, BrightnessAwareLutData>* dst,
                    const std::map<uint32_t, BrightnessAwareLutData>& src) {
  if (dst == nullptr || dst == &src) {
    return;
  }
  dst->clear();
  for (const auto& [level, lut] : src) {
    auto [it, inserted] = dst->try_emplace(level);
    (void)inserted;
    yas_dv_ba_copy_lut_bytes(reinterpret_cast<uint8_t*>(&it->second),
                             reinterpret_cast<const uint8_t*>(&lut),
                             sizeof(BrightnessAwareLutData));
  }
}

bool ParseUint32Strict(std::string_view token, uint32_t* out) {
  if (out == nullptr) return false;
  while (!token.empty() && (token.front() == ' ' || token.front() == '\t' ||
                            token.front() == '\r' || token.front() == '\n')) {
    token.remove_prefix(1);
  }
  while (!token.empty() && (token.back() == ' ' || token.back() == '\t' ||
                            token.back() == '\r' || token.back() == '\n')) {
    token.remove_suffix(1);
  }
  if (token.empty()) return false;

  uint32_t value = 0;
  auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), value, 10);
  if (ec != std::errc{} || ptr != token.data() + token.size()) {
    return false;
  }
  *out = value;
  return true;
}

}  // namespace

BAParserImp::BAParserImp(const std::string& panel_name) : panel_name_(panel_name) {}

int BAParserImp::Init() {
  std::string panel_name_copy;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (initialized_) {
      return 0;
    }
    if (panel_name_.empty()) {
      display::DebugHandler::Get()->Error("%s::%s: panel name string is empty", __CLASS__,
                                          __FUNCTION__);
      return -EINVAL;
    }
    panel_name_copy = panel_name_;
  }

  // Perform file I/O and JSON/LUT parsing outside mutex_.
  std::vector<BrightnessAwareMode> parsed_modes;
  int32_t parsed_interval = kBADefaultInterval;
  bool loaded = false;

  for (const char* dir : kSearchDirs) {
    char path_buf[256] = {};
    const int n = std::snprintf(path_buf, sizeof(path_buf), "%s/%s_%s.json", dir,
                                kBaseFilename, panel_name_copy.c_str());
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(path_buf)) {
      display::DebugHandler::Get()->Error("%s::%s: error encoding %s in %s", __CLASS__,
                                          __FUNCTION__, kBaseFilename, dir);
      continue;
    }

    const std::string path(path_buf, static_cast<size_t>(n));
    if (ParseFile(path, parsed_modes, &parsed_interval)) {
      loaded = true;
      break;
    }
    parsed_modes.clear();
  }

  if (!loaded || parsed_modes.empty()) {
    display::DebugHandler::Get()->Info("%s::%s: list is empty", __CLASS__, __FUNCTION__);
    return -EINVAL;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  modes_ = std::move(parsed_modes);
  interval_ = parsed_interval;
  display::DebugHandler::Get()->Info("%s::%s: modes list size is %zu", __CLASS__, __FUNCTION__,
                                     modes_.size());
  initialized_ = true;
  return 0;
}

int BAParserImp::Deinit() {
  std::lock_guard<std::mutex> lock(mutex_);
  initialized_ = false;
  modes_.clear();
  return 0;
}

int BAParserImp::SetParameter(BrightnessAwareParams param, const GenericPayload& /*in*/) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!initialized_) {
    display::DebugHandler::Get()->Error("%s::%s: Implementation not initialized", __CLASS__,
                                        __FUNCTION__);
    return -EINVAL;
  }
  display::DebugHandler::Get()->Error("%s::%s: setparameter not supported %d", __CLASS__,
                                      __FUNCTION__, static_cast<int>(param));
  return -EOPNOTSUPP;
}

int BAParserImp::GetParameter(BrightnessAwareParams param, GenericPayload* out) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!initialized_) {
    display::DebugHandler::Get()->Error("%s::%s: Implementation not initialized", __CLASS__,
                                        __FUNCTION__);
    return -EINVAL;
  }
  if (out == nullptr) {
    display::DebugHandler::Get()->Error("%s::%s: output parameter is invalid", __CLASS__,
                                        __FUNCTION__);
    return -EINVAL;
  }
  switch (param) {
    case BrightnessAwareParams::kGetInterval:
      return GetInterval(out);
    default:
      display::DebugHandler::Get()->Error("%s::%s: getparameter not supported %d", __CLASS__,
                                          __FUNCTION__, static_cast<int>(param));
      return -EOPNOTSUPP;
  }
}

int BAParserImp::ProcessOps(BrightnessAwareOps op, const GenericPayload& in,
                            GenericPayload* out) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!initialized_) {
    display::DebugHandler::Get()->Error("%s::%s: Implementation not initialized", __CLASS__,
                                        __FUNCTION__);
    return -EINVAL;
  }
  if (out == nullptr) {
    display::DebugHandler::Get()->Error("%s::%s: output payload is null", __CLASS__,
                                        __FUNCTION__);
    return -EINVAL;
  }
  switch (op) {
    case BrightnessAwareOps::kProcessConfig:
      return ProcessConfig(in, out);
    default:
      display::DebugHandler::Get()->Error("%s::%s: Unsupported op property called - Val %d",
                                          __CLASS__, __FUNCTION__, static_cast<int>(op));
      return -EOPNOTSUPP;
  }
}

int BAParserImp::GetInterval(GenericPayload* out) {
  display::DebugHandler::Get()->Info("%s::%s: inside GetInterval", __CLASS__, __FUNCTION__);
  int32_t* payload = nullptr;
  uint32_t count = 0;
  int ret = out->GetPayload(payload, &count);
  if (ret != 0) {
    display::DebugHandler::Get()->Error("%s::%s: Error getting interval from payload.",
                                        __CLASS__, __FUNCTION__);
    return ret;
  }
  if (count != 1 || payload == nullptr) {
    return -EINVAL;
  }
  *payload = interval_;
  return 0;
}

int BAParserImp::ProcessConfig(const GenericPayload& in, GenericPayload* out) {
  BrightnessAwareInputPayload* in_data = nullptr;
  uint32_t in_count = 0;
  if (in.GetPayload(in_data, &in_count) != 0 || in_count != 1 || in_data == nullptr) {
    display::DebugHandler::Get()->Error("%s::%s: get input payload failed", __CLASS__,
                                        __FUNCTION__);
    return -EINVAL;
  }

  BrightnessAwareOutputPayload* out_data = nullptr;
  uint32_t out_count = 0;
  if (out->GetPayload(out_data, &out_count) != 0 || out_count != 1 || out_data == nullptr) {
    display::DebugHandler::Get()->Error("%s::%s: get output payload failed", __CLASS__,
                                        __FUNCTION__);
    return -EINVAL;
  }

  for (const auto& mode : modes_) {
    if (mode.color_primary == in_data->color_primary &&
        mode.gamma_transfer == in_data->gamma_transfer &&
        mode.render_intent == in_data->render_intent) {
      display::DebugHandler::Get()->Info("%s::%s: found matching brightness aware mode",
                                         __CLASS__, __FUNCTION__);
      CopyLutMapFast(&out_data->lut_map, mode.lut_map);
      return 0;
    }
  }

  display::DebugHandler::Get()->Info("%s::%s: no matching brightness aware mode found",
                                     __CLASS__, __FUNCTION__);
  return -EINVAL;
}

std::string BAParserImp::ReadFromFile(const std::string& path) const {
  FILE* fp = std::fopen(path.c_str(), "rb");
  if (fp == nullptr) {
    return {};
  }

  display::DebugHandler::Get()->Debug("%s::%s: reading from %s", __CLASS__, __FUNCTION__,
                                      path.c_str());
  struct stat st{};
  if (fstat(fileno(fp), &st) != 0 || st.st_size <= 0 ||
      static_cast<uint64_t>(st.st_size) > kMaxConfigFileBytes) {
    std::fclose(fp);
    return {};
  }

  const size_t size = static_cast<size_t>(st.st_size);
  std::string buffer(size, '\0');
  const size_t read_bytes = std::fread(buffer.data(), 1, size, fp);
  const int had_err = std::ferror(fp);
  std::fclose(fp);

  if (read_bytes != size || had_err != 0) {
    display::DebugHandler::Get()->Error("%s::%s: error: expected %zu bytes. Read %zu bytes",
                                        __CLASS__, __FUNCTION__, size, read_bytes);
    return {};
  }
  display::DebugHandler::Get()->Info("%s::%s: read successfully", __CLASS__, __FUNCTION__);
  return buffer;
}

bool BAParserImp::ParseFile(const std::string& path,
                            std::vector<BrightnessAwareMode>& modes,
                            int32_t* out_interval) const {
  const std::string json_str = ReadFromFile(path);
  if (json_str.empty()) {
    return false;
  }
  if (ParseBrightnessAwareModes(json_str, modes, out_interval) != 0) {
    display::DebugHandler::Get()->Info("%s::%s: unable to parse brightness aware modes",
                                       __CLASS__, __FUNCTION__);
    return false;
  }
  return true;
}

bool BAParserImp::PopulateJsonValue(const std::string& json_str, Json::Value& root) const {
  Json::Reader reader(Json::Features::strictMode());
  return reader.parse(json_str, root);
}

int BAParserImp::ParseBrightnessAwareModes(const std::string& json_str,
                                           std::vector<BrightnessAwareMode>& modes,
                                           int32_t* out_interval) const {
  Json::Value root(Json::nullValue);
  if (!PopulateJsonValue(json_str, root) || !root.isObject()) {
    return -EINVAL;
  }

  int32_t interval = kBADefaultInterval;
  if (root.isMember("Interval") && root["Interval"].isInt()) {
    interval = root["Interval"].asInt();
  }
  if (interval < 1 || interval > 100) {
    display::DebugHandler::Get()->Info(
        "%s::%s: brightness percentage interval is out of range: %d. Defaulting to 5 percent",
        __CLASS__, __FUNCTION__, interval);
    interval = kBADefaultInterval;
  }
  if (out_interval) {
    *out_interval = interval;
  }

  const Json::Value& levels = root["Levels"];
  if (!levels.isObject()) {
    return -EINVAL;
  }

  const auto names = levels.getMemberNames();
  modes.reserve(names.size());
  for (const auto& mode_name : names) {
    BrightnessAwareMode mode;
    if (ParseBrightnessAwareMode(levels[mode_name], mode_name, &mode) == 0) {
      modes.push_back(std::move(mode));
      display::DebugHandler::Get()->Info("%s::%s: Added brightness aware mode: %s", __CLASS__,
                                         __FUNCTION__, mode_name.c_str());
    }
  }
  return 0;
}

int BAParserImp::ParseBrightnessAwareMode(const Json::Value& node,
                                          const std::string& mode_name,
                                          BrightnessAwareMode* out_mode) const {
  if (out_mode == nullptr || !node.isObject()) {
    return -EINVAL;
  }

  out_mode->mode_name = mode_name;
  const Json::Value& app = node["Applicability"];
  if (app.isObject()) {
    out_mode->color_primary = GetColorPrimary(app["ColorPrimaries"].asString());
    out_mode->gamma_transfer = GetGammaTransfer(app["GammaTransfer"].asString());
    out_mode->render_intent = app["RenderIntent"].isUInt() ? app["RenderIntent"].asUInt() : 0;
    out_mode->render_intent_name = app["RenderIntentName"].asString();
  }

  const Json::Value& pbg = node["PostBlendGamut"];
  if (!pbg.isObject()) {
    return 0;
  }

  std::vector<uint32_t> csv_scratch;
  for (const auto& key : pbg.getMemberNames()) {
    uint32_t level = 0;
    if (!ParseUint32Strict(key, &level) || level > 100) {
      display::DebugHandler::Get()->Info(
          "%s::%s: Brightness level out of range: %u. Skipping %s", __CLASS__, __FUNCTION__,
          level, key.c_str());
      continue;
    }

    const Json::Value& lut_obj = pbg[key];
    if (!lut_obj.isObject()) {
      continue;
    }

    // Construct directly in-place in lut_map to avoid 118 KiB intermediate heap copy.
    auto [it, inserted] = out_mode->lut_map.try_emplace(level);
    (void)inserted;
    BrightnessAwareLutData& lut_data = it->second;
    std::memset(&lut_data, 0, sizeof(lut_data));

    if (lut_obj["SamplingGrid"].isString()) {
      std::array<uint32_t, kBAGridDim> grid{};
      const std::string grid_str = lut_obj["SamplingGrid"].asString();
      (void)yas_dv_ba_parse_csv_u32(reinterpret_cast<const uint8_t*>(grid_str.data()),
                                    grid_str.size(), grid.data(), grid.size());
      (void)yas_dv_ba_fill_sampling_grid(grid.data(),
                                         reinterpret_cast<uint32_t*>(lut_data.entries));
      lut_data.is_uniform = 0;
    } else {
      lut_data.is_uniform = 1;
    }

    uint32_t num_entries = 0;
    if (lut_obj["NumEntries"].isUInt()) {
      num_entries = std::min(lut_obj["NumEntries"].asUInt(), kBALutMaxEntries);
    }
    lut_data.num_entries = num_entries;

    if (num_entries > 0 && lut_obj["Lut"].isString()) {
      const std::string lut_str = lut_obj["Lut"].asString();
      const size_t max_vals = static_cast<size_t>(num_entries) * 3u;
      csv_scratch.assign(max_vals, 0u);
      const size_t parsed = yas_dv_ba_parse_csv_u32(
          reinterpret_cast<const uint8_t*>(lut_str.data()), lut_str.size(),
          csv_scratch.data(), max_vals);
      const uint32_t full_triples = static_cast<uint32_t>(parsed / 3u);
      for (uint32_t i = 0; i < full_triples; ++i) {
        auto& entry = lut_data.entries[i];
        entry.out_r = csv_scratch[i * 3u + 0u];
        entry.out_g = csv_scratch[i * 3u + 1u];
        entry.out_b = csv_scratch[i * 3u + 2u];
      }
      if (full_triples < num_entries) {
        const size_t rem = parsed % 3u;
        auto& entry = lut_data.entries[full_triples];
        if (rem >= 1u) entry.out_r = csv_scratch[full_triples * 3u + 0u];
        if (rem >= 2u) entry.out_g = csv_scratch[full_triples * 3u + 1u];
      }
    }

    if (num_entries > 0) {
      (void)yas_dv_ba_clamp_validate_lut_u32(
          reinterpret_cast<uint32_t*>(lut_data.entries),
          static_cast<size_t>(num_entries) * 6u,
          kBALutChannelMax16Bit);
    }
  }

  return 0;
}

int32_t BAParserImp::GetColorPrimary(const std::string& name) const {
  if (name == "sRGB") return kColorPrimarySRGB;
  if (name == "P3") return kColorPrimaryP3;
  if (name == "ColorPrimaries_MAX") return kColorPrimaryMax;
  return kColorPrimaryP3;
}

int32_t BAParserImp::GetGammaTransfer(const std::string& name) const {
  if (name == "sRGB") return kTransferSRGB;
  if (name == "p22") return kTransferP22;
  if (name == "Transfer_MAX") return kTransferMax;
  return kTransferSRGB;
}

std::unique_ptr<BrightnessAwareParserIntf>
BrightnessAwareFactoryIntfImp::CreateBrightnessAwareParser(std::string panel_name) {
  auto parser = std::make_unique<BAParserImp>(panel_name);
  display::DebugHandler::Get()->Info("%s::%s: BAParserImp created",
                                     "BrightnessAwareFactoryIntfImp", __FUNCTION__);
  return parser;
}

}  // namespace sdm

extern "C" sdm::BrightnessAwareFactoryIntf* GetBrightnessAwareFactoryIntf() {
  static sdm::BrightnessAwareFactoryIntfImp s_factory;
  return &s_factory;
}
