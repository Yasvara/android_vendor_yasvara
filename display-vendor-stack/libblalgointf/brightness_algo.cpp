// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "BrightnessAlgo"

#include "brightness_algo.h"

#include <json/json.h>
#include <log/log.h>
#include <yasvara_display_vendor_rs.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

namespace {

constexpr const char* kPanelInfoPath0 = "/sys/class/mi_display/disp-DSI-0/panel_info";
constexpr const char* kPanelInfoPath1 = "/sys/class/mi_display/disp-DSI-1/panel_info";
constexpr const char* kOdmDisplayDir = "odm/etc/display/";

bool ReadJsonFile(const std::string& path, Json::Value* root) {
  if (!root || path.empty()) return false;
  std::ifstream ifs(path);
  if (!ifs.is_open()) return false;
  Json::Reader reader;
  return reader.parse(ifs, *root) && root->isObject();
}

}  // namespace

BrightnessAlgo::BrightnessAlgo(int disp_id) {
  std::string panel_name = getPanelInfo(disp_id);
  ALOGD("displayid %d panel_name %s", disp_id, panel_name.c_str());
  if (!panel_name.empty() && panel_name != "null") {
    std::string json_path = std::string(kOdmDisplayDir) + panel_name + "_bl.json";
    ParseRemapBlParams(json_path);
    ParseBlParams(json_path);
    initXYZCalibParam(disp_id);
    ParsePowerParams(json_path);
  }
}

BrightnessAlgo::~BrightnessAlgo() {
  delete[] ranges_;
  ranges_ = nullptr;
  delete[] coeffs_;
  coeffs_ = nullptr;
}

std::string BrightnessAlgo::getPanelInfo(int disp_id) {
  const char* path = (disp_id == 0) ? kPanelInfoPath0 : kPanelInfoPath1;
  std::ifstream ifs(path);
  if (!ifs.is_open()) {
    return "null";
  }
  std::string line;
  if (!std::getline(ifs, line)) {
    return "null";
  }
  const std::string key = "panel_name=";
  const size_t pos = line.find(key);
  if (pos != std::string::npos) {
    std::string name = line.substr(pos + key.size());
    while (!name.empty() && (name.back() == '\n' || name.back() == '\r' || name.back() == ' ')) {
      name.pop_back();
    }
    return name.empty() ? "null" : name;
  }
  return "null";
}

std::vector<int> BrightnessAlgo::stringToIntVector(const std::string& str) {
  if (str.empty()) return {};
  std::vector<uint32_t> tmp(str.size() / 2 + 2, 0u);
  const size_t count = yas_dv_ba_parse_csv_u32(
      reinterpret_cast<const uint8_t*>(str.data()), str.size(), tmp.data(), tmp.size());
  std::vector<int> result;
  result.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    result.push_back(static_cast<int>(tmp[i]));
  }
  return result;
}

std::vector<float> BrightnessAlgo::stringToFloatVector(const std::string& str) {
  std::vector<float> result;
  if (str.empty()) return result;
  const char* p = str.c_str();
  const char* end = p + str.size();
  while (p < end) {
    char* next = nullptr;
    float val = std::strtof(p, &next);
    if (next == p) {
      ++p;
      continue;
    }
    if (std::isfinite(val)) {
      result.push_back(val);
    }
    p = next;
    while (p < end && (*p == ',' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
      ++p;
    }
  }
  return result;
}

void BrightnessAlgo::ParseRemapBlParams(const std::string& json_path) {
  Json::Value root;
  if (!ReadJsonFile(json_path, &root)) return;

  if (root.isMember("remap_enable") && root["remap_enable"].isInt()) {
    remap_enable_ = root["remap_enable"].asInt();
  }
  if (root.isMember("min_nit") && root["min_nit"].isNumeric()) {
    min_nit_ = root["min_nit"].asDouble();
  }
  if (root.isMember("min_brightness") && root["min_brightness"].isInt()) {
    min_brightness_ = root["min_brightness"].asInt();
  }
  if (root.isMember("max_brightness") && root["max_brightness"].isInt()) {
    max_brightness_ = root["max_brightness"].asInt();
  }
  if (root.isMember("nit_table") && root["nit_table"].isString()) {
    nit_table_ = stringToFloatVector(root["nit_table"].asString());
  }
  if (root.isMember("dbv_table") && root["dbv_table"].isString()) {
    dbv_table_ = stringToIntVector(root["dbv_table"].asString());
  }
}

void BrightnessAlgo::ParseBlParams(const std::string& json_path) {
  Json::Value root;
  if (!ReadJsonFile(json_path, &root)) return;

  if (root.isMember("Mi12BitpanelDBVThr") && root["Mi12BitpanelDBVThr"].isInt()) {
    dbv_thr_ = root["Mi12BitpanelDBVThr"].asInt();
  }
  if (root.isMember("bl_thr") && root["bl_thr"].isInt()) {
    bl_thr_ = root["bl_thr"].asInt();
  }
  if (root.isMember("bl_max") && root["bl_max"].isInt()) {
    bl_max_ = root["bl_max"].asInt();
  }
  if (root.isMember("dbv_mode") && root["dbv_mode"].isInt()) {
    dbv_mode_ = root["dbv_mode"].asInt();
  }
}

void BrightnessAlgo::ParsePowerParams(const std::string& json_path) {
  Json::Value root;
  if (!ReadJsonFile(json_path, &root)) return;

  if (root.isMember("power_gamma") && root["power_gamma"].isNumeric()) {
    power_gamma_ = root["power_gamma"].asFloat();
  }
  if (root.isMember("power_peak") && root["power_peak"].isNumeric()) {
    power_peak_ = root["power_peak"].asFloat();
  }
}

void BrightnessAlgo::initXYZCalibParam(int disp_id) {
  char path_buf[128] = {};
  std::snprintf(path_buf, sizeof(path_buf),
                "/mnt/vendor/persist/display/Validation_P3_Result_D75_%d.txt", disp_id);
  std::ifstream ifs(path_buf);
  if (!ifs.is_open()) {
    ifs.open("/mnt/vendor/persist/display/Validation_P3_Result_D75.txt");
  }
  if (!ifs.is_open()) {
    return;
  }
  // Calibration file present; keep default unit scale unless valid luminance ratio found.
  calib_scale_ = 1.0f;
}

BlPowerParam BrightnessAlgo::getPowerParam() {
  return BlPowerParam{power_gamma_, power_peak_, calib_scale_};
}

int BrightnessAlgo::remapBrightness(int level) {
  if (nit_table_.empty() || dbv_table_.empty() || nit_table_.size() != dbv_table_.size()) {
    return level;
  }

  float target_nit = 1.0f;
  const float level_f = static_cast<float>(level);
  if (ranges_ != nullptr && coeffs_ != nullptr && range_count_ > 0) {
    for (int i = 0; i < range_count_; ++i) {
      if ((ranges_[i].min_nit < level_f && ranges_[i].max_nit >= level_f) ||
          min_brightness_ == level) {
        double v = static_cast<double>(coeffs_[i].k * level_f + coeffs_[i].b) *
                   static_cast<double>(calib_scale_) * nit_scale_;
        target_nit = static_cast<float>(v < min_nit_ ? min_nit_ : v);
        break;
      }
    }
  } else {
    double v = static_cast<double>(level_f) * static_cast<double>(calib_scale_) * nit_scale_;
    target_nit = static_cast<float>(v < min_nit_ ? min_nit_ : v);
  }

  return yas_dv_bl_remap_linear_f32(
      nit_table_.data(), dbv_table_.data(), nit_table_.size(), target_nit, max_brightness_);
}

int BrightnessAlgo::getRemapBrightness(int level) {
  if (remap_enable_ != 0 && level >= min_brightness_ && level <= max_brightness_) {
    return remapBrightness(level);
  }
  return level;
}

int BrightnessAlgo::getTargetDbv(int brightness) {
  if (dbv_passthrough_ != 0) {
    return brightness;
  }
  return brightness2dbv(brightness);
}

int BrightnessAlgo::brightness2dbv(int brightness) {
  int out = (dbv_zero_mode_ == 0) ? 0 : brightness;
  if (brightness > bl_thr_ && dbv_thr_ >= 0) {
    const int denom = dbv_thr_ + 1;
    const int step = (denom > 0) ? ((bl_max_ - bl_thr_) / denom) : 1;
    if (step > 0 && dbv_mode_ == 1) {
      out = ((brightness - bl_thr_) / step) + dbv_thr_;
    } else if (dbv_mode_ == 2 && step > 0) {
      out = ((brightness - bl_thr_) / step) + dbv_thr_;
    } else {
      out = brightness;
    }
  } else {
    out = brightness;
  }
  return std::clamp(out, 0, max_dbv_);
}
