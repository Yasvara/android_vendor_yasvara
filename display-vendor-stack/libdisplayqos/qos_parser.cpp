// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "display_qos.h"

#include <tinyxml2.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>

const char *kXmlPath = "/vendor/etc/display/";

QOSParserImpl *QOSParserImpl::instance_ = nullptr;
int QOSParserImpl::instance_count_ = 0;
std::mutex QOSParserImpl::parser_lock_;
std::unordered_map<unsigned int, std::unordered_map<int, float>> QOSParserImpl::variable_values_;

namespace {
constexpr int kMaxParamId = 81;

bool ParseParamIndex(const char *name, int *out_id) {
  if (!name || !out_id || std::strncmp(name, "Param", 5) != 0) return false;
  char *end = nullptr;
  long v = std::strtol(name + 5, &end, 10);
  if (end == name + 5 || *end != '\0' || v < 0 || v > kMaxParamId) return false;
  *out_id = static_cast<int>(v);
  return true;
}
}  // namespace

QOSParserImpl *QOSParserImpl::GetInstance() {
  std::lock_guard<std::mutex> guard(parser_lock_);
  if (!instance_) {
    instance_ = new (std::nothrow) QOSParserImpl();
    if (!instance_) return nullptr;
  }
  ++instance_count_;
  return instance_;
}

void QOSParserImpl::DeleteInstance() {
  std::lock_guard<std::mutex> guard(parser_lock_);
  if (instance_count_ <= 0 || !instance_) return;
  if (--instance_count_ == 0) {
    delete instance_;
    instance_ = nullptr;
    variable_values_.clear();
  }
}

const char *QOSParserImpl::XMLParamToString(int param_id) {
  static constexpr const char *kNames[kMaxParamId + 1] = {
      "Param0",  "Param1",  "Param2",  "Param3",  "Param4",  "Param5",  "Param6",  "Param7",
      "Param8",  "Param9",  "Param10", "Param11", "Param12", "Param13", "Param14", "Param15",
      "Param16", "Param17", "Param18", "Param19", "Param20", "Param21", "Param22", "Param23",
      "Param24", "Param25", "Param26", "Param27", "Param28", "Param29", "Param30", "Param31",
      "Param32", "Param33", "Param34", "Param35", "Param36", "Param37", "Param38", "Param39",
      "Param40", "Param41", "Param42", "Param43", "Param44", "Param45", "Param46", "Param47",
      "Param48", "Param49", "Param50", "Param51", "Param52", "Param53", "Param54", "Param55",
      "Param56", "Param57", "Param58", "Param59", "Param60", "Param61", "Param62", "Param63",
      "Param64", "Param65", "Param66", "Param67", "Param68", "Param69", "Param70", "Param71",
      "Param72", "Param73", "Param74", "Param75", "Param76", "Param77", "Param78", "Param79",
      "Param80", "Param81",
  };
  return (param_id >= 0 && param_id <= kMaxParamId) ? kNames[param_id] : "Unknown";
}

int QOSParserImpl::DetermineXML(unsigned int hw_version, std::string *xml_name) {
  if (!xml_name) return -1;
  switch (hw_version) {
    case 0x1240: *xml_name = "DPU1240.xml"; return 0;
    case 0x1230: *xml_name = "DPU1230.xml"; return 0;
    case 0x1010: *xml_name = "DPU1010.xml"; return 0;
    default: break;
  }
  const unsigned int major = (hw_version >> 8) & 0xFFu;
  switch (major) {
    case 0x12: *xml_name = "DPU12__.xml"; return 0;
    case 0x11: *xml_name = "DPU11__.xml"; return 0;
    case 0x10: *xml_name = "DPU10__.xml"; return 0;
    case 0x09: *xml_name = "DPU9__.xml";  return 0;
    default:
      xml_name->clear();
      return -1;
  }
}

int QOSParserImpl::ExtractValueFrom(tinyxml2::XMLElement *elem,
                                    std::unordered_map<int, float> *out) {
  if (!elem || !out) return -1;
  for (auto *child = elem->FirstChildElement(); child; child = child->NextSiblingElement()) {
    const char *tag = child->Value();
    int id = -1;
    if (!ParseParamIndex(tag, &id)) continue;
    float val = 0.0f;
    if (child->QueryFloatText(&val) == tinyxml2::XML_SUCCESS) {
      (*out)[id] = val;
    }
  }
  return 0;
}

int QOSParserImpl::HandleHWOverrides(unsigned int /*hw_version*/,
                                     std::unordered_map<int, float> *out,
                                     tinyxml2::XMLElement *root) {
  if (!out || !root) return -1;
  auto *overrides = root->FirstChildElement("Overrides");
  if (!overrides) return 0;
  for (auto *ov = overrides->FirstChildElement(); ov; ov = ov->NextSiblingElement()) {
    ExtractValueFrom(ov, out);
  }
  return 0;
}

int QOSParserImpl::ParseXML(unsigned int hw_version, std::unordered_map<int, float> *out) {
  if (!out) return -1;
  std::string filename;
  if (DetermineXML(hw_version, &filename) != 0) return -1;

  std::string full_path = std::string(kXmlPath ? kXmlPath : "/vendor/etc/display/") + filename;
  tinyxml2::XMLDocument doc;
  if (doc.LoadFile(full_path.c_str()) != tinyxml2::XML_SUCCESS) return -1;

  auto *xml_root = doc.FirstChildElement("XML");
  if (!xml_root) return -1;
  auto *hw_root = xml_root->FirstChildElement();
  if (!hw_root) return -1;

  ExtractValueFrom(hw_root, out);
  HandleHWOverrides(hw_version, out, hw_root);
  return 0;
}

int QOSParserImpl::Parse(unsigned int hw_version) {
  std::lock_guard<std::mutex> guard(parser_lock_);
  if (variable_values_.find(hw_version) != variable_values_.end()) return 0;

  std::unordered_map<int, float> table;
  if (ParseXML(hw_version, &table) != 0) return -1;
  variable_values_[hw_version] = std::move(table);
  return 0;
}

int QOSParserImpl::GetParam(QOSParserInterface *intf, int param_id, float *value) {
  if (!intf || !value || param_id < 0 || param_id > kMaxParamId) return -1;
  std::lock_guard<std::mutex> guard(parser_lock_);
  if (!instance_) return -1;
  auto hw_it = variable_values_.find(intf->hw_version);
  if (hw_it == variable_values_.end()) return -1;
  auto it = hw_it->second.find(param_id);
  if (it == hw_it->second.end()) return -1;
  *value = it->second;
  return 0;
}

int QOSParserImpl::SetParam(QOSParserInterface *intf, int param_id, float value) {
  if (!intf || param_id < 0 || param_id > kMaxParamId) return -1;
  std::lock_guard<std::mutex> guard(parser_lock_);
  if (!instance_) return -1;
  variable_values_[intf->hw_version][param_id] = value;
  return 0;
}

extern "C" {
int OpenQosParser(QOSParserInterface **intf, unsigned int hw_version) {
  if (!intf) return -1;
  if (!QOSParserImpl::GetInstance()) return -1;
  if (QOSParserImpl::Parse(hw_version) != 0) {
    QOSParserImpl::DeleteInstance();
    return -1;
  }
  auto *handle = new (std::nothrow) QOSParserInterface();
  if (!handle) {
    QOSParserImpl::DeleteInstance();
    return -1;
  }
  handle->hw_version = hw_version;
  *intf = handle;
  return 0;
}

int CloseQosParser(QOSParserInterface *intf) {
  if (!intf) return -1;
  delete intf;
  QOSParserImpl::DeleteInstance();
  return 0;
}
}
