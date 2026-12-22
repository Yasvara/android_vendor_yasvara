// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef __BA_PARSER_IMP_H__
#define __BA_PARSER_IMP_H__

#include <json/json.h>

#include <mutex>
#include <string>
#include <vector>

#include "brightness_aware_intf.h"

namespace sdm {

class BAParserImp final : public BrightnessAwareParserIntf {
 public:
  explicit BAParserImp(const std::string& panel_name);
  ~BAParserImp() override = default;

  int Init() override;
  int Deinit() override;
  int SetParameter(BrightnessAwareParams param, const GenericPayload& in) override;
  int GetParameter(BrightnessAwareParams param, GenericPayload* out) override;
  int ProcessOps(BrightnessAwareOps op, const GenericPayload& in,
                 GenericPayload* out) override;

 private:
  int GetInterval(GenericPayload* out);
  int ProcessConfig(const GenericPayload& in, GenericPayload* out);

  bool ParseFile(const std::string& path, std::vector<BrightnessAwareMode>& modes,
                 int32_t* out_interval) const;
  std::string ReadFromFile(const std::string& path) const;
  bool PopulateJsonValue(const std::string& json_str, Json::Value& root) const;
  int ParseBrightnessAwareModes(const std::string& json_str,
                                std::vector<BrightnessAwareMode>& modes,
                                int32_t* out_interval) const;
  int ParseBrightnessAwareMode(const Json::Value& node, const std::string& mode_name,
                               BrightnessAwareMode* out_mode) const;
  int32_t GetColorPrimary(const std::string& name) const;
  int32_t GetGammaTransfer(const std::string& name) const;

  std::mutex mutex_;
  std::vector<BrightnessAwareMode> modes_;
  std::string panel_name_;
  int32_t interval_ = kBADefaultInterval;
  bool initialized_ = false;

  static constexpr const char* kSearchDirs[4] = {
      "/data/vendor/display",
      "/vendor/etc/display",
      "/oem/etc",
      "/odm/etc/display",
  };
  static constexpr const char* kBaseFilename = "qdcm_brightness_aware_calib_data";
};

class BrightnessAwareFactoryIntfImp final : public BrightnessAwareFactoryIntf {
 public:
  BrightnessAwareFactoryIntfImp() = default;
  ~BrightnessAwareFactoryIntfImp() override = default;

  std::unique_ptr<BrightnessAwareParserIntf> CreateBrightnessAwareParser(
      std::string panel_name) override;
};

}  // namespace sdm

#endif  // __BA_PARSER_IMP_H__
