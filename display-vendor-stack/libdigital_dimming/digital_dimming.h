// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
// Clean-room C++ + NEON128 Rust rewrite of libdigital-dimming.so.

#pragma once

#include <private/generic_intf.h>
#include <private/generic_payload.h>
#include <private/snapdragon_color_intf.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

struct DimmingBlInfo {
  uint32_t flags = 0;
  uint32_t brightness = 0;
  uint32_t min_brightness = 0;
  uint32_t max_brightness = 0;
  uint64_t reserved[2] = {};
};

enum class DimmingBlParams : uint32_t {
  kDimmingScale = 0,
  kDimmingLuts = 1,
  kDimmingStatus = 2,
};

enum class DimmingBlOps : uint32_t {
  kNoOp = 0,
};

template <typename KeyT, typename InfoT>
class ObserverInterface {
 public:
  virtual ~ObserverInterface() = default;
  virtual int Notify(const InfoT& info) = 0;
};

template <typename KeyT, typename InfoT>
class SubjectInterface {
 public:
  virtual ~SubjectInterface() = default;
  virtual int RegisterObserver(const KeyT& name, ObserverInterface<KeyT, InfoT>* obs) = 0;
  virtual int UnregisterObserver(const KeyT& name, ObserverInterface<KeyT, InfoT>* obs) = 0;
};

struct QueuePayload {
  DimmingBlInfo info{};
};

namespace digitaldimming {

enum class DigitalDimmingParams : uint32_t {
  kUnknown = 0,
};

enum class DigitalDimmingOps : uint32_t {
  kUnknown = 0,
};

class DigitalDimmingInterface {
 public:
  virtual ~DigitalDimmingInterface() = default;
  virtual int Init() = 0;
  virtual int Deinit() = 0;
  virtual int SetParameter(DigitalDimmingParams param, const sdm::GenericPayload& in) = 0;
  virtual int GetParameter(DigitalDimmingParams param, sdm::GenericPayload* out) = 0;
  virtual int ProcessOps(DigitalDimmingOps op, const sdm::GenericPayload& in,
                         sdm::GenericPayload* out) = 0;
};

__attribute__((visibility("default")))
void Dimming(const double& gamma,
             const double& bl_in,
             const double& min_bl,
             const double& pcc_thresh,
             double* bl_linear,
             double* pcc_gain);

class __attribute__((visibility("default"))) DigitalDimming
    : public DigitalDimmingInterface,
      public ObserverInterface<std::string, DimmingBlInfo> {
 public:
  static const std::string kClientName;

  DigitalDimming(
      std::shared_ptr<SubjectInterface<std::string, DimmingBlInfo>> bl_subject,
      std::shared_ptr<sdm::GenericIntf<DimmingBlParams, DimmingBlOps, sdm::GenericPayload>> bl_scale,
      std::shared_ptr<snapdragoncolor::ScPostBlendInterface> stc_intf,
      const std::string& panel_name);
  ~DigitalDimming() override;

  int Init() override;
  int Deinit() override;
  int SetParameter(DigitalDimmingParams param, const sdm::GenericPayload& in) override;
  int GetParameter(DigitalDimmingParams param, sdm::GenericPayload* out) override;
  int ProcessOps(DigitalDimmingOps op, const sdm::GenericPayload& in,
                 sdm::GenericPayload* out) override;
  int Notify(const DimmingBlInfo& info) override;

  int Process();
  int ProcessBackLightCmd(const QueuePayload& cmd);
  int SetPccAttn(const double& atten);
  int SetDimmingLuts();
  int SetDimmingScale();
  int SetDimmingStatus();
  int CalculateDimmingLuts(
      const double& gamma,
      const uint32_t& min_bl,
      const uint32_t& panel_bl_max,
      const uint32_t& os_bl_max,
      const std::vector<std::pair<uint32_t, uint32_t>>& ranges);

 private:
  std::shared_ptr<SubjectInterface<std::string, DimmingBlInfo>> bl_subject_;
  std::shared_ptr<sdm::GenericIntf<DimmingBlParams, DimmingBlOps, sdm::GenericPayload>> bl_scale_;
  std::shared_ptr<snapdragoncolor::ScPostBlendInterface> stc_intf_;
  std::string panel_name_;

  std::mutex lock_;
  bool init_done_ = false;
  double gamma_ = 2.2;
  double pcc_thresh_ = 0.0;
  double last_pcc_atten_ = 1.0;
  std::vector<double> pcc_atten_values_;
};

class __attribute__((visibility("default"))) DigitalDimmingDefault
    : public DigitalDimmingInterface,
      public ObserverInterface<std::string, DimmingBlInfo> {
 public:
  static const std::string kClientName;

  DigitalDimmingDefault(
      std::shared_ptr<SubjectInterface<std::string, DimmingBlInfo>> bl_subject,
      std::shared_ptr<sdm::GenericIntf<DimmingBlParams, DimmingBlOps, sdm::GenericPayload>> bl_scale,
      std::shared_ptr<snapdragoncolor::ScPostBlendInterface> stc_intf,
      const std::string& panel_name);
  ~DigitalDimmingDefault() override;

  int Init() override;
  int Deinit() override;
  int SetParameter(DigitalDimmingParams param, const sdm::GenericPayload& in) override;
  int GetParameter(DigitalDimmingParams param, sdm::GenericPayload* out) override;
  int ProcessOps(DigitalDimmingOps op, const sdm::GenericPayload& in,
                 sdm::GenericPayload* out) override;
  int Notify(const DimmingBlInfo& info) override;

 private:
  std::shared_ptr<SubjectInterface<std::string, DimmingBlInfo>> bl_subject_;
  std::shared_ptr<sdm::GenericIntf<DimmingBlParams, DimmingBlOps, sdm::GenericPayload>> bl_scale_;
  std::shared_ptr<snapdragoncolor::ScPostBlendInterface> stc_intf_;
  std::string panel_name_;
  bool init_done_ = false;
};

}  // namespace digitaldimming

extern "C" __attribute__((visibility("default")))
digitaldimming::DigitalDimmingInterface* GetDigitalDimmingInterface(
    std::shared_ptr<SubjectInterface<std::string, DimmingBlInfo>> bl_subject,
    std::shared_ptr<sdm::GenericIntf<DimmingBlParams, DimmingBlOps, sdm::GenericPayload>> bl_scale,
    std::shared_ptr<snapdragoncolor::ScPostBlendInterface> stc_intf,
    const std::string& panel_name);
