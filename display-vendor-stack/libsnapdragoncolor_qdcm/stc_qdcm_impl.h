// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
// Clean-room C++ + NEON128 Rust rewrite of libsnapdragoncolor-qdcm.so (ABI v2.0).

#ifndef YASVARA_STC_QDCM_IMPL_H_
#define YASVARA_STC_QDCM_IMPL_H_

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <private/snapdragon_color_intf.h>

namespace snapdragoncolor {

constexpr uint32_t kCustomPropGetSupportHwAssets = 0x800;
constexpr uint32_t kCustomPropGetDimmingSupport  = 0x806;
constexpr uint32_t kCustomPropSetDimmingPcc      = 0x807;
constexpr uint32_t kCustomPropSetBacklightIntf   = 0x808;

constexpr uint32_t kExpectedScPayloadSize         = 0x18;
constexpr uint32_t kExpectedHwConfigOutSize       = 0x20;
constexpr uint32_t kExpectedColorModeListSize     = 0x20;
constexpr uint32_t kExpectedColorModeListVersion  = 0x60;
constexpr uint32_t kExpectedPbHwConfigSize        = 0x28;
constexpr uint32_t kExpectedHwConfigPayloadSize   = 0x38;
constexpr uint32_t kExpectedColorTransformSize    = 0x44;
constexpr uint32_t kExpectedPccCoeffDataSize      = 0x118;
constexpr uint32_t kExpectedPccMergeInSize        = 0x228;
constexpr uint32_t kExpectedModeRenderInputSize   = 0xb60;
constexpr uint32_t kPccPayloadBodyBytes           = 0x110;

struct QdcmPccCoeffData {
  uint32_t version = kExpectedPccCoeffDataSize;
  uint8_t enabled = 0;
  uint8_t reserved[3] = {};
  double coeffs[34] = {};
};
static_assert(sizeof(QdcmPccCoeffData) == kExpectedPccCoeffDataSize,
              "QdcmPccCoeffData size mismatch");

struct DimmingBlInfo {
  uint32_t flags = 0;
  uint32_t brightness = 0;
  uint32_t min_brightness = 0;
  uint32_t max_brightness = 0;
  uint64_t reserved[2] = {};
};
static_assert(sizeof(DimmingBlInfo) == 0x20, "DimmingBlInfo size mismatch");

class DimmingBlObserver {
 public:
  virtual ~DimmingBlObserver() = default;
  virtual int Notify(const DimmingBlInfo &info) = 0;
};

class DimmingBlSubject {
 public:
  virtual ~DimmingBlSubject() = default;
  virtual int RegisterObserver(const std::string &name, DimmingBlObserver *observer) = 0;
  virtual int UnregisterObserver(const std::string &name, DimmingBlObserver *observer) = 0;
};

class ScopedDlHandle {
 public:
  ScopedDlHandle() = default;
  explicit ScopedDlHandle(void *handle) : handle_(handle) {}
  ~ScopedDlHandle();

  ScopedDlHandle(const ScopedDlHandle &) = delete;
  ScopedDlHandle &operator=(const ScopedDlHandle &) = delete;
  ScopedDlHandle(ScopedDlHandle &&other) noexcept;
  ScopedDlHandle &operator=(ScopedDlHandle &&other) noexcept;

  bool Open(const char *path);
  void Reset();
  void *Sym(const char *symbol) const;
  explicit operator bool() const { return handle_ != nullptr; }

 private:
  void *handle_ = nullptr;
};

class StcQdcmImpl : public ScPostBlendInterface, public DimmingBlObserver {
 public:
  StcQdcmImpl();
  ~StcQdcmImpl() override;

  StcQdcmImpl(const StcQdcmImpl &) = delete;
  StcQdcmImpl &operator=(const StcQdcmImpl &) = delete;

  int Init(const std::string &panel_name) override;
  int DeInit() override;
  int SetProperty(const ScPayload &payload) override;
  int GetProperty(ScPayload *payload) override;
  int ProcessOps(ScOps op, const ScPayload &input, ScPayload *output) override;

  int Notify(const DimmingBlInfo &info) override;

 private:
  int LoadQdcmAlgoLib(const std::string &panel_name);
  int LoadBrightnessAwareParserLib(const std::string &panel_name);

  int SetPostBlendInvGammaConfig(const ScPayload &payload);
  int SetPostBlendGammaConfig(const ScPayload &payload);
  int SetPostBlendGamutConfig(const ScPayload &payload);
  int SetColorTransform(const ScPayload &payload);
  int NotifyDisplayCalibrationMode(const ScPayload &payload);
  int SetLtmPccConfig(const ScPayload &payload);
  int SetDimmingPcc(const ScPayload &payload);
  int SetBacklightIntf(const ScPayload &payload);

  int GetModesList(ScPayload *payload);
  int GetNeedsUpdate(ScPayload *payload);
  int GetSupportTonemap(ScPayload *payload);
  int GetSupportHwAssets(ScPayload *payload);
  int GetPbDitheHwConfig(ScPayload *payload);
  int GetDimmingSupport(ScPayload *payload);

  int ProcessModeRenderIntent(const ScPayload &input, ScPayload *output);
  int ProcessModeSwAssets(const ScPayload &input, ScPayload *output);

  int ConvertHwConfigOutputParams(const HwConfigOutputParams &in,
                                  HwConfigOutputParams *out);
  int ConvertPassthroughPayload(const HwConfigPayload &in, HwConfigPayload *out);

  int ApplyColorTransform(bool enable, const QdcmPccCoeffData *pcc,
                          HwConfigOutputParams *out);
  int ApplyPccAttenuationFactor(HwConfigOutputParams *out);
  bool ColorIntfPCCMultiply(const QdcmPccCoeffData *pcc_trans,
                            const QdcmPccCoeffData *pcc_active,
                            QdcmPccCoeffData *pcc_out);
  static bool Color3x3PCCMultiply(const QdcmPccCoeffData *pcc_trans,
                                  const QdcmPccCoeffData *pcc_active,
                                  QdcmPccCoeffData *pcc_out);
  static bool CompareColorModes(const ColorMode &a, const ColorMode &b);
  static bool VersionCheck(const void *ptr, uint32_t expected, const char *fn);

  static constexpr const char *kModeParserLib   = "libqdcm-json-mode-parser.so";
  static constexpr const char *kModeParserSym   = "GetQdcmStcInterface";
  static constexpr const char *kQdcmAlgoLib     = "libqdcm-algo.so";
  static constexpr const char *kQdcmAlgoSym     = "GetQdcmAlgoInterface";
  static constexpr const char *kBaParserLib     = "libsdm-brightnessaware-parser.so";
  static constexpr const char *kBaParserSym     = "GetBrightnessAwareFactoryIntf";
  static constexpr const char *kObserverName    = "QdcmStcImpl";

  mutable std::mutex lock_;

  ScopedDlHandle mode_parser_lib_;
  ScopedDlHandle qdcm_algo_lib_;
  ScopedDlHandle ba_parser_lib_;

  ScPostBlendInterface *mode_parser_intf_ = nullptr;
  ScPostBlendInterface *qdcm_algo_intf_ = nullptr;
  void *ba_parser_intf_ = nullptr;

  DimmingBlSubject *backlight_subject_ = nullptr;
  bool backlight_registered_ = false;
  DimmingBlInfo last_bl_info_ = {};
  DimmingBlInfo notified_bl_info_ = {};

  bool init_done_ = false;
  bool qdcm_algo_ready_ = false;
  bool ba_parser_ready_ = false;
  std::atomic<bool> needs_update_{false};

  bool color_transform_active_ = false;
  QdcmPccCoeffData color_transform_pcc_ = {};

  bool ltm_pcc_enabled_ = false;
  bool ltm_pcc_prev_enabled_ = false;
  QdcmPccCoeffData ltm_pcc_ = {};

  double pcc_attenuation_factor_ = 1.0;

  PostBlendInverseGammaHwConfig inv_gamma_cfg_ = {};
  PostBlendGammaHwConfig gamma_cfg_ = {};
  PostBlendGamutHwConfig gamut_cfg_ = {};
};

}  // namespace snapdragoncolor

extern "C" snapdragoncolor::ScPostBlendInterface *GetScPostBlendInterface(
    uint32_t major_version, uint32_t minor_version);

#endif  // YASVARA_STC_QDCM_IMPL_H_
