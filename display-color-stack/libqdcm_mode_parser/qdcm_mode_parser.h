// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: BSD-3-Clause-Clear
// Clean-room C++ rewrite of libqdcm-mode-parser.so (ABI parity).

#ifndef YASVARA_QDCM_MODE_PARSER_H_
#define YASVARA_QDCM_MODE_PARSER_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#if !defined(__LP64__)
#error "libqdcm-mode-parser targets 64-bit LP64 only"
#endif

static_assert(sizeof(void*) == 8U, "LP64 pointer width invariant");

namespace sdm {

enum class DispFeatureType : uint32_t {
  kUnknown = 0U,
  kGlobalPcc = 1U,
  kGlobalPa = 2U,
  kGlobalGc = 3U,
  kGlobalIgc = 4U,
  kGlobal3DLut = 5U,
  kGlobalDither = 6U,
  kGlobalPaDither = 7U,
  kGlobalDE = 8U,
  kHdrBlob = 9U,
  kGameBlob = 10U,
};

struct DispFeature {
  DispFeatureType type = DispFeatureType::kUnknown;
  uint32_t version = 0U;
  uint32_t flags = 0U;
  bool enabled = false;
  uint32_t max_value = 0xFFFFU;
  std::vector<uint32_t> lut_u32;
  std::vector<double> coeffs_f64;
  std::vector<float> coeffs_f32;
  std::vector<uint8_t> blob;
};

struct DispMode {
  int32_t id = -1;
  uint32_t intent = 0U;
  uint32_t gamut = 0U;
  uint32_t gamma = 0U;
  uint32_t mode_type = 0U;
  std::string name;
  std::vector<DispFeature> features;
};

struct DispModes {
  std::vector<DispMode> modes;

  ~DispModes() = default;
};

}  // namespace sdm

namespace qdcm {

constexpr uint32_t kQdcmStcMajorVersion = 2U;
constexpr uint32_t kQdcmStcMinorVersion = 0U;

constexpr uint32_t kExpectedStcPayloadSize = 0x18U;
constexpr uint32_t kExpectedHwConfigPayloadSize = 0x38U;
constexpr uint32_t kExpectedColorModeListSize = 0x20U;
constexpr uint32_t kExpectedColorModeListVersion = 0x60U;
constexpr uint32_t kExpectedPbDitherConfigSize = 0x28U;
constexpr uint32_t kExpectedPccCoeffDataSize = 0x118U;
constexpr uint32_t kPccCoeffCount = 34U;

constexpr uint32_t kPropModeList = 1U;
constexpr uint32_t kPropPbInvGammaHwConfig = 2U;
constexpr uint32_t kPropPbGammaHwConfig = 3U;
constexpr uint32_t kPropPbGamutHwConfig = 4U;
constexpr uint32_t kPropPbDitherHwConfig = 5U;

enum QdcmStcOps : uint32_t {
  kOpNone = 0U,
  kOpModeRender = 1U,
  kOpModeSwAssets = 2U,
};

struct QdcmStcPayload {
  uint32_t version = kExpectedStcPayloadSize;
  uint32_t prop = 0U;
  uint64_t len = 0U;
  void* payload = nullptr;
};
static_assert(sizeof(QdcmStcPayload) == kExpectedStcPayloadSize,
              "QdcmStcPayload size mismatch");

struct HwConfigPayload {
  uint32_t version = kExpectedHwConfigPayloadSize;
  uint32_t hw_asset_id = 0U;
  uint32_t len = 0U;
  uint32_t flags = 0U;
  uint64_t reserved[2] = {};
  void* hw_payload = nullptr;
  void* extra_data = nullptr;
  uint64_t extra_len = 0U;
};
static_assert(sizeof(HwConfigPayload) == kExpectedHwConfigPayloadSize,
              "HwConfigPayload size mismatch");

struct ColorModeDesc {
  int32_t id = -1;
  uint32_t intent = 0U;
  uint32_t gamut = 0U;
  uint32_t gamma = 0U;
  uint32_t mode_type = 0U;
  std::string name;
};

struct ModeListHeader {
  uint32_t version = kExpectedColorModeListVersion;
  uint32_t count = 0U;
  uint64_t reserved[2] = {};
  ColorModeDesc* items = nullptr;
};
static_assert(sizeof(ModeListHeader) == kExpectedColorModeListSize,
              "ModeListHeader size mismatch");

struct PbDitherHwConfig {
  uint32_t version = kExpectedPbDitherConfigSize;
  uint32_t enabled = 0U;
  uint32_t strength = 0U;
  uint32_t mode = 0U;
  uint32_t dither_len = 0U;
  uint32_t reserved = 0U;
  void* dither_data = nullptr;
  uint64_t flags = 0U;
};
static_assert(sizeof(PbDitherHwConfig) == kExpectedPbDitherConfigSize,
              "PbDitherHwConfig size mismatch");

struct PccCoeffBuffer {
  uint32_t version = kExpectedPccCoeffDataSize;
  uint8_t enabled = 0U;
  uint8_t reserved[3] = {};
  double coeffs[kPccCoeffCount] = {};
};
static_assert(sizeof(PccCoeffBuffer) == kExpectedPccCoeffDataSize,
              "PccCoeffBuffer size mismatch");

struct PostBlendLutCache {
  bool configured = false;
  uint32_t max_value = 0xFFFFU;
  std::vector<uint32_t> entries;
};

struct PostBlendGamutCache {
  bool configured = false;
  std::vector<float> matrix;
  std::vector<uint32_t> lut_entries;
};

class ScopedDlHandle {
 public:
  ScopedDlHandle() = default;
  explicit ScopedDlHandle(void* handle) : handle_(handle) {}
  ~ScopedDlHandle();

  ScopedDlHandle(const ScopedDlHandle&) = delete;
  ScopedDlHandle& operator=(const ScopedDlHandle&) = delete;
  ScopedDlHandle(ScopedDlHandle&& other) noexcept;
  ScopedDlHandle& operator=(ScopedDlHandle&& other) noexcept;

  bool Open(const char* path);
  void Reset();
  void* Sym(const char* symbol) const;
  explicit operator bool() const { return handle_ != nullptr; }

 private:
  void* handle_ = nullptr;
};

class QdcmModeParser {
 public:
  QdcmModeParser();
  virtual ~QdcmModeParser();

  QdcmModeParser(const QdcmModeParser&) = delete;
  QdcmModeParser& operator=(const QdcmModeParser&) = delete;

  virtual int Init(const std::string& panel_name);
  virtual int DeInit();
  virtual int SetProperty(const QdcmStcPayload& payload);
  virtual int GetProperty(QdcmStcPayload* payload);
  virtual int ProcessOps(QdcmStcOps op, const QdcmStcPayload& input,
                         QdcmStcPayload* output);

  int GetModesList(QdcmStcPayload* payload);
  int GetPbDitheHwConfig(QdcmStcPayload* payload);

  int SetPostBlendGammaConfig(const QdcmStcPayload& payload);
  int SetPostBlendGamutConfig(const QdcmStcPayload& payload);
  int SetPostBlendInvGammaConfig(const QdcmStcPayload& payload);

  int ProcessModeRenderIntent(const QdcmStcPayload& input,
                              QdcmStcPayload* output);
  int ProcessModeSwAssets(const QdcmStcPayload& input, QdcmStcPayload* output);

  int CombineQdcmMode(sdm::DispModes* base, sdm::DispModes* override_modes);
  int CreateColorModeFromQdcmMode(sdm::DispMode& disp_mode);

  int SetHDRBlobAsset(sdm::DispFeature* feature, HwConfigPayload* out);
  int SetGameBlobAsset(sdm::DispFeature* feature, HwConfigPayload* out);
  int SetGlobalDEAsset(sdm::DispFeature* feature, HwConfigPayload* out);
  int SetGlobalGcAsset(sdm::DispFeature* feature, HwConfigPayload* out);
  int SetGlobalPaAsset(sdm::DispFeature* feature, HwConfigPayload* out);
  int SetGlobalIgcAsset(sdm::DispFeature* feature, HwConfigPayload* out);
  int SetGlobalPccAsset(sdm::DispFeature* feature, HwConfigPayload* out);
  int SetGlobal3DLutAsset(sdm::DispFeature* feature, HwConfigPayload* out);
  int SetGlobalDitherAsset(sdm::DispFeature* feature, HwConfigPayload* out);
  int SetGlobalPaDitherAsset(sdm::DispFeature* feature, HwConfigPayload* out);

 private:
  int SetLutAssetLocked(sdm::DispFeature* feature, HwConfigPayload* out,
                        uint32_t asset_id, uint32_t default_max);
  int SetBlobAssetLocked(sdm::DispFeature* feature, HwConfigPayload* out,
                         uint32_t asset_id);
  const sdm::DispMode* FindModeByIdLocked(int32_t mode_id) const;
  const sdm::DispMode* FindModeByTypeLocked(uint32_t mode_type) const;

  static constexpr const char* kLogLevelProp = "vendor.display.stcloglevel";
  static constexpr const char* kCombineModeSym = "GetCombineModeInterface";

  mutable std::mutex mutex_;
  bool initialized_ = false;
  int32_t log_level_ = 0;
  std::string panel_name_;

  std::unique_ptr<sdm::DispModes> disp_modes_;
  std::vector<ColorModeDesc> color_mode_descs_;
  std::map<int32_t, size_t> mode_id_index_;
  int32_t curr_mode_id_ = -1;

  PostBlendLutCache inv_gamma_cache_;
  PostBlendLutCache gamma_cache_;
  PostBlendGamutCache gamut_cache_;
  PbDitherHwConfig pb_dither_cfg_ = {};
  std::vector<uint8_t> pb_dither_bytes_;

  PccCoeffBuffer pcc_scratch_ = {};
  std::vector<uint32_t> lut_scratch_;
  std::vector<uint8_t> blob_scratch_;

  ScopedDlHandle combine_mode_lib_;
};

}  // namespace qdcm

extern "C" __attribute__((visibility("default"))) qdcm::QdcmModeParser*
GetQdcmStcInterface(uint32_t major_version, uint32_t minor_version);

#endif  // YASVARA_QDCM_MODE_PARSER_H_
