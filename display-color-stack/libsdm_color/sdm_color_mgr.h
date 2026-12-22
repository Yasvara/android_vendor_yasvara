// SPDX-License-Identifier: Apache-2.0
// Clean-room C++ implementation for libsdm-color (SDM Display Color Manager).

#ifndef SDM_COLOR_MGR_H_
#define SDM_COLOR_MGR_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#if defined(__GNUC__) || defined(__clang__)
#define SDM_COLOR_EXPORT __attribute__((visibility("default")))
#else
#define SDM_COLOR_EXPORT
#endif

struct disp_pa_range {
  int32_t hue_min = -180;
  int32_t hue_max = 180;
  float sat_min = -1.0f;
  float sat_max = 1.0f;
  float val_min = -1.0f;
  float val_max = 1.0f;
  float cont_min = -1.0f;
  float cont_max = 1.0f;
  float sat_thresh_min = 0.0f;
  float sat_thresh_max = 1.0f;
};

struct disp_mem_color_range {
  disp_pa_range skin{};
  disp_pa_range sky{};
  disp_pa_range foliage{};
};

struct pcc_coeff_data {
  double r_coeff[11]{};
  double g_coeff[11]{};
  double b_coeff[11]{};
};

struct lut_info {
  uint32_t flags = 0;
  uint32_t num_entries = 0;
  const uint32_t* r = nullptr;
  const uint32_t* g = nullptr;
  const uint32_t* b = nullptr;
};

struct rgb_entry {
  uint32_t r = 0;
  uint32_t g = 0;
  uint32_t b = 0;
};

struct lut3d_info {
  uint32_t flags = 0;
  uint32_t lut3d_dim = 0;
  uint32_t num_entries = 0;
  const rgb_entry* entries = nullptr;
};

struct lut3d_info_coarse {
  uint32_t flags = 0;
  uint32_t lut3d_dim = 0;
  uint32_t num_entries = 0;
  const rgb_entry* entries = nullptr;
};

struct dither_coeff_data {
  uint32_t flags = 0;
  uint32_t g_y_depth = 0;
  uint32_t r_cr_depth = 0;
  uint32_t b_cb_depth = 0;
  uint32_t temporal_en = 0;
  uint32_t matrix[16]{};
};

struct pa_dither_cfg_data {
  uint32_t flags = 0;
  uint32_t strength = 0;
  uint32_t offset_en = 0;
  uint32_t matrix[16]{};
};

struct version_info {
  uint32_t major = 0;
  uint32_t minor = 0;
  uint32_t rev = 0;
};

struct disp_mode_info {
  int32_t mode_id = -1;
  uint32_t disp_id = 0;
  uint32_t mode_type = 0;
  char name[128]{};
};

struct disp_frame_capture_caps {
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t format = 0;
};

enum DisplayPAEnableFlags : uint32_t {
  kPAEnableNone = 0u,
  kPAEnableGlobal = 1u << 0,
  kPAEnableMemColorSkin = 1u << 1,
  kPAEnableMemColorSky = 1u << 2,
  kPAEnableMemColorFoliage = 1u << 3,
  kPAEnableSixZone = 1u << 4,
};

namespace snapdragoncolor {

struct HwConfigPayload {
  uint32_t version = 0x38u;
  std::string hw_asset;
  std::shared_ptr<void> hw_payload;
  uint32_t hw_payload_len = 0u;
};
static_assert(sizeof(HwConfigPayload) == 0x38u, "HwConfigPayload ABI must be 0x38");

struct RenderIntentMapList {
  std::vector<std::pair<int32_t, int32_t>> intent_map;
};

}  // namespace snapdragoncolor

namespace sdm {

enum DisplayError : int32_t {
  kErrorNone = 0,
  kErrorUndefined = -1,
  kErrorNotSupported = -2,
  kErrorParameters = -3,
  kErrorMemory = -4,
  kErrorNoSpace = -5,
  kErrorPermission = -6,
  kErrorVersion = -7,
  kErrorTimeOut = -8,
};

enum SDMDisplayType : int32_t {
  kBuiltIn = 0,
  kPluggable = 1,
  kVirtual = 2,
};

enum PPGlobalColorFeatureID : uint32_t {
  kGlobalColorFeaturePcc = 0,
  kGlobalColorFeatureIgc = 1,
  kGlobalColorFeaturePgc = 2,
  kGlobalColorFeatureMixerGc = 3,
  kGlobalColorFeaturePaV2 = 4,
  kGlobalColorFeatureDither = 5,
  kGlobalColorFeatureCWBDither = 6,
  kGlobalColorFeatureGamut = 7,
  kGlobalColorFeaturePADither = 8,
  kGlobalColorFeatureMax = 9,
  kGlobalColorFeatureLtm = 9,
};

struct PPHWAttributes {
  uint32_t panel_width = 0;
  uint32_t panel_height = 0;
  uint32_t version = 0;
  uint32_t max_pcc_ver = 6;
  uint32_t max_igc_ver = 5;
  uint32_t max_pgc_ver = 2;
  uint32_t max_gamut_ver = 4;
  uint32_t max_pa_ver = 2;
  std::string panel_name;
};

struct PPFeatureInfo {
  uint32_t version = 0;
  uint32_t enable_flags = 0;
  uint32_t feature_id = 0;
  std::vector<uint8_t> payload;
};

struct PPFeaturesConfig {
  std::array<std::unique_ptr<PPFeatureInfo>, kGlobalColorFeatureMax> features{};
  uint32_t dirty_mask = 0;
};

struct PPDisplayAPIPayload {
  uint32_t version = 0;
  uint32_t size = 0;
  void* payload = nullptr;
};

struct PPPendingParams {
  uint32_t action = 0;
  uint32_t param = 0;
};

struct ColorAPIDisplayMode {
  int32_t mode_id = -1;
  uint32_t mode_type = 0;
  char name[128]{};
};

struct SDEDisplayMode {
  int32_t mode_id = -1;
  uint32_t mode_type = 0;
  std::string name;
  std::vector<std::pair<std::string, std::string>> attributes;
};

struct SDEPccCfg {
  uint32_t version = 0;
  uint32_t enable = 0;
  int32_t r[11]{};
  int32_t g[11]{};
  int32_t b[11]{};
  void Init(uint32_t ver);
};

struct SDEPccV4Cfg {
  uint32_t version = 0;
  uint32_t enable = 0;
  int32_t r[11]{};
  int32_t g[11]{};
  int32_t b[11]{};
  void Init(uint32_t ver);
};

struct SDEPgcLUTData {
  uint32_t version = 0;
  uint32_t enable = 0;
  std::vector<uint32_t> r;
  std::vector<uint32_t> g;
  std::vector<uint32_t> b;
};

struct SDEIgcLUTData {
  uint32_t version = 0;
  uint32_t enable = 0;
  std::vector<uint32_t> r;
  std::vector<uint32_t> g;
  std::vector<uint32_t> b;
};

struct SDEIgcV30LUTData : public SDEIgcLUTData {};
struct SDEIgcV50LUTData : public SDEIgcLUTData {};

struct SDEGamutCfg {
  uint32_t version = 0;
  uint32_t enable = 0;
  uint32_t mode = 0;
  uint32_t dim = 0;
  std::vector<rgb_entry> entries;
};

struct SDEDitherCfg {
  uint32_t version = 0;
  uint32_t enable = 0;
  uint32_t g_y_depth = 0;
  uint32_t r_cr_depth = 0;
  uint32_t b_cb_depth = 0;
  uint32_t temporal_en = 0;
  uint32_t matrix[16]{};
  void Init(uint32_t ver);
};

struct SDEPADitherData {
  uint32_t version = 0;
  uint32_t enable = 0;
  uint32_t strength = 0;
  uint32_t offset_en = 0;
  uint32_t matrix[16]{};
};

struct SDEPaMemColorData {
  int32_t adjust_p0 = 0;
  int32_t adjust_p1 = 0;
  int32_t adjust_p2 = 0;
  int32_t region_hue = 0;
  int32_t region_sat = 0;
  int32_t region_val = 0;
  int32_t hold_sat = 0;
  int32_t hold_val = 0;
  float hue_gain = 0.0f;
  int32_t sat_gain = 0;
  int32_t val_gain = 0;
  int32_t sat_adj = 0;
  int32_t val_adj = 0;
  float blend_gain = 0.0f;
};

struct SDEPaData {
  uint32_t version = 0;
  uint32_t flags = 0;
  int32_t hue_adj = 0;
  int32_t sat_adj = 0;
  int32_t val_adj = 0;
  int32_t cont_adj = 0;
  int32_t sat_thresh = 0;
  SDEPaMemColorData skin{};
  SDEPaMemColorData sky{};
  SDEPaMemColorData foliage{};
};

struct SDELtmPayload {
  uint32_t version = 0;
  uint32_t enable = 0;
  std::vector<float> curve;
  std::vector<float> weights;
};

namespace simd {

void FastCopy64B(void* dst, const void* src, size_t bytes) noexcept;
bool ValidateAllFiniteF32(const float* data, size_t count) noexcept;
bool ValidateAllFiniteF64(const double* data, size_t count) noexcept;
bool ClampAndSanitizeF32(float* data,
                         size_t count,
                         float min_val,
                         float max_val,
                         float fallback_val) noexcept;
bool ConvertF32ToSFixed(const float* src,
                        int32_t* dst,
                        size_t count,
                        uint32_t frac_bits,
                        int32_t min_fixed,
                        int32_t max_fixed) noexcept;
void ClampLutU32(const uint32_t* src,
                 uint32_t* dst,
                 size_t count,
                 uint32_t min_val,
                 uint32_t max_val) noexcept;
void ClampGamutEntries(const rgb_entry* src,
                       rgb_entry* dst,
                       size_t count,
                       uint32_t max_channel_val) noexcept;
bool ClampPaLtmPayload(float* dst,
                       const float* src,
                       size_t count,
                       float min_val,
                       float max_val) noexcept;

}  // namespace simd

class SDM_COLOR_EXPORT ColorAPIVersioning {
 public:
  static const uint32_t kSDEColorFeatureV17;
  static const uint32_t kUnsupportedFeature;
  static const version_info kColorAPIVersionInfo;

  static DisplayError GetAPIBlobVersion(uint32_t feature_id, version_info* info);
};

class SDM_COLOR_EXPORT PPAlgorithm {
 public:
  static int32_t kMCHueSkin;
  static int32_t kMCHueSky;
  static int32_t kMCHueFoliage;
  static float kSaturation;
  static float kContrast;
  static float kBright;
  static float kHue;
  static float kSatThreshold;
  static float kMemColorHue;
  static float kMemColorSat;
  static float kMemColorBright;
  static float kSZThreshold;
  static float kBRScale;
  static float kCONScale;
  static float kSATScale;
  static int32_t kHueConstraints[2];
  static int32_t kMCHueConstraints[2];
  static float kMCSatValConstraints[2];
  static float kSZThresholdConstraints[2];

  static float Degree2Radian(float deg) noexcept;
  static int32_t CapS88AndS16(bool is_s88, int32_t value) noexcept;
  static int32_t FloatToS4_9(float val) noexcept;
  static int32_t FloatToS8_8(float val) noexcept;
  static int32_t FloatToS2_10(float val) noexcept;
  static uint32_t DoubleToS13_3(double val) noexcept;
  static uint32_t DoubleToS17_3(double val) noexcept;
  static uint32_t DoubleToS3_15(double val) noexcept;
  static double S13_3ToDouble(uint32_t val) noexcept;
  static double S3_15ToDouble(uint32_t val) noexcept;
  static void TwosCompliment(unsigned long* val) noexcept;

  static int32_t ConvertHue(int32_t hue) noexcept;
  static int32_t ConvertSat(float sat) noexcept;
  static int32_t ConvertVal(float val) noexcept;
  static int32_t ConvertCont(float cont) noexcept;
  static int32_t ConvertSatThreshold(float thresh) noexcept;
  static float ComputeBlendGain(int32_t p0, int32_t p1, int32_t p2) noexcept;
  static int32_t ComputeSatValGain(float val, int32_t scale) noexcept;
  static DisplayError SatConvertUI2Raw(int32_t ui_val, double* out) noexcept;
  static DisplayError BrightConvertUI2Raw(int32_t ui_val, int32_t* out) noexcept;
  static DisplayError ContrastConvertUI2Raw(int32_t ui_val, double* out) noexcept;

  static DisplayError GetPaRange(uint32_t pa_version, disp_pa_range* range) noexcept;
  static DisplayError GetMemColorUserAdjustableRange(
      disp_mem_color_range* range) noexcept;

  static DisplayError ConvertPccCoeff(const pcc_coeff_data* in,
                                      SDEPccCfg* out) noexcept;
  static DisplayError ConvertPccCoeffCommon(const pcc_coeff_data* in,
                                            SDEPccV4Cfg* out) noexcept;
  static DisplayError ConvertPccV4Coeff(const pcc_coeff_data* in,
                                        SDEPccV4Cfg* out) noexcept;
  static DisplayError ConvertPccV6Coeff(const pcc_coeff_data* in,
                                        SDEPccV4Cfg* out) noexcept;
  static DisplayError ConvertGcCoeff(const lut_info* in,
                                     SDEPgcLUTData* out) noexcept;
  static DisplayError ConvertIgcCoeff(const lut_info* in,
                                      SDEIgcLUTData* out) noexcept;
  static DisplayError ConvertIgcV30Coeff(const lut_info* in,
                                         SDEIgcV30LUTData* out) noexcept;
  static DisplayError ConvertIgcV50Coeff(const lut_info* in,
                                         SDEIgcV50LUTData* out) noexcept;
  static DisplayError ConvertGamutCoeff(lut3d_info* in,
                                        SDEGamutCfg* out) noexcept;
  static DisplayError ConvertGamutCoarseCoeff(lut3d_info_coarse* in,
                                              SDEGamutCfg* out) noexcept;
  static DisplayError ConvertDitherCoeff(const dither_coeff_data* in,
                                         SDEDitherCfg* out) noexcept;
  static DisplayError ConvertPADitherCoeff(const pa_dither_cfg_data* in,
                                           SDEPADitherData* out) noexcept;
};

SDM_COLOR_EXPORT bool GamutLutCompare(rgb_entry a, rgb_entry b) noexcept;
SDM_COLOR_EXPORT void GamutMergeSort(rgb_entry* entries,
                                     rgb_entry* temp,
                                     int32_t left,
                                     uint32_t right,
                                     uint32_t dim) noexcept;
SDM_COLOR_EXPORT int32_t GamutGetDimFromNumEntries(int32_t num_entries,
                                                   int32_t fallback_dim) noexcept;

class SDM_COLOR_EXPORT DispFeature {
 public:
  DispFeature() = default;
  DispFeature(bool enable, uint32_t id, uint32_t size, uint8_t* data);
  ~DispFeature() = default;

  DisplayError Init(uint32_t id, int32_t size, bool enable);
  DisplayError CopyFeature(DispFeature* dst);

  bool enabled_ = false;
  uint32_t feature_id_ = 0;
  std::vector<uint8_t> data_;
};

class SDM_COLOR_EXPORT PccLut {
 public:
  PccLut() = default;
  ~PccLut() = default;

  DisplayError Init(int32_t size);
  DisplayError CopyData(PccLut* dst);

  std::vector<pcc_coeff_data> entries_;
};

struct UserFeature {
  uint32_t id = 0;
  int32_t value = 0;
};

struct ModeInfo {
  int32_t id = -1;
  uint32_t type = 0;
  std::string name;
};

struct DispMode {
  UserFeature user_feature{};
  ModeInfo info{};
  std::vector<DispFeature> features;
  std::vector<std::pair<std::string, std::string>> attributes;
};

template <typename T1, typename T2, typename T3>
class GenericIntf {
 public:
  virtual ~GenericIntf() = default;
};

struct GenericPayload {
  uint32_t version = 0;
  uint32_t size = 0;
  void* payload = nullptr;
};

using SPRIntf = GenericIntf<const std::string&, const std::string&, GenericPayload>;

class ColorInterface {
 public:
  virtual DisplayError ColorSVCRequestRoute(
      const PPDisplayAPIPayload& in_payload,
      PPDisplayAPIPayload* out_payload,
      PPFeaturesConfig* out_cfg,
      PPPendingParams* pending) = 0;
  virtual DisplayError ApplyDefaultDisplayMode(PPFeaturesConfig* out_cfg) = 0;
  virtual DisplayError ColorIntfSetColorTransform(PPFeaturesConfig* out_cfg,
                                                  uint32_t flags,
                                                  uint32_t length,
                                                  const double* matrix) = 0;
  virtual DisplayError ColorIntfSetDisplayMode(PPFeaturesConfig* out_cfg,
                                               uint32_t flags,
                                               int32_t mode_id) = 0;
  virtual DisplayError ColorIntfGetNumDisplayModes(PPFeaturesConfig* out_cfg,
                                                   uint32_t flags,
                                                   uint32_t* mode_cnt) = 0;
  virtual DisplayError ColorIntfEnumerateDisplayModes(
      PPFeaturesConfig* out_cfg,
      uint32_t flags,
      SDEDisplayMode* modes,
      uint32_t* mode_cnt) = 0;
  virtual DisplayError ColorIntfGetModeInfo(
      PPFeaturesConfig* out_cfg,
      uint32_t flags,
      int32_t mode_id,
      std::vector<std::pair<std::string, std::string>>* attrs) = 0;
  virtual DisplayError ColorIntfGetDefaultModeID(PPFeaturesConfig* out_cfg,
                                                 uint32_t flags,
                                                 int32_t* mode_id) = 0;
  virtual DisplayError ColorIntfCombineColorModes() = 0;
  virtual DisplayError ColorIntfGameEnhancementSupported(bool* supported) = 0;
  virtual DisplayError ColorIntfConvertFeature(
      uint32_t feature_id,
      const snapdragoncolor::HwConfigPayload& payload,
      PPFeaturesConfig* out_cfg) = 0;
  virtual DisplayError ColorIntfSetSprInterface(std::shared_ptr<SPRIntf> spr_intf) = 0;

 protected:
  virtual ~ColorInterface() = default;
};

class SDM_COLOR_EXPORT ColorModeInterface {
 public:
  virtual DisplayError ColorIntfGetActiveColorParam(uint32_t param_id,
                                                    uint32_t size,
                                                    void* out) = 0;
  virtual DisplayError ColorIntfSetActiveColorParam(uint32_t param_id,
                                                    uint32_t size,
                                                    void* in) = 0;
  virtual DisplayError ColorIntfSetHdrInterface(void* hdr_intf) = 0;

 protected:
  virtual ~ColorModeInterface() = default;
};

class SDM_COLOR_EXPORT CombineModeInterface {
 public:
  virtual ~CombineModeInterface() = default;
  virtual DisplayError CombineMode(DispMode* dst, const DispMode& src) = 0;
  virtual DisplayError MergeMode(DispMode* dst, const DispMode& src) = 0;
  virtual bool ModeIdInvalid(uint32_t mode_type, int32_t mode_id) = 0;
  virtual bool CheckFeatureOfModeInvalid(uint32_t feature_id,
                                         const DispMode& mode) = 0;
};

class SDM_COLOR_EXPORT CombineModeImp final : public CombineModeInterface {
 public:
  CombineModeImp() = default;
  ~CombineModeImp() override = default;

  DisplayError CombineMode(DispMode* dst, const DispMode& src) override;
  DisplayError MergeMode(DispMode* dst, const DispMode& src) override;
  bool ModeIdInvalid(uint32_t mode_type, int32_t mode_id) override;
  bool CheckFeatureOfModeInvalid(uint32_t feature_id,
                                 const DispMode& mode) override;
};

class SDM_COLOR_EXPORT ColorPAConfigWrapper {
 public:
  enum ActionType : uint32_t {
    kActionNone = 0,
    kActionEnable = 1,
    kActionDisable = 2,
    kActionUpdate = 3,
  };

  enum PAConfigType : uint32_t {
    kPAConfigGlobal = 0,
    kPAConfigMemColorSkin = 1,
    kPAConfigMemColorSky = 2,
    kPAConfigMemColorFoliage = 3,
    kPAConfigSixZone = 4,
  };

  DisplayError Init(uint8_t* storage);
  void PopulatePAConfigWithDefault();
  DisplayError UpdateConfigAndStatusIntoCache(void* cfg, uint32_t flags);
  DisplayError UpdateConfigAndStatusIntoCache(void* cfg,
                                              uint32_t flags,
                                              uint32_t enable_mask,
                                              uint32_t prot_level);
  DisplayError UpdateConfigAndEnableBitsIntoCache(void* cfg,
                                                  uint32_t size,
                                                  DisplayPAEnableFlags flags,
                                                  bool enable);
  ActionType QueryWhatActionTBD(DisplayPAEnableFlags flags) const;
  ActionType QueryWhatActionTBD(DisplayPAEnableFlags flags, bool enable) const;
  DisplayError GetEnableFlagsAndIndex(ActionType action,
                                      uint32_t cfg_type,
                                      uint32_t* out_index) const;
  DisplayError ResolvePAColorProtLevel(uint32_t req_flags,
                                       uint32_t current_flags,
                                       uint32_t requested_level,
                                       uint32_t* out_level) const;
  DisplayError ResolveEnableFlagsAndIndex(uint32_t flags,
                                          ActionType action,
                                          uint32_t* out_index) const;
  DisplayError MapEnableFlag2ClientProtLevel(uint32_t flag,
                                             uint32_t* out_level) const;
  DisplayError ResolveMCDataTypeAndEnableMask(uint32_t col_type,
                                              uint32_t flags,
                                              PAConfigType* out_type,
                                              DisplayPAEnableFlags* out_mask) const;

 private:
  uint8_t* cache_ = nullptr;
  uint32_t enable_flags_ = 0;
  uint32_t prot_level_ = 0;
};

class SDM_COLOR_EXPORT ColorManager final : public ColorInterface,
                                            public ColorModeInterface {
 public:
  struct ClientContext {
    static const uint32_t kPredefinedID;
    uint32_t client_id = 0;
    uint32_t display_id = 0;
    bool active = false;
  };

  static ColorManager* color_mgr_;
  static std::mutex api_locker_;
  static std::unordered_map<int32_t, int32_t> active_displays_;
  static uint32_t pa_sub_block_config_;

  static ColorManager* AcquireColorManager(int32_t display_id,
                                           SDMDisplayType type,
                                           const PPHWAttributes& hw_attr);
  static DisplayError ReleaseColorManager(int32_t display_id);

  ColorManager() = default;
  ~ColorManager() override;

  DisplayError Init(const PPHWAttributes& hw_attr);

  DisplayError RegisterDisplay(int32_t display_id,
                               SDMDisplayType type,
                               const PPHWAttributes& hw_attr);
  DisplayError UnRegisterDisplay(int32_t display_id);
  DisplayError RegisterClient(uint32_t display_id, uint32_t* client_id);
  DisplayError UnRegisterClient(uint32_t client_id);
  bool CheckIfValidClient(uint32_t client_id);
  bool CheckIfValidClient(uint32_t client_id, ClientContext* out_ctx);

  DisplayError ColorSVCRequestRoute(const PPDisplayAPIPayload& in_payload,
                                    PPDisplayAPIPayload* out_payload,
                                    PPFeaturesConfig* out_cfg,
                                    PPPendingParams* pending) override;
  DisplayError ApplyDefaultDisplayMode(PPFeaturesConfig* out_cfg) override;
  DisplayError ColorIntfSetColorTransform(PPFeaturesConfig* out_cfg,
                                          uint32_t flags,
                                          uint32_t length,
                                          const double* matrix) override;
  DisplayError ColorIntfSetDisplayMode(PPFeaturesConfig* out_cfg,
                                       uint32_t flags,
                                       int32_t mode_id) override;
  DisplayError ColorIntfGetNumDisplayModes(PPFeaturesConfig* out_cfg,
                                           uint32_t flags,
                                           uint32_t* mode_cnt) override;
  DisplayError ColorIntfEnumerateDisplayModes(PPFeaturesConfig* out_cfg,
                                              uint32_t flags,
                                              SDEDisplayMode* modes,
                                              uint32_t* mode_cnt) override;
  DisplayError ColorIntfGetModeInfo(
      PPFeaturesConfig* out_cfg,
      uint32_t flags,
      int32_t mode_id,
      std::vector<std::pair<std::string, std::string>>* attrs) override;
  DisplayError ColorIntfGetDefaultModeID(PPFeaturesConfig* out_cfg,
                                         uint32_t flags,
                                         int32_t* mode_id) override;
  DisplayError ColorIntfCombineColorModes() override;
  DisplayError ColorIntfGameEnhancementSupported(bool* supported) override;
  DisplayError ColorIntfConvertFeature(
      uint32_t feature_id,
      const snapdragoncolor::HwConfigPayload& payload,
      PPFeaturesConfig* out_cfg) override;
  DisplayError ColorIntfSetSprInterface(std::shared_ptr<SPRIntf> spr_intf) override;

  DisplayError ColorIntfGetActiveColorParam(uint32_t param_id,
                                            uint32_t size,
                                            void* out) override;
  DisplayError ColorIntfSetActiveColorParam(uint32_t param_id,
                                            uint32_t size,
                                            void* in) override;
  DisplayError ColorIntfSetHdrInterface(void* hdr_intf) override;

  DisplayError ColorIntfGetModeID(
      PPFeaturesConfig* out_cfg,
      uint32_t flags,
      const std::vector<std::pair<std::string, std::string>>& attrs,
      int32_t* mode_id,
      bool* is_exact);
  DisplayError ColorIntfGetActiveModeInfo(int32_t disp_id,
                                          disp_mode_info* info);
  DisplayError ColorIntfPCCMultiply(pcc_coeff_data* a,
                                    pcc_coeff_data* b,
                                    pcc_coeff_data* out);

  DisplayError ConvertPCCToPPFeature(
      uint32_t feature_id,
      const snapdragoncolor::HwConfigPayload& payload,
      PPFeaturesConfig* out_cfg);
  DisplayError ConvertIGCToPPFeature(
      uint32_t feature_id,
      const snapdragoncolor::HwConfigPayload& payload,
      PPFeaturesConfig* out_cfg);
  DisplayError ConvertGCToPPFeature(
      uint32_t feature_id,
      const snapdragoncolor::HwConfigPayload& payload,
      PPFeaturesConfig* out_cfg);
  DisplayError ConvertGamutToPPFeature(
      uint32_t feature_id,
      const snapdragoncolor::HwConfigPayload& payload,
      PPFeaturesConfig* out_cfg);
  DisplayError ConvertPAToPPFeature(
      uint32_t feature_id,
      const snapdragoncolor::HwConfigPayload& payload,
      PPFeaturesConfig* out_cfg);
  DisplayError ConvertDitherToPPFeature(
      uint32_t feature_id,
      const snapdragoncolor::HwConfigPayload& payload,
      PPFeaturesConfig* out_cfg);
  DisplayError ConvertPaDitherToPPFeature(
      uint32_t feature_id,
      const snapdragoncolor::HwConfigPayload& payload,
      PPFeaturesConfig* out_cfg);

  DisplayError AddFeature(PPFeaturesConfig* out_cfg,
                          uint32_t feature_id,
                          PPFeatureInfo* info,
                          uint32_t flags);
  DisplayError GetPPFeatureVersion(PPGlobalColorFeatureID feature_id,
                                   uint32_t* version);
  DisplayError GetHWFeatureVersionInfo(uint32_t feature_id, version_info* info);
  static uint64_t GetTimeOfDayMs() noexcept;

 private:
  std::mutex lock_;
  PPHWAttributes hw_attr_{};
  bool initialized_ = false;
  int32_t default_mode_id_ = 0;
  int32_t active_mode_id_ = 0;
  uint32_t next_client_id_ = 1;
  void* hdr_intf_ = nullptr;
  std::shared_ptr<SPRIntf> spr_intf_;
  std::vector<DispMode> modes_;
  std::unordered_map<uint32_t, ClientContext> clients_;
  std::unordered_map<uint32_t, std::vector<uint8_t>> active_params_;
};

}  // namespace sdm

extern "C" {

SDM_COLOR_EXPORT sdm::DisplayError CreateColorInterface(
    uint16_t version,
    int32_t display_id,
    sdm::SDMDisplayType type,
    const sdm::PPHWAttributes& hw_attr,
    sdm::ColorInterface** interface);

SDM_COLOR_EXPORT sdm::DisplayError DestroyColorInterface(int32_t display_id);

SDM_COLOR_EXPORT sdm::ColorModeInterface* GetColorModeInterface(
    int32_t display_id,
    sdm::SDMDisplayType type);

SDM_COLOR_EXPORT sdm::CombineModeInterface* GetCombineModeInterface();

SDM_COLOR_EXPORT void ReleaseColorModeInterface(int32_t display_id);

}  // extern "C"

#endif  // SDM_COLOR_MGR_H_
