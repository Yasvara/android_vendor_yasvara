#ifndef QDCM_JSON_MODE_PARSER_H_
#define QDCM_JSON_MODE_PARSER_H_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include <json/json.h>

enum ColorPrimaries : int32_t {
  ColorPrimaries_BT709_5 = 1,
  ColorPrimaries_BT470_6M = 4,
  ColorPrimaries_BT601_6_625 = 5,
  ColorPrimaries_BT601_6_525 = 6,
  ColorPrimaries_SMPTE_240M = 7,
  ColorPrimaries_GenericFilm = 8,
  ColorPrimaries_BT2020 = 9,
  ColorPrimaries_SMPTE_ST428 = 10,
  ColorPrimaries_AdobeRGB = 11,
  ColorPrimaries_DCIP3 = 12,
  ColorPrimaries_DisplayP3 = 12,
  ColorPrimaries_MAX = 0xFFFF
};

enum GammaTransfer : int32_t {
  Transfer_sRGB = 1,
  Transfer_Gamma2_2 = 4,
  Transfer_Linear = 8,
  Transfer_SMPTE_ST2084 = 16,
  Transfer_HLG = 18,
  Transfer_MAX = 0xFFFF
};

enum PPDEContentQualLevel : int32_t {
  PPDE_CONTENT_QUAL_LOW = 0,
  PPDE_CONTENT_QUAL_MEDIUM = 1,
  PPDE_CONTENT_QUAL_HIGH = 2,
  PPDE_CONTENT_QUAL_MAX = 3
};

enum PPDEContentType : int32_t {
  PPDE_CONTENT_TYPE_UNKNOWN = 0,
  PPDE_CONTENT_TYPE_GRAPHICS = 1,
  PPDE_CONTENT_TYPE_PHOTO = 2,
  PPDE_CONTENT_TYPE_VIDEO = 3,
  PPDE_CONTENT_TYPE_GAME = 4,
  PPDE_CONTENT_TYPE_MAX = 5
};

enum trapezoid_edge_type : int32_t {
  TRAPEZOID_EDGE_NONE = 0,
  TRAPEZOID_EDGE_LEFT = 1,
  TRAPEZOID_EDGE_RIGHT = 2,
  TRAPEZOID_EDGE_MAX = 3
};

struct pcc_coeff {
  double c = 0.0;
  double r = 0.0;
  double g = 0.0;
  double b = 0.0;
  double rr = 0.0;
  double gg = 0.0;
  double bb = 0.0;
  double rg = 0.0;
  double gb = 0.0;
  double rb = 0.0;
  double rgb = 0.0;
};

struct pcc_coeff_data {
  pcc_coeff r;
  pcc_coeff g;
  pcc_coeff b;
};

namespace qdcm {

static constexpr size_t kMaxQdcmFileSizeBytes = 16u * 1024u * 1024u;
static constexpr size_t kMaxPayloadBytes = 4u * 1024u * 1024u;
static constexpr size_t kMaxLutEntries = 4096u;
static constexpr size_t kDefaultIgcSize = 257u;
static constexpr size_t kDefaultGcSize = 257u;

enum DynamicRange : int32_t {
  kSdr = 0,
  kHdr = 1,
  kDynamicRangeMax = 2
};

enum QdcmStcOps : int32_t {
  kQdcmStcOpUnknown = 0,
  kQdcmStcOpGetModesList = 1,
  kQdcmStcOpProcessModeRenderIntent = 2,
  kQdcmStcOpProcessModeSwAssets = 3,
  kQdcmStcOpGetProperty = 4,
  kQdcmStcOpSetProperty = 5,
  kQdcmStcOpGetPbDitherHwConfig = 6,
  kQdcmStcOpSetPostBlendGammaConfig = 7,
  kQdcmStcOpSetPostBlendGamutConfig = 8,
  kQdcmStcOpSetPostBlendInvGammaConfig = 9
};

struct QdcmStcPayload {
  uint32_t version = 0x18u;
  uint32_t len = 0u;
  uint32_t prop = 0u;
  uint64_t payload = 0u;
};
static_assert(sizeof(QdcmStcPayload) == 0x18u, "QdcmStcPayload must be 24 bytes");

class QdcmStcInterface {
 public:
  virtual ~QdcmStcInterface() = default;
  virtual int Init(const std::string& panel_name) = 0;
  virtual int DeInit() = 0;
  virtual int SetProperty(const QdcmStcPayload& in) = 0;
  virtual int GetProperty(QdcmStcPayload* out) = 0;
  virtual int ProcessOps(QdcmStcOps op,
                         const QdcmStcPayload& in,
                         QdcmStcPayload* out) = 0;
};

struct HdrConfig {
  bool enabled = false;
  uint32_t version = 1;
  std::vector<uint8_t> blob;
};

struct GammaPostBlendConfig {
  bool enabled = false;
  uint32_t version = 1;
  std::vector<uint32_t> r;
  std::vector<uint32_t> g;
  std::vector<uint32_t> b;
};

struct PccConfig {
  bool enabled = false;
  uint32_t version = 1;
  pcc_coeff_data coeffs{};
};

struct GamutConfig {
  bool enabled = false;
  uint32_t version = 1;
  uint32_t table_size = 0;
  std::vector<uint32_t> rgb_in;
  std::vector<uint32_t> c0;
  std::vector<uint32_t> c1;
  std::vector<uint32_t> c2;
  std::vector<uint32_t> c3;
};

struct DitherConfig {
  bool enabled = false;
  uint32_t version = 1;
  uint32_t g_y_depth = 8;
  uint32_t r_cr_depth = 8;
  uint32_t b_cb_depth = 8;
  uint32_t temp_md = 0;
  std::vector<uint32_t> matrix;
};

struct GameConfig {
  bool enabled = false;
  uint32_t version = 1;
  std::vector<uint8_t> blob;
};

struct PaDitherConfig {
  bool enabled = false;
  uint32_t version = 1;
  std::vector<uint32_t> matrix;
};

struct DETuningConfig {
  bool enabled = false;
  uint32_t version = 1;
  int32_t sharp_factor = 0;
  uint32_t thr_quiet = 0;
  uint32_t thr_dieout = 0;
  uint32_t thr_low = 0;
  uint32_t thr_high = 0;
};

struct PaConfig {
  bool enabled = false;
  uint32_t version = 1;
  int32_t hue = 0;
  int32_t saturation = 0;
  int32_t value = 0;
  int32_t contrast = 0;
  std::vector<uint8_t> blob;
};

struct StcModeDescr {
  ColorPrimaries color_primaries = ColorPrimaries_BT709_5;
  GammaTransfer gamma = Transfer_sRGB;
  DynamicRange dynamic_range = kSdr;
  int32_t intent = 0;
  std::string hw_assets;
  uint32_t flags = 0;
};

struct StcModeDef {
  uint32_t id = 0;
  std::string name;
  StcModeDescr descr;
  bool is_default = false;
  Json::Value hw_assets_jv;
};

struct StcModeMergeDef {
  std::string name;
  std::string base_mode;
  std::string overlay_mode;
  uint16_t merge_mask = 0;
  Json::Value rule_jv;
};

struct StcModeMergeDefList {
  uint32_t version_major = 1;
  uint32_t version_minor = 0;
  std::vector<std::shared_ptr<StcModeMergeDef>> defs;
};

struct StcModeMergeVersionContext {
  uint32_t major = 1;
  uint32_t minor = 0;
  std::string version_str;
};

namespace stc_mode_merge_caps {

enum StcPostBlendDEMergeOp : uint32_t { kDEMergeNone = 0, kDEMergeOverride = 1 };
enum StcPostBlendGCMergeOp : uint32_t { kGCMergeNone = 0, kGCMergeOverride = 1, kGCMergeCompose = 2 };
enum StcPostBlendIGCMergeOp : uint32_t { kIGCMergeNone = 0, kIGCMergeOverride = 1, kIGCMergeCompose = 2 };
enum StcPostBlendPCCMergeOp : uint32_t { kPCCMergeNone = 0, kPCCMergeOverride = 1, kPCCMergeMultiply = 2 };
enum StcPostBlendGamutMergeOp : uint32_t { kGamutMergeNone = 0, kGamutMergeOverride = 1, kGamutMergeCompose = 2 };
enum StcPostBlendDitherMergeOp : uint32_t { kDitherMergeNone = 0, kDitherMergeOverride = 1 };
enum StcPostBlendHdrBlobMergeOp : uint32_t { kHdrBlobMergeNone = 0, kHdrBlobMergeOverride = 1 };
enum StcPostBlendGameBlobMergeOp : uint32_t { kGameBlobMergeNone = 0, kGameBlobMergeOverride = 1 };
enum StcPostBlendPaDitherMergeOp : uint32_t { kPaDitherMergeNone = 0, kPaDitherMergeOverride = 1 };
enum StcPostBlendPaGlobalMergeOp : uint32_t { kPaGlobalMergeNone = 0, kPaGlobalMergeOverride = 1, kPaGlobalMergeBlend = 2 };
enum StcPostBlendPaMultiZoneMergeOp : uint32_t { kPaMultiZoneMergeNone = 0, kPaMultiZoneMergeOverride = 1 };
enum StcPostBlendPaMemoryColorsMergeOp : uint32_t { kPaMemoryColorsMergeNone = 0, kPaMemoryColorsMergeOverride = 1 };

uint32_t GetMergeables(uint16_t mask);
uint32_t GetPostBlendDEMergeOps(uint16_t mask);
uint32_t GetPostBlendGCMergeOps(uint16_t mask);
uint32_t GetPostBlendIGCMergeOps(uint16_t mask);
uint32_t GetPostBlendPCCMergeOps(uint16_t mask);
uint32_t GetPostBlendGamutMergeOps(uint16_t mask);
uint32_t GetPostBlendDitherMergeOps(uint16_t mask);
uint32_t GetPostBlendHdrBlobMergeOps(uint16_t mask);
uint32_t GetPostBlendGameBlobMergeOps(uint16_t mask);
uint32_t GetPostBlendPaDitherMergeOps(uint16_t mask);
uint32_t GetPostBlendPaGlobalMergeOps(uint16_t mask);
uint32_t GetPostBlendPaMultiZoneMergeOps(uint16_t mask);
uint32_t GetPostBlendPaMemoryColorsMergeOps(uint16_t mask);

}  // namespace stc_mode_merge_caps

class HwAssetsCommonData {
 public:
  explicit HwAssetsCommonData(Json::Value& root);
  Json::Value GetGc(std::string key);
  Json::Value GetIgc(std::string key);
  Json::Value GetGamut(std::string key);

 private:
  mutable std::mutex mutex_;
  std::unordered_map<std::string, Json::Value> gc_map_;
  std::unordered_map<std::string, Json::Value> igc_map_;
  std::unordered_map<std::string, Json::Value> gamut_map_;
};

class HwAssetHDR {
 public:
  HwAssetHDR(stc_mode_merge_caps::StcPostBlendHdrBlobMergeOp op,
             std::shared_ptr<HwAssetHDR> left,
             std::shared_ptr<HwAssetHDR> right);
  virtual ~HwAssetHDR() = default;
  virtual void SetIdentity();
  virtual Json::Value AsJV();
  virtual void SetConfig(const Json::Value& jv);
  virtual void SetConfig(const HdrConfig& cfg);
  virtual QdcmStcPayload AsPayload() const;

 private:
  stc_mode_merge_caps::StcPostBlendHdrBlobMergeOp merge_op_;
  HdrConfig cfg_;
};

class HwAssetIGC {
 public:
  static size_t size_;
  HwAssetIGC(stc_mode_merge_caps::StcPostBlendIGCMergeOp op,
             std::shared_ptr<HwAssetIGC> left,
             std::shared_ptr<HwAssetIGC> right);
  virtual ~HwAssetIGC() = default;
  virtual void SetIdentity();
  virtual Json::Value AsJV();
  virtual void SetConfig(const Json::Value& jv);
  virtual void SetConfig(const GammaPostBlendConfig& cfg);
  virtual QdcmStcPayload AsPayload() const;

 private:
  stc_mode_merge_caps::StcPostBlendIGCMergeOp merge_op_;
  GammaPostBlendConfig cfg_;
};

class HwAssetGC {
 public:
  static size_t size_;
  HwAssetGC(stc_mode_merge_caps::StcPostBlendGCMergeOp op,
            std::shared_ptr<HwAssetGC> left,
            std::shared_ptr<HwAssetGC> right);
  virtual ~HwAssetGC() = default;
  virtual void SetIdentity();
  virtual Json::Value AsJV();
  virtual void SetConfig(const Json::Value& jv);
  virtual void SetConfig(const GammaPostBlendConfig& cfg);
  virtual QdcmStcPayload AsPayload() const;

 private:
  stc_mode_merge_caps::StcPostBlendGCMergeOp merge_op_;
  GammaPostBlendConfig cfg_;
};

class HwAssetPCC {
 public:
  HwAssetPCC(QdcmStcInterface* intf,
             stc_mode_merge_caps::StcPostBlendPCCMergeOp op,
             std::shared_ptr<HwAssetPCC> left,
             std::shared_ptr<HwAssetPCC> right);
  virtual ~HwAssetPCC() = default;
  virtual void SetIdentity();
  virtual Json::Value AsJV();
  virtual void SetConfig(const Json::Value& jv);
  virtual void SetConfig(const PccConfig& cfg);
  virtual QdcmStcPayload AsPayload() const;
  void SetTuningConfig(const PccConfig& cfg);
  void ClipPccCoeffs(pcc_coeff& coeff);
  void ClipPccCoeffData(pcc_coeff_data& data);
  int Merge(QdcmStcInterface* intf, PccConfig& left, PccConfig& right);

 private:
  QdcmStcInterface* intf_;
  stc_mode_merge_caps::StcPostBlendPCCMergeOp merge_op_;
  PccConfig cfg_;
};

class HwAssetGamut {
 public:
  HwAssetGamut(QdcmStcInterface* intf,
               stc_mode_merge_caps::StcPostBlendGamutMergeOp op,
               std::shared_ptr<HwAssetGamut> left,
               std::shared_ptr<HwAssetGamut> right);
  virtual ~HwAssetGamut() = default;
  virtual void SetIdentity();
  virtual Json::Value AsJV();
  virtual void SetConfig(const Json::Value& jv);
  virtual void SetConfig(const GamutConfig& cfg);
  virtual QdcmStcPayload AsPayload() const;
  void SetTuningConfig(const GamutConfig& cfg);
  void FillRgbInEntries(GamutConfig* cfg);
  int Merge(QdcmStcInterface* intf, GamutConfig& left, GamutConfig& right);

 private:
  QdcmStcInterface* intf_;
  stc_mode_merge_caps::StcPostBlendGamutMergeOp merge_op_;
  GamutConfig cfg_;
};

class HwAssetDither {
 public:
  HwAssetDither(stc_mode_merge_caps::StcPostBlendDitherMergeOp op,
                std::shared_ptr<HwAssetDither> left,
                std::shared_ptr<HwAssetDither> right);
  virtual ~HwAssetDither() = default;
  virtual void SetIdentity();
  virtual Json::Value AsJV();
  virtual void SetConfig(const Json::Value& jv);
  virtual void SetConfig(const DitherConfig& cfg);
  virtual QdcmStcPayload AsPayload() const;

 private:
  stc_mode_merge_caps::StcPostBlendDitherMergeOp merge_op_;
  DitherConfig cfg_;
};

class HwAssetGameBlob {
 public:
  HwAssetGameBlob(stc_mode_merge_caps::StcPostBlendGameBlobMergeOp op,
                  std::shared_ptr<HwAssetGameBlob> left,
                  std::shared_ptr<HwAssetGameBlob> right);
  virtual ~HwAssetGameBlob() = default;
  virtual void SetIdentity();
  virtual Json::Value AsJV();
  virtual void SetConfig(const Json::Value& jv);
  virtual void SetConfig(const GameConfig& cfg);
  virtual QdcmStcPayload AsPayload() const;

 private:
  stc_mode_merge_caps::StcPostBlendGameBlobMergeOp merge_op_;
  GameConfig cfg_;
};

class HwAssetPADither {
 public:
  HwAssetPADither(stc_mode_merge_caps::StcPostBlendPaDitherMergeOp op,
                  std::shared_ptr<HwAssetPADither> left,
                  std::shared_ptr<HwAssetPADither> right);
  virtual ~HwAssetPADither() = default;
  virtual void SetIdentity();
  virtual Json::Value AsJV();
  virtual void SetConfig(const Json::Value& jv);
  virtual void SetConfig(const PaDitherConfig& cfg);
  virtual QdcmStcPayload AsPayload() const;

 private:
  stc_mode_merge_caps::StcPostBlendPaDitherMergeOp merge_op_;
  PaDitherConfig cfg_;
};

class HwAssetDE {
 public:
  HwAssetDE(stc_mode_merge_caps::StcPostBlendDEMergeOp op,
            std::shared_ptr<HwAssetDE> left,
            std::shared_ptr<HwAssetDE> right);
  virtual ~HwAssetDE() = default;
  virtual void SetIdentity();
  virtual Json::Value AsJV();
  virtual void SetConfig(const Json::Value& jv);
  virtual void SetConfig(const DETuningConfig& cfg);
  virtual QdcmStcPayload AsPayload() const;

 private:
  stc_mode_merge_caps::StcPostBlendDEMergeOp merge_op_;
  DETuningConfig cfg_;
};

class HwAssetPA {
 public:
  HwAssetPA(stc_mode_merge_caps::StcPostBlendPaGlobalMergeOp op,
            std::shared_ptr<HwAssetPA> left,
            std::shared_ptr<HwAssetPA> right);
  HwAssetPA(stc_mode_merge_caps::StcPostBlendPaMultiZoneMergeOp op,
            std::shared_ptr<HwAssetPA> left,
            std::shared_ptr<HwAssetPA> right);
  HwAssetPA(stc_mode_merge_caps::StcPostBlendPaMemoryColorsMergeOp op,
            std::shared_ptr<HwAssetPA> left,
            std::shared_ptr<HwAssetPA> right);
  virtual ~HwAssetPA() = default;
  virtual void SetIdentity();
  virtual Json::Value AsJV();
  virtual void SetConfig(const Json::Value& jv);
  virtual void SetConfig(const PaConfig& cfg);
  virtual QdcmStcPayload AsPayload() const;

 private:
  stc_mode_merge_caps::StcPostBlendPaGlobalMergeOp global_op_;
  stc_mode_merge_caps::StcPostBlendPaMultiZoneMergeOp multizone_op_;
  stc_mode_merge_caps::StcPostBlendPaMemoryColorsMergeOp memcolors_op_;
  PaConfig cfg_;
};

class StcMode {
 public:
  StcMode(std::shared_ptr<StcModeDef> def,
          std::shared_ptr<HwAssetsCommonData> common_data);
  StcMode(QdcmStcInterface* intf,
          std::shared_ptr<StcModeMergeDef> merge_def,
          std::shared_ptr<StcMode> left,
          std::shared_ptr<StcMode> right);

  void SetHwAsset(std::string name, Json::Value& jv);
  void MakeHwAsset(std::string name);
  Json::Value GetHwAssetsJV();
  std::vector<QdcmStcPayload> GetPayloads() const;

  void SetDe(std::shared_ptr<HwAssetDE> asset);
  void SetGc(std::shared_ptr<HwAssetGC> asset);
  void SetPa(std::shared_ptr<HwAssetPA> asset);
  void SetHdr(std::shared_ptr<HwAssetHDR> asset);
  void SetIgc(std::shared_ptr<HwAssetIGC> asset);
  void SetPcc(std::shared_ptr<HwAssetPCC> asset);
  void SetGamut(std::shared_ptr<HwAssetGamut> asset);
  void SetDither(std::shared_ptr<HwAssetDither> asset);
  void SetGameBlob(std::shared_ptr<HwAssetGameBlob> asset);
  void SetPaDither(std::shared_ptr<HwAssetPADither> asset);

  std::shared_ptr<HwAssetDE> GetDe() const;
  std::shared_ptr<HwAssetGC> GetGc() const;
  std::shared_ptr<HwAssetPA> GetPa() const;
  std::shared_ptr<HwAssetHDR> GetHdr() const;
  std::shared_ptr<HwAssetIGC> GetIgc() const;
  std::shared_ptr<HwAssetPCC> GetPcc() const;
  std::shared_ptr<HwAssetGamut> GetGamut() const;
  std::shared_ptr<HwAssetDither> GetDither() const;
  std::shared_ptr<HwAssetGameBlob> GetGameBlob() const;
  std::shared_ptr<HwAssetPADither> GetPaDither() const;

  const StcModeDescr& GetDescr() const { return descr_; }
  const std::string& GetName() const { return name_; }
  uint32_t GetId() const { return id_; }

 private:
  mutable std::mutex mutex_;
  uint32_t id_ = 0;
  std::string name_;
  StcModeDescr descr_;
  std::shared_ptr<HwAssetsCommonData> common_data_;
  std::shared_ptr<HwAssetDE> de_;
  std::shared_ptr<HwAssetGC> gc_;
  std::shared_ptr<HwAssetPA> pa_;
  std::shared_ptr<HwAssetHDR> hdr_;
  std::shared_ptr<HwAssetIGC> igc_;
  std::shared_ptr<HwAssetPCC> pcc_;
  std::shared_ptr<HwAssetGamut> gamut_;
  std::shared_ptr<HwAssetDither> dither_;
  std::shared_ptr<HwAssetGameBlob> game_blob_;
  std::shared_ptr<HwAssetPADither> pa_dither_;
};

class StcModesManager {
 public:
  explicit StcModesManager(std::string panel_name);
  void AddModeToList(std::shared_ptr<StcMode> mode, bool replace);
  Json::Value GetModeListJV();
  std::vector<std::shared_ptr<StcMode>> MergeModesFromList(
      QdcmStcInterface* intf,
      std::shared_ptr<StcModeMergeDef> merge_def,
      std::vector<std::shared_ptr<StcMode>> left_list,
      std::vector<std::shared_ptr<StcMode>> right_list);
  static bool StcModeDescrCompare(const StcModeDescr& a, const StcModeDescr& b);
  void SetFactoryFloorModeAsDefault(
      std::vector<std::shared_ptr<StcMode>>& modes);

 private:
  mutable std::mutex mutex_;
  std::string panel_name_;
  std::vector<std::shared_ptr<StcMode>> modes_;
};

class QdcmJsonModeParser : public QdcmStcInterface {
 public:
  QdcmJsonModeParser();
  ~QdcmJsonModeParser() override;

  int Init(const std::string& panel_name) override;
  int DeInit() override;
  int SetProperty(const QdcmStcPayload& in) override;
  int GetProperty(QdcmStcPayload* out) override;
  int ProcessOps(QdcmStcOps op,
                 const QdcmStcPayload& in,
                 QdcmStcPayload* out) override;

  int GetModesList(QdcmStcPayload* out);
  int ParseModesFile(
      std::string file_path,
      std::shared_ptr<std::vector<std::shared_ptr<StcMode>>>& out_modes);
  int LoadQdcmAlgoLib(const std::string& lib_name);
  int GetPbDitheHwConfig(QdcmStcPayload* out);
  int ParseMergeRulesFile(std::string file_path,
                          std::shared_ptr<StcModeMergeDefList>& out_rules);
  int ProcessModeSwAssets(const QdcmStcPayload& in, QdcmStcPayload* out);
  int WriteModesListToFile();
  int ProcessModeRenderIntent(const QdcmStcPayload& in, QdcmStcPayload* out);
  int SetPostBlendGammaConfig(const QdcmStcPayload& in);
  int SetPostBlendGamutConfig(const QdcmStcPayload& in);
  int SetPostBlendInvGammaConfig(const QdcmStcPayload& in);
  void PushMode(std::shared_ptr<StcMode> mode);

 private:
  struct DlCloser {
    void operator()(void* handle) const noexcept;
  };

  mutable std::mutex mutex_;
  std::string panel_name_;
  bool initialized_ = false;
  std::unique_ptr<void, DlCloser> algo_lib_handle_;
  QdcmStcInterface* algo_intf_ = nullptr;
  std::shared_ptr<StcMode> curr_mode_;
  std::shared_ptr<StcModesManager> modes_mgr_;
  std::vector<std::shared_ptr<StcMode>> modes_list_;
  std::unordered_map<std::string, std::string> properties_;
};

int DecodeData(Json::Value& jv, std::string& out_data);
int EncodeData(std::string& in_data, std::string& out_encoded);
int WriteToFile(std::string path, std::shared_ptr<std::string> content);
std::string ReadFromFile(const std::string& path);
bool Exists(std::string path);
int PopulateJsonValue(const std::string& content, Json::Value& out_jv);
std::string jsonWriteString(std::shared_ptr<Json::Value> jv);

std::string FlagToString(uint32_t flag);
uint32_t StringToFlag(std::string s);
std::string ColorPrimaryStr(ColorPrimaries cp);
ColorPrimaries GetColorPrimary(std::string s);
std::string DynamicRangeStr(DynamicRange dr);
DynamicRange GetDynamicRange(std::string s);
std::string GammaTransferStr(GammaTransfer gt);
GammaTransfer GetGammaTransfer(std::string s);
int MapQuality(PPDEContentQualLevel level, PPDEContentType type);
PPDEContentQualLevel StringToQuality(std::string s);
PPDEContentType MapContentType(std::string s);
int MapLeftEdge(trapezoid_edge_type edge);
int MapRightEdge(trapezoid_edge_type edge);
std::string Map(std::string key, std::string fallback);

stc_mode_merge_caps::StcPostBlendDEMergeOp GetDEMergeOp(std::string s);
stc_mode_merge_caps::StcPostBlendGCMergeOp GetGCMergeOp(std::string s);
stc_mode_merge_caps::StcPostBlendIGCMergeOp GetIGCMergeOp(std::string s);
stc_mode_merge_caps::StcPostBlendPCCMergeOp GetPCCMergeOp(std::string s);
stc_mode_merge_caps::StcPostBlendGamutMergeOp GetGamutMergeOp(std::string s);
stc_mode_merge_caps::StcPostBlendDitherMergeOp GetDitherMergeOp(std::string s);
stc_mode_merge_caps::StcPostBlendHdrBlobMergeOp GetHdrBlobMergeOp(std::string s);
stc_mode_merge_caps::StcPostBlendGameBlobMergeOp GetGameBlobMergeOp(std::string s);
stc_mode_merge_caps::StcPostBlendPaDitherMergeOp GetPaDitherMergeOp(std::string s);
stc_mode_merge_caps::StcPostBlendPaGlobalMergeOp GetPaGlobalMergeOp(std::string s);
stc_mode_merge_caps::StcPostBlendPaMultiZoneMergeOp GetPaMultiZoneMergeOp(std::string s);
stc_mode_merge_caps::StcPostBlendPaMemoryColorsMergeOp GetPaMemoryColorsMergeOp(std::string s);

std::shared_ptr<StcModeMergeVersionContext> GetModeMergeVersionContext(Json::Value jv);
bool MergeVersionCheck(std::shared_ptr<StcModeMergeVersionContext> ctx);
int GenerateModeMergeVersionFile(std::string path);

namespace json_parser {

std::shared_ptr<StcMode> parse_mode(
    Json::Value& jv,
    const std::string& panel_name,
    const std::string& mode_name,
    const uint32_t& flags,
    std::shared_ptr<HwAssetsCommonData> common_data);

std::shared_ptr<std::vector<std::shared_ptr<StcMode>>> parse_modes(
    const std::string& file_path,
    const std::string& panel_name);

std::shared_ptr<StcModeMergeDef> parse_merge_rule(
    const Json::Value& rule_jv,
    const std::string& rule_name,
    const Json::Value& defaults_jv);

std::shared_ptr<StcModeMergeDefList> parse_mode_merge_rules(
    const std::string& file_path,
    const std::string& panel_name);

}  // namespace json_parser

}  // namespace qdcm

extern "C" {
__attribute__((visibility("default")))
qdcm::QdcmStcInterface* GetQdcmStcInterface(void);
}

#endif  // QDCM_JSON_MODE_PARSER_H_
