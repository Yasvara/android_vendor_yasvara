#ifndef DEMURA_OEM_PLUGIN_H_
#define DEMURA_OEM_PLUGIN_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#if defined(__GNUC__) || defined(__clang__)
#define DEMURA_OEM_EXPORT __attribute__((visibility("default")))
#else
#define DEMURA_OEM_EXPORT
#endif

namespace sdm {

struct GenericPayload {
  void* payload = nullptr;
  uint32_t size = 0;
  uint32_t version = 0;

  template <typename T>
  int GetPayload(T*& out) const {
    if (payload == nullptr || size < sizeof(T)) {
      out = nullptr;
      return -1;
    }
    out = reinterpret_cast<T*>(payload);
    return 0;
  }

  template <typename T>
  int CreatePayload(T*& out) {
    if (payload == nullptr || size < sizeof(T)) {
      out = nullptr;
      return -1;
    }
    out = reinterpret_cast<T*>(payload);
    return 0;
  }
};

}  // namespace sdm

namespace DemuraOemPlugIn {

constexpr std::size_t kBrightTabMaxEntries = 4096;
constexpr std::size_t kMaxPanelNameLen = 256;
constexpr std::size_t kMaxFilePathLen = 512;
constexpr std::size_t kMaxCsvFileBytes = 4 * 1024 * 1024;
constexpr std::size_t kMaxCsvRows = 16384;
constexpr std::size_t kMaxCsvCols = 64;
constexpr uint32_t kDefaultTempMin = 0;
constexpr uint32_t kDefaultTempMax = 85;
constexpr const char* kPanelInfoSysfsPath =
    "/sys/class/mi_display/disp-DSI-0/panel_info";
constexpr const char* kDisplayConfigBaseDir = "/data/vendor/display/";

enum DemuraOemOps : int {
  kDemuraOpUnknown = 0,
  kDemuraOpSetConfig = 1,
  kDemuraOpSetHwCaps = 2,
  kDemuraOpProcessGain = 3,
  kDemuraOpGetTempAllow = 4,
  kDemuraOpSetBrightHeadroomRatio = 5,
};

enum DemuraOemParams : int {
  kDemuraParamUnknown = 0,
  kDemuraParamConfig = 1,
  kDemuraParamHwCaps = 2,
  kDemuraParamTempAllow = 3,
  kDemuraParamBrightHeadroomRatio = 4,
  kDemuraParamPanelName = 5,
};

struct DemuraConfig {
  uint32_t panel_id = 0;
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t num_planes = 0;
  uint32_t flags = 0;
  char panel_name[kMaxPanelNameLen] = {};
};

struct DemuraHwCaps {
  uint32_t max_planes = 0;
  uint32_t bit_depth = 8;
  uint32_t gain_width = 0;
  uint32_t gain_height = 0;
  uint32_t supports_per_comp_gain = 0;
  uint32_t supports_global_gain = 1;
};

struct DemuraTempAllow {
  int32_t min_temp_c = static_cast<int32_t>(kDefaultTempMin);
  int32_t max_temp_c = static_cast<int32_t>(kDefaultTempMax);
  uint32_t allow_update = 1;
};

struct DemuraGainOpsInput {
  uint32_t display_id = 0;
  uint32_t brightness = 0;
  uint32_t brightness_adj = 0;
  int32_t temperature_c = 25;
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t plane_stride = 0;
  float min_gain = 0.0f;
  float max_gain = 4.0f;
  float headroom_ratio = 1.0f;
  const float* src_plane_r = nullptr;
  const float* src_plane_g = nullptr;
  const float* src_plane_b = nullptr;
  std::size_t plane_elements = 0;
  const uint8_t* raw_corr_plane = nullptr;
  std::size_t raw_corr_bytes = 0;
  uint32_t expected_checksum = 0;
  uint32_t mode = 0;
};

struct DemuraGainOpsOutput {
  uint32_t status = 0;
  uint32_t checksum = 0;
  uint32_t checksum_valid = 1;
  float global_gain_r = 1.0f;
  float global_gain_g = 1.0f;
  float global_gain_b = 1.0f;
  float* dst_plane_r = nullptr;
  float* dst_plane_g = nullptr;
  float* dst_plane_b = nullptr;
  std::size_t plane_elements = 0;
  uint8_t* dst_raw_corr_plane = nullptr;
  std::size_t dst_raw_corr_bytes = 0;
};

class DEMURA_OEM_EXPORT DemuraOemPlugInIntf {
 public:
  virtual ~DemuraOemPlugInIntf() = default;
  virtual int Init() = 0;
  virtual int Deinit() = 0;
  virtual int SetParameter(DemuraOemParams param,
                           const sdm::GenericPayload& in) = 0;
  virtual int GetParameter(DemuraOemParams param,
                           sdm::GenericPayload* out) = 0;
  virtual int ProcessOps(DemuraOemOps op,
                         const sdm::GenericPayload& in,
                         sdm::GenericPayload* out) = 0;
};

class DEMURA_OEM_EXPORT DemuraOemPlugInFactIntf {
 public:
  virtual ~DemuraOemPlugInFactIntf() = default;
  virtual DemuraOemPlugInIntf* CreateDemuraOemPlugInIntf(
      unsigned long display_id) = 0;
};

class DEMURA_OEM_EXPORT DemuraOemPlugInFactIntfImpl
    : public DemuraOemPlugInFactIntf {
 public:
  DemuraOemPlugInFactIntfImpl() = default;
  ~DemuraOemPlugInFactIntfImpl() override = default;

  DemuraOemPlugInIntf* CreateDemuraOemPlugInIntf(
      unsigned long display_id) override;

 private:
  std::mutex mutex_;
};

void NeonFastCopy64B(void* dst, const void* src, std::size_t bytes);
void NeonFastZero64B(void* dst, std::size_t bytes);
void NeonClampFloat4Wide(const float* src,
                         float* dst,
                         std::size_t count,
                         float min_val,
                         float max_val);
void NeonClampU8_16Wide(const uint8_t* src,
                        uint8_t* dst,
                        std::size_t count,
                        uint8_t min_val,
                        uint8_t max_val);
uint32_t NeonChecksumU32_16Wide(const uint8_t* data, std::size_t bytes);
void NeonScaleAndClampPlane4Wide(const float* src,
                                 float* dst,
                                 std::size_t count,
                                 float scale,
                                 float min_val,
                                 float max_val);

}  // namespace DemuraOemPlugIn

extern "C" {
DEMURA_OEM_EXPORT extern float
    R_Channel_Bright_Tab[DemuraOemPlugIn::kBrightTabMaxEntries];
DEMURA_OEM_EXPORT extern float
    G_Channel_Bright_Tab[DemuraOemPlugIn::kBrightTabMaxEntries];
DEMURA_OEM_EXPORT extern float
    B_Channel_Bright_Tab[DemuraOemPlugIn::kBrightTabMaxEntries];

DEMURA_OEM_EXPORT DemuraOemPlugIn::DemuraOemPlugInFactIntf*
GetDemuraOemPlugInFactIntf();
}

DEMURA_OEM_EXPORT int GetCSVParams(
    const char* path, std::vector<std::vector<float>>& params);

class DEMURA_OEM_EXPORT DemuraQcPlugIn
    : public DemuraOemPlugIn::DemuraOemPlugInIntf {
 public:
  explicit DemuraQcPlugIn(std::string config_path);
  ~DemuraQcPlugIn() override = default;

  int Init() override;
  int Deinit() override;
  int ProcessOps(DemuraOemPlugIn::DemuraOemOps op,
                 const sdm::GenericPayload& in,
                 sdm::GenericPayload* out) override;
  int SetParameter(DemuraOemPlugIn::DemuraOemParams param,
                   const sdm::GenericPayload& in) override;
  int GetParameter(DemuraOemPlugIn::DemuraOemParams param,
                   sdm::GenericPayload* out) override;

  int SetDemuraConfig(const sdm::GenericPayload& in);
  int SetDemuraHwCaps(const sdm::GenericPayload& in);
  int SetDemuraBrightHeadroomRatio(const sdm::GenericPayload& in);
  int GetTemperatureAllow(sdm::GenericPayload* out);
  int ProcessDemuraGainOps(const sdm::GenericPayload& in,
                           sdm::GenericPayload* out);

  int ProcessGlobalGain(DemuraOemPlugIn::DemuraGainOpsInput* in,
                        DemuraOemPlugIn::DemuraGainOpsOutput* out);
  int ProcessPerCompGain(DemuraOemPlugIn::DemuraGainOpsInput* in,
                         DemuraOemPlugIn::DemuraGainOpsOutput* out);
  int Mi_ProcessPerCompGain(DemuraOemPlugIn::DemuraGainOpsInput* in,
                            DemuraOemPlugIn::DemuraGainOpsOutput* out);
  int ProcessGainNullImpl(DemuraOemPlugIn::DemuraGainOpsInput* in,
                          DemuraOemPlugIn::DemuraGainOpsOutput* out);

  int GetPanelName(const char* sysfs_path, char* out_name);
  void DumpOutput(DemuraOemPlugIn::DemuraGainOpsOutput* out);

 private:
  int LoadChannelTableLocked(const char* csv_path,
                             float* table_out,
                             std::size_t max_entries,
                             std::size_t* out_count);
  float LookupBrightGainLocked(const float* table,
                               std::size_t count,
                               uint32_t brightness) const;

  std::string config_path_;
  mutable std::mutex mutex_;
  bool initialized_ = false;
  float bright_headroom_ratio_ = 1.0f;
  uint32_t bright_adj_ = 0;

  DemuraOemPlugIn::DemuraConfig config_{};
  DemuraOemPlugIn::DemuraHwCaps hw_caps_{};
  DemuraOemPlugIn::DemuraTempAllow temp_allow_{};

  std::array<char, DemuraOemPlugIn::kMaxPanelNameLen> panel_name_{};
  std::size_t r_tab_count_ = 0;
  std::size_t g_tab_count_ = 0;
  std::size_t b_tab_count_ = 0;
  std::vector<std::vector<float>> gain_params_;
};

#endif  // DEMURA_OEM_PLUGIN_H_
