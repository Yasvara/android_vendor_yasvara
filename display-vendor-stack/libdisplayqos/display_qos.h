// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace tinyxml2 {
class XMLElement;
}

extern const char *kXmlPath;

struct QOSParserInterface {
  uint32_t hw_version = 0;
};

struct QOSDevice;

enum PipeFormat : int {
  kPipeFormatUnknown = 0,
  kPipeFormatRGBA8888 = 1,
  kPipeFormatNV12 = 2,
  kPipeFormatP010 = 3,
  kPipeFormatTP10 = 4,
  kPipeFormatFP16 = 5,
  kPipeFormatYUV420Planar = 6,
};

struct PanelConfig {
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t h_total = 0;
  uint32_t v_total = 0;
  float fps = 60.0f;
  uint32_t topology = 0;
  bool dsc_enabled = false;
  bool vdc_enabled = false;
  uint32_t lm_count = 1;
  uint32_t lm_width = 0;
};

struct HWConfig {
  uint32_t hw_version = 0;
  uint32_t num_pipes = 0;
  uint32_t ddr_type = 0;
  PanelConfig panel = {};
};

struct PipeConfig {
  uint32_t pipe_id = 0;
  int pipe_type = 0;  // 0: read, 1: write
  PipeFormat src_format = kPipeFormatUnknown;
  PipeFormat dst_format = kPipeFormatUnknown;
  float src_w = 0.0f;
  float src_h = 0.0f;
  float dst_w = 0.0f;
  float dst_h = 0.0f;
  bool use_inline_rot = false;
  bool flip_horizontal = false;
  bool is_cursor = false;
  bool is_solid_fill = false;
  bool is_camera = false;
  bool is_compressed = false;
  bool is_macrotile = false;
  bool src_x_predownscale_0 = false;
  bool src_y_predownscale_0 = false;
  int fetch_mode = 0;      // 0: line, 1: block
  int multirect_mode = 0;  // 0: none, 1: parallel, 2: serial
  int32_t src_x = 0;
  int32_t src_y = 0;
  int32_t dst_x = 0;
  int32_t dst_y = 0;
  uint32_t group_id = 0;
};

struct PipeList {
  PipeConfig *pipes = nullptr;
  uint32_t count = 0;
};

struct ABVotingInfo {
  float core_ab_mbps = 0.0f;
  float dram_ab_mbps = 0.0f;
  float llcc_ab_mbps = 0.0f;
  float read_ab_mbps = 0.0f;
  float write_ab_mbps = 0.0f;
  float aab_nocr_mbps = 0.0f;
};

struct IBVotingInfo {
  float core_ib_mbps = 0.0f;
  float dram_ib_mbps = 0.0f;
  float llcc_ib_mbps = 0.0f;
  float read_ib_mbps = 0.0f;
  float write_ib_mbps = 0.0f;
};

class QOSParserImpl {
 public:
  static QOSParserImpl *GetInstance();
  static void DeleteInstance();
  static int Parse(unsigned int hw_version);
  static int GetParam(QOSParserInterface *intf, int param_id, float *value);
  static int SetParam(QOSParserInterface *intf, int param_id, float value);
  static const char *XMLParamToString(int param_id);
  static int ParseXML(unsigned int hw_version, std::unordered_map<int, float> *out);
  static int DetermineXML(unsigned int hw_version, std::string *xml_name);
  static int ExtractValueFrom(tinyxml2::XMLElement *elem, std::unordered_map<int, float> *out);
  static int HandleHWOverrides(unsigned int hw_version, std::unordered_map<int, float> *out,
                               tinyxml2::XMLElement *root);

  static QOSParserImpl *instance_;
  static int instance_count_;
  static std::mutex parser_lock_;
  static std::unordered_map<unsigned int, std::unordered_map<int, float>> variable_values_;
};

class QOSImpl {
 public:
  static unsigned int kMaxPipes;
  static unsigned int kMaxPipesPerLayer;

  int Init();
  int Deinit();

  static int GetAB(QOSDevice *dev, PipeList *list, unsigned int bus_type, ABVotingInfo *info);
  static int GetIB(QOSDevice *dev, PipeList *list, unsigned int bus_type, IBVotingInfo *info);
  static int GetClock(QOSDevice *dev, PipeList *list, float *clock_mhz);
  static int GetDefaultClock(QOSDevice *dev, float *clock_mhz);
  static int GetDisplayPixelClock(QOSDevice *dev, float *clock_mhz);
  static int GetClockFactor(QOSDevice *dev, PipeConfig *pipe, double *factor);
  static int GetPipeBw(QOSDevice *dev, PipeConfig *pipe, float *bw_mbps);
  static int Reconfigure(QOSDevice *dev, HWConfig cfg);
  static int GetUbwcClock(QOSDevice *dev, double aggregated_read_ab, float *clock_mhz);

  int GetDRAMIB(QOSDevice *dev, PipeList *list, float *ib_mbps);
  int GetLLCCIB(QOSDevice *dev, PipeList *list, float *ib_mbps);

  int GetCoreAB(PipeList *list, float *ab_mbps, float *aab_nocr_mbps);
  int GetCoreIB(PipeList *list, float *ib_mbps);
  int GetDramAB(PipeList *list, float *ab_mbps, float *aab_nocr_mbps);
  int GetReadAB(PipeList *list, float *ab_mbps, float *aab_nocr_mbps);
  int GetReadIB(PipeList *list, float *ib_mbps);
  int GetWriteAB(PipeList *list, float *ab_mbps, float *aab_nocr_mbps);
  int GetWriteIB(PipeList *list, float *ib_mbps);
  int GetABFlooredIB(PipeList *list, float *ib_mbps);
  int GetOverlapBw(PipeList *list, std::vector<float> &overlap_bw);
  int PopulatePipePairMap(PipeList *list);

  float GetPipeBw(PipeConfig *pipe);
  float GetPrefillBw(PipeConfig *pipe);
  float CalcPipePairBw(PipeConfig *pipe);
  float GetClockForPipe(PipeConfig *pipe, float line_time_sec);
  double GetClockFactor(PipeConfig *pipe);
  float GetInlinePrefillBpp(PipeConfig *pipe);
  bool IsBottomRectInSerialFetch(PipeConfig *pipe);

  float CalculateUbwcClock(double aggregated_read_ab);
  float GetPixelClock(const PanelConfig &panel);
  float GetFps();
  float GetLineTimeSec();
  float GetLayerMixerClock();
  float GetDestinationScalerClock();
  uint32_t GetLayerMixerWidth();
  uint32_t GetLayerMixerCount();
  float GetClockFudgeFactor();
  float GetClockFudgeFactorBubble(float src_h, float dst_h);
  float GetPerPipeBWLimit(unsigned int ddr_type);
  float GetCameraEfficiencyFactor(unsigned int ddr_type);
  float GetSbLutDmaPrefillBw();
  float GetBwInlineYPlane(PipeFormat fmt, float width, float height);
  float GetHorizontalRate(PipeFormat fmt, bool is_compressed);
  uint32_t GetTileWidth(PipeFormat fmt);
  bool IsSupportedForInlineRotation(PipeFormat fmt);
  bool IsDSCInUse();
  bool IsVDCInUse();
  bool IsDualLayerMixer();
  bool IsQuadLayerMixer();
  bool IsUbwcBwCalcReqd();
  int CalcFudgeFactors();
  int Reconfigure(const HWConfig &cfg);

  QOSParserInterface parser_intf_ = {};
  HWConfig hw_cfg_ = {};
  std::mutex lock_;
  std::unordered_map<uint32_t, float> pipe_pair_bw_map_;
  float clk_fudge_ = 1.05f;
  float ib_fudge_ = 1.25f;
  bool initialized_ = false;
};

struct QOSDevice {
  QOSImpl impl;
};

extern "C" {
int QosOpen(QOSDevice **device, const HWConfig *cfg);
int QosClose(QOSDevice *device);
int OpenQosParser(QOSParserInterface **intf, unsigned int hw_version);
int CloseQosParser(QOSParserInterface *intf);
}
