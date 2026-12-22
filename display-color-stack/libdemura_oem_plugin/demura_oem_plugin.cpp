#include "demura_oem_plugin.h"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <utility>

namespace {

struct FileCloser {
  void operator()(std::FILE* fp) const noexcept {
    if (fp != nullptr) {
      std::fclose(fp);
    }
  }
};

using UniqueFile = std::unique_ptr<std::FILE, FileCloser>;

inline float ClampFloatScalar(float v, float min_val, float max_val) noexcept {
  if (!std::isfinite(v)) {
    return min_val;
  }
  if (v < min_val) {
    return min_val;
  }
  if (v > max_val) {
    return max_val;
  }
  return v;
}

inline uint8_t ClampU8Scalar(uint8_t v,
                             uint8_t min_val,
                             uint8_t max_val) noexcept {
  if (v < min_val) {
    return min_val;
  }
  if (v > max_val) {
    return max_val;
  }
  return v;
}

inline uint32_t SaturatingAddU32(uint32_t a, uint32_t b) noexcept {
  const uint32_t max_u32 = std::numeric_limits<uint32_t>::max();
  return (a > max_u32 - b) ? max_u32 : (a + b);
}

inline bool IsSafePathToken(const char* s, std::size_t max_len) noexcept {
  if (s == nullptr || s[0] == '\0') {
    return false;
  }
  std::size_t len = 0;
  while (len < max_len && s[len] != '\0') {
    const char c = s[len];
    const bool valid =
        (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '/';
    if (!valid) {
      return false;
    }
    if (c == '.' && len > 0 && s[len - 1] == '.') {
      return false;
    }
    ++len;
  }
  return (len > 0 && len < max_len);
}

inline bool IsSafePanelName(const char* s, std::size_t max_len) noexcept {
  if (s == nullptr || s[0] == '\0') {
    return false;
  }
  std::size_t len = 0;
  while (len < max_len && s[len] != '\0') {
    const char c = s[len];
    const bool valid =
        (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_' || c == '-';
    if (!valid) {
      return false;
    }
    ++len;
  }
  return (len > 0 && len < max_len);
}

int ParseCsvLineFloats(const char* line,
                       std::size_t len,
                       std::vector<float>& row_out) {
  row_out.clear();
  std::size_t pos = 0;
  while (pos < len) {
    while (pos < len &&
           (line[pos] == ' ' || line[pos] == '\t' || line[pos] == '\r')) {
      ++pos;
    }
    if (pos >= len || line[pos] == '#') {
      break;
    }
    if (row_out.size() >= DemuraOemPlugIn::kMaxCsvCols) {
      return -1;
    }

    char token[64];
    std::size_t tlen = 0;
    while (pos < len && line[pos] != ',' && line[pos] != ';' &&
           line[pos] != '\n' && line[pos] != '\r') {
      if (tlen + 1 >= sizeof(token)) {
        return -1;
      }
      token[tlen++] = line[pos++];
    }
    token[tlen] = '\0';

    if (pos < len && (line[pos] == ',' || line[pos] == ';')) {
      ++pos;
    }

    if (tlen == 0) {
      continue;
    }

    errno = 0;
    char* end_ptr = nullptr;
    const float value = std::strtof(token, &end_ptr);
    if (end_ptr == token || errno == ERANGE || !std::isfinite(value)) {
      return -1;
    }
    row_out.push_back(value);
  }
  return 0;
}

bool BuildChannelCsvPath(const char* panel_name,
                         const char* channel_suffix,
                         char* out_path,
                         std::size_t out_size) noexcept {
  if (!IsSafePanelName(panel_name, DemuraOemPlugIn::kMaxPanelNameLen) ||
      channel_suffix == nullptr || out_path == nullptr || out_size == 0) {
    return false;
  }
  const int written = std::snprintf(
      out_path, out_size, "%sdemura_%s_%s.csv",
      DemuraOemPlugIn::kDisplayConfigBaseDir, panel_name, channel_suffix);
  return (written > 0 && static_cast<std::size_t>(written) < out_size);
}

}  // namespace

extern "C" {
DEMURA_OEM_EXPORT float
    R_Channel_Bright_Tab[DemuraOemPlugIn::kBrightTabMaxEntries] = {};
DEMURA_OEM_EXPORT float
    G_Channel_Bright_Tab[DemuraOemPlugIn::kBrightTabMaxEntries] = {};
DEMURA_OEM_EXPORT float
    B_Channel_Bright_Tab[DemuraOemPlugIn::kBrightTabMaxEntries] = {};
}

namespace DemuraOemPlugIn {

void NeonFastCopy64B(void* dst, const void* src, std::size_t bytes) {
  if (dst == nullptr || src == nullptr || bytes == 0 || dst == src) {
    return;
  }
  auto* d = static_cast<uint8_t*>(dst);
  const auto* s = static_cast<const uint8_t*>(src);

  const std::uintptr_t d_addr = reinterpret_cast<std::uintptr_t>(d);
  const std::uintptr_t s_addr = reinterpret_cast<std::uintptr_t>(s);
  if ((d_addr < s_addr + bytes) && (s_addr < d_addr + bytes)) {
    std::memmove(d, s, bytes);
    return;
  }

  std::size_t i = 0;
#if defined(__aarch64__)
  for (; i + 64 <= bytes; i += 64) {
    const uint8x16_t v0 = vld1q_u8(s + i);
    const uint8x16_t v1 = vld1q_u8(s + i + 16);
    const uint8x16_t v2 = vld1q_u8(s + i + 32);
    const uint8x16_t v3 = vld1q_u8(s + i + 48);
    vst1q_u8(d + i, v0);
    vst1q_u8(d + i + 16, v1);
    vst1q_u8(d + i + 32, v2);
    vst1q_u8(d + i + 48, v3);
  }
#endif
  if (i < bytes) {
    std::memcpy(d + i, s + i, bytes - i);
  }
}

void NeonFastZero64B(void* dst, std::size_t bytes) {
  if (dst == nullptr || bytes == 0) {
    return;
  }
  auto* d = static_cast<uint8_t*>(dst);
  std::size_t i = 0;
#if defined(__aarch64__)
  const uint8x16_t zero = vdupq_n_u8(0);
  for (; i + 64 <= bytes; i += 64) {
    vst1q_u8(d + i, zero);
    vst1q_u8(d + i + 16, zero);
    vst1q_u8(d + i + 32, zero);
    vst1q_u8(d + i + 48, zero);
  }
#endif
  if (i < bytes) {
    std::memset(d + i, 0, bytes - i);
  }
}

void NeonClampFloat4Wide(const float* src,
                         float* dst,
                         std::size_t count,
                         float min_val,
                         float max_val) {
  if (src == nullptr || dst == nullptr || count == 0) {
    return;
  }
  if (min_val > max_val) {
    std::swap(min_val, max_val);
  }
  std::size_t i = 0;
#if defined(__aarch64__)
  const float32x4_t vmin = vdupq_n_f32(min_val);
  const float32x4_t vmax = vdupq_n_f32(max_val);
  for (; i + 4 <= count; i += 4) {
    const float32x4_t v = vld1q_f32(src + i);
    const float32x4_t c = vminq_f32(vmaxq_f32(v, vmin), vmax);
    vst1q_f32(dst + i, c);
  }
#endif
  for (; i < count; ++i) {
    dst[i] = ClampFloatScalar(src[i], min_val, max_val);
  }
}

void NeonClampU8_16Wide(const uint8_t* src,
                        uint8_t* dst,
                        std::size_t count,
                        uint8_t min_val,
                        uint8_t max_val) {
  if (src == nullptr || dst == nullptr || count == 0) {
    return;
  }
  if (min_val > max_val) {
    std::swap(min_val, max_val);
  }
  std::size_t i = 0;
#if defined(__aarch64__)
  const uint8x16_t vmin = vdupq_n_u8(min_val);
  const uint8x16_t vmax = vdupq_n_u8(max_val);
  for (; i + 16 <= count; i += 16) {
    const uint8x16_t v = vld1q_u8(src + i);
    const uint8x16_t c = vminq_u8(vmaxq_u8(v, vmin), vmax);
    vst1q_u8(dst + i, c);
  }
#endif
  for (; i < count; ++i) {
    dst[i] = ClampU8Scalar(src[i], min_val, max_val);
  }
}

uint32_t NeonChecksumU32_16Wide(const uint8_t* data, std::size_t bytes) {
  if (data == nullptr || bytes == 0) {
    return 0u;
  }
  uint32_t sum = 0u;
  std::size_t i = 0;
#if defined(__aarch64__)
  uint32x4_t acc = vdupq_n_u32(0u);
  for (; i + 16 <= bytes; i += 16) {
    const uint8x16_t v = vld1q_u8(data + i);
    const uint16x8_t p16 = vpaddlq_u8(v);
    const uint32x4_t p32 = vpaddlq_u16(p16);
    acc = vaddq_u32(acc, p32);
  }
  sum = vaddvq_u32(acc);
#endif
  for (; i < bytes; ++i) {
    sum += static_cast<uint32_t>(data[i]);
  }
  return sum;
}

void NeonScaleAndClampPlane4Wide(const float* src,
                                 float* dst,
                                 std::size_t count,
                                 float scale,
                                 float min_val,
                                 float max_val) {
  if (src == nullptr || dst == nullptr || count == 0) {
    return;
  }
  if (min_val > max_val) {
    std::swap(min_val, max_val);
  }
  std::size_t i = 0;
#if defined(__aarch64__)
  const float32x4_t vscale = vdupq_n_f32(scale);
  const float32x4_t vmin = vdupq_n_f32(min_val);
  const float32x4_t vmax = vdupq_n_f32(max_val);
  for (; i + 4 <= count; i += 4) {
    const float32x4_t v = vld1q_f32(src + i);
    const float32x4_t s = vmulq_f32(v, vscale);
    const float32x4_t c = vminq_f32(vmaxq_f32(s, vmin), vmax);
    vst1q_f32(dst + i, c);
  }
#endif
  for (; i < count; ++i) {
    dst[i] = ClampFloatScalar(src[i] * scale, min_val, max_val);
  }
}

DemuraOemPlugInIntf* DemuraOemPlugInFactIntfImpl::CreateDemuraOemPlugInIntf(
    unsigned long display_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  std::string config_path = kDisplayConfigBaseDir;
  config_path += "demura_display_";
  config_path += std::to_string(display_id);
  config_path += ".conf";
  return new (std::nothrow) DemuraQcPlugIn(std::move(config_path));
}

}  // namespace DemuraOemPlugIn

extern "C" DEMURA_OEM_EXPORT DemuraOemPlugIn::DemuraOemPlugInFactIntf*
GetDemuraOemPlugInFactIntf() {
  static DemuraOemPlugIn::DemuraOemPlugInFactIntfImpl factory;
  return &factory;
}

DEMURA_OEM_EXPORT int GetCSVParams(
    const char* path, std::vector<std::vector<float>>& params) {
  params.clear();
  if (!IsSafePathToken(path, DemuraOemPlugIn::kMaxFilePathLen)) {
    return -EINVAL;
  }

  UniqueFile fp(std::fopen(path, "rb"));
  if (!fp) {
    return -ENOENT;
  }

  if (std::fseek(fp.get(), 0, SEEK_END) != 0) {
    return -EIO;
  }
  const long file_size = std::ftell(fp.get());
  if (file_size <= 0) {
    return -ENODATA;
  }
  if (static_cast<std::size_t>(file_size) >
      DemuraOemPlugIn::kMaxCsvFileBytes) {
    return -EFBIG;
  }
  if (std::fseek(fp.get(), 0, SEEK_SET) != 0) {
    return -EIO;
  }

  std::vector<char> buffer(static_cast<std::size_t>(file_size) + 1, '\0');
  const std::size_t bytes_read = std::fread(
      buffer.data(), 1, static_cast<std::size_t>(file_size), fp.get());
  if (bytes_read != static_cast<std::size_t>(file_size)) {
    return -EIO;
  }

  std::size_t offset = 0;
  std::vector<float> row;
  row.reserve(16);
  while (offset < bytes_read) {
    std::size_t line_end = offset;
    while (line_end < bytes_read && buffer[line_end] != '\n') {
      ++line_end;
    }
    if (params.size() >= DemuraOemPlugIn::kMaxCsvRows) {
      return -EFBIG;
    }
    const int rc =
        ParseCsvLineFloats(buffer.data() + offset, line_end - offset, row);
    if (rc != 0) {
      params.clear();
      return -EINVAL;
    }
    if (!row.empty()) {
      params.push_back(row);
    }
    offset = (line_end < bytes_read) ? (line_end + 1) : bytes_read;
  }

  return params.empty() ? -ENODATA : 0;
}

DemuraQcPlugIn::DemuraQcPlugIn(std::string config_path)
    : config_path_(std::move(config_path)) {
  DemuraOemPlugIn::NeonFastZero64B(panel_name_.data(), panel_name_.size());
}

int DemuraQcPlugIn::LoadChannelTableLocked(const char* csv_path,
                                           float* table_out,
                                           std::size_t max_entries,
                                           std::size_t* out_count) {
  if (table_out == nullptr || out_count == nullptr || max_entries == 0) {
    return -EINVAL;
  }
  *out_count = 0;
  DemuraOemPlugIn::NeonFastZero64B(table_out, max_entries * sizeof(float));

  std::vector<std::vector<float>> parsed;
  const int rc = GetCSVParams(csv_path, parsed);
  if (rc != 0) {
    return rc;
  }

  std::size_t count = 0;
  for (const auto& row : parsed) {
    for (float v : row) {
      if (count >= max_entries) {
        return -EFBIG;
      }
      table_out[count++] = v;
    }
  }
  DemuraOemPlugIn::NeonClampFloat4Wide(
      table_out, table_out, count, 0.0f, 16.0f);
  *out_count = count;
  return 0;
}

float DemuraQcPlugIn::LookupBrightGainLocked(const float* table,
                                             std::size_t count,
                                             uint32_t brightness) const {
  if (table == nullptr || count == 0) {
    return 1.0f;
  }
  const uint32_t effective_brightness =
      SaturatingAddU32(brightness, bright_adj_);
  const std::size_t idx = std::min<std::size_t>(
      static_cast<std::size_t>(effective_brightness), count - 1);
  return ClampFloatScalar(table[idx] * bright_headroom_ratio_, 0.0f, 16.0f);
}

int DemuraQcPlugIn::GetPanelName(const char* sysfs_path, char* out_name) {
  if (out_name == nullptr) {
    return -EINVAL;
  }
  DemuraOemPlugIn::NeonFastZero64B(out_name, DemuraOemPlugIn::kMaxPanelNameLen);

  const char* path = (sysfs_path != nullptr && sysfs_path[0] != '\0')
                         ? sysfs_path
                         : DemuraOemPlugIn::kPanelInfoSysfsPath;
  if (!IsSafePathToken(path, DemuraOemPlugIn::kMaxFilePathLen)) {
    return -EINVAL;
  }

  UniqueFile fp(std::fopen(path, "rb"));
  if (!fp) {
    return -ENOENT;
  }

  char raw[DemuraOemPlugIn::kMaxPanelNameLen];
  DemuraOemPlugIn::NeonFastZero64B(raw, sizeof(raw));
  const std::size_t nread = std::fread(raw, 1, sizeof(raw) - 1, fp.get());
  if (nread == 0) {
    return -ENODATA;
  }
  raw[nread] = '\0';

  const char* start = raw;
  const char* key = std::strstr(raw, "panel_name=");
  if (key != nullptr) {
    start = key + std::strlen("panel_name=");
  }

  std::size_t out_len = 0;
  while (start[out_len] != '\0' && start[out_len] != '\n' &&
         start[out_len] != '\r' && start[out_len] != ' ' &&
         out_len + 1 < DemuraOemPlugIn::kMaxPanelNameLen) {
    out_name[out_len] = start[out_len];
    ++out_len;
  }
  out_name[out_len] = '\0';

  if (!IsSafePanelName(out_name, DemuraOemPlugIn::kMaxPanelNameLen)) {
    DemuraOemPlugIn::NeonFastZero64B(out_name,
                                     DemuraOemPlugIn::kMaxPanelNameLen);
    return -EINVAL;
  }
  return 0;
}

int DemuraQcPlugIn::Init() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (initialized_) {
    return 0;
  }

  DemuraOemPlugIn::NeonFastZero64B(panel_name_.data(), panel_name_.size());
  const int panel_rc = GetPanelName(DemuraOemPlugIn::kPanelInfoSysfsPath,
                                    panel_name_.data());
  if (panel_rc == 0) {
    char r_path[DemuraOemPlugIn::kMaxFilePathLen] = {};
    char g_path[DemuraOemPlugIn::kMaxFilePathLen] = {};
    char b_path[DemuraOemPlugIn::kMaxFilePathLen] = {};
    if (BuildChannelCsvPath(panel_name_.data(), "r", r_path, sizeof(r_path))) {
      (void)LoadChannelTableLocked(
          r_path, R_Channel_Bright_Tab,
          DemuraOemPlugIn::kBrightTabMaxEntries, &r_tab_count_);
    }
    if (BuildChannelCsvPath(panel_name_.data(), "g", g_path, sizeof(g_path))) {
      (void)LoadChannelTableLocked(
          g_path, G_Channel_Bright_Tab,
          DemuraOemPlugIn::kBrightTabMaxEntries, &g_tab_count_);
    }
    if (BuildChannelCsvPath(panel_name_.data(), "b", b_path, sizeof(b_path))) {
      (void)LoadChannelTableLocked(
          b_path, B_Channel_Bright_Tab,
          DemuraOemPlugIn::kBrightTabMaxEntries, &b_tab_count_);
    }
  }

  if (!config_path_.empty()) {
    (void)GetCSVParams(config_path_.c_str(), gain_params_);
  }

  initialized_ = true;
  return 0;
}

int DemuraQcPlugIn::Deinit() {
  std::lock_guard<std::mutex> lock(mutex_);
  gain_params_.clear();
  r_tab_count_ = 0;
  g_tab_count_ = 0;
  b_tab_count_ = 0;
  DemuraOemPlugIn::NeonFastZero64B(panel_name_.data(), panel_name_.size());
  initialized_ = false;
  return 0;
}

int DemuraQcPlugIn::SetDemuraConfig(const sdm::GenericPayload& in) {
  DemuraOemPlugIn::DemuraConfig* cfg = nullptr;
  if (in.GetPayload(cfg) != 0 || cfg == nullptr) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  config_ = *cfg;
  config_.panel_name[DemuraOemPlugIn::kMaxPanelNameLen - 1] = '\0';
  return 0;
}

int DemuraQcPlugIn::SetDemuraHwCaps(const sdm::GenericPayload& in) {
  DemuraOemPlugIn::DemuraHwCaps* caps = nullptr;
  if (in.GetPayload(caps) != 0 || caps == nullptr) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  hw_caps_ = *caps;
  return 0;
}

int DemuraQcPlugIn::SetDemuraBrightHeadroomRatio(
    const sdm::GenericPayload& in) {
  float* ratio = nullptr;
  if (in.GetPayload(ratio) != 0 || ratio == nullptr || !std::isfinite(*ratio)) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  bright_headroom_ratio_ = ClampFloatScalar(*ratio, 0.0f, 16.0f);
  return 0;
}

int DemuraQcPlugIn::GetTemperatureAllow(sdm::GenericPayload* out) {
  if (out == nullptr) {
    return -EINVAL;
  }
  DemuraOemPlugIn::DemuraTempAllow* dst = nullptr;
  if (out->CreatePayload(dst) != 0 || dst == nullptr) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  *dst = temp_allow_;
  return 0;
}

int DemuraQcPlugIn::ProcessGlobalGain(
    DemuraOemPlugIn::DemuraGainOpsInput* in,
    DemuraOemPlugIn::DemuraGainOpsOutput* out) {
  if (in == nullptr || out == nullptr) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  bright_adj_ = in->brightness_adj;

  const float gain_r = LookupBrightGainLocked(
      R_Channel_Bright_Tab, r_tab_count_, in->brightness);
  const float gain_g = LookupBrightGainLocked(
      G_Channel_Bright_Tab, g_tab_count_, in->brightness);
  const float gain_b = LookupBrightGainLocked(
      B_Channel_Bright_Tab, b_tab_count_, in->brightness);

  out->global_gain_r = gain_r;
  out->global_gain_g = gain_g;
  out->global_gain_b = gain_b;

  if (in->raw_corr_plane != nullptr && in->raw_corr_bytes > 0) {
    const uint32_t csum = DemuraOemPlugIn::NeonChecksumU32_16Wide(
        in->raw_corr_plane, in->raw_corr_bytes);
    out->checksum = csum;
    out->checksum_valid =
        (in->expected_checksum == 0 || csum == in->expected_checksum) ? 1u : 0u;
    if (out->dst_raw_corr_plane != nullptr &&
        out->dst_raw_corr_bytes >= in->raw_corr_bytes) {
      DemuraOemPlugIn::NeonFastCopy64B(
          out->dst_raw_corr_plane, in->raw_corr_plane, in->raw_corr_bytes);
      DemuraOemPlugIn::NeonClampU8_16Wide(
          out->dst_raw_corr_plane, out->dst_raw_corr_plane, in->raw_corr_bytes, 0u, 255u);
    }
  }
  out->status = 0u;
  return 0;
}

int DemuraQcPlugIn::ProcessPerCompGain(
    DemuraOemPlugIn::DemuraGainOpsInput* in,
    DemuraOemPlugIn::DemuraGainOpsOutput* out) {
  if (in == nullptr || out == nullptr) {
    return -EINVAL;
  }
  const int rc = ProcessGlobalGain(in, out);
  if (rc != 0) {
    return rc;
  }
  const std::size_t n = std::min(in->plane_elements, out->plane_elements);
  if (n > 0) {
    if (in->src_plane_r != nullptr && out->dst_plane_r != nullptr) {
      DemuraOemPlugIn::NeonScaleAndClampPlane4Wide(
          in->src_plane_r, out->dst_plane_r, n,
          out->global_gain_r, in->min_gain, in->max_gain);
    }
    if (in->src_plane_g != nullptr && out->dst_plane_g != nullptr) {
      DemuraOemPlugIn::NeonScaleAndClampPlane4Wide(
          in->src_plane_g, out->dst_plane_g, n,
          out->global_gain_g, in->min_gain, in->max_gain);
    }
    if (in->src_plane_b != nullptr && out->dst_plane_b != nullptr) {
      DemuraOemPlugIn::NeonScaleAndClampPlane4Wide(
          in->src_plane_b, out->dst_plane_b, n,
          out->global_gain_b, in->min_gain, in->max_gain);
    }
  }
  return 0;
}

int DemuraQcPlugIn::Mi_ProcessPerCompGain(
    DemuraOemPlugIn::DemuraGainOpsInput* in,
    DemuraOemPlugIn::DemuraGainOpsOutput* out) {
  return ProcessPerCompGain(in, out);
}

int DemuraQcPlugIn::ProcessGainNullImpl(
    DemuraOemPlugIn::DemuraGainOpsInput* in,
    DemuraOemPlugIn::DemuraGainOpsOutput* out) {
  (void)in;
  if (out == nullptr) {
    return -EINVAL;
  }
  out->global_gain_r = 1.0f;
  out->global_gain_g = 1.0f;
  out->global_gain_b = 1.0f;
  out->status = 0u;
  return 0;
}

int DemuraQcPlugIn::ProcessDemuraGainOps(const sdm::GenericPayload& in,
                                         sdm::GenericPayload* out) {
  if (out == nullptr) {
    return -EINVAL;
  }
  DemuraOemPlugIn::DemuraGainOpsInput* gain_in = nullptr;
  DemuraOemPlugIn::DemuraGainOpsOutput* gain_out = nullptr;
  if (in.GetPayload(gain_in) != 0 || out->CreatePayload(gain_out) != 0 ||
      gain_in == nullptr || gain_out == nullptr) {
    return -EINVAL;
  }
  if (gain_in->mode == 0u) {
    return ProcessGlobalGain(gain_in, gain_out);
  }
  if (gain_in->mode == 1u) {
    return Mi_ProcessPerCompGain(gain_in, gain_out);
  }
  return ProcessGainNullImpl(gain_in, gain_out);
}

int DemuraQcPlugIn::ProcessOps(DemuraOemPlugIn::DemuraOemOps op,
                               const sdm::GenericPayload& in,
                               sdm::GenericPayload* out) {
  switch (op) {
    case DemuraOemPlugIn::kDemuraOpSetConfig:
      return SetDemuraConfig(in);
    case DemuraOemPlugIn::kDemuraOpSetHwCaps:
      return SetDemuraHwCaps(in);
    case DemuraOemPlugIn::kDemuraOpProcessGain:
      return ProcessDemuraGainOps(in, out);
    case DemuraOemPlugIn::kDemuraOpGetTempAllow:
      return GetTemperatureAllow(out);
    case DemuraOemPlugIn::kDemuraOpSetBrightHeadroomRatio:
      return SetDemuraBrightHeadroomRatio(in);
    case DemuraOemPlugIn::kDemuraOpUnknown:
    default:
      return -ENOTSUP;
  }
}

int DemuraQcPlugIn::SetParameter(DemuraOemPlugIn::DemuraOemParams param,
                                 const sdm::GenericPayload& in) {
  switch (param) {
    case DemuraOemPlugIn::kDemuraParamConfig:
      return SetDemuraConfig(in);
    case DemuraOemPlugIn::kDemuraParamHwCaps:
      return SetDemuraHwCaps(in);
    case DemuraOemPlugIn::kDemuraParamBrightHeadroomRatio:
      return SetDemuraBrightHeadroomRatio(in);
    default:
      return -ENOTSUP;
  }
}

int DemuraQcPlugIn::GetParameter(DemuraOemPlugIn::DemuraOemParams param,
                                 sdm::GenericPayload* out) {
  if (out == nullptr) {
    return -EINVAL;
  }
  switch (param) {
    case DemuraOemPlugIn::kDemuraParamTempAllow:
      return GetTemperatureAllow(out);
    case DemuraOemPlugIn::kDemuraParamPanelName: {
      if (out->payload == nullptr ||
          out->size < DemuraOemPlugIn::kMaxPanelNameLen) {
        return -EINVAL;
      }
      std::lock_guard<std::mutex> lock(mutex_);
      DemuraOemPlugIn::NeonFastCopy64B(
          out->payload, panel_name_.data(), DemuraOemPlugIn::kMaxPanelNameLen);
      return 0;
    }
    default:
      return -ENOTSUP;
  }
}

void DemuraQcPlugIn::DumpOutput(DemuraOemPlugIn::DemuraGainOpsOutput* out) {
  if (out == nullptr) {
    return;
  }
  std::fprintf(stderr,
               "[DemuraQcPlugIn] status=%u gains=(%.4f, %.4f, %.4f) csum=0x%08x valid=%u\n",
               out->status,
               static_cast<double>(out->global_gain_r),
               static_cast<double>(out->global_gain_g),
               static_cast<double>(out->global_gain_b),
               out->checksum,
               out->checksum_valid);
}
