// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "display_sku_utils.h"

#include <errno.h>
#include <fcntl.h>
#include <log/log.h>
#include <unistd.h>

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace sdm {

namespace {

constexpr const char* kSocIdPath = "/sys/devices/soc0/soc_id";
constexpr const char* kSubsetPartsPath = "/sys/devices/soc0/subset_parts";
constexpr const char* kQfpromBasePath = "/sys/devices/platform/soc/soc:qfprom@0/";

constexpr int kAnorakSocId = 549;
constexpr int kNiobeSocId1 = 629;
constexpr int kNiobeSocId2 = 652;
constexpr int kSunSocId1 = 618;
constexpr int kSunSocId2 = 639;
constexpr int kTunaSocId1 = 655;
constexpr int kTunaSocId2 = 681;
constexpr int kTunaSocId3 = 694;
constexpr int kKeraSocId1 = 659;
constexpr int kKeraSocId2 = 686;

constexpr DisplaySkuUtils::FuseProperties kFuseHDR10Plus = {
    "feat_conf6", 0, 0x1ULL, 0, 4};
constexpr DisplaySkuUtils::FuseProperties kFuseGCP = {
    "feat_conf8", 0, 0x1ULL, 0, 4};
constexpr DisplaySkuUtils::FuseProperties kFuseGCPDE = {
    "feat_conf9", 0, 0x1ULL, 0, 4};
constexpr DisplaySkuUtils::FuseProperties kFuseAdaptiveHDR = {
    "feat_conf10", 0, 0x1ULL, 0, 4};

constexpr DisplaySkuUtils::FuseProperties kFuseFpsHD = {
    "feat_conf12", 0, 0x3ULL, 0, 4};
constexpr DisplaySkuUtils::FuseProperties kFuseFpsFHD = {
    "feat_conf13", 0, 0x3ULL, 0, 4};
constexpr DisplaySkuUtils::FuseProperties kFuseFpsQHD = {
    "feat_conf14", 0, 0x3ULL, 0, 4};
constexpr DisplaySkuUtils::FuseProperties kFuseFps3K3K = {
    "feat_conf18", 0, 0x3ULL, 0, 4};
constexpr DisplaySkuUtils::FuseProperties kFuseFps4K4K = {
    "feat_conf_m7", 0, 0x3ULL, 0, 4};

class ScopedFd {
 public:
  explicit ScopedFd(int fd) : fd_(fd) {}
  ~ScopedFd() {
    if (fd_ >= 0) {
      ::close(fd_);
    }
  }
  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;

  int get() const { return fd_; }
  bool valid() const { return fd_ >= 0; }

 private:
  int fd_;
};

bool ReadSysfsText(const char* path, char* out, size_t out_cap) {
  if (!path || !out || out_cap < 2) {
    return false;
  }
  ScopedFd fd(::open(path, O_RDONLY | O_CLOEXEC));
  if (!fd.valid()) {
    return false;
  }

  size_t total = 0;
  while (total < out_cap - 1) {
    ssize_t n = ::read(fd.get(), out + total, (out_cap - 1) - total);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (n == 0) {
      break;
    }
    total += static_cast<size_t>(n);
  }
  out[total] = '\0';
  return total > 0;
}

bool ParseStrictInt(const char* str, int* out) {
  if (!str || !out) {
    return false;
  }
  while (*str && std::isspace(static_cast<unsigned char>(*str))) {
    ++str;
  }
  if (*str == '\0') {
    return false;
  }
  char* end = nullptr;
  errno = 0;
  long val = std::strtol(str, &end, 10);
  if (errno != 0 || end == str) {
    return false;
  }
  while (*end && std::isspace(static_cast<unsigned char>(*end))) {
    ++end;
  }
  if (*end != '\0') {
    return false;
  }
  if (val < INT32_MIN || val > INT32_MAX) {
    return false;
  }
  *out = static_cast<int>(val);
  return true;
}

bool ContainsTokenCaseInsensitive(const char* haystack, const char* needle) {
  if (!haystack || !needle || *needle == '\0') {
    return false;
  }
  const size_t nlen = std::strlen(needle);
  for (const char* p = haystack; *p != '\0'; ++p) {
    size_t i = 0;
    while (i < nlen && p[i] != '\0' &&
           std::tolower(static_cast<unsigned char>(p[i])) ==
               std::tolower(static_cast<unsigned char>(needle[i]))) {
      ++i;
    }
    if (i == nlen) {
      return true;
    }
  }
  return false;
}

uint32_t DecodeFrameRateField(uint64_t raw, uint32_t default_fps) {
  switch (raw & 0x3ULL) {
    case 1:
      return 60;
    case 2:
      return 90;
    case 3:
      return 120;
    default:
      return default_fps;
  }
}

inline uint32_t FeatureBit(DisplayFeature f) {
  return 1U << static_cast<uint32_t>(f);
}

}  // namespace

DisplaySkuUtils DisplaySkuUtils::sku_utils_;

DisplaySkuUtils::DisplaySkuUtils() {
  char buf[256];

  if (!ReadSysfsText(kSocIdPath, buf, sizeof(buf))) {
    ALOGW("sku_utils::%s: Cannot open soc id file.", "GetSocId");
  } else if (!ParseStrictInt(buf, &soc_id_)) {
    ALOGW("sku_utils::%s: Cannot get soc id", "GetSocId");
    soc_id_ = -1;
  }

  switch (soc_id_) {
    case kAnorakSocId:
    case kNiobeSocId1:
    case kNiobeSocId2:
      is_xr_variant_ = true;
      max_physical_displays_ = 2;
      break;
    case kSunSocId1:
    case kSunSocId2:
    case kTunaSocId1:
    case kTunaSocId2:
    case kTunaSocId3:
    case kKeraSocId1:
    case kKeraSocId2:
      is_xr_variant_ = false;
      max_physical_displays_ = 2;
      break;
    default:
      if (soc_id_ >= 0) {
        ALOGW("sku_utils::%s: Unrecognized soc id = %d", "GetSocId", soc_id_);
      }
      is_xr_variant_ = false;
      max_physical_displays_ = 2;
      break;
  }

  if (!ReadSysfsText(kSubsetPartsPath, buf, sizeof(buf))) {
    ALOGW("sku_utils::%s: Cannot open subset_parts file.", "DisplaySkuUtils");
  } else {
    if (ContainsTokenCaseInsensitive(buf, "disp")) {
      display_hw_available_ = false;
    }
    if (ContainsTokenCaseInsensitive(buf, "gpu")) {
      gpu_hw_available_ = false;
    }
  }

  feature_mask_ = 0;
  if (IsHDR10PlusSupported()) {
    feature_mask_ |= FeatureBit(DisplayFeature::kHDR10Plus);
  }
  if (IsGCPSupported()) {
    feature_mask_ |= FeatureBit(DisplayFeature::kGCP);
  }
  if (IsGCPDESupported()) {
    feature_mask_ |= FeatureBit(DisplayFeature::kGCPDE);
  }
  if (IsAdaptiveHDRSupported()) {
    feature_mask_ |= FeatureBit(DisplayFeature::kAdaptiveHDR);
  }

  max_fps_[static_cast<uint32_t>(DisplayResolution::kHD)] = GetFrameRateHD();
  max_fps_[static_cast<uint32_t>(DisplayResolution::kFHD)] = GetFrameRateFHD();
  max_fps_[static_cast<uint32_t>(DisplayResolution::kQHD)] = GetFrameRateQHD();
  max_fps_[static_cast<uint32_t>(DisplayResolution::k3K3K)] = GetFrameRate3K3K();
  max_fps_[static_cast<uint32_t>(DisplayResolution::k4K4K)] = GetFrameRate4K4K();
}

int DisplaySkuUtils::GetSocId() { return soc_id_; }
uint32_t DisplaySkuUtils::GetMaxPhysicalDisplayCount() { return max_physical_displays_; }
bool DisplaySkuUtils::IsXRVariant() { return is_xr_variant_; }

bool DisplaySkuUtils::IsFeatureEnabled(DisplayFeature feature) {
  const uint32_t idx = static_cast<uint32_t>(feature);
  if (idx >= static_cast<uint32_t>(DisplayFeature::kMax)) {
    return false;
  }
  return (feature_mask_ & (1U << idx)) != 0;
}

int DisplaySkuUtils::GetFuseValue(const FuseProperties& fuse, unsigned long* value) {
  if (!value) {
    return -EINVAL;
  }
  *value = 0;

  if (!fuse.name || fuse.name[0] == '\0' || fuse.mask == 0 ||
      fuse.shift >= 64 || fuse.length == 0 || fuse.length > sizeof(uint64_t)) {
    ALOGE("sku_utils::%s: Invalid mask", "ReadFuse");
    return -EINVAL;
  }

  char path[256];
  const int written = std::snprintf(path, sizeof(path), "%s%s", kQfpromBasePath, fuse.name);
  if (written <= 0 || static_cast<size_t>(written) >= sizeof(path)) {
    ALOGE("sku_utils::%s: Invalid mask", "ReadFuse");
    return -ENAMETOOLONG;
  }

  ScopedFd fd(::open(path, O_RDONLY | O_CLOEXEC));
  if (!fd.valid()) {
    ALOGW("sku_utils::%s: Unable to open fuse file", "ReadFuse");
    return -ENOENT;
  }

  if (fuse.offset > 0) {
    if (::lseek(fd.get(), static_cast<off_t>(fuse.offset), SEEK_SET) < 0) {
      ALOGW("sku_utils::%s: Failed to read fuse value", "ReadFuse");
      return -EIO;
    }
  }

  uint8_t raw[sizeof(uint64_t)] = {};
  size_t total = 0;
  while (total < fuse.length) {
    ssize_t n = ::read(fd.get(), raw + total, fuse.length - total);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      ALOGW("sku_utils::%s: Failed to read fuse value", "ReadFuse");
      return -EIO;
    }
    if (n == 0) {
      break;
    }
    total += static_cast<size_t>(n);
  }

  if (total != fuse.length) {
    ALOGW("sku_utils::%s: Cannot read data, len = %d, expected = %d",
          "ReadFuse", static_cast<int>(total), static_cast<int>(fuse.length));
    return -EIO;
  }

  uint64_t fused = 0;
  std::memcpy(&fused, raw, fuse.length);
  *value = static_cast<unsigned long>((fused & fuse.mask) >> fuse.shift);
  return 0;
}

bool DisplaySkuUtils::IsHDR10PlusSupported() {
  unsigned long val = 0;
  if (GetFuseValue(kFuseHDR10Plus, &val) != 0) return true;
  return val == 0;
}

bool DisplaySkuUtils::IsGCPSupported() {
  unsigned long val = 0;
  if (GetFuseValue(kFuseGCP, &val) != 0) return true;
  return val == 0;
}

bool DisplaySkuUtils::IsGCPDESupported() {
  unsigned long val = 0;
  if (GetFuseValue(kFuseGCPDE, &val) != 0) return true;
  return val == 0;
}

bool DisplaySkuUtils::IsAdaptiveHDRSupported() {
  unsigned long val = 0;
  if (GetFuseValue(kFuseAdaptiveHDR, &val) != 0) return true;
  return val == 0;
}

uint32_t DisplaySkuUtils::GetFrameRate(const FuseProperties& fuse) {
  unsigned long val = 0;
  if (GetFuseValue(fuse, &val) != 0) return 120;
  return DecodeFrameRateField(static_cast<uint64_t>(val), 120);
}

uint32_t DisplaySkuUtils::GetFrameRateHD() { return GetFrameRate(kFuseFpsHD); }
uint32_t DisplaySkuUtils::GetFrameRateFHD() { return GetFrameRate(kFuseFpsFHD); }
uint32_t DisplaySkuUtils::GetFrameRateQHD() { return GetFrameRate(kFuseFpsQHD); }
uint32_t DisplaySkuUtils::GetFrameRate3K3K() { return GetFrameRate(kFuseFps3K3K); }
uint32_t DisplaySkuUtils::GetFrameRate4K4K() { return GetFrameRate(kFuseFps4K4K); }

uint32_t DisplaySkuUtils::GetMaxFrameRate(DisplayResolution resolution) {
  const uint32_t idx = static_cast<uint32_t>(resolution);
  if (idx >= static_cast<uint32_t>(DisplayResolution::kMax)) return 0;
  return max_fps_[idx];
}

bool DisplaySkuUtils::IsDisplayHWAvailable() { return display_hw_available_; }
bool DisplaySkuUtils::IsGPUHWAvailable() { return gpu_hw_available_; }

void DisplaySkuUtils::ApplyPipeLimits(unsigned int* max_pipes, unsigned int* max_stages) {
  if (max_pipes && max_pipes_ > 0 && *max_pipes > max_pipes_) {
    *max_pipes = max_pipes_;
  }
  if (max_stages && max_stages_ > 0 && *max_stages > max_stages_) {
    *max_stages = max_stages_;
  }
}

}  // namespace sdm
