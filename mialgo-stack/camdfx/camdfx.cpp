// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Clean-room replacement for `com.xiaomi.camdfx.so` (Yasvara OS / SM8735).
// Eliminates proprietary `libmisight.so` telemetry dependency and disk
// tombstone spam while preserving exact C++ ABI for all CamX/CHI consumers.

#include "camdfx_abi.h"

#include <cstring>
#include <ctime>
#include <mutex>
#include <unordered_map>

#ifdef __ANDROID__
#include <cutils/properties.h>
#include <log/log.h>
#define CAMDFX_LOGW(...) ALOGW(__VA_ARGS__)
#define CAMDFX_LOGD(...) ALOGD(__VA_ARGS__)
#else
#define CAMDFX_LOGW(...) ((void)0)
#define CAMDFX_LOGD(...) ((void)0)
#endif

namespace {

constexpr size_t kMaxFuseIdLen = 90;

struct FusePropEntry {
    int roleId;
    const char* propName;
};

constexpr FusePropEntry kFusePropTable[] = {
    {0, "vendor.camera.sensor.rearMain.fuseID"},
    {1, "vendor.camera.sensor.frontMain.fuseID"},
    {20, "vendor.camera.sensor.rearMain.fuseID"},
    {21, "vendor.camera.sensor.rearUltra.fuseID"},
    {22, "vendor.camera.sensor.rearMacro2x.fuseID"},
    {23, "vendor.camera.sensor.rearTele.fuseID"},
    {25, "vendor.camera.sensor.rearDepth.fuseID"},
    {40, "vendor.camera.sensor.frontCover.fuseID"},
};

std::mutex& fuseMutex() {
    static std::mutex* sMutex = new std::mutex();
    return *sMutex;
}

std::unordered_map<int, std::string>& fuseIdCache() {
    static auto* sCache = new std::unordered_map<int, std::string>();
    return *sCache;
}

void copyFuseIdBounded(char* dst, const char* src) noexcept {
    if (dst == nullptr) return;
    if (src == nullptr) {
        dst[0] = '\0';
        return;
    }
    size_t len = std::strlen(src);
    if (len >= kMaxFuseIdLen) len = kMaxFuseIdLen - 1;
    std::memcpy(dst, src, len);
    dst[len] = '\0';
}

const char* lookupKmdBitString(unsigned int bitIdx) noexcept {
    switch (bitIdx) {
        case 0:  return "CAM_REQ_MGR_CSID_FATAL_ERROR";
        case 1:  return "CAM_REQ_MGR_CSID_FIFO_OVERFLOW_ERROR";
        case 2:  return "CAM_REQ_MGR_CSID_RECOVERY_OVERFLOW_ERROR";
        case 3:  return "CAM_REQ_MGR_CSID_LANE_FIFO_OVERFLOW_ERROR";
        case 4:  return "CAM_REQ_MGR_CSID_PIXEL_COUNT_MISMATCH";
        case 5:  return "CAM_REQ_MGR_CSID_RX_PKT_HDR_CORRUPTION";
        case 6:  return "CAM_REQ_MGR_CSID_RX_PKT_PAYLOAD_CORRUPTION";
        case 7:  return "CAM_REQ_MGR_CSID_MISSING_EOT";
        case 8:  return "CAM_REQ_MGR_CSID_MISSING_PKT_HDR_DATA";
        case 9:  return "CAM_REQ_MGR_CSID_UNBOUNDED_FRAME";
        case 10: return "CAM_REQ_MGR_CSID_ERR_ON_SENSOR_SWITCHING";
        case 11: return "CAM_REQ_MGR_ISP_ERR_HWPD_VIOLATION";
        case 12: return "CAM_REQ_MGR_ICP_NO_MEMORY";
        case 13: return "CAM_REQ_MGR_ICP_SYSTEM_FAILURE";
        case 14: return "CAM_REQ_MGR_LINK_STALLED_ERROR";
        case 15: return "CAM_REQ_MGR_SENSOR_STREAM_OFF_FAILED";
        case 16: return "CAM_REQ_MGR_VALID_SHUTTER_DROPPED";
        default: return "CAM_REQ_MGR_ISP_UNREPORTED_ERROR";
    }
}

}  // namespace

namespace android {

MiEvent::MiEvent() noexcept = default;
MiEvent::MiEvent(const MiEvent& other) noexcept {
    std::memcpy(opaque, other.opaque, sizeof(opaque));
}
MiEvent::~MiEvent() noexcept = default;

}  // namespace android

CameraDFX::CameraDFX() noexcept = default;
CameraDFX::~CameraDFX() noexcept = default;

long CameraDFX::GetCurrentTime() noexcept {
    return static_cast<long>(std::time(nullptr));
}

std::string CameraDFX::GetAppName() {
    return {};
}

std::string CameraDFX::GetAppMoudle() {
    return {};
}

void CameraDFX::GetFuseid(int roleId, char* outBuf) {
    if (outBuf == nullptr) return;
    std::lock_guard<std::mutex> lock(fuseMutex());
    auto& cache = fuseIdCache();
    auto it = cache.find(roleId);
    if (it == cache.end()) {
        outBuf[0] = '\0';
        return;
    }
    copyFuseIdBounded(outBuf, it->second.c_str());
}

void CameraDFX::GetFuseidFromProp(int roleId, char* outBuf) {
    if (outBuf == nullptr) return;
    outBuf[0] = '\0';
#ifdef __ANDROID__
    for (const auto& entry : kFusePropTable) {
        if (entry.roleId == roleId) {
            char propVal[PROPERTY_VALUE_MAX] = {};
            if (property_get(entry.propName, propVal, "") > 0) {
                copyFuseIdBounded(outBuf, propVal);
                std::lock_guard<std::mutex> lock(fuseMutex());
                fuseIdCache()[roleId] = outBuf;
            }
            return;
        }
    }
#else
    (void)roleId;
    (void)kFusePropTable;
#endif
}

void CameraDFX::ReadFuseidFromProp() {
#ifdef __ANDROID__
    std::lock_guard<std::mutex> lock(fuseMutex());
    auto& cache = fuseIdCache();
    for (const auto& entry : kFusePropTable) {
        char propVal[PROPERTY_VALUE_MAX] = {};
        if (property_get(entry.propName, propVal, "") > 0) {
            char bounded[kMaxFuseIdLen] = {};
            copyFuseIdBounded(bounded, propVal);
            cache[entry.roleId] = bounded;
        }
    }
#endif
}

void CameraDFX::GetRoleid(std::string /*sensorName*/, int& /*outRoleId*/) {}

int CameraDFX::SetDFXParameter(int /*key*/, std::string /*param1*/, std::string /*param2*/) {
    return 0;
}

void CameraDFX::SplitString(const std::string& input,
                            std::vector<std::string>& outTokens,
                            const std::string& delim) {
    if (input.empty()) return;
    if (delim.empty()) {
        outTokens.push_back(input);
        return;
    }
    size_t start = 0;
    while (start <= input.size()) {
        size_t pos = input.find(delim, start);
        if (pos == std::string::npos) {
            if (start < input.size()) {
                outTokens.push_back(input.substr(start));
            }
            break;
        }
        if (pos > start) {
            outTokens.push_back(input.substr(start, pos - start));
        }
        start = pos + delim.size();
    }
}

bool CameraDFX::BitScanReverse(unsigned int value, unsigned int* outIndex) noexcept {
    if (value == 0u) {
        if (outIndex != nullptr) *outIndex = 0u;
        return false;
    }
    unsigned int idx = 31u - static_cast<unsigned int>(__builtin_clz(value));
    if (outIndex != nullptr) *outIndex = idx;
    return true;
}

const char* CameraDFX::XiaoMiKmdEorrCodeToString(int errCode) noexcept {
    if (errCode == 0) {
        return "CAM_REQ_MGR_ISP_UNREPORTED_ERROR";
    }
    unsigned int bitIdx = 0;
    if (!BitScanReverse(static_cast<unsigned int>(errCode), &bitIdx)) {
        return "CAM_REQ_MGR_ISP_UNREPORTED_ERROR";
    }
    return lookupKmdBitString(bitIdx);
}

int CameraDFX::SendToDFX(DFXErrorCode code, int roleId, DFXUploadLimit /*limit*/) {
    CAMDFX_LOGD("[CAM_DFX] suppressed telemetry code=%d roleId=%d",
                static_cast<int>(code), roleId);
    (void)code;
    (void)roleId;
    return 0;
}

int CameraDFX::SendToDFX(DFXErrorCode code, std::string sensorName, DFXUploadLimit /*limit*/) {
    CAMDFX_LOGD("[CAM_DFX] suppressed telemetry code=%d sensor=%s",
                static_cast<int>(code), sensorName.c_str());
    (void)code;
    (void)sensorName;
    return 0;
}

int CameraDFX::SendToDFX(DFXErrorCode code,
                         std::string sensorName,
                         std::string detail,
                         int extra,
                         DFXUploadLimit /*limit*/) {
    CAMDFX_LOGD("[CAM_DFX] suppressed telemetry code=%d sensor=%s extra=%d detail=%s",
                static_cast<int>(code), sensorName.c_str(), extra, detail.c_str());
    (void)code;
    (void)sensorName;
    (void)detail;
    (void)extra;
    return 0;
}

int CameraDFX::SendToDFX(android::MiEvent /*event*/,
                         DFXErrorCode code,
                         int roleId,
                         DFXUploadLimit /*limit*/) {
    CAMDFX_LOGD("[CAM_DFX] suppressed MiEvent code=%d roleId=%d",
                static_cast<int>(code), roleId);
    (void)code;
    (void)roleId;
    return 0;
}

int CameraDFX::SendToDFX(android::MiEvent /*event*/,
                         DFXErrorCode code,
                         std::string sensorName,
                         DFXUploadLimit /*limit*/) {
    CAMDFX_LOGD("[CAM_DFX] suppressed MiEvent code=%d sensor=%s",
                static_cast<int>(code), sensorName.c_str());
    (void)code;
    (void)sensorName;
    return 0;
}

void CameraDFX::CheckMipiError(std::string sensorName, unsigned int errMask) {
    if (errMask != 0u) {
        CAMDFX_LOGW("[CAM_DFX] MIPI error sensor=%s mask=0x%x", sensorName.c_str(), errMask);
    }
}

void CameraDFX::CheckEepromProbeError(std::vector<std::string> /*probedList*/) {}

void CameraDFX::CheckSensorProbeError(std::vector<std::string> /*probedList*/) {}

void CameraDFX::InitTombstoneFile() {}

void CameraDFX::CreateTombstoneFile(int errorType, char* info) {
    CAMDFX_LOGW("[CAM_DFX] camera fault type=%d info=%s (tombstone disk dump suppressed)",
                errorType, info != nullptr ? info : "");
    (void)errorType;
    (void)info;
}

void CameraDFX::UpdateTombstoneFileList(char* /*filePath*/) {}

void CameraDFX::WriteInfoToTombstone(char* /*filePath*/, char* /*info*/) {}
