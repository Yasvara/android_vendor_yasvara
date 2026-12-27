// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#define CAMDFX_EXPORT __attribute__((visibility("default")))

enum DFXErrorCode : int {
    DFX_ERROR_NONE = 0,
};

enum DFXUploadLimit : int {
    DFX_UPLOAD_DEFAULT = 0,
};

namespace android {

// Non-trivial opaque stand-in matching AAPCS64 indirect-by-pointer passing
// for stock android::MiEvent without linking proprietary libmisight.so.
// Intentionally hidden visibility to avoid ODR/symbol collision with libmisight.so.
class MiEvent {
public:
    MiEvent() noexcept;
    MiEvent(const MiEvent& other) noexcept;
    ~MiEvent() noexcept;

    uint64_t opaque[4]{};
};

}  // namespace android

class CAMDFX_EXPORT CameraDFX {
public:
    CameraDFX() noexcept;
    ~CameraDFX() noexcept;

    static long GetCurrentTime() noexcept;
    static std::string GetAppName();
    static std::string GetAppMoudle();

    static void GetFuseid(int roleId, char* outBuf);
    static void GetFuseidFromProp(int roleId, char* outBuf);
    static void ReadFuseidFromProp();
    static void GetRoleid(std::string sensorName, int& outRoleId);

    static int SetDFXParameter(int key, std::string param1, std::string param2);
    static void SplitString(const std::string& input,
                            std::vector<std::string>& outTokens,
                            const std::string& delim);
    static bool BitScanReverse(unsigned int value, unsigned int* outIndex) noexcept;
    static const char* XiaoMiKmdEorrCodeToString(int errCode) noexcept;

    static int SendToDFX(DFXErrorCode code, int roleId, DFXUploadLimit limit);
    static int SendToDFX(DFXErrorCode code, std::string sensorName, DFXUploadLimit limit);
    static int SendToDFX(DFXErrorCode code,
                         std::string sensorName,
                         std::string detail,
                         int extra,
                         DFXUploadLimit limit);
    static int SendToDFX(android::MiEvent event,
                         DFXErrorCode code,
                         int roleId,
                         DFXUploadLimit limit);
    static int SendToDFX(android::MiEvent event,
                         DFXErrorCode code,
                         std::string sensorName,
                         DFXUploadLimit limit);

    static void CheckMipiError(std::string sensorName, unsigned int errMask);
    static void CheckEepromProbeError(std::vector<std::string> probedList);
    static void CheckSensorProbeError(std::vector<std::string> probedList);

    static void InitTombstoneFile();
    static void CreateTombstoneFile(int errorType, char* info);
    static void UpdateTombstoneFileList(char* filePath);
    static void WriteInfoToTombstone(char* filePath, char* info);
};
