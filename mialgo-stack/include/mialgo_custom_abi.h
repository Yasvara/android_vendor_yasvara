// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "mialgo_abi.h"

#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace mialgo2 {

struct NodeItemCustom {
    std::string nodeName;          // +0x00
    std::string nodeInstanceName;  // +0x18
    bool isEnable = true;          // +0x30
};

struct ExifInfoOfRequest {
    int32_t flag = 0;        // +0x00 (stock checks == 1 before writing ts/frameNum)
    int32_t reserved = 0;    // +0x04
    int64_t timestamp = 0;   // +0x08
    uint32_t frameNum = 0;   // +0x10
    uint32_t reserved2 = 0;  // +0x14
};

class __attribute__((visibility("default"))) QcomPrunerCustomization {
  public:
    virtual ~QcomPrunerCustomization();
    virtual void disablePortSelect(bool isPreview,
                                   const std::string& pipelineName,
                                   std::shared_ptr<MiMetadata> meta,
                                   uint32_t opMode,
                                   std::map<std::string, std::set<DisablePort>>& disablePorts,
                                   int& outFlag);
    virtual void lookForDisableNodesForPreAnchorProc(std::shared_ptr<MiMetadata> meta,
                                                     NodeItemCustom& outNode);
    virtual void nodeBypassRuleSelect(bool isPreview,
                                      const std::string& pipelineName,
                                      std::shared_ptr<MiMetadata> appMeta,
                                      const std::string& extraParam,
                                      std::map<std::string, std::vector<ThroughPath>>& throughPaths,
                                      std::map<std::string, std::set<DisablePort>>& disablePorts);
    virtual void customizedForBokeh(const std::string& pipelineName,
                                    std::shared_ptr<MiMetadata> meta,
                                    std::map<std::string, std::vector<ThroughPath>>& throughPaths,
                                    std::map<std::string, std::set<DisablePort>>& disablePorts);
    virtual void customizeFinal(const std::string& pipelineName,
                                std::shared_ptr<MiMetadata> meta,
                                std::vector<std::string>& disableNodes,
                                std::map<std::string, std::vector<ThroughPath>>& throughPaths,
                                std::map<std::string, std::set<DisablePort>>& disablePorts);
    virtual std::string decideFeaturePipeline(std::vector<std::string>& featureFiles,
                                              std::shared_ptr<MiMetadata> meta);
    virtual void disableNodeByCustomization(const std::string& pipelineName,
                                            std::shared_ptr<MiMetadata> meta,
                                            std::vector<std::string>& disableNodes,
                                            std::vector<MiaFrameInfo>& frameInfos);
};

// Vtable order matches stock _ZTVN7mialgo227QcomPlatformBufferAllocatorE:
//   [0..1] ~dtor, [2] allocateGrallocBuffer, [3] allocateIonBuffer,
//   [4] releaseBuffer, [5] isFormatSupport
class __attribute__((visibility("default"))) QcomPlatformBufferAllocator {
  public:
    explicit QcomPlatformBufferAllocator(const std::string& name);
    virtual ~QcomPlatformBufferAllocator();
    virtual int allocateGrallocBuffer(uint32_t width,
                                      uint32_t height,
                                      uint32_t format,
                                      uint64_t usage,
                                      void*& outNativeHandle,
                                      uint32_t& outStride,
                                      std::string tag,
                                      void*& outHandle);
    virtual int allocateIonBuffer(uint32_t width,
                                  uint32_t height,
                                  uint32_t format,
                                  uint8_t*& outAddr,
                                  uint32_t& outSize,
                                  int& outFd,
                                  std::string tag,
                                  void*& outHandle);
    virtual int releaseBuffer(void* handle);
    virtual bool isFormatSupport(uint32_t format);

  private:
    std::string mName;
};

class __attribute__((visibility("default"))) QcomSessionCustomization {
  public:
    virtual ~QcomSessionCustomization();
    virtual void prepareForExifUpdate(long ts,
                                      uint32_t frameNum,
                                      std::shared_ptr<MiMetadata> meta,
                                      ExifInfoOfRequest& outExif);
    virtual void updateExifInfo(std::shared_ptr<MiMetadata> meta,
                                ExifInfoOfRequest& exif,
                                std::string& outExifStr);
    virtual void getFaceExifInfo(std::shared_ptr<MiMetadata> meta,
                                 uint32_t faceCount,
                                 uint32_t flags,
                                 std::string& outFaceStr);
    virtual bool PipelineConcurrencyProcess(uint32_t opMode,
                                            uint32_t format,
                                            std::shared_ptr<MiMetadata> meta,
                                            bool metaAllows);
};

class __attribute__((visibility("default"))) CustomizationManagerImpl {
  public:
    CustomizationManagerImpl();
    virtual ~CustomizationManagerImpl();
    virtual int Init();
    virtual QcomPrunerCustomization* GetPrunerCustomization();
    virtual QcomSessionCustomization* GetSessionCustomization();
    virtual std::shared_ptr<QcomPlatformBufferAllocator> CreatePlatformBufferAllocator(
            const std::string& name);

  private:
    QcomPrunerCustomization* mPruner = nullptr;
    QcomSessionCustomization* mSession = nullptr;
};
static_assert(sizeof(CustomizationManagerImpl) == 0x18,
              "CustomizationManagerImpl must be 0x18 bytes (vptr + 2 pointers)");

}  // namespace mialgo2

extern "C" __attribute__((visibility("default"))) void* GetInstance();
