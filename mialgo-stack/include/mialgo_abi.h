// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <cutils/native_handle.h>

class MiMetadata;

namespace mialgo2 {

// Standard MIVI status codes observed in libmialgoengine.so
constexpr int32_t MIAS_OK = 0;
constexpr int32_t MIAS_INVALID_PARAM = static_cast<int32_t>(0x80000001u);
constexpr int32_t MIAS_FAIL = static_cast<int32_t>(0x80000002u);

enum class MiaResultCbType : int32_t {
    kAlgoInfo = 0,
    kError = 0x14,
    kTaskDone = 0x1e,
};

enum class MiaImageType : int32_t {
    kSource = 0,
    kInternal = 1,
    kVirtualSink = 2,
    kSink = 3,
};

enum class LinkType : int32_t {
    kSource = 0,
    kNodeToNode = 1,
    kSink = 2,
};

// Exact 36-byte (0x24) MiaFrameInfo verified from MiaNode::init & BufferQueueWrapper
struct MiaFrameInfo {
    uint32_t format = 0;      // +0x00
    uint32_t width = 0;       // +0x04
    uint32_t height = 0;      // +0x08
    uint32_t cameraId = 0;    // +0x0c
    uint32_t stride = 0;      // +0x10
    uint32_t scanline = 0;    // +0x14
    uint32_t blobSize = 0;    // +0x18
    uint32_t reserved0 = 0;   // +0x1c
    uint32_t reserved1 = 0;   // +0x20
};
static_assert(sizeof(MiaFrameInfo) == 0x24, "MiaFrameInfo must be 0x24 bytes");

struct MiaResultCbInfo {
    uint64_t frameNum = 0;
    int64_t timeStamp = 0;
    int32_t status = 0;
    int32_t reserved = 0;
    std::string pipelineName;
    std::vector<std::string> algoInfo;
};

// SessionCallback ABI: only vtable slot +0x10 (index 2 after D1/D0 dtors) is invoked
class SessionCallback {
  public:
    virtual ~SessionCallback() = default;
    virtual void onSessionCallback(MiaResultCbType type, MiaResultCbInfo& info) = 0;
};

// MiaFrameCb ABI: vtable slot +0x10 invoked in MiaImage::releaseExternalFrame
class MiaFrameCb {
  public:
    virtual ~MiaFrameCb() = default;
    virtual void release(uint64_t frameNum,
                         int64_t timeStamp,
                         int32_t isOutput,
                         uint32_t portId,
                         const native_handle_t* handle) = 0;
};

// MiaCreateParams header offsets verified in MiaOfflineSession::initialize
struct MiaCreateParams {
    uint32_t mode = 0;                         // +0x00 (0 = capture/offline)
    uint32_t operationMode = 0;                // +0x04
    uint32_t cameraMode = 0;                   // +0x08
    uint32_t pad0 = 0;                         // +0x0c
    std::vector<MiaFrameInfo> inputFormats;    // +0x10
    std::vector<MiaFrameInfo> outputFormats;   // +0x28
    std::shared_ptr<MiMetadata> sessionMeta;   // +0x40
    SessionCallback* sessionCb = nullptr;      // +0x50
    void* frameCbCookie = nullptr;             // +0x58
    uint32_t logicalCameraId = 0;              // +0x60
    uint32_t processMode = 3;                  // +0x64
    std::string pipelineJsonPath;              // +0x68
};

struct MiaPreProcParams {
    uint32_t frameNum = 0;
    int64_t timeStamp = 0;
    std::shared_ptr<MiMetadata> meta;
    std::string pipelineName;
};

struct MiaFrame {
    uint64_t frameNumber = 0;
    int64_t timeStamp = 0;
    uint32_t portId = 0;
    MiaFrameInfo format{};
    const native_handle_t* bufferHandle = nullptr;
    int32_t fd[3] = {-1, -1, -1};
    uint8_t* pAddr[3] = {nullptr, nullptr, nullptr};
    uint32_t numberOfPlanes = 0;
    uint32_t bufferSize = 0;
    MiaFrameCb* callback = nullptr;
    std::shared_ptr<MiMetadata> appMeta;
    std::shared_ptr<MiMetadata> physMeta;
};

struct MiaProcessParams {
    uint32_t frameNum = 0;
    int64_t timeStamp = 0;
    std::vector<MiaFrame> inputFrames;
    std::vector<MiaFrame> outputFrames;
    std::shared_ptr<MiMetadata> appMeta;
    std::shared_ptr<MiMetadata> physMeta;
    std::string pipelineName;
};

// Request payload passed to PluginWraper::processRequestV1
struct ProcessRequestInfo {
    uint32_t frameNum = 0;
    int64_t timeStamp = 0;
    bool isFirstFrame = true;
    std::string pipelineName;
    std::shared_ptr<MiMetadata> appMeta;
    std::shared_ptr<MiMetadata> physMeta;
    void* inputBuffers = nullptr;
    void* outputBuffers = nullptr;
};

// Exact 88-byte (0x58) MiaNodeInterface callback table passed to PluginWraper::initialize
struct MiaNodeInterface {
    void* owner = nullptr;                                                           // +0x00
    void (*pSetOutputFormat)(void*, MiaFrameInfo) = nullptr;                         // +0x08
    void (*pSetResultBuffer)(void*, uint32_t) = nullptr;                             // +0x10
    void (*pReleaseableUnneedBuffer)(void*, int, int, void*) = nullptr;              // +0x18
    void (*pReleaseOutbufferAndTryNotifyNextNode)(void*, int) = nullptr;             // +0x20
    void (*pSetMessageToMihal)(void*, MiaResultCbType, MiaResultCbInfo*) = nullptr;  // +0x28
    void (*pSetMetainfoToMihal)(void*, char*) = nullptr;                             // +0x30
    void (*pRequestOutputBuffer)(void*, uint32_t, uint32_t, void*) = nullptr;        // +0x38
    void (*pPreRequestOutputBuffer)(void*, uint32_t, uint32_t) = nullptr;            // +0x40
    void (*pGetTuningBufForPrivMeta)(void*, uint32_t, long, void*) = nullptr;        // +0x48
    void (*pUpdateMiaImageRefCount)(void*, uint8_t*, bool) = nullptr;                // +0x50
};
static_assert(sizeof(MiaNodeInterface) == 0x58, "MiaNodeInterface must be 0x58 bytes");

// Exact 0x70-byte MiaParams passed to PluginWraper::isEnabled
struct MiaParams {
    std::string pipelineKey;                 // +0x00 (0x18)
    std::shared_ptr<MiMetadata> appMeta;     // +0x18 (0x10)
    std::shared_ptr<MiMetadata> physMeta;    // +0x28 (0x10)
    uint8_t opaque[0x28]{};                  // +0x38 (0x28)
    uint32_t runningTaskNum = 0;             // +0x60
    uint32_t pad0 = 0;                       // +0x64
    void* privMessageData = nullptr;         // +0x68
};
static_assert(sizeof(MiaParams) == 0x70, "MiaParams must be 0x70 bytes");

struct FlushRequestInfo {
    int32_t frameNum = -1;
    uint8_t isAbort = 1;
    uint8_t hasActiveRequest = 0;
    uint16_t pad = 0;
};
static_assert(sizeof(FlushRequestInfo) == 8, "FlushRequestInfo must be 8 bytes");

struct ThroughPath {
    int32_t inPortId = 0;
    int32_t outPortId = 0;
};

struct DisablePort {
    int32_t portId = 0;    // +0x00
    int32_t portType = 0;  // +0x04 (0 = input/dst port, 1 = output/src port)
    bool operator<(const DisablePort& o) const {
        return (portType * 100 + portId) < (o.portType * 100 + o.portId);
    }
};
static_assert(sizeof(DisablePort) == 8, "DisablePort must be 8 bytes");

struct NodeItem {
    std::string nodeName;
    std::string nodeInstance;
    uint32_t nodeMask = 0;
    uint32_t nodeMaskExt = 0;
    uint32_t maxBufLowRam = 0;
    uint32_t maxBufHighRam = 0;
    bool isEnable = true;
};

struct LinkItem {
    int32_t srcPortId = 0;
    std::string srcNodeInstance;
    int32_t dstPortId = 0;
    std::string dstNodeInstance;
    std::vector<uint32_t> portFormats;
    int32_t bufferType = 0;  // 0 = Gralloc, 1 = ION/DMABUF
    LinkType linkType = LinkType::kNodeToNode;
};

struct PipelineInfo {
    std::string pipelineName;
    std::string pipelineSource;
    std::map<std::string, NodeItem> nodes;
    std::vector<LinkItem> links;
    std::map<std::string, std::shared_ptr<PipelineInfo>> childPipelines;
    std::vector<std::string> featurePipelineFiles;
};

// 18-slot PluginWraper vtable ABI (stock com.xiaomi.plugin.*.so compatibility)
class PluginWraper {
  public:
    virtual int initialize(void* createInfo, MiaNodeInterface nodeIf) = 0;          // +0x00
    virtual int reservedSlot1() = 0;                                                // +0x08
    virtual bool preProcess(void* preProcInfo) = 0;                                 // +0x10
    virtual void getBufferAccessTypeV1(void* req, void* map, void* access) = 0;     // +0x18
    virtual void getBufferAccessTypeV2(void* req, void* map, void* access) = 0;     // +0x20
    virtual int processRequestV1(void* reqInfo) = 0;                                // +0x28
    virtual int processRequestV2(void* reqInfoV2) = 0;                              // +0x30
    virtual void customizeOutBufferFormats(void* outMap, const void* a,
                                           const void* b, const void* ext) = 0;     // +0x38
    virtual void reservedSlot8() = 0;                                               // +0x40
    virtual int postProcess() = 0;                                                  // +0x48
    virtual int flushRequest(FlushRequestInfo* flushInfo) = 0;                      // +0x50
    virtual void destroy() = 0;                                                     // +0x58
    virtual bool isEnabled(MiaParams params) = 0;                                   // +0x60
    virtual void reset() = 0;                                                       // +0x68
    virtual int onProcessInit(void* ctx) = 0;                                       // +0x70
    virtual void onProcessDestroy(void* ctx) = 0;                                   // +0x78
    virtual ~PluginWraper() = default;                                              // +0x80/+0x88
};

// Exact 13-slot MiaOfflineSession vtable ABI (_ZTVN7mialgo217MiaOfflineSessionE @ 0x211198)
// Slot [02]/[03] (+0x00/+0x08): D1/D0 destructors
// Slot [04] (+0x10): open
// Slot [05] (+0x18): preProcess
// Slot [06] (+0x20): process
// Slot [07] (+0x28): postProcess
// Slot [08] (+0x30): preFlush
// Slot [09] (+0x38): setActiveState
// Slot [10] (+0x40): flush
// Slot [11] (+0x48): quickFinish
// Slot [12] (+0x50): close
// Slot [13] (+0x58): dump
// Slot [14] (+0x60): dumpMiviInfo
class MiaOfflineSession : public std::enable_shared_from_this<MiaOfflineSession> {
  public:
    explicit MiaOfflineSession(std::string name);
    virtual ~MiaOfflineSession();                                        // +0x00 / +0x08
    virtual int open(MiaCreateParams* params);                           // +0x10
    virtual int preProcess(MiaPreProcParams* params);                    // +0x18
    virtual int process(MiaProcessParams* params);                       // +0x20
    virtual int postProcess();                                           // +0x28
    virtual int preFlush();                                              // +0x30
    virtual void setActiveState(bool active);                            // +0x38
    virtual int flush();                                                 // +0x40
    virtual int quickFinish(std::string pipelineName);                   // +0x48
    virtual int close();                                                 // +0x50
    virtual std::string dump(bool arg1, bool pretty);                    // +0x58
    virtual void dumpMiviInfo();                                         // +0x60

    // Non-virtual internal helpers for MiaNodeInterface callbacks (zero vtable/ABI impact)
    void dispatchNodeMessage(MiaResultCbType type, MiaResultCbInfo& info);
    bool requestOutputBuffer(uint32_t portId,
                             uint32_t count,
                             const MiaFrameInfo& preferredFmt,
                             MiaFrame* outFrame);
    void preRequestOutputBuffer(uint32_t portId,
                                uint32_t count,
                                const MiaFrameInfo& preferredFmt);
    bool updateTrackedImageRefCount(uint8_t* addr, bool increment);
    bool getTuningBuffer(uint32_t portId, int64_t timestamp, MiaFrame* outFrame);
    void releaseNodeOutputAndNotify(const std::string& nodeInst, int32_t portId);

    struct Impl;

  private:
    std::unique_ptr<Impl> mImpl;
};

}  // namespace mialgo2

// Exported HAL entry point (unversioned global symbol)
__attribute__((visibility("default")))
std::shared_ptr<mialgo2::MiaOfflineSession> getMiaOfflineSessionInstance(std::string name);

__attribute__((visibility("default")))
void setAlgoInfo(const std::string& info);

__attribute__((visibility("default")))
void dumpAlgoInfo(int fd);
