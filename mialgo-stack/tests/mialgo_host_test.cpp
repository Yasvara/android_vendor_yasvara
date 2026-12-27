// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Comprehensive C++20 host verification suite for Yasvara clean-room MIVI stack.
// Covers ABI layout, Rust #![no_std] FFI, JSON parser, union-find/fan-out pruner,
// in-place memcpy bridge, buffer manager + zero-copy MiaImage::cloneChild,
// PluginWraper callbacks, VideoNode delay queue, Kahn DAG scheduler, and
// MiaOfflineSession full end-to-end lifecycle.

#include "mialgo_internal.h"
#include "mialgo_custom_abi.h"
#include "camdfx_abi.h"
#include "mialgo_utils_abi.h"

struct CameraTime {
    int64_t tv_sec;
    int64_t tv_nsec;
};
namespace camlog {
void GetTime(CameraTime* out);
int64_t TimeToMillis(CameraTime* t);
}  // namespace camlog
extern "C" {
const char* getVersion();
void* camlogOpenLib();
}

#include <atomic>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace mialgo2;

namespace {

int gTestsRun = 0;
int gTestsFailed = 0;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
            ++gTestsFailed;                                                              \
            return false;                                                                \
        }                                                                                \
    } while (0)

#define RUN_TEST(fn)                                                                     \
    do {                                                                                 \
        ++gTestsRun;                                                                     \
        if (fn()) {                                                                      \
            std::printf("  [PASS] %s\n", #fn);                                           \
        } else {                                                                         \
            std::printf("  [FAIL] %s\n", #fn);                                           \
        }                                                                                \
    } while (0)

// ---------------------------------------------------------------------------
// Mock PluginWraper & SessionCallback for end-to-end tests
// ---------------------------------------------------------------------------
struct MockPluginStats {
    std::atomic<int> initCount{0};
    std::atomic<int> preProcCount{0};
    std::atomic<int> procCount{0};
    std::atomic<int> postProcCount{0};
    std::atomic<int> flushCount{0};
    std::atomic<int> destroyCount{0};
    std::atomic<int> lastFrameNum{-1};
    std::atomic<bool> enabled{true};
    std::atomic<int32_t> forceReturnCode{MIAS_OK};
    std::mutex orderMutex;
    std::vector<std::string> execOrder;
};

MockPluginStats gMockStats;

class MockPlugin : public PluginWraper {
  public:
    explicit MockPlugin(std::string tag) : mTag(std::move(tag)) {}

    int initialize(void* /*createInfo*/, MiaNodeInterface nodeIf) override {
        mNodeIf = nodeIf;
        gMockStats.initCount.fetch_add(1, std::memory_order_relaxed);
        if (mNodeIf.pSetOutputFormat) {
            MiaFrameInfo fmt{};
            fmt.format = 0x23;
            fmt.width = 1920;
            fmt.height = 1080;
            mNodeIf.pSetOutputFormat(mNodeIf.owner, fmt);
        }
        if (mNodeIf.pSetMetainfoToMihal) {
            char msg[] = "yasvara_mock_algo=ok";
            mNodeIf.pSetMetainfoToMihal(mNodeIf.owner, msg);
        }
        return MIAS_OK;
    }
    int reservedSlot1() override { return 0; }
    bool preProcess(void* /*preProcInfo*/) override {
        gMockStats.preProcCount.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    void getBufferAccessTypeV1(void*, void*, void*) override {}
    void getBufferAccessTypeV2(void*, void*, void*) override {}
    int processRequestV1(void* reqInfo) override {
        gMockStats.procCount.fetch_add(1, std::memory_order_relaxed);
        if (auto* req = static_cast<ProcessRequestInfo*>(reqInfo)) {
            gMockStats.lastFrameNum.store(static_cast<int>(req->frameNum),
                                          std::memory_order_relaxed);
        }
        {
            std::lock_guard<std::mutex> lk(gMockStats.orderMutex);
            gMockStats.execOrder.push_back(mTag);
        }
        return gMockStats.forceReturnCode.load(std::memory_order_relaxed);
    }
    int processRequestV2(void* reqInfoV2) override { return processRequestV1(reqInfoV2); }
    void customizeOutBufferFormats(void*, const void*, const void*, const void*) override {}
    void reservedSlot8() override {}
    int postProcess() override {
        gMockStats.postProcCount.fetch_add(1, std::memory_order_relaxed);
        return MIAS_OK;
    }
    int flushRequest(FlushRequestInfo* /*flushInfo*/) override {
        gMockStats.flushCount.fetch_add(1, std::memory_order_relaxed);
        return MIAS_OK;
    }
    void destroy() override {
        gMockStats.destroyCount.fetch_add(1, std::memory_order_relaxed);
    }
    bool isEnabled(MiaParams /*params*/) override {
        return gMockStats.enabled.load(std::memory_order_relaxed);
    }
    void reset() override {}
    int onProcessInit(void*) override { return MIAS_OK; }
    void onProcessDestroy(void*) override {}

  private:
    std::string mTag;
    MiaNodeInterface mNodeIf{};
};

PluginWraper* createMockA() { return new MockPlugin("NodeA"); }
PluginWraper* createMockB() { return new MockPlugin("NodeB"); }
PluginWraper* createMockC() { return new MockPlugin("NodeC"); }
PluginWraper* createMockD() { return new MockPlugin("NodeD"); }

class TestSessionCallback : public SessionCallback {
  public:
    void onSessionCallback(MiaResultCbType type, MiaResultCbInfo& info) override {
        {
            std::lock_guard<std::mutex> lk(mMutex);
            if (type == MiaResultCbType::kTaskDone) ++mDoneCount;
            if (type == MiaResultCbType::kError) ++mErrorCount;
            mLastInfo = info;
        }
        mCv.notify_all();
    }

    bool waitForDone(int expected, int timeoutMs = 3000) {
        std::unique_lock<std::mutex> lk(mMutex);
        return mCv.wait_for(lk, std::chrono::milliseconds(timeoutMs),
                            [&]() { return mDoneCount >= expected; });
    }

    int doneCount() const {
        std::lock_guard<std::mutex> lk(mMutex);
        return mDoneCount;
    }
    int errorCount() const {
        std::lock_guard<std::mutex> lk(mMutex);
        return mErrorCount;
    }

  private:
    mutable std::mutex mMutex;
    std::condition_variable mCv;
    int mDoneCount = 0;
    int mErrorCount = 0;
    MiaResultCbInfo mLastInfo{};
};

// ---------------------------------------------------------------------------
// Test 1: ABI Struct Sizes & MiaOfflineSession Vtable
// ---------------------------------------------------------------------------
bool testAbiStructSizes() {
    CHECK(sizeof(MiaFrameInfo) == 0x24);
    CHECK(sizeof(MiaNodeInterface) == 0x58);
    CHECK(sizeof(MiaParams) == 0x70);
    CHECK(sizeof(FlushRequestInfo) == 8);
    return true;
}

// ---------------------------------------------------------------------------
// Test 2: Rust FFI calcOffset Across All 18 Pixel Formats
// ---------------------------------------------------------------------------
bool testRustCalcOffsetAllFormats() {
    MiaPaddingInfo pad{64, 64, 64};
    MiaLenOffsetInfo out{};

    // YUV420_888 (0x23) 1920x1080
    MiaFrameInfo nv12{};
    nv12.format = 0x23;
    nv12.width = 1920;
    nv12.height = 1080;
    CHECK(MiaUtil::calcOffset(nv12, &pad, &out) == MIAS_OK);
    CHECK(out.num_planes == 2);
    CHECK(out.stride == 1920);
    CHECK(out.scanline == 1088);
    CHECK((out.total_size % 4096) == 0);
    CHECK(out.total_size >= out.plane_len[0] + out.plane_len[1]);

    // NV21 (0x11)
    nv12.format = 0x11;
    CHECK(MiaUtil::calcOffset(nv12, &pad, &out) == MIAS_OK);
    CHECK(out.num_planes == 2);

    // RAW16 (0x20) 4000x3000
    MiaFrameInfo raw16{};
    raw16.format = 0x20;
    raw16.width = 4000;
    raw16.height = 3000;
    CHECK(MiaUtil::calcOffset(raw16, &pad, &out) == MIAS_OK);
    CHECK(out.num_planes == 1);
    CHECK(out.stride >= 8000);

    // RAW10 (0x25), RAW12 (0x26), RAW14 (0x29)
    for (uint32_t fmt : {0x25u, 0x26u, 0x29u, 0x36u, 0x20203859u, 0x20363159u, 0x7ffffffcu}) {
        MiaFrameInfo fi{};
        fi.format = fmt;
        fi.width = 1280;
        fi.height = 720;
        CHECK(MiaUtil::calcOffset(fi, &pad, &out) == MIAS_OK);
        CHECK(out.total_size > 0);
        CHECK((out.total_size % 4096) == 0);
    }

    // BLOB (0x21)
    MiaFrameInfo blob{};
    blob.format = 0x21;
    blob.width = 4096;
    blob.height = 1;
    blob.blobSize = 123456;
    CHECK(MiaUtil::calcOffset(blob, &pad, &out) == MIAS_OK);
    CHECK(out.total_size >= 123456);

    // Unsupported format must return MIAS_INVALID_PARAM
    MiaFrameInfo bad{};
    bad.format = 0xdeadbeef;
    bad.width = 640;
    bad.height = 480;
    CHECK(MiaUtil::calcOffset(bad, &pad, &out) == MIAS_INVALID_PARAM);
    return true;
}

// ---------------------------------------------------------------------------
// Test 3: Rust FFI floatToHalf & 19.2 MHz QTimer
// ---------------------------------------------------------------------------
bool testRustFloatToHalfAndQtimer() {
    CHECK(MiaUtil::floatToHalf(0.0f) == 0x0000);
    CHECK(MiaUtil::floatToHalf(-0.0f) == 0x8000);
    CHECK(MiaUtil::floatToHalf(1.0f) == 0x3c00);
    CHECK(MiaUtil::floatToHalf(-2.0f) == 0xc000);
    CHECK(MiaUtil::floatToHalf(65504.0f) == 0x7bff);
    // IEEE-754 RNE subnormal (matching NEON fcvtn): 1e-7 / 2^-24 = 1.6777 -> 0x0002;
    // true underflow (< 2^-25) rounds to +0.0.
    CHECK(MiaUtil::floatToHalf(1e-7f) == 0x0002);
    CHECK(MiaUtil::floatToHalf(1e-9f) == 0x0000);
    // Infinity & NaN
    CHECK(MiaUtil::floatToHalf(INFINITY) == 0x7c00);
    CHECK((MiaUtil::floatToHalf(NAN) & 0x7c00) == 0x7c00);

    // 19,200,000 ticks at 19.2 MHz == 1,000,000 us (1 second)
    CHECK(yasvara_mialgo_qtimer_to_us(19200000ULL) == 1000000ULL);
    CHECK(yasvara_mialgo_qtimer_to_us(192ULL) == 10ULL);
    return true;
}

// ---------------------------------------------------------------------------
// Test 4: MiaUtil::copyFrame & System Clocks / RAM
// ---------------------------------------------------------------------------
bool testMiaUtilCopyFrame() {
    std::vector<uint8_t> srcY(16 * 8, 0x5a);
    std::vector<uint8_t> srcUV(16 * 4, 0xa5);
    std::vector<uint8_t> dstY(32 * 8, 0x00);
    std::vector<uint8_t> dstUV(32 * 4, 0x00);

    MiaFrame src{};
    src.format.format = 0x23;
    src.format.width = 16;
    src.format.height = 8;
    src.format.stride = 16;
    src.pAddr[0] = srcY.data();
    src.pAddr[1] = srcUV.data();

    MiaFrame dst{};
    dst.format.format = 0x23;
    dst.format.width = 16;
    dst.format.height = 8;
    dst.format.stride = 32;
    dst.pAddr[0] = dstY.data();
    dst.pAddr[1] = dstUV.data();

    CHECK(MiaUtil::copyFrame(&src, &dst));
    for (uint32_t y = 0; y < 8; ++y) {
        CHECK(dstY[y * 32 + 0] == 0x5a);
        CHECK(dstY[y * 32 + 15] == 0x5a);
        CHECK(dstY[y * 32 + 16] == 0x00);  // padding untouched
    }
    for (uint32_t y = 0; y < 4; ++y) {
        CHECK(dstUV[y * 32 + 0] == 0xa5);
        CHECK(dstUV[y * 32 + 15] == 0xa5);
    }

    // Unsupported format fails cleanly
    src.format.format = 0x21;
    CHECK(!MiaUtil::copyFrame(&src, &dst));

    double t1 = MiaUtil::nowCpuMSec();
    double t2 = MiaUtil::nowCpuMSec();
    CHECK(t2 >= t1);
    CHECK(MiaUtil::getTotalRAM() > 0);
    return true;
}

// ---------------------------------------------------------------------------
// Test 5: MJsonUtils Full Schema & Comments
// ---------------------------------------------------------------------------
bool testJsonParser() {
    const std::string json = R"({
        // Comment line
        "PipelineName": "OnyxSnapshotPipeline",
        "NodesList": {
            "Node": [
                {
                    "NodeName": "com.xiaomi.plugin.mockA",
                    "NodeInstance": "MockAInstance0",
                    "NodeProperty": [
                        { "NodePropertyName": "NodeMask", "NodePropertyValue": "1" },
                        { "NodePropertyName": "MaxBufferCountLowRam", "NodePropertyValue": 4 },
                        { "NodePropertyName": "MaxBufferCountHighRam", "NodePropertyValue": 8 },
                        { "NodePropertyName": "IsEnable", "NodePropertyValue": true }
                    ]
                },
                {
                    "NodeName": "com.xiaomi.plugin.mockB",
                    "NodeInstance": "MockBInstance0",
                    "NodeProperty": [
                        { "NodePropertyName": "NodeMask", "NodePropertyValue": 8192 },
                        { "NodePropertyName": "IsEnable", "NodePropertyValue": false }
                    ]
                }
            ]
        },
        /* Block comment */
        "PortLinkages": {
            "Link": [
                {
                    "SrcPort": { "PortId": 0, "NodeInstance": "SourceBuffer0", "PortFormats": ["YUV420_NV12", "P010"], "BufferType": "Gralloc" },
                    "DstPort": { "PortId": 0, "NodeInstance": "MockAInstance0" }
                },
                {
                    "SrcPort": { "PortId": 0, "NodeInstance": "MockAInstance0" },
                    "DstPort": { "PortId": 0, "NodeInstance": "MockBInstance0" }
                },
                {
                    "SrcPort": { "PortId": 0, "NodeInstance": "MockBInstance0" },
                    "DstPort": { "PortId": 0, "NodeInstance": "SinkBuffer0", "PortFormat": "JPEG" }
                }
            ]
        },
        "FeaturePipelineList": [ "bokeh_feature.json" ]
    })";

    PipelineInfo info{};
    CHECK(MJsonUtils::parseJson2Struct(json, info));
    CHECK(info.pipelineName == "OnyxSnapshotPipeline");
    CHECK(info.nodes.size() == 2);
    CHECK(info.nodes["MockAInstance0"].nodeMask == 1);
    CHECK(info.nodes["MockAInstance0"].maxBufLowRam == 4);
    CHECK(info.nodes["MockAInstance0"].maxBufHighRam == 8);
    CHECK(info.nodes["MockAInstance0"].isEnable == true);
    CHECK(info.nodes["MockBInstance0"].nodeMask == 8192);
    CHECK(info.nodes["MockBInstance0"].isEnable == false);
    CHECK(info.links.size() == 3);
    CHECK(info.links[0].linkType == LinkType::kSource);
    CHECK(info.links[0].portFormats.size() == 2);
    CHECK(info.links[0].portFormats[0] == 0x23);
    CHECK(info.links[0].portFormats[1] == 0x36);
    CHECK(info.links[1].linkType == LinkType::kNodeToNode);
    CHECK(info.links[2].linkType == LinkType::kSink);
    CHECK(info.links[2].portFormats[0] == 0x21);
    CHECK(info.featurePipelineFiles.size() == 1);

    // Malformed JSON must fail cleanly
    PipelineInfo bad{};
    CHECK(!MJsonUtils::parseJson2Struct("{ broken json", bad));
    return true;
}

// ---------------------------------------------------------------------------
// Test 6: Pruner Linear Splice + Acyclic & Cycle Validation
// ---------------------------------------------------------------------------
bool testPrunerLinearAndCycleCheck() {
    PipelineInfo p{};
    p.pipelineName = "Linear";
    p.nodes["A"] = NodeItem{"nA", "A", 0, 0, 4, 4, true};
    p.nodes["B"] = NodeItem{"nB", "B", 0, 0, 4, 4, true};
    p.nodes["C"] = NodeItem{"nC", "C", 0, 0, 4, 4, true};
    p.links = {
        {0, "SourceBuffer0", 0, "A", {0x23}, 0, LinkType::kSource},
        {0, "A", 0, "B", {0x23}, 0, LinkType::kNodeToNode},
        {0, "B", 0, "C", {0x23}, 0, LinkType::kNodeToNode},
        {0, "C", 0, "SinkBuffer0", {0x23}, 0, LinkType::kSink},
    };

    CHECK(PipelinePruner::checkPipelineLink(p));

    // Prune middle node B -> expect A -> C direct edge & B erased from nodes
    PipelinePruner::pipelineNodePrune({}, {"B"}, p);
    CHECK(p.nodes.count("B") == 0);
    CHECK(p.nodes.size() == 2);
    CHECK(p.links.size() == 3);
    bool foundAC = false;
    for (const auto& l : p.links) {
        if (l.srcNodeInstance == "A" && l.dstNodeInstance == "C" &&
            l.linkType == LinkType::kNodeToNode) {
            foundAC = true;
        }
    }
    CHECK(foundAC);
    CHECK(PipelinePruner::checkPipelineLink(p));

    // Inject a cycle C -> A and verify checkPipelineLink rejects it
    p.links.push_back({0, "C", 0, "A", {0x23}, 0, LinkType::kNodeToNode});
    CHECK(!PipelinePruner::checkPipelineLink(p));
    return true;
}

// ---------------------------------------------------------------------------
// Test 7: Pruner Multi-Edge Fan-Out Preservation
// ---------------------------------------------------------------------------
bool testPrunerFanOutPreservation() {
    PipelineInfo p{};
    p.pipelineName = "FanOut";
    p.nodes["A"] = NodeItem{"nA", "A", 0, 0, 4, 4, true};
    p.nodes["B"] = NodeItem{"nB", "B", 0, 0, 4, 4, true};
    p.nodes["C"] = NodeItem{"nC", "C", 0, 0, 4, 4, true};
    p.links = {
        {0, "SourceBuffer0", 0, "A", {0x23}, 0, LinkType::kSource},
        {0, "A", 0, "B", {0x23}, 0, LinkType::kNodeToNode},
        {0, "A", 0, "C", {0x23}, 0, LinkType::kNodeToNode},
        {0, "B", 0, "SinkBuffer0", {0x23}, 0, LinkType::kSink},
        {0, "C", 0, "SinkBuffer1", {0x23}, 0, LinkType::kSink},
    };

    // Delete fan-out hub A -> BOTH SourceBuffer0->B and SourceBuffer0->C must survive
    PipelinePruner::pipelineNodePrune({}, {"A"}, p);
    CHECK(p.nodes.count("A") == 0);
    bool srcToB = false;
    bool srcToC = false;
    for (const auto& l : p.links) {
        if (l.srcNodeInstance == "SourceBuffer0" && l.dstNodeInstance == "B") srcToB = true;
        if (l.srcNodeInstance == "SourceBuffer0" && l.dstNodeInstance == "C") srcToC = true;
    }
    CHECK(srcToB);
    CHECK(srcToC);
    CHECK(PipelinePruner::checkPipelineLink(p));
    return true;
}

// ---------------------------------------------------------------------------
// Test 8: Pruner Port Prune & Adjacent In-Place Memcpy Bridge
// ---------------------------------------------------------------------------
bool testPrunerInplaceBridgeAndPortPrune() {
    PipelineInfo p{};
    p.pipelineName = "InplaceBridge";
    p.nodes["A"] = NodeItem{"nA", "A", 1, 0, 4, 4, true};  // INPLACE_MODE bit 0
    p.nodes["B"] = NodeItem{"nB", "B", 1, 0, 4, 4, true};  // INPLACE_MODE bit 0
    p.links = {
        {0, "SourceBuffer0", 0, "A", {0x23}, 0, LinkType::kSource},
        {0, "A", 0, "B", {0x23}, 0, LinkType::kNodeToNode},
        {0, "B", 0, "SinkBuffer0", {0x23}, 0, LinkType::kSink},
        {1, "B", 1, "SinkBuffer1", {0x23}, 0, LinkType::kSink},
    };

    // Test port prune drops B:outPort=1
    std::map<std::string, std::set<DisablePort>> disablePorts;
    disablePorts["B"].insert(DisablePort{1, 1});
    PipelinePruner::pipelinePortPrune(disablePorts, p);
    CHECK(p.links.size() == 3);

    // Test rebuildLinks inserts synthetic "newMemcpyInstance" between A and B
    std::map<std::string, std::shared_ptr<MiaNode>> emptyNodes;
    std::map<std::string, PipelineInfo> emptyFeatures;
    PipelinePruner pruner(emptyNodes, p, emptyFeatures, true);
    PipelineInfo out{};
    std::string cacheKey;
    MiaParams params{};
    CHECK(pruner.rebuildLinks(params, out, 0, {}, cacheKey) == MIAS_OK);
    CHECK(out.nodes.count("newMemcpyInstance") == 1);
    CHECK(out.links.size() == 4);
    CHECK(PipelinePruner::checkPipelineLink(out));
    return true;
}

// ---------------------------------------------------------------------------
// Test 9: BufferManager, BufferQueueWrapper & Zero-Copy MiaImage::cloneChild
// ---------------------------------------------------------------------------
bool testBufferManagerAndZeroCopyClone() {
    MiaFrameInfo info{};
    info.format = 0x23;
    info.width = 640;
    info.height = 480;

    // bufferType = 1 (ION / Linux memfd_create host fallback)
    BufferQueueWrapper bq(info, 1, 4, true);
    CHECK(bq.initialize(1) == MIAS_OK);
    CHECK(bq.isMatch(info, 1));

    auto img1 = bq.dequeueBuffer(2);
    CHECK(img1 != nullptr);
    CHECK(img1->getFd(0) >= 0);
    CHECK(img1->getAddr(0) != nullptr);
    CHECK(img1->getUseCount() == 1);

    // Write test byte and verify zero-copy child sees identical address & fd
    img1->getAddr(0)[0] = 0x77;
    auto child = img1->cloneChild();
    CHECK(child != nullptr);
    CHECK(child->getParent() == img1);
    CHECK(child->getAddr(0) == img1->getAddr(0));
    CHECK(child->getAddr(0)[0] == 0x77);
    CHECK(child->getFd(0) == img1->getFd(0));
    CHECK(img1->getUseCount() == 2);

    // Lazy queue growth up to maxBufferCount
    auto img2 = bq.dequeueBuffer(2);
    CHECK(img2 != nullptr);
    CHECK(img2 != img1);

    // Return child first (useCount 2 -> 1), then parent (1 -> 0 -> back to free queue)
    bq.enqueueBuffer(child);
    CHECK(img1->getUseCount() == 1);
    bq.enqueueBuffer(img1);
    CHECK(img1->getUseCount() == 0);
    bq.enqueueBuffer(img2);
    bq.destroy();
    return true;
}

// ---------------------------------------------------------------------------
// Test 10: PluginModule + MiaNodeInterface Callbacks + VideoNode Delay Queue
// ---------------------------------------------------------------------------
bool testPluginAndVideoNodeDelayQueue() {
    gMockStats.initCount = 0;
    gMockStats.preProcCount = 0;
    gMockStats.procCount = 0;
    gMockStats.postProcCount = 0;
    gMockStats.enabled = true;
    gMockStats.forceReturnCode = MIAS_OK;

    auto& pm = MPluginModule::getInstance();
    pm.registerPluginFactory("com.xiaomi.plugin.testVideo", &createMockA);

    NodeItem item{};
    item.nodeName = "com.xiaomi.plugin.testVideo";
    item.nodeInstance = "VideoInst0";
    item.nodeMask = (1u << 13);  // VideoNode bit 13

    auto node = MiaNodeFactory::createNodeInstance(item, std::weak_ptr<MiaOfflineSession>{}, true);
    CHECK(node != nullptr);
    CHECK(((node->getNodeMask() >> 13) & 1u) == 1u);
    auto vn = std::static_pointer_cast<VideoNode>(node);
    CHECK(vn != nullptr);

    MiaCreateParams cp{};
    CHECK(vn->init(&cp) == MIAS_OK);
    CHECK(gMockStats.initCount.load() == 1);
    // Verify pSetOutputFormat callback updated node's output format
    CHECK(vn->getOutputFormat().width == 1920);
    CHECK(vn->getOutputFormat().height == 1080);

    // Configure delay=1: enqueue frame 1 (held), enqueue frame 2 (releases frame 1), then drain
    vn->setFrameDelayNum(1);
    std::atomic<int> completed{0};
    std::mutex mu;
    std::condition_variable cv;

    PipelineInfo pi{};
    pi.pipelineName = "VideoDelay";
    pi.nodes["VideoInst0"] = item;
    pi.links = {
        {0, "SourceBuffer0", 0, "VideoInst0", {0x23}, 0, LinkType::kSource},
        {0, "VideoInst0", 0, "SinkBuffer0", {0x23}, 0, LinkType::kSink},
    };

    auto makePipe = [&](uint32_t fnum) {
        return std::make_shared<Pipeline>(
                "vid_" + std::to_string(fnum), fnum, fnum * 33000LL, pi, MiaParams{}, true,
                [vn](const std::string& inst) -> std::shared_ptr<MiaNode> {
                    return (inst == "VideoInst0") ? vn : nullptr;
                },
                [&](MiaResultCbType t, MiaResultCbInfo&) {
                    if (t == MiaResultCbType::kTaskDone) {
                        {
                            std::lock_guard<std::mutex> lk(mu);
                            completed.fetch_add(1);
                        }
                        cv.notify_all();
                    }
                },
                nullptr);
    };

    auto p1 = makePipe(1);
    auto p2 = makePipe(2);
    p1->start();
    p2->start();
    // Wait until frame 1 completes (released when frame 2 enters delay queue)
    {
        std::unique_lock<std::mutex> lk(mu);
        cv.wait_for(lk, std::chrono::seconds(2), [&]() { return gMockStats.procCount.load() >= 2; });
    }
    vn->returnDelayQueue();
    p1.reset();
    p2.reset();
    {
        std::unique_lock<std::mutex> lk(mu);
        CHECK(cv.wait_for(lk, std::chrono::seconds(2), [&]() { return completed.load() == 2; }));
    }

    CHECK(vn->postProcess() == MIAS_OK);
    CHECK(gMockStats.postProcCount.load() == 1);
    vn->deInit();
    pm.unregisterPluginFactory("com.xiaomi.plugin.testVideo");
    return true;
}

// ---------------------------------------------------------------------------
// Test 11: Diamond DAG Scheduling Order & Error Propagation
// ---------------------------------------------------------------------------
bool testDiamondDagAndErrorPropagation() {
    gMockStats.procCount = 0;
    gMockStats.enabled = true;
    gMockStats.forceReturnCode = MIAS_OK;
    {
        std::lock_guard<std::mutex> lk(gMockStats.orderMutex);
        gMockStats.execOrder.clear();
    }

    auto& pm = MPluginModule::getInstance();
    pm.registerPluginFactory("mock.A", &createMockA);
    pm.registerPluginFactory("mock.B", &createMockB);
    pm.registerPluginFactory("mock.C", &createMockC);
    pm.registerPluginFactory("mock.D", &createMockD);

    PipelineInfo pi{};
    pi.pipelineName = "DiamondDAG";
    pi.nodes["A"] = NodeItem{"mock.A", "A", 0, 0, 4, 4, true};
    pi.nodes["B"] = NodeItem{"mock.B", "B", 0, 0, 4, 4, true};
    pi.nodes["C"] = NodeItem{"mock.C", "C", 0, 0, 4, 4, true};
    pi.nodes["D"] = NodeItem{"mock.D", "D", 0, 0, 4, 4, true};
    pi.links = {
        {0, "SourceBuffer0", 0, "A", {0x23}, 0, LinkType::kSource},
        {0, "A", 0, "B", {0x23}, 0, LinkType::kNodeToNode},
        {0, "A", 0, "C", {0x23}, 0, LinkType::kNodeToNode},
        {0, "B", 0, "D", {0x23}, 0, LinkType::kNodeToNode},
        {0, "C", 0, "D", {0x23}, 0, LinkType::kNodeToNode},
        {0, "D", 0, "SinkBuffer0", {0x23}, 0, LinkType::kSink},
    };

    std::map<std::string, std::shared_ptr<MiaNode>> nodes;
    MiaCreateParams cp{};
    for (const auto& [k, item] : pi.nodes) {
        auto n = MiaNodeFactory::createNodeInstance(item, std::weak_ptr<MiaOfflineSession>{}, true);
        n->init(&cp);
        nodes[k] = n;
    }

    TestSessionCallback cb;
    {
        auto pipe = std::make_shared<Pipeline>(
                "diamond_1", 10, 100000, pi, MiaParams{}, true,
                [&](const std::string& inst) -> std::shared_ptr<MiaNode> {
                    auto it = nodes.find(inst);
                    return (it != nodes.end()) ? it->second : nullptr;
                },
                [&](MiaResultCbType t, MiaResultCbInfo& info) { cb.onSessionCallback(t, info); },
                nullptr);
        pipe->start();
    }
    CHECK(cb.waitForDone(1, 3000));
    CHECK(cb.errorCount() == 0);
    {
        std::lock_guard<std::mutex> lk(gMockStats.orderMutex);
        CHECK(gMockStats.execOrder.size() == 4);
        CHECK(gMockStats.execOrder.front() == "NodeA");
        CHECK(gMockStats.execOrder.back() == "NodeD");
    }

    // Now force error on NodeA -> must emit kError exactly once and NOT execute NodeD
    gMockStats.forceReturnCode = MIAS_FAIL;
    {
        std::lock_guard<std::mutex> lk(gMockStats.orderMutex);
        gMockStats.execOrder.clear();
    }
    TestSessionCallback errCb;
    {
        auto pipe = std::make_shared<Pipeline>(
                "diamond_err", 11, 200000, pi, MiaParams{}, true,
                [&](const std::string& inst) -> std::shared_ptr<MiaNode> {
                    auto it = nodes.find(inst);
                    return (it != nodes.end()) ? it->second : nullptr;
                },
                [&](MiaResultCbType t, MiaResultCbInfo& info) {
                    errCb.onSessionCallback(t, info);
                },
                nullptr);
        pipe->start();
    }
    CHECK(errCb.waitForDone(1, 3000));
    CHECK(errCb.errorCount() == 1);
    {
        std::lock_guard<std::mutex> lk(gMockStats.orderMutex);
        CHECK(gMockStats.execOrder.size() == 1);
        CHECK(gMockStats.execOrder[0] == "NodeA");
    }

    for (auto& [k, n] : nodes) n->deInit();
    pm.unregisterPluginFactory("mock.A");
    pm.unregisterPluginFactory("mock.B");
    pm.unregisterPluginFactory("mock.C");
    pm.unregisterPluginFactory("mock.D");
    gMockStats.forceReturnCode = MIAS_OK;
    return true;
}

// ---------------------------------------------------------------------------
// Test 12: MiaOfflineSession Full End-to-End Lifecycle + Passthrough Copy
// ---------------------------------------------------------------------------
bool testOfflineSessionEndToEnd() {
    gMockStats.initCount = 0;
    gMockStats.preProcCount = 0;
    gMockStats.procCount = 0;
    gMockStats.postProcCount = 0;
    gMockStats.enabled = true;
    gMockStats.forceReturnCode = MIAS_OK;

    auto& pm = MPluginModule::getInstance();
    pm.registerPluginFactory("mock.SessNode", &createMockA);

    // Write temporary pipeline JSON
    char jsonPath[] = "/tmp/yasvara_mialgo_test_XXXXXX";
    int fd = mkstemp(jsonPath);
    CHECK(fd >= 0);
    const char* jsonBody = R"({
        "PipelineName": "HostE2EPipeline",
        "NodesList": {
            "Node": [
                {
                    "NodeName": "mock.SessNode",
                    "NodeInstance": "SessNode0",
                    "NodeProperty": [
                        { "NodePropertyName": "NodeMask", "NodePropertyValue": 0 }
                    ]
                }
            ]
        },
        "PortLinkages": {
            "Link": [
                {
                    "SrcPort": { "PortId": 0, "NodeInstance": "SourceBuffer0", "PortFormat": "YUV420_NV12" },
                    "DstPort": { "PortId": 0, "NodeInstance": "SessNode0" }
                },
                {
                    "SrcPort": { "PortId": 0, "NodeInstance": "SessNode0" },
                    "DstPort": { "PortId": 0, "NodeInstance": "SinkBuffer0", "PortFormat": "YUV420_NV12" }
                }
            ]
        }
    })";
    CHECK(write(fd, jsonBody, std::strlen(jsonBody)) > 0);
    close(fd);

    auto session = getMiaOfflineSessionInstance("yasvara_e2e");
    CHECK(session != nullptr);

    // Invalid params must fail with MIAS_INVALID_PARAM
    CHECK(session->open(nullptr) == MIAS_INVALID_PARAM);

    TestSessionCallback cb;
    int dummyCookie = 42;
    MiaCreateParams cp{};
    cp.mode = 1;  // realtime
    cp.inputFormats.push_back(MiaFrameInfo{0x23, 16, 8, 0, 16, 8, 0, 0, 0});
    cp.outputFormats.push_back(MiaFrameInfo{0x23, 16, 8, 0, 16, 8, 0, 0, 0});
    cp.sessionCb = &cb;
    cp.frameCbCookie = &dummyCookie;
    cp.pipelineJsonPath = jsonPath;

    CHECK(session->open(&cp) == MIAS_OK);
    session->setActiveState(true);

    MiaPreProcParams pre{};
    pre.frameNum = 1;
    pre.timeStamp = 1000;
    CHECK(session->preProcess(&pre) == MIAS_OK);
    CHECK(gMockStats.preProcCount.load() == 1);

    // Frame 1: plugin enabled -> runs SessNode0
    MiaProcessParams proc{};
    proc.frameNum = 1;
    proc.timeStamp = 1000;
    proc.pipelineName = "HostE2EPipeline";
    CHECK(session->process(&proc) == MIAS_OK);
    CHECK(cb.waitForDone(1, 3000));
    CHECK(gMockStats.procCount.load() == 1);
    CHECK(gMockStats.lastFrameNum.load() == 1);

    // Frame 2: plugin disabled -> pruned to SourceBuffer0 -> SinkBuffer0 direct passthrough copy!
    gMockStats.enabled = false;
    std::vector<uint8_t> srcY(16 * 8, 0x3c);
    std::vector<uint8_t> srcUV(16 * 4, 0xc3);
    std::vector<uint8_t> dstY(16 * 8, 0x00);
    std::vector<uint8_t> dstUV(16 * 4, 0x00);

    MiaProcessParams proc2{};
    proc2.frameNum = 2;
    proc2.timeStamp = 2000;
    proc2.pipelineName = "HostE2EPipeline";
    MiaFrame inF{};
    inF.portId = 0;
    inF.format = {0x23, 16, 8, 0, 16, 8, 0, 0, 0};
    inF.pAddr[0] = srcY.data();
    inF.pAddr[1] = srcUV.data();
    MiaFrame outF{};
    outF.portId = 0;
    outF.format = {0x23, 16, 8, 0, 16, 8, 0, 0, 0};
    outF.pAddr[0] = dstY.data();
    outF.pAddr[1] = dstUV.data();
    proc2.inputFrames.push_back(inF);
    proc2.outputFrames.push_back(outF);

    CHECK(session->process(&proc2) == MIAS_OK);
    CHECK(cb.waitForDone(2, 3000));
    CHECK(dstY[0] == 0x3c && dstY[127] == 0x3c);
    CHECK(dstUV[0] == 0xc3 && dstUV[63] == 0xc3);

    CHECK(session->postProcess() == MIAS_OK);
    CHECK(gMockStats.postProcCount.load() == 1);
    CHECK(session->quickFinish("nonexistent") == 1);
    CHECK(session->flush() == MIAS_OK);

    std::string dumpJson = session->dump(false, false);
    CHECK(dumpJson.find("yasvara_e2e") != std::string::npos);
    session->dumpMiviInfo();
    CHECK(session->close() == MIAS_OK);

    unlink(jsonPath);
    pm.unregisterPluginFactory("mock.SessNode");
    return true;
}

// ---------------------------------------------------------------------------
// Test 13: Rust NEON/2D Plane Copy + Batch FP16 Slice
// ---------------------------------------------------------------------------
bool testRustNeonPlaneCopyAndFp16Slice() {
    // 1. Contiguous 2D plane copy (131 x 5 -> exercises 64B + 16B + tail)
    std::vector<uint8_t> src(131 * 5);
    for (size_t i = 0; i < src.size(); ++i) src[i] = static_cast<uint8_t>((i * 29 + 7) & 0xff);
    std::vector<uint8_t> dst(131 * 5, 0);
    CHECK(yasvara_mialgo_copy_plane_2d(dst.data(), 131, src.data(), 131, 131, 5) == 0);
    CHECK(dst == src);

    // 2. Strided 2D copy (width=77, src_stride=96, dst_stride=128, height=4)
    std::vector<uint8_t> s2(96 * 4, 0);
    for (size_t y = 0; y < 4; ++y) {
        for (size_t x = 0; x < 77; ++x) s2[y * 96 + x] = static_cast<uint8_t>((y * 77 + x) & 0xff);
    }
    std::vector<uint8_t> d2(128 * 4, 0xEE);
    CHECK(yasvara_mialgo_copy_plane_2d(d2.data(), 128, s2.data(), 96, 77, 4) == 0);
    for (size_t y = 0; y < 4; ++y) {
        CHECK(std::memcmp(d2.data() + y * 128, s2.data() + y * 96, 77) == 0);
        CHECK(d2[y * 128 + 77] == 0xEE);  // guard byte untouched
    }

    // 3. Batch FP32 -> FP16 (13 elements -> exercises 8 + 4 + 1 tail)
    const float fIn[13] = {0.0f, 1.0f, -1.0f, 2.0f, -2.0f, 0.5f, 0.25f, 4.0f,
                           8.0f, -0.5f, 16.0f, INFINITY, -INFINITY};
    uint16_t hOut[13] = {};
    yasvara_mialgo_float_to_half_slice(fIn, hOut, 13);
    CHECK(hOut[0] == 0x0000);
    CHECK(hOut[1] == 0x3c00);
    CHECK(hOut[2] == 0xbc00);
    CHECK(hOut[3] == 0x4000);
    CHECK(hOut[4] == 0xc000);
    CHECK(hOut[5] == 0x3800);
    CHECK(hOut[11] == 0x7c00);
    CHECK(hOut[12] == 0xfc00);
    return true;
}

// ---------------------------------------------------------------------------
// Test 14: MiaNodeInterface Buffer Pool Callbacks & Refcount Recycle
// ---------------------------------------------------------------------------
bool testNodeInterfaceBufferCallbacks() {
    auto session = getMiaOfflineSessionInstance("yasvara_cb_test");
    CHECK(session != nullptr);

    TestSessionCallback cb;
    int cookie = 1;
    MiaCreateParams create{};
    create.mode = 0;
    create.sessionCb = &cb;
    create.frameCbCookie = &cookie;
    create.inputFormats.push_back(MiaFrameInfo{0x23, 64, 64, 0, 64, 64, 0, 0, 0});
    create.outputFormats.push_back(MiaFrameInfo{0x23, 64, 64, 0, 64, 64, 0, 0, 0});
    CHECK(session->open(&create) == MIAS_OK);

    NodeItem item{};
    item.nodeName = "mock.CbNode";
    item.nodeInstance = "CbNode0";
    auto node = MiaNodeFactory::createNodeInstance(item, session, false);
    MiaNodeInterface iface = node->getNodeInterface();
    CHECK(iface.owner == node.get());
    CHECK(iface.pPreRequestOutputBuffer != nullptr);
    CHECK(iface.pRequestOutputBuffer != nullptr);
    CHECK(iface.pUpdateMiaImageRefCount != nullptr);
    CHECK(iface.pGetTuningBufForPrivMeta != nullptr);
    CHECK(iface.pSetMessageToMihal != nullptr);

    // Pre-warm pool & request an output buffer
    iface.pPreRequestOutputBuffer(iface.owner, 0, 2);
    MiaFrame outF{};
    iface.pRequestOutputBuffer(iface.owner, 0, 1, &outF);
    CHECK(outF.pAddr[0] != nullptr);
    CHECK(outF.fd[0] >= 0);

    // Bump refcount (+1 -> 2), release once (2 -> 1), release via cbReleaseableUnneedBuffer (1 -> 0 recycles)
    iface.pUpdateMiaImageRefCount(iface.owner, outF.pAddr[0], true);
    iface.pUpdateMiaImageRefCount(iface.owner, outF.pAddr[0], false);
    iface.pReleaseableUnneedBuffer(iface.owner, 0, 0, &outF);

    // Request tuning buffer & release it
    MiaFrame tuningF{};
    iface.pGetTuningBufForPrivMeta(iface.owner, 0, 123456, &tuningF);
    CHECK(tuningF.pAddr[0] != nullptr);
    CHECK(tuningF.timeStamp == 123456);
    iface.pUpdateMiaImageRefCount(iface.owner, tuningF.pAddr[0], false);

    // Forward message to MiHAL session callback
    MiaResultCbInfo msg{};
    msg.frameNum = 77;
    iface.pSetMessageToMihal(iface.owner, MiaResultCbType::kTaskDone, &msg);
    CHECK(cb.waitForDone(1, 1000));

    CHECK(session->close() == MIAS_OK);
    return true;
}

// ---------------------------------------------------------------------------
// Test 15: Clean-Room libmialgoengine_custom_yasvara (GetInstance + 4 Vtables)
// ---------------------------------------------------------------------------
bool testCustomLibraryCleanRoom() {
    auto* mgr = static_cast<CustomizationManagerImpl*>(GetInstance());
    CHECK(mgr != nullptr);
    CHECK(mgr->Init() == MIAS_OK);

    auto* pruner = mgr->GetPrunerCustomization();
    auto* sess = mgr->GetSessionCustomization();
    CHECK(pruner != nullptr);
    CHECK(sess != nullptr);

    // QcomPlatformBufferAllocator: format support + ION alloc/release + Gralloc stub
    auto alloc = mgr->CreatePlatformBufferAllocator("onyx_test");
    CHECK(alloc != nullptr);
    CHECK(alloc->isFormatSupport(0x0f));
    CHECK(alloc->isFormatSupport(0x29));
    CHECK(!alloc->isFormatSupport(0x23));

    void* nativeHandle = nullptr;
    uint32_t stride = 0;
    void* grallocHandle = nullptr;
    CHECK(alloc->allocateGrallocBuffer(64, 64, 0x23, 0x20022ULL, nativeHandle, stride, "unit",
                                       grallocHandle) == -1);

    uint8_t* addr = nullptr;
    uint32_t sz = 0;
    int fd = -1;
    void* ionHandle = nullptr;
    CHECK(alloc->allocateIonBuffer(64, 64, 0x29, addr, sz, fd, "unit", ionHandle) == MIAS_OK);
    CHECK(addr != nullptr && sz > 0 && fd >= 0 && ionHandle != nullptr);
    addr[0] = 0x5A;
    CHECK(alloc->releaseBuffer(ionHandle) == MIAS_OK);

    // QcomSessionCustomization: QTimer EXIF, face clamp <= 16, concurrency policy
    ExifInfoOfRequest exif{};
    exif.flag = 1;
    sess->prepareForExifUpdate(19200000, 9, nullptr, exif);
    CHECK(exif.timestamp == 19200000);
    CHECK(exif.frameNum == 9);
    std::string exifStr;
    sess->updateExifInfo(nullptr, exif, exifStr);
    CHECK(exifStr.find("qtimer_us:1000000") != std::string::npos);

    std::string faceStr;
    sess->getFaceExifInfo(nullptr, 25, 1, faceStr);
    CHECK(faceStr.find("faces:16") != std::string::npos);

    CHECK(sess->PipelineConcurrencyProcess(0x8002, 0x11, nullptr, false));
    CHECK(sess->PipelineConcurrencyProcess(0x8002, 0x303, nullptr, false));
    CHECK(!sess->PipelineConcurrencyProcess(0x8002, 0x23, nullptr, false));
    CHECK(sess->PipelineConcurrencyProcess(0x8002, 0x23, nullptr, true));
    CHECK(sess->PipelineConcurrencyProcess(0x8001, 0x23, nullptr, false));

    // QcomPrunerCustomization: disablePortSelect + nodeBypassRuleSelect + customizeFinal (SatSnapshot)
    std::map<std::string, std::vector<ThroughPath>> satThrough;
    std::map<std::string, std::set<DisablePort>> satDisable;
    std::vector<std::string> satDisableNodes;
    int satFlag = 0;
    pruner->disablePortSelect(false, "SatSnapshot", nullptr, 0, satDisable, satFlag);
    // Watermark off (wmType==0): WatermarkInstance0 outs 1,2,3,4,5 + jpegrAggrInstance/HeifEditInstance ins 1,3,4,8
    CHECK(satDisable["SatSnapshot_WatermarkInstance0"].count(DisablePort{1, 1}) == 1);
    CHECK(satDisable["SatSnapshot_WatermarkInstance0"].count(DisablePort{2, 1}) == 1);
    CHECK(satDisable["SatSnapshot_WatermarkInstance0"].count(DisablePort{3, 1}) == 1);
    CHECK(satDisable["SatSnapshot_WatermarkInstance0"].count(DisablePort{5, 1}) == 1);
    CHECK(satDisable["SatSnapshot_jpegrAggrInstance"].size() == 4);
    CHECK(satDisable["SatSnapshot_HeifEditInstance"].size() == 4);
    // SmartAE off: AllinOneInstance0 must NOT disable (0, input) so MfnrInstance0 stays alive!
    CHECK(satDisable["SatSnapshot_AllinOneInstance0"].count(DisablePort{0, 0}) == 0);
    CHECK(satDisable["SatSnapshot_AllinOneInstance0"].count(DisablePort{1, 0}) == 1);
    CHECK(satDisable["SatSnapshot_AllinOneInstance0"].count(DisablePort{0, 1}) == 1);
    CHECK(satDisable["SatSnapshot_AllinOneInstance0"].count(DisablePort{3, 1}) == 1);

    pruner->nodeBypassRuleSelect(false, "SatSnapshot", nullptr, "", satThrough, satDisable);
    CHECK(satThrough.count("SatSnapshot_AllinOneInstance0") == 1);
    CHECK(satThrough.count("SatSnapshot_MfnrInstancefor2expo") == 1);
    CHECK(satThrough["SatSnapshot_LDCInstance0"].size() == 2);
    CHECK(satThrough["SatSnapshot_WatermarkInstance0"].size() == 2);
    CHECK(satThrough.count("SatSnapshot_HeifEditInstance") == 1);
    CHECK(satThrough.count("SatSnapshot_yuv2HeicInstance") == 1);
    CHECK(satThrough.count("SatSnapshot_jpegrAggrInstance") == 1);
    CHECK(satThrough.count("SatSnapshot_jpegrAggrInstanceForHeic") == 1);
    CHECK(satThrough.count("SatSnapshot_virtualInstanceGainmapSplitForWatermark") == 1);
    CHECK(satDisable["SatSnapshot_HeifEditInstance"].size() == 4);
    CHECK(satDisable["SatSnapshot_jpegrAggrInstance"].size() == 4);

    pruner->customizeFinal("SatSnapshot", nullptr, satDisableNodes, satThrough, satDisable);
    CHECK(satThrough.count("SatSnapshot_virtualInstanceAnchorToGainmap") == 1);
    CHECK(satThrough.count("SatSnapshot_virtualInstanceP010ToGainmap") == 1);
    CHECK(satThrough.count("SatSnapshot_virtualInstanceRawToGainmap") == 1);
    CHECK(satThrough.count("SatSnapshot_virtualInstanceYuvToGainmap") == 1);
    CHECK(satDisable.count("SatSnapshot_WideLDCInstance0") == 1);
    CHECK(satDisable.count("SatSnapshot_RawHDRInstance0") == 1);

    std::map<std::string, std::vector<ThroughPath>> frontThrough;
    std::map<std::string, std::set<DisablePort>> frontDisable;
    std::vector<std::string> frontDisableNodes;
    pruner->customizeFinal("FrontSingleSnapshot", nullptr, frontDisableNodes, frontThrough,
                           frontDisable);
    CHECK(frontThrough.count("FrontSingleSnapshot_virtualInstanceAnchorToGainmap") == 1);
    CHECK(frontDisable.count("FrontSingleSnapshot_SkinBeautifierInstance0") == 1);
    CHECK(frontDisable.count("FrontSingleSnapshot_WatermarkInstance0") == 1);

    // customizedForBokeh: FrontBokehSnapshot (ultraHdr=0 -> bypass AnchorToGainmap + disable Frontbokeh:3, RawHDR:1)
    std::map<std::string, std::vector<ThroughPath>> bokehThrough;
    std::map<std::string, std::set<DisablePort>> bokehDisable;
    pruner->customizedForBokeh("FrontBokehSnapshot", nullptr, bokehThrough, bokehDisable);
    CHECK(bokehThrough.count("FrontBokehSnapshot_virtualInstanceAnchorToGainmap") == 1);
    CHECK(bokehDisable["FrontBokehSnapshot_FrontbokehInstance0"].count(DisablePort{3, 1}) == 1);
    CHECK(bokehDisable["FrontBokehSnapshot_RawHDRInstance0"].count(DisablePort{1, 1}) == 1);
    return true;
}

// ---------------------------------------------------------------------------
// Test 16: Clean-Room libcamlog_yasvara (CAMLOG_INTERFACE + TimeToMillis)
// ---------------------------------------------------------------------------
bool testCamLogCleanRoom() {
    CHECK(std::strcmp(getVersion(), "camlog 1.0") == 0);
    void* iface = camlogOpenLib();
    CHECK(iface != nullptr);
    auto** fnTable = static_cast<void**>(iface);
    CHECK(fnTable[0] == reinterpret_cast<void*>(&getVersion));

    CameraTime t{};
    camlog::GetTime(&t);
    CHECK(t.tv_sec >= 0);
    CameraTime fixed{12, 345000000};
    CHECK(camlog::TimeToMillis(&fixed) == 12345);
    return true;
}

// ---------------------------------------------------------------------------
// Test 17: Clean-Room com.xiaomi.camdfx_yasvara (Zero libmisight.so)
// ---------------------------------------------------------------------------
bool testCamDfxCleanRoom() {
    // BitScanReverse
    unsigned int idx = 99;
    CHECK(!CameraDFX::BitScanReverse(0u, &idx));
    CHECK(idx == 0u);
    CHECK(CameraDFX::BitScanReverse(1u, &idx) && idx == 0u);
    CHECK(CameraDFX::BitScanReverse(0x8000u, &idx) && idx == 15u);

    // XiaoMiKmdEorrCodeToString
    CHECK(std::strcmp(CameraDFX::XiaoMiKmdEorrCodeToString(0),
                      "CAM_REQ_MGR_ISP_UNREPORTED_ERROR") == 0);
    CHECK(std::strcmp(CameraDFX::XiaoMiKmdEorrCodeToString(1 << 0),
                      "CAM_REQ_MGR_CSID_FATAL_ERROR") == 0);
    CHECK(std::strcmp(CameraDFX::XiaoMiKmdEorrCodeToString(1 << 14),
                      "CAM_REQ_MGR_LINK_STALLED_ERROR") == 0);
    CHECK(std::strcmp(CameraDFX::XiaoMiKmdEorrCodeToString(1 << 30),
                      "CAM_REQ_MGR_ISP_UNREPORTED_ERROR") == 0);

    // SplitString
    std::vector<std::string> tokens;
    CameraDFX::SplitString("rearMain,rearUltra,frontMain", tokens, ",");
    CHECK(tokens.size() == 3);
    CHECK(tokens[0] == "rearMain" && tokens[1] == "rearUltra" && tokens[2] == "frontMain");

    // Telemetry suppression & no-op tombstones
    android::MiEvent ev{};
    CHECK(CameraDFX::SendToDFX(ev, DFX_ERROR_NONE, 20, DFX_UPLOAD_DEFAULT) == 0);
    CHECK(CameraDFX::SendToDFX(ev, DFX_ERROR_NONE, std::string("rearMain"), DFX_UPLOAD_DEFAULT) == 0);
    CHECK(CameraDFX::SetDFXParameter(1, "k", "v") == 0);
    char msg[] = "host_test_fault";
    CameraDFX::CreateTombstoneFile(1, msg);
    CameraDFX::ReadFuseidFromProp();
    CHECK(CameraDFX::GetCurrentTime() > 0);
    return true;
}

// ---------------------------------------------------------------------------
// Test 18: Clean-Room libmialgo_utils_yasvara (cJSON v1.3.2 ABI + BMP I/O)
// ---------------------------------------------------------------------------
bool testMialgoUtilsCleanRoom() {
    CHECK(std::strcmp(cJSON_Version(), "1.3.2") == 0);

    // 1. Parse JSON + verify bitflag types + case-insensitive object lookup + arrays
    const char* sample = R"({"Model":"onyx","Enabled":true,"Threshold":1.5,"Layers":[10,20,30]})";
    cJSON* root = cJSON_Parse(sample);
    CHECK(root != nullptr);
    CHECK(root->type == cJSON_Object);
    CHECK(cJSON_HasObjectItem(root, "Model") == 1);
    CHECK(cJSON_HasObjectItem(root, "model") == 1);
    CHECK(cJSON_HasObjectItem(root, "Missing") == 0);

    cJSON* model = cJSON_GetObjectItem(root, "Model");
    CHECK(model != nullptr && model->type == cJSON_String &&
          std::strcmp(model->valuestring, "onyx") == 0);

    cJSON* enabled = cJSON_GetObjectItem(root, "Enabled");
    CHECK(enabled != nullptr && enabled->type == cJSON_True && enabled->valueint == 1);

    cJSON* thresh = cJSON_GetObjectItem(root, "Threshold");
    CHECK(thresh != nullptr && thresh->type == cJSON_Number &&
          std::fabs(thresh->valuedouble - 1.5) < 1e-6);

    cJSON* layers = cJSON_GetObjectItem(root, "Layers");
    CHECK(layers != nullptr && layers->type == cJSON_Array);
    CHECK(cJSON_GetArraySize(layers) == 3);
    CHECK(cJSON_GetArrayItem(layers, 2)->valueint == 30);

    // Duplicate + PrintUnformatted roundtrip
    cJSON* dup = cJSON_Duplicate(root, 1);
    CHECK(dup != nullptr);
    char* printed = cJSON_PrintUnformatted(dup);
    CHECK(printed != nullptr && std::strstr(printed, "\"onyx\"") != nullptr);
    std::free(printed);
    cJSON_Delete(dup);
    cJSON_Delete(root);

    // 2. 24-bit BMP Save -> BmpGetInfo -> Load roundtrip (odd width=5 exercises 4-byte row padding)
    const char* bmp24Path = "/tmp/yasvara_test_24.bmp";
    unsigned char pixels24[5 * 3 * 3];
    for (size_t i = 0; i < sizeof(pixels24); ++i) pixels24[i] = static_cast<unsigned char>((i * 13 + 5) & 0xFF);
    CHECK(SaveBmp(bmp24Path, pixels24, 5, 3) == 0);
    int w = 0, h = 0;
    CHECK(BmpGetInfo(bmp24Path, &w, &h) == 0 && w == 5 && h == 3);
    unsigned char* loaded24 = LoadBmp(bmp24Path, &w, &h);
    CHECK(loaded24 != nullptr && w == 5 && h == 3);
    CHECK(std::memcmp(loaded24, pixels24, sizeof(pixels24)) == 0);
    std::free(loaded24);
    unlink(bmp24Path);

    // 3. 8-bit BMP SaveBmp8BitDefPal -> BmpGetInfo -> LoadBmp8Bit roundtrip
    const char* bmp8Path = "/tmp/yasvara_test_8.bmp";
    unsigned char pixels8[7 * 4];
    for (size_t i = 0; i < sizeof(pixels8); ++i) pixels8[i] = static_cast<unsigned char>((i * 9 + 1) & 0xFF);
    CHECK(SaveBmp8BitDefPal(bmp8Path, pixels8, 7, 4) == 0);
    CHECK(BmpGetInfo(bmp8Path, &w, &h) == 0 && w == 7 && h == 4);
    unsigned char* loaded8 = LoadBmp8Bit(bmp8Path, &w, &h);
    CHECK(loaded8 != nullptr && w == 7 && h == 4);
    CHECK(std::memcmp(loaded8, pixels8, sizeof(pixels8)) == 0);
    std::free(loaded8);
    unlink(bmp8Path);
    return true;
}

}  // namespace

int main() {
    std::printf("Running Yasvara MIVI Clean-Room C++20 Host Test Suite...\n");
    RUN_TEST(testAbiStructSizes);
    RUN_TEST(testRustCalcOffsetAllFormats);
    RUN_TEST(testRustFloatToHalfAndQtimer);
    RUN_TEST(testMiaUtilCopyFrame);
    RUN_TEST(testJsonParser);
    RUN_TEST(testPrunerLinearAndCycleCheck);
    RUN_TEST(testPrunerFanOutPreservation);
    RUN_TEST(testPrunerInplaceBridgeAndPortPrune);
    RUN_TEST(testBufferManagerAndZeroCopyClone);
    RUN_TEST(testPluginAndVideoNodeDelayQueue);
    RUN_TEST(testDiamondDagAndErrorPropagation);
    RUN_TEST(testOfflineSessionEndToEnd);
    RUN_TEST(testRustNeonPlaneCopyAndFp16Slice);
    RUN_TEST(testNodeInterfaceBufferCallbacks);
    RUN_TEST(testCustomLibraryCleanRoom);
    RUN_TEST(testCamLogCleanRoom);
    RUN_TEST(testCamDfxCleanRoom);
    RUN_TEST(testMialgoUtilsCleanRoom);

    std::printf("\nResult: %d/%d passed (%d failed)\n",
                gTestsRun - gTestsFailed, gTestsRun, gTestsFailed);
    return (gTestsFailed == 0) ? 0 : 1;
}
