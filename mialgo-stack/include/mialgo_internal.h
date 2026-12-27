// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "mialgo_abi.h"
#include "yasvara_mialgo_core.h"

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

class BufferAllocator;

namespace mialgo2 {

// ---------------------------------------------------------------------------
// MiaUtil (backed by Rust core `libyasvara_mialgo_core`)
// ---------------------------------------------------------------------------
class MiaUtil {
  public:
    static int32_t calcOffset(const MiaFrameInfo& info,
                              const MiaPaddingInfo* pad,
                              MiaLenOffsetInfo* out);
    static bool copyFrame(const MiaFrame* src, MiaFrame* dst);
    static uint16_t floatToHalf(float x);
    static double nowMSec();
    static double nowCpuMSec();
    static long getAvailMemory();
    static long getTotalRAM();
    static bool isDumpVisible();
    static void* libMap(const char* name, const char* dir);
    static void* libMap(const char* path);
    static int32_t libUnmap(void* handle);
    static void* libGetAddr(void* handle, const char* sym);
};

// ---------------------------------------------------------------------------
// MJsonUtils (clean-room JSON parser for odm/etc/camera/xiaomi/*.json)
// ---------------------------------------------------------------------------
class MJsonUtils {
  public:
    static bool readFile(const std::string& path, std::string& out);
    static bool parseJson2Struct(const std::string& jsonStr, PipelineInfo& out);
};

// ---------------------------------------------------------------------------
// ThreadPool & FairLock
// ---------------------------------------------------------------------------
class ThreadPool {
  public:
    explicit ThreadPool(size_t numThreads);
    ~ThreadPool();
    void enqueue(std::function<void()> task);
    void stop();

  private:
    std::vector<std::thread> mWorkers;
    std::deque<std::function<void()>> mTasks;
    std::mutex mMutex;
    std::condition_variable mCv;
    bool mStop = false;
};

class ThreadPoolManager {
  public:
    static ThreadPoolManager& getInstance();
    void enqueue(int poolIdx, std::function<void()> task);

  private:
    ThreadPoolManager();
    ThreadPool mCapturePool;
    ThreadPool mRealtimePool;
};

class FairLock {
  public:
    void lock();
    void unlock();

  private:
    std::mutex mMutex;
    std::condition_variable mCv;
    std::deque<std::thread::id> mQueue;
    bool mLocked = false;
};

// ---------------------------------------------------------------------------
// Buffer Management & Zero-Copy MiaImage
// ---------------------------------------------------------------------------
struct MiaBufferHandle {
    int32_t type = 0;  // 0 = Gralloc, 1 = DMABUF heap ("Ion")
    void* privHeap = nullptr;
    const native_handle_t* grallocHandle = nullptr;
    void* grallocBackend = nullptr;
    void* vaddr = nullptr;
    uint32_t size = 0;
    int32_t fd = -1;
};

class MiaBufferManager : public std::enable_shared_from_this<MiaBufferManager> {
  public:
    static std::shared_ptr<MiaBufferManager> create(const MiaFrameInfo& info,
                                                    uint32_t initialCount,
                                                    int32_t bufferType,
                                                    bool isRealtime);
    MiaBufferManager(const MiaFrameInfo& info, int32_t bufferType, bool isRealtime);
    ~MiaBufferManager();

    int32_t initialize(uint32_t initialCount);
    int32_t allocateMoreBuffers(uint32_t count);
    MiaBufferHandle* getBuffer();
    void releaseImageBuffer(MiaBufferHandle* handle);
    void freeAllBuffers();
    uint32_t getNumBuffers() const;
    uint32_t getStride() const { return mStride; }

    static void* getCPUAddress(const native_handle_t* handle, int size, bool cached);
    static void putCPUAddress(const native_handle_t* handle, int size, void* va, bool cached);

  private:
    int32_t allocateBuffers(uint32_t count);
    int32_t allocateIonBuffer(MiaBufferHandle* h);
    int32_t allocateGrallocBuffer(MiaBufferHandle* h);
    void freeBufferHandle(MiaBufferHandle* h);
    static void setDbgDmaName(int fd, uint32_t w, uint32_t h, uint32_t fmt, const char* tag);

    MiaFrameInfo mInfo{};
    int32_t mType = 0;
    bool mCpuAccess = true;
    bool mIsRealtime = false;
    uint32_t mStride = 0;
    uint32_t mNumBuffers = 0;
    uint64_t mTotalMem = 0;
    mutable std::mutex mListMutex;
    std::list<MiaBufferHandle*> mFreeList;
    std::list<MiaBufferHandle*> mOutList;
};

class MiaImage : public std::enable_shared_from_this<MiaImage> {
  public:
    MiaImage(std::shared_ptr<MiaBufferManager> mgr,
             MiaBufferHandle* bufHandle,
             const MiaFrameInfo& info,
             bool isRealtime);
    explicit MiaImage(const MiaFrame& frame, MiaImageType type, bool isRealtime);
    ~MiaImage();

    void increaseUseCount();
    int32_t decreaseUseCount();
    int32_t getUseCount() const;
    std::shared_ptr<MiaImage> cloneChild();
    void releaseExternalFrame();

    MiaImageType getImageType() const { return mImageType; }
    const MiaFrameInfo& getFormat() const { return mFormat; }
    int32_t getFd(int plane = 0) const { return (plane >= 0 && plane < 3) ? mFd[plane] : -1; }
    uint8_t* getAddr(int plane = 0) const { return (plane >= 0 && plane < 3) ? mAddr[plane] : nullptr; }
    const native_handle_t* getBufferHandle() const { return mBufferHandle; }
    uint32_t getPortId() const { return mPortId; }
    uint64_t getFrameNum() const { return mFrameNum; }
    int64_t getTimestamp() const { return mTimestamp; }
    std::shared_ptr<MiaImage> getParent() const { return mParent; }
    void clearMetadata();

  private:
    std::shared_ptr<MiaBufferManager> mBufferManager;
    std::shared_ptr<MiMetadata> mAppMeta;
    std::shared_ptr<MiMetadata> mPhysMeta;
    MiaBufferHandle* mBufHandle = nullptr;
    uint32_t mBufferSize = 0;
    uint32_t mNumberOfPlanes = 0;
    int32_t mFd[3] = {-1, -1, -1};
    uint8_t* mAddr[3] = {nullptr, nullptr, nullptr};
    const native_handle_t* mBufferHandle = nullptr;
    int32_t mBufferType = 0;
    MiaFrameCb* mCallback = nullptr;
    uint64_t mFrameNum = 0;
    int64_t mTimestamp = 0;
    uint32_t mPortId = 0;
    MiaFrameInfo mFormat{};
    MiaImageType mImageType = MiaImageType::kInternal;
    int32_t mReleasedState = 0;
    mutable std::mutex mUseCountMutex;
    int32_t mUseCount = 0;
    bool mIsRealtime = false;
    std::shared_ptr<MiaImage> mParent;
    std::atomic<int32_t> mChildCount{0};
};

class BufferQueueWrapper {
  public:
    BufferQueueWrapper(const MiaFrameInfo& info,
                       int32_t bufferType,
                       uint32_t maxBufferCount,
                       bool isRealtime);
    ~BufferQueueWrapper();

    int32_t initialize(uint32_t initialCount);
    std::shared_ptr<MiaImage> dequeueBuffer(int32_t timeoutSec);
    void enqueueBuffer(std::shared_ptr<MiaImage> img);
    void flush();
    void reset();
    void destroy();
    bool isMatch(const MiaFrameInfo& info, int32_t bufferType) const;

  private:
    bool increaseImageQueue(uint32_t count);

    MiaFrameInfo mFrameInfo{};
    int32_t mBufferType = 0;
    uint32_t mMaxBufferCount = 30;
    bool mIsRealtime = false;
    std::shared_ptr<MiaBufferManager> mBufferManager;
    std::mutex mQueueMutex;
    std::condition_variable mQueueCv;
    std::deque<std::shared_ptr<MiaImage>> mFreeQueue;
    bool mFlushed = false;
};

// ---------------------------------------------------------------------------
// Plugin Loader & QCOM Customization Adapter
// ---------------------------------------------------------------------------
class MPluginModule {
  public:
    static MPluginModule& getInstance();
    void loadPluginShardObject(const std::string& group);
    void loadPluginProvider(const std::string& stage);
    PluginWraper* getPluginWraperByPluginName(const std::string& name);

    // Programmatic plugin registration (for unit/host tests & built-in plugins)
    void registerPluginFactory(const std::string& name, PluginWraper* (*factory)());
    void unregisterPluginFactory(const std::string& name);

  private:
    MPluginModule();
    ~MPluginModule();
    void scanFolder(const std::string& dir);

    std::mutex mMutex;
    std::set<std::string> mLoadedGroups;
    std::set<std::string> mScannedPaths;
    std::vector<void*> mHandles;
    std::map<std::string, PluginWraper* (*)()> mFactories;
};

// Optional dynamic loader for stock `/vendor/lib64/libmialgoengine_custom.so`
class CustomizationAdapter {
  public:
    static CustomizationAdapter& load();
    bool isLoaded() const { return mInstance != nullptr; }
    void* getPrunerCustomization() const;
    void* getSessionCustomization() const;

  private:
    CustomizationAdapter();
    void* mHandle = nullptr;
    void* mInstance = nullptr;
};

// ---------------------------------------------------------------------------
// PipelinePruner
// ---------------------------------------------------------------------------
class MiaNode;
class Pipeline;

class PipelinePruner {
  public:
    PipelinePruner(const std::map<std::string, std::shared_ptr<MiaNode>>& nodeMap,
                   const PipelineInfo& rawPipeline,
                   const std::map<std::string, PipelineInfo>& featurePipelines,
                   bool isPreview);

    int32_t rebuildLinks(const MiaParams& params,
                         PipelineInfo& outPipeline,
                         uint32_t opMode,
                         const std::vector<MiaFrameInfo>& frameInfos,
                         std::string& outCacheKey);

    void setDisableNodeMask(uint32_t mask) { mDisableNodeMask = mask; }

    static void pipelinePortPrune(const std::map<std::string, std::set<DisablePort>>& disablePorts,
                                  PipelineInfo& pipeline);
    static void pipelineNodePrune(const std::map<std::string, std::vector<ThroughPath>>& throughPaths,
                                  const std::set<std::string>& deleteNodes,
                                  PipelineInfo& pipeline);
    static bool checkPipelineLink(const PipelineInfo& pipeline);

  private:
    void lookForDisableNodes(const MiaParams& params, std::vector<std::string>& disableNodes);
    static void insertInplaceMemcpyBridges(PipelineInfo& pipeline);

    std::map<std::string, std::shared_ptr<MiaNode>> mNodeMap;
    PipelineInfo mRawPipeline;
    std::map<std::string, PipelineInfo> mFeaturePipelines;
    bool mIsPreview = false;
    uint32_t mDisableNodeMask = 0;
    std::mutex mCacheMutex;
    std::map<std::string, PipelineInfo> mTopologyCache;
};

// ---------------------------------------------------------------------------
// MiaNode & Subclasses (VideoNode, SigframeNode, ConcurrencyNode, HalNode, OtherNode, VirtualNode)
// ---------------------------------------------------------------------------
class MiaNode : public std::enable_shared_from_this<MiaNode> {
  public:
    MiaNode(const NodeItem& item, std::weak_ptr<MiaOfflineSession> session, bool isPreview);
    virtual ~MiaNode();

    virtual int32_t init(MiaCreateParams* params);
    virtual int32_t preProcess(MiaPreProcParams* params);
    virtual int32_t postProcess();
    virtual bool isEnable(const MiaParams& params);
    virtual int32_t enqueueTask(std::shared_ptr<Pipeline> pipeline) = 0;
    virtual int32_t flush();
    virtual void returnDelayQueue() {}
    virtual std::string dumpState() const;
    virtual int32_t processTask() = 0;
    virtual void releasePipeline();
    virtual int32_t deInit();
    virtual void quickFinish(const std::string& pipelineName);
    virtual void startProcessTask();

    const std::string& getNodeName() const { return mNodeName; }
    const std::string& getInstanceName() const { return mInstanceName; }
    uint32_t getNodeMask() const { return mNodeMask; }
    std::shared_ptr<MiaOfflineSession> getSession() const { return mSession.lock(); }
    MiaNodeInterface getNodeInterface() { return buildNodeInterface(); }
    void setOutputFormat(const MiaFrameInfo& info) { mOutputFormat = info; }
    const MiaFrameInfo& getOutputFormat() const { return mOutputFormat; }
    void rmQuickFinishPipeline(const std::string& pipelineName);

  protected:
    MiaNodeInterface buildNodeInterface();
    int32_t executePluginOnPipeline(const std::shared_ptr<Pipeline>& pipeline);

    std::weak_ptr<MiaOfflineSession> mSession;
    uint32_t mNodeMask = 0;
    std::string mNodeName;
    std::string mInstanceName;
    int32_t mOperationMode = 3;
    bool mIsPreview = true;
    MiaFrameInfo mOutputFormat{};
    PluginWraper* mPluginWraper = nullptr;

    struct FrameOrderCmp {
        bool operator()(const std::pair<int32_t, std::shared_ptr<Pipeline>>& a,
                        const std::pair<int32_t, std::shared_ptr<Pipeline>>& b) const {
            return a.first > b.first;  // min-heap: lower frameNum processed first
        }
    };

    std::mutex mQueueMutex;
    std::condition_variable mFlushCv;
    std::priority_queue<std::pair<int32_t, std::shared_ptr<Pipeline>>,
                        std::vector<std::pair<int32_t, std::shared_ptr<Pipeline>>>,
                        FrameOrderCmp>
            mRequestQueue;
    bool mHaveThread = false;
    bool mInFlush = false;

    std::mutex mOrderMutex;
    std::condition_variable mOrderCv;
    int32_t mExpectingFrameNum = -1;

    std::mutex mQuickMutex;
    std::set<std::string> mQuickFinishedPipelines;
};

class VideoNode : public MiaNode {
  public:
    using MiaNode::MiaNode;
    ~VideoNode() override;
    int32_t enqueueTask(std::shared_ptr<Pipeline> pipeline) override;
    void returnDelayQueue() override;
    int32_t processTask() override;
    void releasePipeline() override;

    void setVideoStop(bool stop);
    void setFrameDelayNum(uint32_t delayNum);

  private:
    struct NotifyNextNodeInfo {
        int32_t result = 0;
        uint32_t frameNum = 0;
        int32_t nodeProcessInfo = 0;
    };

    bool mVideoStop = false;
    uint32_t mFrameDelayNum = 0;
    std::mutex mDelayQueueMutex;
    std::deque<std::shared_ptr<Pipeline>> mDelayPipelines;
    std::deque<NotifyNextNodeInfo> mDelayNotifies;
};

class StandardNode : public MiaNode {
  public:
    using MiaNode::MiaNode;
    int32_t enqueueTask(std::shared_ptr<Pipeline> pipeline) override;
    int32_t processTask() override;
};

class MiaNodeFactory {
  public:
    static std::shared_ptr<MiaNode> createNodeInstance(
            const NodeItem& item,
            std::weak_ptr<MiaOfflineSession> session,
            bool isPreview);
};

// ---------------------------------------------------------------------------
// Pipeline (Kahn in-degree DAG scheduler)
// ---------------------------------------------------------------------------
class Pipeline : public std::enable_shared_from_this<Pipeline> {
  public:
    using ResultCallback = std::function<void(MiaResultCbType, MiaResultCbInfo&)>;
    using NodeLookup = std::function<std::shared_ptr<MiaNode>(const std::string&)>;
    using RemoveCallback = std::function<void(const std::string&)>;

    Pipeline(std::string pipelineName,
             uint32_t frameNum,
             int64_t timestamp,
             const PipelineInfo& prunedInfo,
             MiaParams params,
             bool isRealtime,
             NodeLookup nodeLookup,
             ResultCallback resultCb,
             RemoveCallback removeCb);
    ~Pipeline();

    void start();
    void enqueueSourceImage(uint32_t portId, std::shared_ptr<MiaImage> img);
    std::shared_ptr<MiaImage> getSourceImage(uint32_t portId, int32_t timeoutSec = 20);
    void enqueueSinkImage(uint32_t portId, std::shared_ptr<MiaImage> img);
    std::shared_ptr<MiaImage> getSinkImage(uint32_t portId);
    void enqueueOutputImage(const std::string& nodeInst,
                            int32_t portId,
                            std::shared_ptr<MiaImage> img);
    std::shared_ptr<MiaImage> getOutputImage(const std::string& nodeInst,
                                             int32_t portId,
                                             int32_t timeoutSec = 20);
    void notifyNextNode(const std::string& nodeInst, int32_t result, int32_t nodeProcInfo);
    void flush();
    void quickFinish();

    const std::string& getName() const { return mPipelineName; }
    uint32_t getFrameNum() const { return mFrameNum; }
    int64_t getTimestamp() const { return mTimestamp; }
    const MiaParams& getParams() const { return mParams; }
    bool isFlushed() const { return mFlushed.load(std::memory_order_acquire); }

  private:
    struct ThreadSafeImageList {
        std::mutex mutex;
        std::condition_variable cv;
        std::deque<std::shared_ptr<MiaImage>> items;
        bool flushed = false;

        void push(std::shared_ptr<MiaImage> img);
        std::shared_ptr<MiaImage> waitAndPop(int32_t timeoutSec);
        void flush();
    };

    void postProcess(const std::string& nodeInst);
    void finishPipelineIfDrained();

    std::string mPipelineName;
    uint32_t mFrameNum = 0;
    int64_t mTimestamp = 0;
    PipelineInfo mPrunedInfo;
    MiaParams mParams;
    bool mIsRealtime = false;
    double mStartCpuMs = 0.0;

    NodeLookup mNodeLookup;
    ResultCallback mResultCb;
    RemoveCallback mRemoveCb;

    std::mutex mGraphMutex;
    std::map<std::string, int32_t> mInDegree;
    std::map<std::string, std::vector<size_t>> mInLinks;
    std::map<std::string, std::vector<size_t>> mOutLinks;

    std::recursive_mutex mRunMutex;
    int32_t mProcessNodeNum = 0;
    std::set<std::string> mRunningNodes;

    std::atomic<bool> mError{false};
    std::atomic<bool> mFlushed{false};
    std::atomic<bool> mErrorCbSent{false};
    std::atomic<bool> mRemoved{false};

    std::mutex mSourceMutex;
    std::map<uint32_t, std::unique_ptr<ThreadSafeImageList>> mSourceQueues;

    std::mutex mSinkMutex;
    std::map<uint32_t, std::shared_ptr<MiaImage>> mSinkImages;

    std::mutex mBufferSpaceMutex;
    std::map<std::string, std::map<int32_t, std::unique_ptr<ThreadSafeImageList>>> mBufferSpace;
};

}  // namespace mialgo2
