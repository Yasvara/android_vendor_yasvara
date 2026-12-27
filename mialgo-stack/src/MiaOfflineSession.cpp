// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "YasvaraMialgoSession"

#include "mialgo_internal.h"

#include <atomic>
#include <cstdio>
#include <sstream>

#include <cutils/properties.h>
#include <log/log.h>

namespace mialgo2 {

// ---------------------------------------------------------------------------
// ThreadPool & ThreadPoolManager & FairLock
// ---------------------------------------------------------------------------
ThreadPool::ThreadPool(size_t numThreads) {
    if (numThreads == 0) numThreads = 1;
    mWorkers.reserve(numThreads);
    for (size_t i = 0; i < numThreads; ++i) {
        mWorkers.emplace_back([this]() {
            while (true) {
                std::function<void()> task;
                {
                    std::unique_lock<std::mutex> lk(mMutex);
                    mCv.wait(lk, [this]() { return mStop || !mTasks.empty(); });
                    if (mStop && mTasks.empty()) return;
                    task = std::move(mTasks.front());
                    mTasks.pop_front();
                }
                if (task) task();
            }
        });
    }
}

ThreadPool::~ThreadPool() {
    stop();
}

void ThreadPool::enqueue(std::function<void()> task) {
    {
        std::lock_guard<std::mutex> lk(mMutex);
        if (mStop) return;
        mTasks.push_back(std::move(task));
    }
    mCv.notify_one();
}

void ThreadPool::stop() {
    {
        std::lock_guard<std::mutex> lk(mMutex);
        if (mStop) return;
        mStop = true;
    }
    mCv.notify_all();
    for (auto& t : mWorkers) {
        if (t.joinable()) t.join();
    }
    mWorkers.clear();
}

ThreadPoolManager& ThreadPoolManager::getInstance() {
    static ThreadPoolManager sInst;
    return sInst;
}

ThreadPoolManager::ThreadPoolManager() : mCapturePool(4), mRealtimePool(2) {}

void ThreadPoolManager::enqueue(int poolIdx, std::function<void()> task) {
    if (poolIdx == 0) {
        mCapturePool.enqueue(std::move(task));
    } else {
        mRealtimePool.enqueue(std::move(task));
    }
}

void FairLock::lock() {
    const auto self = std::this_thread::get_id();
    std::unique_lock<std::mutex> lk(mMutex);
    mQueue.push_back(self);
    mCv.wait(lk, [this, self]() { return !mLocked && mQueue.front() == self; });
    mLocked = true;
    mQueue.pop_front();
}

void FairLock::unlock() {
    {
        std::lock_guard<std::mutex> lk(mMutex);
        mLocked = false;
    }
    mCv.notify_all();
}

// ---------------------------------------------------------------------------
// MiaOfflineSession::Impl
// ---------------------------------------------------------------------------
struct MiaOfflineSession::Impl {
    std::string sessionName;
    int32_t state = 5;  // 0=Create, 1=Init, 2=PreProcess, 3=Process, 4=Flush, 5=Ctor
    bool isRealtime = true;
    bool active = true;
    bool flushing = false;
    int32_t maxBufQDepth = 30;
    double createTimeMs = 0.0;

    SessionCallback* sessionCb = nullptr;
    void* frameCbCookie = nullptr;
    std::vector<MiaFrameInfo> inputFormats;
    std::vector<MiaFrameInfo> outputFormats;

    PipelineInfo rawPipeline;
    std::map<std::string, PipelineInfo> featurePipelines;
    std::shared_ptr<PipelinePruner> pruner;

    std::shared_mutex nodeMapMutex;
    std::map<std::string, std::shared_ptr<MiaNode>> nodeMap;

    std::mutex activePipelinesMutex;
    std::map<std::string, std::shared_ptr<Pipeline>> activePipelines;
    std::mutex flushMutex;
    std::condition_variable flushCv;

    std::atomic<int32_t> totalTasks{0};
    std::atomic<int32_t> doneTasks{0};
    std::atomic<uint64_t> seqNum{1};

    // Per-format BufferQueueWrapper pool & VA -> (image, owning queue) registry
    struct TrackedImage {
        std::shared_ptr<MiaImage> image;
        std::shared_ptr<BufferQueueWrapper> pool;
    };
    std::mutex poolMutex;
    std::vector<std::shared_ptr<BufferQueueWrapper>> bufferPools;
    std::map<uint8_t*, TrackedImage> trackedImages;

    std::shared_ptr<BufferQueueWrapper> getOrCreatePoolLocked(const MiaFrameInfo& fmt,
                                                              int32_t bufferType,
                                                              uint32_t initialCount) {
        for (auto& q : bufferPools) {
            if (q && q->isMatch(fmt, bufferType)) {
                return q;
            }
        }
        auto q = std::make_shared<BufferQueueWrapper>(
                fmt, bufferType, static_cast<uint32_t>(std::max(1, maxBufQDepth)), isRealtime);
        if (q->initialize(std::max(1u, initialCount)) != MIAS_OK) {
            return nullptr;
        }
        bufferPools.push_back(q);
        return q;
    }

    MiaFrameInfo resolveFormatForPort(uint32_t portId, const MiaFrameInfo& preferredFmt) const {
        if (preferredFmt.format != 0 && (preferredFmt.width > 0 || preferredFmt.blobSize > 0)) {
            return preferredFmt;
        }
        if (portId < outputFormats.size()) {
            return outputFormats[portId];
        }
        if (!outputFormats.empty()) {
            return outputFormats[0];
        }
        return preferredFmt;
    }

    void onResult(MiaResultCbType type, MiaResultCbInfo& info) {
        if (type == MiaResultCbType::kTaskDone) {
            doneTasks.fetch_add(1, std::memory_order_acq_rel);
        }
        if (sessionCb) {
            sessionCb->onSessionCallback(type, info);
        }
    }

    void onPipelineRemoved(const std::string& key) {
        {
            std::lock_guard<std::mutex> lk(activePipelinesMutex);
            activePipelines.erase(key);
        }
        flushCv.notify_all();
    }
};

// ---------------------------------------------------------------------------
// MiaOfflineSession (exact 13-slot vtable ABI)
// ---------------------------------------------------------------------------
MiaOfflineSession::MiaOfflineSession(std::string name) : mImpl(std::make_unique<Impl>()) {
    mImpl->sessionName = std::move(name);
    mImpl->createTimeMs = MiaUtil::nowCpuMSec();
    mImpl->maxBufQDepth =
            property_get_int32("persist.vendor.camera.algoEngine.maxBufQDepth", 30);
    MPluginModule::getInstance().loadPluginShardObject("default");
    MPluginModule::getInstance().loadPluginProvider("stageOne");
    ALOGI("MiaOfflineSession(%s) constructed (maxBufQDepth=%d)",
          mImpl->sessionName.c_str(), mImpl->maxBufQDepth);
}

MiaOfflineSession::~MiaOfflineSession() {
    close();
}

int MiaOfflineSession::open(MiaCreateParams* params) {
    mImpl->state = 0;
    if (!params) return MIAS_INVALID_PARAM;

    if (params->mode == 0) {
        mImpl->isRealtime = false;
        MPluginModule::getInstance().loadPluginShardObject("capture");
        MPluginModule::getInstance().loadPluginProvider("stageTwo");
    }

    mImpl->state = 1;
    if (params->inputFormats.empty() || params->outputFormats.empty() ||
        !params->sessionCb || !params->frameCbCookie) {
        ALOGW("MiaOfflineSession::open(%s): invalid create params",
              mImpl->sessionName.c_str());
        return MIAS_INVALID_PARAM;
    }

    mImpl->sessionCb = params->sessionCb;
    mImpl->frameCbCookie = params->frameCbCookie;
    mImpl->inputFormats = params->inputFormats;
    mImpl->outputFormats = params->outputFormats;

    // Load pipeline topology JSON if provided
    if (!params->pipelineJsonPath.empty()) {
        std::string jsonText;
        if (MJsonUtils::readFile(params->pipelineJsonPath, jsonText)) {
            MJsonUtils::parseJson2Struct(jsonText, mImpl->rawPipeline);
        }
    }

    // Instantiate & initialize all nodes
    {
        std::unique_lock<std::shared_mutex> lk(mImpl->nodeMapMutex);
        for (const auto& [instName, item] : mImpl->rawPipeline.nodes) {
            auto node = MiaNodeFactory::createNodeInstance(
                    item, weak_from_this(), mImpl->isRealtime);
            node->init(params);
            mImpl->nodeMap[instName] = std::move(node);
        }
        mImpl->pruner = std::make_shared<PipelinePruner>(
                mImpl->nodeMap, mImpl->rawPipeline, mImpl->featurePipelines, mImpl->isRealtime);
    }

    // Ensure QCOM customization adapter is initialized if stock custom .so is present
    (void)CustomizationAdapter::load();

    ALOGI("MiaOfflineSession::open(%s) OK (nodes=%zu)",
          mImpl->sessionName.c_str(), mImpl->nodeMap.size());
    return MIAS_OK;
}

int MiaOfflineSession::preProcess(MiaPreProcParams* params) {
    mImpl->state = 2;
    if (!params || !mImpl->pruner) return MIAS_INVALID_PARAM;

    std::shared_lock<std::shared_mutex> lk(mImpl->nodeMapMutex);
    for (auto& [name, node] : mImpl->nodeMap) {
        if (node) node->preProcess(params);
    }
    return MIAS_OK;
}

int MiaOfflineSession::process(MiaProcessParams* params) {
    mImpl->state = 3;
    if (!params) return MIAS_INVALID_PARAM;

    const uint64_t seq = mImpl->seqNum.fetch_add(1, std::memory_order_relaxed);
    std::string key = params->pipelineName.empty()
                              ? (mImpl->sessionName + "_" + std::to_string(seq))
                              : (params->pipelineName + "_" + std::to_string(seq));

    MiaParams miaParams{};
    miaParams.pipelineKey = key;
    miaParams.appMeta = params->appMeta;
    miaParams.physMeta = params->physMeta;

    PipelineInfo pruned = mImpl->rawPipeline;
    if (mImpl->pruner) {
        std::string cacheKey;
        mImpl->pruner->rebuildLinks(miaParams, pruned, 0, mImpl->outputFormats, cacheKey);
    }

    auto weakSelf = weak_from_this();
    auto pipeline = std::make_shared<Pipeline>(
            key,
            params->frameNum,
            params->timeStamp,
            pruned,
            std::move(miaParams),
            mImpl->isRealtime,
            [weakSelf](const std::string& inst) -> std::shared_ptr<MiaNode> {
                auto s = weakSelf.lock();
                if (!s) return nullptr;
                std::shared_lock<std::shared_mutex> lk(s->mImpl->nodeMapMutex);
                auto it = s->mImpl->nodeMap.find(inst);
                return (it != s->mImpl->nodeMap.end()) ? it->second : nullptr;
            },
            [weakSelf](MiaResultCbType t, MiaResultCbInfo& info) {
                if (auto s = weakSelf.lock()) s->mImpl->onResult(t, info);
            },
            [weakSelf](const std::string& k) {
                if (auto s = weakSelf.lock()) s->mImpl->onPipelineRemoved(k);
            });

    for (const auto& inFrame : params->inputFrames) {
        auto img = std::make_shared<MiaImage>(inFrame, MiaImageType::kSource, mImpl->isRealtime);
        pipeline->enqueueSourceImage(inFrame.portId, std::move(img));
    }
    for (const auto& outFrame : params->outputFrames) {
        auto img = std::make_shared<MiaImage>(outFrame, MiaImageType::kSink, mImpl->isRealtime);
        pipeline->enqueueSinkImage(outFrame.portId, std::move(img));
    }

    {
        std::lock_guard<std::mutex> lk(mImpl->activePipelinesMutex);
        mImpl->activePipelines[key] = pipeline;
    }
    mImpl->totalTasks.fetch_add(1, std::memory_order_acq_rel);

    pipeline->start();
    return MIAS_OK;
}

int MiaOfflineSession::postProcess() {
    std::shared_lock<std::shared_mutex> lk(mImpl->nodeMapMutex);
    for (auto& [name, node] : mImpl->nodeMap) {
        (void)name;
        if (node) node->postProcess();
    }
    return MIAS_OK;
}

int MiaOfflineSession::preFlush() {
    mImpl->flushing = true;
    std::vector<std::shared_ptr<Pipeline>> snapshot;
    {
        std::lock_guard<std::mutex> lk(mImpl->activePipelinesMutex);
        for (auto& [k, p] : mImpl->activePipelines) {
            if (p) snapshot.push_back(p);
        }
    }
    for (auto& p : snapshot) p->flush();
    return MIAS_OK;
}

void MiaOfflineSession::setActiveState(bool active) {
    mImpl->active = active;
}

int MiaOfflineSession::flush() {
    mImpl->state = 4;
    preFlush();

    {
        std::shared_lock<std::shared_mutex> lk(mImpl->nodeMapMutex);
        for (auto& [name, node] : mImpl->nodeMap) {
            if (node) node->flush();
        }
    }

    {
        std::unique_lock<std::mutex> lk(mImpl->flushMutex);
        mImpl->flushCv.wait_for(lk, std::chrono::seconds(10), [this]() {
            std::lock_guard<std::mutex> plk(mImpl->activePipelinesMutex);
            return mImpl->activePipelines.empty();
        });
    }

    mImpl->flushing = false;
    return MIAS_OK;
}

int MiaOfflineSession::quickFinish(std::string pipelineName) {
    std::shared_ptr<Pipeline> target;
    {
        std::lock_guard<std::mutex> lk(mImpl->activePipelinesMutex);
        for (auto& [k, p] : mImpl->activePipelines) {
            if (k.compare(0, pipelineName.size(), pipelineName) == 0) {
                target = p;
                break;
            }
        }
    }
    if (!target) return 1;
    const int poolIdx = mImpl->isRealtime ? 1 : 0;
    ThreadPoolManager::getInstance().enqueue(poolIdx, [target]() {
        target->quickFinish();
    });
    return 2;
}

int MiaOfflineSession::close() {
    flush();
    {
        std::lock_guard<std::mutex> lk(mImpl->poolMutex);
        mImpl->trackedImages.clear();
        for (auto& q : mImpl->bufferPools) {
            if (q) q->destroy();
        }
        mImpl->bufferPools.clear();
    }
    std::map<std::string, std::shared_ptr<MiaNode>> nodes;
    {
        std::unique_lock<std::shared_mutex> lk(mImpl->nodeMapMutex);
        nodes.swap(mImpl->nodeMap);
        mImpl->pruner.reset();
    }
    for (auto& [name, node] : nodes) {
        if (node) node->deInit();
    }
    return MIAS_OK;
}

void MiaOfflineSession::dispatchNodeMessage(MiaResultCbType type, MiaResultCbInfo& info) {
    mImpl->onResult(type, info);
}

bool MiaOfflineSession::requestOutputBuffer(uint32_t portId,
                                            uint32_t count,
                                            const MiaFrameInfo& preferredFmt,
                                            MiaFrame* outFrame) {
    const MiaFrameInfo fmt = mImpl->resolveFormatForPort(portId, preferredFmt);
    if (fmt.format == 0) return false;

    std::shared_ptr<BufferQueueWrapper> pool;
    {
        std::lock_guard<std::mutex> lk(mImpl->poolMutex);
        pool = mImpl->getOrCreatePoolLocked(fmt, /*bufferType=*/1, std::max(1u, count));
    }
    if (!pool) return false;

    auto img = pool->dequeueBuffer(/*timeoutSec=*/5);
    if (!img) return false;
    img->increaseUseCount();

    uint8_t* baseAddr = img->getAddr(0);
    if (baseAddr) {
        std::lock_guard<std::mutex> lk(mImpl->poolMutex);
        mImpl->trackedImages[baseAddr] = Impl::TrackedImage{img, pool};
    }

    if (outFrame) {
        outFrame->format = img->getFormat();
        outFrame->portId = portId;
        for (int p = 0; p < 3; ++p) {
            outFrame->fd[p] = img->getFd(p);
            outFrame->pAddr[p] = img->getAddr(p);
        }
    }
    return true;
}

void MiaOfflineSession::preRequestOutputBuffer(uint32_t portId,
                                               uint32_t count,
                                               const MiaFrameInfo& preferredFmt) {
    const MiaFrameInfo fmt = mImpl->resolveFormatForPort(portId, preferredFmt);
    if (fmt.format == 0 || count == 0) return;

    std::lock_guard<std::mutex> lk(mImpl->poolMutex);
    (void)mImpl->getOrCreatePoolLocked(fmt, /*bufferType=*/1, count);
}

bool MiaOfflineSession::updateTrackedImageRefCount(uint8_t* addr, bool increment) {
    if (!addr) return false;
    std::shared_ptr<MiaImage> img;
    std::shared_ptr<BufferQueueWrapper> pool;
    bool shouldRecycle = false;

    {
        std::lock_guard<std::mutex> lk(mImpl->poolMutex);
        auto it = mImpl->trackedImages.find(addr);
        if (it == mImpl->trackedImages.end()) return false;
        img = it->second.image;
        pool = it->second.pool;
        if (increment) {
            img->increaseUseCount();
        } else {
            if (img->decreaseUseCount() <= 0) {
                shouldRecycle = true;
                mImpl->trackedImages.erase(it);
            }
        }
    }

    if (shouldRecycle && pool && img) {
        pool->enqueueBuffer(std::move(img));
    }
    return true;
}

bool MiaOfflineSession::getTuningBuffer(uint32_t portId, int64_t timestamp, MiaFrame* outFrame) {
    if (!outFrame) return false;
    MiaFrameInfo tuningFmt{};
    tuningFmt.format = 0x21;  // BLOB
    tuningFmt.blobSize = 4096;
    if (!requestOutputBuffer(portId, 1, tuningFmt, outFrame)) {
        return false;
    }
    outFrame->timeStamp = timestamp;
    return true;
}

void MiaOfflineSession::releaseNodeOutputAndNotify(const std::string& nodeInst, int32_t portId) {
    ALOGV("MiaOfflineSession(%s): releaseNodeOutputAndNotify(%s, port=%d)",
          mImpl->sessionName.c_str(), nodeInst.c_str(), portId);
}

std::string MiaOfflineSession::dump(bool /*arg1*/, bool /*pretty*/) {
    std::ostringstream oss;
    oss << "{\"session\":\"" << mImpl->sessionName
        << "\",\"state\":" << mImpl->state
        << ",\"totalTasks\":" << mImpl->totalTasks.load()
        << ",\"doneTasks\":" << mImpl->doneTasks.load() << "}";
    return oss.str();
}

void MiaOfflineSession::dumpMiviInfo() {
    ALOGI("MiaOfflineSession::dumpMiviInfo: %s", dump(false, false).c_str());
}

}  // namespace mialgo2

namespace {
std::mutex gAlgoInfoMutex;
std::string gAlgoInfo;
}  // namespace

__attribute__((visibility("default")))
std::shared_ptr<mialgo2::MiaOfflineSession> getMiaOfflineSessionInstance(std::string name) {
    return std::make_shared<mialgo2::MiaOfflineSession>(std::move(name));
}

__attribute__((visibility("default")))
void setAlgoInfo(const std::string& info) {
    std::lock_guard<std::mutex> lk(gAlgoInfoMutex);
    gAlgoInfo = info;
}

__attribute__((visibility("default")))
void dumpAlgoInfo(int fd) {
    std::lock_guard<std::mutex> lk(gAlgoInfoMutex);
    if (fd >= 0 && !gAlgoInfo.empty()) {
        dprintf(fd, "%s\n", gAlgoInfo.c_str());
    }
}
