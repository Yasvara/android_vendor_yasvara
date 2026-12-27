// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "YasvaraMialgoPipeline"

#include "mialgo_internal.h"

#include <chrono>

#include <log/log.h>

namespace mialgo2 {

// ---------------------------------------------------------------------------
// ThreadSafeImageList (CLOCK_MONOTONIC bounded wait)
// ---------------------------------------------------------------------------
void Pipeline::ThreadSafeImageList::push(std::shared_ptr<MiaImage> img) {
    {
        std::lock_guard<std::mutex> lk(mutex);
        if (flushed) return;
        items.push_back(std::move(img));
    }
    cv.notify_one();
}

std::shared_ptr<MiaImage> Pipeline::ThreadSafeImageList::waitAndPop(int32_t timeoutSec) {
    std::unique_lock<std::mutex> lk(mutex);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSec);
    cv.wait_until(lk, deadline, [this]() { return !items.empty() || flushed; });
    if (items.empty()) return nullptr;
    auto img = std::move(items.front());
    items.pop_front();
    return img;
}

void Pipeline::ThreadSafeImageList::flush() {
    {
        std::lock_guard<std::mutex> lk(mutex);
        flushed = true;
    }
    cv.notify_all();
}

// ---------------------------------------------------------------------------
// Pipeline (Kahn in-degree DAG scheduler)
// ---------------------------------------------------------------------------
Pipeline::Pipeline(std::string pipelineName,
                   uint32_t frameNum,
                   int64_t timestamp,
                   const PipelineInfo& prunedInfo,
                   MiaParams params,
                   bool isRealtime,
                   NodeLookup nodeLookup,
                   ResultCallback resultCb,
                   RemoveCallback removeCb)
    : mPipelineName(std::move(pipelineName)),
      mFrameNum(frameNum),
      mTimestamp(timestamp),
      mPrunedInfo(prunedInfo),
      mParams(std::move(params)),
      mIsRealtime(isRealtime),
      mStartCpuMs(MiaUtil::nowCpuMSec()),
      mNodeLookup(std::move(nodeLookup)),
      mResultCb(std::move(resultCb)),
      mRemoveCb(std::move(removeCb)) {}

Pipeline::~Pipeline() {
    if (mResultCb) {
        MiaResultCbInfo info{};
        info.frameNum = mFrameNum;
        info.timeStamp = mTimestamp;
        info.status = mError.load(std::memory_order_acquire) ? MIAS_FAIL : MIAS_OK;
        info.pipelineName = mPipelineName;
        mResultCb(MiaResultCbType::kTaskDone, info);
    }
}

void Pipeline::enqueueSourceImage(uint32_t portId, std::shared_ptr<MiaImage> img) {
    std::lock_guard<std::mutex> lk(mSourceMutex);
    auto& q = mSourceQueues[portId];
    if (!q) q = std::make_unique<ThreadSafeImageList>();
    q->push(std::move(img));
}

std::shared_ptr<MiaImage> Pipeline::getSourceImage(uint32_t portId, int32_t timeoutSec) {
    ThreadSafeImageList* q = nullptr;
    {
        std::lock_guard<std::mutex> lk(mSourceMutex);
        auto& slot = mSourceQueues[portId];
        if (!slot) slot = std::make_unique<ThreadSafeImageList>();
        q = slot.get();
    }
    return q->waitAndPop(timeoutSec);
}

void Pipeline::enqueueSinkImage(uint32_t portId, std::shared_ptr<MiaImage> img) {
    std::lock_guard<std::mutex> lk(mSinkMutex);
    mSinkImages[portId] = std::move(img);
}

std::shared_ptr<MiaImage> Pipeline::getSinkImage(uint32_t portId) {
    std::lock_guard<std::mutex> lk(mSinkMutex);
    auto it = mSinkImages.find(portId);
    return (it != mSinkImages.end()) ? it->second : nullptr;
}

void Pipeline::enqueueOutputImage(const std::string& nodeInst,
                                  int32_t portId,
                                  std::shared_ptr<MiaImage> img) {
    std::lock_guard<std::mutex> lk(mBufferSpaceMutex);
    auto& q = mBufferSpace[nodeInst][portId];
    if (!q) q = std::make_unique<ThreadSafeImageList>();
    q->push(std::move(img));
}

std::shared_ptr<MiaImage> Pipeline::getOutputImage(const std::string& nodeInst,
                                                   int32_t portId,
                                                   int32_t timeoutSec) {
    ThreadSafeImageList* q = nullptr;
    {
        std::lock_guard<std::mutex> lk(mBufferSpaceMutex);
        auto& slot = mBufferSpace[nodeInst][portId];
        if (!slot) slot = std::make_unique<ThreadSafeImageList>();
        q = slot.get();
    }
    return q->waitAndPop(timeoutSec);
}

void Pipeline::start() {
    if (mFlushed.load(std::memory_order_acquire)) {
        finishPipelineIfDrained();
        return;
    }

    std::set<std::string> sourceEntryNodes;
    std::vector<std::pair<uint32_t, uint32_t>> directPassthroughs;
    {
        std::lock_guard<std::mutex> lk(mGraphMutex);
        mInDegree.clear();
        mInLinks.clear();
        mOutLinks.clear();

        for (size_t i = 0; i < mPrunedInfo.links.size(); ++i) {
            const auto& link = mPrunedInfo.links[i];
            if (link.linkType == LinkType::kSource) {
                if (link.dstNodeInstance.find("SinkBuffer") != std::string::npos) {
                    directPassthroughs.emplace_back(
                            static_cast<uint32_t>(link.srcPortId),
                            static_cast<uint32_t>(link.dstPortId));
                } else {
                    mInLinks[link.dstNodeInstance].push_back(i);
                    mInDegree.emplace(link.dstNodeInstance, 0);
                    sourceEntryNodes.insert(link.dstNodeInstance);
                }
            } else if (link.linkType == LinkType::kNodeToNode) {
                mOutLinks[link.srcNodeInstance].push_back(i);
                mInLinks[link.dstNodeInstance].push_back(i);
                mInDegree[link.dstNodeInstance] += 1;
            } else if (link.linkType == LinkType::kSink) {
                mOutLinks[link.srcNodeInstance].push_back(i);
            }
        }
    }

    // Handle direct SourceBuffer -> SinkBuffer passthrough when all intermediate nodes are pruned
    for (const auto& [srcPort, dstPort] : directPassthroughs) {
        auto srcImg = getSourceImage(srcPort, 0);
        auto dstImg = getSinkImage(dstPort);
        if (srcImg && dstImg) {
            MiaFrame srcF{};
            srcF.format = srcImg->getFormat();
            for (int p = 0; p < 3; ++p) srcF.pAddr[p] = srcImg->getAddr(p);
            MiaFrame dstF{};
            dstF.format = dstImg->getFormat();
            for (int p = 0; p < 3; ++p) dstF.pAddr[p] = dstImg->getAddr(p);
            (void)MiaUtil::copyFrame(&srcF, &dstF);
        }
    }

    std::vector<std::string> ready;
    {
        std::lock_guard<std::mutex> lk(mGraphMutex);
        for (const auto& n : sourceEntryNodes) {
            if (mInDegree[n] == 0) ready.push_back(n);
        }
    }

    if (ready.empty()) {
        finishPipelineIfDrained();
        return;
    }

    std::lock_guard<std::recursive_mutex> runLk(mRunMutex);
    for (const auto& n : ready) {
        postProcess(n);
    }
}

void Pipeline::postProcess(const std::string& nodeInst) {
    std::lock_guard<std::recursive_mutex> lk(mRunMutex);
    if (!mRunningNodes.insert(nodeInst).second) return;

    auto node = mNodeLookup ? mNodeLookup(nodeInst) : nullptr;
    if (!node) {
        mRunningNodes.erase(nodeInst);
        finishPipelineIfDrained();
        return;
    }
    ++mProcessNodeNum;
    node->enqueueTask(shared_from_this());
}

void Pipeline::notifyNextNode(const std::string& nodeInst, int32_t result, int32_t nodeProcInfo) {
    if (auto node = mNodeLookup ? mNodeLookup(nodeInst) : nullptr) {
        node->rmQuickFinishPipeline(mPipelineName);
    }

    const bool abnormal = (result != MIAS_OK || nodeProcInfo != 0 ||
                           mError.load(std::memory_order_acquire) ||
                           mFlushed.load(std::memory_order_acquire));

    if (abnormal) {
        if (!mErrorCbSent.exchange(true, std::memory_order_acq_rel)) {
            mError.store(true, std::memory_order_release);
            if (mResultCb) {
                MiaResultCbInfo errInfo{};
                errInfo.frameNum = mFrameNum;
                errInfo.timeStamp = mTimestamp;
                errInfo.status = result != MIAS_OK ? result : MIAS_FAIL;
                errInfo.pipelineName = mPipelineName;
                mResultCb(MiaResultCbType::kError, errInfo);
            }
            quickFinish();
        }
    } else {
        std::vector<std::string> nextReady;
        {
            std::lock_guard<std::mutex> lk(mGraphMutex);
            auto it = mOutLinks.find(nodeInst);
            if (it != mOutLinks.end()) {
                for (size_t linkIdx : it->second) {
                    const auto& link = mPrunedInfo.links[linkIdx];
                    if (link.linkType == LinkType::kNodeToNode) {
                        int32_t& deg = mInDegree[link.dstNodeInstance];
                        if (deg > 0) --deg;
                        if (deg == 0) {
                            nextReady.push_back(link.dstNodeInstance);
                        }
                    }
                }
            }
        }
        std::lock_guard<std::recursive_mutex> runLk(mRunMutex);
        for (const auto& dst : nextReady) {
            postProcess(dst);
        }
    }

    std::lock_guard<std::recursive_mutex> runLk(mRunMutex);
    mRunningNodes.erase(nodeInst);
    if (mProcessNodeNum > 0) --mProcessNodeNum;
    if (mProcessNodeNum == 0 && mRunningNodes.empty()) {
        finishPipelineIfDrained();
    }
}

void Pipeline::flush() {
    mFlushed.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(mSourceMutex);
        for (auto& [port, q] : mSourceQueues) {
            if (q) q->flush();
        }
    }
    {
        std::lock_guard<std::mutex> lk(mBufferSpaceMutex);
        for (auto& [inst, portMap] : mBufferSpace) {
            for (auto& [port, q] : portMap) {
                if (q) q->flush();
            }
        }
    }
}

void Pipeline::quickFinish() {
    flush();
    std::vector<std::shared_ptr<MiaNode>> active;
    {
        std::lock_guard<std::recursive_mutex> lk(mRunMutex);
        for (const auto& name : mRunningNodes) {
            if (auto node = mNodeLookup ? mNodeLookup(name) : nullptr) {
                active.push_back(std::move(node));
            }
        }
    }
    for (auto& node : active) {
        node->quickFinish(mPipelineName);
    }
}

void Pipeline::finishPipelineIfDrained() {
    if (!mRemoved.exchange(true, std::memory_order_acq_rel)) {
        if (mRemoveCb) mRemoveCb(mPipelineName);
    }
}

}  // namespace mialgo2
