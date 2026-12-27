// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "YasvaraMialgoNode"

#include "mialgo_internal.h"

#include <chrono>
#include <cstdlib>

#include <log/log.h>

namespace mialgo2 {

namespace {

void cbSetOutputFormat(void* owner, MiaFrameInfo info) {
    if (auto* node = static_cast<MiaNode*>(owner)) {
        node->setOutputFormat(info);
    }
}

void cbSetResultBuffer(void* owner, uint32_t val) {
    auto* node = static_cast<MiaNode*>(owner);
    if (!node) return;
    // VideoNode bit 13 dispatch verified in MiaNode::setResultBuffer (0x155a24)
    if ((node->getNodeMask() >> 13) & 1u) {
        auto* vn = static_cast<VideoNode*>(node);
        if (val == 0) {
            vn->setVideoStop(true);
        } else {
            vn->setFrameDelayNum(val);
        }
    }
}

void cbReleaseableUnneedBuffer(void* owner, int /*port*/, int /*idx*/, void* info) {
    auto* node = static_cast<MiaNode*>(owner);
    if (!node || !info) return;
    if (auto session = node->getSession()) {
        auto* frame = static_cast<MiaFrame*>(info);
        if (frame->pAddr[0]) {
            session->updateTrackedImageRefCount(frame->pAddr[0], false);
        }
    }
}

void cbReleaseOutbufferAndTryNotifyNextNode(void* owner, int port) {
    auto* node = static_cast<MiaNode*>(owner);
    if (!node) return;
    if (auto session = node->getSession()) {
        session->releaseNodeOutputAndNotify(node->getInstanceName(), port);
    }
}

void cbSetMessageToMihal(void* owner, MiaResultCbType type, MiaResultCbInfo* info) {
    auto* node = static_cast<MiaNode*>(owner);
    if (!node || !info) return;
    if (auto session = node->getSession()) {
        session->dispatchNodeMessage(type, *info);
    }
}

void cbSetMetainfoToMihal(void* /*owner*/, char* meta) {
    if (meta && meta[0] != '\0') {
        setAlgoInfo(std::string(meta));
    }
}

void cbRequestOutputBuffer(void* owner, uint32_t port, uint32_t num, void* out) {
    auto* node = static_cast<MiaNode*>(owner);
    if (!node) return;
    if (auto session = node->getSession()) {
        session->requestOutputBuffer(port, num, node->getOutputFormat(),
                                     static_cast<MiaFrame*>(out));
    }
}

void cbPreRequestOutputBuffer(void* owner, uint32_t port, uint32_t num) {
    auto* node = static_cast<MiaNode*>(owner);
    if (!node) return;
    if (auto session = node->getSession()) {
        session->preRequestOutputBuffer(port, num, node->getOutputFormat());
    }
}

void cbGetTuningBufForPrivMeta(void* owner, uint32_t port, long ts, void* out) {
    auto* node = static_cast<MiaNode*>(owner);
    if (!node || !out) return;
    if (auto session = node->getSession()) {
        session->getTuningBuffer(port, static_cast<int64_t>(ts), static_cast<MiaFrame*>(out));
    }
}

void cbUpdateMiaImageRefCount(void* owner, uint8_t* addr, bool inc) {
    auto* node = static_cast<MiaNode*>(owner);
    if (!node || !addr) return;
    if (auto session = node->getSession()) {
        session->updateTrackedImageRefCount(addr, inc);
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// MiaNode
// ---------------------------------------------------------------------------
MiaNode::MiaNode(const NodeItem& item,
                 std::weak_ptr<MiaOfflineSession> session,
                 bool isPreview)
    : mSession(std::move(session)),
      mNodeMask(item.nodeMask),
      mNodeName(item.nodeName),
      mInstanceName(item.nodeInstance),
      mOperationMode(isPreview ? 3 : 0),
      mIsPreview(isPreview) {}

MiaNode::~MiaNode() {
    deInit();
}

MiaNodeInterface MiaNode::buildNodeInterface() {
    MiaNodeInterface iface{};
    iface.owner = this;
    iface.pSetOutputFormat = &cbSetOutputFormat;
    iface.pSetResultBuffer = &cbSetResultBuffer;
    iface.pReleaseableUnneedBuffer = &cbReleaseableUnneedBuffer;
    iface.pReleaseOutbufferAndTryNotifyNextNode = &cbReleaseOutbufferAndTryNotifyNextNode;
    iface.pSetMessageToMihal = &cbSetMessageToMihal;
    iface.pSetMetainfoToMihal = &cbSetMetainfoToMihal;
    iface.pRequestOutputBuffer = &cbRequestOutputBuffer;
    iface.pPreRequestOutputBuffer = &cbPreRequestOutputBuffer;
    iface.pGetTuningBufForPrivMeta = &cbGetTuningBufForPrivMeta;
    iface.pUpdateMiaImageRefCount = &cbUpdateMiaImageRefCount;
    return iface;
}

int32_t MiaNode::init(MiaCreateParams* params) {
    mPluginWraper = MPluginModule::getInstance().getPluginWraperByPluginName(mNodeName);
    if (!mPluginWraper) {
        ALOGW("MiaNode::init(%s): plugin '%s' not found (passthrough mode)",
              mInstanceName.c_str(), mNodeName.c_str());
        return MIAS_OK;
    }
    return mPluginWraper->initialize(params, buildNodeInterface());
}

int32_t MiaNode::preProcess(MiaPreProcParams* params) {
    if (mPluginWraper && params) {
        mPluginWraper->preProcess(params);
    }
    return MIAS_OK;
}

int32_t MiaNode::postProcess() {
    if (mPluginWraper) {
        return mPluginWraper->postProcess();
    }
    return MIAS_OK;
}

bool MiaNode::isEnable(const MiaParams& params) {
    if (!mPluginWraper) return true;
    return mPluginWraper->isEnabled(params);
}

int32_t MiaNode::flush() {
    {
        std::lock_guard<std::mutex> lk(mQueueMutex);
        mInFlush = true;
        while (!mRequestQueue.empty()) mRequestQueue.pop();
    }
    mOrderCv.notify_all();
    returnDelayQueue();
    if (mPluginWraper) {
        FlushRequestInfo info{-1, 1, 0, 0};
        mPluginWraper->flushRequest(&info);
        mPluginWraper->reset();
    }
    {
        std::lock_guard<std::mutex> lk(mQueueMutex);
        mInFlush = false;
    }
    return MIAS_OK;
}

std::string MiaNode::dumpState() const {
    return mInstanceName + " (" + mNodeName + ")";
}

void MiaNode::releasePipeline() {}

int32_t MiaNode::deInit() {
    if (mPluginWraper) {
        mPluginWraper->destroy();
        delete mPluginWraper;
        mPluginWraper = nullptr;
    }
    return MIAS_OK;
}

void MiaNode::quickFinish(const std::string& pipelineName) {
    std::lock_guard<std::mutex> lk(mQuickMutex);
    mQuickFinishedPipelines.insert(pipelineName);
}

void MiaNode::rmQuickFinishPipeline(const std::string& pipelineName) {
    std::lock_guard<std::mutex> lk(mQuickMutex);
    mQuickFinishedPipelines.erase(pipelineName);
}

void MiaNode::startProcessTask() {
    bool shouldLaunch = false;
    {
        std::lock_guard<std::mutex> lk(mQueueMutex);
        if (!mHaveThread && !mRequestQueue.empty()) {
            mHaveThread = true;
            shouldLaunch = true;
        }
    }
    if (!shouldLaunch) return;

    auto self = shared_from_this();
    const int poolIdx = mIsPreview ? 1 : 0;
    ThreadPoolManager::getInstance().enqueue(poolIdx, [self]() {
        self->processTask();
    });
}

int32_t MiaNode::executePluginOnPipeline(const std::shared_ptr<Pipeline>& pipeline) {
    if (!pipeline || pipeline->isFlushed()) return MIAS_OK;

    {
        std::lock_guard<std::mutex> qlk(mQuickMutex);
        if (mQuickFinishedPipelines.count(pipeline->getName()) > 0) {
            return MIAS_OK;
        }
    }

    // 300ms frame ordering wait (verified in MiaNode::processRequest @ 0x15cc5c)
    // Resets if |delta| > 50; drops late frames (fnum < mExpectingFrameNum).
    const int32_t fnum = static_cast<int32_t>(pipeline->getFrameNum());
    {
        std::unique_lock<std::mutex> lk(mOrderMutex);
        if (mExpectingFrameNum == -1 || std::abs(mExpectingFrameNum - fnum) > 50) {
            mExpectingFrameNum = fnum;
        } else if (fnum < mExpectingFrameNum) {
            ALOGW("MiaNode(%s): dropping late frame %d (expecting %d)",
                  mInstanceName.c_str(), fnum, mExpectingFrameNum);
            return MIAS_OK;
        }
        if (fnum > mExpectingFrameNum) {
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(300);
            mOrderCv.wait_until(lk, deadline, [this, fnum]() {
                return mInFlush || mExpectingFrameNum >= fnum;
            });
        }
        mExpectingFrameNum = fnum + 1;
    }
    mOrderCv.notify_all();

    int32_t rc = MIAS_OK;
    if (mPluginWraper) {
        ProcessRequestInfo req{};
        req.frameNum = pipeline->getFrameNum();
        req.timeStamp = pipeline->getTimestamp();
        req.isFirstFrame = true;
        req.pipelineName = pipeline->getName();
        req.appMeta = pipeline->getParams().appMeta;
        req.physMeta = pipeline->getParams().physMeta;
        rc = mPluginWraper->processRequestV1(&req);
    }
    return rc;
}

// ---------------------------------------------------------------------------
// StandardNode (OtherNode / SigframeNode / ConcurrencyNode / HalNode / VirtualNode)
// ---------------------------------------------------------------------------
int32_t StandardNode::enqueueTask(std::shared_ptr<Pipeline> pipeline) {
    if (!pipeline) return MIAS_INVALID_PARAM;
    {
        std::lock_guard<std::mutex> lk(mQueueMutex);
        mRequestQueue.emplace(static_cast<int32_t>(pipeline->getFrameNum()), std::move(pipeline));
    }
    startProcessTask();
    return MIAS_OK;
}

int32_t StandardNode::processTask() {
    while (true) {
        std::shared_ptr<Pipeline> pipeline;
        {
            std::lock_guard<std::mutex> lk(mQueueMutex);
            if (mRequestQueue.empty() || mInFlush) {
                mHaveThread = false;
                break;
            }
            pipeline = mRequestQueue.top().second;
            mRequestQueue.pop();
        }
        int32_t rc = executePluginOnPipeline(pipeline);
        if (pipeline) {
            pipeline->notifyNextNode(mInstanceName, rc, 0);
        }
    }
    return MIAS_OK;
}

// ---------------------------------------------------------------------------
// VideoNode (streaming delay queue specialization)
// ---------------------------------------------------------------------------
VideoNode::~VideoNode() {
    returnDelayQueue();
}

int32_t VideoNode::enqueueTask(std::shared_ptr<Pipeline> pipeline) {
    if (!pipeline) return MIAS_INVALID_PARAM;
    {
        std::lock_guard<std::mutex> lk(mQueueMutex);
        mRequestQueue.emplace(static_cast<int32_t>(pipeline->getFrameNum()), std::move(pipeline));
    }
    startProcessTask();
    return MIAS_OK;
}

void VideoNode::returnDelayQueue() {
    std::deque<std::shared_ptr<Pipeline>> drained;
    std::deque<NotifyNextNodeInfo> infos;
    {
        std::lock_guard<std::mutex> lk(mDelayQueueMutex);
        drained.swap(mDelayPipelines);
        infos.swap(mDelayNotifies);
    }
    for (size_t i = 0; i < drained.size(); ++i) {
        int32_t rc = (i < infos.size()) ? infos[i].result : 0;
        int32_t npi = (i < infos.size()) ? infos[i].nodeProcessInfo : 0;
        if (drained[i]) drained[i]->notifyNextNode(mInstanceName, rc, npi);
    }
}

int32_t VideoNode::processTask() {
    while (true) {
        std::shared_ptr<Pipeline> pipeline;
        {
            std::lock_guard<std::mutex> lk(mQueueMutex);
            if (mRequestQueue.empty() || mInFlush) {
                mHaveThread = false;
                break;
            }
            pipeline = mRequestQueue.top().second;
            mRequestQueue.pop();
        }
        int32_t rc = executePluginOnPipeline(pipeline);
        if (!pipeline) continue;

        std::shared_ptr<Pipeline> ready;
        NotifyNextNodeInfo readyInfo{};
        {
            std::lock_guard<std::mutex> lk(mDelayQueueMutex);
            if (mFrameDelayNum > 0 && !mVideoStop) {
                mDelayPipelines.push_back(pipeline);
                mDelayNotifies.push_back(NotifyNextNodeInfo{rc, pipeline->getFrameNum(), 0});
                if (mDelayPipelines.size() > mFrameDelayNum) {
                    ready = std::move(mDelayPipelines.front());
                    mDelayPipelines.pop_front();
                    readyInfo = mDelayNotifies.front();
                    mDelayNotifies.pop_front();
                }
            } else {
                ready = pipeline;
                readyInfo = NotifyNextNodeInfo{rc, pipeline->getFrameNum(), 0};
            }
        }
        if (ready) {
            ready->notifyNextNode(mInstanceName, readyInfo.result, readyInfo.nodeProcessInfo);
        }
    }
    return MIAS_OK;
}

void VideoNode::releasePipeline() {
    returnDelayQueue();
}

void VideoNode::setVideoStop(bool stop) {
    std::lock_guard<std::mutex> lk(mDelayQueueMutex);
    mVideoStop = stop;
}

void VideoNode::setFrameDelayNum(uint32_t delayNum) {
    std::lock_guard<std::mutex> lk(mDelayQueueMutex);
    mFrameDelayNum = delayNum;
}

// ---------------------------------------------------------------------------
// MiaNodeFactory
// ---------------------------------------------------------------------------
std::shared_ptr<MiaNode> MiaNodeFactory::createNodeInstance(
        const NodeItem& item,
        std::weak_ptr<MiaOfflineSession> session,
        bool isPreview) {
    if ((item.nodeMask >> 13) & 1u) {
        return std::make_shared<VideoNode>(item, std::move(session), isPreview);
    }
    return std::make_shared<StandardNode>(item, std::move(session), isPreview);
}

}  // namespace mialgo2
