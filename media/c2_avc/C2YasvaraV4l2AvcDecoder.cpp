/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
#define LOG_TAG "C2YasvaraV4l2Avc"

#include <C2AllocatorGralloc.h>
#include <C2ComponentFactory.h>
#include <C2Config.h>
#include <C2Debug.h>
#include <C2PlatformSupport.h>
#include <SimpleC2Component.h>
#include <SimpleC2Interface.h>
#include <cutils/native_handle.h>
#include <log/log.h>
#include <media/stagefright/foundation/MediaDefs.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>
#include <util/C2InterfaceHelper.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "yasvara_avc_ffi.h"

namespace android {
namespace {

constexpr char kComponentName[] = "c2.yasvara.avc.decoder";
constexpr uint32_t kDefaultInputBufSize = 2 * 1024 * 1024;
constexpr uint32_t kCaptureVb2SlotCount = 32; // QCOM msm_vidc setNumBuffersVb2QSetup(9, 0x20)
constexpr uint32_t kHalPixelFormatVenusUbwc = 0x7FA30C06u;
constexpr uint32_t kHalPixelFormatVenusNv12 = 0x7FA30C04u;
constexpr uint64_t kQtiGrallocUsageUbwc = 1ULL << 28;
constexpr uint64_t kGrallocUsageVideoDecoder = 1ULL << 22;
constexpr uint64_t kGrallocUsageVideoEncoder = 1ULL << 16;
constexpr uint64_t kGrallocUsageGpuTexture = 1ULL << 8;
constexpr uint64_t kGrallocUsageCpuReadOften = 3ULL;

struct C2YasvaraAvcIntf : public SimpleInterface<void>::BaseParams {
    explicit C2YasvaraAvcIntf(const std::shared_ptr<C2ReflectorHelper>& helper)
        : SimpleInterface<void>::BaseParams(helper, kComponentName, C2Component::KIND_DECODER,
                                            C2Component::DOMAIN_VIDEO, MEDIA_MIMETYPE_VIDEO_AVC) {
        noPrivateBuffers();
        noInputReferences();
        noOutputReferences();
        noInputLatency();
        noTimeStretch();

        addParameter(
                DefineParam(mAttrib, C2_PARAMKEY_COMPONENT_ATTRIBUTES)
                        .withConstValue(new C2ComponentAttributesSetting(
                                C2Component::ATTRIB_IS_TEMPORAL))
                        .build());

        addParameter(
                DefineParam(mSize, C2_PARAMKEY_PICTURE_SIZE)
                        .withDefault(new C2StreamPictureSizeInfo::output(0u, 320, 240))
                        .withFields({
                                C2F(mSize, width).inRange(96, 7680, 2),
                                C2F(mSize, height).inRange(96, 7680, 2),
                        })
                        .withSetter(SizeSetter)
                        .build());

        addParameter(
                DefineParam(mProfileLevel, C2_PARAMKEY_PROFILE_LEVEL)
                        .withDefault(new C2StreamProfileLevelInfo::input(
                                0u, C2Config::PROFILE_AVC_HIGH, C2Config::LEVEL_AVC_5_2))
                        .withFields({
                                C2F(mProfileLevel, profile).oneOf({
                                        C2Config::PROFILE_AVC_CONSTRAINED_BASELINE,
                                        C2Config::PROFILE_AVC_BASELINE,
                                        C2Config::PROFILE_AVC_MAIN,
                                        C2Config::PROFILE_AVC_CONSTRAINED_HIGH,
                                        C2Config::PROFILE_AVC_PROGRESSIVE_HIGH,
                                        C2Config::PROFILE_AVC_HIGH,
                                }),
                                C2F(mProfileLevel, level).oneOf({
                                        C2Config::LEVEL_AVC_1,   C2Config::LEVEL_AVC_1B,
                                        C2Config::LEVEL_AVC_1_1, C2Config::LEVEL_AVC_1_2,
                                        C2Config::LEVEL_AVC_1_3, C2Config::LEVEL_AVC_2,
                                        C2Config::LEVEL_AVC_2_1, C2Config::LEVEL_AVC_2_2,
                                        C2Config::LEVEL_AVC_3,   C2Config::LEVEL_AVC_3_1,
                                        C2Config::LEVEL_AVC_3_2, C2Config::LEVEL_AVC_4,
                                        C2Config::LEVEL_AVC_4_1, C2Config::LEVEL_AVC_4_2,
                                        C2Config::LEVEL_AVC_5,   C2Config::LEVEL_AVC_5_1,
                                        C2Config::LEVEL_AVC_5_2, C2Config::LEVEL_AVC_6,
                                        C2Config::LEVEL_AVC_6_1, C2Config::LEVEL_AVC_6_2,
                                }),
                        })
                        .withSetter(ProfileLevelSetter, mSize)
                        .build());

        addParameter(
                DefineParam(mMaxSize, C2_PARAMKEY_MAX_PICTURE_SIZE)
                        .withDefault(new C2StreamMaxPictureSizeTuning::output(0u, 320, 240))
                        .withFields({
                                C2F(mMaxSize, width).inRange(96, 7680, 2),
                                C2F(mMaxSize, height).inRange(96, 7680, 2),
                        })
                        .withSetter(MaxPictureSizeSetter, mSize)
                        .build());

        addParameter(
                DefineParam(mMaxInputSize, C2_PARAMKEY_INPUT_MAX_BUFFER_SIZE)
                        .withDefault(new C2StreamMaxBufferSizeInfo::input(0u, 256 * 1024))
                        .withFields({
                                C2F(mMaxInputSize, value).any(),
                        })
                        .calculatedAs(MaxInputSizeSetter, mMaxSize)
                        .build());

        addParameter(
                DefineParam(mColorAspects, C2_PARAMKEY_VUI_COLOR_ASPECTS)
                        .withDefault(new C2StreamColorAspectsInfo::input(
                                0u, C2Color::RANGE_UNSPECIFIED, C2Color::PRIMARIES_UNSPECIFIED,
                                C2Color::TRANSFER_UNSPECIFIED, C2Color::MATRIX_UNSPECIFIED))
                        .withFields({
                                C2F(mColorAspects, range).inRange(C2Color::RANGE_UNSPECIFIED,
                                                                  C2Color::RANGE_OTHER),
                                C2F(mColorAspects, primaries).inRange(
                                        C2Color::PRIMARIES_UNSPECIFIED, C2Color::PRIMARIES_OTHER),
                                C2F(mColorAspects, transfer).inRange(
                                        C2Color::TRANSFER_UNSPECIFIED, C2Color::TRANSFER_OTHER),
                                C2F(mColorAspects, matrix).inRange(C2Color::MATRIX_UNSPECIFIED,
                                                                   C2Color::MATRIX_OTHER),
                        })
                        .withSetter(ColorAspectsSetter)
                        .build());

        addParameter(
                DefineParam(mDefaultColorAspects, C2_PARAMKEY_DEFAULT_COLOR_ASPECTS)
                        .withDefault(new C2StreamColorAspectsTuning::output(
                                0u, C2Color::RANGE_LIMITED, C2Color::PRIMARIES_BT709,
                                C2Color::TRANSFER_170M, C2Color::MATRIX_BT709))
                        .withFields({
                                C2F(mDefaultColorAspects, range).inRange(
                                        C2Color::RANGE_UNSPECIFIED, C2Color::RANGE_OTHER),
                                C2F(mDefaultColorAspects, primaries).inRange(
                                        C2Color::PRIMARIES_UNSPECIFIED, C2Color::PRIMARIES_OTHER),
                                C2F(mDefaultColorAspects, transfer).inRange(
                                        C2Color::TRANSFER_UNSPECIFIED, C2Color::TRANSFER_OTHER),
                                C2F(mDefaultColorAspects, matrix).inRange(
                                        C2Color::MATRIX_UNSPECIFIED, C2Color::MATRIX_OTHER),
                        })
                        .withSetter(DefaultColorAspectsSetter)
                        .build());

        addParameter(
                DefineParam(mCodedColorAspects, C2_PARAMKEY_COLOR_ASPECTS)
                        .withDefault(new C2StreamColorAspectsInfo::output(
                                0u, C2Color::RANGE_LIMITED, C2Color::PRIMARIES_BT709,
                                C2Color::TRANSFER_170M, C2Color::MATRIX_BT709))
                        .withFields({
                                C2F(mCodedColorAspects, range).inRange(C2Color::RANGE_UNSPECIFIED,
                                                                       C2Color::RANGE_OTHER),
                                C2F(mCodedColorAspects, primaries).inRange(
                                        C2Color::PRIMARIES_UNSPECIFIED, C2Color::PRIMARIES_OTHER),
                                C2F(mCodedColorAspects, transfer).inRange(
                                        C2Color::TRANSFER_UNSPECIFIED, C2Color::TRANSFER_OTHER),
                                C2F(mCodedColorAspects, matrix).inRange(
                                        C2Color::MATRIX_UNSPECIFIED, C2Color::MATRIX_OTHER),
                        })
                        .withSetter(MergedColorAspectsSetter, mColorAspects, mDefaultColorAspects)
                        .build());

        addParameter(
                DefineParam(mPixelFormat, C2_PARAMKEY_PIXEL_FORMAT)
                        .withDefault(new C2StreamPixelFormatInfo::output(
                                0u, HAL_PIXEL_FORMAT_YCBCR_420_888))
                        .withFields({C2F(mPixelFormat, value).oneOf({
                                HAL_PIXEL_FORMAT_YCBCR_420_888,
                                kHalPixelFormatVenusUbwc,
                                kHalPixelFormatVenusNv12,
                        })})
                        .withSetter(Setter<decltype(*mPixelFormat)>::NonStrictValueWithNoDeps)
                        .build());

        addParameter(
                DefineParam(mActualOutputDelay, C2_PARAMKEY_OUTPUT_DELAY)
                        .withDefault(new C2PortActualDelayTuning::output(16u))
                        .withFields({C2F(mActualOutputDelay, value).inRange(4u, 24u)})
                        .withSetter(Setter<decltype(*mActualOutputDelay)>::StrictValueWithNoDeps)
                        .build());

        addParameter(
                DefineParam(mLowLatency, C2_PARAMKEY_LOW_LATENCY_MODE)
                        .withDefault(new C2GlobalLowLatencyModeTuning(false))
                        .withFields({C2F(mLowLatency, value).oneOf({false, true})})
                        .withSetter(Setter<decltype(*mLowLatency)>::StrictValueWithNoDeps)
                        .build());

        addParameter(
                DefineParam(mOperatingRate, C2_PARAMKEY_OPERATING_RATE)
                        .withDefault(new C2OperatingRateTuning(0.0f))
                        .withFields({C2F(mOperatingRate, value).inRange(0.0f, 480.0f)})
                        .withSetter(Setter<decltype(*mOperatingRate)>::NonStrictValueWithNoDeps)
                        .build());

        addParameter(
                DefineParam(mConsumerUsage, C2_PARAMKEY_OUTPUT_STREAM_USAGE)
                        .withDefault(new C2StreamUsageTuning::output(0u, 0u))
                        .withFields({C2F(mConsumerUsage, value).any()})
                        .withSetter(Setter<decltype(*mConsumerUsage)>::NonStrictValueWithNoDeps)
                        .build());
    }

    static C2R SizeSetter(bool, const C2P<C2StreamPictureSizeInfo::output>& oldMe,
                          C2P<C2StreamPictureSizeInfo::output>& me) {
        C2R res = C2R::Ok();
        if (!me.F(me.v.width).supportsAtAll(me.v.width)) {
            res = res.plus(C2SettingResultBuilder::BadValue(me.F(me.v.width)));
            me.set().width = oldMe.v.width;
        }
        if (!me.F(me.v.height).supportsAtAll(me.v.height)) {
            res = res.plus(C2SettingResultBuilder::BadValue(me.F(me.v.height)));
            me.set().height = oldMe.v.height;
        }
        return res;
    }

    static C2R MaxPictureSizeSetter(bool, C2P<C2StreamMaxPictureSizeTuning::output>& me,
                                    const C2P<C2StreamPictureSizeInfo::output>& size) {
        me.set().width = std::clamp(std::max(me.v.width, size.v.width), 96u, 7680u);
        me.set().height = std::clamp(std::max(me.v.height, size.v.height), 96u, 7680u);
        return C2R::Ok();
    }

    static C2R MaxInputSizeSetter(bool, C2P<C2StreamMaxBufferSizeInfo::input>& me,
                                  const C2P<C2StreamMaxPictureSizeTuning::output>& maxSize) {
        // Keep input slot size proportional to active stream resolution (capped at our 2 MiB
        // V4L2 OUTPUT DMA-BUF size) so CCodecBufferChannel can allocate all input slots without
        // exhausting C2PooledBlockPool memory (which previously starved input to 3 slots -> freeze).
        const uint64_t pixels = uint64_t(maxSize.v.width) * maxSize.v.height;
        me.set().value = static_cast<uint32_t>(
                std::clamp<uint64_t>(pixels * 3 / 8, 256 * 1024, kDefaultInputBufSize));
        return C2R::Ok();
    }

    static C2R ProfileLevelSetter(bool, C2P<C2StreamProfileLevelInfo::input>&,
                                  const C2P<C2StreamPictureSizeInfo::output>&) {
        return C2R::Ok();
    }

    static C2R ColorAspectsSetter(bool, C2P<C2StreamColorAspectsInfo::input>&) { return C2R::Ok(); }
    static C2R DefaultColorAspectsSetter(bool, C2P<C2StreamColorAspectsTuning::output>&) {
        return C2R::Ok();
    }
    static C2R MergedColorAspectsSetter(bool, C2P<C2StreamColorAspectsInfo::output>& me,
                                        const C2P<C2StreamColorAspectsInfo::input>& coded,
                                        const C2P<C2StreamColorAspectsTuning::output>& def) {
        me.set().range =
                coded.v.range != C2Color::RANGE_UNSPECIFIED ? coded.v.range : def.v.range;
        me.set().primaries = coded.v.primaries != C2Color::PRIMARIES_UNSPECIFIED
                ? coded.v.primaries
                : def.v.primaries;
        me.set().transfer = coded.v.transfer != C2Color::TRANSFER_UNSPECIFIED
                ? coded.v.transfer
                : def.v.transfer;
        me.set().matrix =
                coded.v.matrix != C2Color::MATRIX_UNSPECIFIED ? coded.v.matrix : def.v.matrix;
        return C2R::Ok();
    }

    uint32_t width() const { return mSize->width; }
    uint32_t height() const { return mSize->height; }
    void setPictureSize(uint32_t w, uint32_t h) {
        mSize->width = w;
        mSize->height = h;
    }
    bool lowLatency() const { return mLowLatency->value; }
    uint32_t operatingRate() const {
        return static_cast<uint32_t>(std::max(0.0f, mOperatingRate->value));
    }
    uint64_t consumerUsage() const { return mConsumerUsage->value; }
    uint32_t outputDelay() const { return mActualOutputDelay->value; }
    std::shared_ptr<C2StreamColorAspectsInfo::output> getColorAspects_l() const {
        return mCodedColorAspects;
    }

    std::shared_ptr<C2StreamPictureSizeInfo::output> mSize;
    std::shared_ptr<C2StreamMaxPictureSizeTuning::output> mMaxSize;
    std::shared_ptr<C2StreamMaxBufferSizeInfo::input> mMaxInputSize;
    std::shared_ptr<C2StreamProfileLevelInfo::input> mProfileLevel;
    std::shared_ptr<C2StreamColorAspectsInfo::input> mColorAspects;
    std::shared_ptr<C2StreamColorAspectsTuning::output> mDefaultColorAspects;
    std::shared_ptr<C2StreamColorAspectsInfo::output> mCodedColorAspects;
    std::shared_ptr<C2StreamPixelFormatInfo::output> mPixelFormat;
    std::shared_ptr<C2PortActualDelayTuning::output> mActualOutputDelay;
    std::shared_ptr<C2GlobalLowLatencyModeTuning> mLowLatency;
    std::shared_ptr<C2OperatingRateTuning> mOperatingRate;
    std::shared_ptr<C2StreamUsageTuning::output> mConsumerUsage;
};

struct CaptureSlot {
    std::shared_ptr<C2GraphicBlock> block;
    uint64_t dmabufKey = 0; // Sticky DMA-BUF inode key (QCOM BufferList::store affinity)
    bool queued = false;
};

uint64_t getDmabufKey(int fd) {
    if (fd < 0) return 0;
    struct stat st{};
    if (fstat(fd, &st) != 0) return 0;
    const uint64_t key = (static_cast<uint64_t>(st.st_dev) << 32) ^ static_cast<uint64_t>(st.st_ino);
    return key != 0 ? key : 1;
}

struct PendingFrame {
    uint64_t frameIndex = 0;
    int64_t timestampUs = 0;
    int64_t queuedNs = 0;
};

struct CompletedWork {
    uint64_t frameIndex = 0;
    int64_t queuedNs = 0;
    std::function<void(const std::unique_ptr<C2Work>&)> fill;
};

int64_t steadyNowNs() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
}

class C2YasvaraV4l2AvcDecoder : public SimpleC2Component {
public:
    C2YasvaraV4l2AvcDecoder(const char* name, c2_node_id_t id,
                            const std::shared_ptr<C2YasvaraAvcIntf>& intf)
        : SimpleC2Component(std::make_shared<SimpleInterface<C2YasvaraAvcIntf>>(name, id, intf)),
          mIntf(intf) {}

    ~C2YasvaraV4l2AvcDecoder() override { onRelease(); }

    c2_status_t start() override {
        mAbortWait.store(false, std::memory_order_release);
        return SimpleC2Component::start();
    }

    c2_status_t flush_sm(flush_mode_t mode,
                         std::list<std::unique_ptr<C2Work>>* const flushedWork) override {
        mAbortWait.store(true, std::memory_order_release);
        mFlushGen.fetch_add(1, std::memory_order_acq_rel);
        return SimpleC2Component::flush_sm(mode, flushedWork);
    }

    c2_status_t stop() override {
        mAbortWait.store(true, std::memory_order_release);
        mFlushGen.fetch_add(1, std::memory_order_acq_rel);
        return SimpleC2Component::stop();
    }

    c2_status_t reset() override {
        mAbortWait.store(true, std::memory_order_release);
        mFlushGen.fetch_add(1, std::memory_order_acq_rel);
        return SimpleC2Component::reset();
    }

    c2_status_t release() override {
        mAbortWait.store(true, std::memory_order_release);
        mFlushGen.fetch_add(1, std::memory_order_acq_rel);
        return SimpleC2Component::release();
    }

    c2_status_t onInit() override {
        std::lock_guard<std::mutex> lk(mStateMutex);
        mAbortWait.store(false, std::memory_order_release);
        mSurfaceAbandoned = false;
        YasvaraAvcConfig cfg{};
        cfg.device_path = "/dev/video32";
        cfg.initial_width = mIntf->width();
        cfg.initial_height = mIntf->height();
        cfg.operating_rate_fps = mIntf->operatingRate();
        cfg.low_latency = mIntf->lowLatency();
        cfg.prefer_ubwc = (mIntf->consumerUsage() & C2MemoryUsage::CPU_READ) == 0;

        mDecoder = yasvara_avc_create(&cfg);
        if (!mDecoder) {
            ALOGE("Failed to open SM8735 V4L2 msm_vidc_decoder at /dev/video32");
            return C2_CORRUPTED;
        }
        yasvara_avc_get_stream_info(mDecoder, &mInfo);
        mCaptureConfigured = false;
        mHasQueuedInput = false;
        mDraining = false;
        mPollPaused = false;
        mPollStop = false;
        if (!mPollThread.joinable()) {
            mPollThread = std::thread(&C2YasvaraV4l2AvcDecoder::pollLoop, this);
        }
        ALOGI("Opened SM8735 V4L2 AVC decoder: %ux%u fmt=%s minBufs=%u", mInfo.width, mInfo.height,
              mInfo.pixel_format == YASVARA_AVC_FMT_QC08C_UBWC ? "QC08C_UBWC" : "NV12",
              mInfo.min_capture_buffers);
        return C2_OK;
    }

    c2_status_t onStop() override {
        pausePollThread();
        {
            std::lock_guard<std::mutex> lk(mStateMutex);
            if (mDecoder) {
                yasvara_avc_flush(mDecoder);
            }
            mCaptureSlots.clear();
            mPendingFrames.clear();
            mPool.reset();
            mRawPool.reset();
            mRawPoolId = 0;
            mCaptureConfigured = false;
            mHasInitialSourceChange = false;
            mPendingSizeUpdate = false;
            mPendingDelayUpdate = false;
            mHasQueuedInput = false;
            mDraining = false;
            mSurfaceAbandoned = false;
            mLastOutputNs = 0;
            mLastStallLogNs = 0;
            mLastFetchErr = C2_OK;
            mAbortWait.store(false, std::memory_order_release);
        }
        return C2_OK;
    }

    void onReset() override { (void)onStop(); }

    void onRelease() override {
        stopPollThread();
        std::lock_guard<std::mutex> lk(mStateMutex);
        mCaptureSlots.clear();
        mPendingFrames.clear();
        mPool.reset();
        mRawPool.reset();
        mRawPoolId = 0;
        mCaptureConfigured = false;
        mHasInitialSourceChange = false;
        mPendingSizeUpdate = false;
        mPendingDelayUpdate = false;
        mHasQueuedInput = false;
        mDraining = false;
        if (mDecoder) {
            yasvara_avc_destroy(mDecoder);
            mDecoder = nullptr;
        }
    }

    c2_status_t onFlush_sm() override {
        pausePollThread();
        {
            std::lock_guard<std::mutex> lk(mStateMutex);
            if (mDecoder) {
                // Qualcomm SM8735 Iris3 + msm_vidc: STREAMOFF+REQBUFS(0) on CAPTURE without
                // reopening /dev/video32 wedges firmware RO/DPB state on subsequent playback.
                // Reopening (~1 ms) preserves cached SPS/PPS in Rust and cleanly resets Iris3.
                int32_t rrc = yasvara_avc_reopen(mDecoder, mInfo.width, mInfo.height);
                if (rrc == 0) {
                    yasvara_avc_get_stream_info(mDecoder, &mInfo);
                    mHasInitialSourceChange = false;
                } else {
                    ALOGW("onFlush_sm: yasvara_avc_reopen failed (%d), falling back to flush", rrc);
                    yasvara_avc_flush(mDecoder);
                }
            }
            // Release all dequeued C2GraphicBlocks so Surface disconnect/seek never leaks slots.
            mCaptureSlots.clear();
            mPendingFrames.clear();
            mCaptureConfigured = false;
            mPendingSizeUpdate = false;
            mPendingDelayUpdate = false;
            mHasQueuedInput = false;
            mDraining = false;
            mSurfaceAbandoned = false;
            mPollPaused = false;
            mLastOutputNs = 0;
            mLastStallLogNs = 0;
            mLastFetchErr = C2_OK;
            mAbortWait.store(false, std::memory_order_release);
        }
        mPollCv.notify_all();
        return C2_OK;
    }

    void process(const std::unique_ptr<C2Work>& work,
                 const std::shared_ptr<C2BlockPool>& pool) override {
        work->result = C2_OK;
        work->workletsProcessed = 0u;
        work->worklets.front()->output.flags = work->input.flags;

        const bool isCsd = (work->input.flags & C2FrameData::FLAG_CODEC_CONFIG) != 0;
        const bool isEos = (work->input.flags & C2FrameData::FLAG_END_OF_STREAM) != 0;
        const uint64_t curFrameIndex = work->input.ordinal.frameIndex.peeku();
        const int64_t tsUs = static_cast<int64_t>(work->input.ordinal.timestamp.peekll());

        const uint8_t* inData = nullptr;
        size_t inLen = 0;
        std::unique_ptr<C2ReadView> rView;
        if (!work->input.buffers.empty() && work->input.buffers[0]) {
            rView = std::make_unique<C2ReadView>(
                    work->input.buffers[0]->data().linearBlocks().front().map().get());
            if (rView->error() != C2_OK) {
                work->result = rView->error();
                work->workletsProcessed = 1u;
                return;
            }
            inData = rView->data();
            inLen = rView->capacity();
        }

        std::vector<CompletedWork> completed;
        bool needWakePoll = false;
        const uint64_t procGen = mFlushGen.load(std::memory_order_acquire);

        {
            std::unique_lock<std::mutex> lk(mStateMutex);
            if (!mDecoder) {
                work->result = C2_CORRUPTED;
                work->workletsProcessed = 1u;
                return;
            }
            // Qualcomm SM8735 Iris3 + msm_vidc quirk: after flush() (STREAMOFF on CAPTURE),
            // feeding a different resolution on the same /dev/video32 session causes msm_vidc
            // to set FIRST_IPSC (without DRC) while firmware still emits HFI_BUF_FW_FLAG_PSC_LAST
            // after STREAMON(CAPTURE), transitioning the instance to ERROR. Reopening /dev/video32
            // (~1 ms) before queuing the new-resolution SPS/AU avoids the stale firmware state.
            if (!mCaptureConfigured && mHasInitialSourceChange && inData && inLen > 0) {
                uint32_t newW = 0, newH = 0;
                if (yasvara_avc_au_changes_sps(mDecoder, inData, inLen, &newW, &newH)) {
                    lk.unlock();
                    pausePollThread();
                    lk.lock();
                    if (mDecoder) {
                        int32_t rrc = yasvara_avc_reopen(mDecoder, newW, newH);
                        if (rrc == 0) {
                            yasvara_avc_get_stream_info(mDecoder, &mInfo);
                            mCaptureSlots.clear();
                            mCaptureConfigured = false;
                            mHasInitialSourceChange = false;
                            mPendingSizeUpdate = false;
                            mHasQueuedInput = false;
                            mDraining = false;
                            ALOGI("Reopened SM8735 V4L2 AVC decoder after flush for ABR change -> %ux%u",
                                  newW, newH);
                        } else {
                            ALOGW("yasvara_avc_reopen(%ux%u) failed: %d", newW, newH, rrc);
                        }
                    }
                }
            }
            mPool = pool;
            mPollPaused = false;

            // Queue compressed AU into V4L2 OUTPUT queue (auto Annex-B normalized in Rust NEON).
            // On EAGAIN (-11), wait patiently for consumer/Surface backpressure (never fail with
            // fake C2_CORRUPTED after 2s during pause/buffering/framefx), aborting immediately on
            // flush_sm()/stop()/reset()/release() via mAbortWait or on abandoned Surface.
            int32_t qrc = -11;
            bool queueDrainErr = false;
            const int64_t eagainStartNs = steadyNowNs();
            int64_t lastEagainLogNs = eagainStartNs;
            while (true) {
                qrc = yasvara_avc_queue_input(mDecoder, inData, inLen, tsUs, isCsd, isEos);
                if (qrc != -11) break;
                if (mAbortWait.load(std::memory_order_acquire) || mPollStop || mPollPaused ||
                    mSurfaceAbandoned) {
                    break;
                }
                yasvara_avc_reclaim_output(mDecoder);
                bool tmpEos = false, tmpErr = false;
                for (int dp = 0; dp < 4; ++dp) {
                    int drained = drainHardwareLocked(work.get(), curFrameIndex, pool, completed,
                                                      &tmpEos, &tmpErr, 0);
                    if (tmpErr || tmpEos || drained == 0) break;
                }
                if (tmpErr) {
                    queueDrainErr = true;
                    break;
                }
                if (!completed.empty()) {
                    std::vector<CompletedWork> batch;
                    batch.swap(completed);
                    lk.unlock();
                    for (auto& item : batch) {
                        if (mFlushGen.load(std::memory_order_acquire) != procGen) break;
                        finishWithRetry(item.frameIndex, std::move(item.fill), procGen);
                    }
                    lk.lock();
                    if (!mDecoder || mAbortWait.load(std::memory_order_acquire) || mPollStop ||
                        mPollPaused) {
                        break;
                    }
                }
                C2Fence waitFence;
                if (mCaptureConfigured && !mSurfaceAbandoned &&
                    (!yasvara_avc_is_drc_pending(mDecoder) || queuedCaptureCountLocked() == 0)) {
                    refillCaptureSlots(pool, &waitFence);
                }
                if (mSurfaceAbandoned) break;
                const int64_t nowNs = steadyNowNs();
                if ((nowNs - lastEagainLogNs) > 2'000'000'000LL) {
                    lastEagainLogNs = nowNs;
                    ALOGW("INPUT EAGAIN stall (%lld ms): capCfg=%d queued=%zu/%u pend=%zu drc=%d "
                          "drain=%d lastFetchErr=%d fence=%d",
                          static_cast<long long>((nowNs - eagainStartNs) / 1'000'000LL),
                          mCaptureConfigured, queuedCaptureCountLocked(), mTargetCaptureBuffers,
                          mPendingFrames.size(), yasvara_avc_is_drc_pending(mDecoder), mDraining,
                          static_cast<int>(mLastFetchErr), waitFence.valid());
                }
                lk.unlock();
                if (waitFence.valid()) {
                    (void)waitFence.wait(10'000'000LL);
                } else {
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                }
                lk.lock();
                if (!mDecoder) {
                    queueDrainErr = true;
                    break;
                }
            }
            if (qrc < 0) {
                const bool aborted = mAbortWait.load(std::memory_order_acquire) || mPollStop ||
                                     mPollPaused;
                if (!aborted) {
                    size_t queuedSlots = 0;
                    for (const auto& s : mCaptureSlots) {
                        if (s.queued) ++queuedSlots;
                    }
                    ALOGW("yasvara_avc_queue_input failed: %d (len=%zu csd=%d eos=%d err=%d "
                          "capCfg=%d slots=%zu/%u pend=%zu drc=%d abandoned=%d)",
                          qrc, inLen, isCsd, isEos, queueDrainErr, mCaptureConfigured, queuedSlots,
                          mTargetCaptureBuffers, mPendingFrames.size(),
                          yasvara_avc_is_drc_pending(mDecoder), mSurfaceAbandoned);
                }
                work->worklets.front()->output.ordinal = work->input.ordinal;
                work->worklets.front()->output.buffers.clear();
                if (aborted) {
                    work->result = C2_OK;
                    work->worklets.front()->output.flags = C2FrameData::FLAG_DROP_FRAME;
                } else if (queueDrainErr || (!isCsd && !isEos)) {
                    work->result = C2_CORRUPTED;
                    work->worklets.front()->output.flags = static_cast<C2FrameData::flags_t>(0);
                } else {
                    work->result = C2_OK;
                    work->worklets.front()->output.flags = isEos
                            ? C2FrameData::FLAG_END_OF_STREAM
                            : static_cast<C2FrameData::flags_t>(0);
                }
                work->workletsProcessed = 1u;
                needWakePoll = !aborted && (!mPendingFrames.empty() || mDraining ||
                                            hasUnqueuedCaptureSlotsLocked());
            } else {
                // Compressed AU has been copied into our V4L2 OUTPUT DMA-BUF: unmap C2ReadView.
                // (SimpleC2Component::processQueue() clears work->input.buffers for async works;
                // never clear it here for sync isCsd works or CCodec logs stale-input warnings.)
                rView.reset();
                if (inLen > 0) {
                    mHasQueuedInput = true;
                }

                if (isCsd) {
                    bool tmpEos = false, tmpErr = false;
                    drainHardwareLocked(nullptr, 0, pool, completed, &tmpEos, &tmpErr, 2);
                    yasvara_avc_get_stream_info(mDecoder, &mInfo);
                    work->worklets.front()->output.ordinal = work->input.ordinal;
                    work->worklets.front()->output.buffers.clear();
                    work->worklets.front()->output.flags = static_cast<C2FrameData::flags_t>(0);
                    if (mPendingSizeUpdate) {
                        const uint32_t rawW = mInfo.crop_width > 0 ? mInfo.crop_width : mInfo.width;
                        const uint32_t rawH = mInfo.crop_height > 0 ? mInfo.crop_height : mInfo.height;
                        if (rawW > 0 && rawH > 0) {
                            const uint32_t cropW = std::clamp((rawW + 1u) & ~1u, 96u, 7680u);
                            const uint32_t cropH = std::clamp((rawH + 1u) & ~1u, 96u, 7680u);
                            work->worklets.front()->output.configUpdate.push_back(
                                    std::make_unique<C2StreamPictureSizeInfo::output>(0u, cropW,
                                                                                      cropH));
                            mPendingSizeUpdate = false;
                        }
                    }
                    if (mPendingDelayUpdate) {
                        work->worklets.front()->output.configUpdate.push_back(
                                std::make_unique<C2PortActualDelayTuning::output>(
                                        mPendingOutputDelay));
                        mPendingDelayUpdate = false;
                    }
                    work->workletsProcessed = 1u;
                    needWakePoll = mHasQueuedInput;
                } else {
                    const int64_t nowNs = steadyNowNs();
                    if (inLen > 0 || isEos) {
                        mPendingFrames.push_back(PendingFrame{curFrameIndex, tsUs, nowNs});
                    }
                    if (isEos) {
                        mDraining = true;
                    }
                    if (!mCaptureConfigured && mHasInitialSourceChange && pool) {
                        // After onFlush_sm() (seek / loop / surface switch):
                        // 1) If the newly queued SPS changed coded geometry or DPB depth (e.g. ABR
                        //    1080p -> 720p switch), do NOT eagerly start CAPTURE with the stale old
                        //    format — wait for msm_vidc's V4L2_EVENT_SOURCE_CHANGE (PSC/DRC) so we
                        //    never race STREAMON(CAPTURE) against HFI_BUF_FW_FLAG_PSC_LAST.
                        // 2) Otherwise, check for any already-queued SOURCE_CHANGE event first, and
                        //    only then eagerly re-allocate CAPTURE at the unchanged resolution.
                        bool preEos = false, preErr = false;
                        if (!yasvara_avc_has_pending_sps_change(mDecoder)) {
                            drainHardwareLocked(work.get(), curFrameIndex, pool, completed, &preEos,
                                                &preErr, 0);
                        }
                        if (!mCaptureConfigured && !preErr &&
                            !yasvara_avc_has_pending_sps_change(mDecoder)) {
                            if (reconfigureCapturePool(pool)) {
                                refillCaptureSlots(pool);
                            }
                        }
                    } else if (mCaptureConfigured && !yasvara_avc_is_drc_pending(mDecoder) &&
                               !mSurfaceAbandoned) {
                        refillCaptureSlots(pool);
                    }

                    // Fast non-blocking drain; any remaining frames (including full EOS DPB drain)
                    // are delivered asynchronously by pollLoop() with real frameIndex matching.
                    bool sawEos = false;
                    bool sawErr = false;
                    for (int pass = 0; pass < 4; ++pass) {
                        int drained = drainHardwareLocked(work.get(), curFrameIndex, pool, completed,
                                                          &sawEos, &sawErr, 0);
                        if (sawErr || sawEos || drained == 0) break;
                    }
                    if (sawErr) {
                        work->result = C2_CORRUPTED;
                        work->workletsProcessed = 1u;
                    } else if (sawEos) {
                        mDraining = false;
                        while (!mPendingFrames.empty()) {
                            uint64_t idx = mPendingFrames.front().frameIndex;
                            int64_t qns = mPendingFrames.front().queuedNs;
                            mPendingFrames.pop_front();
                            if (idx == curFrameIndex) continue;
                            const bool isFinalPending =
                                    mPendingFrames.empty() && work->workletsProcessed != 0u;
                            completed.push_back(CompletedWork{
                                    idx, qns, [isFinalPending](const std::unique_ptr<C2Work>& w) {
                                        w->result = C2_OK;
                                        w->worklets.front()->output.ordinal = w->input.ordinal;
                                        w->worklets.front()->output.buffers.clear();
                                        w->worklets.front()->output.flags = isFinalPending
                                                ? C2FrameData::FLAG_END_OF_STREAM
                                                : C2FrameData::FLAG_DROP_FRAME;
                                        w->workletsProcessed = 1u;
                                    }});
                        }
                        if (work->workletsProcessed == 0u) {
                            work->worklets.front()->output.ordinal = work->input.ordinal;
                            work->worklets.front()->output.buffers.clear();
                            work->worklets.front()->output.flags = C2FrameData::FLAG_END_OF_STREAM;
                            work->workletsProcessed = 1u;
                        }
                    }
                    if (work->workletsProcessed == 0u && (inLen > 0 || isEos)) {
                        mProcessActive = true;
                        mInFlightProcessFrameIndex = curFrameIndex;
                    }
                    needWakePoll = !mPendingFrames.empty() || mDraining || !mCaptureConfigured ||
                                   hasUnqueuedCaptureSlotsLocked();
                }
            }
        }

        for (auto& item : completed) {
            if (mFlushGen.load(std::memory_order_acquire) != procGen) break;
            finishWithRetry(item.frameIndex, std::move(item.fill), procGen);
        }
        {
            std::lock_guard<std::mutex> lk(mStateMutex);
            if (mProcessActive && mInFlightProcessFrameIndex == curFrameIndex) {
                mProcessActive = false;
                mLastProcessExitNs = steadyNowNs();
            }
        }
        if (needWakePoll) {
            mPollCv.notify_one();
        }
    }

    c2_status_t drain(uint32_t drainMode, const std::shared_ptr<C2BlockPool>& pool) override {
        if (drainMode == DRAIN_CHAIN) {
            return C2_OMITTED;
        }
        {
            std::lock_guard<std::mutex> lk(mStateMutex);
            if (mDecoder) {
                mPool = pool;
                mDraining = true;
                yasvara_avc_drain(mDecoder);
                refillCaptureSlots(pool);
            }
        }
        mPollCv.notify_one();
        return C2_OK;
    }

private:
    void pausePollThread() {
        std::unique_lock<std::mutex> lk(mStateMutex);
        mPollPaused = true;
        mPollCv.notify_all();
        mPollPauseCv.wait(lk, [this] { return !mPollInProgress; });
    }

    void stopPollThread() {
        {
            std::lock_guard<std::mutex> lk(mStateMutex);
            mPollStop = true;
            mPollPaused = true;
        }
        mPollCv.notify_all();
        if (mPollThread.joinable()) {
            mPollThread.join();
        }
    }

    void pollLoop() {
        while (true) {
            int v4l2Fd = -1;
            bool pollOutputQueue = false;
            {
                std::unique_lock<std::mutex> lk(mStateMutex);
                mPollCv.wait(lk, [this] {
                    return mPollStop ||
                           (!mPollPaused && mDecoder != nullptr && mPool != nullptr &&
                            (!mPendingFrames.empty() || mDraining ||
                             (mHasQueuedInput && !mCaptureConfigured) ||
                             (!mSurfaceAbandoned && hasUnqueuedCaptureSlotsLocked()) ||
                             yasvara_avc_has_inflight_input(mDecoder)));
                });
                if (mPollStop) return;
                v4l2Fd = yasvara_avc_get_fd(mDecoder);
                if (v4l2Fd < 0) continue;
                pollOutputQueue = yasvara_avc_has_inflight_input(mDecoder);
                mPollInProgress = true;
            }

            struct pollfd pfd{};
            pfd.fd = v4l2Fd;
            pfd.events = POLLIN | POLLPRI | POLLRDNORM;
            if (pollOutputQueue) {
                pfd.events |= POLLOUT | POLLWRNORM;
            }
            int rc = ::poll(&pfd, 1, 10);

            std::vector<CompletedWork> completed;
            uint64_t batchGen = 0;
            {
                std::lock_guard<std::mutex> lk(mStateMutex);
                if (mPollPaused || mPollStop) {
                    mPollInProgress = false;
                    mPollPauseCv.notify_all();
                    if (mPollStop) return;
                    continue;
                }
                batchGen = mFlushGen.load(std::memory_order_acquire);
                if (rc > 0 && mDecoder && mPool) {
                    if ((pfd.revents & (POLLOUT | POLLWRNORM)) != 0) {
                        yasvara_avc_reclaim_output(mDecoder);
                    }
                    bool sawEos = false;
                    bool sawErr = false;
                    // Drain at most 4 frames per lock cycle and NEVER call refillCaptureSlots()
                    // inside drainHardwareLocked(): delivering completed frames via finish()
                    // BEFORE refilling ensures we never hoard 16 GraphicBlocks in `completed`
                    // and starve GraphicsTracker (maxDequeueCount=23) under mStateMutex!
                    for (int pass = 0; pass < 4; ++pass) {
                        int drained = drainHardwareLocked(nullptr, 0, mPool, completed, &sawEos,
                                                          &sawErr, 0);
                        if (sawErr || sawEos || drained == 0) break;
                    }
                    if (sawErr) {
                        // Stop polling on fatal V4L2/msm_vidc error (e.g. invalid instance /
                        // POLLERR) so we never busy-spin msm_v4l2_poll, and fail pending works.
                        mPollPaused = true;
                        mDraining = false;
                        while (!mPendingFrames.empty()) {
                            uint64_t idx = mPendingFrames.front().frameIndex;
                            int64_t qns = mPendingFrames.front().queuedNs;
                            mPendingFrames.pop_front();
                            completed.push_back(CompletedWork{
                                    idx, qns, [](const std::unique_ptr<C2Work>& w) {
                                        w->result = C2_CORRUPTED;
                                        w->worklets.front()->output.ordinal = w->input.ordinal;
                                        w->worklets.front()->output.buffers.clear();
                                        w->workletsProcessed = 1u;
                                    }});
                        }
                    } else if (sawEos) {
                        mDraining = false;
                        while (!mPendingFrames.empty()) {
                            uint64_t idx = mPendingFrames.front().frameIndex;
                            int64_t qns = mPendingFrames.front().queuedNs;
                            mPendingFrames.pop_front();
                            const bool isFinal = mPendingFrames.empty();
                            completed.push_back(CompletedWork{
                                    idx, qns, [isFinal](const std::unique_ptr<C2Work>& w) {
                                        w->result = C2_OK;
                                        w->worklets.front()->output.ordinal = w->input.ordinal;
                                        w->worklets.front()->output.buffers.clear();
                                        w->worklets.front()->output.flags = isFinal
                                                ? C2FrameData::FLAG_END_OF_STREAM
                                                : C2FrameData::FLAG_DROP_FRAME;
                                        w->workletsProcessed = 1u;
                                    }});
                        }
                    }
                }
                // Only refill before finish() when completed is empty; when completed is non-empty,
                // deliver completed GraphicBlocks via finish() FIRST, then refill below.
                if (completed.empty() && rc >= 0 && mDecoder && mPool && mCaptureConfigured &&
                    !mSurfaceAbandoned &&
                    ((!yasvara_avc_is_drc_pending(mDecoder) && hasUnqueuedCaptureSlotsLocked()) ||
                     (yasvara_avc_is_drc_pending(mDecoder) && queuedCaptureCountLocked() == 0))) {
                    refillCaptureSlots(mPool);
                }
                if (completed.empty() && !mPendingFrames.empty()) {
                    const int64_t nowNs = steadyNowNs();
                    const int64_t refNs = mLastOutputNs > 0 ? mLastOutputNs
                                                            : mPendingFrames.front().queuedNs;
                    if (refNs > 0 && (nowNs - refNs) > 2'500'000'000LL &&
                        (nowNs - mLastStallLogNs) > 3'000'000'000LL) {
                        mLastStallLogNs = nowNs;
                        ALOGW("pollLoop stall (%lld ms since last frame): capCfg=%d queued=%zu/%u "
                              "pend=%zu inflightIn=%d drc=%d drain=%d abandoned=%d lastFetchErr=%d",
                              static_cast<long long>((nowNs - refNs) / 1'000'000LL),
                              mCaptureConfigured, queuedCaptureCountLocked(), mTargetCaptureBuffers,
                              mPendingFrames.size(), yasvara_avc_has_inflight_input(mDecoder),
                              yasvara_avc_is_drc_pending(mDecoder), mDraining, mSurfaceAbandoned,
                              static_cast<int>(mLastFetchErr));
                    }
                } else if (!completed.empty()) {
                    mLastOutputNs = steadyNowNs();
                }
                if (completed.empty()) {
                    mPollInProgress = false;
                    mPollPauseCv.notify_all();
                }
            }

            if (!completed.empty()) {
                for (auto& item : completed) {
                    if (mFlushGen.load(std::memory_order_acquire) != batchGen) {
                        break;
                    }
                    // Ensure process() has returned to SimpleC2Component::processQueue() so work
                    // is already registered in mPendingWork before finish() runs.
                    for (int waitPass = 0; waitPass < 10; ++waitPass) {
                        if (mFlushGen.load(std::memory_order_acquire) != batchGen) {
                            break;
                        }
                        bool stillInProcess = false;
                        int64_t exitNs = 0;
                        {
                            std::lock_guard<std::mutex> lk(mStateMutex);
                            if (mProcessActive && item.frameIndex == mInFlightProcessFrameIndex) {
                                stillInProcess = true;
                            } else if (item.frameIndex == mInFlightProcessFrameIndex) {
                                exitNs = mLastProcessExitNs;
                            }
                        }
                        if (stillInProcess) {
                            std::this_thread::sleep_for(std::chrono::microseconds(500));
                            continue;
                        }
                        if (exitNs > 0 && (steadyNowNs() - exitNs) < 500'000) {
                            std::this_thread::sleep_for(std::chrono::microseconds(500));
                        }
                        break;
                    }
                    if (mFlushGen.load(std::memory_order_acquire) != batchGen) {
                        break;
                    }
                    finishWithRetry(item.frameIndex, std::move(item.fill), batchGen);
                }
                // Now that completed GraphicBlocks have been handed off to CCodec/SurfaceFlinger,
                // refill CAPTURE slots non-blockingly and mark poll iteration complete.
                std::lock_guard<std::mutex> lk(mStateMutex);
                if (!mPollPaused && !mPollStop && mDecoder && mPool && mCaptureConfigured &&
                    !mSurfaceAbandoned &&
                    ((!yasvara_avc_is_drc_pending(mDecoder) && hasUnqueuedCaptureSlotsLocked()) ||
                     (yasvara_avc_is_drc_pending(mDecoder) && queuedCaptureCountLocked() == 0))) {
                    refillCaptureSlots(mPool);
                }
                mPollInProgress = false;
                mPollPauseCv.notify_all();
            }
        }
    }

    // SimpleC2Component::processQueue() registers async work in queue->pending() only AFTER
    // process() returns. If pollLoop() calls finish() during that window, SimpleC2Component
    // silently skips fillWork and leaks the pending C2Work forever (causing playback freeze).
    // Detect uninvoked fillWork and retry briefly while generation matches.
    void finishWithRetry(uint64_t frameIndex,
                         std::function<void(const std::unique_ptr<C2Work>&)> fill,
                         uint64_t expectedGen) {
        auto invoked = std::make_shared<bool>(false);
        auto sharedFill = std::make_shared<std::function<void(const std::unique_ptr<C2Work>&)>>(
                std::move(fill));
        for (int attempt = 0; attempt < 25; ++attempt) {
            if (mFlushGen.load(std::memory_order_acquire) != expectedGen) {
                return;
            }
            finish(frameIndex, [invoked, sharedFill](const std::unique_ptr<C2Work>& w) {
                *invoked = true;
                (*sharedFill)(w);
            });
            if (*invoked) {
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (mFlushGen.load(std::memory_order_acquire) == expectedGen) {
            ALOGW("finishWithRetry: frameIndex=%llu not found in SimpleC2Component pending queue "
                  "after 25ms",
                  static_cast<unsigned long long>(frameIndex));
        }
    }

    // Must be called with mStateMutex held.
    int drainHardwareLocked(C2Work* inlineWork, uint64_t inlineFrameIndex,
                            const std::shared_ptr<C2BlockPool>& pool,
                            std::vector<CompletedWork>& completed, bool* sawEos, bool* sawErr,
                            int timeoutMs) {
        int count = 0;
        YasvaraAvcDecodedFrame frame{};
        int32_t st = yasvara_avc_poll_output(mDecoder, timeoutMs, &frame);
        if (st == YASVARA_AVC_POLL_RESOLUTION_CHANGED) {
            handleResolutionChange(pool);
            return 1;
        }
        if (st == YASVARA_AVC_POLL_FRAME) {
            if (frame.slot_index < mCaptureSlots.size() &&
                mCaptureSlots[frame.slot_index].block) {
                auto block = std::move(mCaptureSlots[frame.slot_index].block);
                mCaptureSlots[frame.slot_index].queued = false;

                if (inlineWork == nullptr && mPendingFrames.empty()) {
                    // Orphan frame (e.g. drained after flush/EOS): release GraphicBlock
                    // immediately instead of calling finish(0) with unknown frame index.
                    block.reset();
                    if ((frame.flags & 1u) != 0) *sawEos = true;
                    return 1;
                }

                const uint32_t cropW = mInfo.crop_width > 0 ? mInfo.crop_width : mInfo.width;
                const uint32_t cropH = mInfo.crop_height > 0 ? mInfo.crop_height : mInfo.height;
                C2Rect crop(cropW, cropH);
                crop.left = mInfo.crop_left;
                crop.top = mInfo.crop_top;

                std::shared_ptr<C2Buffer> outBuf = createGraphicBuffer(std::move(block), crop);

                int64_t matchedQueuedNs = 0;
                const uint64_t matchedIdx =
                        popMatchingFrameIndex(frame.timestamp_us, inlineFrameIndex,
                                              &matchedQueuedNs);
                const bool isLastFrame = (frame.flags & 1u) != 0;
                const bool emitSizeUpdate = mPendingSizeUpdate;
                mPendingSizeUpdate = false;
                const bool emitDelayUpdate = mPendingDelayUpdate;
                const uint32_t pendingDelayVal = mPendingOutputDelay;
                mPendingDelayUpdate = false;

                if (inlineWork != nullptr && matchedIdx == inlineFrameIndex &&
                    inlineWork->workletsProcessed == 0u) {
                    inlineWork->result = C2_OK;
                    inlineWork->worklets.front()->output.buffers.clear();
                    inlineWork->worklets.front()->output.buffers.push_back(std::move(outBuf));
                    inlineWork->worklets.front()->output.ordinal = inlineWork->input.ordinal;
                    inlineWork->worklets.front()->output.ordinal.timestamp =
                            static_cast<uint64_t>(std::max<int64_t>(0, frame.timestamp_us));
                    inlineWork->worklets.front()->output.flags = isLastFrame
                            ? C2FrameData::FLAG_END_OF_STREAM
                            : static_cast<C2FrameData::flags_t>(0);
                    if (emitSizeUpdate) {
                        inlineWork->worklets.front()->output.configUpdate.push_back(
                                std::make_unique<C2StreamPictureSizeInfo::output>(0u, cropW,
                                                                                  cropH));
                    }
                    if (emitDelayUpdate) {
                        inlineWork->worklets.front()->output.configUpdate.push_back(
                                std::make_unique<C2PortActualDelayTuning::output>(pendingDelayVal));
                    }
                    inlineWork->workletsProcessed = 1u;
                } else {
                    auto fillOutput = [outBuf = std::move(outBuf), frame, isLastFrame,
                                       emitSizeUpdate, emitDelayUpdate, pendingDelayVal, cropW,
                                       cropH](const std::unique_ptr<C2Work>& w) mutable {
                        w->result = C2_OK;
                        w->worklets.front()->output.buffers.clear();
                        w->worklets.front()->output.buffers.push_back(std::move(outBuf));
                        w->worklets.front()->output.ordinal = w->input.ordinal;
                        w->worklets.front()->output.ordinal.timestamp =
                                static_cast<uint64_t>(std::max<int64_t>(0, frame.timestamp_us));
                        w->worklets.front()->output.flags = isLastFrame
                                ? C2FrameData::FLAG_END_OF_STREAM
                                : static_cast<C2FrameData::flags_t>(0);
                        if (emitSizeUpdate) {
                            w->worklets.front()->output.configUpdate.push_back(
                                    std::make_unique<C2StreamPictureSizeInfo::output>(0u, cropW,
                                                                                      cropH));
                        }
                        if (emitDelayUpdate) {
                            w->worklets.front()->output.configUpdate.push_back(
                                    std::make_unique<C2PortActualDelayTuning::output>(
                                            pendingDelayVal));
                        }
                        w->workletsProcessed = 1u;
                    };
                    completed.push_back(
                            CompletedWork{matchedIdx, matchedQueuedNs, std::move(fillOutput)});
                }
                if (isLastFrame) *sawEos = true;
                count = 1;
            }
            return count;
        }
        if (st == YASVARA_AVC_POLL_EMPTY_SLOT) {
            if (frame.slot_index < mCaptureSlots.size()) {
                mCaptureSlots[frame.slot_index].queued = false;
                // CRITICAL: release the GraphicBlock immediately on 0-byte RO-release DQBUF
                // so GraphicsTracker recycles the slot instead of leaking it until starvation.
                mCaptureSlots[frame.slot_index].block.reset();
            }
            return 1;
        }
        if (st == YASVARA_AVC_POLL_EOS) {
            *sawEos = true;
            return 0;
        }
        if (st == YASVARA_AVC_POLL_ERROR) {
            *sawErr = true;
            return 0;
        }
        return 0;
    }
    void handleResolutionChange(const std::shared_ptr<C2BlockPool>& pool) {
        mHasInitialSourceChange = true;
        yasvara_avc_get_stream_info(mDecoder, &mInfo);
        const uint32_t rawW = mInfo.crop_width > 0 ? mInfo.crop_width : mInfo.width;
        const uint32_t rawH = mInfo.crop_height > 0 ? mInfo.crop_height : mInfo.height;
        const uint32_t cropW = std::clamp((rawW + 1u) & ~1u, 96u, 7680u);
        const uint32_t cropH = std::clamp((rawH + 1u) & ~1u, 96u, 7680u);
        C2StreamPictureSizeInfo::output size(0u, cropW, cropH);
        const uint32_t outDelay = std::clamp<uint32_t>(mInfo.min_capture_buffers + 6, 14u, 24u);
        C2PortActualDelayTuning::output delay(outDelay);
        std::vector<std::unique_ptr<C2SettingResult>> failures;
        mIntf->config({&size, &delay}, C2_MAY_BLOCK, &failures);
        mPendingSizeUpdate = true;
        mPendingDelayUpdate = true;
        mPendingOutputDelay = outDelay;
        ALOGI("V4L2 SOURCE_CHANGE -> %ux%u crop=(%u,%u,%ux%u) minBufs=%u outDelay=%u planeSize=%u "
              "fmt=%s",
              mInfo.width, mInfo.height, mInfo.crop_left, mInfo.crop_top, cropW, cropH,
              mInfo.min_capture_buffers, outDelay, mInfo.capture_plane_size,
              mInfo.pixel_format == YASVARA_AVC_FMT_QC08C_UBWC ? "QC08C_UBWC" : "NV12");
        if (reconfigureCapturePool(pool)) {
            refillCaptureSlots(pool);
        }
    }

    uint64_t popMatchingFrameIndex(int64_t tsUs, uint64_t fallbackIdx,
                                   int64_t* outQueuedNs = nullptr) {
        if (outQueuedNs) *outQueuedNs = 0;
        for (auto it = mPendingFrames.begin(); it != mPendingFrames.end(); ++it) {
            if (it->timestampUs == tsUs) {
                uint64_t idx = it->frameIndex;
                if (outQueuedNs) *outQueuedNs = it->queuedNs;
                mPendingFrames.erase(it);
                return idx;
            }
        }
        if (!mPendingFrames.empty()) {
            uint64_t idx = mPendingFrames.front().frameIndex;
            if (outQueuedNs) *outQueuedNs = mPendingFrames.front().queuedNs;
            mPendingFrames.pop_front();
            return idx;
        }
        return fallbackIdx;
    }

    bool shouldUseUbwc(const std::shared_ptr<C2BlockPool>& pool) const {
        if ((mIntf->consumerUsage() & C2MemoryUsage::CPU_READ) != 0) {
            return false;
        }
        if (pool) {
            const C2BlockPool::local_id_t localId = pool->getLocalId();
            const C2Allocator::id_t allocId = pool->getAllocatorId();
            if (localId == C2BlockPool::BASIC_GRAPHIC ||
                allocId == C2PlatformAllocatorStore::GRALLOC) {
                return false;
            }
        }
        return true;
    }

    bool reconfigureCapturePool(const std::shared_ptr<C2BlockPool>& pool) {
        if (!mDecoder || !pool) return false;
        const bool wantUbwc = shouldUseUbwc(pool);
        int32_t fmtRc = yasvara_avc_set_prefer_ubwc(mDecoder, wantUbwc);
        if (fmtRc < 0) {
            ALOGW("yasvara_avc_set_prefer_ubwc(%d) returned %d", wantUbwc, fmtRc);
        }
        yasvara_avc_get_stream_info(mDecoder, &mInfo);
        ALOGI("Capture pool configured: localId=%llu allocId=%u consumerUsage=0x%llx wantUbwc=%d "
              "activeFmt=%s planeSize=%u",
              static_cast<unsigned long long>(pool->getLocalId()),
              static_cast<unsigned>(pool->getAllocatorId()),
              static_cast<unsigned long long>(mIntf->consumerUsage()), wantUbwc,
              mInfo.pixel_format == YASVARA_AVC_FMT_QC08C_UBWC ? "QC08C_UBWC" : "NV12",
              mInfo.capture_plane_size);
        // Match QCOM libqcodec2_v4l2codec setNumBuffersVb2QSetup(driver, 9, 0x20):
        // decouple VB2 slot count (32) from active Gralloc allocation count so every DMA-BUF
        // stays permanently pinned to its own V4L2 index (BufferList::store UID affinity).
        int32_t actual = yasvara_avc_configure_capture_buffers(mDecoder, kCaptureVb2SlotCount);
        if (actual <= 0) {
            ALOGE("yasvara_avc_configure_capture_buffers(%u) failed: %d", kCaptureVb2SlotCount,
                  actual);
            return false;
        }
        // Keep mTargetCaptureBuffers <= outputDelay so we never steal SurfaceFlinger/ExoPlayer
        // headroom slots from GraphicsTracker, while holding min_capture_buffers + 4 so Iris3
        // always has writable non-RO capture slots even when the full H.264 DPB is referenced.
        const uint32_t maxAllowed =
                std::min<uint32_t>(mIntf->outputDelay(), static_cast<uint32_t>(actual));
        mTargetCaptureBuffers = std::clamp<uint32_t>(mInfo.min_capture_buffers + 4, 10u,
                                                     std::max<uint32_t>(10u, maxAllowed));
        mCaptureSlots.clear();
        mCaptureSlots.resize(static_cast<size_t>(actual));
        mCaptureConfigured = true;
        mSurfaceAbandoned = false;
        mLoggedLinearLayout = false;
        return true;
    }

    // SimpleC2Component wraps the output C2BlockPool in BlockingBlockPool, whose
    // fetchGraphicBlock() spins forever on C2_BLOCKING. Calling it under mStateMutex deadlocks
    // the entire decoder (preventing completed frames from ever reaching finish() and starving
    // GraphicsTracker). Fetching the underlying raw pool by localId restores true non-blocking
    // C2_BLOCKING returns so pollLoop() can deliver frames and retry cleanly.
    std::shared_ptr<C2BlockPool> resolveNonBlockingPool(
            const std::shared_ptr<C2BlockPool>& pool) {
        if (!pool) return nullptr;
        const C2BlockPool::local_id_t localId = pool->getLocalId();
        if (mRawPool && mRawPoolId == localId) {
            return mRawPool;
        }
        std::shared_ptr<C2BlockPool> raw;
        if (GetCodec2BlockPool(localId, shared_from_this(), &raw) == C2_OK && raw) {
            mRawPool = raw;
            mRawPoolId = localId;
            return mRawPool;
        }
        return pool;
    }

    void refillCaptureSlots(const std::shared_ptr<C2BlockPool>& pool,
                            C2Fence* outWaitFence = nullptr) {
        if (!mDecoder || !pool || !mCaptureConfigured || mCaptureSlots.empty() ||
            mSurfaceAbandoned) {
            return;
        }
        std::shared_ptr<C2BlockPool> fetchPool = resolveNonBlockingPool(pool);
        const bool ubwc = (mInfo.pixel_format == YASVARA_AVC_FMT_QC08C_UBWC);
        // Surface/GPU mode: zero-copy QC08C UBWC via base Venus NV12 + QTI UBWC usage bit.
        // ByteBuffer/CPU-read mode (e.g. MediaCodec.getOutputImage()): zero-copy hardware linear
        // NV12 via HAL_PIXEL_FORMAT_YCBCR_420_888 + VIDEO_DECODER|VIDEO_ENCODER|SW_READ_OFTEN.
        const uint32_t halFormat =
                ubwc ? kHalPixelFormatVenusNv12 : HAL_PIXEL_FORMAT_YCBCR_420_888;
        const uint64_t grallocUsage = ubwc
                ? (kGrallocUsageVideoDecoder | kGrallocUsageGpuTexture | kQtiGrallocUsageUbwc)
                : (kGrallocUsageVideoDecoder | kGrallocUsageVideoEncoder |
                   kGrallocUsageCpuReadOften);
        const C2MemoryUsage usage = C2AndroidMemoryUsage::FromGrallocUsage(grallocUsage);

        size_t queuedCount = queuedCaptureCountLocked();
        const size_t targetCount =
                yasvara_avc_is_drc_pending(mDecoder) ? 1u : mTargetCaptureBuffers;

        // Hold duplicate-busy blocks until end of loop so fetchGraphicBlock won't immediately
        // hand back the exact same DMA-BUF on the next iteration (QCOM allocateOutputBuffer).
        std::vector<std::shared_ptr<C2GraphicBlock>> deferredDuplicates;
        int duplicateHits = 0;

        while (queuedCount < targetCount && duplicateHits < 12) {
            std::shared_ptr<C2GraphicBlock> block;
            // Use the 6-arg fetchGraphicBlock(..., &fence) overload: in C2IgbaBlockPool, the
            // 5-arg overload blocks for kBlockingFetchTimeoutNs per call, whereas the 6-arg
            // overload uses timeoutNs = 0LL (true non-blocking C2_BLOCKING return).
            C2Fence fence;
            c2_status_t err = fetchPool->fetchGraphicBlock(mInfo.width, mInfo.height, halFormat,
                                                           usage, &block, &fence);
            mLastFetchErr = err;
            if (err != C2_OK || !block) {
                if (err == C2_BLOCKING) {
                    if (outWaitFence != nullptr) {
                        *outWaitFence = fence;
                    }
                } else if (err != C2_TIMED_OUT) {
                    ALOGE("fetchGraphicBlock(%ux%u fmt=0x%x usage=0x%llx ubwc=%d) failed: %d",
                          mInfo.width, mInfo.height, halFormat,
                          static_cast<unsigned long long>(grallocUsage), ubwc, err);
                    mSurfaceAbandoned = true;
                }
                break;
            }
            if (!ubwc && !mLoggedLinearLayout) {
                mLoggedLinearLayout = true;
                C2GraphicView view = block->map().get();
                if (view.error() == C2_OK) {
                    const C2PlanarLayout& lo = view.layout();
                    const uint8_t* const* d = view.data();
                    ptrdiff_t cbOff = (d[0] && d[1]) ? (d[1] - d[0]) : -1;
                    ptrdiff_t crOff = (d[0] && d[2]) ? (d[2] - d[0]) : -1;
                    ALOGI("Linear NV12 layout check: type=%u v4l2=(%ux%u stride=%u slice=%u "
                          "sz=%u) gralloc=(yRow=%d cRow=%d cbOff=%td crOff=%td)",
                          lo.type, mInfo.width, mInfo.height, mInfo.stride, mInfo.slice_height,
                          mInfo.capture_plane_size, lo.planes[C2PlanarLayout::PLANE_Y].rowInc,
                          lo.planes[C2PlanarLayout::PLANE_U].rowInc, cbOff, crOff);
                }
            }

            const C2Handle* c2Handle = block->handle();
            native_handle_t* nh = android::UnwrapNativeCodec2GrallocHandle(c2Handle);
            if (!nh || nh->numFds < 1) {
                if (nh) native_handle_delete(nh);
                break;
            }
            int dmabufFd = nh->data[0];
            const uint64_t key = getDmabufKey(dmabufFd);
            off_t sz = lseek(dmabufFd, 0, SEEK_END);
            uint32_t bufSize =
                    (sz > 0) ? static_cast<uint32_t>(sz) : mInfo.capture_plane_size;

            // 1) QCOM BufferList::store duplicate-busy rejection
            bool alreadyQueued = false;
            if (key != 0) {
                for (const auto& s : mCaptureSlots) {
                    if (s.queued && s.dmabufKey == key) {
                        alreadyQueued = true;
                        break;
                    }
                }
            }
            if (alreadyQueued) {
                native_handle_delete(nh);
                deferredDuplicates.push_back(std::move(block));
                ++duplicateHits;
                continue;
            }

            // 2) QCOM BufferList::store sticky V4L2 index affinity:
            //    prefer exact prior slot for this DMA-BUF inode, else virgin slot, else any free.
            size_t chosenIdx = mCaptureSlots.size();
            if (key != 0) {
                for (size_t i = 0; i < mCaptureSlots.size(); ++i) {
                    if (!mCaptureSlots[i].queued && mCaptureSlots[i].dmabufKey == key) {
                        chosenIdx = i;
                        break;
                    }
                }
            }
            if (chosenIdx == mCaptureSlots.size()) {
                for (size_t i = 0; i < mCaptureSlots.size(); ++i) {
                    if (!mCaptureSlots[i].queued && mCaptureSlots[i].dmabufKey == 0) {
                        chosenIdx = i;
                        break;
                    }
                }
            }
            if (chosenIdx == mCaptureSlots.size()) {
                for (size_t i = 0; i < mCaptureSlots.size(); ++i) {
                    if (!mCaptureSlots[i].queued) {
                        chosenIdx = i;
                        break;
                    }
                }
            }
            if (chosenIdx == mCaptureSlots.size()) {
                native_handle_delete(nh);
                break;
            }

            int32_t rc = yasvara_avc_queue_capture_dmabuf(mDecoder,
                                                          static_cast<uint32_t>(chosenIdx),
                                                          dmabufFd, bufSize);
            // Only delete wrapper struct; never native_handle_close() (owned by C2GraphicBlock)
            native_handle_delete(nh);
            if (rc == 0) {
                mCaptureSlots[chosenIdx].block = std::move(block);
                mCaptureSlots[chosenIdx].dmabufKey = key;
                mCaptureSlots[chosenIdx].queued = true;
                ++queuedCount;
            } else {
                ALOGE("yasvara_avc_queue_capture_dmabuf(slot=%zu fd=%d sz=%u need=%u) failed: %d",
                      chosenIdx, dmabufFd, bufSize, mInfo.capture_plane_size, rc);
                break;
            }
        }
        if (!mSurfaceAbandoned) {
            int32_t sRc = yasvara_avc_start_capture(mDecoder);
            if (sRc < 0) {
                ALOGE("yasvara_avc_start_capture failed: %d", sRc);
            }
        }
    }

    size_t queuedCaptureCountLocked() const {
        size_t queuedCount = 0;
        for (const auto& slot : mCaptureSlots) {
            if (slot.queued) ++queuedCount;
        }
        return queuedCount;
    }

    bool hasUnqueuedCaptureSlotsLocked() const {
        if (!mCaptureConfigured || mTargetCaptureBuffers == 0) return false;
        return queuedCaptureCountLocked() < mTargetCaptureBuffers;
    }

    std::shared_ptr<C2YasvaraAvcIntf> mIntf;
    YasvaraAvcDecoder* mDecoder = nullptr;
    YasvaraAvcStreamInfo mInfo{};
    std::vector<CaptureSlot> mCaptureSlots;
    uint32_t mTargetCaptureBuffers = 0;
    std::deque<PendingFrame> mPendingFrames;
    std::shared_ptr<C2BlockPool> mPool;
    std::shared_ptr<C2BlockPool> mRawPool;
    C2BlockPool::local_id_t mRawPoolId = 0;
    std::mutex mStateMutex;
    std::condition_variable mPollCv;
    std::condition_variable mPollPauseCv;
    std::thread mPollThread;
    bool mCaptureConfigured = false;
    bool mHasInitialSourceChange = false;
    bool mPendingSizeUpdate = false;
    bool mPendingDelayUpdate = false;
    uint32_t mPendingOutputDelay = 16u;
    bool mLoggedLinearLayout = false;
    bool mHasQueuedInput = false;
    bool mDraining = false;
    bool mPollPaused = false;
    bool mPollStop = false;
    bool mPollInProgress = false;
    bool mProcessActive = false;
    uint64_t mInFlightProcessFrameIndex = 0;
    int64_t mLastProcessExitNs = 0;
    int64_t mLastOutputNs = 0;
    int64_t mLastStallLogNs = 0;
    c2_status_t mLastFetchErr = C2_OK;
    std::atomic<bool> mAbortWait{false};
    std::atomic<uint64_t> mFlushGen{0};
    bool mSurfaceAbandoned = false;
};

class C2YasvaraAvcFactory : public C2ComponentFactory {
public:
    explicit C2YasvaraAvcFactory(std::shared_ptr<C2ReflectorHelper> helper)
        : mHelper(helper ? std::move(helper) : std::make_shared<C2ReflectorHelper>()) {
        // Eagerly register all component param struct descriptors into the shared store reflector.
        C2YasvaraAvcIntf prototypeIntf(mHelper);
        (void)prototypeIntf;
    }

    c2_status_t createComponent(c2_node_id_t id, std::shared_ptr<C2Component>* const component,
                                std::function<void(C2Component*)> deleter) override {
        *component = std::shared_ptr<C2Component>(
                new C2YasvaraV4l2AvcDecoder(
                        kComponentName, id, std::make_shared<C2YasvaraAvcIntf>(mHelper)),
                deleter);
        return C2_OK;
    }

    c2_status_t createInterface(c2_node_id_t id,
                                std::shared_ptr<C2ComponentInterface>* const interface,
                                std::function<void(C2ComponentInterface*)> deleter) override {
        *interface = std::shared_ptr<C2ComponentInterface>(
                new SimpleInterface<C2YasvaraAvcIntf>(
                        kComponentName, id, std::make_shared<C2YasvaraAvcIntf>(mHelper)),
                deleter);
        return C2_OK;
    }

private:
    std::shared_ptr<C2ReflectorHelper> mHelper;
};

}  // namespace

::C2ComponentFactory* CreateYasvaraCodec2Factory(
        const std::shared_ptr<C2ReflectorHelper>& reflector) {
    return new C2YasvaraAvcFactory(reflector);
}

extern "C" ::C2ComponentFactory* CreateCodec2Factory() {
    return new C2YasvaraAvcFactory(std::make_shared<C2ReflectorHelper>());
}

extern "C" void DestroyCodec2Factory(::C2ComponentFactory* factory) {
    delete factory;
}

}  // namespace android
