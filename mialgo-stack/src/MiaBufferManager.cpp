// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "YasvaraMialgoBuf"

#include "mialgo_internal.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#ifdef __ANDROID__
#include <BufferAllocator/BufferAllocatorWrapper.h>
#endif
#include <cutils/properties.h>
#include <log/log.h>

namespace mialgo2 {

namespace {

constexpr unsigned long kDmaBufSetName = 0x40086201UL;
constexpr uint64_t kDefaultGrallocUsage = 0x20022ULL;

struct GrallocBufHandleAbi {
    const native_handle_t* bufferHandle;
    void* backend;
};

using AllocGrallocFn = void (*)(uint32_t, uint32_t, int32_t, uint64_t,
                                GrallocBufHandleAbi*, uint32_t*);
using FreeGrallocFn = void (*)(GrallocBufHandleAbi*);

struct GrallocRuntime {
    void* handle = nullptr;
    AllocGrallocFn allocFn = nullptr;
    FreeGrallocFn freeFn = nullptr;

    GrallocRuntime() {
        handle = dlopen("libcom.xiaomi.grallocutils.so", RTLD_NOW | RTLD_LOCAL);
        if (!handle) {
            ALOGW("GrallocRuntime: dlopen(libcom.xiaomi.grallocutils.so) failed: %s", dlerror());
            return;
        }
        allocFn = reinterpret_cast<AllocGrallocFn>(dlsym(
                handle,
                "_ZN12GrallocUtils21allocateGrallocBufferEjjimP16GrallocBufHandlePj"));
        freeFn = reinterpret_cast<FreeGrallocFn>(dlsym(
                handle,
                "_ZN12GrallocUtils17freeGrallocBufferEP16GrallocBufHandle"));
    }
};

GrallocRuntime& getGrallocRuntime() {
    static GrallocRuntime sRt;
    return sRt;
}

#ifdef __ANDROID__
BufferAllocator* getDmaBufAllocator() {
    static BufferAllocator* sAlloc = CreateDmabufHeapBufferAllocator();
    return sAlloc;
}
#endif

bool isHandleCacheEnabled() {
    static bool sEnabled =
            property_get_int32("persist.vendor.camera.algoengine.miabuf.handlecache", 0) != 0;
    return sEnabled;
}

std::shared_mutex gCpuCacheMutex;
std::map<std::pair<const native_handle_t*, int>, void*> gCpuCache;

}  // namespace

// ---------------------------------------------------------------------------
// MiaBufferManager
// ---------------------------------------------------------------------------
std::shared_ptr<MiaBufferManager> MiaBufferManager::create(const MiaFrameInfo& info,
                                                           uint32_t initialCount,
                                                           int32_t bufferType,
                                                           bool isRealtime) {
    auto mgr = std::make_shared<MiaBufferManager>(info, bufferType, isRealtime);
    if (mgr->initialize(initialCount) != MIAS_OK) {
        return nullptr;
    }
    return mgr;
}

MiaBufferManager::MiaBufferManager(const MiaFrameInfo& info,
                                   int32_t bufferType,
                                   bool isRealtime)
    : mInfo(info), mType(bufferType), mIsRealtime(isRealtime) {}

MiaBufferManager::~MiaBufferManager() {
    freeAllBuffers();
    if (mIsRealtime && isHandleCacheEnabled()) {
        std::unique_lock<std::shared_mutex> lk(gCpuCacheMutex);
        for (auto& [key, va] : gCpuCache) {
            if (va && key.second > 0) {
                munmap(va, static_cast<size_t>(key.second));
            }
        }
        gCpuCache.clear();
    }
}

int32_t MiaBufferManager::initialize(uint32_t initialCount) {
    return allocateBuffers(initialCount);
}

int32_t MiaBufferManager::allocateMoreBuffers(uint32_t count) {
    return allocateBuffers(count);
}

void MiaBufferManager::setDbgDmaName(int fd, uint32_t w, uint32_t h,
                                     uint32_t fmt, const char* tag) {
    if (fd < 0) return;
    char name[64];
    std::snprintf(name, sizeof(name), "%ux%u-%u-%s", w, h, fmt, tag ? tag : "MiaBM");
    ioctl(fd, kDmaBufSetName, name);
}

int32_t MiaBufferManager::allocateIonBuffer(MiaBufferHandle* h) {
    MiaPaddingInfo pad{64, 64, 64};
    if (mInfo.format == 0x36) pad = {256, 32, 1024};
    else if (mInfo.format == 0x40000003u) pad = {128, 32, 1024};
    else if (mInfo.format == 0x22) pad = {512, 512, 512};

    MiaLenOffsetInfo layout{};
    if (MiaUtil::calcOffset(mInfo, &pad, &layout) != MIAS_OK) {
        return MIAS_INVALID_PARAM;
    }
    const size_t allocSize = (static_cast<size_t>(layout.total_size) + 4095u) & ~4095u;
#ifdef __ANDROID__
    BufferAllocator* alloc = getDmaBufAllocator();
    if (!alloc) return MIAS_FAIL;

    int fd = DmabufHeapAllocSystem2(alloc, mCpuAccess, allocSize, 0);
    if (fd < 0) {
        ALOGE("DmabufHeapAllocSystem2(%zu) failed", allocSize);
        return MIAS_FAIL;
    }
    void* va = mmap(nullptr, allocSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (va == MAP_FAILED) {
        close(fd);
        return MIAS_FAIL;
    }
    DmabufHeapCpuSyncStart2(alloc, static_cast<unsigned int>(fd), kSyncReadWrite);
    setDbgDmaName(fd, mInfo.width, mInfo.height, mInfo.format, "MiaBM_Ion");
#else
    char tmpl[] = "/tmp/yasvara_miabuf_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd >= 0) unlink(tmpl);
    if (fd < 0 || ftruncate(fd, static_cast<off_t>(allocSize)) != 0) {
        if (fd >= 0) close(fd);
        return MIAS_FAIL;
    }
    void* va = mmap(nullptr, allocSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (va == MAP_FAILED) {
        close(fd);
        return MIAS_FAIL;
    }
#endif

    h->type = 1;
    h->fd = fd;
    h->vaddr = va;
    h->size = static_cast<uint32_t>(allocSize);
    mStride = layout.stride;
    return MIAS_OK;
}

int32_t MiaBufferManager::allocateGrallocBuffer(MiaBufferHandle* h) {
    auto& rt = getGrallocRuntime();
    if (!rt.allocFn) {
        return allocateIonBuffer(h);
    }
    uint32_t w = (mInfo.format == 0x21 && mInfo.blobSize > 0) ? mInfo.blobSize : mInfo.width;
    uint32_t ht = (mInfo.format == 0x21) ? 1 : mInfo.height;
    GrallocBufHandleAbi gh{nullptr, nullptr};
    uint32_t stride = 0;
    rt.allocFn(w, ht, static_cast<int32_t>(mInfo.format), kDefaultGrallocUsage, &gh, &stride);
    if (!gh.bufferHandle) {
        return allocateIonBuffer(h);
    }
    h->type = 0;
    h->grallocHandle = gh.bufferHandle;
    h->grallocBackend = gh.backend;
    h->fd = (gh.bufferHandle->numFds > 0) ? gh.bufferHandle->data[0] : -1;
    mStride = stride;
    if (h->fd >= 0 && fcntl(h->fd, F_GETFL) >= 0) {
        setDbgDmaName(h->fd, w, ht, mInfo.format, "MiaBM_GR");
    }
    return MIAS_OK;
}

int32_t MiaBufferManager::allocateBuffers(uint32_t count) {
    for (uint32_t i = 0; i < count; ++i) {
        auto* h = new MiaBufferHandle{};
        int32_t rc = (mType == 0) ? allocateGrallocBuffer(h) : allocateIonBuffer(h);
        if (rc != MIAS_OK) {
            delete h;
            return rc;
        }
        std::lock_guard<std::mutex> lk(mListMutex);
        mFreeList.push_back(h);
        ++mNumBuffers;
        mTotalMem += h->size;
    }
    return MIAS_OK;
}

MiaBufferHandle* MiaBufferManager::getBuffer() {
    std::lock_guard<std::mutex> lk(mListMutex);
    if (mFreeList.empty()) return nullptr;
    MiaBufferHandle* h = mFreeList.front();
    mFreeList.pop_front();
    mOutList.push_back(h);
    return h;
}

void MiaBufferManager::freeBufferHandle(MiaBufferHandle* h) {
    if (!h) return;
    if (h->type == 0 && h->grallocHandle) {
        auto& rt = getGrallocRuntime();
        if (rt.freeFn) {
            GrallocBufHandleAbi gh{h->grallocHandle, h->grallocBackend};
            rt.freeFn(&gh);
        }
    } else if (h->type == 1) {
        if (h->fd >= 0) {
#ifdef __ANDROID__
            if (BufferAllocator* alloc = getDmaBufAllocator()) {
                DmabufHeapCpuSyncEnd2(alloc, static_cast<unsigned int>(h->fd), kSyncReadWrite);
            }
#endif
            if (h->vaddr && h->size > 0) {
                munmap(h->vaddr, h->size);
            }
            close(h->fd);
        }
    }
    delete h;
}

void MiaBufferManager::releaseImageBuffer(MiaBufferHandle* handle) {
    if (!handle) return;
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(mListMutex);
        auto removeFrom = [&](std::list<MiaBufferHandle*>& lst) {
            for (auto it = lst.begin(); it != lst.end(); ++it) {
                if (*it == handle) {
                    lst.erase(it);
                    return true;
                }
            }
            return false;
        };
        found = removeFrom(mOutList) || removeFrom(mFreeList);
        if (found) {
            if (mNumBuffers > 0) --mNumBuffers;
            if (mTotalMem >= handle->size) mTotalMem -= handle->size;
        }
    }
    if (found) {
        freeBufferHandle(handle);
    }
}

void MiaBufferManager::freeAllBuffers() {
    std::list<MiaBufferHandle*> toFree;
    {
        std::lock_guard<std::mutex> lk(mListMutex);
        toFree.splice(toFree.end(), mFreeList);
        toFree.splice(toFree.end(), mOutList);
        mNumBuffers = 0;
        mTotalMem = 0;
    }
    for (auto* h : toFree) {
        freeBufferHandle(h);
    }
}

uint32_t MiaBufferManager::getNumBuffers() const {
    std::lock_guard<std::mutex> lk(mListMutex);
    return mNumBuffers;
}

void* MiaBufferManager::getCPUAddress(const native_handle_t* handle, int size, bool cached) {
    if (!handle || handle->numFds <= 0 || size <= 0) return nullptr;
    if (cached && isHandleCacheEnabled()) {
        std::shared_lock<std::shared_mutex> lk(gCpuCacheMutex);
        auto it = gCpuCache.find({handle, size});
        if (it != gCpuCache.end()) return it->second;
    }
    void* va = mmap(nullptr, static_cast<size_t>(size), PROT_READ | PROT_WRITE, MAP_SHARED,
                    handle->data[0], 0);
    if (va == MAP_FAILED) return nullptr;
    if (cached && isHandleCacheEnabled()) {
        std::unique_lock<std::shared_mutex> lk(gCpuCacheMutex);
        gCpuCache[{handle, size}] = va;
    }
    return va;
}

void MiaBufferManager::putCPUAddress(const native_handle_t* handle, int size,
                                     void* va, bool cached) {
    if (!va || size <= 0) return;
    if (cached && isHandleCacheEnabled()) return;
    if (handle) {
        std::unique_lock<std::shared_mutex> lk(gCpuCacheMutex);
        gCpuCache.erase({handle, size});
    }
    munmap(va, static_cast<size_t>(size));
}

// ---------------------------------------------------------------------------
// MiaImage (zero-copy parent/child aliasing)
// ---------------------------------------------------------------------------
MiaImage::MiaImage(std::shared_ptr<MiaBufferManager> mgr,
                   MiaBufferHandle* bufHandle,
                   const MiaFrameInfo& info,
                   bool isRealtime)
    : mBufferManager(std::move(mgr)),
      mBufHandle(bufHandle),
      mFormat(info),
      mImageType(MiaImageType::kInternal),
      mUseCount(0),
      mIsRealtime(isRealtime) {
    if (bufHandle) {
        mBufferType = bufHandle->type;
        mBufferSize = bufHandle->size;
        mFd[0] = bufHandle->fd;
        mAddr[0] = static_cast<uint8_t*>(bufHandle->vaddr);
        mBufferHandle = bufHandle->grallocHandle;
        mNumberOfPlanes = (info.format == 0x23 || info.format == 0x11 || info.format == 0x22) ? 2 : 1;
    }
}

MiaImage::MiaImage(const MiaFrame& frame, MiaImageType type, bool isRealtime)
    : mAppMeta(frame.appMeta),
      mPhysMeta(frame.physMeta),
      mBufferSize(frame.bufferSize),
      mNumberOfPlanes(frame.numberOfPlanes),
      mBufferHandle(frame.bufferHandle),
      mCallback(frame.callback),
      mFrameNum(frame.frameNumber),
      mTimestamp(frame.timeStamp),
      mPortId(frame.portId),
      mFormat(frame.format),
      mImageType(type),
      mUseCount(1),
      mIsRealtime(isRealtime) {
    for (int i = 0; i < 3; ++i) {
        mFd[i] = frame.fd[i];
        mAddr[i] = frame.pAddr[i];
    }
}

MiaImage::~MiaImage() {
    if (mParent) {
        mParent->mChildCount.fetch_sub(1, std::memory_order_acq_rel);
        return;
    }
    if (mImageType == MiaImageType::kInternal && mBufferManager && mBufHandle) {
        mBufferManager->releaseImageBuffer(mBufHandle);
    } else if (mImageType != MiaImageType::kInternal && mReleasedState != 1) {
        releaseExternalFrame();
    }
}

void MiaImage::increaseUseCount() {
    if (mParent) {
        mParent->increaseUseCount();
        return;
    }
    std::lock_guard<std::mutex> lk(mUseCountMutex);
    ++mUseCount;
}

int32_t MiaImage::decreaseUseCount() {
    if (mParent) {
        return mParent->decreaseUseCount();
    }
    std::lock_guard<std::mutex> lk(mUseCountMutex);
    if (mUseCount > 0) --mUseCount;
    return mUseCount;
}

int32_t MiaImage::getUseCount() const {
    if (mParent) return mParent->getUseCount();
    std::lock_guard<std::mutex> lk(mUseCountMutex);
    return mUseCount;
}

std::shared_ptr<MiaImage> MiaImage::cloneChild() {
    auto root = mParent ? mParent : shared_from_this();
    auto child = std::make_shared<MiaImage>(nullptr, root->mBufHandle, root->mFormat, root->mIsRealtime);
    child->mBufferSize = root->mBufferSize;
    child->mNumberOfPlanes = root->mNumberOfPlanes;
    child->mBufferHandle = root->mBufferHandle;
    child->mBufferType = root->mBufferType;
    child->mCallback = root->mCallback;
    child->mFrameNum = root->mFrameNum;
    child->mTimestamp = root->mTimestamp;
    child->mPortId = root->mPortId;
    child->mImageType = root->mImageType;
    for (int i = 0; i < 3; ++i) {
        child->mFd[i] = root->mFd[i];
        child->mAddr[i] = root->mAddr[i];
    }
    child->mParent = root;
    root->increaseUseCount();
    root->mChildCount.fetch_add(1, std::memory_order_acq_rel);
    return child;
}

void MiaImage::releaseExternalFrame() {
    if (mParent) {
        mParent->releaseExternalFrame();
        return;
    }
    if (mImageType == MiaImageType::kInternal || mReleasedState == 1) return;
    if (mCallback) {
        const int32_t isOutput = (mImageType == MiaImageType::kSource) ? 0 : 1;
        mCallback->release(mFrameNum, mTimestamp, isOutput, mPortId, mBufferHandle);
    }
    mReleasedState = 1;
}

void MiaImage::clearMetadata() {
    mAppMeta.reset();
    mPhysMeta.reset();
}

// ---------------------------------------------------------------------------
// BufferQueueWrapper
// ---------------------------------------------------------------------------
BufferQueueWrapper::BufferQueueWrapper(const MiaFrameInfo& info,
                                       int32_t bufferType,
                                       uint32_t maxBufferCount,
                                       bool isRealtime)
    : mFrameInfo(info),
      mBufferType(bufferType),
      mMaxBufferCount(maxBufferCount),
      mIsRealtime(isRealtime) {}

BufferQueueWrapper::~BufferQueueWrapper() {
    destroy();
}

int32_t BufferQueueWrapper::initialize(uint32_t initialCount) {
    mBufferManager = MiaBufferManager::create(mFrameInfo, initialCount, mBufferType, mIsRealtime);
    if (!mBufferManager) return MIAS_FAIL;
    std::lock_guard<std::mutex> lk(mQueueMutex);
    for (uint32_t i = 0; i < initialCount; ++i) {
        if (auto* h = mBufferManager->getBuffer()) {
            mFreeQueue.push_back(std::make_shared<MiaImage>(mBufferManager, h, mFrameInfo, mIsRealtime));
        }
    }
    return MIAS_OK;
}

bool BufferQueueWrapper::increaseImageQueue(uint32_t count) {
    if (!mBufferManager || mBufferManager->getNumBuffers() >= mMaxBufferCount) return false;
    if (mBufferManager->allocateMoreBuffers(count) != MIAS_OK) return false;
    for (uint32_t i = 0; i < count; ++i) {
        if (auto* h = mBufferManager->getBuffer()) {
            mFreeQueue.push_back(std::make_shared<MiaImage>(mBufferManager, h, mFrameInfo, mIsRealtime));
        }
    }
    return true;
}

std::shared_ptr<MiaImage> BufferQueueWrapper::dequeueBuffer(int32_t timeoutSec) {
    std::unique_lock<std::mutex> lk(mQueueMutex);
    if (mFreeQueue.empty() && !mFlushed) {
        increaseImageQueue(1);
    }
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSec);
    mQueueCv.wait_until(lk, deadline, [this]() { return !mFreeQueue.empty() || mFlushed; });
    if (mFreeQueue.empty()) return nullptr;
    auto img = std::move(mFreeQueue.front());
    mFreeQueue.pop_front();
    img->increaseUseCount();
    return img;
}

void BufferQueueWrapper::enqueueBuffer(std::shared_ptr<MiaImage> img) {
    if (!img) return;
    if (img->decreaseUseCount() != 0) return;
    if (auto parent = img->getParent()) {
        img = std::move(parent);
    }
    img->clearMetadata();
    {
        std::lock_guard<std::mutex> lk(mQueueMutex);
        mFreeQueue.push_back(std::move(img));
    }
    mQueueCv.notify_one();
}

void BufferQueueWrapper::flush() {
    {
        std::lock_guard<std::mutex> lk(mQueueMutex);
        mFlushed = true;
    }
    mQueueCv.notify_all();
}

void BufferQueueWrapper::reset() {
    std::lock_guard<std::mutex> lk(mQueueMutex);
    mFlushed = false;
}

void BufferQueueWrapper::destroy() {
    flush();
    {
        std::lock_guard<std::mutex> lk(mQueueMutex);
        mFreeQueue.clear();
    }
    mBufferManager.reset();
}

bool BufferQueueWrapper::isMatch(const MiaFrameInfo& info, int32_t bufferType) const {
    if (mBufferType != bufferType) return false;
    if (mFrameInfo.format != info.format || mFrameInfo.width != info.width ||
        mFrameInfo.height != info.height) {
        return false;
    }
    if (info.format == 0x21 && mFrameInfo.blobSize != info.blobSize) return false;
    return true;
}

}  // namespace mialgo2
