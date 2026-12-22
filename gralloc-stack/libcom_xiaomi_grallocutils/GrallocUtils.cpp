// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "GrallocUtils.h"

#include <inttypes.h>
#include <string>

#include <log/log.h>
#include <ui/GraphicBufferMapper.h>
#include <ui/PixelFormat.h>

namespace {

inline GraphicBufferWrapper* getBackend(GrallocBufHandle* handle) {
    if (handle == nullptr || handle->backend == nullptr) {
        return nullptr;
    }
    return static_cast<GraphicBufferWrapper*>(handle->backend);
}

}  // namespace

GraphicBufferWrapper::GraphicBufferWrapper(android::sp<android::GraphicBuffer> buffer)
    : mBuffer(buffer) {}

android::sp<android::GraphicBuffer> allocateGraphicBuffer(
        uint32_t width,
        uint32_t height,
        int32_t format,
        uint64_t usage) {
    constexpr uint32_t kLayerCount = 1;
    const auto pixelFormat = static_cast<android::PixelFormat>(format);
    android::sp<android::GraphicBuffer> buffer =
            new android::GraphicBuffer(
                    width, height, pixelFormat, kLayerCount, usage,
                    std::string("<Unknown>"));

    if (buffer != nullptr) {
        ANativeWindowBuffer* anwb = buffer->getNativeBuffer();
        if (anwb != nullptr && anwb->handle == nullptr) {
            const android::status_t err = buffer->reallocate(
                    width, height, pixelFormat, kLayerCount, usage);
            if (err != android::OK) {
                ALOGE("%s: GraphicBuffer::reallocate failed (%d) for %ux%u fmt=%d usage=0x%" PRIx64,
                      __func__, err, width, height, format, usage);
            }
        }
    }

    return buffer;
}

android::sp<android::GraphicBuffer> createGraphicBufferFromHandle(
        uint32_t width,
        uint32_t height,
        int32_t format,
        uint64_t usage,
        uint32_t stride,
        const native_handle_t* handle) {
    if (handle == nullptr) {
        ALOGE("%s: buffer handle is null", __func__);
        return nullptr;
    }

    // Matches proprietary binary (mov w2, wzr): HandleWrapMethod::WRAP_HANDLE (0), layerCount = 0.
    constexpr uint32_t kLayerCount = 0;
    const auto pixelFormat = static_cast<android::PixelFormat>(format);
    return new android::GraphicBuffer(
            handle,
            android::GraphicBuffer::WRAP_HANDLE,
            width,
            height,
            pixelFormat,
            kLayerCount,
            usage,
            stride);
}

void GrallocUtils::allocateGrallocBuffer(
        uint32_t width,
        uint32_t height,
        int32_t format,
        uint64_t usage,
        GrallocBufHandle* handle,
        uint32_t* stride) {
    if (handle == nullptr) {
        ALOGE("%s: handle is null", __func__);
        if (stride != nullptr) {
            *stride = 0;
        }
        return;
    }

    handle->bufferHandle = nullptr;
    handle->backend = nullptr;
    if (stride != nullptr) {
        *stride = 0;
    }

    android::sp<android::GraphicBuffer> buffer =
            allocateGraphicBuffer(width, height, format, usage);
    if (buffer == nullptr) {
        ALOGE("%s: allocateGraphicBuffer returned null", __func__);
        return;
    }

    ANativeWindowBuffer* anwb = buffer->getNativeBuffer();
    if (anwb == nullptr) {
        ALOGE("%s: getNativeBuffer returned null", __func__);
        return;
    }

    handle->backend = new GraphicBufferWrapper(buffer);
    handle->bufferHandle = anwb->handle;
    if (stride != nullptr) {
        *stride = static_cast<uint32_t>(buffer->getStride());
    }
}

void GrallocUtils::createGrallocBuffer(
        uint32_t width,
        uint32_t height,
        int32_t format,
        uint64_t usage,
        uint32_t stride,
        const native_handle_t* bufferHandle,
        GrallocBufHandle* handle) {
    if (handle == nullptr) {
        ALOGE("%s: handle is null", __func__);
        return;
    }

    handle->bufferHandle = nullptr;
    handle->backend = nullptr;

    if (bufferHandle == nullptr) {
        ALOGE("%s: bufferHandle is null", __func__);
        return;
    }

    android::sp<android::GraphicBuffer> buffer =
            createGraphicBufferFromHandle(
                    width, height, format, usage, stride, bufferHandle);
    if (buffer == nullptr) {
        ALOGE("%s: createGraphicBufferFromHandle returned null", __func__);
        return;
    }

    ANativeWindowBuffer* anwb = buffer->getNativeBuffer();
    if (anwb == nullptr) {
        ALOGE("%s: getNativeBuffer returned null", __func__);
        return;
    }

    handle->backend = new GraphicBufferWrapper(buffer);
    handle->bufferHandle = anwb->handle;
}

void GrallocUtils::freeGrallocBuffer(GrallocBufHandle* handle) {
    if (handle == nullptr) {
        ALOGE("%s: handle is null", __func__);
        return;
    }

    GraphicBufferWrapper* backend = getBackend(handle);
    if (backend == nullptr) {
        ALOGE("%s: handle->backend is null", __func__);
        handle->bufferHandle = nullptr;
        return;
    }

    delete backend;
    handle->backend = nullptr;
    handle->bufferHandle = nullptr;
}

android::status_t GrallocUtils::lockGrallocBuffer(
        GrallocBufHandle* handle,
        uint64_t usage,
        void** vaddr) {
    if (vaddr == nullptr) {
        ALOGE("%s: vaddr is null", __func__);
        return android::BAD_VALUE;
    }

    GraphicBufferWrapper* backend = getBackend(handle);
    if (backend == nullptr || backend->mBuffer == nullptr) {
        ALOGE("%s: handle or backend buffer is null", __func__);
        return android::BAD_VALUE;
    }

    return backend->mBuffer->lock(static_cast<uint32_t>(usage), vaddr, nullptr, nullptr);
}

android::status_t GrallocUtils::unlockGrallocBuffer(GrallocBufHandle* handle) {
    GraphicBufferWrapper* backend = getBackend(handle);
    if (backend == nullptr || backend->mBuffer == nullptr) {
        ALOGE("%s: handle or backend buffer is null", __func__);
        return android::BAD_VALUE;
    }

    return backend->mBuffer->unlock();
}

android::status_t GrallocUtils::getGrallocBufferSize(
        const native_handle_t* bufferHandle,
        uint64_t* size) {
    if (bufferHandle == nullptr || size == nullptr) {
        ALOGE("%s: bufferHandle or size is null", __func__);
        return android::BAD_VALUE;
    }

    return android::GraphicBufferMapper::get().getAllocationSize(bufferHandle, size);
}

android::status_t GrallocUtils::getGrallocBufferWidth(
        const native_handle_t* bufferHandle,
        uint64_t* width) {
    if (bufferHandle == nullptr || width == nullptr) {
        ALOGE("%s: bufferHandle or width is null", __func__);
        return android::BAD_VALUE;
    }

    return android::GraphicBufferMapper::get().getWidth(bufferHandle, width);
}

android::status_t GrallocUtils::getGrallocBufferHeight(
        const native_handle_t* bufferHandle,
        uint64_t* height) {
    if (bufferHandle == nullptr || height == nullptr) {
        ALOGE("%s: bufferHandle or height is null", __func__);
        return android::BAD_VALUE;
    }

    return android::GraphicBufferMapper::get().getHeight(bufferHandle, height);
}
