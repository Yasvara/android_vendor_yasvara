// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

#include <cutils/native_handle.h>
#include <ui/GraphicBuffer.h>
#include <utils/Errors.h>
#include <utils/StrongPointer.h>

// Opaque handle layout matching the proprietary vendor ABI (16 bytes total):
//   +0x00: const native_handle_t* bufferHandle
//   +0x08: GraphicBufferWrapper* backend
struct GraphicBufferWrapper {
    android::sp<android::GraphicBuffer> mBuffer;

    explicit GraphicBufferWrapper(android::sp<android::GraphicBuffer> buffer);
};

static_assert(sizeof(GraphicBufferWrapper) == 8,
              "GraphicBufferWrapper must match 8-byte ABI layout");

struct GrallocBufHandle {
    const native_handle_t* bufferHandle;
    void* backend;
};

static_assert(sizeof(GrallocBufHandle) == 16,
              "GrallocBufHandle must match 16-byte ABI layout");

// Free-function exports matching exact mangled signatures:
//   _Z21allocateGraphicBufferjjim
//   _Z29createGraphicBufferFromHandlejjimjPK13native_handle
android::sp<android::GraphicBuffer> allocateGraphicBuffer(
        uint32_t width,
        uint32_t height,
        int32_t format,
        uint64_t usage);

android::sp<android::GraphicBuffer> createGraphicBufferFromHandle(
        uint32_t width,
        uint32_t height,
        int32_t format,
        uint64_t usage,
        uint32_t stride,
        const native_handle_t* handle);

class GrallocUtils {
  public:
    static void allocateGrallocBuffer(
            uint32_t width,
            uint32_t height,
            int32_t format,
            uint64_t usage,
            GrallocBufHandle* handle,
            uint32_t* stride);

    static void createGrallocBuffer(
            uint32_t width,
            uint32_t height,
            int32_t format,
            uint64_t usage,
            uint32_t stride,
            const native_handle_t* bufferHandle,
            GrallocBufHandle* handle);

    static void freeGrallocBuffer(GrallocBufHandle* handle);

    static android::status_t lockGrallocBuffer(
            GrallocBufHandle* handle,
            uint64_t usage,
            void** vaddr);

    static android::status_t unlockGrallocBuffer(GrallocBufHandle* handle);

    static android::status_t getGrallocBufferSize(
            const native_handle_t* bufferHandle,
            uint64_t* size);

    static android::status_t getGrallocBufferWidth(
            const native_handle_t* bufferHandle,
            uint64_t* width);

    static android::status_t getGrallocBufferHeight(
            const native_handle_t* bufferHandle,
            uint64_t* height);
};
