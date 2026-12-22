// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <cutils/ashmem.h>
#include <cutils/atomic.h>
#include <hardware/gralloc.h>
#include <hardware/hardware.h>
#include <log/log.h>

#include "gr.h"
#include "gralloc_priv.h"

struct gralloc_context_t {
    alloc_device_t device;
};

static int gralloc_alloc_buffer(alloc_device_t* dev, size_t size, int usage,
                                buffer_handle_t* pHandle);

int fb_device_open(const hw_module_t* module, const char* name, hw_device_t** device);
static int gralloc_device_open(const hw_module_t* module, const char* name, hw_device_t** device);

extern int gralloc_lock(gralloc_module_t const* module, buffer_handle_t handle, int usage, int l,
                        int t, int w, int h, void** vaddr);
extern int gralloc_unlock(gralloc_module_t const* module, buffer_handle_t handle);
extern int gralloc_register_buffer(gralloc_module_t const* module, buffer_handle_t handle);
extern int gralloc_unregister_buffer(gralloc_module_t const* module, buffer_handle_t handle);

static struct hw_module_methods_t gralloc_module_methods = {
    .open = gralloc_device_open,
};

struct private_module_t HAL_MODULE_INFO_SYM = {
    .base = {
        .common = {
            .tag = HARDWARE_MODULE_TAG,
            .version_major = 1,
            .version_minor = 0,
            .id = GRALLOC_HARDWARE_MODULE_ID,
            .name = "Graphics Memory Allocator Module",
            .author = "The Android Open Source Project",
            .methods = &gralloc_module_methods,
        },
        .registerBuffer = gralloc_register_buffer,
        .unregisterBuffer = gralloc_unregister_buffer,
        .lock = gralloc_lock,
        .unlock = gralloc_unlock,
    },
    .framebuffer = 0,
    .flags = 0,
    .numBuffers = 0,
    .bufferMask = 0,
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .currentBuffer = 0,
};

static int gralloc_alloc_framebuffer_locked(alloc_device_t* dev, size_t size, int format, int usage,
                                            buffer_handle_t* pHandle) {
    private_module_t* m = reinterpret_cast<private_module_t*>(dev->common.module);

    if (m->framebuffer == nullptr) {
        int err = mapFrameBufferLocked(m, format);
        if (err < 0) {
            return err;
        }
    }

    const uint32_t bufferMask = m->bufferMask;
    const uint32_t numBuffers = m->numBuffers;
    const size_t bufferSize = static_cast<size_t>(m->finfo.line_length) * m->info.yres;
    if (numBuffers == 1) {
        int newUsage = (usage & ~GRALLOC_USAGE_HW_FB) | GRALLOC_USAGE_HW_2D;
        return gralloc_alloc_buffer(dev, bufferSize, newUsage, pHandle);
    }

    if (numBuffers == 0 || numBuffers >= 32) {
        return -ENOMEM;
    }

    if (bufferMask >= ((1UL << numBuffers) - 1)) {
        return -ENOMEM;
    }

    intptr_t vaddr = static_cast<intptr_t>(m->framebuffer->base);
    private_handle_t* hnd = new private_handle_t(dup(m->framebuffer->fd), static_cast<int>(size),
                                                 private_handle_t::PRIV_FLAGS_FRAMEBUFFER);

    for (uint32_t i = 0; i < numBuffers; i++) {
        if ((bufferMask & (1UL << i)) == 0) {
            m->bufferMask |= static_cast<uint32_t>(1UL << i);
            break;
        }
        vaddr += static_cast<intptr_t>(bufferSize);
    }

    hnd->base = static_cast<uint64_t>(vaddr);
    hnd->offset = static_cast<int>(vaddr - static_cast<intptr_t>(m->framebuffer->base));
    *pHandle = hnd;
    return 0;
}

static int gralloc_alloc_framebuffer(alloc_device_t* dev, size_t size, int format, int usage,
                                     buffer_handle_t* pHandle) {
    private_module_t* m = reinterpret_cast<private_module_t*>(dev->common.module);
    pthread_mutex_lock(&m->lock);
    int err = gralloc_alloc_framebuffer_locked(dev, size, format, usage, pHandle);
    pthread_mutex_unlock(&m->lock);
    return err;
}

static int gralloc_alloc_buffer(alloc_device_t* dev, size_t size, int /*usage*/,
                                buffer_handle_t* pHandle) {
    int err = 0;
    int fd = -1;

    size = roundUpToPageSize(size);
    fd = ashmem_create_region("gralloc-buffer", size);
    if (fd < 0) {
        ALOGE("couldn't create ashmem (%s)", strerror(-errno));
        err = -errno;
    }

    if (err == 0) {
        private_handle_t* hnd = new private_handle_t(fd, static_cast<int>(size), 0);
        gralloc_module_t* module = reinterpret_cast<gralloc_module_t*>(dev->common.module);
        err = mapBuffer(module, hnd);
        if (err == 0) {
            *pHandle = hnd;
        } else {
            close(fd);
            delete hnd;
        }
    }

    ALOGE_IF(err, "gralloc failed err=%s", strerror(-err));
    return err;
}

static inline size_t alignUp(size_t value, size_t alignment) {
    return ((value + alignment - 1) / alignment) * alignment;
}

static int gralloc_alloc(alloc_device_t* dev, int width, int height, int format, int usage,
                         buffer_handle_t* pHandle, int* pStride) {
    if (!pHandle || !pStride || width <= 0 || height <= 0) {
        return -EINVAL;
    }

    int bytesPerPixel = 0;
    switch (format) {
        case HAL_PIXEL_FORMAT_RGBA_FP16:
            bytesPerPixel = 8;
            break;
        case HAL_PIXEL_FORMAT_RGBA_8888:
        case HAL_PIXEL_FORMAT_RGBX_8888:
        case HAL_PIXEL_FORMAT_BGRA_8888:
            bytesPerPixel = 4;
            break;
        case HAL_PIXEL_FORMAT_RGB_888:
            bytesPerPixel = 3;
            break;
        case HAL_PIXEL_FORMAT_RGB_565:
        case HAL_PIXEL_FORMAT_RAW16:
            bytesPerPixel = 2;
            break;
        case HAL_PIXEL_FORMAT_BLOB:
            bytesPerPixel = 1;
            break;
        default:
            ALOGE("gralloc_alloc bad format %d", format);
            return -EINVAL;
    }

    const size_t tileWidth = 2;
    const size_t tileHeight = 2;

    size_t stride = alignUp(static_cast<size_t>(width), tileWidth);
    size_t alignedHeight = alignUp(static_cast<size_t>(height), tileHeight);
    size_t pixels = 0;
    size_t bytes = 0;
    size_t size = 0;
    if (__builtin_mul_overflow(alignedHeight, stride, &pixels) ||
        __builtin_mul_overflow(pixels, static_cast<size_t>(bytesPerPixel), &bytes) ||
        __builtin_add_overflow(bytes, static_cast<size_t>(4), &size) ||
        size > static_cast<size_t>(INT_MAX)) {
        ALOGE("gralloc_alloc size overflow (%dx%d bpp=%d)", width, height, bytesPerPixel);
        return -EINVAL;
    }

    int err;
    if (usage & GRALLOC_USAGE_HW_FB) {
        err = gralloc_alloc_framebuffer(dev, size, format, usage, pHandle);
    } else {
        err = gralloc_alloc_buffer(dev, size, usage, pHandle);
    }

    if (err < 0) {
        return err;
    }

    *pStride = static_cast<int>(stride);
    return 0;
}

static int gralloc_free(alloc_device_t* dev, buffer_handle_t handle) {
    if (private_handle_t::validate(handle) < 0) {
        return -EINVAL;
    }

    private_handle_t const* hnd = reinterpret_cast<private_handle_t const*>(handle);
    if (hnd->flags & private_handle_t::PRIV_FLAGS_FRAMEBUFFER) {
        private_module_t* m = reinterpret_cast<private_module_t*>(dev->common.module);
        pthread_mutex_lock(&m->lock);
        const size_t bufferSize = static_cast<size_t>(m->finfo.line_length) * m->info.yres;
        if (bufferSize > 0 && m->framebuffer != nullptr && hnd->base >= m->framebuffer->base) {
            uint32_t index = static_cast<uint32_t>((hnd->base - m->framebuffer->base) / bufferSize);
            if (index < m->numBuffers && index < 32) {
                m->bufferMask &= ~(1U << index);
            }
        }
        pthread_mutex_unlock(&m->lock);
    } else {
        gralloc_module_t* module = reinterpret_cast<gralloc_module_t*>(dev->common.module);
        terminateBuffer(module, const_cast<private_handle_t*>(hnd));
    }

    close(hnd->fd);
    delete hnd;
    return 0;
}

static int gralloc_close(struct hw_device_t* dev) {
    gralloc_context_t* ctx = reinterpret_cast<gralloc_context_t*>(dev);
    if (ctx) {
        free(ctx);
    }
    return 0;
}

static int gralloc_device_open(const hw_module_t* module, const char* name, hw_device_t** device) {
    int status = -EINVAL;
    if (!strcmp(name, GRALLOC_HARDWARE_GPU0)) {
        gralloc_context_t* dev = static_cast<gralloc_context_t*>(calloc(1, sizeof(*dev)));
        if (!dev) {
            return -ENOMEM;
        }
        dev->device.common.tag = HARDWARE_DEVICE_TAG;
        dev->device.common.version = 0;
        dev->device.common.module = const_cast<hw_module_t*>(module);
        dev->device.common.close = gralloc_close;
        dev->device.alloc = gralloc_alloc;
        dev->device.free = gralloc_free;

        *device = &dev->device.common;
        status = 0;
    } else {
        status = fb_device_open(module, name, device);
    }
    return status;
}
