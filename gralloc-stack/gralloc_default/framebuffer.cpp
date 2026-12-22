// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>

#include <cutils/ashmem.h>
#include <cutils/atomic.h>
#include <hardware/gralloc.h>
#include <hardware/hardware.h>
#include <log/log.h>

#ifdef __ANDROID__
#include <linux/fb.h>
#endif

#include "gr.h"
#include "gralloc_priv.h"

#ifndef USE_PAN_DISPLAY
#define USE_PAN_DISPLAY 0
#endif

#ifndef NUM_BUFFERS
#define NUM_BUFFERS 2
#endif

enum {
    PAGE_FLIP = 0x00000001,
    LOCKED = 0x00000002,
};

struct fb_context_t {
    framebuffer_device_t device;
};

static int fb_setSwapInterval(struct framebuffer_device_t* dev, int interval) {
    if (interval < dev->minSwapInterval || interval > dev->maxSwapInterval) {
        return -EINVAL;
    }
    return 0;
}

static int fb_post(struct framebuffer_device_t* dev, buffer_handle_t buffer) {
    if (private_handle_t::validate(buffer) < 0) {
        return -EINVAL;
    }

    private_handle_t const* hnd = reinterpret_cast<private_handle_t const*>(buffer);
    private_module_t* m = reinterpret_cast<private_module_t*>(dev->common.module);

    if (hnd->flags & private_handle_t::PRIV_FLAGS_FRAMEBUFFER) {
        const size_t offset = static_cast<size_t>(hnd->base - m->framebuffer->base);
        m->info.activate = FB_ACTIVATE_VBL;
        m->info.yoffset = static_cast<uint32_t>(offset / m->finfo.line_length);
        if (ioctl(m->framebuffer->fd, FBIOPUT_VSCREENINFO, &m->info) == -1) {
            ALOGE("FBIOPUT_VSCREENINFO failed");
            return -errno;
        }
        m->currentBuffer = buffer;
    } else {
        void* fb_vaddr = nullptr;
        void* buffer_vaddr = nullptr;

        int err = m->base.lock(&m->base, m->framebuffer, GRALLOC_USAGE_SW_WRITE_RARELY, 0, 0,
                               m->info.xres, m->info.yres, &fb_vaddr);
        if (err != 0 || !fb_vaddr) {
            return err != 0 ? err : -EINVAL;
        }
        err = m->base.lock(&m->base, buffer, GRALLOC_USAGE_SW_READ_RARELY, 0, 0, m->info.xres,
                           m->info.yres, &buffer_vaddr);
        if (err != 0 || !buffer_vaddr) {
            m->base.unlock(&m->base, m->framebuffer);
            return err != 0 ? err : -EINVAL;
        }

        memcpy(fb_vaddr, buffer_vaddr, static_cast<size_t>(m->finfo.line_length) * m->info.yres);

        m->base.unlock(&m->base, buffer);
        m->base.unlock(&m->base, m->framebuffer);
    }

    return 0;
}

int mapFrameBufferLocked(struct private_module_t* module, int format) {
    if (module->framebuffer) {
        return 0;
    }

    char const* const device_template[] = {
        "/dev/graphics/fb%u",
        "/dev/fb%u",
        nullptr,
    };

    int fd = -1;
    int i = 0;
    char name[64];

    while (fd == -1 && device_template[i]) {
        snprintf(name, sizeof(name), device_template[i], 0);
        fd = open(name, O_RDWR, 0);
        i++;
    }
    if (fd < 0) {
        return -errno;
    }

    struct fb_fix_screeninfo finfo;
    memset(&finfo, 0, sizeof(finfo));
    if (ioctl(fd, FBIOGET_FSCREENINFO, &finfo) == -1) {
        close(fd);
        return -errno;
    }

    struct fb_var_screeninfo info;
    memset(&info, 0, sizeof(info));
    if (ioctl(fd, FBIOGET_VSCREENINFO, &info) == -1) {
        close(fd);
        return -errno;
    }

    info.reserved[0] = 0;
    info.reserved[1] = 0;
    info.reserved[2] = 0;
    info.xoffset = 0;
    info.yoffset = 0;
    info.activate = FB_ACTIVATE_NOW;
    info.yres_virtual = info.yres * NUM_BUFFERS;

    switch (format) {
        case HAL_PIXEL_FORMAT_RGBA_8888:
            info.bits_per_pixel = 32;
            info.red.offset = 0;
            info.red.length = 8;
            info.green.offset = 8;
            info.green.length = 8;
            info.blue.offset = 16;
            info.blue.length = 8;
            break;
        default:
            ALOGW("unknown format: %d", format);
            break;
    }

    uint32_t flags = PAGE_FLIP;
#if USE_PAN_DISPLAY
    if (ioctl(fd, FBIOPAN_DISPLAY, &info) == -1) {
        ALOGW("FBIOPAN_DISPLAY failed, page flipping not supported");
#else
    if (ioctl(fd, FBIOPUT_VSCREENINFO, &info) == -1) {
        ALOGW("FBIOPUT_VSCREENINFO failed, page flipping not supported");
#endif
        info.yres_virtual = info.yres;
        flags &= ~PAGE_FLIP;
    }

    if (info.yres_virtual < info.yres * 2) {
        info.yres_virtual = info.yres;
        flags &= ~PAGE_FLIP;
        ALOGW("page flipping not supported (yres_virtual=%d, requested=%d)", info.yres_virtual,
              info.yres * 2);
    }

    if (ioctl(fd, FBIOGET_VSCREENINFO, &info) == -1) {
        close(fd);
        return -errno;
    }

    uint64_t refreshQuotient =
        static_cast<uint64_t>(info.upper_margin + info.lower_margin + info.yres) *
        (info.left_margin + info.right_margin + info.xres) * info.pixclock;

    int refreshRate =
        refreshQuotient > 0 ? static_cast<int>(1000000000000000LLU / refreshQuotient) : 0;
    if (refreshRate == 0) {
        refreshRate = 60 * 1000;
    }

    if (static_cast<int>(info.width) <= 0 || static_cast<int>(info.height) <= 0) {
        info.width = static_cast<uint32_t>((info.xres * 25.4f) / 160.0f + 0.5f);
        info.height = static_cast<uint32_t>((info.yres * 25.4f) / 160.0f + 0.5f);
    }

    float xdpi = (info.xres * 25.4f) / info.width;
    float ydpi = (info.yres * 25.4f) / info.height;
    float fps = refreshRate / 1000.0f;

    ALOGI("using (fd=%d)\n"
          "id           = %s\n"
          "xres         = %d px\n"
          "yres         = %d px\n"
          "xres_virtual = %d px\n"
          "yres_virtual = %d px\n"
          "bpp          = %d\n"
          "r            = %2u:%u\n"
          "g            = %2u:%u\n"
          "b            = %2u:%u\n",
          fd, finfo.id, info.xres, info.yres, info.xres_virtual, info.yres_virtual,
          info.bits_per_pixel, info.red.offset, info.red.length, info.green.offset,
          info.green.length, info.blue.offset, info.blue.length);

    ALOGI("width        = %d mm (%f dpi)\n"
          "height       = %d mm (%f dpi)\n"
          "refresh rate = %.2f Hz\n",
          info.width, xdpi, info.height, ydpi, fps);

    if (ioctl(fd, FBIOGET_FSCREENINFO, &finfo) == -1) {
        close(fd);
        return -errno;
    }

    if (finfo.smem_len <= 0) {
        close(fd);
        return -EINVAL;
    }

    module->flags = flags;
    module->info = info;
    module->finfo = finfo;
    module->xdpi = xdpi;
    module->ydpi = ydpi;
    module->fps = fps;

    size_t fbSize = roundUpToPageSize(static_cast<size_t>(finfo.line_length) * info.yres_virtual);
    module->framebuffer = new private_handle_t(dup(fd), static_cast<int>(fbSize), 0);
    module->numBuffers = info.yres_virtual / info.yres;
    module->bufferMask = 0;

    void* vaddr = mmap(nullptr, fbSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (vaddr == MAP_FAILED) {
        int err = -errno;
        ALOGE("Error mapping the framebuffer (%s)", strerror(-err));
        if (module->framebuffer) {
            if (module->framebuffer->fd >= 0) {
                close(module->framebuffer->fd);
            }
            delete module->framebuffer;
            module->framebuffer = nullptr;
        }
        return err;
    }
    module->framebuffer->base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(vaddr));
    memset(vaddr, 0, fbSize);
    return 0;
}

static int mapFrameBuffer(struct private_module_t* module) {
    pthread_mutex_lock(&module->lock);
    int err = mapFrameBufferLocked(module, HAL_PIXEL_FORMAT_RGBA_8888);
    pthread_mutex_unlock(&module->lock);
    return err;
}

static int fb_close(struct hw_device_t* dev) {
    fb_context_t* ctx = reinterpret_cast<fb_context_t*>(dev);
    if (ctx) {
        free(ctx);
    }
    return 0;
}

int fb_device_open(hw_module_t const* module, const char* name, hw_device_t** device) {
    int status = -EINVAL;
    if (!strcmp(name, GRALLOC_HARDWARE_FB0)) {
        fb_context_t* dev = static_cast<fb_context_t*>(calloc(1, sizeof(*dev)));
        if (!dev) {
            return -ENOMEM;
        }
        dev->device.common.tag = HARDWARE_DEVICE_TAG;
        dev->device.common.version = 0;
        dev->device.common.module = const_cast<hw_module_t*>(module);
        dev->device.common.close = fb_close;
        dev->device.setSwapInterval = fb_setSwapInterval;
        dev->device.post = fb_post;
        dev->device.setUpdateRect = nullptr;

        private_module_t* m =
            const_cast<private_module_t*>(reinterpret_cast<const private_module_t*>(module));
        status = mapFrameBuffer(m);
        if (status >= 0) {
            int stride = m->finfo.line_length / (m->info.bits_per_pixel >> 3);
            int format = (m->info.bits_per_pixel == 32)
                             ? (m->info.red.offset ? HAL_PIXEL_FORMAT_BGRA_8888
                                                   : HAL_PIXEL_FORMAT_RGBX_8888)
                             : HAL_PIXEL_FORMAT_RGB_565;
            const_cast<uint32_t&>(dev->device.flags) = 0;
            const_cast<uint32_t&>(dev->device.width) = m->info.xres;
            const_cast<uint32_t&>(dev->device.height) = m->info.yres;
            const_cast<int&>(dev->device.stride) = stride;
            const_cast<int&>(dev->device.format) = format;
            const_cast<float&>(dev->device.xdpi) = m->xdpi;
            const_cast<float&>(dev->device.ydpi) = m->ydpi;
            const_cast<float&>(dev->device.fps) = m->fps;
            const_cast<int&>(dev->device.minSwapInterval) = 1;
            const_cast<int&>(dev->device.maxSwapInterval) = 1;
            *device = &dev->device.common;
        } else {
            free(dev);
        }
    }
    return status;
}
