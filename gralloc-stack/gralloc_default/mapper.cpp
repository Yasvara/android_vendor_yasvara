// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <cutils/atomic.h>
#include <hardware/gralloc.h>
#include <hardware/hardware.h>
#include <log/log.h>

#include "gralloc_priv.h"

static int gralloc_map(gralloc_module_t const* /*module*/, buffer_handle_t handle, void** vaddr) {
    private_handle_t* hnd =
        const_cast<private_handle_t*>(reinterpret_cast<const private_handle_t*>(handle));
    if (!(hnd->flags & private_handle_t::PRIV_FLAGS_FRAMEBUFFER)) {
        size_t size = static_cast<size_t>(hnd->size);
        void* mappedAddress = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, hnd->fd, 0);
        if (mappedAddress == MAP_FAILED) {
            ALOGE("Could not mmap %s", strerror(errno));
            return -errno;
        }
        hnd->base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mappedAddress) + hnd->offset);
    }
    *vaddr = reinterpret_cast<void*>(static_cast<uintptr_t>(hnd->base));
    return 0;
}

static int gralloc_unmap(gralloc_module_t const* /*module*/, buffer_handle_t handle) {
    private_handle_t* hnd =
        const_cast<private_handle_t*>(reinterpret_cast<const private_handle_t*>(handle));
    if (!(hnd->flags & private_handle_t::PRIV_FLAGS_FRAMEBUFFER)) {
        uintptr_t base_addr = static_cast<uintptr_t>(hnd->base);
        if (base_addr >= static_cast<uintptr_t>(hnd->offset)) {
            base_addr -= static_cast<uintptr_t>(hnd->offset);
        }
        void* base = reinterpret_cast<void*>(base_addr);
        size_t size = static_cast<size_t>(hnd->size);
        if (munmap(base, size) < 0) {
            ALOGE("Could not unmap %s", strerror(errno));
        }
    }
    hnd->base = 0;
    return 0;
}

int gralloc_register_buffer(gralloc_module_t const* module, buffer_handle_t handle) {
    if (private_handle_t::validate(handle) < 0) {
        return -EINVAL;
    }

    const private_handle_t* hnd = reinterpret_cast<const private_handle_t*>(handle);
    ALOGD_IF(hnd->pid == getpid(),
             "Registering a buffer in the process that created it. "
             "This may cause memory ordering problems.");

    void* vaddr = nullptr;
    return gralloc_map(module, handle, &vaddr);
}

int gralloc_unregister_buffer(gralloc_module_t const* module, buffer_handle_t handle) {
    if (private_handle_t::validate(handle) < 0) {
        return -EINVAL;
    }

    const private_handle_t* hnd = reinterpret_cast<const private_handle_t*>(handle);
    if (hnd->base) {
        gralloc_unmap(module, handle);
    }
    return 0;
}

int mapBuffer(gralloc_module_t const* module, private_handle_t* hnd) {
    void* vaddr = nullptr;
    return gralloc_map(module, hnd, &vaddr);
}

int terminateBuffer(gralloc_module_t const* module, private_handle_t* hnd) {
    if (hnd->base) {
        gralloc_unmap(module, hnd);
    }
    return 0;
}

int gralloc_lock(gralloc_module_t const* /*module*/, buffer_handle_t handle, int /*usage*/,
                 int /*l*/, int /*t*/, int /*w*/, int /*h*/, void** vaddr) {
    if (!vaddr || private_handle_t::validate(handle) < 0) {
        return -EINVAL;
    }

    const private_handle_t* hnd = reinterpret_cast<const private_handle_t*>(handle);
    *vaddr = reinterpret_cast<void*>(static_cast<uintptr_t>(hnd->base));
    return 0;
}

int gralloc_unlock(gralloc_module_t const* /*module*/, buffer_handle_t handle) {
    if (private_handle_t::validate(handle) < 0) {
        return -EINVAL;
    }
    return 0;
}
