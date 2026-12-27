// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "YasvaraMialgoUtil"

#include "mialgo_internal.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <dlfcn.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <unistd.h>

#include <log/log.h>

namespace mialgo2 {

int32_t MiaUtil::calcOffset(const MiaFrameInfo& info,
                            const MiaPaddingInfo* pad,
                            MiaLenOffsetInfo* out) {
    return yasvara_mialgo_calc_offset(
            info.format, info.width, info.height, info.blobSize, pad, out);
}

bool MiaUtil::copyFrame(const MiaFrame* src, MiaFrame* dst) {
    if (!src || !dst) return false;
    const uint32_t fmt = src->format.format;
    // Verified bitmask 0xc00020000: only 0x11 (NV21), 0x22 (IMPL_DEF), 0x23 (YUV420_888)
    if (fmt != 0x11 && fmt != 0x22 && fmt != 0x23) {
        ALOGE("MiaUtil::copyFrame: unsupported format 0x%x", fmt);
        return false;
    }
    if (!src->pAddr[0] || !dst->pAddr[0]) return false;

    const uint32_t copyW = std::min(src->format.stride ? src->format.stride : src->format.width,
                                    dst->format.stride ? dst->format.stride : dst->format.width);
    const uint32_t copyH = std::min(src->format.height, dst->format.height);
    const uint32_t srcStride = src->format.stride ? src->format.stride : src->format.width;
    const uint32_t dstStride = dst->format.stride ? dst->format.stride : dst->format.width;

    if (yasvara_mialgo_copy_plane_2d(dst->pAddr[0], dstStride, src->pAddr[0], srcStride,
                                     copyW, copyH) != 0) {
        return false;
    }
    if (src->pAddr[1] && dst->pAddr[1]) {
        const uint32_t uvH = copyH >> 1;
        if (yasvara_mialgo_copy_plane_2d(dst->pAddr[1], dstStride, src->pAddr[1], srcStride,
                                         copyW, uvH) != 0) {
            return false;
        }
    }
    return true;
}

uint16_t MiaUtil::floatToHalf(float x) {
    return yasvara_mialgo_float_to_half(x);
}

double MiaUtil::nowMSec() {
    struct timeval tv {};
    gettimeofday(&tv, nullptr);
    return static_cast<double>(tv.tv_sec) * 1000.0 + static_cast<double>(tv.tv_usec) / 1000.0;
}

double MiaUtil::nowCpuMSec() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<double>(ts.tv_sec) * 1000.0 + static_cast<double>(ts.tv_nsec) / 1e6;
}

long MiaUtil::getAvailMemory() {
    FILE* f = std::fopen("/proc/meminfo", "rb");
    if (!f) return 0;
    char buf[256] = {};
    size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
    std::fclose(f);
    buf[n] = '\0';

    long memFree = 0;
    long cached = 0;
    if (const char* p = std::strstr(buf, "MemFree:")) {
        std::sscanf(p + 8, "%ld", &memFree);
    }
    if (const char* p = std::strstr(buf, "Cached:")) {
        std::sscanf(p + 7, "%ld", &cached);
    }
    return memFree + cached;
}

long MiaUtil::getTotalRAM() {
    static long sTotalRam = []() -> long {
        struct sysinfo si {};
        if (sysinfo(&si) == 0) {
            return static_cast<long>(si.totalram) * static_cast<long>(si.mem_unit);
        }
        return static_cast<long>(12ULL * 1024ULL * 1024ULL * 1024ULL);
    }();
    return sTotalRam;
}

bool MiaUtil::isDumpVisible() {
    return access("/sdcard/DCIM/Camera/algoup_dump_images", F_OK) == 0;
}

void* MiaUtil::libMap(const char* name, const char* dir) {
    if (!name || !dir) return nullptr;
    char path[4096];
    int n = std::snprintf(path, sizeof(path), "%s%s.so", dir, name);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(path)) return nullptr;
    return libMap(path);
}

void* MiaUtil::libMap(const char* path) {
    if (!path) return nullptr;
    void* h = dlopen(path, RTLD_NOW);
    if (!h) {
        ALOGW("MiaUtil::libMap(%s) failed: %s", path, dlerror());
    }
    return h;
}

int32_t MiaUtil::libUnmap(void* handle) {
    return handle ? dlclose(handle) : 0;
}

void* MiaUtil::libGetAddr(void* handle, const char* sym) {
    if (!handle || !sym) return nullptr;
    return dlsym(handle, sym);
}

}  // namespace mialgo2
