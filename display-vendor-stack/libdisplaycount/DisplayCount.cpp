// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "displaycount"

#include "DisplayCount.h"

#include <cutils/properties.h>
#include <fcntl.h>
#include <log/log.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace android {

namespace {

constexpr const char* kDispFeatureDev = "/dev/mi_display/disp_feature";
constexpr const char* kDispCountSysfs0 = "/sys/class/mi_display/disp-DSI-0/disp_count";
constexpr const char* kDispCountSysfs1 = "/sys/class/mi_display/disp-DSI-1/disp_count";
constexpr const char* kDispCountData0 = "/data/vendor/display/display_count_data.txt";
constexpr const char* kDispCountData1 = "/data/vendor/display/display_count_data_sec.txt";
constexpr const char* kWpInfoPath = "/sys/class/mi_display/disp-DSI-0/wp_info";
constexpr const char* kMipiRwPath = "/sys/class/mi_display/disp-DSI-0/mipi_rw";
constexpr const char* kPanel0Brightness = "/sys/class/backlight/panel0-backlight/brightness";
constexpr const char* kPanel1Brightness = "/sys/class/backlight/panel1-backlight/brightness";
constexpr const char* kPanel0MaxBrightness = "/sys/class/backlight/panel0-backlight/max_brightness";
constexpr const char* kDozeBrightnessPath = "/sys/class/drm/card0-DSI-1/doze_brightness";
constexpr const char* kFallbackThermalTemp = "/sys/class/thermal/thermal_zone3/temp";
constexpr const char* kMqsCaptureProp =
    "ro.vendor.display.uiservice_mqs_common_log_capture.enable";

constexpr size_t kCountBufSize = 4096;
constexpr size_t kEventBufSize = 256;

struct DispBase {
    uint32_t flag;
    uint32_t disp_id;
};

struct DispEventReq {
    DispBase base;
    uint32_t type;
};

struct DispEventResp {
    DispBase base;
    uint32_t type;
    uint32_t length;
    uint8_t data[];
};

#ifndef MI_DISP_IOCTL_REGISTER_EVENT
#define MI_DISP_IOCTL_MAGIC 'D'
#define MI_DISP_IOCTL_REGISTER_EVENT _IOW(MI_DISP_IOCTL_MAGIC, 0x07, struct DispEventReq)
#endif

constexpr uint32_t kMiDispEventMqsCommon = 0x0E;
constexpr uint32_t kMiDispEventIdlePower = 0x0F;

using DcCallbackFn = int (*)(int, int, float, float, float);

int writeNodeString(const char* path, const char* data, const char* tag) {
    if (!path || !data) {
        ALOGE("%s, invalid param", tag);
        return -EINVAL;
    }
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        ALOGE("%s, open %s failed, error = %s", tag, path, std::strerror(errno));
        return -errno;
    }
    const size_t len = std::strlen(data);
    ssize_t written = write(fd, data, len);
    int savedErrno = errno;
    close(fd);
    if (written < 0 || static_cast<size_t>(written) != len) {
        ALOGE("%s, write (%s) node failed ret=%zd!", tag, path, written);
        return written < 0 ? -savedErrno : -EIO;
    }
    ALOGD("successfully write %s into %s", data, path);
    return 0;
}

int readNodeInt(const char* path, int* outVal, const char* tag) {
    if (!path || !outVal) {
        return -EINVAL;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        ALOGE("%s, open %s failed, error = %s", tag, path, std::strerror(errno));
        return -errno;
    }
    char buf[128]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    int savedErrno = errno;
    close(fd);
    if (n <= 0) {
        return n < 0 ? -savedErrno : -EIO;
    }
    char* end = nullptr;
    long val = std::strtol(buf, &end, 10);
    if (end == buf) {
        return -EINVAL;
    }
    *outVal = static_cast<int>(val);
    return 0;
}

}  // namespace

int disp_log_en = 0;

void* DisplayUtil::mCallback = nullptr;
pthread_mutex_t DisplayUtil::mCallbackLock = PTHREAD_MUTEX_INITIALIZER;
bool DisplayUtil::mDCCBEnable = false;

int DisplayUtil::matrix_inverse(float (*mat)[6]) {
    if (!mat) {
        ALOGE("%s, matrix pointer is null!", __func__);
        return -EINVAL;
    }

    float inv[6][6]{};
    for (int i = 0; i < 6; ++i) {
        inv[i][i] = 1.0f;
    }

    for (int i = 0; i < 6; ++i) {
        float diag = mat[i][i];
        if (std::fabs(diag) < 1e-12f) {
            ALOGE("%s, matrix diagonal element is zero!", __func__);
            return -EINVAL;
        }
        float invDiag = 1.0f / diag;
#if defined(__aarch64__)
        const float32x4_t vInvDiag4 = vdupq_n_f32(invDiag);
        const float32x2_t vInvDiag2 = vdup_n_f32(invDiag);

        const float32x4_t vMatI0 = vmulq_f32(vld1q_f32(&mat[i][0]), vInvDiag4);
        const float32x2_t vMatI1 = vmul_f32(vld1_f32(&mat[i][4]), vInvDiag2);
        vst1q_f32(&mat[i][0], vMatI0);
        vst1_f32(&mat[i][4], vMatI1);

        const float32x4_t vInvI0 = vmulq_f32(vld1q_f32(&inv[i][0]), vInvDiag4);
        const float32x2_t vInvI1 = vmul_f32(vld1_f32(&inv[i][4]), vInvDiag2);
        vst1q_f32(&inv[i][0], vInvI0);
        vst1_f32(&inv[i][4], vInvI1);

        for (int k = 0; k < 6; ++k) {
            if (k == i) continue;
            const float factor = mat[k][i];
            const float32x4_t vFactor4 = vdupq_n_f32(factor);
            const float32x2_t vFactor2 = vdup_n_f32(factor);

            vst1q_f32(&mat[k][0], vfmsq_f32(vld1q_f32(&mat[k][0]), vFactor4, vMatI0));
            vst1_f32(&mat[k][4], vfms_f32(vld1_f32(&mat[k][4]), vFactor2, vMatI1));
            vst1q_f32(&inv[k][0], vfmsq_f32(vld1q_f32(&inv[k][0]), vFactor4, vInvI0));
            vst1_f32(&inv[k][4], vfms_f32(vld1_f32(&inv[k][4]), vFactor2, vInvI1));
        }
#else
        for (int j = 0; j < 6; ++j) {
            mat[i][j] *= invDiag;
            inv[i][j] *= invDiag;
        }
        for (int k = 0; k < 6; ++k) {
            if (k == i) continue;
            float factor = mat[k][i];
            for (int j = 0; j < 6; ++j) {
                mat[k][j] -= factor * mat[i][j];
                inv[k][j] -= factor * inv[i][j];
            }
        }
#endif
    }

    std::memcpy(mat, inv, sizeof(inv));
    return 0;
}

int DisplayUtil::parseLine(const char* src, const char* delim, char** tokens,
                           unsigned int maxTokens, unsigned int* outCount) {
    if (!src || !delim || !tokens || !outCount || maxTokens == 0) {
        ALOGE("%s, invalid parameter!", __func__);
        return -EINVAL;
    }
    size_t len = std::strlen(src);
    char* copy = static_cast<char*>(std::malloc(len + 1));
    if (!copy) {
        ALOGE("%s, Failed malloc", __func__);
        return -ENOMEM;
    }
    std::memcpy(copy, src, len + 1);

    unsigned int count = 0;
    char* savePtr = nullptr;
    char* tok = strtok_r(copy, delim, &savePtr);
    while (tok && count < maxTokens) {
        tokens[count++] = tok;
        tok = strtok_r(nullptr, delim, &savePtr);
    }
    *outCount = count;
    std::free(copy);
    return 0;
}

int DisplayUtil::getPanelName(int /*displayId*/, char* /*outName*/) { return 0; }
int DisplayUtil::getPanelInfo(int /*displayId*/, PanelInfo* /*outInfo*/) { return 0; }
int DisplayUtil::getDisplayMode(int /*displayId*/, PanelInfo* /*outInfo*/) { return 0; }

int DisplayUtil::readPanelMaxLuminance(int& outMaxLum) {
    int fd = open(kWpInfoPath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        ALOGE("%s, open fb wp_info node failed!", __func__);
        return -errno;
    }
    char buf[256]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        ALOGE("%s, read wp_info node failed!", __func__);
        return -EIO;
    }
    unsigned int val = 0;
    if (std::sscanf(buf, "%*s %*s %x", &val) == 1) {
        outMaxLum = static_cast<int>(val);
        return 0;
    }
    return -EINVAL;
}

int DisplayUtil::readWPMaxBrightness(long* outMax) {
    if (!outMax) return -EINVAL;
    int fd = open(kPanel0MaxBrightness, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        ALOGE("%s, open fb max_brightness node failed!", __func__);
        return -errno;
    }
    char buf[64]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        ALOGE("%s, read max_brightness node failed!", __func__);
        return -EIO;
    }
    char* end = nullptr;
    long val = std::strtol(buf, &end, 10);
    if (end == buf) return -EINVAL;
    *outMax = val;
    return 0;
}

int DisplayUtil::readMaxBrightness(long* outMax) {
    if (!outMax) return -EINVAL;
    int maxBl = 0;
    int ret = readNodeInt(kPanel0MaxBrightness, &maxBl, __func__);
    if (ret != 0) return ret;
    *outMax = maxBl;
    return 0;
}

int DisplayUtil::readPanelWhiteXYCoordinate(int& outX, int& outY) {
    int fd = open(kWpInfoPath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        ALOGE("%s, open fb wp_info node failed!", __func__);
        return -errno;
    }
    char buf[256]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        ALOGE("%s, read wp_info node failed!", __func__);
        return -EIO;
    }
    int x = 0, y = 0;
    if (std::sscanf(buf, "%x %x", &x, &y) == 2) {
        outX = x;
        outY = y;
        return 0;
    }
    return -EINVAL;
}

int DisplayUtil::readPanelNTC(int* outTemp) {
    if (!outTemp) return -EINVAL;
    char path[128]{};
    char typeBuf[64]{};
    for (int i = 0; i < 64; ++i) {
        std::snprintf(path, sizeof(path), "/sys/class/thermal/thermal_zone%d/type", i);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, typeBuf, sizeof(typeBuf) - 1);
        close(fd);
        if (n <= 0) continue;
        typeBuf[n] = '\0';
        if (std::strncmp(typeBuf, "backlight_therm", 15) == 0) {
            std::snprintf(path, sizeof(path), "/sys/class/thermal/thermal_zone%d/temp", i);
            return readNodeInt(path, outTemp, __func__);
        }
    }
    return -ENOENT;
}

int DisplayUtil::readPanelTemp(int* outTemp) {
    int ret = readPanelNTC(outTemp);
    if (ret == 0) return 0;
    return readNodeInt(kFallbackThermalTemp, outTemp, __func__);
}

int DisplayUtil::writePanelDsiCmds(char* cmd) {
    if (!cmd) return -EINVAL;
    FILE* fp = std::fopen(kMipiRwPath, "w");
    if (!fp) {
        ALOGE("open file error: %s", std::strerror(errno));
        return -errno;
    }
    size_t len = std::strlen(cmd);
    size_t written = std::fwrite(cmd, 1, len, fp);
    std::fclose(fp);
    return written == len ? 0 : -EIO;
}

int DisplayUtil::writeDCBacklight(char* value) {
    return writeNodeString(kPanel0Brightness, value, __func__);
}

int DisplayUtil::writeDualBacklight(char* value) {
    int r0 = writeNodeString(kPanel0Brightness, value, __func__);
    int r1 = writeNodeString(kPanel1Brightness, value, __func__);
    return (r0 == 0 && r1 == 0) ? 0 : -EIO;
}

int DisplayUtil::writeDozeBrightness(char* value) {
    if (!value) return -EINVAL;
    return writeNodeString(kDozeBrightnessPath, value, __func__);
}

void DisplayUtil::cct_to_xy(double cct, double* outX, double* outY) {
    if (!outX || !outY) return;
    double T = cct < 1667.0 ? 1667.0 : (cct > 25000.0 ? 25000.0 : cct);
    double invT = 1000.0 / T;
    double invT2 = invT * invT;
    double invT3 = invT2 * invT;

    double x = (T <= 4000.0)
                   ? (-0.2661239 * invT3 - 0.2343589 * invT2 + 0.8776956 * invT + 0.179910)
                   : (-3.0258469 * invT3 + 2.1070379 * invT2 + 0.2226347 * invT + 0.240390);
    double x2 = x * x;
    double x3 = x2 * x;
    double y = 0.0;
    if (T <= 2222.0) {
        y = -1.1063814 * x3 - 1.34811020 * x2 + 2.18555832 * x - 0.20219683;
    } else if (T <= 4000.0) {
        y = -0.9549476 * x3 - 1.37418593 * x2 + 2.09137015 * x - 0.16748867;
    } else {
        y = 3.0817580 * x3 - 5.87338670 * x2 + 3.75112997 * x - 0.37001483;
    }
    *outX = x;
    *outY = y;
}

void DisplayUtil::xy_to_XYZ(double x, double y, double* outX, double* outY, double* outZ) {
    if (!outX || !outY || !outZ || std::fabs(y) < 1e-12) return;
    *outY = 1.0;
    *outX = x / y;
    *outZ = (1.0 - x - y) / y;
}

void DisplayUtil::xy_to_cct(double x, double y, double* outCct) {
    if (!outCct || std::fabs(0.1858 - y) < 1e-12) return;
    double n = (x - 0.3320) / (0.1858 - y);
    *outCct = 449.0 * std::pow(n, 3.0) + 3525.0 * std::pow(n, 2.0) + 6823.3 * n + 5520.33;
}

void DisplayUtil::xy_to_ulvl(double x, double y, double* outU, double* outV) {
    if (!outU || !outV) return;
    double denom = -2.0 * x + 12.0 * y + 3.0;
    if (std::fabs(denom) < 1e-12) return;
    *outU = (4.0 * x) / denom;
    *outV = (9.0 * y) / denom;
}

void DisplayUtil::ulvl_to_xy(double u, double v, double* outX, double* outY) {
    if (!outX || !outY) return;
    double denom = 6.0 * u - 16.0 * v + 12.0;
    if (std::fabs(denom) < 1e-12) return;
    *outX = (9.0 * u) / denom;
    *outY = (4.0 * v) / denom;
}

void DisplayUtil::registerCallback(void* cb) {
    pthread_mutex_lock(&mCallbackLock);
    mCallback = cb;
    pthread_mutex_unlock(&mCallbackLock);
}

bool DisplayUtil::isRegisterCallbackDone() {
    pthread_mutex_lock(&mCallbackLock);
    bool done = (mCallback != nullptr);
    pthread_mutex_unlock(&mCallbackLock);
    return done;
}

int DisplayUtil::onCallback(int eventType, int value, float f0, float f1, float f2) {
    pthread_mutex_lock(&mCallbackLock);
    auto fn = reinterpret_cast<DcCallbackFn>(mCallback);
    bool enabled = mDCCBEnable;
    pthread_mutex_unlock(&mCallbackLock);

    if (!fn || !enabled) {
        return 0;
    }
    return fn(eventType, value, f0, f1, f2);
}

void DisplayUtil::setDCParseCallbackEnable(bool enable) {
    ALOGI("Setting mDCCBEnable %d", enable ? 1 : 0);
    pthread_mutex_lock(&mCallbackLock);
    mDCCBEnable = enable;
    pthread_mutex_unlock(&mCallbackLock);
}

DisplayCountThread::DisplayCountThread(int displayId)
    : Thread(false), mDisplayId(displayId) {
    mMqsCaptureEnabled = property_get_bool(kMqsCaptureProp, false);
    if (pthread_create(&mThread, nullptr, &DisplayCountThread::ThreadWrapperDisplayCount, this) ==
        0) {
        mThreadStarted = true;
    }
}

DisplayCountThread::~DisplayCountThread() {
    requestExit();
    if (mDispFeatureFd >= 0) {
        close(mDispFeatureFd);
        mDispFeatureFd = -1;
    }
    if (mThreadStarted) {
        pthread_join(mThread, nullptr);
        mThreadStarted = false;
    }
}

void* DisplayCountThread::ThreadWrapperDisplayCount(void* arg) {
    auto* self = static_cast<DisplayCountThread*>(arg);
    if (self) {
        self->run("DisplayCountThread", PRIORITY_NORMAL, 0);
    }
    pthread_exit(nullptr);
    return nullptr;
}

int DisplayCountThread::SaveDispayCount() {
    const char* srcPath = (mDisplayId == 0) ? kDispCountSysfs0 : kDispCountSysfs1;
    const char* dstPath = (mDisplayId == 0) ? kDispCountData0 : kDispCountData1;

    int srcFd = open(srcPath, O_RDONLY | O_CLOEXEC);
    if (srcFd < 0) return -errno;
    int dstFd = open(dstPath, O_WRONLY | O_CREAT | O_CLOEXEC, 0660);
    if (dstFd < 0) {
        close(srcFd);
        return -errno;
    }

    char buf[kCountBufSize]{};
    ssize_t n = pread(srcFd, buf, sizeof(buf), 0);
    close(srcFd);
    if (n < 0) {
        close(dstFd);
        return -errno;
    }
    (void)ftruncate(dstFd, 0);
    ssize_t w = pwrite(dstFd, buf, static_cast<size_t>(n), 0);
    int savedErrno = errno;
    close(dstFd);
    return (w < 0) ? -savedErrno : 0;
}

int DisplayCountThread::restoreDisplayCount() {
    const char* srcPath = (mDisplayId == 0) ? kDispCountData0 : kDispCountData1;
    const char* dstPath = (mDisplayId == 0) ? kDispCountSysfs0 : kDispCountSysfs1;

    int srcFd = open(srcPath, O_RDONLY | O_CLOEXEC);
    if (srcFd < 0) return -errno;
    char buf[kCountBufSize]{};
    ssize_t n = read(srcFd, buf, sizeof(buf));
    close(srcFd);
    if (n < 0) return -errno;

    int dstFd = open(dstPath, O_WRONLY | O_CLOEXEC);
    if (dstFd < 0) return -errno;
    ssize_t w = write(dstFd, buf, static_cast<size_t>(n));
    int savedErrno = errno;
    close(dstFd);
    return (w < 0) ? -savedErrno : 0;
}

status_t DisplayCountThread::readyToRun() {
    if (mDispFeatureFd < 0) {
        mDispFeatureFd = open(kDispFeatureDev, O_RDWR | O_CLOEXEC);
        if (mDispFeatureFd < 0) {
            ALOGE("readyToRun open %s failed, error = %s", kDispFeatureDev, std::strerror(errno));
            return -errno;
        }
    }
    if (registerPollEvent() != 0) {
        ALOGE("register poll event failed");
        return -EIO;
    }
    return NO_ERROR;
}

int DisplayCountThread::registerPollEvent() {
    if (mDispFeatureFd < 0) {
        mDispFeatureFd = open(kDispFeatureDev, O_RDWR | O_CLOEXEC);
        if (mDispFeatureFd < 0) return -errno;
    }

    const uint32_t events[] = {kMiDispEventMqsCommon, kMiDispEventIdlePower};
    for (uint32_t evt : events) {
        DispEventReq req{};
        req.base.disp_id = static_cast<uint32_t>(mDisplayId);
        req.type = evt;
        if (ioctl(mDispFeatureFd, MI_DISP_IOCTL_REGISTER_EVENT, &req) < 0) {
            ALOGE("%s, ioctl MI_DISP_IOCTL_REGISTER_EVENT fail.", __func__);
            return -errno;
        }
    }
    return 0;
}

bool DisplayCountThread::threadLoop() {
    if (mDispFeatureFd < 0) return false;

    struct pollfd pfd{};
    pfd.fd = mDispFeatureFd;
    pfd.events = POLLIN | POLLERR;

    int pollResult = poll(&pfd, 1, 5000);
    if (pollResult <= 0) return true;

    uint8_t buf[kEventBufSize]{};
    ssize_t n = read(mDispFeatureFd, buf, sizeof(buf));
    if (n <= 0 || static_cast<size_t>(n) < sizeof(DispEventResp)) return true;

    auto* resp = reinterpret_cast<const DispEventResp*>(buf);
    if (resp->length > static_cast<size_t>(n)) return true;

    int value = 0;
    if (resp->length >= sizeof(DispEventResp) + sizeof(int)) {
        std::memcpy(&value, resp->data, sizeof(value));
    }

    if (resp->type == kMiDispEventMqsCommon) {
        if (mMqsCaptureEnabled) {
            DisplayUtil::onCallback(static_cast<int>(resp->type), value, 0.0f, 0.0f, 0.0f);
        }
    } else if (resp->type == kMiDispEventIdlePower) {
        SaveDispayCount();
    }

    return true;
}

}  // namespace android
