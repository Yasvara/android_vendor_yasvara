// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "yasvara-power"

#include "SysfsPool.h"

#include <cutils/properties.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sched/types.h>
#include <linux/types.h>
#include <log/log.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <touch/xiaomi_touch.h>
#include <unistd.h>

#include <cstring>

namespace yasvara::power {

namespace {

constexpr const char* kNodePaths[YAS_POWER_NODE_COUNT] = {
    "/sys/devices/system/cpu/cpufreq/policy0/walt/adaptive_high_freq",
    "/sys/devices/system/cpu/cpufreq/policy0/walt/adaptive_low_freq",
    "/sys/devices/system/cpu/cpufreq/policy0/walt/adaptive_level_1",
    "/sys/devices/system/cpu/cpufreq/policy2/walt/adaptive_high_freq",
    "/sys/devices/system/cpu/cpufreq/policy2/walt/adaptive_low_freq",
    "/sys/devices/system/cpu/cpufreq/policy2/walt/adaptive_level_1",
    "/sys/devices/system/cpu/cpufreq/policy5/walt/adaptive_high_freq",
    "/sys/devices/system/cpu/cpufreq/policy5/walt/adaptive_low_freq",
    "/sys/devices/system/cpu/cpufreq/policy5/walt/adaptive_level_1",
    "/proc/sys/walt/sched_boost",
    "/proc/sys/walt/sched_busy_hysteresis_enable_cpus",
    "/proc/sys/walt/sched_busy_hyst_ns",
    "/proc/sys/walt/sched_upmigrate",
    "/proc/sys/walt/sched_downmigrate",
    "/proc/sys/walt/sched_idle_enough",
    "/sys/devices/system/cpu/cpu0/core_ctl/min_cpus",
    "/sys/devices/system/cpu/cpu0/core_ctl/enable",
    "/sys/devices/system/cpu/cpu2/core_ctl/enable",
    "/sys/devices/system/cpu/cpu5/core_ctl/enable",
    "/sys/devices/system/cpu/cpu0/core_ctl/min_partial_cpus",
    "/sys/devices/system/cpu/cpu0/core_ctl/offline_delay_ms",
    "/sys/devices/system/cpu/cpu0/cpufreq/walt/pl",
    "/sys/devices/system/cpu/cpu2/cpufreq/walt/pl",
    "/sys/devices/system/cpu/cpu0/cpufreq/walt/hispeed_load",
    "/sys/devices/system/cpu/cpu2/cpufreq/walt/hispeed_freq",
    "/sys/devices/system/cpu/cpu0/cpufreq/walt/rtg_boost_freq",
    "/sys/devices/system/cpu/cpu2/cpufreq/walt/rtg_boost_freq",
    "/sys/devices/system/cpu/cpu7/cpufreq/walt/rtg_boost_freq",
    "/sys/devices/system/cpu/bus_dcvs/LLCC/240b7400.qcom,bwmon-llcc/max_freq",
    "/sys/devices/system/cpu/bus_dcvs/LLCC/240b7400.qcom,bwmon-llcc/sample_ms",
    "/sys/devices/system/cpu/bus_dcvs/LLCC/240b7400.qcom,bwmon-llcc/io_percent",
    "/sys/devices/system/cpu/bus_dcvs/LLCC/240b7400.qcom,bwmon-llcc/hyst_length",
    "/sys/devices/system/cpu/bus_dcvs/LLCC/240b7400.qcom,bwmon-llcc/hist_memory",
    "/sys/devices/system/cpu/bus_dcvs/LLCC/240b7400.qcom,bwmon-llcc/hyst_trigger_count",
    "/dev/cpu_dma_latency",
    "/sys/kernel/msm_performance/parameters/cpu_max_freq",
    "/sys/kernel/msm_performance/parameters/cpu_min_freq",
    nullptr,  // YAS_NODE_PROP_POWERHAL_INTERACTION (system property)
    "/config/platform_mpam/noc_bw/cpu/schemata",
    "/config/platform_mpam/noc_bw/gpu/schemata",
};

constexpr const char* kCpuMaxPaths[4] = {
    "/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq",
    "/sys/devices/system/cpu/cpufreq/policy2/scaling_max_freq",
    "/sys/devices/system/cpu/cpufreq/policy5/scaling_max_freq",
    "/sys/devices/system/cpu/cpufreq/policy7/scaling_max_freq",
};

constexpr const char* kGpuMaxPath = "/sys/class/kgsl/kgsl-3d0/devfreq/max_freq";
constexpr const char* kTouchDevPath = "/dev/xiaomi-touch";
constexpr int kTouchId = 0;
constexpr int32_t kCpuDmaLatencyDefaultUs = 2000000000;

struct SchedAttr {
    __u32 size;
    __u32 sched_policy;
    __u64 sched_flags;
    __s32 sched_nice;
    __u32 sched_priority;
    __u64 sched_runtime;
    __u64 sched_deadline;
    __u64 sched_period;
    __u32 sched_util_min;
    __u32 sched_util_max;
};

static uint32_t readU32FromFd(int fd) {
    if (fd < 0) return 0;
    char buf[32];
    ssize_t n = pread(fd, buf, sizeof(buf) - 1, 0);
    if (n <= 0) return 0;
    uint32_t acc = 0;
    for (ssize_t i = 0; i < n; ++i) {
        if (buf[i] >= '0' && buf[i] <= '9') {
            acc = acc * 10u + static_cast<uint32_t>(buf[i] - '0');
        } else if (acc > 0) {
            break;
        }
    }
    return acc;
}

}  // namespace

SysfsPool::SysfsPool() : mGpuMaxReadFd(-1), mTouchFd(-1) {
    for (size_t i = 0; i < YAS_POWER_NODE_COUNT; ++i) {
        mWriteFds[i] = -1;
    }
    for (size_t i = 0; i < 4; ++i) {
        mCpuMaxReadFds[i] = -1;
    }
}

SysfsPool::~SysfsPool() {
    for (size_t i = 0; i < YAS_POWER_NODE_COUNT; ++i) {
        if (mWriteFds[i] >= 0) close(mWriteFds[i]);
    }
    for (size_t i = 0; i < 4; ++i) {
        if (mCpuMaxReadFds[i] >= 0) close(mCpuMaxReadFds[i]);
    }
    if (mGpuMaxReadFd >= 0) close(mGpuMaxReadFd);
    if (mTouchFd >= 0) close(mTouchFd);
}

void SysfsPool::init() {
    for (size_t i = 0; i < YAS_POWER_NODE_COUNT; ++i) {
        const char* path = kNodePaths[i];
        if (!path || i == YAS_NODE_CPU_DMA_LATENCY) continue;
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        if (fd < 0) {
            ALOGW("Could not pre-open %s (errno=%d)", path, errno);
        }
        mWriteFds[i] = fd;
    }
    for (size_t i = 0; i < 4; ++i) {
        mCpuMaxReadFds[i] = open(kCpuMaxPaths[i], O_RDONLY | O_CLOEXEC);
    }
    mGpuMaxReadFd = open(kGpuMaxPath, O_RDONLY | O_CLOEXEC);
}

void SysfsPool::refreshCeilings() {
    uint32_t sysfsMax[4] = {0, 0, 0, 0};
    for (size_t i = 0; i < 4; ++i) {
        sysfsMax[i] = readU32FromFd(mCpuMaxReadFds[i]);
    }
    uint32_t gpuMax = readU32FromFd(mGpuMaxReadFd);

    char pentasProp[PROPERTY_VALUE_MAX] = {};
    int propLen = property_get("persist.sys.mithermal.user_cpu_caps", pentasProp, "");
    yas_power_update_ceilings(sysfsMax,
                              reinterpret_cast<const uint8_t*>(pentasProp),
                              propLen > 0 ? static_cast<size_t>(propLen) : 0,
                              gpuMax);
}

void SysfsPool::applyOps(const YasNodeWriteOp* ops, size_t count) {
    if (!ops || count == 0) return;
    for (size_t i = 0; i < count; ++i) {
        const auto& op = ops[i];
        if (op.node_id >= YAS_POWER_NODE_COUNT || op.len == 0) continue;

        if (op.node_id == YAS_NODE_PROP_POWERHAL_INTERACTION) {
            char val[16] = {};
            size_t n = op.len < sizeof(val) - 1 ? op.len : sizeof(val) - 1;
            std::memcpy(val, op.payload, n);
            val[n] = '\0';
            property_set("vendor.powerhal.interaction", val);
            continue;
        }

        if (op.node_id == YAS_NODE_CPU_DMA_LATENCY) {
            if (op.len != sizeof(int32_t)) continue;
            int32_t latencyUs = 0;
            std::memcpy(&latencyUs, op.payload, sizeof(int32_t));
            int& fd = mWriteFds[YAS_NODE_CPU_DMA_LATENCY];
            if (latencyUs >= kCpuDmaLatencyDefaultUs || latencyUs < 0) {
                if (fd >= 0) {
                    close(fd);
                    fd = -1;
                }
                continue;
            }
            if (fd < 0) {
                fd = open(kNodePaths[YAS_NODE_CPU_DMA_LATENCY], O_RDWR | O_CLOEXEC);
            }
            if (fd >= 0) {
                (void)TEMP_FAILURE_RETRY(write(fd, &latencyUs, sizeof(int32_t)));
            }
            continue;
        }

        int fd = mWriteFds[op.node_id];
        if (fd < 0) {
            // Lazy retry in case a node appeared after late-fs
            const char* path = kNodePaths[op.node_id];
            if (path) {
                fd = open(path, O_WRONLY | O_CLOEXEC);
                mWriteFds[op.node_id] = fd;
            }
        }
        if (fd < 0) continue;

        ssize_t wr = TEMP_FAILURE_RETRY(pwrite(fd, op.payload, op.len, 0));
        if (wr < 0 && errno == ESPIPE) {
            (void)TEMP_FAILURE_RETRY(write(fd, op.payload, op.len));
        }
    }
}

bool SysfsPool::setDoubleTapToWake(bool enabled) {
    if (mTouchFd < 0) {
        mTouchFd = open(kTouchDevPath, O_RDWR | O_CLOEXEC);
        if (mTouchFd < 0) {
            ALOGE("Failed to open %s (errno=%d)", kTouchDevPath, errno);
            return false;
        }
        ioctl(mTouchFd, TOUCH_IOC_SELECT_TOUCH_ID, kTouchId);
    }
    common_data_t data = {};
    data.touch_id = kTouchId;
    data.cmd = SET_CUR_VALUE;
    data.mode = Touch_Doubletap_Mode;
    data.data_len = 1;
    data.data_buf[0] = enabled ? 1 : 0;
    return ioctl(mTouchFd, TOUCH_IOC_COMMON_DATA, &data) == 0;
}

int SysfsPool::setThreadUclamp(int32_t tid, uint16_t uclampMin, uint16_t uclampMax) {
    if (tid <= 0) return EINVAL;
    if (uclampMin > 1024) uclampMin = 1024;
    if (uclampMax > 1024) uclampMax = 1024;
    if (uclampMin > uclampMax) uclampMin = uclampMax;

    SchedAttr attr = {};
    attr.size = sizeof(attr);
    attr.sched_flags =
            (SCHED_FLAG_KEEP_ALL | SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX);
    attr.sched_util_min = uclampMin;
    attr.sched_util_max = uclampMax;

    int ret = static_cast<int>(syscall(__NR_sched_setattr, tid, &attr, 0));
    if (ret != 0) {
        return errno;
    }
    return 0;
}

}  // namespace yasvara::power
