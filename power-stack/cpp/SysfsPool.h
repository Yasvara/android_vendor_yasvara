// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>

#include "yasvara_power_rs.h"

namespace yasvara::power {

class SysfsPool {
  public:
    SysfsPool();
    ~SysfsPool();

    SysfsPool(const SysfsPool&) = delete;
    SysfsPool& operator=(const SysfsPool&) = delete;

    /// Opens all persistent sysfs/proc/dev FDs once at init (`O_CLOEXEC`).
    void init();

    /// Reads live `scaling_max_freq` + `kgsl/devfreq/max_freq` + Pentas user caps
    /// and updates the Rust ceiling state (zero `open`/`close`, zero heap alloc).
    void refreshCeilings();

    /// Executes a batch of `YasNodeWriteOp` writes via persistent FDs (`pwrite`).
    void applyOps(const YasNodeWriteOp* ops, size_t count);

    /// Absorbed `libpowermode-ext-onyx` hook: toggles Double-Tap-to-Wake via `/dev/xiaomi-touch`.
    bool setDoubleTapToWake(bool enabled);

    /// Applies `uclamp_min` / `uclamp_max` to a thread via `SYS_sched_setattr`.
    static int setThreadUclamp(int32_t tid, uint16_t uclampMin, uint16_t uclampMax);

  private:
    int mWriteFds[YAS_POWER_NODE_COUNT];
    int mCpuMaxReadFds[4];
    int mGpuMaxReadFd;
    int mTouchFd;
};

}  // namespace yasvara::power
