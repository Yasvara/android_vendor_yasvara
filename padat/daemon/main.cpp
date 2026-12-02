/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
#define LOG_TAG "padatd"

#include <malloc.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>
#include <thread>

#include <android-base/logging.h>
#include <binder/IPCThreadState.h>
#include <binder/LazyServiceRegistrar.h>
#include <binder/ProcessState.h>
#include <private/android_filesystem_config.h>
#include <yasvara/padat/BnPadat.h>

#include "padat_ffi.h"

namespace {

using android::IPCThreadState;
using android::OK;
using android::ProcessState;
using android::sp;
using android::binder::LazyServiceRegistrar;
using android::binder::Status;

constexpr int64_t kIdleExitSeconds = 30;

int64_t monoNowSec() {
    using namespace std::chrono;
    return duration_cast<seconds>(steady_clock::now().time_since_epoch()).count();
}

std::string takeRustString(char* ptr) {
    if (!ptr) {
        return "{}";
    }
    std::string out(ptr);
    padat_free_string(ptr);
    return out;
}

bool callerAuthorized() {
    const uid_t uid = IPCThreadState::self()->getCallingUid();
    return uid == AID_ROOT || uid == AID_SYSTEM;
}

struct PersistGuard {
    PersistGuard(std::atomic<int>& active, std::atomic<int64_t>& lastActivity)
          : mActive(active), mLastActivity(lastActivity) {
        mLastActivity.store(monoNowSec(), std::memory_order_relaxed);
        if (mActive.fetch_add(1) == 0) {
            LazyServiceRegistrar::getInstance().forcePersist(true);
        }
    }
    ~PersistGuard() {
        mLastActivity.store(monoNowSec(), std::memory_order_relaxed);
        if (mActive.fetch_sub(1) == 1) {
            // Return Scudo 1 MB I/O buffers & scan arenas back to the kernel immediately.
            mallopt(M_PURGE, 0);
            LazyServiceRegistrar::getInstance().forcePersist(false);
        }
    }
    std::atomic<int>& mActive;
    std::atomic<int64_t>& mLastActivity;
};

class PadatBinderService final : public yasvara::padat::BnPadat {
public:
    PadatBinderService() : mLastActivitySec(monoNowSec()) {}

    bool isIdleForExit() const {
        if (mActiveJobs.load(std::memory_order_acquire) > 0) return false;
        return (monoNowSec() - mLastActivitySec.load(std::memory_order_relaxed)) >= kIdleExitSeconds;
    }

    Status statusJson(std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        touch();
        *out = takeRustString(padat_status_json());
        return Status::ok();
    }

    Status getPolicyJson(std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        touch();
        *out = takeRustString(padat_get_policy_json());
        return Status::ok();
    }

    Status setPolicyJson(const std::string& json, int32_t* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        touch();
        *out = padat_set_policy_json(json.c_str());
        return Status::ok();
    }

    Status scanPackageJson(const std::string& pkg, int32_t algo, int32_t level,
                           int32_t clusterKb, int32_t scopeMask, std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        PersistGuard guard(mActiveJobs, mLastActivitySec);
        *out = takeRustString(padat_scan_package_json(
                pkg.c_str(), static_cast<uint8_t>(algo & 0xff), static_cast<uint8_t>(level & 0xff),
                static_cast<uint16_t>(clusterKb > 0 ? clusterKb : 16),
                static_cast<uint32_t>(scopeMask)));
        return Status::ok();
    }

    Status compressPackageJson(const std::string& pkg, int32_t algo, int32_t level,
                               int32_t clusterKb, int32_t scopeMask, bool allowRunning,
                               std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        PersistGuard guard(mActiveJobs, mLastActivitySec);
        *out = takeRustString(padat_compress_package_json(
                pkg.c_str(), static_cast<uint8_t>(algo & 0xff), static_cast<uint8_t>(level & 0xff),
                static_cast<uint16_t>(clusterKb > 0 ? clusterKb : 16),
                static_cast<uint32_t>(scopeMask), allowRunning));
        return Status::ok();
    }

    Status syncPackageJson(const std::string& pkg, int32_t algo, int32_t level,
                           int32_t clusterKb, int32_t scopeMask, std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        PersistGuard guard(mActiveJobs, mLastActivitySec);
        *out = takeRustString(padat_sync_package_json(
                pkg.c_str(), static_cast<uint8_t>(algo & 0xff), static_cast<uint8_t>(level & 0xff),
                static_cast<uint16_t>(clusterKb > 0 ? clusterKb : 16),
                static_cast<uint32_t>(scopeMask)));
        return Status::ok();
    }

    Status decompressPackageJson(const std::string& pkg, int32_t scopeMask, bool allowRunning,
                                 std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        PersistGuard guard(mActiveJobs, mLastActivitySec);
        *out = takeRustString(padat_decompress_package_json(
                pkg.c_str(), static_cast<uint32_t>(scopeMask), allowRunning));
        return Status::ok();
    }

    Status releasePathJson(const std::string& path, std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        PersistGuard guard(mActiveJobs, mLastActivitySec);
        *out = takeRustString(padat_release_path_json(path.c_str()));
        return Status::ok();
    }

    Status allStatsJson(std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        PersistGuard guard(mActiveJobs, mLastActivitySec);
        *out = takeRustString(padat_all_stats_json());
        return Status::ok();
    }

    Status cleanupStaleTemps(int64_t* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        PersistGuard guard(mActiveJobs, mLastActivitySec);
        *out = static_cast<int64_t>(padat_cleanup_stale_temps());
        return Status::ok();
    }

    Status applyDirProfile(const std::string& path, int32_t algo, int32_t level,
                           int32_t clusterKb, int32_t* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        touch();
        *out = padat_apply_dir_profile(
                path.c_str(), static_cast<uint8_t>(algo & 0xff), static_cast<uint8_t>(level & 0xff),
                static_cast<uint16_t>(clusterKb > 0 ? clusterKb : 16));
        return Status::ok();
    }

    Status setPaused(bool paused) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        touch();
        padat_set_paused(paused);
        return Status::ok();
    }

    Status cancelJob() override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        touch();
        padat_cancel_job();
        return Status::ok();
    }

    Status cancelPackage(const std::string& pkg) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "padatd: unauthorized caller");
        }
        touch();
        padat_cancel_package(pkg.c_str());
        return Status::ok();
    }

private:
    void touch() { mLastActivitySec.store(monoNowSec(), std::memory_order_relaxed); }

    std::atomic<int> mActiveJobs{0};
    std::atomic<int64_t> mLastActivitySec{0};
};

} // namespace

int main() {
    android::base::InitLogging(nullptr, android::base::LogdLogger(android::base::SYSTEM));

    // Allow 8 concurrent Binder threads so up to 3 parallel compress/decompress RPCs never
    // block `statusJson`, `setPaused`, `cancelJob`, `cancelPackage`, `applyDirProfile`, or policy I/O.
    sp<ProcessState> ps(ProcessState::self());
    ps->setThreadPoolMaxThreadCount(8);
    ps->startThreadPool();

    auto service = sp<PadatBinderService>::make();
    auto& registrar = LazyServiceRegistrar::getInstance();
    if (registrar.registerService(service, "yasvara.padat") != OK) {
        LOG(ERROR) << "registerService(yasvara.padat) failed";
        return 1;
    }

    // Idle reaper: drop to 0 KB when no job or RPC has arrived for kIdleExitSeconds,
    // even if a Java client (system_server) has an un-GC'd BinderProxy reference.
    std::thread([service]() {
        for (;;) {
            std::this_thread::sleep_for(std::chrono::seconds(5));
            if (service->isIdleForExit()) {
                mallopt(M_PURGE, 0);
                const bool unregistered = LazyServiceRegistrar::getInstance().tryUnregister();
                // Re-verify idle state after unregister attempt so an incoming RPC is never cut off.
                if (!service->isIdleForExit()) {
                    if (unregistered) {
                        (void)LazyServiceRegistrar::getInstance().registerService(
                                service, "yasvara.padat");
                    }
                    continue;
                }
                LOG(INFO) << "padatd idle exit (0 KB idle, unregistered=" << unregistered << ")";
                _exit(0);
            }
        }
    }).detach();

    LOG(INFO) << "padatd ready (lazy Rust F2FS realtime compression daemon)";
    IPCThreadState::self()->joinThreadPool();
    return 0;
}
