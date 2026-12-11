/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
#define LOG_TAG "resikd"

#include <malloc.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <thread>

#include <android-base/logging.h>
#include <binder/IPCThreadState.h>
#include <binder/IServiceManager.h>
#include <binder/LazyServiceRegistrar.h>
#include <binder/ProcessState.h>
#include <private/android_filesystem_config.h>
#include <utils/String16.h>
#include <yasvara/resik/BnResik.h>

#include "resik_ffi.h"

namespace {

using android::IPCThreadState;
using android::OK;
using android::ProcessState;
using android::String16;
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
    resik_free_string(ptr);
    return out;
}

bool callerAuthorized() {
    const uid_t uid = IPCThreadState::self()->getCallingUid();
    if (uid == AID_ROOT || uid == AID_SYSTEM) {
        return true;
    }
    return android::checkCallingPermission(String16("yasvara.permission.MANAGE_RESIK"));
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
            mallopt(M_PURGE, 0);
            LazyServiceRegistrar::getInstance().forcePersist(false);
        }
    }
    std::atomic<int>& mActive;
    std::atomic<int64_t>& mLastActivity;
};

class ResikBinderService final : public yasvara::resik::BnResik {
public:
    ResikBinderService() : mLastActivitySec(monoNowSec()) {}

    bool isIdleForExit() const {
        if (mActiveCalls.load(std::memory_order_acquire) > 0) return false;
        if (resik_is_busy()) return false;
        return (monoNowSec() - mLastActivitySec.load(std::memory_order_relaxed)) >= kIdleExitSeconds;
    }

    Status statusJson(std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "resikd: unauthorized caller");
        }
        touch();
        *out = takeRustString(resik_status_json());
        return Status::ok();
    }

    Status getPolicyJson(std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "resikd: unauthorized caller");
        }
        touch();
        *out = takeRustString(resik_get_policy_json());
        return Status::ok();
    }

    Status setPolicyJson(const std::string& policyJson, std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "resikd: unauthorized caller");
        }
        PersistGuard guard(mActiveCalls, mLastActivitySec);
        *out = takeRustString(resik_set_policy_json(policyJson.c_str()));
        return Status::ok();
    }

    Status scanAndPlanJson(const std::string& packageContextJson,
                           const std::string& optionsJson,
                           std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "resikd: unauthorized caller");
        }
        PersistGuard guard(mActiveCalls, mLastActivitySec);
        *out = takeRustString(
            resik_scan_and_plan_json(packageContextJson.c_str(), optionsJson.c_str()));
        return Status::ok();
    }

    Status getLastPlanJson(std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "resikd: unauthorized caller");
        }
        touch();
        *out = takeRustString(resik_get_last_plan_json());
        return Status::ok();
    }

    Status executePlanJson(const std::string& executionRequestJson,
                           std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "resikd: unauthorized caller");
        }
        PersistGuard guard(mActiveCalls, mLastActivitySec);
        *out = takeRustString(resik_execute_plan_json(executionRequestJson.c_str()));
        return Status::ok();
    }

    Status quarantinePathJson(const std::string& path, std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "resikd: unauthorized caller");
        }
        PersistGuard guard(mActiveCalls, mLastActivitySec);
        *out = takeRustString(resik_quarantine_path_json(path.c_str()));
        return Status::ok();
    }

    Status listRecoveryBinJson(std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "resikd: unauthorized caller");
        }
        touch();
        *out = takeRustString(resik_list_recovery_bin_json());
        return Status::ok();
    }

    Status restoreRecoveryBinJson(const std::string& itemIdsJson, std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "resikd: unauthorized caller");
        }
        PersistGuard guard(mActiveCalls, mLastActivitySec);
        *out = takeRustString(resik_restore_recovery_bin_json(itemIdsJson.c_str()));
        return Status::ok();
    }

    Status purgeRecoveryBinJson(const std::string& itemIdsJson, bool expiredOnly,
                                std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "resikd: unauthorized caller");
        }
        PersistGuard guard(mActiveCalls, mLastActivitySec);
        *out = takeRustString(resik_purge_recovery_bin_json(itemIdsJson.c_str(), expiredOnly));
        return Status::ok();
    }

    Status cancelOperation() override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "resikd: unauthorized caller");
        }
        touch();
        resik_cancel_operation();
        return Status::ok();
    }

private:
    void touch() { mLastActivitySec.store(monoNowSec(), std::memory_order_relaxed); }

    std::atomic<int> mActiveCalls{0};
    std::atomic<int64_t> mLastActivitySec{0};
};

} // namespace

int main(int argc, char* argv[]) {
    android::base::InitLogging(argv, android::base::LogdLogger(android::base::SYSTEM));

    const char* argv0 = (argc > 0 && argv[0]) ? argv[0] : "resikd";
    const char* slash = std::strrchr(argv0, '/');
    const char* base = slash ? (slash + 1) : argv0;
    if (std::strcmp(base, "resik") == 0 || argc > 1) {
        return resik_run_cli(argc, const_cast<const char* const*>(argv));
    }

    sp<ProcessState> ps(ProcessState::self());
    ps->setThreadPoolMaxThreadCount(4);
    ps->startThreadPool();

    auto service = sp<ResikBinderService>::make();
    auto& registrar = LazyServiceRegistrar::getInstance();
    if (registrar.registerService(service, "yasvara.resik") != OK) {
        LOG(ERROR) << "registerService(yasvara.resik) failed";
        return 1;
    }

    std::thread([service]() {
        bool was_busy = false;
        for (;;) {
            std::this_thread::sleep_for(std::chrono::seconds(5));
            const bool busy = resik_is_busy();
            if (was_busy && !busy) {
                mallopt(M_PURGE, 0);
                LazyServiceRegistrar::getInstance().forcePersist(false);
            }
            was_busy = busy;
            if (service->isIdleForExit()) {
                mallopt(M_PURGE, 0);
                if (LazyServiceRegistrar::getInstance().tryUnregister()) {
                    LOG(INFO) << "resikd idle exit (0 KB idle)";
                    _exit(0);
                }
            }
        }
    }).detach();

    LOG(INFO) << "resikd ready (lazy Rust storage intelligence daemon)";
    IPCThreadState::self()->joinThreadPool();
    return 0;
}
