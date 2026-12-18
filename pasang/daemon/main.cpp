/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
#define LOG_TAG "pasangd"

#include <fcntl.h>
#include <malloc.h>
#include <sys/klog.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include <android-base/logging.h>
#include <android-base/properties.h>
#ifndef PASANG_RECOVERY_MODE
#include <binder/IPCThreadState.h>
#include <binder/IServiceManager.h>
#include <binder/LazyServiceRegistrar.h>
#include <binder/ProcessState.h>
#include <private/android_filesystem_config.h>
#include <utils/String16.h>
#include <yasvara/pasang/BnPasang.h>
#endif

#include "pasang_ffi.h"

#ifndef PASANG_RECOVERY_MODE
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
    pasang_free_string(ptr);
    return out;
}

bool callerAuthorized() {
    const uid_t uid = IPCThreadState::self()->getCallingUid();
    if (uid == AID_ROOT || uid == AID_SYSTEM) {
        return true;
    }
    return android::checkCallingPermission(String16("yasvara.permission.MANAGE_PASANG"));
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

class PasangBinderService final : public yasvara::pasang::BnPasang {
public:
    PasangBinderService() : mLastActivitySec(monoNowSec()) {}

    bool isIdleForExit() const {
        if (mActiveCalls.load(std::memory_order_acquire) > 0) return false;
        if (pasang_is_busy()) return false;
        return (monoNowSec() - mLastActivitySec.load(std::memory_order_relaxed)) >= kIdleExitSeconds;
    }

    Status statusJson(std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "pasangd: unauthorized caller");
        }
        touch();
        *out = takeRustString(pasang_status_json());
        return Status::ok();
    }

    Status slotInfoJson(std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "pasangd: unauthorized caller");
        }
        touch();
        *out = takeRustString(pasang_slot_info_json());
        return Status::ok();
    }

    Status overlayStatusJson(std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "pasangd: unauthorized caller");
        }
        touch();
        *out = takeRustString(pasang_overlay_status_json());
        return Status::ok();
    }

    Status cleanOverlaysNowJson(std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "pasangd: unauthorized caller");
        }
        PersistGuard guard(mActiveCalls, mLastActivitySec);
        *out = takeRustString(pasang_clean_overlays_json());
        return Status::ok();
    }

    Status planOtaJson(const std::string& path, const std::string& optionsJson,
                       std::string* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "pasangd: unauthorized caller");
        }
        PersistGuard guard(mActiveCalls, mLastActivitySec);
        *out = takeRustString(pasang_plan_ota_json(path.c_str(), optionsJson.c_str()));
        return Status::ok();
    }

    Status startOta(const std::string& path, const std::string& optionsJson,
                    int32_t* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "pasangd: unauthorized caller");
        }
        touch();
        LazyServiceRegistrar::getInstance().forcePersist(true);
        const int32_t rc = pasang_start_ota(path.c_str(), optionsJson.c_str());
        if (rc != 0) {
            LazyServiceRegistrar::getInstance().forcePersist(false);
        }
        *out = rc;
        return Status::ok();
    }

    Status cancelOta() override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "pasangd: unauthorized caller");
        }
        touch();
        pasang_cancel_ota();
        return Status::ok();
    }

    Status writeRecoveryTheme(int32_t seedArgb, bool oledBlack, const std::string& locale,
                              int32_t* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "pasangd: unauthorized caller");
        }
        touch();
        *out = pasang_write_recovery_theme(
            static_cast<uint32_t>(seedArgb), oledBlack, locale.c_str());
        return Status::ok();
    }

    Status rebootToNewSlot(int32_t* out) override {
        if (!callerAuthorized()) {
            return Status::fromExceptionCode(Status::EX_SECURITY, "pasangd: unauthorized caller");
        }
        touch();
        if (pasang_is_busy()) {
            *out = -16; // EBUSY
            return Status::ok();
        }
        const bool ok = android::base::SetProperty("sys.powerctl", "reboot");
        *out = ok ? 0 : -1;
        return Status::ok();
    }

private:
    void touch() { mLastActivitySec.store(monoNowSec(), std::memory_order_relaxed); }

    std::atomic<int> mActiveCalls{0};
    std::atomic<int64_t> mLastActivitySec{0};
};

void writeTextFile(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios::out | std::ios::trunc);
    if (f) {
        f << content;
    }
}

void copyProcFile(const char* src, const char* dst) {
    std::ifstream in(src, std::ios::in | std::ios::binary);
    if (!in) return;
    std::ofstream out(dst, std::ios::out | std::ios::binary | std::ios::trunc);
    if (out) {
        out << in.rdbuf();
    }
}

void captureCmdToFile(const char* outPath, const char* const argv[]) {
    pid_t pid = fork();
    if (pid == 0) {
        int fd = open(outPath, O_WRONLY | O_CREAT | O_TRUNC, 0640);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
            close(fd);
        }
        execv(argv[0], const_cast<char* const*>(argv));
        _exit(127);
    } else if (pid > 0) {
        int status = 0;
        for (int i = 0; i < 40; ++i) {
            if (waitpid(pid, &status, WNOHANG) == pid) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }
}

int runBootWatchdog() {
    // Wait up to 120s for sys.boot_completed=1; exit immediately (0 KB RAM) on healthy boot.
    constexpr int kTimeoutSec = 120;
    for (int elapsed = 0; elapsed < kTimeoutSec; elapsed += 2) {
        if (android::base::GetProperty("sys.boot_completed", "") == "1") {
            return 0;
        }
        std::this_thread::sleep_for(std::chrono::seconds(2));
    }
    if (android::base::GetProperty("sys.boot_completed", "") == "1") {
        return 0;
    }

    LOG(ERROR) << "pasang-boot-watchdog: boot did not complete in " << kTimeoutSec
               << "s; dumping diagnostics to /metadata/yasvara/boot_fail and rebooting to recovery";

    mkdir("/metadata/yasvara", 0770);
    mkdir("/metadata/yasvara/boot_fail", 0770);

    std::string reason;
    reason += "timeout_sec=" + std::to_string(kTimeoutSec) + "\n";
    reason += "slot=" + android::base::GetProperty("ro.boot.slot_suffix", "unknown") + "\n";
    reason += "build=" + android::base::GetProperty("ro.build.display.id", "unknown") + "\n";
    reason += "vendor.all.modules.ready=" + android::base::GetProperty("vendor.all.modules.ready", "") + "\n";
    reason += "init.svc.vendor.modprobe=" + android::base::GetProperty("init.svc.vendor.modprobe", "") + "\n";
    reason += "init.svc.gki.modprobe=" + android::base::GetProperty("init.svc.gki.modprobe", "") + "\n";
    reason += "init.svc.surfaceflinger=" + android::base::GetProperty("init.svc.surfaceflinger", "") + "\n";
    reason += "init.svc.zygote=" + android::base::GetProperty("init.svc.zygote", "") + "\n";
    reason += "sys.usb.config=" + android::base::GetProperty("sys.usb.config", "") + "\n";
    writeTextFile("/metadata/yasvara/boot_fail/reason.txt", reason);

    // Direct kernel ring buffer via klogctl (fallback to /system/bin/dmesg).
    int klen = klogctl(10 /* SYSLOG_ACTION_SIZE_BUFFER */, nullptr, 0);
    if (klen > 0 && klen <= 4 * 1024 * 1024) {
        std::vector<char> kbuf(static_cast<size_t>(klen));
        int got = klogctl(3 /* SYSLOG_ACTION_READ_ALL */, kbuf.data(), klen);
        if (got > 0) {
            std::ofstream f("/metadata/yasvara/boot_fail/dmesg.log", std::ios::binary | std::ios::trunc);
            if (f) f.write(kbuf.data(), got);
        }
    } else {
        const char* const dmesg_cmd[] = {"/system/bin/dmesg", nullptr};
        captureCmdToFile("/metadata/yasvara/boot_fail/dmesg.log", dmesg_cmd);
    }

    copyProcFile("/proc/modules", "/metadata/yasvara/boot_fail/modules.log");
    copyProcFile("/proc/cmdline", "/metadata/yasvara/boot_fail/cmdline.log");

    const char* const logcat_cmd[] = {"/system/bin/logcat", "-d", "-b", "all", "-t", "2000", nullptr};
    captureCmdToFile("/metadata/yasvara/boot_fail/logcat.log", logcat_cmd);

    const char* const getprop_cmd[] = {"/system/bin/getprop", nullptr};
    captureCmdToFile("/metadata/yasvara/boot_fail/props.log", getprop_cmd);

    const char* const ps_cmd[] = {"/system/bin/ps", "-A", "-o", "PID,PPID,USER,STAT,WCHAN:24,ARGS", nullptr};
    captureCmdToFile("/metadata/yasvara/boot_fail/ps.log", ps_cmd);

    sync();
    android::base::SetProperty("sys.powerctl", "reboot,recovery");
    return 0;
}

} // namespace
#endif // !PASANG_RECOVERY_MODE

int main(int argc, char* argv[]) {
#ifdef PASANG_RECOVERY_MODE
    android::base::InitLogging(argv, android::base::StderrLogger);
    pasang_init_platform_hooks();
    return pasang_run_cli(argc, const_cast<const char* const*>(argv));
#else
    android::base::InitLogging(argv, android::base::LogdLogger(android::base::SYSTEM));

    if (argc == 2 && std::strcmp(argv[1], "--boot-watchdog") == 0) {
        return runBootWatchdog();
    }

    pasang_init_platform_hooks();

    // Multi-call binary: when invoked via `/system_ext/bin/pasang` symlink (or with CLI args),
    // execute CLI mode directly with full native libzstd/liblzma/libbz/BoringSSL/BootControl hooks!
    const char* argv0 = (argc > 0 && argv[0]) ? argv[0] : "pasangd";
    const char* slash = std::strrchr(argv0, '/');
    const char* base = slash ? (slash + 1) : argv0;
    if (std::strcmp(base, "pasang") == 0 || argc > 1) {
        return pasang_run_cli(argc, const_cast<const char* const*>(argv));
    }

    sp<ProcessState> ps(ProcessState::self());
    ps->setThreadPoolMaxThreadCount(4);
    ps->startThreadPool();

    auto service = sp<PasangBinderService>::make();
    auto& registrar = LazyServiceRegistrar::getInstance();
    if (registrar.registerService(service, "yasvara.pasang") != OK) {
        LOG(ERROR) << "registerService(yasvara.pasang) failed";
        return 1;
    }

    // Idle reaper: release buffers and exit to 0 KB idle RAM when no OTA or RPC is active.
    std::thread([service]() {
        bool was_busy = false;
        for (;;) {
            std::this_thread::sleep_for(std::chrono::seconds(5));
            const bool busy = pasang_is_busy();
            if (was_busy && !busy) {
                mallopt(M_PURGE, 0);
                LazyServiceRegistrar::getInstance().forcePersist(false);
            }
            was_busy = busy;
            if (service->isIdleForExit()) {
                mallopt(M_PURGE, 0);
                (void)LazyServiceRegistrar::getInstance().tryUnregister();
                LOG(INFO) << "pasangd idle exit (0 KB idle)";
                _exit(0);
            }
        }
    }).detach();

    LOG(INFO) << "pasangd ready (lazy Rust In-OS Live CoW OTA daemon)";
    IPCThreadState::self()->joinThreadPool();
    return 0;
#endif
}
