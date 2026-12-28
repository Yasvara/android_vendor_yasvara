/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
#define LOG_TAG "pasangd"

#include <dirent.h>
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
namespace yasvara {
void emergencyDrmRenderText(const std::string& text);
void emergencyDrmClose();
} // namespace yasvara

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
        sync();
        const bool ok = android::base::SetProperty("sys.powerctl", "reboot,ota");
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

bool isUsbConfigured() {
    bool anyReadable = false;
    if (DIR* dir = opendir("/sys/class/udc")) {
        while (struct dirent* ent = readdir(dir)) {
            if (ent->d_name[0] == '.') continue;
            std::string p = std::string("/sys/class/udc/") + ent->d_name + "/state";
            std::ifstream f(p);
            std::string state;
            if (f && std::getline(f, state)) {
                anyReadable = true;
                if (state.rfind("configured", 0) == 0) {
                    closedir(dir);
                    return true;
                }
            }
        }
        closedir(dir);
    }
    if (anyReadable) return false;
    // Fallback when UDC sysfs node lacks sysfs_udc genfscon label: live ADB daemon + config.
    const std::string usbCfg = android::base::GetProperty("sys.usb.config", "");
    return android::base::GetProperty("init.svc.adbd", "") == "running" &&
           usbCfg.find("adb") != std::string::npos;
}

std::string captureCmdTailLines(const char* const argv[], size_t maxLines) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return {};
    pid_t pid = fork();
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        execv(argv[0], const_cast<char* const*>(argv));
        _exit(127);
    }
    close(pipefd[1]);
    std::string raw;
    if (pid > 0) {
        fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
        char buf[1024];
        for (int i = 0; i < 20; ++i) {
            ssize_t n;
            while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
                if (raw.size() < 16384) raw.append(buf, static_cast<size_t>(n));
            }
            int status = 0;
            if (waitpid(pid, &status, WNOHANG) == pid) {
                while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
                    if (raw.size() < 16384) raw.append(buf, static_cast<size_t>(n));
                }
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        int status = 0;
        if (waitpid(pid, &status, WNOHANG) == 0) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
        }
    }
    close(pipefd[0]);

    std::vector<std::string> lines;
    size_t start = 0;
    while (start < raw.size()) {
        size_t nl = raw.find('\n', start);
        std::string line = (nl == std::string::npos) ? raw.substr(start) : raw.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty() && line.rfind("--------- beginning of", 0) != 0) {
            lines.push_back(std::move(line));
        }
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    std::string out;
    size_t from = lines.size() > maxLines ? lines.size() - maxLines : 0;
    for (size_t i = from; i < lines.size(); ++i) {
        out += "<3>" + lines[i].substr(0, 120) + "\n";
    }
    return out;
}

void writeLiveAlert(int elapsedSec, int timeoutSec, bool holding, bool usbConfigured) {
    mkdir("/metadata/yasvara", 0755);
    chmod("/metadata/yasvara", 0755);
    mkdir("/metadata/yasvara/boot_fail", 0755);
    chmod("/metadata/yasvara/boot_fail", 0755);

    std::string alert;
    if (holding) {
        alert += "<3>[YASVARA CRASH HOLD] Boot stalled t=" + std::to_string(elapsedSec) +
                 "s | USB ADB LIVE (run: ./yv crash)\n";
    } else {
        int rem = timeoutSec > elapsedSec ? (timeoutSec - elapsedSec) : 0;
        alert += "<4>[YASVARA BOOT WATCHDOG] Stalled t=" + std::to_string(elapsedSec) + "s | " +
                 (usbConfigured ? "USB detected -> HOLD in " : "Auto-Pulih recovery in ") +
                 std::to_string(rem) + "s\n";
    }
    alert += "<6>slot=" + android::base::GetProperty("ro.boot.slot_suffix", "?") +
             " sf=" + android::base::GetProperty("init.svc.surfaceflinger", "?") +
             " zygote=" + android::base::GetProperty("init.svc.zygote", "?") +
             " vold=" + android::base::GetProperty("init.svc.vold", "?") +
             " netd=" + android::base::GetProperty("init.svc.netd", "?") + "\n";

    const char* const crash_cmd[] = {"/system/bin/logcat", "-d", "-b", "crash", "-v", "brief", "-t", "6", nullptr};
    std::string tail = captureCmdTailLines(crash_cmd, 4);
    if (tail.empty()) {
        const char* const err_cmd[] = {"/system/bin/logcat", "-d", "-b", "main,system", "-v", "brief", "-t", "12", "*:E", nullptr};
        tail = captureCmdTailLines(err_cmd, 4);
    }
    alert += tail;

    const char* tmpPath = "/metadata/yasvara/boot_fail/.live_alert.tmp";
    const char* dstPath = "/metadata/yasvara/boot_fail/live_alert.txt";
    writeTextFile(tmpPath, alert);
    chmod(tmpPath, 0644);
    rename(tmpPath, dstPath);
}

void dumpBootDiagnostics(const char* mode, int elapsedSec, bool usbConfigured) {
    mkdir("/metadata/yasvara", 0755);
    chmod("/metadata/yasvara", 0755);
    mkdir("/metadata/yasvara/boot_fail", 0755);
    chmod("/metadata/yasvara/boot_fail", 0755);

    std::string reason;
    reason += std::string("mode=") + mode + "\n";
    reason += "elapsed_sec=" + std::to_string(elapsedSec) + "\n";
    reason += std::string("usb_configured=") + (usbConfigured ? "1" : "0") + "\n";
    reason += "slot=" + android::base::GetProperty("ro.boot.slot_suffix", "unknown") + "\n";
    reason += "build=" + android::base::GetProperty("ro.build.display.id", "unknown") + "\n";
    reason += "vendor.all.modules.ready=" + android::base::GetProperty("vendor.all.modules.ready", "") + "\n";
    reason += "init.svc.vendor.modprobe=" + android::base::GetProperty("init.svc.vendor.modprobe", "") + "\n";
    reason += "init.svc.gki.modprobe=" + android::base::GetProperty("init.svc.gki.modprobe", "") + "\n";
    reason += "init.svc.surfaceflinger=" + android::base::GetProperty("init.svc.surfaceflinger", "") + "\n";
    reason += "init.svc.zygote=" + android::base::GetProperty("init.svc.zygote", "") + "\n";
    reason += "init.svc.vold=" + android::base::GetProperty("init.svc.vold", "") + "\n";
    reason += "init.svc.netd=" + android::base::GetProperty("init.svc.netd", "") + "\n";
    reason += "sys.usb.config=" + android::base::GetProperty("sys.usb.config", "") + "\n";
    writeTextFile("/metadata/yasvara/boot_fail/reason.txt", reason);
    chmod("/metadata/yasvara/boot_fail/reason.txt", 0644);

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
    copyProcFile("/proc/mounts", "/metadata/yasvara/boot_fail/mounts.log");
    copyProcFile("/apex/apex-info-list.xml", "/metadata/yasvara/boot_fail/apex_info.xml");
    copyProcFile("/linkerconfig/ld.config.txt", "/metadata/yasvara/boot_fail/ld.config.txt");

    const char* const logcat_cmd[] = {"/system/bin/logcat", "-d", "-b", "all", "-t", "2000", nullptr};
    captureCmdToFile("/metadata/yasvara/boot_fail/logcat.log", logcat_cmd);

    const char* const getprop_cmd[] = {"/system/bin/getprop", nullptr};
    captureCmdToFile("/metadata/yasvara/boot_fail/props.log", getprop_cmd);

    const char* const ps_cmd[] = {"/system/bin/ps", "-A", "-o", "PID,PPID,USER,STAT,WCHAN:24,ARGS", nullptr};
    captureCmdToFile("/metadata/yasvara/boot_fail/ps.log", ps_cmd);

    sync();
}

std::string buildEmergencyDrmText(int elapsedSec, int timeoutSec, bool holding, bool usbConfigured) {
    std::string out;
    out += "<3>============================================================\n";
    if (holding) {
        out += "<3>  YASVARA EARLY-BOOT CRASH HOLD (t=" + std::to_string(elapsedSec) + "s)\n";
        out += "<6>  SurfaceFlinger NOT running | USB ADB LIVE (run: ./yv crash)\n";
    } else {
        int rem = timeoutSec > elapsedSec ? (timeoutSec - elapsedSec) : 0;
        out += "<3>  YASVARA EARLY-BOOT WATCHDOG ALERT (t=" + std::to_string(elapsedSec) + "s)\n";
        out += "<4>  SurfaceFlinger NOT running | " +
               std::string(usbConfigured ? "USB HOLD in " : "Auto-Pulih recovery in ") +
               std::to_string(rem) + "s\n";
    }
    out += "<3>============================================================\n";
    out += "<6>slot=" + android::base::GetProperty("ro.boot.slot_suffix", "?") +
           " build=" + android::base::GetProperty("ro.build.display.id", "?") + "\n";
    out += "<4>apexd.status=" + android::base::GetProperty("apexd.status", "(empty)") +
           " apex.all.ready=" + android::base::GetProperty("apex.all.ready", "(empty)") + "\n";
    out += "<4>svc: apexd=" + android::base::GetProperty("init.svc.apexd", "?") +
           " snapde=" + android::base::GetProperty("init.svc.apexd-snapshotde", "?") +
           " vold=" + android::base::GetProperty("init.svc.vold", "?") +
           " sf=" + android::base::GetProperty("init.svc.surfaceflinger", "?") +
           " adbd=" + android::base::GetProperty("init.svc.adbd", "?") + "\n";

    // Include latest fatal logcat lines from live_alert.txt so linker/userspace crashes
    // show up directly on the emergency DRM screen alongside kernel dmesg.
    {
        std::ifstream af("/metadata/yasvara/boot_fail/live_alert.txt");
        if (af) {
            std::string aline;
            int idx = 0;
            bool headerPrinted = false;
            while (std::getline(af, aline)) {
                ++idx;
                if (idx <= 2 || aline.empty()) continue;
                if (!headerPrinted) {
                    out += "<3>--- Fatal logcat ---\n";
                    headerPrinted = true;
                }
                out += aline.substr(0, 110) + "\n";
            }
        }
    }
    out += "<6>--- Last kernel dmesg (filtered) ---\n";

    int klen = klogctl(10 /* SYSLOG_ACTION_SIZE_BUFFER */, nullptr, 0);
    if (klen > 0 && klen <= 4 * 1024 * 1024) {
        std::string kbuf(static_cast<size_t>(klen), '\0');
        int got = klogctl(3 /* SYSLOG_ACTION_READ_ALL */, kbuf.data(), klen);
        if (got > 0) {
            kbuf.resize(static_cast<size_t>(got));
            std::vector<std::string> kept;
            size_t pos = 0;
            while (pos < kbuf.size()) {
                size_t nl = kbuf.find('\n', pos);
                std::string line = (nl == std::string::npos) ? kbuf.substr(pos)
                                                             : kbuf.substr(pos, nl - pos);
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (!line.empty() &&
                    line.find("spf-core") == std::string::npos &&
                    line.find("gpr_send_pkt") == std::string::npos &&
                    line.find("mca_") == std::string::npos &&
                    line.find("qcom_subpmic") == std::string::npos &&
                    line.find("qcom_q6v5_pas") == std::string::npos) {
                    kept.push_back(std::move(line));
                }
                if (nl == std::string::npos) break;
                pos = nl + 1;
            }
            size_t from = kept.size() > 32 ? kept.size() - 32 : 0;
            for (size_t i = from; i < kept.size(); ++i) {
                out += kept[i].substr(0, 110) + "\n";
            }
        }
    }
    return out;
}

bool isFsckRunning() {
    DIR* dir = opendir("/proc");
    if (!dir) return false;
    bool found = false;
    while (struct dirent* ent = readdir(dir)) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        std::string commPath = std::string("/proc/") + ent->d_name + "/comm";
        std::ifstream f(commPath);
        if (!f) continue;
        std::string comm;
        std::getline(f, comm);
        if (!comm.empty() && comm.back() == '\r') comm.pop_back();
        if (comm.rfind("fsck.", 0) == 0 || comm == "e2fsck" || comm == "fsck") {
            found = true;
            break;
        }
    }
    closedir(dir);
    return found;
}

void clearStaleBootFailDir() {
    unlink("/metadata/yasvara/boot_fail/live_alert.txt");
    DIR* dir = opendir("/metadata/yasvara/boot_fail");
    if (!dir) return;
    while (struct dirent* ent = readdir(dir)) {
        if (ent->d_name[0] == '.') continue;
        std::string p = std::string("/metadata/yasvara/boot_fail/") + ent->d_name;
        unlink(p.c_str());
    }
    closedir(dir);
}

int runBootWatchdog() {
    // Clear any stale live alert from a previous stalled boot.
    unlink("/metadata/yasvara/boot_fail/live_alert.txt");

    constexpr int kAlertStartSec = 25;
    constexpr int kDrmFallbackSec = 30;
    constexpr int kTimeoutSec = 90;
    constexpr int kMaxFsckGraceSec = 180;
    const bool isUserdebug = android::base::GetProperty("ro.build.type", "user") != "user";
    bool drmActive = false;
    bool fsckPauseLogged = false;
    int fsckGraceSec = 0;

    int elapsed = 0;
    while (elapsed < kTimeoutSec) {
        if (android::base::GetProperty("sys.boot_completed", "") == "1") {
            if (drmActive) yasvara::emergencyDrmClose();
            clearStaleBootFailDir();
            return 0;
        }
        if (isFsckRunning() && fsckGraceSec < kMaxFsckGraceSec) {
            if (!fsckPauseLogged) {
                LOG(INFO) << "pasang-boot-watchdog: fsck active, pausing boot stall timer (max "
                          << kMaxFsckGraceSec << "s grace)";
                fsckPauseLogged = true;
            }
            if (drmActive) {
                yasvara::emergencyDrmClose();
                drmActive = false;
            }
            fsckGraceSec += 2;
            std::this_thread::sleep_for(std::chrono::seconds(2));
            continue;
        }
        if (fsckPauseLogged) {
            LOG(INFO) << "pasang-boot-watchdog: fsck finished after " << fsckGraceSec
                      << "s grace; resuming boot stall timer at elapsed=" << elapsed << "s";
            fsckPauseLogged = false;
        }
        const bool sfRunning =
                android::base::GetProperty("init.svc.surfaceflinger", "") == "running";
        if (sfRunning && drmActive) {
            yasvara::emergencyDrmClose();
            drmActive = false;
        }
        if (isUserdebug && elapsed >= kAlertStartSec &&
            (elapsed == kAlertStartSec || (elapsed - kAlertStartSec) % 5 == 0 ||
             (elapsed - kAlertStartSec) % 5 == 1)) {
            const bool usb = isUsbConfigured();
            writeLiveAlert(elapsed, kTimeoutSec, false, usb);
            if (!sfRunning && elapsed >= kDrmFallbackSec) {
                yasvara::emergencyDrmRenderText(
                        buildEmergencyDrmText(elapsed, kTimeoutSec, false, usb));
                drmActive = true;
            }
        }
        std::this_thread::sleep_for(std::chrono::seconds(2));
        elapsed += 2;
    }
    if (android::base::GetProperty("sys.boot_completed", "") == "1") {
        if (drmActive) yasvara::emergencyDrmClose();
        clearStaleBootFailDir();
        return 0;
    }

    bool usbNow = isUsbConfigured();
    if (isUserdebug && usbNow) {
        LOG(ERROR) << "pasang-boot-watchdog: boot stalled at " << elapsed
                   << "s with USB configured; dumping diagnostics and HOLDING with live ADB";
        dumpBootDiagnostics("watchdog_hold_usb", elapsed, true);
        writeLiveAlert(elapsed, kTimeoutSec, true, true);
        if (android::base::GetProperty("init.svc.surfaceflinger", "") != "running") {
            yasvara::emergencyDrmRenderText(
                    buildEmergencyDrmText(elapsed, kTimeoutSec, true, true));
            drmActive = true;
        }

        int disconnectedSec = 0;
        for (;;) {
            std::this_thread::sleep_for(std::chrono::seconds(5));
            elapsed += 5;
            if (android::base::GetProperty("sys.boot_completed", "") == "1") {
                if (drmActive) yasvara::emergencyDrmClose();
                clearStaleBootFailDir();
                return 0;
            }
            if (isUsbConfigured()) {
                disconnectedSec = 0;
                writeLiveAlert(elapsed, kTimeoutSec, true, true);
                if (android::base::GetProperty("init.svc.surfaceflinger", "") != "running") {
                    yasvara::emergencyDrmRenderText(
                            buildEmergencyDrmText(elapsed, kTimeoutSec, true, true));
                    drmActive = true;
                } else if (drmActive) {
                    yasvara::emergencyDrmClose();
                    drmActive = false;
                }
            } else {
                disconnectedSec += 5;
                if (disconnectedSec >= 15) {
                    LOG(ERROR) << "pasang-boot-watchdog: USB disconnected during hold; rebooting to recovery";
                    if (drmActive) yasvara::emergencyDrmClose();
                    dumpBootDiagnostics("watchdog_hold_usb_unplugged", elapsed, false);
                    android::base::SetProperty("sys.powerctl", "reboot,recovery");
                    return 0;
                }
            }
        }
    }

    LOG(ERROR) << "pasang-boot-watchdog: boot did not complete in " << kTimeoutSec
               << "s; dumping diagnostics to /metadata/yasvara/boot_fail and rebooting to recovery";
    if (drmActive) yasvara::emergencyDrmClose();
    dumpBootDiagnostics("watchdog_recovery", elapsed, usbNow);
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
