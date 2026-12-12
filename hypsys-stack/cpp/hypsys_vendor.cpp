// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Yasvara `/vendor/bin/hypsys_vendor` replacement for SM8735 (Onyx).
// Provides 1-to-1 `vendor.xiaomi.hardware.misys.common.IMiSysImpl/default`
// AIDL file/property bridge while eliminating 100% of stock telemetry bloat:
//   - Drops Minidump, BSPLogProcessor, ChargerLogger, LogManagerVendor,
//     GeneralLogUtils, HardWareInfoModule, BlackboxImpl, and HypSysInternal.
//   - Drops 9 shared libraries: `libmisight`, `libjsoncpp`, `libcrypto`,
//     `libz`, `libbase`, `libutils`, `vendor.xiaomi.hardware.blackbox-V1-ndk`,
//     `vendor.xiaomi.hardware.misys.core-V1-ndk`, and
//     `xiaomi.system.hypsys.common-V1-ndk` (no dummy service required).
//   - Replaces heavyweight `std::fstream` I/O with direct POSIX syscalls and
//     zero-copy `sendfile()` backed by a `#![no_std]` Rust validation core.

#define LOG_TAG "yasvara-hypsys"

#include "misys_common_abi.h"
#include "yasvara_hypsys_rs.h"

#include <android/binder_ibinder.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <cutils/properties.h>
#include <dirent.h>
#include <fcntl.h>
#include <log/log.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace aidl::vendor::xiaomi::hardware::misys::common {

namespace {

constexpr const char* kInstanceSuffix = "/default";

// Stock binder status codes returned by MiSysImpl.
constexpr binder_status_t kMisysErrNoEnt = -2;       // 0xfffffffe
constexpr binder_status_t kMisysErrExists = -3;      // 0xfffffffd
constexpr binder_status_t kMisysErrInvalid = -22;    // 0xffffffea (MISYS_EINVAL)
constexpr binder_status_t kMisysErrInvalidOp = -38;  // 0xffffffda (INVALID_OPERATION)
constexpr binder_status_t kMisysErrGeneric = -1;     // 0xffffffff

struct ScopedFd {
    int fd = -1;
    explicit ScopedFd(int f) : fd(f) {}
    ~ScopedFd() {
        if (fd >= 0) {
            close(fd);
        }
    }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;
};

struct ScopedMmap {
    void* ptr = MAP_FAILED;
    size_t len = 0;
    ScopedMmap(void* p, size_t l) : ptr(p), len(l) {}
    ~ScopedMmap() {
        if (ptr != MAP_FAILED && len > 0) {
            munmap(ptr, len);
        }
    }
    ScopedMmap(const ScopedMmap&) = delete;
    ScopedMmap& operator=(const ScopedMmap&) = delete;
};

bool joinPath(const std::string& dir, const std::string& name, char (&buf)[YAS_HYPSYS_MAX_PATH],
              size_t* outLen = nullptr) {
    return yas_hypsys_join_path(dir.data(), dir.size(), name.data(), name.size(), buf, sizeof(buf),
                                outLen) == YAS_HYPSYS_OK;
}

bool writeAll(int fd, const void* data, size_t len) {
    const auto* ptr = static_cast<const uint8_t*>(data);
    size_t written = 0;
    while (written < len) {
        const ssize_t n = TEMP_FAILURE_RETRY(write(fd, ptr + written, len - written));
        if (n <= 0) {
            return false;
        }
        written += static_cast<size_t>(n);
    }
    return true;
}

bool readExact(int fd, void* data, size_t len) {
    auto* ptr = static_cast<uint8_t*>(data);
    size_t total = 0;
    while (total < len) {
        const ssize_t n = TEMP_FAILURE_RETRY(read(fd, ptr + total, len - total));
        if (n <= 0) {
            return false;
        }
        total += static_cast<size_t>(n);
    }
    return true;
}

template <typename Container>
bool readFdToContainer(int fd, int64_t statSize, size_t maxBytes, Container& out) {
    out.clear();
    if (statSize > 0) {
        if (static_cast<uint64_t>(statSize) > maxBytes) {
            return false;
        }
        out.resize(static_cast<size_t>(statSize));
        size_t total = 0;
        while (total < out.size()) {
            const ssize_t n = TEMP_FAILURE_RETRY(read(fd, out.data() + total, out.size() - total));
            if (n == 0) {
                break;  // Early EOF (e.g. sysfs nodes reporting PAGE_SIZE)
            }
            if (n < 0) {
                out.clear();
                return false;
            }
            total += static_cast<size_t>(n);
        }
        out.resize(total);
        return true;
    }

    // statSize == 0: empty regular file or procfs virtual file.
    char chunk[4096];
    for (;;) {
        const ssize_t n = TEMP_FAILURE_RETRY(read(fd, chunk, sizeof(chunk)));
        if (n == 0) {
            return true;
        }
        if (n < 0) {
            out.clear();
            return false;
        }
        const size_t add = static_cast<size_t>(n);
        if (out.size() + add > maxBytes) {
            out.clear();
            return false;
        }
        const size_t prev = out.size();
        out.resize(prev + add);
        std::memcpy(out.data() + prev, chunk, add);
    }
}

bool traverseFolder(const std::string& dirPath, std::vector<FileInfo>& out, bool includeFullPath) {
    DIR* dir = opendir(dirPath.c_str());
    if (dir == nullptr) {
        return false;
    }

    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        const char* dname = ent->d_name;
        if (dname[0] == '.' && (dname[1] == '\0' || (dname[1] == '.' && dname[2] == '\0'))) {
            continue;
        }

        std::string childPath = dirPath;
        if (!childPath.empty() && childPath.back() != '/') {
            childPath.push_back('/');
        }
        childPath.append(dname);

        struct stat st{};
        bool hasStat = false;
        if (ent->d_type == DT_UNKNOWN) {
            hasStat = (lstat(childPath.c_str(), &st) == 0);
        }

        const bool isDir = (ent->d_type == DT_DIR) || (hasStat && S_ISDIR(st.st_mode));
        if (isDir) {
            if (!traverseFolder(childPath, out, includeFullPath)) {
                closedir(dir);
                return false;
            }
            continue;
        }

        const bool isReg = (ent->d_type == DT_REG) || (hasStat && S_ISREG(st.st_mode));
        if (!isReg) {
            continue;
        }

        if (out.size() >= YAS_HYPSYS_MAX_LIST_FILES) {
            closedir(dir);
            return false;
        }

        if (!hasStat) {
            hasStat = (lstat(childPath.c_str(), &st) == 0);
        }

        FileInfo info;
        info.name = includeFullPath ? std::move(childPath) : std::string(dname);
        if (hasStat) {
            info.mtime = static_cast<int64_t>(st.st_mtim.tv_sec);
            info.size = static_cast<int64_t>(st.st_size);
        }
        out.push_back(std::move(info));
    }

    closedir(dir);
    return true;
}

bool deleteRecursive(const char* targetPath) {
    DIR* dir = opendir(targetPath);
    if (dir == nullptr) {
        return false;
    }

    bool ok = true;
    struct dirent* ent = nullptr;
    while ((ent = readdir(dir)) != nullptr) {
        const char* dname = ent->d_name;
        if (dname[0] == '.' && (dname[1] == '\0' || (dname[1] == '.' && dname[2] == '\0'))) {
            continue;
        }

        std::string child(targetPath);
        if (!child.empty() && child.back() != '/') {
            child.push_back('/');
        }
        child.append(dname);

        struct stat st{};
        if (lstat(child.c_str(), &st) != 0) {
            ok = false;
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            if (!deleteRecursive(child.c_str())) {
                ok = false;
            }
        } else if (unlink(child.c_str()) != 0) {
            ok = false;
        }
    }
    closedir(dir);

    if (rmdir(targetPath) != 0) {
        ok = false;
    }
    return ok;
}

::ndk::ScopedAStatus listFilesCommon(const std::string& path, std::vector<FileInfo>* out,
                                     bool includeFullPath) {
    if (out != nullptr) {
        out->clear();
    }
    if (path.empty() || out == nullptr) {
        return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
    }

    struct stat st{};
    if (lstat(path.c_str(), &st) != 0) {
        return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
    }

    if (!S_ISDIR(st.st_mode)) {
        FileInfo info;
        info.name = path;
        info.mtime = static_cast<int64_t>(st.st_mtim.tv_sec);
        info.size = static_cast<int64_t>(st.st_size);
        out->push_back(std::move(info));
        return ::ndk::ScopedAStatus::ok();
    }

    if (!traverseFolder(path, *out, includeFullPath)) {
        out->clear();
        return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
    }
    return ::ndk::ScopedAStatus::ok();
}

::ndk::ScopedAStatus createFolderCommon(const std::string& path, const std::string& folderName,
                                        int32_t mode) {
    if (path.empty() || folderName.empty()) {
        return ::ndk::ScopedAStatus::fromStatus(kMisysErrGeneric);
    }
    char fullPath[YAS_HYPSYS_MAX_PATH];
    if (!joinPath(path, folderName, fullPath)) {
        return ::ndk::ScopedAStatus::fromStatus(kMisysErrGeneric);
    }
    if (access(fullPath, F_OK) == 0) {
        return ::ndk::ScopedAStatus::fromStatus(kMisysErrExists);
    }
    const mode_t dirMode = static_cast<mode_t>(yas_hypsys_sanitize_mode(mode));
    if (mkdir(fullPath, dirMode) != 0) {
        return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
    }
    (void)chmod(fullPath, dirMode);
    return ::ndk::ScopedAStatus::ok();
}

class MiSysImpl final : public BnMiSysImpl {
  public:
    MiSysImpl() = default;
    ~MiSysImpl() override = default;

    binder_status_t dump(int fd, const char** /*args*/, uint32_t /*numArgs*/) override {
        static constexpr const char kMsg[] =
                "Yasvara hypsys_vendor (IMiSysImpl/default, zero telemetry)\n";
        (void)writeAll(fd, kMsg, sizeof(kMsg) - 1);
        return STATUS_OK;
    }

    ::ndk::ScopedAStatus DirListFiles(const std::string& in_path,
                                      std::vector<FileInfo>* _aidl_return) override {
        return listFilesCommon(in_path, _aidl_return, false);
    }

    ::ndk::ScopedAStatus DirIntgrFiles(const std::string& in_path,
                                       std::vector<FileInfo>* _aidl_return) override {
        return listFilesCommon(in_path, _aidl_return, true);
    }

    ::ndk::ScopedAStatus EraseFileOrDirectory(const std::string& in_path,
                                              const std::string& in_fileName) override {
        if (in_path.empty()) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        char fullPath[YAS_HYPSYS_MAX_PATH];
        if (!joinPath(in_path, in_fileName, fullPath)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrGeneric);
        }

        struct stat st{};
        if (lstat(fullPath, &st) != 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }

        if (S_ISDIR(st.st_mode)) {
            return deleteRecursive(fullPath) ? ::ndk::ScopedAStatus::ok()
                                             : ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        return (unlink(fullPath) == 0) ? ::ndk::ScopedAStatus::ok()
                                       : ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
    }

    ::ndk::ScopedAStatus MiSysReadFile(const std::string& in_path, const std::string& in_fileName,
                                       std::string* _aidl_return) override {
        if (in_path.empty() || in_fileName.empty() || _aidl_return == nullptr) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        char fullPath[YAS_HYPSYS_MAX_PATH];
        if (!joinPath(in_path, in_fileName, fullPath)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrGeneric);
        }

        ScopedFd fd(open(fullPath, O_RDONLY | O_CLOEXEC));
        if (fd.fd < 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }

        struct stat st{};
        if (fstat(fd.fd, &st) != 0 || st.st_size < 0 ||
            !readFdToContainer(fd.fd, st.st_size, YAS_HYPSYS_MAX_ASHMEM_SIZE, *_aidl_return)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus MiSysWriteFile(const std::string& in_path, const std::string& in_fileName,
                                        const std::string& in_writeBuf, int32_t in_bufLen,
                                        int8_t in_appendData) override {
        if (in_path.empty() || in_fileName.empty() || in_bufLen <= 0 ||
            in_writeBuf.size() != static_cast<size_t>(in_bufLen)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        char fullPath[YAS_HYPSYS_MAX_PATH];
        if (!joinPath(in_path, in_fileName, fullPath)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrGeneric);
        }

        const int flags =
                O_WRONLY | O_CREAT | O_CLOEXEC | (in_appendData != 0 ? O_APPEND : O_TRUNC);
        ScopedFd fd(open(fullPath, flags, 0644));
        if (fd.fd < 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }

        if (!writeAll(fd.fd, in_writeBuf.data(), static_cast<size_t>(in_bufLen))) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        if (fchmod(fd.fd, 0644) != 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus IsExists(const std::string& in_path, const std::string& in_fileName,
                                  bool* _aidl_return) override {
        if (_aidl_return == nullptr) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        *_aidl_return = false;
        if (in_path.empty()) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        char fullPath[YAS_HYPSYS_MAX_PATH];
        if (!joinPath(in_path, in_fileName, fullPath)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrGeneric);
        }
        *_aidl_return = (access(fullPath, F_OK) == 0);
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus MiSysCreateFolder(const std::string& in_path,
                                           const std::string& in_folderName) override {
        return createFolderCommon(in_path, in_folderName, 0755);
    }

    ::ndk::ScopedAStatus MiSysCreateFolderMode(const std::string& in_path,
                                               const std::string& in_folderName,
                                               int32_t in_mode) override {
        return createFolderCommon(in_path, in_folderName, in_mode);
    }

    ::ndk::ScopedAStatus MiSysReadBuffer(const std::string& in_path, const std::string& in_fileName,
                                         std::vector<uint8_t>* _aidl_return) override {
        if (in_path.empty() || in_fileName.empty() || _aidl_return == nullptr) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        char fullPath[YAS_HYPSYS_MAX_PATH];
        if (!joinPath(in_path, in_fileName, fullPath)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrGeneric);
        }

        ScopedFd fd(open(fullPath, O_RDONLY | O_CLOEXEC));
        if (fd.fd < 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }

        struct stat st{};
        if (fstat(fd.fd, &st) != 0 || st.st_size < 0 ||
            !readFdToContainer(fd.fd, st.st_size, YAS_HYPSYS_MAX_READ_BUFFER - 1, *_aidl_return)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus MiSysWriteBuffer(const std::string& in_path,
                                          const std::string& in_fileName,
                                          const std::vector<uint8_t>& in_writeBuf,
                                          int64_t in_bufLen) override {
        if (in_path.empty() || in_fileName.empty() || in_bufLen <= 0 ||
            in_writeBuf.size() < static_cast<size_t>(in_bufLen)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        char fullPath[YAS_HYPSYS_MAX_PATH];
        if (!joinPath(in_path, in_fileName, fullPath)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrGeneric);
        }

        ScopedFd fd(open(fullPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644));
        if (fd.fd < 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        if (!writeAll(fd.fd, in_writeBuf.data(), static_cast<size_t>(in_bufLen))) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        if (fchmod(fd.fd, 0644) != 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        return ::ndk::ScopedAStatus::ok();
    }

    // Legacy VCamera stubs (no-ops returning OK, matching stock).
    ::ndk::ScopedAStatus VCameraStub1() override { return ::ndk::ScopedAStatus::ok(); }
    ::ndk::ScopedAStatus VCameraStub2() override { return ::ndk::ScopedAStatus::ok(); }
    ::ndk::ScopedAStatus VCameraStub3() override { return ::ndk::ScopedAStatus::ok(); }
    ::ndk::ScopedAStatus VCameraStub4() override { return ::ndk::ScopedAStatus::ok(); }
    ::ndk::ScopedAStatus VCameraStub5() override { return ::ndk::ScopedAStatus::ok(); }
    ::ndk::ScopedAStatus UnregisterVCameraCallback() override { return ::ndk::ScopedAStatus::ok(); }

    ::ndk::ScopedAStatus GetFileSize(const std::string& in_path, const std::string& in_fileName,
                                     int64_t* _aidl_return) override {
        if (in_path.empty() || in_fileName.empty() || _aidl_return == nullptr) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        char fullPath[YAS_HYPSYS_MAX_PATH];
        if (!joinPath(in_path, in_fileName, fullPath)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        struct stat st{};
        if (stat(fullPath, &st) != 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        *_aidl_return = static_cast<int64_t>(st.st_size);
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus MiSysSetProp(const std::string& in_key,
                                      const std::string& in_value) override {
        if (in_key.empty() || in_value.empty()) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        if (property_set(in_key.c_str(), in_value.c_str()) != 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus ReadFromFile(const Ashmem& in_ashmem, const std::string& in_path,
                                      const std::string& in_fileName) override {
        if (in_path.empty() || in_fileName.empty()) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalidOp);
        }
        char fullPath[YAS_HYPSYS_MAX_PATH];
        if (!joinPath(in_path, in_fileName, fullPath)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }

        ScopedFd fd(open(fullPath, O_RDONLY | O_CLOEXEC));
        if (fd.fd < 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        struct stat st{};
        if (fstat(fd.fd, &st) != 0 ||
            yas_hypsys_validate_size(st.st_size, YAS_HYPSYS_MAX_ASHMEM_SIZE) != YAS_HYPSYS_OK) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        if (in_ashmem.size < st.st_size) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        const int shmFd = in_ashmem.fd.get();
        if (shmFd < 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }

        ScopedMmap map(mmap(nullptr, static_cast<size_t>(in_ashmem.size), PROT_READ | PROT_WRITE,
                            MAP_SHARED, shmFd, 0),
                       static_cast<size_t>(in_ashmem.size));
        if (map.ptr == MAP_FAILED) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        if (!readExact(fd.fd, map.ptr, static_cast<size_t>(st.st_size))) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus WriteToFile(const Ashmem& in_ashmem, const std::string& in_path,
                                     const std::string& in_fileName, int64_t in_bufLen) override {
        if (in_path.empty() || in_fileName.empty() || in_bufLen <= 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalidOp);
        }
        if (yas_hypsys_validate_size(in_bufLen, YAS_HYPSYS_MAX_ASHMEM_SIZE) != YAS_HYPSYS_OK) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        char fullPath[YAS_HYPSYS_MAX_PATH];
        if (!joinPath(in_path, in_fileName, fullPath)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        if (in_ashmem.size <= 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        if (in_ashmem.size < in_bufLen) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        const int shmFd = in_ashmem.fd.get();
        if (shmFd < 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalidOp);
        }

        ScopedFd dstFd(open(fullPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644));
        if (dstFd.fd < 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        if (fchmod(dstFd.fd, 0644) != 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }

        // Prefer zero-heap mmap; fall back to 16 KiB chunked read/write if fd is non-mappable.
        ScopedMmap map(mmap(nullptr, static_cast<size_t>(in_bufLen), PROT_READ, MAP_SHARED, shmFd, 0),
                       static_cast<size_t>(in_bufLen));
        if (map.ptr != MAP_FAILED) {
            if (!writeAll(dstFd.fd, map.ptr, static_cast<size_t>(in_bufLen))) {
                return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
            }
            return ::ndk::ScopedAStatus::ok();
        }

        if (lseek(shmFd, 0, SEEK_SET) < 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        uint8_t chunk[16384];
        size_t remaining = static_cast<size_t>(in_bufLen);
        while (remaining > 0) {
            const size_t toRead = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
            const ssize_t n = TEMP_FAILURE_RETRY(read(shmFd, chunk, toRead));
            if (n <= 0) {
                return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
            }
            if (!writeAll(dstFd.fd, chunk, static_cast<size_t>(n))) {
                return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
            }
            remaining -= static_cast<size_t>(n);
        }
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus GetPartitionSize(const std::string& in_path,
                                          const std::string& in_fileName,
                                          int64_t* _aidl_return) override {
        if (in_path.empty() || _aidl_return == nullptr) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        char fullPath[YAS_HYPSYS_MAX_PATH];
        if (!joinPath(in_path, in_fileName, fullPath)) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        struct statvfs svfs{};
        if (statvfs(fullPath, &svfs) != 0 && statvfs(in_path.c_str(), &svfs) != 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrNoEnt);
        }
        *_aidl_return = static_cast<int64_t>(svfs.f_blocks) * static_cast<int64_t>(svfs.f_frsize);
        return ::ndk::ScopedAStatus::ok();
    }

    ::ndk::ScopedAStatus CopyFile(const std::string& in_srcPath,
                                  const std::string& in_dstPath) override {
        if (in_srcPath.empty() || in_dstPath.empty()) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        ScopedFd srcFd(open(in_srcPath.c_str(), O_RDONLY | O_CLOEXEC));
        if (srcFd.fd < 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        struct stat st{};
        if (fstat(srcFd.fd, &st) != 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }
        ScopedFd dstFd(open(in_dstPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0664));
        if (dstFd.fd < 0) {
            return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
        }

        off_t offset = 0;
        size_t remaining = static_cast<size_t>(st.st_size);
        while (remaining > 0) {
            const ssize_t sent = sendfile(dstFd.fd, srcFd.fd, &offset, remaining);
            if (sent <= 0) {
                if (sent < 0 && errno == EINTR) {
                    continue;
                }
                // Fallback for non-regular sources (e.g. sysfs/procfs).
                uint8_t buf[16384];
                if (lseek(srcFd.fd, offset, SEEK_SET) < 0) {
                    return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
                }
                for (;;) {
                    const ssize_t r = TEMP_FAILURE_RETRY(read(srcFd.fd, buf, sizeof(buf)));
                    if (r == 0) {
                        return ::ndk::ScopedAStatus::ok();
                    }
                    if (r < 0 || !writeAll(dstFd.fd, buf, static_cast<size_t>(r))) {
                        return ::ndk::ScopedAStatus::fromStatus(kMisysErrInvalid);
                    }
                }
            }
            remaining -= static_cast<size_t>(sent);
        }
        return ::ndk::ScopedAStatus::ok();
    }
};

}  // namespace

}  // namespace aidl::vendor::xiaomi::hardware::misys::common

int main() {
    ABinderProcess_setThreadPoolMaxThreadCount(1);

    using aidl::vendor::xiaomi::hardware::misys::common::IMiSysImpl;
    using aidl::vendor::xiaomi::hardware::misys::common::MiSysImpl;

    auto service = ndk::SharedRefBase::make<MiSysImpl>();
    if (service == nullptr) {
        ALOGE("Failed to create MiSysImpl instance");
        return 1;
    }

    const std::string instance = std::string(IMiSysImpl::descriptor) +
                                 aidl::vendor::xiaomi::hardware::misys::common::kInstanceSuffix;
    const binder_status_t status =
            AServiceManager_addService(service->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        ALOGE("Failed to register %s (status=%d)", instance.c_str(), status);
        return -1;
    }

    ALOGI("Registered %s (zero telemetry)", instance.c_str());
    ABinderProcess_joinThreadPool();
    return 1;
}
