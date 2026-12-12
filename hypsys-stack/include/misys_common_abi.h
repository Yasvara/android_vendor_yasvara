// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// ABI-compatible NDK C++ declarations for `vendor.xiaomi.hardware.misys.common-V3-ndk.so`.
// Verified against Onyx stock `hypsys_vendor` ELF vtable (slots 0..30) and
// struct layouts (`FileInfo` = 0x28 B, `Ashmem` = 0x10 B, `BnMiSysImpl` = 0x50 B).
// Allows building directly against the prebuilt `vendor.xiaomi.hardware.misys.common-V3-ndk`
// shared library without requiring generated AIDL header exports.

#ifndef YASVARA_MISYS_COMMON_ABI_H_
#define YASVARA_MISYS_COMMON_ABI_H_

#include <android/binder_auto_utils.h>
#include <android/binder_interface_utils.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aidl::vendor::xiaomi::hardware::misys::common {

struct FileInfo {
    std::string name;
    int64_t mtime = 0;
    int64_t size = 0;
};

struct Ashmem {
    ::ndk::ScopedFileDescriptor fd;
    int64_t size = 0;
};

#if defined(_LIBCPP_VERSION)
static_assert(offsetof(FileInfo, mtime) == 0x18, "FileInfo::mtime ABI mismatch");
static_assert(offsetof(FileInfo, size) == 0x20, "FileInfo::size ABI mismatch");
static_assert(sizeof(FileInfo) == 0x28, "FileInfo size ABI mismatch");
#endif
static_assert(offsetof(Ashmem, fd) == 0x00, "Ashmem::fd ABI mismatch");
static_assert(offsetof(Ashmem, size) == 0x08, "Ashmem::size ABI mismatch");
static_assert(sizeof(Ashmem) == 0x10, "Ashmem size ABI mismatch");

class IMiSysImpl : public ::ndk::ICInterface {
  public:
    static const char* descriptor;

    // Vtable slots 6..27 in exact `vendor.xiaomi.hardware.misys.common-V3-ndk` order:
    virtual ::ndk::ScopedAStatus DirListFiles(const std::string& in_path,
                                              std::vector<FileInfo>* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus EraseFileOrDirectory(const std::string& in_path,
                                                      const std::string& in_fileName) = 0;
    virtual ::ndk::ScopedAStatus MiSysReadFile(const std::string& in_path,
                                               const std::string& in_fileName,
                                               std::string* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus MiSysWriteFile(const std::string& in_path,
                                                const std::string& in_fileName,
                                                const std::string& in_writeBuf, int32_t in_bufLen,
                                                int8_t in_appendData) = 0;
    virtual ::ndk::ScopedAStatus IsExists(const std::string& in_path,
                                          const std::string& in_fileName, bool* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus MiSysCreateFolder(const std::string& in_path,
                                                   const std::string& in_folderName) = 0;
    virtual ::ndk::ScopedAStatus MiSysReadBuffer(const std::string& in_path,
                                                 const std::string& in_fileName,
                                                 std::vector<uint8_t>* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus MiSysWriteBuffer(const std::string& in_path,
                                                  const std::string& in_fileName,
                                                  const std::vector<uint8_t>& in_writeBuf,
                                                  int64_t in_bufLen) = 0;

    // Slots 14..19: Legacy VCamera stub methods (all return OK no-ops in stock).
    virtual ::ndk::ScopedAStatus VCameraStub1() = 0;
    virtual ::ndk::ScopedAStatus VCameraStub2() = 0;
    virtual ::ndk::ScopedAStatus VCameraStub3() = 0;
    virtual ::ndk::ScopedAStatus VCameraStub4() = 0;
    virtual ::ndk::ScopedAStatus VCameraStub5() = 0;
    virtual ::ndk::ScopedAStatus UnregisterVCameraCallback() = 0;

    virtual ::ndk::ScopedAStatus GetFileSize(const std::string& in_path,
                                             const std::string& in_fileName,
                                             int64_t* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus MiSysSetProp(const std::string& in_key,
                                              const std::string& in_value) = 0;
    virtual ::ndk::ScopedAStatus ReadFromFile(const Ashmem& in_ashmem, const std::string& in_path,
                                              const std::string& in_fileName) = 0;
    virtual ::ndk::ScopedAStatus WriteToFile(const Ashmem& in_ashmem, const std::string& in_path,
                                             const std::string& in_fileName,
                                             int64_t in_bufLen) = 0;
    virtual ::ndk::ScopedAStatus GetPartitionSize(const std::string& in_path,
                                                  const std::string& in_fileName,
                                                  int64_t* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus MiSysCreateFolderMode(const std::string& in_path,
                                                       const std::string& in_folderName,
                                                       int32_t in_mode) = 0;
    virtual ::ndk::ScopedAStatus CopyFile(const std::string& in_srcPath,
                                          const std::string& in_dstPath) = 0;
    virtual ::ndk::ScopedAStatus DirIntgrFiles(const std::string& in_path,
                                               std::vector<FileInfo>* _aidl_return) = 0;

    virtual ::ndk::ScopedAStatus getInterfaceVersion(int32_t* _aidl_return) = 0;
    virtual ::ndk::ScopedAStatus getInterfaceHash(std::string* _aidl_return) = 0;
};

class BnMiSysImpl : public ::ndk::BnCInterface<IMiSysImpl> {
  public:
    BnMiSysImpl();
    ~BnMiSysImpl() override;
    ::ndk::ScopedAStatus getInterfaceVersion(int32_t* _aidl_return) final;
    ::ndk::ScopedAStatus getInterfaceHash(std::string* _aidl_return) final;

  protected:
    ::ndk::SpAIBinder createBinder() override;
};

}  // namespace aidl::vendor::xiaomi::hardware::misys::common

#endif  // YASVARA_MISYS_COMMON_ABI_H_
