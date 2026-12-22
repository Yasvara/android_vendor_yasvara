// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "disp_vndapis_common.h"

#include <IQService.h>
#include <binder/IBinder.h>
#include <binder/IServiceManager.h>
#include <binder/Parcel.h>
#include <fcntl.h>
#include <log/log.h>
#include <utils/String16.h>

#include <cerrno>
#include <cstring>
#include <mutex>

namespace yasvara::disp_vndapis {

namespace {

class QServiceCache {
 public:
  android::sp<qService::IQService> Get() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (service_ != nullptr) {
      return service_;
    }

    android::sp<android::IServiceManager> sm = android::defaultServiceManager();
    if (!sm) {
      ALOGE("disp_vndapis: defaultServiceManager() returned null");
      return nullptr;
    }

    static const android::String16 kQServiceName("display.qservice");
    android::sp<android::IBinder> binder = sm->checkService(kQServiceName);
    if (!binder) {
      ALOGW("disp_vndapis: display.qservice not available");
      return nullptr;
    }

    auto svc = android::interface_cast<qService::IQService>(binder);
    if (!svc) {
      return nullptr;
    }

    if (death_recipient_ == nullptr) {
      death_recipient_ = android::sp<DeathRecipient>::make(this);
    }
    (void)binder->linkToDeath(death_recipient_);
    service_ = svc;
    return service_;
  }

  void Invalidate(const android::wp<android::IBinder>& who) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (service_ != nullptr) {
      android::sp<android::IBinder> cur = android::IInterface::asBinder(service_);
      if (who == nullptr || cur == who.promote()) {
        service_.clear();
      }
    }
  }

 private:
  class DeathRecipient final : public android::IBinder::DeathRecipient {
   public:
    explicit DeathRecipient(QServiceCache* owner) : owner_(owner) {}
    void binderDied(const android::wp<android::IBinder>& who) override {
      if (owner_) {
        owner_->Invalidate(who);
      }
    }

   private:
    QServiceCache* owner_;
  };

  std::mutex mutex_;
  android::sp<qService::IQService> service_;
  android::sp<DeathRecipient> death_recipient_;
};

QServiceCache& GetCache() {
  static QServiceCache s_cache;
  return s_cache;
}

android::status_t DispatchWithRetry(android::Parcel* in_parcel,
                                    android::Parcel* out_parcel) {
  android::sp<qService::IQService> qservice = GetCache().Get();
  if (!qservice) {
    return -ENODEV;
  }

  android::status_t st = qservice->dispatch(kQdcmSvcCmdsTx, in_parcel, out_parcel);
  if (st == android::DEAD_OBJECT) {
    GetCache().Invalidate(nullptr);
    qservice = GetCache().Get();
    if (!qservice) {
      return -ENODEV;
    }
    out_parcel->freeData();
    st = qservice->dispatch(kQdcmSvcCmdsTx, in_parcel, out_parcel);
  }
  return st;
}

}  // namespace

int32_t DispatchQdcmCommand(uint32_t disp_id,
                            const void* in_data,
                            size_t in_size,
                            void* out_data,
                            size_t out_size,
                            const char* caller_name) {
  if (!IsValidPayloadRange(in_data, in_size) || !IsValidPayloadRange(out_data, out_size)) {
    ALOGE("%s: invalid payload range (in=%zu out=%zu)",
          caller_name ? caller_name : "disp_vndapis", in_size, out_size);
    return kErrFault;
  }

  android::Parcel in_parcel;
  android::Parcel out_parcel;
  in_parcel.setDataCapacity(in_size + 16u);

  if (in_parcel.writeUint32(disp_id) != android::OK ||
      in_parcel.writeUint32(static_cast<uint32_t>(in_size)) != android::OK) {
    return kErrFault;
  }
  if (in_size > 0 && in_parcel.write(in_data, in_size) != android::OK) {
    return kErrFault;
  }
  if (in_parcel.writeUint32(static_cast<uint32_t>(out_size)) != android::OK) {
    return kErrFault;
  }

  android::status_t st = DispatchWithRetry(&in_parcel, &out_parcel);
  if (st != android::OK) {
    ALOGE("%s: IQService::dispatch(QDCM_SVC_CMDS) failed: %d",
          caller_name ? caller_name : "disp_vndapis", static_cast<int>(st));
    return static_cast<int32_t>(st);
  }

  if (out_parcel.dataAvail() < sizeof(int32_t)) {
    return -EIO;
  }
  int32_t svc_rc = 0;
  if (out_parcel.readInt32(&svc_rc) != android::OK) {
    return kErrFault;
  }

  if (svc_rc == 0 && out_data != nullptr && out_size > 0) {
    if (out_parcel.dataAvail() < out_size) {
      return -EIO;
    }
    if (out_parcel.read(out_data, out_size) != android::OK) {
      return kErrFault;
    }
  }

  return svc_rc;
}

int32_t DispatchQdcmCommandFd(uint32_t disp_id,
                              const void* in_data,
                              size_t in_size,
                              int* out_fd,
                              const char* caller_name) {
  if (!out_fd || !IsValidPayloadRange(in_data, in_size)) {
    return kErrFault;
  }
  *out_fd = -1;

  android::Parcel in_parcel;
  android::Parcel out_parcel;
  in_parcel.setDataCapacity(in_size + 12u);

  if (in_parcel.writeUint32(disp_id) != android::OK ||
      in_parcel.writeUint32(static_cast<uint32_t>(in_size)) != android::OK) {
    return kErrFault;
  }
  if (in_size > 0 && in_parcel.write(in_data, in_size) != android::OK) {
    return kErrFault;
  }

  android::status_t st = DispatchWithRetry(&in_parcel, &out_parcel);
  if (st != android::OK) {
    ALOGE("%s: IQService::dispatch(FD) failed: %d",
          caller_name ? caller_name : "disp_vndapis", static_cast<int>(st));
    return static_cast<int32_t>(st);
  }

  if (out_parcel.dataAvail() < sizeof(int32_t)) {
    return -EIO;
  }
  int32_t svc_rc = 0;
  if (out_parcel.readInt32(&svc_rc) != android::OK) {
    return kErrFault;
  }
  if (svc_rc != 0) {
    return svc_rc;
  }

  int parcel_fd = out_parcel.readFileDescriptor();
  if (parcel_fd < 0) {
    return -EBADF;
  }
  UniqueFd dup_fd(::fcntl(parcel_fd, F_DUPFD_CLOEXEC, 0));
  if (dup_fd.get() < 0) {
    return -errno;
  }
  *out_fd = dup_fd.Release();
  return 0;
}

}  // namespace yasvara::disp_vndapis
