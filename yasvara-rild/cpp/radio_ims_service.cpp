// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "radio_services.h"
#include "yasvara_rild_ffi.h"

#include <aidl/android/hardware/radio/ims/BnRadioIms.h>
#include <android/binder_manager.h>
#include <android/log.h>

#include <array>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace yasvara::rild {
namespace {

using ::aidl::android::hardware::radio::AccessNetwork;
using ::aidl::android::hardware::radio::RadioError;
using ::aidl::android::hardware::radio::ims::BnRadioIms;
using ::aidl::android::hardware::radio::ims::EpsFallbackReason;
using ::aidl::android::hardware::radio::ims::ImsCall;
using ::aidl::android::hardware::radio::ims::ImsRegistration;
using ::aidl::android::hardware::radio::ims::ImsService;
using ::aidl::android::hardware::radio::ims::ImsServiceType;
using ::aidl::android::hardware::radio::ims::ImsStreamDirection;
using ::aidl::android::hardware::radio::ims::ImsStreamType;
using ::aidl::android::hardware::radio::ims::ImsTrafficType;
using ::aidl::android::hardware::radio::ims::IRadioImsIndication;
using ::aidl::android::hardware::radio::ims::IRadioImsResponse;
using ::aidl::android::hardware::radio::ims::SrvccCall;
using ::ndk::ScopedAStatus;

constexpr const char* kLogTag = "yasvara_rild_ims";

class YasvaraRadioIms final : public BnRadioIms {
  public:
    explicit YasvaraRadioIms(int32_t slot) : slot_(slot) {}

    ScopedAStatus setResponseFunctions(
        const std::shared_ptr<IRadioImsResponse>& in_resp,
        const std::shared_ptr<IRadioImsIndication>& in_ind) override {
        std::lock_guard<std::mutex> lock(mutex_);
        response_ = in_resp;
        indication_ = in_ind;
        return ScopedAStatus::ok();
    }

    ScopedAStatus setSrvccCallInfo(int32_t in_serial,
                                   const std::vector<SrvccCall>& /*in_srvccCalls*/) override {
        if (auto r = getResponse()) {
            r->setSrvccCallInfoResponse(makeResponseInfo(in_serial, RadioError::NONE));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus updateImsRegistrationInfo(int32_t in_serial,
                                            const ImsRegistration& in_reg) override {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            last_reg_ = in_reg;
        }
        int32_t rc = yasvara_rild_ims_update_reg_info(
            slot_,
            static_cast<int32_t>(in_reg.regState),
            static_cast<int32_t>(in_reg.accessNetworkType),
            static_cast<int32_t>(in_reg.suggestedAction));
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INTERNAL_ERR;
        if (auto r = getResponse()) {
            r->updateImsRegistrationInfoResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus startImsTraffic(int32_t in_serial, int32_t in_token,
                                  ImsTrafficType in_imsTrafficType,
                                  AccessNetwork in_accessNetworkType,
                                  ImsCall::Direction in_trafficDirection) override {
        int32_t rc = yasvara_rild_ims_traffic_control(
            slot_,
            in_token,
            static_cast<int32_t>(in_imsTrafficType),
            static_cast<int32_t>(in_accessNetworkType),
            static_cast<int32_t>(in_trafficDirection),
            1);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INTERNAL_ERR;
        if (auto r = getResponse()) {
            r->startImsTrafficResponse(makeResponseInfo(in_serial, err), std::nullopt);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus stopImsTraffic(int32_t in_serial, int32_t in_token) override {
        int32_t rc = yasvara_rild_ims_traffic_control(slot_, in_token, 0, 0, 0, 0);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INTERNAL_ERR;
        if (auto r = getResponse()) {
            r->stopImsTrafficResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus triggerEpsFallback(int32_t in_serial, EpsFallbackReason in_reason) override {
        int32_t rc = yasvara_rild_ims_trigger_eps_fallback(slot_, static_cast<int32_t>(in_reason));
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INTERNAL_ERR;
        if (auto r = getResponse()) {
            r->triggerEpsFallbackResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus sendAnbrQuery(int32_t in_serial, ImsStreamType /*in_mediaType*/,
                                ImsStreamDirection /*in_direction*/,
                                int32_t /*in_bitsPerSecond*/) override {
        if (auto r = getResponse()) {
            r->sendAnbrQueryResponse(makeResponseInfo(in_serial, RadioError::NONE));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus updateImsCallStatus(int32_t in_serial,
                                      const std::vector<ImsCall>& in_imsCalls) override {
        int32_t rc = yasvara_rild_ims_update_call_status(
            slot_, static_cast<int32_t>(in_imsCalls.size()));
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INTERNAL_ERR;
        if (auto r = getResponse()) {
            r->updateImsCallStatusResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus updateAllowedServices(int32_t in_serial,
                                        const std::vector<ImsService>& in_imsServices) override {
        int32_t volte = 0, vilte = 0, sms = 0, wfc = 0, vonr = 0;
        for (const auto& svc : in_imsServices) {
            switch (svc.serviceType) {
                case ImsServiceType::VOLTE:
                    volte = 1;
                    vilte = 1;
                    sms = 1;
                    break;
                case ImsServiceType::VOWIFI:
                    wfc = 1;
                    sms = 1;
                    break;
                case ImsServiceType::VONR:
                    vonr = 1;
                    volte = 1;
                    sms = 1;
                    break;
                default:
                    break;
            }
        }
        int32_t rc = yasvara_rild_ims_set_service_enable(slot_, volte, vilte, sms, wfc, vonr);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INTERNAL_ERR;
        if (auto r = getResponse()) {
            r->updateAllowedServicesResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<IRadioImsResponse> getResponse() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    int32_t slot_;
    std::mutex mutex_;
    ImsRegistration last_reg_{};
    std::shared_ptr<IRadioImsResponse> response_;
    std::shared_ptr<IRadioImsIndication> indication_;
};

std::array<std::shared_ptr<YasvaraRadioIms>, kNumSimSlots> g_ims_services{};

}  // namespace

bool registerRadioImsServices() {
    bool all_ok = true;
    for (int32_t slot = 0; slot < kNumSimSlots; ++slot) {
        auto svc = ::ndk::SharedRefBase::make<YasvaraRadioIms>(slot);
        g_ims_services[static_cast<size_t>(slot)] = svc;
        std::string instance = std::string(BnRadioIms::descriptor) + "/slot" + std::to_string(slot + 1);
        binder_status_t st = AServiceManager_addService(svc->asBinder().get(), instance.c_str());
        if (st != STATUS_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "addService(%s) failed: %d",
                                instance.c_str(), st);
            all_ok = false;
        }
    }
    return all_ok;
}

}  // namespace yasvara::rild
