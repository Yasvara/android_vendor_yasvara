// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "radio_services.h"
#include "yasvara_rild_ffi.h"

#include <aidl/android/hardware/radio/config/BnRadioConfig.h>
#include <aidl/android/hardware/radio/sim/CardStatus.h>
#include <android/binder_manager.h>
#include <android/log.h>

#include <array>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace yasvara::rild {
namespace {

using ::aidl::android::hardware::radio::RadioError;
using ::aidl::android::hardware::radio::config::BnRadioConfig;
using ::aidl::android::hardware::radio::config::IRadioConfigIndication;
using ::aidl::android::hardware::radio::config::IRadioConfigResponse;
using ::aidl::android::hardware::radio::config::MultipleEnabledProfilesMode;
using ::aidl::android::hardware::radio::config::PhoneCapability;
using ::aidl::android::hardware::radio::config::SimPortInfo;
using ::aidl::android::hardware::radio::config::SimSlotStatus;
using ::aidl::android::hardware::radio::config::SlotPortMapping;
using ::aidl::android::hardware::radio::sim::CardStatus;
using ::ndk::ScopedAStatus;

constexpr const char* kLogTag = "yasvara_rild_config";

class YasvaraRadioConfig final : public BnRadioConfig {
  public:
    ScopedAStatus setResponseFunctions(
        const std::shared_ptr<IRadioConfigResponse>& in_resp,
        const std::shared_ptr<IRadioConfigIndication>& in_ind) override {
        std::lock_guard<std::mutex> lock(mutex_);
        response_ = in_resp;
        indication_ = in_ind;
        return ScopedAStatus::ok();
    }

    ScopedAStatus getHalDeviceCapabilities(int32_t in_serial) override {
        if (auto resp = getResponse()) {
            resp->getHalDeviceCapabilitiesResponse(makeResponseInfo(in_serial), false);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getNumOfLiveModems(int32_t in_serial) override {
        int32_t slots = yasvara_rild_get_num_slots();
        int8_t modems = static_cast<int8_t>(slots > 0 ? slots : kNumSimSlots);
        if (auto resp = getResponse()) {
            resp->getNumOfLiveModemsResponse(makeResponseInfo(in_serial), modems);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getPhoneCapability(int32_t in_serial) override {
        int32_t slots = yasvara_rild_get_num_slots();
        if (slots <= 0) slots = kNumSimSlots;
        PhoneCapability cap{};
        cap.maxActiveData = 1;
        cap.maxActiveInternetData = 1;
        cap.isInternetLingeringSupported = false;
        cap.maxActiveVoice = 1;
        for (int32_t i = 0; i < slots; ++i) {
            cap.logicalModemIds.push_back(static_cast<uint8_t>(i));
        }
        if (auto resp = getResponse()) {
            resp->getPhoneCapabilityResponse(makeResponseInfo(in_serial), cap);
        }
        return ScopedAStatus::ok();
    }

    std::vector<SimSlotStatus> buildSimSlotsStatus() const {
        int32_t slots = yasvara_rild_get_num_slots();
        if (slots <= 0) slots = kNumSimSlots;
        std::vector<SimSlotStatus> status_list;
        status_list.reserve(static_cast<size_t>(slots));
        for (int32_t i = 0; i < slots; ++i) {
            SimSlotStatus st{};
            SimPortInfo port{};
            int32_t card_state = 0;
            int32_t logical_slot = i;
            int32_t port_active = 1;
            std::array<char, 32> iccid_buf{};
            std::array<char, 128> atr_buf{};
            std::array<char, 64> eid_buf{};
            int32_t rc = yasvara_rild_get_slot_status(
                i,
                &card_state,
                &logical_slot,
                &port_active,
                iccid_buf.data(), static_cast<int32_t>(iccid_buf.size()),
                atr_buf.data(), static_cast<int32_t>(atr_buf.size()),
                eid_buf.data(), static_cast<int32_t>(eid_buf.size()));
            if (rc == 0) {
                st.cardState = card_state;
                st.atr = std::string(atr_buf.data());
                st.eid = std::string(eid_buf.data());
                port.iccId = std::string(iccid_buf.data());
                port.logicalSlotId = logical_slot;
                port.portActive = (port_active != 0);
            } else {
                st.cardState = yasvara_rild_get_sim_card_state(i);
                const bool present = (st.cardState == CardStatus::STATE_PRESENT);
                port.logicalSlotId = present ? i : -1;
                port.portActive = present;
            }
            st.supportedMepMode = MultipleEnabledProfilesMode::NONE;
            st.portInfo.push_back(std::move(port));
            status_list.push_back(std::move(st));
        }
        return status_list;
    }

    void notifySimSlotStatusChanged() {
        auto ind = getIndication();
        if (ind) {
            ind->simSlotsStatusChanged(
                ::aidl::android::hardware::radio::RadioIndicationType::UNSOLICITED,
                buildSimSlotsStatus());
        }
    }

    ScopedAStatus getSimSlotsStatus(int32_t in_serial) override {
        auto status_list = buildSimSlotsStatus();
        if (auto resp = getResponse()) {
            resp->getSimSlotsStatusResponse(makeResponseInfo(in_serial), status_list);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setNumOfLiveModems(int32_t in_serial, int8_t /*in_num*/) override {
        if (auto resp = getResponse()) {
            resp->setNumOfLiveModemsResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setPreferredDataModem(int32_t in_serial, int8_t in_modemId) override {
        int32_t slots = yasvara_rild_get_num_slots();
        if (slots <= 0) slots = kNumSimSlots;
        RadioError err = RadioError::INVALID_ARGUMENTS;
        if (in_modemId >= 0 && in_modemId < slots) {
            int32_t rc = yasvara_rild_set_preferred_data_modem(static_cast<int32_t>(in_modemId));
            if (rc == 0) {
                err = RadioError::NONE;
            } else if (rc == -1) {
                err = RadioError::INVALID_ARGUMENTS;
            } else {
                err = RadioError::MODEM_ERR;
            }
        }
        if (auto resp = getResponse()) {
            resp->setPreferredDataModemResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getSimTypeInfo(int32_t in_serial) override {
        if (auto resp = getResponse()) {
            resp->getSimTypeInfoResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), {});
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setSimType(
        int32_t in_serial,
        const std::vector<::aidl::android::hardware::radio::config::SimType>& /*in_simTypes*/)
        override {
        if (auto resp = getResponse()) {
            resp->setSimTypeResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus rebootModem(int32_t in_serial) override {
        if (auto resp = getResponse()) {
            resp->rebootModemResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setSimSlotsMapping(int32_t in_serial,
                                     const std::vector<SlotPortMapping>& in_slotMap) override {
        std::vector<int32_t> phys;
        phys.reserve(in_slotMap.size());
        for (const auto& entry : in_slotMap) {
            phys.push_back(entry.physicalSlotId);
        }
        int32_t rc = yasvara_rild_set_sim_slots_mapping(
            phys.data(), static_cast<int32_t>(phys.size()));
        RadioError err = RadioError::MODEM_ERR;
        if (rc == 0) {
            err = RadioError::NONE;
        } else if (rc == -1) {
            err = RadioError::INVALID_ARGUMENTS;
        }
        if (auto resp = getResponse()) {
            resp->setSimSlotsMappingResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getSimultaneousCallingSupport(int32_t in_serial) override {
        if (auto resp = getResponse()) {
            resp->getSimultaneousCallingSupportResponse(
                makeResponseInfo(in_serial, RadioError::NONE), {});
        }
        return ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<IRadioConfigResponse> getResponse() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<IRadioConfigIndication> getIndication() {
        std::lock_guard<std::mutex> lock(mutex_);
        return indication_;
    }

    std::mutex mutex_;
    std::shared_ptr<IRadioConfigResponse> response_;
    std::shared_ptr<IRadioConfigIndication> indication_;
};

std::shared_ptr<YasvaraRadioConfig> g_config_service{};

}  // namespace

void dispatchRadioConfigSimSlotStatusIndication() {
    if (g_config_service) {
        g_config_service->notifySimSlotStatusChanged();
    }
}

bool registerRadioConfigService() {
    auto svc = ::ndk::SharedRefBase::make<YasvaraRadioConfig>();
    g_config_service = svc;
    std::string instance = std::string(BnRadioConfig::descriptor) + "/default";
    binder_status_t st = AServiceManager_addService(svc->asBinder().get(), instance.c_str());
    if (st != STATUS_OK) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "addService(%s) failed: %d",
                            instance.c_str(), st);
        return false;
    }
    return true;
}

}  // namespace yasvara::rild
