// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "radio_services.h"
#include "yasvara_rild_ffi.h"

#include <aidl/android/hardware/radio/sim/BnRadioSim.h>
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
using ::aidl::android::hardware::radio::RadioIndicationType;
using ::aidl::android::hardware::radio::sim::BnRadioSim;
using ::aidl::android::hardware::radio::sim::CardPowerState;
using ::aidl::android::hardware::radio::sim::CardStatus;
using ::aidl::android::hardware::radio::sim::CarrierRestrictions;
using ::aidl::android::hardware::radio::sim::CdmaSubscriptionSource;
using ::aidl::android::hardware::radio::sim::IccIo;
using ::aidl::android::hardware::radio::sim::IccIoResult;
using ::aidl::android::hardware::radio::sim::ImsiEncryptionInfo;
using ::aidl::android::hardware::radio::sim::IRadioSimIndication;
using ::aidl::android::hardware::radio::sim::IRadioSimResponse;
using ::aidl::android::hardware::radio::sim::PersoSubstate;
using ::aidl::android::hardware::radio::sim::PhonebookCapacity;
using ::aidl::android::hardware::radio::sim::PbReceivedStatus;
using ::aidl::android::hardware::radio::sim::PhonebookRecordInfo;

RadioError mapPinOpError(int32_t rc) {
    switch (rc) {
        case 0: return RadioError::NONE;
        case -2: return RadioError::PASSWORD_INCORRECT;
        case -3: return RadioError::SIM_PUK2;
        case -4: return RadioError::SIM_ERR;
        default: return RadioError::MODEM_ERR;
    }
}
using ::aidl::android::hardware::radio::sim::PinState;
using ::aidl::android::hardware::radio::sim::SelectUiccSub;
using ::aidl::android::hardware::radio::sim::SessionInfo;
using ::aidl::android::hardware::radio::sim::SimApdu;
using ::aidl::android::hardware::radio::sim::SimLockMultiSimPolicy;
using ::ndk::ScopedAStatus;

constexpr const char* kLogTag = "yasvara_rild_sim";
constexpr size_t kMaxCardApps = YASVARA_MAX_CARD_APPS;

PinState mapPinState(int32_t raw) {
    switch (raw) {
        case 1:
            return PinState::ENABLED_NOT_VERIFIED;
        case 2:
            return PinState::ENABLED_VERIFIED;
        case 3:
            return PinState::DISABLED;
        case 4:
            return PinState::ENABLED_BLOCKED;
        case 5:
            return PinState::ENABLED_PERM_BLOCKED;
        default:
            return PinState::UNKNOWN;
    }
}

class YasvaraRadioSim final : public BnRadioSim {
  public:
    explicit YasvaraRadioSim(int32_t slot) : slot_(slot) {}

    void notifySimStatusChanged() {
        auto ind = getIndication();
        if (ind) {
            ind->simStatusChanged(RadioIndicationType::UNSOLICITED);
        }
    }

    void notifyUiccAppsEnablementChanged(bool enabled) {
        auto ind = getIndication();
        if (ind) {
            ind->uiccApplicationsEnablementChanged(RadioIndicationType::UNSOLICITED, enabled);
        }
    }

    ScopedAStatus setResponseFunctions(
        const std::shared_ptr<IRadioSimResponse>& in_resp,
        const std::shared_ptr<IRadioSimIndication>& in_ind) override {
        std::lock_guard<std::mutex> lock(mutex_);
        response_ = in_resp;
        indication_ = in_ind;
        return ScopedAStatus::ok();
    }

    ScopedAStatus getIccCardStatus(int32_t in_serial) override {
        CardStatus status{};
        YasvaraRildCardStatus raw{};
        int32_t rc = yasvara_rild_get_card_status(slot_, &raw);
        if (rc == 0) {
            status.cardState = raw.card_state;
            status.universalPinState = mapPinState(raw.universal_pin_state);
            status.gsmUmtsSubscriptionAppIndex = raw.gsm_umts_app_index;
            status.cdmaSubscriptionAppIndex = raw.cdma_app_index;
            status.imsSubscriptionAppIndex = raw.ims_app_index;
            status.atr = std::string(raw.atr);
            status.iccid = std::string(raw.iccid);
            status.eid = std::string(raw.eid);
            int32_t count = raw.num_apps;
            if (count < 0) count = 0;
            if (count > static_cast<int32_t>(kMaxCardApps)) {
                count = static_cast<int32_t>(kMaxCardApps);
            }
            status.applications.reserve(static_cast<size_t>(count));
            for (int32_t i = 0; i < count; ++i) {
                const auto& src = raw.apps[static_cast<size_t>(i)];
                ::aidl::android::hardware::radio::sim::AppStatus app{};
                app.appType = src.app_type;
                app.appState = src.app_state;
                app.aidPtr = std::string(src.aid_ptr);
                app.appLabelPtr = std::string(src.app_label);
                app.pin1 = mapPinState(src.pin1_state);
                app.pin2 = mapPinState(src.pin2_state);
                status.applications.push_back(std::move(app));
            }
        } else {
            status.cardState = yasvara_rild_get_sim_card_state(slot_);
            status.gsmUmtsSubscriptionAppIndex = -1;
            status.cdmaSubscriptionAppIndex = -1;
            status.imsSubscriptionAppIndex = -1;
        }
        status.slotMap.physicalSlotId = slot_;
        status.slotMap.portId = 0;
        if (auto resp = getResponse()) {
            resp->getIccCardStatusResponse(makeResponseInfo(in_serial), status);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus areUiccApplicationsEnabled(int32_t in_serial) override {
        int32_t rc = yasvara_rild_are_uicc_applications_enabled(slot_);
        RadioError err = RadioError::NONE;
        bool enabled = false;
        if (rc == -2) {
            err = RadioError::SIM_ABSENT;
        } else if (rc < 0) {
            err = RadioError::INTERNAL_ERR;
        } else {
            enabled = (rc == 1);
        }
        if (auto resp = getResponse()) {
            resp->areUiccApplicationsEnabledResponse(makeResponseInfo(in_serial, err), enabled);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus enableUiccApplications(int32_t in_serial, bool in_enable) override {
        int32_t rc = yasvara_rild_enable_uicc_applications(slot_, in_enable ? 1 : 0);
        RadioError err = RadioError::MODEM_ERR;
        if (rc == 0) {
            err = RadioError::NONE;
        } else if (rc == -2) {
            err = RadioError::SIM_ABSENT;
        } else if (rc == -1) {
            err = RadioError::INVALID_ARGUMENTS;
        }
        if (auto resp = getResponse()) {
            resp->enableUiccApplicationsResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setSimCardPower(int32_t in_serial, CardPowerState in_powerUp) override {
        int32_t rc = yasvara_rild_set_sim_card_power(slot_, static_cast<int32_t>(in_powerUp));
        RadioError err = RadioError::MODEM_ERR;
        if (rc == 0) {
            err = RadioError::NONE;
        } else if (rc == -1) {
            err = RadioError::INVALID_ARGUMENTS;
        }
        if (auto resp = getResponse()) {
            resp->setSimCardPowerResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setUiccSubscription(int32_t in_serial, const SelectUiccSub& in_sub) override {
        int32_t rc = yasvara_rild_set_uicc_subscription(
            slot_, in_sub.slot, in_sub.appIndex, in_sub.subType, in_sub.actStatus);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto resp = getResponse()) {
            resp->setUiccSubscriptionResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus reportStkServiceIsRunning(int32_t in_serial) override {
        if (auto resp = getResponse()) {
            resp->reportStkServiceIsRunningResponse(makeResponseInfo(in_serial));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus responseAcknowledgement() override {
        return ScopedAStatus::ok();
    }

    // Unsupported / modem-passthrough SIM operations return REQUEST_NOT_SUPPORTED cleanly
    ScopedAStatus changeIccPin2ForApp(int32_t in_serial, const std::string& in_oldPin2,
                                      const std::string& in_newPin2, const std::string& in_aid) override {
        int32_t retries = -1;
        int32_t rc = yasvara_rild_change_icc_pin2(slot_, in_oldPin2.c_str(), in_newPin2.c_str(), in_aid.c_str(), &retries);
        if (auto r = getResponse())
            r->changeIccPin2ForAppResponse(makeResponseInfo(in_serial, mapPinOpError(rc)), retries);
        return ScopedAStatus::ok();
    }
    ScopedAStatus changeIccPinForApp(int32_t in_serial, const std::string& in_oldPin,
                                     const std::string& in_newPin, const std::string& in_aid) override {
        int32_t retries = -1;
        int32_t rc = yasvara_rild_change_icc_pin(slot_, in_oldPin.c_str(), in_newPin.c_str(), in_aid.c_str(), &retries);
        if (auto r = getResponse())
            r->changeIccPinForAppResponse(makeResponseInfo(in_serial, mapPinOpError(rc)), retries);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getAllowedCarriers(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getAllowedCarriersResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED),
                                          CarrierRestrictions{}, SimLockMultiSimPolicy::NO_MULTISIM_POLICY);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getCdmaSubscription(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getCdmaSubscriptionResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED),
                                           "", "", "", "", "");
        return ScopedAStatus::ok();
    }
    ScopedAStatus getCdmaSubscriptionSource(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getCdmaSubscriptionSourceResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED),
                                                 CdmaSubscriptionSource::RUIM_SIM);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getFacilityLockForApp(int32_t in_serial, const std::string& in_facility,
                                        const std::string& in_password, int32_t in_serviceClass,
                                        const std::string& in_appId) override {
        int32_t status = 0;
        int32_t rc = yasvara_rild_get_facility_lock(
            slot_, in_facility.c_str(), in_password.c_str(), in_serviceClass, in_appId.c_str(), &status);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse())
            r->getFacilityLockForAppResponse(makeResponseInfo(in_serial, err), status);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getImsiForApp(int32_t in_serial, const std::string& in_aid) override {
        std::array<char, 32> imsi_buf{};
        int32_t rc = yasvara_rild_get_imsi(
            slot_, in_aid.c_str(), imsi_buf.data(), static_cast<int32_t>(imsi_buf.size()));
        std::string imsi(imsi_buf.data());
        RadioError err = RadioError::NONE;
        if (rc != 0 || imsi.empty()) {
            bool present = (yasvara_rild_get_sim_card_state(slot_) == CardStatus::STATE_PRESENT);
            err = present ? RadioError::SIM_ERR : RadioError::INVALID_SIM_STATE;
        }
        if (auto r = getResponse()) {
            r->getImsiForAppResponse(makeResponseInfo(in_serial, err), imsi);
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus getSimPhonebookCapacity(int32_t in_serial) override {
        YasvaraPhonebookCapacity raw{};
        PhonebookCapacity cap{};
        int32_t rc = yasvara_rild_get_phonebook_capacity(slot_, &raw);
        RadioError err = RadioError::MODEM_ERR;
        if (rc == 0) {
            cap.maxAdnRecords = raw.max_adn;
            cap.usedAdnRecords = raw.used_adn;
            cap.maxEmailRecords = raw.max_email;
            cap.usedEmailRecords = raw.used_email;
            cap.maxAdditionalNumberRecords = raw.max_anr;
            cap.usedAdditionalNumberRecords = raw.used_anr;
            cap.maxNameLen = raw.max_name_len;
            cap.maxNumberLen = raw.max_number_len;
            cap.maxEmailLen = raw.max_email_len;
            cap.maxAdditionalNumberLen = raw.max_anr_len;
            err = RadioError::NONE;
        }
        if (auto r = getResponse())
            r->getSimPhonebookCapacityResponse(makeResponseInfo(in_serial, err), cap);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getSimPhonebookRecords(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getSimPhonebookRecordsResponse(makeResponseInfo(in_serial, RadioError::NONE));
        if (auto ind = getIndication()) {
            ind->simPhonebookRecordsReceived(
                RadioIndicationType::UNSOLICITED, PbReceivedStatus::PB_RECEIVED_FINAL, {});
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus iccCloseLogicalChannel(int32_t in_serial, int32_t in_channelId) override {
        int32_t rc = yasvara_rild_icc_close_logical_channel(slot_, in_channelId);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto r = getResponse())
            r->iccCloseLogicalChannelResponse(makeResponseInfo(in_serial, err));
        return ScopedAStatus::ok();
    }
    ScopedAStatus iccCloseLogicalChannelWithSessionInfo(int32_t in_serial,
                                                        const SessionInfo& in_sessionInfo) override {
        int32_t rc = yasvara_rild_icc_close_logical_channel(slot_, in_sessionInfo.sessionId);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto r = getResponse())
            r->iccCloseLogicalChannelWithSessionInfoResponse(makeResponseInfo(in_serial, err));
        return ScopedAStatus::ok();
    }
    ScopedAStatus iccIoForApp(int32_t in_serial, const IccIo& in_iccIo) override {
        int32_t sw1 = 0;
        int32_t sw2 = 0;
        std::array<char, 1024> resp_hex{};
        int32_t rc = yasvara_rild_icc_io(
            slot_,
            in_iccIo.command,
            in_iccIo.fileId,
            in_iccIo.path.c_str(),
            in_iccIo.p1,
            in_iccIo.p2,
            in_iccIo.p3,
            in_iccIo.data.c_str(),
            in_iccIo.aid.c_str(),
            &sw1,
            &sw2,
            resp_hex.data(),
            static_cast<int32_t>(resp_hex.size()));
        IccIoResult res{};
        RadioError err = RadioError::SIM_ERR;
        if (rc == 0) {
            res.sw1 = sw1;
            res.sw2 = sw2;
            res.simResponse = std::string(resp_hex.data());
            err = RadioError::NONE;
        }
        if (auto r = getResponse()) {
            r->iccIoForAppResponse(makeResponseInfo(in_serial, err), res);
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus iccOpenLogicalChannel(int32_t in_serial, const std::string& in_aid,
                                        int32_t in_p2) override {
        int32_t channel_id = 0;
        std::array<uint8_t, 512> resp_buf{};
        int32_t resp_len = 0;
        int32_t rc = yasvara_rild_icc_open_logical_channel(
            slot_, in_aid.c_str(), in_p2, &channel_id, resp_buf.data(),
            static_cast<int32_t>(resp_buf.size()), &resp_len);
        std::vector<uint8_t> sel_resp;
        if (resp_len > 0) {
            sel_resp.assign(resp_buf.data(), resp_buf.data() + resp_len);
        }
        RadioError err = RadioError::SIM_ERR;
        if (rc == 0) {
            err = RadioError::NONE;
        } else if (rc == -2) {
            err = RadioError::NO_SUCH_ELEMENT;
        } else if (rc == -3) {
            err = RadioError::MISSING_RESOURCE;
        }
        if (auto r = getResponse())
            r->iccOpenLogicalChannelResponse(makeResponseInfo(in_serial, err), channel_id, sel_resp);
        return ScopedAStatus::ok();
    }
    ScopedAStatus iccTransmitApduBasicChannel(int32_t in_serial, const SimApdu& in_msg) override {
        int32_t sw1 = 0, sw2 = 0;
        std::array<char, 1024> resp_hex{};
        int32_t rc = yasvara_rild_icc_transmit_apdu(
            slot_, 0, in_msg.cla, in_msg.instruction, in_msg.p1, in_msg.p2, in_msg.p3,
            in_msg.data.c_str(), &sw1, &sw2, resp_hex.data(), static_cast<int32_t>(resp_hex.size()));
        IccIoResult res{};
        RadioError err = RadioError::SIM_ERR;
        if (rc == 0) {
            res.sw1 = sw1;
            res.sw2 = sw2;
            res.simResponse = std::string(resp_hex.data());
            err = RadioError::NONE;
        }
        if (auto r = getResponse())
            r->iccTransmitApduBasicChannelResponse(makeResponseInfo(in_serial, err), res);
        return ScopedAStatus::ok();
    }
    ScopedAStatus iccTransmitApduLogicalChannel(int32_t in_serial, const SimApdu& in_msg) override {
        int32_t sw1 = 0, sw2 = 0;
        std::array<char, 1024> resp_hex{};
        int32_t rc = yasvara_rild_icc_transmit_apdu(
            slot_, in_msg.sessionId, in_msg.cla, in_msg.instruction, in_msg.p1, in_msg.p2, in_msg.p3,
            in_msg.data.c_str(), &sw1, &sw2, resp_hex.data(), static_cast<int32_t>(resp_hex.size()));
        IccIoResult res{};
        RadioError err = RadioError::SIM_ERR;
        if (rc == 0) {
            res.sw1 = sw1;
            res.sw2 = sw2;
            res.simResponse = std::string(resp_hex.data());
            err = RadioError::NONE;
        }
        if (auto r = getResponse())
            r->iccTransmitApduLogicalChannelResponse(makeResponseInfo(in_serial, err), res);
        return ScopedAStatus::ok();
    }
    ScopedAStatus requestIccSimAuthentication(int32_t in_serial, int32_t in_authContext,
                                              const std::string& in_authData,
                                              const std::string& in_aid) override {
        int32_t sw1 = 0, sw2 = 0;
        std::array<char, 1024> resp_b64{};
        int32_t rc = yasvara_rild_icc_sim_authentication(
            slot_, in_authContext, in_authData.c_str(), in_aid.c_str(),
            &sw1, &sw2, resp_b64.data(), static_cast<int32_t>(resp_b64.size()));
        IccIoResult res{};
        RadioError err = RadioError::SIM_ERR;
        if (rc == 0) {
            res.sw1 = sw1;
            res.sw2 = sw2;
            res.simResponse = std::string(resp_b64.data());
            err = RadioError::NONE;
        }
        if (auto r = getResponse())
            r->requestIccSimAuthenticationResponse(makeResponseInfo(in_serial, err), res);
        return ScopedAStatus::ok();
    }
    ScopedAStatus sendEnvelope(int32_t in_serial, const std::string& in_contents) override {
        int32_t sw1 = 0, sw2 = 0;
        std::array<char, 1024> resp_hex{};
        int32_t rc = yasvara_rild_send_envelope(
            slot_, in_contents.c_str(), &sw1, &sw2, resp_hex.data(), static_cast<int32_t>(resp_hex.size()));
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse())
            r->sendEnvelopeResponse(makeResponseInfo(in_serial, err), std::string(resp_hex.data()));
        return ScopedAStatus::ok();
    }
    ScopedAStatus sendEnvelopeWithStatus(int32_t in_serial, const std::string& in_contents) override {
        int32_t sw1 = 0, sw2 = 0;
        std::array<char, 1024> resp_hex{};
        int32_t rc = yasvara_rild_send_envelope(
            slot_, in_contents.c_str(), &sw1, &sw2, resp_hex.data(), static_cast<int32_t>(resp_hex.size()));
        IccIoResult res{};
        RadioError err = RadioError::MODEM_ERR;
        if (rc == 0) {
            res.sw1 = sw1;
            res.sw2 = sw2;
            res.simResponse = std::string(resp_hex.data());
            err = RadioError::NONE;
        }
        if (auto r = getResponse())
            r->sendEnvelopeWithStatusResponse(makeResponseInfo(in_serial, err), res);
        return ScopedAStatus::ok();
    }
    ScopedAStatus sendTerminalResponseToSim(int32_t in_serial, const std::string& in_contents) override {
        int32_t rc = yasvara_rild_send_terminal_response(slot_, in_contents.c_str());
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse())
            r->sendTerminalResponseToSimResponse(makeResponseInfo(in_serial, err));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setAllowedCarriers(int32_t in_serial, const CarrierRestrictions&,
                                     SimLockMultiSimPolicy) override {
        if (auto r = getResponse())
            r->setAllowedCarriersResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setCarrierInfoForImsiEncryption(int32_t in_serial, const ImsiEncryptionInfo&) override {
        if (auto r = getResponse())
            r->setCarrierInfoForImsiEncryptionResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setCdmaSubscriptionSource(int32_t in_serial, CdmaSubscriptionSource) override {
        if (auto r = getResponse())
            r->setCdmaSubscriptionSourceResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setFacilityLockForApp(int32_t in_serial, const std::string& in_facility,
                                        bool in_lockState, const std::string& in_password,
                                        int32_t in_serviceClass, const std::string& in_appId) override {
        int32_t retries = -1;
        int32_t rc = yasvara_rild_set_facility_lock(
            slot_, in_facility.c_str(), in_lockState ? 1 : 0, in_password.c_str(),
            in_serviceClass, in_appId.c_str(), &retries);
        if (auto r = getResponse())
            r->setFacilityLockForAppResponse(makeResponseInfo(in_serial, mapPinOpError(rc)), retries);
        return ScopedAStatus::ok();
    }
    ScopedAStatus supplyIccPin2ForApp(int32_t in_serial, const std::string& in_pin2,
                                      const std::string& in_aid) override {
        int32_t retries = -1;
        int32_t rc = yasvara_rild_supply_icc_pin2(slot_, in_pin2.c_str(), in_aid.c_str(), &retries);
        if (auto r = getResponse())
            r->supplyIccPin2ForAppResponse(makeResponseInfo(in_serial, mapPinOpError(rc)), retries);
        return ScopedAStatus::ok();
    }
    ScopedAStatus supplyIccPinForApp(int32_t in_serial,
                                     const std::string& in_pin,
                                     const std::string& in_aid) override {
        int32_t retries = -1;
        int32_t rc = yasvara_rild_supply_icc_pin(
            slot_, in_pin.c_str(), in_aid.c_str(), &retries);
        RadioError err = mapPinOpError(rc);
        if (auto r = getResponse()) {
            r->supplyIccPinForAppResponse(makeResponseInfo(in_serial, err), retries);
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus supplyIccPuk2ForApp(int32_t in_serial, const std::string& in_puk2,
                                      const std::string& in_pin2, const std::string& in_aid) override {
        int32_t retries = -1;
        int32_t rc = yasvara_rild_supply_icc_puk2(slot_, in_puk2.c_str(), in_pin2.c_str(), in_aid.c_str(), &retries);
        if (auto r = getResponse())
            r->supplyIccPuk2ForAppResponse(makeResponseInfo(in_serial, mapPinOpError(rc)), retries);
        return ScopedAStatus::ok();
    }
    ScopedAStatus supplyIccPukForApp(int32_t in_serial, const std::string& in_puk,
                                     const std::string& in_pin, const std::string& in_aid) override {
        int32_t retries = -1;
        int32_t rc = yasvara_rild_supply_icc_puk(slot_, in_puk.c_str(), in_pin.c_str(), in_aid.c_str(), &retries);
        if (auto r = getResponse())
            r->supplyIccPukForAppResponse(makeResponseInfo(in_serial, mapPinOpError(rc)), retries);
        return ScopedAStatus::ok();
    }
    ScopedAStatus supplySimDepersonalization(int32_t in_serial, PersoSubstate in_persoType,
                                             const std::string&) override {
        if (auto r = getResponse())
            r->supplySimDepersonalizationResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED),
                                                  in_persoType, -1);
        return ScopedAStatus::ok();
    }
    ScopedAStatus updateSimPhonebookRecords(int32_t in_serial,
                                            const PhonebookRecordInfo& in_recordInfo) override {
        int32_t out_id = -1;
        int32_t rc = yasvara_rild_update_phonebook_record(
            slot_, in_recordInfo.recordId, in_recordInfo.name.c_str(),
            in_recordInfo.number.c_str(), &out_id);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse())
            r->updateSimPhonebookRecordsResponse(makeResponseInfo(in_serial, err), out_id);
        if (rc == 0) {
            if (auto ind = getIndication()) {
                ind->simPhonebookChanged(RadioIndicationType::UNSOLICITED);
            }
        }
        return ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<IRadioSimResponse> getResponse() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<IRadioSimIndication> getIndication() {
        std::lock_guard<std::mutex> lock(mutex_);
        return indication_;
    }

    int32_t slot_;
    std::mutex mutex_;
    std::shared_ptr<IRadioSimResponse> response_;
    std::shared_ptr<IRadioSimIndication> indication_;
};

std::array<std::shared_ptr<YasvaraRadioSim>, kNumSimSlots> g_sim_services{};

}  // namespace

bool registerRadioSimServices() {
    bool all_ok = true;
    for (int32_t slot = 0; slot < kNumSimSlots; ++slot) {
        auto svc = ::ndk::SharedRefBase::make<YasvaraRadioSim>(slot);
        g_sim_services[static_cast<size_t>(slot)] = svc;
        std::string instance = std::string(BnRadioSim::descriptor) + "/slot" + std::to_string(slot + 1);
        binder_status_t st = AServiceManager_addService(svc->asBinder().get(), instance.c_str());
        if (st != STATUS_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "addService(%s) failed: %d",
                                instance.c_str(), st);
            all_ok = false;
        }
    }
    return all_ok;
}

void dispatchRadioSimIndication(int32_t slot) {
    if (slot < 0 || slot >= kNumSimSlots) return;
    if (auto& svc = g_sim_services[static_cast<size_t>(slot)]) {
        svc->notifySimStatusChanged();
    }
}

void dispatchRadioUiccAppsEnablementIndication(int32_t slot, bool enabled) {
    if (slot < 0 || slot >= kNumSimSlots) return;
    if (auto& svc = g_sim_services[static_cast<size_t>(slot)]) {
        svc->notifyUiccAppsEnablementChanged(enabled);
    }
}

}  // namespace yasvara::rild
