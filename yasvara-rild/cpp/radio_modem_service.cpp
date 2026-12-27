// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "radio_services.h"
#include "yasvara_rild_ffi.h"

#include <aidl/android/hardware/radio/modem/BnRadioModem.h>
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

using ::aidl::android::hardware::radio::RadioError;
using ::aidl::android::hardware::radio::RadioIndicationType;
using ::aidl::android::hardware::radio::modem::ActivityStatsInfo;
using ::aidl::android::hardware::radio::modem::BnRadioModem;
using ::aidl::android::hardware::radio::modem::DeviceStateType;
using ::aidl::android::hardware::radio::modem::HardwareConfig;
using ::aidl::android::hardware::radio::modem::ImeiInfo;
using ::aidl::android::hardware::radio::modem::IRadioModemIndication;
using ::aidl::android::hardware::radio::modem::IRadioModemResponse;
using ::aidl::android::hardware::radio::modem::NvItem;
using ::aidl::android::hardware::radio::modem::NvWriteItem;
using ::aidl::android::hardware::radio::modem::RadioCapability;
using ::aidl::android::hardware::radio::modem::RadioState;
using ::aidl::android::hardware::radio::modem::ResetNvType;
using ::ndk::ScopedAStatus;

constexpr const char* kLogTag = "yasvara_rild_modem";

RadioState mapRadioState(int32_t raw) {
    switch (raw) {
        case 0:
            return RadioState::OFF;
        case 10:
            return RadioState::ON;
        default:
            return RadioState::UNAVAILABLE;
    }
}

class YasvaraRadioModem final : public BnRadioModem {
  public:
    explicit YasvaraRadioModem(int32_t slot) : slot_(slot) {}

    void notifyRadioStateChanged(int32_t raw_state) {
        auto ind = getIndication();
        if (ind) {
            ind->radioStateChanged(RadioIndicationType::UNSOLICITED, mapRadioState(raw_state));
        }
    }

    void notifyModemReset(const std::string& reason) {
        auto ind = getIndication();
        if (ind) {
            ind->modemReset(RadioIndicationType::UNSOLICITED, reason);
        }
    }

    ScopedAStatus setResponseFunctions(
        const std::shared_ptr<IRadioModemResponse>& in_resp,
        const std::shared_ptr<IRadioModemIndication>& in_ind) override {
        // Hold off publishing indication_ to qrtr_thread until rilConnected() and initial
        // radioStateChanged() are sent, preventing out-of-order unsolicited indications.
        ClientBindResult bind_res = callbacks_.bind(in_resp, in_ind, /*publish_indication=*/false);
        if (in_ind && !bind_res.client_already_dead) {
            in_ind->rilConnected(RadioIndicationType::UNSOLICITED);
            in_ind->radioStateChanged(
                RadioIndicationType::UNSOLICITED,
                mapRadioState(yasvara_rild_get_radio_state(slot_)));
            callbacks_.publishIndication(in_ind, bind_res.generation);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setRadioPower(int32_t in_serial, bool in_powerOn,
                                bool /*in_forEmergencyCall*/,
                                bool /*in_preferredForEmergencyCall*/) override {
        auto resp = getResponse();
        int32_t new_state = yasvara_rild_set_radio_power(slot_, in_powerOn ? 1 : 0);
        RadioError err = RadioError::NONE;
        if (new_state == static_cast<int32_t>(RadioState::UNAVAILABLE)) {
            err = RadioError::RADIO_NOT_AVAILABLE;
        } else if (in_powerOn && new_state == static_cast<int32_t>(RadioState::OFF)) {
            // DMS transition in progress; return NONE so SST does not permanently abort.
            notifyRadioStateChanged(new_state);
        }
        if (resp) {
            resp->setRadioPowerResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus enableModem(int32_t in_serial, bool in_on) override {
        auto resp = getResponse();
        int32_t new_state = yasvara_rild_set_radio_power(slot_, in_on ? 1 : 0);
        if (resp) {
            RadioError err = (new_state == static_cast<int32_t>(RadioState::UNAVAILABLE))
                                 ? RadioError::MODEM_ERR
                                 : RadioError::NONE;
            resp->enableModemResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModemStackStatus(int32_t in_serial) override {
        int32_t st = yasvara_rild_get_radio_state(slot_);
        bool enabled = (st != static_cast<int32_t>(RadioState::UNAVAILABLE));
        if (auto resp = getResponse()) {
            resp->getModemStackStatusResponse(makeResponseInfo(in_serial), enabled);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getBasebandVersion(int32_t in_serial) override {
        std::array<char, 128> ver_buf{};
        int32_t rc = yasvara_rild_get_baseband_version(
            slot_, ver_buf.data(), static_cast<int32_t>(ver_buf.size()));
        const bool ok = (rc == 0 && ver_buf[0] != '\0');
        if (auto resp = getResponse()) {
            resp->getBasebandVersionResponse(
                makeResponseInfo(in_serial, ok ? RadioError::NONE
                                               : RadioError::RADIO_NOT_AVAILABLE),
                ok ? std::string(ver_buf.data()) : std::string());
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getDeviceIdentity(int32_t in_serial) override {
        std::array<char, 32> imei_buf{};
        std::array<char, 16> imeisv_buf{};
        std::array<char, 32> esn_buf{};
        std::array<char, 32> meid_buf{};
        int32_t rc = yasvara_rild_get_imei(
            slot_,
            imei_buf.data(), static_cast<int32_t>(imei_buf.size()),
            imeisv_buf.data(), static_cast<int32_t>(imeisv_buf.size()),
            esn_buf.data(), static_cast<int32_t>(esn_buf.size()),
            meid_buf.data(), static_cast<int32_t>(meid_buf.size()));
        RadioError err = (rc == 0 && imei_buf[0] != '\0')
                             ? RadioError::NONE
                             : RadioError::MODEM_ERR;
        if (auto resp = getResponse()) {
            resp->getDeviceIdentityResponse(
                makeResponseInfo(in_serial, err),
                std::string(imei_buf.data()),
                std::string(imeisv_buf.data()),
                std::string(esn_buf.data()),
                std::string(meid_buf.data()));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getImei(int32_t in_serial) override {
        std::array<char, 32> imei_buf{};
        std::array<char, 16> imeisv_buf{};
        std::array<char, 32> esn_buf{};
        std::array<char, 32> meid_buf{};
        int32_t rc = yasvara_rild_get_imei(
            slot_,
            imei_buf.data(), static_cast<int32_t>(imei_buf.size()),
            imeisv_buf.data(), static_cast<int32_t>(imeisv_buf.size()),
            esn_buf.data(), static_cast<int32_t>(esn_buf.size()),
            meid_buf.data(), static_cast<int32_t>(meid_buf.size()));
        if (auto resp = getResponse()) {
            if (rc == 0 && imei_buf[0] != '\0') {
                ImeiInfo info{};
                info.type = (slot_ == 0) ? ImeiInfo::ImeiType::PRIMARY
                                         : ImeiInfo::ImeiType::SECONDARY;
                info.imei = std::string(imei_buf.data());
                info.svn = std::string(imeisv_buf.data());
                resp->getImeiResponse(makeResponseInfo(in_serial, RadioError::NONE), info);
            } else {
                resp->getImeiResponse(
                    makeResponseInfo(in_serial, RadioError::MODEM_ERR), std::nullopt);
            }
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getHardwareConfig(int32_t in_serial) override {
        if (auto resp = getResponse()) {
            resp->getHardwareConfigResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), {});
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getModemActivityInfo(int32_t in_serial) override {
        if (auto resp = getResponse()) {
            ActivityStatsInfo stats{};
            resp->getModemActivityInfoResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), stats);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getRadioCapability(int32_t in_serial) override {
        if (auto resp = getResponse()) {
            RadioCapability rc{};
            rc.session = 1;
            rc.phase = RadioCapability::PHASE_CONFIGURED;
            rc.raf = 0x19CE0E;  // HAL RadioAccessFamily::NR = 1 << 20 (plus LTE_CA, GSM, HSPAP, LTE, HSPA, HSUPA, HSDPA, UMTS, EDGE, GPRS)
            rc.logicalModemUuid = "com.yasvara.modem" + std::to_string(slot_);
            rc.status = RadioCapability::STATUS_SUCCESS;
            resp->getRadioCapabilityResponse(
                makeResponseInfo(in_serial, RadioError::NONE), rc);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setRadioCapability(int32_t in_serial, const RadioCapability& in_rc) override {
        if (auto resp = getResponse()) {
            resp->setRadioCapabilityResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), in_rc);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus nvReadItem(int32_t in_serial, NvItem /*in_itemId*/) override {
        if (auto resp = getResponse()) {
            resp->nvReadItemResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), "");
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus nvResetConfig(int32_t in_serial, ResetNvType /*in_resetType*/) override {
        if (auto resp = getResponse()) {
            resp->nvResetConfigResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus nvWriteCdmaPrl(int32_t in_serial,
                                 const std::vector<uint8_t>& /*in_prl*/) override {
        if (auto resp = getResponse()) {
            resp->nvWriteCdmaPrlResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus nvWriteItem(int32_t in_serial, const NvWriteItem& /*in_item*/) override {
        if (auto resp = getResponse()) {
            resp->nvWriteItemResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus requestShutdown(int32_t in_serial) override {
        auto resp = getResponse();
        yasvara_rild_set_radio_power(slot_, 0);
        if (resp) {
            resp->requestShutdownResponse(makeResponseInfo(in_serial));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus responseAcknowledgement() override {
        return ScopedAStatus::ok();
    }

    ScopedAStatus sendDeviceState(int32_t in_serial, DeviceStateType /*in_type*/,
                                  bool /*in_state*/) override {
        if (auto resp = getResponse()) {
            resp->sendDeviceStateResponse(makeResponseInfo(in_serial));
        }
        return ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<IRadioModemResponse> getResponse() const {
        return callbacks_.getResponse();
    }

    std::shared_ptr<IRadioModemIndication> getIndication() const {
        return callbacks_.getIndication();
    }

    int32_t slot_;
    ClientCallbackSlot<IRadioModemResponse, IRadioModemIndication> callbacks_;
};

std::array<std::shared_ptr<YasvaraRadioModem>, kNumSimSlots> g_modem_services{};

}  // namespace

bool registerRadioModemServices() {
    bool all_ok = true;
    for (int32_t slot = 0; slot < kNumSimSlots; ++slot) {
        auto svc = ::ndk::SharedRefBase::make<YasvaraRadioModem>(slot);
        g_modem_services[static_cast<size_t>(slot)] = svc;
        std::string instance = std::string(BnRadioModem::descriptor) + "/slot" + std::to_string(slot + 1);
        binder_status_t st = AServiceManager_addService(svc->asBinder().get(), instance.c_str());
        if (st != STATUS_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "addService(%s) failed: %d",
                                instance.c_str(), st);
            all_ok = false;
        }
    }
    return all_ok;
}

void dispatchRadioModemIndication(int32_t slot, int32_t radio_state) {
    if (slot < 0 || slot >= kNumSimSlots) return;
    if (auto& svc = g_modem_services[static_cast<size_t>(slot)]) {
        svc->notifyRadioStateChanged(radio_state);
    }
}

void dispatchRadioModemResetIndication(int32_t slot, int32_t reason_code) {
    std::string reason;
    switch (reason_code) {
        case 1:
            reason = "QRTR_SSR";
            break;
        case 2:
            reason = "DMS_RESETTING";
            break;
        default:
            reason = "MODEM_RESET";
            break;
    }
    if (slot < 0) {
        for (int32_t s = 0; s < kNumSimSlots; ++s) {
            if (auto& svc = g_modem_services[static_cast<size_t>(s)]) {
                svc->notifyModemReset(reason);
            }
        }
        return;
    }
    if (slot >= kNumSimSlots) return;
    if (auto& svc = g_modem_services[static_cast<size_t>(slot)]) {
        svc->notifyModemReset(reason);
    }
}

}  // namespace yasvara::rild
