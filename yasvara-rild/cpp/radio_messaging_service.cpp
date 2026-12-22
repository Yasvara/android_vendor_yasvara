// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "radio_services.h"
#include "yasvara_rild_ffi.h"

#include <aidl/android/hardware/radio/messaging/BnRadioMessaging.h>
#include <android/binder_manager.h>
#include <android/log.h>

#include <array>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

extern "C" {
int32_t yasvara_rild_pop_sms_pdu(int32_t slot, uint8_t* out_pdu, int32_t max_len);
int32_t yasvara_rild_sms_ack(int32_t slot, int32_t success, int32_t fail_cause);
}  // extern "C"

namespace yasvara::rild {
namespace {

using ::aidl::android::hardware::radio::RadioError;
using ::aidl::android::hardware::radio::RadioIndicationType;
using ::aidl::android::hardware::radio::messaging::BnRadioMessaging;
using ::aidl::android::hardware::radio::messaging::CdmaBroadcastSmsConfigInfo;
using ::aidl::android::hardware::radio::messaging::CdmaSmsAck;
using ::aidl::android::hardware::radio::messaging::CdmaSmsMessage;
using ::aidl::android::hardware::radio::messaging::CdmaSmsWriteArgs;
using ::aidl::android::hardware::radio::messaging::GsmBroadcastSmsConfigInfo;
using ::aidl::android::hardware::radio::messaging::GsmSmsMessage;
using ::aidl::android::hardware::radio::messaging::ImsSmsMessage;
using ::aidl::android::hardware::radio::messaging::IRadioMessagingIndication;
using ::aidl::android::hardware::radio::messaging::IRadioMessagingResponse;
using ::aidl::android::hardware::radio::messaging::SendSmsResult;
using ::aidl::android::hardware::radio::messaging::SmsAcknowledgeFailCause;
using ::aidl::android::hardware::radio::messaging::SmsWriteArgs;
using ::ndk::ScopedAStatus;

constexpr const char* kLogTag = "yasvara_rild_msg";

class YasvaraRadioMessaging final : public BnRadioMessaging {
  public:
    explicit YasvaraRadioMessaging(int32_t slot) : slot_(slot) {}

    void notifyNewSms() {
        auto ind = getIndication();
        if (!ind) {
            return;
        }
        std::array<uint8_t, 272> raw_pdu{};
        int32_t pdu_len = yasvara_rild_pop_sms_pdu(slot_, raw_pdu.data(), static_cast<int32_t>(raw_pdu.size()));
        if (pdu_len > 0) {
            std::vector<uint8_t> pdu(raw_pdu.begin(), raw_pdu.begin() + pdu_len);
            ind->newSms(RadioIndicationType::UNSOLICITED, pdu);
        } else {
            __android_log_print(ANDROID_LOG_WARN, kLogTag,
                                "notifyNewSms(slot=%d): no queued MT SMS PDU (rc=%d)", slot_, pdu_len);
        }
    }

    ScopedAStatus setResponseFunctions(
        const std::shared_ptr<IRadioMessagingResponse>& in_resp,
        const std::shared_ptr<IRadioMessagingIndication>& in_ind) override {
        std::lock_guard<std::mutex> lock(mutex_);
        response_ = in_resp;
        indication_ = in_ind;
        return ScopedAStatus::ok();
    }

    ScopedAStatus sendSms(int32_t in_serial, const GsmSmsMessage& in_message) override {
        int32_t msg_ref = -1;
        int32_t err_code = -1;
        int32_t radio_err = yasvara_rild_sms_send_ex(
            slot_, in_message.smscPdu.c_str(), in_message.pdu.c_str(), &msg_ref, &err_code);
        RadioError err = static_cast<RadioError>(radio_err);
        SendSmsResult res{};
        res.ackPDU = "";
        if (err == RadioError::NONE) {
            res.messageRef = (msg_ref >= 0) ? msg_ref : 0;
            res.errorCode = err_code;
        } else {
            res.messageRef = -1;
            res.errorCode = err_code;
        }
        if (auto r = getResponse()) {
            r->sendSmsResponse(makeResponseInfo(in_serial, err), res);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus sendSmsExpectMore(int32_t in_serial, const GsmSmsMessage& in_message) override {
        int32_t msg_ref = -1;
        int32_t err_code = -1;
        int32_t radio_err = yasvara_rild_sms_send_expect_more_ex(
            slot_, in_message.smscPdu.c_str(), in_message.pdu.c_str(), &msg_ref, &err_code);
        RadioError err = static_cast<RadioError>(radio_err);
        SendSmsResult res{};
        res.ackPDU = "";
        if (err == RadioError::NONE) {
            res.messageRef = (msg_ref >= 0) ? msg_ref : 0;
            res.errorCode = err_code;
        } else {
            res.messageRef = -1;
            res.errorCode = err_code;
        }
        if (auto r = getResponse()) {
            r->sendSmsExpectMoreResponse(makeResponseInfo(in_serial, err), res);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus acknowledgeLastIncomingGsmSms(int32_t in_serial, bool in_success,
                                                SmsAcknowledgeFailCause in_cause) override {
        int32_t rc = yasvara_rild_sms_ack(slot_, in_success ? 1 : 0, static_cast<int32_t>(in_cause));
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_STATE;
            r->acknowledgeLastIncomingGsmSmsResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus acknowledgeIncomingGsmSmsWithPdu(int32_t in_serial, bool in_success,
                                                   const std::string& in_ackPdu) override {
        int32_t fail_cause = 0;
        if (!in_success) {
            // 3GPP TS 23.040 SMS-DELIVER-REPORT (RP-ERROR): TP-FCS is typically at byte offset 1
            // (hex chars 2..3) when ackPdu is provided, else default to 0xFF (unspecified error).
            fail_cause = 0xFF;
            if (in_ackPdu.size() >= 4) {
                char hex_byte[3] = {in_ackPdu[2], in_ackPdu[3], '\0'};
                char* end = nullptr;
                long parsed = std::strtol(hex_byte, &end, 16);
                if (end != hex_byte && parsed > 0 && parsed <= 0xFF) {
                    fail_cause = static_cast<int32_t>(parsed);
                }
            }
        }
        int32_t rc = yasvara_rild_sms_ack(slot_, in_success ? 1 : 0, fail_cause);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_STATE;
            r->acknowledgeIncomingGsmSmsWithPduResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus reportSmsMemoryStatus(int32_t in_serial, bool /*in_available*/) override {
        if (auto r = getResponse()) {
            r->reportSmsMemoryStatusResponse(makeResponseInfo(in_serial));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus responseAcknowledgement() override {
        return ScopedAStatus::ok();
    }

    // Remaining V3 messaging methods return REQUEST_NOT_SUPPORTED cleanly
    ScopedAStatus acknowledgeLastIncomingCdmaSms(int32_t in_serial, const CdmaSmsAck&) override {
        if (auto r = getResponse())
            r->acknowledgeLastIncomingCdmaSmsResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus deleteSmsOnRuim(int32_t in_serial, int32_t) override {
        if (auto r = getResponse())
            r->deleteSmsOnRuimResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus deleteSmsOnSim(int32_t in_serial, int32_t) override {
        if (auto r = getResponse())
            r->deleteSmsOnSimResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus getCdmaBroadcastConfig(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getCdmaBroadcastConfigResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), {});
        return ScopedAStatus::ok();
    }
    ScopedAStatus getGsmBroadcastConfig(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getGsmBroadcastConfigResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), {});
        return ScopedAStatus::ok();
    }
    ScopedAStatus getSmscAddress(int32_t in_serial) override {
        std::array<char, 64> smsc{};
        int32_t rc = yasvara_rild_get_smsc_address(
            slot_, smsc.data(), static_cast<int32_t>(smsc.size()));
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::GENERIC_FAILURE;
            r->getSmscAddressResponse(makeResponseInfo(in_serial, err),
                                      rc == 0 ? std::string(smsc.data()) : std::string());
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus sendCdmaSms(int32_t in_serial, const CdmaSmsMessage&) override {
        if (auto r = getResponse())
            r->sendCdmaSmsResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), SendSmsResult{});
        return ScopedAStatus::ok();
    }
    ScopedAStatus sendCdmaSmsExpectMore(int32_t in_serial, const CdmaSmsMessage&) override {
        if (auto r = getResponse())
            r->sendCdmaSmsExpectMoreResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED),
                                             SendSmsResult{});
        return ScopedAStatus::ok();
    }
    ScopedAStatus sendImsSms(int32_t in_serial, const ImsSmsMessage& in_message) override {
        SendSmsResult res{};
        res.messageRef = -1;
        res.ackPDU = "";
        res.errorCode = -1;

        if (in_message.gsmMessage.empty()) {
            if (auto r = getResponse()) {
                r->sendImsSmsResponse(
                    makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), res);
            }
            return ScopedAStatus::ok();
        }

        const GsmSmsMessage& gsm = in_message.gsmMessage[0];
        int32_t out_ref = -1;
        int32_t out_err_code = -1;
        int32_t radio_err = yasvara_rild_send_ims_sms(
            slot_,
            gsm.smscPdu.c_str(),
            gsm.pdu.c_str(),
            in_message.retry > 0,
            in_message.messageRef,
            &out_ref,
            &out_err_code);
        RadioError err = static_cast<RadioError>(radio_err);
        if (err == RadioError::NONE) {
            res.messageRef = (out_ref >= 0) ? out_ref : 0;
            res.errorCode = out_err_code;
        } else {
            res.messageRef = -1;
            res.errorCode = out_err_code;
        }
        if (auto r = getResponse()) {
            r->sendImsSmsResponse(makeResponseInfo(in_serial, err), res);
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus setCdmaBroadcastActivation(int32_t in_serial, bool) override {
        if (auto r = getResponse())
            r->setCdmaBroadcastActivationResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setCdmaBroadcastConfig(
        int32_t in_serial, const std::vector<CdmaBroadcastSmsConfigInfo>&) override {
        if (auto r = getResponse())
            r->setCdmaBroadcastConfigResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setGsmBroadcastActivation(int32_t in_serial, bool) override {
        if (auto r = getResponse())
            r->setGsmBroadcastActivationResponse(makeResponseInfo(in_serial, RadioError::NONE));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setGsmBroadcastConfig(
        int32_t in_serial, const std::vector<GsmBroadcastSmsConfigInfo>&) override {
        if (auto r = getResponse())
            r->setGsmBroadcastConfigResponse(makeResponseInfo(in_serial, RadioError::NONE));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setSmscAddress(int32_t in_serial, const std::string& in_smsc) override {
        int32_t rc = yasvara_rild_set_smsc_address(slot_, in_smsc.c_str());
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::GENERIC_FAILURE;
            r->setSmscAddressResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus writeSmsToRuim(int32_t in_serial, const CdmaSmsWriteArgs&) override {
        if (auto r = getResponse())
            r->writeSmsToRuimResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), -1);
        return ScopedAStatus::ok();
    }
    ScopedAStatus writeSmsToSim(int32_t in_serial, const SmsWriteArgs&) override {
        if (auto r = getResponse())
            r->writeSmsToSimResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), -1);
        return ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<IRadioMessagingResponse> getResponse() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<IRadioMessagingIndication> getIndication() {
        std::lock_guard<std::mutex> lock(mutex_);
        return indication_;
    }

    int32_t slot_;
    std::mutex mutex_;
    std::shared_ptr<IRadioMessagingResponse> response_;
    std::shared_ptr<IRadioMessagingIndication> indication_;
};

std::array<std::shared_ptr<YasvaraRadioMessaging>, kNumSimSlots> g_messaging_services{};

}  // namespace

bool registerRadioMessagingServices() {
    bool all_ok = true;
    for (int32_t slot = 0; slot < kNumSimSlots; ++slot) {
        auto svc = ::ndk::SharedRefBase::make<YasvaraRadioMessaging>(slot);
        g_messaging_services[static_cast<size_t>(slot)] = svc;
        std::string instance = std::string(BnRadioMessaging::descriptor) + "/slot" + std::to_string(slot + 1);
        binder_status_t st = AServiceManager_addService(svc->asBinder().get(), instance.c_str());
        if (st != STATUS_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "addService(%s) failed: %d",
                                instance.c_str(), st);
            all_ok = false;
        }
    }
    return all_ok;
}

void dispatchRadioNewSmsIndication(int32_t slot) {
    if (slot < 0 || slot >= kNumSimSlots) return;
    if (auto& svc = g_messaging_services[static_cast<size_t>(slot)]) {
        svc->notifyNewSms();
    }
}

}  // namespace yasvara::rild
