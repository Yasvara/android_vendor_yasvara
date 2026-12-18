// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "radio_services.h"
#include "yasvara_rild_ffi.h"

#include <aidl/android/hardware/radio/voice/BnRadioVoice.h>
#include <android/binder_manager.h>
#include <android/log.h>

#include <array>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

extern "C" {
int32_t yasvara_rild_voice_reject(int32_t slot, int32_t call_index);
int32_t yasvara_rild_voice_dtmf(int32_t slot, int32_t call_index, uint8_t digit, int32_t start);
int32_t yasvara_rild_voice_manage_calls(int32_t slot, int32_t sups_type, int32_t call_index);
}  // extern "C"

namespace yasvara::rild {
namespace {

using ::aidl::android::hardware::radio::RadioError;
using ::aidl::android::hardware::radio::RadioIndicationType;
using ::aidl::android::hardware::radio::voice::BnRadioVoice;
using ::aidl::android::hardware::radio::voice::Call;
using ::aidl::android::hardware::radio::voice::CallForwardInfo;
using ::aidl::android::hardware::radio::voice::ClipStatus;
using ::aidl::android::hardware::radio::voice::Dial;
using ::aidl::android::hardware::radio::voice::EmergencyCallRouting;
using ::aidl::android::hardware::radio::voice::IRadioVoiceIndication;
using ::aidl::android::hardware::radio::voice::IRadioVoiceResponse;
using ::aidl::android::hardware::radio::voice::LastCallFailCause;
using ::aidl::android::hardware::radio::voice::LastCallFailCauseInfo;
using ::aidl::android::hardware::radio::voice::TtyMode;
using ::aidl::android::hardware::radio::voice::UssdModeType;
using ::ndk::ScopedAStatus;

constexpr const char* kLogTag = "yasvara_rild_voice";

class YasvaraRadioVoice final : public BnRadioVoice {
  public:
    explicit YasvaraRadioVoice(int32_t slot) : slot_(slot) {}

    void notifyCallStateChanged() {
        if (auto ind = getIndication()) {
            ind->callStateChanged(RadioIndicationType::UNSOLICITED);
        }
    }

    void notifyUssd() {
        auto ind = getIndication();
        if (!ind) {
            return;
        }
        int32_t mode_raw = 0;
        std::array<char, 512> msg_buf{};
        int32_t rc = yasvara_rild_pop_ussd(slot_, &mode_raw, msg_buf.data(),
                                           static_cast<int32_t>(msg_buf.size()));
        if (rc > 0) {
            UssdModeType mode = UssdModeType::NOTIFY;
            switch (mode_raw) {
                case 0:
                    mode = UssdModeType::NOTIFY;
                    break;
                case 1:
                    mode = UssdModeType::REQUEST;
                    break;
                case 2:
                    mode = UssdModeType::NW_RELEASE;
                    break;
                case 3:
                    mode = UssdModeType::LOCAL_CLIENT;
                    break;
                case 4:
                    mode = UssdModeType::NOT_SUPPORTED;
                    break;
                case 5:
                    mode = UssdModeType::NW_TIMEOUT;
                    break;
                default:
                    mode = UssdModeType::NOTIFY;
                    break;
            }
            ind->onUssd(RadioIndicationType::UNSOLICITED, mode, std::string(msg_buf.data()));
        }
    }

    std::vector<Call> snapshotVoiceCalls() const {
        std::array<YasvaraRildVoiceCall, YASVARA_MAX_VOICE_CALLS> raw{};
        int32_t count = yasvara_rild_get_voice_calls(slot_, raw.data(), YASVARA_MAX_VOICE_CALLS);
        std::vector<Call> out;
        if (count <= 0) {
            return out;
        }
        out.reserve(static_cast<size_t>(count));
        for (int32_t i = 0; i < count; ++i) {
            const auto& r = raw[static_cast<size_t>(i)];
            Call c{};
            c.state = r.state;
            c.index = r.index;
            c.number = std::string(r.number);
            c.toa = (!c.number.empty() && c.number[0] == '+') ? 145 : 129;
            c.isMpty = false;
            c.isMT = (r.is_mt != 0);
            c.als = 0;
            c.isVoice = true;
            c.isVoicePrivacy = false;
            c.numberPresentation = Call::PRESENTATION_ALLOWED;
            c.namePresentation = Call::PRESENTATION_UNKNOWN;
            out.push_back(std::move(c));
        }
        return out;
    }

    ScopedAStatus setResponseFunctions(
        const std::shared_ptr<IRadioVoiceResponse>& in_resp,
        const std::shared_ptr<IRadioVoiceIndication>& in_ind) override {
        std::lock_guard<std::mutex> lock(mutex_);
        response_ = in_resp;
        indication_ = in_ind;
        return ScopedAStatus::ok();
    }

    ScopedAStatus dial(int32_t in_serial, const Dial& in_dialInfo) override {
        int32_t idx = yasvara_rild_voice_dial(slot_, in_dialInfo.address.c_str());
        if (auto r = getResponse()) {
            RadioError err = (idx > 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->dialResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus emergencyDial(int32_t in_serial, const Dial& in_dialInfo, int32_t /*in_cat*/,
                                const std::vector<std::string>& /*in_urns*/,
                                EmergencyCallRouting /*in_routing*/, bool /*in_intent*/,
                                bool /*in_isTesting*/) override {
        int32_t idx = yasvara_rild_voice_dial(slot_, in_dialInfo.address.c_str());
        if (auto r = getResponse()) {
            RadioError err = (idx > 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->emergencyDialResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    int32_t findIncomingOrWaitingCallIndex() const {
        for (const auto& c : snapshotVoiceCalls()) {
            if (c.state == Call::STATE_INCOMING || c.state == Call::STATE_WAITING) {
                return c.index;
            }
        }
        return 1;
    }

    int32_t findActiveCallIndex() const {
        auto calls = snapshotVoiceCalls();
        for (const auto& c : calls) {
            if (c.state == Call::STATE_ACTIVE) {
                return c.index;
            }
        }
        return calls.empty() ? -1 : calls.front().index;
    }

    ScopedAStatus acceptCall(int32_t in_serial) override {
        int32_t target_index = findIncomingOrWaitingCallIndex();
        int32_t rc = yasvara_rild_voice_answer(slot_, target_index);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_STATE;
            r->acceptCallResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus hangup(int32_t in_serial, int32_t in_gsmIndex) override {
        int32_t rc = yasvara_rild_voice_hangup(slot_, in_gsmIndex);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->hangupConnectionResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setMute(int32_t in_serial, bool in_enable) override {
        int32_t rc = yasvara_rild_voice_set_mute(slot_, in_enable ? 1 : 0);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->setMuteResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getCurrentCalls(int32_t in_serial) override {
        if (auto r = getResponse()) {
            r->getCurrentCallsResponse(makeResponseInfo(in_serial), snapshotVoiceCalls());
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus responseAcknowledgement() override {
        return ScopedAStatus::ok();
    }

    // Remaining V3 voice methods return REQUEST_NOT_SUPPORTED cleanly
    ScopedAStatus cancelPendingUssd(int32_t in_serial) override {
        int32_t rc = yasvara_rild_cancel_ussd(slot_);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::GENERIC_FAILURE;
            r->cancelPendingUssdResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus conference(int32_t in_serial) override {
        int32_t rc = yasvara_rild_voice_manage_calls(slot_, 4, 0);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_STATE;
            r->conferenceResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus exitEmergencyCallbackMode(int32_t in_serial) override {
        if (auto r = getResponse())
            r->exitEmergencyCallbackModeResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus explicitCallTransfer(int32_t in_serial) override {
        int32_t rc = yasvara_rild_voice_manage_calls(slot_, 5, 0);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_STATE;
            r->explicitCallTransferResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus getCallForwardStatus(int32_t in_serial,
                                       const CallForwardInfo& in_callInfo) override {
        std::array<YasvaraCallForwardInfo, 16> raw{};
        int32_t count = 0;
        int32_t rc = yasvara_rild_get_call_forward_status(
            slot_, in_callInfo.reason, in_callInfo.serviceClass,
            raw.data(), static_cast<int32_t>(raw.size()), &count);
        std::vector<CallForwardInfo> out;
        if (rc == 0 && count > 0) {
            out.reserve(static_cast<size_t>(count));
            for (int32_t i = 0; i < count; ++i) {
                CallForwardInfo info{};
                info.status = raw[static_cast<size_t>(i)].status;
                info.reason = raw[static_cast<size_t>(i)].reason;
                info.serviceClass = raw[static_cast<size_t>(i)].service_class;
                info.toa = raw[static_cast<size_t>(i)].toa;
                info.number = std::string(raw[static_cast<size_t>(i)].number);
                info.timeSeconds = raw[static_cast<size_t>(i)].time_seconds;
                out.push_back(std::move(info));
            }
        }
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse())
            r->getCallForwardStatusResponse(makeResponseInfo(in_serial, err), out);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getCallWaiting(int32_t in_serial, int32_t in_serviceClass) override {
        int32_t enable = 0;
        int32_t sc = 0;
        int32_t rc = yasvara_rild_get_call_waiting(slot_, in_serviceClass, &enable, &sc);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse())
            r->getCallWaitingResponse(makeResponseInfo(in_serial, err), enable != 0, sc);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getClip(int32_t in_serial) override {
        int32_t st = 2;
        int32_t rc = yasvara_rild_get_clip(slot_, &st);
        ClipStatus clip = ClipStatus::UNKNOWN;
        if (st == 0) clip = ClipStatus::CLIP_PROVISIONED;
        else if (st == 1) clip = ClipStatus::CLIP_UNPROVISIONED;
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse())
            r->getClipResponse(makeResponseInfo(in_serial, err), clip);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getClir(int32_t in_serial) override {
        int32_t n = 0, m = 2;
        int32_t rc = yasvara_rild_get_clir(slot_, &n, &m);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse())
            r->getClirResponse(makeResponseInfo(in_serial, err), n, m);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getLastCallFailCause(int32_t in_serial) override {
        int32_t cause = yasvara_rild_get_last_call_fail_cause(slot_);
        LastCallFailCauseInfo info{};
        info.causeCode = static_cast<LastCallFailCause>(cause);
        if (auto r = getResponse())
            r->getLastCallFailCauseResponse(makeResponseInfo(in_serial, RadioError::NONE), info);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getMute(int32_t in_serial) override {
        int32_t muted = yasvara_rild_voice_get_mute(slot_);
        if (auto r = getResponse()) {
            RadioError err = (muted >= 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->getMuteResponse(makeResponseInfo(in_serial, err), muted > 0);
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus getPreferredVoicePrivacy(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getPreferredVoicePrivacyResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), false);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getTtyMode(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getTtyModeResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), TtyMode::OFF);
        return ScopedAStatus::ok();
    }
    ScopedAStatus handleStkCallSetupRequestFromSim(int32_t in_serial, bool) override {
        if (auto r = getResponse())
            r->handleStkCallSetupRequestFromSimResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus hangupForegroundResumeBackground(int32_t in_serial) override {
        int32_t rc = yasvara_rild_voice_manage_calls(slot_, 2, 0);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_STATE;
            r->hangupForegroundResumeBackgroundResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus hangupWaitingOrBackground(int32_t in_serial) override {
        int32_t rc = yasvara_rild_voice_manage_calls(slot_, 1, 0);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_STATE;
            r->hangupWaitingOrBackgroundResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus isVoNrEnabled(int32_t in_serial) override {
        bool enabled;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            enabled = vonr_enabled_;
        }
        if (auto r = getResponse())
            r->isVoNrEnabledResponse(makeResponseInfo(in_serial, RadioError::NONE), enabled);
        return ScopedAStatus::ok();
    }
    ScopedAStatus rejectCall(int32_t in_serial) override {
        int32_t target_index = findIncomingOrWaitingCallIndex();
        int32_t rc = yasvara_rild_voice_reject(slot_, target_index);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_STATE;
            r->rejectCallResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus sendBurstDtmf(int32_t in_serial, const std::string&, int32_t, int32_t) override {
        if (auto r = getResponse())
            r->sendBurstDtmfResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus sendCdmaFeatureCode(int32_t in_serial, const std::string&) override {
        if (auto r = getResponse())
            r->sendCdmaFeatureCodeResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus sendDtmf(int32_t in_serial, const std::string& in_s) override {
        RadioError err = RadioError::INVALID_ARGUMENTS;
        if (!in_s.empty()) {
            int32_t call_idx = findActiveCallIndex();
            if (call_idx > 0) {
                uint8_t digit = static_cast<uint8_t>(in_s[0]);
                int32_t rc = yasvara_rild_voice_dtmf(slot_, call_idx, digit, 1);
                if (rc == 0) {
                    (void)yasvara_rild_voice_dtmf(slot_, call_idx, digit, 0);
                    err = RadioError::NONE;
                } else {
                    err = RadioError::INVALID_STATE;
                }
            } else {
                err = RadioError::INVALID_STATE;
            }
        }
        if (auto r = getResponse()) {
            r->sendDtmfResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus sendUssd(int32_t in_serial, const std::string& in_ussd) override {
        int32_t rc = yasvara_rild_send_ussd(slot_, in_ussd.c_str());
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->sendUssdResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus separateConnection(int32_t in_serial, int32_t in_gsmIndex) override {
        int32_t rc = yasvara_rild_voice_manage_calls(slot_, 6, in_gsmIndex);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->separateConnectionResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus setCallForward(int32_t in_serial, const CallForwardInfo& in_callInfo) override {
        int32_t rc = yasvara_rild_set_call_forward(
            slot_, in_callInfo.status, in_callInfo.reason, in_callInfo.serviceClass,
            in_callInfo.number.c_str(), in_callInfo.timeSeconds);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse())
            r->setCallForwardResponse(makeResponseInfo(in_serial, err));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setCallWaiting(int32_t in_serial, bool in_enable, int32_t in_serviceClass) override {
        int32_t rc = yasvara_rild_set_call_waiting(slot_, in_enable ? 1 : 0, in_serviceClass);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse())
            r->setCallWaitingResponse(makeResponseInfo(in_serial, err));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setClir(int32_t in_serial, int32_t in_status) override {
        int32_t rc = yasvara_rild_set_clir(slot_, in_status);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse())
            r->setClirResponse(makeResponseInfo(in_serial, err));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setPreferredVoicePrivacy(int32_t in_serial, bool) override {
        if (auto r = getResponse())
            r->setPreferredVoicePrivacyResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setTtyMode(int32_t in_serial, TtyMode) override {
        if (auto r = getResponse())
            r->setTtyModeResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setVoNrEnabled(int32_t in_serial, bool in_enable) override {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            vonr_enabled_ = in_enable;
        }
        if (auto r = getResponse())
            r->setVoNrEnabledResponse(makeResponseInfo(in_serial, RadioError::NONE));
        return ScopedAStatus::ok();
    }
    ScopedAStatus startDtmf(int32_t in_serial, const std::string& in_s) override {
        RadioError err = RadioError::INVALID_ARGUMENTS;
        if (!in_s.empty()) {
            int32_t call_idx = findActiveCallIndex();
            if (call_idx > 0) {
                int32_t rc = yasvara_rild_voice_dtmf(slot_, call_idx, static_cast<uint8_t>(in_s[0]), 1);
                err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_STATE;
            } else {
                err = RadioError::INVALID_STATE;
            }
        }
        if (auto r = getResponse()) {
            r->startDtmfResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus stopDtmf(int32_t in_serial) override {
        int32_t call_idx = findActiveCallIndex();
        int32_t rc = (call_idx > 0) ? yasvara_rild_voice_dtmf(slot_, call_idx, 0, 0) : -1;
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_STATE;
            r->stopDtmfResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus switchWaitingOrHoldingAndActive(int32_t in_serial) override {
        int32_t rc = yasvara_rild_voice_manage_calls(slot_, 3, 0);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_STATE;
            r->switchWaitingOrHoldingAndActiveResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<IRadioVoiceResponse> getResponse() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<IRadioVoiceIndication> getIndication() {
        std::lock_guard<std::mutex> lock(mutex_);
        return indication_;
    }

    int32_t slot_;
    std::mutex mutex_;
    bool vonr_enabled_ = true;
    std::shared_ptr<IRadioVoiceResponse> response_;
    std::shared_ptr<IRadioVoiceIndication> indication_;
};

std::array<std::shared_ptr<YasvaraRadioVoice>, kNumSimSlots> g_voice_services{};

}  // namespace

bool registerRadioVoiceServices() {
    bool all_ok = true;
    for (int32_t slot = 0; slot < kNumSimSlots; ++slot) {
        auto svc = ::ndk::SharedRefBase::make<YasvaraRadioVoice>(slot);
        g_voice_services[static_cast<size_t>(slot)] = svc;
        std::string instance = std::string(BnRadioVoice::descriptor) + "/slot" + std::to_string(slot + 1);
        binder_status_t st = AServiceManager_addService(svc->asBinder().get(), instance.c_str());
        if (st != STATUS_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "addService(%s) failed: %d",
                                instance.c_str(), st);
            all_ok = false;
        }
    }
    return all_ok;
}

void dispatchRadioVoiceCallStateIndication(int32_t slot) {
    if (slot < 0 || slot >= kNumSimSlots) return;
    if (auto& svc = g_voice_services[static_cast<size_t>(slot)]) {
        svc->notifyCallStateChanged();
    }
}

void dispatchRadioVoiceUssdIndication(int32_t slot) {
    if (slot < 0 || slot >= kNumSimSlots) return;
    if (auto& svc = g_voice_services[static_cast<size_t>(slot)]) {
        svc->notifyUssd();
    }
}

}  // namespace yasvara::rild
