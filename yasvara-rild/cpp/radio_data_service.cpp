// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "radio_services.h"
#include "yasvara_rild_ffi.h"

#include <aidl/android/hardware/radio/data/BnRadioData.h>
#include <android/binder_manager.h>
#include <android/log.h>

#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace yasvara::rild {
namespace {

using ::aidl::android::hardware::radio::AccessNetwork;
using ::aidl::android::hardware::radio::RadioError;
using ::aidl::android::hardware::radio::RadioIndicationType;
using ::aidl::android::hardware::radio::data::BnRadioData;
using ::aidl::android::hardware::radio::data::DataCallFailCause;
using ::aidl::android::hardware::radio::data::DataProfileInfo;
using ::aidl::android::hardware::radio::data::DataRequestReason;
using ::aidl::android::hardware::radio::data::DataThrottlingAction;
using ::aidl::android::hardware::radio::data::IRadioDataIndication;
using ::aidl::android::hardware::radio::data::ImsDataNetworkInfo;
using ::aidl::android::hardware::radio::data::IRadioDataResponse;
using ::aidl::android::hardware::radio::data::KeepaliveRequest;
using ::aidl::android::hardware::radio::data::KeepaliveStatus;
using ::aidl::android::hardware::radio::data::LinkAddress;
using ::aidl::android::hardware::radio::data::PdpProtocolType;
using ::aidl::android::hardware::radio::data::SetupDataCallResult;
using ::aidl::android::hardware::radio::data::SliceInfo;
using ::aidl::android::hardware::radio::data::SlicingConfig;
using ::ndk::ScopedAStatus;

constexpr const char* kLogTag = "yasvara_rild_data";
constexpr int32_t kDefaultMtuV4 = 1420;

void appendSplitCsv(std::vector<std::string>& out, const char* csv) {
    if (!csv || csv[0] == '\0') return;
    std::stringstream ss(csv);
    std::string token;
    while (std::getline(ss, token, ',')) {
        if (!token.empty()) {
            out.push_back(std::move(token));
        }
    }
}

void populateDataCallNetInfo(SetupDataCallResult& res) {
    YasvaraRildDataCallNetInfo info{};
    if (yasvara_rild_get_data_call_net_info(res.cid, &info) != 0) {
        return;
    }
    const bool has_v4 = info.ipv4_addr[0] != '\0';
    const bool has_v6 = info.ipv6_addr[0] != '\0';
    if (has_v4) {
        LinkAddress addr{};
        addr.address = info.ipv4_addr;
        addr.addressProperties = LinkAddress::ADDRESS_PROPERTY_NONE;
        addr.deprecationTime = -1;
        addr.expirationTime = -1;
        res.addresses.push_back(std::move(addr));
    }
    if (has_v6) {
        LinkAddress addr{};
        addr.address = info.ipv6_addr;
        addr.addressProperties = LinkAddress::ADDRESS_PROPERTY_NONE;
        addr.deprecationTime = -1;
        addr.expirationTime = -1;
        res.addresses.push_back(std::move(addr));
    }
    appendSplitCsv(res.dnses, info.dns_v4);
    appendSplitCsv(res.dnses, info.dns_v6);
    appendSplitCsv(res.pcscf, info.pcscf_v4);
    appendSplitCsv(res.pcscf, info.pcscf_v6);
    if (info.gateway_v4[0] != '\0') {
        res.gateways.emplace_back(info.gateway_v4);
    }
    if (info.gateway_v6[0] != '\0') {
        res.gateways.emplace_back(info.gateway_v6);
    }
    if (info.mtu_v4 > 0) {
        res.mtuV4 = info.mtu_v4;
    } else if (res.mtuV4 <= 0) {
        res.mtuV4 = kDefaultMtuV4;
    }
    if (info.mtu_v6 > 0) {
        res.mtuV6 = info.mtu_v6;
    }
    if (has_v4 && has_v6) {
        res.type = PdpProtocolType::IPV4V6;
    } else if (has_v6) {
        res.type = PdpProtocolType::IPV6;
        res.mtuV4 = 0;
    } else if (has_v4) {
        res.type = PdpProtocolType::IP;
        res.mtuV6 = 0;
    }
}

class YasvaraRadioData final : public BnRadioData {
  public:
    explicit YasvaraRadioData(int32_t slot)
        : slot_(slot),
          cleanup_mutex_(std::make_shared<std::mutex>()),
          callbacks_([slot, cm = cleanup_mutex_](
                         uint64_t dead_gen, const std::function<uint64_t()>& current_gen) {
              // Serialize with setResponseFunctions (strict lock order: cleanup_mutex -> state->mutex)
              // and verify no newer client already rebound (handleDeath bumped generation to
              // dead_gen + 1) so a delayed death callback from Client 1 can NEVER tear down
              // Client 2's live PDN. Captures no raw `this` pointer.
              std::lock_guard<std::mutex> lock(*cm);
              if (current_gen() != dead_gen + 1) {
                  return;
              }
              int32_t cleaned = yasvara_rild_cleanup_slot_data_calls(slot);
              __android_log_print(ANDROID_LOG_WARN, kLogTag,
                                  "IRadioData client died on slot=%d; cleaned %d data call(s)",
                                  slot, cleaned);
          }) {}

    void notifyDataCallListChanged() {
        auto ind = callbacks_.getIndication();
        if (ind) {
            ind->dataCallListChanged(RadioIndicationType::UNSOLICITED, snapshotDataCalls());
        }
    }

    std::vector<SetupDataCallResult> snapshotDataCalls() const {
        std::array<YasvaraRildDataCall, YASVARA_MAX_DATA_CALLS> raw{};
        int32_t count = yasvara_rild_get_data_calls(slot_, raw.data(), YASVARA_MAX_DATA_CALLS);
        std::vector<SetupDataCallResult> out;
        if (count <= 0) {
            return out;
        }
        out.reserve(static_cast<size_t>(count));
        for (int32_t i = 0; i < count; ++i) {
            SetupDataCallResult item{};
            item.cause = DataCallFailCause::NONE;
            item.suggestedRetryTime = -1;
            item.cid = raw[static_cast<size_t>(i)].cid;
            item.active = raw[static_cast<size_t>(i)].active;
            item.type = PdpProtocolType::IPV4V6;
            item.ifname = std::string(raw[static_cast<size_t>(i)].ifname);
            item.mtuV4 = raw[static_cast<size_t>(i)].mtu_v4;
            item.mtuV6 = raw[static_cast<size_t>(i)].mtu_v6;
            populateDataCallNetInfo(item);
            out.push_back(std::move(item));
        }
        return out;
    }

    ScopedAStatus setResponseFunctions(
        const std::shared_ptr<IRadioDataResponse>& in_resp,
        const std::shared_ptr<IRadioDataIndication>& in_ind) override {
        ClientBindResult bind_res{};
        {
            // Serialize rebind + cleanup with onBinderDied and defer indication
            // publication until after orphaned calls are torn down and the clean
            // initial dataCallListChanged snapshot has been sent.
            std::lock_guard<std::mutex> lock(*cleanup_mutex_);
            bind_res = callbacks_.bind(in_resp, in_ind, /*publish_indication=*/false);
            if (!bind_res.same_binder || bind_res.client_already_dead) {
                int32_t cleaned = yasvara_rild_cleanup_slot_data_calls(slot_);
                if (cleaned > 0) {
                    __android_log_print(
                        ANDROID_LOG_INFO, kLogTag,
                        "setResponseFunctions rebind slot=%d cleaned %d orphaned call(s)",
                        slot_, cleaned);
                }
            }
        }
        if (in_ind && !bind_res.client_already_dead) {
            in_ind->dataCallListChanged(RadioIndicationType::UNSOLICITED, snapshotDataCalls());
            callbacks_.publishIndication(in_ind, bind_res.generation);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setupDataCall(
        int32_t in_serial, AccessNetwork /*in_accessNetwork*/,
        const DataProfileInfo& in_dataProfileInfo, bool /*in_roamingAllowed*/,
        DataRequestReason /*in_reason*/, const std::vector<LinkAddress>& /*in_addresses*/,
        const std::vector<std::string>& /*in_dnses*/, int32_t in_pduSessionId,
        const std::optional<SliceInfo>& /*in_sliceInfo*/,
        bool /*in_matchAllRuleAllowed*/) override {
        // Capture client response proxy at RPC entry so a delayed completion never
        // delivers an old in_serial to a restarted com.android.phone instance.
        auto resp = getResponse();
        if (yasvara_rild_get_radio_state(slot_) != 10) {
            SetupDataCallResult res{};
            res.cause = DataCallFailCause::RADIO_POWER_OFF;
            res.suggestedRetryTime = -1;
            res.cid = -1;
            res.active = SetupDataCallResult::DATA_CONNECTION_STATUS_INACTIVE;
            if (resp) {
                resp->setupDataCallResponse(
                    makeResponseInfo(in_serial, RadioError::RADIO_NOT_AVAILABLE), res);
            }
            return ScopedAStatus::ok();
        }
        int32_t mtu_v4 = in_dataProfileInfo.mtuV4 > 0 ? in_dataProfileInfo.mtuV4 : kDefaultMtuV4;
        int32_t mtu_v6 = in_dataProfileInfo.mtuV6 > 0 ? in_dataProfileInfo.mtuV6 : 1280;
        const bool is_roaming = (yasvara_rild_is_roaming(slot_) > 0);
        PdpProtocolType eff_protocol =
            (is_roaming && in_dataProfileInfo.roamingProtocol != PdpProtocolType::UNKNOWN)
                ? in_dataProfileInfo.roamingProtocol
                : in_dataProfileInfo.protocol;
        int32_t per_call_fail_cause = static_cast<int32_t>(DataCallFailCause::ERROR_UNSPECIFIED);
        int32_t cid = yasvara_rild_setup_data_call_v2(
            slot_,
            in_dataProfileInfo.apn.c_str(),
            static_cast<int32_t>(eff_protocol),
            static_cast<int32_t>(in_dataProfileInfo.authType),
            in_dataProfileInfo.user.c_str(),
            in_dataProfileInfo.password.c_str(),
            in_dataProfileInfo.profileId,
            mtu_v4,
            mtu_v6,
            &per_call_fail_cause);
        SetupDataCallResult res{};
        res.suggestedRetryTime = -1;
        if (cid >= 0) {
            res.cause = DataCallFailCause::NONE;
            res.cid = cid;
            res.active = SetupDataCallResult::DATA_CONNECTION_STATUS_ACTIVE;
            res.type = PdpProtocolType::IPV4V6;
            res.mtuV4 = mtu_v4;
            res.mtuV6 = mtu_v6;
            res.pduSessionId = in_pduSessionId;
            bool found_in_snapshot = false;
            // Prefer exact assigned rmnet_data interface and clamped MTUs from Rust engine.
            for (const auto& entry : snapshotDataCalls()) {
                if (entry.cid == cid) {
                    res.ifname = entry.ifname;
                    res.mtuV4 = entry.mtuV4;
                    res.mtuV6 = entry.mtuV6;
                    res.active = entry.active;
                    res.type = entry.type;
                    res.addresses = entry.addresses;
                    res.dnses = entry.dnses;
                    res.gateways = entry.gateways;
                    res.pcscf = entry.pcscf;
                    found_in_snapshot = true;
                    break;
                }
            }
            if (!found_in_snapshot) {
                populateDataCallNetInfo(res);
                if (res.ifname.empty()) {
                    res.ifname = "rmnet_data" + std::to_string(cid % 8);
                }
            } else if (res.addresses.empty() && res.dnses.empty() && res.gateways.empty()) {
                populateDataCallNetInfo(res);
            }
            if (res.type != PdpProtocolType::IPV6 && res.mtuV4 <= 0) {
                res.mtuV4 = kDefaultMtuV4;
            }
        } else {
            int32_t raw_cause = per_call_fail_cause;
            if (raw_cause == 0) {
                raw_cause = static_cast<int32_t>(DataCallFailCause::ERROR_UNSPECIFIED);
            }
            res.cause = static_cast<DataCallFailCause>(raw_cause);
            // Return -1 (RETRY_DURATION_UNDEFINED) so Android DataRetryManager uses its
            // exponential backoff instead of hammering setupDataCall every 3s forever.
            res.suggestedRetryTime = -1;
            res.cid = -1;
            res.active = SetupDataCallResult::DATA_CONNECTION_STATUS_INACTIVE;
        }
        if (resp) {
            RadioError err = (cid >= 0 || res.cause != DataCallFailCause::NONE)
                                 ? RadioError::NONE
                                 : RadioError::GENERIC_FAILURE;
            __android_log_print(
                ANDROID_LOG_INFO, kLogTag,
                "setupDataCall slot=%d apn=%s -> cid=%d cause=%d retry=%lld ifname=%s addrs=%zu dns=%zu gw=%zu pcscf=%zu mtu4=%d mtu6=%d",
                slot_, in_dataProfileInfo.apn.c_str(), res.cid, static_cast<int32_t>(res.cause),
                static_cast<long long>(res.suggestedRetryTime), res.ifname.c_str(),
                res.addresses.size(), res.dnses.size(), res.gateways.size(),
                res.pcscf.size(), res.mtuV4, res.mtuV6);
            resp->setupDataCallResponse(makeResponseInfo(in_serial, err), res);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus deactivateDataCall(int32_t in_serial, int32_t in_cid,
                                     DataRequestReason /*in_reason*/) override {
        auto resp = getResponse();
        RadioError err = RadioError::NONE;
        if (in_cid < 0) {
            err = RadioError::INVALID_ARGUMENTS;
        } else {
            // Idempotent (matching stock libqcrilDataModule.so): if the modem/SSR already
            // disconnected in_cid, return RadioError::NONE so Telephony cleanly clears state.
            (void)yasvara_rild_deactivate_data_call_for_slot(slot_, in_cid);
        }
        if (resp) {
            resp->deactivateDataCallResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getDataCallList(int32_t in_serial) override {
        auto resp = getResponse();
        if (resp) {
            resp->getDataCallListResponse(makeResponseInfo(in_serial), snapshotDataCalls());
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setDataAllowed(int32_t in_serial, bool in_allow) override {
        auto resp = getResponse();
        int32_t rc = yasvara_rild_set_data_allowed(slot_, in_allow);
        RadioError err = RadioError::NONE;
        if (rc != 0) {
            err = (slot_ < 0 || rc == -1) ? RadioError::INVALID_ARGUMENTS : RadioError::MODEM_ERR;
        }
        if (resp) {
            resp->setDataAllowedResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setDataProfile(int32_t in_serial,
                                 const std::vector<DataProfileInfo>& /*in_profiles*/) override {
        if (auto resp = getResponse()) {
            resp->setDataProfileResponse(makeResponseInfo(in_serial));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setInitialAttachApn(
        int32_t in_serial, const std::optional<DataProfileInfo>& in_info) override {
        auto resp = getResponse();
        RadioError err = RadioError::NONE;
        if (in_info.has_value()) {
            int32_t rc = yasvara_rild_set_initial_attach_apn(
                slot_,
                in_info->apn.c_str(),
                static_cast<int32_t>(in_info->protocol),
                static_cast<int32_t>(in_info->authType),
                in_info->user.c_str(),
                in_info->password.c_str(),
                in_info->profileId);
            if (rc != 0) {
                err = RadioError::GENERIC_FAILURE;
            }
        }
        if (resp) {
            resp->setInitialAttachApnResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus allocatePduSessionId(int32_t in_serial) override {
        int32_t id = 0;
        int32_t rc = yasvara_rild_allocate_pdu_session_id(slot_, &id);
        RadioError err = (rc == 0)     ? RadioError::NONE
                         : (rc == -16) ? RadioError::NO_RESOURCES
                                       : RadioError::INVALID_ARGUMENTS;
        if (auto resp = getResponse()) {
            resp->allocatePduSessionIdResponse(makeResponseInfo(in_serial, err), id);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus releasePduSessionId(int32_t in_serial, int32_t in_id) override {
        int32_t rc = yasvara_rild_release_pdu_session_id(slot_, in_id);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto resp = getResponse()) {
            resp->releasePduSessionIdResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus startHandover(int32_t in_serial, int32_t /*in_callId*/) override {
        if (auto resp = getResponse()) {
            resp->startHandoverResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus cancelHandover(int32_t in_serial, int32_t /*in_callId*/) override {
        if (auto resp = getResponse()) {
            resp->cancelHandoverResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getSlicingConfig(int32_t in_serial) override {
        int32_t rc = yasvara_rild_get_slicing_config(slot_);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto resp = getResponse()) {
            SlicingConfig cfg{};
            resp->getSlicingConfigResponse(makeResponseInfo(in_serial, err), cfg);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setDataThrottling(int32_t in_serial, DataThrottlingAction in_action,
                                    int64_t in_durationMs) override {
        int32_t rc = yasvara_rild_set_data_throttling(
            slot_, static_cast<int32_t>(in_action), in_durationMs);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto resp = getResponse()) {
            resp->setDataThrottlingResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus startKeepalive(int32_t in_serial,
                                 const KeepaliveRequest& in_keepalive) override {
        int32_t handle = 0;
        int32_t code = KeepaliveStatus::CODE_INACTIVE;
        int32_t rc = yasvara_rild_start_keepalive(
            slot_,
            in_keepalive.cid,
            in_keepalive.type,
            in_keepalive.sourceAddress.empty() ? nullptr : in_keepalive.sourceAddress.data(),
            static_cast<int32_t>(in_keepalive.sourceAddress.size()),
            in_keepalive.sourcePort,
            in_keepalive.destinationAddress.empty() ? nullptr
                                                    : in_keepalive.destinationAddress.data(),
            static_cast<int32_t>(in_keepalive.destinationAddress.size()),
            in_keepalive.destinationPort,
            in_keepalive.maxKeepaliveIntervalMillis,
            &handle,
            &code);
        RadioError err = (rc == 0)     ? RadioError::NONE
                         : (rc == -16) ? RadioError::NO_RESOURCES
                                       : RadioError::INVALID_ARGUMENTS;
        if (auto resp = getResponse()) {
            KeepaliveStatus st{};
            st.sessionHandle = handle;
            st.code = code;
            resp->startKeepaliveResponse(makeResponseInfo(in_serial, err), st);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus stopKeepalive(int32_t in_serial, int32_t in_handle) override {
        int32_t rc = yasvara_rild_stop_keepalive(slot_, in_handle);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto resp = getResponse()) {
            resp->stopKeepaliveResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setUserDataEnabled(int32_t in_serial, bool in_enabled) override {
        auto resp = getResponse();
        int32_t rc = yasvara_rild_set_user_data_enabled(slot_, in_enabled);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (resp) {
            resp->setUserDataEnabledResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setUserDataRoamingEnabled(int32_t in_serial, bool in_enabled) override {
        auto resp = getResponse();
        int32_t rc = yasvara_rild_set_user_data_roaming_enabled(slot_, in_enabled);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (resp) {
            resp->setUserDataRoamingEnabledResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus notifyImsDataNetwork(int32_t in_serial,
                                       const ImsDataNetworkInfo& /*in_info*/) override {
        if (auto resp = getResponse()) {
            resp->notifyImsDataNetworkResponse(makeResponseInfo(in_serial, RadioError::NONE));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus responseAcknowledgement() override {
        return ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<IRadioDataResponse> getResponse() const {
        return callbacks_.getResponse();
    }

    int32_t slot_;
    std::shared_ptr<std::mutex> cleanup_mutex_;
    ClientCallbackSlot<IRadioDataResponse, IRadioDataIndication> callbacks_;
};

std::array<std::shared_ptr<YasvaraRadioData>, kNumSimSlots> g_data_services{};

}  // namespace

bool registerRadioDataServices() {
    bool all_ok = true;
    for (int32_t slot = 0; slot < kNumSimSlots; ++slot) {
        auto svc = ::ndk::SharedRefBase::make<YasvaraRadioData>(slot);
        g_data_services[static_cast<size_t>(slot)] = svc;
        std::string instance = std::string(BnRadioData::descriptor) + "/slot" + std::to_string(slot + 1);
        binder_status_t st = AServiceManager_addService(svc->asBinder().get(), instance.c_str());
        if (st != STATUS_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "addService(%s) failed: %d",
                                instance.c_str(), st);
            all_ok = false;
        }
    }
    return all_ok;
}

void dispatchRadioDataCallListIndication(int32_t slot) {
    if (slot < 0 || slot >= kNumSimSlots) return;
    if (auto& svc = g_data_services[static_cast<size_t>(slot)]) {
        svc->notifyDataCallListChanged();
    }
}

}  // namespace yasvara::rild
