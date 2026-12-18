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

bool isPermanent3gppCause(int32_t cause) {
    switch (cause) {
        case 27:  // MISSING_UKNOWN_APN
        case 28:  // UNKNOWN_PDP_ADDRESS_TYPE
        case 32:  // SERVICE_OPTION_NOT_SUPPORTED
        case 33:  // SERVICE_OPTION_NOT_SUBSCRIBED
        case 35:  // NSAPI_IN_USE
        case 50:  // ONLY_IPV4_ALLOWED
        case 51:  // ONLY_IPV6_ALLOWED
            return true;
        default:
            return false;
    }
}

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
    explicit YasvaraRadioData(int32_t slot) : slot_(slot) {}

    void notifyDataCallListChanged() {
        auto ind = getIndication();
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
        std::lock_guard<std::mutex> lock(mutex_);
        response_ = in_resp;
        indication_ = in_ind;
        return ScopedAStatus::ok();
    }

    ScopedAStatus setupDataCall(
        int32_t in_serial, AccessNetwork /*in_accessNetwork*/,
        const DataProfileInfo& in_dataProfileInfo, bool /*in_roamingAllowed*/,
        DataRequestReason /*in_reason*/, const std::vector<LinkAddress>& /*in_addresses*/,
        const std::vector<std::string>& /*in_dnses*/, int32_t in_pduSessionId,
        const std::optional<SliceInfo>& /*in_sliceInfo*/,
        bool /*in_matchAllRuleAllowed*/) override {
        if (yasvara_rild_get_radio_state(slot_) != 10) {
            SetupDataCallResult res{};
            res.cause = DataCallFailCause::RADIO_POWER_OFF;
            res.suggestedRetryTime = -1;
            res.cid = -1;
            res.active = SetupDataCallResult::DATA_CONNECTION_STATUS_INACTIVE;
            if (auto resp = getResponse()) {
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
        int32_t cid = yasvara_rild_setup_data_call_ex(
            slot_,
            in_dataProfileInfo.apn.c_str(),
            static_cast<int32_t>(eff_protocol),
            static_cast<int32_t>(in_dataProfileInfo.authType),
            in_dataProfileInfo.user.c_str(),
            in_dataProfileInfo.password.c_str(),
            in_dataProfileInfo.profileId,
            mtu_v4,
            mtu_v6);
        SetupDataCallResult res{};
        res.suggestedRetryTime = -1;
        if (cid >= 0) {
            res.cause = DataCallFailCause::NONE;
            res.cid = cid;
            res.active = SetupDataCallResult::DATA_CONNECTION_STATUS_ACTIVE;
            res.type = PdpProtocolType::IPV4V6;
            res.ifname = "rmnet_data" + std::to_string(cid % 8);
            res.mtuV4 = mtu_v4;
            res.mtuV6 = mtu_v6;
            res.pduSessionId = in_pduSessionId;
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
                    break;
                }
            }
            if (res.addresses.empty() && res.dnses.empty() && res.gateways.empty()) {
                populateDataCallNetInfo(res);
            }
            if (res.type != PdpProtocolType::IPV6 && res.mtuV4 <= 0) {
                res.mtuV4 = kDefaultMtuV4;
            }
        } else {
            const int32_t raw_cause =
                (cid < -1) ? -cid : static_cast<int32_t>(DataCallFailCause::ERROR_UNSPECIFIED);
            res.cause = static_cast<DataCallFailCause>(raw_cause);
            res.suggestedRetryTime = isPermanent3gppCause(raw_cause) ? -1 : 3000;
            res.cid = -1;
            res.active = SetupDataCallResult::DATA_CONNECTION_STATUS_INACTIVE;
        }
        if (auto resp = getResponse()) {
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
        int32_t rc = yasvara_rild_deactivate_data_call_for_slot(slot_, in_cid);
        if (auto resp = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            resp->deactivateDataCallResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getDataCallList(int32_t in_serial) override {
        if (auto resp = getResponse()) {
            resp->getDataCallListResponse(makeResponseInfo(in_serial), snapshotDataCalls());
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setDataAllowed(int32_t in_serial, bool in_allow) override {
        int32_t rc = yasvara_rild_set_data_allowed(slot_, in_allow);
        RadioError err = RadioError::NONE;
        if (rc != 0) {
            err = (slot_ < 0 || rc == -1) ? RadioError::INVALID_ARGUMENTS : RadioError::MODEM_ERR;
        }
        if (auto resp = getResponse()) {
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
        if (auto resp = getResponse()) {
            resp->setInitialAttachApnResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus allocatePduSessionId(int32_t in_serial) override {
        if (auto resp = getResponse()) {
            resp->allocatePduSessionIdResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), 0);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus releasePduSessionId(int32_t in_serial, int32_t /*in_id*/) override {
        if (auto resp = getResponse()) {
            resp->releasePduSessionIdResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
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
        if (auto resp = getResponse()) {
            SlicingConfig cfg{};
            resp->getSlicingConfigResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), cfg);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setDataThrottling(int32_t in_serial, DataThrottlingAction /*in_action*/,
                                    int64_t /*in_durationMs*/) override {
        if (auto resp = getResponse()) {
            resp->setDataThrottlingResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus startKeepalive(int32_t in_serial,
                                 const KeepaliveRequest& /*in_keepalive*/) override {
        if (auto resp = getResponse()) {
            KeepaliveStatus st{};
            resp->startKeepaliveResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), st);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus stopKeepalive(int32_t in_serial, int32_t /*in_handle*/) override {
        if (auto resp = getResponse()) {
            resp->stopKeepaliveResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setUserDataEnabled(int32_t in_serial, bool /*in_enabled*/) override {
        if (auto resp = getResponse()) {
            resp->setUserDataEnabledResponse(makeResponseInfo(in_serial, RadioError::NONE));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setUserDataRoamingEnabled(int32_t in_serial, bool /*in_enabled*/) override {
        if (auto resp = getResponse()) {
            resp->setUserDataRoamingEnabledResponse(makeResponseInfo(in_serial, RadioError::NONE));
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
    std::shared_ptr<IRadioDataResponse> getResponse() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<IRadioDataIndication> getIndication() {
        std::lock_guard<std::mutex> lock(mutex_);
        return indication_;
    }

    int32_t slot_;
    std::mutex mutex_;
    std::shared_ptr<IRadioDataResponse> response_;
    std::shared_ptr<IRadioDataIndication> indication_;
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
