// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include "radio_services.h"
#include "yasvara_rild_ffi.h"

#include <aidl/android/hardware/radio/network/BnRadioNetwork.h>
#include <android/binder_manager.h>
#include <android/log.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace yasvara::rild {
namespace {

using ::aidl::android::hardware::radio::AccessNetwork;
using ::aidl::android::hardware::radio::RadioError;
using ::aidl::android::hardware::radio::RadioIndicationType;
using ::aidl::android::hardware::radio::RadioTechnology;
using ::aidl::android::hardware::radio::RadioTechnologyFamily;
using ::aidl::android::hardware::radio::network::AccessTechnologySpecificInfo;
using ::aidl::android::hardware::radio::network::BnRadioNetwork;
using ::aidl::android::hardware::radio::network::CdmaRoamingType;
using ::aidl::android::hardware::radio::network::CellConnectionStatus;
using ::aidl::android::hardware::radio::network::CellIdentity;
using ::aidl::android::hardware::radio::network::CellIdentityGsm;
using ::aidl::android::hardware::radio::network::CellIdentityLte;
using ::aidl::android::hardware::radio::network::CellIdentityNr;
using ::aidl::android::hardware::radio::network::CellIdentityWcdma;
using ::aidl::android::hardware::radio::network::CellInfo;
using ::aidl::android::hardware::radio::network::CellInfoGsm;
using ::aidl::android::hardware::radio::network::CellInfoLte;
using ::aidl::android::hardware::radio::network::CellInfoNr;
using ::aidl::android::hardware::radio::network::CellInfoRatSpecificInfo;
using ::aidl::android::hardware::radio::network::CellInfoWcdma;
using ::aidl::android::hardware::radio::network::EmergencyMode;
using ::aidl::android::hardware::radio::network::EmergencyNetworkScanTrigger;
using ::aidl::android::hardware::radio::network::EmergencyRegResult;
using ::aidl::android::hardware::radio::network::EutranBands;
using ::aidl::android::hardware::radio::network::EutranRegistrationInfo;
using ::aidl::android::hardware::radio::network::IRadioNetworkIndication;
using ::aidl::android::hardware::radio::network::IRadioNetworkResponse;
using ::aidl::android::hardware::radio::network::LteVopsInfo;
using ::aidl::android::hardware::radio::network::NetworkScanRequest;
using ::aidl::android::hardware::radio::network::NetworkScanResult;
using ::aidl::android::hardware::radio::network::NgranBands;
using ::aidl::android::hardware::radio::network::NrDualConnectivityState;
using ::aidl::android::hardware::radio::network::NrIndicators;
using ::aidl::android::hardware::radio::network::NrVopsInfo;
using ::aidl::android::hardware::radio::network::OperatorInfo;
using ::aidl::android::hardware::radio::network::PhysicalChannelConfig;
using ::aidl::android::hardware::radio::network::PhysicalChannelConfigBand;
using ::aidl::android::hardware::radio::network::RadioAccessSpecifier;
using ::aidl::android::hardware::radio::network::RadioBandMode;
using ::aidl::android::hardware::radio::network::RegState;
using ::aidl::android::hardware::radio::network::RegStateResult;
using ::aidl::android::hardware::radio::network::SignalStrength;
using ::aidl::android::hardware::radio::network::SignalThresholdInfo;
using ::aidl::android::hardware::radio::network::UsageSetting;
using ::ndk::ScopedAStatus;

constexpr const char* kLogTag = "yasvara_rild_network";

int32_t normalizeNegatedDb(int32_t val) {
    if (val == 0 || val == INT_MAX) return INT_MAX;
    return val < 0 ? -val : val;
}

OperatorInfo toOperatorInfo(const YasvaraNetworkOperator& raw) {
    OperatorInfo op{};
    op.alphaLong = std::string(raw.alpha_long, strnlen(raw.alpha_long, sizeof(raw.alpha_long)));
    op.alphaShort = std::string(raw.alpha_short, strnlen(raw.alpha_short, sizeof(raw.alpha_short)));
    op.operatorNumeric = std::string(raw.numeric, strnlen(raw.numeric, sizeof(raw.numeric)));
    op.status = raw.status;
    return op;
}

CellInfo toCellInfo(const YasvaraNetworkOperator& raw) {
    OperatorInfo op = toOperatorInfo(raw);
    std::string mcc;
    std::string mnc;
    if (op.operatorNumeric.size() >= 5) {
        mcc = op.operatorNumeric.substr(0, 3);
        mnc = op.operatorNumeric.substr(3);
    }

    CellInfo ci{};
    const bool is_current = (raw.status == OperatorInfo::STATUS_CURRENT);
    ci.registered = is_current;
    ci.connectionStatus = is_current ? CellConnectionStatus::PRIMARY_SERVING : CellConnectionStatus::NONE;

    const auto rat = static_cast<RadioTechnology>(raw.rat);
    if (rat == RadioTechnology::GSM || rat == RadioTechnology::GPRS || rat == RadioTechnology::EDGE) {
        CellInfoGsm gsm_info{};
        gsm_info.cellIdentityGsm.mcc = mcc;
        gsm_info.cellIdentityGsm.mnc = mnc;
        gsm_info.cellIdentityGsm.lac = INT_MAX;
        gsm_info.cellIdentityGsm.cid = INT_MAX;
        gsm_info.cellIdentityGsm.arfcn = INT_MAX;
        gsm_info.cellIdentityGsm.bsic = static_cast<int8_t>(0xFF);
        gsm_info.cellIdentityGsm.operatorNames = op;
        gsm_info.signalStrengthGsm.signalStrength = INT32_MAX;
        gsm_info.signalStrengthGsm.bitErrorRate = INT32_MAX;
        gsm_info.signalStrengthGsm.timingAdvance = INT32_MAX;
        ci.ratSpecificInfo.set<CellInfoRatSpecificInfo::gsm>(std::move(gsm_info));
    } else if (rat == RadioTechnology::UMTS || rat == RadioTechnology::HSDPA ||
               rat == RadioTechnology::HSUPA || rat == RadioTechnology::HSPA ||
               rat == RadioTechnology::HSPAP) {
        CellInfoWcdma wcdma_info{};
        wcdma_info.cellIdentityWcdma.mcc = mcc;
        wcdma_info.cellIdentityWcdma.mnc = mnc;
        wcdma_info.cellIdentityWcdma.lac = INT_MAX;
        wcdma_info.cellIdentityWcdma.cid = INT_MAX;
        wcdma_info.cellIdentityWcdma.psc = INT_MAX;
        wcdma_info.cellIdentityWcdma.uarfcn = INT_MAX;
        wcdma_info.cellIdentityWcdma.operatorNames = op;
        wcdma_info.signalStrengthWcdma.signalStrength = INT32_MAX;
        wcdma_info.signalStrengthWcdma.bitErrorRate = INT32_MAX;
        wcdma_info.signalStrengthWcdma.rscp = INT32_MAX;
        wcdma_info.signalStrengthWcdma.ecno = INT32_MAX;
        ci.ratSpecificInfo.set<CellInfoRatSpecificInfo::wcdma>(std::move(wcdma_info));
    } else if (rat == RadioTechnology::NR) {
        CellInfoNr nr_info{};
        nr_info.cellIdentityNr.mcc = mcc;
        nr_info.cellIdentityNr.mnc = mnc;
        nr_info.cellIdentityNr.nci = LLONG_MAX;
        nr_info.cellIdentityNr.pci = INT_MAX;
        nr_info.cellIdentityNr.tac = INT_MAX;
        nr_info.cellIdentityNr.nrarfcn = INT_MAX;
        nr_info.cellIdentityNr.operatorNames = op;
        nr_info.signalStrengthNr.ssRsrp = INT32_MAX;
        nr_info.signalStrengthNr.ssRsrq = INT32_MAX;
        nr_info.signalStrengthNr.ssSinr = INT32_MAX;
        nr_info.signalStrengthNr.csiRsrp = INT32_MAX;
        nr_info.signalStrengthNr.csiRsrq = INT32_MAX;
        nr_info.signalStrengthNr.csiSinr = INT32_MAX;
        nr_info.signalStrengthNr.csiCqiTableIndex = INT32_MAX;
        nr_info.signalStrengthNr.timingAdvance = INT32_MAX;
        ci.ratSpecificInfo.set<CellInfoRatSpecificInfo::nr>(std::move(nr_info));
    } else {
        CellInfoLte lte_info{};
        lte_info.cellIdentityLte.mcc = mcc;
        lte_info.cellIdentityLte.mnc = mnc;
        lte_info.cellIdentityLte.ci = INT_MAX;
        lte_info.cellIdentityLte.pci = INT_MAX;
        lte_info.cellIdentityLte.tac = INT_MAX;
        lte_info.cellIdentityLte.earfcn = INT_MAX;
        lte_info.cellIdentityLte.bandwidth = INT_MAX;
        lte_info.cellIdentityLte.operatorNames = op;
        lte_info.signalStrengthLte.signalStrength = INT32_MAX;
        lte_info.signalStrengthLte.rsrp = INT32_MAX;
        lte_info.signalStrengthLte.rsrq = INT32_MAX;
        lte_info.signalStrengthLte.rssnr = INT32_MAX;
        lte_info.signalStrengthLte.cqi = INT32_MAX;
        lte_info.signalStrengthLte.timingAdvance = INT32_MAX;
        lte_info.signalStrengthLte.cqiTableIndex = INT32_MAX;
        ci.ratSpecificInfo.set<CellInfoRatSpecificInfo::lte>(std::move(lte_info));
    }
    return ci;
}

class YasvaraRadioNetwork final : public BnRadioNetwork {
  public:
    explicit YasvaraRadioNetwork(int32_t slot) : slot_(slot) {}

    void notifyNetworkStateChanged() {
        if (auto ind = getIndication()) {
            ind->networkStateChanged(RadioIndicationType::UNSOLICITED);
        }
        notifyPhysicalChannelConfigs();
    }

    void notifyPhysicalChannelConfigs() {
        auto ind = getIndication();
        if (!ind) return;

        int32_t voice = 0, data = 0, rat = 0;
        if (yasvara_rild_get_reg_state(slot_, &voice, &data, &rat) != 0) {
            return;
        }
        const auto v_state = static_cast<RegState>(voice);
        const auto d_state = static_cast<RegState>(data);
        const bool registered =
            (v_state == RegState::REG_HOME || v_state == RegState::REG_ROAMING ||
             d_state == RegState::REG_HOME || d_state == RegState::REG_ROAMING);

        int32_t endc = 0, dcnr = 0;
        std::array<char, 16> plmn_buf{};
        int32_t tac = 0;
        int64_t cid = 0;
        if (registered) {
            yasvara_rild_get_cell_identity(
                slot_, plmn_buf.data(), static_cast<int32_t>(plmn_buf.size()),
                &tac, &cid, &endc, &dcnr);
        }

        YasvaraRildSignal sig{};
        const bool has_sig = (yasvara_rild_get_signal_ex(slot_, &sig) == 0);
        const bool has_live_nr = has_sig && sig.nr5g_rsrp <= -44 && sig.nr5g_rsrp >= -140;

        const auto radio_tech = static_cast<RadioTechnology>(rat);
        const bool is_lte = (radio_tech == RadioTechnology::LTE || radio_tech == RadioTechnology::LTE_CA);
        const bool is_nr_sa = (radio_tech == RadioTechnology::NR);
        const bool nr_secondary = registered && is_lte && (dcnr == 0) && (endc != 0 || has_live_nr);
        const int32_t state_rat = registered ? rat : 0;

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (pcc_initialized_ && last_pcc_rat_ == state_rat && last_pcc_nr_sec_ == nr_secondary) {
                return;
            }
            pcc_initialized_ = true;
            last_pcc_rat_ = state_rat;
            last_pcc_nr_sec_ = nr_secondary;
        }

        std::vector<PhysicalChannelConfig> configs;
        if (registered && is_lte) {
            PhysicalChannelConfig primary{};
            primary.status = CellConnectionStatus::PRIMARY_SERVING;
            primary.rat = RadioTechnology::LTE;
            primary.downlinkChannelNumber = INT_MAX;
            primary.uplinkChannelNumber = INT_MAX;
            primary.cellBandwidthDownlinkKhz = 0;
            primary.cellBandwidthUplinkKhz = 0;
            primary.physicalCellId = -1;
            primary.band.set<PhysicalChannelConfigBand::eutranBand>(EutranBands::BAND_3);
            configs.push_back(std::move(primary));

            if (nr_secondary) {
                PhysicalChannelConfig secondary{};
                secondary.status = CellConnectionStatus::SECONDARY_SERVING;
                secondary.rat = RadioTechnology::NR;
                secondary.downlinkChannelNumber = INT_MAX;
                secondary.uplinkChannelNumber = INT_MAX;
                secondary.cellBandwidthDownlinkKhz = 0;
                secondary.cellBandwidthUplinkKhz = 0;
                secondary.physicalCellId = -1;
                secondary.band.set<PhysicalChannelConfigBand::ngranBand>(NgranBands::BAND_3);
                configs.push_back(std::move(secondary));
            }
        } else if (registered && is_nr_sa) {
            PhysicalChannelConfig primary{};
            primary.status = CellConnectionStatus::PRIMARY_SERVING;
            primary.rat = RadioTechnology::NR;
            primary.downlinkChannelNumber = INT_MAX;
            primary.uplinkChannelNumber = INT_MAX;
            primary.cellBandwidthDownlinkKhz = 0;
            primary.cellBandwidthUplinkKhz = 0;
            primary.physicalCellId = -1;
            primary.band.set<PhysicalChannelConfigBand::ngranBand>(NgranBands::BAND_78);
            configs.push_back(std::move(primary));
        }

        ind->currentPhysicalChannelConfigs(RadioIndicationType::UNSOLICITED, configs);
    }

    SignalStrength buildFullSignalStrength(int32_t fallback_lte_rsrp,
                                           int32_t fallback_nr_rsrp) const {
        YasvaraRildSignal raw{};
        if (yasvara_rild_get_signal_ex(slot_, &raw) == 0) {
            SignalStrength sig = buildSignalStrength(raw.lte_rsrp, raw.nr5g_rsrp);
            if (raw.lte_rssi < 0 && raw.lte_rssi >= -140) {
                int32_t asu = (raw.lte_rssi + 113) / 2;
                sig.lte.signalStrength = std::clamp(asu, 0, 31);
            }
            sig.lte.rsrq = normalizeNegatedDb(raw.lte_rsrq);
            sig.lte.rssnr = (raw.lte_rssnr != 0) ? raw.lte_rssnr : INT_MAX;
            sig.nr.ssRsrq = normalizeNegatedDb(raw.nr5g_rsrq);
            sig.nr.ssSinr = (raw.nr5g_snr != 0) ? (raw.nr5g_snr / 10) : INT_MAX;
            return sig;
        }
        return buildSignalStrength(fallback_lte_rsrp, fallback_nr_rsrp);
    }

    void notifySignalStrength(int32_t lte_rsrp, int32_t nr_rsrp) {
        if (auto ind = getIndication()) {
            ind->currentSignalStrength(RadioIndicationType::UNSOLICITED,
                                       buildFullSignalStrength(lte_rsrp, nr_rsrp));
        }
        notifyPhysicalChannelConfigs();
    }

    static SignalStrength buildSignalStrength(int32_t lte_rsrp, int32_t nr_rsrp) {
        SignalStrength sig{};
        sig.lte.signalStrength = INT_MAX;
        sig.lte.rsrp = normalizeNegatedDb(lte_rsrp);
        sig.lte.rsrq = INT_MAX;
        sig.lte.rssnr = INT_MAX;
        sig.lte.cqi = INT_MAX;
        sig.lte.timingAdvance = INT_MAX;
        sig.nr.ssRsrp = normalizeNegatedDb(nr_rsrp);
        sig.nr.ssRsrq = INT_MAX;
        sig.nr.ssSinr = INT_MAX;
        sig.nr.csiRsrp = INT_MAX;
        sig.nr.csiRsrq = INT_MAX;
        sig.nr.csiSinr = INT_MAX;
        return sig;
    }

    ScopedAStatus setResponseFunctions(
        const std::shared_ptr<IRadioNetworkResponse>& in_resp,
        const std::shared_ptr<IRadioNetworkIndication>& in_ind) override {
        std::lock_guard<std::mutex> lock(mutex_);
        response_ = in_resp;
        indication_ = in_ind;
        pcc_initialized_ = false;
        return ScopedAStatus::ok();
    }

    void populateRegStateDetails(RegStateResult& res, int32_t rat) const {
        std::array<char, 16> plmn_buf{};
        int32_t tac = 0, endc = 0, dcnr = 0;
        int64_t cid = 0;
        if (yasvara_rild_get_cell_identity(
                slot_, plmn_buf.data(), static_cast<int32_t>(plmn_buf.size()),
                &tac, &cid, &endc, &dcnr) != 0) {
            return;
        }
        std::string plmn(plmn_buf.data());
        res.registeredPlmn = plmn;

        std::string mcc;
        std::string mnc;
        if (plmn.size() >= 5) {
            mcc = plmn.substr(0, 3);
            mnc = plmn.substr(3);
        }

        OperatorInfo op{};
        std::array<char, 64> long_buf{};
        std::array<char, 32> short_buf{};
        std::array<char, 16> num_buf{};
        if (yasvara_rild_get_operator(
                slot_,
                long_buf.data(), static_cast<int32_t>(long_buf.size()),
                short_buf.data(), static_cast<int32_t>(short_buf.size()),
                num_buf.data(), static_cast<int32_t>(num_buf.size())) == 0) {
            op.alphaLong = std::string(long_buf.data());
            op.alphaShort = std::string(short_buf.data());
            op.operatorNumeric = std::string(num_buf.data());
        }

        const auto radio_tech = static_cast<RadioTechnology>(rat);
        if (radio_tech == RadioTechnology::LTE || radio_tech == RadioTechnology::LTE_CA) {
            CellIdentityLte lte{};
            lte.mcc = mcc;
            lte.mnc = mnc;
            lte.ci = (cid > 0 && cid <= INT_MAX) ? static_cast<int32_t>(cid) : INT_MAX;
            lte.pci = INT_MAX;
            lte.tac = (tac > 0) ? tac : INT_MAX;
            lte.earfcn = INT_MAX;
            lte.bandwidth = INT_MAX;
            lte.operatorNames = op;
            res.cellIdentity.set<CellIdentity::lte>(std::move(lte));

            EutranRegistrationInfo eutran{};
            eutran.lteVopsInfo.isVopsSupported = true;
            eutran.lteVopsInfo.isEmcBearerSupported = false;
            eutran.nrIndicators.isEndcAvailable = (endc != 0);
            eutran.nrIndicators.isDcNrRestricted = (dcnr != 0);
            eutran.nrIndicators.isNrAvailable = (endc != 0);
            res.accessTechnologySpecificInfo.set<AccessTechnologySpecificInfo::eutranInfo>(
                std::move(eutran));
        } else if (radio_tech == RadioTechnology::NR) {
            CellIdentityNr nr{};
            nr.mcc = mcc;
            nr.mnc = mnc;
            nr.nci = (cid > 0) ? cid : LLONG_MAX;
            nr.pci = INT_MAX;
            nr.tac = (tac > 0) ? tac : INT_MAX;
            nr.nrarfcn = INT_MAX;
            nr.operatorNames = op;
            res.cellIdentity.set<CellIdentity::nr>(std::move(nr));

            NrVopsInfo nr_vops{};
            nr_vops.vopsSupported = NrVopsInfo::VOPS_INDICATOR_VOPS_OVER_3GPP;
            nr_vops.emcSupported = NrVopsInfo::EMC_INDICATOR_NOT_SUPPORTED;
            nr_vops.emfSupported = NrVopsInfo::EMF_INDICATOR_NOT_SUPPORTED;
            res.accessTechnologySpecificInfo.set<AccessTechnologySpecificInfo::ngranNrVopsInfo>(
                std::move(nr_vops));
        } else if (radio_tech == RadioTechnology::GSM ||
                   radio_tech == RadioTechnology::GPRS ||
                   radio_tech == RadioTechnology::EDGE) {
            CellIdentityGsm gsm{};
            gsm.mcc = mcc;
            gsm.mnc = mnc;
            gsm.lac = (tac > 0) ? tac : INT_MAX;
            gsm.cid = (cid > 0 && cid <= INT_MAX) ? static_cast<int32_t>(cid) : INT_MAX;
            gsm.arfcn = INT_MAX;
            gsm.bsic = static_cast<int8_t>(0xFF);
            gsm.operatorNames = op;
            res.cellIdentity.set<CellIdentity::gsm>(std::move(gsm));
        } else if (radio_tech == RadioTechnology::UMTS ||
                   radio_tech == RadioTechnology::HSDPA ||
                   radio_tech == RadioTechnology::HSUPA ||
                   radio_tech == RadioTechnology::HSPA ||
                   radio_tech == RadioTechnology::HSPAP) {
            CellIdentityWcdma wcdma{};
            wcdma.mcc = mcc;
            wcdma.mnc = mnc;
            wcdma.lac = (tac > 0) ? tac : INT_MAX;
            wcdma.cid = (cid > 0 && cid <= INT_MAX) ? static_cast<int32_t>(cid) : INT_MAX;
            wcdma.psc = INT_MAX;
            wcdma.uarfcn = INT_MAX;
            wcdma.operatorNames = op;
            res.cellIdentity.set<CellIdentity::wcdma>(std::move(wcdma));
        }
    }

    ScopedAStatus getVoiceRegistrationState(int32_t in_serial) override {
        int32_t voice = 0, data = 0, rat = 0;
        int32_t rc = yasvara_rild_get_reg_state(slot_, &voice, &data, &rat);
        RegStateResult res{};
        res.regState = static_cast<RegState>(voice);
        res.rat = static_cast<RadioTechnology>(rat);
        populateRegStateDetails(res, rat);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->getVoiceRegistrationStateResponse(makeResponseInfo(in_serial, err), res);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getDataRegistrationState(int32_t in_serial) override {
        int32_t voice = 0, data = 0, rat = 0;
        int32_t rc = yasvara_rild_get_reg_state(slot_, &voice, &data, &rat);
        RegStateResult res{};
        res.regState = static_cast<RegState>(data);
        res.rat = static_cast<RadioTechnology>(rat);
        populateRegStateDetails(res, rat);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->getDataRegistrationStateResponse(makeResponseInfo(in_serial, err), res);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getVoiceRadioTechnology(int32_t in_serial) override {
        int32_t voice = 0, data = 0, rat = 0;
        int32_t rc = yasvara_rild_get_reg_state(slot_, &voice, &data, &rat);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->getVoiceRadioTechnologyResponse(makeResponseInfo(in_serial, err),
                                               static_cast<RadioTechnology>(rat));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getSignalStrength(int32_t in_serial) override {
        int32_t lte_rsrp = 0, nr_rsrp = 0;
        int32_t rc = yasvara_rild_get_signal(slot_, &lte_rsrp, &nr_rsrp);
        SignalStrength sig = buildFullSignalStrength(lte_rsrp, nr_rsrp);
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->getSignalStrengthResponse(makeResponseInfo(in_serial, err), sig);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getOperator(int32_t in_serial) override {
        std::array<char, 64> long_buf{};
        std::array<char, 32> short_buf{};
        std::array<char, 16> num_buf{};
        int32_t rc = yasvara_rild_get_operator(
            slot_,
            long_buf.data(), static_cast<int32_t>(long_buf.size()),
            short_buf.data(), static_cast<int32_t>(short_buf.size()),
            num_buf.data(), static_cast<int32_t>(num_buf.size()));
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
            r->getOperatorResponse(makeResponseInfo(in_serial, err),
                                   std::string(long_buf.data()),
                                   std::string(short_buf.data()),
                                   std::string(num_buf.data()));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus getNetworkSelectionMode(int32_t in_serial) override {
        int32_t manual = 0;
        int32_t rc = yasvara_rild_get_network_selection_mode(slot_, &manual);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto r = getResponse()) {
            r->getNetworkSelectionModeResponse(makeResponseInfo(in_serial, err), manual != 0);
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setNetworkSelectionModeAutomatic(int32_t in_serial) override {
        int32_t rc = yasvara_rild_set_network_selection_automatic(slot_);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse()) {
            r->setNetworkSelectionModeAutomaticResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setIndicationFilter(int32_t in_serial, int32_t in_indicationFilter) override {
        int32_t rc = yasvara_rild_set_indication_filter(slot_, in_indicationFilter);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto r = getResponse()) {
            r->setIndicationFilterResponse(makeResponseInfo(in_serial, err));
        }
        return ScopedAStatus::ok();
    }

    ScopedAStatus setSatellitePlmn(int32_t in_serial,
                                   const std::vector<std::string>& /*in_carrierPlmnArray*/,
                                   const std::vector<std::string>& /*in_allSatellitePlmnArray*/) override {
        if (auto r = getResponse())
            r->setSatellitePlmnResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setSatelliteEnabledForCarrier(int32_t in_serial, bool /*in_enabled*/) override {
        if (auto r = getResponse())
            r->setSatelliteEnabledForCarrierResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus isSatelliteEnabledForCarrier(int32_t in_serial) override {
        if (auto r = getResponse())
            r->isSatelliteEnabledForCarrierResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), false);
        return ScopedAStatus::ok();
    }
    ScopedAStatus setSatelliteNetworkInfo(
        int32_t in_serial,
        const ::aidl::android::hardware::radio::network::SatelliteNetworkInfo& /*in_info*/) override {
        if (auto r = getResponse())
            r->setSatelliteNetworkInfoResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus enablePrioritizedNetworkScan(
        int32_t in_serial,
        const ::aidl::android::hardware::radio::network::PrioritizedNetworkScanRequest& /*in_req*/) override {
        if (auto r = getResponse())
            r->enablePrioritizedNetworkScanResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus disablePrioritizedNetworkScan(int32_t in_serial) override {
        if (auto r = getResponse())
            r->disablePrioritizedNetworkScanResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus getSupportedNetworkAlertCategories(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getSupportedNetworkAlertCategoriesResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), {});
        return ScopedAStatus::ok();
    }

    ScopedAStatus responseAcknowledgement() override {
        return ScopedAStatus::ok();
    }

    // Remaining V3 network methods return REQUEST_NOT_SUPPORTED cleanly
    ScopedAStatus getAllowedNetworkTypesBitmap(int32_t in_serial) override {
        int32_t bitmap = 0;
        int32_t rc = yasvara_rild_get_allowed_network_types(slot_, &bitmap);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto r = getResponse())
            r->getAllowedNetworkTypesBitmapResponse(makeResponseInfo(in_serial, err), bitmap);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getAvailableBandModes(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getAvailableBandModesResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), {});
        return ScopedAStatus::ok();
    }
    ScopedAStatus getAvailableNetworks(int32_t in_serial) override {
        if (slot_ < 0) {
            if (auto r = getResponse()) {
                r->getAvailableNetworksResponse(
                    makeResponseInfo(in_serial, RadioError::INVALID_ARGUMENTS), {});
            }
            return ScopedAStatus::ok();
        }
        constexpr uint32_t kMaxOps = 32;
        std::vector<YasvaraNetworkOperator> raw_ops(kMaxOps);
        uint32_t count = 0;
        int32_t rc = yasvara_rild_perform_network_scan(
            static_cast<uint32_t>(slot_), raw_ops.data(), kMaxOps, &count);
        std::vector<OperatorInfo> ops;
        if (rc == 0) {
            const uint32_t n = std::min(count, kMaxOps);
            ops.reserve(n);
            for (uint32_t i = 0; i < n; ++i) {
                ops.push_back(toOperatorInfo(raw_ops[i]));
            }
        }
        if (auto r = getResponse()) {
            RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
            r->getAvailableNetworksResponse(makeResponseInfo(in_serial, err), ops);
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus getBarringInfo(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getBarringInfoResponse(makeResponseInfo(in_serial, RadioError::NONE),
                                      CellIdentity{}, {});
        return ScopedAStatus::ok();
    }
    ScopedAStatus getCdmaRoamingPreference(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getCdmaRoamingPreferenceResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED),
                                                CdmaRoamingType::HOME_NETWORK);
        return ScopedAStatus::ok();
    }
    ScopedAStatus getCellInfoList(int32_t in_serial) override {
        int32_t voice = 0, data = 0, rat = 0;
        int32_t rc = yasvara_rild_get_reg_state(slot_, &voice, &data, &rat);
        if (rc != 0) {
            if (auto r = getResponse()) {
                r->getCellInfoListResponse(
                    makeResponseInfo(in_serial, RadioError::INVALID_ARGUMENTS), {});
            }
            return ScopedAStatus::ok();
        }

        std::vector<CellInfo> cells;
        const auto v_state = static_cast<RegState>(voice);
        const auto d_state = static_cast<RegState>(data);
        const bool registered =
            (v_state == RegState::REG_HOME || v_state == RegState::REG_ROAMING ||
             d_state == RegState::REG_HOME || d_state == RegState::REG_ROAMING);
        if (registered && yasvara_rild_get_radio_state(slot_) == 10) {
            std::array<char, 16> plmn_buf{};
            int32_t tac = 0, endc = 0, dcnr = 0;
            int64_t cid = 0;
            if (yasvara_rild_get_cell_identity(
                    slot_, plmn_buf.data(), static_cast<int32_t>(plmn_buf.size()),
                    &tac, &cid, &endc, &dcnr) == 0) {
                std::string plmn(plmn_buf.data());
                std::string mcc;
                std::string mnc;
                if (plmn.size() >= 5) {
                    mcc = plmn.substr(0, 3);
                    mnc = plmn.substr(3);
                }

                OperatorInfo op{};
                std::array<char, 64> long_buf{};
                std::array<char, 32> short_buf{};
                std::array<char, 16> num_buf{};
                if (yasvara_rild_get_operator(
                        slot_,
                        long_buf.data(), static_cast<int32_t>(long_buf.size()),
                        short_buf.data(), static_cast<int32_t>(short_buf.size()),
                        num_buf.data(), static_cast<int32_t>(num_buf.size())) == 0) {
                    op.alphaLong = std::string(long_buf.data());
                    op.alphaShort = std::string(short_buf.data());
                    op.operatorNumeric = std::string(num_buf.data());
                }

                YasvaraRildSignal sig{};
                const bool has_sig = (yasvara_rild_get_signal_ex(slot_, &sig) == 0);

                CellInfo ci{};
                ci.registered = true;
                ci.connectionStatus = CellConnectionStatus::PRIMARY_SERVING;

                const auto radio_tech = static_cast<RadioTechnology>(rat);
                if (radio_tech == RadioTechnology::LTE || radio_tech == RadioTechnology::LTE_CA) {
                    CellInfoLte lte{};
                    lte.cellIdentityLte.mcc = mcc;
                    lte.cellIdentityLte.mnc = mnc;
                    lte.cellIdentityLte.ci = (cid > 0 && cid <= INT_MAX) ? static_cast<int32_t>(cid) : INT_MAX;
                    lte.cellIdentityLte.pci = INT_MAX;
                    lte.cellIdentityLte.tac = (tac > 0) ? tac : INT_MAX;
                    lte.cellIdentityLte.earfcn = INT_MAX;
                    lte.cellIdentityLte.bandwidth = INT_MAX;
                    lte.cellIdentityLte.operatorNames = op;
                    lte.signalStrengthLte.signalStrength = INT_MAX;
                    lte.signalStrengthLte.rsrp = has_sig ? normalizeNegatedDb(sig.lte_rsrp) : INT_MAX;
                    lte.signalStrengthLte.rsrq = has_sig ? normalizeNegatedDb(sig.lte_rsrq) : INT_MAX;
                    lte.signalStrengthLte.rssnr = (has_sig && sig.lte_rssnr != 0) ? sig.lte_rssnr : INT_MAX;
                    lte.signalStrengthLte.cqi = INT_MAX;
                    lte.signalStrengthLte.timingAdvance = INT_MAX;
                    ci.ratSpecificInfo.set<CellInfoRatSpecificInfo::lte>(std::move(lte));
                    cells.push_back(std::move(ci));
                } else if (radio_tech == RadioTechnology::NR) {
                    CellInfoNr nr{};
                    nr.cellIdentityNr.mcc = mcc;
                    nr.cellIdentityNr.mnc = mnc;
                    nr.cellIdentityNr.nci = (cid > 0) ? cid : LLONG_MAX;
                    nr.cellIdentityNr.pci = INT_MAX;
                    nr.cellIdentityNr.tac = (tac > 0) ? tac : INT_MAX;
                    nr.cellIdentityNr.nrarfcn = INT_MAX;
                    nr.cellIdentityNr.operatorNames = op;
                    nr.signalStrengthNr.ssRsrp = has_sig ? normalizeNegatedDb(sig.nr5g_rsrp) : INT_MAX;
                    nr.signalStrengthNr.ssRsrq = has_sig ? normalizeNegatedDb(sig.nr5g_rsrq) : INT_MAX;
                    nr.signalStrengthNr.ssSinr = (has_sig && sig.nr5g_snr != 0) ? (sig.nr5g_snr / 10) : INT_MAX;
                    nr.signalStrengthNr.csiRsrp = INT_MAX;
                    nr.signalStrengthNr.csiRsrq = INT_MAX;
                    nr.signalStrengthNr.csiSinr = INT_MAX;
                    ci.ratSpecificInfo.set<CellInfoRatSpecificInfo::nr>(std::move(nr));
                    cells.push_back(std::move(ci));
                } else if (radio_tech == RadioTechnology::GSM ||
                           radio_tech == RadioTechnology::GPRS ||
                           radio_tech == RadioTechnology::EDGE) {
                    CellInfoGsm gsm{};
                    gsm.cellIdentityGsm.mcc = mcc;
                    gsm.cellIdentityGsm.mnc = mnc;
                    gsm.cellIdentityGsm.lac = (tac > 0) ? tac : INT_MAX;
                    gsm.cellIdentityGsm.cid = (cid > 0 && cid <= INT_MAX) ? static_cast<int32_t>(cid) : INT_MAX;
                    gsm.cellIdentityGsm.arfcn = INT_MAX;
                    gsm.cellIdentityGsm.bsic = static_cast<int8_t>(0xFF);
                    gsm.cellIdentityGsm.operatorNames = op;
                    gsm.signalStrengthGsm.signalStrength = INT_MAX;
                    gsm.signalStrengthGsm.bitErrorRate = INT_MAX;
                    gsm.signalStrengthGsm.timingAdvance = INT_MAX;
                    ci.ratSpecificInfo.set<CellInfoRatSpecificInfo::gsm>(std::move(gsm));
                    cells.push_back(std::move(ci));
                } else if (radio_tech == RadioTechnology::UMTS ||
                           radio_tech == RadioTechnology::HSDPA ||
                           radio_tech == RadioTechnology::HSUPA ||
                           radio_tech == RadioTechnology::HSPA ||
                           radio_tech == RadioTechnology::HSPAP) {
                    CellInfoWcdma wcdma{};
                    wcdma.cellIdentityWcdma.mcc = mcc;
                    wcdma.cellIdentityWcdma.mnc = mnc;
                    wcdma.cellIdentityWcdma.lac = (tac > 0) ? tac : INT_MAX;
                    wcdma.cellIdentityWcdma.cid = (cid > 0 && cid <= INT_MAX) ? static_cast<int32_t>(cid) : INT_MAX;
                    wcdma.cellIdentityWcdma.psc = INT_MAX;
                    wcdma.cellIdentityWcdma.uarfcn = INT_MAX;
                    wcdma.cellIdentityWcdma.operatorNames = op;
                    wcdma.signalStrengthWcdma.signalStrength = INT_MAX;
                    wcdma.signalStrengthWcdma.bitErrorRate = INT_MAX;
                    wcdma.signalStrengthWcdma.rscp = INT_MAX;
                    wcdma.signalStrengthWcdma.ecno = INT_MAX;
                    ci.ratSpecificInfo.set<CellInfoRatSpecificInfo::wcdma>(std::move(wcdma));
                    cells.push_back(std::move(ci));
                }
            }
        }

        if (auto r = getResponse()) {
            r->getCellInfoListResponse(makeResponseInfo(in_serial, RadioError::NONE), cells);
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus getImsRegistrationState(int32_t in_serial) override {
        int32_t registered = 0;
        int32_t rat_family = static_cast<int32_t>(RadioTechnologyFamily::THREE_GPP);
        int32_t rc = yasvara_rild_get_ims_reg_state(slot_, &registered, &rat_family);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto r = getResponse()) {
            r->getImsRegistrationStateResponse(
                makeResponseInfo(in_serial, err),
                registered != 0,
                static_cast<RadioTechnologyFamily>(rat_family));
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus getSystemSelectionChannels(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getSystemSelectionChannelsResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), {});
        return ScopedAStatus::ok();
    }
    ScopedAStatus isNrDualConnectivityEnabled(int32_t in_serial) override {
        int32_t enabled = yasvara_rild_get_nr_dc_enabled(slot_);
        RadioError err = (enabled >= 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto r = getResponse())
            r->isNrDualConnectivityEnabledResponse(makeResponseInfo(in_serial, err), enabled > 0);
        return ScopedAStatus::ok();
    }
    ScopedAStatus setAllowedNetworkTypesBitmap(int32_t in_serial, int32_t in_networkTypeBitmap) override {
        int32_t rc = yasvara_rild_set_allowed_network_types(slot_, in_networkTypeBitmap);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto r = getResponse())
            r->setAllowedNetworkTypesBitmapResponse(makeResponseInfo(in_serial, err));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setBandMode(int32_t in_serial, RadioBandMode) override {
        if (auto r = getResponse())
            r->setBandModeResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setBarringPassword(int32_t in_serial, const std::string&, const std::string&,
                                     const std::string&) override {
        if (auto r = getResponse())
            r->setBarringPasswordResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setCdmaRoamingPreference(int32_t in_serial, CdmaRoamingType) override {
        if (auto r = getResponse())
            r->setCdmaRoamingPreferenceResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setCellInfoListRate(int32_t in_serial, int32_t) override {
        if (auto r = getResponse())
            r->setCellInfoListRateResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setLinkCapacityReportingCriteria(int32_t in_serial, int32_t, int32_t, int32_t,
                                                   const std::vector<int32_t>&,
                                                   const std::vector<int32_t>&,
                                                   AccessNetwork) override {
        if (auto r = getResponse())
            r->setLinkCapacityReportingCriteriaResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setLocationUpdates(int32_t in_serial, bool) override {
        if (auto r = getResponse())
            r->setLocationUpdatesResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setNetworkSelectionModeManual(int32_t in_serial,
                                                const std::string& in_operatorNumeric,
                                                AccessNetwork in_ran) override {
        int32_t rc = yasvara_rild_set_network_selection_manual(
            slot_, in_operatorNumeric.c_str(), static_cast<int32_t>(in_ran));
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto r = getResponse())
            r->setNetworkSelectionModeManualResponse(makeResponseInfo(in_serial, err));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setNrDualConnectivityState(int32_t in_serial, NrDualConnectivityState in_state) override {
        int32_t enable = (in_state == NrDualConnectivityState::ENABLE) ? 1 : 0;
        int32_t rc = yasvara_rild_set_nr_dc_state(slot_, enable);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::INVALID_ARGUMENTS;
        if (auto r = getResponse())
            r->setNrDualConnectivityStateResponse(makeResponseInfo(in_serial, err));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setSignalStrengthReportingCriteria(
        int32_t in_serial, const std::vector<SignalThresholdInfo>&) override {
        if (auto r = getResponse())
            r->setSignalStrengthReportingCriteriaResponse(makeResponseInfo(in_serial, RadioError::NONE));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setSuppServiceNotifications(int32_t in_serial, bool) override {
        if (auto r = getResponse())
            r->setSuppServiceNotificationsResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setSystemSelectionChannels(int32_t in_serial, bool,
                                             const std::vector<RadioAccessSpecifier>&) override {
        if (auto r = getResponse())
            r->setSystemSelectionChannelsResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus startNetworkScan(int32_t in_serial, const NetworkScanRequest&) override {
        if (slot_ < 0) {
            if (auto r = getResponse()) {
                r->startNetworkScanResponse(
                    makeResponseInfo(in_serial, RadioError::INVALID_ARGUMENTS));
            }
            return ScopedAStatus::ok();
        }
        constexpr uint32_t kMaxOps = 32;
        std::vector<YasvaraNetworkOperator> raw_ops(kMaxOps);
        uint32_t count = 0;
        int32_t rc = yasvara_rild_perform_network_scan(
            static_cast<uint32_t>(slot_), raw_ops.data(), kMaxOps, &count);
        RadioError err = (rc == 0) ? RadioError::NONE : RadioError::MODEM_ERR;
        if (auto r = getResponse()) {
            r->startNetworkScanResponse(makeResponseInfo(in_serial, err));
        }
        if (rc == 0) {
            if (auto ind = getIndication()) {
                NetworkScanResult scan_res{};
                scan_res.status = NetworkScanResult::SCAN_STATUS_COMPLETE;
                scan_res.error = RadioError::NONE;
                const uint32_t n = std::min(count, kMaxOps);
                scan_res.networkInfos.reserve(n);
                for (uint32_t i = 0; i < n; ++i) {
                    scan_res.networkInfos.push_back(toCellInfo(raw_ops[i]));
                }
                ind->networkScanResult(RadioIndicationType::UNSOLICITED, scan_res);
            }
        }
        return ScopedAStatus::ok();
    }
    ScopedAStatus stopNetworkScan(int32_t in_serial) override {
        if (auto r = getResponse())
            r->stopNetworkScanResponse(makeResponseInfo(in_serial, RadioError::NONE));
        return ScopedAStatus::ok();
    }
    ScopedAStatus supplyNetworkDepersonalization(int32_t in_serial, const std::string&) override {
        if (auto r = getResponse())
            r->supplyNetworkDepersonalizationResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), -1);
        return ScopedAStatus::ok();
    }
    ScopedAStatus setUsageSetting(int32_t in_serial, UsageSetting) override {
        if (auto r = getResponse())
            r->setUsageSettingResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus getUsageSetting(int32_t in_serial) override {
        if (auto r = getResponse())
            r->getUsageSettingResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED),
                                       UsageSetting::VOICE_CENTRIC);
        return ScopedAStatus::ok();
    }
    ScopedAStatus setEmergencyMode(int32_t in_serial, EmergencyMode) override {
        if (auto r = getResponse())
            r->setEmergencyModeResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED),
                                        EmergencyRegResult{});
        return ScopedAStatus::ok();
    }
    ScopedAStatus triggerEmergencyNetworkScan(int32_t in_serial,
                                              const EmergencyNetworkScanTrigger&) override {
        if (auto r = getResponse())
            r->triggerEmergencyNetworkScanResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus cancelEmergencyNetworkScan(int32_t in_serial, bool) override {
        if (auto r = getResponse())
            r->cancelEmergencyNetworkScanResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus exitEmergencyMode(int32_t in_serial) override {
        if (auto r = getResponse())
            r->exitEmergencyModeResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setNullCipherAndIntegrityEnabled(int32_t in_serial, bool) override {
        if (auto r = getResponse())
            r->setNullCipherAndIntegrityEnabledResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus isNullCipherAndIntegrityEnabled(int32_t in_serial) override {
        if (auto r = getResponse())
            r->isNullCipherAndIntegrityEnabledResponse(makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), false);
        return ScopedAStatus::ok();
    }
    ScopedAStatus isN1ModeEnabled(int32_t in_serial) override {
        bool enabled;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            enabled = n1_mode_enabled_;
        }
        if (auto r = getResponse())
            r->isN1ModeEnabledResponse(makeResponseInfo(in_serial, RadioError::NONE), enabled);
        return ScopedAStatus::ok();
    }
    ScopedAStatus setN1ModeEnabled(int32_t in_serial, bool in_enable) override {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            n1_mode_enabled_ = in_enable;
        }
        if (auto r = getResponse())
            r->setN1ModeEnabledResponse(makeResponseInfo(in_serial, RadioError::NONE));
        return ScopedAStatus::ok();
    }
    ScopedAStatus isCellularIdentifierTransparencyEnabled(int32_t in_serial) override {
        if (auto r = getResponse())
            r->isCellularIdentifierTransparencyEnabledResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), false);
        return ScopedAStatus::ok();
    }
    ScopedAStatus setCellularIdentifierTransparencyEnabled(int32_t in_serial, bool) override {
        if (auto r = getResponse())
            r->setCellularIdentifierTransparencyEnabledResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus setSecurityAlgorithmsUpdatedEnabled(int32_t in_serial, bool) override {
        if (auto r = getResponse())
            r->setSecurityAlgorithmsUpdatedEnabledResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED));
        return ScopedAStatus::ok();
    }
    ScopedAStatus isSecurityAlgorithmsUpdatedEnabled(int32_t in_serial) override {
        if (auto r = getResponse())
            r->isSecurityAlgorithmsUpdatedEnabledResponse(
                makeResponseInfo(in_serial, RadioError::REQUEST_NOT_SUPPORTED), false);
        return ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<IRadioNetworkResponse> getResponse() {
        std::lock_guard<std::mutex> lock(mutex_);
        return response_;
    }

    std::shared_ptr<IRadioNetworkIndication> getIndication() {
        std::lock_guard<std::mutex> lock(mutex_);
        return indication_;
    }

    int32_t slot_;
    std::mutex mutex_;
    bool n1_mode_enabled_ = true;
    bool pcc_initialized_ = false;
    int32_t last_pcc_rat_ = 0;
    bool last_pcc_nr_sec_ = false;
    std::shared_ptr<IRadioNetworkResponse> response_;
    std::shared_ptr<IRadioNetworkIndication> indication_;
};

std::array<std::shared_ptr<YasvaraRadioNetwork>, kNumSimSlots> g_network_services{};

}  // namespace

bool registerRadioNetworkServices() {
    bool all_ok = true;
    for (int32_t slot = 0; slot < kNumSimSlots; ++slot) {
        auto svc = ::ndk::SharedRefBase::make<YasvaraRadioNetwork>(slot);
        g_network_services[static_cast<size_t>(slot)] = svc;
        std::string instance = std::string(BnRadioNetwork::descriptor) + "/slot" + std::to_string(slot + 1);
        binder_status_t st = AServiceManager_addService(svc->asBinder().get(), instance.c_str());
        if (st != STATUS_OK) {
            __android_log_print(ANDROID_LOG_ERROR, kLogTag, "addService(%s) failed: %d",
                                instance.c_str(), st);
            all_ok = false;
        }
    }
    return all_ok;
}

void dispatchRadioNetworkStateIndication(int32_t slot) {
    if (slot < 0 || slot >= kNumSimSlots) return;
    if (auto& svc = g_network_services[static_cast<size_t>(slot)]) {
        svc->notifyNetworkStateChanged();
    }
}

void dispatchRadioSignalIndication(int32_t slot, int32_t lte_rsrp, int32_t nr_rsrp) {
    if (slot < 0 || slot >= kNumSimSlots) return;
    if (auto& svc = g_network_services[static_cast<size_t>(slot)]) {
        svc->notifySignalStrength(lte_rsrp, nr_rsrp);
    }
}

}  // namespace yasvara::rild
