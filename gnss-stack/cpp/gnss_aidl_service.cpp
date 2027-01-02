// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Thin C++ AIDL V4 Binder shim for Yasvara Spec 0 GNSS HAL (`android.hardware.gnss.IGnss/default`).
// 100% protocol encoding, QMI LOC v02 QRTR transport, NEON SIMD math, and state live in
// `libyasvara_gnss_rs`. This file only adapts AIDL V4 Binder interfaces <-> flat PODs.

#define LOG_TAG "yasvara-gnss"

#include "yasvara_gnss_ffi.h"

#include <aidl/android/hardware/gnss/BnAGnss.h>
#include <aidl/android/hardware/gnss/BnAGnssRil.h>
#include <aidl/android/hardware/gnss/BnGnss.h>
#include <aidl/android/hardware/gnss/BnGnssAntennaInfo.h>
#include <aidl/android/hardware/gnss/BnGnssConfiguration.h>
#include <aidl/android/hardware/gnss/BnGnssDebug.h>
#include <aidl/android/hardware/gnss/BnGnssMeasurementInterface.h>
#include <aidl/android/hardware/gnss/BnGnssPowerIndication.h>
#include <aidl/android/hardware/gnss/BnGnssPsds.h>
#include <aidl/android/hardware/gnss/visibility_control/BnGnssVisibilityControl.h>
#include <android/binder_manager.h>
#include <android/binder_process.h>
#include <log/log.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace yasvara::gnss {

using aidl::android::hardware::gnss::BlocklistedSource;
using aidl::android::hardware::gnss::BnAGnss;
using aidl::android::hardware::gnss::BnAGnssRil;
using aidl::android::hardware::gnss::BnGnss;
using aidl::android::hardware::gnss::BnGnssAntennaInfo;
using aidl::android::hardware::gnss::BnGnssConfiguration;
using aidl::android::hardware::gnss::BnGnssDebug;
using aidl::android::hardware::gnss::BnGnssMeasurementInterface;
using aidl::android::hardware::gnss::BnGnssPowerIndication;
using aidl::android::hardware::gnss::BnGnssPsds;
using aidl::android::hardware::gnss::ElapsedRealtime;
using aidl::android::hardware::gnss::GnssClock;
using aidl::android::hardware::gnss::GnssConstellationType;
using aidl::android::hardware::gnss::GnssData;
using aidl::android::hardware::gnss::GnssLocation;
using aidl::android::hardware::gnss::GnssMeasurement;
using aidl::android::hardware::gnss::GnssMultipathIndicator;
using aidl::android::hardware::gnss::GnssPowerStats;
using aidl::android::hardware::gnss::GnssSignalType;
using aidl::android::hardware::gnss::IAGnss;
using aidl::android::hardware::gnss::IAGnssCallback;
using aidl::android::hardware::gnss::IAGnssRil;
using aidl::android::hardware::gnss::IAGnssRilCallback;
using aidl::android::hardware::gnss::IGnssAntennaInfo;
using aidl::android::hardware::gnss::IGnssAntennaInfoCallback;
using aidl::android::hardware::gnss::IGnssBatching;
using aidl::android::hardware::gnss::IGnssCallback;
using aidl::android::hardware::gnss::IGnssConfiguration;
using aidl::android::hardware::gnss::IGnssDebug;
using aidl::android::hardware::gnss::IGnssGeofence;
using aidl::android::hardware::gnss::IGnssMeasurementCallback;
using aidl::android::hardware::gnss::IGnssMeasurementInterface;
using aidl::android::hardware::gnss::IGnssNavigationMessageInterface;
using aidl::android::hardware::gnss::IGnssPowerIndication;
using aidl::android::hardware::gnss::IGnssPowerIndicationCallback;
using aidl::android::hardware::gnss::IGnssPsds;
using aidl::android::hardware::gnss::IGnssPsdsCallback;
using aidl::android::hardware::gnss::PsdsType;
using aidl::android::hardware::gnss::measurement_corrections::IMeasurementCorrectionsInterface;
using aidl::android::hardware::gnss::visibility_control::BnGnssVisibilityControl;
using aidl::android::hardware::gnss::visibility_control::IGnssVisibilityControl;
using aidl::android::hardware::gnss::visibility_control::IGnssVisibilityControlCallback;

namespace {

inline GnssLocation podToAidlLocation(const GnssLocationPod& p) {
    GnssLocation loc;
    loc.gnssLocationFlags = p.gnss_location_flags;
    loc.latitudeDegrees = p.latitude_deg;
    loc.longitudeDegrees = p.longitude_deg;
    loc.altitudeMeters = p.altitude_m;
    loc.speedMetersPerSec = p.speed_mps;
    loc.bearingDegrees = p.bearing_deg;
    loc.horizontalAccuracyMeters = p.horizontal_accuracy_m;
    loc.verticalAccuracyMeters = p.vertical_accuracy_m;
    loc.speedAccuracyMetersPerSecond = p.speed_accuracy_mps;
    loc.bearingAccuracyDegrees = p.bearing_accuracy_deg;
    loc.timestampMillis = p.timestamp_ms;
    loc.elapsedRealtime.flags = p.elapsed_realtime_flags;
    loc.elapsedRealtime.timestampNs = p.elapsed_realtime_ns;
    loc.elapsedRealtime.timeUncertaintyNs = p.elapsed_realtime_unc_ns;
    return loc;
}

inline GnssLocationPod aidlToPodLocation(const GnssLocation& l) {
    GnssLocationPod p{};
    p.gnss_location_flags = l.gnssLocationFlags;
    p.elapsed_realtime_flags = l.elapsedRealtime.flags;
    p.latitude_deg = l.latitudeDegrees;
    p.longitude_deg = l.longitudeDegrees;
    p.altitude_m = l.altitudeMeters;
    p.speed_mps = l.speedMetersPerSec;
    p.bearing_deg = l.bearingDegrees;
    p.horizontal_accuracy_m = l.horizontalAccuracyMeters;
    p.vertical_accuracy_m = l.verticalAccuracyMeters;
    p.speed_accuracy_mps = l.speedAccuracyMetersPerSecond;
    p.bearing_accuracy_deg = l.bearingAccuracyDegrees;
    p.timestamp_ms = l.timestampMillis;
    p.elapsed_realtime_ns = l.elapsedRealtime.timestampNs;
    p.elapsed_realtime_unc_ns = l.elapsedRealtime.timeUncertaintyNs;
    return p;
}

}  // namespace

struct SharedHub {
    YasvaraGnssEngine* engine = nullptr;
    std::mutex cb_mu;
    std::shared_ptr<IGnssCallback> gnss_cb;
    std::shared_ptr<IGnssPsdsCallback> psds_cb;
    std::shared_ptr<IAGnssCallback> agnss_cb;
    std::shared_ptr<IGnssPowerIndicationCallback> power_cb;
    std::shared_ptr<IGnssMeasurementCallback> meas_cb;
    std::shared_ptr<IGnssVisibilityControlCallback> vis_cb;
    std::shared_ptr<IAGnssRilCallback> ril_cb;
    std::shared_ptr<IGnssAntennaInfoCallback> ant_cb;

    static void onLocation(void* ctx, const GnssLocationPod* pod) {
        auto* hub = static_cast<SharedHub*>(ctx);
        if (!hub || !pod) return;
        std::shared_ptr<IGnssCallback> cb;
        {
            std::lock_guard<std::mutex> lk(hub->cb_mu);
            cb = hub->gnss_cb;
        }
        if (cb) (void)cb->gnssLocationCb(podToAidlLocation(*pod));
    }

    static void onStatus(void* ctx, int32_t status) {
        auto* hub = static_cast<SharedHub*>(ctx);
        if (!hub) return;
        std::shared_ptr<IGnssCallback> cb;
        {
            std::lock_guard<std::mutex> lk(hub->cb_mu);
            cb = hub->gnss_cb;
        }
        if (cb) {
            (void)cb->gnssStatusCb(static_cast<IGnssCallback::GnssStatusValue>(status));
        }
    }

    static void onSvStatus(void* ctx, const GnssSvListPod* list) {
        auto* hub = static_cast<SharedHub*>(ctx);
        if (!hub || !list) return;
        std::shared_ptr<IGnssCallback> cb;
        {
            std::lock_guard<std::mutex> lk(hub->cb_mu);
            cb = hub->gnss_cb;
        }
        if (!cb) return;
        const size_t n = std::min<size_t>(list->count, YASVARA_GNSS_MAX_SVS);
        std::vector<IGnssCallback::GnssSvInfo> svs(n);
        for (size_t i = 0; i < n; ++i) {
            const auto& s = list->svs[i];
            svs[i].svid = s.svid;
            svs[i].constellation = static_cast<GnssConstellationType>(s.constellation);
            svs[i].cN0Dbhz = s.cn0_dbhz;
            svs[i].basebandCN0DbHz = s.baseband_cn0_dbhz;
            svs[i].elevationDegrees = s.elevation_deg;
            svs[i].azimuthDegrees = s.azimuth_deg;
            svs[i].carrierFrequencyHz = s.carrier_freq_hz;
            svs[i].svFlag = s.sv_flags;
        }
        (void)cb->gnssSvStatusCb(svs);
    }

    static void onNmea(void* ctx, int64_t ts_ms, const uint8_t* bytes, size_t len) {
        auto* hub = static_cast<SharedHub*>(ctx);
        if (!hub || !bytes || len == 0) return;
        std::shared_ptr<IGnssCallback> cb;
        {
            std::lock_guard<std::mutex> lk(hub->cb_mu);
            cb = hub->gnss_cb;
        }
        if (cb) {
            (void)cb->gnssNmeaCb(ts_ms, std::string(reinterpret_cast<const char*>(bytes), len));
        }
    }

    static void onRequestTime(void* ctx) {
        auto* hub = static_cast<SharedHub*>(ctx);
        if (!hub) return;
        std::shared_ptr<IGnssCallback> cb;
        {
            std::lock_guard<std::mutex> lk(hub->cb_mu);
            cb = hub->gnss_cb;
        }
        if (cb) (void)cb->gnssRequestTimeCb();
    }

    static void onRequestLocation(void* ctx, uint8_t indep, uint8_t emerg) {
        auto* hub = static_cast<SharedHub*>(ctx);
        if (!hub) return;
        std::shared_ptr<IGnssCallback> cb;
        {
            std::lock_guard<std::mutex> lk(hub->cb_mu);
            cb = hub->gnss_cb;
        }
        if (cb) (void)cb->gnssRequestLocationCb(indep != 0, emerg != 0);
    }

    static void onPsdsDownloadReq(void* ctx, int32_t psds_type) {
        auto* hub = static_cast<SharedHub*>(ctx);
        if (!hub) return;
        std::shared_ptr<IGnssPsdsCallback> cb;
        {
            std::lock_guard<std::mutex> lk(hub->cb_mu);
            cb = hub->psds_cb;
        }
        if (cb) (void)cb->downloadRequestCb(static_cast<PsdsType>(psds_type));
    }

    static void onAGnssStatus(void* ctx, int32_t type, int32_t status) {
        auto* hub = static_cast<SharedHub*>(ctx);
        if (!hub) return;
        std::shared_ptr<IAGnssCallback> cb;
        {
            std::lock_guard<std::mutex> lk(hub->cb_mu);
            cb = hub->agnss_cb;
        }
        if (cb) {
            (void)cb->agnssStatusCb(static_cast<IAGnssCallback::AGnssType>(type),
                                    static_cast<IAGnssCallback::AGnssStatusValue>(status));
        }
    }

    static void onPowerStats(void* ctx, const GnssPowerStatsPod* p) {
        auto* hub = static_cast<SharedHub*>(ctx);
        if (!hub || !p) return;
        std::shared_ptr<IGnssPowerIndicationCallback> cb;
        {
            std::lock_guard<std::mutex> lk(hub->cb_mu);
            cb = hub->power_cb;
        }
        if (!cb) return;
        GnssPowerStats out;
        out.elapsedRealtime.flags = p->elapsed_realtime_flags;
        out.elapsedRealtime.timestampNs = p->elapsed_realtime_ns;
        out.elapsedRealtime.timeUncertaintyNs = p->elapsed_realtime_unc_ns;
        out.totalEnergyMilliJoule = p->total_energy_mj;
        out.singlebandTrackingModeEnergyMilliJoule = p->singleband_tracking_mj;
        out.multibandTrackingModeEnergyMilliJoule = p->multiband_tracking_mj;
        out.singlebandAcquisitionModeEnergyMilliJoule = p->singleband_acquisition_mj;
        out.multibandAcquisitionModeEnergyMilliJoule = p->multiband_acquisition_mj;
        (void)cb->gnssPowerStatsCb(out);
    }

    static void onMeasurement(void* ctx, const GnssDataPod* d) {
        auto* hub = static_cast<SharedHub*>(ctx);
        if (!hub || !d) return;
        std::shared_ptr<IGnssMeasurementCallback> cb;
        {
            std::lock_guard<std::mutex> lk(hub->cb_mu);
            cb = hub->meas_cb;
        }
        if (!cb) return;
        GnssData out;
        out.clock.gnssClockFlags = d->clock_flags;
        out.clock.leapSecond = d->leap_second;
        out.clock.timeNs = d->time_ns;
        out.clock.fullBiasNs = d->full_bias_ns;
        out.clock.biasNs = d->bias_ns;
        out.clock.biasUncertaintyNs = d->bias_unc_ns;
        out.clock.driftNsps = d->drift_nsps;
        out.clock.driftUncertaintyNsps = d->drift_unc_nsps;
        out.clock.hwClockDiscontinuityCount = d->hw_clock_discontinuity_count;
        out.clock.referenceSignalTypeForIsb.constellation = GnssConstellationType::GPS;
        out.clock.referenceSignalTypeForIsb.carrierFrequencyHz = 1575420000.0;
        out.clock.referenceSignalTypeForIsb.codeType = GnssSignalType::CODE_TYPE_C;
        out.elapsedRealtime.flags = d->elapsed_realtime_flags;
        out.elapsedRealtime.timestampNs = d->elapsed_realtime_ns;
        out.elapsedRealtime.timeUncertaintyNs = d->elapsed_realtime_unc_ns;
        out.isFullTracking = d->is_full_tracking != 0;

        const size_t n = std::min<size_t>(d->measurement_count, YASVARA_GNSS_MAX_MEASUREMENTS);
        out.measurements.resize(n);
        for (size_t i = 0; i < n; ++i) {
            const auto& m = d->measurements[i];
            auto& dst = out.measurements[i];
            dst.flags = m.flags;
            dst.svid = m.svid;
            dst.signalType.constellation = static_cast<GnssConstellationType>(m.constellation);
            dst.signalType.carrierFrequencyHz = m.carrier_freq_hz;
            dst.signalType.codeType = GnssSignalType::CODE_TYPE_C;
            dst.state = m.state;
            dst.receivedSvTimeInNs = m.received_sv_time_ns;
            dst.receivedSvTimeUncertaintyInNs = m.received_sv_time_unc_ns;
            dst.antennaCN0DbHz = m.cn0_dbhz;
            dst.basebandCN0DbHz = m.baseband_cn0_dbhz;
            dst.pseudorangeRateMps = m.pseudorange_rate_mps;
            dst.pseudorangeRateUncertaintyMps = m.pseudorange_rate_unc_mps;
            dst.accumulatedDeltaRangeState = m.adr_state;
            dst.accumulatedDeltaRangeM = m.adr_m;
            dst.accumulatedDeltaRangeUncertaintyM = m.adr_unc_m;
            dst.multipathIndicator = static_cast<GnssMultipathIndicator>(m.multipath);
        }
        (void)cb->gnssMeasurementCb(out);
    }
};

class GnssConfigurationImpl final : public BnGnssConfiguration {
  public:
    explicit GnssConfigurationImpl(std::shared_ptr<SharedHub> hub) : hub_(std::move(hub)) {}

    ndk::ScopedAStatus setSuplVersion(int32_t version) override {
        yasvara_gnss_set_protocol_config(hub_->engine, 1, static_cast<uint32_t>(version));
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setSuplMode(int32_t mode) override {
        yasvara_gnss_set_protocol_config(hub_->engine, 2, static_cast<uint32_t>(mode));
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setLppProfile(int32_t lppProfile) override {
        yasvara_gnss_set_protocol_config(hub_->engine, 3, static_cast<uint32_t>(lppProfile));
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setGlonassPositioningProtocol(int32_t protocol) override {
        yasvara_gnss_set_protocol_config(hub_->engine, 4, static_cast<uint32_t>(protocol));
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setEmergencySuplPdn(bool /*enable*/) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setEsExtensionSec(int32_t sec) override {
        if (sec < 0) return ndk::ScopedAStatus::fromServiceSpecificError(1);
        yasvara_gnss_set_protocol_config(hub_->engine, 5, static_cast<uint32_t>(sec));
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setBlocklist(const std::vector<BlocklistedSource>& blocklist) override {
        std::vector<BlocklistedSourcePod> pods;
        pods.reserve(blocklist.size());
        for (const auto& s : blocklist) {
            pods.push_back(BlocklistedSourcePod{static_cast<int32_t>(s.constellation), s.svid});
        }
        yasvara_gnss_set_blocklist(hub_->engine, pods.empty() ? nullptr : pods.data(), pods.size());
        return ndk::ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<SharedHub> hub_;
};

class GnssPsdsImpl final : public BnGnssPsds {
  public:
    explicit GnssPsdsImpl(std::shared_ptr<SharedHub> hub) : hub_(std::move(hub)) {}

    ndk::ScopedAStatus setCallback(const std::shared_ptr<IGnssPsdsCallback>& callback) override {
        std::lock_guard<std::mutex> lk(hub_->cb_mu);
        hub_->psds_cb = callback;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus injectPsdsData(PsdsType /*psdsType*/,
                                      const std::vector<uint8_t>& psdsData) override {
        if (psdsData.empty()) return ndk::ScopedAStatus::fromServiceSpecificError(1);
        yasvara_gnss_inject_psds(hub_->engine, psdsData.data(), psdsData.size());
        return ndk::ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<SharedHub> hub_;
};

class AGnssImpl final : public BnAGnss {
  public:
    explicit AGnssImpl(std::shared_ptr<SharedHub> hub) : hub_(std::move(hub)) {}

    ndk::ScopedAStatus setCallback(const std::shared_ptr<IAGnssCallback>& callback) override {
        std::lock_guard<std::mutex> lk(hub_->cb_mu);
        hub_->agnss_cb = callback;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus dataConnClosed() override {
        yasvara_gnss_agnss_data_conn(hub_->engine, 2, 0, nullptr, 0);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus dataConnFailed() override {
        yasvara_gnss_agnss_data_conn(hub_->engine, 3, 0, nullptr, 0);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setServer(IAGnssCallback::AGnssType type, const std::string& hostname,
                                 int32_t port) override {
        if (hostname.empty() || port <= 0 || port > 65535) {
            return ndk::ScopedAStatus::fromServiceSpecificError(1);
        }
        yasvara_gnss_agnss_set_server(hub_->engine, static_cast<int32_t>(type), hostname.c_str(),
                                      port);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus dataConnOpen(int64_t networkHandle, const std::string& apn,
                                    ApnIpType apnIpType) override {
        yasvara_gnss_agnss_data_conn(hub_->engine, 1, networkHandle, apn.c_str(),
                                     static_cast<int32_t>(apnIpType));
        return ndk::ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<SharedHub> hub_;
};

class AGnssRilImpl final : public BnAGnssRil {
  public:
    explicit AGnssRilImpl(std::shared_ptr<SharedHub> hub) : hub_(std::move(hub)) {}

    ndk::ScopedAStatus setCallback(const std::shared_ptr<IAGnssRilCallback>& callback) override {
        std::lock_guard<std::mutex> lk(hub_->cb_mu);
        hub_->ril_cb = callback;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setRefLocation(const AGnssRefLocation& /*loc*/) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setSetId(SetIdType /*type*/, const std::string& /*setid*/) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus updateNetworkState(const NetworkAttributes& /*attributes*/) override {
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus injectNiSuplMessageData(const std::vector<uint8_t>& /*msgData*/,
                                               int32_t /*slotIndex*/) override {
        return ndk::ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<SharedHub> hub_;
};

class GnssPowerIndicationImpl final : public BnGnssPowerIndication {
  public:
    explicit GnssPowerIndicationImpl(std::shared_ptr<SharedHub> hub) : hub_(std::move(hub)) {}

    ndk::ScopedAStatus setCallback(
            const std::shared_ptr<IGnssPowerIndicationCallback>& callback) override {
        {
            std::lock_guard<std::mutex> lk(hub_->cb_mu);
            hub_->power_cb = callback;
        }
        if (callback) {
            GnssCapabilitiesPod caps{};
            if (yasvara_gnss_get_capabilities(hub_->engine, &caps) == 0) {
                (void)callback->setCapabilitiesCb(caps.power_capabilities_mask);
            }
        }
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus requestGnssPowerStats() override {
        yasvara_gnss_request_power_stats(hub_->engine);
        return ndk::ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<SharedHub> hub_;
};

class GnssMeasurementImpl final : public BnGnssMeasurementInterface {
  public:
    explicit GnssMeasurementImpl(std::shared_ptr<SharedHub> hub) : hub_(std::move(hub)) {}

    ndk::ScopedAStatus setCallback(const std::shared_ptr<IGnssMeasurementCallback>& callback,
                                   bool enableFullTracking,
                                   bool /*enableCorrVecOutputs*/) override {
        {
            std::lock_guard<std::mutex> lk(hub_->cb_mu);
            hub_->meas_cb = callback;
        }
        yasvara_gnss_set_measurement(hub_->engine, callback ? 1 : 0, enableFullTracking ? 1 : 0,
                                     1000);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus close() override {
        {
            std::lock_guard<std::mutex> lk(hub_->cb_mu);
            hub_->meas_cb.reset();
        }
        yasvara_gnss_set_measurement(hub_->engine, 0, 0, 1000);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setCallbackWithOptions(
            const std::shared_ptr<IGnssMeasurementCallback>& callback,
            const Options& options) override {
        {
            std::lock_guard<std::mutex> lk(hub_->cb_mu);
            hub_->meas_cb = callback;
        }
        yasvara_gnss_set_measurement(hub_->engine, callback ? 1 : 0,
                                     options.enableFullTracking ? 1 : 0, options.intervalMs);
        return ndk::ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<SharedHub> hub_;
};

class GnssDebugImpl final : public BnGnssDebug {
  public:
    explicit GnssDebugImpl(std::shared_ptr<SharedHub> hub) : hub_(std::move(hub)) {}

    ndk::ScopedAStatus getDebugData(DebugData* debugData) override {
        if (!debugData) return ndk::ScopedAStatus::fromServiceSpecificError(1);
        GnssDebugSnapshotPod snap{};
        yasvara_gnss_get_debug_snapshot(hub_->engine, &snap);
        debugData->position.valid = snap.has_position != 0;
        debugData->position.latitudeDegrees = snap.latitude_deg;
        debugData->position.longitudeDegrees = snap.longitude_deg;
        debugData->position.altitudeMeters = snap.altitude_m;
        debugData->position.speedMetersPerSec = snap.speed_mps;
        debugData->position.bearingDegrees = snap.bearing_deg;
        debugData->position.horizontalAccuracyMeters = snap.horizontal_accuracy_m;
        debugData->position.verticalAccuracyMeters = snap.vertical_accuracy_m;
        debugData->position.speedAccuracyMetersPerSecond = snap.speed_accuracy_mps;
        debugData->position.bearingAccuracyDegrees = snap.bearing_accuracy_deg;
        debugData->position.ageSeconds = snap.age_seconds;
        debugData->time.timeEstimateMs = snap.time_estimate_ms;
        debugData->time.timeUncertaintyNs = snap.time_uncertainty_ns;
        debugData->time.frequencyUncertaintyNsPerSec = snap.freq_uncertainty_nsps;
        debugData->satelliteDataArray.clear();
        return ndk::ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<SharedHub> hub_;
};

class GnssVisibilityControlImpl final : public BnGnssVisibilityControl {
  public:
    explicit GnssVisibilityControlImpl(std::shared_ptr<SharedHub> hub) : hub_(std::move(hub)) {}

    ndk::ScopedAStatus enableNfwLocationAccess(const std::vector<std::string>& proxyApps) override {
        std::vector<const char*> ptrs;
        ptrs.reserve(proxyApps.size());
        for (const auto& s : proxyApps) ptrs.push_back(s.c_str());
        yasvara_gnss_set_nfw_proxy_apps(hub_->engine, ptrs.empty() ? nullptr : ptrs.data(),
                                        ptrs.size());
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setCallback(
            const std::shared_ptr<IGnssVisibilityControlCallback>& callback) override {
        std::lock_guard<std::mutex> lk(hub_->cb_mu);
        hub_->vis_cb = callback;
        return ndk::ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<SharedHub> hub_;
};

class GnssAntennaInfoImpl final : public BnGnssAntennaInfo {
  public:
    explicit GnssAntennaInfoImpl(std::shared_ptr<SharedHub> hub) : hub_(std::move(hub)) {}

    ndk::ScopedAStatus setCallback(
            const std::shared_ptr<IGnssAntennaInfoCallback>& callback) override {
        std::lock_guard<std::mutex> lk(hub_->cb_mu);
        hub_->ant_cb = callback;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus close() override {
        std::lock_guard<std::mutex> lk(hub_->cb_mu);
        hub_->ant_cb.reset();
        return ndk::ScopedAStatus::ok();
    }

  private:
    std::shared_ptr<SharedHub> hub_;
};

class GnssService final : public BnGnss {
  public:
    explicit GnssService(std::shared_ptr<SharedHub> hub)
        : hub_(std::move(hub)),
          cfg_(ndk::SharedRefBase::make<GnssConfigurationImpl>(hub_)),
          psds_(ndk::SharedRefBase::make<GnssPsdsImpl>(hub_)),
          agnss_(ndk::SharedRefBase::make<AGnssImpl>(hub_)),
          agnss_ril_(ndk::SharedRefBase::make<AGnssRilImpl>(hub_)),
          power_(ndk::SharedRefBase::make<GnssPowerIndicationImpl>(hub_)),
          meas_(ndk::SharedRefBase::make<GnssMeasurementImpl>(hub_)),
          debug_(ndk::SharedRefBase::make<GnssDebugImpl>(hub_)),
          vis_(ndk::SharedRefBase::make<GnssVisibilityControlImpl>(hub_)),
          ant_(ndk::SharedRefBase::make<GnssAntennaInfoImpl>(hub_)) {}

    ndk::ScopedAStatus setCallback(const std::shared_ptr<IGnssCallback>& callback) override {
        if (!callback) return ndk::ScopedAStatus::fromServiceSpecificError(ERROR_INVALID_ARGUMENT);
        {
            std::lock_guard<std::mutex> lk(hub_->cb_mu);
            hub_->gnss_cb = callback;
        }
        GnssCapabilitiesPod caps{};
        if (yasvara_gnss_get_capabilities(hub_->engine, &caps) == 0) {
            (void)callback->gnssSetCapabilitiesCb(caps.capabilities_mask);
            IGnssCallback::GnssSystemInfo sys_info;
            sys_info.yearOfHw = caps.year_of_hw;
            sys_info.name = "Yasvara Rust GNSS HAL (SM8735 QMI LOC v02)";
            (void)callback->gnssSetSystemInfoCb(sys_info);
            std::vector<GnssSignalType> sigs;
            auto add_sig = [&](GnssConstellationType c, double hz, const char* code) {
                GnssSignalType s;
                s.constellation = c;
                s.carrierFrequencyHz = hz;
                s.codeType = code;
                sigs.push_back(std::move(s));
            };
            add_sig(GnssConstellationType::GPS, 1575420000.0, GnssSignalType::CODE_TYPE_C);
            add_sig(GnssConstellationType::GPS, 1176450000.0, GnssSignalType::CODE_TYPE_Q);
            add_sig(GnssConstellationType::GLONASS, 1602000000.0, GnssSignalType::CODE_TYPE_C);
            add_sig(GnssConstellationType::GALILEO, 1575420000.0, GnssSignalType::CODE_TYPE_C);
            add_sig(GnssConstellationType::GALILEO, 1176450000.0, GnssSignalType::CODE_TYPE_Q);
            add_sig(GnssConstellationType::BEIDOU, 1561098000.0, GnssSignalType::CODE_TYPE_I);
            add_sig(GnssConstellationType::BEIDOU, 1176450000.0, GnssSignalType::CODE_TYPE_P);
            add_sig(GnssConstellationType::QZSS, 1575420000.0, GnssSignalType::CODE_TYPE_C);
            add_sig(GnssConstellationType::IRNSS, 1176450000.0, GnssSignalType::CODE_TYPE_A);
            (void)callback->gnssSetSignalTypeCapabilitiesCb(sigs);
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus close() override {
        yasvara_gnss_stop(hub_->engine);
        std::lock_guard<std::mutex> lk(hub_->cb_mu);
        hub_->gnss_cb.reset();
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus start() override {
        yasvara_gnss_start(hub_->engine);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus stop() override {
        yasvara_gnss_stop(hub_->engine);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus injectTime(int64_t timeMs, int64_t /*timeReferenceMs*/,
                                  int32_t uncertaintyMs) override {
        yasvara_gnss_inject_time(hub_->engine, timeMs, uncertaintyMs);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus injectLocation(const GnssLocation& location) override {
        const GnssLocationPod pod = aidlToPodLocation(location);
        yasvara_gnss_inject_location(hub_->engine, &pod);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus injectBestLocation(const GnssLocation& location) override {
        const GnssLocationPod pod = aidlToPodLocation(location);
        yasvara_gnss_inject_location(hub_->engine, &pod);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus deleteAidingData(GnssAidingData aidingDataFlags) override {
        yasvara_gnss_delete_aiding_data(hub_->engine, static_cast<uint32_t>(aidingDataFlags));
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus setPositionMode(const PositionModeOptions& options) override {
        GnssPositionModePod pm{};
        pm.mode = static_cast<int32_t>(options.mode);
        pm.recurrence = static_cast<int32_t>(options.recurrence);
        pm.min_interval_ms = options.minIntervalMs;
        pm.preferred_accuracy_m = options.preferredAccuracyMeters;
        pm.preferred_time_ms = options.preferredTimeMs;
        pm.low_power_mode = options.lowPowerMode ? 1 : 0;
        yasvara_gnss_set_position_mode(hub_->engine, &pm);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus startSvStatus() override {
        yasvara_gnss_set_sv_status(hub_->engine, 1);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus stopSvStatus() override {
        yasvara_gnss_set_sv_status(hub_->engine, 0);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus startNmea() override {
        yasvara_gnss_set_nmea(hub_->engine, 1);
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus stopNmea() override {
        yasvara_gnss_set_nmea(hub_->engine, 0);
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus getExtensionPsds(std::shared_ptr<IGnssPsds>* out) override {
        *out = psds_;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus getExtensionGnssConfiguration(
            std::shared_ptr<IGnssConfiguration>* out) override {
        *out = cfg_;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus getExtensionGnssMeasurement(
            std::shared_ptr<IGnssMeasurementInterface>* out) override {
        *out = meas_;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus getExtensionGnssPowerIndication(
            std::shared_ptr<IGnssPowerIndication>* out) override {
        *out = power_;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus getExtensionGnssBatching(std::shared_ptr<IGnssBatching>* out) override {
        *out = nullptr;
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }
    ndk::ScopedAStatus getExtensionGnssGeofence(std::shared_ptr<IGnssGeofence>* out) override {
        *out = nullptr;
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }
    ndk::ScopedAStatus getExtensionGnssNavigationMessage(
            std::shared_ptr<IGnssNavigationMessageInterface>* out) override {
        *out = nullptr;
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }
    ndk::ScopedAStatus getExtensionAGnss(std::shared_ptr<IAGnss>* out) override {
        *out = agnss_;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus getExtensionAGnssRil(std::shared_ptr<IAGnssRil>* out) override {
        *out = agnss_ril_;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus getExtensionGnssDebug(std::shared_ptr<IGnssDebug>* out) override {
        *out = debug_;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus getExtensionGnssVisibilityControl(
            std::shared_ptr<IGnssVisibilityControl>* out) override {
        *out = vis_;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus getExtensionGnssAntennaInfo(
            std::shared_ptr<IGnssAntennaInfo>* out) override {
        *out = ant_;
        return ndk::ScopedAStatus::ok();
    }
    ndk::ScopedAStatus getExtensionMeasurementCorrections(
            std::shared_ptr<IMeasurementCorrectionsInterface>* out) override {
        *out = nullptr;
        return ndk::ScopedAStatus::fromExceptionCode(EX_UNSUPPORTED_OPERATION);
    }

  private:
    std::shared_ptr<SharedHub> hub_;
    std::shared_ptr<GnssConfigurationImpl> cfg_;
    std::shared_ptr<GnssPsdsImpl> psds_;
    std::shared_ptr<AGnssImpl> agnss_;
    std::shared_ptr<AGnssRilImpl> agnss_ril_;
    std::shared_ptr<GnssPowerIndicationImpl> power_;
    std::shared_ptr<GnssMeasurementImpl> meas_;
    std::shared_ptr<GnssDebugImpl> debug_;
    std::shared_ptr<GnssVisibilityControlImpl> vis_;
    std::shared_ptr<GnssAntennaInfoImpl> ant_;
};

static bool verifyAbiSizes() {
    std::array<size_t, YASVARA_GNSS_ABI_LAYOUT_COUNT> rs{};
    if (yasvara_gnss_abi_sizes(rs.data(), rs.size()) != 0) return false;
    const std::array<size_t, YASVARA_GNSS_ABI_LAYOUT_COUNT> cpp = {
            sizeof(GnssLocationPod),      alignof(GnssLocationPod),
            sizeof(GnssSvInfoPod),        alignof(GnssSvInfoPod),
            sizeof(GnssSvListPod),        alignof(GnssSvListPod),
            sizeof(GnssCapabilitiesPod),  alignof(GnssCapabilitiesPod),
            sizeof(GnssPowerStatsPod),    alignof(GnssPowerStatsPod),
            sizeof(GnssMeasurementPod),   alignof(GnssMeasurementPod),
            sizeof(GnssDataPod),          alignof(GnssDataPod),
            sizeof(GnssDebugSnapshotPod), alignof(GnssDebugSnapshotPod),
            sizeof(GnssPositionModePod),  alignof(GnssPositionModePod),
            sizeof(BlocklistedSourcePod), alignof(BlocklistedSourcePod),
    };
    return rs == cpp;
}

}  // namespace yasvara::gnss

int main() {
    if (!yasvara::gnss::verifyAbiSizes()) {
        ALOGE("Rust/C++ FFI ABI layout mismatch — aborting");
        return 1;
    }

    auto hub = std::make_shared<yasvara::gnss::SharedHub>();
    hub->engine = yasvara_gnss_create("/vendor/etc/gps.conf");
    if (!hub->engine) {
        ALOGE("yasvara_gnss_create failed");
        return 1;
    }

    GnssCallbacksC cbs{};
    cbs.ctx = hub.get();
    cbs.on_location = &yasvara::gnss::SharedHub::onLocation;
    cbs.on_status = &yasvara::gnss::SharedHub::onStatus;
    cbs.on_sv_status = &yasvara::gnss::SharedHub::onSvStatus;
    cbs.on_nmea = &yasvara::gnss::SharedHub::onNmea;
    cbs.on_request_time = &yasvara::gnss::SharedHub::onRequestTime;
    cbs.on_request_location = &yasvara::gnss::SharedHub::onRequestLocation;
    cbs.on_psds_download_req = &yasvara::gnss::SharedHub::onPsdsDownloadReq;
    cbs.on_agnss_status = &yasvara::gnss::SharedHub::onAGnssStatus;
    cbs.on_power_stats = &yasvara::gnss::SharedHub::onPowerStats;
    cbs.on_measurement = &yasvara::gnss::SharedHub::onMeasurement;
    yasvara_gnss_set_callbacks(hub->engine, &cbs);

    ABinderProcess_setThreadPoolMaxThreadCount(2);
    ABinderProcess_startThreadPool();

    auto service = ndk::SharedRefBase::make<yasvara::gnss::GnssService>(hub);
    const std::string instance = std::string(yasvara::gnss::GnssService::descriptor) + "/default";
    const binder_status_t status =
            AServiceManager_addService(service->asBinder().get(), instance.c_str());
    if (status != STATUS_OK) {
        ALOGE("AServiceManager_addService(%s) failed: %d", instance.c_str(), status);
        yasvara_gnss_destroy(hub->engine);
        return 1;
    }

    ALOGI("Yasvara Rust GNSS AIDL V4 HAL registered (%s)", instance.c_str());
    ABinderProcess_joinThreadPool();
    yasvara_gnss_destroy(hub->engine);
    return 0;
}
