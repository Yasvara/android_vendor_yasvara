// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// C/C++ FFI header for `libyasvara_gnss_rs` (Spec 0 ABI-locked POD contract).

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define YASVARA_GNSS_MAX_SVS 64
#define YASVARA_GNSS_MAX_MEASUREMENTS 32
#define YASVARA_GNSS_ABI_LAYOUT_COUNT 20

typedef struct YasvaraGnssEngine YasvaraGnssEngine;

typedef struct GnssLocationPod {
    int32_t gnss_location_flags;
    int32_t elapsed_realtime_flags;
    double latitude_deg;
    double longitude_deg;
    double altitude_m;
    double speed_mps;
    double bearing_deg;
    double horizontal_accuracy_m;
    double vertical_accuracy_m;
    double speed_accuracy_mps;
    double bearing_accuracy_deg;
    int64_t timestamp_ms;
    int64_t elapsed_realtime_ns;
    double elapsed_realtime_unc_ns;
} GnssLocationPod;

typedef struct GnssSvInfoPod {
    int32_t svid;
    int32_t constellation;
    float cn0_dbhz;
    float baseband_cn0_dbhz;
    float elevation_deg;
    float azimuth_deg;
    int64_t carrier_freq_hz;
    int32_t sv_flags;
    int32_t _pad;
} GnssSvInfoPod;

typedef struct GnssSvListPod {
    uint32_t count;
    uint32_t used_in_fix_count;
    uint32_t constellation_mask;
    uint32_t _pad;
    float mean_cn0_dbhz;
    float max_cn0_dbhz;
    GnssSvInfoPod svs[YASVARA_GNSS_MAX_SVS];
} GnssSvListPod;

typedef struct GnssCapabilitiesPod {
    int32_t capabilities_mask;
    int32_t year_of_hw;
    int32_t power_capabilities_mask;
    int32_t _pad;
} GnssCapabilitiesPod;

typedef struct GnssPowerStatsPod {
    int32_t elapsed_realtime_flags;
    int32_t _pad;
    int64_t elapsed_realtime_ns;
    double elapsed_realtime_unc_ns;
    double total_energy_mj;
    double singleband_tracking_mj;
    double multiband_tracking_mj;
    double singleband_acquisition_mj;
    double multiband_acquisition_mj;
} GnssPowerStatsPod;

typedef struct GnssMeasurementPod {
    int32_t flags;
    int32_t svid;
    int32_t constellation;
    int32_t state;
    int32_t adr_state;
    int32_t multipath;
    int64_t received_sv_time_ns;
    int64_t received_sv_time_unc_ns;
    double carrier_freq_hz;
    double cn0_dbhz;
    double baseband_cn0_dbhz;
    double pseudorange_rate_mps;
    double pseudorange_rate_unc_mps;
    double adr_m;
    double adr_unc_m;
} GnssMeasurementPod;

typedef struct GnssDataPod {
    int32_t clock_flags;
    int32_t leap_second;
    int32_t hw_clock_discontinuity_count;
    int32_t elapsed_realtime_flags;
    int64_t time_ns;
    int64_t full_bias_ns;
    double bias_ns;
    double bias_unc_ns;
    double drift_nsps;
    double drift_unc_nsps;
    int64_t elapsed_realtime_ns;
    double elapsed_realtime_unc_ns;
    uint8_t is_full_tracking;
    uint8_t _pad[3];
    uint32_t measurement_count;
    GnssMeasurementPod measurements[YASVARA_GNSS_MAX_MEASUREMENTS];
} GnssDataPod;

typedef struct GnssDebugSnapshotPod {
    uint8_t has_position;
    uint8_t _pad0[3];
    uint32_t sv_count;
    double latitude_deg;
    double longitude_deg;
    float altitude_m;
    float speed_mps;
    float bearing_deg;
    float age_seconds;
    double horizontal_accuracy_m;
    double vertical_accuracy_m;
    double speed_accuracy_mps;
    double bearing_accuracy_deg;
    int64_t time_estimate_ms;
    float time_uncertainty_ns;
    float freq_uncertainty_nsps;
} GnssDebugSnapshotPod;

typedef struct GnssPositionModePod {
    int32_t mode;
    int32_t recurrence;
    int32_t min_interval_ms;
    int32_t preferred_accuracy_m;
    int32_t preferred_time_ms;
    uint8_t low_power_mode;
    uint8_t _pad[3];
} GnssPositionModePod;

typedef struct BlocklistedSourcePod {
    int32_t constellation;
    int32_t svid;
} BlocklistedSourcePod;

typedef struct GnssCallbacksC {
    void* ctx;
    void (*on_location)(void* ctx, const GnssLocationPod* loc);
    void (*on_status)(void* ctx, int32_t status);
    void (*on_sv_status)(void* ctx, const GnssSvListPod* sv_list);
    void (*on_nmea)(void* ctx, int64_t timestamp_ms, const uint8_t* nmea, size_t len);
    void (*on_request_time)(void* ctx);
    void (*on_request_location)(void* ctx, uint8_t independent_from_gnss, uint8_t is_user_emergency);
    void (*on_psds_download_req)(void* ctx, int32_t psds_type);
    void (*on_agnss_status)(void* ctx, int32_t agnss_type, int32_t status);
    void (*on_power_stats)(void* ctx, const GnssPowerStatsPod* stats);
    void (*on_measurement)(void* ctx, const GnssDataPod* data);
} GnssCallbacksC;

int32_t yasvara_gnss_abi_sizes(size_t* out, size_t count);
YasvaraGnssEngine* yasvara_gnss_create(const char* gps_conf_path);
void yasvara_gnss_destroy(YasvaraGnssEngine* engine);
int32_t yasvara_gnss_set_callbacks(YasvaraGnssEngine* engine, const GnssCallbacksC* cbs);
int32_t yasvara_gnss_get_capabilities(const YasvaraGnssEngine* engine, GnssCapabilitiesPod* out);
int32_t yasvara_gnss_start(YasvaraGnssEngine* engine);
int32_t yasvara_gnss_stop(YasvaraGnssEngine* engine);
int32_t yasvara_gnss_set_position_mode(YasvaraGnssEngine* engine, const GnssPositionModePod* mode);
int32_t yasvara_gnss_set_sv_status(YasvaraGnssEngine* engine, uint8_t enable);
int32_t yasvara_gnss_set_nmea(YasvaraGnssEngine* engine, uint8_t enable);
int32_t yasvara_gnss_inject_time(YasvaraGnssEngine* engine, int64_t time_ms, int32_t uncertainty_ms);
int32_t yasvara_gnss_inject_location(YasvaraGnssEngine* engine, const GnssLocationPod* loc);
int32_t yasvara_gnss_delete_aiding_data(YasvaraGnssEngine* engine, uint32_t aiding_flags);
int32_t yasvara_gnss_inject_psds(YasvaraGnssEngine* engine, const uint8_t* data, size_t len);
int32_t yasvara_gnss_agnss_set_server(YasvaraGnssEngine* engine, int32_t agnss_type,
                                      const char* hostname, int32_t port);
int32_t yasvara_gnss_agnss_data_conn(YasvaraGnssEngine* engine, int32_t state,
                                     int64_t network_handle, const char* apn, int32_t apn_ip_type);
int32_t yasvara_gnss_set_protocol_config(YasvaraGnssEngine* engine, int32_t key, uint32_t value);
int32_t yasvara_gnss_set_blocklist(YasvaraGnssEngine* engine, const BlocklistedSourcePod* items,
                                   size_t count);
int32_t yasvara_gnss_request_power_stats(YasvaraGnssEngine* engine);
int32_t yasvara_gnss_set_measurement(YasvaraGnssEngine* engine, uint8_t enable,
                                     uint8_t full_tracking, int32_t interval_ms);
int32_t yasvara_gnss_get_debug_snapshot(const YasvaraGnssEngine* engine, GnssDebugSnapshotPod* out);
int32_t yasvara_gnss_set_nfw_proxy_apps(YasvaraGnssEngine* engine, const char* const* apps,
                                        size_t count);

#ifdef __cplusplus
}  // extern "C"

static_assert(sizeof(GnssLocationPod) == 104, "GnssLocationPod size mismatch");
static_assert(sizeof(GnssSvInfoPod) == 40, "GnssSvInfoPod size mismatch");
static_assert(sizeof(GnssSvListPod) == 2584, "GnssSvListPod size mismatch");
static_assert(sizeof(GnssCapabilitiesPod) == 16, "GnssCapabilitiesPod size mismatch");
static_assert(sizeof(GnssPowerStatsPod) == 64, "GnssPowerStatsPod size mismatch");
static_assert(sizeof(GnssMeasurementPod) == 96, "GnssMeasurementPod size mismatch");
static_assert(sizeof(GnssDataPod) == 3160, "GnssDataPod size mismatch");
static_assert(sizeof(GnssDebugSnapshotPod) == 88, "GnssDebugSnapshotPod size mismatch");
static_assert(sizeof(GnssPositionModePod) == 24, "GnssPositionModePod size mismatch");
static_assert(sizeof(BlocklistedSourcePod) == 8, "BlocklistedSourcePod size mismatch");
#endif
