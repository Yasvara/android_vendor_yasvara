// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Spec 0 Rust GNSS AIDL V4 HAL Core for Snapdragon 8s Gen 4 (`onyx`, SM8735).
//!
//! Architecture:
//! - [`qmi_loc`]: Zero-copy QMI LOC v02 (Service ID `0x10`, IDL v2) wire encoder/decoder,
//!   verified directly against SM8735 `libloc_api_v02.so` IDL tables.
//! - [`qrtr_client`]: Non-blocking `AF_QIPCRTR` epoll worker thread with automatic modem SSR
//!   recovery via QRTR control packets (zero `remoteproc/state` sysfs polling -> zero boot AVCs).
//! - [`simd_gnss`]: ARMv9-a (`cortex-a720`) NEON 128-bit accelerated NMEA checksum/delimiter
//!   scanning, batch SV C/N0 + elevation statistics, WGS-84 ECEF, and Doppler/RSS math (zero SVE).
//! - [`state`]: Session state machine, single-pass `gps.conf` parser, and flat `#[repr(C)]` PODs.
//! - [`ffi`]: Pure C ABI boundary (`yasvara_gnss_*`) consumed by the thin C++ AIDL V4 shim.

pub mod ffi;
pub mod qmi_loc;
pub mod qrtr_client;
pub mod simd_gnss;
pub mod state;

#[cfg(test)]
mod tests {
    use core::mem::{align_of, size_of};

    use crate::ffi::{yasvara_gnss_abi_sizes, GNSS_ABI_LAYOUT_COUNT};
    use crate::qmi_loc::*;
    use crate::qrtr_client::{QrtrCtrlPkt, QRTR_TYPE_NEW_LOOKUP, QRTR_TYPE_NEW_SERVER};
    use crate::simd_gnss::*;
    use crate::state::*;

    #[test]
    fn test_abi_pod_layout_parity() {
        let mut sizes = [0usize; GNSS_ABI_LAYOUT_COUNT];
        // SAFETY: `sizes` has exact capacity `GNSS_ABI_LAYOUT_COUNT`.
        let rc = unsafe { yasvara_gnss_abi_sizes(sizes.as_mut_ptr(), sizes.len()) };
        assert_eq!(rc, 0);

        // Lock exact sizes against `rust/include/yasvara_gnss_ffi.h` static_asserts.
        assert_eq!(sizes[0], 104, "GnssLocationPod size");
        assert_eq!(sizes[1], 8, "GnssLocationPod align");
        assert_eq!(sizes[2], 40, "GnssSvInfoPod size");
        assert_eq!(sizes[3], 8, "GnssSvInfoPod align");
        assert_eq!(sizes[4], 2584, "GnssSvListPod size");
        assert_eq!(sizes[5], 8, "GnssSvListPod align");
        assert_eq!(sizes[6], 16, "GnssCapabilitiesPod size");
        assert_eq!(sizes[7], 4, "GnssCapabilitiesPod align");
        assert_eq!(sizes[8], 64, "GnssPowerStatsPod size");
        assert_eq!(sizes[9], 8, "GnssPowerStatsPod align");
        assert_eq!(sizes[10], 96, "GnssMeasurementPod size");
        assert_eq!(sizes[11], 8, "GnssMeasurementPod align");
        assert_eq!(sizes[12], 3160, "GnssDataPod size");
        assert_eq!(sizes[13], 8, "GnssDataPod align");
        assert_eq!(sizes[14], 88, "GnssDebugSnapshotPod size");
        assert_eq!(sizes[15], 8, "GnssDebugSnapshotPod align");
        assert_eq!(sizes[16], 24, "GnssPositionModePod size");
        assert_eq!(sizes[17], 4, "GnssPositionModePod align");
        assert_eq!(sizes[18], 8, "BlocklistedSourcePod size");
        assert_eq!(sizes[19], 4, "BlocklistedSourcePod align");

        // Null / short buffer rejection
        // SAFETY: intentionally testing null-pointer rejection.
        assert_eq!(unsafe { yasvara_gnss_abi_sizes(core::ptr::null_mut(), 20) }, -1);
        // SAFETY: intentionally testing short-length rejection.
        assert_eq!(unsafe { yasvara_gnss_abi_sizes(sizes.as_mut_ptr(), 4) }, -1);
        assert_eq!(size_of::<GnssLocationPod>(), sizes[0]);
        assert_eq!(align_of::<GnssLocationPod>(), sizes[1]);
    }

    #[test]
    fn test_qmi_loc_request_golden_vectors() {
        let mut buf = [0u8; 256];

        // 1. REG_EVENTS (0x0021)
        let mask = QMI_LOC_EVENT_MASK_POSITION_REPORT
            | QMI_LOC_EVENT_MASK_GNSS_SV_INFO
            | QMI_LOC_EVENT_MASK_NMEA;
        let n = encode_reg_events(&mut buf, 0x0042, mask).unwrap();
        let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(hdr.ctl_flag, QMI_CTL_REQ);
        assert_eq!(hdr.txn_id, 0x0042);
        assert_eq!(hdr.msg_id, QMI_LOC_REG_EVENTS_REQ_V02);
        assert_eq!(hdr.msg_len, 11);
        assert_eq!(find_tlv(payload, 0x01), Some(mask.to_le_bytes().as_slice()));

        // 2. START (0x0022) & STOP (0x0023)
        let sp = StartParams {
            session_id: 7,
            recurrence: QMI_LOC_FIX_RECURRENCE_PERIODIC,
            accuracy_level: QMI_LOC_ACCURACY_HIGH,
            intermediate_report: QMI_LOC_INTERMEDIATE_REPORT_OFF,
            min_interval_ms: 1000,
            low_power_mode: true,
        };
        let n = encode_start(&mut buf, 10, &sp).unwrap();
        let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(hdr.msg_id, QMI_LOC_START_REQ_V02);
        assert_eq!(find_tlv(payload, 0x01), Some(&[7u8][..]));
        assert_eq!(find_tlv(payload, 0x10), Some(&1u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(payload, 0x11), Some(&3u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(payload, 0x12), Some(&2u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(payload, 0x13), Some(&1000u32.to_le_bytes()[..]));
        assert_eq!(find_tlv(payload, 0x19), Some(&[1u8][..]));

        let n = encode_stop(&mut buf, 11, 7).unwrap();
        let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(hdr.msg_id, QMI_LOC_STOP_REQ_V02);
        assert_eq!(find_tlv(payload, 0x01), Some(&[7u8][..]));

        // 3. INJECT_UTC_TIME (0x0038), DELETE_ASSIST_DATA (0x0044), SET_OPERATION_MODE (0x004A)
        let n = encode_inject_utc_time(&mut buf, 12, 1_765_000_000_000, 15).unwrap();
        let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(hdr.msg_id, QMI_LOC_INJECT_UTC_TIME_REQ_V02);
        assert_eq!(
            find_tlv(payload, 0x01),
            Some(&1_765_000_000_000u64.to_le_bytes()[..])
        );
        assert_eq!(find_tlv(payload, 0x02), Some(&15u32.to_le_bytes()[..]));

        let n = encode_delete_assist_data(&mut buf, 13, 0xFFFF).unwrap();
        let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(hdr.msg_id, QMI_LOC_DELETE_ASSIST_DATA_REQ_V02);
        assert_eq!(find_tlv(payload, 0x01), Some(&[1u8][..]));

        let n = encode_delete_assist_data(&mut buf, 14, 0x8003).unwrap();
        let (_, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(find_tlv(payload, 0x01), Some(&[0u8][..]));
        assert_eq!(find_tlv(payload, 0x11), Some(&0x0003u64.to_le_bytes()[..]));
        assert_eq!(
            find_tlv(payload, 0x12),
            Some(&0xFFFF_FFFFu32.to_le_bytes()[..])
        );

        let n = encode_set_operation_mode(&mut buf, 15, QMI_LOC_OPER_MODE_MSB).unwrap();
        let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(hdr.msg_id, QMI_LOC_SET_OPERATION_MODE_REQ_V02);
        assert_eq!(find_tlv(payload, 0x01), Some(&2u32.to_le_bytes()[..]));

        // 4. SET_NMEA_TYPES (0x003E), SET_SERVER (0x0042), GET_ENGINE_LOCK (0x003B), ENERGY (0x00CC)
        let n = encode_set_nmea_types(&mut buf, 16, QMI_LOC_NMEA_MASK_GGA | QMI_LOC_NMEA_MASK_RMC)
            .unwrap();
        let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(hdr.msg_id, QMI_LOC_SET_NMEA_TYPES_REQ_V02);
        assert_eq!(find_tlv(payload, 0x01), Some(&3u32.to_le_bytes()[..]));

        let n = encode_set_server(
            &mut buf,
            17,
            QMI_LOC_SERVER_TYPE_UMTS_SLP,
            "supl.google.com:7275",
        )
        .unwrap();
        let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(hdr.msg_id, QMI_LOC_SET_SERVER_REQ_V02);
        assert_eq!(find_tlv(payload, 0x12), Some(&b"supl.google.com:7275"[..]));

        let n = encode_get_engine_lock(&mut buf, 18).unwrap();
        let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(hdr.msg_id, QMI_LOC_GET_ENGINE_LOCK_REQ_V02);
        assert_eq!(find_tlv(payload, 0x10), Some(&3u32.to_le_bytes()[..]));

        let n = encode_query_gnss_energy_consumed(&mut buf, 19).unwrap();
        let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(hdr.msg_id, QMI_LOC_QUERY_GNSS_ENERGY_CONSUMED_REQ_V02);
        assert!(payload.is_empty());

        // 5. XTRA3 chunk (0x00A7)
        let mut xbuf = [0u8; 1200];
        let chunk = [0xABu8; 128];
        let n = encode_inject_orbits_chunk(&mut xbuf, 20, true, 512, 4, 1, &chunk, 0).unwrap();
        let (hdr, payload) = QmiHeader::decode(&xbuf[..n]).unwrap();
        assert_eq!(hdr.msg_id, QMI_LOC_INJECT_XTRA_DATA_REQ_V02);
        let tlv04 = find_tlv(payload, 0x04).unwrap();
        assert_eq!(tlv04.len(), 2 + 128);
        assert_eq!(u16::from_le_bytes([tlv04[0], tlv04[1]]), 128);
        assert_eq!(&tlv04[2..], &chunk);
    }

    #[test]
    fn test_qmi_loc_position_sv_nmea_measurement_decoders() {
        // 1. Position Report IND (0x0024)
        let mut buf = [0u8; 512];
        let mut w =
            QmiWriter::new(&mut buf, QMI_CTL_IND, 0, QMI_LOC_EVENT_POSITION_REPORT_IND_V02).unwrap();
        assert!(w.put_u32(0x01, QMI_LOC_SESS_STATUS_SUCCESS));
        assert!(w.put_u8(0x02, 1));
        assert!(w.put_f64(0x10, -6.2088));
        assert!(w.put_f64(0x11, 106.8456));
        assert!(w.put_f32(0x12, 3.5));
        assert!(w.put_f32(0x18, 1.25));
        assert!(w.put_f32(0x1A, 42.0));
        assert!(w.put_f32(0x20, 270.5));
        assert!(w.put_u64(0x25, 1_765_000_000_123));
        let n = w.finish();
        let (_, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        let pos = decode_position_report_ind(payload).unwrap();
        assert!(pos.has_lat_lon);
        assert!((pos.latitude_deg - (-6.2088)).abs() < 1e-6);
        assert!((pos.longitude_deg - 106.8456).abs() < 1e-6);
        assert!((pos.hor_unc_circular_m - 3.5).abs() < 1e-5);
        assert!((pos.altitude_ellipsoid_m - 42.0).abs() < 1e-5);
        assert_eq!(pos.timestamp_utc_ms, 1_765_000_000_123);

        // 2. SV Info IND (0x0025) with 2 extended SVs (GPS 12 + Galileo 305 -> svid 5)
        let mut sv_tlv = [0u8; 1 + 2 * QMI_LOC_SV_INFO_EXT_WIRE_BYTES];
        sv_tlv[0] = 2;
        let fill_sv = |dst: &mut [u8], sys: u32, svid: u16, elev: f32, azim: f32, snr: f32| {
            dst[0..4].copy_from_slice(&0x1Fu32.to_le_bytes()); // valid_mask
            dst[4..8].copy_from_slice(&sys.to_le_bytes());
            dst[8..10].copy_from_slice(&svid.to_le_bytes());
            dst[10] = 1; // health
            dst[11..15].copy_from_slice(&3u32.to_le_bytes()); // TRACK
            dst[15] = 0x03; // ephem + alm
            dst[16..20].copy_from_slice(&elev.to_le_bytes());
            dst[20..24].copy_from_slice(&azim.to_le_bytes());
            dst[24..28].copy_from_slice(&snr.to_le_bytes());
            dst[28] = 0;
        };
        fill_sv(&mut sv_tlv[1..30], QMI_LOC_SV_SYSTEM_GPS, 12, 55.0, 120.0, 38.5);
        fill_sv(&mut sv_tlv[30..59], QMI_LOC_SV_SYSTEM_GALILEO, 305, 32.0, 240.0, 34.0);

        let mut sig_tlv = [0u8; 1 + 16];
        sig_tlv[0] = 2;
        sig_tlv[1..9].copy_from_slice(&(1u64 << 2).to_le_bytes()); // GPS L5
        sig_tlv[9..17].copy_from_slice(&(1u64 << 9).to_le_bytes()); // GAL E1

        let mut w =
            QmiWriter::new(&mut buf, QMI_CTL_IND, 0, QMI_LOC_EVENT_GNSS_SV_INFO_IND_V02).unwrap();
        assert!(w.put_u8(0x01, 0));
        assert!(w.put_tlv(0x11, &sv_tlv));
        assert!(w.put_tlv(0x12, &sig_tlv));
        let n = w.finish();
        let (_, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        let svs = decode_gnss_sv_info_ind(payload).unwrap();
        assert_eq!(svs.count, 2);
        assert_eq!(svs.svs[0].constellation, ANDROID_CONSTELLATION_GPS);
        assert_eq!(svs.svs[0].android_svid, 12);
        assert_eq!(svs.svs[0].carrier_freq_hz, 1_176_450_000);
        assert_eq!(svs.svs[1].constellation, ANDROID_CONSTELLATION_GALILEO);
        assert_eq!(svs.svs[1].android_svid, 5);
        assert_eq!(svs.svs[1].carrier_freq_hz, 1_575_420_000);

        // 3. NMEA IND (0x0026)
        let sentence = "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47";
        let mut w =
            QmiWriter::new(&mut buf, QMI_CTL_IND, 0, QMI_LOC_EVENT_NMEA_IND_V02).unwrap();
        assert!(w.put_tlv(0x01, sentence.as_bytes()));
        let n = w.finish();
        let (_, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        assert_eq!(decode_nmea_ind(payload), Some(sentence));

        // 4. Measurement Report IND (0x0086)
        let mut meas_blob = [0u8; 1 + QMI_LOC_SV_MEAS_WIRE_BYTES];
        meas_blob[0] = 1;
        meas_blob[1..3].copy_from_slice(&14u16.to_le_bytes()); // GPS svid 14
        meas_blob[4..8].copy_from_slice(&0x0Fu32.to_le_bytes()); // code+bit+subframe+tow
        meas_blob[8..10].copy_from_slice(&415u16.to_le_bytes()); // 41.5 dB-Hz
        meas_blob[36..40].copy_from_slice(&123_456u32.to_le_bytes()); // svTimeMs
        meas_blob[48..52].copy_from_slice(&(-50.0f32).to_le_bytes()); // doppler mps

        let mut w = QmiWriter::new(
            &mut buf,
            QMI_CTL_IND,
            0,
            QMI_LOC_EVENT_GNSS_MEASUREMENT_REPORT_IND_V02,
        )
        .unwrap();
        assert!(w.put_u8(0x01, 1));
        assert!(w.put_u8(0x02, 1));
        assert!(w.put_u32(0x03, 0)); // GPS
        assert!(w.put_tlv(0x1B, &meas_blob));
        let n = w.finish();
        let (_, payload) = QmiHeader::decode(&buf[..n]).unwrap();
        let mr = decode_gnss_measurement_report_ind(payload).unwrap();
        assert_eq!(mr.count, 1);
        assert_eq!(mr.items[0].svid, 14);
        assert_eq!(mr.items[0].constellation, ANDROID_CONSTELLATION_GPS);
        assert!((mr.items[0].cn0_dbhz - 41.5).abs() < 1e-6);
        assert!((mr.items[0].pseudorange_rate_mps - 50.0).abs() < 1e-4);
    }

    #[test]
    fn test_malformed_and_fuzz_tlv_inputs_never_panic() {
        // Truncated QMI headers
        for len in 0..7 {
            let short = vec![0xAAu8; len];
            assert!(QmiHeader::decode(&short).is_none());
        }
        // Header claims payload longer than buffer
        let over = [0x04, 0, 0, 0x24, 0x00, 0xFF, 0x7F, 1, 2, 3];
        assert!(QmiHeader::decode(&over).is_none());

        // Malformed TLV lengths & fuzz sweep across all decoders
        let mut lcg: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut fuzz_buf = [0u8; 256];
        for iter in 0..250 {
            let sz = (iter % 200) + 1;
            for b in &mut fuzz_buf[..sz] {
                lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *b = (lcg >> 32) as u8;
            }
            let slice = &fuzz_buf[..sz];
            let _ = QmiTlvIter::new(slice).count();
            let _ = read_result_tlv(slice);
            let _ = decode_position_report_ind(slice);
            let _ = decode_gnss_sv_info_ind(slice);
            let _ = decode_nmea_ind(slice);
            let _ = decode_engine_state_ind(slice);
            let _ = decode_fix_session_state_ind(slice);
            let _ = decode_loc_server_conn_req_ind(slice);
            let _ = decode_get_engine_lock_ind(slice);
            let _ = decode_energy_consumed_ind(slice);
            let _ = decode_gnss_measurement_report_ind(slice);
            let _ = nmea_validate_sentence(slice);
        }
    }

    #[test]
    fn test_simd_neon_vs_scalar_parity_nmea_sv_math() {
        // 1. NMEA XOR checksum & delimiter scan across 0..128 bytes
        let mut data = [0u8; 128];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 37 + 13) & 0x7F) as u8;
        }
        for len in 0..=128 {
            assert_eq!(
                nmea_checksum_xor_neon(&data[..len]),
                nmea_checksum_xor_scalar(&data[..len]),
                "XOR mismatch at len={len}"
            );
        }

        let valid_nmea = b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47\r\n";
        assert_eq!(
            nmea_find_delimiters_neon(valid_nmea),
            nmea_find_delimiters_scalar(valid_nmea)
        );
        assert_eq!(
            nmea_validate_sentence(valid_nmea),
            Some(&b"GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,"[..])
        );
        let bad_nmea = b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*48\r\n";
        assert!(nmea_validate_sentence(bad_nmea).is_none());

        let mut formatted = [0u8; 128];
        let body = b"GNRMC,083559.00,A,4717.11437,N,00833.91522,E,0.004,77.52,091202,,,A";
        let flen = nmea_format_with_checksum(body, &mut formatted).unwrap();
        assert_eq!(nmea_validate_sentence(&formatted[..flen]), Some(&body[..]));

        // 2. Batch SV processing parity (including non-multiple-of-4 tails: 1, 7, 19, 64)
        for count in [0usize, 1, 3, 4, 7, 19, 64] {
            let mut batch = SvBatchSoa {
                count,
                ..Default::default()
            };
            for i in 0..count {
                batch.cn0_dbhz[i] = 12.0 + ((i * 7) % 35) as f32 + 0.25;
                batch.elevation_deg[i] = ((i * 11) % 90) as f32;
                batch.azimuth_deg[i] = ((i * 23) % 360) as f32;
                batch.constellation[i] = ((i % 6) + 1) as u8;
                batch.flags[i] = if i % 2 == 0 { 0x07 } else { 0x01 };
            }
            let s_res = sv_batch_process_scalar(&batch, 25.0);
            let n_res = sv_batch_process_neon(&batch, 25.0);
            assert_eq!(s_res.total_count, n_res.total_count);
            assert_eq!(s_res.passed_cn0_count, n_res.passed_cn0_count);
            assert_eq!(s_res.used_in_fix_count, n_res.used_in_fix_count);
            assert_eq!(s_res.constellation_mask, n_res.constellation_mask);
            assert_eq!(s_res.passed_sv_bitmask, n_res.passed_sv_bitmask);
            assert!((s_res.min_cn0_dbhz - n_res.min_cn0_dbhz).abs() < 1e-4);
            assert!((s_res.max_cn0_dbhz - n_res.max_cn0_dbhz).abs() < 1e-4);
            assert!((s_res.mean_cn0_dbhz - n_res.mean_cn0_dbhz).abs() < 1e-3);
            assert!((s_res.weighted_quality_sum - n_res.weighted_quality_sum).abs() < 1e-2);
        }

        // 3. Uncertainty RSS & Doppler parity + WGS-84 ECEF / Haversine
        let a = [3.0f32, 5.0, 8.0, 7.0, 1.5, 0.0, 12.0];
        let b = [4.0f32, 12.0, 15.0, 24.0, 2.0, 0.0, 5.0];
        let mut out_s = [0.0f32; 7];
        let mut out_n = [0.0f32; 7];
        uncertainty_rss_batch_scalar(&a, &b, &mut out_s);
        uncertainty_rss_batch_neon(&a, &b, &mut out_n);
        for i in 0..7 {
            assert!((out_s[i] - out_n[i]).abs() < 1e-5);
        }
        assert!((out_n[0] - 5.0).abs() < 1e-5);
        assert!((out_n[1] - 13.0).abs() < 1e-5);

        let dop = [1000.0f32, -2500.0, 0.0, 500.0, 123.4];
        let cf = [1_575_420_000.0f32, 1_176_450_000.0, 1_575_420_000.0, 0.0, 1_602_000_000.0];
        let mut pr_s = [0.0f32; 5];
        let mut pr_n = [0.0f32; 5];
        doppler_to_pseudorange_rate_batch_scalar(&dop, &cf, &mut pr_s);
        doppler_to_pseudorange_rate_batch_neon(&dop, &cf, &mut pr_n);
        for i in 0..5 {
            assert!((pr_s[i] - pr_n[i]).abs() < 1e-4);
        }
        assert_eq!(pr_n[3], 0.0);

        let ecef_eq = wgs84_geodetic_to_ecef(0.0, 0.0, 0.0);
        assert!((ecef_eq[0] - WGS84_A).abs() < 1e-3);
        assert!(ecef_eq[1].abs() < 1e-6);
        assert!(ecef_eq[2].abs() < 1e-6);

        // ~111.195 km per degree along equator
        let dist = wgs84_haversine_distance_m(0.0, 0.0, 0.0, 1.0);
        assert!((dist - 111_195.0).abs() < 50.0);
    }

    #[test]
    fn test_gps_conf_parser_and_session_state() {
        let conf_text = r#"
            # Onyx gps.conf excerpt
            NTP_SERVER=id.pool.ntp.org
            INTERMEDIATE_POS=0
            SUPL_VER=0x20004
            SUPL_MODE=1
            CAPABILITIES=0x17
            ACCURACY_THRES=70
            LPP_PROFILE = 0x1
            A_GLONASS_POS_PROTOCOL_SELECT = 0xf
            NMEA_REPORT_RATE=NHZ
            SUPL_HOST=supl.google.com
            SUPL_PORT=7275
        "#;
        let cfg = parse_gps_conf(conf_text);
        assert_eq!(cfg.ntp_server, "id.pool.ntp.org");
        assert_eq!(cfg.supl_ver, 0x20004);
        assert_eq!(cfg.supl_mode, 1);
        assert_eq!(cfg.capabilities_mask, 0x17);
        assert_eq!(cfg.accuracy_thres_m, 70);
        assert_eq!(cfg.lpp_profile, 0x1);
        assert_eq!(cfg.glonass_pos_protocol, 0xF);
        assert_eq!(cfg.supl_host, "supl.google.com");
        assert_eq!(cfg.supl_port, 7275);
        assert!(cfg.nmea_report_rate_nhz);

        let mut st = GnssSessionState::new(cfg);
        let caps = st.capabilities_pod();
        assert_ne!(caps.capabilities_mask & CAP_MSB, 0);
        assert_ne!(caps.capabilities_mask & CAP_MSA, 0);
        assert_eq!(caps.year_of_hw, 2025);

        st.blocklist.push(BlocklistedSourcePod {
            constellation: ANDROID_CONSTELLATION_GLONASS,
            svid: 0,
        });
        st.blocklist.push(BlocklistedSourcePod {
            constellation: ANDROID_CONSTELLATION_GPS,
            svid: 5,
        });
        assert!(st.is_sv_blocklisted(ANDROID_CONSTELLATION_GLONASS, 12));
        assert!(st.is_sv_blocklisted(ANDROID_CONSTELLATION_GPS, 5));
        assert!(!st.is_sv_blocklisted(ANDROID_CONSTELLATION_GPS, 6));

        let (sv_masks, const_mask) = st.compute_qmi_blocklist_masks();
        assert_eq!(sv_masks.gps_mask, 1u64 << 4);
        assert_eq!(const_mask, 1u64 << 0);

        // QRTR ctrl packet round-trip
        let pkt = QrtrCtrlPkt::lookup(QMI_LOC_SERVICE_ID, 0);
        let raw = pkt.to_le_bytes();
        let dec = QrtrCtrlPkt::from_le_bytes(&raw).unwrap();
        assert_eq!(dec.cmd, QRTR_TYPE_NEW_LOOKUP);
        assert_eq!(dec.arg0, QMI_LOC_SERVICE_ID);
        let srv = QrtrCtrlPkt {
            cmd: QRTR_TYPE_NEW_SERVER,
            arg0: QMI_LOC_SERVICE_ID,
            arg1: 2,
            arg2: 1,
            arg3: 17,
        };
        assert_eq!(QrtrCtrlPkt::from_le_bytes(&srv.to_le_bytes()), Some(srv));
    }
}
