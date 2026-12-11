// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Spec 0 `#![no_std]` Ambient Light Compensation Core (`libyasvara_als_rs`).
//!
//! Zero heap allocation, zero CWB, zero `libprotobuf`/`libjsoncpp`.

#![cfg_attr(feature = "standalone", no_std)]

pub mod algo;
pub mod cali;
pub mod proto;

use algo::{YasAlsEngine, YasAlsOutput, YasAlsSample};
use cali::{parse_cali_json, YasAlsCali};

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// Static single-instance engine (zero heap allocation in standalone daemon).
static mut ENGINE: YasAlsEngine = YasAlsEngine::new(YasAlsCali::onyx_default());

#[no_mangle]
pub unsafe extern "C" fn yas_als_init_default() {
    *core::ptr::addr_of_mut!(ENGINE) = YasAlsEngine::new(YasAlsCali::onyx_default());
}

#[no_mangle]
pub unsafe extern "C" fn yas_als_load_cali_json(
    json_ptr: *const u8,
    json_len: usize,
    out_cali: *mut YasAlsCali,
) -> u8 {
    let cali = if json_ptr.is_null() || json_len == 0 {
        YasAlsCali::onyx_default()
    } else {
        let slice = core::slice::from_raw_parts(json_ptr, json_len);
        parse_cali_json(slice)
    };
    (*core::ptr::addr_of_mut!(ENGINE)).set_cali(cali);
    if !out_cali.is_null() {
        *out_cali = cali;
    }
    cali.valid
}

#[no_mangle]
pub unsafe extern "C" fn yas_als_reset() {
    (*core::ptr::addr_of_mut!(ENGINE)).reset();
}

#[no_mangle]
pub unsafe extern "C" fn yas_als_process(
    sample: *const YasAlsSample,
    out: *mut YasAlsOutput,
) -> i32 {
    if sample.is_null() || out.is_null() {
        return -1;
    }
    *out = (*core::ptr::addr_of_mut!(ENGINE)).process(&*sample);
    0
}

#[no_mangle]
pub unsafe extern "C" fn yas_als_encode_set_lux(
    suid_low: u64,
    suid_high: u64,
    lux: f32,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if out_buf.is_null() || out_cap == 0 {
        return 0;
    }
    let slice = core::slice::from_raw_parts_mut(out_buf, out_cap);
    proto::encode_set_lux_request(suid_low, suid_high, lux, slice)
}

#[no_mangle]
pub unsafe extern "C" fn yas_als_encode_set_backlight(
    suid_low: u64,
    suid_high: u64,
    backlight: u32,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if out_buf.is_null() || out_cap == 0 {
        return 0;
    }
    let slice = core::slice::from_raw_parts_mut(out_buf, out_cap);
    proto::encode_set_backlight_request(suid_low, suid_high, backlight, slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cali_json_onyx_real() {
        let json = br#"{
            "Als" : {
                "channel_scale" : {
                    "owner" : "sns_tsl2522",
                    "scale_data" : "0.829324",
                    "ver" : "1"
                },
                "panel_Info_cali" : {
                    "data_w" : [
                        "0.000000,0.000000,0.000000",
                        "50.000000,1578.947388,294.736847",
                        "600.000000,11073.684570,1810.526367",
                        "1000.000000,19368.421875,3115.789551"
                    ]
                }
            }
        }"#;
        let cali = parse_cali_json(json);
        assert_eq!(cali.valid, 1);
        assert!((cali.scale - 0.829324).abs() < 1e-5);
        assert_eq!(cali.oled_lut_len, 4);
        assert!((cali.oled_lut_dbv[2] - 600.0).abs() < 1e-3);
        assert!((cali.oled_lut_als[2] - 11073.685).abs() < 1e-1);
        assert!((cali.oled_lut_ir[2] - 1810.526).abs() < 1e-1);
    }

    #[test]
    fn test_tsl2522_lux_and_saturation() {
        let mut eng = YasAlsEngine::new(YasAlsCali::onyx_default());
        let s = YasAlsSample {
            raw_als: 9115.79,
            raw_ir: 884.21,
            raw_ch2: 19.0,
            brightness_dbv: 600.0,
            back_lux: -1.0,
            timestamp_ms: 1000,
            screen_on: 1,
        };
        let out = eng.process(&s);
        assert_eq!(out.should_emit, 1);
        assert!(out.lux > 24.0 && out.lux < 35.0, "got lux={}", out.lux);

        let sat = YasAlsSample {
            raw_als: 40_000_000.0,
            raw_ir: 1000.0,
            raw_ch2: 0.0,
            brightness_dbv: 10926.0,
            back_lux: -1.0,
            timestamp_ms: 2000,
            screen_on: 1,
        };
        assert_eq!(eng.compute_instant_lux(&sat), 200_000.0);
    }

    #[test]
    fn test_adaptive_rate_and_hysteresis() {
        let mut eng = YasAlsEngine::new(YasAlsCali::onyx_default());
        let mut s = YasAlsSample {
            raw_als: 9000.0,
            raw_ir: 900.0,
            raw_ch2: 10.0,
            brightness_dbv: 800.0,
            back_lux: -1.0,
            timestamp_ms: 0,
            screen_on: 1,
        };
        let o1 = eng.process(&s);
        assert_eq!(o1.should_emit, 1);
        assert_eq!(o1.suggested_period_ms, 50);

        let mut last_period = 0;
        let mut emits = 0;
        for i in 1..=25 {
            s.timestamp_ms = i * 50;
            let o = eng.process(&s);
            if o.should_emit != 0 {
                emits += 1;
            }
            last_period = o.suggested_period_ms;
        }
        assert_eq!(emits, 0);
        assert_eq!(last_period, 500);
    }

    #[test]
    fn test_proto_set_lux_wire_bytes() {
        let mut buf = [0u8; 64];
        let n = proto::encode_set_lux_request(0x0102030405060708, 0x1112131415161718, 29.5, &mut buf);
        assert_eq!(n, 42);
        // Verify suid tag + len
        assert_eq!(&buf[0..3], &[0x0a, 18, 0x09]);
        // Verify msg_id = 0x800 (fixed32: tag 0x15 + 4 bytes LE)
        assert_eq!(&buf[20..25], &[0x15, 0x00, 0x08, 0x00, 0x00]);
        // Verify suspend_config (APSS=1, NO_WAKEUP=1)
        assert_eq!(&buf[25..31], &[0x1a, 4, 0x08, 0x01, 0x10, 0x01]);
        // Verify inner oem_config: field 1 = 15 (set_lux), field 11 = 29.5f32 LE
        assert_eq!(&buf[31..38], &[0x22, 9, 0x12, 7, 0x08, 15, 0x5d]);
        assert_eq!(&buf[38..42], &29.5f32.to_le_bytes());
    }

    #[test]
    fn test_proto_set_backlight_wire_bytes() {
        let mut buf = [0u8; 64];
        let n = proto::encode_set_backlight_request(1, 2, 10926, &mut buf);
        // 20 (suid) + 5 (fixed32 msg_id) + 6 (suspend) + 4 (std_req) + 5 (oem) = 40 bytes
        assert_eq!(n, 40);
        assert_eq!(&buf[31..40], &[0x22, 7, 0x12, 5, 0x08, 5, 0x48, 0xae, 0x55]);
    }
}
