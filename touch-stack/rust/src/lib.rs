// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Spec 0 Touch Core (`#![no_std]`, zero heap allocation).
//! Provides FFI primitives for both `vendor.xiaomi.hw.touchfeature-service`
//! (AIDL ITouchFeature V1) and `sensors.touch.detect.so` (HIDL Sensors 2.0 SubHAL).

#![cfg_attr(feature = "standalone", no_std)]

mod feature;
mod palm;
mod uapi;

use core::ptr::addr_of_mut;
use core::slice;

use feature::TouchFeatureEngine;
use palm::PalmSensorEngine;
use uapi::CommonData;

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

// Single-owner static engines guarded by the caller mutexes in C++.
static mut FEATURE_ENGINE: TouchFeatureEngine = TouchFeatureEngine::new();
static mut PALM_ENGINE: PalmSensorEngine = PalmSensorEngine::new();

#[no_mangle]
pub unsafe extern "C" fn yas_touch_build_common_req(
    touch_id: i32,
    cmd: u8,
    mode: i32,
    value: i32,
    out_req: *mut CommonData,
) -> i32 {
    if out_req.is_null() {
        return -22;
    }
    match uapi::build_common_req(touch_id, cmd, mode, value) {
        Ok(req) => {
            *out_req = req;
            0
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_touch_build_long_req(
    touch_id: i32,
    mode: i32,
    len: i32,
    values: *const i32,
    values_count: usize,
    out_req: *mut CommonData,
) -> i32 {
    if out_req.is_null() || (values_count > 0 && values.is_null()) {
        return -22;
    }
    let slice_vals = if values_count == 0 {
        &[]
    } else {
        slice::from_raw_parts(values, values_count)
    };
    match uapi::build_long_req(touch_id, mode, len, slice_vals) {
        Ok(req) => {
            *out_req = req;
            0
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_touch_extract_mode_values(
    resp: *const CommonData,
    out_values: *mut i32,
    max_out: usize,
) -> usize {
    if resp.is_null() || out_values.is_null() || max_out == 0 {
        return 0;
    }
    let out = slice::from_raw_parts_mut(out_values, max_out);
    uapi::extract_mode_values(&*resp, out)
}

#[no_mangle]
pub unsafe extern "C" fn yas_touch_feature_reset() {
    (*addr_of_mut!(FEATURE_ENGINE)).reset();
}

#[no_mangle]
pub unsafe extern "C" fn yas_touch_feature_record_mode(touch_id: i32, mode: i32, value: i32) {
    (*addr_of_mut!(FEATURE_ENGINE)).record_mode(touch_id, mode, value);
}

#[no_mangle]
pub unsafe extern "C" fn yas_touch_feature_lookup_mode(
    touch_id: i32,
    mode: i32,
    out_value: *mut i32,
) -> i32 {
    if out_value.is_null() {
        return 0;
    }
    match (*addr_of_mut!(FEATURE_ENGINE)).lookup_mode(touch_id, mode) {
        Some(v) => {
            *out_value = v;
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_touch_feature_set_package(
    touch_id: i32,
    mode: i32,
    pkg_ptr: *const u8,
    pkg_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    let pkg = if pkg_ptr.is_null() || pkg_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(pkg_ptr, pkg_len)
    };
    let out = if out_buf.is_null() || out_cap == 0 {
        &mut []
    } else {
        slice::from_raw_parts_mut(out_buf, out_cap)
    };
    (*addr_of_mut!(FEATURE_ENGINE)).set_package(touch_id, mode, pkg, out)
}

#[no_mangle]
pub unsafe extern "C" fn yas_touch_feature_get_package(out_buf: *mut u8, out_cap: usize) -> usize {
    if out_buf.is_null() || out_cap == 0 {
        return 0;
    }
    let out = slice::from_raw_parts_mut(out_buf, out_cap);
    (*addr_of_mut!(FEATURE_ENGINE)).get_package(out)
}

#[no_mangle]
pub unsafe extern "C" fn yas_touch_feature_format_whitelist(
    _touch_id: i32,
    modes: *const i32,
    modes_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if out_buf.is_null() || out_cap == 0 {
        return 0;
    }
    let mode_slice = if modes.is_null() || modes_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(modes, modes_len)
    };
    let out = slice::from_raw_parts_mut(out_buf, out_cap);
    feature::format_whitelist(mode_slice, out)
}

#[no_mangle]
pub unsafe extern "C" fn yas_touch_sanitize_event(
    raw_ptr: *const u8,
    raw_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if raw_ptr.is_null() || raw_len == 0 || out_buf.is_null() || out_cap == 0 {
        return 0;
    }
    let raw = slice::from_raw_parts(raw_ptr, raw_len);
    let out = slice::from_raw_parts_mut(out_buf, out_cap);
    feature::sanitize_event(raw, out)
}

#[no_mangle]
pub unsafe extern "C" fn yas_touch_palm_reset() {
    (*addr_of_mut!(PALM_ENGINE)).reset();
}

#[no_mangle]
pub unsafe extern "C" fn yas_touch_palm_parse(
    buf: *const u8,
    len: usize,
    out_val: *mut f32,
) -> i32 {
    if buf.is_null() || len == 0 || out_val.is_null() {
        return 0;
    }
    let raw = slice::from_raw_parts(buf, len);
    match (*addr_of_mut!(PALM_ENGINE)).parse_and_filter(raw) {
        Some(v) => {
            *out_val = v;
            1
        }
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn uapi_common_data_layout_matches_kernel() {
        assert_eq!(size_of::<CommonData>(), 1032);
        assert_eq!(offset_of!(CommonData, touch_id), 0);
        assert_eq!(offset_of!(CommonData, cmd), 1);
        assert_eq!(offset_of!(CommonData, mode), 2);
        assert_eq!(offset_of!(CommonData, data_len), 4);
        assert_eq!(offset_of!(CommonData, data_buf), 8);
    }

    #[test]
    fn build_common_and_long_requests() {
        let req = uapi::build_common_req(0, uapi::CMD_SET_CUR_VALUE, uapi::MODE_PANEL_ORIENTATION, 1)
            .expect("valid orientation req");
        assert_eq!(req.touch_id, 0);
        assert_eq!(req.cmd, 0);
        assert_eq!(req.mode, 8);
        assert_eq!(req.data_len, 1);
        assert_eq!(req.data_buf[0], 1);

        assert!(uapi::build_common_req(-1, 0, 8, 1).is_err());
        assert!(uapi::build_common_req(0, 99, 8, 1).is_err());

        let vals = [10, 20, 30, 40];
        let lreq = uapi::build_long_req(0, uapi::MODE_GAME, 4, &vals).expect("valid long req");
        assert_eq!(lreq.cmd, uapi::CMD_SET_LONG_VALUE);
        assert_eq!(lreq.data_len, 4);
        assert_eq!(&lreq.data_buf[..4], &vals);
    }

    #[test]
    fn feature_engine_cache_and_package_sanitization() {
        let mut eng = TouchFeatureEngine::new();
        eng.record_mode(0, uapi::MODE_PANEL_ORIENTATION, 2);
        assert_eq!(eng.lookup_mode(0, uapi::MODE_PANEL_ORIENTATION), Some(2));
        assert_eq!(eng.lookup_mode(0, 99), None);

        let mut out = [0u8; 64];
        let n = eng.set_package(0, uapi::MODE_GAMETURBO_PACKAGE, b"com.miHoYo.GenshinImpact\n", &mut out);
        assert_eq!(&out[..n], b"com.miHoYo.GenshinImpact");
    }

    #[test]
    fn whitelist_and_event_sanitizer() {
        let mut buf = [0u8; 64];
        let n = feature::format_whitelist(&[0, 8, 10100], &mut buf);
        assert_eq!(&buf[..n], b"{\"modes\":[0,8,10100]}");

        let n2 = feature::sanitize_event(b"  0x01,palm\n\0", &mut buf);
        assert_eq!(&buf[..n2], b"0x01,palm");
    }

    #[test]
    fn palm_sensor_on_change_filter() {
        let mut palm = PalmSensorEngine::new();
        assert_eq!(palm.parse_and_filter(b"1\n"), Some(1.0));
        assert_eq!(palm.parse_and_filter(b"1\n"), None);
        assert_eq!(palm.parse_and_filter(b"0\n"), Some(0.0));
        assert_eq!(palm.parse_and_filter(b"invalid"), None);
        palm.reset();
        assert_eq!(palm.parse_and_filter(b"0\n"), Some(0.0));
    }
}
