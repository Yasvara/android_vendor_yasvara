// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Spec 0 `#![no_std]` Rust core for `/vendor/bin/batterysecret`.

#![cfg_attr(feature = "standalone", no_std)]

pub mod power_off_alarm;
pub mod protocol;
pub mod sha256;
pub mod tables;

use core::slice;

use crate::protocol::{
    evaluate_eu_model, get_pd_seed, hex_encode, is_valid_xiaomi_svid, parse_real_type,
    parse_uevent_trigger, resolve_device_config, vdm_step_action, verify_fg_hmac, verify_pd_hmac,
    YasBsDeviceConfig,
};
use crate::tables::{VdmStep, VDM_STEPS};

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[inline]
unsafe fn ptr_slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len)
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_resolve_device_config(
    device: *const u8,
    device_len: usize,
    product_name: *const u8,
    product_len: usize,
    hwc: *const u8,
    hwc_len: usize,
    out: *mut YasBsDeviceConfig,
) {
    if out.is_null() {
        return;
    }
    let dev = ptr_slice(device, device_len);
    let prod = ptr_slice(product_name, product_len);
    let hwc_s = ptr_slice(hwc, hwc_len);
    *out = resolve_device_config(dev, prod, hwc_s);
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_evaluate_eu_model(
    product_name: *const u8,
    product_len: usize,
    region_charger: *const u8,
    region_len: usize,
) -> i32 {
    let prod = ptr_slice(product_name, product_len);
    let reg = ptr_slice(region_charger, region_len);
    evaluate_eu_model(prod, reg)
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_parse_uevent_trigger(buf: *const u8, len: usize) -> u32 {
    parse_uevent_trigger(ptr_slice(buf, len))
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_parse_real_type(raw: *const u8, len: usize) -> u32 {
    parse_real_type(ptr_slice(raw, len))
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_is_valid_xiaomi_svid(raw: *const u8, len: usize) -> u8 {
    if is_valid_xiaomi_svid(ptr_slice(raw, len)) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_hex_encode(
    src: *const u8,
    src_len: usize,
    dst: *mut u8,
    dst_cap: usize,
) -> usize {
    if src.is_null() || dst.is_null() {
        return 0;
    }
    let s = slice::from_raw_parts(src, src_len);
    let d = slice::from_raw_parts_mut(dst, dst_cap);
    hex_encode(s, d)
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_verify_fg_hmac(
    fg_key_index: u32,
    random_32: *const u8,
    bq_digest_hex: *const u8,
    bq_digest_len: usize,
    out_expected_32: *mut u8,
    out_bq_32: *mut u8,
) -> u8 {
    if random_32.is_null()
        || bq_digest_hex.is_null()
        || out_expected_32.is_null()
        || out_bq_32.is_null()
    {
        return 0;
    }
    let mut rnd = [0u8; 32];
    rnd.copy_from_slice(slice::from_raw_parts(random_32, 32));
    let bq_hex = slice::from_raw_parts(bq_digest_hex, bq_digest_len);
    let mut exp = [0u8; 32];
    let mut bq = [0u8; 32];
    let ok = verify_fg_hmac(fg_key_index, &rnd, bq_hex, &mut exp, &mut bq);
    slice::from_raw_parts_mut(out_expected_32, 32).copy_from_slice(&exp);
    slice::from_raw_parts_mut(out_bq_32, 32).copy_from_slice(&bq);
    if ok { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_verify_pd_hmac(
    seed_idx: u32,
    random_16_be: *const u8,
    adapter_id_hex: *const u8,
    adapter_id_len: usize,
    adapter_auth_hex: *const u8,
    adapter_auth_len: usize,
    out_expected_16: *mut u8,
    out_adapter_16: *mut u8,
    out_reverse_16: *mut u8,
) -> u8 {
    if random_16_be.is_null()
        || adapter_id_hex.is_null()
        || adapter_auth_hex.is_null()
        || out_expected_16.is_null()
        || out_adapter_16.is_null()
        || out_reverse_16.is_null()
    {
        return 0;
    }
    let mut rnd = [0u8; 16];
    rnd.copy_from_slice(slice::from_raw_parts(random_16_be, 16));
    let id_hex = slice::from_raw_parts(adapter_id_hex, adapter_id_len);
    let auth_hex = slice::from_raw_parts(adapter_auth_hex, adapter_auth_len);
    let mut exp = [0u8; 16];
    let mut adp = [0u8; 16];
    let mut rev = [0u8; 16];
    let ok = verify_pd_hmac(seed_idx, &rnd, id_hex, auth_hex, &mut exp, &mut adp, &mut rev);
    slice::from_raw_parts_mut(out_expected_16, 16).copy_from_slice(&exp);
    slice::from_raw_parts_mut(out_adapter_16, 16).copy_from_slice(&adp);
    slice::from_raw_parts_mut(out_reverse_16, 16).copy_from_slice(&rev);
    if ok { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_vdm_step_count() -> u32 {
    VDM_STEPS.len() as u32
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_get_vdm_step(step_idx: u32, out: *mut VdmStep) -> u8 {
    if out.is_null() || step_idx >= VDM_STEPS.len() as u32 {
        return 0;
    }
    *out = VDM_STEPS[step_idx as usize];
    1
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_vdm_step_action(
    cfg: *const YasBsDeviceConfig,
    step_idx: u32,
) -> u32 {
    if cfg.is_null() {
        return 2;
    }
    vdm_step_action(&*cfg, step_idx)
}

#[no_mangle]
pub unsafe extern "C" fn yas_bs_get_pd_seed(seed_idx: u32, out_16: *mut u8) {
    if out_16.is_null() {
        return;
    }
    let seed = get_pd_seed(seed_idx);
    slice::from_raw_parts_mut(out_16, 16).copy_from_slice(seed);
}

#[cfg(test)]
mod tests {
    use super::protocol::*;
    use super::sha256::*;
    use super::tables::*;

    #[test]
    fn test_sha256_fips_abc() {
        let d = sha256(b"abc");
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
            0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
            0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
            0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(d, expected);
    }

    #[test]
    fn test_hmac_sha256_rfc4231_tc1() {
        let key = [0x0bu8; 20];
        let msg = b"Hi There";
        let mac = hmac_sha256(&key, msg);
        let expected: [u8; 32] = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
            0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
            0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
            0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
        ];
        assert_eq!(mac, expected);
    }

    #[test]
    fn test_onyx_device_config_and_vdm_steps() {
        let cfg = resolve_device_config(b"onyx", b"onyx_global", b"GL");
        assert_eq!(cfg.remove_current_compensation, 1);
        assert_eq!(cfg.reverse_authentication, 0);
        assert_eq!(cfg.fold_panel, 0);
        assert_eq!(cfg.skip_fg_auth, 0);
        assert_eq!(cfg.fg_key_index, 1);
        assert_eq!(cfg.support_eea_charge, 1);
        assert_eq!(cfg.send_vdm_fe, 0);

        // Onyx skips step 0 (0xfe), steps 6 & 7 (reverse auth), runs 1..5, 8 (cmd 7), 9 (cmd 6)
        assert_eq!(vdm_step_action(&cfg, 0), 1);
        assert_eq!(vdm_step_action(&cfg, 1), 0);
        assert_eq!(vdm_step_action(&cfg, 5), 0);
        assert_eq!(vdm_step_action(&cfg, 6), 1);
        assert_eq!(vdm_step_action(&cfg, 7), 1);
        assert_eq!(vdm_step_action(&cfg, 8), 0);
        assert_eq!(vdm_step_action(&cfg, 9), 0);
    }

    #[test]
    fn test_real_type_and_svid() {
        assert_eq!(parse_real_type(b"USB_PD\n"), 10);
        assert_eq!(parse_real_type(b"PD_PPS\n"), 11);
        assert_eq!(parse_real_type(b"Unknown\n"), 0);
        assert_eq!(parse_real_type(b"USB_DCP\n"), 5);
        assert!(is_valid_xiaomi_svid(b"2717\n"));
        assert!(!is_valid_xiaomi_svid(b"1234\n"));
    }

    #[test]
    fn test_fg_hmac_roundtrip() {
        let rnd = [0x42u8; 32];
        let mac = hmac_sha256(&FG_KEYS[0], &rnd);
        let mut hex = [0u8; 64];
        assert_eq!(hex_encode(&mac, &mut hex), 64);

        let mut exp = [0u8; 32];
        let mut bq = [0u8; 32];
        assert!(verify_fg_hmac(1, &rnd, &hex, &mut exp, &mut bq));
        assert_eq!(exp, bq);

        hex[0] ^= 1;
        assert!(!verify_fg_hmac(1, &rnd, &hex, &mut exp, &mut bq));
    }

    #[test]
    fn test_pd_hmac_roundtrip() {
        let rnd = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
        ];
        let adapter_id = [0xab, 0xcd, 0xef, 0x01];
        let mut msg = [0u8; 20];
        msg[..16].copy_from_slice(&rnd);
        msg[16..20].copy_from_slice(&adapter_id);

        let mac = hmac_sha256(&PD_KEYS[3], &msg);
        let mut auth_hex = [0u8; 32];
        assert_eq!(hex_encode(&mac[..16], &mut auth_hex), 32);

        let mut exp16 = [0u8; 16];
        let mut adp16 = [0u8; 16];
        let mut rev16 = [0u8; 16];
        assert!(verify_pd_hmac(
            3,
            &rnd,
            b"abcdef01\n",
            &auth_hex,
            &mut exp16,
            &mut adp16,
            &mut rev16
        ));
        assert_eq!(exp16, adp16);
        assert_eq!(rev16, mac[16..32]);
    }

    #[test]
    fn test_eu_model_and_uevent() {
        assert_eq!(evaluate_eu_model(b"onyx_eea", b""), 1);
        assert_eq!(evaluate_eu_model(b"onyx_global", b"TR"), 1);
        assert_eq!(evaluate_eu_model(b"onyx_global", b"ID"), 0);
        assert_eq!(evaluate_eu_model(b"onyx_global", b"default"), -1);

        let uev = b"change@/devices/psy\0SUBSYSTEM=power_supply\0POWER_SUPPLY_NAME=usb\0";
        assert_eq!(parse_uevent_trigger(uev), 1);
        let uev2 = b"change@/devices/typec\0DATA_ROLE=ufp\0";
        assert_eq!(parse_uevent_trigger(uev2), 2);
        let uev3 = b"change@/devices/other\0FOO=bar\0";
        assert_eq!(parse_uevent_trigger(uev3), 0);
    }
}

#[no_mangle]
pub extern "C" fn yas_poa_rtc_tm_to_utc_epoch(
    sec: i32,
    min: i32,
    hour: i32,
    mday: i32,
    mon: i32,
    year_since_1900: i32,
) -> i64 {
    power_off_alarm::rtc_tm_to_utc_epoch(sec, min, hour, mday, mon, year_since_1900)
}

#[no_mangle]
pub unsafe extern "C" fn yas_poa_evaluate(
    alarm_sec: i64,
    rtc_sec: i64,
    boottime_sec: i64,
    out_wait_sec: *mut i64,
) -> u32 {
    let (action, wait) = power_off_alarm::evaluate_alarm(alarm_sec, rtc_sec, boottime_sec);
    if !out_wait_sec.is_null() {
        *out_wait_sec = wait;
    }
    action
}
