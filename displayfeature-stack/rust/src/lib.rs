// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Spec 0 DisplayFeature dispatch core (`#![no_std]`, zero-alloc).
//!
//! Encodes the exact Ghidra-verified `BnDisplayFeatureControl::onTransact`
//! transaction map and `DisplayFeatureService::setFeatureEnable` routing table
//! from Onyx `/vendor/lib64/libdisplayfeature.so` & `libdisplayfeatureservice.so`.

#![cfg_attr(feature = "standalone", no_std)]

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `brk #1` is an intentional unrecoverable hardware trap to abort
    // immediately on panic instead of spinning forever.
    unsafe {
        core::arch::asm!("brk #1", options(noreturn, nomem, nostack));
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        extern "C" {
            fn abort() -> !;
        }
        // SAFETY: `abort` is a standard C runtime function that never returns.
        unsafe {
            abort();
        }
    }
}

pub const UID_SHELL: i32 = 2000;

pub const TX_UNKNOWN: i32 = 0;
pub const TX_SET_FUNCTION: i32 = 1;
pub const TX_NOTIFY: i32 = 2;
pub const TX_SET_FEATURE: i32 = 3;

pub const ACT_DROP: i32 = 0;
pub const ACT_FORWARD: i32 = 1;

// Exact bitmask from Ghidra `BnDisplayFeatureControl::onTransact`:
// `(1 << code) & 0x2ce != 0` => codes 1, 2, 3, 6, 7, 9 (plus 99).
const SET_FUNCTION_LOW_MASK: u32 = 0x2CE;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasDfFeatureCmd {
    pub display_id: i32,
    pub case_id: i32,
    pub mode_id: i32,
    pub cookie: i32,
    pub status_mask: u32,
    pub update_status: u8,
}

#[inline]
pub fn is_allowed_uid(uid: i32) -> bool {
    uid != UID_SHELL
}

#[inline]
pub fn classify_tx(code: u32) -> i32 {
    if code <= 9 && ((1u32 << code) & SET_FUNCTION_LOW_MASK) != 0 {
        TX_SET_FUNCTION
    } else if code == 99 {
        TX_SET_FUNCTION
    } else if code == 98 {
        TX_NOTIFY
    } else if code == 100 {
        TX_SET_FEATURE
    } else {
        TX_UNKNOWN
    }
}

#[inline]
pub fn map_feature(display_id: i32, case_id: i32, mode_id: i32, cookie: i32) -> Option<YasDfFeatureCmd> {
    match case_id {
        // Case 0: Auto Color (Warm=1 -> 0x4, Normal=2 -> 0x2, Cold=3 -> 0x1).
        0 => {
            let status_mask = match mode_id {
                1 => 0x0004,
                2 => 0x0002,
                3 => 0x0001,
                _ => return None,
            };
            Some(YasDfFeatureCmd {
                display_id,
                case_id: 0,
                mode_id,
                cookie,
                status_mask,
                update_status: 1,
            })
        }
        // Case 1: Increased Contrast -> forces mode_id = 1, status 0x8.
        1 => Some(YasDfFeatureCmd {
            display_id,
            case_id: 1,
            mode_id: 1,
            cookie,
            status_mask: 0x0008,
            update_status: 1,
        }),
        // Case 2: Standard -> forces mode_id = 2, status 0x10.
        2 => Some(YasDfFeatureCmd {
            display_id,
            case_id: 2,
            mode_id: 2,
            cookie,
            status_mask: 0x0010,
            update_status: 1,
        }),
        // Case 3: EyeCare -> status 0x20.
        3 => Some(YasDfFeatureCmd {
            display_id,
            case_id: 3,
            mode_id,
            cookie,
            status_mask: 0x0020,
            update_status: 1,
        }),
        // Case 4: No-op in stock.
        4 => None,
        // Case 9: NightMode -> status 0x400.
        9 => Some(YasDfFeatureCmd {
            display_id,
            case_id: 9,
            mode_id,
            cookie,
            status_mask: 0x0400,
            update_status: 1,
        }),
        // Case 0x30: Stock forces display_id = 0.
        0x30 => Some(YasDfFeatureCmd {
            display_id: 0,
            case_id: 0x30,
            mode_id,
            cookie,
            status_mask: 0,
            update_status: 0,
        }),
        // Cases 0x3D (DynElvss), 0x42 (PUMode), 0x44 (Vidle): stock forces cookie = 0.
        0x3D | 0x42 | 0x44 => Some(YasDfFeatureCmd {
            display_id,
            case_id,
            mode_id,
            cookie: 0,
            status_mask: 0,
            update_status: 0,
        }),
        // Case 0x46: GameContrast -> forces mode_id = 0x46, status 0x4000.
        0x46 => Some(YasDfFeatureCmd {
            display_id,
            case_id: 0x46,
            mode_id: 0x46,
            cookie,
            status_mask: 0x4000,
            update_status: 1,
        }),
        // Direct passthrough cases verified from Ghidra switch table (+ 0x53 Kelir 3D LUT).
        6 | 7 | 8 | 10 | 0x0B | 0x0C | 0x0E | 0x12 | 0x13 | 0x14 | 0x17 | 0x18 | 0x19 | 0x1A
        | 0x1B | 0x1C | 0x1D | 0x1E | 0x1F | 0x20 | 0x26 | 0x29 | 0x2C | 0x2D | 0x2E | 0x2F
        | 0x33 | 0x35 | 0x36 | 0x38 | 0x39 | 0x3A | 0x3B | 0x3C | 0x3E | 0x3F | 0x43 | 0x53 => {
            Some(YasDfFeatureCmd {
                display_id,
                case_id,
                mode_id,
                cookie,
                status_mask: 0,
                update_status: 0,
            })
        }
        _ => None,
    }
}

#[no_mangle]
pub extern "C" fn yas_df_is_allowed_uid(uid: i32) -> bool {
    is_allowed_uid(uid)
}

#[no_mangle]
pub extern "C" fn yas_df_classify_tx(code: u32) -> i32 {
    classify_tx(code)
}

#[no_mangle]
pub unsafe extern "C" fn yas_df_map_feature(
    display_id: i32,
    case_id: i32,
    mode_id: i32,
    cookie: i32,
    out_cmd: *mut YasDfFeatureCmd,
) -> i32 {
    if out_cmd.is_null() {
        return ACT_DROP;
    }
    match map_feature(display_id, case_id, mode_id, cookie) {
        Some(cmd) => {
            *out_cmd = cmd;
            ACT_FORWARD
        }
        None => ACT_DROP,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_uid_is_denied() {
        assert!(!is_allowed_uid(2000));
        assert!(is_allowed_uid(0));
        assert!(is_allowed_uid(1000));
    }

    #[test]
    fn binder_tx_classification_matches_ghidra_bitmask() {
        for c in [1, 2, 3, 6, 7, 9, 99] {
            assert_eq!(classify_tx(c), TX_SET_FUNCTION);
        }
        for c in [0, 4, 5, 8, 10, 97, 101] {
            assert_eq!(classify_tx(c), TX_UNKNOWN);
        }
        assert_eq!(classify_tx(98), TX_NOTIFY);
        assert_eq!(classify_tx(100), TX_SET_FEATURE);
    }

    #[test]
    fn special_cases_preserve_stock_semantics() {
        // Case 0: Warm/Normal/Cold + invalid mode
        assert_eq!(map_feature(0, 0, 1, 7).unwrap().status_mask, 0x4);
        assert_eq!(map_feature(0, 0, 2, 7).unwrap().status_mask, 0x2);
        assert_eq!(map_feature(0, 0, 3, 7).unwrap().status_mask, 0x1);
        assert_eq!(map_feature(0, 0, 9, 7), None);

        // Case 0x30 forces display_id = 0
        let c30 = map_feature(1, 0x30, 5, 9).unwrap();
        assert_eq!(c30.display_id, 0);
        assert_eq!(c30.mode_id, 5);

        // DynElvss / PUMode / Vidle force cookie = 0
        for c in [0x3D, 0x42, 0x44] {
            let cmd = map_feature(0, c, 2, 99).unwrap();
            assert_eq!(cmd.cookie, 0);
        }

        // GameContrast forces mode_id = 0x46 and status 0x4000
        let gc = map_feature(0, 0x46, 0, 12).unwrap();
        assert_eq!(gc.mode_id, 0x46);
        assert_eq!(gc.cookie, 12);
        assert_eq!(gc.status_mask, 0x4000);

        // Kelir 3D LUT (0x53) forwards directly.
        let kelir = map_feature(0, 0x53, 1, 1).unwrap();
        assert_eq!(kelir.case_id, 0x53);
        assert_eq!(kelir.mode_id, 1);
        assert_eq!(kelir.cookie, 1);

        // Case 4 and unknown cases drop
        assert_eq!(map_feature(0, 4, 1, 0), None);
        assert_eq!(map_feature(0, 0x7F, 1, 0), None);
    }

    #[test]
    fn ffi_map_feature_handles_null_and_valid() {
        let mut out = YasDfFeatureCmd::default();
        unsafe {
            assert_eq!(yas_df_map_feature(0, 10, 1, 255, core::ptr::null_mut()), ACT_DROP);
            assert_eq!(yas_df_map_feature(0, 10, 1, 255, &mut out), ACT_FORWARD);
            assert_eq!(out.case_id, 10);
            assert_eq!(out.mode_id, 1);
            assert_eq!(out.cookie, 255);
        }
    }
}
