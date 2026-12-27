// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Ghidra-verified C ABI types and wire packet layout for `libtime_genoff.so`.

use core::ffi::{c_char, c_int, c_long, c_void};

pub const EINVAL: c_int = 22;
pub const NEG_EINVAL: c_int = -EINVAL;

// Time bases (`time_bases_type`): libtime_genoff.so accepts base <= 18 (0x12).
pub const ATS_RTC: i32 = 0;
pub const ATS_TOD: i32 = 1;
pub const ATS_USER: i32 = 2;
pub const ATS_SECURE: i32 = 3;
pub const ATS_DRM: i32 = 4;
pub const ATS_USER_UTC: i32 = 5;
pub const ATS_USER_TZ_DL: i32 = 6;
pub const ATS_GPS: i32 = 7;
pub const ATS_1X: i32 = 8;
pub const ATS_HDR: i32 = 9;
pub const ATS_WCDMA: i32 = 10;
pub const ATS_MFLO: i32 = 11;
pub const ATS_3GPP: i32 = 12;
pub const ATS_UTC: i32 = 13;
pub const ATS_LTE_HR: i32 = 14;
pub const ATS_LTE_HR_GPS: i32 = 15;
pub const ATS_WLAN_WT: i32 = 16;
pub const ATS_5G: i32 = 17;
pub const ATS_INVALID: i32 = 18;
pub const ATS_MAX: i32 = 19;

// Time units (`time_unit_type`), Ghidra-verified in libtime_genoff.so & libdrmtime.so.
pub const TIME_STAMP: i32 = 0;
pub const TIME_MSEC: i32 = 1;
pub const TIME_SECS: i32 = 2;
pub const TIME_JULIAN: i32 = 3;
pub const TIME_20MS_FRAME: i32 = 4;

// Operations (`time_genoff_opr_type`).
pub const T_SET: i32 = 0;
pub const T_GET: i32 = 1;
pub const T_IS_SET: i32 = 2;
pub const T_DISABLE: i32 = 3;
pub const T_ENABLE: i32 = 4;
pub const T_MAX: i32 = 5;

/// Caller-facing API struct (`time_genoff_info_type`, 24 bytes on LP64).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TimeGenoffInfo {
    pub base: i32,
    pub p_ts: *mut c_void,
    pub unit: i32,
    pub operation: i32,
}

const _: () = assert!(core::mem::size_of::<TimeGenoffInfo>() == 24);
const _: () = assert!(core::mem::offset_of!(TimeGenoffInfo, base) == 0x00);
const _: () = assert!(core::mem::offset_of!(TimeGenoffInfo, p_ts) == 0x08);
const _: () = assert!(core::mem::offset_of!(TimeGenoffInfo, unit) == 0x10);
const _: () = assert!(core::mem::offset_of!(TimeGenoffInfo, operation) == 0x14);

/// Exact 32-byte wire packet exchanged with `time_daemon` over `"\0time_genoff"`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenoffWirePacket {
    pub base: i32,
    pub unit: i32,
    pub operation: i32,
    pub pad0: i32,
    pub value: u64,
    pub result: i32,
    pub pad1: i32,
}

const _: () = assert!(core::mem::size_of::<GenoffWirePacket>() == 32);
const _: () = assert!(core::mem::offset_of!(GenoffWirePacket, base) == 0x00);
const _: () = assert!(core::mem::offset_of!(GenoffWirePacket, unit) == 0x04);
const _: () = assert!(core::mem::offset_of!(GenoffWirePacket, operation) == 0x08);
const _: () = assert!(core::mem::offset_of!(GenoffWirePacket, value) == 0x10);
const _: () = assert!(core::mem::offset_of!(GenoffWirePacket, result) == 0x18);

impl GenoffWirePacket {
    pub const SIZE: usize = 32;

    /// Zero-initialize a 32-byte wire packet using NEON128 2×16B zero stores on AArch64.
    #[inline]
    pub fn zeroed() -> Self {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            use core::arch::aarch64::{vdupq_n_u8, vst1q_u8};
            let mut pkt = core::mem::MaybeUninit::<Self>::uninit();
            let dst = pkt.as_mut_ptr() as *mut u8;
            let zero = vdupq_n_u8(0);
            vst1q_u8(dst, zero);
            vst1q_u8(dst.add(16), zero);
            pkt.assume_init()
        }

        #[cfg(not(target_arch = "aarch64"))]
        {
            Self {
                base: 0,
                unit: 0,
                operation: 0,
                pad0: 0,
                value: 0,
                result: 0,
                pad1: 0,
            }
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; Self::SIZE] {
        // SAFETY: GenoffWirePacket is #[repr(C)] with explicit padding fields and size == 32.
        unsafe { &*(self as *const Self as *const [u8; Self::SIZE]) }
    }

    #[inline]
    pub fn as_bytes_mut(&mut self) -> &mut [u8; Self::SIZE] {
        // SAFETY: GenoffWirePacket is #[repr(C)] with explicit padding fields and size == 32.
        unsafe { &mut *(self as *mut Self as *mut [u8; Self::SIZE]) }
    }
}

/// LP64 Linux / Android Bionic `struct tm` (56 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Tm {
    pub tm_sec: c_int,
    pub tm_min: c_int,
    pub tm_hour: c_int,
    pub tm_mday: c_int,
    pub tm_mon: c_int,
    pub tm_year: c_int,
    pub tm_wday: c_int,
    pub tm_yday: c_int,
    pub tm_isdst: c_int,
    pub _pad: c_int,
    pub tm_gmtoff: c_long,
    pub tm_zone: *const c_char,
}

const _: () = assert!(core::mem::size_of::<Tm>() == 56);

impl Default for Tm {
    #[inline]
    fn default() -> Self {
        Self {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            _pad: 0,
            tm_gmtoff: 0,
            tm_zone: core::ptr::null(),
        }
    }
}
