// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARM64 `CNTVCT_EL0` timetick conversion (`time_get_from_timetick`).
//!
//! Converts raw 19.2 MHz Qualcomm virtual counter ticks into Qualcomm CDMA
//! packed timestamp format:
//! - Upper 48 bits (`hi << 16`): `cnt / 24000` (1.25 ms ticks, 800 Hz)
//! - Lower 16 bits (`lo & 0xFFFF`): `((cnt % 24000) * 256) / 125` (0..49151)
//!
//! Implemented via branchless magic-constant `u128` multiply-shift with zero
//! `udiv` instructions and zero 64-bit overflow across the full `u64` domain.

/// Magic constant `ceil(2^72 / 375)` for exact division of `cnt >> 6` (`< 2^58`) by `375`.
/// Since `24000 = 64 * 375`, `cnt / 24000 == (cnt >> 6) / 375`.
/// Proof: `375 * MAGIC_DIV375 = 2^72 + 179`, and max error term `179 * (q_max + 1) ≈ 1.38e17 << MAGIC_DIV375 ≈ 1.26e19`.
const MAGIC_DIV375: u128 = 12_592_977_287_652_387_237u128;

/// Magic constant `ceil(2^32 / 125)` for exact division of `rem << 8` (`< 6_144_000`) by `125`.
/// Proof: `125 * MAGIC_DIV125 = 2^32 + 79`, and max error term `79 * 49152 = 3_883_008 << MAGIC_DIV125 = 34_359_739`.
const MAGIC_DIV125: u128 = 34_359_739u128;

/// Pack raw 19.2 MHz counter ticks into Qualcomm `time_get_from_timetick` format
/// using branchless magic-constant `u128` multiply-shift.
#[inline]
pub const fn pack_timetick(cnt: u64) -> u64 {
    // Exact `hi = cnt / 24000` for all `cnt: u64`.
    let shifted = (cnt >> 6) as u128;
    let hi = ((shifted * MAGIC_DIV375) >> 72) as u64;

    // Exact `rem = cnt % 24000`, guaranteed in `0..24000`.
    let rem = cnt - hi * 24_000;

    // Exact `lo = (rem * 256) / 125`, guaranteed in `0..49152` (fits in u16).
    let lo = ((((rem as u128) << 8) * MAGIC_DIV125) >> 32) as u64;

    (hi << 16) | (lo & 0xFFFF)
}

/// Read the hardware 19.2 MHz virtual counter on AArch64 (`CNTVCT_EL0`).
#[inline]
pub fn read_cntvct_el0() -> u64 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let cnt: u64;
        core::arch::asm!(
            "mrs {cnt}, cntvct_el0",
            cnt = out(reg) cnt,
            options(nomem, nostack, preserves_flags),
        );
        cnt
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        // Host fallback: synthesize 19.2 MHz tick count from CLOCK_MONOTONIC.
        const CLOCK_MONOTONIC: core::ffi::c_int = 1;
        #[repr(C)]
        struct Timespec {
            tv_sec: i64,
            tv_nsec: i64,
        }
        extern "C" {
            fn clock_gettime(clk_id: core::ffi::c_int, tp: *mut Timespec) -> core::ffi::c_int;
        }
        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) } == 0 {
            let ns = (ts.tv_sec as u128)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec.max(0) as u128);
            ((ns * 19_200_000) / 1_000_000_000) as u64
        } else {
            0
        }
    }
}

/// Implementation of `uint64_t time_get_from_timetick(void)`.
#[inline]
pub fn get_from_timetick() -> u64 {
    pack_timetick(read_cntvct_el0())
}
