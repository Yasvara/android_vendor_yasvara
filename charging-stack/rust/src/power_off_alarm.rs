// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` decision & UTC RTC epoch engine for `/vendor/bin/power_off_alarm`.
//!
//! 1-to-1 clean-room port of Qualcomm's `power_off_alarm` daemon logic:
//! - Converts `struct rtc_time` (UTC) to UNIX epoch seconds without libc timezone state.
//! - Evaluates whether to wait on `CLOCK_BOOTTIME_ALARM`, reboot immediately with
//!   reason `"rtc"` (within the 60 s grace window minus 10 s boot margin), or exit
//!   as missed — using overflow-safe checked arithmetic throughout.

/// Return codes for `yas_poa_evaluate`.
pub const YAS_POA_EXIT_INVALID: u32 = 0;
pub const YAS_POA_WAIT_ALARM: u32 = 1;
pub const YAS_POA_REBOOT_NOW: u32 = 2;
pub const YAS_POA_MISSED: u32 = 3;

/// Grace window constants matching stock `power_off_alarm` (`0x3c` = 60 s, `10` = 10 s).
const ALARM_GRACE_WINDOW_SEC: i64 = 60;
const ALARM_BOOT_MARGIN_SEC: i64 = 10;

/// Converts a UTC `struct rtc_time` (`year` = years since 1900, `mon` = 0..11,
/// `mday` = 1..31, `hour` = 0..23, `min` = 0..59, `sec` = 0..60) into UNIX epoch
/// seconds. Returns `-1` on out-of-range fields or negative epoch.
pub fn rtc_tm_to_utc_epoch(
    sec: i32,
    min: i32,
    hour: i32,
    mday: i32,
    mon: i32,
    year_since_1900: i32,
) -> i64 {
    if !(0..=60).contains(&sec)
        || !(0..=59).contains(&min)
        || !(0..=23).contains(&hour)
        || !(1..=31).contains(&mday)
        || !(0..=11).contains(&mon)
        || !(70..=1000).contains(&year_since_1900)
    {
        return -1;
    }

    // Howard Hinnant's civil-to-days algorithm (proleptic Gregorian calendar).
    let y_full = (year_since_1900 as i64) + 1900;
    let m = (mon as i64) + 1; // 1..12
    let d = mday as i64;

    let y = if m <= 2 { y_full - 1 } else { y_full };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400); // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    let days_since_epoch = era * 146_097 + doe - 719_468;

    let epoch = days_since_epoch
        .checked_mul(86_400)
        .and_then(|s| s.checked_add((hour as i64) * 3_600))
        .and_then(|s| s.checked_add((min as i64) * 60))
        .and_then(|s| s.checked_add(sec as i64));

    match epoch {
        Some(v) if v >= 0 => v,
        _ => -1,
    }
}

/// Evaluates the power-off alarm state given RTC alarm epoch, current RTC epoch,
/// and `CLOCK_BOOTTIME` seconds.
///
/// Mirrors stock `main_cfi`:
/// - `alarm_sec <= 0 || rtc_sec <= 0` -> `YAS_POA_EXIT_INVALID`
/// - `rtc_sec < alarm_sec` -> `YAS_POA_WAIT_ALARM` with `wait_sec = alarm_sec - rtc_sec`
/// - `rtc_sec >= alarm_sec`:
///     if `rtc_sec + boottime_sec + 10 <= alarm_sec + 60` -> `YAS_POA_REBOOT_NOW`
///     else -> `YAS_POA_MISSED`
pub fn evaluate_alarm(alarm_sec: i64, rtc_sec: i64, boottime_sec: i64) -> (u32, i64) {
    if alarm_sec <= 0 || rtc_sec <= 0 || boottime_sec < 0 {
        return (YAS_POA_EXIT_INVALID, 0);
    }

    if rtc_sec < alarm_sec {
        return match alarm_sec.checked_sub(rtc_sec) {
            Some(wait) if wait > 0 => (YAS_POA_WAIT_ALARM, wait),
            _ => (YAS_POA_EXIT_INVALID, 0),
        };
    }

    let lhs = rtc_sec
        .checked_add(boottime_sec)
        .and_then(|v| v.checked_add(ALARM_BOOT_MARGIN_SEC));
    let rhs = alarm_sec.checked_add(ALARM_GRACE_WINDOW_SEC);

    match (lhs, rhs) {
        (Some(l), Some(r)) if l <= r => (YAS_POA_REBOOT_NOW, 0),
        _ => (YAS_POA_MISSED, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_epoch_known_dates() {
        // 1970-01-01 00:00:00 UTC
        assert_eq!(rtc_tm_to_utc_epoch(0, 0, 0, 1, 0, 70), 0);
        // 2024-02-29 12:34:56 UTC (leap day)
        assert_eq!(rtc_tm_to_utc_epoch(56, 34, 12, 29, 1, 124), 1_709_210_096);
        // 2026-12-12 04:20:00 UTC
        assert_eq!(rtc_tm_to_utc_epoch(0, 20, 4, 12, 11, 126), 1_797_049_200);
        // Invalid year (< 1970)
        assert_eq!(rtc_tm_to_utc_epoch(0, 0, 0, 1, 0, 69), -1);
    }

    #[test]
    fn evaluate_future_alarm_waits() {
        let (action, wait) = evaluate_alarm(1_797_050_000, 1_797_049_200, 5);
        assert_eq!(action, YAS_POA_WAIT_ALARM);
        assert_eq!(wait, 800);
    }

    #[test]
    fn evaluate_due_within_grace_reboots() {
        // rtc_sec = alarm_sec + 20, boottime = 15 => 20 + 15 + 10 = 45 <= 60
        let (action, wait) = evaluate_alarm(1_797_050_000, 1_797_050_020, 15);
        assert_eq!(action, YAS_POA_REBOOT_NOW);
        assert_eq!(wait, 0);
    }

    #[test]
    fn evaluate_past_grace_misses() {
        // rtc_sec = alarm_sec + 55, boottime = 10 => 55 + 10 + 10 = 75 > 60
        let (action, _) = evaluate_alarm(1_797_050_000, 1_797_050_055, 10);
        assert_eq!(action, YAS_POA_MISSED);
    }

    #[test]
    fn evaluate_zero_or_overflow_safe() {
        assert_eq!(evaluate_alarm(0, 100, 0).0, YAS_POA_EXIT_INVALID);
        assert_eq!(evaluate_alarm(100, 0, 0).0, YAS_POA_EXIT_INVALID);
        assert_eq!(evaluate_alarm(i64::MAX, i64::MAX, 10).0, YAS_POA_MISSED);
    }
}
