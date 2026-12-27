// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Qualcomm DIAG 64-bit timestamps (`ts_get`, `ts_get_lohi`, `time_get_from_timetick`) and
//! exact 32-byte `#time_genoff` socket client (`time_genoff_operation`, `time_control_operations`)
//! required for `libdrmtime.so` interposition parity.

use core::ffi::{c_int, c_long};
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::abi::{
    PosixTm, TimeGenoffInfoType, TimeGenoffWirePacket, TIME_GENOFF_MAX_BASE,
    TIME_GENOFF_OP_DISABLE, TIME_GENOFF_OP_ENABLE, TIME_GENOFF_OP_GET, TIME_GENOFF_OP_IS_SET,
    TIME_GENOFF_OP_SET, TIME_GENOFF_UNIT_JULIAN, TIME_GENOFF_UNIT_MSEC, TIME_GENOFF_UNIT_SECS,
};
use crate::sys::{
    self, SockAddrUn, Timeval, AF_UNIX, EINVAL, MSG_NOSIGNAL, SOCK_CLOEXEC, SOCK_STREAM,
    SOL_SOCKET, SO_RCVTIMEO, SO_SNDTIMEO,
};

/// GPS epoch offset: Jan 6, 1980 00:00:00 UTC in Unix seconds (`0x12D53D80`).
const GPS_EPOCH_OFFSET_SECS: u64 = 315_964_800;

/// Timestamp source switch received from `TIMESTAMP_SWITCH_TYPE` (`0x0032_0000`).
/// `0` = `gettimeofday` (default from `yasvara-diagd`), `1` = ARM64 `cntvct_el0`.
static TIMESTAMP_SWITCH: AtomicI32 = AtomicI32::new(0);

#[inline]
pub fn set_timestamp_switch(val: i32) {
    TIMESTAMP_SWITCH.store(val, Ordering::Release);
}

#[inline]
pub fn get_timestamp_switch() -> i32 {
    TIMESTAMP_SWITCH.load(Ordering::Acquire)
}

/// Converts Unix `(tv_sec, tv_usec)` into Qualcomm 64-bit DIAG timestamp (1.25 ms ticks in `[63:16]`).
#[inline]
pub fn diag_ts_from_timeval(tv_sec: i64, tv_usec: i64) -> u64 {
    let sec_u = if tv_sec >= 0 { tv_sec as u64 } else { 0 };
    let gps_sec = if sec_u >= GPS_EPOCH_OFFSET_SECS {
        sec_u - GPS_EPOCH_OFFSET_SECS
    } else {
        sec_u
    };
    let usec_u = if tv_usec >= 0 { tv_usec as u64 } else { 0 };
    let ms = gps_sec.saturating_mul(1000).saturating_add(usec_u / 1000);
    // 1.25 ms units = (ms * 4) / 5 placed in bits [63:16], lower 16 bits zero.
    let ticks_1p25ms = ((ms as u128 * 4) / 5) as u64;
    ticks_1p25ms << 16
}

/// Converts a 19.2 MHz ARM64 `cntvct_el0` counter value into Qualcomm 64-bit DIAG timestamp.
#[inline]
pub fn diag_ts_from_timetick(ticks_19p2mhz: u64) -> u64 {
    let upper = ticks_19p2mhz / 24_000; // 19.2 MHz / 800 Hz = 24,000 ticks per 1.25 ms
    let rem = ticks_19p2mhz % 24_000;
    // Exact equivalent of `((t * 256) / 125) - (upper * 0xC000)` without overflow:
    let lower = (rem * 256) / 125;
    (upper << 16) | (lower & 0xFFFF)
}

/// Reads hardware `cntvct_el0` on ARM64 (or monotonic fallback on host x86_64) as DIAG timestamp.
#[inline]
pub fn time_get_from_timetick() -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let cntvct: u64;
        unsafe {
            core::arch::asm!("mrs {}, cntvct_el0", out(reg) cntvct, options(nomem, nostack, preserves_flags));
        }
        diag_ts_from_timetick(cntvct)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut ts = sys::Timespec::default();
        if unsafe { sys::clock_gettime(sys::CLOCK_MONOTONIC, &mut ts) } == 0 {
            let ns = (ts.tv_sec as u128) * 1_000_000_000 + (ts.tv_nsec as u128);
            let ticks = ((ns * 19_200_000) / 1_000_000_000) as u64;
            diag_ts_from_timetick(ticks)
        } else {
            0
        }
    }
}

/// Returns current 64-bit Qualcomm DIAG timestamp (mode 0 = `gettimeofday`, mode 1 = `cntvct_el0`).
#[inline]
pub fn ts_now() -> u64 {
    if get_timestamp_switch() == 1 {
        return time_get_from_timetick();
    }
    let mut tv = Timeval::default();
    if unsafe { sys::gettimeofday(&mut tv, ptr::null_mut()) } == 0 {
        diag_ts_from_timeval(tv.tv_sec, tv.tv_usec)
    } else {
        0
    }
}

/// Populates `*ts` with current 64-bit DIAG timestamp.
#[inline]
pub unsafe fn ts_get(ts: *mut u64) {
    if !ts.is_null() {
        ptr::write_unaligned(ts, ts_now());
    }
}

/// Populates `*lo` and `*hi` with the low/high 32-bit halves of current DIAG timestamp.
#[inline]
pub unsafe fn ts_get_lohi(lo: *mut u32, hi: *mut u32) {
    let ts = ts_now();
    if !lo.is_null() {
        *lo = ts as u32;
    }
    if !hi.is_null() {
        *hi = (ts >> 32) as u32;
    }
}

// ============================================================================
// `#time_genoff` 32-Byte IPC Client (`time_genoff_operation`, `time_control_operations`)
// ============================================================================

/// Builds abstract `AF_UNIX` socket address for `"\0time_genoff"` (`addrlen = 14`).
#[inline]
pub fn build_genoff_sockaddr(abstract_name: &[u8]) -> (SockAddrUn, u32) {
    let mut addr = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0u8; 108],
    };
    let n = abstract_name.len().min(106);
    addr.sun_path[0] = 0; // abstract namespace NUL
    addr.sun_path[1..1 + n].copy_from_slice(&abstract_name[..n]);
    // sun_family (2) + leading NUL (1) + name bytes (11 for "time_genoff") = 14 (0x0e).
    let addrlen = (2 + 1 + n) as u32;
    (addr, addrlen)
}

/// Exchanges one 32-byte `TimeGenoffWirePacket` over an abstract `AF_UNIX` `SOCK_STREAM` socket.
pub fn genoff_exchange_on(
    abstract_name: &[u8],
    mut req: TimeGenoffWirePacket,
    timeout_secs: c_long,
) -> Result<TimeGenoffWirePacket, c_int> {
    let fd = unsafe { sys::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(-EINVAL);
    }

    let tv = Timeval {
        tv_sec: timeout_secs,
        tv_usec: 0,
    };
    unsafe {
        let _ = sys::setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&tv as *const Timeval).cast(),
            size_of::<Timeval>() as u32,
        );
        let _ = sys::setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            (&tv as *const Timeval).cast(),
            size_of::<Timeval>() as u32,
        );
    }

    let (addr, addrlen) = build_genoff_sockaddr(abstract_name);
    if unsafe { sys::connect(fd, (&addr as *const SockAddrUn).cast(), addrlen) } < 0 {
        unsafe { sys::close(fd) };
        return Err(-EINVAL);
    }

    let sent = unsafe {
        sys::sendto(
            fd,
            (&req as *const TimeGenoffWirePacket).cast(),
            size_of::<TimeGenoffWirePacket>(),
            MSG_NOSIGNAL,
            ptr::null(),
            0,
        )
    };
    if sent < 0 || sent as usize != size_of::<TimeGenoffWirePacket>() {
        unsafe { sys::close(fd) };
        return Err(-EINVAL);
    }

    let recvd = unsafe {
        sys::recvfrom(
            fd,
            (&mut req as *mut TimeGenoffWirePacket).cast(),
            size_of::<TimeGenoffWirePacket>(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    unsafe { sys::close(fd) };

    if recvd < 0 || recvd as usize != size_of::<TimeGenoffWirePacket>() {
        return Err(-EINVAL);
    }
    Ok(req)
}

/// Core `time_genoff_operation` implementation parameterized by abstract socket name (for testing).
pub unsafe fn time_genoff_operation_on(
    pargs: *mut TimeGenoffInfoType,
    abstract_name: &[u8],
    timeout_secs: c_long,
) -> c_int {
    if pargs.is_null() {
        return -EINVAL;
    }
    let info = *pargs;
    if info.base > TIME_GENOFF_MAX_BASE
        || !(TIME_GENOFF_UNIT_MSEC..=TIME_GENOFF_UNIT_JULIAN).contains(&info.unit)
        || info.operation > 5
        || info.p_ts_val.is_null()
    {
        return -EINVAL;
    }

    match info.operation {
        TIME_GENOFF_OP_SET => {
            let ts_ms: u64 = match info.unit {
                TIME_GENOFF_UNIT_MSEC => ptr::read_unaligned(info.p_ts_val as *const u64),
                TIME_GENOFF_UNIT_SECS => {
                    let secs = ptr::read_unaligned(info.p_ts_val as *const u64);
                    match secs.checked_mul(1000) {
                        Some(v) => v,
                        None => return -EINVAL,
                    }
                }
                TIME_GENOFF_UNIT_JULIAN => {
                    let mut tm_copy = ptr::read_unaligned(info.p_ts_val as *const PosixTm);
                    let secs = sys::mktime(&mut tm_copy);
                    if secs < 0 {
                        return -EINVAL;
                    }
                    match (secs as u64).checked_mul(1000) {
                        Some(v) => v,
                        None => return -EINVAL,
                    }
                }
                _ => return -EINVAL,
            };

            let req = TimeGenoffWirePacket {
                base: info.base,
                unit: TIME_GENOFF_UNIT_MSEC,
                operation: TIME_GENOFF_OP_SET,
                reserved: 0,
                ts_val: ts_ms,
                result: -1,
                pad: 0,
            };
            match genoff_exchange_on(abstract_name, req, timeout_secs) {
                Ok(rsp) if rsp.result == 0 => 0,
                _ => -EINVAL,
            }
        }
        TIME_GENOFF_OP_GET => {
            let req = TimeGenoffWirePacket {
                base: info.base,
                unit: TIME_GENOFF_UNIT_MSEC,
                operation: TIME_GENOFF_OP_GET,
                reserved: 0,
                ts_val: 0,
                result: -1,
                pad: 0,
            };
            let rsp = match genoff_exchange_on(abstract_name, req, timeout_secs) {
                Ok(r) if r.result == 0 => r,
                _ => return -EINVAL,
            };
            match info.unit {
                TIME_GENOFF_UNIT_MSEC => {
                    ptr::write_unaligned(info.p_ts_val as *mut u64, rsp.ts_val);
                    0
                }
                TIME_GENOFF_UNIT_SECS => {
                    ptr::write_unaligned(info.p_ts_val as *mut u64, rsp.ts_val / 1000);
                    0
                }
                TIME_GENOFF_UNIT_JULIAN => {
                    let secs = (rsp.ts_val / 1000) as c_long;
                    let mut out_tm = PosixTm::default();
                    if sys::gmtime_r(&secs, &mut out_tm).is_null() {
                        return -EINVAL;
                    }
                    ptr::write_unaligned(info.p_ts_val as *mut PosixTm, out_tm);
                    0
                }
                _ => -EINVAL,
            }
        }
        TIME_GENOFF_OP_IS_SET => {
            let req = TimeGenoffWirePacket {
                base: info.base,
                unit: TIME_GENOFF_UNIT_MSEC,
                operation: TIME_GENOFF_OP_IS_SET,
                reserved: 0,
                ts_val: 0,
                result: -1,
                pad: 0,
            };
            match genoff_exchange_on(abstract_name, req, timeout_secs) {
                Ok(rsp) => {
                    ptr::write_unaligned(info.p_ts_val as *mut u64, rsp.ts_val);
                    0
                }
                Err(e) => e,
            }
        }
        TIME_GENOFF_OP_DISABLE | TIME_GENOFF_OP_ENABLE => {
            time_control_operations_on(pargs, abstract_name, timeout_secs)
        }
        _ => -EINVAL,
    }
}

pub unsafe fn time_control_operations_on(
    pargs: *mut TimeGenoffInfoType,
    abstract_name: &[u8],
    timeout_secs: c_long,
) -> c_int {
    if pargs.is_null() {
        return -EINVAL;
    }
    let info = *pargs;
    if info.base > TIME_GENOFF_MAX_BASE
        || (info.operation != TIME_GENOFF_OP_DISABLE && info.operation != TIME_GENOFF_OP_ENABLE)
    {
        return -EINVAL;
    }
    let req = TimeGenoffWirePacket {
        base: info.base,
        unit: TIME_GENOFF_UNIT_MSEC,
        operation: info.operation,
        reserved: 0,
        ts_val: 0,
        result: -1,
        pad: 0,
    };
    match genoff_exchange_on(abstract_name, req, timeout_secs) {
        Ok(rsp) if rsp.result == 0 => 0,
        _ => -EINVAL,
    }
}

#[inline]
pub unsafe fn time_genoff_operation(pargs: *mut TimeGenoffInfoType) -> c_int {
    time_genoff_operation_on(pargs, b"time_genoff", 10)
}

#[inline]
pub unsafe fn time_control_operations(pargs: *mut TimeGenoffInfoType) -> c_int {
    time_control_operations_on(pargs, b"time_genoff", 10)
}
