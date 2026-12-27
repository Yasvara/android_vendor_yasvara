// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Exact Ghidra-verified `time_genoff_operation` and `time_control_operations` logic.

use core::ffi::{c_int, c_long};
use core::ptr;

use crate::abi::{
    GenoffWirePacket, TimeGenoffInfo, Tm, ATS_INVALID, NEG_EINVAL, TIME_JULIAN, TIME_MSEC,
    TIME_SECS, T_DISABLE, T_ENABLE, T_GET, T_IS_SET, T_MAX, T_SET,
};
use crate::transport::{self, DEFAULT_ABSTRACT_NAME};

extern "C" {
    fn mktime(tm: *mut Tm) -> c_long;
    fn gmtime_r(timep: *const c_long, result: *mut Tm) -> *mut Tm;
}

/// Core implementation of `time_genoff_operation(pargs)` parameterized by abstract socket name.
pub unsafe fn time_genoff_operation_on(
    pargs: *mut TimeGenoffInfo,
    socket_name: &[u8],
) -> c_int {
    if pargs.is_null() {
        transport::log_error(b"Lib:time_genoff_operation: Invalid input to library\0");
        return NEG_EINVAL;
    }

    let args = ptr::read(pargs);

    // Exact unsigned bounds checks from Ghidra (@0x48e4):
    // base <= 0x12 (18), unit in {1, 2, 3}, operation <= 5, p_ts != NULL.
    if (args.base as u32) > (ATS_INVALID as u32)
        || (args.unit.wrapping_sub(TIME_MSEC) as u32) > 2
        || (args.operation as u32) > (T_MAX as u32)
        || args.p_ts.is_null()
    {
        transport::log_error(b"Lib:time_genoff_operation: Invalid input arguments\0");
        return NEG_EINVAL;
    }

    let mut pkt = GenoffWirePacket::zeroed();
    pkt.base = args.base;
    // libtime_genoff.so ALWAYS sends unit = TIME_MSEC (1) on the wire.
    pkt.unit = TIME_MSEC;
    pkt.operation = args.operation;
    pkt.result = -1;

    match args.operation {
        T_SET => {
            let ms_val = match args.unit {
                TIME_MSEC => ptr::read_unaligned(args.p_ts as *const u64),
                TIME_SECS => {
                    let secs = ptr::read_unaligned(args.p_ts as *const u64);
                    match secs.checked_mul(1000) {
                        Some(v) => v,
                        None => {
                            transport::log_error(
                                b"Lib:time_genoff_operation: TIME_SECS overflow\0",
                            );
                            return NEG_EINVAL;
                        }
                    }
                }
                TIME_JULIAN => {
                    let secs = mktime(args.p_ts as *mut Tm);
                    if secs < 0 {
                        transport::log_error(b"Lib:time_genoff_operation: mktime failed\0");
                        return NEG_EINVAL;
                    }
                    match (secs as u64).checked_mul(1000) {
                        Some(v) => v,
                        None => {
                            transport::log_error(
                                b"Lib:time_genoff_operation: TIME_JULIAN overflow\0",
                            );
                            return NEG_EINVAL;
                        }
                    }
                }
                _ => return NEG_EINVAL,
            };

            pkt.value = ms_val;
            if transport::exchange_packet(socket_name, &mut pkt).is_err() {
                return NEG_EINVAL;
            }
            if pkt.result == 0 {
                0
            } else {
                transport::log_error(b"Lib:time_genoff_operation: Time Set failed\0");
                NEG_EINVAL
            }
        }
        T_GET => {
            if transport::exchange_packet(socket_name, &mut pkt).is_err() {
                return NEG_EINVAL;
            }
            if pkt.result != 0 {
                transport::log_error(b"Lib:time_genoff_operation: Time Get failed\0");
                return NEG_EINVAL;
            }

            match args.unit {
                TIME_MSEC => {
                    ptr::write_unaligned(args.p_ts as *mut u64, pkt.value);
                    0
                }
                TIME_SECS => {
                    ptr::write_unaligned(args.p_ts as *mut u64, pkt.value / 1000);
                    0
                }
                TIME_JULIAN => {
                    let secs = (pkt.value / 1000) as c_long;
                    let mut tmp = Tm::default();
                    let res = gmtime_r(&secs, &mut tmp);
                    if res.is_null() {
                        transport::log_error(b"Lib:time_genoff_operation: Invalid time\0");
                        return NEG_EINVAL;
                    }
                    ptr::write_unaligned(args.p_ts as *mut Tm, tmp);
                    0
                }
                _ => NEG_EINVAL,
            }
        }
        T_IS_SET => {
            if transport::exchange_packet(socket_name, &mut pkt).is_err() {
                return NEG_EINVAL;
            }
            // Ghidra-verified ABI quirk (@0x4c90): T_IS_SET does NOT fail on non-zero
            // pkt.result; writes pkt.value (0 or 1, full u64 on LE) to *p_ts and returns 0.
            ptr::write_unaligned(args.p_ts as *mut u64, pkt.value);
            0
        }
        _ => {
            transport::log_error(b"Lib:time_genoff_operation: Invalid operation specified\0");
            NEG_EINVAL
        }
    }
}

/// Core implementation of `time_control_operations(pargs)` parameterized by abstract socket name.
pub unsafe fn time_control_operations_on(
    pargs: *mut TimeGenoffInfo,
    socket_name: &[u8],
) -> c_int {
    if pargs.is_null() {
        transport::log_error(b"Lib:time_control_operations: Invalid input\0");
        return NEG_EINVAL;
    }

    let args = ptr::read(pargs);
    if args.p_ts.is_null() {
        transport::log_error(b"Lib:time_control_operations: NULL p_ts\0");
        return NEG_EINVAL;
    }

    if args.operation != T_DISABLE && args.operation != T_ENABLE {
        transport::log_error(b"Lib:time_control_operations: Invalid operation specified\0");
        return NEG_EINVAL;
    }

    let mut pkt = GenoffWirePacket::zeroed();
    pkt.base = args.base;
    pkt.unit = TIME_MSEC;
    pkt.operation = args.operation;
    pkt.result = -1;

    if transport::exchange_packet(socket_name, &mut pkt).is_err() {
        return NEG_EINVAL;
    }

    // Ghidra-verified (@0x4fa0): writes pkt.value to *p_ts without failing on pkt.result.
    ptr::write_unaligned(args.p_ts as *mut u64, pkt.value);
    0
}

#[inline]
pub unsafe fn time_genoff_operation_impl(pargs: *mut TimeGenoffInfo) -> c_int {
    time_genoff_operation_on(pargs, DEFAULT_ABSTRACT_NAME)
}

#[inline]
pub unsafe fn time_control_operations_impl(pargs: *mut TimeGenoffInfo) -> c_int {
    time_control_operations_on(pargs, DEFAULT_ABSTRACT_NAME)
}
