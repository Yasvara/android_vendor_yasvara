// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{c_int, c_void};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use crate::abi::{
    GenoffWirePacket, TimeGenoffInfo, Tm, ATS_INVALID, ATS_MAX, ATS_TOD, ATS_UTC, NEG_EINVAL,
    TIME_20MS_FRAME, TIME_JULIAN, TIME_MSEC, TIME_SECS, TIME_STAMP, T_DISABLE, T_ENABLE, T_GET,
    T_IS_SET, T_SET,
};
use crate::ops::{time_control_operations_on, time_genoff_operation_on};
use crate::timetick::{get_from_timetick, pack_timetick};

const AF_UNIX: c_int = 1;
const SOCK_STREAM: c_int = 1;

#[repr(C)]
struct SockAddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn listen(fd: c_int, backlog: c_int) -> c_int;
    fn accept(fd: c_int, addr: *mut c_void, addrlen: *mut u32) -> c_int;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn close(fd: c_int) -> c_int;
    fn getpid() -> c_int;
}

static NEXT_SOCK_ID: AtomicU64 = AtomicU64::new(0);

fn unique_abstract_name(tag: &str) -> Vec<u8> {
    let id = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);
    let pid = unsafe { getpid() };
    format!("yasvara_tg_{tag}_{pid}_{id}").into_bytes()
}

fn spawn_mock_daemon<F>(sock_name: Vec<u8>, count: usize, mut handler: F) -> thread::JoinHandle<()>
where
    F: FnMut(GenoffWirePacket) -> GenoffWirePacket + Send + 'static,
{
    let lfd = unsafe { socket(AF_UNIX, SOCK_STREAM, 0) };
    assert!(lfd >= 0, "socket failed");

    let mut addr = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0u8; 108],
    };
    addr.sun_path[0] = 0;
    addr.sun_path[1..1 + sock_name.len()].copy_from_slice(&sock_name);
    let addrlen = (2 + 1 + sock_name.len()) as u32;
    assert_eq!(
        unsafe { bind(lfd, (&addr as *const SockAddrUn).cast(), addrlen) },
        0,
        "bind failed"
    );
    assert_eq!(unsafe { listen(lfd, 8) }, 0, "listen failed");

    thread::spawn(move || {
        for _ in 0..count {
            let cfd = unsafe { accept(lfd, std::ptr::null_mut(), std::ptr::null_mut()) };
            assert!(cfd >= 0, "accept failed");
            let mut pkt = GenoffWirePacket::zeroed();
            let mut got = 0usize;
            while got < GenoffWirePacket::SIZE {
                let n = unsafe {
                    recv(
                        cfd,
                        pkt.as_bytes_mut()[got..].as_mut_ptr().cast(),
                        GenoffWirePacket::SIZE - got,
                        0,
                    )
                };
                assert!(n > 0, "short recv");
                got += n as usize;
            }
            let reply = handler(pkt);
            let mut sent = 0usize;
            while sent < GenoffWirePacket::SIZE {
                let n = unsafe {
                    send(
                        cfd,
                        reply.as_bytes()[sent..].as_ptr().cast(),
                        GenoffWirePacket::SIZE - sent,
                        0,
                    )
                };
                assert!(n > 0, "short send");
                sent += n as usize;
            }
            unsafe {
                let _ = close(cfd);
            }
        }
        unsafe {
            let _ = close(lfd);
        }
    })
}

#[test]
fn test_abi_layouts_and_constants() {
    assert_eq!(core::mem::size_of::<TimeGenoffInfo>(), 24);
    assert_eq!(core::mem::offset_of!(TimeGenoffInfo, base), 0x00);
    assert_eq!(core::mem::offset_of!(TimeGenoffInfo, p_ts), 0x08);
    assert_eq!(core::mem::offset_of!(TimeGenoffInfo, unit), 0x10);
    assert_eq!(core::mem::offset_of!(TimeGenoffInfo, operation), 0x14);

    assert_eq!(core::mem::size_of::<GenoffWirePacket>(), 32);
    assert_eq!(core::mem::offset_of!(GenoffWirePacket, base), 0x00);
    assert_eq!(core::mem::offset_of!(GenoffWirePacket, unit), 0x04);
    assert_eq!(core::mem::offset_of!(GenoffWirePacket, operation), 0x08);
    assert_eq!(core::mem::offset_of!(GenoffWirePacket, value), 0x10);
    assert_eq!(core::mem::offset_of!(GenoffWirePacket, result), 0x18);

    assert_eq!(core::mem::size_of::<Tm>(), 56);
    assert_eq!(TIME_STAMP, 0);
    assert_eq!(TIME_MSEC, 1);
    assert_eq!(TIME_SECS, 2);
    assert_eq!(TIME_JULIAN, 3);
    assert_eq!(TIME_20MS_FRAME, 4);
    assert_eq!(ATS_INVALID, 18);
    assert_eq!(ATS_MAX, 19);
}

#[test]
fn test_timetick_magic_div_exact_parity() {
    let ref_pack = |cnt: u64| -> u64 {
        let hi = cnt / 24_000;
        let rem = cnt % 24_000;
        let lo = (rem * 256) / 125;
        (hi << 16) | (lo & 0xFFFF)
    };

    // Exhaustively verify all 24,000 remainders across multiple base offsets.
    for r in 0..24_000u64 {
        assert_eq!(pack_timetick(r), ref_pack(r));
        let large = 1_000_000_000u64 * 24_000 + r;
        assert_eq!(pack_timetick(large), ref_pack(large));
    }

    // Verify boundary values including near 2^56 and u64::MAX (where stock UBSAN aborts).
    let edge_cases = [
        0u64,
        1,
        124,
        125,
        23_999,
        24_000,
        24_001,
        19_200_000,
        (1u64 << 55) - 1,
        (1u64 << 56) - 1,
        1u64 << 56,
        (1u64 << 63) - 1,
        u64::MAX - 24_000,
        u64::MAX - 1,
        u64::MAX,
    ];
    for &cnt in &edge_cases {
        assert_eq!(pack_timetick(cnt), ref_pack(cnt), "mismatch at cnt={cnt}");
    }

    // Verify stock algebraic equivalence: ((cnt * 256)/125 - (cnt/24000)*49152) for cnt < 2^56.
    for &cnt in &[0u64, 1, 777, 23_999, 24_000, 123_456_789_012, (1u64 << 55) + 12_345] {
        let hi = cnt / 24_000;
        let stock_lo = ((cnt * 256) / 125) - hi * 49_152;
        assert_eq!(pack_timetick(cnt), (hi << 16) | (stock_lo & 0xFFFF));
    }

    // Live hardware/host call returns monotonic non-panicking value.
    let t1 = get_from_timetick();
    let t2 = get_from_timetick();
    assert!(t2 >= t1);
}

#[test]
fn test_argument_validation() {
    let sock = unique_abstract_name("argval");
    let mut val: u64 = 0;

    // NULL pargs -> -EINVAL
    assert_eq!(unsafe { time_genoff_operation_on(std::ptr::null_mut(), &sock) }, NEG_EINVAL);
    assert_eq!(unsafe { time_control_operations_on(std::ptr::null_mut(), &sock) }, NEG_EINVAL);

    // NULL p_ts -> -EINVAL
    let mut info = TimeGenoffInfo {
        base: ATS_TOD,
        p_ts: std::ptr::null_mut(),
        unit: TIME_MSEC,
        operation: T_GET,
    };
    assert_eq!(unsafe { time_genoff_operation_on(&mut info, &sock) }, NEG_EINVAL);

    // base = -1 and base = 19 -> -EINVAL
    for bad_base in [-1, ATS_MAX, 100] {
        let mut info = TimeGenoffInfo {
            base: bad_base,
            p_ts: (&mut val as *mut u64).cast(),
            unit: TIME_MSEC,
            operation: T_GET,
        };
        assert_eq!(unsafe { time_genoff_operation_on(&mut info, &sock) }, NEG_EINVAL);
    }

    // Invalid units: TIME_STAMP (0), TIME_20MS_FRAME (4), -1
    for bad_unit in [TIME_STAMP, TIME_20MS_FRAME, -1] {
        let mut info = TimeGenoffInfo {
            base: ATS_TOD,
            p_ts: (&mut val as *mut u64).cast(),
            unit: bad_unit,
            operation: T_GET,
        };
        assert_eq!(unsafe { time_genoff_operation_on(&mut info, &sock) }, NEG_EINVAL);
    }

    // Invalid operations in time_genoff_operation (T_DISABLE, T_ENABLE, 5, 6, -1)
    for bad_op in [T_DISABLE, T_ENABLE, 5, 6, -1] {
        let mut info = TimeGenoffInfo {
            base: ATS_TOD,
            p_ts: (&mut val as *mut u64).cast(),
            unit: TIME_MSEC,
            operation: bad_op,
        };
        assert_eq!(unsafe { time_genoff_operation_on(&mut info, &sock) }, NEG_EINVAL);
    }

    // Invalid operations in time_control_operations (T_SET, T_GET, T_IS_SET)
    for bad_op in [T_SET, T_GET, T_IS_SET, 5] {
        let mut info = TimeGenoffInfo {
            base: ATS_TOD,
            p_ts: (&mut val as *mut u64).cast(),
            unit: TIME_MSEC,
            operation: bad_op,
        };
        assert_eq!(unsafe { time_control_operations_on(&mut info, &sock) }, NEG_EINVAL);
    }
}

#[test]
fn test_wire_roundtrip_all_ops_and_units() {
    let sock = unique_abstract_name("roundtrip");

    // 7 transactions:
    // 1. T_SET TIME_MSEC (base=ATS_TOD)
    // 2. T_SET TIME_SECS (base=ATS_UTC) -> wire receives secs * 1000 with unit=1!
    // 3. T_GET TIME_MSEC (base=ATS_UTC)
    // 4. T_GET TIME_SECS (base=ATS_UTC) -> client divides by 1000!
    // 5. T_GET TIME_JULIAN (base=ATS_UTC) -> gmtime_r(ms / 1000)
    // 6. T_IS_SET (base=ATS_INVALID=18) with non-zero pkt.result quirk!
    // 7. time_control_operations T_DISABLE + T_ENABLE (8 total)
    let stored_ms = std::sync::Arc::new(AtomicU64::new(0));
    let stored_srv = stored_ms.clone();

    let srv = spawn_mock_daemon(sock.clone(), 9, move |mut pkt| {
        // Wire packet MUST ALWAYS have unit == TIME_MSEC (1) and initial result == -1.
        assert_eq!(pkt.unit, TIME_MSEC);
        assert_eq!(pkt.result, -1);
        match pkt.operation {
            T_SET => {
                stored_srv.store(pkt.value, Ordering::SeqCst);
                pkt.result = 0;
            }
            T_GET => {
                pkt.value = stored_srv.load(Ordering::SeqCst);
                pkt.result = 0;
            }
            T_IS_SET => {
                // Intentionally return non-zero pkt.result (-1) with value = 1
                // to verify Ghidra ABI quirk: T_IS_SET does NOT fail on pkt.result.
                pkt.value = 1;
                pkt.result = -1;
            }
            T_DISABLE => {
                pkt.value = 1;
                pkt.result = 0;
            }
            T_ENABLE => {
                pkt.value = 0;
                pkt.result = -5; // Also must not fail in time_control_operations
            }
            _ => panic!("unexpected op {}", pkt.operation),
        }
        pkt
    });

    // 1. T_SET TIME_MSEC
    let mut ms_in: u64 = 1_700_000_000_456;
    let mut info = TimeGenoffInfo {
        base: ATS_TOD,
        p_ts: (&mut ms_in as *mut u64).cast(),
        unit: TIME_MSEC,
        operation: T_SET,
    };
    assert_eq!(unsafe { time_genoff_operation_on(&mut info, &sock) }, 0);
    assert_eq!(stored_ms.load(Ordering::SeqCst), 1_700_000_000_456);

    // 2. T_SET TIME_SECS (2023-11-14 22:13:20 UTC = 1_700_000_000 s)
    let mut secs_in: u64 = 1_700_000_000;
    let mut info = TimeGenoffInfo {
        base: ATS_UTC,
        p_ts: (&mut secs_in as *mut u64).cast(),
        unit: TIME_SECS,
        operation: T_SET,
    };
    assert_eq!(unsafe { time_genoff_operation_on(&mut info, &sock) }, 0);
    assert_eq!(stored_ms.load(Ordering::SeqCst), 1_700_000_000_000);

    // 3. T_GET TIME_MSEC
    let mut ms_out: u64 = 0;
    let mut info = TimeGenoffInfo {
        base: ATS_UTC,
        p_ts: (&mut ms_out as *mut u64).cast(),
        unit: TIME_MSEC,
        operation: T_GET,
    };
    assert_eq!(unsafe { time_genoff_operation_on(&mut info, &sock) }, 0);
    assert_eq!(ms_out, 1_700_000_000_000);

    // 4. T_GET TIME_SECS
    let mut secs_out: u64 = 0;
    let mut info = TimeGenoffInfo {
        base: ATS_UTC,
        p_ts: (&mut secs_out as *mut u64).cast(),
        unit: TIME_SECS,
        operation: T_GET,
    };
    assert_eq!(unsafe { time_genoff_operation_on(&mut info, &sock) }, 0);
    assert_eq!(secs_out, 1_700_000_000);

    // 5. T_GET TIME_JULIAN -> 2023-11-14 22:13:20 UTC
    let mut tm_out = Tm::default();
    let mut info = TimeGenoffInfo {
        base: ATS_UTC,
        p_ts: (&mut tm_out as *mut Tm).cast(),
        unit: TIME_JULIAN,
        operation: T_GET,
    };
    assert_eq!(unsafe { time_genoff_operation_on(&mut info, &sock) }, 0);
    assert_eq!(tm_out.tm_year + 1900, 2023);
    assert_eq!(tm_out.tm_mon + 1, 11);
    assert_eq!(tm_out.tm_mday, 14);
    assert_eq!(tm_out.tm_hour, 22);
    assert_eq!(tm_out.tm_min, 13);
    assert_eq!(tm_out.tm_sec, 20);

    // 5b. T_SET TIME_JULIAN (mktime * 1000 sent on wire with unit == TIME_MSEC)
    let mut tm_in = tm_out;
    let mut info = TimeGenoffInfo {
        base: ATS_UTC,
        p_ts: (&mut tm_in as *mut Tm).cast(),
        unit: TIME_JULIAN,
        operation: T_SET,
    };
    assert_eq!(unsafe { time_genoff_operation_on(&mut info, &sock) }, 0);
    assert_eq!(stored_ms.load(Ordering::SeqCst) % 1000, 0);
    assert!(stored_ms.load(Ordering::SeqCst) > 1_699_000_000_000);

    // 6. T_IS_SET on base=18 (ATS_INVALID) with non-zero pkt.result -> returns 0 and writes 1.
    let mut is_set: u64 = 0xDEAD_BEEF;
    let mut info = TimeGenoffInfo {
        base: ATS_INVALID,
        p_ts: (&mut is_set as *mut u64).cast(),
        unit: TIME_JULIAN,
        operation: T_IS_SET,
    };
    assert_eq!(unsafe { time_genoff_operation_on(&mut info, &sock) }, 0);
    assert_eq!(is_set, 1);

    // 7. time_control_operations T_DISABLE
    let mut ctrl_out: u64 = 99;
    let mut info = TimeGenoffInfo {
        base: ATS_TOD,
        p_ts: (&mut ctrl_out as *mut u64).cast(),
        unit: TIME_MSEC,
        operation: T_DISABLE,
    };
    assert_eq!(unsafe { time_control_operations_on(&mut info, &sock) }, 0);
    assert_eq!(ctrl_out, 1);

    // 8. time_control_operations T_ENABLE
    let mut ctrl_out: u64 = 99;
    let mut info = TimeGenoffInfo {
        base: ATS_TOD,
        p_ts: (&mut ctrl_out as *mut u64).cast(),
        unit: TIME_MSEC,
        operation: T_ENABLE,
    };
    assert_eq!(unsafe { time_control_operations_on(&mut info, &sock) }, 0);
    assert_eq!(ctrl_out, 0);

    srv.join().unwrap();
}

#[test]
fn test_server_failure_returns_neg_einval() {
    let sock = unique_abstract_name("err");
    let srv = spawn_mock_daemon(sock.clone(), 2, |mut pkt| {
        pkt.result = -22;
        pkt
    });

    let mut val: u64 = 1234;
    let mut set_info = TimeGenoffInfo {
        base: ATS_TOD,
        p_ts: (&mut val as *mut u64).cast(),
        unit: TIME_MSEC,
        operation: T_SET,
    };
    assert_eq!(unsafe { time_genoff_operation_on(&mut set_info, &sock) }, NEG_EINVAL);

    let mut get_info = TimeGenoffInfo {
        base: ATS_TOD,
        p_ts: (&mut val as *mut u64).cast(),
        unit: TIME_MSEC,
        operation: T_GET,
    };
    assert_eq!(unsafe { time_genoff_operation_on(&mut get_info, &sock) }, NEG_EINVAL);

    srv.join().unwrap();
}
