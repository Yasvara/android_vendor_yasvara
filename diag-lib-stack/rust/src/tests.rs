// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Comprehensive host unit & integration test suite for `libdiag_yasvara`.

use core::ffi::{c_char, c_int, c_void};
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use crate::abi::{
    DiagDciHealthStats, DiagPktUserTableEntryType, DiagPktUserTableType, LogHdrType, MsgConstType,
    MsgQsrConstType, PosixTm, TimeGenoffInfoType, TimeGenoffWirePacket, DCI_DATA_TYPE,
    DCI_LOG_TYPE, DELAYED_RSP_ID_RSP_TYPE, DELAYED_RSP_TYPE, DIAGPKT_NO_SUBSYS_ID,
    DIAGPKT_PATTERN, DIAGPKT_TAIL_CANARY, DIAG_DCI_NOT_SUPPORTED, DIAG_DCI_NO_ERROR,
    DIAG_DCI_NO_REG, DIAG_DCI_PARAM_FAIL, DIAG_EVENT_REPORT_F, DIAG_EXT_MSG_F, DIAG_LOG_F,
    DIAG_QSR_EXT_MSG_TERSE_F, DIAG_SUBSYS_CMD_F, DIAG_SUBSYS_CMD_VER_2_F, EVENT_MASKS_TYPE,
    EVENT_TYPE, LOG_MASKS_TYPE, LOG_TYPE, MSG_MASKS_TYPE, MSG_TYPE, PKT_REQ_TYPE, PKT_TYPE,
    SWITCH_LOGGING_RSP_TYPE, TIMESTAMP_SWITCH_TYPE, TIME_GENOFF_OP_DISABLE, TIME_GENOFF_OP_ENABLE,
    TIME_GENOFF_OP_GET, TIME_GENOFF_OP_IS_SET, TIME_GENOFF_OP_SET, TIME_GENOFF_UNIT_JULIAN,
    TIME_GENOFF_UNIT_MSEC, TIME_GENOFF_UNIT_SECS,
};
use crate::neon::{self, PackedSsidRanges};
use crate::sys::{self, PollFd, SockAddrUn, AF_UNIX, EINVAL, MSG_DONTWAIT, POLLIN, SOCK_SEQPACKET, SOCK_STREAM};
use crate::{comm, dci, event, ffi, hdlc_buf, masks, msg, pool, time_ts};

static SERIAL_LOCK: Mutex<()> = Mutex::new(());

extern "C" {
    fn socketpair(domain: c_int, ty: c_int, protocol: c_int, sv: *mut c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn listen(fd: c_int, backlog: c_int) -> c_int;
    fn accept(fd: c_int, addr: *mut c_void, addrlen: *mut u32) -> c_int;
}

/// Helper: creates a real `AF_UNIX` `SOCK_SEQPACKET` pair `(client_fd, daemon_fd)` and
/// pre-queues `yasvara-diagd`'s exact 4-frame startup handshake onto `daemon_fd`.
fn create_seqpacket_pair_with_handshake() -> (c_int, c_int) {
    let mut fds = [-1i32; 2];
    let rc = unsafe { socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair(AF_UNIX, SOCK_SEQPACKET) failed");
    let client_fd = fds[0];
    let daemon_fd = fds[1];

    // Exact 4 handshake frames from `vendor/yasvara/diagd/src/proto.rs`:
    let f1 = MSG_MASKS_TYPE.to_le_bytes();
    let f2 = LOG_MASKS_TYPE.to_le_bytes();
    let f3 = EVENT_MASKS_TYPE.to_le_bytes();
    let mut f4 = [0u8; 8];
    f4[0..4].copy_from_slice(&TIMESTAMP_SWITCH_TYPE.to_le_bytes());
    f4[4..8].copy_from_slice(&0u32.to_le_bytes());

    for frame in [&f1[..], &f2[..], &f3[..], &f4[..]] {
        let n = unsafe { sys::sendto(daemon_fd, frame.as_ptr().cast(), frame.len(), 0, ptr::null(), 0) };
        assert_eq!(n as usize, frame.len());
    }
    (client_fd, daemon_fd)
}

fn recv_frame(fd: c_int, timeout_ms: c_int) -> Option<Vec<u8>> {
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    let ready = unsafe { sys::poll(&mut pfd, 1, timeout_ms) };
    if ready <= 0 || (pfd.revents & POLLIN) == 0 {
        return None;
    }
    let mut buf = vec![0u8; 32768];
    let n = unsafe { sys::recv(fd, buf.as_mut_ptr().cast(), buf.len(), MSG_DONTWAIT) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(buf)
}

fn send_frame(fd: c_int, frame: &[u8]) {
    let n = unsafe { sys::sendto(fd, frame.as_ptr().cast(), frame.len(), 0, ptr::null(), 0) };
    assert_eq!(n as usize, frame.len());
}

// ============================================================================
// 1. Socket Addressing, Refcounted Lifecycle & Zero-Overhead Fast-Path
// ============================================================================

#[test]
fn diag_abstract_socket_address_is_108_nuls() {
    let (addr, addrlen) = comm::build_diag_sockaddr_un();
    assert_eq!(addrlen, 110);
    assert_eq!(size_of::<SockAddrUn>(), 110);
    assert_eq!(addr.sun_family, AF_UNIX as u16);
    assert!(addr.sun_path.iter().all(|&b| b == 0));
}

#[test]
fn refcounted_init_deinit_and_zero_mask_fast_path() {
    let _g = SERIAL_LOCK.lock().unwrap();
    let (client_fd, daemon_fd) = create_seqpacket_pair_with_handshake();
    comm::test_set_injected_fd(client_fd);

    // 1st init connects, drains yasvara-diagd 4-frame handshake synchronously.
    assert_eq!(unsafe { ffi::Diag_LSM_Init(ptr::null_mut()) }, 1);
    assert_eq!(comm::debug_refcount(), 1);
    assert_eq!(comm::get_sync_mask(), 7);
    assert_eq!(masks::active_bits(), 0);
    assert!(!comm::debug_rx_running(), "RX thread must stay lazy when masks are empty");

    // Verify ZERO eager slab allocations on idle init!
    let (p1_alloc, _, p2_alloc, _) = pool::debug_stats();
    assert!(!p1_alloc, "Pool 1 must not eagerly allocate on init");
    assert!(!p2_alloc, "Pool 2 must not eagerly allocate on init");

    // Refcount increments on repeated Diag_LSM_Init calls.
    assert_eq!(unsafe { ffi::Diag_LSM_Init(ptr::null_mut()) }, 1);
    assert_eq!(unsafe { ffi::Diag_LSM_Init(ptr::null_mut()) }, 1);
    assert_eq!(comm::debug_refcount(), 3);

    // Zero-mask fast-path checks: zero allocations, zero frames sent!
    assert_eq!(unsafe { ffi::log_status(0x1105) }, 0);
    assert!(unsafe { ffi::log_alloc(0x1105, 64) }.is_null());
    assert_eq!(unsafe { ffi::msg_status(0, 0x1f) }, 0);

    let fmt = b"hello %d\0";
    let fname = b"/vendor/foo/bar.c\0";
    let blk = MsgConstType {
        line: 42,
        ss_id: 0,
        ss_mask: 0x1f,
        fmt: fmt.as_ptr() as *const c_char,
        fname: fname.as_ptr() as *const c_char,
    };
    unsafe {
        ffi::msg_send(&blk);
        msg::msg_sprintf_formatted(&blk, b"hello 1".as_ptr(), 7);
        ffi::event_report(100);
        let mut p = [1u8, 2, 3];
        ffi::event_report_payload(100, 3, p.as_mut_ptr().cast());
    }
    assert!(recv_frame(daemon_fd, 5).is_none(), "zero-mask calls must emit 0 wire frames");

    // Pool slabs still untouched!
    let (p1_alloc2, _, p2_alloc2, _) = pool::debug_stats();
    assert!(!p1_alloc2);
    assert!(!p2_alloc2);

    // Refcounted DeInit: 3 -> 2 -> 1 stays connected.
    assert_eq!(unsafe { ffi::Diag_LSM_DeInit() }, 1);
    assert_eq!(comm::debug_refcount(), 2);
    assert!(comm::is_connected());

    assert_eq!(unsafe { ffi::Diag_LSM_DeInit() }, 1);
    assert_eq!(comm::debug_refcount(), 1);
    assert!(comm::is_connected());

    // Final DeInit sends DEREG (0x06) + LSM_DEINIT (0x09) and tears down cleanly.
    assert_eq!(unsafe { ffi::Diag_LSM_DeInit() }, 1);
    assert_eq!(comm::debug_refcount(), 0);
    assert!(!comm::is_connected());

    let dereg = recv_frame(daemon_fd, 50).expect("expected 0x06 dereg");
    assert_eq!(dereg, 0x06u32.to_le_bytes());
    let deinit = recv_frame(daemon_fd, 50).expect("expected 0x09 deinit");
    assert_eq!(deinit, 0x09u32.to_le_bytes());

    unsafe { sys::close(daemon_fd) };
}

// ============================================================================
// 2. Non-Zero Mask Activation & All 28 SSID Ranges Lookup (NEON / Scalar)
// ============================================================================

#[test]
fn all_28_ssid_ranges_lookup_and_msg_mask_activation() {
    let _g = SERIAL_LOCK.lock().unwrap();
    let ranges = PackedSsidRanges::new_default();

    const EXPECTED_28: [(u16, u16); 28] = [
        (0, 142),
        (500, 506),
        (1000, 1007),
        (2000, 2008),
        (3000, 3014),
        (4000, 4010),
        (4500, 4584),
        (4600, 4616),
        (5000, 5036),
        (5500, 5517),
        (6000, 6088),
        (6500, 6521),
        (7000, 7003),
        (7100, 7111),
        (7200, 7201),
        (8000, 8000),
        (8500, 8532),
        (9000, 9008),
        (9500, 9521),
        (10200, 10210),
        (10251, 10255),
        (10300, 10300),
        (10350, 10377),
        (10400, 10416),
        (10500, 10505),
        (10600, 10620),
        (10801, 10837),
        (11057, 11081),
    ];

    // Verify all 28 ranges hit at first, mid, last, and miss outside boundaries.
    for (idx, &(lo, hi)) in EXPECTED_28.iter().enumerate() {
        assert_eq!(ranges.find(lo), Some(idx), "range {idx} lo={lo}");
        assert_eq!(ranges.find(hi), Some(idx), "range {idx} hi={hi}");
        let mid = lo + (hi - lo) / 2;
        assert_eq!(ranges.find(mid), Some(idx), "range {idx} mid={mid}");
        assert_eq!(ranges.find(lo), ranges.find_scalar(lo));
        assert_eq!(ranges.find(hi), ranges.find_scalar(hi));
        if lo > 0 {
            let prev_hi = if idx > 0 { EXPECTED_28[idx - 1].1 } else { 0 };
            if lo - 1 > prev_hi {
                assert_eq!(ranges.find(lo - 1), None, "gap before range {idx}");
            }
        }
        assert_eq!(ranges.find(hi + 1), None, "gap after range {idx}");
    }
    assert_eq!(ranges.find(65535), None);

    // Build a full 28-range wire MSG_MASKS_TYPE payload activating unique bits per range.
    let mut payload = Vec::new();
    for (idx, &(lo, hi)) in EXPECTED_28.iter().enumerate() {
        let count = (hi - lo + 1) as u32;
        payload.extend_from_slice(&(lo as u32).to_le_bytes());
        payload.extend_from_slice(&(hi as u32).to_le_bytes());
        payload.extend_from_slice(&count.to_le_bytes());
        let bit = 1u32 << (idx % 31);
        for _ in 0..count {
            payload.extend_from_slice(&bit.to_le_bytes());
        }
    }

    masks::msg_init();
    masks::update_msg_mask(&payload);
    assert!(masks::any_msg_active());

    for (idx, &(lo, hi)) in EXPECTED_28.iter().enumerate() {
        let bit = 1u32 << (idx % 31);
        let other = 1u32 << ((idx + 1) % 31);
        assert_eq!(unsafe { ffi::msg_status(lo, bit) }, 1, "range {idx} lo enabled");
        assert_eq!(unsafe { ffi::msg_status(hi, bit) }, 1, "range {idx} hi enabled");
        assert_eq!(unsafe { ffi::msg_status(lo, other) }, 0, "range {idx} wrong mask bit");
    }
    assert_eq!(unsafe { ffi::msg_status(499, 0xFFFF_FFFF) }, 0);
    assert_eq!(unsafe { ffi::msg_status(11082, 0xFFFF_FFFF) }, 0);

    masks::clear_msg_mask();
    assert!(!masks::any_msg_active());
    assert_eq!(unsafe { ffi::msg_status(0, 1) }, 0);
}

// ============================================================================
// 3. Log Subsystem (`log_alloc` +8 prefix, `log_commit`, `log_free`, `log_shorten`, `log_submit`)
// ============================================================================

#[test]
fn log_alloc_prefix_commit_free_shorten_and_dci_bits() {
    let _g = SERIAL_LOCK.lock().unwrap();
    let (client_fd, daemon_fd) = create_seqpacket_pair_with_handshake();
    comm::test_set_injected_fd(client_fd);
    assert_eq!(unsafe { ffi::Diag_LSM_Init(ptr::null_mut()) }, 1);

    // Enable log code 0x1105 (equip_id = 1, item = 0x105 = 261 -> byte 32, bit 5).
    let mut log_mask_payload = Vec::new();
    log_mask_payload.push(1u8); // equip_id = 1
    log_mask_payload.extend_from_slice(&512u32.to_le_bytes()); // num_items = 512 (64 bytes)
    let mut bits = [0u8; 64];
    bits[0x105 >> 3] = 1u8 << (0x105 & 7);
    log_mask_payload.extend_from_slice(&bits);
    masks::update_log_mask(&log_mask_payload);

    assert_eq!(unsafe { ffi::log_status(0x1105) }, 1);
    assert_eq!(unsafe { ffi::log_status(0x1106) }, 0);

    // Invalid lengths rejected (< 13 or > 16383).
    assert!(unsafe { ffi::log_alloc(0x1105, 0) }.is_null());
    assert!(unsafe { ffi::log_alloc(0x1105, 12) }.is_null());
    assert!(unsafe { ffi::log_alloc(0x1105, 16384) }.is_null());

    // Valid allocation -> verify exact +8 hidden prefix and 12B packed log_hdr_type!
    let ptr = unsafe { ffi::log_alloc(0x1105, 64) };
    assert!(!ptr.is_null());
    unsafe {
        let u = ptr as *mut u8;
        let base = u.sub(8);
        assert_eq!(ptr::read_unaligned(base as *const u32), LOG_TYPE);
        assert_eq!(*base.add(4), DIAG_LOG_F);
        assert_eq!(*base.add(5), 0u8);
        assert_eq!(ptr::read_unaligned(base.add(6) as *const u16), 64);

        let hdr = ptr::read_unaligned(u as *const LogHdrType);
        let hdr_len = hdr.len;
        let hdr_code = hdr.code;
        assert_eq!(hdr_len, 64);
        assert_eq!(hdr_code, 0x1105);
        assert_eq!(ffi::log_get_length(ptr), 64);
        assert_eq!(ffi::log_get_code(ptr), 0x1105);

        // Shorten to 32 bytes -> both outer_len and hdr.len updated!
        ffi::log_shorten(ptr, 32);
        assert_eq!(ptr::read_unaligned(base.add(6) as *const u16), 32);
        assert_eq!(ffi::log_get_length(ptr), 32);

        // Write payload bytes and commit.
        *u.add(12) = 0xAA;
        *u.add(31) = 0x55;
        ffi::log_commit(ptr);
    }

    let wire = recv_frame(daemon_fd, 50).expect("log_commit must send frame");
    assert_eq!(wire.len(), 32 + 8);
    assert_eq!(u32::from_le_bytes(wire[0..4].try_into().unwrap()), LOG_TYPE);
    assert_eq!(wire[4], DIAG_LOG_F);
    assert_eq!(u16::from_le_bytes(wire[6..8].try_into().unwrap()), 32);
    assert_eq!(u16::from_le_bytes(wire[8..10].try_into().unwrap()), 32);
    assert_eq!(u16::from_le_bytes(wire[10..12].try_into().unwrap()), 0x1105);
    assert_eq!(wire[8 + 12], 0xAA);
    assert_eq!(wire[8 + 31], 0x55);

    // `log_free` releases slot cleanly without transmitting.
    let (_, p1_free_before, _, _) = pool::debug_stats();
    let p_free = unsafe { ffi::log_alloc(0x1105, 40) };
    assert!(!p_free.is_null());
    let (_, p1_free_during, _, _) = pool::debug_stats();
    assert_eq!(p1_free_during, p1_free_before - 1);
    unsafe { ffi::log_free(p_free) };
    let (_, p1_free_after, _, _) = pool::debug_stats();
    assert_eq!(p1_free_after, p1_free_before);
    assert!(recv_frame(daemon_fd, 5).is_none());

    // Combined standard + DCI log mask produces `data_type = LOG_TYPE | DCI_LOG_TYPE = 0x102`.
    let mut dci_payload = vec![0u8; 4 + 16 * 514];
    dci_payload[0..4].copy_from_slice(&1i32.to_le_bytes()); // num_dci_clients_log = 1
    dci_payload[4 + 514 + 2 + (0x105 >> 3)] = 1u8 << (0x105 & 7);
    masks::update_dci_log_mask(&dci_payload);

    let p_both = unsafe { ffi::log_alloc(0x1105, 24) };
    assert!(!p_both.is_null());
    unsafe {
        let base = (p_both as *const u8).sub(8);
        assert_eq!(ptr::read_unaligned(base as *const u32), LOG_TYPE | DCI_LOG_TYPE);
        ffi::log_free(p_both);
    }

    assert_eq!(unsafe { ffi::Diag_LSM_DeInit() }, 1);
    unsafe { sys::close(daemon_fd) };
}

// ============================================================================
// 4. DiagPkt: 15332B `diagpkt_subsys_alloc` (+0x20, 0xDEADD00D/0xADDE),
//    `v2_delay` (+8), `err_rsp`, `tbl_reg` & Incoming Command Dispatch
// ============================================================================

static HANDLER_CALLED: AtomicBool = AtomicBool::new(false);

unsafe extern "C" fn test_subsys_handler(req: *mut c_void, req_len: u16) -> *mut c_void {
    HANDLER_CALLED.store(true, Ordering::SeqCst);
    assert!(req_len >= 4);
    let subsys_id = ffi::diagpkt_subsys_get_id(req);
    let cmd_code = ffi::diagpkt_subsys_get_cmd_code(req);
    assert_eq!(subsys_id, 0x42);
    assert_eq!(cmd_code, 0x1234);
    let rsp = ffi::diagpkt_subsys_alloc(subsys_id, cmd_code, 8);
    assert!(!rsp.is_null());
    *(rsp as *mut u8).add(4) = 0xDE;
    *(rsp as *mut u8).add(5) = 0xAD;
    *(rsp as *mut u8).add(6) = 0xBE;
    *(rsp as *mut u8).add(7) = 0xEF;
    rsp
}

static TEST_ENTRIES: [DiagPktUserTableEntryType; 1] = [DiagPktUserTableEntryType {
    cmd_code_lo: 0x1234,
    cmd_code_hi: 0x1234,
    _pad: 0,
    func_ptr: Some(test_subsys_handler),
}];

struct SyncTable(DiagPktUserTableType);
unsafe impl Sync for SyncTable {}

static TEST_TABLE: SyncTable = SyncTable(DiagPktUserTableType {
    delay_flag: 0,
    cmd_code: DIAGPKT_NO_SUBSYS_ID,
    subsysid: 0x42,
    count: 1,
    proc_id: 0,
    _pad: [0; 3],
    user_table: TEST_ENTRIES.as_ptr(),
});

#[test]
fn diagpkt_15332b_prefix_canaries_v2_delay_and_dispatch() {
    let _g = SERIAL_LOCK.lock().unwrap();
    HANDLER_CALLED.store(false, Ordering::SeqCst);
    let (client_fd, daemon_fd) = create_seqpacket_pair_with_handshake();
    comm::test_set_injected_fd(client_fd);
    assert_eq!(unsafe { ffi::Diag_LSM_Init(ptr::null_mut()) }, 1);

    // 1. Test `libats.so`'s exact 15332 B (0x3be4) allocation even when masks are empty!
    let ats_len: u32 = 15_332;
    let p = unsafe { ffi::diagpkt_subsys_alloc(0x42, 0x1234, ats_len) };
    assert!(!p.is_null());
    unsafe {
        let u = p as *mut u8;
        assert_eq!(ptr::read_unaligned(u.sub(0x20) as *const u32), PKT_TYPE);
        assert_eq!(ptr::read_unaligned(u.sub(0x0c) as *const u32), DIAGPKT_PATTERN);
        assert_eq!(ptr::read_unaligned(u.sub(0x08) as *const u32), ats_len);
        assert_eq!(ptr::read_unaligned(u.sub(0x04) as *const u32), ats_len);
        assert_eq!(ptr::read_unaligned(u.add(ats_len as usize) as *const u16), DIAGPKT_TAIL_CANARY);

        assert_eq!(ffi::diagpkt_get_cmd_code(p), DIAG_SUBSYS_CMD_F);
        assert_eq!(ffi::diagpkt_subsys_get_id(p), 0x42);
        assert_eq!(ffi::diagpkt_subsys_get_cmd_code(p), 0x1234);

        // Shorten to 32 bytes -> moves tail canary 0xADDE to +32!
        ffi::diagpkt_shorten(p, 32);
        assert_eq!(ptr::read_unaligned(u.sub(0x04) as *const u32), 32);
        assert_eq!(ptr::read_unaligned(u.add(32) as *const u16), DIAGPKT_TAIL_CANARY);

        ffi::diagpkt_commit(p);
    }
    let committed = recv_frame(daemon_fd, 50).expect("diagpkt_commit frame");
    assert_eq!(committed.len(), 32 + 4);
    assert_eq!(u32::from_le_bytes(committed[0..4].try_into().unwrap()), PKT_TYPE);
    assert_eq!(committed[4], DIAG_SUBSYS_CMD_F);
    assert_eq!(committed[5], 0x42);
    assert_eq!(u16::from_le_bytes(committed[6..8].try_into().unwrap()), 0x1234);

    // 2. Test `diagpkt_err_rsp` copies min(req_len, 16) bytes at rsp + 1.
    let mut big_req = [0u8; 24];
    for (i, b) in big_req.iter_mut().enumerate() {
        *b = (i as u8) + 0x10;
    }
    let errp = unsafe { ffi::diagpkt_err_rsp(0x13, big_req.as_mut_ptr().cast(), 24) };
    assert!(!errp.is_null());
    unsafe {
        let u = errp as *const u8;
        assert_eq!(ptr::read_unaligned(u.sub(4) as *const u32), 17);
        assert_eq!(*u, 0x13);
        for i in 0..16 {
            assert_eq!(*u.add(1 + i), (i as u8) + 0x10);
        }
        ffi::diagpkt_free(errp);
    }

    // 3. Test `diagpkt_subsys_alloc_v2_delay` uses exact 8B prefix (`base + 8`) & `delay_commit`.
    let dp = unsafe { ffi::diagpkt_subsys_alloc_v2_delay(0x11, 0x2233, 0x0007, 24) };
    assert!(!dp.is_null());
    unsafe {
        let u = dp as *mut u8;
        assert_eq!(ptr::read_unaligned(u.sub(8) as *const u32), 24);
        assert_eq!(ptr::read_unaligned(u.sub(4) as *const u32), DELAYED_RSP_TYPE);
        assert_eq!(*u, DIAG_SUBSYS_CMD_VER_2_F);
        assert_eq!(*u.add(1), 0x11);
        assert_eq!(ptr::read_unaligned(u.add(2) as *const u16), 0x2233);
        assert_eq!(ffi::diagpkt_subsys_get_delayed_rsp_id(dp), 0x0007);
        assert_eq!(ptr::read_unaligned(u.add(10) as *const u16), 1u16); // rsp_cnt = 1
        ffi::diagpkt_subsys_set_status(dp, 0x1122_3344);
        assert_eq!(ffi::diagpkt_subsys_get_status(dp), 0x1122_3344);
        ffi::diagpkt_subsys_set_rsp_cnt(dp, 2);
        ffi::diagpkt_delay_commit(dp);
    }
    let delayed_wire = recv_frame(daemon_fd, 50).expect("diagpkt_delay_commit frame");
    assert_eq!(delayed_wire.len(), 24 + 4);
    assert_eq!(u32::from_le_bytes(delayed_wire[0..4].try_into().unwrap()), DELAYED_RSP_TYPE);
    assert_eq!(delayed_wire[4], DIAG_SUBSYS_CMD_VER_2_F);
    assert_eq!(u32::from_le_bytes(delayed_wire[8..12].try_into().unwrap()), 0x1122_3344);
    assert_eq!(u16::from_le_bytes(delayed_wire[12..14].try_into().unwrap()), 0x0007);
    assert_eq!(u16::from_le_bytes(delayed_wire[14..16].try_into().unwrap()), 2);

    // 4. Test `diagpkt_tbl_reg` + lazy RX thread + incoming PKT_REQ_TYPE (0x08) command dispatch!
    unsafe { ffi::diagpkt_tbl_reg(&TEST_TABLE.0) };
    assert!(comm::debug_rx_running(), "diagpkt_tbl_reg must lazily start RX thread");

    let reg_wire = recv_frame(daemon_fd, 50).expect("registration wire frame [u32: 5]");
    assert_eq!(u32::from_le_bytes(reg_wire[0..4].try_into().unwrap()), 5);
    assert_eq!(u32::from_le_bytes(reg_wire[4..8].try_into().unwrap()), 1);

    // Daemon pushes incoming command request `[u32: 8][0x4b, 0x42, 0x34, 0x12]`.
    let mut incoming = [0u8; 8];
    incoming[0..4].copy_from_slice(&PKT_REQ_TYPE.to_le_bytes());
    incoming[4] = DIAG_SUBSYS_CMD_F;
    incoming[5] = 0x42;
    incoming[6..8].copy_from_slice(&0x1234u16.to_le_bytes());
    send_frame(daemon_fd, &incoming);

    let rsp_wire = recv_frame(daemon_fd, 200).expect("handler response committed via RX thread");
    assert!(HANDLER_CALLED.load(Ordering::SeqCst));
    assert_eq!(rsp_wire.len(), 12);
    assert_eq!(u32::from_le_bytes(rsp_wire[0..4].try_into().unwrap()), PKT_TYPE);
    assert_eq!(&rsp_wire[8..12], &[0xDE, 0xAD, 0xBE, 0xEF]);

    assert_eq!(unsafe { ffi::Diag_LSM_DeInit() }, 1);
    unsafe { sys::close(daemon_fd) };
}

// ============================================================================
// 5. Event Wire Framing (`event_report_payload` len = 0, 1, 2, 3, 16)
// ============================================================================

#[test]
fn event_report_payload_exact_header_shift_for_0_1_2_3_16() {
    let _g = SERIAL_LOCK.lock().unwrap();
    let (client_fd, daemon_fd) = create_seqpacket_pair_with_handshake();
    comm::test_set_injected_fd(client_fd);
    assert_eq!(unsafe { ffi::Diag_LSM_Init(ptr::null_mut()) }, 1);

    // Enable event_id = 0x0123 (291 -> byte 36, bit 3).
    let event_id: u16 = 0x0123;
    let mut emask = [0u8; 64];
    emask[(event_id >> 3) as usize] = 1u8 << (event_id & 7);
    masks::update_event_mask(&emask);

    for &len in &[0usize, 1, 2, 3, 16] {
        let mut payload = [0u8; 16];
        for (i, byte) in payload.iter_mut().enumerate().take(len) {
            *byte = (0xA0 + i) as u8;
        }
        unsafe {
            if len == 0 {
                ffi::event_report_payload(event_id, 0, ptr::null_mut());
            } else {
                ffi::event_report_payload(event_id, len as u8, payload.as_mut_ptr().cast());
            }
        }
        let wire = recv_frame(daemon_fd, 50).expect("event frame");
        assert_eq!(u32::from_le_bytes(wire[0..4].try_into().unwrap()), EVENT_TYPE);
        assert_eq!(wire[4], DIAG_EVENT_REPORT_F);
        let outer_len = u16::from_le_bytes(wire[5..7].try_into().unwrap());
        let id_field = u16::from_le_bytes(wire[7..9].try_into().unwrap());

        if len <= 2 {
            assert_eq!(wire.len(), 0x11 + len, "len={len}");
            assert_eq!(outer_len as usize, len + 10, "len={len}");
            assert_eq!(id_field, event_id | ((len as u16) << 13), "len={len}");
            assert_eq!(&wire[0x11..0x11 + len], &payload[..len], "len={len}");
        } else {
            assert_eq!(wire.len(), 0x12 + len, "len={len}");
            assert_eq!(outer_len as usize, len + 11, "len={len}");
            assert_eq!(id_field, event_id | (3u16 << 13), "len={len}");
            assert_eq!(wire[0x11] as usize, len, "explicit len byte for len={len}");
            assert_eq!(&wire[0x12..0x12 + len], &payload[..len], "len={len}");
        }
    }

    assert_eq!(unsafe { ffi::Diag_LSM_DeInit() }, 1);
    unsafe { sys::close(daemon_fd) };
}

// ============================================================================
// 6. `msg_sprintf` NEON Basename Scan + Wire Frame + QSR Message
// ============================================================================

#[test]
fn msg_sprintf_basename_scan_and_qsr_wire_format() {
    let _g = SERIAL_LOCK.lock().unwrap();

    // Basename edge cases (short, >16B, >64B, Windows '\', Unix '/', mixed, none, trailing).
    let cases: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"plain.c", b"plain.c"),
        (b"/a/b/c.c", b"c.c"),
        (b"C:\\modem_proc\\core\\services\\diag\\diag_lsm.c", b"diag_lsm.c"),
        (
            b"/vendor/qcom/opensource/audio-hal/primary-hal/very/deep/nested/directory/audio_hw_extn.c",
            b"audio_hw_extn.c",
        ),
        (b"/mix\\both/slashes\\final_file.cpp", b"final_file.cpp"),
        (b"trailing/slash/", b""),
    ];
    for &(input, expected) in cases {
        let off = neon::find_basename_offset(input);
        let off_scalar = neon::find_basename_offset_scalar(input);
        assert_eq!(off, off_scalar);
        assert_eq!(&input[off..], expected, "input={:?}", core::str::from_utf8(input));
    }

    let (client_fd, daemon_fd) = create_seqpacket_pair_with_handshake();
    comm::test_set_injected_fd(client_fd);
    assert_eq!(unsafe { ffi::Diag_LSM_Init(ptr::null_mut()) }, 1);

    // Activate SSID 5000, mask 0x04.
    let mut mp = Vec::new();
    mp.extend_from_slice(&5000u32.to_le_bytes());
    mp.extend_from_slice(&5002u32.to_le_bytes());
    mp.extend_from_slice(&3u32.to_le_bytes());
    mp.extend_from_slice(&0x04u32.to_le_bytes());
    mp.extend_from_slice(&0x00u32.to_le_bytes());
    mp.extend_from_slice(&0x00u32.to_le_bytes());
    masks::update_msg_mask(&mp);

    let fname = b"/vendor/qcom/proprietary/qmi/src/qmi_client_qmux.c\0";
    let fmt = b"val=%d\0";
    let blk = MsgConstType {
        line: 321,
        ss_id: 5000,
        ss_mask: 0x04,
        fmt: fmt.as_ptr() as *const c_char,
        fname: fname.as_ptr() as *const c_char,
    };
    unsafe {
        msg::msg_sprintf_formatted(&blk, b"val=42".as_ptr(), 6);
    }

    let wire = recv_frame(daemon_fd, 50).expect("msg_sprintf wire frame");
    assert_eq!(u32::from_le_bytes(wire[0..4].try_into().unwrap()), MSG_TYPE);
    assert_eq!(wire[4], DIAG_EXT_MSG_F);
    assert_eq!(wire[6], 0); // num_args = 0 for msg_sprintf
    assert_eq!(u16::from_le_bytes(wire[0x10..0x12].try_into().unwrap()), 321);
    assert_eq!(u16::from_le_bytes(wire[0x12..0x14].try_into().unwrap()), 5000);
    assert_eq!(u32::from_le_bytes(wire[0x14..0x18].try_into().unwrap()), 0x04);
    assert_eq!(&wire[0x18..], b"val=42\0qmi_client_qmux.c\0");

    // Verify `qsr_msg_send_2` wire format (`0x92`, hash + 2 args = 0x24 bytes).
    let qblk = MsgQsrConstType {
        line: 77,
        ss_id: 5000,
        ss_mask: 0x04,
        msg_hash: 0xCAFE_BABE,
    };
    unsafe { ffi::qsr_msg_send_2(&qblk, 0x1111_2222, 0x3333_4444) };
    let qwire = recv_frame(daemon_fd, 50).expect("qsr_msg_send_2 wire frame");
    assert_eq!(qwire.len(), 0x1c + 8);
    assert_eq!(qwire[4], DIAG_QSR_EXT_MSG_TERSE_F);
    assert_eq!(qwire[6], 2);
    assert_eq!(u32::from_le_bytes(qwire[0x18..0x1c].try_into().unwrap()), 0xCAFE_BABE);
    assert_eq!(u32::from_le_bytes(qwire[0x1c..0x20].try_into().unwrap()), 0x1111_2222);
    assert_eq!(u32::from_le_bytes(qwire[0x20..0x24].try_into().unwrap()), 0x3333_4444);

    assert_eq!(unsafe { ffi::Diag_LSM_DeInit() }, 1);
    unsafe { sys::close(daemon_fd) };
}

// ============================================================================
// 7. All 18 DCI APIs + `yasvara-diagd` Silent Daemon (ZERO Deadlock!) + Return Values
// ============================================================================

#[test]
fn dci_full_lifecycle_never_blocks_on_silent_yasvara_diagd() {
    let _g = SERIAL_LOCK.lock().unwrap();
    let (client_fd, daemon_fd) = create_seqpacket_pair_with_handshake();
    comm::test_set_injected_fd(client_fd);
    assert_eq!(unsafe { ffi::Diag_LSM_Init(ptr::null_mut()) }, 1);

    // Spawn mock `yasvara-diagd` thread implementing exact `diagd/src/proto.rs` behavior:
    // replies ONLY to 0x07, 0x08, 0x09; silently drops ALL DCI / 0x33 / 0x22 / 0x16 / 0x17!
    let stop_flag = std::sync::Arc::new(AtomicBool::new(false));
    let stop_clone = stop_flag.clone();
    let server = thread::spawn(move || {
        let mut next_id: u16 = 0;
        while !stop_clone.load(Ordering::Acquire) {
            if let Some(pkt) = recv_frame(daemon_fd, 10) {
                if pkt.len() >= 4 {
                    let op = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
                    match op {
                        0x07 => {
                            let mut r = [0u8; 8];
                            r[0..4].copy_from_slice(&SWITCH_LOGGING_RSP_TYPE.to_le_bytes());
                            send_frame(daemon_fd, &r);
                        }
                        0x08 => {
                            next_id = next_id.wrapping_add(1);
                            if next_id == 0 {
                                next_id = 1;
                            }
                            let mut r = [0u8; 6];
                            r[0..4].copy_from_slice(&DELAYED_RSP_ID_RSP_TYPE.to_le_bytes());
                            r[4..6].copy_from_slice(&next_id.to_le_bytes());
                            send_frame(daemon_fd, &r);
                        }
                        0x09 => {
                            let r = 0x10u32.to_le_bytes();
                            send_frame(daemon_fd, &r);
                            break;
                        }
                        _ => {} // Silently drop everything else, matching `yasvara-diagd`!
                    }
                }
            }
        }
    });

    let t0 = Instant::now();

    // Verify `diag_send_data` returns 0x3e9 for DCI (0x40) and 0 for other data_types!
    let mut dci_probe = [0u8; 8];
    dci_probe[0..4].copy_from_slice(&DCI_DATA_TYPE.to_le_bytes());
    assert_eq!(unsafe { ffi::diag_send_data(dci_probe.as_mut_ptr().cast(), 8) }, DIAG_DCI_NO_ERROR);
    let mut non_dci_probe = [0u8; 8];
    non_dci_probe[0..4].copy_from_slice(&LOG_TYPE.to_le_bytes());
    assert_eq!(unsafe { ffi::diag_send_data(non_dci_probe.as_mut_ptr().cast(), 8) }, 0);

    // Query remote device (wire 0x33, dropped by yasvara-diagd -> bounded timeout, returns 0 mask).
    let mut remote_mask: u16 = 0xFFFF;
    assert_eq!(unsafe { ffi::diag_has_remote_device(&mut remote_mask) }, 1);
    assert_eq!(remote_mask, 0);

    // DCI version + client registration without blocking.
    assert_eq!(unsafe { ffi::diag_dci_get_version() }, 1);
    let mut cid: c_int = -1;
    let mut periph_list: u16 = 0x0001;
    let mut os_param: c_int = 0;
    assert_eq!(
        unsafe {
            ffi::diag_register_dci_client(
                &mut cid,
                &mut periph_list,
                0,
                (&mut os_param as *mut c_int).cast(),
            )
        },
        DIAG_DCI_NO_ERROR
    );
    assert!(cid > 0);

    // Version set validation.
    assert_eq!(unsafe { ffi::diag_dci_set_version(cid, 1) }, DIAG_DCI_NO_ERROR);
    assert_eq!(unsafe { ffi::diag_dci_set_version(cid, 2) }, DIAG_DCI_NOT_SUPPORTED);

    // Stream callbacks + log/event stream config + status queries + disable all.
    assert_eq!(unsafe { ffi::diag_register_dci_stream_proc(cid, None, None) }, DIAG_DCI_NO_ERROR);

    let mut codes = [0x1105u16, 0x1544u16];
    assert_eq!(
        unsafe { ffi::diag_log_stream_config(cid, 1, codes.as_mut_ptr(), 2) },
        DIAG_DCI_NO_ERROR
    );
    let mut log_en: u8 = 0;
    assert_eq!(unsafe { ffi::diag_get_log_status(cid, 0x1105, &mut log_en) }, DIAG_DCI_NO_ERROR);
    assert_eq!(log_en, 1);
    assert_eq!(unsafe { ffi::diag_disable_all_logs(cid) }, DIAG_DCI_NO_ERROR);
    assert_eq!(unsafe { ffi::diag_get_log_status(cid, 0x1105, &mut log_en) }, DIAG_DCI_NO_ERROR);
    assert_eq!(log_en, 0);

    let mut events = [42i32, 99i32];
    assert_eq!(
        unsafe { ffi::diag_event_stream_config(cid, 1, events.as_mut_ptr(), 2) },
        DIAG_DCI_NO_ERROR
    );
    let mut evt_en: u8 = 0;
    assert_eq!(unsafe { ffi::diag_get_event_status(cid, 42, &mut evt_en) }, DIAG_DCI_NO_ERROR);
    assert_eq!(evt_en, 1);
    assert_eq!(unsafe { ffi::diag_disable_all_events(cid) }, DIAG_DCI_NO_ERROR);
    assert_eq!(unsafe { ffi::diag_get_event_status(cid, 42, &mut evt_en) }, DIAG_DCI_NO_ERROR);
    assert_eq!(evt_en, 0);

    // Async DCI request + real-time vote/status + support list + health stats + signal data.
    let mut req = [0x00u8, 0x01, 0x02, 0x03];
    let mut rsp = [0u8; 32];
    assert_eq!(
        unsafe {
            ffi::diag_send_dci_async_req(
                cid,
                req.as_mut_ptr(),
                4,
                rsp.as_mut_ptr(),
                32,
                None,
                ptr::null_mut(),
            )
        },
        DIAG_DCI_NO_ERROR
    );

    assert_eq!(unsafe { ffi::diag_dci_vote_real_time(cid, 1) }, DIAG_DCI_NO_ERROR);
    assert_eq!(unsafe { ffi::diag_dci_vote_real_time(cid, 9) }, DIAG_DCI_PARAM_FAIL);
    let mut rt: c_int = -1;
    assert_eq!(unsafe { ffi::diag_dci_get_real_time_status_proc(0, &mut rt) }, DIAG_DCI_NO_ERROR);
    assert_eq!(rt, 0);

    let mut sup: u16 = 0xFFFF;
    assert_eq!(unsafe { ffi::diag_get_dci_support_list_proc(0, &mut sup) }, DIAG_DCI_NO_ERROR);
    assert_eq!(sup, 0);

    let mut stats = DiagDciHealthStats {
        dropped_logs: 99,
        dropped_events: 99,
        received_logs: 99,
        received_events: 99,
        reset_status: 0,
    };
    assert_eq!(unsafe { ffi::diag_get_health_stats_proc(cid, &mut stats, -1) }, DIAG_DCI_NO_ERROR);
    assert_eq!(stats.dropped_logs, 0);
    assert_eq!(stats.received_events, 0);

    assert_eq!(unsafe { ffi::diag_register_dci_signal_data(cid, 35) }, DIAG_DCI_NO_ERROR);
    assert_eq!(unsafe { ffi::diag_deregister_dci_signal_data(cid) }, DIAG_DCI_NO_ERROR);
    assert_eq!(unsafe { ffi::diag_deregister_dci_signal_data(cid) }, DIAG_DCI_NO_REG);

    // Also test `diag_switch_logging` (replies immediately via mock yasvara-diagd opcode 0x07).
    unsafe { ffi::diag_switch_logging(1, ptr::null_mut()) };

    // Release DCI client.
    assert_eq!(unsafe { ffi::diag_release_dci_client(&mut cid) }, DIAG_DCI_NO_ERROR);
    assert_eq!(cid, 0);

    // Entire 18-API suite MUST finish well under 1 second (no deadlock!).
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "DCI suite took too long: {:?}",
        t0.elapsed()
    );

    assert_eq!(unsafe { ffi::Diag_LSM_DeInit() }, 1);
    stop_flag.store(true, Ordering::Release);
    let _ = server.join();
    unsafe { sys::close(daemon_fd) };
}

// ============================================================================
// 8. `time_genoff_operation` 32-Byte IPC Over Abstract Unix Socket
// ============================================================================

#[test]
fn time_genoff_32b_wire_protocol_msec_secs_julian_and_control() {
    // Verify canonical `"\0time_genoff"` sockaddr_un layout (`addrlen = 14`).
    let (canon_addr, canon_len) = time_ts::build_genoff_sockaddr(b"time_genoff");
    assert_eq!(canon_len, 14);
    assert_eq!(canon_addr.sun_family, AF_UNIX as u16);
    assert_eq!(canon_addr.sun_path[0], 0);
    assert_eq!(&canon_addr.sun_path[1..12], b"time_genoff");

    // Spin up a real abstract Unix socket mock server on a unique PID-scoped name.
    let pid = unsafe { sys::getpid() };
    let sock_name = format!("yasvara_test_genoff_{pid}");
    let listen_fd = unsafe { sys::socket(AF_UNIX, SOCK_STREAM, 0) };
    assert!(listen_fd >= 0);
    let (addr, addrlen) = time_ts::build_genoff_sockaddr(sock_name.as_bytes());
    assert_eq!(unsafe { bind(listen_fd, (&addr as *const SockAddrUn).cast(), addrlen) }, 0);
    assert_eq!(unsafe { listen(listen_fd, 8) }, 0);

    let req_count = std::sync::Arc::new(AtomicU32::new(0));
    let req_count_srv = req_count.clone();
    let srv = thread::spawn(move || {
        let mut stored_ms: u64 = 1_700_000_000_500; // 2023-11-14T22:13:20.500Z
        for _ in 0..7 {
            let cfd = unsafe { accept(listen_fd, ptr::null_mut(), ptr::null_mut()) };
            if cfd < 0 {
                break;
            }
            let mut pkt = TimeGenoffWirePacket::default();
            let n = unsafe {
                sys::recvfrom(
                    cfd,
                    (&mut pkt as *mut TimeGenoffWirePacket).cast(),
                    size_of::<TimeGenoffWirePacket>(),
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            assert_eq!(n as usize, 32);
            assert_eq!(pkt.unit, TIME_GENOFF_UNIT_MSEC);
            req_count_srv.fetch_add(1, Ordering::AcqRel);

            match pkt.operation {
                TIME_GENOFF_OP_SET => {
                    stored_ms = pkt.ts_val;
                    pkt.result = 0;
                }
                TIME_GENOFF_OP_GET => {
                    pkt.ts_val = stored_ms;
                    pkt.result = 0;
                }
                TIME_GENOFF_OP_IS_SET => {
                    pkt.ts_val = 1;
                    pkt.result = 0;
                }
                TIME_GENOFF_OP_DISABLE | TIME_GENOFF_OP_ENABLE => {
                    pkt.result = 0;
                }
                _ => {
                    pkt.result = -EINVAL;
                }
            }
            let s = unsafe {
                sys::sendto(
                    cfd,
                    (&pkt as *const TimeGenoffWirePacket).cast(),
                    32,
                    0,
                    ptr::null(),
                    0,
                )
            };
            assert_eq!(s as usize, 32);
            unsafe { sys::close(cfd) };
        }
        unsafe { sys::close(listen_fd) };
    });

    // 1. GET MSEC
    let mut val_ms: u64 = 0;
    let mut info = TimeGenoffInfoType {
        base: 2,
        _pad0: 0,
        p_ts_val: (&mut val_ms as *mut u64).cast(),
        unit: TIME_GENOFF_UNIT_MSEC,
        operation: TIME_GENOFF_OP_GET,
    };
    assert_eq!(unsafe { time_ts::time_genoff_operation_on(&mut info, sock_name.as_bytes(), 2) }, 0);
    assert_eq!(val_ms, 1_700_000_000_500);

    // 2. SET SECS (scaled * 1000 on wire!)
    let mut set_secs: u64 = 1_735_689_600; // 2025-01-01 00:00:00 UTC
    info.p_ts_val = (&mut set_secs as *mut u64).cast();
    info.unit = TIME_GENOFF_UNIT_SECS;
    info.operation = TIME_GENOFF_OP_SET;
    assert_eq!(unsafe { time_ts::time_genoff_operation_on(&mut info, sock_name.as_bytes(), 2) }, 0);

    // 3. GET SECS
    let mut got_secs: u64 = 0;
    info.p_ts_val = (&mut got_secs as *mut u64).cast();
    info.unit = TIME_GENOFF_UNIT_SECS;
    info.operation = TIME_GENOFF_OP_GET;
    assert_eq!(unsafe { time_ts::time_genoff_operation_on(&mut info, sock_name.as_bytes(), 2) }, 0);
    assert_eq!(got_secs, 1_735_689_600);

    // 4. GET JULIAN (2025-01-01 00:00:00 UTC -> tm_year=125, tm_mon=0, tm_mday=1)
    let mut tm = PosixTm::default();
    info.p_ts_val = (&mut tm as *mut PosixTm).cast();
    info.unit = TIME_GENOFF_UNIT_JULIAN;
    info.operation = TIME_GENOFF_OP_GET;
    assert_eq!(unsafe { time_ts::time_genoff_operation_on(&mut info, sock_name.as_bytes(), 2) }, 0);
    assert_eq!(tm.tm_year, 125);
    assert_eq!(tm.tm_mon, 0);
    assert_eq!(tm.tm_mday, 1);

    // 5. T_IS_SET
    let mut is_set: u64 = 0;
    info.p_ts_val = (&mut is_set as *mut u64).cast();
    info.unit = TIME_GENOFF_UNIT_MSEC;
    info.operation = TIME_GENOFF_OP_IS_SET;
    assert_eq!(unsafe { time_ts::time_genoff_operation_on(&mut info, sock_name.as_bytes(), 2) }, 0);
    assert_eq!(is_set, 1);

    // 6-7. DISABLE / ENABLE control ops
    info.operation = TIME_GENOFF_OP_DISABLE;
    assert_eq!(unsafe { time_ts::time_control_operations_on(&mut info, sock_name.as_bytes(), 2) }, 0);
    info.operation = TIME_GENOFF_OP_ENABLE;
    assert_eq!(unsafe { time_ts::time_control_operations_on(&mut info, sock_name.as_bytes(), 2) }, 0);

    // Validation errors -> -EINVAL (-22)
    assert_eq!(unsafe { time_ts::time_genoff_operation_on(ptr::null_mut(), sock_name.as_bytes(), 2) }, -EINVAL);
    info.base = 19; // > 18 invalid!
    assert_eq!(unsafe { time_ts::time_genoff_operation_on(&mut info, sock_name.as_bytes(), 2) }, -EINVAL);

    srv.join().unwrap();
    assert_eq!(req_count.load(Ordering::Acquire), 7);
}

// ============================================================================
// 9. NEON vs Scalar Parity, HDLC + CRC-16-CCITT, Timestamps & Peripheral Buffering
// ============================================================================

#[test]
fn neon_scalar_parity_hdlc_crc16_timestamps_and_buffering() {
    // 1. `any_nonzero` parity across sizes 0..192 and single-bit positions.
    let zero_buf = [0u8; 192];
    assert!(!neon::any_nonzero(&zero_buf));
    assert!(!neon::any_nonzero_scalar(&zero_buf));
    for pos in [0usize, 1, 15, 16, 31, 63, 64, 127, 128, 191] {
        let mut b = [0u8; 192];
        b[pos] = 0x80;
        assert!(neon::any_nonzero(&b));
        assert!(neon::any_nonzero_scalar(&b));
    }

    // 2. `bulk_copy` and `bulk_zero` parity across unaligned and large (257B) buffers.
    let mut src = [0u8; 257];
    for (i, b) in src.iter_mut().enumerate() {
        *b = (i.wrapping_mul(37) ^ 0x5A) as u8;
    }
    let mut dst = [0u8; 257];
    unsafe {
        neon::bulk_copy(dst.as_mut_ptr(), src.as_ptr(), src.len());
    }
    assert_eq!(dst, src);
    unsafe {
        neon::bulk_zero(dst.as_mut_ptr(), dst.len());
    }
    assert!(dst.iter().all(|&x| x == 0));

    // 3. HDLC encode/decode round-trip with 0x7E / 0x7D escapes & CRC-16-CCITT check.
    let payload: Vec<u8> = (0..128)
        .map(|i| match i {
            5 => 0x7E,
            19 => 0x7D,
            40 => 0x7E,
            41 => 0x7D,
            _ => (i as u8).wrapping_mul(13),
        })
        .collect();
    let mut enc = vec![0u8; payload.len() * 2 + 8];
    let enc_len = neon::hdlc_encode(&payload, &mut enc).expect("hdlc_encode");
    let mut enc_scalar = vec![0u8; payload.len() * 2 + 8];
    let enc_scalar_len = neon::hdlc_encode_scalar(&payload, &mut enc_scalar).expect("scalar");
    assert_eq!(&enc[..enc_len], &enc_scalar[..enc_scalar_len]);
    assert_eq!(enc[enc_len - 1], neon::HDLC_FLAG);

    let mut dec = vec![0u8; payload.len() + 8];
    let dec_len = neon::hdlc_decode(&enc[..enc_len], &mut dec).expect("hdlc_decode");
    assert_eq!(&dec[..dec_len], &payload[..]);

    // Corrupted byte must fail CRC-16 check!
    enc[0] ^= 0x01;
    assert!(neon::hdlc_decode(&enc[..enc_len], &mut dec).is_none());

    // 4. Qualcomm DIAG timestamp conversion parity (mode 0 & mode 1).
    let ts0 = time_ts::diag_ts_from_timeval(315_964_800 + 10, 0); // 10 seconds -> 8000 * 1.25ms ticks
    assert_eq!(ts0, 8000u64 << 16);
    let ts1 = time_ts::diag_ts_from_timetick(24_000 * 5 + 12_000); // 5.5 * 1.25ms -> upper=5, lower=24576 (0x6000)
    assert_eq!(ts1, (5u64 << 16) | 0x6000);

    // 5. Peripheral buffering validation rules & wire frames.
    let _g = SERIAL_LOCK.lock().unwrap();
    let (client_fd, daemon_fd) = create_seqpacket_pair_with_handshake();
    comm::test_set_injected_fd(client_fd);
    assert_eq!(unsafe { ffi::Diag_LSM_Init(ptr::null_mut()) }, 1);

    // Invalid tx_mode / watermarks / peripheral ID -> -EINVAL (-22)
    assert_eq!(hdlc_buf::configure_peripheral_buffering_tx_mode(0, 3, 10, 80), -EINVAL);
    assert_eq!(hdlc_buf::configure_peripheral_buffering_tx_mode(0, 1, 80, 10), -EINVAL);
    assert_eq!(hdlc_buf::configure_peripheral_buffering_tx_mode(0, 1, 50, 50), -EINVAL);
    assert_eq!(hdlc_buf::configure_peripheral_buffering_tx_mode(0, 1, 10, 101), -EINVAL);
    assert_eq!(hdlc_buf::peripheral_buffering_drain_immediate(23), -EINVAL);

    // Valid buffering config & drain -> returns 1 and sends exact wire frames.
    assert_eq!(hdlc_buf::configure_peripheral_buffering_tx_mode(1, 2, 20, 80), 1);
    let cfg_frame = recv_frame(daemon_fd, 50).expect("buffering cfg frame");
    assert_eq!(cfg_frame, &[0x23, 0x00, 0x00, 0x00, 1, 2, 80, 20]);

    assert_eq!(hdlc_buf::peripheral_buffering_drain_immediate(1), 1);
    let drain_frame = recv_frame(daemon_fd, 50).expect("drain frame");
    assert_eq!(drain_frame, &[0x24, 0x00, 0x00, 0x00, 1]);

    // Unused helper coverage sanity.
    assert_eq!(unsafe { ffi::diag_query_max_log_pkt_size() }, 0x3ffc);
    assert_eq!(unsafe { ffi::diag_query_max_cmd_req_size() }, 0x3ff7);
    assert_eq!(unsafe { ffi::diag_query_max_cmd_rsp_size() }, 0x3ffc);
    assert_eq!(dci::get_version(), 1);
    let mut evt_buf = [0u8; 32];
    assert_eq!(event::encode_event_frame(&mut evt_buf, EVENT_TYPE, 1, 0, &[]), 17);

    assert_eq!(unsafe { ffi::Diag_LSM_DeInit() }, 1);
    unsafe { sys::close(daemon_fd) };
}

static DELAY_ENTRIES: [DiagPktUserTableEntryType; 1] = [DiagPktUserTableEntryType {
    cmd_code_lo: 0x0100,
    cmd_code_hi: 0x0105,
    _pad: 0,
    func_ptr: None,
}];

static DELAY_TABLE: SyncTable = SyncTable(DiagPktUserTableType {
    delay_flag: 1,
    cmd_code: DIAG_SUBSYS_CMD_VER_2_F as u16,
    subsysid: 0x33,
    count: 1,
    proc_id: 0,
    _pad: [0; 3],
    user_table: DELAY_ENTRIES.as_ptr(),
});

#[test]
fn diagpkt_v2_delayed_id_roundtrip_log_submit_and_pool_overflow() {
    let _g = SERIAL_LOCK.lock().unwrap();
    let (client_fd, daemon_fd) = create_seqpacket_pair_with_handshake();
    comm::test_set_injected_fd(client_fd);
    assert_eq!(unsafe { ffi::Diag_LSM_Init(ptr::null_mut()) }, 1);

    // 1. Register delayed table and serve `0x08` -> `[0x4000, id]` from mock `yasvara-diagd`.
    unsafe { ffi::diagpkt_tbl_reg(&DELAY_TABLE.0) };
    let _reg = recv_frame(daemon_fd, 50).expect("reg frame");

    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let stop_srv = stop.clone();
    let srv = thread::spawn(move || {
        let mut next_id: u16 = 0;
        while !stop_srv.load(Ordering::Acquire) {
            if let Some(pkt) = recv_frame(daemon_fd, 10) {
                if pkt.len() >= 4 {
                    let op = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
                    if op == 0x08 {
                        next_id = next_id.wrapping_add(1);
                        let mut r = [0u8; 6];
                        r[0..4].copy_from_slice(&DELAYED_RSP_ID_RSP_TYPE.to_le_bytes());
                        r[4..6].copy_from_slice(&next_id.to_le_bytes());
                        send_frame(daemon_fd, &r);
                    } else if op == 0x09 {
                        send_frame(daemon_fd, &0x10u32.to_le_bytes());
                        break;
                    }
                }
            }
        }
    });

    let v2a = unsafe { ffi::diagpkt_subsys_alloc_v2(0x33, 0x0102, 20) };
    assert!(!v2a.is_null());
    assert_eq!(unsafe { ffi::diagpkt_subsys_get_delayed_rsp_id(v2a) }, 1);
    let v2b = unsafe { ffi::diagpkt_subsys_alloc_v2(0x33, 0x0102, 20) };
    assert!(!v2b.is_null());
    assert_eq!(unsafe { ffi::diagpkt_subsys_get_delayed_rsp_id(v2b) }, 2);
    unsafe {
        ffi::diagpkt_subsys_reset_delayed_rsp_id(v2b);
        assert_eq!(ffi::diagpkt_subsys_get_delayed_rsp_id(v2b), 0);
        ffi::diagpkt_free(v2a);
        ffi::diagpkt_free(v2b);
    }

    // 2. Test lock-free pool exhaustion (> 16 Pool 1 slots + > 12 Pool 2 slots) -> heap fallback!
    let mut p1_ptrs = Vec::new();
    for _ in 0..24 {
        let ptr = pool::alloc(128, pool::POOL_TYPE_GENERIC);
        assert!(!ptr.is_null());
        p1_ptrs.push(ptr);
    }
    let (_, p1_free_mid, _, _) = pool::debug_stats();
    assert_eq!(p1_free_mid, 0);
    for ptr in p1_ptrs {
        pool::free(ptr, pool::POOL_TYPE_GENERIC);
    }
    let (_, p1_free_end, _, _) = pool::debug_stats();
    assert_eq!(p1_free_end, pool::POOL1_SLOTS as u32);

    let mut p2_ptrs = Vec::new();
    for _ in 0..16 {
        let ptr = pool::alloc(15_364, pool::POOL_TYPE_PKT);
        assert!(!ptr.is_null());
        p2_ptrs.push(ptr);
    }
    let (_, _, _, p2_free_mid) = pool::debug_stats();
    assert_eq!(p2_free_mid, 0);
    for ptr in p2_ptrs {
        pool::free(ptr, pool::POOL_TYPE_PKT);
    }
    let (_, _, _, p2_free_end) = pool::debug_stats();
    assert_eq!(p2_free_end, pool::POOL2_SLOTS as u32);

    // 3. Test `log_submit` on caller-owned `log_hdr_type` buffer.
    let mut lmask = Vec::new();
    lmask.push(0u8); // equip_id = 0
    lmask.extend_from_slice(&64u32.to_le_bytes());
    let mut lbits = [0u8; 8];
    lbits[0] = 1u8 << 3; // code 0x0003
    lmask.extend_from_slice(&lbits);
    masks::update_log_mask(&lmask);

    let mut caller_buf = [0u8; 20];
    let hdr = LogHdrType {
        len: 20,
        code: 0x0003,
        ts: 0x1122_3344_5566_7788,
    };
    unsafe {
        ptr::write_unaligned(caller_buf.as_mut_ptr().cast::<LogHdrType>(), hdr);
        assert_eq!(ffi::log_submit(caller_buf.as_mut_ptr().cast()), 1);
    }

    assert_eq!(unsafe { ffi::Diag_LSM_DeInit() }, 1);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
    unsafe { sys::close(daemon_fd) };
}
