// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Unit, concurrency, exit-race, and NEON parity tests for `libqrtrclient`.

use alloc::sync::Arc;
use core::ffi::{c_int, c_void};
use core::mem;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::{Condvar, Mutex as StdMutex};
use std::thread;
use std::time::Duration;

use crate::abi::{
    pack_ctrl_pkt, QrtrCallbackOps, QrtrConfig, SockaddrQrtr, AF_QIPCRTR, EINVAL, ENODEV,
    QRTR_PORT_CTRL, QRTR_TYPE_DEL_SERVER, QRTR_TYPE_NEW_SERVER,
};
use crate::neon::{
    bulk_copy, bulk_copy_scalar, find_u32_scalar, find_u32_simd, zeroize_bytes, CallbackEntry,
    CallbackTable, ResponseSlab, ServiceKey,
};
use crate::service::{ClientHandle, ServiceCore, ServiceRegistry};

const AF_UNIX: c_int = 1;
const SOCK_DGRAM: c_int = 2;

extern "C" {
    fn socketpair(domain: c_int, ty: c_int, protocol: c_int, sv: *mut c_int) -> c_int;
    fn send(sockfd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(sockfd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn close(fd: c_int) -> c_int;
}

fn make_dgram_pair() -> (c_int, c_int) {
    let mut sv = [-1i32; 2];
    let rc = unsafe { socketpair(AF_UNIX, SOCK_DGRAM, 0, sv.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair failed");
    (sv[0], sv[1])
}

fn send_mock_frame(peer_fd: c_int, sq: SockaddrQrtr, payload: &[u8]) {
    let mut frame = Vec::with_capacity(mem::size_of::<SockaddrQrtr>() + payload.len());
    let sq_bytes = unsafe {
        core::slice::from_raw_parts(
            (&sq as *const SockaddrQrtr).cast::<u8>(),
            mem::size_of::<SockaddrQrtr>(),
        )
    };
    frame.extend_from_slice(sq_bytes);
    frame.extend_from_slice(payload);
    let rc = unsafe { send(peer_fd, frame.as_ptr().cast::<c_void>(), frame.len(), 0) };
    assert_eq!(rc as usize, frame.len());
}

fn recv_mock_frame(peer_fd: c_int) -> (SockaddrQrtr, Vec<u8>) {
    let mut buf = [0u8; 4128];
    let n = unsafe { recv(peer_fd, buf.as_mut_ptr().cast::<c_void>(), buf.len(), 0) };
    assert!(n >= mem::size_of::<SockaddrQrtr>() as isize);
    let sq = unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const SockaddrQrtr) };
    let payload = buf[mem::size_of::<SockaddrQrtr>()..n as usize].to_vec();
    (sq, payload)
}

struct MockCbState {
    ready_count: AtomicU32,
    exit_count: AtomicU32,
    rsp_count: AtomicU32,
    last_rsp: StdMutex<Vec<u8>>,
    rsp_return: AtomicI32,
    ready_notify: (StdMutex<bool>, Condvar),
    exit_notify: (StdMutex<bool>, Condvar),
}

impl MockCbState {
    fn new() -> Self {
        Self {
            ready_count: AtomicU32::new(0),
            exit_count: AtomicU32::new(0),
            rsp_count: AtomicU32::new(0),
            last_rsp: StdMutex::new(Vec::new()),
            rsp_return: AtomicI32::new(0),
            ready_notify: (StdMutex::new(false), Condvar::new()),
            exit_notify: (StdMutex::new(false), Condvar::new()),
        }
    }

    fn wait_ready(&self) {
        let (lock, cv) = &self.ready_notify;
        let mut guard = lock.lock().unwrap();
        while !*guard {
            let (g, res) = cv.wait_timeout(guard, Duration::from_secs(2)).unwrap();
            guard = g;
            assert!(!res.timed_out(), "timed out waiting for OnServerReady");
        }
    }

    fn wait_exit(&self) {
        let (lock, cv) = &self.exit_notify;
        let mut guard = lock.lock().unwrap();
        while !*guard {
            let (g, res) = cv.wait_timeout(guard, Duration::from_secs(2)).unwrap();
            guard = g;
            assert!(!res.timed_out(), "timed out waiting for OnServerExit");
        }
    }
}

extern "C" fn mock_on_ready(ctx: *mut c_void) {
    let st = unsafe { &*(ctx as *const MockCbState) };
    st.ready_count.fetch_add(1, Ordering::SeqCst);
    let (lock, cv) = &st.ready_notify;
    *lock.lock().unwrap() = true;
    cv.notify_all();
}

extern "C" fn mock_on_exit(ctx: *mut c_void) {
    let st = unsafe { &*(ctx as *const MockCbState) };
    st.exit_count.fetch_add(1, Ordering::SeqCst);
    let (lock, cv) = &st.exit_notify;
    *lock.lock().unwrap() = true;
    cv.notify_all();
}

extern "C" fn mock_on_response(ctx: *mut c_void, rsp: *mut c_void, rsp_size: usize) -> c_int {
    let st = unsafe { &*(ctx as *const MockCbState) };
    st.rsp_count.fetch_add(1, Ordering::SeqCst);
    let slice = unsafe { core::slice::from_raw_parts(rsp as *const u8, rsp_size) };
    *st.last_rsp.lock().unwrap() = slice.to_vec();
    st.rsp_return.load(Ordering::SeqCst)
}

const MOCK_OPS: QrtrCallbackOps = QrtrCallbackOps {
    on_server_ready: mock_on_ready,
    on_server_exit: mock_on_exit,
    on_response: mock_on_response,
};

#[test]
fn test_service_key_128bit_no_collision_and_parity() {
    // Stock Qualcomm string-concatenation bug: (12, 3, 4) and (1, 23, 4) both produced "1234"!
    let k1 = ServiceKey::from_config(&QrtrConfig {
        server_id: 12,
        server_version: 3,
        server_instance: 4,
    });
    let k2 = ServiceKey::from_config(&QrtrConfig {
        server_id: 1,
        server_version: 23,
        server_instance: 4,
    });
    let k3 = ServiceKey::from_config(&QrtrConfig {
        server_id: 12,
        server_version: 3,
        server_instance: 4,
    });

    assert_ne!(k1, k2);
    assert_eq!(k1, k3);
    assert_eq!(k1 == k2, k1.eq_scalar(&k2));
    assert_eq!(k1 == k3, k1.eq_scalar(&k3));
}

#[test]
fn test_soa_callback_table_4wide_lookup_and_swap_remove() {
    let mut table = CallbackTable::new();
    let mut dummy = [0u8; 16];
    for id in 1u32..=13 {
        let entry = CallbackEntry {
            ctx: unsafe { dummy.as_mut_ptr().add(id as usize).cast::<c_void>() },
            ops: MOCK_OPS,
        };
        assert!(table.register(id * 10, entry));
    }
    // Duplicate ID does not overwrite (matching stock std::map::emplace)
    assert!(!table.register(
        30,
        CallbackEntry {
            ctx: core::ptr::null_mut(),
            ops: MOCK_OPS,
        }
    ));
    assert_eq!(table.len(), 13);

    // Verify NEON 4-wide lookup matches scalar across all positions (incl. tail lanes)
    let probe_ids: Vec<u32> = (1u32..=13).map(|i| i * 10).collect();
    for id in 0u32..=140 {
        assert_eq!(find_u32_simd(&probe_ids, id), find_u32_scalar(&probe_ids, id));
    }

    assert!(table.lookup(70).is_some());
    assert!(table.lookup(999).is_none());
    assert!(table.unregister(70));
    assert!(!table.unregister(70));
    assert!(table.lookup(70).is_none());
    assert_eq!(table.len(), 12);
}

#[test]
fn test_response_slab_neon_copy_and_zeroize() {
    for len in [0usize, 1, 15, 16, 17, 63, 64, 65, 520, 4096] {
        let payload: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(13).wrapping_add(1))
            .collect();
        let mut slab = ResponseSlab::new();
        assert_eq!((slab.as_mut_ptr() as usize) % 16, 0);
        assert_eq!(slab.copy_from_bytes(&payload), len);
        assert_eq!(slab.as_slice(), payload.as_slice());

        // Compare bulk_copy vs bulk_copy_scalar
        let mut check_a = vec![0u8; len];
        let mut check_b = vec![0u8; len];
        unsafe {
            bulk_copy(check_a.as_mut_ptr(), payload.as_ptr(), len);
            bulk_copy_scalar(check_b.as_mut_ptr(), payload.as_ptr(), len);
        }
        assert_eq!(check_a, check_b);

        // Verify zeroize scrubs completely
        slab.scrub();
        assert_eq!(slab.len(), 0);
        let raw = unsafe { core::slice::from_raw_parts(slab.as_mut_ptr(), 4096) };
        assert!(raw.iter().all(|&b| b == 0));
    }

    let mut raw = [0xA5u8; 137];
    unsafe {
        zeroize_bytes(raw.as_mut_ptr(), raw.len());
    }
    assert!(raw.iter().all(|&b| b == 0));
}

#[test]
fn test_registry_insert_find_remove() {
    let (fd_a, peer_a) = make_dgram_pair();
    let (fd_b, peer_b) = make_dgram_pair();
    let cfg_a = QrtrConfig {
        server_id: 5006,
        server_version: 1,
        server_instance: 1,
    };
    let cfg_b = QrtrConfig {
        server_id: 5006,
        server_version: 2,
        server_instance: 1,
    };
    let svc_a = ServiceCore::start_mock_fd(cfg_a, fd_a).unwrap();
    let svc_b = ServiceCore::start_mock_fd(cfg_b, fd_b).unwrap();

    let mut reg = ServiceRegistry::new();
    reg.insert(svc_a.key(), Arc::clone(&svc_a));
    reg.insert(svc_b.key(), Arc::clone(&svc_b));
    assert_eq!(reg.len(), 2);
    assert!(Arc::ptr_eq(&reg.find(svc_a.key()).unwrap(), &svc_a));
    assert!(Arc::ptr_eq(&reg.find(svc_b.key()).unwrap(), &svc_b));

    let removed = reg.remove_if_ptr_eq(svc_a.key(), &svc_a);
    assert!(removed.is_some());
    assert_eq!(reg.len(), 1);
    assert!(reg.find(svc_a.key()).is_none());

    svc_a.stop();
    svc_b.stop();
    unsafe {
        close(peer_a);
        close(peer_b);
    }
}

#[test]
fn test_end_to_end_send_command_and_multi_client_callbacks() {
    let (client_fd, peer_fd) = make_dgram_pair();
    let cfg = QrtrConfig {
        server_id: 5006,
        server_version: 1,
        server_instance: 1,
    };
    let svc = ServiceCore::start_mock_fd(cfg, client_fd).unwrap();

    let cb1 = Arc::new(MockCbState::new());
    let cb2 = Arc::new(MockCbState::new());
    let handle1 = ClientHandle::from_service(
        Arc::clone(&svc),
        (Arc::as_ptr(&cb1) as *mut MockCbState).cast::<c_void>(),
        MOCK_OPS,
    );
    let handle2 = ClientHandle::from_service(
        Arc::clone(&svc),
        (Arc::as_ptr(&cb2) as *mut MockCbState).cast::<c_void>(),
        MOCK_OPS,
    );

    // Before NEW_SERVER, SendCommand must return -ENODEV
    let cmd = [1u8, 2, 3, 4];
    assert_eq!(handle1.send_command(cmd.as_ptr(), cmd.len()), -ENODEV);

    // Send lookup-complete sentinel (0, 0) -> must NOT mark server ready
    let ctrl_sq = SockaddrQrtr {
        sq_family: AF_QIPCRTR as u16,
        sq_node: 1,
        sq_port: QRTR_PORT_CTRL,
    };
    let sentinel = pack_ctrl_pkt(QRTR_TYPE_NEW_SERVER, 0, 0, 0, 0, 0);
    send_mock_frame(peer_fd, ctrl_sq, &sentinel);

    // Send matching NEW_SERVER (id=5006, ver=1, inst=1, node=7, port=42)
    let new_srv = pack_ctrl_pkt(QRTR_TYPE_NEW_SERVER, 5006, 1, 1, 7, 42);
    send_mock_frame(peer_fd, ctrl_sq, &new_srv);

    cb1.wait_ready();
    cb2.wait_ready();
    assert_eq!(cb1.ready_count.load(Ordering::SeqCst), 1);
    assert_eq!(cb2.ready_count.load(Ordering::SeqCst), 1);

    // Spawn mock server thread that echoes a 520-byte SDM-sized response back
    let expected_rsp: Vec<u8> = (0..520).map(|i| (i as u8).wrapping_mul(7)).collect();
    let expected_clone = expected_rsp.clone();
    let server_thread = thread::spawn(move || {
        let (dest_sq, req) = recv_mock_frame(peer_fd);
        assert_eq!(dest_sq.sq_node, 7);
        assert_eq!(dest_sq.sq_port, 42);
        assert_eq!(req, &[0xDE, 0xAD, 0xBE, 0xEF]);

        let data_sq = SockaddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: 7,
            sq_port: 42,
        };
        send_mock_frame(peer_fd, data_sq, &expected_clone);
        peer_fd
    });

    cb1.rsp_return.store(0, Ordering::SeqCst);
    let req_bytes = [0xDEu8, 0xAD, 0xBE, 0xEF];
    let rc = handle1.send_command(req_bytes.as_ptr(), req_bytes.len());
    assert_eq!(rc, 0);
    assert_eq!(cb1.rsp_count.load(Ordering::SeqCst), 1);
    assert_eq!(cb2.rsp_count.load(Ordering::SeqCst), 0); // Only sender's callback gets OnResponse!
    assert_eq!(*cb1.last_rsp.lock().unwrap(), expected_rsp);

    // Null cmd with non-zero size -> -EINVAL
    assert_eq!(handle1.send_command(core::ptr::null(), 8), -EINVAL);

    let peer_fd = server_thread.join().unwrap();
    svc.unregister_callback(handle1.client_id());
    svc.unregister_callback(handle2.client_id());
    svc.stop();
    unsafe {
        close(peer_fd);
    }
}

#[test]
fn test_del_server_mid_rpc_exit_race_returns_enodev() {
    // Regression test for stock Qualcomm Bug #3: server exits mid-SendCommand.
    // Clean-room MUST wake up SendCommand and return -ENODEV without invoking OnResponse!
    let (client_fd, peer_fd) = make_dgram_pair();
    let cfg = QrtrConfig {
        server_id: 5006,
        server_version: 1,
        server_instance: 1,
    };
    let svc = ServiceCore::start_mock_fd(cfg, client_fd).unwrap();

    let cb = Arc::new(MockCbState::new());
    let handle = ClientHandle::from_service(
        Arc::clone(&svc),
        (Arc::as_ptr(&cb) as *mut MockCbState).cast::<c_void>(),
        MOCK_OPS,
    );

    let ctrl_sq = SockaddrQrtr {
        sq_family: AF_QIPCRTR as u16,
        sq_node: 1,
        sq_port: QRTR_PORT_CTRL,
    };
    let new_srv = pack_ctrl_pkt(QRTR_TYPE_NEW_SERVER, 5006, 1, 1, 9, 55);
    send_mock_frame(peer_fd, ctrl_sq, &new_srv);
    cb.wait_ready();

    // Server receives request, then crashes (DEL_SERVER) instead of replying!
    let server_thread = thread::spawn(move || {
        let (_sq, req) = recv_mock_frame(peer_fd);
        assert_eq!(req, &[0x42u8; 16]);
        let del_srv = pack_ctrl_pkt(QRTR_TYPE_DEL_SERVER, 5006, 1, 1, 9, 55);
        send_mock_frame(peer_fd, ctrl_sq, &del_srv);
        peer_fd
    });

    let cmd = [0x42u8; 16];
    let rc = handle.send_command(cmd.as_ptr(), cmd.len());
    assert_eq!(rc, -ENODEV, "mid-RPC DEL_SERVER must return -ENODEV");
    assert_eq!(
        cb.rsp_count.load(Ordering::SeqCst),
        0,
        "stale OnResponse must NOT fire on DEL_SERVER"
    );

    cb.wait_exit();
    assert_eq!(cb.exit_count.load(Ordering::SeqCst), 1);

    let peer_fd = server_thread.join().unwrap();
    svc.unregister_callback(handle.client_id());
    svc.stop();
    unsafe {
        close(peer_fd);
    }
}
