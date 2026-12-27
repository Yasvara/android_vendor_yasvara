// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

use crate::abi::*;
use crate::core_state;
use crate::encdec::idl::MockIdlServiceObject;
use crate::encdec::{
    QmiHeader, QMI_HEADER_SIZE, QMI_INDICATION_CONTROL_FLAG, QMI_REQUEST_CONTROL_FLAG,
    QMI_RESPONSE_CONTROL_FLAG,
};
use crate::ffi;
use crate::neon;
use crate::sync::RecursiveMutex;
use crate::xport_qrtr::{
    DrainOutcome, QrtrClientAddr, QrtrCtrlPkt, SockaddrQrtr, TxQueueManager, QRTR_TYPE_BYE,
    QRTR_TYPE_DEL_CLIENT, QRTR_TYPE_NEW_SERVER,
};

static TEST_SERIAL: Mutex<()> = Mutex::new(());

// ============================================================================
// Mock Transport & Service Callbacks for End-to-End CSI Testing
// ============================================================================

struct MockXportState {
    xport: *mut QmiCsiXport,
    registered_svc_id: u32,
    registered_ver: u32,
    rate_limit: u32,
    handle_event_calls: u32,
    sent_frames: Vec<(QrtrClientAddr, u32, Vec<u8>)>,
    closed: bool,
}

unsafe extern "C" fn mock_xport_open(
    xport_data: *mut c_void,
    xport: *mut QmiCsiXport,
    _max_rx_len: u32,
    os_params: *mut QmiCsiOsParams,
    options: *mut QmiCsiXportOptions,
) -> *mut c_void {
    let st = &mut *xport_data.cast::<MockXportState>();
    st.xport = xport;
    st.rate_limit = if options.is_null() {
        0
    } else {
        (*options).rate_limited_queue_size
    };
    if !os_params.is_null() {
        (*os_params).fd_set(17);
    }
    xport_data
}

unsafe extern "C" fn mock_xport_reg(
    handle: *mut c_void,
    service_id: u32,
    version: u32,
) -> QmiCsiError {
    let st = &mut *handle.cast::<MockXportState>();
    st.registered_svc_id = service_id;
    st.registered_ver = version;
    QMI_CSI_NO_ERR
}

unsafe extern "C" fn mock_xport_unreg(
    _handle: *mut c_void,
    _service_id: u32,
    _version: u32,
) -> QmiCsiError {
    QMI_CSI_NO_ERR
}

unsafe extern "C" fn mock_xport_send(
    handle: *mut c_void,
    addr: *mut c_void,
    msg: *mut u8,
    msg_len: u32,
    flags: u32,
    _client_data: *mut *mut c_void,
) -> QmiCsiError {
    let st = &mut *handle.cast::<MockXportState>();
    let cli = QrtrClientAddr::from_raw(addr);
    let data = core::slice::from_raw_parts(msg, msg_len as usize).to_vec();
    st.sent_frames.push((cli, flags, data));
    QMI_CSI_NO_ERR
}

unsafe extern "C" fn mock_xport_handle_event(
    handle: *mut c_void,
    _os_params: *mut QmiCsiOsParams,
) {
    let st = &mut *handle.cast::<MockXportState>();
    st.handle_event_calls += 1;
}

unsafe extern "C" fn mock_xport_close(handle: *mut c_void) {
    let st = &mut *handle.cast::<MockXportState>();
    st.closed = true;
    let xp = st.xport;
    st.xport = ptr::null_mut();
    ffi::qmi_csi_xport_closed(xp);
}

unsafe extern "C" fn mock_xport_addr_len() -> u32 {
    8
}

struct ServiceCookie {
    connect_rc: QmiCsiCbError,
    pre_req_rc: QmiCsiCbError,
    raw_req_rc: QmiCsiCbError,
    proc_req_rc: QmiCsiCbError,
    svc_handle: QmiCsiServiceHandle,
    connected_clients: Vec<QmiClientHandle>,
    disconnected_count: u32,
    reentrant_disconnect_ok: bool,
    resumed_clients: Vec<QmiClientHandle>,
    received_reqs: Vec<(QmiReqHandle, u32, Vec<u8>)>,
    raw_reqs: Vec<(QmiReqHandle, u32, Vec<u8>)>,
}

impl Default for ServiceCookie {
    fn default() -> Self {
        Self {
            connect_rc: QMI_CSI_CB_NO_ERR,
            pre_req_rc: QMI_CSI_CB_NO_ERR,
            raw_req_rc: QMI_CSI_CB_NO_ERR,
            proc_req_rc: QMI_CSI_CB_NO_ERR,
            svc_handle: ptr::null_mut(),
            connected_clients: Vec::new(),
            disconnected_count: 0,
            reentrant_disconnect_ok: false,
            resumed_clients: Vec::new(),
            received_reqs: Vec::new(),
            raw_reqs: Vec::new(),
        }
    }
}

unsafe extern "C" fn test_connect_cb(
    client_handle: QmiClientHandle,
    service_cookie: *mut c_void,
    connection_handle: *mut *mut c_void,
) -> QmiCsiCbError {
    let c = &mut *service_cookie.cast::<ServiceCookie>();
    if c.connect_rc != QMI_CSI_CB_NO_ERR {
        return c.connect_rc;
    }
    c.connected_clients.push(client_handle);
    *connection_handle = client_handle;
    QMI_CSI_CB_NO_ERR
}

unsafe extern "C" fn test_disconnect_cb(
    connection_handle: *mut c_void,
    service_cookie: *mut c_void,
) {
    let c = &mut *service_cookie.cast::<ServiceCookie>();
    c.disconnected_count += 1;
    // Re-enter CSI under `client_list_lock` to prove recursive mutex never deadlocks!
    let rc = ffi::qmi_csi_send_ind_raw(connection_handle, 0x0001, ptr::null_mut(), 0);
    // Client was already unlinked before disconnect_cb, so INVALID_HANDLE (3) is expected.
    if rc == QMI_CSI_INVALID_HANDLE {
        c.reentrant_disconnect_ok = true;
    }
}

unsafe extern "C" fn test_process_req_cb(
    _connection_handle: *mut c_void,
    req_handle: QmiReqHandle,
    msg_id: u32,
    req_c_struct: *mut c_void,
    req_c_struct_len: u32,
    service_cookie: *mut c_void,
) -> QmiCsiCbError {
    let c = &mut *service_cookie.cast::<ServiceCookie>();
    let data = if req_c_struct.is_null() || req_c_struct_len == 0 {
        Vec::new()
    } else {
        core::slice::from_raw_parts(req_c_struct.cast::<u8>(), req_c_struct_len as usize).to_vec()
    };
    c.received_reqs.push((req_handle, msg_id, data));
    c.proc_req_rc
}

unsafe extern "C" fn test_pre_req_cb(
    _connection_handle: *mut c_void,
    req_handle: QmiReqHandle,
    msg_id: u32,
    req_buf: *mut c_void,
    req_len: u32,
    service_cookie: *mut c_void,
) -> QmiCsiCbError {
    let c = &mut *service_cookie.cast::<ServiceCookie>();
    if c.pre_req_rc == QMI_CSI_CB_REQ_HANDLED {
        let data = if req_buf.is_null() || req_len == 0 {
            Vec::new()
        } else {
            core::slice::from_raw_parts(req_buf.cast::<u8>(), req_len as usize).to_vec()
        };
        c.raw_reqs.push((req_handle, msg_id, data));
    }
    c.pre_req_rc
}

unsafe extern "C" fn test_raw_req_cb(
    _connection_handle: *mut c_void,
    req_handle: QmiReqHandle,
    msg_id: u32,
    req_buf: *mut c_void,
    req_len: u32,
    service_cookie: *mut c_void,
) -> QmiCsiCbError {
    let c = &mut *service_cookie.cast::<ServiceCookie>();
    let data = if req_buf.is_null() || req_len == 0 {
        Vec::new()
    } else {
        core::slice::from_raw_parts(req_buf.cast::<u8>(), req_len as usize).to_vec()
    };
    c.raw_reqs.push((req_handle, msg_id, data));
    c.raw_req_rc
}

unsafe extern "C" fn test_resume_ind_cb(
    client_handle: QmiClientHandle,
    _connection_handle: *mut c_void,
    service_cookie: *mut c_void,
) {
    let c = &mut *service_cookie.cast::<ServiceCookie>();
    c.resumed_clients.push(client_handle);
}

unsafe extern "C" fn test_log_msg_cb(
    _service_obj: QmiIdlServiceObjectType,
    msg_type: i32,
    msg_id: u32,
    _raw_msg: *const c_void,
    raw_msg_len: u32,
    txn_id: u32,
) {
    static LOG_COUNT: AtomicU32 = AtomicU32::new(0);
    LOG_COUNT.fetch_add(1, Ordering::Relaxed);
    let _ = (msg_type, msg_id, raw_msg_len, txn_id);
}

fn build_qmi_frame(cntl: u8, txn_id: u16, msg_id: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; QMI_HEADER_SIZE + payload.len()];
    let hdr = QmiHeader::new(cntl, txn_id, msg_id, payload.len() as u16);
    hdr.encode_into(&mut out[..QMI_HEADER_SIZE]);
    out[QMI_HEADER_SIZE..].copy_from_slice(payload);
    out
}

// ============================================================================
// Unit Tests
// ============================================================================

#[test]
fn test_abi_layouts_and_err_translation() {
    assert_eq!(mem::size_of::<QmiCsiOsParams>(), 136);
    assert_eq!(mem::offset_of!(QmiCsiOsParams, max_fd), 0x80);
    assert_eq!(mem::size_of::<QmiCsiOptions>(), 56);
    assert_eq!(mem::offset_of!(QmiCsiOptions, raw_request_cb), 0x18);
    assert_eq!(mem::offset_of!(QmiCsiOptions, log_msg_cb), 0x30);
    assert_eq!(mem::size_of::<QmiCsiXportOps>(), 72);
    assert_eq!(mem::size_of::<QmiCsiXport>(), 32);
    assert_eq!(mem::size_of::<SockaddrQrtr>(), 12);
    assert_eq!(mem::size_of::<QrtrCtrlPkt>(), 20);
    assert_eq!(ffi::get_debug_level(), 5);

    // Verify qcsi_qrtr_ops and qcsi_ipc_router_ops slots 0 and 3 are NULL
    unsafe {
        let q = *ptr::addr_of!(ffi::qcsi_qrtr_ops);
        assert!(q.open_legacy.is_none());
        assert!(q.send_legacy.is_none());
        assert!(q.open.is_some());
        assert!(q.send.is_some());
        assert_eq!((q.addr_len.unwrap())(), 8);

        let ip = *ptr::addr_of!(ffi::qcsi_ipc_router_ops);
        assert!(ip.open_legacy.is_none());
        assert!(ip.send_legacy.is_none());
        assert!(ip.open.is_some());
        assert!(ip.send.is_some());
        assert_eq!((ip.addr_len.unwrap())(), 8);
    }

    // Exact error translation table
    assert_eq!(qmi_csi_err_translate(0), 3);
    assert_eq!(qmi_csi_err_translate(1), 5);
    assert_eq!(qmi_csi_err_translate(2), 3);
    assert_eq!(qmi_csi_err_translate(3), 3);
    assert_eq!(qmi_csi_err_translate(4), 3);
    assert_eq!(qmi_csi_err_translate(5), 58);
    assert_eq!(qmi_csi_err_translate(6), 58);
    assert_eq!(qmi_csi_err_translate(7), 2);
    assert_eq!(qmi_csi_err_translate(8), 3);
}

#[test]
fn test_os_params_max_fd_semantics() {
    let mut os = QmiCsiOsParams::zeroed();
    os.fd_set(0);
    assert!(os.fd_isset(0));
    assert_eq!(os.max_fd, 0);

    os.fd_set(63);
    os.fd_set(64);
    os.fd_set(12);
    assert!(os.fd_isset(63));
    assert!(os.fd_isset(64));
    assert!(os.fd_isset(12));
    assert!(!os.fd_isset(13));
    // max_fd is the highest fd itself, NOT fd + 1!
    assert_eq!(os.max_fd, 64);

    os.reset();
    assert_eq!(os.max_fd, 0);
    assert!(!os.fd_isset(64));
}

#[test]
fn test_recursive_mutex_reentrancy() {
    let m = RecursiveMutex::new();
    m.ensure_init();
    let _g1 = m.lock();
    let _g2 = m.lock();
    let _g3 = m.lock();
    let _g4 = m.lock();
    drop(_g4);
    drop(_g3);
    drop(_g2);
    drop(_g1);
    unsafe {
        m.destroy();
    }
}

#[test]
fn test_qrtr_ctrl_pkt_and_rate_limited_tx_queue() {
    // 1. NEW_SERVER 20-byte LE serialization
    let pkt = QrtrCtrlPkt::new_server(0x15, 0x0201, 1, 4096);
    let raw = pkt.to_le_bytes();
    assert_eq!(raw.len(), 20);
    assert_eq!(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]), QRTR_TYPE_NEW_SERVER);
    let parsed = QrtrCtrlPkt::from_le_bytes(&raw).unwrap();
    assert_eq!(parsed, pkt);

    // BYE (3) and DEL_CLIENT (6) parsing
    let bye_raw = QrtrCtrlPkt {
        cmd: QRTR_TYPE_BYE,
        arg1: 7,
        arg2: 0,
        arg3: 0,
        arg4: 0,
    }
    .to_le_bytes();
    let bye = QrtrCtrlPkt::from_le_bytes(&bye_raw).unwrap();
    assert_eq!(bye.cmd, QRTR_TYPE_BYE);
    assert_eq!(bye.arg1, 7);

    let del_raw = QrtrCtrlPkt {
        cmd: QRTR_TYPE_DEL_CLIENT,
        arg1: 7,
        arg2: 99,
        arg3: 0,
        arg4: 0,
    }
    .to_le_bytes();
    let del = QrtrCtrlPkt::from_le_bytes(&del_raw).unwrap();
    assert_eq!(del.cmd, QRTR_TYPE_DEL_CLIENT);
    assert_eq!((del.arg1, del.arg2), (7, 99));

    // 2. Rate-limited TX queue (default limit = 30 for indications, 0 = unlimited for responses)
    let mut tqm = TxQueueManager::new();
    let cli = QrtrClientAddr { node: 2, port: 500 };

    for i in 0..DEFAULT_RATE_LIMITED_QUEUE_SIZE {
        let payload = [i as u8; 8];
        assert_eq!(
            tqm.enqueue(cli, &payload, DEFAULT_RATE_LIMITED_QUEUE_SIZE),
            QMI_CSI_NO_ERR
        );
    }
    assert_eq!(tqm.pending_count(cli), 30);
    assert!(!tqm.is_busy(cli));

    // 31st indication hits CONN_BUSY (2) and sets busy = true
    assert_eq!(
        tqm.enqueue(cli, &[0xFF; 8], DEFAULT_RATE_LIMITED_QUEUE_SIZE),
        QMI_CSI_CONN_BUSY
    );
    assert!(tqm.is_busy(cli));

    // Response (limit = 0) still queues even while busy!
    assert_eq!(tqm.enqueue(cli, &[0xEE; 4], 0), QMI_CSI_NO_ERR);
    assert_eq!(tqm.pending_count(cli), 31);

    // Partial drain: send 1 packet (30 left, NOT < 30 yet) then EAGAIN -> should NOT resume yet
    let mut sent_order = Vec::new();
    let mut attempts = 0usize;
    let resume1 = tqm.drain_with(cli, DEFAULT_RATE_LIMITED_QUEUE_SIZE, |_addr, pkt| {
        attempts += 1;
        if attempts == 1 {
            sent_order.push(pkt[0]);
            DrainOutcome::Sent
        } else {
            DrainOutcome::WouldBlock
        }
    });
    assert!(!resume1);
    assert_eq!(tqm.pending_count(cli), 30);
    assert!(tqm.is_busy(cli));

    // Drain 1 more packet (29 left < 30!) -> clears busy and triggers resume!
    let mut attempts2 = 0usize;
    let resume2 = tqm.drain_with(cli, DEFAULT_RATE_LIMITED_QUEUE_SIZE, |_addr, pkt| {
        attempts2 += 1;
        if attempts2 == 1 {
            sent_order.push(pkt[0]);
            DrainOutcome::Sent
        } else {
            DrainOutcome::WouldBlock
        }
    });
    assert!(resume2);
    assert!(!tqm.is_busy(cli));
    assert_eq!(sent_order, vec![0u8, 1u8]);

    // Drain everything remaining -> queue entry removed cleanly
    let resume3 = tqm.drain_with(cli, DEFAULT_RATE_LIMITED_QUEUE_SIZE, |_addr, pkt| {
        sent_order.push(pkt[0]);
        DrainOutcome::Sent
    });
    assert!(!resume3);
    assert!(!tqm.has_pending(cli));
    assert_eq!(sent_order.len(), 31);
    assert_eq!(sent_order[30], 0xEE);
}

#[test]
fn test_csi_full_lifecycle_handles_txns_ind_wrap_and_recursive_disconnect() {
    let _serial = TEST_SERIAL.lock().unwrap();

    unsafe {
        core_state::test_clear_xport_registry();

        let mut xport_state = MockXportState {
            xport: ptr::null_mut(),
            registered_svc_id: 0,
            registered_ver: 0,
            rate_limit: 0,
            handle_event_calls: 0,
            sent_frames: Vec::new(),
            closed: false,
        };
        let mut ops = QmiCsiXportOps {
            open_legacy: None,
            reg: Some(mock_xport_reg),
            unreg: Some(mock_xport_unreg),
            send_legacy: None,
            handle_event: Some(mock_xport_handle_event),
            close: Some(mock_xport_close),
            addr_len: Some(mock_xport_addr_len),
            open: Some(mock_xport_open),
            send: Some(mock_xport_send),
        };
        ffi::qmi_csi_xport_start(&mut ops, (&mut xport_state as *mut MockXportState).cast());

        let mut mock_idl = MockIdlServiceObject {
            service_id: 0x33,
            idl_version: 2,
            max_service_len: 128,
            req_c_struct_len: 8,
            resp_c_struct_len: 8,
            ind_c_struct_len: 4,
            max_message_len: 64,
            unknown_msg_id: 0x0099,
            force_decode_rc: 0,
            force_encode_rc: 0,
        };
        let mock_idl_ptr: *mut MockIdlServiceObject = &mut mock_idl;
        let mut cookie = ServiceCookie::default();
        let mut os_params = QmiCsiOsParams::zeroed();
        os_params.max_fd = 99; // verify register_with_options zeroes os_params!
        let options = QmiCsiOptions {
            options_set: QMI_CSI_OPTIONS_INSTANCE_ID_VALID
                | QMI_CSI_OPTIONS_MAX_OUTSTANDING_INDS_VALID
                | QMI_CSI_OPTIONS_RAW_REQUEST_VALID
                | QMI_CSI_OPTIONS_PRE_REQUEST_VALID
                | QMI_CSI_OPTIONS_RESUME_VALID
                | QMI_CSI_OPTIONS_LOG_MSG_CB_VALID,
            instance_id: 5,
            max_outstanding_inds: 42,
            _pad: 0,
            scope: 0,
            raw_request_cb: Some(test_raw_req_cb),
            pre_request_cb: Some(test_pre_req_cb),
            resume_ind_cb: Some(test_resume_ind_cb),
            log_msg_cb: Some(test_log_msg_cb),
        };

        let mut svc_handle: QmiCsiServiceHandle = ptr::null_mut();
        assert_eq!(
            ffi::qmi_csi_register_with_options(
                mock_idl_ptr.cast::<c_void>(),
                Some(test_connect_cb),
                Some(test_disconnect_cb),
                Some(test_process_req_cb),
                (&mut cookie as *mut ServiceCookie).cast(),
                &mut os_params,
                &options,
                &mut svc_handle,
            ),
            QMI_CSI_NO_ERR
        );
        cookie.svc_handle = svc_handle;
        assert!(!svc_handle.is_null());
        assert_eq!(xport_state.registered_svc_id, 0x33);
        // version = idl_version (2) | ((instance_id (5) & 0xFF) << 8) = 0x0502
        assert_eq!(xport_state.registered_ver, 0x0502);
        assert_eq!(xport_state.rate_limit, 42);
        assert!(os_params.fd_isset(17));
        assert_eq!(os_params.max_fd, 17);

        // handle_event dispatches to transport
        assert_eq!(ffi::qmi_csi_handle_event(svc_handle, &mut os_params), QMI_CSI_NO_ERR);
        assert_eq!(xport_state.handle_event_calls, 1);

        // Send 8 concurrent requests from client 1 to exercise 5-slot inline pool + 3 heap overflow!
        let mut cli1 = QrtrClientAddr { node: 1, port: 100 };
        for i in 0u16..8 {
            let mut req_frame =
                build_qmi_frame(QMI_REQUEST_CONTROL_FLAG, 100 + i, 0x0020, &[i as u8; 8]);
            assert_eq!(
                ffi::qmi_csi_xport_recv(
                    xport_state.xport,
                    (&mut cli1 as *mut QrtrClientAddr).cast(),
                    req_frame.as_mut_ptr(),
                    req_frame.len() as u32,
                ),
                QMI_CSI_NO_ERR
            );
        }
        assert_eq!(cookie.connected_clients.len(), 1);
        assert_eq!(cookie.received_reqs.len(), 8);

        // Verify qmi_csi_get_txn_id & strict resp_c_struct_len check
        let (req0_handle, req0_msg_id, _) = cookie.received_reqs[0];
        let mut wire_tid = 0u32;
        assert_eq!(ffi::qmi_csi_get_txn_id(req0_handle, &mut wire_tid), QMI_CSI_NO_ERR);
        assert_eq!(wire_tid, 100);

        // Zero length -> QMI_CSI_INVALID_ARGS (4) without consuming req0
        let mut resp_bad = [0u8; 7];
        assert_eq!(
            ffi::qmi_csi_send_resp(req0_handle, req0_msg_id, resp_bad.as_mut_ptr().cast(), 0),
            QMI_CSI_INVALID_ARGS
        );
        // Wrong resp_c_struct_len (7 != 8) -> QMI_CSI_ENCODE_ERROR (5) and consumes req0 per stock ABI
        assert_eq!(
            ffi::qmi_csi_send_resp(req0_handle, req0_msg_id, resp_bad.as_mut_ptr().cast(), 7),
            QMI_CSI_ENCODE_ERROR
        );
        assert_eq!(
            ffi::qmi_csi_get_txn_id(req0_handle, &mut wire_tid),
            QMI_CSI_INVALID_HANDLE
        );

        // Respond to remaining 7 requests out-of-order (reverse order!)
        for idx in (1..8).rev() {
            let (rh, mid, _) = cookie.received_reqs[idx];
            let mut resp_ok = [idx as u8; 8];
            assert_eq!(
                ffi::qmi_csi_send_resp(rh, mid, resp_ok.as_mut_ptr().cast(), 8),
                QMI_CSI_NO_ERR
            );
        }
        assert_eq!(xport_state.sent_frames.len(), 7);
        let first_sent_hdr = QmiHeader::decode(&xport_state.sent_frames[0].2).unwrap();
        assert_eq!(first_sent_hdr.cntl_flag, QMI_RESPONSE_CONTROL_FLAG);
        assert_eq!(first_sent_hdr.txn_id, 107);
        assert_eq!(first_sent_hdr.msg_id, 0x0020);
        assert_eq!(first_sent_hdr.msg_len, 8);
        // Response flags must have bit 0 = 0 (not rate-limited)
        assert_eq!(xport_state.sent_frames[0].1, 0);

        // Test unicast indication txn_id wrap: 0xFFFE -> 0xFFFF -> 1 (NEVER 0!)
        let clnt1_handle = cookie.connected_clients[0];
        core_state::test_set_client_ind_txn_id(clnt1_handle, 0xFFFE);
        xport_state.sent_frames.clear();
        let mut ind_payload = [0x11, 0x22, 0x33, 0x44u8];
        for expected_tid in [0xFFFEu16, 0xFFFFu16, 0x0001u16, 0x0002u16] {
            assert_eq!(
                ffi::qmi_csi_send_ind(clnt1_handle, 0x0030, ind_payload.as_mut_ptr().cast(), 4),
                QMI_CSI_NO_ERR
            );
            let last = xport_state.sent_frames.last().unwrap();
            assert_eq!(last.1, 1); // indication flag = 1
            let hdr = QmiHeader::decode(&last.2).unwrap();
            assert_eq!(hdr.cntl_flag, QMI_INDICATION_CONTROL_FLAG);
            assert_eq!(hdr.txn_id, expected_tid);
        }

        // Connect second client & test broadcast indication (txn_id == 0, delivered to BOTH!)
        let mut cli2 = QrtrClientAddr { node: 2, port: 200 };
        assert_eq!(
            ffi::qmi_csi_xport_connect(xport_state.xport, (&mut cli2 as *mut QrtrClientAddr).cast()),
            QMI_CSI_NO_ERR
        );
        xport_state.sent_frames.clear();
        assert_eq!(
            ffi::qmi_csi_send_broadcast_ind(svc_handle, 0x0031, ind_payload.as_mut_ptr().cast(), 4),
            QMI_CSI_NO_ERR
        );
        assert_eq!(xport_state.sent_frames.len(), 2);
        for (_, flags, frame) in &xport_state.sent_frames {
            assert_eq!(*flags, 1);
            let hdr = QmiHeader::decode(frame).unwrap();
            assert_eq!(hdr.cntl_flag, QMI_INDICATION_CONTROL_FLAG);
            assert_eq!(hdr.txn_id, 0);
            assert_eq!(hdr.msg_id, 0x0031);
        }

        // Test raw_request_cb fallback on unknown msg_id (0x0099 -> -43)
        let mut unk_frame =
            build_qmi_frame(QMI_REQUEST_CONTROL_FLAG, 55, 0x0099, &[0xAB, 0xCD]);
        assert_eq!(
            ffi::qmi_csi_xport_recv(
                xport_state.xport,
                (&mut cli1 as *mut QrtrClientAddr).cast(),
                unk_frame.as_mut_ptr(),
                unk_frame.len() as u32,
            ),
            QMI_CSI_NO_ERR
        );
        assert_eq!(cookie.raw_reqs.len(), 1);
        assert_eq!(cookie.raw_reqs[0].1, 0x0099);
        assert_eq!(cookie.raw_reqs[0].2, vec![0xAB, 0xCD]);
        let mut raw_resp = [0x02, 0x04, 0x00, 0, 0, 0, 0];
        assert_eq!(
            ffi::qmi_csi_send_resp_raw(cookie.raw_reqs[0].0, 0x0099, raw_resp.as_mut_ptr().cast(), 7),
            QMI_CSI_NO_ERR
        );

        // Test pre_request_cb returning QMI_CSI_CB_REQ_HANDLED (5)
        cookie.pre_req_rc = QMI_CSI_CB_REQ_HANDLED;
        let pre_before = cookie.received_reqs.len();
        let mut pre_frame = build_qmi_frame(QMI_REQUEST_CONTROL_FLAG, 66, 0x0020, &[1, 2, 3]);
        assert_eq!(
            ffi::qmi_csi_xport_recv(
                xport_state.xport,
                (&mut cli1 as *mut QrtrClientAddr).cast(),
                pre_frame.as_mut_ptr(),
                pre_frame.len() as u32,
            ),
            QMI_CSI_NO_ERR
        );
        assert_eq!(cookie.received_reqs.len(), pre_before); // skipped decode + process_req_cb
        cookie.pre_req_rc = QMI_CSI_CB_NO_ERR;

        // Test auto error responses:
        // 1) bad cntl_flag -> MALFORMED_MSG (1)
        xport_state.sent_frames.clear();
        let mut bad_cntl = build_qmi_frame(QMI_RESPONSE_CONTROL_FLAG, 77, 0x0020, &[]);
        assert_eq!(
            ffi::qmi_csi_xport_recv(
                xport_state.xport,
                (&mut cli1 as *mut QrtrClientAddr).cast(),
                bad_cntl.as_mut_ptr(),
                bad_cntl.len() as u32,
            ),
            QMI_CSI_NO_ERR
        );
        assert_eq!(
            &xport_state.sent_frames.last().unwrap().2[7..14],
            &[0x02, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00]
        );

        // 2) length mismatch -> NO_MEMORY (2)
        let mut bad_len = build_qmi_frame(QMI_REQUEST_CONTROL_FLAG, 78, 0x0020, &[1, 2, 3, 4]);
        bad_len[5] = 9; // claim msg_len = 9 while payload is 4
        assert_eq!(
            ffi::qmi_csi_xport_recv(
                xport_state.xport,
                (&mut cli1 as *mut QrtrClientAddr).cast(),
                bad_len.as_mut_ptr(),
                bad_len.len() as u32,
            ),
            QMI_CSI_NO_ERR
        );
        assert_eq!(
            &xport_state.sent_frames.last().unwrap().2[7..14],
            &[0x02, 0x04, 0x00, 0x01, 0x00, 0x02, 0x00]
        );

        // 3) pre_request_cb error -> NOT_SUPPORTED (94 = 0x5E)
        cookie.pre_req_rc = QMI_CSI_CB_INTERNAL_ERR;
        let mut pre_err = build_qmi_frame(QMI_REQUEST_CONTROL_FLAG, 79, 0x0020, &[1; 8]);
        assert_eq!(
            ffi::qmi_csi_xport_recv(
                xport_state.xport,
                (&mut cli1 as *mut QrtrClientAddr).cast(),
                pre_err.as_mut_ptr(),
                pre_err.len() as u32,
            ),
            QMI_CSI_NO_ERR
        );
        assert_eq!(
            &xport_state.sent_frames.last().unwrap().2[7..14],
            &[0x02, 0x04, 0x00, 0x01, 0x00, 0x5E, 0x00]
        );
        cookie.pre_req_rc = QMI_CSI_CB_NO_ERR;

        // 4) decode negative error -> ENCODING (58 = 0x3A); positive range-check -> propagated directly (77)
        (*mock_idl_ptr).force_decode_rc = -45;
        let mut dec_neg = build_qmi_frame(QMI_REQUEST_CONTROL_FLAG, 80, 0x0020, &[1; 8]);
        assert_eq!(
            ffi::qmi_csi_xport_recv(
                xport_state.xport,
                (&mut cli1 as *mut QrtrClientAddr).cast(),
                dec_neg.as_mut_ptr(),
                dec_neg.len() as u32,
            ),
            QMI_CSI_NO_ERR
        );
        assert_eq!(
            &xport_state.sent_frames.last().unwrap().2[7..14],
            &[0x02, 0x04, 0x00, 0x01, 0x00, 0x3A, 0x00]
        );
        (*mock_idl_ptr).force_decode_rc = 77;
        let mut dec_pos = build_qmi_frame(QMI_REQUEST_CONTROL_FLAG, 81, 0x0020, &[1; 8]);
        assert_eq!(
            ffi::qmi_csi_xport_recv(
                xport_state.xport,
                (&mut cli1 as *mut QrtrClientAddr).cast(),
                dec_pos.as_mut_ptr(),
                dec_pos.len() as u32,
            ),
            QMI_CSI_NO_ERR
        );
        assert_eq!(
            &xport_state.sent_frames.last().unwrap().2[7..14],
            &[0x02, 0x04, 0x00, 0x01, 0x00, 77, 0x00]
        );
        (*mock_idl_ptr).force_decode_rc = 0;

        // 5) process_req_cb error -> auto response (result=1, error=0)
        cookie.proc_req_rc = QMI_CSI_CB_INTERNAL_ERR;
        let mut proc_err = build_qmi_frame(QMI_REQUEST_CONTROL_FLAG, 82, 0x0020, &[1; 8]);
        assert_eq!(
            ffi::qmi_csi_xport_recv(
                xport_state.xport,
                (&mut cli1 as *mut QrtrClientAddr).cast(),
                proc_err.as_mut_ptr(),
                proc_err.len() as u32,
            ),
            QMI_CSI_NO_ERR
        );
        assert_eq!(
            &xport_state.sent_frames.last().unwrap().2[7..14],
            &[0x02, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00]
        );
        cookie.proc_req_rc = QMI_CSI_CB_NO_ERR;

        // 6) connect_cb refusal on new client -> CLIENT_IDS_EXHAUSTED (5)
        cookie.connect_rc = QMI_CSI_CB_CONN_REFUSED;
        let mut cli3 = QrtrClientAddr { node: 3, port: 300 };
        let mut ref_frame = build_qmi_frame(QMI_REQUEST_CONTROL_FLAG, 83, 0x0020, &[1; 8]);
        assert_eq!(
            ffi::qmi_csi_xport_recv(
                xport_state.xport,
                (&mut cli3 as *mut QrtrClientAddr).cast(),
                ref_frame.as_mut_ptr(),
                ref_frame.len() as u32,
            ),
            QMI_CSI_NO_ERR
        );
        assert_eq!(
            &xport_state.sent_frames.last().unwrap().2[7..14],
            &[0x02, 0x04, 0x00, 0x01, 0x00, 0x05, 0x00]
        );
        cookie.connect_rc = QMI_CSI_CB_NO_ERR;

        // Test resume_client callback
        ffi::qmi_csi_xport_resume_client(
            xport_state.xport,
            (&mut cli1 as *mut QrtrClientAddr).cast(),
        );
        assert_eq!(cookie.resumed_clients, vec![clnt1_handle]);

        // Test disconnect_cb re-entrancy under recursive `client_list_lock`
        assert_eq!(
            ffi::qmi_csi_xport_disconnect(
                xport_state.xport,
                (&mut cli1 as *mut QrtrClientAddr).cast(),
            ),
            QMI_CSI_NO_ERR
        );
        assert_eq!(cookie.disconnected_count, 1);
        assert!(cookie.reentrant_disconnect_ok);

        // Unregister closes transport, cleans remaining clients, frees service
        assert_eq!(ffi::qmi_csi_unregister(svc_handle), QMI_CSI_NO_ERR);
        assert!(xport_state.closed);
        assert_eq!(
            ffi::qmi_csi_handle_event(svc_handle, &mut os_params),
            QMI_CSI_INVALID_HANDLE
        );

        ffi::qmi_csi_xport_stop(&mut ops, (&mut xport_state as *mut MockXportState).cast());
    }
}

#[test]
fn test_debug_conf_parser() {
    assert_eq!(
        core_state::parse_debug_level_from_bytes(b"# comment\nQMI_CSI_DEBUG_LEVEL=3\n"),
        Some(3)
    );
    assert_eq!(
        core_state::parse_debug_level_from_bytes(b"FOO=1\r\nQMI_CSI_DEBUG_LEVEL=0\r\n"),
        Some(0)
    );
    assert_eq!(
        core_state::parse_debug_level_from_bytes(b"QMI_CSI_DEBUG_LEVEL=x\n"),
        None
    );
    assert_eq!(core_state::parse_debug_level_from_bytes(b""), None);
}

#[test]
fn test_csi_neon_vs_scalar_parity() {
    // 1. zero_os_params_fds
    let mut fds_fast = [0xDEAD_BEEF_CAFE_BABEu64; 16];
    let mut fds_ref = [0xDEAD_BEEF_CAFE_BABEu64; 16];
    neon::zero_os_params_fds(&mut fds_fast);
    neon::zero_os_params_fds_scalar(&mut fds_ref);
    assert_eq!(fds_fast, fds_ref);
    assert_eq!(fds_fast, [0u64; 16]);

    // 2. addr_eq across all lengths 0..=16 and every mismatch position
    let base = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    for len in 0..=16usize {
        assert_eq!(neon::addr_eq(&base, &base, len), neon::addr_eq_scalar(&base, &base, len));
        assert!(neon::addr_eq(&base, &base, len));
        for flip in 0..16usize {
            let mut other = base;
            other[flip] ^= 0xFF;
            let got = neon::addr_eq(&base, &other, len);
            let exp = neon::addr_eq_scalar(&base, &other, len);
            assert_eq!(got, exp, "len={len} flip={flip}");
            assert_eq!(got, flip >= len);
        }
    }

    // 3. find_handle_u32 across lengths 0..=25
    for len in 0..=25usize {
        let ids: Vec<u32> = (1..=(len as u32)).map(|x| x * 17 + 3).collect();
        for (idx, &target) in ids.iter().enumerate() {
            assert_eq!(neon::find_handle_u32(&ids, target), Some(idx));
            assert_eq!(
                neon::find_handle_u32(&ids, target),
                neon::find_handle_u32_scalar(&ids, target)
            );
        }
        assert_eq!(neon::find_handle_u32(&ids, 999_999), None);
    }

    // 4. copy_payload across lengths 0..=140
    unsafe {
        for len in [0usize, 1, 7, 15, 16, 17, 63, 64, 65, 128, 140] {
            let src: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(29)).collect();
            let mut a = vec![0xAAu8; len];
            let mut b = vec![0xAAu8; len];
            neon::copy_payload(a.as_mut_ptr(), src.as_ptr(), len);
            neon::copy_payload_scalar(b.as_mut_ptr(), src.as_ptr(), len);
            assert_eq!(a, b);
            assert_eq!(a, src);
        }
    }
}

#[test]
fn test_csi_register_default_rate_limit() {
    let _serial = TEST_SERIAL.lock().unwrap();
    unsafe {
        core_state::test_clear_xport_registry();

        let mut xport_state = MockXportState {
            xport: ptr::null_mut(),
            registered_svc_id: 0,
            registered_ver: 0,
            rate_limit: 0,
            handle_event_calls: 0,
            sent_frames: Vec::new(),
            closed: false,
        };
        let mut ops = QmiCsiXportOps {
            open_legacy: None,
            reg: Some(mock_xport_reg),
            unreg: Some(mock_xport_unreg),
            send_legacy: None,
            handle_event: Some(mock_xport_handle_event),
            close: Some(mock_xport_close),
            addr_len: Some(mock_xport_addr_len),
            open: Some(mock_xport_open),
            send: Some(mock_xport_send),
        };
        ffi::qmi_csi_xport_start(&mut ops, (&mut xport_state as *mut MockXportState).cast());

        let mut mock_idl = MockIdlServiceObject::default();
        let mut cookie = ServiceCookie::default();
        let mut os_params = QmiCsiOsParams::zeroed();
        let mut svc_handle: QmiCsiServiceHandle = ptr::null_mut();

        assert_eq!(
            ffi::qmi_csi_register(
                mock_idl.as_handle(),
                Some(test_connect_cb),
                Some(test_disconnect_cb),
                Some(test_process_req_cb),
                (&mut cookie as *mut ServiceCookie).cast(),
                &mut os_params,
                &mut svc_handle,
            ),
            QMI_CSI_NO_ERR
        );
        assert_eq!(xport_state.rate_limit, DEFAULT_RATE_LIMITED_QUEUE_SIZE);
        assert_eq!(xport_state.registered_svc_id, 0x100);
        assert_eq!(xport_state.registered_ver, 2);

        assert_eq!(ffi::qmi_csi_unregister(svc_handle), QMI_CSI_NO_ERR);
        assert!(xport_state.closed);
        ffi::qmi_csi_xport_stop(&mut ops, (&mut xport_state as *mut MockXportState).cast());
    }
}

#[test]
fn test_csi_init_exit_idempotent() {
    let _serial = TEST_SERIAL.lock().unwrap();
    static CALLED: AtomicBool = AtomicBool::new(false);
    if !CALLED.swap(true, Ordering::SeqCst) {
        ffi::qmi_csi_init();
        ffi::qmi_csi_init();
        ffi::qmi_csi_exit();
    }
}
