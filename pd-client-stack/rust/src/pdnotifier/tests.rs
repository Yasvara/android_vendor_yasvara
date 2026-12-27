// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

use alloc::vec::Vec;
use core::ffi::{c_char, c_void};
use core::ptr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::common::qmi::{
    QmiHeader, QmiTlvIter, QmiWriter, QMI_CTL_IND, QMI_CTL_REQ, QMI_CTL_RESP, QMI_ERR_DISABLED,
    QMI_ERR_INVALID_HANDLE, QMI_ERR_NONE, QMI_RESULT_FAILURE, QMI_RESULT_SUCCESS,
};
use crate::common::qrtr::{QrtrCtrlPkt, QrtrErr, QrtrPeer, QrtrSocket, QRTR_PORT_CTRL};
use crate::common::sys::{self, AF_UNIX, SOCK_CLOEXEC, SOCK_DGRAM};
use crate::pdnotifier::abi::{
    EVENT_PD_DOWN, EVENT_PD_UNINITIALIZED, EVENT_PD_UP, PD_NOTIFIER_ERR_ARG_INVALID,
    PD_NOTIFIER_ERR_GENERIC, PD_NOTIFIER_ERR_QMI_FAILURE, PD_NOTIFIER_SUCCESS,
    QMI_SERVREG_NOTIF_QUERY_STATE_REQ_V01, QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01,
    QMI_SERVREG_NOTIF_RESTART_PD_REQ_V01, QMI_SERVREG_NOTIF_SET_ACK_REQ_V01,
    QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01, SERVREG_NOTIF_IDL_VERSION, SERVREG_NOTIF_SERVICE_ID,
};
use crate::pdnotifier::client::{
    decode_state_resp_payload, decode_state_updated_ind_payload, encode_query_state_req,
    encode_register_listener_req, encode_restart_pd_req, encode_set_ack_req,
    encode_state_updated_ind, rpc_restart_pd_over_socket, TLV_ACK_SERVICE_NAME, TLV_ACK_TXN_ID,
    TLV_QUERY_SERVICE_NAME, TLV_REG_ENABLE, TLV_REG_SERVICE_NAME, TLV_RESP_CURR_STATE,
    TLV_RESTART_SERVICE_NAME,
};
use crate::pdnotifier::ffi::{
    deregister_internal, register_with_socket, yasvara_pd_notifier_alloc,
    yasvara_pd_notifier_clnt_ind_cb, yasvara_pd_notifier_deregister, yasvara_pd_notifier_enabled,
    yasvara_pd_notifier_free, yasvara_pd_notifier_register, yasvara_pd_notifier_restart_pd,
    yasvara_root_pd_crash_cleanup, yasvara_root_pd_crash_handler,
};

struct CallbackRecorder {
    events: Mutex<Vec<i32>>,
    cv: Condvar,
}

impl CallbackRecorder {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            cv: Condvar::new(),
        })
    }

    fn wait_for_len(&self, expected_len: usize, timeout: Duration) -> Vec<i32> {
        let mut guard = self.events.lock().unwrap();
        let deadline = Instant::now() + timeout;
        while guard.len() < expected_len {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (g, _) = self.cv.wait_timeout(guard, deadline - now).unwrap();
            guard = g;
        }
        guard.clone()
    }
}

unsafe extern "C" fn record_pd_cb(user_data: *mut c_void, state: i32) {
    let rec = &*(user_data as *const CallbackRecorder);
    let mut g = rec.events.lock().unwrap();
    g.push(state);
    rec.cv.notify_all();
}

fn make_unix_pair() -> (QrtrSocket, QrtrSocket) {
    let mut fds = [-1i32; 2];
    assert_eq!(
        unsafe { sys::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, fds.as_mut_ptr()) },
        0
    );
    (
        QrtrSocket::from_unix_test_fd(fds[0], 1, 2000).unwrap(),
        QrtrSocket::from_unix_test_fd(fds[1], 3, 4000).unwrap(),
    )
}

fn recv_blocking_test(sock: &QrtrSocket, timeout_ms: u64) -> Option<(Vec<u8>, QrtrPeer)> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut buf = [0u8; 512];
    loop {
        match sock.recv_from_nonblock(&mut buf) {
            Ok((n, peer)) => return Some((buf[..n].to_vec(), peer)),
            Err(QrtrErr::WouldBlock) => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => return None,
        }
    }
}

#[test]
fn test_servreg_notif_wire_codecs_all_five_messages() {
    let svc = b"msm/adsp/audio_pd/audio/svc";

    // 1. REGISTER_LISTENER_REQ (0x0020)
    let mut buf = [0u8; 128];
    let n = encode_register_listener_req(&mut buf, 11, 1, svc).unwrap();
    let (hdr, pl) = QmiHeader::decode(&buf[..n]).unwrap();
    assert_eq!(hdr.ctl_flag, QMI_CTL_REQ);
    assert_eq!(hdr.txn_id, 11);
    assert_eq!(hdr.msg_id, QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01);
    let tlvs: Vec<(u8, &[u8])> = QmiTlvIter::new(pl).collect();
    assert_eq!(tlvs, alloc::vec![(TLV_REG_ENABLE, &1u8.to_le_bytes()[..]), (TLV_REG_SERVICE_NAME, &svc[..])]);

    // REGISTER_LISTENER_RESP (0x0020)
    let mut resp_buf = [0u8; 64];
    let mut w = QmiWriter::new(&mut resp_buf, QMI_CTL_RESP, 11, QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01).unwrap();
    assert!(w.put_result(QMI_RESULT_SUCCESS, QMI_ERR_NONE));
    assert!(w.put_i32(TLV_RESP_CURR_STATE, EVENT_PD_UP));
    let rn = w.finish().unwrap();
    let (_, rpl) = QmiHeader::decode(&resp_buf[..rn]).unwrap();
    let decoded_resp = decode_state_resp_payload(rpl).unwrap();
    assert_eq!(decoded_resp.result, QMI_RESULT_SUCCESS);
    assert_eq!(decoded_resp.curr_state, Some(EVENT_PD_UP));

    // 2. QUERY_STATE_REQ (0x0021)
    let n = encode_query_state_req(&mut buf, 12, svc).unwrap();
    let (hdr, pl) = QmiHeader::decode(&buf[..n]).unwrap();
    assert_eq!(hdr.msg_id, QMI_SERVREG_NOTIF_QUERY_STATE_REQ_V01);
    assert_eq!(QmiTlvIter::new(pl).collect::<Vec<_>>(), alloc::vec![(TLV_QUERY_SERVICE_NAME, &svc[..])]);

    // 3. STATE_UPDATED_IND (0x0022)
    let n = encode_state_updated_ind(&mut buf, 13, EVENT_PD_DOWN, svc, 0x1234).unwrap();
    let (hdr, pl) = QmiHeader::decode(&buf[..n]).unwrap();
    assert_eq!(hdr.ctl_flag, QMI_CTL_IND);
    assert_eq!(hdr.msg_id, QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01);
    let ind = decode_state_updated_ind_payload(pl).unwrap();
    assert_eq!(ind.curr_state, EVENT_PD_DOWN);
    assert_eq!(&ind.service_name[..ind.service_name_len], svc);
    assert_eq!(ind.transaction_id, 0x1234);

    // 4. SET_ACK_REQ (0x0023)
    let n = encode_set_ack_req(&mut buf, 14, svc, 0x1234).unwrap();
    let (hdr, pl) = QmiHeader::decode(&buf[..n]).unwrap();
    assert_eq!(hdr.msg_id, QMI_SERVREG_NOTIF_SET_ACK_REQ_V01);
    assert_eq!(
        QmiTlvIter::new(pl).collect::<Vec<_>>(),
        alloc::vec![
            (TLV_ACK_SERVICE_NAME, &svc[..]),
            (TLV_ACK_TXN_ID, &0x1234u16.to_le_bytes()[..]),
        ]
    );

    // 5. RESTART_PD_REQ (0x0024)
    let n = encode_restart_pd_req(&mut buf, 15, svc).unwrap();
    let (hdr, pl) = QmiHeader::decode(&buf[..n]).unwrap();
    assert_eq!(hdr.msg_id, QMI_SERVREG_NOTIF_RESTART_PD_REQ_V01);
    assert_eq!(QmiTlvIter::new(pl).collect::<Vec<_>>(), alloc::vec![(TLV_RESTART_SERVICE_NAME, &svc[..])]);
}

#[test]
fn test_pd_notifier_arg_validation_and_direct_callbacks() {
    unsafe {
        assert_eq!(yasvara_pd_notifier_enabled(), 1);

        // Invalid alloc arguments
        let rec = CallbackRecorder::new();
        let rec_ptr = Arc::as_ptr(&rec) as *mut c_void;
        let svc = b"msm/adsp/audio_pd\0";
        let clnt = b"apps/ar_osal\0";

        assert!(yasvara_pd_notifier_alloc(ptr::null(), clnt.as_ptr().cast::<c_char>(), 74, Some(record_pd_cb), rec_ptr).is_null());
        assert!(yasvara_pd_notifier_alloc(svc.as_ptr().cast::<c_char>(), ptr::null(), 74, Some(record_pd_cb), rec_ptr).is_null());
        assert!(yasvara_pd_notifier_alloc(svc.as_ptr().cast::<c_char>(), clnt.as_ptr().cast::<c_char>(), 74, None, rec_ptr).is_null());

        // Null handle checks
        let mut st = 0i32;
        assert_eq!(yasvara_pd_notifier_register(ptr::null_mut(), &mut st), PD_NOTIFIER_ERR_ARG_INVALID);
        assert_eq!(yasvara_pd_notifier_deregister(ptr::null_mut()), PD_NOTIFIER_ERR_ARG_INVALID);
        assert_eq!(yasvara_pd_notifier_free(ptr::null_mut()), PD_NOTIFIER_ERR_ARG_INVALID);
        assert_eq!(yasvara_pd_notifier_restart_pd(ptr::null_mut()), PD_NOTIFIER_ERR_ARG_INVALID);

        let handle = yasvara_pd_notifier_alloc(
            svc.as_ptr().cast::<c_char>(),
            clnt.as_ptr().cast::<c_char>(),
            74,
            Some(record_pd_cb),
            rec_ptr,
        );
        assert!(!handle.is_null());
        assert_eq!((*handle).valid, 1);
        assert_eq!((*handle).instance, 74);
        assert_eq!((*handle).curr_state, EVENT_PD_UNINITIALIZED);

        // Idempotent deregister when not registered
        assert_eq!(yasvara_pd_notifier_deregister(handle), PD_NOTIFIER_SUCCESS);

        // Direct legacy indication callback test
        (*handle).qmi_initialized = 1;
        (*handle).registered = 1;
        let mut ind_frame = [0u8; 128];
        let ind_len = encode_state_updated_ind(&mut ind_frame, 1, EVENT_PD_UP, b"msm/adsp/audio_pd", 99).unwrap();
        yasvara_pd_notifier_clnt_ind_cb(
            ptr::null_mut(),
            QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01 as u32,
            ind_frame.as_mut_ptr().cast::<c_void>(),
            ind_len as u32,
            handle.cast::<c_void>(),
        );
        // Direct legacy crash cleanup test (no worker spawned yet)
        let _ = yasvara_root_pd_crash_cleanup(handle.cast::<c_void>());
        yasvara_root_pd_crash_handler(ptr::null_mut(), -1, handle.cast::<c_void>());

        assert_eq!(*rec.events.lock().unwrap(), alloc::vec![EVENT_PD_UP, EVENT_PD_DOWN]);

        (*handle).qmi_initialized = 0;
        (*handle).registered = 0;
        assert_eq!(yasvara_pd_notifier_free(handle), PD_NOTIFIER_SUCCESS);
    }
}

#[test]
fn test_epoll_worker_indication_async_ack_crash_recovery_and_clean_join() {
    let (client_sock, server_sock) = make_unix_pair();
    let rec = CallbackRecorder::new();
    let rec_ptr = Arc::as_ptr(&rec) as *mut c_void;

    let svc_cstr = b"msm/adsp/audio_pd\0";
    let clnt_cstr = b"apps/ar_osal\0";
    let instance_id = 74u32;
    let qrtr_inst = (instance_id << 8) | SERVREG_NOTIF_IDL_VERSION;

    let handle = unsafe {
        yasvara_pd_notifier_alloc(
            svc_cstr.as_ptr().cast::<c_char>(),
            clnt_cstr.as_ptr().cast::<c_char>(),
            instance_id,
            Some(record_pd_cb),
            rec_ptr,
        )
    };
    assert!(!handle.is_null());

    // Pre-advertise initial root PD server (node=3, port=4000)
    let new_srv1 = QrtrCtrlPkt::new_server(SERVREG_NOTIF_SERVICE_ID, qrtr_inst, 3, 4000).to_le_bytes();
    server_sock.send_to(1, QRTR_PORT_CTRL, &new_srv1, false).unwrap();

    // Server thread drives initial REGISTER, STATE_UPDATED_IND + SET_ACK check,
    // DEL_SERVER crash -> NEW_SERVER reboot -> re-REGISTER -> DEREGISTER on free!
    let srv = std::thread::spawn(move || {
        // 1. Expect NEW_LOOKUP
        let (pkt, _) = recv_blocking_test(&server_sock, 2000).expect("NEW_LOOKUP");
        let ctrl = QrtrCtrlPkt::from_le_bytes(&pkt).unwrap();
        assert_eq!(ctrl.cmd, crate::common::qrtr::QRTR_TYPE_NEW_LOOKUP);
        assert_eq!(ctrl.service, SERVREG_NOTIF_SERVICE_ID);

        // 2. Expect REGISTER_LISTENER_REQ (enable=1)
        let (pkt, _) = recv_blocking_test(&server_sock, 2000).expect("REGISTER_REQ");
        let (hdr, pl) = QmiHeader::decode(&pkt).unwrap();
        assert_eq!(hdr.msg_id, QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01);
        assert!(QmiTlvIter::new(pl).any(|(t, v)| t == TLV_REG_ENABLE && v == [1]));

        let mut resp_buf = [0u8; 64];
        let mut w = QmiWriter::new(&mut resp_buf, QMI_CTL_RESP, hdr.txn_id, hdr.msg_id).unwrap();
        assert!(w.put_result(QMI_RESULT_SUCCESS, QMI_ERR_NONE));
        assert!(w.put_i32(TLV_RESP_CURR_STATE, EVENT_PD_UP));
        let n = w.finish().unwrap();
        server_sock.send_to(3, 4000, &resp_buf[..n], false).unwrap();

        // 3. Push STATE_UPDATED_IND (EVENT_PD_DOWN, txn=0x0055) and verify async SET_ACK (0x0023)
        let mut ind_buf = [0u8; 128];
        let ind_n = encode_state_updated_ind(&mut ind_buf, 1, EVENT_PD_DOWN, b"msm/adsp/audio_pd", 0x0055).unwrap();
        server_sock.send_to(3, 4000, &ind_buf[..ind_n], false).unwrap();

        let (ack_pkt, _) = recv_blocking_test(&server_sock, 2000).expect("async SET_ACK");
        let (ack_hdr, ack_pl) = QmiHeader::decode(&ack_pkt).unwrap();
        assert_eq!(ack_hdr.ctl_flag, QMI_CTL_REQ);
        assert_eq!(ack_hdr.msg_id, QMI_SERVREG_NOTIF_SET_ACK_REQ_V01);
        let mut saw_svc = false;
        let mut saw_txn = false;
        for (tag, val) in QmiTlvIter::new(ack_pl) {
            if tag == TLV_ACK_SERVICE_NAME && val == b"msm/adsp/audio_pd" {
                saw_svc = true;
            }
            if tag == TLV_ACK_TXN_ID && val == 0x0055u16.to_le_bytes() {
                saw_txn = true;
            }
        }
        assert!(saw_svc && saw_txn, "SET_ACK payload mismatch");

        // Send SET_ACK_RESP (worker should drain it cleanly)
        let mut ack_resp = [0u8; 32];
        let mut w = QmiWriter::new(&mut ack_resp, QMI_CTL_RESP, ack_hdr.txn_id, ack_hdr.msg_id).unwrap();
        assert!(w.put_result(QMI_RESULT_SUCCESS, QMI_ERR_NONE));
        let an = w.finish().unwrap();
        server_sock.send_to(3, 4000, &ack_resp[..an], false).unwrap();

        // 4. Simulate remote root PD crash via QRTR_TYPE_DEL_SERVER
        let del_srv = QrtrCtrlPkt::del_server(SERVREG_NOTIF_SERVICE_ID, qrtr_inst, 3, 4000).to_le_bytes();
        server_sock.send_to(1, QRTR_PORT_CTRL, &del_srv, false).unwrap();

        // Short pause then advertise rebooted root PD on new port 4001 via QRTR_TYPE_NEW_SERVER
        std::thread::sleep(Duration::from_millis(20));
        let new_srv2 = QrtrCtrlPkt::new_server(SERVREG_NOTIF_SERVICE_ID, qrtr_inst, 3, 4001).to_le_bytes();
        server_sock.send_to(1, QRTR_PORT_CTRL, &new_srv2, false).unwrap();

        // 5. Expect automatic re-registration REGISTER_LISTENER_REQ (enable=1) to new peer (3, 4001)
        let (rereg_pkt, dst) = recv_blocking_test(&server_sock, 2000).expect("re-REGISTER_REQ");
        assert_eq!(dst, QrtrPeer { node: 3, port: 4001 });
        let (rhdr, rpl) = QmiHeader::decode(&rereg_pkt).unwrap();
        assert_eq!(rhdr.msg_id, QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01);
        assert!(QmiTlvIter::new(rpl).any(|(t, v)| t == TLV_REG_ENABLE && v == [1]));

        let mut rresp = [0u8; 64];
        let mut w = QmiWriter::new(&mut rresp, QMI_CTL_RESP, rhdr.txn_id, rhdr.msg_id).unwrap();
        assert!(w.put_result(QMI_RESULT_SUCCESS, QMI_ERR_NONE));
        assert!(w.put_i32(TLV_RESP_CURR_STATE, EVENT_PD_UP));
        let rn = w.finish().unwrap();
        server_sock.send_to(3, 4001, &rresp[..rn], false).unwrap();

        // 6. Expect final REGISTER_LISTENER_REQ (enable=0) when pd_notifier_free runs!
        let (dereg_pkt, ddst) = recv_blocking_test(&server_sock, 2000).expect("DEREGISTER_REQ");
        assert_eq!(ddst, QrtrPeer { node: 3, port: 4001 });
        let (dhdr, dpl) = QmiHeader::decode(&dereg_pkt).unwrap();
        assert_eq!(dhdr.msg_id, QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01);
        assert!(QmiTlvIter::new(dpl).any(|(t, v)| t == TLV_REG_ENABLE && v == [0]));

        let mut dresp = [0u8; 32];
        let mut w = QmiWriter::new(&mut dresp, QMI_CTL_RESP, dhdr.txn_id, dhdr.msg_id).unwrap();
        assert!(w.put_result(QMI_RESULT_SUCCESS, QMI_ERR_NONE));
        let dn = w.finish().unwrap();
        server_sock.send_to(3, 4001, &dresp[..dn], false).unwrap();
    });

    let mut initial_state = EVENT_PD_DOWN;
    let rc = unsafe { register_with_socket(handle, client_sock, &mut initial_state, 2000) };
    assert_eq!(rc, PD_NOTIFIER_SUCCESS);
    assert_eq!(initial_state, EVENT_PD_UP);

    // Wait for all 3 callbacks: [DOWN (from IND), DOWN (from DEL_SERVER crash), UP (from NEW_SERVER re-reg)]
    let events = rec.wait_for_len(3, Duration::from_secs(3));
    assert_eq!(events, alloc::vec![EVENT_PD_DOWN, EVENT_PD_DOWN, EVENT_PD_UP]);

    // Synchronous clean stop + join + deregister + free!
    assert_eq!(unsafe { deregister_internal(handle, 2000) }, PD_NOTIFIER_SUCCESS);
    assert_eq!(unsafe { yasvara_pd_notifier_free(handle) }, PD_NOTIFIER_SUCCESS);

    srv.join().unwrap();
}

#[test]
fn test_pd_notifier_restart_pd_error_mapping() {
    for &(qmi_res, qmi_err, expected_rc) in &[
        (QMI_RESULT_SUCCESS, QMI_ERR_NONE, PD_NOTIFIER_SUCCESS),
        (QMI_RESULT_FAILURE, QMI_ERR_INVALID_HANDLE, PD_NOTIFIER_ERR_GENERIC),
        (QMI_RESULT_FAILURE, QMI_ERR_DISABLED, PD_NOTIFIER_ERR_GENERIC),
    ] {
        let (client_sock, server_sock) = make_unix_pair();
        let peer = QrtrPeer { node: 5, port: 500 };

        let srv = std::thread::spawn(move || {
            let (pkt, _) = recv_blocking_test(&server_sock, 2000).expect("RESTART_PD_REQ");
            let (hdr, pl) = QmiHeader::decode(&pkt).unwrap();
            assert_eq!(hdr.msg_id, QMI_SERVREG_NOTIF_RESTART_PD_REQ_V01);
            assert!(QmiTlvIter::new(pl).any(|(t, v)| t == TLV_RESTART_SERVICE_NAME && v == b"msm/adsp/audio_pd"));

            let mut resp = [0u8; 32];
            let mut w = QmiWriter::new(&mut resp, QMI_CTL_RESP, hdr.txn_id, hdr.msg_id).unwrap();
            assert!(w.put_result(qmi_res, qmi_err));
            let n = w.finish().unwrap();
            server_sock.send_to(peer.node, peer.port, &resp[..n], false).unwrap();
        });

        let rc = rpc_restart_pd_over_socket(&client_sock, Some(peer), 74, b"msm/adsp/audio_pd", 2000);
        srv.join().unwrap();
        assert_eq!(rc, expected_rc);
    }

    // Timeout returns PD_NOTIFIER_ERR_QMI_FAILURE (4)
    let (client_sock, _server_sock) = make_unix_pair();
    let rc = rpc_restart_pd_over_socket(
        &client_sock,
        Some(QrtrPeer { node: 5, port: 500 }),
        74,
        b"msm/adsp/audio_pd",
        30,
    );
    assert_eq!(rc, PD_NOTIFIER_ERR_QMI_FAILURE);
}

#[test]
fn test_epoll_worker_bye_crash_and_instant_free_while_reconnecting() {
    let (client_sock, server_sock) = make_unix_pair();
    let rec = CallbackRecorder::new();
    let rec_ptr = Arc::as_ptr(&rec) as *mut c_void;

    let svc_cstr = b"msm/modem/root_pd\0";
    let clnt_cstr = b"apps/lbs\0";
    let instance_id = 180u32;
    let qrtr_inst = (instance_id << 8) | SERVREG_NOTIF_IDL_VERSION;

    let handle = unsafe {
        yasvara_pd_notifier_alloc(
            svc_cstr.as_ptr().cast::<c_char>(),
            clnt_cstr.as_ptr().cast::<c_char>(),
            instance_id,
            Some(record_pd_cb),
            rec_ptr,
        )
    };
    assert!(!handle.is_null());

    // Advertise modem root PD on node=7, port=700
    let new_srv = QrtrCtrlPkt::new_server(SERVREG_NOTIF_SERVICE_ID, qrtr_inst, 7, 700).to_le_bytes();
    server_sock.send_to(1, QRTR_PORT_CTRL, &new_srv, false).unwrap();

    let srv = std::thread::spawn(move || {
        let _ = recv_blocking_test(&server_sock, 2000).expect("NEW_LOOKUP");
        let (pkt, _) = recv_blocking_test(&server_sock, 2000).expect("REGISTER_REQ");
        let (hdr, _) = QmiHeader::decode(&pkt).unwrap();

        let mut resp = [0u8; 64];
        let mut w = QmiWriter::new(&mut resp, QMI_CTL_RESP, hdr.txn_id, hdr.msg_id).unwrap();
        assert!(w.put_result(QMI_RESULT_SUCCESS, QMI_ERR_NONE));
        // Omit TLV 0x10 to verify fallback to EVENT_PD_UNINITIALIZED
        let n = w.finish().unwrap();
        server_sock.send_to(7, 700, &resp[..n], false).unwrap();

        // Trigger full node crash via QRTR_TYPE_BYE(node=7) — never advertise NEW_SERVER!
        let bye = QrtrCtrlPkt::bye(7).to_le_bytes();
        server_sock.send_to(1, QRTR_PORT_CTRL, &bye, false).unwrap();
        // Keep socket alive until client finishes free/join
        std::thread::sleep(Duration::from_millis(200));
    });

    // Pass NULL for `state` to verify clean-room null-safety improvement
    let rc = unsafe { register_with_socket(handle, client_sock, ptr::null_mut(), 2000) };
    assert_eq!(rc, PD_NOTIFIER_SUCCESS);
    assert_eq!(unsafe { (*handle).curr_state }, EVENT_PD_UNINITIALIZED);

    // Wait for BYE -> EVENT_PD_DOWN callback
    let events = rec.wait_for_len(1, Duration::from_secs(2));
    assert_eq!(events, alloc::vec![EVENT_PD_DOWN]);

    // While worker is blocked inside epoll_wait waiting for NEW_SERVER, calling
    // pd_notifier_free must wake eventfd immediately and join cleanly (< 100ms, zero UAF!).
    let t0 = Instant::now();
    assert_eq!(unsafe { yasvara_pd_notifier_free(handle) }, PD_NOTIFIER_SUCCESS);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "pd_notifier_free must wake eventfd and join immediately without sleep(1) polling"
    );

    srv.join().unwrap();
}
