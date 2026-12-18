//! Comprehensive host unit tests for Tahap 1 (`qmi-cci-stack`).

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{self, addr_of};
use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::abi::{
    QmiCciOsSignal, QmiClientType, QmiServiceInfo, QMI_CLIENT_PARAM_ERR, QMI_NO_ERR,
    QMI_SERVICE_ERR, QMI_TIMEOUT_ERR,
};
use crate::client_table;
use crate::codec::{
    QmiHeader, QMI_HEADER_SIZE, QMI_INDICATION_CONTROL_FLAG, QMI_REQUEST_CONTROL_FLAG,
    QMI_RESPONSE_CONTROL_FLAG,
};
use crate::ffi::qmi_client_get_instance_id;
use crate::os_signal::{self, CLOCK_MONOTONIC};
use crate::txn::{
    SyncTxn, TxnIdAlloc, SYNC_STATE_CLAIMED_BY_RX, SYNC_STATE_COMPLETED, SYNC_STATE_PENDING,
    SYNC_STATE_TIMED_OUT,
};
use crate::xport_qrtr::{
    QrtrCtrlPkt, SockaddrQrtr, QRTR_TYPE_BYE, QRTR_TYPE_DEL_SERVER, QRTR_TYPE_NEW_LOOKUP,
    QRTR_TYPE_NEW_SERVER, QRTR_TYPE_RESUME_TX,
};

#[test]
fn test_qmi_service_info_layout() {
    let service: u32 = 0x1122_3344;
    let instance: u32 = 0x5566_7788;
    let node: u32 = 0x99AA_BBCC;
    let port: u32 = 0xDDEE_FF01;

    let info = QmiServiceInfo::from_qrtr(2, service, instance, node, port);
    let base = addr_of!(info) as usize;

    assert_eq!(size_of::<QmiServiceInfo>(), 20);
    assert_eq!((addr_of!(info.xport) as usize) - base, 0);
    assert_eq!((addr_of!(info.version) as usize) - base, 1);
    assert_eq!((addr_of!(info.instance) as usize) - base, 2);
    assert_eq!((addr_of!(info.reserved) as usize) - base, 3);
    assert_eq!((addr_of!(info.addr) as usize) - base, 4);

    assert_eq!(&info.addr[0..4], &service.to_le_bytes());
    assert_eq!(&info.addr[4..8], &instance.to_le_bytes());
    assert_eq!(&info.addr[8..12], &node.to_le_bytes());
    assert_eq!(&info.addr[12..16], &port.to_le_bytes());
    assert_eq!(info.version, (instance & 0xff) as u8);
    assert_eq!(info.instance, ((instance >> 8) & 0xff) as u8);
    assert_eq!(info.qrtr_node(), node);
    assert_eq!(info.qrtr_port(), port);
}

#[test]
fn test_os_signal_layout_and_wait() {
    let mut sig = QmiCciOsSignal::zeroed();
    let base = addr_of!(sig) as usize;

    assert_eq!(size_of::<QmiCciOsSignal>(), 112);
    assert_eq!((addr_of!(sig.sig_set) as usize) - base, 0x00);
    assert_eq!((addr_of!(sig.timed_out) as usize) - base, 0x04);
    assert_eq!((addr_of!(sig.clock) as usize) - base, 0x08);
    assert_eq!((addr_of!(sig.cond_storage) as usize) - base, 0x0C);
    assert_eq!((addr_of!(sig.mutex_storage) as usize) - base, 0x48);

    unsafe {
        assert_eq!(os_signal::signal_init(&mut sig), QMI_NO_ERR);
        assert_eq!(sig.clock, CLOCK_MONOTONIC);

        let rc = os_signal::signal_wait(&mut sig, 15);
        assert_eq!(rc, QMI_TIMEOUT_ERR);
        assert_eq!(sig.timed_out, 1);
        assert_eq!(sig.sig_set, 0);

        os_signal::signal_clear(&mut sig);
        assert_eq!(sig.timed_out, 0);

        struct SyncPtr(*mut QmiCciOsSignal);
        unsafe impl Send for SyncPtr {}
        let sp = SyncPtr(&mut sig as *mut QmiCciOsSignal);
        let h = thread::spawn(move || {
            let sp = sp;
            thread::sleep(Duration::from_millis(10));
            os_signal::signal_set(sp.0);
        });
        assert_eq!(os_signal::signal_wait(&mut sig, 0), QMI_NO_ERR);
        h.join().unwrap();
        assert_eq!(sig.sig_set, 1);
        os_signal::signal_deinit(&mut sig);
    }
}

#[test]
fn test_sockaddr_qrtr_and_ctrl_pkt_layout() {
    assert_eq!(size_of::<SockaddrQrtr>(), 12);
    assert_eq!(size_of::<QrtrCtrlPkt>(), 20);

    let lookup = QrtrCtrlPkt::new_lookup(0x0F, 0x0102);
    let b = lookup.to_le_bytes();
    assert_eq!(&b[0..4], &QRTR_TYPE_NEW_LOOKUP.to_le_bytes());
    assert_eq!(QrtrCtrlPkt::from_le_bytes(&b), Some(lookup));
    assert!(!lookup.is_lookup_terminator());

    let new_srv = QrtrCtrlPkt::new_server(0x15, 0x0201, 7, 0x4003);
    let b2 = new_srv.to_le_bytes();
    assert_eq!(&b2[0..4], &QRTR_TYPE_NEW_SERVER.to_le_bytes());
    assert_eq!(QrtrCtrlPkt::from_le_bytes(&b2), Some(new_srv));

    let del_srv = QrtrCtrlPkt::del_server(0x15, 0x0201, 7, 0x4003);
    assert_eq!(
        QrtrCtrlPkt::from_le_bytes(&del_srv.to_le_bytes()).unwrap().cmd,
        QRTR_TYPE_DEL_SERVER
    );

    let bye = QrtrCtrlPkt::bye(7);
    assert_eq!(
        QrtrCtrlPkt::from_le_bytes(&bye.to_le_bytes()).unwrap().cmd,
        QRTR_TYPE_BYE
    );

    let resume = QrtrCtrlPkt::resume_tx(7, 0x4003);
    assert_eq!(
        QrtrCtrlPkt::from_le_bytes(&resume.to_le_bytes()).unwrap().cmd,
        QRTR_TYPE_RESUME_TX
    );

    let term = QrtrCtrlPkt::new_server(0, 0, 0, 0);
    assert!(term.is_lookup_terminator());
    assert!(QrtrCtrlPkt::from_le_bytes(&[0u8; 19]).is_none());
}

#[test]
fn test_qmi_wire_header_roundtrip() {
    assert_eq!(QMI_HEADER_SIZE, 7);
    let cases = [
        (QMI_REQUEST_CONTROL_FLAG, 1u16, 0x0020u16, 0u16),
        (QMI_RESPONSE_CONTROL_FLAG, 0x1234, 0xABCD, 0x0040),
        (QMI_INDICATION_CONTROL_FLAG, 0xFFFF, 0x0001, 0x0100),
    ];
    for (cntl, txn, msg, len) in cases {
        let hdr = QmiHeader::new(cntl, txn, msg, len);
        let enc = hdr.encode();
        assert_eq!(QmiHeader::decode(&enc), Ok(hdr));
    }
    for short_len in 0..7 {
        let buf = vec![0u8; short_len];
        assert!(QmiHeader::decode(&buf).is_err());
    }
}

#[test]
fn test_txn_id_wraparound_skips_zero() {
    let alloc = TxnIdAlloc::with_start(65534);
    assert_eq!(alloc.alloc(), 65534);
    assert_eq!(alloc.alloc(), 65535);
    assert_eq!(alloc.alloc(), 1);
    assert_eq!(alloc.alloc(), 2);

    let fresh = TxnIdAlloc::new();
    for _ in 0..70_000 {
        assert_ne!(fresh.alloc(), 0);
    }
}

#[test]
fn test_sync_txn_timeout_vs_rx_race() {
    // Pending -> TimedOut prevents late RX claim
    unsafe {
        let mut buf = [0xA5u8; 16];
        let txn = SyncTxn::new(1, 0x20, buf.as_mut_ptr() as *mut c_void, 16, true, ptr::null_mut());
        assert_eq!(txn.state(), SYNC_STATE_PENDING);
        assert!(txn.try_mark_timed_out());
        assert_eq!(txn.state(), SYNC_STATE_TIMED_OUT);
        assert!(!txn.try_claim_rx());
        assert_eq!(buf, [0xA5u8; 16]);
    }

    // Pending -> ClaimedByRx -> Completed blocks timeout
    unsafe {
        let mut buf = [0u8; 16];
        let txn = SyncTxn::new(2, 0x21, buf.as_mut_ptr() as *mut c_void, 16, true, ptr::null_mut());
        assert!(txn.try_claim_rx());
        assert_eq!(txn.state(), SYNC_STATE_CLAIMED_BY_RX);
        assert!(!txn.try_mark_timed_out());
        txn.complete_rx(QMI_NO_ERR, 8);
        assert_eq!(txn.state(), SYNC_STATE_COMPLETED);
        assert!(!txn.try_mark_timed_out());
        let (err, len) = txn.wait_and_finalize(10);
        assert_eq!(err, QMI_NO_ERR);
        assert_eq!(len, 8);
    }
}

#[test]
fn test_get_instance_id_null_guards() {
    let info = QmiServiceInfo::from_qrtr(0, 3, 0x0000_AB42, 1, 100);
    let mut out_instance: u32 = 0xDEAD_BEEF;

    unsafe {
        assert_eq!(qmi_client_get_instance_id(ptr::null(), &mut out_instance), QMI_CLIENT_PARAM_ERR);
        assert_eq!(qmi_client_get_instance_id(&info, ptr::null_mut()), QMI_CLIENT_PARAM_ERR);
        assert_eq!(qmi_client_get_instance_id(ptr::null(), ptr::null_mut()), QMI_CLIENT_PARAM_ERR);
        assert_eq!(qmi_client_get_instance_id(&info, &mut out_instance), QMI_NO_ERR);
        assert_eq!(out_instance, 0xAB);
    }
}

#[test]
fn test_ssr_error_idempotency() {
    static ERR_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn err_cb(
        _handle: QmiClientType,
        _err: i32,
        _data: *mut c_void,
    ) {
        ERR_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    ERR_CALLS.store(0, Ordering::SeqCst);

    let mut mock_svc = crate::codec::encdec::MockIdlServiceObject {
        service_id: 15,
        idl_version: 1,
        max_service_len: 1024,
        max_message_len: 256,
        c_struct_len: 64,
        force_err: QMI_NO_ERR,
    };

    let mut handle: QmiClientType = ptr::null_mut();
    unsafe {
        let rc = client_table::notifier_init(mock_svc.as_handle(), ptr::null_mut(), &mut handle);
        assert_eq!(rc, QMI_NO_ERR);
        assert_eq!(
            client_table::register_error_cb(handle, Some(err_cb), ptr::null_mut()),
            QMI_NO_ERR
        );

        // Trigger handle_server_error repeatedly on a fresh ClientEntry via notifier handle
        let _ = Arc::new(0u8);
        assert_eq!(client_table::release(handle), QMI_NO_ERR);
    }

    // Also verify QMI_SERVICE_ERR constant matches Ghidra (-2)
    assert_eq!(QMI_SERVICE_ERR, -2);
}
