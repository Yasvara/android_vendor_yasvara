// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

use alloc::vec::Vec;
use core::ffi::{c_char, c_void};
use core::ptr;

use crate::common::qmi::{
    QmiHeader, QmiTlvIter, QmiWriter, QMI_CTL_REQ, QMI_CTL_RESP, QMI_ERR_NONE, QMI_RESULT_SUCCESS,
};
use crate::common::qrtr::{QrtrCtrlPkt, QrtrSocket, QRTR_PORT_CTRL};
use crate::common::sys::{self, AF_UNIX, SOCK_CLOEXEC, SOCK_DGRAM};
use crate::pdmapper::abi::{
    QmiServregLocGetDomainListRespV01, SrDlHandle, QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ_V01,
    SERVREG_LOC_IDL_VERSION, SERVREG_LOC_SERVICE_ID, SR_RESULT_ERR_INVALID_ARG,
    SR_RESULT_ERR_INVALID_INDEX, SR_RESULT_SUCCESS, TLV_DB_REV_COUNT, TLV_DOMAIN_LIST,
    TLV_DOMAIN_OFFSET, TLV_SERVICE_NAME, TLV_TOTAL_DOMAINS,
};
use crate::pdmapper::client::{
    decode_get_domain_list_resp_frame, encode_get_domain_list_req, fetch_domain_list_over_socket,
};
use crate::pdmapper::ffi::{
    yasvara_servloc_clnt_cb, yasvara_servreg_alloc_DLHandle, yasvara_servreg_free_DLHandle,
    yasvara_servreg_get_data_for_notifier, yasvara_servreg_get_domainlist,
    yasvara_servreg_get_entry, yasvara_servreg_get_numentries, yasvara_servreg_is_enabled,
};

fn build_pd_mapper_wire_resp(
    txn_id: u16,
    db_rev: u16,
    entries: &[(&[u8], u32, u8, u32)],
) -> Vec<u8> {
    let mut buf = [0u8; 4096];
    let mut w = QmiWriter::new(
        &mut buf,
        QMI_CTL_RESP,
        txn_id,
        QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ_V01,
    )
    .unwrap();
    assert!(w.put_result(QMI_RESULT_SUCCESS, QMI_ERR_NONE));
    assert!(w.put_u16(TLV_TOTAL_DOMAINS, entries.len() as u16));
    assert!(w.put_u16(TLV_DB_REV_COUNT, db_rev));
    if !entries.is_empty() {
        let mut tlv = Vec::new();
        tlv.push(entries.len() as u8);
        for &(name, inst, sdv, sd) in entries {
            tlv.push(name.len() as u8);
            tlv.extend_from_slice(name);
            tlv.extend_from_slice(&inst.to_le_bytes());
            tlv.push(sdv);
            tlv.extend_from_slice(&sd.to_le_bytes());
        }
        assert!(w.put_tlv(TLV_DOMAIN_LIST, &tlv));
    }
    let n = w.finish().unwrap();
    buf[..n].to_vec()
}

#[test]
fn test_servreg_loc_wire_roundtrip_matches_pd_mapper_stack() {
    let mut req_buf = [0u8; 128];
    let req_len =
        encode_get_domain_list_req(&mut req_buf, 42, b"gps/gps_service\0", Some(0)).unwrap();

    // Verify request matches exact format expected by pd-mapper-stack/rust/src/main.rs
    let (hdr, payload) = QmiHeader::decode(&req_buf[..req_len]).unwrap();
    assert_eq!(hdr.ctl_flag, QMI_CTL_REQ);
    assert_eq!(hdr.txn_id, 42);
    assert_eq!(hdr.msg_id, QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ_V01);

    let mut seen_svc = None;
    let mut seen_off = None;
    for (tag, val) in QmiTlvIter::new(payload) {
        if tag == TLV_SERVICE_NAME {
            seen_svc = Some(val);
        } else if tag == TLV_DOMAIN_OFFSET {
            seen_off = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
        }
    }
    assert_eq!(seen_svc, Some(&b"gps/gps_service"[..]));
    assert_eq!(seen_off, Some(0));

    // Build exact pd-mapper-stack response with 2 entries and decode it
    let wire_resp = build_pd_mapper_wire_resp(
        42,
        7,
        &[
            (b"msm/modem/root_pd", 180, 1, 0x1234_5678),
            (b"msm/adsp/audio_pd", 74, 0, 0),
        ],
    );

    let mut resp_box = alloc::boxed::Box::new(unsafe { core::mem::zeroed::<QmiServregLocGetDomainListRespV01>() });
    assert!(decode_get_domain_list_resp_frame(&wire_resp, &mut resp_box));
    assert_eq!(resp_box.resp.result, 0);
    assert_eq!(resp_box.resp.error, 0);
    assert_eq!(resp_box.total_domains_valid, 1);
    assert_eq!(resp_box.total_domains, 2);
    assert_eq!(resp_box.db_rev_count_valid, 1);
    assert_eq!(resp_box.db_rev_count, 7);
    assert_eq!(resp_box.domain_list_valid, 1);
    assert_eq!(resp_box.domain_list_len, 2);
    assert_eq!(&resp_box.domain_list[0].name[..18], b"msm/modem/root_pd\0");
    assert_eq!(resp_box.domain_list[0].instance_id, 180);
    assert_eq!(resp_box.domain_list[0].service_data_valid, 1);
    assert_eq!(resp_box.domain_list[0].service_data, 0x1234_5678);
    assert_eq!(&resp_box.domain_list[1].name[..18], b"msm/adsp/audio_pd\0");
    assert_eq!(resp_box.domain_list[1].instance_id, 74);
    assert_eq!(resp_box.domain_list[1].service_data_valid, 0);
}

#[test]
fn test_get_entry_u32_valid_write_borrowed_ptr_and_get_data_for_notifier_calloc_ownership() {
    unsafe {
        assert_eq!(yasvara_servreg_is_enabled(), 1);
        yasvara_servloc_clnt_cb(ptr::null_mut(), 0x23, ptr::null_mut(), 0, ptr::null_mut());

        let handle = yasvara_servreg_alloc_DLHandle();
        assert!(!handle.is_null());
        // Uninitialized handle must return -1 / INVALID_ARG
        assert_eq!(yasvara_servreg_get_numentries(ptr::null_mut()), -1);
        assert_eq!(yasvara_servreg_get_numentries(handle), -1);
        assert_eq!(
            yasvara_servreg_get_domainlist(ptr::null(), handle),
            SR_RESULT_ERR_INVALID_ARG
        );

        // Populate handle via decoded wire response
        let wire_resp = build_pd_mapper_wire_resp(
            1,
            1,
            &[
                (b"msm/modem/root_pd", 180, 1, 0xCAFE_BABE),
                (b"msm/adsp/audio_pd", 74, 0, 99),
            ],
        );
        let h = &mut *handle;
        let svc = b"gps/gps_service";
        h.service_name[..svc.len()].copy_from_slice(svc);
        h.service_name[svc.len()] = 0;
        assert!(decode_get_domain_list_resp_frame(&wire_resp, &mut h.resp));
        h.valid = 1;

        assert_eq!(yasvara_servreg_get_numentries(handle), 2);

        // CRITICAL GOTCHA #1 & #2: servreg_get_entry writes 4-byte uint32_t to service_data_valid
        // and returns a borrowed interior pointer into handle.resp.domain_list[i].name.
        let mut entry_name: *mut c_char = ptr::null_mut();
        let mut inst: u32 = 0xAAAA_AAAA;
        let mut sdv: u32 = 0xDEAD_BEEF; // Pre-fill all 4 bytes to prove full 4-byte store!
        let mut sd: u32 = 0xBBBB_BBBB;

        let rc = yasvara_servreg_get_entry(handle, &mut entry_name, &mut inst, &mut sdv, &mut sd, 0);
        assert_eq!(rc, SR_RESULT_SUCCESS);
        assert_eq!(entry_name, (*handle).resp.domain_list[0].name.as_mut_ptr().cast::<c_char>());
        assert_eq!(inst, 180);
        assert_eq!(sdv, 1u32, "must zero-extend and store full 4-byte u32 (not 1-byte u8!)");
        assert_eq!(sd, 0xCAFE_BABE);

        sdv = 0xDEAD_BEEF;
        let rc2 = yasvara_servreg_get_entry(handle, &mut entry_name, &mut inst, &mut sdv, &mut sd, 1);
        assert_eq!(rc2, SR_RESULT_SUCCESS);
        assert_eq!(entry_name, (*handle).resp.domain_list[1].name.as_mut_ptr().cast::<c_char>());
        assert_eq!(inst, 74);
        assert_eq!(sdv, 0u32, "must overwrite all 4 bytes of service_data_valid with 0");
        assert_eq!(sd, 99);

        // Out-of-bounds index -> SR_RESULT_ERR_INVALID_INDEX (4)
        assert_eq!(
            yasvara_servreg_get_entry(handle, &mut entry_name, &mut inst, &mut sdv, &mut sd, 2),
            SR_RESULT_ERR_INVALID_INDEX
        );

        // CRITICAL GOTCHA #2: servreg_get_data_for_notifier allocates calloc(1, 130) "%s/%s"
        // owned by caller (liblbs_core.so explicitly calls libc::free on it!).
        let mut notif_str: *mut c_char = ptr::null_mut();
        let mut notif_inst: u32 = 0;
        let rc3 = yasvara_servreg_get_data_for_notifier(handle, &mut notif_str, &mut notif_inst, 0);
        assert_eq!(rc3, SR_RESULT_SUCCESS);
        assert!(!notif_str.is_null());
        // Must NOT alias handle memory
        let h_start = handle as usize;
        let h_end = h_start + core::mem::size_of::<SrDlHandle>();
        assert!(
            (notif_str as usize) < h_start || (notif_str as usize) >= h_end,
            "notifier string must be heap-allocated, not borrowed from handle"
        );
        let expected = b"msm/modem/root_pd/gps/gps_service\0";
        let got = core::slice::from_raw_parts(notif_str.cast::<u8>(), expected.len());
        assert_eq!(got, expected);
        assert_eq!(notif_inst, 180);
        // Must be safely freeable by libc::free (just like liblbs_core.so does!)
        sys::free(notif_str.cast::<c_void>());

        // CRITICAL GOTCHA #3: empty domain list (domain_list_len == 0) must cleanly return 4
        // without integer underflow (fixing stock's UBSan abort trap!).
        (*handle).resp.domain_list_len = 0;
        assert_eq!(yasvara_servreg_get_numentries(handle), 0);
        assert_eq!(
            yasvara_servreg_get_entry(handle, &mut entry_name, &mut inst, &mut sdv, &mut sd, 0),
            SR_RESULT_ERR_INVALID_INDEX
        );
        assert_eq!(
            yasvara_servreg_get_data_for_notifier(handle, &mut notif_str, &mut notif_inst, 0),
            SR_RESULT_ERR_INVALID_INDEX
        );

        // NULL argument checks
        assert_eq!(
            yasvara_servreg_get_entry(ptr::null_mut(), &mut entry_name, &mut inst, &mut sdv, &mut sd, 0),
            SR_RESULT_ERR_INVALID_ARG
        );
        assert_eq!(
            yasvara_servreg_get_entry(handle, &mut entry_name, &mut inst, ptr::null_mut(), &mut sd, 0),
            SR_RESULT_ERR_INVALID_ARG
        );
        assert_eq!(
            yasvara_servreg_get_data_for_notifier(handle, ptr::null_mut(), &mut notif_inst, 0),
            SR_RESULT_ERR_INVALID_ARG
        );

        yasvara_servreg_free_DLHandle(handle);
        yasvara_servreg_free_DLHandle(ptr::null_mut());
    }
}

#[test]
fn test_servreg_loc_end_to_end_socketpair_rpc() {
    let mut fds = [-1i32; 2];
    assert_eq!(
        unsafe { sys::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, fds.as_mut_ptr()) },
        0
    );
    let client_sock = QrtrSocket::from_unix_test_fd(fds[0], 1, 1000).unwrap();
    let server_sock = QrtrSocket::from_unix_test_fd(fds[1], 1, 1).unwrap();

    // Pre-enqueue QRTR NEW_SERVER advertisement from QRTR_PORT_CTRL for pd-mapper (0x0040, v1, inst 1)
    let qrtr_inst = (1u32 << 8) | SERVREG_LOC_IDL_VERSION;
    let new_srv = QrtrCtrlPkt::new_server(SERVREG_LOC_SERVICE_ID, qrtr_inst, 1, 5000).to_le_bytes();
    server_sock
        .send_to(1, QRTR_PORT_CTRL, &new_srv, false)
        .unwrap();

    // Spawn mock pd-mapper server thread on fds[1]
    let srv_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        // Read NEW_LOOKUP ctrl packet
        loop {
            match server_sock.recv_from_nonblock(&mut buf) {
                Ok((n, _src)) => {
                    let pkt = QrtrCtrlPkt::from_le_bytes(&buf[..n]).unwrap();
                    if pkt.cmd == crate::common::qrtr::QRTR_TYPE_NEW_LOOKUP {
                        break;
                    }
                }
                Err(crate::common::qrtr::QrtrErr::WouldBlock) => {
                    std::thread::yield_now();
                }
                Err(e) => panic!("unexpected err: {e:?}"),
            }
        }
        // Read GET_DOMAIN_LIST_REQ (0x0021)
        loop {
            match server_sock.recv_from_nonblock(&mut buf) {
                Ok((n, _dst)) => {
                    let (hdr, payload) = QmiHeader::decode(&buf[..n]).unwrap();
                    assert_eq!(hdr.msg_id, QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ_V01);
                    let mut svc = Vec::new();
                    for (tag, val) in QmiTlvIter::new(payload) {
                        if tag == TLV_SERVICE_NAME {
                            svc.extend_from_slice(val);
                        }
                    }
                    assert_eq!(svc, b"audio/adsp_svc");
                    let resp = build_pd_mapper_wire_resp(
                        hdr.txn_id,
                        3,
                        &[(b"msm/adsp/audio_pd", 74, 1, 42)],
                    );
                    server_sock.send_to(1, 5000, &resp, false).unwrap();
                    break;
                }
                Err(crate::common::qrtr::QrtrErr::WouldBlock) => {
                    std::thread::yield_now();
                }
                Err(e) => panic!("unexpected err: {e:?}"),
            }
        }
    });

    let mut out = alloc::boxed::Box::new(unsafe { core::mem::zeroed::<QmiServregLocGetDomainListRespV01>() });
    let rc = fetch_domain_list_over_socket(&client_sock, b"audio/adsp_svc", &mut out, Some(2000), 2000);
    srv_thread.join().unwrap();

    assert_eq!(rc, SR_RESULT_SUCCESS);
    assert_eq!(out.domain_list_len, 1);
    assert_eq!(&out.domain_list[0].name[..18], b"msm/adsp/audio_pd\0");
    assert_eq!(out.domain_list[0].instance_id, 74);
    assert_eq!(out.domain_list[0].service_data_valid, 1);
    assert_eq!(out.domain_list[0].service_data, 42);
}

#[test]
fn test_servreg_loc_max_32_entries_and_truncation_guards() {
    let mut entries_owned: Vec<(Vec<u8>, u32, u8, u32)> = Vec::new();
    for i in 0..32u32 {
        let name = alloc::format!("msm/subsys_{i:02}/pd_{i:02}");
        entries_owned.push((name.into_bytes(), 100 + i, (i & 1) as u8, i * 17));
    }
    let refs: Vec<(&[u8], u32, u8, u32)> = entries_owned
        .iter()
        .map(|(n, inst, sdv, sd)| (n.as_slice(), *inst, *sdv, *sd))
        .collect();

    let wire_resp = build_pd_mapper_wire_resp(77, 9, &refs);
    let mut handle = unsafe { yasvara_servreg_alloc_DLHandle() };
    assert!(!handle.is_null());
    unsafe {
        assert!(decode_get_domain_list_resp_frame(&wire_resp, &mut (*handle).resp));
        (*handle).valid = 1;
        assert_eq!(yasvara_servreg_get_numentries(handle), 32);

        for i in 0..32u32 {
            let mut name_ptr: *mut c_char = ptr::null_mut();
            let mut inst = 0u32;
            let mut sdv = 0xFFFF_FFFFu32;
            let mut sd = 0u32;
            let rc = yasvara_servreg_get_entry(handle, &mut name_ptr, &mut inst, &mut sdv, &mut sd, i);
            assert_eq!(rc, SR_RESULT_SUCCESS);
            assert_eq!(inst, 100 + i);
            assert_eq!(sdv, i & 1);
            assert_eq!(sd, i * 17);
        }

        // Index 32 must return SR_RESULT_ERR_INVALID_INDEX (4)
        let mut name_ptr: *mut c_char = ptr::null_mut();
        let mut inst = 0u32;
        let mut sdv = 0u32;
        let mut sd = 0u32;
        assert_eq!(
            yasvara_servreg_get_entry(handle, &mut name_ptr, &mut inst, &mut sdv, &mut sd, 32),
            SR_RESULT_ERR_INVALID_INDEX
        );

        // Truncated wire payload must fail decode cleanly (no panic)
        assert!(!decode_get_domain_list_resp_frame(&wire_resp[..wire_resp.len() - 5], &mut (*handle).resp));

        yasvara_servreg_free_DLHandle(handle);
        handle = ptr::null_mut();
        yasvara_servreg_free_DLHandle(handle);
    }
}
