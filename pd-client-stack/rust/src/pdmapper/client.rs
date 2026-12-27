// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Direct `AF_QIPCRTR` QMI `SERVREG_LOC` (`0x0040`, v1.1) wire codec and RPC client.
//! 100% wire-compatible with `vendor/yasvara/pd-mapper-stack`.

use core::mem::size_of;
use core::sync::atomic::{AtomicU16, Ordering};

use crate::common::neon;
use crate::common::qmi::{QmiHeader, QmiTlvIter, QmiWriter, QMI_CTL_REQ, QMI_CTL_RESP, QMI_TLV_RESULT};
use crate::common::qrtr::QrtrSocket;
use crate::pdmapper::abi::{
    QmiServregLocGetDomainListRespV01, QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ_V01,
    QMI_SERVREG_LOC_LIST_LENGTH_V01, QMI_SERVREG_LOC_NAME_LENGTH_V01, SERVREG_LOC_IDL_VERSION,
    SERVREG_LOC_SERVICE_ID, SR_RESULT_ERR_QMI_FAILURE, SR_RESULT_SUCCESS, SR_RPC_TIMEOUT_MS,
    TLV_DB_REV_COUNT, TLV_DOMAIN_LIST, TLV_DOMAIN_OFFSET, TLV_SERVICE_NAME, TLV_TOTAL_DOMAINS,
};

static NEXT_TXN_ID: AtomicU16 = AtomicU16::new(1);

#[inline]
pub fn next_txn_id() -> u16 {
    let mut id = NEXT_TXN_ID.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        id = NEXT_TXN_ID.fetch_add(1, Ordering::Relaxed);
    }
    id
}

/// Encodes `QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ_V01 (0x0021)` into `buf`.
///
/// TLV `0x01`: `service_name` (raw UTF-8/ASCII bytes, max 64B, no trailing NUL)
/// Opt TLV `0x10`: `domain_offset` (`u32` LE)
pub fn encode_get_domain_list_req(
    buf: &mut [u8],
    txn_id: u16,
    service_name: &[u8],
    domain_offset: Option<u32>,
) -> Option<usize> {
    let clean_len = neon::strnlen_slice(service_name).min(QMI_SERVREG_LOC_NAME_LENGTH_V01);
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ_V01)?;
    if !w.put_tlv(TLV_SERVICE_NAME, &service_name[..clean_len]) {
        return None;
    }
    if let Some(off) = domain_offset {
        if !w.put_u32(TLV_DOMAIN_OFFSET, off) {
            return None;
        }
    }
    w.finish()
}

/// Decodes a `QMI_SERVREG_LOC_GET_DOMAIN_LIST_RESP_V01 (0x0021)` frame (header + TLVs)
/// directly into `out`, using NEON128 zeroize and TLV name copies.
pub fn decode_get_domain_list_resp_frame(
    frame: &[u8],
    out: &mut QmiServregLocGetDomainListRespV01,
) -> bool {
    let Some((hdr, payload)) = QmiHeader::decode(frame) else {
        return false;
    };
    if hdr.ctl_flag != QMI_CTL_RESP || hdr.msg_id != QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ_V01 {
        return false;
    }
    decode_get_domain_list_resp_payload(payload, out)
}

/// Decodes the TLV payload of `QMI_SERVREG_LOC_GET_DOMAIN_LIST_RESP_V01` into `out`.
pub fn decode_get_domain_list_resp_payload(
    payload: &[u8],
    out: &mut QmiServregLocGetDomainListRespV01,
) -> bool {
    // Zero entire 2584-byte response struct via NEON128 before decoding.
    let out_bytes = unsafe {
        core::slice::from_raw_parts_mut(
            (out as *mut QmiServregLocGetDomainListRespV01).cast::<u8>(),
            size_of::<QmiServregLocGetDomainListRespV01>(),
        )
    };
    neon::zero_bytes(out_bytes);

    let mut saw_result = false;

    for (tag, val) in QmiTlvIter::new(payload) {
        match tag {
            QMI_TLV_RESULT => {
                if val.len() < 4 {
                    return false;
                }
                out.resp.result = u16::from_le_bytes([val[0], val[1]]) as i32;
                out.resp.error = u16::from_le_bytes([val[2], val[3]]) as i32;
                saw_result = true;
            }
            TLV_TOTAL_DOMAINS => {
                if val.len() < 2 {
                    return false;
                }
                out.total_domains_valid = 1;
                out.total_domains = u16::from_le_bytes([val[0], val[1]]);
            }
            TLV_DB_REV_COUNT => {
                if val.len() < 2 {
                    return false;
                }
                out.db_rev_count_valid = 1;
                out.db_rev_count = u16::from_le_bytes([val[0], val[1]]);
            }
            TLV_DOMAIN_LIST => {
                if val.is_empty() {
                    return false;
                }
                out.domain_list_valid = 1;
                let count = (val[0] as usize).min(QMI_SERVREG_LOC_LIST_LENGTH_V01);
                let mut pos = 1usize;
                let mut written = 0usize;
                while written < count {
                    if pos >= val.len() {
                        return false;
                    }
                    let name_len = val[pos] as usize;
                    pos += 1;
                    // Wire layout: [name: name_len] [instance_id: u32 LE] [sdv: u8] [sd: u32 LE]
                    let Some(after_name) = pos.checked_add(name_len) else {
                        return false;
                    };
                    let Some(after_entry) = after_name.checked_add(9) else {
                        return false;
                    };
                    if after_entry > val.len() {
                        return false;
                    }
                    let entry = &mut out.domain_list[written];
                    let copy_len = name_len.min(QMI_SERVREG_LOC_NAME_LENGTH_V01);
                    unsafe {
                        neon::copy_bytes_fast(
                            entry.name.as_mut_ptr(),
                            val.as_ptr().add(pos),
                            copy_len,
                        );
                    }
                    entry.name[copy_len] = 0;

                    entry.instance_id = u32::from_le_bytes([
                        val[after_name],
                        val[after_name + 1],
                        val[after_name + 2],
                        val[after_name + 3],
                    ]);
                    entry.service_data_valid = val[after_name + 4];
                    entry.service_data = u32::from_le_bytes([
                        val[after_name + 5],
                        val[after_name + 6],
                        val[after_name + 7],
                        val[after_name + 8],
                    ]);

                    pos = after_entry;
                    written += 1;
                }
                out.domain_list_len = written as u32;
            }
            _ => {}
        }
    }

    saw_result
}

/// Performs QRTR `NEW_LOOKUP` + single `SERVREG_LOC` `GET_DOMAIN_LIST (0x0021)` RPC
/// over a provided `QrtrSocket`.
pub fn fetch_domain_list_over_socket(
    sock: &QrtrSocket,
    service_name: &[u8],
    out: &mut QmiServregLocGetDomainListRespV01,
    lookup_timeout_ms: Option<u32>,
    rpc_timeout_ms: u32,
) -> i32 {
    let peer = match sock.wait_for_service(
        SERVREG_LOC_SERVICE_ID,
        SERVREG_LOC_IDL_VERSION,
        None,
        lookup_timeout_ms,
    ) {
        Ok(p) => p,
        Err(_) => return SR_RESULT_ERR_QMI_FAILURE,
    };

    let txn_id = next_txn_id();
    let mut req_buf = [0u8; 128];
    let Some(req_len) = encode_get_domain_list_req(&mut req_buf, txn_id, service_name, None) else {
        return SR_RESULT_ERR_QMI_FAILURE;
    };

    // Max SERVREG_LOC GET_DOMAIN_LIST_RESP wire size is 7 + 2389 = 2396 bytes; 4096B stack buffer is ample.
    let mut resp_buf = [0u8; 4096];
    let resp_len = match sock.rpc_sync(
        peer,
        &req_buf[..req_len],
        txn_id,
        QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ_V01,
        &mut resp_buf,
        rpc_timeout_ms,
    ) {
        Ok(n) => n,
        Err(_) => return SR_RESULT_ERR_QMI_FAILURE,
    };

    if decode_get_domain_list_resp_frame(&resp_buf[..resp_len], out) {
        SR_RESULT_SUCCESS
    } else {
        SR_RESULT_ERR_QMI_FAILURE
    }
}

/// Opens an ephemeral `AF_QIPCRTR` socket, waits for `pd-mapper` (`SERVREG_LOC` `0x0040`),
/// executes `GET_DOMAIN_LIST (0x0021)` with 5000ms timeout, and closes the socket.
pub fn fetch_domain_list_qrtr(
    service_name: &[u8],
    out: &mut QmiServregLocGetDomainListRespV01,
) -> i32 {
    let Ok(sock) = QrtrSocket::open_nonblock() else {
        return SR_RESULT_ERR_QMI_FAILURE;
    };
    fetch_domain_list_over_socket(&sock, service_name, out, None, SR_RPC_TIMEOUT_MS)
}
