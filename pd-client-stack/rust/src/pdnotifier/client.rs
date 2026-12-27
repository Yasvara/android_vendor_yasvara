// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Direct `AF_QIPCRTR` QMI `SERVREG_NOTIF` (`0x0042`, v1.3) wire codecs & RPC helpers.
//!
//! Covers all 5 QMI `SERVREG_NOTIF` messages:
//! - `0x0020` `REGISTER_LISTENER` (REQ/RESP)
//! - `0x0021` `QUERY_STATE` (REQ/RESP)
//! - `0x0022` `STATE_UPDATED_IND` (IND)
//! - `0x0023` `SET_ACK` (REQ/RESP — sent asynchronously on RX thread)
//! - `0x0024` `RESTART_PD` (REQ/RESP)

use core::sync::atomic::{AtomicU16, Ordering};

use crate::common::neon;
use crate::common::qmi::{
    read_result_tlv, QmiHeader, QmiTlvIter, QmiWriter, QMI_CTL_IND, QMI_CTL_REQ, QMI_CTL_RESP,
    QMI_ERR_DISABLED, QMI_ERR_INVALID_HANDLE, QMI_RESULT_FAILURE,
};
use crate::common::qrtr::{QrtrErr, QrtrPeer, QrtrSocket};
use crate::common::runtime::{self, ANDROID_LOG_ERROR, ANDROID_LOG_INFO};
use crate::pdnotifier::abi::{
    EVENT_PD_UNINITIALIZED, PD_NOTIFIER_ERR_GENERIC, PD_NOTIFIER_ERR_QMI_FAILURE,
    PD_NOTIFIER_SUCCESS, QMI_SERVREG_NOTIF_NAME_LENGTH_V01, QMI_SERVREG_NOTIF_QUERY_STATE_REQ_V01,
    QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01, QMI_SERVREG_NOTIF_RESTART_PD_REQ_V01,
    QMI_SERVREG_NOTIF_SET_ACK_REQ_V01, QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01,
    SERVREG_NOTIF_IDL_VERSION, SERVREG_NOTIF_SERVICE_ID,
};

const LOG_TAG: &[u8] = b"pd-notifier\0";

// TLV tags verified against SERVREG_NOTIF IDL v1.3 bytecode
pub const TLV_REG_ENABLE: u8 = 0x01;
pub const TLV_REG_SERVICE_NAME: u8 = 0x02;
pub const TLV_RESP_CURR_STATE: u8 = 0x10;

pub const TLV_QUERY_SERVICE_NAME: u8 = 0x01;

pub const TLV_IND_CURR_STATE: u8 = 0x01;
pub const TLV_IND_SERVICE_NAME: u8 = 0x02;
pub const TLV_IND_TXN_ID: u8 = 0x03;

pub const TLV_ACK_SERVICE_NAME: u8 = 0x01;
pub const TLV_ACK_TXN_ID: u8 = 0x02;

pub const TLV_RESTART_SERVICE_NAME: u8 = 0x01;

static NEXT_TXN_ID: AtomicU16 = AtomicU16::new(1);

#[inline]
pub fn next_txn_id() -> u16 {
    let mut id = NEXT_TXN_ID.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        id = NEXT_TXN_ID.fetch_add(1, Ordering::Relaxed);
    }
    id
}

/// Decoded `QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01 (0x0022)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateUpdatedInd {
    pub curr_state: i32,
    pub service_name: [u8; 65],
    pub service_name_len: usize,
    pub transaction_id: u16,
}

/// Decoded `REGISTER_LISTENER_RESP` / `QUERY_STATE_RESP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateResp {
    pub result: u16,
    pub error: u16,
    pub curr_state: Option<i32>,
}

/// Encodes `QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01 (0x0020)`.
/// Mand `0x01`: `u8 enable` (1=reg, 0=dereg); Mand `0x02`: `char service_name[<=64]`.
pub fn encode_register_listener_req(
    buf: &mut [u8],
    txn_id: u16,
    enable: u8,
    service_name: &[u8],
) -> Option<usize> {
    let slen = neon::strnlen_slice(service_name).min(QMI_SERVREG_NOTIF_NAME_LENGTH_V01);
    let mut w = QmiWriter::new(
        buf,
        QMI_CTL_REQ,
        txn_id,
        QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01,
    )?;
    if !w.put_u8(TLV_REG_ENABLE, enable) {
        return None;
    }
    if !w.put_tlv(TLV_REG_SERVICE_NAME, &service_name[..slen]) {
        return None;
    }
    w.finish()
}

/// Decodes `REGISTER_LISTENER_RESP (0x0020)` or `QUERY_STATE_RESP (0x0021)` TLV payload.
pub fn decode_state_resp_payload(payload: &[u8]) -> Option<StateResp> {
    let (result, error) = read_result_tlv(payload)?;
    let mut curr_state = None;
    for (tag, val) in QmiTlvIter::new(payload) {
        if tag == TLV_RESP_CURR_STATE && val.len() >= 4 {
            curr_state = Some(i32::from_le_bytes([val[0], val[1], val[2], val[3]]));
        }
    }
    Some(StateResp {
        result,
        error,
        curr_state,
    })
}

/// Encodes `QMI_SERVREG_NOTIF_QUERY_STATE_REQ_V01 (0x0021)`.
pub fn encode_query_state_req(buf: &mut [u8], txn_id: u16, service_name: &[u8]) -> Option<usize> {
    let slen = neon::strnlen_slice(service_name).min(QMI_SERVREG_NOTIF_NAME_LENGTH_V01);
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_SERVREG_NOTIF_QUERY_STATE_REQ_V01)?;
    if !w.put_tlv(TLV_QUERY_SERVICE_NAME, &service_name[..slen]) {
        return None;
    }
    w.finish()
}

/// Encodes `QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01 (0x0022)` (used in wire tests).
pub fn encode_state_updated_ind(
    buf: &mut [u8],
    txn_id: u16,
    curr_state: i32,
    service_name: &[u8],
    ind_txn_id: u16,
) -> Option<usize> {
    let slen = neon::strnlen_slice(service_name).min(QMI_SERVREG_NOTIF_NAME_LENGTH_V01);
    let mut w = QmiWriter::new(buf, QMI_CTL_IND, txn_id, QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01)?;
    if !w.put_i32(TLV_IND_CURR_STATE, curr_state) {
        return None;
    }
    if !w.put_tlv(TLV_IND_SERVICE_NAME, &service_name[..slen]) {
        return None;
    }
    if !w.put_u16(TLV_IND_TXN_ID, ind_txn_id) {
        return None;
    }
    w.finish()
}

/// Decodes `QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01 (0x0022)` TLV payload.
/// Mand `0x01`: `i32 curr_state`; Mand `0x02`: `char service_name[<=64]`; Mand `0x03`: `u16 transaction_id`.
pub fn decode_state_updated_ind_payload(payload: &[u8]) -> Option<StateUpdatedInd> {
    let mut curr_state = None;
    let mut service_name = [0u8; 65];
    let mut service_name_len = None;
    let mut transaction_id = None;

    for (tag, val) in QmiTlvIter::new(payload) {
        match tag {
            TLV_IND_CURR_STATE if val.len() >= 4 => {
                curr_state = Some(i32::from_le_bytes([val[0], val[1], val[2], val[3]]));
            }
            TLV_IND_SERVICE_NAME => {
                let len = neon::strnlen_slice(val).min(QMI_SERVREG_NOTIF_NAME_LENGTH_V01);
                unsafe {
                    neon::copy_bytes_fast(service_name.as_mut_ptr(), val.as_ptr(), len);
                }
                service_name[len] = 0;
                service_name_len = Some(len);
            }
            TLV_IND_TXN_ID if val.len() >= 2 => {
                transaction_id = Some(u16::from_le_bytes([val[0], val[1]]));
            }
            _ => {}
        }
    }

    Some(StateUpdatedInd {
        curr_state: curr_state?,
        service_name,
        service_name_len: service_name_len?,
        transaction_id: transaction_id?,
    })
}

/// Encodes `QMI_SERVREG_NOTIF_SET_ACK_REQ_V01 (0x0023)`.
/// Mand `0x01`: `char service_name[<=64]`; Mand `0x02`: `u16 transaction_id`.
pub fn encode_set_ack_req(
    buf: &mut [u8],
    txn_id: u16,
    service_name: &[u8],
    ind_txn_id: u16,
) -> Option<usize> {
    let slen = neon::strnlen_slice(service_name).min(QMI_SERVREG_NOTIF_NAME_LENGTH_V01);
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_SERVREG_NOTIF_SET_ACK_REQ_V01)?;
    if !w.put_tlv(TLV_ACK_SERVICE_NAME, &service_name[..slen]) {
        return None;
    }
    if !w.put_u16(TLV_ACK_TXN_ID, ind_txn_id) {
        return None;
    }
    w.finish()
}

/// Encodes `QMI_SERVREG_NOTIF_RESTART_PD_REQ_V01 (0x0024)`.
/// Mand `0x01`: `char service_name[<=64]`.
pub fn encode_restart_pd_req(buf: &mut [u8], txn_id: u16, service_name: &[u8]) -> Option<usize> {
    let slen = neon::strnlen_slice(service_name).min(QMI_SERVREG_NOTIF_NAME_LENGTH_V01);
    let mut w = QmiWriter::new(buf, QMI_CTL_REQ, txn_id, QMI_SERVREG_NOTIF_RESTART_PD_REQ_V01)?;
    if !w.put_tlv(TLV_RESTART_SERVICE_NAME, &service_name[..slen]) {
        return None;
    }
    w.finish()
}

/// Executes synchronous `REGISTER_LISTENER (0x0020)` (enable=1 or 0) over `sock` to `peer`.
pub fn rpc_register_listener(
    sock: &QrtrSocket,
    peer: QrtrPeer,
    enable: u8,
    service_name: &[u8],
    timeout_ms: u32,
) -> Result<i32, QrtrErr> {
    let txn_id = next_txn_id();
    let mut req_buf = [0u8; 128];
    let Some(req_len) = encode_register_listener_req(&mut req_buf, txn_id, enable, service_name)
    else {
        return Err(QrtrErr::Io(0));
    };

    let mut resp_buf = [0u8; 256];
    let n = sock.rpc_sync(
        peer,
        &req_buf[..req_len],
        txn_id,
        QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01,
        &mut resp_buf,
        timeout_ms,
    )?;

    let Some((hdr, payload)) = QmiHeader::decode(&resp_buf[..n]) else {
        return Err(QrtrErr::Io(0));
    };
    if hdr.ctl_flag != QMI_CTL_RESP || hdr.msg_id != QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01 {
        return Err(QrtrErr::Io(0));
    }
    let Some(resp) = decode_state_resp_payload(payload) else {
        return Err(QrtrErr::Io(0));
    };
    Ok(resp.curr_state.unwrap_or(EVENT_PD_UNINITIALIZED))
}

/// Diagnostic `QUERY_STATE (0x0021)` RPC sent when `persist.vendor.pd_locater_debug == "true"`.
pub fn rpc_query_state_debug(
    sock: &QrtrSocket,
    peer: QrtrPeer,
    service_name: &[u8],
    timeout_ms: u32,
) -> Option<StateResp> {
    let txn_id = next_txn_id();
    let mut req_buf = [0u8; 128];
    let req_len = encode_query_state_req(&mut req_buf, txn_id, service_name)?;
    let mut resp_buf = [0u8; 256];
    let n = sock
        .rpc_sync(
            peer,
            &req_buf[..req_len],
            txn_id,
            QMI_SERVREG_NOTIF_QUERY_STATE_REQ_V01,
            &mut resp_buf,
            timeout_ms,
        )
        .ok()?;
    let (hdr, payload) = QmiHeader::decode(&resp_buf[..n])?;
    if hdr.ctl_flag != QMI_CTL_RESP || hdr.msg_id != QMI_SERVREG_NOTIF_QUERY_STATE_REQ_V01 {
        return None;
    }
    decode_state_resp_payload(payload)
}

/// Executes `RESTART_PD (0x0024)` over `sock` and maps QMI result/error to exact `pd_rcode`.
pub fn rpc_restart_pd_over_socket(
    sock: &QrtrSocket,
    peer_override: Option<QrtrPeer>,
    instance: u32,
    service_name: &[u8],
    timeout_ms: u32,
) -> i32 {
    let peer = match peer_override {
        Some(p) => p,
        None => match sock.wait_for_service(
            SERVREG_NOTIF_SERVICE_ID,
            SERVREG_NOTIF_IDL_VERSION,
            Some(instance),
            Some(timeout_ms),
        ) {
            Ok(p) => p,
            Err(_) => return PD_NOTIFIER_ERR_QMI_FAILURE,
        },
    };

    let txn_id = next_txn_id();
    let mut req_buf = [0u8; 128];
    let Some(req_len) = encode_restart_pd_req(&mut req_buf, txn_id, service_name) else {
        return PD_NOTIFIER_ERR_QMI_FAILURE;
    };

    let mut resp_buf = [0u8; 256];
    let Ok(n) = sock.rpc_sync(
        peer,
        &req_buf[..req_len],
        txn_id,
        QMI_SERVREG_NOTIF_RESTART_PD_REQ_V01,
        &mut resp_buf,
        timeout_ms,
    ) else {
        runtime::log_write(ANDROID_LOG_ERROR, LOG_TAG, b"Send restart PD msg failed\0");
        return PD_NOTIFIER_ERR_QMI_FAILURE;
    };

    let Some((hdr, payload)) = QmiHeader::decode(&resp_buf[..n]) else {
        return PD_NOTIFIER_ERR_QMI_FAILURE;
    };
    if hdr.ctl_flag != QMI_CTL_RESP || hdr.msg_id != QMI_SERVREG_NOTIF_RESTART_PD_REQ_V01 {
        return PD_NOTIFIER_ERR_QMI_FAILURE;
    }
    let Some((result, error)) = read_result_tlv(payload) else {
        return PD_NOTIFIER_ERR_QMI_FAILURE;
    };

    if result == QMI_RESULT_FAILURE {
        if error == QMI_ERR_INVALID_HANDLE {
            runtime::log_write(ANDROID_LOG_ERROR, LOG_TAG, b"PD restart invalid handle\0");
        } else if error == QMI_ERR_DISABLED {
            runtime::log_write(ANDROID_LOG_ERROR, LOG_TAG, b"PD restart disabled\0");
        }
        PD_NOTIFIER_ERR_GENERIC
    } else {
        runtime::log_write(ANDROID_LOG_INFO, LOG_TAG, b"PD restart successful\0");
        PD_NOTIFIER_SUCCESS
    }
}

/// Sends asynchronous (non-blocking `MSG_DONTWAIT`) `SET_ACK (0x0023)` using a stack buffer.
#[inline]
pub fn send_set_ack_async(
    sock: &QrtrSocket,
    peer: QrtrPeer,
    service_name: &[u8],
    ind_txn_id: u16,
) -> Result<(), QrtrErr> {
    let mut ack_buf = [0u8; 128];
    let txn_id = next_txn_id();
    let Some(len) = encode_set_ack_req(&mut ack_buf, txn_id, service_name, ind_txn_id) else {
        return Err(QrtrErr::Io(0));
    };
    sock.send_to(peer.node, peer.port, &ack_buf[..len], true)
}
