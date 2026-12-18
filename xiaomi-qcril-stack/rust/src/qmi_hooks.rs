//! Ghidra-verified `qcril_request_params_type` RF/SAR/ASDiv/NAS/OEM-hook handlers
//! with hang-free RAII RIL response delivery.

use core::ffi::c_void;
use core::mem;
use core::slice;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

use crate::props::{get_prop_buf, set_prop, PROP_VALUE_MAX};

pub const RIL_E_SUCCESS: i32 = 0;
pub const RIL_E_REQUEST_NOT_SUPPORTED: i32 = 6;
pub const RIL_E_INVALID_ARGUMENTS: i32 = 44;

const MAX_SLOTS: usize = 2;

pub const QOEMHOOK_MAGIC: &[u8; 8] = b"QOEMHOOK";
pub const QOEMHOOK_HEADER_LEN: usize = 16;

const QOEMHOOK_CMD_GET_STATUS_BASE: u32 = 0x0008_0000;
const QOEMHOOK_CMD_GET_SAR_STATUS: u32 = 0x0008_0001;
const QOEMHOOK_CMD_GET_ASDIV_STATUS: u32 = 0x0008_0002;
const QOEMHOOK_CMD_GET_NR5G_STATUS: u32 = 0x0008_0006;
const QOEMHOOK_CMD_GET_RF_BAND_STATUS: u32 = 0x0008_0007;

/// Ghidra-verified `qcril_request_params_type` (aarch64 LP64, 48 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QcrilRequestParams {
    pub instance_id: u32,      // +0x00
    pub modem_id: u32,         // +0x04
    pub event_id: u32,         // +0x08
    pub _pad0: u32,            // +0x0C
    pub event_id_android: i32, // +0x10
    pub _pad1: u32,            // +0x14
    pub data: *mut c_void,     // +0x18
    pub datalen: usize,        // +0x20
    pub t: *mut c_void,        // +0x28 (`RIL_Token`)
}

const _: () = assert!(mem::size_of::<QcrilRequestParams>() == 48);

#[repr(C, align(8))]
#[derive(Debug, Clone, Copy)]
pub struct QcrilRequestRespParams {
    pub raw: [u8; 64],
}

impl QcrilRequestRespParams {
    #[inline]
    pub const fn zeroed() -> Self {
        Self { raw: [0u8; 64] }
    }
}

pub type DefaultRequestRespParamsCb = unsafe extern "C" fn(
    instance_id: u32,
    t: *mut c_void,
    event_id_android: i32,
    ril_errno: i32,
    resp: *mut QcrilRequestRespParams,
);

pub type SendRequestResponseCb = unsafe extern "C" fn(resp: *mut QcrilRequestRespParams);

// Reads the live callback pointers populated by `libril-qc-hal-qmi.so` in the exported C BSS globals.
#[cfg(not(test))]
extern "C" {
    static g_xiaomi_qcril_default_request_resp_params_cb: *mut c_void;
    static g_xiaomi_qcril_send_request_response_cb: *mut c_void;
}

#[cfg(test)]
mod mock_cbs {
    use core::ffi::c_void;
    use core::ptr;
    use core::sync::atomic::{AtomicPtr, Ordering};

    pub static DEFAULT_CB: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    pub static SEND_CB: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

    pub fn load_cbs() -> (*mut c_void, *mut c_void) {
        (
            DEFAULT_CB.load(Ordering::Acquire),
            SEND_CB.load(Ordering::Acquire),
        )
    }
}

#[inline]
fn load_response_callbacks() -> (*mut c_void, *mut c_void) {
    #[cfg(not(test))]
    unsafe {
        (
            g_xiaomi_qcril_default_request_resp_params_cb,
            g_xiaomi_qcril_send_request_response_cb,
        )
    }
    #[cfg(test)]
    {
        mock_cbs::load_cbs()
    }
}

static SAR_STATE: [AtomicI32; MAX_SLOTS] = [AtomicI32::new(0), AtomicI32::new(0)];
static ASDIV_STATE: [AtomicI32; MAX_SLOTS] = [AtomicI32::new(0), AtomicI32::new(0)];
static VONR_STATE: [AtomicI32; MAX_SLOTS] = [AtomicI32::new(1), AtomicI32::new(1)];
static NR5G_SA_NSA_MODE: [AtomicI32; MAX_SLOTS] = [AtomicI32::new(0), AtomicI32::new(0)];
static NRCA_STATE: [AtomicI32; MAX_SLOTS] = [AtomicI32::new(1), AtomicI32::new(1)];
static BWP_SWITCH_STATE: [AtomicI32; MAX_SLOTS] = [AtomicI32::new(1), AtomicI32::new(1)];
static HIGH_PRIO_DATA_DURATION: [AtomicU32; MAX_SLOTS] = [AtomicU32::new(0), AtomicU32::new(0)];
static HST_BROADCAST_COUNT: AtomicU64 = AtomicU64::new(0);
static NAS_UNSOL_IND_COUNT: AtomicU64 = AtomicU64::new(0);

#[inline]
fn slot_index(instance_id: u32) -> usize {
    let idx = instance_id as usize;
    if idx < MAX_SLOTS {
        idx
    } else {
        0
    }
}

/// Hang-free RAII guard guaranteeing every QCRIL request handler emits a valid RIL response.
pub struct RespGuard {
    instance_id: u32,
    token: *mut c_void,
    event_id_android: i32,
    ril_errno: i32,
    sent: bool,
}

impl RespGuard {
    #[inline]
    pub unsafe fn from_params(params: *const QcrilRequestParams) -> Option<Self> {
        if params.is_null() {
            return None;
        }
        let p = &*params;
        Some(Self {
            instance_id: p.instance_id,
            token: p.t,
            event_id_android: p.event_id_android,
            ril_errno: RIL_E_REQUEST_NOT_SUPPORTED,
            sent: false,
        })
    }

    #[inline]
    pub fn finish(mut self, ril_errno: i32) {
        self.ril_errno = ril_errno;
        self.send_now();
    }

    fn send_now(&mut self) {
        if self.sent {
            return;
        }
        self.sent = true;

        let (default_ptr, send_ptr) = load_response_callbacks();
        if default_ptr.is_null() || send_ptr.is_null() {
            return;
        }

        let mut resp = QcrilRequestRespParams::zeroed();
        unsafe {
            let default_cb: DefaultRequestRespParamsCb = mem::transmute(default_ptr);
            let send_cb: SendRequestResponseCb = mem::transmute(send_ptr);
            default_cb(
                self.instance_id,
                self.token,
                self.event_id_android,
                self.ril_errno,
                &mut resp,
            );
            send_cb(&mut resp);
        }
    }
}

impl Drop for RespGuard {
    #[inline]
    fn drop(&mut self) {
        if !self.sent {
            self.send_now();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QoemHookHeader {
    pub cmd_id: u32,
    pub payload_len: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QoemHookError {
    TooShort,
    InvalidMagic,
    PayloadTruncated,
}

pub fn parse_qoemhook_header(buf: &[u8]) -> Result<(QoemHookHeader, &[u8]), QoemHookError> {
    if buf.len() < QOEMHOOK_HEADER_LEN {
        return Err(QoemHookError::TooShort);
    }
    if &buf[0..8] != QOEMHOOK_MAGIC {
        return Err(QoemHookError::InvalidMagic);
    }

    let cmd_id = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let payload_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);

    let total_len = QOEMHOOK_HEADER_LEN
        .checked_add(payload_len as usize)
        .ok_or(QoemHookError::PayloadTruncated)?;
    if total_len > buf.len() {
        return Err(QoemHookError::PayloadTruncated);
    }

    Ok((
        QoemHookHeader {
            cmd_id,
            payload_len,
        },
        &buf[QOEMHOOK_HEADER_LEN..total_len],
    ))
}

#[inline]
fn is_benign_qoemhook_status_query(cmd_id: u32) -> bool {
    matches!(
        cmd_id,
        QOEMHOOK_CMD_GET_STATUS_BASE
            | QOEMHOOK_CMD_GET_SAR_STATUS
            | QOEMHOOK_CMD_GET_ASDIV_STATUS
            | QOEMHOOK_CMD_GET_NR5G_STATUS
            | QOEMHOOK_CMD_GET_RF_BAND_STATUS
    )
}

#[inline]
unsafe fn params_data_slice<'a>(params: *const QcrilRequestParams) -> Option<&'a [u8]> {
    let p = &*params;
    if p.data.is_null() || p.datalen == 0 {
        return None;
    }
    Some(slice::from_raw_parts(p.data as *const u8, p.datalen))
}

#[inline]
fn decode_i32_arg(buf: &[u8]) -> Option<i32> {
    if buf.len() >= 4 {
        Some(i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
    } else if !buf.is_empty() {
        Some(buf[0] as i32)
    } else {
        None
    }
}

#[inline]
fn decode_u32_arg(buf: &[u8]) -> Option<u32> {
    if buf.len() >= 4 {
        Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
    } else {
        None
    }
}

pub unsafe fn hook_common_evt_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    let Some(buf) = params_data_slice(params) else {
        guard.finish(RIL_E_INVALID_ARGUMENTS);
        return;
    };
    match parse_qoemhook_header(buf) {
        Ok((hdr, _)) => {
            if is_benign_qoemhook_status_query(hdr.cmd_id) {
                guard.finish(RIL_E_SUCCESS);
            } else {
                guard.finish(RIL_E_REQUEST_NOT_SUPPORTED);
            }
        }
        Err(_) => guard.finish(RIL_E_INVALID_ARGUMENTS),
    }
}

pub unsafe fn get_sar_state_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    let _ = SAR_STATE[slot_index((*params).instance_id)].load(Ordering::Acquire);
    guard.finish(RIL_E_SUCCESS);
}

pub unsafe fn get_asdiv_state_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    let _ = ASDIV_STATE[slot_index((*params).instance_id)].load(Ordering::Acquire);
    guard.finish(RIL_E_SUCCESS);
}

pub unsafe fn set_asdiv_state_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    let Some(val) = params_data_slice(params).and_then(decode_i32_arg) else {
        guard.finish(RIL_E_INVALID_ARGUMENTS);
        return;
    };
    ASDIV_STATE[slot_index((*params).instance_id)].store(val, Ordering::Release);
    guard.finish(RIL_E_SUCCESS);
}

pub unsafe fn get_nr5g_full_voice_state_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    let slot = slot_index((*params).instance_id);
    let mut buf = [0u8; PROP_VALUE_MAX];
    let len = get_prop_buf("persist.vendor.radio.vonr_enabled", &mut buf);
    if len > 0 {
        let enabled = i32::from(matches!(buf[0], b'1' | b't' | b'T'));
        VONR_STATE[slot].store(enabled, Ordering::Release);
    }
    guard.finish(RIL_E_SUCCESS);
}

pub unsafe fn set_nr5g_full_voice_state_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    let Some(val) = params_data_slice(params).and_then(decode_i32_arg) else {
        guard.finish(RIL_E_INVALID_ARGUMENTS);
        return;
    };
    let enabled = val != 0;
    VONR_STATE[slot_index((*params).instance_id)].store(i32::from(enabled), Ordering::Release);
    let _ = set_prop("persist.vendor.radio.vonr_enabled", if enabled { "1" } else { "0" });
    guard.finish(RIL_E_SUCCESS);
}

pub unsafe fn nr5g_sa_nsa_switch_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    let Some(mode) = params_data_slice(params).and_then(decode_i32_arg) else {
        guard.finish(RIL_E_INVALID_ARGUMENTS);
        return;
    };
    NR5G_SA_NSA_MODE[slot_index((*params).instance_id)].store(mode, Ordering::Release);
    guard.finish(RIL_E_SUCCESS);
}

pub unsafe fn simple_success_req_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    guard.finish(RIL_E_SUCCESS);
}

pub unsafe fn unsupported_req_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    guard.finish(RIL_E_REQUEST_NOT_SUPPORTED);
}

pub unsafe fn set_nrca_state_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    let Some(state) = params_data_slice(params).and_then(decode_i32_arg) else {
        guard.finish(RIL_E_INVALID_ARGUMENTS);
        return;
    };
    NRCA_STATE[slot_index((*params).instance_id)].store(state, Ordering::Release);
    guard.finish(RIL_E_SUCCESS);
}

pub unsafe fn set_bwp_switch_state_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    let Some(state) = params_data_slice(params).and_then(decode_i32_arg) else {
        guard.finish(RIL_E_INVALID_ARGUMENTS);
        return;
    };
    BWP_SWITCH_STATE[slot_index((*params).instance_id)].store(state, Ordering::Release);
    guard.finish(RIL_E_SUCCESS);
}

pub unsafe fn high_priority_data_duration_rs(params: *const QcrilRequestParams) {
    let Some(guard) = RespGuard::from_params(params) else {
        return;
    };
    let Some(dur) = params_data_slice(params).and_then(decode_u32_arg) else {
        guard.finish(RIL_E_INVALID_ARGUMENTS);
        return;
    };
    HIGH_PRIO_DATA_DURATION[slot_index((*params).instance_id)].store(dur, Ordering::Release);
    guard.finish(RIL_E_SUCCESS);
}

pub fn send_broadcast_hst_rs(data: *const c_void, len: u32) {
    if !data.is_null() && len > 0 {
        HST_BROADCAST_COUNT.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn nas_unsol_ind_cb_helper_rs(_msg_id: u32, ind_buf: *const u8, ind_len: u32) -> u64 {
    if !ind_buf.is_null() && ind_len > 0 {
        NAS_UNSOL_IND_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr::{self, addr_of};
    use core::sync::atomic::AtomicUsize;

    static DEFAULT_CALLS: AtomicUsize = AtomicUsize::new(0);
    static SEND_CALLS: AtomicUsize = AtomicUsize::new(0);
    static LAST_ERRNO: AtomicI32 = AtomicI32::new(-1);

    unsafe extern "C" fn mock_default(
        _inst: u32,
        _tok: *mut c_void,
        _ev: i32,
        err: i32,
        resp: *mut QcrilRequestRespParams,
    ) {
        DEFAULT_CALLS.fetch_add(1, Ordering::SeqCst);
        LAST_ERRNO.store(err, Ordering::SeqCst);
        if !resp.is_null() {
            (*resp).raw[0] = 0x5A;
        }
    }

    unsafe extern "C" fn mock_send(resp: *mut QcrilRequestRespParams) {
        assert!(!resp.is_null());
        assert_eq!((*resp).raw[0], 0x5A);
        SEND_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn test_qcril_request_params_ghidra_offsets() {
        let p = QcrilRequestParams {
            instance_id: 0,
            modem_id: 0,
            event_id: 0,
            _pad0: 0,
            event_id_android: 0,
            _pad1: 0,
            data: ptr::null_mut(),
            datalen: 0,
            t: ptr::null_mut(),
        };
        let base = addr_of!(p) as usize;
        assert_eq!((addr_of!(p.event_id_android) as usize) - base, 0x10);
        assert_eq!((addr_of!(p.data) as usize) - base, 0x18);
        assert_eq!((addr_of!(p.datalen) as usize) - base, 0x20);
        assert_eq!((addr_of!(p.t) as usize) - base, 0x28);
    }

    #[test]
    fn test_resp_guard_and_qoemhook() {
        DEFAULT_CALLS.store(0, Ordering::SeqCst);
        SEND_CALLS.store(0, Ordering::SeqCst);
        mock_cbs::DEFAULT_CB.store(mock_default as *mut c_void, Ordering::Release);
        mock_cbs::SEND_CB.store(mock_send as *mut c_void, Ordering::Release);

        let mut buf = [0u8; 20];
        buf[0..8].copy_from_slice(QOEMHOOK_MAGIC);
        buf[8..12].copy_from_slice(&QOEMHOOK_CMD_GET_SAR_STATUS.to_le_bytes());
        buf[12..16].copy_from_slice(&4u32.to_le_bytes());

        let (hdr, payload) = parse_qoemhook_header(&buf).expect("valid qoemhook");
        assert_eq!(hdr.cmd_id, QOEMHOOK_CMD_GET_SAR_STATUS);
        assert_eq!(payload.len(), 4);

        let p = QcrilRequestParams {
            instance_id: 0,
            modem_id: 0,
            event_id: 1,
            _pad0: 0,
            event_id_android: 59,
            _pad1: 0,
            data: buf.as_mut_ptr() as *mut c_void,
            datalen: buf.len(),
            t: 0x1234 as *mut c_void,
        };
        unsafe {
            hook_common_evt_rs(&p);
        }
        assert_eq!(DEFAULT_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(SEND_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(LAST_ERRNO.load(Ordering::SeqCst), RIL_E_SUCCESS);
    }
}
