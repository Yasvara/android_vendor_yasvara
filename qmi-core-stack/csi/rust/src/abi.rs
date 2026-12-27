// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact C ABI types, constants, and vtables for `vendor/lib64/libqmi_csi.so`.

use core::ffi::c_void;
use core::mem;

use crate::neon;

// ============================================================================
// `qmi_csi_error` (int32_t)
// ============================================================================

pub type QmiCsiError = i32;

pub const QMI_CSI_NO_ERR: QmiCsiError = 0;
pub const QMI_CSI_CONN_REFUSED: QmiCsiError = 1;
pub const QMI_CSI_CONN_BUSY: QmiCsiError = 2;
pub const QMI_CSI_INVALID_HANDLE: QmiCsiError = 3;
pub const QMI_CSI_INVALID_ARGS: QmiCsiError = 4;
pub const QMI_CSI_ENCODE_ERROR: QmiCsiError = 5;
pub const QMI_CSI_DECODE_ERROR: QmiCsiError = 6;
pub const QMI_CSI_NO_MEM: QmiCsiError = 7;
pub const QMI_CSI_INTERNAL_ERR: QmiCsiError = 8;

// ============================================================================
// `qmi_csi_cb_error` (int32_t)
// ============================================================================

pub type QmiCsiCbError = i32;

pub const QMI_CSI_CB_NO_ERR: QmiCsiCbError = 0;
pub const QMI_CSI_CB_CONN_REFUSED: QmiCsiCbError = 1;
pub const QMI_CSI_CB_NO_MEM: QmiCsiCbError = 2;
pub const QMI_CSI_CB_INTERNAL_ERR: QmiCsiCbError = 3;
pub const QMI_CSI_CB_UNSUPPORTED_ERR: QmiCsiCbError = 4;
pub const QMI_CSI_CB_REQ_HANDLED: QmiCsiCbError = 5;

// ============================================================================
// QMI Wire Error Codes (`qmi_error_type_v01`) & Translation Table
// ============================================================================

pub const QMI_RESULT_FAILURE_V01: u16 = 1;

pub const QMI_ERR_NONE_V01: u16 = 0;
pub const QMI_ERR_MALFORMED_MSG_V01: u16 = 1;
pub const QMI_ERR_NO_MEMORY_V01: u16 = 2;
pub const QMI_ERR_INTERNAL_V01: u16 = 3;
pub const QMI_ERR_CLIENT_IDS_EXHAUSTED_V01: u16 = 5;
pub const QMI_ERR_ENCODING_V01: u16 = 58; // 0x003a
pub const QMI_ERR_NOT_SUPPORTED_V01: u16 = 94; // 0x005e

const QMI_CSI_ERR_TRANSLATE_TABLE: [u16; 7] = [
    QMI_ERR_CLIENT_IDS_EXHAUSTED_V01, // 1: CONN_REFUSED
    QMI_ERR_INTERNAL_V01,             // 2: CONN_BUSY
    QMI_ERR_INTERNAL_V01,             // 3: INVALID_HANDLE
    QMI_ERR_INTERNAL_V01,             // 4: INVALID_ARGS
    QMI_ERR_ENCODING_V01,             // 5: ENCODE_ERROR
    QMI_ERR_ENCODING_V01,             // 6: DECODE_ERROR
    QMI_ERR_NO_MEMORY_V01,            // 7: NO_MEM
];

/// Exact Ghidra-verified `qmi_csi_err_translate` (`0x5710`).
#[inline]
pub const fn qmi_csi_err_translate(err: QmiCsiError) -> u16 {
    if err >= 1 && err <= 7 {
        QMI_CSI_ERR_TRANSLATE_TABLE[(err - 1) as usize]
    } else {
        QMI_ERR_INTERNAL_V01
    }
}

// ============================================================================
// Opaque Handles & Constants
// ============================================================================

pub type QmiCsiServiceHandle = *mut c_void;
pub type QmiClientHandle = *mut c_void;
pub type QmiReqHandle = *mut c_void;
pub type QmiIdlServiceObjectType = *mut c_void;

pub const MAX_ADDR_LEN: usize = 16;
pub const MAX_XPORTS: usize = 10;
pub const DEFAULT_RATE_LIMITED_QUEUE_SIZE: u32 = 30;
pub const INLINE_TXN_POOL_SIZE: usize = 5;

pub const QMI_CSI_OPTIONS_INSTANCE_ID_VALID: u32 = 1 << 0;
pub const QMI_CSI_OPTIONS_MAX_OUTSTANDING_INDS_VALID: u32 = 1 << 1;
pub const QMI_CSI_OPTIONS_SCOPE_VALID: u32 = 1 << 2;
pub const QMI_CSI_OPTIONS_RAW_REQUEST_VALID: u32 = 1 << 3;
pub const QMI_CSI_OPTIONS_PRE_REQUEST_VALID: u32 = 1 << 4;
pub const QMI_CSI_OPTIONS_RESUME_VALID: u32 = 1 << 5;
pub const QMI_CSI_OPTIONS_LOG_MSG_CB_VALID: u32 = 1 << 7;

// ============================================================================
// Public Callback Typedefs
// ============================================================================

pub type QmiCsiConnectCb = unsafe extern "C" fn(
    client_handle: QmiClientHandle,
    service_cookie: *mut c_void,
    connection_handle: *mut *mut c_void,
) -> QmiCsiCbError;

pub type QmiCsiDisconnectCb =
    unsafe extern "C" fn(connection_handle: *mut c_void, service_cookie: *mut c_void);

pub type QmiCsiProcessReqCb = unsafe extern "C" fn(
    connection_handle: *mut c_void,
    req_handle: QmiReqHandle,
    msg_id: u32,
    req_c_struct: *mut c_void,
    req_c_struct_len: u32,
    service_cookie: *mut c_void,
) -> QmiCsiCbError;

pub type QmiCsiResumeIndCb = unsafe extern "C" fn(
    client_handle: QmiClientHandle,
    connection_handle: *mut c_void,
    service_cookie: *mut c_void,
);

pub type QmiCsiLogMsgCb = unsafe extern "C" fn(
    service_obj: QmiIdlServiceObjectType,
    msg_type: i32,
    msg_id: u32,
    raw_msg: *const c_void,
    raw_msg_len: u32,
    txn_id: u32,
);

// ============================================================================
// `qmi_csi_os_params` (136 bytes = 0x88, align 8)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QmiCsiOsParams {
    /// 1024-bit POSIX `fd_set` (128 bytes).
    pub fds: [u64; 16],
    /// Highest FD currently set in `fds` (NOT `fd + 1`!).
    pub max_fd: i32,
    pub _pad: i32,
}

const _: () = assert!(mem::size_of::<QmiCsiOsParams>() == 136);

impl Default for QmiCsiOsParams {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl QmiCsiOsParams {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            fds: [0u64; 16],
            max_fd: 0,
            _pad: 0,
        }
    }

    #[inline]
    pub fn reset(&mut self) {
        neon::zero_os_params_fds(&mut self.fds);
        self.max_fd = 0;
    }

    #[inline]
    pub fn fd_set(&mut self, fd: i32) {
        if (0..1024).contains(&fd) {
            let idx = (fd as usize) >> 6;
            let bit = (fd as usize) & 63;
            self.fds[idx] |= 1u64 << bit;
            if self.max_fd <= fd {
                self.max_fd = fd;
            }
        }
    }

    #[inline]
    pub fn fd_isset(&self, fd: i32) -> bool {
        if !(0..1024).contains(&fd) {
            return false;
        }
        let idx = (fd as usize) >> 6;
        let bit = (fd as usize) & 63;
        (self.fds[idx] & (1u64 << bit)) != 0
    }
}

// ============================================================================
// `qmi_csi_options` (56 bytes = 0x38, align 8)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
pub struct QmiCsiOptions {
    pub options_set: u32,
    pub instance_id: u32,
    pub max_outstanding_inds: u32,
    pub _pad: u32,
    pub scope: u64,
    pub raw_request_cb: Option<QmiCsiProcessReqCb>,
    pub pre_request_cb: Option<QmiCsiProcessReqCb>,
    pub resume_ind_cb: Option<QmiCsiResumeIndCb>,
    pub log_msg_cb: Option<QmiCsiLogMsgCb>,
}

const _: () = assert!(mem::size_of::<QmiCsiOptions>() == 56);

impl Default for QmiCsiOptions {
    fn default() -> Self {
        Self {
            options_set: 0,
            instance_id: 0,
            max_outstanding_inds: 0,
            _pad: 0,
            scope: 0,
            raw_request_cb: None,
            pre_request_cb: None,
            resume_ind_cb: None,
            log_msg_cb: None,
        }
    }
}

// ============================================================================
// `qmi_csi_xport_options_type` (4 bytes) & `qmi_csi_xport_ops_type` (72 bytes)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QmiCsiXportOptions {
    pub rate_limited_queue_size: u32,
}

const _: () = assert!(mem::size_of::<QmiCsiXportOptions>() == 4);

pub type XportOpenLegacyFn = unsafe extern "C" fn(
    xport_data: *mut c_void,
    xport: *mut QmiCsiXport,
    max_rx_len: u32,
    os_params: *mut QmiCsiOsParams,
) -> *mut c_void;

pub type XportRegFn =
    unsafe extern "C" fn(handle: *mut c_void, service_id: u32, version: u32) -> QmiCsiError;

pub type XportUnregFn =
    unsafe extern "C" fn(handle: *mut c_void, service_id: u32, version: u32) -> QmiCsiError;

pub type XportSendLegacyFn = unsafe extern "C" fn(
    handle: *mut c_void,
    addr: *mut c_void,
    msg: *mut u8,
    msg_len: u32,
    client_data: *mut *mut c_void,
) -> QmiCsiError;

pub type XportHandleEventFn =
    unsafe extern "C" fn(handle: *mut c_void, os_params: *mut QmiCsiOsParams);

pub type XportCloseFn = unsafe extern "C" fn(handle: *mut c_void);

pub type XportAddrLenFn = unsafe extern "C" fn() -> u32;

pub type XportOpenFn = unsafe extern "C" fn(
    xport_data: *mut c_void,
    xport: *mut QmiCsiXport,
    max_rx_len: u32,
    os_params: *mut QmiCsiOsParams,
    options: *mut QmiCsiXportOptions,
) -> *mut c_void;

pub type XportSendFn = unsafe extern "C" fn(
    handle: *mut c_void,
    addr: *mut c_void,
    msg: *mut u8,
    msg_len: u32,
    flags: u32,
    client_data: *mut *mut c_void,
) -> QmiCsiError;

/// Exact 72-byte Qualcomm `qmi_csi_xport_ops_type` vtable.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct QmiCsiXportOps {
    pub open_legacy: Option<XportOpenLegacyFn>,
    pub reg: Option<XportRegFn>,
    pub unreg: Option<XportUnregFn>,
    pub send_legacy: Option<XportSendLegacyFn>,
    pub handle_event: Option<XportHandleEventFn>,
    pub close: Option<XportCloseFn>,
    pub addr_len: Option<XportAddrLenFn>,
    pub open: Option<XportOpenFn>,
    pub send: Option<XportSendFn>,
}

const _: () = assert!(mem::size_of::<QmiCsiXportOps>() == 72);

/// Exact 32-byte `qmi_csi_xport_type` passed to transport `open` and back to `qmi_csi_xport_*`.
#[repr(C)]
pub struct QmiCsiXport {
    pub ops: *mut QmiCsiXportOps,
    pub addr_len: u32,
    pub _pad: u32,
    pub handle: *mut c_void,
    pub service: *mut c_void,
}

const _: () = assert!(mem::size_of::<QmiCsiXport>() == 32);
