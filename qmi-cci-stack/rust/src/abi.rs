//! Ghidra-verified ABI types, error codes, and callback signatures for `libqmi_cci.so`.

use core::ffi::c_void;

pub const QMI_NO_ERR: i32 = 0;
pub const QMI_INTERNAL_ERR: i32 = -1;
pub const QMI_SERVICE_ERR: i32 = -2;
pub const QMI_TIMEOUT_ERR: i32 = -3;
pub const QMI_EXTENDED_ERR: i32 = -4;
pub const QMI_PORT_NOT_OPEN_ERR: i32 = -5;
pub const QMI_MEMCOPY_ERROR: i32 = -13;
pub const QMI_INVALID_TXN: i32 = -14;
pub const QMI_CLIENT_ALLOC_FAILURE: i32 = -15;
pub const QMI_CLIENT_TRANSPORT_ERR: i32 = -16;
pub const QMI_CLIENT_PARAM_ERR: i32 = -17;
pub const QMI_CLIENT_INVALID_CLNT: i32 = -18;
pub const QMI_CLIENT_FW_NOT_UP: i32 = -19;
pub const QMI_CLIENT_INVALID_SIG: i32 = -20;
pub const QMI_XPORT_BUSY_ERR: i32 = -21;

pub const QMI_CLIENT_INSTANCE_ANY: u32 = 0xFFFF;
pub const QMI_CLIENT_SERVICE_COUNT_INC: i32 = 0;
pub const QMI_CLIENT_SERVICE_COUNT_DEC: i32 = 1;

pub type QmiClientErrorType = i32;
pub type QmiServiceInstance = u32;
pub type QmiClientType = *mut c_void;
pub type QmiTxnHandle = *mut c_void;
pub type QmiIdlServiceObjectType = *mut c_void;

pub type QmiClientIndCb = Option<
    unsafe extern "C" fn(
        user_handle: QmiClientType,
        msg_id: u32,
        ind_buf: *mut c_void,
        ind_buf_len: u32,
        ind_cb_data: *mut c_void,
    ),
>;

pub type QmiClientRecvRawMsgAsyncCb = Option<
    unsafe extern "C" fn(
        user_handle: QmiClientType,
        msg_id: u32,
        resp_buf: *mut c_void,
        resp_buf_len: u32,
        resp_cb_data: *mut c_void,
        transp_err: QmiClientErrorType,
    ),
>;

pub type QmiClientRecvMsgAsyncCb = Option<
    unsafe extern "C" fn(
        user_handle: QmiClientType,
        msg_id: u32,
        resp_c_struct: *mut c_void,
        resp_c_struct_len: u32,
        resp_cb_data: *mut c_void,
        transp_err: QmiClientErrorType,
    ),
>;

pub type QmiClientErrorCb = Option<
    unsafe extern "C" fn(
        user_handle: QmiClientType,
        error: QmiClientErrorType,
        err_cb_data: *mut c_void,
    ),
>;

pub type QmiClientNotifyCb = Option<
    unsafe extern "C" fn(
        user_handle: QmiClientType,
        service_obj: QmiIdlServiceObjectType,
        service_event: i32,
        notify_cb_data: *mut c_void,
    ),
>;

pub type QmiClientReleaseCb = Option<unsafe extern "C" fn(cb_data: *mut c_void)>;

pub type QmiClientLogCb = Option<
    unsafe extern "C" fn(
        user_handle: QmiClientType,
        msg_type: i32,
        msg_id: u32,
        txn_id: u32,
        raw_msg: *const c_void,
        raw_msg_len: u32,
        status: i32,
        cookie: *mut c_void,
    ),
>;

/// Ghidra-verified `qmi_service_info` (EXACT 20 bytes, align 1).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QmiServiceInfo {
    pub xport: u8,
    pub version: u8,
    pub instance: u8,
    pub reserved: u8,
    /// For QRTR: LE u32 at `[0..4]=service`, `[4..8]=instance`, `[8..12]=node`, `[12..16]=port`.
    pub addr: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<QmiServiceInfo>() == 20);
const _: () = assert!(core::mem::align_of::<QmiServiceInfo>() == 1);

impl QmiServiceInfo {
    #[inline]
    pub const fn from_qrtr(
        xport: u8,
        service: u32,
        instance: u32,
        node: u32,
        port: u32,
    ) -> Self {
        let s = service.to_le_bytes();
        let i = instance.to_le_bytes();
        let n = node.to_le_bytes();
        let p = port.to_le_bytes();
        Self {
            xport,
            version: (instance & 0xFF) as u8,
            instance: ((instance >> 8) & 0xFF) as u8,
            reserved: 0,
            addr: [
                s[0], s[1], s[2], s[3],
                i[0], i[1], i[2], i[3],
                n[0], n[1], n[2], n[3],
                p[0], p[1], p[2], p[3],
            ],
        }
    }

    #[inline]
    pub const fn qrtr_service(&self) -> u32 {
        u32::from_le_bytes([self.addr[0], self.addr[1], self.addr[2], self.addr[3]])
    }

    #[inline]
    pub const fn qrtr_instance(&self) -> u32 {
        u32::from_le_bytes([self.addr[4], self.addr[5], self.addr[6], self.addr[7]])
    }

    #[inline]
    pub const fn qrtr_node(&self) -> u32 {
        u32::from_le_bytes([self.addr[8], self.addr[9], self.addr[10], self.addr[11]])
    }

    #[inline]
    pub const fn qrtr_port(&self) -> u32 {
        u32::from_le_bytes([self.addr[12], self.addr[13], self.addr[14], self.addr[15]])
    }
}

/// Ghidra-verified `qmi_cci_os_signal_type` (EXACT 112 bytes / `0x70`, align 4).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QmiCciOsSignal {
    pub sig_set: u32,
    pub timed_out: u32,
    pub clock: i32,
    pub cond_storage: [u8; 48],
    pub _pad: [u8; 12],
    pub mutex_storage: [u8; 40],
}

const _: () = assert!(core::mem::size_of::<QmiCciOsSignal>() == 112);
const _: () = assert!(core::mem::align_of::<QmiCciOsSignal>() == 4);

impl QmiCciOsSignal {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            sig_set: 0,
            timed_out: 0,
            clock: 0,
            cond_storage: [0u8; 48],
            _pad: [0u8; 12],
            mutex_storage: [0u8; 40],
        }
    }
}

impl Default for QmiCciOsSignal {
    #[inline]
    fn default() -> Self {
        Self::zeroed()
    }
}
