// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Subsystem 3: SecureChannel (ssgsca QMI CCI 0x42b <-> QTEE tzsc TA).
//
// Implements 1:1 wire & ABI parity with Qualcomm SecureChannel inside ssgtzd:
// - Exact QMI IDL v1.1 service object for ssgsca (service_id = 0x42b / 1067, max_msg_len = 1029)
// - GetAppObjectOfLoadedTA("tzsc") via CAppClient (0x97 = 151)
// - TzComm + ISC_Proxy_Handler callback (op=0, counts=0x0001, <=1024B) -> ModemChannel
// - ModemComm + QMI CCI client (qmi_client_init_instance, qmi_client_send_msg_sync,
//   qmi_client_message_decode, modemIndicationCB) -> TzChannel
// - TzChannelMainStart sending 0x410-byte TzScMsg to tzsc TA (op=0, counts=0x0001)

#![allow(dead_code, non_camel_case_types, non_snake_case)]

use crate::ssgtzd::mink_types::*;
use crate::{logi, logw};
use libc::{c_int, c_uint, c_void};
use std::collections::VecDeque;
use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;
use yasvara_qtee_neon::neon_zeroize;

const TAG_SC: &CStr = c"ssgtzd_sc";

// ============================================================================
// 1. QMI IDL & CCI FFI Structures (1:1 Binary Parity with ssgsca v01)
// ============================================================================

#[repr(C)]
pub struct QmiIdlTypeTableEntry {
    pub c_struct_sz: u16,
    pub p_encoded_type_data: *const u8,
}
unsafe impl Sync for QmiIdlTypeTableEntry {}

#[repr(C)]
pub struct QmiIdlMessageTableEntry {
    pub c_struct_sz: u16,
    pub p_encoded_message_data: *const u8,
}
unsafe impl Sync for QmiIdlMessageTableEntry {}

#[repr(C)]
pub struct QmiIdlTypeTableObject {
    pub n_types: u16,
    pub n_msgs: u16,
    pub n_referenced_tables: u8,
    pub p_types: *const QmiIdlTypeTableEntry,
    pub p_messages: *const QmiIdlMessageTableEntry,
    pub p_referenced_tables: *const *const QmiIdlTypeTableObject,
    pub p_ranges: *const c_void,
}
unsafe impl Send for QmiIdlTypeTableObject {}
unsafe impl Sync for QmiIdlTypeTableObject {}

#[repr(C)]
pub struct QmiIdlServiceMessageTableEntry {
    pub message_id: u16,
    pub message_table_message_id: u16,
    pub max_msg_len: u32,
}
unsafe impl Send for QmiIdlServiceMessageTableEntry {}
unsafe impl Sync for QmiIdlServiceMessageTableEntry {}

#[repr(C)]
pub struct QmiIdlServiceObject {
    pub library_version: u32,
    pub idl_version: u32,
    pub service_id: u32,
    pub max_msg_len: u32,
    pub n_msgs: [u16; 3], // [REQ, RESP, IND]
    pub msgid_to_msg: [*const QmiIdlServiceMessageTableEntry; 3],
    pub p_type_table: *const QmiIdlTypeTableObject,
    pub idl_minor_version: u32,
    pub parent_service_obj: *const QmiIdlServiceObject,
}
unsafe impl Send for QmiIdlServiceObject {}
unsafe impl Sync for QmiIdlServiceObject {}

// Exact ssgsca (0x42b) QMI IDL encoding tables extracted from stock ssgtzd
static SSGSCA_ENC_MSG0_REQ: [u8; 6] = [0x81, 0x70, 0x04, 0x00, 0x04, 0x04];
static SSGSCA_ENC_MSG1_RESP: [u8; 5] = [0x82, 0x07, 0x00, 0x00, 0x01];
static SSGSCA_ENC_MSG2_IND: [u8; 6] = [0x81, 0x70, 0x04, 0x00, 0x04, 0x04];

static SSGSCA_MSG_TABLE: [QmiIdlMessageTableEntry; 3] = [
    QmiIdlMessageTableEntry {
        c_struct_sz: 1028,
        p_encoded_message_data: SSGSCA_ENC_MSG0_REQ.as_ptr(),
    },
    QmiIdlMessageTableEntry {
        c_struct_sz: 8,
        p_encoded_message_data: SSGSCA_ENC_MSG1_RESP.as_ptr(),
    },
    QmiIdlMessageTableEntry {
        c_struct_sz: 1028,
        p_encoded_message_data: SSGSCA_ENC_MSG2_IND.as_ptr(),
    },
];

static SSGSCA_SVC_REQ_TABLE: [QmiIdlServiceMessageTableEntry; 1] = [QmiIdlServiceMessageTableEntry {
    message_id: 0x0001,
    message_table_message_id: 0,
    max_msg_len: 1029,
}];

static SSGSCA_SVC_RESP_TABLE: [QmiIdlServiceMessageTableEntry; 1] =
    [QmiIdlServiceMessageTableEntry {
        message_id: 0x0001,
        message_table_message_id: 1,
        max_msg_len: 7,
    }];

static SSGSCA_SVC_IND_TABLE: [QmiIdlServiceMessageTableEntry; 1] = [QmiIdlServiceMessageTableEntry {
    message_id: 0x0002,
    message_table_message_id: 2,
    max_msg_len: 1029,
}];

#[repr(C)]
struct QmiIdlRefTableHolder([*const QmiIdlTypeTableObject; 1]);
unsafe impl Send for QmiIdlRefTableHolder {}
unsafe impl Sync for QmiIdlRefTableHolder {}

extern "C" {
    pub static common_qmi_idl_type_table_object_v01: QmiIdlTypeTableObject;

    fn qmi_client_init_instance(
        service_obj: *const QmiIdlServiceObject,
        instance_id: u32,
        ind_cb: Option<QmiClientIndCb>,
        ind_cb_data: *mut c_void,
        os_params: *mut c_void,
        timeout: u32,
        user_handle: *mut *mut c_void,
    ) -> c_int;

    fn qmi_client_register_error_cb(
        user_handle: *mut c_void,
        err_cb: Option<QmiClientErrCb>,
        err_cb_data: *mut c_void,
    ) -> c_int;

    fn qmi_client_send_msg_sync(
        user_handle: *mut c_void,
        msg_id: c_uint,
        req_c_struct: *mut c_void,
        req_c_struct_len: c_uint,
        resp_c_struct: *mut c_void,
        resp_c_struct_len: c_uint,
        timeout_msecs: c_uint,
    ) -> c_int;

    fn qmi_client_message_decode(
        user_handle: *mut c_void,
        resp_ind: c_int,
        message_id: c_uint,
        p_src: *const c_void,
        src_len: c_uint,
        p_dst: *mut c_void,
        dst_len: c_uint,
    ) -> c_int;

    fn qmi_client_release(user_handle: *mut c_void) -> c_int;
}

type QmiClientIndCb = unsafe extern "C" fn(
    user_handle: *mut c_void,
    msg_id: c_uint,
    ind_buf: *mut c_void,
    ind_buf_len: c_uint,
    ind_cb_data: *mut c_void,
);

type QmiClientErrCb =
    unsafe extern "C" fn(user_handle: *mut c_void, error: c_int, err_cb_data: *mut c_void);

static SSGSCA_REF_TABLES: OnceLock<QmiIdlRefTableHolder> = OnceLock::new();
static SSGSCA_TYPE_TABLE: OnceLock<QmiIdlTypeTableObject> = OnceLock::new();
static SSGSCA_SERVICE_OBJ: OnceLock<QmiIdlServiceObject> = OnceLock::new();

fn get_ssgsca_service_object() -> *const QmiIdlServiceObject {
    let refs = SSGSCA_REF_TABLES.get_or_init(|| {
        QmiIdlRefTableHolder([unsafe {
            &common_qmi_idl_type_table_object_v01 as *const QmiIdlTypeTableObject
        }])
    });
    let tt = SSGSCA_TYPE_TABLE.get_or_init(|| QmiIdlTypeTableObject {
        n_types: 0,
        n_msgs: 3,
        n_referenced_tables: 1,
        p_types: core::ptr::null(),
        p_messages: SSGSCA_MSG_TABLE.as_ptr(),
        p_referenced_tables: refs.0.as_ptr(),
        p_ranges: core::ptr::null(),
    });
    let svc = SSGSCA_SERVICE_OBJ.get_or_init(|| QmiIdlServiceObject {
        library_version: 6,
        idl_version: 1,
        service_id: 0x042B, // 1067
        max_msg_len: 1029,
        n_msgs: [1, 1, 1],
        msgid_to_msg: [
            SSGSCA_SVC_REQ_TABLE.as_ptr(),
            SSGSCA_SVC_RESP_TABLE.as_ptr(),
            SSGSCA_SVC_IND_TABLE.as_ptr(),
        ],
        p_type_table: tt as *const QmiIdlTypeTableObject,
        idl_minor_version: 1,
        parent_service_obj: core::ptr::null(),
    });
    svc as *const QmiIdlServiceObject
}

// ============================================================================
// 2. Wire Structs (1028B ssgsca req/ind, 8B resp, 1040B TzScMsg)
// ============================================================================

#[repr(C)]
struct SsgscaDataMsg {
    data_len: u32,
    data: [u8; 1024],
}

#[repr(C)]
struct QmiResponseTypeV01 {
    result: i32,
    error: i32,
}

#[repr(C)]
struct TzScMsg {
    cmd: u32,
    client_id_le: [u8; 8],
    payload_len: u32,
    payload: [u8; 1024],
}

// Compile-time ABI size assertions
const _: () = assert!(core::mem::size_of::<SsgscaDataMsg>() == 1028);
const _: () = assert!(core::mem::size_of::<QmiResponseTypeV01>() == 8);
const _: () = assert!(core::mem::size_of::<TzScMsg>() == 0x410);

// ============================================================================
// 3. Thread-Safe Message Queues & Channels
// ============================================================================

struct ScMsg {
    cmd: u32,
    client_id: u64,
    payload: Vec<u8>,
}

struct MsgQueue {
    inner: Mutex<VecDeque<ScMsg>>,
    cv: Condvar,
}

impl MsgQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
        }
    }

    fn push(&self, msg: ScMsg) {
        let mut q = self.inner.lock().unwrap();
        if q.len() < 128 {
            q.push_back(msg);
            self.cv.notify_one();
        } else {
            logw!(TAG_SC, "SecureChannel queue full, dropping packet");
        }
    }

    fn pop_blocking(&self) -> ScMsg {
        let mut q = self.inner.lock().unwrap();
        loop {
            if let Some(m) = q.pop_front() {
                return m;
            }
            q = self.cv.wait(q).unwrap();
        }
    }
}

struct SecureChannelState {
    to_tz: MsgQueue,
    to_modem: MsgQueue,
    modem_disconnected: AtomicBool,
}

static SC_STATE: OnceLock<Arc<SecureChannelState>> = OnceLock::new();

fn sc_state() -> Arc<SecureChannelState> {
    Arc::clone(SC_STATE.get_or_init(|| {
        Arc::new(SecureChannelState {
            to_tz: MsgQueue::new(),
            to_modem: MsgQueue::new(),
            modem_disconnected: AtomicBool::new(false),
        })
    }))
}

// ============================================================================
// 4. ISC_Proxy_Handler (Callback passed to tzsc TA -> forwards to ModemChannel)
// ============================================================================

struct ScProxyHandler {
    refs: AtomicI32,
    state: Arc<SecureChannelState>,
}

unsafe extern "C" fn sc_proxy_handler_invoke(
    h: ObjectCxt,
    op: ObjectOp,
    args: *mut ObjectArg,
    counts: ObjectCounts,
) -> i32 {
    if h.is_null() {
        return OBJECT_ERROR_BADOBJ;
    }
    let me = &*(h as *const ScProxyHandler);
    let method = op & OBJECT_OP_METHOD_MASK;
    match method {
        OBJECT_OP_RETAIN => {
            me.refs.fetch_add(1, Ordering::AcqRel);
            OBJECT_OK
        }
        OBJECT_OP_RELEASE => {
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                drop(Box::from_raw(h as *mut ScProxyHandler));
            }
            OBJECT_OK
        }
        // op=0: sendToModem (counts=0x0001, BI[0] <= 1024B)
        0 => {
            if counts != object_counts_pack(1, 0, 0, 0) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bi = &(*args.add(0)).bi;
            if bi.ptr.is_null() || bi.size == 0 || bi.size > 1024 {
                return OBJECT_ERROR_SIZE_IN;
            }
            let slice = core::slice::from_raw_parts(bi.ptr as *const u8, bi.size);
            me.state.to_modem.push(ScMsg {
                cmd: 0,
                client_id: 0,
                payload: slice.to_vec(),
            });
            OBJECT_OK
        }
        _ => OBJECT_ERROR_INVALID,
    }
}

fn sc_proxy_handler_new(state: Arc<SecureChannelState>) -> Object {
    let inner = Box::new(ScProxyHandler {
        refs: AtomicI32::new(1),
        state,
    });
    Object {
        invoke: Some(sc_proxy_handler_invoke),
        context: Box::into_raw(inner) as ObjectCxt,
    }
}

/// GetAppObjectOfLoadedTA("tzsc"): ClientEnv -> open(0x97 = CAppClient) -> op=0 ("tzsc").
fn get_tzsc_app_object() -> Result<Object, i32> {
    let env = get_client_env()?;
    let app_client = unsafe { opener_open(env, CAPP_CLIENT_UID) };
    unsafe {
        env.release();
    }
    let app_client = app_client?;
    let mut args = [ObjectArg::from_bi(b"tzsc"), ObjectArg::null_o()];
    let err = unsafe { app_client.invoke(0, args.as_mut_ptr(), object_counts_pack(1, 0, 0, 1)) };
    unsafe {
        app_client.release();
    }
    if err == OBJECT_OK && !unsafe { args[1].o }.is_null() {
        Ok(unsafe { args[1].o })
    } else {
        Err(if err == OBJECT_OK { OBJECT_ERROR } else { err })
    }
}

// ============================================================================
// 5. ModemComm (QMI CCI ssgsca 0x42b Client) & TzChannel Thread
// ============================================================================

unsafe extern "C" fn modem_ind_cb(
    user_handle: *mut c_void,
    msg_id: c_uint,
    ind_buf: *mut c_void,
    ind_buf_len: c_uint,
    _ind_cb_data: *mut c_void,
) {
    if msg_id != 0x0002 || ind_buf.is_null() || ind_buf_len == 0 {
        return;
    }
    let mut decoded = SsgscaDataMsg {
        data_len: 0,
        data: [0u8; 1024],
    };
    // QMI_IDL_INDICATION = 2
    let rc = qmi_client_message_decode(
        user_handle,
        2,
        0x0002,
        ind_buf,
        ind_buf_len,
        &mut decoded as *mut SsgscaDataMsg as *mut c_void,
        core::mem::size_of::<SsgscaDataMsg>() as c_uint,
    );
    if rc != 0 {
        logw!(TAG_SC, "ssgsca ind decode failed: {}", rc);
        return;
    }
    let len = (decoded.data_len as usize).min(1024);
    if len > 0 {
        sc_state().to_tz.push(ScMsg {
            cmd: 0,
            client_id: 0,
            payload: decoded.data[..len].to_vec(),
        });
    }
    neon_zeroize(&mut decoded.data);
}

unsafe extern "C" fn modem_err_cb(
    _user_handle: *mut c_void,
    error: c_int,
    _err_cb_data: *mut c_void,
) {
    logw!(TAG_SC, "ssgsca QMI modem error callback: {}", error);
    sc_state().modem_disconnected.store(true, Ordering::Release);
}

fn tz_channel_thread(state: Arc<SecureChannelState>) {
    let mut tzsc_app = Object::NULL;
    let proxy_cb = sc_proxy_handler_new(Arc::clone(&state));

    // Connect to tzsc TA with 5 retries (1s backoff)
    for attempt in 1..=5 {
        match get_tzsc_app_object() {
            Ok(app) => {
                let mut reg_args = [ObjectArg::from_o(proxy_cb)];
                let err = unsafe {
                    app.invoke(1, reg_args.as_mut_ptr(), object_counts_pack(0, 0, 1, 0))
                };
                if err == OBJECT_OK {
                    tzsc_app = app;
                    logi!(TAG_SC, "TzComm connected to tzsc TA (attempt {})", attempt);
                    break;
                }
                logw!(TAG_SC, "tzsc register callback failed: {}", err);
                unsafe {
                    app.release();
                }
            }
            Err(e) => {
                logw!(TAG_SC, "GetAppObjectOfLoadedTA(tzsc) attempt {} failed: {}", attempt, e);
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }

    if tzsc_app.is_null() {
        logw!(TAG_SC, "tzsc TA unavailable; TzChannel exiting cleanly");
        unsafe {
            proxy_cb.release();
        }
        return;
    }

    // Main loop: forward Modem -> tzsc TA (0x410-byte TzScMsg via op=0, counts=0x0001)
    loop {
        let mut msg = state.to_tz.pop_blocking();
        let mut wire = TzScMsg {
            cmd: msg.cmd,
            client_id_le: msg.client_id.to_le_bytes(),
            payload_len: msg.payload.len().min(1024) as u32,
            payload: [0u8; 1024],
        };
        let n = wire.payload_len as usize;
        wire.payload[..n].copy_from_slice(&msg.payload[..n]);
        neon_zeroize(&mut msg.payload);

        let wire_bytes = unsafe {
            core::slice::from_raw_parts(
                &wire as *const TzScMsg as *const u8,
                core::mem::size_of::<TzScMsg>(),
            )
        };
        let mut args = [ObjectArg::from_bi(wire_bytes)];
        for retry in 0..3 {
            let err =
                unsafe { tzsc_app.invoke(0, args.as_mut_ptr(), object_counts_pack(1, 0, 0, 0)) };
            if err == OBJECT_OK {
                break;
            }
            if err == OBJECT_ERROR_BUSY && retry < 2 {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            logw!(TAG_SC, "tzsc op=0 invoke failed: {}", err);
            break;
        }
        neon_zeroize(&mut wire.payload);
    }
}

fn modem_channel_thread(state: Arc<SecureChannelState>) {
    let svc_obj = get_ssgsca_service_object();
    let mut handle: *mut c_void = core::ptr::null_mut();

    loop {
        // Connect/reconnect to ssgsca QMI service on modem
        if handle.is_null() || state.modem_disconnected.swap(false, Ordering::AcqRel) {
            if !handle.is_null() {
                unsafe {
                    let _ = qmi_client_release(handle);
                }
                handle = core::ptr::null_mut();
            }
            let rc = unsafe {
                qmi_client_init_instance(
                    svc_obj,
                    0xFFFF, // QMI_CLIENT_INSTANCE_ANY
                    Some(modem_ind_cb),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    5000,
                    &mut handle,
                )
            };
            if rc != 0 || handle.is_null() {
                // Modem ssgsca service may not be up yet; retry politely
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
            unsafe {
                let _ = qmi_client_register_error_cb(handle, Some(modem_err_cb), core::ptr::null_mut());
            }
            logi!(TAG_SC, "ModemComm connected to QMI ssgsca (0x42b)");
        }

        let mut msg = state.to_modem.pop_blocking();
        let mut req = SsgscaDataMsg {
            data_len: msg.payload.len().min(1024) as u32,
            data: [0u8; 1024],
        };
        let n = req.data_len as usize;
        req.data[..n].copy_from_slice(&msg.payload[..n]);
        neon_zeroize(&mut msg.payload);

        let mut resp = QmiResponseTypeV01 {
            result: 0,
            error: 0,
        };
        let rc = unsafe {
            qmi_client_send_msg_sync(
                handle,
                0x0001,
                &mut req as *mut SsgscaDataMsg as *mut c_void,
                core::mem::size_of::<SsgscaDataMsg>() as c_uint,
                &mut resp as *mut QmiResponseTypeV01 as *mut c_void,
                core::mem::size_of::<QmiResponseTypeV01>() as c_uint,
                5000,
            )
        };
        neon_zeroize(&mut req.data);
        if rc != 0 {
            logw!(TAG_SC, "ssgsca send_msg_sync failed: {} (resp={}/{})", rc, resp.result, resp.error);
            state.modem_disconnected.store(true, Ordering::Release);
        }
    }
}

pub fn init_secure_channel() {
    let st1 = sc_state();
    let st2 = Arc::clone(&st1);
    let _ = std::thread::Builder::new()
        .name("sc_tz_chan".to_string())
        .spawn(move || tz_channel_thread(st1));
    let _ = std::thread::Builder::new()
        .name("sc_mdm_chan".to_string())
        .spawn(move || modem_channel_thread(st2));
    logi!(TAG_SC, "SecureChannel (ssgsca 0x42b <-> tzsc) initialized");
}
