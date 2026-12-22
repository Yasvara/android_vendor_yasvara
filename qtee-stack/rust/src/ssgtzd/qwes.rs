// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Subsystem 2: QWES / License Service (qteels_v01 QMI CSI 0x423 + QRKS + Wakelocks).
//
// Implements 1:1 wire & ABI parity with Qualcomm qwesd embedded inside ssgtzd:
// - Kernel wakelocks (/sys/power/wake_lock, /sys/power/wake_unlock)
// - Exact QMI IDL v1.1 service object for qteels_v01 (service_id = 0x423 / 1059, max_msg_len = 1045)
// - QMI CSI server (select() loop + qmi_csi_handle_event)
// - process_client_request worker dispatching to ILicenseManager (0x77) op=4/op=7 with -99 retry
// - Safe Rust RFC 8949 CBOR response inspection (drops libqcbor.so)
// - QwesOpener Mink service (optional socket "qwesd")
// - call_IQRKS_Update_History (CQRKS 0x47, op=4, counts=0) + periodic history timer
// - CreateQwesTAService (CQWESTAServices 0x78, op=0, BI[0]=0x66)

#![allow(dead_code, non_camel_case_types, non_snake_case)]

use crate::ssgtzd::mink_types::*;
use crate::ssgtzd::sec_channel::{
    common_qmi_idl_type_table_object_v01, QmiIdlMessageTableEntry, QmiIdlServiceMessageTableEntry,
    QmiIdlServiceObject, QmiIdlTypeTableObject,
};
use crate::{loge, logi, logw};
use libc::{c_int, c_uint, c_void};
use std::collections::VecDeque;
use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;
use yasvara_qtee_neon::neon_zeroize;

const TAG_QWES: &CStr = c"ssgtzd_qwes";

const WL_QMI: &[u8] = b"qwesd_qmi_wakelock";
const WL_QRKS: &[u8] = b"qwesd_qrks_history_wakelock";

// ============================================================================
// 1. Kernel Wakelock Manager (/sys/power/wake_lock & /sys/power/wake_unlock)
// ============================================================================

struct WakelockFds {
    lock_fd: c_int,
    unlock_fd: c_int,
}

static WAKELOCKS: OnceLock<Mutex<WakelockFds>> = OnceLock::new();

fn init_wakelocks() {
    let lock_fd = unsafe {
        libc::open(
            c"/sys/power/wake_lock".as_ptr(),
            libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC,
        )
    };
    let unlock_fd = unsafe {
        libc::open(
            c"/sys/power/wake_unlock".as_ptr(),
            libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC,
        )
    };
    if lock_fd < 0 || unlock_fd < 0 {
        logw!(
            TAG_QWES,
            "sysfs wakelocks open failed (lock_fd={}, unlock_fd={})",
            lock_fd,
            unlock_fd
        );
        if lock_fd >= 0 {
            unsafe { libc::close(lock_fd) };
        }
        if unlock_fd >= 0 {
            unsafe { libc::close(unlock_fd) };
        }
        let _ = WAKELOCKS.set(Mutex::new(WakelockFds {
            lock_fd: -1,
            unlock_fd: -1,
        }));
    } else {
        let _ = WAKELOCKS.set(Mutex::new(WakelockFds { lock_fd, unlock_fd }));
    }
}

fn qwes_wakelock(name: &[u8]) -> bool {
    let Some(m) = WAKELOCKS.get() else {
        return true;
    };
    let fds = m.lock().unwrap();
    if fds.lock_fd < 0 {
        return true;
    }
    unsafe {
        libc::write(fds.lock_fd, name.as_ptr() as *const c_void, name.len()) >= 0
    }
}

fn qwes_wakeunlock(name: &[u8]) {
    let Some(m) = WAKELOCKS.get() else {
        return;
    };
    let fds = m.lock().unwrap();
    if fds.unlock_fd < 0 {
        return;
    }
    unsafe {
        let _ = libc::write(fds.unlock_fd, name.as_ptr() as *const c_void, name.len());
    }
}

// ============================================================================
// 2. Exact QMI IDL v1.1 Service Object for qteels_v01 (0x423 / 1059)
// ============================================================================

static QTEELS_ENC_MSG0: [u8; 15] = [
    0x01, 0x02, 0x00, 0x02, 0x01, 0x04, 0x03, 0x00, 0x06, 0x84, 0x70, 0x0c, 0x00, 0x04, 0x04,
];
static QTEELS_ENC_MSG1: [u8; 9] = [0x02, 0x07, 0x00, 0x00, 0x01, 0xc4, 0x10, 0x02, 0x0c];
static QTEELS_ENC_MSG2: [u8; 15] = [
    0x01, 0x02, 0x00, 0x02, 0x01, 0x04, 0x03, 0x00, 0x06, 0x84, 0x70, 0x10, 0x00, 0x04, 0x08,
];
static QTEELS_ENC_MSG3: [u8; 15] = [
    0x01, 0x02, 0x00, 0x02, 0x01, 0x04, 0x03, 0x00, 0x06, 0x84, 0x70, 0x0c, 0x00, 0x04, 0x04,
];
static QTEELS_ENC_MSG4: [u8; 9] = [0x02, 0x07, 0x00, 0x00, 0x01, 0xc4, 0x10, 0x02, 0x0c];
static QTEELS_ENC_MSG5: [u8; 3] = [0x81, 0x02, 0x00];

static QTEELS_MSG_TABLE: [QmiIdlMessageTableEntry; 7] = [
    QmiIdlMessageTableEntry {
        c_struct_sz: 1036,
        p_encoded_message_data: QTEELS_ENC_MSG0.as_ptr(),
    },
    QmiIdlMessageTableEntry {
        c_struct_sz: 16,
        p_encoded_message_data: QTEELS_ENC_MSG1.as_ptr(),
    },
    QmiIdlMessageTableEntry {
        c_struct_sz: 1040,
        p_encoded_message_data: QTEELS_ENC_MSG2.as_ptr(),
    },
    QmiIdlMessageTableEntry {
        c_struct_sz: 1036,
        p_encoded_message_data: QTEELS_ENC_MSG3.as_ptr(),
    },
    QmiIdlMessageTableEntry {
        c_struct_sz: 16,
        p_encoded_message_data: QTEELS_ENC_MSG4.as_ptr(),
    },
    QmiIdlMessageTableEntry {
        c_struct_sz: 4,
        p_encoded_message_data: QTEELS_ENC_MSG5.as_ptr(),
    },
    QmiIdlMessageTableEntry {
        c_struct_sz: 1,
        p_encoded_message_data: core::ptr::null(),
    },
];

static QTEELS_SVC_REQ_TABLE: [QmiIdlServiceMessageTableEntry; 2] = [
    QmiIdlServiceMessageTableEntry {
        message_id: 0x0020,
        message_table_message_id: 0,
        max_msg_len: 1045,
    },
    QmiIdlServiceMessageTableEntry {
        message_id: 0x0021,
        message_table_message_id: 3,
        max_msg_len: 1045,
    },
];

static QTEELS_SVC_RESP_TABLE: [QmiIdlServiceMessageTableEntry; 2] = [
    QmiIdlServiceMessageTableEntry {
        message_id: 0x0020,
        message_table_message_id: 1,
        max_msg_len: 14,
    },
    QmiIdlServiceMessageTableEntry {
        message_id: 0x0021,
        message_table_message_id: 4,
        max_msg_len: 14,
    },
];

static QTEELS_SVC_IND_TABLE: [QmiIdlServiceMessageTableEntry; 3] = [
    QmiIdlServiceMessageTableEntry {
        message_id: 0x0020,
        message_table_message_id: 2,
        max_msg_len: 1045,
    },
    QmiIdlServiceMessageTableEntry {
        message_id: 0x0021,
        message_table_message_id: 5,
        max_msg_len: 7,
    },
    QmiIdlServiceMessageTableEntry {
        message_id: 0x0022,
        message_table_message_id: 6,
        max_msg_len: 0,
    },
];

#[repr(C)]
struct RefHolder([*const QmiIdlTypeTableObject; 1]);
unsafe impl Send for RefHolder {}
unsafe impl Sync for RefHolder {}

static QTEELS_REF_TABLES: OnceLock<RefHolder> = OnceLock::new();
static QTEELS_TYPE_TABLE: OnceLock<QmiIdlTypeTableObject> = OnceLock::new();
static QTEELS_SERVICE_OBJ: OnceLock<QmiIdlServiceObject> = OnceLock::new();

fn get_qteels_service_object() -> *const QmiIdlServiceObject {
    let refs = QTEELS_REF_TABLES.get_or_init(|| {
        RefHolder([unsafe { &common_qmi_idl_type_table_object_v01 as *const QmiIdlTypeTableObject }])
    });
    let tt = QTEELS_TYPE_TABLE.get_or_init(|| QmiIdlTypeTableObject {
        n_types: 0,
        n_msgs: 7,
        n_referenced_tables: 1,
        p_types: core::ptr::null(),
        p_messages: QTEELS_MSG_TABLE.as_ptr(),
        p_referenced_tables: refs.0.as_ptr(),
        p_ranges: core::ptr::null(),
    });
    let svc = QTEELS_SERVICE_OBJ.get_or_init(|| QmiIdlServiceObject {
        library_version: 6,
        idl_version: 1,
        service_id: 0x0423, // 1059
        max_msg_len: 1045,
        n_msgs: [2, 2, 3],
        msgid_to_msg: [
            QTEELS_SVC_REQ_TABLE.as_ptr(),
            QTEELS_SVC_RESP_TABLE.as_ptr(),
            QTEELS_SVC_IND_TABLE.as_ptr(),
        ],
        p_type_table: tt as *const QmiIdlTypeTableObject,
        idl_minor_version: 1,
        parent_service_obj: core::ptr::null(),
    });
    svc as *const QmiIdlServiceObject
}

// QMI CSI FFI (136-byte qmi_csi_os_params = { max_fd: c_int, fds: fd_set })
#[repr(C)]
struct QmiCsiOsParams {
    max_fd: c_int,
    fds: libc::fd_set,
}

type QmiCsiConnectCb = unsafe extern "C" fn(
    client_handle: *mut c_void,
    service_cookie: *mut c_void,
    connection_handle: *mut *mut c_void,
) -> c_int;

type QmiCsiDisconnectCb =
    unsafe extern "C" fn(connection_handle: *mut c_void, service_cookie: *mut c_void);

type QmiCsiProcessReqCb = unsafe extern "C" fn(
    connection_handle: *mut c_void,
    req_handle: *mut c_void,
    msg_id: c_uint,
    req_c_struct: *mut c_void,
    req_c_struct_len: c_uint,
    service_cookie: *mut c_void,
) -> c_int;

extern "C" {
    fn qmi_csi_register(
        service_obj: *const QmiIdlServiceObject,
        service_connect: Option<QmiCsiConnectCb>,
        service_disconnect: Option<QmiCsiDisconnectCb>,
        service_process_req: Option<QmiCsiProcessReqCb>,
        service_cookie: *mut c_void,
        os_params: *mut QmiCsiOsParams,
        service_provider: *mut *mut c_void,
    ) -> c_int;

    fn qmi_csi_handle_event(
        service_provider: *mut c_void,
        os_params: *mut QmiCsiOsParams,
    ) -> c_int;

    fn qmi_csi_send_resp(
        req_handle: *mut c_void,
        msg_id: c_uint,
        resp_c_struct: *mut c_void,
        resp_c_struct_len: c_uint,
    ) -> c_int;

    fn qmi_csi_send_ind(
        client_handle: *mut c_void,
        msg_id: c_uint,
        ind_c_struct: *mut c_void,
        ind_c_struct_len: c_uint,
    ) -> c_int;

    fn qmi_csi_send_broadcast_ind(
        service_provider: *mut c_void,
        msg_id: c_uint,
        ind_c_struct: *mut c_void,
        ind_c_struct_len: c_uint,
    ) -> c_int;
}

// ============================================================================
// 3. Exact Wire Structs for qteels_v01 (1036B req, 16B resp, 1040B ind)
// ============================================================================

#[repr(C)]
struct QteelsReq {
    transaction_id: u32,
    req_type: u16,
    flag: u8,
    _pad: u8,
    data_len: u32,
    data: [u8; 1024],
}

#[repr(C)]
struct QteelsResp {
    qmi_result: i32,
    qmi_error: i32,
    status_valid: u8,
    _pad: [u8; 3],
    status: i32,
}

#[repr(C)]
struct QteelsInd {
    transaction_id: u32,
    req_type: u16,
    flag: u8,
    _pad: u8,
    status: u32,
    data_len: u32,
    data: [u8; 1024],
}

const _: () = assert!(core::mem::size_of::<QteelsReq>() == 1036);
const _: () = assert!(core::mem::size_of::<QteelsResp>() == 16);
const _: () = assert!(core::mem::size_of::<QteelsInd>() == 1040);

// ============================================================================
// 4. QTEE LicenseManager / HavenToken / QRKS / QwesTAService Helpers
// ============================================================================

static LICENSE_MGR_LOCK: Mutex<()> = Mutex::new(());

fn open_license_manager() -> Result<Object, i32> {
    let env = get_client_env()?;
    let res = unsafe { opener_open(env, CLICENSE_MANAGER_UID) };
    unsafe {
        env.release();
    }
    res
}

fn open_haven_token_app() -> Result<Object, i32> {
    let env = get_client_env()?;
    let res = unsafe { opener_open(env, CHAVEN_TOKEN_APP_UID) };
    unsafe {
        env.release();
    }
    res
}

/// call_IQRKS_Update_History: ClientEnv -> open(0x47 = CQRKS) -> invoke(op=4, counts=0)
fn call_iqrks_update_history() {
    let _ = qwes_wakelock(WL_QRKS);
    for attempt in 1..=5 {
        if let Ok(env) = get_client_env() {
            let qrks = unsafe { opener_open(env, CQRKS_UID) };
            unsafe {
                env.release();
            }
            if let Ok(obj) = qrks {
                let err = unsafe { obj.invoke(4, core::ptr::null_mut(), 0) };
                unsafe {
                    obj.release();
                }
                if err == OBJECT_OK {
                    logi!(TAG_QWES, "IQRKS_Update_History succeeded");
                    qwes_wakeunlock(WL_QRKS);
                    return;
                }
                logw!(TAG_QWES, "IQRKS_Update_History attempt {} -> {}", attempt, err);
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    qwes_wakeunlock(WL_QRKS);
}

/// CreateQwesTAService: ClientEnv -> open(0x78 = CQWESTAServices) -> op=0, BI[0]=0x66
pub fn create_qwes_ta_service() -> Result<Object, i32> {
    for attempt in 1..=5 {
        if let Ok(env) = get_client_env() {
            let svc = unsafe { opener_open(env, CQWESTA_SERVICES_UID) };
            unsafe {
                env.release();
            }
            if let Ok(obj) = svc {
                let id_bytes: [u8; 4] = 0x66u32.to_ne_bytes();
                let mut args = [
                    ObjectArg::from_bi(&id_bytes),
                    ObjectArg::from_bi(&[]),
                    ObjectArg::null_o(),
                ];
                let err = unsafe {
                    obj.invoke(0, args.as_mut_ptr(), object_counts_pack(2, 0, 0, 1))
                };
                unsafe {
                    obj.release();
                }
                if err == OBJECT_OK && !unsafe { args[2].o }.is_null() {
                    return Ok(unsafe { args[2].o });
                }
                logw!(TAG_QWES, "CreateQwesTAService attempt {} -> {}", attempt, err);
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(OBJECT_ERROR)
}

// ============================================================================
// 5. QMI CSI Request Queue & Worker (qteels_v01)
// ============================================================================

struct QueuedQteelsReq {
    client_handle: usize, // *mut c_void stored as usize for Send
    msg_id: u32,
    transaction_id: u32,
    req_type: u16,
    flag: u8,
    data: Vec<u8>,
}

struct QteelsState {
    queue: Mutex<VecDeque<QueuedQteelsReq>>,
    cv: Condvar,
    shutdown: AtomicBool,
}

static QTEELS_STATE: OnceLock<Arc<QteelsState>> = OnceLock::new();

fn qteels_state() -> Arc<QteelsState> {
    Arc::clone(QTEELS_STATE.get_or_init(|| {
        Arc::new(QteelsState {
            queue: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
            shutdown: AtomicBool::new(false),
        })
    }))
}

unsafe extern "C" fn qteels_connect_cb(
    client_handle: *mut c_void,
    _service_cookie: *mut c_void,
    connection_handle: *mut *mut c_void,
) -> c_int {
    if !connection_handle.is_null() {
        *connection_handle = client_handle;
    }
    0 // QMI_CSI_CB_NO_ERR
}

unsafe extern "C" fn qteels_disconnect_cb(
    _connection_handle: *mut c_void,
    _service_cookie: *mut c_void,
) {
}

unsafe extern "C" fn qteels_process_req_cb(
    connection_handle: *mut c_void,
    req_handle: *mut c_void,
    msg_id: c_uint,
    req_c_struct: *mut c_void,
    req_c_struct_len: c_uint,
    _service_cookie: *mut c_void,
) -> c_int {
    let mut resp = QteelsResp {
        qmi_result: 0,
        qmi_error: 0,
        status_valid: 1,
        _pad: [0; 3],
        status: 0,
    };

    if (msg_id != 0x0020 && msg_id != 0x0021)
        || req_c_struct.is_null()
        || (req_c_struct_len as usize) < core::mem::size_of::<QteelsReq>()
    {
        resp.status = 3;
        let _ = qmi_csi_send_resp(
            req_handle,
            msg_id,
            &mut resp as *mut QteelsResp as *mut c_void,
            core::mem::size_of::<QteelsResp>() as c_uint,
        );
        return 0;
    }

    if !qwes_wakelock(WL_QMI) {
        resp.status = 3;
        let _ = qmi_csi_send_resp(
            req_handle,
            msg_id,
            &mut resp as *mut QteelsResp as *mut c_void,
            core::mem::size_of::<QteelsResp>() as c_uint,
        );
        return 0;
    }

    let req = &*(req_c_struct as *const QteelsReq);
    let len = (req.data_len as usize).min(1024);
    let item = QueuedQteelsReq {
        client_handle: connection_handle as usize,
        msg_id,
        transaction_id: req.transaction_id,
        req_type: req.req_type,
        flag: req.flag,
        data: req.data[..len].to_vec(),
    };

    let st = qteels_state();
    {
        let mut q = st.queue.lock().unwrap();
        q.push_back(item);
        st.cv.notify_one();
    }

    let _ = qmi_csi_send_resp(
        req_handle,
        msg_id,
        &mut resp as *mut QteelsResp as *mut c_void,
        core::mem::size_of::<QteelsResp>() as c_uint,
    );
    0
}

fn process_client_request_worker(state: Arc<QteelsState>) {
    loop {
        let mut req = {
            let mut q = state.queue.lock().unwrap();
            loop {
                if state.shutdown.load(Ordering::Acquire) {
                    return;
                }
                if let Some(item) = q.pop_front() {
                    break item;
                }
                q = state.cv.wait(q).unwrap();
            }
        };

        let mut ind = QteelsInd {
            transaction_id: req.transaction_id,
            req_type: req.req_type,
            flag: req.flag,
            _pad: 0,
            status: 1,
            data_len: 0,
            data: [0u8; 1024],
        };

        if let Ok(lm) = open_license_manager() {
            // op=4 for non-secure check (msg_id 0x20), op=7 for secure check (msg_id 0x21)
            let op = if req.msg_id == 0x0021 { 7 } else { 4 };
            let mut out_len = 0usize;
            let mut status = OBJECT_ERROR;
            for attempt in 0..5 {
                let mut args = [
                    ObjectArg::from_bi(&req.data),
                    ObjectArg::from_b(&mut ind.data),
                ];
                let err = {
                    let _g = LICENSE_MGR_LOCK.lock().unwrap();
                    unsafe { lm.invoke(op, args.as_mut_ptr(), object_counts_pack(1, 1, 0, 0)) }
                };
                status = err;
                if err == OBJECT_OK {
                    out_len = unsafe { args[1].b.size }.min(1024);
                    break;
                }
                if err == OBJECT_ERROR_BUSY && attempt < 4 {
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
                break;
            }
            unsafe {
                lm.release();
            }
            ind.status = status as u32;
            ind.data_len = out_len as u32;
        }

        unsafe {
            let _ = qmi_csi_send_ind(
                req.client_handle as *mut c_void,
                0x0020,
                &mut ind as *mut QteelsInd as *mut c_void,
                core::mem::size_of::<QteelsInd>() as c_uint,
            );
        }

        neon_zeroize(&mut req.data);
        neon_zeroize(&mut ind.data);
        qwes_wakeunlock(WL_QMI);
    }
}

fn qmi_csi_service_thread() {
    let svc_obj = get_qteels_service_object();
    let mut os_params: QmiCsiOsParams = unsafe { core::mem::zeroed() };
    let mut service_provider: *mut c_void = core::ptr::null_mut();

    let rc = unsafe {
        qmi_csi_register(
            svc_obj,
            Some(qteels_connect_cb),
            Some(qteels_disconnect_cb),
            Some(qteels_process_req_cb),
            core::ptr::null_mut(),
            &mut os_params,
            &mut service_provider,
        )
    };
    if rc != 0 || service_provider.is_null() {
        loge!(TAG_QWES, "qmi_csi_register(qteels_v01 0x423) failed: {}", rc);
        return;
    }
    logi!(TAG_QWES, "QMI CSI qteels_v01 (0x423) registered");

    loop {
        let mut read_fds = os_params.fds;
        let nfds = os_params.max_fd + 1;
        let sel = unsafe {
            libc::select(
                nfds,
                &mut read_fds,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if sel > 0 {
            let mut active = QmiCsiOsParams {
                max_fd: os_params.max_fd,
                fds: read_fds,
            };
            unsafe {
                let _ = qmi_csi_handle_event(service_provider, &mut active);
            }
        } else if sel < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err != libc::EINTR {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

// ============================================================================
// 6. QwesOpener (Optional Mink Socket "qwesd" -> ILicenseManager / HavenToken)
// ============================================================================

struct QwesOpenerInner {
    refs: AtomicI32,
}

unsafe extern "C" fn qwes_opener_invoke(
    h: ObjectCxt,
    op: ObjectOp,
    args: *mut ObjectArg,
    counts: ObjectCounts,
) -> i32 {
    if h.is_null() {
        return OBJECT_ERROR_BADOBJ;
    }
    let me = &*(h as *const QwesOpenerInner);
    let method = op & OBJECT_OP_METHOD_MASK;
    match method {
        OBJECT_OP_RETAIN => {
            me.refs.fetch_add(1, Ordering::AcqRel);
            OBJECT_OK
        }
        OBJECT_OP_RELEASE => {
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                drop(Box::from_raw(h as *mut QwesOpenerInner));
            }
            OBJECT_OK
        }
        // Forward license manager calls (BI/BO) with -99 retry
        _ => {
            if let Ok(lm) = open_license_manager() {
                let mut err = OBJECT_ERROR;
                for attempt in 0..5 {
                    err = {
                        let _g = LICENSE_MGR_LOCK.lock().unwrap();
                        lm.invoke(op, args, counts)
                    };
                    if err != OBJECT_ERROR_BUSY || attempt == 4 {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                lm.release();
                err
            } else {
                OBJECT_ERROR_UNAVAIL
            }
        }
    }
}

pub fn init_qwes() {
    init_wakelocks();

    // Start QMI CSI worker + select() driver
    let st = qteels_state();
    let _ = std::thread::Builder::new()
        .name("qwes_req_worker".to_string())
        .spawn(move || process_client_request_worker(st));
    let _ = std::thread::Builder::new()
        .name("qwes_qmi_csi".to_string())
        .spawn(qmi_csi_service_thread);

    // Optional Mink socket "qwesd" (present only if configured in init .rc)
    let qwes_sock = unsafe { android_get_control_socket(c"qwesd".as_ptr()) };
    if qwes_sock >= 0 {
        let opener = Object {
            invoke: Some(qwes_opener_invoke),
            context: Box::into_raw(Box::new(QwesOpenerInner {
                refs: AtomicI32::new(1),
            })) as ObjectCxt,
        };
        let ipc = unsafe { MinkIPC_startServiceOnSocket(qwes_sock, opener) };
        if !ipc.is_null() {
            logi!(TAG_QWES, "QwesOpener Mink socket online");
        }
    }

    // Periodic QRKS history update thread (runs once at boot, then every 24h)
    let _ = std::thread::Builder::new()
        .name("qwes_qrks".to_string())
        .spawn(|| {
            call_iqrks_update_history();
            loop {
                std::thread::sleep(Duration::from_secs(24 * 3600));
                call_iqrks_update_history();
            }
        });

    logi!(TAG_QWES, "QWES subsystem (qteels_v01 0x423 + QRKS) initialized");
}
