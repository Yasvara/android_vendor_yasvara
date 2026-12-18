//! Generation-tagged QMI CCI Client Table, lifecycle, RX/SSR dispatch, and public operations.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::abi::{
    QmiCciOsSignal, QmiClientErrorCb, QmiClientErrorType, QmiClientIndCb, QmiClientLogCb,
    QmiClientNotifyCb, QmiClientRecvMsgAsyncCb, QmiClientRecvRawMsgAsyncCb, QmiClientReleaseCb,
    QmiClientType, QmiIdlServiceObjectType, QmiServiceInfo, QmiServiceInstance, QmiTxnHandle,
    QMI_CLIENT_ALLOC_FAILURE, QMI_CLIENT_INSTANCE_ANY, QMI_CLIENT_INVALID_CLNT,
    QMI_CLIENT_PARAM_ERR, QMI_CLIENT_SERVICE_COUNT_DEC, QMI_CLIENT_SERVICE_COUNT_INC,
    QMI_CLIENT_TRANSPORT_ERR, QMI_INTERNAL_ERR, QMI_MEMCOPY_ERROR, QMI_NO_ERR, QMI_SERVICE_ERR,
    QMI_TIMEOUT_ERR,
};
use crate::codec::{
    idl_get_idl_version, idl_get_max_message_len, idl_get_max_service_len, idl_get_service_id,
    idl_message_decode, idl_message_encode, QmiHeader, QmiIdlTypeOfMessage, QMI_HEADER_SIZE,
    QMI_INDICATION_CONTROL_FLAG, QMI_REQUEST_CONTROL_FLAG, QMI_RESPONSE_CONTROL_FLAG,
};
use crate::os_signal;
use crate::txn::{AsyncRespCb, AsyncTxn, MatchedTxn, PthreadMutex, SyncTxn, TxnIdAlloc, TxnList};
use crate::xport_qrtr::{
    qrtr_lookup, QrtrCtrlEvent, QrtrCtrlPort, QrtrDataCtrlEvent, QrtrDataHandler, QrtrDataPort,
};

const MAX_CLIENTS: usize = 256;
const HANDLE_IDX_MASK: usize = 0xFFFF;
const HANDLE_GEN_SHIFT: usize = 16;

#[inline]
fn encode_handle(slot: usize, gen: u32) -> QmiClientType {
    let raw = (((gen as usize) << HANDLE_GEN_SHIFT) | ((slot + 1) & HANDLE_IDX_MASK)) as usize;
    raw as QmiClientType
}

#[inline]
fn decode_handle(handle: QmiClientType) -> Option<(usize, u32)> {
    let raw = handle as usize;
    if raw == 0 {
        return None;
    }
    let idx_plus_1 = raw & HANDLE_IDX_MASK;
    if idx_plus_1 == 0 || idx_plus_1 > MAX_CLIENTS {
        return None;
    }
    let gen = (raw >> HANDLE_GEN_SHIFT) as u32;
    Some((idx_plus_1 - 1, gen))
}

#[derive(Clone, Copy)]
struct Callbacks {
    ind_cb: QmiClientIndCb,
    ind_cb_data: *mut c_void,
    err_cb: QmiClientErrorCb,
    err_cb_data: *mut c_void,
    notify_cb: QmiClientNotifyCb,
    notify_cb_data: *mut c_void,
    log_cb: QmiClientLogCb,
    log_cb_data: *mut c_void,
}

unsafe impl Send for Callbacks {}
unsafe impl Sync for Callbacks {}

struct ClientState {
    releasing: bool,
    callbacks: Callbacks,
    data_port: Option<QrtrDataPort>,
    ctrl_token: Option<u64>,
}

unsafe impl Send for ClientState {}

pub struct ClientEntry {
    pub handle: QmiClientType,
    pub service_obj: QmiIdlServiceObjectType,
    pub service_id: u32,
    pub idl_version: u32,
    pub is_notifier: bool,
    pub server_node: u32,
    pub server_port: u32,
    pub os_params: *mut QmiCciOsSignal,
    txn_alloc: TxnIdAlloc,
    err_notified: AtomicBool,
    state: PthreadMutex<ClientState>, // L1
    txns: PthreadMutex<TxnList>,      // L2
}

unsafe impl Send for ClientEntry {}
unsafe impl Sync for ClientEntry {}

struct Slot {
    generation: u32,
    entry: Option<Arc<ClientEntry>>,
}

struct GlobalTable {
    slots: Vec<Slot>,
}

impl GlobalTable {
    fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_CLIENTS);
        for _ in 0..MAX_CLIENTS {
            slots.push(Slot {
                generation: 1,
                entry: None,
            });
        }
        Self { slots }
    }
}

struct TableHolder {
    initialized: AtomicBool,
    lock: core::sync::atomic::AtomicBool,
    table: core::cell::UnsafeCell<Option<PthreadMutex<GlobalTable>>>,
}

unsafe impl Sync for TableHolder {}

static TABLE_HOLDER: TableHolder = TableHolder {
    initialized: AtomicBool::new(false),
    lock: core::sync::atomic::AtomicBool::new(false),
    table: core::cell::UnsafeCell::new(None),
};

fn global_table() -> &'static PthreadMutex<GlobalTable> {
    if !TABLE_HOLDER.initialized.load(Ordering::Acquire) {
        while TABLE_HOLDER
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        if !TABLE_HOLDER.initialized.load(Ordering::Relaxed) {
            unsafe {
                *TABLE_HOLDER.table.get() = Some(PthreadMutex::new(GlobalTable::new()));
            }
            TABLE_HOLDER.initialized.store(true, Ordering::Release);
        }
        TABLE_HOLDER.lock.store(false, Ordering::Release);
    }
    unsafe { (*TABLE_HOLDER.table.get()).as_ref().unwrap() }
}

fn lookup_client(handle: QmiClientType) -> Option<Arc<ClientEntry>> {
    let (idx, gen) = decode_handle(handle)?;
    let tbl = global_table().lock(); // L0
    let slot = tbl.slots.get(idx)?;
    if slot.generation == gen {
        slot.entry.as_ref().map(Arc::clone)
    } else {
        None
    }
}

fn remove_client(handle: QmiClientType) -> Option<Arc<ClientEntry>> {
    let (idx, gen) = decode_handle(handle)?;
    let mut tbl = global_table().lock(); // L0
    let slot = tbl.slots.get_mut(idx)?;
    if slot.generation == gen {
        slot.generation = slot.generation.wrapping_add(1).max(1);
        slot.entry.take()
    } else {
        None
    }
}

fn insert_client<F>(build: F) -> Option<Arc<ClientEntry>>
where
    F: FnOnce(QmiClientType) -> Arc<ClientEntry>,
{
    let mut tbl = global_table().lock(); // L0
    for (idx, slot) in tbl.slots.iter_mut().enumerate() {
        if slot.entry.is_none() {
            let handle = encode_handle(idx, slot.generation);
            let entry = build(handle);
            slot.entry = Some(Arc::clone(&entry));
            return Some(entry);
        }
    }
    None
}

/// Idempotent SSR error dispatcher (also directly testable).
pub fn handle_server_error(entry: &Arc<ClientEntry>, err: QmiClientErrorType) {
    if entry
        .err_notified
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }

    let drained = {
        let mut txns = entry.txns.lock(); // L2
        txns.drain_all()
    };

    for st in drained.sync_txns {
        let _ = st.abort(err);
    }
    for at in drained.async_txns {
        invoke_async_cb(entry.handle, at, 0, err);
    }

    let (err_cb, err_cb_data) = {
        let st = entry.state.lock(); // L1
        (st.callbacks.err_cb, st.callbacks.err_cb_data)
    };

    if let Some(cb) = err_cb {
        unsafe {
            cb(entry.handle, err, err_cb_data);
        }
    }
}

#[inline]
fn invoke_async_cb(
    user_handle: QmiClientType,
    at: AsyncTxn,
    resp_len: u32,
    err: QmiClientErrorType,
) {
    match at.resp_cb {
        AsyncRespCb::Decoded(Some(cb)) => unsafe {
            cb(
                user_handle,
                at.msg_id,
                at.resp_buf,
                resp_len,
                at.resp_cb_data,
                err,
            );
        },
        AsyncRespCb::Raw(Some(cb)) => unsafe {
            cb(
                user_handle,
                at.msg_id,
                at.resp_buf,
                resp_len,
                at.resp_cb_data,
                err,
            );
        },
        _ => {}
    }
}

/// Decodes an incoming QMI wire packet and dispatches IND / RESP outside all locks.
pub fn handle_rx_packet(entry: &Arc<ClientEntry>, buf: &[u8]) {
    let Ok((hdr, payload)) = QmiHeader::parse_frame(buf) else {
        return;
    };

    let (ind_cb, ind_cb_data, log_cb, log_cb_data) = {
        let st = entry.state.lock(); // L1
        (
            st.callbacks.ind_cb,
            st.callbacks.ind_cb_data,
            st.callbacks.log_cb,
            st.callbacks.log_cb_data,
        )
    };

    if let Some(lcb) = log_cb {
        let msg_type = QmiIdlTypeOfMessage::from_cntl_flag(hdr.cntl_flag)
            .map(|t| t as i32)
            .unwrap_or(-1);
        unsafe {
            lcb(
                entry.handle,
                msg_type,
                hdr.msg_id as u32,
                hdr.txn_id as u32,
                payload.as_ptr() as *const c_void,
                payload.len() as u32,
                QMI_NO_ERR,
                log_cb_data,
            );
        }
    }

    match hdr.cntl_flag {
        QMI_INDICATION_CONTROL_FLAG => {
            if let Some(cb) = ind_cb {
                // Copy payload into an owned mutable buffer because C `ind_cb` takes `*mut c_void`.
                let mut ind_copy = payload.to_vec();
                unsafe {
                    cb(
                        entry.handle,
                        hdr.msg_id as u32,
                        if ind_copy.is_empty() {
                            ptr::null_mut()
                        } else {
                            ind_copy.as_mut_ptr() as *mut c_void
                        },
                        ind_copy.len() as u32,
                        ind_cb_data,
                    );
                }
            }
        }
        QMI_RESPONSE_CONTROL_FLAG => {
            let matched = {
                let mut txns = entry.txns.lock(); // L2
                txns.take_by_txn_id(hdr.txn_id)
            };
            match matched {
                Some(MatchedTxn::Sync(st)) => {
                    if !st.try_claim_rx() {
                        return;
                    }
                    let (err, actual_len) = decode_or_copy_resp(
                        entry.service_obj,
                        hdr.msg_id,
                        payload,
                        st.resp_buf(),
                        st.resp_buf_len(),
                        st.is_raw(),
                    );
                    st.complete_rx(err, actual_len);
                }
                Some(MatchedTxn::Async(at)) => {
                    let is_raw = matches!(at.resp_cb, AsyncRespCb::Raw(_));
                    let (err, actual_len) = decode_or_copy_resp(
                        entry.service_obj,
                        hdr.msg_id,
                        payload,
                        at.resp_buf,
                        at.resp_buf_len,
                        is_raw,
                    );
                    invoke_async_cb(entry.handle, at, actual_len, err);
                }
                None => {}
            }
        }
        _ => {}
    }
}

fn decode_or_copy_resp(
    service_obj: QmiIdlServiceObjectType,
    msg_id: u16,
    payload: &[u8],
    dst: *mut c_void,
    dst_len: u32,
    is_raw: bool,
) -> (QmiClientErrorType, u32) {
    if is_raw {
        if payload.is_empty() {
            return (QMI_NO_ERR, 0);
        }
        if dst.is_null() {
            return (QMI_CLIENT_PARAM_ERR, 0);
        }
        if payload.len() > dst_len as usize {
            return (QMI_MEMCOPY_ERROR, 0);
        }
        unsafe {
            ptr::copy_nonoverlapping(payload.as_ptr(), dst as *mut u8, payload.len());
        }
        (QMI_NO_ERR, payload.len() as u32)
    } else {
        let rc = unsafe {
            idl_message_decode(
                service_obj,
                QmiIdlTypeOfMessage::Response as i32,
                msg_id,
                if payload.is_empty() {
                    ptr::null()
                } else {
                    payload.as_ptr() as *const c_void
                },
                payload.len() as u32,
                dst,
                dst_len,
            )
        };
        if rc == QMI_NO_ERR {
            (QMI_NO_ERR, dst_len)
        } else {
            (rc, 0)
        }
    }
}

struct ClientDataHandler {
    handle_raw: usize,
    server_node: u32,
    server_port: u32,
}

impl QrtrDataHandler for ClientDataHandler {
    fn on_rx(&self, data: &[u8], _src_node: u32, _src_port: u32) {
        if let Some(entry) = lookup_client(self.handle_raw as QmiClientType) {
            handle_rx_packet(&entry, data);
        }
    }

    fn on_ctrl(&self, event: QrtrDataCtrlEvent) {
        let should_err = match event {
            QrtrDataCtrlEvent::Bye { node } => node == self.server_node,
            QrtrDataCtrlEvent::DelServer { node, port, .. } => {
                node == self.server_node && port == self.server_port
            }
            QrtrDataCtrlEvent::ResumeTx { .. } => false,
        };
        if should_err {
            if let Some(entry) = lookup_client(self.handle_raw as QmiClientType) {
                handle_server_error(&entry, QMI_SERVICE_ERR);
            }
        }
    }
}

fn ctrl_event_dispatch(event: QrtrCtrlEvent, ctx: usize) {
    let Some(entry) = lookup_client(ctx as QmiClientType) else {
        return;
    };

    if entry.is_notifier {
        let svc_event = match event {
            QrtrCtrlEvent::NewServer { .. } => Some(QMI_CLIENT_SERVICE_COUNT_INC),
            QrtrCtrlEvent::DelServer { .. } | QrtrCtrlEvent::Bye { .. } => {
                Some(QMI_CLIENT_SERVICE_COUNT_DEC)
            }
        };
        if let Some(ev) = svc_event {
            if !entry.os_params.is_null() {
                unsafe {
                    os_signal::signal_set(entry.os_params);
                }
            }
            let (notify_cb, notify_cb_data) = {
                let st = entry.state.lock();
                (st.callbacks.notify_cb, st.callbacks.notify_cb_data)
            };
            if let Some(cb) = notify_cb {
                unsafe {
                    cb(entry.handle, entry.service_obj, ev, notify_cb_data);
                }
            }
        }
    } else {
        let is_dead = match event {
            QrtrCtrlEvent::Bye { node } => node == entry.server_node,
            QrtrCtrlEvent::DelServer { node, port, .. } => {
                node == entry.server_node && port == entry.server_port
            }
            QrtrCtrlEvent::NewServer { .. } => false,
        };
        if is_dead {
            handle_server_error(&entry, QMI_SERVICE_ERR);
        }
    }
}

// ============================================================================
// Lifecycle & Public Operations
// ============================================================================

static CCI_INIT_REFCNT: AtomicU32 = AtomicU32::new(0);
static FW_INIT_DONE: AtomicBool = AtomicBool::new(false);
static XPORT_EVENT_COUNT: AtomicU64 = AtomicU64::new(0);

pub fn cci_init() {
    CCI_INIT_REFCNT.fetch_add(1, Ordering::AcqRel);
    let _ = global_table();
}

pub fn cci_deinit() {
    let prev = CCI_INIT_REFCNT.load(Ordering::Acquire);
    if prev > 0 {
        CCI_INIT_REFCNT.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn fw_cci_init() {
    if FW_INIT_DONE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        cci_init();
    }
}

pub fn fw_cci_deinit() {
    if FW_INIT_DONE
        .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        QrtrCtrlPort::deinit_global();
        cci_deinit();
    }
}

pub fn flush_tx_q(_clnt: *mut c_void) {
    XPORT_EVENT_COUNT.fetch_add(1, Ordering::Relaxed);
}

pub unsafe fn get_instance_id(
    service_info: *const QmiServiceInfo,
    instance_id: *mut QmiServiceInstance,
) -> QmiClientErrorType {
    if service_info.is_null() || instance_id.is_null() {
        return QMI_CLIENT_PARAM_ERR;
    }
    *instance_id = (*service_info).instance as u32;
    QMI_NO_ERR
}

pub unsafe fn get_service_list(
    service_obj: QmiIdlServiceObjectType,
    service_info_array: *mut QmiServiceInfo,
    num_entries: *mut u32,
    num_services: *mut u32,
) -> QmiClientErrorType {
    if service_obj.is_null() || num_services.is_null() {
        return QMI_CLIENT_PARAM_ERR;
    }

    let service_id = match idl_get_service_id(service_obj) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let idl_version = idl_get_idl_version(service_obj).unwrap_or(0);

    let req_cap = if !service_info_array.is_null() && !num_entries.is_null() {
        (*num_entries) as usize
    } else {
        0
    };

    let mut tmp = vec![QmiServiceInfo::default(); req_cap];
    let (written, total) = qrtr_lookup(service_id, idl_version, req_cap, &mut tmp);

    *num_services = total;
    if !num_entries.is_null() {
        *num_entries = written;
    }
    if !service_info_array.is_null() && written > 0 {
        ptr::copy_nonoverlapping(tmp.as_ptr(), service_info_array, written as usize);
    }

    if total == 0 {
        QMI_SERVICE_ERR
    } else {
        QMI_NO_ERR
    }
}

pub unsafe fn get_any_service(
    service_obj: QmiIdlServiceObjectType,
    service_info: *mut QmiServiceInfo,
) -> QmiClientErrorType {
    if service_obj.is_null() || service_info.is_null() {
        return QMI_CLIENT_PARAM_ERR;
    }
    let mut num_entries: u32 = 1;
    let mut num_services: u32 = 0;
    let rc = get_service_list(service_obj, service_info, &mut num_entries, &mut num_services);
    if rc == QMI_NO_ERR && num_entries >= 1 {
        QMI_NO_ERR
    } else if rc == QMI_NO_ERR {
        QMI_SERVICE_ERR
    } else {
        rc
    }
}

pub unsafe fn get_service_instance(
    service_obj: QmiIdlServiceObjectType,
    instance_id: QmiServiceInstance,
    service_info: *mut QmiServiceInfo,
) -> QmiClientErrorType {
    if service_obj.is_null() || service_info.is_null() {
        return QMI_CLIENT_PARAM_ERR;
    }
    if instance_id == QMI_CLIENT_INSTANCE_ANY {
        return get_any_service(service_obj, service_info);
    }

    let mut num_entries: u32 = 0;
    let mut num_services: u32 = 0;
    let rc = get_service_list(service_obj, ptr::null_mut(), &mut num_entries, &mut num_services);
    if rc != QMI_NO_ERR || num_services == 0 {
        return QMI_SERVICE_ERR;
    }

    let mut list = vec![QmiServiceInfo::default(); num_services as usize];
    num_entries = num_services;
    let rc2 = get_service_list(service_obj, list.as_mut_ptr(), &mut num_entries, &mut num_services);
    if rc2 != QMI_NO_ERR {
        return rc2;
    }

    for info in list.iter().take(num_entries as usize) {
        if (info.instance as u32) == instance_id {
            *service_info = *info;
            return QMI_NO_ERR;
        }
    }
    QMI_SERVICE_ERR
}

pub unsafe fn notifier_init(
    service_obj: QmiIdlServiceObjectType,
    os_params: *mut QmiCciOsSignal,
    user_handle: *mut QmiClientType,
) -> QmiClientErrorType {
    if service_obj.is_null() || user_handle.is_null() {
        return QMI_CLIENT_PARAM_ERR;
    }

    let service_id = match idl_get_service_id(service_obj) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let idl_version = idl_get_idl_version(service_obj).unwrap_or(0);

    if !os_params.is_null() {
        let rc = os_signal::signal_init(os_params);
        if rc != QMI_NO_ERR {
            return rc;
        }
    }

    let Some(entry) = insert_client(|handle| {
        Arc::new(ClientEntry {
            handle,
            service_obj,
            service_id,
            idl_version,
            is_notifier: true,
            server_node: 0,
            server_port: 0,
            os_params,
            txn_alloc: TxnIdAlloc::new(),
            err_notified: AtomicBool::new(false),
            state: PthreadMutex::new(ClientState {
                releasing: false,
                callbacks: Callbacks {
                    ind_cb: None,
                    ind_cb_data: ptr::null_mut(),
                    err_cb: None,
                    err_cb_data: ptr::null_mut(),
                    notify_cb: None,
                    notify_cb_data: ptr::null_mut(),
                    log_cb: None,
                    log_cb_data: ptr::null_mut(),
                },
                data_port: None,
                ctrl_token: None,
            }),
            txns: PthreadMutex::new(TxnList::new()),
        })
    }) else {
        return QMI_CLIENT_ALLOC_FAILURE;
    };

    if let Some(ctrl) = QrtrCtrlPort::global() {
        let token = ctrl.register_listener(
            service_id,
            idl_version,
            ctrl_event_dispatch,
            entry.handle as usize,
        );
        entry.state.lock().ctrl_token = Some(token);
    }

    // If matching service(s) are already registered on QRTR (e.g. another
    // listener already triggered NEW_LOOKUP on this service_id), signal
    // os_params immediately to match stock libqmi_cci.so notifier semantics.
    if !os_params.is_null() {
        let (_, total) = qrtr_lookup(service_id, idl_version, 0, &mut []);
        if total > 0 {
            os_signal::signal_set(os_params);
        }
    }

    *user_handle = entry.handle;
    QMI_NO_ERR
}

pub unsafe fn client_init(
    service_info: *mut QmiServiceInfo,
    service_obj: QmiIdlServiceObjectType,
    ind_cb: QmiClientIndCb,
    ind_cb_data: *mut c_void,
    os_params: *mut QmiCciOsSignal,
    user_handle: *mut QmiClientType,
) -> QmiClientErrorType {
    if service_info.is_null() || service_obj.is_null() || user_handle.is_null() {
        return QMI_CLIENT_PARAM_ERR;
    }

    let service_id = match idl_get_service_id(service_obj) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let idl_version = idl_get_idl_version(service_obj).unwrap_or(0);
    let _ = idl_get_max_service_len(service_obj);

    let info = *service_info;
    let node = info.qrtr_node();
    let port = info.qrtr_port();

    if !os_params.is_null() {
        let rc = os_signal::signal_init(os_params);
        if rc != QMI_NO_ERR {
            return rc;
        }
    }

    let Some(entry) = insert_client(|handle| {
        Arc::new(ClientEntry {
            handle,
            service_obj,
            service_id,
            idl_version,
            is_notifier: false,
            server_node: node,
            server_port: port,
            os_params,
            txn_alloc: TxnIdAlloc::new(),
            err_notified: AtomicBool::new(false),
            state: PthreadMutex::new(ClientState {
                releasing: false,
                callbacks: Callbacks {
                    ind_cb,
                    ind_cb_data,
                    err_cb: None,
                    err_cb_data: ptr::null_mut(),
                    notify_cb: None,
                    notify_cb_data: ptr::null_mut(),
                    log_cb: None,
                    log_cb_data: ptr::null_mut(),
                },
                data_port: None,
                ctrl_token: None,
            }),
            txns: PthreadMutex::new(TxnList::new()),
        })
    }) else {
        return QMI_CLIENT_ALLOC_FAILURE;
    };

    let handler = Arc::new(ClientDataHandler {
        handle_raw: entry.handle as usize,
        server_node: node,
        server_port: port,
    });

    let Some(data_port) = QrtrDataPort::new(handler) else {
        let _ = remove_client(entry.handle);
        return QMI_CLIENT_TRANSPORT_ERR;
    };

    let ctrl_token = QrtrCtrlPort::global().map(|ctrl| {
        ctrl.register_listener(
            service_id,
            idl_version,
            ctrl_event_dispatch,
            entry.handle as usize,
        )
    });

    {
        let mut st = entry.state.lock();
        st.data_port = Some(data_port);
        st.ctrl_token = ctrl_token;
    }

    *user_handle = entry.handle;
    QMI_NO_ERR
}

/// Ghidra-verified `qmi_client_init_instance.cfi`.
pub unsafe fn client_init_instance(
    service_obj: QmiIdlServiceObjectType,
    instance_id: QmiServiceInstance,
    ind_cb: QmiClientIndCb,
    ind_cb_data: *mut c_void,
    os_params: *mut QmiCciOsSignal,
    timeout: u32,
    user_handle: *mut QmiClientType,
) -> QmiClientErrorType {
    if service_obj.is_null() || user_handle.is_null() {
        return QMI_CLIENT_PARAM_ERR;
    }

    let mut info = QmiServiceInfo::default();
    if get_service_instance(service_obj, instance_id, &mut info) == QMI_NO_ERR {
        let rc = client_init(&mut info, service_obj, ind_cb, ind_cb_data, os_params, user_handle);
        if rc == QMI_NO_ERR {
            return QMI_NO_ERR;
        }
    }

    let mut notifier_sig = QmiCciOsSignal::zeroed();
    let mut notifier_handle: QmiClientType = ptr::null_mut();
    let nrc = notifier_init(service_obj, &mut notifier_sig, &mut notifier_handle);
    if nrc != QMI_NO_ERR {
        return nrc;
    }

    let deadline = if timeout > 0 {
        Some(crate::txn::monotonic_deadline_ms(timeout))
    } else {
        None
    };

    let final_rc = loop {
        if get_service_instance(service_obj, instance_id, &mut info) == QMI_NO_ERR {
            let rc =
                client_init(&mut info, service_obj, ind_cb, ind_cb_data, os_params, user_handle);
            if rc == QMI_NO_ERR {
                break QMI_NO_ERR;
            }
        }

        let wait_ms = match deadline {
            Some(dl) => {
                let rem = crate::txn::remaining_ms_until(dl);
                if rem == 0 {
                    break QMI_TIMEOUT_ERR;
                }
                rem
            }
            None => 0,
        };

        os_signal::signal_clear(&mut notifier_sig);
        let _ = os_signal::signal_wait(&mut notifier_sig, wait_ms);
        if notifier_sig.timed_out != 0 {
            break QMI_TIMEOUT_ERR;
        }
    };

    let _ = release(notifier_handle);
    os_signal::signal_deinit(&mut notifier_sig);
    final_rc
}

pub fn register_error_cb(
    user_handle: QmiClientType,
    err_cb: QmiClientErrorCb,
    err_cb_data: *mut c_void,
) -> QmiClientErrorType {
    let Some(entry) = lookup_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };
    let mut st = entry.state.lock();
    st.callbacks.err_cb = err_cb;
    st.callbacks.err_cb_data = err_cb_data;
    QMI_NO_ERR
}

pub fn register_log_cb(
    user_handle: QmiClientType,
    log_cb: QmiClientLogCb,
    log_cb_data: *mut c_void,
) -> QmiClientErrorType {
    let Some(entry) = lookup_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };
    let mut st = entry.state.lock();
    st.callbacks.log_cb = log_cb;
    st.callbacks.log_cb_data = log_cb_data;
    QMI_NO_ERR
}

pub fn register_notify_cb(
    user_handle: QmiClientType,
    notify_cb: QmiClientNotifyCb,
    notify_cb_data: *mut c_void,
) -> QmiClientErrorType {
    let Some(entry) = lookup_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };
    {
        let mut st = entry.state.lock();
        st.callbacks.notify_cb = notify_cb;
        st.callbacks.notify_cb_data = notify_cb_data;
    }
    // Stock libqmi_cci.so fires QMI_CLIENT_SERVICE_COUNT_INC immediately on
    // register_notify_cb() when matching service(s) are already up on QRTR,
    // because notifier_init() ran before notify_cb was installed.
    if entry.is_notifier {
        if let Some(cb) = notify_cb {
            let (_, total) = qrtr_lookup(entry.service_id, entry.idl_version, 0, &mut []);
            if total > 0 {
                unsafe {
                    cb(
                        entry.handle,
                        entry.service_obj,
                        QMI_CLIENT_SERVICE_COUNT_INC,
                        notify_cb_data,
                    );
                }
            }
        }
    }
    QMI_NO_ERR
}

pub fn release_async(
    user_handle: QmiClientType,
    release_cb: QmiClientReleaseCb,
    release_cb_data: *mut c_void,
) -> QmiClientErrorType {
    let Some(entry) = remove_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };

    let (data_port, ctrl_token) = {
        let mut st = entry.state.lock();
        st.releasing = true;
        (st.data_port.take(), st.ctrl_token.take())
    };

    if let Some(token) = ctrl_token {
        if let Some(ctrl) = QrtrCtrlPort::global() {
            ctrl.unregister_listener(token);
        }
    }

    let drained = {
        let mut txns = entry.txns.lock();
        txns.drain_all()
    };

    for st in drained.sync_txns {
        let _ = st.abort(QMI_SERVICE_ERR);
    }
    for at in drained.async_txns {
        invoke_async_cb(entry.handle, at, 0, QMI_SERVICE_ERR);
    }

    if let Some(port) = data_port {
        port.shutdown();
        drop(port);
    }

    if let Some(cb) = release_cb {
        unsafe {
            cb(release_cb_data);
        }
    }
    QMI_NO_ERR
}

pub fn release(user_handle: QmiClientType) -> QmiClientErrorType {
    release_async(user_handle, None, ptr::null_mut())
}

pub fn delete_async_txn(
    user_handle: QmiClientType,
    async_txn_handle: QmiTxnHandle,
) -> QmiClientErrorType {
    let Some(entry) = lookup_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };
    let mut txns = entry.txns.lock();
    match txns.delete_async_txn(async_txn_handle) {
        Ok(_) => QMI_NO_ERR,
        Err(e) => e,
    }
}

pub unsafe fn get_async_txn_id(
    user_handle: QmiClientType,
    async_txn_handle: QmiTxnHandle,
    txn_id: *mut u32,
) -> QmiClientErrorType {
    if txn_id.is_null() {
        return QMI_CLIENT_PARAM_ERR;
    }
    let Some(entry) = lookup_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };
    let txns = entry.txns.lock();
    match txns.get_async_txn_id(async_txn_handle) {
        Ok(id) => {
            *txn_id = id;
            QMI_NO_ERR
        }
        Err(e) => e,
    }
}

pub unsafe fn message_encode(
    user_handle: QmiClientType,
    req_resp_ind: i32,
    message_id: u32,
    p_src: *const c_void,
    src_len: u32,
    p_dst: *mut c_void,
    dst_len: u32,
    dst_encoded_len: *mut u32,
) -> QmiClientErrorType {
    let Some(entry) = lookup_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };
    idl_message_encode(
        entry.service_obj,
        req_resp_ind,
        message_id as u16,
        p_src,
        src_len,
        p_dst,
        dst_len,
        dst_encoded_len,
    )
}

pub unsafe fn message_decode(
    user_handle: QmiClientType,
    req_resp_ind: i32,
    message_id: u32,
    p_src: *const c_void,
    src_len: u32,
    p_dst: *mut c_void,
    dst_len: u32,
) -> QmiClientErrorType {
    let Some(entry) = lookup_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };
    idl_message_decode(
        entry.service_obj,
        req_resp_ind,
        message_id as u16,
        p_src,
        src_len,
        p_dst,
        dst_len,
    )
}

unsafe fn build_encoded_req_frame(
    entry: &ClientEntry,
    txn_id: u16,
    msg_id: u32,
    req_c_struct: *const c_void,
    req_c_struct_len: u32,
) -> Result<Vec<u8>, QmiClientErrorType> {
    let max_len = idl_get_max_message_len(
        entry.service_obj,
        QmiIdlTypeOfMessage::Request,
        msg_id as u16,
    )
    .unwrap_or(req_c_struct_len.max(256));

    let mut frame = vec![0u8; QMI_HEADER_SIZE + max_len as usize];
    let mut encoded_len: u32 = 0;

    if req_c_struct_len > 0 && !req_c_struct.is_null() {
        let rc = idl_message_encode(
            entry.service_obj,
            QmiIdlTypeOfMessage::Request as i32,
            msg_id as u16,
            req_c_struct,
            req_c_struct_len,
            frame[QMI_HEADER_SIZE..].as_mut_ptr() as *mut c_void,
            max_len,
            &mut encoded_len,
        );
        if rc != QMI_NO_ERR {
            return Err(rc);
        }
    }

    let hdr = QmiHeader::new(
        QMI_REQUEST_CONTROL_FLAG,
        txn_id,
        msg_id as u16,
        encoded_len as u16,
    );
    hdr.encode_into(&mut frame[..QMI_HEADER_SIZE])?;
    frame.truncate(QMI_HEADER_SIZE + encoded_len as usize);
    Ok(frame)
}

unsafe fn build_raw_req_frame(
    txn_id: u16,
    msg_id: u32,
    req_buf: *const c_void,
    req_buf_len: u32,
) -> Result<Vec<u8>, QmiClientErrorType> {
    let payload = if req_buf_len > 0 {
        if req_buf.is_null() {
            return Err(QMI_CLIENT_PARAM_ERR);
        }
        core::slice::from_raw_parts(req_buf as *const u8, req_buf_len as usize)
    } else {
        &[]
    };
    let hdr = QmiHeader::new(
        QMI_REQUEST_CONTROL_FLAG,
        txn_id,
        msg_id as u16,
        req_buf_len as u16,
    );
    hdr.build_frame(payload)
}

fn send_frame(entry: &ClientEntry, frame: &[u8]) -> QmiClientErrorType {
    let st = entry.state.lock();
    if st.releasing {
        return QMI_CLIENT_INVALID_CLNT;
    }
    match st.data_port.as_ref() {
        Some(port) => port.send(entry.server_node, entry.server_port, frame),
        None => QMI_CLIENT_TRANSPORT_ERR,
    }
}

#[allow(clippy::too_many_arguments)]
pub unsafe fn send_msg_async(
    user_handle: QmiClientType,
    msg_id: u32,
    req_c_struct: *mut c_void,
    req_c_struct_len: u32,
    resp_c_struct: *mut c_void,
    resp_c_struct_len: u32,
    resp_cb: QmiClientRecvMsgAsyncCb,
    resp_cb_data: *mut c_void,
    txn_handle: *mut QmiTxnHandle,
) -> QmiClientErrorType {
    let Some(entry) = lookup_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };
    let txn_id = entry.txn_alloc.alloc();
    let frame = match build_encoded_req_frame(&entry, txn_id, msg_id, req_c_struct, req_c_struct_len)
    {
        Ok(f) => f,
        Err(e) => return e,
    };

    let async_txn = AsyncTxn::new(
        txn_id,
        msg_id,
        resp_c_struct,
        resp_c_struct_len,
        AsyncRespCb::Decoded(resp_cb),
        resp_cb_data,
    );
    let handle_out = {
        let mut txns = entry.txns.lock();
        txns.insert_async(async_txn)
    };
    if !txn_handle.is_null() {
        *txn_handle = handle_out;
    }

    let rc = send_frame(&entry, &frame);
    if rc != QMI_NO_ERR {
        let mut txns = entry.txns.lock();
        let _ = txns.delete_async_txn(handle_out);
    }
    rc
}

#[allow(clippy::too_many_arguments)]
pub unsafe fn send_raw_msg_async(
    user_handle: QmiClientType,
    msg_id: u32,
    req_buf: *mut c_void,
    req_buf_len: u32,
    resp_buf: *mut c_void,
    resp_buf_len: u32,
    resp_cb: QmiClientRecvRawMsgAsyncCb,
    resp_cb_data: *mut c_void,
    txn_handle: *mut QmiTxnHandle,
) -> QmiClientErrorType {
    let Some(entry) = lookup_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };
    let txn_id = entry.txn_alloc.alloc();
    let frame = match build_raw_req_frame(txn_id, msg_id, req_buf, req_buf_len) {
        Ok(f) => f,
        Err(e) => return e,
    };

    let async_txn = AsyncTxn::new(
        txn_id,
        msg_id,
        resp_buf,
        resp_buf_len,
        AsyncRespCb::Raw(resp_cb),
        resp_cb_data,
    );
    let handle_out = {
        let mut txns = entry.txns.lock();
        txns.insert_async(async_txn)
    };
    if !txn_handle.is_null() {
        *txn_handle = handle_out;
    }

    let rc = send_frame(&entry, &frame);
    if rc != QMI_NO_ERR {
        let mut txns = entry.txns.lock();
        let _ = txns.delete_async_txn(handle_out);
    }
    rc
}

pub unsafe fn send_msg_sync(
    user_handle: QmiClientType,
    msg_id: u32,
    req_c_struct: *mut c_void,
    req_c_struct_len: u32,
    resp_c_struct: *mut c_void,
    resp_c_struct_len: u32,
    timeout_msecs: u32,
) -> QmiClientErrorType {
    let Some(entry) = lookup_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };
    let txn_id = entry.txn_alloc.alloc();
    let frame = match build_encoded_req_frame(&entry, txn_id, msg_id, req_c_struct, req_c_struct_len)
    {
        Ok(f) => f,
        Err(e) => return e,
    };

    let mut stack_sig = QmiCciOsSignal::zeroed();
    if os_signal::signal_init(&mut stack_sig) != QMI_NO_ERR {
        return QMI_INTERNAL_ERR;
    }

    let sync_txn = SyncTxn::new(
        txn_id,
        msg_id,
        resp_c_struct,
        resp_c_struct_len,
        false,
        &mut stack_sig,
    );

    {
        let mut txns = entry.txns.lock();
        txns.insert_sync(Arc::clone(&sync_txn));
    }

    let send_rc = send_frame(&entry, &frame);
    if send_rc != QMI_NO_ERR {
        let mut txns = entry.txns.lock();
        let _ = txns.remove_sync_by_id(txn_id);
        os_signal::signal_deinit(&mut stack_sig);
        return send_rc;
    }

    let (err, _actual_len) = sync_txn.wait_and_finalize(timeout_msecs);
    if err == QMI_TIMEOUT_ERR {
        let mut txns = entry.txns.lock();
        let _ = txns.remove_sync_by_id(txn_id);
    }
    os_signal::signal_deinit(&mut stack_sig);
    err
}

#[allow(clippy::too_many_arguments)]
pub unsafe fn send_raw_msg_sync(
    user_handle: QmiClientType,
    msg_id: u32,
    req_buf: *mut c_void,
    req_buf_len: u32,
    resp_buf: *mut c_void,
    resp_buf_len: u32,
    resp_buf_recv_len: *mut u32,
    timeout_msecs: u32,
) -> QmiClientErrorType {
    let Some(entry) = lookup_client(user_handle) else {
        return QMI_CLIENT_INVALID_CLNT;
    };
    let txn_id = entry.txn_alloc.alloc();
    let frame = match build_raw_req_frame(txn_id, msg_id, req_buf, req_buf_len) {
        Ok(f) => f,
        Err(e) => return e,
    };

    let mut stack_sig = QmiCciOsSignal::zeroed();
    if os_signal::signal_init(&mut stack_sig) != QMI_NO_ERR {
        return QMI_INTERNAL_ERR;
    }

    let sync_txn = SyncTxn::new(txn_id, msg_id, resp_buf, resp_buf_len, true, &mut stack_sig);

    {
        let mut txns = entry.txns.lock();
        txns.insert_sync(Arc::clone(&sync_txn));
    }

    let send_rc = send_frame(&entry, &frame);
    if send_rc != QMI_NO_ERR {
        let mut txns = entry.txns.lock();
        let _ = txns.remove_sync_by_id(txn_id);
        os_signal::signal_deinit(&mut stack_sig);
        return send_rc;
    }

    let (err, actual_len) = sync_txn.wait_and_finalize(timeout_msecs);
    if err == QMI_TIMEOUT_ERR {
        let mut txns = entry.txns.lock();
        let _ = txns.remove_sync_by_id(txn_id);
    }
    if !resp_buf_recv_len.is_null() {
        *resp_buf_recv_len = actual_len;
    }
    os_signal::signal_deinit(&mut stack_sig);
    err
}
