// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Core QMI CSI state machine: services, clients, 5-slot inline transaction pools,
//! recursive locking, RX dispatch, auto error responses, and TX encoding.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::abi::{
    qmi_csi_err_translate, QmiClientHandle, QmiCsiCbError, QmiCsiConnectCb, QmiCsiDisconnectCb,
    QmiCsiError, QmiCsiLogMsgCb, QmiCsiOptions, QmiCsiOsParams, QmiCsiProcessReqCb,
    QmiCsiResumeIndCb, QmiCsiServiceHandle, QmiCsiXport, QmiCsiXportOps, QmiCsiXportOptions,
    QmiIdlServiceObjectType, QmiReqHandle, DEFAULT_RATE_LIMITED_QUEUE_SIZE, INLINE_TXN_POOL_SIZE,
    MAX_ADDR_LEN, MAX_XPORTS, QMI_CSI_CB_NO_ERR, QMI_CSI_CB_NO_MEM, QMI_CSI_CB_REQ_HANDLED,
    QMI_CSI_CONN_REFUSED, QMI_CSI_ENCODE_ERROR, QMI_CSI_INTERNAL_ERR, QMI_CSI_INVALID_ARGS,
    QMI_CSI_INVALID_HANDLE, QMI_CSI_NO_ERR, QMI_CSI_NO_MEM, QMI_CSI_OPTIONS_INSTANCE_ID_VALID,
    QMI_CSI_OPTIONS_LOG_MSG_CB_VALID, QMI_CSI_OPTIONS_MAX_OUTSTANDING_INDS_VALID,
    QMI_CSI_OPTIONS_PRE_REQUEST_VALID, QMI_CSI_OPTIONS_RAW_REQUEST_VALID,
    QMI_CSI_OPTIONS_RESUME_VALID, QMI_ERR_ENCODING_V01, QMI_ERR_INTERNAL_V01,
    QMI_ERR_MALFORMED_MSG_V01, QMI_ERR_NONE_V01, QMI_ERR_NOT_SUPPORTED_V01, QMI_ERR_NO_MEMORY_V01,
    QMI_RESULT_FAILURE_V01,
};
use crate::encdec::{
    self, idl, QmiHeader, QMI_HEADER_SIZE, QMI_IDL_INDICATION, QMI_IDL_LIB_MESSAGE_ID_NOT_FOUND,
    QMI_IDL_REQUEST, QMI_IDL_RESPONSE, QMI_INDICATION_CONTROL_FLAG, QMI_REQUEST_CONTROL_FLAG,
    QMI_RESPONSE_CONTROL_FLAG,
};
use crate::neon;
use crate::sync::RecursiveMutex;
use crate::xport_qrtr;

// ============================================================================
// Global Locks & Tables (Exact Lock Hierarchy: CLIENT -> SERVICE, CLIENT -> TXN)
// ============================================================================

static CLIENT_LOCK: RecursiveMutex = RecursiveMutex::new();
static TXN_LOCK: RecursiveMutex = RecursiveMutex::new();
static SERVICE_LOCK: RecursiveMutex = RecursiveMutex::new();
static QRTR_SUPPORTED: AtomicI32 = AtomicI32::new(0);

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

#[derive(Clone, Copy)]
struct XportRegEntry {
    ops: *mut QmiCsiXportOps,
    xport_data: *mut c_void,
}

impl XportRegEntry {
    const fn empty() -> Self {
        Self {
            ops: ptr::null_mut(),
            xport_data: ptr::null_mut(),
        }
    }
}

struct ServiceRegistry {
    next_id: u32,
    ids: Vec<u32>,
    ptrs: Vec<*mut CsiService>,
    xports: [XportRegEntry; MAX_XPORTS],
    num_xports: usize,
}

impl ServiceRegistry {
    const fn new() -> Self {
        Self {
            next_id: 0,
            ids: Vec::new(),
            ptrs: Vec::new(),
            xports: [XportRegEntry::empty(); MAX_XPORTS],
            num_xports: 0,
        }
    }

    fn alloc_id(&mut self) -> u32 {
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }
        self.next_id
    }

    fn find(&self, handle_id: u32) -> *mut CsiService {
        if handle_id == 0 {
            return ptr::null_mut();
        }
        match neon::find_handle_u32(&self.ids, handle_id) {
            Some(idx) => self.ptrs[idx],
            None => ptr::null_mut(),
        }
    }

    fn remove(&mut self, svc: *mut CsiService) {
        if let Some(pos) = self.ptrs.iter().position(|&p| p == svc) {
            self.ids.swap_remove(pos);
            self.ptrs.swap_remove(pos);
        }
    }
}

struct ClientRegistry {
    next_id: u32,
    ids: Vec<u32>,
    ptrs: Vec<*mut CsiClient>,
}

impl ClientRegistry {
    const fn new() -> Self {
        Self {
            next_id: 0,
            ids: Vec::new(),
            ptrs: Vec::new(),
        }
    }

    fn alloc_id(&mut self) -> u32 {
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }
        self.next_id
    }

    fn find(&self, handle_id: u32) -> *mut CsiClient {
        if handle_id == 0 {
            return ptr::null_mut();
        }
        match neon::find_handle_u32(&self.ids, handle_id) {
            Some(idx) => self.ptrs[idx],
            None => ptr::null_mut(),
        }
    }

    fn remove(&mut self, clnt: *mut CsiClient) {
        if let Some(pos) = self.ptrs.iter().position(|&p| p == clnt) {
            self.ids.swap_remove(pos);
            self.ptrs.swap_remove(pos);
        }
    }
}

struct TxnRegistry {
    next_id: u32,
    ids: Vec<u32>,
    ptrs: Vec<*mut CsiTxn>,
}

impl TxnRegistry {
    const fn new() -> Self {
        Self {
            next_id: 0,
            ids: Vec::new(),
            ptrs: Vec::new(),
        }
    }

    fn alloc_id(&mut self) -> u32 {
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }
        self.next_id
    }

    fn find(&self, handle_id: u32) -> *mut CsiTxn {
        if handle_id == 0 {
            return ptr::null_mut();
        }
        match neon::find_handle_u32(&self.ids, handle_id) {
            Some(idx) => self.ptrs[idx],
            None => ptr::null_mut(),
        }
    }

    fn remove(&mut self, txn: *mut CsiTxn) {
        if let Some(pos) = self.ptrs.iter().position(|&p| p == txn) {
            self.ids.swap_remove(pos);
            self.ptrs.swap_remove(pos);
        }
    }
}

static SERVICES: SyncCell<ServiceRegistry> = SyncCell(UnsafeCell::new(ServiceRegistry::new()));
static CLIENTS: SyncCell<ClientRegistry> = SyncCell(UnsafeCell::new(ClientRegistry::new()));
static TXNS: SyncCell<TxnRegistry> = SyncCell(UnsafeCell::new(TxnRegistry::new()));

// ============================================================================
// Core Entities (`CsiService`, `CsiClient`, `CsiTxn`)
// ============================================================================

pub struct CsiTxn {
    pub handle_id: u32,
    pub client: *mut CsiClient,
    pub wire_txn_id: u16,
    /// `0..5` if allocated from `client.inline_pool`, `-1` if heap-allocated.
    pub pool_slot: i16,
    pub msg_id: u16,
}

impl CsiTxn {
    const fn zeroed() -> Self {
        Self {
            handle_id: 0,
            client: ptr::null_mut(),
            wire_txn_id: 0,
            pool_slot: -1,
            msg_id: 0,
        }
    }
}

pub struct CsiClient {
    pub handle_id: u32,
    pub xport: *mut QmiCsiXport,
    pub addr: [u8; MAX_ADDR_LEN],
    pub xport_client_data: *mut c_void,
    pub connection_handle: *mut c_void,
    pub service: *mut CsiService,
    pub next_ind_txn_id: u16,
    pub inline_pool_used: [bool; INLINE_TXN_POOL_SIZE],
    pub inline_pool: [CsiTxn; INLINE_TXN_POOL_SIZE],
    pub active_txns: Vec<*mut CsiTxn>,
}

pub struct CsiService {
    pub handle_id: u32,
    pub service_obj: QmiIdlServiceObjectType,
    pub connect_cb: QmiCsiConnectCb,
    pub disconnect_cb: QmiCsiDisconnectCb,
    pub process_req_cb: QmiCsiProcessReqCb,
    pub raw_req_cb: Option<QmiCsiProcessReqCb>,
    pub pre_req_cb: Option<QmiCsiProcessReqCb>,
    pub resume_ind_cb: Option<QmiCsiResumeIndCb>,
    pub log_msg_cb: Option<QmiCsiLogMsgCb>,
    pub service_cookie: *mut c_void,
    pub xport_options: QmiCsiXportOptions,
    pub xports: Vec<*mut QmiCsiXport>,
    pub clients: Vec<*mut CsiClient>,
    pub idl_version_with_inst: u32,
}

#[inline(always)]
fn id_to_handle(id: u32) -> *mut c_void {
    (id as usize) as *mut c_void
}

#[inline(always)]
fn handle_to_id(h: *mut c_void) -> u32 {
    (h as usize) as u32
}

#[inline]
unsafe fn read_addr_padded(addr: *const c_void, addr_len: u32) -> [u8; MAX_ADDR_LEN] {
    let mut out = [0u8; MAX_ADDR_LEN];
    let n = (addr_len as usize).min(MAX_ADDR_LEN);
    if n > 0 && !addr.is_null() {
        ptr::copy_nonoverlapping(addr.cast::<u8>(), out.as_mut_ptr(), n);
    }
    out
}

// ============================================================================
// Lifecycle & Transport Registration (`init`, `exit`, `xport_start`, `xport_stop`)
// ============================================================================

pub fn csi_init(qrtr_ops: *mut QmiCsiXportOps, ipcr_ops: *mut QmiCsiXportOps) {
    SERVICE_LOCK.ensure_init();
    CLIENT_LOCK.ensure_init();
    TXN_LOCK.ensure_init();

    let supported = xport_qrtr::qrtr_supported();
    QRTR_SUPPORTED.store(supported, Ordering::Release);

    let ops = if supported != 0 { qrtr_ops } else { ipcr_ops };
    unsafe {
        xport_start(ops, ptr::null_mut());
    }
    debug_init();
}

pub fn csi_exit(qrtr_ops: *mut QmiCsiXportOps, ipcr_ops: *mut QmiCsiXportOps) {
    let ops = if QRTR_SUPPORTED.load(Ordering::Acquire) != 0 {
        qrtr_ops
    } else {
        ipcr_ops
    };
    unsafe {
        xport_stop(ops, ptr::null_mut());
    }
}

pub unsafe fn xport_start(ops: *mut QmiCsiXportOps, xport_data: *mut c_void) {
    if ops.is_null() {
        return;
    }
    let ops_ref = &*ops;
    let has_send = ops_ref.send_legacy.is_some() || ops_ref.send.is_some();
    let has_open = ops_ref.open_legacy.is_some() || ops_ref.open.is_some();
    if !has_send || !has_open {
        return;
    }

    let _guard = SERVICE_LOCK.lock();
    let reg = &mut *SERVICES.0.get();

    // Deduplicate existing (ops, xport_data)
    for slot in &reg.xports {
        if slot.ops == ops && slot.xport_data == xport_data {
            return;
        }
    }
    // Insert into first empty slot
    for slot in &mut reg.xports {
        if slot.ops.is_null() {
            slot.ops = ops;
            slot.xport_data = xport_data;
            reg.num_xports += 1;
            return;
        }
    }
}

pub unsafe fn xport_stop(ops: *mut QmiCsiXportOps, xport_data: *mut c_void) {
    let _guard = SERVICE_LOCK.lock();
    let reg = &mut *SERVICES.0.get();
    for slot in &mut reg.xports {
        if slot.ops == ops && slot.xport_data == xport_data {
            slot.ops = ptr::null_mut();
            slot.xport_data = ptr::null_mut();
            reg.num_xports = reg.num_xports.saturating_sub(1);
        }
    }
}

// ============================================================================
// Debug Config Parser (`/vendor/etc/qmi_fw.conf`)
// ============================================================================

/// Parses `"QMI_CSI_DEBUG_LEVEL=<digit>"` from config bytes.
pub fn parse_debug_level_from_bytes(data: &[u8]) -> Option<u32> {
    const PREFIX: &[u8] = b"QMI_CSI_DEBUG_LEVEL=";
    for line in data.split(|&b| b == b'\n') {
        let trimmed = if let Some(stripped) = line.strip_suffix(b"\r") {
            stripped
        } else {
            line
        };
        if let Some(rest) = trimmed.strip_prefix(PREFIX) {
            if let Some(&digit) = rest.first() {
                if digit.is_ascii_digit() {
                    return Some((digit - b'0') as u32);
                }
            }
        }
    }
    None
}

pub fn debug_init() {
    extern "C" {
        fn open(pathname: *const core::ffi::c_char, flags: i32) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
    }
    const PATH: &[u8] = b"/vendor/etc/qmi_fw.conf\0";
    const O_RDONLY: i32 = 0;

    unsafe {
        let fd = open(PATH.as_ptr().cast::<core::ffi::c_char>(), O_RDONLY);
        if fd < 0 {
            return;
        }
        let mut buf = [0u8; 512];
        let mut total = 0usize;
        while total < buf.len() {
            let n = read(
                fd,
                buf.as_mut_ptr().add(total).cast::<c_void>(),
                buf.len() - total,
            );
            if n <= 0 {
                break;
            }
            total += n as usize;
        }
        let _ = close(fd);

        if let Some(level) = parse_debug_level_from_bytes(&buf[..total]) {
            crate::ffi::set_debug_level(level);
        }
    }
}

// ============================================================================
// Internal Client & Transaction Pool Helpers
// ============================================================================

/// Must be called with `CLIENT_LOCK` held.
unsafe fn find_client_by_addr_locked(
    xport: *mut QmiCsiXport,
    addr: *const c_void,
) -> *mut CsiClient {
    if xport.is_null() || addr.is_null() {
        return ptr::null_mut();
    }
    let svc = (*xport).service.cast::<CsiService>();
    if svc.is_null() {
        return ptr::null_mut();
    }
    let addr_len = ((*xport).addr_len as usize).min(MAX_ADDR_LEN);
    let target_addr = read_addr_padded(addr, addr_len as u32);

    for &clnt in &(*svc).clients {
        if (*clnt).xport == xport && neon::addr_eq(&(*clnt).addr, &target_addr, addr_len) {
            return clnt;
        }
    }
    ptr::null_mut()
}

/// Must be called with `CLIENT_LOCK` held.
unsafe fn create_client_locked(xport: *mut QmiCsiXport, addr: *const c_void) -> *mut CsiClient {
    let svc = (*xport).service.cast::<CsiService>();
    let reg = &mut *CLIENTS.0.get();
    let handle_id = reg.alloc_id();
    let addr_padded = read_addr_padded(addr, (*xport).addr_len);

    let clnt = Box::into_raw(Box::new(CsiClient {
        handle_id,
        xport,
        addr: addr_padded,
        xport_client_data: ptr::null_mut(),
        connection_handle: ptr::null_mut(),
        service: svc,
        next_ind_txn_id: 1,
        inline_pool_used: [false; INLINE_TXN_POOL_SIZE],
        inline_pool: [
            CsiTxn::zeroed(),
            CsiTxn::zeroed(),
            CsiTxn::zeroed(),
            CsiTxn::zeroed(),
            CsiTxn::zeroed(),
        ],
        active_txns: Vec::new(),
    }));

    (*svc).clients.push(clnt);
    reg.ids.push(handle_id);
    reg.ptrs.push(clnt);
    clnt
}

/// Must be called with `CLIENT_LOCK` held.
unsafe fn unlink_client_locked(svc: *mut CsiService, clnt: *mut CsiClient) {
    if !svc.is_null() {
        if let Some(pos) = (*svc).clients.iter().position(|&c| c == clnt) {
            (*svc).clients.swap_remove(pos);
        }
    }
    let reg = &mut *CLIENTS.0.get();
    reg.remove(clnt);
}

/// Must be called with `TXN_LOCK` held.
unsafe fn alloc_txn_locked(
    clnt: *mut CsiClient,
    wire_txn_id: u16,
    msg_id: u16,
) -> (*mut CsiTxn, u32) {
    let reg = &mut *TXNS.0.get();
    let handle_id = reg.alloc_id();

    let txn_ptr: *mut CsiTxn = if let Some(slot_idx) =
        (*clnt).inline_pool_used.iter().position(|&used| !used)
    {
        (*clnt).inline_pool_used[slot_idx] = true;
        let slot = &mut (*clnt).inline_pool[slot_idx];
        slot.handle_id = handle_id;
        slot.client = clnt;
        slot.wire_txn_id = wire_txn_id;
        slot.pool_slot = slot_idx as i16;
        slot.msg_id = msg_id;
        slot as *mut CsiTxn
    } else {
        Box::into_raw(Box::new(CsiTxn {
            handle_id,
            client: clnt,
            wire_txn_id,
            pool_slot: -1,
            msg_id,
        }))
    };

    (*clnt).active_txns.push(txn_ptr);
    reg.ids.push(handle_id);
    reg.ptrs.push(txn_ptr);
    (txn_ptr, handle_id)
}

/// Must be called with `TXN_LOCK` held.
unsafe fn remove_txn_locked(clnt: *mut CsiClient, txn: *mut CsiTxn) {
    if !clnt.is_null() {
        if let Some(pos) = (*clnt).active_txns.iter().position(|&t| t == txn) {
            (*clnt).active_txns.swap_remove(pos);
        }
    }
    let reg = &mut *TXNS.0.get();
    reg.remove(txn);
}

/// Must be called with `TXN_LOCK` held.
unsafe fn release_txn_locked(txn: *mut CsiTxn) {
    let pool_slot = (*txn).pool_slot;
    if pool_slot >= 0 {
        let clnt = (*txn).client;
        if !clnt.is_null() {
            (*clnt).inline_pool_used[pool_slot as usize] = false;
        }
    } else {
        drop(Box::from_raw(txn));
    }
}

/// Removes and releases all active transactions belonging to `clnt`.
unsafe fn clean_txns(clnt: *mut CsiClient) {
    let _txn_guard = TXN_LOCK.lock();
    let reg = &mut *TXNS.0.get();
    while let Some(txn) = (*clnt).active_txns.pop() {
        reg.remove(txn);
        release_txn_locked(txn);
    }
}

// ============================================================================
// Wire Send Helpers (`encode_and_send_resp`, `internal_send`)
// ============================================================================

#[inline]
unsafe fn invoke_xport_send(
    xport: *mut QmiCsiXport,
    addr: *mut c_void,
    buf: *mut u8,
    len: u32,
    flags: u32,
    client_data: *mut *mut c_void,
) -> QmiCsiError {
    if xport.is_null() || (*xport).ops.is_null() {
        return QMI_CSI_INTERNAL_ERR;
    }
    let ops = &*(*xport).ops;
    if let Some(send_legacy) = ops.send_legacy {
        send_legacy((*xport).handle, addr, buf, len, client_data)
    } else if let Some(send) = ops.send {
        send((*xport).handle, addr, buf, len, flags, client_data)
    } else {
        QMI_CSI_INTERNAL_ERR
    }
}

unsafe fn encode_and_send_resp(
    xport: *mut QmiCsiXport,
    addr: *mut c_void,
    msg_id: u16,
    txn_id: u16,
    qmi_err: u16,
) {
    let tlv_len = idl::qmi_idl_get_std_resp_tlv_len();
    let Some(total_len) = (tlv_len as usize).checked_add(QMI_HEADER_SIZE) else {
        return;
    };
    let mut frame = vec![0u8; total_len];
    if encdec::encode_std_resp_tlv(QMI_RESULT_FAILURE_V01, qmi_err, &mut frame[QMI_HEADER_SIZE..])
        != 0
    {
        return;
    }
    let hdr = QmiHeader::new(QMI_RESPONSE_CONTROL_FLAG, txn_id, msg_id, tlv_len as u16);
    hdr.encode_into(&mut frame[..QMI_HEADER_SIZE]);

    let _ = invoke_xport_send(
        xport,
        addr,
        frame.as_mut_ptr(),
        total_len as u32,
        0,
        ptr::null_mut(),
    );
}

#[allow(clippy::too_many_arguments)]
unsafe fn internal_send(
    svc: *mut CsiService,
    clnt: *mut CsiClient,
    msg_type: i32,
    txn_id: u16,
    msg_id: u32,
    in_buf: *mut c_void,
    in_len: u32,
    encode: i32,
) -> QmiCsiError {
    let max_encoded_len: u32;
    if encode == 0 {
        max_encoded_len = in_len;
    } else {
        let mut expected_c_len: u32 = 0;
        if idl::qmi_idl_get_message_c_struct_len(
            (*svc).service_obj,
            msg_type,
            msg_id as u16,
            &mut expected_c_len,
        ) != 0
            || expected_c_len != in_len
        {
            return QMI_CSI_ENCODE_ERROR;
        }
        let mut max_msg_len: u32 = 0;
        if idl::qmi_idl_get_max_message_len(
            (*svc).service_obj,
            msg_type,
            msg_id as u16,
            &mut max_msg_len,
        ) != 0
        {
            return QMI_CSI_ENCODE_ERROR;
        }
        max_encoded_len = max_msg_len;
    }

    let mut frame: Vec<u8>;
    let encoded_payload_len: u32;

    if in_buf.is_null() || in_len == 0 {
        frame = vec![0u8; QMI_HEADER_SIZE];
        encoded_payload_len = 0;
    } else {
        let Some(alloc_len) = (max_encoded_len as usize).checked_add(QMI_HEADER_SIZE) else {
            return QMI_CSI_INTERNAL_ERR;
        };
        frame = vec![0u8; alloc_len];
        if encode == 0 {
            neon::copy_payload(
                frame.as_mut_ptr().add(QMI_HEADER_SIZE),
                in_buf.cast::<u8>(),
                in_len as usize,
            );
            encoded_payload_len = in_len;
        } else {
            let mut out_len: u32 = 0;
            let rc = idl::qmi_idl_message_encode(
                (*svc).service_obj,
                msg_type,
                msg_id as u16,
                in_buf as *const c_void,
                in_len,
                frame.as_mut_ptr().add(QMI_HEADER_SIZE).cast::<c_void>(),
                max_encoded_len,
                &mut out_len,
            );
            if rc != 0 {
                return QMI_CSI_ENCODE_ERROR;
            }
            encoded_payload_len = out_len;
        }
    }

    if let Some(log_cb) = (*svc).log_msg_cb {
        log_cb(
            (*svc).service_obj,
            msg_type,
            msg_id & 0xFFFF,
            frame.as_ptr().add(QMI_HEADER_SIZE).cast::<c_void>(),
            encoded_payload_len,
            txn_id as u32,
        );
    }

    let is_ind = msg_type == QMI_IDL_INDICATION;
    let cntl_flag = if is_ind {
        QMI_INDICATION_CONTROL_FLAG
    } else {
        QMI_RESPONSE_CONTROL_FLAG
    };
    let hdr = QmiHeader::new(cntl_flag, txn_id, msg_id as u16, encoded_payload_len as u16);
    hdr.encode_into(&mut frame[..QMI_HEADER_SIZE]);

    let Some(total_wire_len) = encoded_payload_len.checked_add(QMI_HEADER_SIZE as u32) else {
        return QMI_CSI_INTERNAL_ERR;
    };
    let flags = u32::from(is_ind);

    if clnt.is_null() {
        // Broadcast indication to all connected clients of `svc`, ignoring per-client errors.
        for &c in &(*svc).clients {
            let _ = invoke_xport_send(
                (*c).xport,
                (*c).addr.as_mut_ptr().cast::<c_void>(),
                frame.as_mut_ptr(),
                total_wire_len,
                flags,
                &mut (*c).xport_client_data,
            );
        }
        QMI_CSI_NO_ERR
    } else {
        invoke_xport_send(
            (*clnt).xport,
            (*clnt).addr.as_mut_ptr().cast::<c_void>(),
            frame.as_mut_ptr(),
            total_wire_len,
            flags,
            &mut (*clnt).xport_client_data,
        )
    }
}

// ============================================================================
// Transport-Facing Callbacks (`connect`, `recv`, `resume_client`, `disconnect`, `closed`)
// ============================================================================

pub unsafe fn xport_connect(xport: *mut QmiCsiXport, addr: *mut c_void) -> QmiCsiError {
    if xport.is_null() || addr.is_null() || (*xport).service.is_null() {
        return QMI_CSI_INTERNAL_ERR;
    }

    let (client_id, connect_cb, svc_cookie) = {
        let _guard = CLIENT_LOCK.lock();
        if !find_client_by_addr_locked(xport, addr).is_null() {
            return QMI_CSI_NO_ERR;
        }
        let clnt = create_client_locked(xport, addr);
        let svc = (*clnt).service;
        ((*clnt).handle_id, (*svc).connect_cb, (*svc).service_cookie)
    };

    let mut conn_handle: *mut c_void = ptr::null_mut();
    let cb_rc: QmiCsiCbError = connect_cb(id_to_handle(client_id), svc_cookie, &mut conn_handle);

    let _guard = CLIENT_LOCK.lock();
    let clnt = (*CLIENTS.0.get()).find(client_id);
    if cb_rc == QMI_CSI_CB_NO_ERR {
        if clnt.is_null() {
            QMI_CSI_INTERNAL_ERR
        } else {
            (*clnt).connection_handle = conn_handle;
            QMI_CSI_NO_ERR
        }
    } else {
        if !clnt.is_null() {
            let svc = (*clnt).service;
            unlink_client_locked(svc, clnt);
            clean_txns(clnt);
            drop(Box::from_raw(clnt));
        }
        if cb_rc == QMI_CSI_CB_NO_MEM {
            QMI_CSI_NO_MEM
        } else {
            QMI_CSI_CONN_REFUSED
        }
    }
}

pub unsafe fn xport_recv(
    xport: *mut QmiCsiXport,
    addr: *mut c_void,
    buf: *mut u8,
    len: u32,
) -> QmiCsiError {
    if xport.is_null() || addr.is_null() || buf.is_null() || (len as usize) < QMI_HEADER_SIZE {
        return QMI_CSI_INTERNAL_ERR;
    }
    let svc = (*xport).service.cast::<CsiService>();
    if svc.is_null() {
        return QMI_CSI_INTERNAL_ERR;
    }

    let wire = core::slice::from_raw_parts(buf, len as usize);
    let Some(hdr) = QmiHeader::decode(wire) else {
        return QMI_CSI_INTERNAL_ERR;
    };

    if hdr.cntl_flag != QMI_REQUEST_CONTROL_FLAG {
        encode_and_send_resp(xport, addr, hdr.msg_id, hdr.txn_id, QMI_ERR_MALFORMED_MSG_V01);
        return QMI_CSI_NO_ERR;
    }

    let payload_len = len - (QMI_HEADER_SIZE as u32);
    if payload_len != (hdr.msg_len as u32) {
        encode_and_send_resp(xport, addr, hdr.msg_id, hdr.txn_id, QMI_ERR_NO_MEMORY_V01);
        return QMI_CSI_NO_ERR;
    }

    // Look up or auto-connect client and allocate transaction handle.
    let (txn_handle_id, conn_handle, svc_cookie) = {
        let mut clnt_guard = CLIENT_LOCK.lock();
        let mut clnt = find_client_by_addr_locked(xport, addr);
        if clnt.is_null() {
            drop(clnt_guard);
            let conn_rc = xport_connect(xport, addr);
            if conn_rc != QMI_CSI_NO_ERR {
                encode_and_send_resp(
                    xport,
                    addr,
                    hdr.msg_id,
                    hdr.txn_id,
                    qmi_csi_err_translate(conn_rc),
                );
                return QMI_CSI_NO_ERR;
            }
            clnt_guard = CLIENT_LOCK.lock();
            clnt = find_client_by_addr_locked(xport, addr);
            if clnt.is_null() {
                drop(clnt_guard);
                encode_and_send_resp(xport, addr, hdr.msg_id, hdr.txn_id, QMI_ERR_INTERNAL_V01);
                return QMI_CSI_NO_ERR;
            }
        }

        let (_txn_ptr, tid) = {
            let _txn_guard = TXN_LOCK.lock();
            alloc_txn_locked(clnt, hdr.txn_id, hdr.msg_id)
        };
        let result = (tid, (*clnt).connection_handle, (*svc).service_cookie);
        drop(clnt_guard);
        result
    };

    let req_handle = id_to_handle(txn_handle_id);
    let payload_ptr = buf.add(QMI_HEADER_SIZE);

    if let Some(log_cb) = (*svc).log_msg_cb {
        log_cb(
            (*svc).service_obj,
            QMI_IDL_REQUEST,
            hdr.msg_id as u32,
            payload_ptr.cast::<c_void>(),
            hdr.msg_len as u32,
            hdr.txn_id as u32,
        );
    }

    let cleanup_txn_and_err = |err_code: u16| {
        {
            let _txn_guard = TXN_LOCK.lock();
            let txn = (*TXNS.0.get()).find(txn_handle_id);
            if !txn.is_null() {
                remove_txn_locked((*txn).client, txn);
                release_txn_locked(txn);
            }
        }
        encode_and_send_resp(xport, addr, hdr.msg_id, hdr.txn_id, err_code);
    };

    // Optional pre_request_cb
    if let Some(pre_cb) = (*svc).pre_req_cb {
        let raw_ptr = if hdr.msg_len != 0 {
            payload_ptr.cast::<c_void>()
        } else {
            ptr::null_mut()
        };
        let pre_rc = pre_cb(
            conn_handle,
            req_handle,
            hdr.msg_id as u32,
            raw_ptr,
            hdr.msg_len as u32,
            svc_cookie,
        );
        if pre_rc == QMI_CSI_CB_REQ_HANDLED {
            return QMI_CSI_NO_ERR;
        }
        if pre_rc != QMI_CSI_CB_NO_ERR {
            cleanup_txn_and_err(QMI_ERR_NOT_SUPPORTED_V01);
            return QMI_CSI_NO_ERR;
        }
    }

    // Lookup decoded C struct length
    let mut c_struct_len: u32 = 0;
    let len_rc = idl::qmi_idl_get_message_c_struct_len(
        (*svc).service_obj,
        QMI_IDL_REQUEST,
        hdr.msg_id,
        &mut c_struct_len,
    );

    if len_rc != 0 {
        if len_rc == QMI_IDL_LIB_MESSAGE_ID_NOT_FOUND {
            if let Some(raw_cb) = (*svc).raw_req_cb {
                let raw_ptr = if hdr.msg_len != 0 {
                    payload_ptr.cast::<c_void>()
                } else {
                    ptr::null_mut()
                };
                let raw_rc = raw_cb(
                    conn_handle,
                    req_handle,
                    hdr.msg_id as u32,
                    raw_ptr,
                    hdr.msg_len as u32,
                    svc_cookie,
                );
                if raw_rc == QMI_CSI_CB_NO_ERR {
                    return QMI_CSI_NO_ERR;
                }
                cleanup_txn_and_err(QMI_ERR_INTERNAL_V01);
                return QMI_CSI_NO_ERR;
            }
        }
        cleanup_txn_and_err(QMI_ERR_ENCODING_V01);
        return QMI_CSI_NO_ERR;
    }

    // Decode payload (passing full u32 c_struct_len, avoiding stock u16 truncation bug)
    let mut decoded_storage: Vec<u8> = Vec::new();
    let decoded_ptr: *mut c_void = if c_struct_len == 0 {
        ptr::null_mut()
    } else {
        decoded_storage = vec![0u8; c_struct_len as usize];
        let dec_rc = idl::qmi_idl_message_decode(
            (*svc).service_obj,
            QMI_IDL_REQUEST,
            hdr.msg_id,
            payload_ptr.cast::<c_void>(),
            payload_len,
            decoded_storage.as_mut_ptr().cast::<c_void>(),
            c_struct_len,
        );
        if dec_rc != 0 {
            let wire_err = if dec_rc > 0 {
                dec_rc as u16
            } else {
                QMI_ERR_ENCODING_V01
            };
            cleanup_txn_and_err(wire_err);
            return QMI_CSI_NO_ERR;
        }
        decoded_storage.as_mut_ptr().cast::<c_void>()
    };

    let proc_rc = ((*svc).process_req_cb)(
        conn_handle,
        req_handle,
        hdr.msg_id as u32,
        decoded_ptr,
        c_struct_len,
        svc_cookie,
    );
    drop(decoded_storage);

    if proc_rc != QMI_CSI_CB_NO_ERR {
        cleanup_txn_and_err(QMI_ERR_NONE_V01);
    }
    QMI_CSI_NO_ERR
}

pub unsafe fn xport_resume_client(xport: *mut QmiCsiXport, addr: *mut c_void) {
    if xport.is_null() || addr.is_null() || (*xport).service.is_null() {
        return;
    }
    let snapshot = {
        let _guard = CLIENT_LOCK.lock();
        let clnt = find_client_by_addr_locked(xport, addr);
        if clnt.is_null() {
            return;
        }
        let svc = (*xport).service.cast::<CsiService>();
        (
            (*svc).resume_ind_cb,
            (*clnt).handle_id,
            (*clnt).connection_handle,
            (*svc).service_cookie,
        )
    };
    if let (Some(resume_cb), cid, conn_handle, cookie) = snapshot {
        resume_cb(id_to_handle(cid), conn_handle, cookie);
    }
}

pub unsafe fn xport_disconnect(xport: *mut QmiCsiXport, addr: *mut c_void) -> QmiCsiError {
    if xport.is_null() || addr.is_null() {
        return QMI_CSI_INTERNAL_ERR;
    }
    let svc = (*xport).service.cast::<CsiService>();
    if svc.is_null() {
        return QMI_CSI_INTERNAL_ERR;
    }

    let _guard = CLIENT_LOCK.lock();
    let clnt = find_client_by_addr_locked(xport, addr);
    if !clnt.is_null() {
        unlink_client_locked(svc, clnt);
        // Stock ABI: `disconnect_cb` executes under recursive `client_list_lock`.
        ((*svc).disconnect_cb)((*clnt).connection_handle, (*svc).service_cookie);
        clean_txns(clnt);
        drop(Box::from_raw(clnt));
    }
    QMI_CSI_NO_ERR
}

pub unsafe fn xport_closed(xport: *mut QmiCsiXport) {
    if xport.is_null() {
        return;
    }
    let svc = (*xport).service.cast::<CsiService>();
    if svc.is_null() {
        return;
    }

    // 1. Clean and remove every client owned by this xport.
    {
        let _guard = CLIENT_LOCK.lock();
        let owned: Vec<*mut CsiClient> = (*svc)
            .clients
            .iter()
            .copied()
            .filter(|&c| (*c).xport == xport)
            .collect();
        for clnt in owned {
            clean_txns(clnt);
            unlink_client_locked(svc, clnt);
            drop(Box::from_raw(clnt));
        }
    }

    // 2. Unlink xport from service; free xport; if last xport, unlink & free service.
    let free_svc = {
        let _guard = SERVICE_LOCK.lock();
        if let Some(pos) = (*svc).xports.iter().position(|&x| x == xport) {
            (*svc).xports.swap_remove(pos);
        }
        drop(Box::from_raw(xport));
        if (*svc).xports.is_empty() {
            if (*svc).handle_id != 0 {
                (*SERVICES.0.get()).remove(svc);
            }
            true
        } else {
            false
        }
    };

    if free_svc {
        drop(Box::from_raw(svc));
    }
}

// ============================================================================
// Public Service Registration, Event Handling, Response & Indication APIs
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub unsafe fn register_with_options(
    service_obj: QmiIdlServiceObjectType,
    connect_cb: Option<QmiCsiConnectCb>,
    disconnect_cb: Option<QmiCsiDisconnectCb>,
    process_req_cb: Option<QmiCsiProcessReqCb>,
    service_cookie: *mut c_void,
    os_params: *mut QmiCsiOsParams,
    options: *const QmiCsiOptions,
    service_provider: *mut QmiCsiServiceHandle,
) -> QmiCsiError {
    let (Some(connect_cb), Some(disconnect_cb), Some(process_req_cb)) =
        (connect_cb, disconnect_cb, process_req_cb)
    else {
        return QMI_CSI_INTERNAL_ERR;
    };
    if service_obj.is_null() || service_provider.is_null() {
        return QMI_CSI_INTERNAL_ERR;
    }
    *service_provider = ptr::null_mut();

    let mut service_id: u32 = 0;
    let mut idl_version: u32 = 0;
    let mut max_service_len: u32 = 0;
    if idl::qmi_idl_get_service_id(service_obj, &mut service_id) != 0
        || idl::qmi_idl_get_idl_version(service_obj, &mut idl_version) != 0
        || idl::qmi_idl_get_max_service_len(service_obj, &mut max_service_len) != 0
    {
        return QMI_CSI_INTERNAL_ERR;
    }

    let Some(max_rx_len) = max_service_len.checked_add(QMI_HEADER_SIZE as u32) else {
        return QMI_CSI_INTERNAL_ERR;
    };

    let mut version_with_inst = idl_version;
    let mut rate_limit = DEFAULT_RATE_LIMITED_QUEUE_SIZE;
    let mut raw_req_cb = None;
    let mut pre_req_cb = None;
    let mut resume_ind_cb = None;
    let mut log_msg_cb = None;

    if !options.is_null() {
        let opt = &*options;
        let mask = opt.options_set;
        if (mask & QMI_CSI_OPTIONS_INSTANCE_ID_VALID) != 0 {
            version_with_inst |= (opt.instance_id & 0xFF) << 8;
        }
        if (mask & QMI_CSI_OPTIONS_MAX_OUTSTANDING_INDS_VALID) != 0 && opt.max_outstanding_inds != 0
        {
            rate_limit = opt.max_outstanding_inds;
        }
        if (mask & QMI_CSI_OPTIONS_RAW_REQUEST_VALID) != 0 {
            raw_req_cb = opt.raw_request_cb;
        }
        if (mask & QMI_CSI_OPTIONS_PRE_REQUEST_VALID) != 0 {
            pre_req_cb = opt.pre_request_cb;
        }
        if (mask & QMI_CSI_OPTIONS_RESUME_VALID) != 0 {
            resume_ind_cb = opt.resume_ind_cb;
        }
        if (mask & QMI_CSI_OPTIONS_LOG_MSG_CB_VALID) != 0 {
            log_msg_cb = opt.log_msg_cb;
        }
    }

    if !os_params.is_null() {
        (*os_params).reset();
    }

    let svc = Box::into_raw(Box::new(CsiService {
        handle_id: 0,
        service_obj,
        connect_cb,
        disconnect_cb,
        process_req_cb,
        raw_req_cb,
        pre_req_cb,
        resume_ind_cb,
        log_msg_cb,
        service_cookie,
        xport_options: QmiCsiXportOptions {
            rate_limited_queue_size: rate_limit,
        },
        xports: Vec::new(),
        clients: Vec::new(),
        idl_version_with_inst: version_with_inst,
    }));

    // Snapshot registered transports under SERVICE_LOCK.
    let registered_xports: Vec<XportRegEntry> = {
        let _guard = SERVICE_LOCK.lock();
        let reg = &*SERVICES.0.get();
        reg.xports
            .iter()
            .copied()
            .filter(|e| !e.ops.is_null())
            .collect()
    };

    let mut any_registered = false;
    for entry in registered_xports {
        let ops_ref = &*entry.ops;
        let addr_len = match ops_ref.addr_len {
            Some(f) => f().min(MAX_ADDR_LEN as u32),
            None => 0,
        };
        let xp = Box::into_raw(Box::new(QmiCsiXport {
            ops: entry.ops,
            addr_len,
            _pad: 0,
            handle: ptr::null_mut(),
            service: svc.cast::<c_void>(),
        }));

        let handle = if let Some(open_legacy) = ops_ref.open_legacy {
            open_legacy(entry.xport_data, xp, max_rx_len, os_params)
        } else if let Some(open_fn) = ops_ref.open {
            open_fn(
                entry.xport_data,
                xp,
                max_rx_len,
                os_params,
                &mut (*svc).xport_options,
            )
        } else {
            ptr::null_mut()
        };

        if handle.is_null() {
            drop(Box::from_raw(xp));
            continue;
        }
        (*xp).handle = handle;
        (*svc).xports.push(xp);

        if let Some(reg_fn) = ops_ref.reg {
            if reg_fn(handle, service_id, (*svc).idl_version_with_inst) == QMI_CSI_NO_ERR {
                any_registered = true;
            }
        }
    }

    if any_registered {
        let _guard = SERVICE_LOCK.lock();
        let reg = &mut *SERVICES.0.get();
        let sid = reg.alloc_id();
        (*svc).handle_id = sid;
        reg.ids.push(sid);
        reg.ptrs.push(svc);
        *service_provider = id_to_handle(sid);
        return QMI_CSI_NO_ERR;
    }

    // Registration failed: close all opened xports (last `xport_closed` frees `svc`).
    let to_close: Vec<(Option<crate::abi::XportCloseFn>, *mut c_void)> = (*svc)
        .xports
        .iter()
        .map(|&xp| ((*(*xp).ops).close, (*xp).handle))
        .collect();

    if to_close.is_empty() {
        drop(Box::from_raw(svc));
    } else {
        for (close_fn, handle) in to_close {
            if let Some(f) = close_fn {
                f(handle);
            }
        }
    }
    QMI_CSI_INTERNAL_ERR
}

pub unsafe fn handle_event(
    service_provider: QmiCsiServiceHandle,
    os_params: *mut QmiCsiOsParams,
) -> QmiCsiError {
    let targets: Vec<(crate::abi::XportHandleEventFn, *mut c_void)> = {
        let _guard = SERVICE_LOCK.lock();
        let svc = (*SERVICES.0.get()).find(handle_to_id(service_provider));
        if svc.is_null() {
            return QMI_CSI_INVALID_HANDLE;
        }
        (*svc)
            .xports
            .iter()
            .filter_map(|&xp| {
                if xp.is_null() || (*xp).ops.is_null() {
                    None
                } else {
                    (*(*xp).ops).handle_event.map(|f| (f, (*xp).handle))
                }
            })
            .collect()
    };

    for (func, handle) in targets {
        func(handle, os_params);
    }
    QMI_CSI_NO_ERR
}

pub unsafe fn unregister(service_provider: QmiCsiServiceHandle) -> QmiCsiError {
    let targets: Vec<(crate::abi::XportCloseFn, *mut c_void)> = {
        let _guard = SERVICE_LOCK.lock();
        let svc = (*SERVICES.0.get()).find(handle_to_id(service_provider));
        if svc.is_null() {
            return QMI_CSI_INVALID_HANDLE;
        }
        (*svc)
            .xports
            .iter()
            .filter_map(|&xp| {
                if xp.is_null() || (*xp).ops.is_null() {
                    None
                } else {
                    (*(*xp).ops).close.map(|f| (f, (*xp).handle))
                }
            })
            .collect()
    };

    for (close_fn, handle) in targets {
        close_fn(handle);
    }
    QMI_CSI_NO_ERR
}

pub unsafe fn get_txn_id(req_handle: QmiReqHandle, txn_id: *mut u32) -> QmiCsiError {
    if txn_id.is_null() {
        return QMI_CSI_INTERNAL_ERR;
    }
    let _guard = TXN_LOCK.lock();
    let txn = (*TXNS.0.get()).find(handle_to_id(req_handle));
    if txn.is_null() {
        return QMI_CSI_INVALID_HANDLE;
    }
    *txn_id = (*txn).wire_txn_id as u32;
    QMI_CSI_NO_ERR
}

pub unsafe fn send_resp_internal(
    req_handle: QmiReqHandle,
    msg_id: u32,
    resp: *mut c_void,
    resp_len: u32,
    encode: i32,
) -> QmiCsiError {
    if resp_len == 0 {
        return QMI_CSI_INVALID_ARGS;
    }
    let _guard = TXN_LOCK.lock();
    if (msg_id >> 16) != 0 {
        return QMI_CSI_INVALID_HANDLE;
    }
    let txn = (*TXNS.0.get()).find(handle_to_id(req_handle));
    if txn.is_null() {
        return QMI_CSI_INVALID_HANDLE;
    }
    if ((*txn).msg_id as u32) != (msg_id & 0xFFFF) {
        return QMI_CSI_INVALID_HANDLE;
    }
    let clnt = (*txn).client;
    if clnt.is_null() || (*clnt).service.is_null() || (*clnt).xport.is_null() {
        return QMI_CSI_INVALID_HANDLE;
    }

    let wire_txn_id = (*txn).wire_txn_id;
    let svc = (*clnt).service;
    remove_txn_locked(clnt, txn);
    let rc = internal_send(
        svc,
        clnt,
        QMI_IDL_RESPONSE,
        wire_txn_id,
        msg_id,
        resp,
        resp_len,
        encode,
    );
    release_txn_locked(txn);
    rc
}

pub unsafe fn send_ind_internal(
    client_handle: QmiClientHandle,
    msg_id: u32,
    ind: *mut c_void,
    ind_len: u32,
    encode: i32,
) -> QmiCsiError {
    let _guard = CLIENT_LOCK.lock();
    let clnt = (*CLIENTS.0.get()).find(handle_to_id(client_handle));
    if clnt.is_null() || (*clnt).service.is_null() || (*clnt).xport.is_null() {
        return QMI_CSI_INVALID_HANDLE;
    }
    let txn_id = (*clnt).next_ind_txn_id;
    let rc = internal_send(
        (*clnt).service,
        clnt,
        QMI_IDL_INDICATION,
        txn_id,
        msg_id,
        ind,
        ind_len,
        encode,
    );
    if rc == QMI_CSI_NO_ERR {
        (*clnt).next_ind_txn_id = if txn_id == 0xFFFF { 1 } else { txn_id + 1 };
    }
    rc
}

pub unsafe fn send_broadcast_ind_internal(
    service_provider: QmiCsiServiceHandle,
    msg_id: u32,
    ind: *mut c_void,
    ind_len: u32,
    encode: i32,
) -> QmiCsiError {
    let _clnt_guard = CLIENT_LOCK.lock();
    let _svc_guard = SERVICE_LOCK.lock();
    let svc = (*SERVICES.0.get()).find(handle_to_id(service_provider));
    if svc.is_null() {
        return QMI_CSI_INVALID_HANDLE;
    }
    internal_send(
        svc,
        ptr::null_mut(),
        QMI_IDL_INDICATION,
        0,
        msg_id,
        ind,
        ind_len,
        encode,
    )
}

#[cfg(test)]
pub(crate) unsafe fn test_clear_xport_registry() {
    let _guard = SERVICE_LOCK.lock();
    let reg = &mut *SERVICES.0.get();
    reg.xports = [XportRegEntry::empty(); MAX_XPORTS];
    reg.num_xports = 0;
}

#[cfg(test)]
pub(crate) unsafe fn test_set_client_ind_txn_id(client_handle: QmiClientHandle, val: u16) {
    let _guard = CLIENT_LOCK.lock();
    let clnt = (*CLIENTS.0.get()).find(handle_to_id(client_handle));
    if !clnt.is_null() {
        (*clnt).next_ind_txn_id = val;
    }
}
