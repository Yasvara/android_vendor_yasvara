//! C ABI FFI exports for `vendor/lib64/libqmi_cci.so` (39 exported functions + internal vtable callbacks).

use core::ffi::{c_int, c_void};
use core::ptr;

use crate::abi::{
    QmiCciOsSignal, QmiClientErrorCb, QmiClientErrorType, QmiClientIndCb, QmiClientLogCb,
    QmiClientNotifyCb, QmiClientRecvMsgAsyncCb, QmiClientRecvRawMsgAsyncCb, QmiClientReleaseCb,
    QmiClientType, QmiIdlServiceObjectType, QmiServiceInfo, QmiServiceInstance, QmiTxnHandle,
    QMI_CLIENT_PARAM_ERR, QMI_NO_ERR,
};
use crate::client_table;
use crate::os_signal;
use crate::xport_qrtr::{self, QrtrCtrlPort};

// ============================================================================
// Lifecycle & Framework Initialization (4 functions)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_init() {
    client_table::cci_init();
}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_deinit() {
    client_table::cci_deinit();
}

#[no_mangle]
pub unsafe extern "C" fn qmi_fw_cci_init() {
    client_table::fw_cci_init();
}

#[no_mangle]
pub unsafe extern "C" fn qmi_fw_cci_deinit() {
    client_table::fw_cci_deinit();
}

// ============================================================================
// OS Signal, TX Queue & Transport Layer (15 functions)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_flush_tx_q(clnt: *mut c_void) {
    client_table::flush_tx_q(clnt);
}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_os_signal_wait(
    sig: *mut QmiCciOsSignal,
    timeout_ms: u32,
) -> c_int {
    os_signal::signal_wait(sig, timeout_ms)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_qmux_xport_register(_instance: c_int) -> c_int {
    QMI_NO_ERR
}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_qmux_xport_unregister(_instance: c_int) -> c_int {
    QMI_NO_ERR
}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_xport_closed(_xp: *mut c_void) {}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_xport_event_new_server(_xp: *mut c_void, _addr: *mut c_void) {}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_xport_event_remove_server(_xp: *mut c_void, _addr: *mut c_void) {}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_xport_event_server_error(
    _xp: *mut c_void,
    _addr: *mut c_void,
    _error: c_int,
) {
}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_xport_ipcr_deinit() {}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_xport_qrtr_deinit() {
    QrtrCtrlPort::deinit_global();
}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_xport_recv(
    _xp: *mut c_void,
    _addr: *mut c_void,
    _buf: *mut u8,
    _len: u32,
) -> c_int {
    QMI_NO_ERR
}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_xport_resume(_xp: *mut c_void) {}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_xport_start(_ops: *const c_void, _xport_data: *mut c_void) {}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_xport_stop(_ops: *const c_void, _xport_data: *mut c_void) {}

#[no_mangle]
pub unsafe extern "C" fn qmi_cci_xprt_qrtr_supported() -> c_int {
    xport_qrtr::qrtr_supported()
}

// ============================================================================
// QMI Client Public API (20 functions)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn qmi_client_delete_async_txn(
    user_handle: QmiClientType,
    async_txn_handle: QmiTxnHandle,
) -> QmiClientErrorType {
    client_table::delete_async_txn(user_handle, async_txn_handle)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_get_any_service(
    service_obj: QmiIdlServiceObjectType,
    service_info: *mut QmiServiceInfo,
) -> QmiClientErrorType {
    client_table::get_any_service(service_obj, service_info)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_get_async_txn_id(
    user_handle: QmiClientType,
    async_txn_handle: QmiTxnHandle,
    txn_id: *mut u32,
) -> QmiClientErrorType {
    client_table::get_async_txn_id(user_handle, async_txn_handle, txn_id)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_get_instance_id(
    service_info: *const QmiServiceInfo,
    instance_id: *mut QmiServiceInstance,
) -> QmiClientErrorType {
    client_table::get_instance_id(service_info, instance_id)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_get_service_instance(
    service_obj: QmiIdlServiceObjectType,
    instance_id: QmiServiceInstance,
    service_info: *mut QmiServiceInfo,
) -> QmiClientErrorType {
    client_table::get_service_instance(service_obj, instance_id, service_info)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_get_service_list(
    service_obj: QmiIdlServiceObjectType,
    service_info_array: *mut QmiServiceInfo,
    num_entries: *mut u32,
    num_services: *mut u32,
) -> QmiClientErrorType {
    client_table::get_service_list(service_obj, service_info_array, num_entries, num_services)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_init(
    service_info: *mut QmiServiceInfo,
    service_obj: QmiIdlServiceObjectType,
    ind_cb: QmiClientIndCb,
    ind_cb_data: *mut c_void,
    os_params: *mut QmiCciOsSignal,
    user_handle: *mut QmiClientType,
) -> QmiClientErrorType {
    client_table::client_init(
        service_info,
        service_obj,
        ind_cb,
        ind_cb_data,
        os_params,
        user_handle,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_init_instance(
    service_obj: QmiIdlServiceObjectType,
    instance_id: QmiServiceInstance,
    ind_cb: QmiClientIndCb,
    ind_cb_data: *mut c_void,
    os_params: *mut QmiCciOsSignal,
    timeout: u32,
    user_handle: *mut QmiClientType,
) -> QmiClientErrorType {
    client_table::client_init_instance(
        service_obj,
        instance_id,
        ind_cb,
        ind_cb_data,
        os_params,
        timeout,
        user_handle,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_message_decode(
    user_handle: QmiClientType,
    req_resp_ind: c_int,
    message_id: u32,
    p_src: *const c_void,
    src_len: u32,
    p_dst: *mut c_void,
    dst_len: u32,
) -> QmiClientErrorType {
    client_table::message_decode(
        user_handle,
        req_resp_ind,
        message_id,
        p_src,
        src_len,
        p_dst,
        dst_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_message_encode(
    user_handle: QmiClientType,
    req_resp_ind: c_int,
    message_id: u32,
    p_src: *const c_void,
    src_len: u32,
    p_dst: *mut c_void,
    dst_len: u32,
    dst_encoded_len: *mut u32,
) -> QmiClientErrorType {
    client_table::message_encode(
        user_handle,
        req_resp_ind,
        message_id,
        p_src,
        src_len,
        p_dst,
        dst_len,
        dst_encoded_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_notifier_init(
    service_obj: QmiIdlServiceObjectType,
    os_params: *mut QmiCciOsSignal,
    user_handle: *mut QmiClientType,
) -> QmiClientErrorType {
    client_table::notifier_init(service_obj, os_params, user_handle)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_register_error_cb(
    user_handle: QmiClientType,
    err_cb: QmiClientErrorCb,
    err_cb_data: *mut c_void,
) -> QmiClientErrorType {
    client_table::register_error_cb(user_handle, err_cb, err_cb_data)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_register_log_cb(
    user_handle: QmiClientType,
    log_cb: QmiClientLogCb,
    log_cb_data: *mut c_void,
) -> QmiClientErrorType {
    client_table::register_log_cb(user_handle, log_cb, log_cb_data)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_register_notify_cb(
    user_handle: QmiClientType,
    notify_cb: QmiClientNotifyCb,
    notify_cb_data: *mut c_void,
) -> QmiClientErrorType {
    client_table::register_notify_cb(user_handle, notify_cb, notify_cb_data)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_release(user_handle: QmiClientType) -> QmiClientErrorType {
    client_table::release(user_handle)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_release_async(
    user_handle: QmiClientType,
    release_cb: QmiClientReleaseCb,
    release_cb_data: *mut c_void,
) -> QmiClientErrorType {
    client_table::release_async(user_handle, release_cb, release_cb_data)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_send_msg_async(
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
    client_table::send_msg_async(
        user_handle,
        msg_id,
        req_c_struct,
        req_c_struct_len,
        resp_c_struct,
        resp_c_struct_len,
        resp_cb,
        resp_cb_data,
        txn_handle,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_send_msg_sync(
    user_handle: QmiClientType,
    msg_id: u32,
    req_c_struct: *mut c_void,
    req_c_struct_len: u32,
    resp_c_struct: *mut c_void,
    resp_c_struct_len: u32,
    timeout_msecs: u32,
) -> QmiClientErrorType {
    client_table::send_msg_sync(
        user_handle,
        msg_id,
        req_c_struct,
        req_c_struct_len,
        resp_c_struct,
        resp_c_struct_len,
        timeout_msecs,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_send_raw_msg_async(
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
    client_table::send_raw_msg_async(
        user_handle,
        msg_id,
        req_buf,
        req_buf_len,
        resp_buf,
        resp_buf_len,
        resp_cb,
        resp_cb_data,
        txn_handle,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_client_send_raw_msg_sync(
    user_handle: QmiClientType,
    msg_id: u32,
    req_buf: *mut c_void,
    req_buf_len: u32,
    resp_buf: *mut c_void,
    resp_buf_len: u32,
    resp_buf_recv_len: *mut u32,
    timeout_msecs: u32,
) -> QmiClientErrorType {
    client_table::send_raw_msg_sync(
        user_handle,
        msg_id,
        req_buf,
        req_buf_len,
        resp_buf,
        resp_buf_len,
        resp_buf_recv_len,
        timeout_msecs,
    )
}

// ============================================================================
// Internal Transport Vtable Callbacks (bound by cpp/qmi_cci_shim.c; hidden)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_xport_open(
    _xport_data: *mut c_void,
    _xport_handle: *mut c_void,
    _max_rx_len: u32,
    _os_params: *mut QmiCciOsSignal,
    _options: *mut c_void,
) -> *mut c_void {
    ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_xport_send(
    _handle: *mut c_void,
    _addr: *mut c_void,
    _buf: *mut u8,
    _len: u32,
) -> QmiClientErrorType {
    QMI_CLIENT_PARAM_ERR
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_xport_close(_handle: *mut c_void) {}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_xport_lookup(
    _xport_data: *mut c_void,
    _xport_num: u8,
    service_id: u32,
    version: u32,
    num_entries: *mut u32,
    service_info: *mut QmiServiceInfo,
) -> u32 {
    let cap = if !num_entries.is_null() && !service_info.is_null() {
        (*num_entries) as usize
    } else {
        0
    };
    let slice = if cap > 0 {
        core::slice::from_raw_parts_mut(service_info, cap)
    } else {
        &mut []
    };
    let (written, total) = xport_qrtr::qrtr_lookup(service_id, version, cap, slice);
    if !num_entries.is_null() {
        *num_entries = written;
    }
    total
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_xport_addr_len() -> u32 {
    16
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ipcr_xport_open(
    _xport_data: *mut c_void,
    _xport_handle: *mut c_void,
    _max_rx_len: u32,
    _os_params: *mut QmiCciOsSignal,
    _options: *mut c_void,
) -> *mut c_void {
    ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ipcr_xport_send(
    _handle: *mut c_void,
    _addr: *mut c_void,
    _buf: *mut u8,
    _len: u32,
) -> QmiClientErrorType {
    QMI_CLIENT_PARAM_ERR
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ipcr_xport_close(_handle: *mut c_void) {}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ipcr_xport_lookup(
    _xport_data: *mut c_void,
    _xport_num: u8,
    _service_id: u32,
    _version: u32,
    num_entries: *mut u32,
    _service_info: *mut QmiServiceInfo,
) -> u32 {
    if !num_entries.is_null() {
        *num_entries = 0;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ipcr_xport_addr_len() -> u32 {
    16
}
