// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! C ABI FFI exports for `vendor/lib64/libqmi_csi.so` (all 25 QMI functions +
//! internal QRTR/IPC-Router vtable trampolines for `qmi_csi_shim.c`).

use core::ffi::c_void;
use core::ptr;

use crate::abi::{
    QmiClientHandle, QmiCsiConnectCb, QmiCsiDisconnectCb, QmiCsiError, QmiCsiOptions,
    QmiCsiOsParams, QmiCsiProcessReqCb, QmiCsiServiceHandle, QmiCsiXport, QmiCsiXportOps,
    QmiCsiXportOptions, QmiIdlServiceObjectType, QmiReqHandle,
};
use crate::core_state;
use crate::xport_ipcr;
use crate::xport_qrtr;

// ============================================================================
// Linkage to the 3 Exported Data Objects in `qmi_csi_shim.c`
// ============================================================================

#[cfg(not(test))]
extern "C" {
    static mut qcsi_qrtr_ops: QmiCsiXportOps;
    static mut qcsi_ipc_router_ops: QmiCsiXportOps;
    static mut qmi_csi_debug_level: u32;
}

#[cfg(test)]
#[allow(non_upper_case_globals)]
pub static mut qcsi_qrtr_ops: QmiCsiXportOps = QmiCsiXportOps {
    open_legacy: None,
    reg: Some(yasvara_qcsi_qrtr_reg),
    unreg: Some(yasvara_qcsi_qrtr_unreg),
    send_legacy: None,
    handle_event: Some(yasvara_qcsi_qrtr_handle_event),
    close: Some(yasvara_qcsi_qrtr_close),
    addr_len: Some(yasvara_qcsi_qrtr_addr_len),
    open: Some(yasvara_qcsi_qrtr_open),
    send: Some(yasvara_qcsi_qrtr_send),
};

#[cfg(test)]
#[allow(non_upper_case_globals)]
pub static mut qcsi_ipc_router_ops: QmiCsiXportOps = QmiCsiXportOps {
    open_legacy: None,
    reg: Some(yasvara_qcsi_ipcr_reg),
    unreg: Some(yasvara_qcsi_ipcr_unreg),
    send_legacy: None,
    handle_event: Some(yasvara_qcsi_ipcr_handle_event),
    close: Some(yasvara_qcsi_ipcr_close),
    addr_len: Some(yasvara_qcsi_ipcr_addr_len),
    open: Some(yasvara_qcsi_ipcr_open),
    send: Some(yasvara_qcsi_ipcr_send),
};

#[cfg(test)]
#[allow(non_upper_case_globals)]
pub static mut qmi_csi_debug_level: u32 = 5;

#[inline]
pub fn set_debug_level(level: u32) {
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!(qmi_csi_debug_level), level);
    }
}

#[cfg(test)]
#[inline]
pub fn get_debug_level() -> u32 {
    unsafe { ptr::read_volatile(ptr::addr_of!(qmi_csi_debug_level)) }
}

// ============================================================================
// Lifecycle, Debug & Transport Registration Exports (6 functions)
// ============================================================================

#[no_mangle]
pub extern "C" fn qmi_csi_init() {
    core_state::csi_init(
        ptr::addr_of_mut!(qcsi_qrtr_ops),
        ptr::addr_of_mut!(qcsi_ipc_router_ops),
    );
}

#[no_mangle]
pub extern "C" fn qmi_csi_exit() {
    core_state::csi_exit(
        ptr::addr_of_mut!(qcsi_qrtr_ops),
        ptr::addr_of_mut!(qcsi_ipc_router_ops),
    );
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_xport_start(
    ops: *mut QmiCsiXportOps,
    xport_data: *mut c_void,
) {
    core_state::xport_start(ops, xport_data);
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_xport_stop(ops: *mut QmiCsiXportOps, xport_data: *mut c_void) {
    core_state::xport_stop(ops, xport_data);
}

#[no_mangle]
pub extern "C" fn qmi_csi_debug_init() {
    core_state::debug_init();
}

#[no_mangle]
pub extern "C" fn qmi_csi_xport_qrtr_supported() -> i32 {
    xport_qrtr::qrtr_supported()
}

// ============================================================================
// Transport-Facing Callback Exports (5 functions)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_xport_connect(
    xport: *mut QmiCsiXport,
    addr: *mut c_void,
) -> QmiCsiError {
    core_state::xport_connect(xport, addr)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_xport_recv(
    xport: *mut QmiCsiXport,
    addr: *mut c_void,
    buf: *mut u8,
    len: u32,
) -> QmiCsiError {
    core_state::xport_recv(xport, addr, buf, len)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_xport_resume_client(
    xport: *mut QmiCsiXport,
    addr: *mut c_void,
) {
    core_state::xport_resume_client(xport, addr);
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_xport_disconnect(
    xport: *mut QmiCsiXport,
    addr: *mut c_void,
) -> QmiCsiError {
    core_state::xport_disconnect(xport, addr)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_xport_closed(xport: *mut QmiCsiXport) {
    core_state::xport_closed(xport);
}

// ============================================================================
// Service Registration, Events & Transaction Query Exports (5 functions)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_register_with_options(
    service_obj: QmiIdlServiceObjectType,
    connect_cb: Option<QmiCsiConnectCb>,
    disconnect_cb: Option<QmiCsiDisconnectCb>,
    process_req_cb: Option<QmiCsiProcessReqCb>,
    service_cookie: *mut c_void,
    os_params: *mut QmiCsiOsParams,
    options: *const QmiCsiOptions,
    service_provider: *mut QmiCsiServiceHandle,
) -> QmiCsiError {
    core_state::register_with_options(
        service_obj,
        connect_cb,
        disconnect_cb,
        process_req_cb,
        service_cookie,
        os_params,
        options,
        service_provider,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_register(
    service_obj: QmiIdlServiceObjectType,
    connect_cb: Option<QmiCsiConnectCb>,
    disconnect_cb: Option<QmiCsiDisconnectCb>,
    process_req_cb: Option<QmiCsiProcessReqCb>,
    service_cookie: *mut c_void,
    os_params: *mut QmiCsiOsParams,
    service_provider: *mut QmiCsiServiceHandle,
) -> QmiCsiError {
    core_state::register_with_options(
        service_obj,
        connect_cb,
        disconnect_cb,
        process_req_cb,
        service_cookie,
        os_params,
        ptr::null(),
        service_provider,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_handle_event(
    service_provider: QmiCsiServiceHandle,
    os_params: *mut QmiCsiOsParams,
) -> QmiCsiError {
    core_state::handle_event(service_provider, os_params)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_unregister(
    service_provider: QmiCsiServiceHandle,
) -> QmiCsiError {
    core_state::unregister(service_provider)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_get_txn_id(
    req_handle: QmiReqHandle,
    txn_id: *mut u32,
) -> QmiCsiError {
    core_state::get_txn_id(req_handle, txn_id)
}

// ============================================================================
// Response & Indication TX Exports (9 functions)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_send_resp_internal(
    req_handle: QmiReqHandle,
    msg_id: u32,
    resp: *mut c_void,
    resp_len: u32,
    encode: i32,
) -> QmiCsiError {
    core_state::send_resp_internal(req_handle, msg_id, resp, resp_len, encode)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_send_resp(
    req_handle: QmiReqHandle,
    msg_id: u32,
    resp_c_struct: *mut c_void,
    resp_c_struct_len: u32,
) -> QmiCsiError {
    core_state::send_resp_internal(req_handle, msg_id, resp_c_struct, resp_c_struct_len, 1)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_send_resp_raw(
    req_handle: QmiReqHandle,
    msg_id: u32,
    resp_buf: *mut c_void,
    resp_buf_len: u32,
) -> QmiCsiError {
    core_state::send_resp_internal(req_handle, msg_id, resp_buf, resp_buf_len, 0)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_send_ind_internal(
    client_handle: QmiClientHandle,
    msg_id: u32,
    ind: *mut c_void,
    ind_len: u32,
    encode: i32,
) -> QmiCsiError {
    core_state::send_ind_internal(client_handle, msg_id, ind, ind_len, encode)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_send_ind(
    client_handle: QmiClientHandle,
    msg_id: u32,
    ind_c_struct: *mut c_void,
    ind_c_struct_len: u32,
) -> QmiCsiError {
    core_state::send_ind_internal(client_handle, msg_id, ind_c_struct, ind_c_struct_len, 1)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_send_ind_raw(
    client_handle: QmiClientHandle,
    msg_id: u32,
    ind_buf: *mut c_void,
    ind_buf_len: u32,
) -> QmiCsiError {
    core_state::send_ind_internal(client_handle, msg_id, ind_buf, ind_buf_len, 0)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_send_broadcast_ind_internal(
    service_provider: QmiCsiServiceHandle,
    msg_id: u32,
    ind: *mut c_void,
    ind_len: u32,
    encode: i32,
) -> QmiCsiError {
    core_state::send_broadcast_ind_internal(service_provider, msg_id, ind, ind_len, encode)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_send_broadcast_ind(
    service_provider: QmiCsiServiceHandle,
    msg_id: u32,
    ind_c_struct: *mut c_void,
    ind_c_struct_len: u32,
) -> QmiCsiError {
    core_state::send_broadcast_ind_internal(
        service_provider,
        msg_id,
        ind_c_struct,
        ind_c_struct_len,
        1,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_csi_send_broadcast_ind_raw(
    service_provider: QmiCsiServiceHandle,
    msg_id: u32,
    ind_buf: *mut c_void,
    ind_buf_len: u32,
) -> QmiCsiError {
    core_state::send_broadcast_ind_internal(service_provider, msg_id, ind_buf, ind_buf_len, 0)
}

// ============================================================================
// Internal Transport Vtable Trampolines (Hidden by `libqmi_csi.map.txt`)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_qrtr_reg(
    handle: *mut c_void,
    service_id: u32,
    version: u32,
) -> QmiCsiError {
    xport_qrtr::qrtr_reg(handle, service_id, version)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_qrtr_unreg(
    handle: *mut c_void,
    service_id: u32,
    version: u32,
) -> QmiCsiError {
    xport_qrtr::qrtr_unreg(handle, service_id, version)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_qrtr_handle_event(
    handle: *mut c_void,
    os_params: *mut QmiCsiOsParams,
) {
    xport_qrtr::qrtr_handle_event(handle, os_params);
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_qrtr_close(handle: *mut c_void) {
    xport_qrtr::qrtr_close(handle);
}

#[no_mangle]
pub extern "C" fn yasvara_qcsi_qrtr_addr_len() -> u32 {
    xport_qrtr::qrtr_addr_len()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_qrtr_open(
    xport_data: *mut c_void,
    xport: *mut QmiCsiXport,
    max_rx_len: u32,
    os_params: *mut QmiCsiOsParams,
    options: *mut QmiCsiXportOptions,
) -> *mut c_void {
    xport_qrtr::qrtr_open(xport_data, xport, max_rx_len, os_params, options)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_qrtr_send(
    handle: *mut c_void,
    addr: *mut c_void,
    msg: *mut u8,
    msg_len: u32,
    flags: u32,
    client_data: *mut *mut c_void,
) -> QmiCsiError {
    xport_qrtr::qrtr_send(handle, addr, msg, msg_len, flags, client_data)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_ipcr_reg(
    handle: *mut c_void,
    service_id: u32,
    version: u32,
) -> QmiCsiError {
    xport_ipcr::ipcr_reg(handle, service_id, version)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_ipcr_unreg(
    handle: *mut c_void,
    service_id: u32,
    version: u32,
) -> QmiCsiError {
    xport_ipcr::ipcr_unreg(handle, service_id, version)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_ipcr_handle_event(
    handle: *mut c_void,
    os_params: *mut QmiCsiOsParams,
) {
    xport_ipcr::ipcr_handle_event(handle, os_params);
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_ipcr_close(handle: *mut c_void) {
    xport_ipcr::ipcr_close(handle);
}

#[no_mangle]
pub extern "C" fn yasvara_qcsi_ipcr_addr_len() -> u32 {
    xport_ipcr::ipcr_addr_len()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_ipcr_open(
    xport_data: *mut c_void,
    xport: *mut QmiCsiXport,
    max_rx_len: u32,
    os_params: *mut QmiCsiOsParams,
    options: *mut QmiCsiXportOptions,
) -> *mut c_void {
    xport_ipcr::ipcr_open(xport_data, xport, max_rx_len, os_params, options)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qcsi_ipcr_send(
    handle: *mut c_void,
    addr: *mut c_void,
    msg: *mut u8,
    msg_len: u32,
    flags: u32,
    client_data: *mut *mut c_void,
) -> QmiCsiError {
    xport_ipcr::ipcr_send(handle, addr, msg, msg_len, flags, client_data)
}
