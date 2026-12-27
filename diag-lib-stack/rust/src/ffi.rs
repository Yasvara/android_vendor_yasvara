// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Complete C ABI FFI export table for `vendor/lib64/libdiag.so`.
//!
//! Exports all 32 shipped ROM imports + 3 proprietary-only imports + complete public
//! Diag LSM / Log / Event / Msg / QSR / DiagPkt / DCI / HDLC / Buffering / `time_genoff`
//! C API surface. Variadic functions (`msg_sprintf`, `msg_send_var`, `qsr_msg_send_var`,
//! `diag_send_to_output`) are bridged through `cpp/diag_shim.c`.

use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
use core::slice;

use crate::abi::{
    Boolean, DciBufferingModeCb, DciEventCb, DciLogCb, DciRspCb, DiagDciHealthStats,
    DiagPktUserTableType, DiagUserCallback, MsgConstType, MsgQsrConstType, TimeGenoffInfoType,
    FALSE, TRUE,
};
use crate::{comm, dci, event, hdlc_buf, log, masks, msg, pkt, pool, time_ts};

// ============================================================================
// 1. LSM Core Lifecycle, Pool, Comm & Sync
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn Diag_LSM_Init(p_iface: *mut u8) -> Boolean {
    comm::lsm_init(p_iface)
}

#[no_mangle]
pub unsafe extern "C" fn Diag_LSM_DeInit() -> Boolean {
    comm::lsm_deinit()
}

#[no_mangle]
pub unsafe extern "C" fn Diag_LSM_Log_Init() -> Boolean {
    if masks::log_init() { TRUE } else { FALSE }
}

#[no_mangle]
pub unsafe extern "C" fn Diag_LSM_Log_DeInit() -> Boolean {
    if masks::log_deinit() { TRUE } else { FALSE }
}

#[no_mangle]
pub unsafe extern "C" fn Diag_LSM_Msg_Init() -> Boolean {
    if masks::msg_init() { TRUE } else { FALSE }
}

#[no_mangle]
pub unsafe extern "C" fn Diag_LSM_Msg_DeInit() -> Boolean {
    if masks::msg_deinit() { TRUE } else { FALSE }
}

#[no_mangle]
pub unsafe extern "C" fn Diag_LSM_Event_Init() -> Boolean {
    if masks::event_init() { TRUE } else { FALSE }
}

#[no_mangle]
pub unsafe extern "C" fn Diag_LSM_Event_DeInit() -> Boolean {
    if masks::event_deinit() { TRUE } else { FALSE }
}

#[no_mangle]
pub unsafe extern "C" fn Diag_LSM_Pkt_Init() -> Boolean {
    if pkt::init() { TRUE } else { FALSE }
}

#[no_mangle]
pub unsafe extern "C" fn Diag_LSM_Pkt_DeInit() -> Boolean {
    if pkt::deinit() { TRUE } else { FALSE }
}

#[no_mangle]
pub unsafe extern "C" fn DiagSvc_Malloc_Init() -> Boolean {
    if pool::init() { TRUE } else { FALSE }
}

#[no_mangle]
pub unsafe extern "C" fn DiagSvc_Malloc_Exit() {
    pool::exit();
}

#[no_mangle]
pub unsafe extern "C" fn DiagSvc_Malloc(len: usize, pool_type: c_int) -> *mut c_void {
    pool::alloc(len, pool_type).cast()
}

#[no_mangle]
pub unsafe extern "C" fn DiagSvc_Free(ptr: *mut c_void, pool_type: c_int) {
    pool::free(ptr.cast(), pool_type);
}

#[no_mangle]
pub unsafe extern "C" fn diag_lsm_comm_open() -> c_int {
    comm::diag_lsm_comm_open()
}

#[no_mangle]
pub unsafe extern "C" fn diag_lsm_comm_write(fd: c_int, buf: *const u8, len: usize) -> c_int {
    comm::diag_lsm_comm_write(fd, buf, len)
}

#[no_mangle]
pub unsafe extern "C" fn diag_lsm_comm_ioctl(
    fd: c_int,
    cmd: c_ulong,
    arg: *mut c_void,
    arg_len: usize,
) -> c_int {
    comm::diag_lsm_comm_ioctl(fd, cmd, arg, arg_len)
}

#[no_mangle]
pub unsafe extern "C" fn do_mask_sync() -> c_int {
    comm::do_mask_sync()
}

#[no_mangle]
pub unsafe extern "C" fn get_sync_mask() -> u32 {
    comm::get_sync_mask()
}

#[no_mangle]
pub unsafe extern "C" fn update_sync_mask(bit: u32) {
    comm::update_sync_mask(bit);
}

#[no_mangle]
pub unsafe extern "C" fn mask_sync_initialize() {
    comm::mask_sync_initialize();
}

// ============================================================================
// 2. Timestamps & `#time_genoff` Client (`libdrmtime.so` interposition)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn ts_get(ts: *mut u64) {
    time_ts::ts_get(ts);
}

#[no_mangle]
pub unsafe extern "C" fn ts_get_lohi(lo: *mut u32, hi: *mut u32) {
    time_ts::ts_get_lohi(lo, hi);
}

#[no_mangle]
pub unsafe extern "C" fn time_get_from_timetick() -> u64 {
    time_ts::time_get_from_timetick()
}

#[no_mangle]
pub unsafe extern "C" fn time_genoff_operation(pargs: *mut TimeGenoffInfoType) -> c_int {
    time_ts::time_genoff_operation(pargs)
}

#[no_mangle]
pub unsafe extern "C" fn time_control_operations(pargs: *mut TimeGenoffInfoType) -> c_int {
    time_ts::time_control_operations(pargs)
}

// ============================================================================
// 3. Logging Subsystem
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn log_status(code: u16) -> Boolean {
    log::log_status(code)
}

#[no_mangle]
pub unsafe extern "C" fn log_alloc(code: u16, length: c_uint) -> *mut c_void {
    log::log_alloc(code, length)
}

#[no_mangle]
pub unsafe extern "C" fn log_commit(ptr: *mut c_void) {
    log::log_commit(ptr);
}

#[no_mangle]
pub unsafe extern "C" fn log_free(ptr: *mut c_void) {
    log::log_free(ptr);
}

#[no_mangle]
pub unsafe extern "C" fn log_shorten(ptr: *mut c_void, length: c_uint) {
    log::log_shorten(ptr, length);
}

#[no_mangle]
pub unsafe extern "C" fn log_submit(ptr: *mut c_void) -> Boolean {
    log::log_submit(ptr)
}

#[no_mangle]
pub unsafe extern "C" fn log_set_code(ptr: *mut c_void, code: u16) {
    log::log_set_code(ptr, code);
}

#[no_mangle]
pub unsafe extern "C" fn log_set_length(ptr: *mut c_void, length: c_uint) {
    log::log_set_length(ptr, length);
}

#[no_mangle]
pub unsafe extern "C" fn log_set_timestamp(ptr: *mut c_void) {
    log::log_set_timestamp(ptr);
}

#[no_mangle]
pub unsafe extern "C" fn log_get_length(ptr: *mut c_void) -> c_uint {
    log::log_get_length(ptr)
}

#[no_mangle]
pub unsafe extern "C" fn log_get_code(ptr: *mut c_void) -> u16 {
    log::log_get_code(ptr)
}

#[no_mangle]
pub unsafe extern "C" fn log_update_mask(ptr: *const u8, len: c_int) {
    if !ptr.is_null() && len > 0 {
        masks::update_log_mask(slice::from_raw_parts(ptr, len as usize));
    } else {
        masks::clear_log_mask();
    }
}

#[no_mangle]
pub unsafe extern "C" fn log_update_dci_mask(ptr: *const u8, len: c_int) {
    if !ptr.is_null() && len > 0 {
        masks::update_dci_log_mask(slice::from_raw_parts(ptr, len as usize));
    }
}

#[no_mangle]
pub unsafe extern "C" fn log_clear_mask() {
    masks::clear_log_mask();
}

#[no_mangle]
pub unsafe extern "C" fn log_clear_dci_mask() {
    masks::clear_dci_log_mask();
}

#[no_mangle]
pub unsafe extern "C" fn diag_query_max_log_pkt_size() -> c_uint {
    log::query_max_log_pkt_size()
}

#[no_mangle]
pub unsafe extern "C" fn diag_apps_set_log_timeout_val(val_us: u32) {
    comm::set_log_timeout_us(val_us);
}

// ============================================================================
// 4. Messages & QShrink v1 Subsystem
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn msg_status(ss_id: u16, ss_mask: u32) -> Boolean {
    msg::msg_status(ss_id, ss_mask)
}

#[no_mangle]
pub unsafe extern "C" fn msg_send(const_blk: *const MsgConstType) {
    msg::msg_send_args(const_blk, &[]);
}

#[no_mangle]
pub unsafe extern "C" fn msg_send_1(const_blk: *const MsgConstType, xx_arg1: u32) {
    msg::msg_send_args(const_blk, &[xx_arg1]);
}

#[no_mangle]
pub unsafe extern "C" fn msg_send_2(
    const_blk: *const MsgConstType,
    xx_arg1: u32,
    xx_arg2: u32,
) {
    msg::msg_send_args(const_blk, &[xx_arg1, xx_arg2]);
}

#[no_mangle]
pub unsafe extern "C" fn msg_send_3(
    const_blk: *const MsgConstType,
    xx_arg1: u32,
    xx_arg2: u32,
    xx_arg3: u32,
) {
    msg::msg_send_args(const_blk, &[xx_arg1, xx_arg2, xx_arg3]);
}

#[no_mangle]
pub unsafe extern "C" fn msg_send_ts(const_blk: *const MsgConstType, timestamp_ms: u64) {
    msg::msg_send_ts(const_blk, timestamp_ms);
}

#[no_mangle]
pub unsafe extern "C" fn qsr_msg_send(const_blk: *const MsgQsrConstType) {
    msg::qsr_msg_send_args(const_blk, &[]);
}

#[no_mangle]
pub unsafe extern "C" fn qsr_msg_send_1(const_blk: *const MsgQsrConstType, a1: u32) {
    msg::qsr_msg_send_args(const_blk, &[a1]);
}

#[no_mangle]
pub unsafe extern "C" fn qsr_msg_send_2(const_blk: *const MsgQsrConstType, a1: u32, a2: u32) {
    msg::qsr_msg_send_args(const_blk, &[a1, a2]);
}

#[no_mangle]
pub unsafe extern "C" fn qsr_msg_send_3(
    const_blk: *const MsgQsrConstType,
    a1: u32,
    a2: u32,
    a3: u32,
) {
    msg::qsr_msg_send_args(const_blk, &[a1, a2, a3]);
}

#[no_mangle]
pub unsafe extern "C" fn msg_update_mask(ptr: *const u8, len: u32) {
    if !ptr.is_null() && len > 0 {
        masks::update_msg_mask(slice::from_raw_parts(ptr, len as usize));
    } else {
        masks::clear_msg_mask();
    }
}

#[no_mangle]
pub unsafe extern "C" fn msg_clear_mask() {
    masks::clear_msg_mask();
}

#[no_mangle]
pub unsafe extern "C" fn diag_apps_set_msg_timeout_val(val_us: u32) {
    comm::set_msg_timeout_us(val_us);
}

// Hidden internal hooks invoked by `cpp/diag_shim.c` variadic wrappers
#[no_mangle]
pub unsafe extern "C" fn yasvara_diag_msg_fast_check(const_blk: *const MsgConstType) -> u8 {
    if msg::msg_const_enabled(const_blk) { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_diag_msg_sprintf_send(
    const_blk: *const MsgConstType,
    formatted: *const u8,
    formatted_len: usize,
) {
    msg::msg_sprintf_formatted(const_blk, formatted, formatted_len);
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_diag_msg_send_args(
    const_blk: *const MsgConstType,
    args: *const u32,
    num_args: usize,
) {
    let slice = if args.is_null() || num_args == 0 {
        &[]
    } else {
        slice::from_raw_parts(args, num_args)
    };
    msg::msg_send_args(const_blk, slice);
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_diag_qsr_fast_check(const_blk: *const MsgQsrConstType) -> u8 {
    if msg::qsr_const_enabled(const_blk) { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_diag_qsr_msg_send_args(
    const_blk: *const MsgQsrConstType,
    args: *const u32,
    num_args: usize,
) {
    let slice = if args.is_null() || num_args == 0 {
        &[]
    } else {
        slice::from_raw_parts(args, num_args)
    };
    msg::qsr_msg_send_args(const_blk, slice);
}

// ============================================================================
// 5. Events Subsystem
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn event_report(event_id: u16) {
    event::event_report(event_id);
}

#[no_mangle]
pub unsafe extern "C" fn event_report_payload(event_id: u16, length: u8, data: *mut c_void) {
    event::event_report_payload(event_id, length, data);
}

#[no_mangle]
pub unsafe extern "C" fn event_update_mask(ptr: *const u8, len: c_int) {
    if !ptr.is_null() && len > 0 {
        masks::update_event_mask(slice::from_raw_parts(ptr, len as usize));
    } else {
        masks::clear_event_mask();
    }
}

#[no_mangle]
pub unsafe extern "C" fn event_update_dci_mask(ptr: *const u8, len: c_int) {
    if !ptr.is_null() && len > 0 {
        masks::update_dci_event_mask(slice::from_raw_parts(ptr, len as usize));
    }
}

#[no_mangle]
pub unsafe extern "C" fn event_clear_mask() {
    masks::clear_event_mask();
}

#[no_mangle]
pub unsafe extern "C" fn event_clear_dci_mask() {
    masks::clear_dci_event_mask();
}

#[no_mangle]
pub unsafe extern "C" fn diag_apps_set_event_timeout_val(val_us: u32) {
    comm::set_event_timeout_us(val_us);
}

// ============================================================================
// 6. Command / Subsystem Packet Dispatch (`diagpkt_*`)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn diagpkt_tbl_reg(tbl_ptr: *const DiagPktUserTableType) {
    pkt::tbl_reg(tbl_ptr);
}

#[no_mangle]
pub unsafe extern "C" fn __diagpkt_tbl_reg(tbl_ptr: *const DiagPktUserTableType) {
    pkt::tbl_reg(tbl_ptr);
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_reinit() {
    pkt::reinit();
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_LSM_process_request(
    req_ptr: *const u8,
    req_len: u32,
    pkt_type: c_int,
) {
    pkt::process_request(req_ptr, req_len, pkt_type);
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_alloc(code: u8, length: c_uint) -> *mut c_void {
    pkt::alloc(code, length)
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_subsys_alloc(id: u8, code: u16, length: c_uint) -> *mut c_void {
    pkt::subsys_alloc(id, code, length)
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_subsys_alloc_v2(
    id: u8,
    code: u16,
    length: c_uint,
) -> *mut c_void {
    pkt::subsys_alloc_v2(id, code, length)
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_subsys_alloc_v2_delay(
    id: u8,
    code: u16,
    delayed_rsp_id: u16,
    length: c_uint,
) -> *mut c_void {
    pkt::subsys_alloc_v2_delay(id, code, delayed_rsp_id, length)
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_commit(ptr: *mut c_void) {
    pkt::commit(ptr);
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_delay_commit(ptr: *mut c_void) {
    pkt::delay_commit(ptr);
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_free(ptr: *mut c_void) {
    pkt::free(ptr);
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_shorten(ptr: *mut c_void, length: c_uint) {
    pkt::shorten(ptr, length);
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_err_rsp(
    code: u8,
    req_pkt: *mut c_void,
    req_len: u16,
) -> *mut c_void {
    pkt::err_rsp(code, req_pkt, req_len)
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_get_cmd_code(ptr: *mut c_void) -> u8 {
    pkt::get_cmd_code(ptr)
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_set_cmd_code(ptr: *mut c_void, code: u8) {
    pkt::set_cmd_code(ptr, code);
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_subsys_get_id(ptr: *mut c_void) -> u8 {
    pkt::subsys_get_id(ptr)
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_subsys_get_cmd_code(ptr: *mut c_void) -> u16 {
    pkt::subsys_get_cmd_code(ptr)
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_subsys_get_status(ptr: *mut c_void) -> u32 {
    pkt::subsys_get_status(ptr)
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_subsys_set_status(ptr: *mut c_void, status: u32) {
    pkt::subsys_set_status(ptr, status);
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_subsys_get_delayed_rsp_id(ptr: *mut c_void) -> u16 {
    pkt::subsys_get_delayed_rsp_id(ptr)
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_subsys_reset_delayed_rsp_id(ptr: *mut c_void) {
    pkt::subsys_reset_delayed_rsp_id(ptr);
}

#[no_mangle]
pub unsafe extern "C" fn diagpkt_subsys_set_rsp_cnt(ptr: *mut c_void, cnt: u16) {
    pkt::subsys_set_rsp_cnt(ptr, cnt);
}

#[no_mangle]
pub unsafe extern "C" fn diag_query_max_cmd_req_size() -> c_uint {
    pkt::query_max_cmd_req_size()
}

#[no_mangle]
pub unsafe extern "C" fn diag_query_max_cmd_rsp_size() -> c_uint {
    pkt::query_max_cmd_rsp_size()
}

// ============================================================================
// 7. DCI Subsystem (All 18 `libdiagjni.so` Imports + Full DCI Surface)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn diag_lsm_dci_init() -> c_int {
    dci::init()
}

#[no_mangle]
pub unsafe extern "C" fn diag_lsm_dci_deinit() -> c_int {
    dci::deinit()
}

#[no_mangle]
pub unsafe extern "C" fn diag_lsm_dci_reinit() -> c_int {
    dci::reinit()
}

#[no_mangle]
pub unsafe extern "C" fn diag_dci_get_version() -> c_int {
    dci::get_version()
}

#[no_mangle]
pub unsafe extern "C" fn diag_dci_set_version(client_id: c_int, version: c_int) -> c_int {
    dci::set_version(client_id, version)
}

#[no_mangle]
pub unsafe extern "C" fn diag_register_dci_client(
    client_id: *mut c_int,
    list: *mut u16,
    channel: c_int,
    os_params: *mut c_void,
) -> c_int {
    dci::register_dci_client(client_id, list, channel, os_params)
}

#[no_mangle]
pub unsafe extern "C" fn diag_release_dci_client(client_id: *mut c_int) -> c_int {
    dci::release_dci_client(client_id)
}

#[no_mangle]
pub unsafe extern "C" fn diag_register_dci_stream(
    log_cb: DciLogCb,
    event_cb: DciEventCb,
) -> c_int {
    dci::register_dci_stream(log_cb, event_cb)
}

#[no_mangle]
pub unsafe extern "C" fn diag_register_dci_stream_proc(
    client_id: c_int,
    log_cb: DciLogCb,
    event_cb: DciEventCb,
) -> c_int {
    dci::register_dci_stream_proc(client_id, log_cb, event_cb)
}

#[no_mangle]
pub unsafe extern "C" fn diag_send_dci_async_req(
    client_id: c_int,
    req_buf: *mut u8,
    req_len: c_int,
    rsp_buf: *mut u8,
    rsp_len: c_int,
    rsp_cb: DciRspCb,
    data_ptr: *mut c_void,
) -> c_int {
    dci::send_dci_async_req(client_id, req_buf, req_len, rsp_buf, rsp_len, rsp_cb, data_ptr)
}

#[no_mangle]
pub unsafe extern "C" fn diag_log_stream_config(
    client_id: c_int,
    set_mask: c_int,
    log_codes: *mut u16,
    num_codes: c_int,
) -> c_int {
    dci::log_stream_config(client_id, set_mask, log_codes, num_codes)
}

#[no_mangle]
pub unsafe extern "C" fn diag_event_stream_config(
    client_id: c_int,
    set_mask: c_int,
    event_ids: *mut c_int,
    num_codes: c_int,
) -> c_int {
    dci::event_stream_config(client_id, set_mask, event_ids, num_codes)
}

#[no_mangle]
pub unsafe extern "C" fn diag_get_log_status(
    client_id: c_int,
    log_code: u16,
    value: *mut Boolean,
) -> c_int {
    dci::get_log_status(client_id, log_code, value)
}

#[no_mangle]
pub unsafe extern "C" fn diag_get_event_status(
    client_id: c_int,
    event_id: u16,
    value: *mut Boolean,
) -> c_int {
    dci::get_event_status(client_id, event_id, value)
}

#[no_mangle]
pub unsafe extern "C" fn diag_disable_all_logs(client_id: c_int) -> c_int {
    dci::disable_all_logs(client_id)
}

#[no_mangle]
pub unsafe extern "C" fn diag_disable_all_events(client_id: c_int) -> c_int {
    dci::disable_all_events(client_id)
}

#[no_mangle]
pub unsafe extern "C" fn diag_dci_vote_real_time(client_id: c_int, real_time: c_int) -> c_int {
    dci::vote_real_time(client_id, real_time)
}

#[no_mangle]
pub unsafe extern "C" fn diag_dci_get_real_time_status(real_time: *mut c_int) -> c_int {
    dci::get_real_time_status(real_time)
}

#[no_mangle]
pub unsafe extern "C" fn diag_dci_get_real_time_status_proc(
    proc_id: c_int,
    real_time: *mut c_int,
) -> c_int {
    dci::get_real_time_status_proc(proc_id, real_time)
}

#[no_mangle]
pub unsafe extern "C" fn diag_register_dci_signal_data(
    client_id: c_int,
    signal_type: c_int,
) -> c_int {
    dci::register_dci_signal_data(client_id, signal_type)
}

#[no_mangle]
pub unsafe extern "C" fn diag_deregister_dci_signal_data(client_id: c_int) -> c_int {
    dci::deregister_dci_signal_data(client_id)
}

#[no_mangle]
pub unsafe extern "C" fn diag_get_health_stats(stats: *mut DiagDciHealthStats) -> c_int {
    dci::get_health_stats(stats)
}

#[no_mangle]
pub unsafe extern "C" fn diag_get_health_stats_proc(
    client_id: c_int,
    stats: *mut DiagDciHealthStats,
    proc_id: c_int,
) -> c_int {
    dci::get_health_stats_proc(client_id, stats, proc_id)
}

#[no_mangle]
pub unsafe extern "C" fn diag_get_dci_support_list(list: *mut u16) -> c_int {
    dci::get_dci_support_list(list)
}

#[no_mangle]
pub unsafe extern "C" fn diag_get_dci_support_list_proc(
    proc_id: c_int,
    list: *mut u16,
) -> c_int {
    dci::get_dci_support_list_proc(proc_id, list)
}

#[no_mangle]
pub unsafe extern "C" fn diag_dci_configure_buffering_mode(
    client_id: c_int,
    mode: u8,
    low_wm_val: u8,
    high_wm_val: u8,
) -> c_int {
    dci::configure_buffering_mode(client_id, mode, low_wm_val, high_wm_val)
}

#[no_mangle]
pub unsafe extern "C" fn diag_dci_drain_buffer(client_id: c_int) -> c_int {
    dci::drain_buffer(client_id)
}

#[no_mangle]
pub unsafe extern "C" fn diag_dci_register_for_buffering_mode_status(
    client_id: c_int,
    cb: DciBufferingModeCb,
) -> c_int {
    dci::register_for_buffering_mode_status(client_id, cb)
}

// ============================================================================
// 8. Peripheral Buffering, HDLC, Callbacks, Mode Switching & Misc Public APIs
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn diag_configure_peripheral_buffering_tx_mode(
    peripheral: u8,
    tx_mode: u8,
    low_wm_val: u8,
    high_wm_val: u8,
) -> c_int {
    hdlc_buf::configure_peripheral_buffering_tx_mode(peripheral, tx_mode, low_wm_val, high_wm_val)
}

#[no_mangle]
pub unsafe extern "C" fn diag_peripheral_buffering_drain_immediate(peripheral: u8) -> c_int {
    hdlc_buf::peripheral_buffering_drain_immediate(peripheral)
}

#[no_mangle]
pub unsafe extern "C" fn diag_get_periph_id_from_buf_periph_id(peripheral: u8) -> u8 {
    hdlc_buf::get_periph_id_from_buf_periph_id(peripheral)
}

#[no_mangle]
pub unsafe extern "C" fn diag_has_remote_device(remote_mask: *mut u16) -> c_int {
    hdlc_buf::has_remote_device(remote_mask)
}

#[no_mangle]
pub unsafe extern "C" fn diag_get_max_channels() -> c_int {
    hdlc_buf::get_max_channels()
}

#[no_mangle]
pub unsafe extern "C" fn diag_get_real_time_status(real_time: *mut c_int) -> c_int {
    hdlc_buf::get_real_time_status(real_time)
}

#[no_mangle]
pub unsafe extern "C" fn diag_get_real_time_status_proc(
    proc_id: c_int,
    real_time: *mut c_int,
) -> c_int {
    hdlc_buf::get_real_time_status_proc(proc_id, real_time)
}

#[no_mangle]
pub unsafe extern "C" fn diag_vote_md_real_time(real_time: c_int) -> c_int {
    hdlc_buf::vote_md_real_time(real_time)
}

#[no_mangle]
pub unsafe extern "C" fn diag_vote_md_real_time_proc(proc_id: c_int, real_time: c_int) -> c_int {
    hdlc_buf::vote_md_real_time_proc(proc_id, real_time)
}

#[no_mangle]
pub unsafe extern "C" fn diag_register_callback(
    cb: DiagUserCallback,
    ctx: *mut c_void,
) -> c_int {
    hdlc_buf::register_callback(cb, ctx)
}

#[no_mangle]
pub unsafe extern "C" fn diag_register_remote_callback(
    cb: DiagUserCallback,
    proc_id: c_int,
    ctx: *mut c_void,
) -> c_int {
    hdlc_buf::register_remote_callback(cb, proc_id, ctx)
}

#[no_mangle]
pub unsafe extern "C" fn diag_callback_send_data(
    proc_id: c_int,
    buf: *mut u8,
    len: c_int,
) -> c_int {
    hdlc_buf::callback_send_data(proc_id, buf, len)
}

#[no_mangle]
pub unsafe extern "C" fn diag_callback_send_data_hdlc(
    proc_id: c_int,
    buf: *mut u8,
    len: c_int,
) -> c_int {
    hdlc_buf::callback_send_data_hdlc(proc_id, buf, len)
}

#[no_mangle]
pub unsafe extern "C" fn diag_send_data(buf: *mut c_void, len: c_int) -> c_int {
    hdlc_buf::send_data(buf, len)
}

#[no_mangle]
pub unsafe extern "C" fn diag_switch_logging(mode: c_int, dir_location: *mut c_char) {
    hdlc_buf::switch_logging(mode, dir_location);
}

#[no_mangle]
pub unsafe extern "C" fn diag_switch_logging_proc(mode: c_int, dir_location: *mut c_char) {
    hdlc_buf::switch_logging(mode, dir_location);
}

#[no_mangle]
pub unsafe extern "C" fn diag_set_override_pid(pid: c_int) -> c_int {
    hdlc_buf::set_override_pid(pid)
}

#[no_mangle]
pub unsafe extern "C" fn diag_hdlc_toggle(mode: u8) -> c_int {
    hdlc_buf::hdlc_toggle(mode)
}

#[no_mangle]
pub unsafe extern "C" fn diag_hdlc_toggle_mdm(mode: u8) -> c_int {
    hdlc_buf::hdlc_toggle_mdm(mode)
}

#[no_mangle]
pub unsafe extern "C" fn diag_send_hdlc_toggle(mode: u8) -> c_int {
    hdlc_buf::hdlc_toggle(mode)
}

#[no_mangle]
pub unsafe extern "C" fn diag_set_hdlc_status(disabled: c_int) {
    hdlc_buf::set_hdlc_disabled(disabled != 0);
}

#[no_mangle]
pub unsafe extern "C" fn diag_register_socket_cb(
    cb: DiagUserCallback,
    ctx: *mut c_void,
) -> c_int {
    hdlc_buf::register_callback(cb, ctx)
}

#[no_mangle]
pub unsafe extern "C" fn diag_set_socket_fd(fd: c_int) {
    hdlc_buf::set_socket_fd(fd);
}

#[no_mangle]
pub unsafe extern "C" fn diag_send_socket_data(buf: *mut u8, len: c_int) -> c_int {
    hdlc_buf::send_socket_data(buf, len)
}

#[no_mangle]
pub unsafe extern "C" fn diag_qshrink4_init() {}

#[no_mangle]
pub unsafe extern "C" fn diag_reset_qmdl2_header() {}

#[no_mangle]
pub unsafe extern "C" fn diag_reset_guid_count() {}

#[no_mangle]
pub unsafe extern "C" fn diag_read_mask_file() -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn diag_read_mask_file_proc(_proc_type: c_int) -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn diag_read_mask_file_list(_list: *const c_char) -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn diag_set_masks(_proc_type: c_int) -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn diag_reconfigure_masks() -> c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn diag_wakelock_init(name: *const c_char) {
    hdlc_buf::wakelock_init(name);
}

#[no_mangle]
pub unsafe extern "C" fn diag_wakelock_acquire() {}

#[no_mangle]
pub unsafe extern "C" fn diag_wakelock_release() {}

#[no_mangle]
pub unsafe extern "C" fn diag_wakelock_destroy() {
    hdlc_buf::wakelock_destroy();
}

#[no_mangle]
pub unsafe extern "C" fn diag_is_wakelock_init() -> c_int {
    hdlc_buf::is_wakelock_init()
}

#[no_mangle]
pub unsafe extern "C" fn diag_set_peripheral_mask(mask: u32) {
    hdlc_buf::set_peripheral_mask(mask);
}

#[no_mangle]
pub unsafe extern "C" fn diag_set_upd_mask(mask: u32) {
    hdlc_buf::set_upd_mask(mask);
}

#[no_mangle]
pub unsafe extern "C" fn diag_get_upd_mask() -> u32 {
    hdlc_buf::get_upd_mask()
}

#[no_mangle]
pub unsafe extern "C" fn diag_set_device_mask(mask: u32) {
    hdlc_buf::set_device_mask(mask);
}

#[no_mangle]
pub unsafe extern "C" fn diag_lsm_log_wrapper_init() -> c_int {
    1
}

#[no_mangle]
pub unsafe extern "C" fn diag_lsm_pkt_wrapper_init() -> c_int {
    1
}

#[no_mangle]
pub unsafe extern "C" fn wrapper_init() -> c_int {
    1
}

#[no_mangle]
pub unsafe extern "C" fn valid_token(token: c_int) -> c_int {
    hdlc_buf::valid_token(token)
}

#[no_mangle]
pub unsafe extern "C" fn to_integer(s: *const c_char) -> c_int {
    hdlc_buf::to_integer(s)
}
