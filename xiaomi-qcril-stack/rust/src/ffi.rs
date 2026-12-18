//! Unified C FFI bridge called by `cpp/xiaomi_qcril_abi.cpp`.
//! Uses `ysv_xq_*` prefixes so zero symbols collide with the C++ ABI bridge.

use core::ffi::{c_char, c_int, c_uchar, c_uint, c_ulong, c_ushort, c_void};

use crate::{data_ims_sms, ecc, props, qmi_hooks, state};

#[no_mangle]
pub extern "C" fn ysv_xq_check_sub_id(sub_id: c_uint) -> bool {
    state::check_sub_id_rs(sub_id)
}

#[no_mangle]
pub extern "C" fn ysv_xq_get_current_pid_name() -> *const c_char {
    state::get_current_pid_name_rs()
}

#[no_mangle]
pub extern "C" fn ysv_xq_get_ril_process_instance_id() -> c_uint {
    state::get_ril_process_instance_id()
}

#[no_mangle]
pub extern "C" fn ysv_xq_set_ril_process_instance_id(instance_id: c_uint) {
    state::set_ril_process_instance_id(instance_id);
}

#[no_mangle]
pub extern "C" fn ysv_xq_set_modem_hal_chip_id(chip_id: c_uint) {
    state::set_modem_hal_chip_id(chip_id);
}

#[no_mangle]
pub extern "C" fn ysv_xq_set_xiaomi_manufacturer_id(id: c_uint) {
    state::set_xiaomi_manufacturer_id(id);
}

#[no_mangle]
pub extern "C" fn ysv_xq_hal_get_logcat_print_flag(mask: c_uint) -> bool {
    state::get_logcat_print_flag_rs(mask)
}

#[no_mangle]
pub extern "C" fn ysv_xq_hal_get_shell_print_flag(mask: c_uint) -> bool {
    state::get_shell_print_flag_rs(mask)
}

#[no_mangle]
pub extern "C" fn ysv_xq_is_factory_build() -> bool {
    props::is_factory_build_rs()
}

#[no_mangle]
pub extern "C" fn ysv_xq_force_offline_with_test_sim() -> c_int {
    props::force_offline_with_test_sim_rs()
}

#[no_mangle]
pub extern "C" fn ysv_xq_save_imei(imei: *const c_char) -> c_int {
    let slot = state::active_slot_index() as c_uint;
    props::save_imei_rs(slot, imei)
}

#[no_mangle]
pub extern "C" fn ysv_xq_save_meid(meid: *const c_char) -> c_int {
    props::save_meid_rs(meid)
}

#[no_mangle]
pub extern "C" fn ysv_xq_update_meid(meid: *const c_char) -> c_int {
    props::update_meid_rs(meid)
}

#[no_mangle]
pub extern "C" fn ysv_xq_update_imei_and_meid(imei: *const c_char, meid: *const c_char) -> c_int {
    let slot = state::active_slot_index() as c_uint;
    props::update_imei_and_meid_rs(slot, imei, meid)
}

#[no_mangle]
pub extern "C" fn ysv_xq_get_pin_lock_status(sub_id: c_uint) -> c_int {
    props::get_pin_lock_status_rs(sub_id)
}

#[no_mangle]
pub extern "C" fn ysv_xq_init(instance_id: c_uchar) {
    state::set_ril_process_instance_id(u32::from(instance_id));
}

#[no_mangle]
pub extern "C" fn ysv_xq_save_roaming_status(slot: c_int, status: c_int) {
    state::set_roaming_status(slot, status);
}

#[no_mangle]
pub extern "C" fn ysv_xq_is_international_roaming(slot: c_int) -> c_int {
    state::is_international_roaming_rs(slot)
}

#[no_mangle]
pub extern "C" fn ysv_xq_is_cmcc_card() -> c_int {
    state::is_cmcc_card_rs()
}

#[no_mangle]
pub extern "C" fn ysv_xq_is_cmcc_network(mcc: *const c_char, mnc: *const c_char) -> c_int {
    state::is_cmcc_network_rs(mcc, mnc)
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_find_current_mcc_mnc(
    mcc_out: *mut c_char,
    mnc_out: *mut c_char,
) -> c_int {
    state::find_current_mcc_mnc_rs(mcc_out, mnc_out)
}

#[no_mangle]
pub extern "C" fn ysv_xq_update_so_mask_needed() -> bool {
    state::update_so_mask_needed_rs()
}

#[no_mangle]
pub extern "C" fn ysv_xq_set_card_status_cb(cb: *const c_void) {
    ecc::set_card_status_cb_rs(cb);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_calling_number_in_ecc_list(
    out_cond: *mut c_int,
    number: *const c_char,
) -> c_int {
    ecc::calling_number_in_ecc_list_rs(out_cond, number)
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_get_emergency_flags(
    cond: c_int,
    out_real: *mut c_int,
    out_fake: *mut c_int,
) {
    ecc::get_emergency_flags_rs(cond, out_real, out_fake);
}

#[no_mangle]
pub extern "C" fn ysv_xq_add_dial_call_req_more_info(call_id: c_ushort, req: *mut c_void) {
    ecc::add_dial_call_req_more_info_rs(call_id, req);
}

#[no_mangle]
pub extern "C" fn ysv_xq_set_property_value_for_ecc(slot: c_uchar) {
    ecc::set_property_value_for_ecc_rs(slot);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_sms_retry_need(
    sub_id: c_uint,
    wms_resp: *const u8,
    out_retry: *mut u8,
) -> u8 {
    data_ims_sms::sms_retry_need_rs(sub_id, wms_resp, out_retry)
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_ims_pdp_status_unsol(ind: *const c_void) {
    data_ims_sms::ims_pdp_status_unsol_rs(ind);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_update_four_point_fiveg_unsol(ind: *const c_void, is_v2: bool) {
    data_ims_sms::update_four_point_fiveg_unsol_rs(ind, is_v2);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_auto_tcp_ka_ind_cd_helper(
    msg_id: c_uint,
    ind_buf: *const u8,
    ind_len: c_uint,
) -> u64 {
    data_ims_sms::auto_tcp_ka_ind_cd_helper_rs(msg_id, ind_buf, ind_len)
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_nr_update_ci_check(
    mcc: *const c_char,
    mnc: *const c_char,
    nci: c_ulong,
    tac: c_uint,
    pci: c_int,
    earfcn: c_int,
) -> bool {
    data_ims_sms::nr_update_ci_check_rs(mcc, mnc, nci as u64, tac, pci, earfcn)
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_lte_update_ci_check(
    mcc: *const c_char,
    mnc: *const c_char,
    ci: c_int,
    tac: c_int,
    pci: c_int,
    earfcn: c_int,
) -> bool {
    data_ims_sms::lte_update_ci_check_rs(mcc, mnc, ci, tac as u32, pci, earfcn)
}

#[no_mangle]
pub extern "C" fn ysv_xq_useragent_update_card_status(status: c_int) {
    data_ims_sms::useragent_update_card_status_rs(status);
}

#[no_mangle]
pub extern "C" fn ysv_xq_useragent_update_imssubactive(active: bool) {
    data_ims_sms::useragent_update_imssubactive_rs(active);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_useragent_update_mccmnc(
    valid: bool,
    mcc: *const c_char,
    mnc: *const c_char,
) {
    data_ims_sms::useragent_update_mccmnc_rs(valid, mcc, mnc);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_hook_common_evt(params: *const qmi_hooks::QcrilRequestParams) {
    qmi_hooks::hook_common_evt_rs(params);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_get_sar_state(params: *const qmi_hooks::QcrilRequestParams) {
    qmi_hooks::get_sar_state_rs(params);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_get_asdiv_state(params: *const qmi_hooks::QcrilRequestParams) {
    qmi_hooks::get_asdiv_state_rs(params);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_set_asdiv_state(params: *const qmi_hooks::QcrilRequestParams) {
    qmi_hooks::set_asdiv_state_rs(params);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_get_nr5g_full_voice_state(
    params: *const qmi_hooks::QcrilRequestParams,
) {
    qmi_hooks::get_nr5g_full_voice_state_rs(params);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_set_nr5g_full_voice_state(
    params: *const qmi_hooks::QcrilRequestParams,
) {
    qmi_hooks::set_nr5g_full_voice_state_rs(params);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_nr5g_sa_nsa_switch(params: *const qmi_hooks::QcrilRequestParams) {
    qmi_hooks::nr5g_sa_nsa_switch_rs(params);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_simple_success_req(params: *const qmi_hooks::QcrilRequestParams) {
    qmi_hooks::simple_success_req_rs(params);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_unsupported_req(params: *const qmi_hooks::QcrilRequestParams) {
    qmi_hooks::unsupported_req_rs(params);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_set_nrca_state(params: *const qmi_hooks::QcrilRequestParams) {
    qmi_hooks::set_nrca_state_rs(params);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_set_bwp_switch_state(
    params: *const qmi_hooks::QcrilRequestParams,
) {
    qmi_hooks::set_bwp_switch_state_rs(params);
}

#[no_mangle]
pub unsafe extern "C" fn ysv_xq_high_priority_data_duration(
    params: *const qmi_hooks::QcrilRequestParams,
) {
    qmi_hooks::high_priority_data_duration_rs(params);
}

#[no_mangle]
pub extern "C" fn ysv_xq_send_broadcast_hst(data: *const c_void, len: c_uint) {
    qmi_hooks::send_broadcast_hst_rs(data, len);
}

#[no_mangle]
pub extern "C" fn ysv_xq_nas_unsol_ind_cb_helper(
    msg_id: c_uint,
    ind_buf: *const u8,
    ind_len: c_uint,
) -> u64 {
    qmi_hooks::nas_unsol_ind_cb_helper_rs(msg_id, ind_buf, ind_len)
}
