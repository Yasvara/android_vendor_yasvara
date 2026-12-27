// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! C ABI FFI exports for `vendor/lib64/libqmi_encdec.so`.
//!
//! Exports 14 `qmi_idl_*` symbols directly + 3 `yasvara_encdec_*` helpers
//! wrapped by `qmi_encdec_shim.c` (`qmi_idl_find_msg`,
//! `qmi_idl_decode_verify_mandatory`, `qmi_idl_message_decode_v6`).

use core::ffi::c_void;
use core::ptr;

use crate::abi::{
    EncdecErrInfo, QmiIdlMessageTableEntry, QmiIdlServiceObject, QmiIdlTypeTableObject,
};
use crate::codec;

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_get_idl_version(
    p_service: *const QmiIdlServiceObject,
    idl_version: *mut u32,
) -> i32 {
    codec::get_idl_version(p_service, idl_version)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_get_idl_minor_version(
    p_service: *const QmiIdlServiceObject,
    idl_minor_version: *mut u32,
) -> i32 {
    codec::get_idl_minor_version(p_service, idl_minor_version)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_get_service_id(
    p_service: *const QmiIdlServiceObject,
    service_id: *mut u32,
) -> i32 {
    codec::get_service_id(p_service, service_id)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_get_max_service_len(
    p_service: *const QmiIdlServiceObject,
    service_len: *mut u32,
) -> i32 {
    codec::get_max_service_len(p_service, service_len)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_get_max_message_len(
    p_service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    message_len: *mut u32,
) -> i32 {
    codec::get_max_message_len(p_service, message_type, message_id, message_len)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_get_message_c_struct_len(
    p_service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    c_struct_len: *mut u32,
) -> i32 {
    codec::get_message_c_struct_len(p_service, message_type, message_id, c_struct_len)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_get_max_c_struct_len(
    p_service: *const QmiIdlServiceObject,
    c_struct_len: *mut u32,
) -> i32 {
    codec::get_max_c_struct_len(p_service, c_struct_len)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_get_inherited_service_object(
    service: *mut QmiIdlServiceObject,
) -> *mut QmiIdlServiceObject {
    codec::get_inherited_service_object(service)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_inherit_service_object(
    child_service: *mut QmiIdlServiceObject,
    parent_service: *mut QmiIdlServiceObject,
) -> i32 {
    codec::inherit_service_object(child_service, parent_service)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_decode_find_tlv(
    p_tlv_data: *const u8,
    tlv_type: u8,
    p_valid_offset: *mut i32,
) -> *const u8 {
    codec::decode_find_tlv(p_tlv_data, tlv_type, p_valid_offset)
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_message_decode(
    p_service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    p_src: *const c_void,
    src_len: u32,
    p_dst_c_struct: *mut c_void,
    dst_c_struct_len: u32,
) -> i32 {
    codec::message_decode(
        p_service,
        message_type,
        message_id,
        p_src,
        src_len,
        p_dst_c_struct,
        dst_c_struct_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_message_encode(
    p_service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    p_src_c_struct: *const c_void,
    src_c_struct_len: u32,
    p_dst: *mut c_void,
    dst_len: u32,
    dst_encoded_len: *mut u32,
) -> i32 {
    codec::message_encode(
        p_service,
        message_type,
        message_id,
        p_src_c_struct,
        src_c_struct_len,
        p_dst,
        dst_len,
        dst_encoded_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn qmi_idl_encode_resp_tlv(
    qmi_result: u16,
    qmi_error: u16,
    dst: *mut c_void,
    dst_len: u32,
) -> i32 {
    codec::encode_resp_tlv(qmi_result, qmi_error, dst, dst_len)
}

#[no_mangle]
pub extern "C" fn qmi_idl_get_std_resp_tlv_len() -> u32 {
    codec::get_std_resp_tlv_len()
}

// ============================================================================
// Internal Helpers Called by `qmi_encdec_shim.c` (Hidden by Version Script)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn yasvara_encdec_find_msg(
    p_service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    p_type_table: *mut *const QmiIdlTypeTableObject,
    err_out: *mut EncdecErrInfo,
) -> *const QmiIdlMessageTableEntry {
    match codec::find_msg_inner(p_service, message_type, message_id, p_type_table) {
        Ok(entry) => entry,
        Err(info) => {
            if !err_out.is_null() {
                *err_out = info;
            }
            ptr::null()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_encdec_decode_verify_mandatory(
    p_tlv_data: *const u8,
    p_tlv_present_map: *const u8,
    err_out: *mut EncdecErrInfo,
) {
    if let Err(info) = codec::decode_verify_mandatory_map(p_tlv_data, p_tlv_present_map) {
        if !err_out.is_null() {
            *err_out = info;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_encdec_message_decode_v6(
    p_service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    p_src: *const c_void,
    src_len: u32,
    p_dst_c_struct: *mut c_void,
    dst_c_struct_len: u32,
    err_out: *mut EncdecErrInfo,
) {
    if let Err(info) = codec::message_decode_v6_inner(
        p_service,
        message_type,
        message_id,
        p_src,
        src_len,
        p_dst_c_struct,
        dst_c_struct_len,
    ) {
        if !err_out.is_null() {
            *err_out = info;
        }
    }
}
