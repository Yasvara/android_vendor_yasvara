// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact QMI IDL TLV encoder, decoder, and service descriptor query engine.

use core::ffi::c_void;
use core::ptr;

use crate::abi::{
    EncdecErrInfo, QmiIdlMessageTableEntry, QmiIdlServiceObject, QmiIdlTypeTableObject,
    QMI_IDL_1_BYTE_ENUM, QMI_IDL_2_BYTE_ENUM, QMI_IDL_AGGREGATE, QMI_IDL_FLAGS_IS_ARRAY,
    QMI_IDL_FLAGS_IS_TLV_LEN, QMI_IDL_FLAGS_IS_VARIABLE_LEN, QMI_IDL_FLAGS_LENGTH_ONLY,
    QMI_IDL_FLAGS_NO_LENGTH, QMI_IDL_FLAGS_OFFSET_IS_16, QMI_IDL_FLAGS_OFFSET_IS_24,
    QMI_IDL_FLAGS_RANGE_CHECK, QMI_IDL_FLAGS_SZ_IS_16, QMI_IDL_FLAGS_SZ_IS_32,
    QMI_IDL_FLAGS_UNSIGNED_ENUM, QMI_IDL_FLAGS_UTF16_STRING, QMI_IDL_FLAG_END_VALUE,
    QMI_IDL_FLAG_EXTENDED_16, QMI_IDL_FLAG_EXTENDED_24, QMI_IDL_LIB_ARRAY_TOO_BIG,
    QMI_IDL_LIB_BUFFER_TOO_SMALL, QMI_IDL_LIB_INCOMPATIBLE_SERVICE_VERSION,
    QMI_IDL_LIB_LENGTH_INCONSISTENCY, QMI_IDL_LIB_MAX_VERSION, QMI_IDL_LIB_MESSAGE_ID_NOT_FOUND,
    QMI_IDL_LIB_MIN_VERSION, QMI_IDL_LIB_MISSING_TLV, QMI_IDL_LIB_NO_ERR,
    QMI_IDL_LIB_PARAMETER_ERROR, QMI_IDL_LIB_RANGE_FAILURE, QMI_IDL_LIB_TLV_DUPLICATED,
    QMI_IDL_LIB_UNKNOWN_MANDATORY_TLV, QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION,
    QMI_IDL_LIB_V5_VERSION, QMI_IDL_NUM_MSG_TYPES, QMI_IDL_RESPONSE, QMI_IDL_STD_RESP_TLV_LEN,
    QMI_IDL_STD_RESP_TLV_TYPE, QMI_IDL_STRING, QMI_IDL_TLV_FLAGS_LAST_TLV,
    QMI_IDL_TLV_FLAGS_LOW_MASK, QMI_IDL_TLV_FLAGS_OPTIONAL, QMI_IDL_TYPE_MASK,
};
use crate::neon::{self, TlvBitmask};

// ============================================================================
// Version & Service Descriptor Query Helpers
// ============================================================================

#[inline(always)]
const fn valid_library_version(ver: u32) -> bool {
    ver >= QMI_IDL_LIB_MIN_VERSION && ver <= QMI_IDL_LIB_MAX_VERSION
}

#[inline]
pub unsafe fn get_inherited_service_object(
    service: *mut QmiIdlServiceObject,
) -> *mut QmiIdlServiceObject {
    if service.is_null() {
        return ptr::null_mut();
    }
    if (*service).library_version < QMI_IDL_LIB_V5_VERSION {
        return ptr::null_mut();
    }
    (*service).parent_service_obj
}

#[inline]
pub unsafe fn inherit_service_object(
    child_service: *mut QmiIdlServiceObject,
    parent_service: *mut QmiIdlServiceObject,
) -> i32 {
    if child_service.is_null() || parent_service.is_null() {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    let child_ver = (*child_service).library_version;
    let parent_ver = (*parent_service).library_version;
    if child_ver < QMI_IDL_LIB_V5_VERSION || parent_ver < QMI_IDL_LIB_V5_VERSION {
        return QMI_IDL_LIB_INCOMPATIBLE_SERVICE_VERSION;
    }
    if !(*parent_service).parent_service_obj.is_null() {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    if child_ver > QMI_IDL_LIB_MAX_VERSION || parent_ver > QMI_IDL_LIB_MAX_VERSION {
        return QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION;
    }
    (*child_service).parent_service_obj = parent_service;
    QMI_IDL_LIB_NO_ERR
}

#[inline]
pub unsafe fn get_idl_version(
    service: *const QmiIdlServiceObject,
    idl_version: *mut u32,
) -> i32 {
    if service.is_null() || idl_version.is_null() {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    if !valid_library_version((*service).library_version) {
        return QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION;
    }
    *idl_version = (*service).idl_version;
    QMI_IDL_LIB_NO_ERR
}

#[inline]
pub unsafe fn get_idl_minor_version(
    service: *const QmiIdlServiceObject,
    idl_minor_version: *mut u32,
) -> i32 {
    if service.is_null() || idl_minor_version.is_null() {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    let ver = (*service).library_version;
    if (QMI_IDL_LIB_MIN_VERSION..QMI_IDL_LIB_V5_VERSION).contains(&ver) {
        return QMI_IDL_LIB_INCOMPATIBLE_SERVICE_VERSION;
    }
    if (QMI_IDL_LIB_V5_VERSION..=QMI_IDL_LIB_MAX_VERSION).contains(&ver) {
        *idl_minor_version = (*service).idl_minor_version;
        return QMI_IDL_LIB_NO_ERR;
    }
    QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION
}

#[inline]
pub unsafe fn get_service_id(
    service: *const QmiIdlServiceObject,
    service_id: *mut u32,
) -> i32 {
    if service.is_null() || service_id.is_null() {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    if !valid_library_version((*service).library_version) {
        return QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION;
    }
    *service_id = (*service).service_id;
    QMI_IDL_LIB_NO_ERR
}

#[inline]
pub unsafe fn get_max_service_len(
    service: *const QmiIdlServiceObject,
    service_len: *mut u32,
) -> i32 {
    if service.is_null() || service_len.is_null() {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    if !valid_library_version((*service).library_version) {
        return QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION;
    }
    *service_len = (*service).max_msg_len;
    QMI_IDL_LIB_NO_ERR
}

pub unsafe fn get_max_message_len(
    service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    message_len: *mut u32,
) -> i32 {
    if service.is_null() || message_type >= QMI_IDL_NUM_MSG_TYPES || message_len.is_null() {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    if !valid_library_version((*service).library_version) {
        return QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION;
    }

    let mut cur = service;
    let mtype = message_type as usize;
    while !cur.is_null() {
        let count = (*cur).n_msgs[mtype] as usize;
        let table = (*cur).msgs[mtype];
        if count != 0 && !table.is_null() {
            for i in 0..count {
                let entry = &*table.add(i);
                if entry.message_id == message_id {
                    *message_len = entry.max_msg_len as u32;
                    return QMI_IDL_LIB_NO_ERR;
                }
            }
        }
        cur = get_inherited_service_object(cur.cast_mut());
    }
    QMI_IDL_LIB_MESSAGE_ID_NOT_FOUND
}

pub unsafe fn find_msg_inner(
    service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    p_type_table: *mut *const QmiIdlTypeTableObject,
) -> Result<*const QmiIdlMessageTableEntry, EncdecErrInfo> {
    if service.is_null() || message_type >= QMI_IDL_NUM_MSG_TYPES {
        return Err(EncdecErrInfo::code(QMI_IDL_LIB_PARAMETER_ERROR));
    }

    let mut cur = service;
    let mtype = message_type as usize;
    while !cur.is_null() {
        let count = (*cur).n_msgs[mtype] as usize;
        let table = (*cur).msgs[mtype];
        if count != 0 && !table.is_null() {
            let mut lo: usize = 0;
            let mut hi: usize = count - 1;
            loop {
                let mid = lo + ((hi - lo) >> 1);
                let entry = &*table.add(mid);
                if entry.message_id < message_id {
                    if mid == hi {
                        break;
                    }
                    lo = mid + 1;
                } else if entry.message_id > message_id {
                    if mid == lo {
                        break;
                    }
                    hi = mid - 1;
                } else {
                    let ref_idx = (entry.message_table_message_id >> 12) as usize;
                    let msg_idx = (entry.message_table_message_id & 0x0FFF) as usize;
                    let svc_tt = (*cur).p_type_table;
                    if svc_tt.is_null()
                        || (*svc_tt).p_referenced_tables.is_null()
                        || ref_idx > (*svc_tt).n_referenced_tables as usize
                    {
                        return Err(EncdecErrInfo::code(QMI_IDL_LIB_PARAMETER_ERROR));
                    }
                    let tt = *(*svc_tt).p_referenced_tables.add(ref_idx);
                    if tt.is_null()
                        || (*tt).p_messages.is_null()
                        || msg_idx >= (*tt).n_messages as usize
                    {
                        return Err(EncdecErrInfo::code(QMI_IDL_LIB_PARAMETER_ERROR));
                    }
                    if !p_type_table.is_null() {
                        *p_type_table = tt;
                    }
                    return Ok((*tt).p_messages.add(msg_idx));
                }
            }
        }
        cur = get_inherited_service_object(cur.cast_mut());
    }

    Err(EncdecErrInfo::new(
        QMI_IDL_LIB_MESSAGE_ID_NOT_FOUND,
        message_id as u32,
        0,
        0,
    ))
}

pub unsafe fn get_message_c_struct_len(
    service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    c_struct_len: *mut u32,
) -> i32 {
    if service.is_null() || message_type >= QMI_IDL_NUM_MSG_TYPES || c_struct_len.is_null() {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    if !valid_library_version((*service).library_version) {
        return QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION;
    }
    match find_msg_inner(service, message_type, message_id, ptr::null_mut()) {
        Ok(entry) => {
            *c_struct_len = (*entry).c_struct_sz;
            QMI_IDL_LIB_NO_ERR
        }
        Err(e) => e.err,
    }
}

pub unsafe fn get_max_c_struct_len(
    service: *const QmiIdlServiceObject,
    c_struct_len: *mut u32,
) -> i32 {
    if service.is_null() || c_struct_len.is_null() {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    *c_struct_len = 0;
    if !valid_library_version((*service).library_version) {
        return QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION;
    }

    let mut max_sz: u32 = 0;
    let mut cur = service;
    while !cur.is_null() {
        let total = ((*cur).n_msgs[0] as usize)
            + ((*cur).n_msgs[1] as usize)
            + ((*cur).n_msgs[2] as usize);
        let tt = (*cur).p_type_table;
        if total != 0 && !tt.is_null() && !(*tt).p_messages.is_null() {
            let bound = total.min((*tt).n_messages as usize);
            for i in 0..bound {
                let sz = (*(*tt).p_messages.add(i)).c_struct_sz;
                if sz > max_sz {
                    max_sz = sz;
                }
            }
        }
        cur = get_inherited_service_object(cur.cast_mut());
    }
    *c_struct_len = max_sz;
    QMI_IDL_LIB_NO_ERR
}

// ============================================================================
// Standard Response TLV Helper Functions
// ============================================================================

#[inline]
pub unsafe fn encode_resp_tlv(
    qmi_result: u16,
    qmi_error: u16,
    dst: *mut c_void,
    dst_len: u32,
) -> i32 {
    if dst.is_null() || dst_len < QMI_IDL_STD_RESP_TLV_LEN {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    let out = dst.cast::<u8>();
    let res_le = qmi_result.to_le_bytes();
    let err_le = qmi_error.to_le_bytes();
    *out.add(0) = QMI_IDL_STD_RESP_TLV_TYPE;
    *out.add(1) = 0x04;
    *out.add(2) = 0x00;
    *out.add(3) = res_le[0];
    *out.add(4) = res_le[1];
    *out.add(5) = err_le[0];
    *out.add(6) = err_le[1];
    QMI_IDL_LIB_NO_ERR
}

#[inline(always)]
pub const fn get_std_resp_tlv_len() -> u32 {
    QMI_IDL_STD_RESP_TLV_LEN
}

// ============================================================================
// Bytecode Cursor Helpers (`next_element`, `decode_find_tlv`, `verify_mandatory`)
// ============================================================================

/// Reads the 1-, 2-, or 3-byte `type_and_flags` word and advances `p`.
#[inline(always)]
unsafe fn read_type_and_flags(p: &mut *const u8) -> u32 {
    let b0 = **p;
    *p = (*p).add(1);
    let mut flags = b0 as u32;
    if (flags & QMI_IDL_FLAG_EXTENDED_16) != 0 {
        let b1 = **p;
        *p = (*p).add(1);
        flags |= (b1 as u32) << 8;
        if (flags & QMI_IDL_FLAG_EXTENDED_24) != 0 {
            let b2 = **p;
            *p = (*p).add(1);
            flags |= (b2 as u32) << 16;
        }
    }
    flags
}

/// Reads the 1-, 2-, or 3-byte little-endian C struct offset and advances `p`.
#[inline(always)]
unsafe fn read_c_offset(flags: u32, p: &mut *const u8) -> usize {
    let b0 = **p as usize;
    if (flags & QMI_IDL_FLAGS_OFFSET_IS_16) != 0 {
        let b1 = *(*p).add(1) as usize;
        *p = (*p).add(2);
        b0 | (b1 << 8)
    } else if (flags & QMI_IDL_FLAGS_OFFSET_IS_24) != 0 {
        let b1 = *(*p).add(1) as usize;
        let b2 = *(*p).add(2) as usize;
        *p = (*p).add(3);
        b0 | (b1 << 8) | (b2 << 16)
    } else {
        *p = (*p).add(1);
        b0
    }
}

/// Reads `max_len` (1B, 2B, or 4B LE where high 2 bytes are skipped) and advances `p`.
#[inline(always)]
unsafe fn read_max_len(flags: u32, p: &mut *const u8) -> u32 {
    let (max_len, base_bytes) = if (flags & (QMI_IDL_FLAGS_SZ_IS_32 | QMI_IDL_FLAGS_SZ_IS_16)) == 0
    {
        (**p as u32, 1usize)
    } else {
        let lo = **p as u32;
        let hi = *(*p).add(1) as u32;
        (lo | (hi << 8), 2usize)
    };
    let extra = ((flags >> 13) & 2) as usize;
    *p = (*p).add(base_bytes + extra);
    max_len
}

/// Advances past one element descriptor in a QMI IDL bytecode stream.
/// Matches Ghidra-verified `qmi_idl_next_element` (`0x53e0`) bit-for-bit.
#[inline]
pub unsafe fn next_element(mut p: *const u8) -> *const u8 {
    let flags = read_type_and_flags(&mut p);
    if flags == QMI_IDL_FLAG_END_VALUE {
        return p;
    }

    // C offset: 2B if OFFSET_IS_16, else 3B if OFFSET_IS_24, else 1B.
    let off_bytes: usize = if (flags & QMI_IDL_FLAGS_OFFSET_IS_16) != 0 {
        2
    } else if (flags & QMI_IDL_FLAGS_OFFSET_IS_24) != 0 {
        3
    } else {
        1
    };
    p = p.add(off_bytes);

    // Array max_len: 1B if ARRAY && !(SZ_IS_16|SZ_IS_32), 2B if SZ_IS_16, 4B if SZ_IS_32.
    if (flags & QMI_IDL_FLAGS_IS_ARRAY) != 0 {
        p = p.add(1);
    }
    if (flags & (QMI_IDL_FLAGS_SZ_IS_32 | QMI_IDL_FLAGS_SZ_IS_16)) != 0 {
        p = p.add(1);
    }
    p = p.add(((flags >> 13) & 2) as usize);

    // Variable-length C `_len` offset byte (absent for STRING and UTF16_STRING).
    if (flags & (QMI_IDL_FLAGS_UTF16_STRING | QMI_IDL_FLAGS_IS_VARIABLE_LEN))
        == QMI_IDL_FLAGS_IS_VARIABLE_LEN
        && (flags & QMI_IDL_TYPE_MASK) != QMI_IDL_STRING
    {
        p = p.add(1);
    }

    // Optional 4-byte range-check index.
    if (flags & QMI_IDL_FLAGS_RANGE_CHECK) != 0 {
        p = p.add(4);
    }

    // Aggregate 2-byte (type_idx, ref_table_idx) descriptor.
    if (flags & QMI_IDL_TYPE_MASK) == QMI_IDL_AGGREGATE {
        p = p.add(2);
    }

    p
}

/// Finds a TLV descriptor in `p_tlv_data`, returning a pointer to its element
/// `type_and_flags` byte and writing `valid_offset` (0 for mandatory, 1..15 for optional).
pub unsafe fn decode_find_tlv(
    mut p_tlv_data: *const u8,
    tlv_type: u8,
    p_valid_offset: *mut i32,
) -> *const u8 {
    if p_tlv_data.is_null() {
        return ptr::null();
    }
    loop {
        let hdr = *p_tlv_data;
        let (el_ptr, found, valid_off) = if (hdr & QMI_IDL_TLV_FLAGS_OPTIONAL) == 0 {
            let p = p_tlv_data.add(1);
            (p, (hdr & QMI_IDL_TLV_FLAGS_LOW_MASK) == tlv_type, 0i32)
        } else {
            let ty = *p_tlv_data.add(1);
            let p = p_tlv_data.add(2);
            (
                p,
                ty == tlv_type,
                (hdr & QMI_IDL_TLV_FLAGS_LOW_MASK) as i32,
            )
        };

        if found {
            if !p_valid_offset.is_null() {
                *p_valid_offset = valid_off;
            }
            return el_ptr;
        }
        if (hdr & QMI_IDL_TLV_FLAGS_LAST_TLV) != 0 {
            return ptr::null();
        }
        p_tlv_data = next_element(el_ptr);
    }
}

/// Fast sequential cursor probe: checks whether `hint` immediately matches `tlv_type`.
/// Returns `Some((el_ptr, valid_off, is_last))` on hit, `None` on miss.
#[inline(always)]
unsafe fn try_match_tlv_at(hint: *const u8, tlv_type: u8) -> Option<(*const u8, i32, bool)> {
    if hint.is_null() {
        return None;
    }
    let hdr = *hint;
    let is_last = (hdr & QMI_IDL_TLV_FLAGS_LAST_TLV) != 0;
    if (hdr & QMI_IDL_TLV_FLAGS_OPTIONAL) == 0 {
        if (hdr & QMI_IDL_TLV_FLAGS_LOW_MASK) == tlv_type {
            return Some((hint.add(1), 0, is_last));
        }
    } else if *hint.add(1) == tlv_type {
        return Some((
            hint.add(2),
            (hdr & QMI_IDL_TLV_FLAGS_LOW_MASK) as i32,
            is_last,
        ));
    }
    None
}

/// Exported ABI version of mandatory TLV verification taking a 256-byte byte map.
pub unsafe fn decode_verify_mandatory_map(
    mut p_tlv_data: *const u8,
    p_tlv_present_map: *const u8,
) -> Result<(), EncdecErrInfo> {
    if p_tlv_data.is_null() {
        return Ok(());
    }
    if p_tlv_present_map.is_null() {
        return Err(EncdecErrInfo::code(QMI_IDL_LIB_PARAMETER_ERROR));
    }
    loop {
        let hdr = *p_tlv_data;
        if (hdr & QMI_IDL_TLV_FLAGS_OPTIONAL) != 0 {
            return Ok(());
        }
        let ty = (hdr & QMI_IDL_TLV_FLAGS_LOW_MASK) as usize;
        if *p_tlv_present_map.add(ty) == 0 {
            return Err(EncdecErrInfo::new(
                QMI_IDL_LIB_MISSING_TLV,
                ty as u32,
                0,
                0,
            ));
        }
        if (hdr & QMI_IDL_TLV_FLAGS_LAST_TLV) != 0 {
            return Ok(());
        }
        p_tlv_data = next_element(p_tlv_data.add(1));
    }
}

/// Internal fast mandatory TLV verification using 32-byte 256-bit `TlvBitmask`.
#[inline]
unsafe fn decode_verify_mandatory_bitset(
    mut p_tlv_data: *const u8,
    seen: &TlvBitmask,
) -> Result<(), EncdecErrInfo> {
    if p_tlv_data.is_null() {
        return Ok(());
    }
    loop {
        let hdr = *p_tlv_data;
        if (hdr & QMI_IDL_TLV_FLAGS_OPTIONAL) != 0 {
            return Ok(());
        }
        let ty = hdr & QMI_IDL_TLV_FLAGS_LOW_MASK;
        if !seen.is_set(ty) {
            return Err(EncdecErrInfo::new(
                QMI_IDL_LIB_MISSING_TLV,
                ty as u32,
                0,
                0,
            ));
        }
        if (hdr & QMI_IDL_TLV_FLAGS_LAST_TLV) != 0 {
            return Ok(());
        }
        p_tlv_data = next_element(p_tlv_data.add(1));
    }
}

// ============================================================================
// Element Decoder
// ============================================================================

#[inline(always)]
fn ptr_range_in_bounds(ptr: usize, size: usize, start: usize, end: usize) -> bool {
    match ptr.checked_add(size) {
        Some(ptr_end) => ptr >= start && ptr_end <= end,
        None => false,
    }
}

#[inline]
unsafe fn invoke_range_check_decode(
    type_table: *const QmiIdlTypeTableObject,
    range_idx: usize,
    tmp: &mut [u8; 8],
    valid_off: i32,
    valid_ptr: *mut u8,
    ignore_flag: &mut bool,
) -> Result<bool, EncdecErrInfo> {
    if type_table.is_null() || (*type_table).p_range_check_table.is_null() {
        return Ok(false);
    }
    let func = *(*type_table).p_range_check_table.add(range_idx);
    let rc = func(tmp.as_mut_ptr().cast::<c_void>());
    if rc == -2 {
        if valid_off >= 1 && !valid_ptr.is_null() {
            *valid_ptr = 0;
        } else {
            *ignore_flag = true;
        }
        Ok(false)
    } else if rc > 0 {
        Err(EncdecErrInfo::code((rc as u8) as i32))
    } else {
        Ok(rc == -1)
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn decode_element(
    dst_base: *mut u8,
    p_src: &mut *const u8,
    mut rem: u32,
    valid_off: i32,
    p_el: &mut *const u8,
    type_table: *const QmiIdlTypeTableObject,
    ignore_flag: &mut bool,
    dst_start: usize,
    dst_end: usize,
) -> Result<u32, EncdecErrInfo> {
    let mut enc = *p_el;
    let flags = read_type_and_flags(&mut enc);
    let c_off = read_c_offset(flags, &mut enc);
    let dest = (dst_base as usize)
        .checked_add(c_off)
        .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;

    let valid_ptr: *mut u8 = if valid_off >= 1 {
        let vp = dest
            .checked_sub(valid_off as usize)
            .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
        if !ptr_range_in_bounds(vp, 1, dst_start, dst_end) {
            return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
        }
        let p = vp as *mut u8;
        *p = 1;
        p
    } else {
        ptr::null_mut()
    };

    let base_type = flags & QMI_IDL_TYPE_MASK;
    let count: u32;

    if (flags & QMI_IDL_FLAGS_IS_ARRAY) == 0 {
        count = 1;
    } else {
        let max_len = read_max_len(flags, &mut enc);
        if (flags & QMI_IDL_FLAGS_IS_VARIABLE_LEN) == 0 {
            count = max_len;
        } else {
            let elem_count: u32 = if valid_off != -1 && base_type == QMI_IDL_STRING {
                // Top-level STRING TLV: no wire length prefix.
                rem
            } else {
                let c = if (flags & 0x6820) == 0 {
                    if rem < 1 {
                        return Err(EncdecErrInfo::new(QMI_IDL_LIB_LENGTH_INCONSISTENCY, 0x0e, 0, 0));
                    }
                    let v = **p_src as u32;
                    *p_src = (*p_src).add(1);
                    rem -= 1;
                    v
                } else if (flags & 0x6800) == 0 {
                    if rem < 2 {
                        return Err(EncdecErrInfo::new(QMI_IDL_LIB_LENGTH_INCONSISTENCY, 0x0e, 0, 0));
                    }
                    let v = u16::from_le_bytes([**p_src, *(*p_src).add(1)]) as u32;
                    *p_src = (*p_src).add(2);
                    rem -= 2;
                    v
                } else if (flags & 0x2800) == 0 {
                    if rem < 4 {
                        return Err(EncdecErrInfo::new(QMI_IDL_LIB_LENGTH_INCONSISTENCY, 0x0e, 0, 0));
                    }
                    // Wire length is 4 bytes LE (low 16 bits used per stock ABI).
                    let v = u16::from_le_bytes([**p_src, *(*p_src).add(1)]) as u32;
                    *p_src = (*p_src).add(4);
                    rem -= 4;
                    v
                } else if (flags & QMI_IDL_FLAGS_IS_TLV_LEN) == 0 {
                    // NO_LENGTH (0x2000): read count from existing C `<field>_len`.
                    let len_off = *enc as usize;
                    let len_addr = dest
                        .checked_sub(len_off)
                        .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
                    if !ptr_range_in_bounds(len_addr, 4, dst_start, dst_end) {
                        return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
                    }
                    let p = len_addr as *const u8;
                    u32::from_le_bytes([*p, *p.add(1), *p.add(2), *p.add(3)])
                } else {
                    // IS_TLV_LEN (0x0800): derive element count from remaining TLV bytes.
                    if base_type < 4 {
                        rem >> base_type
                    } else if base_type == QMI_IDL_2_BYTE_ENUM {
                        rem >> 1
                    } else {
                        rem
                    }
                };

                if base_type != QMI_IDL_STRING && (flags & QMI_IDL_FLAGS_UTF16_STRING) == 0 {
                    let len_off = *enc as usize;
                    enc = enc.add(1);
                    let len_addr = dest
                        .checked_sub(len_off)
                        .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
                    if !ptr_range_in_bounds(len_addr, 4, dst_start, dst_end) {
                        return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
                    }
                    ptr::copy_nonoverlapping(c.to_le_bytes().as_ptr(), len_addr as *mut u8, 4);
                }
                c
            };

            if elem_count > max_len {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_ARRAY_TOO_BIG,
                    elem_count,
                    max_len,
                    0,
                ));
            }
            if (flags & QMI_IDL_FLAGS_LENGTH_ONLY) != 0 {
                if base_type == QMI_IDL_AGGREGATE {
                    enc = enc.add(2);
                }
                *p_el = enc;
                return Ok(rem);
            }
            count = elem_count;
        }
    }

    let has_range_check = (flags & QMI_IDL_FLAGS_RANGE_CHECK) != 0;
    let range_idx: usize = if has_range_check {
        let idx = u32::from_le_bytes([*enc, *enc.add(1), *enc.add(2), *enc.add(3)]) as usize;
        enc = enc.add(4);
        idx
    } else {
        0
    };
    *p_el = enc;

    match base_type {
        0..=3 => {
            let elem_sz = 1usize << base_type;
            let byte_len = (count as usize)
                .checked_shl(base_type)
                .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
            if (rem as usize) < byte_len {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_LENGTH_INCONSISTENCY,
                    3,
                    byte_len as u32,
                    rem,
                ));
            }
            if !ptr_range_in_bounds(dest, byte_len, dst_start, dst_end) {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }

            let dst_ptr = dest as *mut u8;
            neon::copy_bytes(dst_ptr, *p_src, byte_len);

            if !has_range_check {
                *p_src = (*p_src).add(byte_len);
            } else {
                for i in 0..(count as usize) {
                    let mut tmp = [0u8; 8];
                    ptr::copy_nonoverlapping(*p_src, tmp.as_mut_ptr(), elem_sz);
                    let modified = invoke_range_check_decode(
                        type_table,
                        range_idx,
                        &mut tmp,
                        valid_off,
                        valid_ptr,
                        ignore_flag,
                    )?;
                    if modified {
                        let elem_dst = dest + i * elem_sz;
                        if !ptr_range_in_bounds(elem_dst, elem_sz, dst_start, dst_end) {
                            return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
                        }
                        ptr::copy_nonoverlapping(tmp.as_ptr(), elem_dst as *mut u8, elem_sz);
                    }
                    *p_src = (*p_src).add(elem_sz);
                }
            }

            rem -= byte_len as u32;

            if (flags & QMI_IDL_FLAGS_UTF16_STRING) != 0 {
                // Ensure UTF-16 NUL termination without overflowing `dst_end`.
                if ptr_range_in_bounds(dest + byte_len, 2, dst_start, dst_end) {
                    let nul = (dest + byte_len) as *mut u8;
                    *nul = 0;
                    *nul.add(1) = 0;
                } else if ptr_range_in_bounds(dest + byte_len, 1, dst_start, dst_end) {
                    *((dest + byte_len) as *mut u8) = 0;
                }
            }
            Ok(rem)
        }
        QMI_IDL_1_BYTE_ENUM => {
            if rem < count {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }
            let c_bytes = (count as usize)
                .checked_mul(4)
                .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
            if !ptr_range_in_bounds(dest, c_bytes, dst_start, dst_end) {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }
            let dst_ptr = dest as *mut u8;
            let unsigned = (flags & QMI_IDL_FLAGS_UNSIGNED_ENUM) != 0;
            neon::widen_enum_1b(*p_src, dst_ptr, count as usize, unsigned);
            *p_src = (*p_src).add(count as usize);
            rem -= count;

            if has_range_check {
                for i in 0..(count as usize) {
                    let mut tmp = [0u8; 8];
                    let elem_ptr = dst_ptr.add(i * 4);
                    ptr::copy_nonoverlapping(elem_ptr, tmp.as_mut_ptr(), 4);
                    if invoke_range_check_decode(
                        type_table,
                        range_idx,
                        &mut tmp,
                        valid_off,
                        valid_ptr,
                        ignore_flag,
                    )? {
                        ptr::copy_nonoverlapping(tmp.as_ptr(), elem_ptr, 4);
                    }
                }
            }
            Ok(rem)
        }
        QMI_IDL_2_BYTE_ENUM => {
            let wire_bytes = (count as usize)
                .checked_mul(2)
                .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
            if (rem as usize) < wire_bytes {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_LENGTH_INCONSISTENCY,
                    5,
                    count,
                    rem,
                ));
            }
            let c_bytes = (count as usize)
                .checked_mul(4)
                .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
            if !ptr_range_in_bounds(dest, c_bytes, dst_start, dst_end) {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }
            let dst_ptr = dest as *mut u8;
            let unsigned = (flags & QMI_IDL_FLAGS_UNSIGNED_ENUM) != 0;
            neon::widen_enum_2b(*p_src, dst_ptr, count as usize, unsigned);
            *p_src = (*p_src).add(wire_bytes);
            rem -= wire_bytes as u32;

            if has_range_check {
                for i in 0..(count as usize) {
                    let mut tmp = [0u8; 8];
                    let elem_ptr = dst_ptr.add(i * 4);
                    ptr::copy_nonoverlapping(elem_ptr, tmp.as_mut_ptr(), 4);
                    if invoke_range_check_decode(
                        type_table,
                        range_idx,
                        &mut tmp,
                        valid_off,
                        valid_ptr,
                        ignore_flag,
                    )? {
                        ptr::copy_nonoverlapping(tmp.as_ptr(), elem_ptr, 4);
                    }
                }
            }
            Ok(rem)
        }
        QMI_IDL_STRING => {
            if rem < count {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_LENGTH_INCONSISTENCY,
                    6,
                    count,
                    rem,
                ));
            }
            let byte_len = count as usize;
            if !ptr_range_in_bounds(dest, byte_len, dst_start, dst_end) {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }
            let dst_ptr = dest as *mut u8;
            neon::copy_bytes(dst_ptr, *p_src, byte_len);
            if ptr_range_in_bounds(dest + byte_len, 1, dst_start, dst_end) {
                *dst_ptr.add(byte_len) = 0;
            }
            *p_src = (*p_src).add(byte_len);
            Ok(rem - count)
        }
        QMI_IDL_AGGREGATE => {
            let b0 = *enc;
            let b1 = *enc.add(1);
            *p_el = enc.add(2);

            if count == 0 {
                return Ok(rem);
            }
            let ref_idx = (b1 & 0x0F) as usize;
            let type_idx = (b0 as usize) | (((b1 >> 4) as usize) << 8);
            if type_table.is_null()
                || (*type_table).p_referenced_tables.is_null()
                || ref_idx > (*type_table).n_referenced_tables as usize
            {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }
            let sub_tt = *(*type_table).p_referenced_tables.add(ref_idx);
            if sub_tt.is_null()
                || (*sub_tt).p_types.is_null()
                || type_idx >= (*sub_tt).n_types as usize
            {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }
            let sub_entry = &*(*sub_tt).p_types.add(type_idx);
            let sub_sz = sub_entry.c_struct_sz as usize;
            let sub_start = sub_entry.p_encoded_type_data;
            if sub_start.is_null() {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }

            let mut cur_dest = dest;
            for _ in 0..count {
                let mut sub_el = sub_start;
                while *sub_el != (QMI_IDL_FLAG_END_VALUE as u8) {
                    rem = decode_element(
                        cur_dest as *mut u8,
                        p_src,
                        rem,
                        -1,
                        &mut sub_el,
                        sub_tt,
                        ignore_flag,
                        dst_start,
                        dst_end,
                    )?;
                    if !valid_ptr.is_null() && *ignore_flag {
                        *valid_ptr = 0;
                    }
                }
                cur_dest = cur_dest
                    .checked_add(sub_sz)
                    .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
            }
            Ok(rem)
        }
        _ => unreachable!(),
    }
}

// ============================================================================
// Message Decoder
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub unsafe fn message_decode_v6_inner(
    service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    p_src: *const c_void,
    mut src_len: u32,
    p_dst_c_struct: *mut c_void,
    dst_c_struct_len: u32,
) -> Result<(), EncdecErrInfo> {
    let mut type_table: *const QmiIdlTypeTableObject = ptr::null();
    let msg = find_msg_inner(service, message_type, message_id, &mut type_table)?;
    let c_struct_sz = (*msg).c_struct_sz;

    if dst_c_struct_len < c_struct_sz {
        return Err(EncdecErrInfo::new(
            QMI_IDL_LIB_BUFFER_TOO_SMALL,
            1,
            dst_c_struct_len,
            c_struct_sz,
        ));
    }

    let dst_ptr = p_dst_c_struct.cast::<u8>();
    if !dst_ptr.is_null() {
        neon::zero_bytes(dst_ptr, c_struct_sz as usize);
    }

    let tlv_stream = (*msg).p_encoded_tlv_data;
    let mut seen = TlvBitmask::new();
    let mut resp_err_byte: u8 = 0;

    if src_len != 0 {
        let mut src_ptr = p_src.cast::<u8>();
        let dst_start = dst_ptr as usize;
        let dst_end = dst_start
            .checked_add(c_struct_sz as usize)
            .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
        let mut tlv_hint = tlv_stream;

        while src_len != 0 {
            if src_len < 3 {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_LENGTH_INCONSISTENCY,
                    0x0d,
                    3,
                    src_len,
                ));
            }
            let tlv_type = *src_ptr;
            let tlv_len = u16::from_le_bytes([*src_ptr.add(1), *src_ptr.add(2)]) as u32;
            src_ptr = src_ptr.add(3);
            src_len -= 3;

            if tlv_len > src_len {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_LENGTH_INCONSISTENCY,
                    0x0e,
                    tlv_len,
                    src_len,
                ));
            }

            let mut valid_off: i32 = 0;
            let (mut el_ptr, matched_hint_last) =
                if let Some((el, voff, is_last)) = try_match_tlv_at(tlv_hint, tlv_type) {
                    valid_off = voff;
                    (el, Some(is_last))
                } else {
                    (decode_find_tlv(tlv_stream, tlv_type, &mut valid_off), None)
                };

            if el_ptr.is_null() {
                if tlv_type < 0x10 {
                    return Err(EncdecErrInfo::new(
                        QMI_IDL_LIB_UNKNOWN_MANDATORY_TLV,
                        tlv_type as u32,
                        0,
                        0,
                    ));
                }
                src_ptr = src_ptr.add(tlv_len as usize);
                src_len -= tlv_len;
                continue;
            }

            if seen.test_and_set(tlv_type) {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_TLV_DUPLICATED,
                    tlv_type as u32,
                    0,
                    0,
                ));
            }

            // Standard Response TLV 0x02 error bypass:
            // When decoding a RESPONSE and TLV 0x02 indicates QMI_RESULT_FAILURE (!= 0),
            // mandatory TLV verification after the loop is skipped.
            if message_type == QMI_IDL_RESPONSE
                && tlv_type == QMI_IDL_STD_RESP_TLV_TYPE
                && tlv_len > 0
            {
                resp_err_byte = *src_ptr;
            }

            let mut ignore_flag = false;
            let rem = decode_element(
                dst_ptr,
                &mut src_ptr,
                tlv_len,
                valid_off,
                &mut el_ptr,
                type_table,
                &mut ignore_flag,
                dst_start,
                dst_end,
            )?;

            if rem != 0 {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_LENGTH_INCONSISTENCY,
                    0x0f,
                    rem,
                    0,
                ));
            }

            tlv_hint = match matched_hint_last {
                Some(false) => el_ptr,
                Some(true) => ptr::null(),
                None => ptr::null(),
            };

            src_len -= tlv_len;
        }
    }

    if resp_err_byte == 0 {
        decode_verify_mandatory_bitset(tlv_stream, &seen)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub unsafe fn message_decode(
    service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    p_src: *const c_void,
    src_len: u32,
    p_dst_c_struct: *mut c_void,
    dst_c_struct_len: u32,
) -> i32 {
    if service.is_null()
        || message_type >= QMI_IDL_NUM_MSG_TYPES
        || (p_src.is_null() && src_len != 0)
        || (p_dst_c_struct.is_null() && dst_c_struct_len != 0)
    {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    if !valid_library_version((*service).library_version) {
        return QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION;
    }
    match message_decode_v6_inner(
        service,
        message_type,
        message_id,
        p_src,
        src_len,
        p_dst_c_struct,
        dst_c_struct_len,
    ) {
        Ok(()) => QMI_IDL_LIB_NO_ERR,
        Err(e) => e.err,
    }
}

// ============================================================================
// Element & Message Encoder
// ============================================================================

#[inline]
unsafe fn encode_length(
    p_dst: &mut *mut u8,
    rem: u32,
    flags: u32,
    val: u32,
) -> Result<u32, EncdecErrInfo> {
    if (flags & (QMI_IDL_FLAGS_SZ_IS_32 | QMI_IDL_FLAGS_SZ_IS_16)) == 0 {
        if rem < 1 {
            return Err(EncdecErrInfo::new(QMI_IDL_LIB_LENGTH_INCONSISTENCY, 0x0b, 0, 0));
        }
        **p_dst = val as u8;
        *p_dst = (*p_dst).add(1);
        Ok(rem - 1)
    } else if (flags & QMI_IDL_FLAGS_SZ_IS_16) != 0 {
        if rem < 2 {
            return Err(EncdecErrInfo::new(QMI_IDL_LIB_LENGTH_INCONSISTENCY, 0x0c, 0, 0));
        }
        let le = (val as u16).to_le_bytes();
        **p_dst = le[0];
        *(*p_dst).add(1) = le[1];
        *p_dst = (*p_dst).add(2);
        Ok(rem - 2)
    } else {
        if rem < 4 {
            return Err(EncdecErrInfo::new(QMI_IDL_LIB_LENGTH_INCONSISTENCY, 0x0d, 0, 0));
        }
        // 4-byte LE prefix: low 16 bits + 0x00, 0x00 (matching stock qmi_idl_encode_length).
        let le = (val as u16).to_le_bytes();
        **p_dst = le[0];
        *(*p_dst).add(1) = le[1];
        *(*p_dst).add(2) = 0;
        *(*p_dst).add(3) = 0;
        *p_dst = (*p_dst).add(4);
        Ok(rem - 4)
    }
}

#[inline]
unsafe fn invoke_range_check_encode(
    type_table: *const QmiIdlTypeTableObject,
    range_idx: usize,
    tmp: &mut [u8; 8],
) -> Result<(), EncdecErrInfo> {
    if type_table.is_null() || (*type_table).p_range_check_table.is_null() {
        return Ok(());
    }
    let func = *(*type_table).p_range_check_table.add(range_idx);
    if func(tmp.as_mut_ptr().cast::<c_void>()) != 0 {
        return Err(EncdecErrInfo::code(QMI_IDL_LIB_RANGE_FAILURE));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
unsafe fn encode_element(
    p_dst: &mut *mut u8,
    mut rem: u32,
    src_base: *const u8,
    p_el: &mut *const u8,
    type_table: *const QmiIdlTypeTableObject,
    valid_off: i32,
    src_end: usize,
) -> Result<u32, EncdecErrInfo> {
    let el_start = *p_el;
    let mut enc = el_start;
    let flags = read_type_and_flags(&mut enc);
    let c_off = read_c_offset(flags, &mut enc);
    let src_addr = (src_base as usize)
        .checked_add(c_off)
        .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
    let src_ptr = src_addr as *const u8;

    // Optional TLV check: if `<field>_valid == 0`, skip entire element cleanly
    // (including 4-byte `max_len` for `SZ_IS_32`, fixing stock libqmi_encdec bug).
    if valid_off >= 1 {
        let valid_ptr = src_ptr.sub(valid_off as usize);
        if *valid_ptr == 0 {
            *p_el = next_element(el_start);
            return Ok(rem);
        }
    }

    // Reserve 3-byte TLV header for top-level TLVs (back-filled by caller).
    if valid_off != -1 {
        if rem < 3 {
            return Err(EncdecErrInfo::new(QMI_IDL_LIB_BUFFER_TOO_SMALL, 2, rem, 3));
        }
        rem -= 3;
        *p_dst = (*p_dst).add(3);
    }

    let base_type = flags & QMI_IDL_TYPE_MASK;
    let mut count: u32 = 0;

    if base_type == QMI_IDL_STRING {
        let max_len = read_max_len(flags, &mut enc);
        let max_scan = (max_len as usize)
            .saturating_add(1)
            .min(src_end.saturating_sub(src_addr));
        let slen = neon::strnlen_u8(src_ptr, max_scan) as u32;
        if slen > max_len {
            return Err(EncdecErrInfo::new(
                QMI_IDL_LIB_ARRAY_TOO_BIG,
                slen,
                max_len,
                0,
            ));
        }
        if valid_off == -1 && (flags & QMI_IDL_FLAGS_NO_LENGTH) == 0 {
            rem = encode_length(p_dst, rem, flags, slen)?;
            if (flags & QMI_IDL_FLAGS_LENGTH_ONLY) != 0 {
                *p_el = enc;
                return Ok(rem);
            }
        }
        if rem < slen {
            return Err(EncdecErrInfo::new(
                QMI_IDL_LIB_LENGTH_INCONSISTENCY,
                7,
                slen,
                rem,
            ));
        }
        neon::copy_bytes(*p_dst, src_ptr, slen as usize);
        *p_dst = (*p_dst).add(slen as usize);
        rem -= slen;
    } else if (flags & QMI_IDL_FLAGS_UTF16_STRING) != 0 {
        let max_len = read_max_len(flags, &mut enc);
        let max_units = (max_len as usize)
            .saturating_add(1)
            .min(src_end.saturating_sub(src_addr) / 2);
        let ulen = neon::strnlen_u16(src_ptr, max_units) as u32;
        if ulen > max_len {
            return Err(EncdecErrInfo::new(
                QMI_IDL_LIB_ARRAY_TOO_BIG,
                ulen,
                max_len,
                0,
            ));
        }
        count = ulen;
    } else if (flags & QMI_IDL_FLAGS_IS_ARRAY) == 0 {
        count = 1;
    } else {
        let max_len = read_max_len(flags, &mut enc);
        if (flags & QMI_IDL_FLAGS_IS_VARIABLE_LEN) == 0 {
            count = max_len;
        } else {
            let len_off = *enc as usize;
            enc = enc.add(1);
            let lp = src_ptr.sub(len_off);
            let c = u32::from_le_bytes([*lp, *lp.add(1), *lp.add(2), *lp.add(3)]);
            if c > max_len {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_ARRAY_TOO_BIG,
                    c,
                    max_len,
                    0,
                ));
            }
            count = c;
        }
    }

    let has_range_check = (flags & QMI_IDL_FLAGS_RANGE_CHECK) != 0;
    let range_idx: usize = if has_range_check {
        let idx = u32::from_le_bytes([*enc, *enc.add(1), *enc.add(2), *enc.add(3)]) as usize;
        enc = enc.add(4);
        idx
    } else {
        0
    };
    *p_el = enc;

    if base_type == QMI_IDL_STRING {
        return Ok(rem);
    }

    let emit_var_len = (flags & 0x2850) == 0x0050;

    match base_type {
        0..=3 => {
            if emit_var_len {
                rem = encode_length(p_dst, rem, flags, count)?;
                if (flags & QMI_IDL_FLAGS_LENGTH_ONLY) != 0 {
                    return Ok(rem);
                }
            }
            let elem_sz = 1usize << base_type;
            let byte_len = (count as usize)
                .checked_shl(base_type)
                .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
            if (rem as usize) < byte_len {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_LENGTH_INCONSISTENCY,
                    8,
                    byte_len as u32,
                    rem,
                ));
            }
            neon::copy_bytes(*p_dst, src_ptr, byte_len);
            if !has_range_check {
                *p_dst = (*p_dst).add(byte_len);
            } else {
                for i in 0..(count as usize) {
                    let mut tmp = [0u8; 8];
                    ptr::copy_nonoverlapping(src_ptr.add(i * elem_sz), tmp.as_mut_ptr(), elem_sz);
                    invoke_range_check_encode(type_table, range_idx, &mut tmp)?;
                    *p_dst = (*p_dst).add(elem_sz);
                }
            }
            Ok(rem - (byte_len as u32))
        }
        QMI_IDL_1_BYTE_ENUM => {
            if emit_var_len {
                rem = encode_length(p_dst, rem, flags, count)?;
                if (flags & QMI_IDL_FLAGS_LENGTH_ONLY) != 0 {
                    return Ok(rem);
                }
            }
            if rem < count {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_LENGTH_INCONSISTENCY,
                    9,
                    count,
                    rem,
                ));
            }
            neon::narrow_enum_1b(src_ptr, *p_dst, count as usize);
            *p_dst = (*p_dst).add(count as usize);
            if has_range_check {
                for i in 0..(count as usize) {
                    let mut tmp = [0u8; 8];
                    ptr::copy_nonoverlapping(src_ptr.add(i * 4), tmp.as_mut_ptr(), 4);
                    invoke_range_check_encode(type_table, range_idx, &mut tmp)?;
                }
            }
            Ok(rem - count)
        }
        QMI_IDL_2_BYTE_ENUM => {
            if emit_var_len {
                rem = encode_length(p_dst, rem, flags, count)?;
                if (flags & QMI_IDL_FLAGS_LENGTH_ONLY) != 0 {
                    return Ok(rem);
                }
            }
            let wire_bytes = (count as usize)
                .checked_mul(2)
                .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
            if (rem as usize) < wire_bytes {
                return Err(EncdecErrInfo::new(
                    QMI_IDL_LIB_LENGTH_INCONSISTENCY,
                    10,
                    count,
                    rem,
                ));
            }
            neon::narrow_enum_2b(src_ptr, *p_dst, count as usize);
            *p_dst = (*p_dst).add(wire_bytes);
            if has_range_check {
                for i in 0..(count as usize) {
                    let mut tmp = [0u8; 8];
                    ptr::copy_nonoverlapping(src_ptr.add(i * 4), tmp.as_mut_ptr(), 4);
                    invoke_range_check_encode(type_table, range_idx, &mut tmp)?;
                }
            }
            Ok(rem - (wire_bytes as u32))
        }
        QMI_IDL_AGGREGATE => {
            if emit_var_len {
                rem = encode_length(p_dst, rem, flags, count)?;
                if (flags & QMI_IDL_FLAGS_LENGTH_ONLY) != 0 {
                    *p_el = enc.add(2);
                    return Ok(rem);
                }
            }
            let b0 = *enc;
            let b1 = *enc.add(1);
            *p_el = enc.add(2);

            if count == 0 {
                return Ok(rem);
            }
            let ref_idx = (b1 & 0x0F) as usize;
            let type_idx = (b0 as usize) | (((b1 >> 4) as usize) << 8);
            if type_table.is_null()
                || (*type_table).p_referenced_tables.is_null()
                || ref_idx > (*type_table).n_referenced_tables as usize
            {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }
            let sub_tt = *(*type_table).p_referenced_tables.add(ref_idx);
            if sub_tt.is_null()
                || (*sub_tt).p_types.is_null()
                || type_idx >= (*sub_tt).n_types as usize
            {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }
            let sub_entry = &*(*sub_tt).p_types.add(type_idx);
            let sub_sz = sub_entry.c_struct_sz as usize;
            let sub_start = sub_entry.p_encoded_type_data;
            if sub_start.is_null() {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }

            let mut cur_src = src_ptr;
            for _ in 0..count {
                let mut sub_el = sub_start;
                while *sub_el != (QMI_IDL_FLAG_END_VALUE as u8) {
                    rem = encode_element(p_dst, rem, cur_src, &mut sub_el, sub_tt, -1, src_end)?;
                }
                cur_src = cur_src.add(sub_sz);
            }
            Ok(rem)
        }
        _ => Ok(rem),
    }
}

#[allow(clippy::too_many_arguments)]
pub unsafe fn message_encode_v6_inner(
    service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    p_src_c_struct: *const c_void,
    src_c_struct_len: u32,
    p_dst: *mut c_void,
    dst_len: u32,
) -> Result<u32, EncdecErrInfo> {
    let mut type_table: *const QmiIdlTypeTableObject = ptr::null();
    let msg = find_msg_inner(service, message_type, message_id, &mut type_table)?;
    let c_struct_sz = (*msg).c_struct_sz;

    if src_c_struct_len < c_struct_sz {
        return Err(EncdecErrInfo::new(
            QMI_IDL_LIB_BUFFER_TOO_SMALL,
            1,
            dst_len,
            c_struct_sz,
        ));
    }

    let mut enc = (*msg).p_encoded_tlv_data;
    if dst_len == 0 || c_struct_sz == 0 || enc.is_null() {
        return Ok(0);
    }

    let src_ptr = p_src_c_struct.cast::<u8>();
    let src_end = (src_ptr as usize).saturating_add(src_c_struct_len as usize);
    let mut dst_cur = p_dst.cast::<u8>();
    let mut rem = dst_len;
    let mut total_encoded: u32 = 0;

    loop {
        let tlv_start = dst_cur;
        let hdr = *enc;
        let (tlv_type, valid_off) = if (hdr & QMI_IDL_TLV_FLAGS_OPTIONAL) == 0 {
            enc = enc.add(1);
            (hdr & QMI_IDL_TLV_FLAGS_LOW_MASK, 0i32)
        } else {
            let ty = *enc.add(1);
            enc = enc.add(2);
            (ty, (hdr & QMI_IDL_TLV_FLAGS_LOW_MASK) as i32)
        };

        let new_rem = encode_element(
            &mut dst_cur,
            rem,
            src_ptr,
            &mut enc,
            type_table,
            valid_off,
            src_end,
        )?;

        if new_rem != rem {
            if rem < new_rem.saturating_add(3) {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }
            let payload_len = (rem - 3) - new_rem;
            if payload_len > u16::MAX as u32 {
                return Err(EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY));
            }
            let len_le = (payload_len as u16).to_le_bytes();
            *tlv_start.add(0) = tlv_type;
            *tlv_start.add(1) = len_le[0];
            *tlv_start.add(2) = len_le[1];

            total_encoded = total_encoded
                .checked_add(payload_len + 3)
                .ok_or_else(|| EncdecErrInfo::code(QMI_IDL_LIB_LENGTH_INCONSISTENCY))?;
            rem = new_rem;
        }

        if (hdr & QMI_IDL_TLV_FLAGS_LAST_TLV) != 0 {
            break;
        }
    }

    Ok(total_encoded)
}

#[allow(clippy::too_many_arguments)]
pub unsafe fn message_encode(
    service: *const QmiIdlServiceObject,
    message_type: u32,
    message_id: u16,
    p_src_c_struct: *const c_void,
    src_c_struct_len: u32,
    p_dst: *mut c_void,
    dst_len: u32,
    dst_encoded_len: *mut u32,
) -> i32 {
    if service.is_null()
        || message_type >= QMI_IDL_NUM_MSG_TYPES
        || (p_src_c_struct.is_null() && src_c_struct_len != 0)
        || (p_dst.is_null() && dst_len != 0)
        || dst_encoded_len.is_null()
    {
        return QMI_IDL_LIB_PARAMETER_ERROR;
    }
    if !valid_library_version((*service).library_version) {
        return QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION;
    }
    match message_encode_v6_inner(
        service,
        message_type,
        message_id,
        p_src_c_struct,
        src_c_struct_len,
        p_dst,
        dst_len,
    ) {
        Ok(encoded) => {
            *dst_encoded_len = encoded;
            QMI_IDL_LIB_NO_ERR
        }
        Err(e) => e.err,
    }
}
