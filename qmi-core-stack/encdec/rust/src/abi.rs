// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact QMI IDL C ABI definitions for `libqmi_encdec.so` (AArch64 LP64).

use core::ffi::c_void;
use core::mem;

// ============================================================================
// Error Codes (Ghidra-verified against stock SM8735 libqmi_encdec.so)
// ============================================================================

pub const QMI_IDL_LIB_NO_ERR: i32 = 0;
pub const QMI_IDL_LIB_BUFFER_TOO_SMALL: i32 = -41;
pub const QMI_IDL_LIB_ARRAY_TOO_BIG: i32 = -42;
pub const QMI_IDL_LIB_MESSAGE_ID_NOT_FOUND: i32 = -43;
pub const QMI_IDL_LIB_TLV_DUPLICATED: i32 = -44;
pub const QMI_IDL_LIB_LENGTH_INCONSISTENCY: i32 = -45;
pub const QMI_IDL_LIB_MISSING_TLV: i32 = -46;
pub const QMI_IDL_LIB_PARAMETER_ERROR: i32 = -47;
pub const QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION: i32 = -48;
pub const QMI_IDL_LIB_UNKNOWN_MANDATORY_TLV: i32 = -49;
pub const QMI_IDL_LIB_INCOMPATIBLE_SERVICE_VERSION: i32 = -50;
pub const QMI_IDL_LIB_RANGE_FAILURE: i32 = -51;

// ============================================================================
// Message Types (`qmi_idl_type_of_message_type`)
// ============================================================================

pub const QMI_IDL_REQUEST: u32 = 0;
pub const QMI_IDL_RESPONSE: u32 = 1;
pub const QMI_IDL_INDICATION: u32 = 2;
pub const QMI_IDL_NUM_MSG_TYPES: u32 = 3;

// ============================================================================
// Standard Response TLV Constants
// ============================================================================

pub const QMI_IDL_STD_RESP_TLV_TYPE: u8 = 0x02;
pub const QMI_IDL_STD_RESP_TLV_LEN: u32 = 7;

// ============================================================================
// Supported IDL Library Versions
// ============================================================================

pub const QMI_IDL_LIB_MIN_VERSION: u32 = 1;
pub const QMI_IDL_LIB_V5_VERSION: u32 = 5;
pub const QMI_IDL_LIB_MAX_VERSION: u32 = 6;

// ============================================================================
// TLV Header Flags (Top-Level Message Streams)
// ============================================================================

pub const QMI_IDL_TLV_FLAGS_LAST_TLV: u8 = 0x80;
pub const QMI_IDL_TLV_FLAGS_OPTIONAL: u8 = 0x40;
pub const QMI_IDL_TLV_FLAGS_LOW_MASK: u8 = 0x0F;

// ============================================================================
// Element `type_and_flags` Bits (1, 2, or 3 Bytes)
// ============================================================================

pub const QMI_IDL_TYPE_MASK: u32 = 0x0000_0007;
pub const QMI_IDL_FLAG_EXTENDED_16: u32 = 0x0000_0008;
pub const QMI_IDL_FLAGS_IS_VARIABLE_LEN: u32 = 0x0000_0010;
pub const QMI_IDL_FLAGS_SZ_IS_16: u32 = 0x0000_0020;
pub const QMI_IDL_FLAG_END_VALUE: u32 = 0x0000_0020;
pub const QMI_IDL_FLAGS_IS_ARRAY: u32 = 0x0000_0040;
pub const QMI_IDL_FLAGS_OFFSET_IS_16: u32 = 0x0000_0080;
pub const QMI_IDL_FLAGS_UTF16_STRING: u32 = 0x0000_0100;
pub const QMI_IDL_FLAGS_OFFSET_IS_24: u32 = 0x0000_0200;
pub const QMI_IDL_FLAGS_UNSIGNED_ENUM: u32 = 0x0000_0400;
pub const QMI_IDL_FLAGS_IS_TLV_LEN: u32 = 0x0000_0800;
pub const QMI_IDL_FLAGS_LENGTH_ONLY: u32 = 0x0000_1000;
pub const QMI_IDL_FLAGS_NO_LENGTH: u32 = 0x0000_2000;
pub const QMI_IDL_FLAGS_SZ_IS_32: u32 = 0x0000_4000;
pub const QMI_IDL_FLAG_EXTENDED_24: u32 = 0x0000_8000;
pub const QMI_IDL_FLAGS_RANGE_CHECK: u32 = 0x0040_0000;

// ============================================================================
// Base Types (`flags & 0x07`)
// ============================================================================

pub const QMI_IDL_GENERIC_1_BYTE: u32 = 0;
pub const QMI_IDL_GENERIC_2_BYTE: u32 = 1;
pub const QMI_IDL_GENERIC_4_BYTE: u32 = 2;
pub const QMI_IDL_GENERIC_8_BYTE: u32 = 3;
pub const QMI_IDL_1_BYTE_ENUM: u32 = 4;
pub const QMI_IDL_2_BYTE_ENUM: u32 = 5;
pub const QMI_IDL_STRING: u32 = 6;
pub const QMI_IDL_AGGREGATE: u32 = 7;

// ============================================================================
// IDL Descriptor Structs (LP64 Exact Layouts)
// ============================================================================

pub type QmiIdlRangeMaskFn = unsafe extern "C" fn(*mut c_void) -> i8;

/// 6-byte message lookup entry (sorted ascending by `message_id`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QmiIdlServiceMessageTableEntry {
    pub message_id: u16,
    /// Bits `[15:12]` = `ref_table_idx` (0..15), bits `[11:0]` = `msg_idx` (0..4095).
    pub message_table_message_id: u16,
    pub max_msg_len: u16,
}

const _: () = assert!(mem::size_of::<QmiIdlServiceMessageTableEntry>() == 6);

/// 16-byte aggregate type descriptor entry.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QmiIdlTypeTableEntry {
    pub c_struct_sz: u32,
    pub p_encoded_type_data: *const u8,
}

const _: () = assert!(mem::size_of::<QmiIdlTypeTableEntry>() == 16);

/// 16-byte message descriptor entry.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QmiIdlMessageTableEntry {
    pub c_struct_sz: u32,
    pub p_encoded_tlv_data: *const u8,
}

const _: () = assert!(mem::size_of::<QmiIdlMessageTableEntry>() == 16);

/// 40-byte IDL type table object (`common_qmi_idl_type_table_object_v01`, etc.).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QmiIdlTypeTableObject {
    pub n_types: u16,
    pub n_messages: u16,
    pub n_referenced_tables: u8,
    pub p_types: *const QmiIdlTypeTableEntry,
    pub p_messages: *const QmiIdlMessageTableEntry,
    pub p_referenced_tables: *const *const QmiIdlTypeTableObject,
    pub p_range_check_table: *const QmiIdlRangeMaskFn,
}

const _: () = assert!(mem::size_of::<QmiIdlTypeTableObject>() == 40);

/// 72-byte IDL service object (`qmi_idl_service_object`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QmiIdlServiceObject {
    pub library_version: u32,
    pub idl_version: u32,
    pub service_id: u32,
    pub max_msg_len: u32,
    pub n_msgs: [u16; 3],
    pub msgs: [*const QmiIdlServiceMessageTableEntry; 3],
    pub p_type_table: *const QmiIdlTypeTableObject,
    /// Valid ONLY when `library_version >= 5`.
    pub idl_minor_version: u32,
    /// Valid ONLY when `library_version >= 5`.
    pub parent_service_obj: *mut QmiIdlServiceObject,
}

const _: () = assert!(mem::size_of::<QmiIdlServiceObject>() == 72);

/// Error details passed from Rust back to `qmi_encdec_shim.c` for the 3 legacy
/// `longjmp`-based APIs.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncdecErrInfo {
    pub err: i32,
    pub param1: u32,
    pub param2: u32,
    pub param3: u32,
}

impl EncdecErrInfo {
    #[inline]
    pub const fn new(err: i32, param1: u32, param2: u32, param3: u32) -> Self {
        Self {
            err,
            param1,
            param2,
            param3,
        }
    }

    #[inline]
    pub const fn code(err: i32) -> Self {
        Self {
            err,
            param1: 0,
            param2: 0,
            param3: 0,
        }
    }
}
