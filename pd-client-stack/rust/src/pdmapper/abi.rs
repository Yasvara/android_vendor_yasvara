// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact Ghidra-verified C ABI structs, constants, and return codes for `libpdmapper.so`.

use core::mem::{offset_of, size_of};

pub const SERVREG_LOC_SERVICE_ID: u32 = 0x0040;
pub const SERVREG_LOC_IDL_VERSION: u32 = 1;

pub const QMI_SERVREG_LOC_IND_REGISTER_REQ_V01: u16 = 0x0020;
pub const QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ_V01: u16 = 0x0021;
pub const QMI_SERVREG_LOC_REGISTER_SERVICE_LIST_REQ_V01: u16 = 0x0022;
pub const QMI_SERVREG_LOC_DATABASE_UPDATED_IND_V01: u16 = 0x0023;
pub const QMI_SERVREG_LOC_PFR_REQ_V01: u16 = 0x0024;

pub const QMI_SERVREG_LOC_NAME_LENGTH_V01: usize = 64;
pub const QMI_SERVREG_LOC_LIST_LENGTH_V01: usize = 32;

pub const TLV_SERVICE_NAME: u8 = 0x01;
pub const TLV_DOMAIN_OFFSET: u8 = 0x10;
pub const TLV_TOTAL_DOMAINS: u8 = 0x10;
pub const TLV_DB_REV_COUNT: u8 = 0x11;
pub const TLV_DOMAIN_LIST: u8 = 0x12;

/// `libpdmapper` RPC timeout in milliseconds (exact stock 5000 ms).
pub const SR_RPC_TIMEOUT_MS: u32 = 5000;

/// Exact `SR_Result_Enum` return codes verified from `libpdmapper.so`.
pub const SR_RESULT_SUCCESS: i32 = 0;
pub const SR_RESULT_ERR_ALLOC_FAILED: i32 = 1;
pub const SR_RESULT_ERR_QMI_FAILURE: i32 = 2;
pub const SR_RESULT_ERR_INVALID_ARG: i32 = 3;
pub const SR_RESULT_ERR_INVALID_INDEX: i32 = 4;

/// Size of `calloc(1, 130)` heap string returned by `servreg_get_data_for_notifier`.
pub const SR_NOTIFIER_STR_ALLOC_LEN: usize = 130;

/// `qmi_response_type_v01` (EXACT 8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QmiResponseTypeV01 {
    pub result: i32,
    pub error: i32,
}

const _: () = assert!(size_of::<QmiResponseTypeV01>() == 8);

/// `qmi_servreg_loc_entry_v01` (EXACT `0x50` = 80 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmiServregLocEntryV01 {
    pub name: [u8; 65],
    pub _pad0: [u8; 3],
    pub instance_id: u32,
    pub service_data_valid: u8,
    pub _pad1: [u8; 3],
    pub service_data: u32,
}

impl Default for QmiServregLocEntryV01 {
    fn default() -> Self {
        Self {
            name: [0u8; 65],
            _pad0: [0u8; 3],
            instance_id: 0,
            service_data_valid: 0,
            _pad1: [0u8; 3],
            service_data: 0,
        }
    }
}

const _: () = assert!(size_of::<QmiServregLocEntryV01>() == 0x50);
const _: () = assert!(offset_of!(QmiServregLocEntryV01, name) == 0x00);
const _: () = assert!(offset_of!(QmiServregLocEntryV01, instance_id) == 0x44);
const _: () = assert!(offset_of!(QmiServregLocEntryV01, service_data_valid) == 0x48);
const _: () = assert!(offset_of!(QmiServregLocEntryV01, service_data) == 0x4c);

/// `qmi_servreg_loc_get_domain_list_resp_msg_v01` (EXACT `0xa18` = 2584 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct QmiServregLocGetDomainListRespV01 {
    pub resp: QmiResponseTypeV01,
    pub total_domains_valid: u8,
    pub _pad1: u8,
    pub total_domains: u16,
    pub db_rev_count_valid: u8,
    pub _pad2: u8,
    pub db_rev_count: u16,
    pub domain_list_valid: u8,
    pub _pad3: [u8; 3],
    pub domain_list_len: u32,
    pub domain_list: [QmiServregLocEntryV01; QMI_SERVREG_LOC_LIST_LENGTH_V01],
}

const _: () = assert!(size_of::<QmiServregLocGetDomainListRespV01>() == 0xa18);
const _: () = assert!(offset_of!(QmiServregLocGetDomainListRespV01, resp) == 0x00);
const _: () = assert!(offset_of!(QmiServregLocGetDomainListRespV01, total_domains_valid) == 0x08);
const _: () = assert!(offset_of!(QmiServregLocGetDomainListRespV01, total_domains) == 0x0a);
const _: () = assert!(offset_of!(QmiServregLocGetDomainListRespV01, db_rev_count_valid) == 0x0c);
const _: () = assert!(offset_of!(QmiServregLocGetDomainListRespV01, db_rev_count) == 0x0e);
const _: () = assert!(offset_of!(QmiServregLocGetDomainListRespV01, domain_list_valid) == 0x10);
const _: () = assert!(offset_of!(QmiServregLocGetDomainListRespV01, domain_list_len) == 0x14);
const _: () = assert!(offset_of!(QmiServregLocGetDomainListRespV01, domain_list) == 0x18);

/// Opaque `SR_DL_Handle` (EXACT `0xa60` = 2656 bytes matching Ghidra).
#[repr(C)]
pub struct SrDlHandle {
    pub valid: u32,
    pub service_name: [u8; 65],
    pub _pad0: [u8; 3],
    pub resp: QmiServregLocGetDomainListRespV01,
}

const _: () = assert!(size_of::<SrDlHandle>() == 0xa60);
const _: () = assert!(offset_of!(SrDlHandle, valid) == 0x00);
const _: () = assert!(offset_of!(SrDlHandle, service_name) == 0x04);
const _: () = assert!(offset_of!(SrDlHandle, resp) == 0x48);
