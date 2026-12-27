// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem;
use core::ptr;

use crate::abi::*;
use crate::codec;
use crate::ffi;
use crate::neon::{self, TlvBitmask};

// ============================================================================
// Exact 43-byte `common_qmi_idl_type_table_object_v01` fixture (matches C impl)
// ============================================================================

const COMMON_RESP_TYPE_DATA: [u8; 5] = [0x05, 0x00, 0x05, 0x04, 0x20];

const COMMON_SUPPORTED_MSGS_RESP_DATA: [u8; 12] = [
    0x02, 0x07, 0x00, 0x00, 0x00, 0xc8, 0x10, 0x70, 0x10, 0x00, 0x20, 0x04,
];

const COMMON_SUPPORTED_FIELDS_REQ_DATA: [u8; 3] = [0x81, 0x01, 0x00];

const COMMON_SUPPORTED_FIELDS_RESP_DATA: [u8; 23] = [
    0x02, 0x07, 0x00, 0x00, 0x00, 0x48, 0x10, 0x50, 0x10, 0x20, 0x04, 0x48, 0x11, 0x50, 0x38, 0x20,
    0x04, 0xc8, 0x12, 0x50, 0x60, 0x20, 0x04,
];

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct QmiResponseTypeV01 {
    result: i32,
    error: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SupportedMsgsRespV01 {
    resp: QmiResponseTypeV01,
    supported_msgs_valid: u8,
    _pad: [u8; 3],
    supported_msgs_len: u32,
    supported_msgs: [u8; 8192],
}

const _: () = assert!(mem::size_of::<SupportedMsgsRespV01>() == 8208);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SupportedFieldsRespV01 {
    resp: QmiResponseTypeV01,
    req_valid: u8,
    _p0: [u8; 3],
    req_len: u32,
    req: [u8; 32],
    resp_valid: u8,
    _p1: [u8; 3],
    resp_len: u32,
    resp_fields: [u8; 32],
    ind_valid: u8,
    _p2: [u8; 3],
    ind_len: u32,
    ind: [u8; 32],
}

const _: () = assert!(mem::size_of::<SupportedFieldsRespV01>() == 128);

struct CommonFixture {
    types: [QmiIdlTypeTableEntry; 1],
    messages: [QmiIdlMessageTableEntry; 4],
    ref_tables: [*const QmiIdlTypeTableObject; 1],
    tt: QmiIdlTypeTableObject,
    req_table: [QmiIdlServiceMessageTableEntry; 2],
    resp_table: [QmiIdlServiceMessageTableEntry; 2],
    svc: QmiIdlServiceObject,
}

impl CommonFixture {
    fn new(lib_ver: u32) -> alloc::boxed::Box<Self> {
        let mut f = alloc::boxed::Box::new(Self {
            types: [QmiIdlTypeTableEntry {
                c_struct_sz: 8,
                p_encoded_type_data: COMMON_RESP_TYPE_DATA.as_ptr(),
            }],
            messages: [
                QmiIdlMessageTableEntry {
                    c_struct_sz: 1,
                    p_encoded_tlv_data: ptr::null(),
                },
                QmiIdlMessageTableEntry {
                    c_struct_sz: 8208,
                    p_encoded_tlv_data: COMMON_SUPPORTED_MSGS_RESP_DATA.as_ptr(),
                },
                QmiIdlMessageTableEntry {
                    c_struct_sz: 2,
                    p_encoded_tlv_data: COMMON_SUPPORTED_FIELDS_REQ_DATA.as_ptr(),
                },
                QmiIdlMessageTableEntry {
                    c_struct_sz: 128,
                    p_encoded_tlv_data: COMMON_SUPPORTED_FIELDS_RESP_DATA.as_ptr(),
                },
            ],
            ref_tables: [ptr::null()],
            tt: QmiIdlTypeTableObject {
                n_types: 1,
                n_messages: 4,
                n_referenced_tables: 1,
                p_types: ptr::null(),
                p_messages: ptr::null(),
                p_referenced_tables: ptr::null(),
                p_range_check_table: ptr::null(),
            },
            req_table: [
                QmiIdlServiceMessageTableEntry {
                    message_id: 0x001E,
                    message_table_message_id: 0,
                    max_msg_len: 0,
                },
                QmiIdlServiceMessageTableEntry {
                    message_id: 0x001F,
                    message_table_message_id: 2,
                    max_msg_len: 5,
                },
            ],
            resp_table: [
                QmiIdlServiceMessageTableEntry {
                    message_id: 0x001E,
                    message_table_message_id: 1,
                    max_msg_len: 8204,
                },
                QmiIdlServiceMessageTableEntry {
                    message_id: 0x001F,
                    message_table_message_id: 3,
                    max_msg_len: 115,
                },
            ],
            svc: QmiIdlServiceObject {
                library_version: lib_ver,
                idl_version: 2,
                service_id: 0x42,
                max_msg_len: 8204,
                n_msgs: [2, 2, 0],
                msgs: [ptr::null(); 3],
                p_type_table: ptr::null(),
                idl_minor_version: 7,
                parent_service_obj: ptr::null_mut(),
            },
        });
        f.tt.p_types = f.types.as_ptr();
        f.tt.p_messages = f.messages.as_ptr();
        f.ref_tables[0] = &f.tt as *const QmiIdlTypeTableObject;
        f.tt.p_referenced_tables = f.ref_tables.as_ptr();
        f.svc.msgs[0] = f.req_table.as_ptr();
        f.svc.msgs[1] = f.resp_table.as_ptr();
        f.svc.p_type_table = &f.tt as *const QmiIdlTypeTableObject;
        f
    }
}

#[test]
fn test_common_v01_bytecode_roundtrip() {
    assert_eq!(
        COMMON_RESP_TYPE_DATA.len()
            + COMMON_SUPPORTED_MSGS_RESP_DATA.len()
            + COMMON_SUPPORTED_FIELDS_REQ_DATA.len()
            + COMMON_SUPPORTED_FIELDS_RESP_DATA.len(),
        43
    );

    let f = CommonFixture::new(6);
    let svc = &f.svc as *const QmiIdlServiceObject;

    unsafe {
        // 1. msg 0x001E REQ (empty)
        let placeholder: u8 = 0;
        let mut wire = [0u8; 64];
        let mut out_len = 999u32;
        assert_eq!(
            ffi::qmi_idl_message_encode(
                svc,
                QMI_IDL_REQUEST,
                0x001E,
                (&placeholder as *const u8).cast::<c_void>(),
                1,
                wire.as_mut_ptr().cast::<c_void>(),
                wire.len() as u32,
                &mut out_len,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(out_len, 0);

        let mut decoded_placeholder: u8 = 0xAA;
        assert_eq!(
            ffi::qmi_idl_message_decode(
                svc,
                QMI_IDL_REQUEST,
                0x001E,
                ptr::null(),
                0,
                (&mut decoded_placeholder as *mut u8).cast::<c_void>(),
                1,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(decoded_placeholder, 0);

        // 2. msg 0x001E RESP (8208B struct with 16-bit var-len array)
        let mut src = alloc::boxed::Box::new(SupportedMsgsRespV01 {
            resp: QmiResponseTypeV01 {
                result: 0,
                error: 0,
            },
            supported_msgs_valid: 1,
            _pad: [0; 3],
            supported_msgs_len: 300,
            supported_msgs: [0u8; 8192],
        });
        for i in 0..300 {
            src.supported_msgs[i] = (i as u8).wrapping_mul(7) ^ 0x5A;
        }
        let mut big_wire = vec![0u8; 8300];
        let mut enc_len = 0u32;
        assert_eq!(
            ffi::qmi_idl_message_encode(
                svc,
                QMI_IDL_RESPONSE,
                0x001E,
                (&*src as *const SupportedMsgsRespV01).cast::<c_void>(),
                8208,
                big_wire.as_mut_ptr().cast::<c_void>(),
                big_wire.len() as u32,
                &mut enc_len,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        // TLV 0x02 (3+4=7) + TLV 0x10 (3 + 2(len) + 300 = 305) = 312 bytes
        assert_eq!(enc_len, 312);
        assert_eq!(&big_wire[0..7], &[0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(&big_wire[7..12], &[0x10, 0x2E, 0x01, 0x2C, 0x01]);

        let mut dst = alloc::boxed::Box::new(SupportedMsgsRespV01 {
            resp: QmiResponseTypeV01 {
                result: 99,
                error: 99,
            },
            supported_msgs_valid: 0,
            _pad: [0; 3],
            supported_msgs_len: 0,
            supported_msgs: [0xFFu8; 8192],
        });
        assert_eq!(
            ffi::qmi_idl_message_decode(
                svc,
                QMI_IDL_RESPONSE,
                0x001E,
                big_wire.as_ptr().cast::<c_void>(),
                enc_len,
                (&mut *dst as *mut SupportedMsgsRespV01).cast::<c_void>(),
                8208,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(dst.resp, src.resp);
        assert_eq!(dst.supported_msgs_valid, 1);
        assert_eq!(dst.supported_msgs_len, 300);
        assert_eq!(&dst.supported_msgs[..300], &src.supported_msgs[..300]);
        assert_eq!(dst.supported_msgs[300], 0);

        // 3. msg 0x001F REQ (uint16_t msg_id)
        let msg_id_val: u16 = 0x1234;
        assert_eq!(
            ffi::qmi_idl_message_encode(
                svc,
                QMI_IDL_REQUEST,
                0x001F,
                (&msg_id_val as *const u16).cast::<c_void>(),
                2,
                wire.as_mut_ptr().cast::<c_void>(),
                wire.len() as u32,
                &mut enc_len,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(&wire[..enc_len as usize], &[0x01, 0x02, 0x00, 0x34, 0x12]);

        let mut dec_id: u16 = 0;
        assert_eq!(
            ffi::qmi_idl_message_decode(
                svc,
                QMI_IDL_REQUEST,
                0x001F,
                wire.as_ptr().cast::<c_void>(),
                enc_len,
                (&mut dec_id as *mut u16).cast::<c_void>(),
                2,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(dec_id, 0x1234);

        // 4. msg 0x001F RESP (mandatory 0x02 + 3 optional TLVs, skip middle TLV 0x11)
        let mut f_src = SupportedFieldsRespV01 {
            resp: QmiResponseTypeV01 {
                result: 0,
                error: 0,
            },
            req_valid: 1,
            req_len: 3,
            req: [0; 32],
            resp_valid: 0,
            resp_len: 0,
            resp_fields: [0; 32],
            ind_valid: 1,
            ind_len: 2,
            ind: [0; 32],
            ..Default::default()
        };
        f_src.req[..3].copy_from_slice(&[0x01, 0x02, 0x04]);
        f_src.ind[..2].copy_from_slice(&[0xAA, 0xBB]);
        assert_eq!(
            ffi::qmi_idl_message_encode(
                svc,
                QMI_IDL_RESPONSE,
                0x001F,
                (&f_src as *const SupportedFieldsRespV01).cast::<c_void>(),
                128,
                wire.as_mut_ptr().cast::<c_void>(),
                wire.len() as u32,
                &mut enc_len,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        let mut f_dst = SupportedFieldsRespV01::default();
        assert_eq!(
            ffi::qmi_idl_message_decode(
                svc,
                QMI_IDL_RESPONSE,
                0x001F,
                wire.as_ptr().cast::<c_void>(),
                enc_len,
                (&mut f_dst as *mut SupportedFieldsRespV01).cast::<c_void>(),
                128,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(f_dst.req_valid, 1);
        assert_eq!(f_dst.req_len, 3);
        assert_eq!(&f_dst.req[..3], &[0x01, 0x02, 0x04]);
        assert_eq!(f_dst.resp_valid, 0);
        assert_eq!(f_dst.ind_valid, 1);
        assert_eq!(f_dst.ind_len, 2);
        assert_eq!(&f_dst.ind[..2], &[0xAA, 0xBB]);
    }
}

#[test]
fn test_library_versions_and_inheritance() {
    unsafe {
        // Test versions 0, 1, 2, 4, 5, 6, 7
        for ver in [0u32, 1, 2, 4, 5, 6, 7] {
            let mut f = CommonFixture::new(ver);
            let svc = &f.svc as *const QmiIdlServiceObject;
            let mut out = 0u32;

            let expected = if (1..=6).contains(&ver) {
                QMI_IDL_LIB_NO_ERR
            } else {
                QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION
            };
            assert_eq!(ffi::qmi_idl_get_idl_version(svc, &mut out), expected);
            assert_eq!(ffi::qmi_idl_get_service_id(svc, &mut out), expected);
            assert_eq!(ffi::qmi_idl_get_max_service_len(svc, &mut out), expected);

            let minor_rc = ffi::qmi_idl_get_idl_minor_version(svc, &mut out);
            match ver {
                1..=4 => assert_eq!(minor_rc, QMI_IDL_LIB_INCOMPATIBLE_SERVICE_VERSION),
                5..=6 => {
                    assert_eq!(minor_rc, QMI_IDL_LIB_NO_ERR);
                    assert_eq!(out, 7);
                }
                _ => assert_eq!(minor_rc, QMI_IDL_LIB_UNRECOGNIZED_SERVICE_VERSION),
            }

            let inh = ffi::qmi_idl_get_inherited_service_object(&mut f.svc);
            assert!(inh.is_null());
        }

        // Inheritance: v4 rejected (-50), v5/v6 accepted, chaining rejected (-47)
        let mut parent = CommonFixture::new(5);
        let mut child = CommonFixture::new(6);
        let mut grandchild = CommonFixture::new(6);
        let mut legacy = CommonFixture::new(4);

        // Give child a distinct message table without 0x001F so it falls back to parent
        child.svc.n_msgs = [1, 0, 0];
        child.svc.max_msg_len = 16;

        assert_eq!(
            ffi::qmi_idl_inherit_service_object(&mut legacy.svc, &mut parent.svc),
            QMI_IDL_LIB_INCOMPATIBLE_SERVICE_VERSION
        );
        assert_eq!(
            ffi::qmi_idl_inherit_service_object(&mut child.svc, &mut parent.svc),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(
            ffi::qmi_idl_get_inherited_service_object(&mut child.svc),
            &mut parent.svc as *mut QmiIdlServiceObject
        );
        // Chaining forbidden: parent already has a parent (child)
        assert_eq!(
            ffi::qmi_idl_inherit_service_object(&mut grandchild.svc, &mut child.svc),
            QMI_IDL_LIB_PARAMETER_ERROR
        );

        // Lookup 0x001F on child delegates to parent
        let mut max_len = 0u32;
        assert_eq!(
            ffi::qmi_idl_get_max_message_len(&child.svc, QMI_IDL_REQUEST, 0x001F, &mut max_len),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(max_len, 5);

        let mut c_len = 0u32;
        assert_eq!(
            ffi::qmi_idl_get_message_c_struct_len(&child.svc, QMI_IDL_RESPONSE, 0x001E, &mut c_len),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(c_len, 8208);

        let mut max_c_len = 0u32;
        assert_eq!(
            ffi::qmi_idl_get_max_c_struct_len(&child.svc, &mut max_c_len),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(max_c_len, 8208);

        // Unknown message returns -43
        assert_eq!(
            ffi::qmi_idl_get_max_message_len(&child.svc, QMI_IDL_INDICATION, 0x9999, &mut max_len),
            QMI_IDL_LIB_MESSAGE_ID_NOT_FOUND
        );
    }
}

#[test]
fn test_resp_tlv_0x02_error_bypass_and_unknown_tlvs() {
    // Message with mandatory TLV 0x02 (qmi_response_type_v01) AND mandatory TLV 0x03 (uint32_t)
    let tlv_stream: [u8; 8] = [
        0x02, 0x07, 0x00, 0x00, 0x00, // Mandatory TLV 0x02: aggregate(ref=0, type=0) @ 0
        0x83, 0x02, 0x08, // Mandatory+Last TLV 0x03: uint32_t @ 8
    ];

    #[repr(C)]
    #[derive(Default)]
    struct TestResp {
        resp: QmiResponseTypeV01,
        val: u32,
    }

    let types = [QmiIdlTypeTableEntry {
        c_struct_sz: 8,
        p_encoded_type_data: COMMON_RESP_TYPE_DATA.as_ptr(),
    }];
    let msgs = [QmiIdlMessageTableEntry {
        c_struct_sz: mem::size_of::<TestResp>() as u32,
        p_encoded_tlv_data: tlv_stream.as_ptr(),
    }];
    let mut tt = QmiIdlTypeTableObject {
        n_types: 1,
        n_messages: 1,
        n_referenced_tables: 1,
        p_types: types.as_ptr(),
        p_messages: msgs.as_ptr(),
        p_referenced_tables: ptr::null(),
        p_range_check_table: ptr::null(),
    };
    let refs = [&tt as *const QmiIdlTypeTableObject];
    tt.p_referenced_tables = refs.as_ptr();

    let tbl = [QmiIdlServiceMessageTableEntry {
        message_id: 0x0020,
        message_table_message_id: 0,
        max_msg_len: 32,
    }];
    let svc = QmiIdlServiceObject {
        library_version: 6,
        idl_version: 1,
        service_id: 1,
        max_msg_len: 32,
        n_msgs: [1, 1, 0],
        msgs: [tbl.as_ptr(), tbl.as_ptr(), ptr::null()],
        p_type_table: &tt,
        idl_minor_version: 0,
        parent_service_obj: ptr::null_mut(),
    };

    unsafe {
        // Only TLV 0x02 with result=0 (SUCCESS) -> missing mandatory TLV 0x03 => -46
        let mut resp_ok_only = [0u8; 7];
        assert_eq!(
            ffi::qmi_idl_encode_resp_tlv(
                0,
                0,
                resp_ok_only.as_mut_ptr().cast::<c_void>(),
                ffi::qmi_idl_get_std_resp_tlv_len()
            ),
            QMI_IDL_LIB_NO_ERR
        );
        let mut dst = TestResp::default();
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_RESPONSE,
                0x0020,
                resp_ok_only.as_ptr().cast::<c_void>(),
                7,
                (&mut dst as *mut TestResp).cast::<c_void>(),
                mem::size_of::<TestResp>() as u32,
            ),
            QMI_IDL_LIB_MISSING_TLV
        );

        // Only TLV 0x02 with result=1 (FAILURE, err=0x3A) on RESPONSE -> MUST BYPASS mandatory check!
        let mut resp_fail_only = [0u8; 7];
        assert_eq!(
            ffi::qmi_idl_encode_resp_tlv(1, 0x3A, resp_fail_only.as_mut_ptr().cast::<c_void>(), 7),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_RESPONSE,
                0x0020,
                resp_fail_only.as_ptr().cast::<c_void>(),
                7,
                (&mut dst as *mut TestResp).cast::<c_void>(),
                mem::size_of::<TestResp>() as u32,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(dst.resp.result, 1);
        assert_eq!(dst.resp.error, 0x3A);

        // Same wire on REQUEST -> does NOT bypass mandatory check (-46)
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_REQUEST,
                0x0020,
                resp_fail_only.as_ptr().cast::<c_void>(),
                7,
                (&mut dst as *mut TestResp).cast::<c_void>(),
                mem::size_of::<TestResp>() as u32,
            ),
            QMI_IDL_LIB_MISSING_TLV
        );

        // Unknown optional TLV 0x15 skipped, out-of-order TLVs (0x03 then 0x02) decoded cleanly
        let wire_with_unknown_opt: [u8; 19] = [
            0x03, 0x04, 0x00, 0x78, 0x56, 0x34, 0x12, // TLV 0x03
            0x15, 0x02, 0x00, 0xDE, 0xAD, // unknown optional TLV 0x15
            0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, // TLV 0x02
        ];
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_RESPONSE,
                0x0020,
                wire_with_unknown_opt.as_ptr().cast::<c_void>(),
                wire_with_unknown_opt.len() as u32,
                (&mut dst as *mut TestResp).cast::<c_void>(),
                mem::size_of::<TestResp>() as u32,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(dst.val, 0x1234_5678);

        // Unknown mandatory TLV 0x05 (< 0x10) -> -49
        let wire_unknown_mand: [u8; 11] = [
            0x05, 0x01, 0x00, 0xFF, // unknown mandatory
            0x02, 0x04, 0x00, 0x01, 0x00, 0x03, 0x00,
        ];
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_RESPONSE,
                0x0020,
                wire_unknown_mand.as_ptr().cast::<c_void>(),
                wire_unknown_mand.len() as u32,
                (&mut dst as *mut TestResp).cast::<c_void>(),
                mem::size_of::<TestResp>() as u32,
            ),
            QMI_IDL_LIB_UNKNOWN_MANDATORY_TLV
        );

        // Duplicate TLV 0x02 -> -44
        let wire_dup: [u8; 14] = [
            0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_RESPONSE,
                0x0020,
                wire_dup.as_ptr().cast::<c_void>(),
                14,
                (&mut dst as *mut TestResp).cast::<c_void>(),
                mem::size_of::<TestResp>() as u32,
            ),
            QMI_IDL_LIB_TLV_DUPLICATED
        );

        // Trailing unconsumed byte in TLV 0x03 -> -45
        let wire_trail: [u8; 15] = [
            0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x05, 0x00, 1, 2, 3, 4, 5,
        ];
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_RESPONSE,
                0x0020,
                wire_trail.as_ptr().cast::<c_void>(),
                15,
                (&mut dst as *mut TestResp).cast::<c_void>(),
                mem::size_of::<TestResp>() as u32,
            ),
            QMI_IDL_LIB_LENGTH_INCONSISTENCY
        );
    }
}

#[test]
fn test_extended_opcodes_utf16_sz32_unsigned_enum_is_tlv_len_split_array_and_strings() {
    // Nested aggregate type containing a string (with length prefix) + signed/unsigned enums
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct InnerStruct {
        nested_str: [u8; 17], // offset 0, max_len 16 (+1 NUL)
        _pad: [u8; 3],
        signed_e1: i32,   // offset 20
        unsigned_e1: u32, // offset 24
        signed_e2: i32,   // offset 28
        unsigned_e2: u32, // offset 32
    }
    const _: () = assert!(mem::size_of::<InnerStruct>() == 36);

    let inner_type_data: [u8; 17] = [
        0x56, 0x00, 16, // STRING | ARRAY | VAR_LEN @ 0, max_len=16
        0x04, 20, // 1_BYTE_ENUM (signed) @ 20
        0x0c, 0x04, 24, // 1_BYTE_ENUM | EXT16 | UNSIGNED_ENUM (0x040C) @ 24
        0x05, 28, // 2_BYTE_ENUM (signed) @ 28
        0x0d, 0x04, 32,   // 2_BYTE_ENUM | EXT16 | UNSIGNED_ENUM (0x040D) @ 32
        0x20, // END_VALUE
        0, 0, 0,
    ];

    // Split array struct: LENGTH_ONLY then NO_LENGTH inside an aggregate
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SplitStruct {
        tag: u8,         // offset 0
        _p: [u8; 3],     //
        vals_len: u32,   // offset 4 (len_off = 4 before vals @ 8)
        vals: [u16; 8],  // offset 8
    }
    const _: () = assert!(mem::size_of::<SplitStruct>() == 24);

    // SplitStruct wire order: vals_len (1B via LENGTH_ONLY), tag (1B), vals (via NO_LENGTH)
    let split_type_data: [u8; 15] = [
        // GENERIC_2_BYTE(1) | EXT16(8) | VAR_LEN(0x10) | ARRAY(0x40) | LENGTH_ONLY(0x1000) = 0x1059
        0x59, 0x10, 8, 8, 4, // c_off=8, max_len=8, len_off=4
        0x00, 0, // GENERIC_1_BYTE @ 0 (tag)
        // GENERIC_2_BYTE(1) | EXT16(8) | VAR_LEN(0x10) | ARRAY(0x40) | NO_LENGTH(0x2000) = 0x2059
        0x59, 0x20, 8, 8, 4, // c_off=8, max_len=8, len_off=4
        0x20, // END_VALUE
        0, 0,
    ];

    #[repr(C)]
    struct BigExtMsg {
        // TLV 0x01: top-level STRING (no wire length prefix), offset 0, max_len 31
        top_str: [u8; 32],
        // TLV 0x02: UTF16_STRING (uint16_t[17]), offset 32, max_len 16
        utf16: [u16; 17],
        _p0: [u8; 2],
        // TLV 0x10 (optional): SZ_IS_32 var-len u8 array (valid @ 68, len @ 72, data @ 76)
        sz32_valid: u8,
        _p1: [u8; 3],
        sz32_len: u32,
        sz32_data: [u8; 16],
        // TLV 0x11 (optional): IS_TLV_LEN var-len u32 array (valid @ 92, len @ 96, data @ 100)
        tlvlen_valid: u8,
        _p2: [u8; 3],
        tlvlen_len: u32,
        tlvlen_data: [u32; 8],
        // TLV 0x12 (optional): InnerStruct aggregate (valid @ 132, data @ 136)
        inner_valid: u8,
        _p3: [u8; 3],
        inner: InnerStruct,
        // TLV 0x13 (optional): SplitStruct aggregate (valid @ 172, data @ 176)
        split_valid: u8,
        _p4: [u8; 3],
        split: SplitStruct,
        // Padding to test OFFSET_IS_24 (offset > 65535!)
        _huge_pad: [u8; 65500],
        // TLV 0x14 (optional, last): u32 at offset 65700 (0x0100A4) using OFFSET_IS_24!
        far_valid: u8,
        _p5: [u8; 3],
        far_u32: u32,
    }

    let far_off = mem::offset_of!(BigExtMsg, far_u32);
    assert!(far_off > 0xFFFF);
    assert_eq!(far_off - mem::offset_of!(BigExtMsg, far_valid), 4);

    let mut tlv_stream: Vec<u8> = Vec::new();
    // TLV 0x01 (mandatory): top-level STRING @ 0, max_len=31
    tlv_stream.extend_from_slice(&[0x01, 0x56, 0, 31]);
    // TLV 0x02 (mandatory): UTF16_STRING (base=1 | EXT16(8) | VAR_LEN(0x10) | ARRAY(0x40) | UTF16(0x100) = 0x0159)
    // offset = 32, max_len = 16 (NO len_off byte!)
    tlv_stream.extend_from_slice(&[0x02, 0x59, 0x01, 32, 16]);
    // TLV 0x10 (optional, valid_off=8): SZ_IS_32 (base=0 | EXT16(8) | VAR_LEN(0x10) | ARRAY(0x40) | SZ_IS_32(0x4000) = 0x4058)
    // c_off = 76, max_len = 16 (4 bytes LE!), len_off = 4
    let sz32_off = mem::offset_of!(BigExtMsg, sz32_data) as u8;
    tlv_stream.extend_from_slice(&[0x48, 0x10, 0x58, 0x40, sz32_off, 16, 0, 0, 0, 4]);
    // TLV 0x11 (optional, valid_off=8): IS_TLV_LEN (base=2 | EXT16(8) | VAR_LEN(0x10) | ARRAY(0x40) | IS_TLV_LEN(0x0800) = 0x085A)
    let tlvlen_off = mem::offset_of!(BigExtMsg, tlvlen_data) as u8;
    tlv_stream.extend_from_slice(&[0x48, 0x11, 0x5A, 0x08, tlvlen_off, 8, 4]);
    // TLV 0x12 (optional, valid_off=4): InnerStruct aggregate (ref=0, type=0)
    let inner_off = mem::offset_of!(BigExtMsg, inner) as u8;
    tlv_stream.extend_from_slice(&[0x44, 0x12, 0x07, inner_off, 0x00, 0x00]);
    // TLV 0x13 (optional, valid_off=4): SplitStruct aggregate (ref=0, type=1)
    let split_off = mem::offset_of!(BigExtMsg, split) as u8;
    tlv_stream.extend_from_slice(&[0x44, 0x13, 0x07, split_off, 0x01, 0x00]);
    // TLV 0x14 (optional + last, valid_off=4): GENERIC_4_BYTE(2) | EXT16(8) | OFFSET_IS_24(0x200) = 0x020A
    tlv_stream.extend_from_slice(&[
        0xC4,
        0x14,
        0x0A,
        0x02,
        (far_off & 0xFF) as u8,
        ((far_off >> 8) & 0xFF) as u8,
        ((far_off >> 16) & 0xFF) as u8,
    ]);

    let types = [
        QmiIdlTypeTableEntry {
            c_struct_sz: mem::size_of::<InnerStruct>() as u32,
            p_encoded_type_data: inner_type_data.as_ptr(),
        },
        QmiIdlTypeTableEntry {
            c_struct_sz: mem::size_of::<SplitStruct>() as u32,
            p_encoded_type_data: split_type_data.as_ptr(),
        },
    ];
    let msgs = [QmiIdlMessageTableEntry {
        c_struct_sz: mem::size_of::<BigExtMsg>() as u32,
        p_encoded_tlv_data: tlv_stream.as_ptr(),
    }];
    let mut tt = QmiIdlTypeTableObject {
        n_types: 2,
        n_messages: 1,
        n_referenced_tables: 1,
        p_types: types.as_ptr(),
        p_messages: msgs.as_ptr(),
        p_referenced_tables: ptr::null(),
        p_range_check_table: ptr::null(),
    };
    let refs = [&tt as *const QmiIdlTypeTableObject];
    tt.p_referenced_tables = refs.as_ptr();
    let tbl = [QmiIdlServiceMessageTableEntry {
        message_id: 0x0055,
        message_table_message_id: 0,
        max_msg_len: 512,
    }];
    let svc = QmiIdlServiceObject {
        library_version: 6,
        idl_version: 1,
        service_id: 9,
        max_msg_len: 512,
        n_msgs: [1, 0, 0],
        msgs: [tbl.as_ptr(), ptr::null(), ptr::null()],
        p_type_table: &tt,
        idl_minor_version: 0,
        parent_service_obj: ptr::null_mut(),
    };

    unsafe {
        // Case A: ALL optional TLVs present
        let mut src_buf = vec![0u8; mem::size_of::<BigExtMsg>()];
        let src = &mut *(src_buf.as_mut_ptr().cast::<BigExtMsg>());
        src.top_str[..5].copy_from_slice(b"hello");
        src.utf16[..4].copy_from_slice(&[0x0041, 0x03A9, 0x2603, 0x0042]);
        src.utf16[4] = 0;
        src.sz32_valid = 1;
        src.sz32_len = 5;
        src.sz32_data[..5].copy_from_slice(&[10, 20, 30, 40, 50]);
        src.tlvlen_valid = 1;
        src.tlvlen_len = 3;
        src.tlvlen_data[..3].copy_from_slice(&[0x1111_2222, 0x3333_4444, 0x5555_6666]);
        src.inner_valid = 1;
        src.inner.nested_str[..6].copy_from_slice(b"nested");
        src.inner.signed_e1 = -5;
        src.inner.unsigned_e1 = 0xFE;
        src.inner.signed_e2 = -1234;
        src.inner.unsigned_e2 = 0xFEDC;
        src.split_valid = 1;
        src.split.tag = 0x77;
        src.split.vals_len = 3;
        src.split.vals[..3].copy_from_slice(&[0x1001, 0x2002, 0x3003]);
        src.far_valid = 1;
        src.far_u32 = 0xCAFE_BABE;

        let mut wire = [0u8; 512];
        let mut enc_len = 0u32;
        assert_eq!(
            ffi::qmi_idl_message_encode(
                &svc,
                QMI_IDL_REQUEST,
                0x0055,
                src_buf.as_ptr().cast::<c_void>(),
                src_buf.len() as u32,
                wire.as_mut_ptr().cast::<c_void>(),
                wire.len() as u32,
                &mut enc_len,
            ),
            QMI_IDL_LIB_NO_ERR
        );

        let mut dst_buf = vec![0xCCu8; mem::size_of::<BigExtMsg>()];
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_REQUEST,
                0x0055,
                wire.as_ptr().cast::<c_void>(),
                enc_len,
                dst_buf.as_mut_ptr().cast::<c_void>(),
                dst_buf.len() as u32,
            ),
            QMI_IDL_LIB_NO_ERR
        );

        let dst = &*(dst_buf.as_ptr().cast::<BigExtMsg>());
        assert_eq!(&dst.top_str[..6], b"hello\0");
        assert_eq!(&dst.utf16[..5], &[0x0041, 0x03A9, 0x2603, 0x0042, 0]);
        assert_eq!(dst.sz32_valid, 1);
        assert_eq!(dst.sz32_len, 5);
        assert_eq!(&dst.sz32_data[..5], &[10, 20, 30, 40, 50]);
        assert_eq!(dst.tlvlen_valid, 1);
        assert_eq!(dst.tlvlen_len, 3);
        assert_eq!(
            &dst.tlvlen_data[..3],
            &[0x1111_2222, 0x3333_4444, 0x5555_6666]
        );
        assert_eq!(dst.inner_valid, 1);
        assert_eq!(&dst.inner.nested_str[..7], b"nested\0");
        assert_eq!(dst.inner.signed_e1, -5);
        assert_eq!(dst.inner.unsigned_e1, 0xFE);
        assert_eq!(dst.inner.signed_e2, -1234);
        assert_eq!(dst.inner.unsigned_e2, 0xFEDC);
        assert_eq!(dst.split_valid, 1);
        assert_eq!(dst.split.tag, 0x77);
        assert_eq!(dst.split.vals_len, 3);
        assert_eq!(&dst.split.vals[..3], &[0x1001, 0x2002, 0x3003]);
        assert_eq!(dst.far_valid, 1);
        assert_eq!(dst.far_u32, 0xCAFE_BABE);

        // Case B: Absent optional SZ_IS_32 TLV (verifies fix for stock libqmi_encdec skip bug!)
        src.sz32_valid = 0;
        src.tlvlen_valid = 0;
        src.inner_valid = 0;
        src.split_valid = 0;
        src.far_valid = 1;
        src.far_u32 = 0xDEAD_BEEF;
        assert_eq!(
            ffi::qmi_idl_message_encode(
                &svc,
                QMI_IDL_REQUEST,
                0x0055,
                src_buf.as_ptr().cast::<c_void>(),
                src_buf.len() as u32,
                wire.as_mut_ptr().cast::<c_void>(),
                wire.len() as u32,
                &mut enc_len,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_REQUEST,
                0x0055,
                wire.as_ptr().cast::<c_void>(),
                enc_len,
                dst_buf.as_mut_ptr().cast::<c_void>(),
                dst_buf.len() as u32,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        let dst2 = &*(dst_buf.as_ptr().cast::<BigExtMsg>());
        assert_eq!(dst2.sz32_valid, 0);
        assert_eq!(dst2.far_valid, 1);
        assert_eq!(dst2.far_u32, 0xDEAD_BEEF);
    }
}

unsafe extern "C" fn range_check_cb(val: *mut c_void) -> i8 {
    let v = *(val.cast::<u32>());
    match v {
        0..=100 => 0,
        101 => {
            // -1: clamp value to 100
            *(val.cast::<u32>()) = 100;
            -1
        }
        102 => -2, // invalidate optional TLV
        _ => 77,   // positive abort error code
    }
}

#[test]
fn test_range_check_callbacks_encode_and_decode() {
    #[repr(C)]
    #[derive(Default)]
    struct RangeMsg {
        opt_valid: u8,
        _p: [u8; 3],
        val: u32,
    }

    // Optional+Last TLV 0x10, valid_off=4, 3-byte extended flags:
    // base=2 | EXT16(0x08) | EXT24(0x8000) | RANGE_CHECK(0x400000) = 0x40800A
    let tlv_stream: [u8; 10] = [
        0xC4, 0x10, // optional + last, valid_off=4, tlv_type=0x10
        0x0A, 0x80, 0x40, // 3-byte flags = 0x40800A
        0x04, // c_off = 4
        0x00, 0x00, 0x00, 0x00, // range_idx = 0
    ];

    let rc_table: [QmiIdlRangeMaskFn; 1] = [range_check_cb];
    let msgs = [QmiIdlMessageTableEntry {
        c_struct_sz: mem::size_of::<RangeMsg>() as u32,
        p_encoded_tlv_data: tlv_stream.as_ptr(),
    }];
    let mut tt = QmiIdlTypeTableObject {
        n_types: 0,
        n_messages: 1,
        n_referenced_tables: 1,
        p_types: ptr::null(),
        p_messages: msgs.as_ptr(),
        p_referenced_tables: ptr::null(),
        p_range_check_table: rc_table.as_ptr(),
    };
    let refs = [&tt as *const QmiIdlTypeTableObject];
    tt.p_referenced_tables = refs.as_ptr();
    let tbl = [QmiIdlServiceMessageTableEntry {
        message_id: 1,
        message_table_message_id: 0,
        max_msg_len: 16,
    }];
    let svc = QmiIdlServiceObject {
        library_version: 6,
        idl_version: 1,
        service_id: 1,
        max_msg_len: 16,
        n_msgs: [1, 0, 0],
        msgs: [tbl.as_ptr(), ptr::null(), ptr::null()],
        p_type_table: &tt,
        idl_minor_version: 0,
        parent_service_obj: ptr::null_mut(),
    };

    unsafe {
        let mut wire = [0u8; 32];
        let mut enc_len = 0u32;

        // Encode out-of-range -> -51 (QMI_IDL_LIB_RANGE_FAILURE)
        let bad = RangeMsg {
            opt_valid: 1,
            _p: [0; 3],
            val: 200,
        };
        assert_eq!(
            ffi::qmi_idl_message_encode(
                &svc,
                QMI_IDL_REQUEST,
                1,
                (&bad as *const RangeMsg).cast::<c_void>(),
                8,
                wire.as_mut_ptr().cast::<c_void>(),
                32,
                &mut enc_len,
            ),
            QMI_IDL_LIB_RANGE_FAILURE
        );

        // Decode with rc == -1 (modifies value 101 -> 100)
        let w101: [u8; 7] = [0x10, 0x04, 0x00, 101, 0, 0, 0];
        let mut dst = RangeMsg::default();
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_REQUEST,
                1,
                w101.as_ptr().cast::<c_void>(),
                7,
                (&mut dst as *mut RangeMsg).cast::<c_void>(),
                8,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(dst.opt_valid, 1);
        assert_eq!(dst.val, 100);

        // Decode with rc == -2 (invalidates optional TLV -> opt_valid = 0)
        let w102: [u8; 7] = [0x10, 0x04, 0x00, 102, 0, 0, 0];
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_REQUEST,
                1,
                w102.as_ptr().cast::<c_void>(),
                7,
                (&mut dst as *mut RangeMsg).cast::<c_void>(),
                8,
            ),
            QMI_IDL_LIB_NO_ERR
        );
        assert_eq!(dst.opt_valid, 0);

        // Decode with positive rc == 77 -> propagates 77 directly
        let w200: [u8; 7] = [0x10, 0x04, 0x00, 200, 0, 0, 0];
        assert_eq!(
            ffi::qmi_idl_message_decode(
                &svc,
                QMI_IDL_REQUEST,
                1,
                w200.as_ptr().cast::<c_void>(),
                7,
                (&mut dst as *mut RangeMsg).cast::<c_void>(),
                8,
            ),
            77
        );
    }
}

#[test]
fn test_decode_find_tlv_and_verify_mandatory_helpers() {
    unsafe {
        let mut voff = -1i32;
        let el = ffi::qmi_idl_decode_find_tlv(
            COMMON_SUPPORTED_FIELDS_RESP_DATA.as_ptr(),
            0x11,
            &mut voff,
        );
        assert!(!el.is_null());
        assert_eq!(voff, 8);
        assert_eq!(*el, 0x50);

        let missing = ffi::qmi_idl_decode_find_tlv(
            COMMON_SUPPORTED_FIELDS_RESP_DATA.as_ptr(),
            0x99,
            &mut voff,
        );
        assert!(missing.is_null());

        let mut map = [0u8; 256];
        let mut err = EncdecErrInfo::default();
        ffi::yasvara_encdec_decode_verify_mandatory(
            COMMON_SUPPORTED_FIELDS_RESP_DATA.as_ptr(),
            map.as_ptr(),
            &mut err,
        );
        assert_eq!(err.err, QMI_IDL_LIB_MISSING_TLV);
        assert_eq!(err.param1, 0x02);

        map[0x02] = 1;
        let mut err2 = EncdecErrInfo::default();
        ffi::yasvara_encdec_decode_verify_mandatory(
            COMMON_SUPPORTED_FIELDS_RESP_DATA.as_ptr(),
            map.as_ptr(),
            &mut err2,
        );
        assert_eq!(err2.err, QMI_IDL_LIB_NO_ERR);
    }
}

#[test]
fn test_neon_vs_scalar_parity() {
    unsafe {
        // 1. TlvBitmask all 256 IDs
        let mut bm = TlvBitmask::new();
        for t in 0u8..=255 {
            assert!(!bm.is_set(t));
            assert!(!bm.test_and_set(t));
            assert!(bm.is_set(t));
            assert!(bm.test_and_set(t));
        }

        // 2. zero_bytes & copy_bytes across lengths 0..=300 and unaligned offsets
        for len in [0usize, 1, 7, 15, 16, 17, 31, 32, 63, 64, 65, 129, 256, 300] {
            for align_off in [0usize, 1, 3] {
                let mut a = vec![0xA5u8; len + 8];
                let mut b = vec![0xA5u8; len + 8];
                neon::zero_bytes(a.as_mut_ptr().add(align_off), len);
                neon::zero_bytes_scalar(b.as_mut_ptr().add(align_off), len);
                assert_eq!(a, b);

                let src: Vec<u8> = (0..(len + 8)).map(|x| (x as u8).wrapping_mul(37)).collect();
                neon::copy_bytes(
                    a.as_mut_ptr().add(align_off),
                    src.as_ptr().add(align_off),
                    len,
                );
                neon::copy_bytes_scalar(
                    b.as_mut_ptr().add(align_off),
                    src.as_ptr().add(align_off),
                    len,
                );
                assert_eq!(a, b);
            }
        }

        // 3. strnlen_u8 & strnlen_u16 across every NUL position 0..=40
        for max_len in [0usize, 1, 7, 15, 16, 17, 31, 32, 40] {
            for nul_pos in 0..=max_len {
                let mut buf = vec![b'X'; max_len + 4];
                if nul_pos < max_len {
                    buf[nul_pos] = 0;
                }
                assert_eq!(
                    neon::strnlen_u8(buf.as_ptr(), max_len),
                    neon::strnlen_u8_scalar(buf.as_ptr(), max_len)
                );
                assert_eq!(neon::strnlen_u8(buf.as_ptr(), max_len), nul_pos);

                let mut u16_buf = vec![0x3412u16; max_len + 4];
                if nul_pos < max_len {
                    u16_buf[nul_pos] = 0;
                }
                let raw = u16_buf.as_ptr().cast::<u8>();
                assert_eq!(
                    neon::strnlen_u16(raw, max_len),
                    neon::strnlen_u16_scalar(raw, max_len)
                );
                assert_eq!(neon::strnlen_u16(raw, max_len), nul_pos);
            }
        }

        // 4. Enum 1B & 2B widen/narrow (signed & unsigned) across counts 0..=67
        for count in 0..=67usize {
            let src1: Vec<u8> = (0..count)
                .map(|i| match i % 6 {
                    0 => 0x00,
                    1 => 0x7F,
                    2 => 0x80,
                    3 => 0xFF,
                    4 => 0xFE,
                    _ => (i as u8).wrapping_mul(13),
                })
                .collect();

            for unsigned in [false, true] {
                let mut d_fast = vec![0xEEu8; count * 4 + 4];
                let mut d_ref = vec![0xEEu8; count * 4 + 4];
                neon::widen_enum_1b(src1.as_ptr(), d_fast.as_mut_ptr(), count, unsigned);
                if unsigned {
                    neon::widen_enum_1b_unsigned_scalar(src1.as_ptr(), d_ref.as_mut_ptr(), count);
                } else {
                    neon::widen_enum_1b_signed_scalar(src1.as_ptr(), d_ref.as_mut_ptr(), count);
                }
                assert_eq!(d_fast, d_ref);

                let mut n_fast = vec![0xCCu8; count + 4];
                let mut n_ref = vec![0xCCu8; count + 4];
                neon::narrow_enum_1b(d_fast.as_ptr(), n_fast.as_mut_ptr(), count);
                neon::narrow_enum_1b_scalar(d_fast.as_ptr(), n_ref.as_mut_ptr(), count);
                assert_eq!(n_fast, n_ref);
                assert_eq!(&n_fast[..count], &src1[..]);
            }

            let mut src2 = Vec::with_capacity(count * 2);
            for i in 0..count {
                let v: u16 = match i % 6 {
                    0 => 0x0000,
                    1 => 0x7FFF,
                    2 => 0x8000,
                    3 => 0xFFFF,
                    4 => 0xFFFE,
                    _ => ((i as u16).wrapping_mul(257)) ^ 0xA55A,
                };
                src2.extend_from_slice(&v.to_le_bytes());
            }

            for unsigned in [false, true] {
                let mut d_fast = vec![0xEEu8; count * 4 + 4];
                let mut d_ref = vec![0xEEu8; count * 4 + 4];
                neon::widen_enum_2b(src2.as_ptr(), d_fast.as_mut_ptr(), count, unsigned);
                if unsigned {
                    neon::widen_enum_2b_unsigned_scalar(src2.as_ptr(), d_ref.as_mut_ptr(), count);
                } else {
                    neon::widen_enum_2b_signed_scalar(src2.as_ptr(), d_ref.as_mut_ptr(), count);
                }
                assert_eq!(d_fast, d_ref);

                let mut n_fast = vec![0xCCu8; count * 2 + 4];
                let mut n_ref = vec![0xCCu8; count * 2 + 4];
                neon::narrow_enum_2b(d_fast.as_ptr(), n_fast.as_mut_ptr(), count);
                neon::narrow_enum_2b_scalar(d_fast.as_ptr(), n_ref.as_mut_ptr(), count);
                assert_eq!(n_fast, n_ref);
                assert_eq!(&n_fast[..count * 2], &src2[..]);
            }
        }
    }
}

#[test]
fn test_parameter_and_bounds_errors() {
    let f = CommonFixture::new(6);
    let svc = &f.svc as *const QmiIdlServiceObject;
    let mut out = 0u32;
    let mut buf = [0u8; 16];

    unsafe {
        assert_eq!(
            ffi::qmi_idl_get_service_id(ptr::null(), &mut out),
            QMI_IDL_LIB_PARAMETER_ERROR
        );
        assert_eq!(
            ffi::qmi_idl_get_service_id(svc, ptr::null_mut()),
            QMI_IDL_LIB_PARAMETER_ERROR
        );
        assert_eq!(
            ffi::qmi_idl_encode_resp_tlv(0, 0, ptr::null_mut(), 7),
            QMI_IDL_LIB_PARAMETER_ERROR
        );
        assert_eq!(
            ffi::qmi_idl_encode_resp_tlv(0, 0, buf.as_mut_ptr().cast::<c_void>(), 6),
            QMI_IDL_LIB_PARAMETER_ERROR
        );
        assert_eq!(ffi::qmi_idl_get_std_resp_tlv_len(), 7);
        assert_eq!(
            ffi::qmi_idl_message_decode(
                svc,
                3,
                0x001F,
                buf.as_ptr().cast::<c_void>(),
                5,
                buf.as_mut_ptr().cast::<c_void>(),
                2,
            ),
            QMI_IDL_LIB_PARAMETER_ERROR
        );
        assert_eq!(
            ffi::qmi_idl_message_decode(
                svc,
                QMI_IDL_REQUEST,
                0x001F,
                buf.as_ptr().cast::<c_void>(),
                5,
                buf.as_mut_ptr().cast::<c_void>(),
                1, // < c_struct_sz (2)
            ),
            QMI_IDL_LIB_BUFFER_TOO_SMALL
        );
        // Truncated wire TLV header (< 3B)
        assert_eq!(
            ffi::qmi_idl_message_decode(
                svc,
                QMI_IDL_REQUEST,
                0x001F,
                buf.as_ptr().cast::<c_void>(),
                2,
                buf.as_mut_ptr().cast::<c_void>(),
                2,
            ),
            QMI_IDL_LIB_LENGTH_INCONSISTENCY
        );
        // Encode dst too small (< 3B for TLV header) -> -41
        let req_id: u16 = 5;
        assert_eq!(
            ffi::qmi_idl_message_encode(
                svc,
                QMI_IDL_REQUEST,
                0x001F,
                (&req_id as *const u16).cast::<c_void>(),
                2,
                buf.as_mut_ptr().cast::<c_void>(),
                2,
                &mut out,
            ),
            QMI_IDL_LIB_BUFFER_TOO_SMALL
        );
        // Encode src too small -> -41
        assert_eq!(
            ffi::qmi_idl_message_encode(
                svc,
                QMI_IDL_REQUEST,
                0x001F,
                (&req_id as *const u16).cast::<c_void>(),
                1,
                buf.as_mut_ptr().cast::<c_void>(),
                16,
                &mut out,
            ),
            QMI_IDL_LIB_BUFFER_TOO_SMALL
        );
        // Encode ARRAY_TOO_BIG on common_v01 0x001F resp (req_len = 33 > 32)
        let bad_fields = SupportedFieldsRespV01 {
            resp: QmiResponseTypeV01::default(),
            req_valid: 1,
            req_len: 33,
            ..Default::default()
        };
        assert_eq!(
            ffi::qmi_idl_message_encode(
                svc,
                QMI_IDL_RESPONSE,
                0x001F,
                (&bad_fields as *const SupportedFieldsRespV01).cast::<c_void>(),
                128,
                buf.as_mut_ptr().cast::<c_void>(),
                16,
                &mut out,
            ),
            QMI_IDL_LIB_ARRAY_TOO_BIG
        );

        // Verify next_element directly on END_VALUE (0x20)
        let end_stream = [0x20u8];
        assert_eq!(
            codec::next_element(end_stream.as_ptr()),
            end_stream.as_ptr().add(1)
        );
    }
}

#[test]
fn test_external_ref_table_index_equals_n_referenced_tables() {
    // Regression test for real SM8735 IDL tables (e.g. libloc_api_v02, libsnsapi-full):
    // `n_referenced_tables = 1` counts external tables while `p_referenced_tables` has
    // `n_referenced_tables + 1` slots: `[&self_tt, &common_v01]`.
    // Response TLV 0x02 (`82 07 00 00 01`) uses `ref_idx = 1` (== n_referenced_tables).
    let common_type_data: [u8; 5] = [0x05, 0x00, 0x05, 0x04, 0x20];
    let common_types = [QmiIdlTypeTableEntry {
        c_struct_sz: 8,
        p_encoded_type_data: common_type_data.as_ptr(),
    }];
    let common_tt = QmiIdlTypeTableObject {
        n_types: 1,
        n_messages: 0,
        n_referenced_tables: 1,
        p_types: common_types.as_ptr(),
        p_messages: ptr::null(),
        p_referenced_tables: ptr::null(),
        p_range_check_table: ptr::null(),
    };

    // Exact LOC 0x0021 response bytecode: mandatory+last TLV 0x02, aggregate type 0 in ref 1
    let resp_tlv_data: [u8; 5] = [0x82, 0x07, 0x00, 0x00, 0x01];
    let svc_msgs = [QmiIdlMessageTableEntry {
        c_struct_sz: 8,
        p_encoded_tlv_data: resp_tlv_data.as_ptr(),
    }];

    let mut svc_refs: [*const QmiIdlTypeTableObject; 2] = [ptr::null(), &common_tt];
    let svc_tt = QmiIdlTypeTableObject {
        n_types: 0,
        n_messages: 1,
        n_referenced_tables: 1, // 1 external table (common_tt at index 1!)
        p_types: ptr::null(),
        p_messages: svc_msgs.as_ptr(),
        p_referenced_tables: svc_refs.as_ptr(),
        p_range_check_table: ptr::null(),
    };
    svc_refs[0] = &svc_tt;
    assert_eq!(svc_refs[0], &svc_tt as *const QmiIdlTypeTableObject);

    let resp_entries = [QmiIdlServiceMessageTableEntry {
        message_id: 0x0021,
        message_table_message_id: 0x0000,
        max_msg_len: 7,
    }];
    let svc = QmiIdlServiceObject {
        library_version: 6,
        idl_version: 2,
        service_id: 0x10,
        max_msg_len: 7,
        n_msgs: [0, 1, 0],
        msgs: [ptr::null(), resp_entries.as_ptr(), ptr::null()],
        p_type_table: &svc_tt,
        idl_minor_version: 0,
        parent_service_obj: ptr::null_mut(),
    };

    let wire: [u8; 7] = [0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];
    let mut decoded = QmiResponseTypeV01 {
        result: 0x7FFF,
        error: 0x7FFF,
    };
    unsafe {
        let rc = ffi::qmi_idl_message_decode(
            &svc,
            QMI_IDL_RESPONSE,
            0x0021,
            wire.as_ptr().cast::<c_void>(),
            wire.len() as u32,
            (&mut decoded as *mut QmiResponseTypeV01).cast::<c_void>(),
            8,
        );
        assert_eq!(rc, QMI_IDL_LIB_NO_ERR);
        assert_eq!(decoded.result, 0);
        assert_eq!(decoded.error, 0);

        let mut reencoded = [0u8; 16];
        let mut out_len = 0u32;
        let rc_enc = ffi::qmi_idl_message_encode(
            &svc,
            QMI_IDL_RESPONSE,
            0x0021,
            (&decoded as *const QmiResponseTypeV01).cast::<c_void>(),
            8,
            reencoded.as_mut_ptr().cast::<c_void>(),
            reencoded.len() as u32,
            &mut out_len,
        );
        assert_eq!(rc_enc, QMI_IDL_LIB_NO_ERR);
        assert_eq!(out_len, 7);
        assert_eq!(&reencoded[..7], &wire);
    }
}
