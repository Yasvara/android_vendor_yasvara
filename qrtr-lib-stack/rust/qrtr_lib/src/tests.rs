// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Comprehensive ABI layout, QRTR ctrl/data decode, QMI codec, and NEON parity tests for `libqrtr`.

use core::ffi::c_void;
use core::mem::{self, offset_of};
use core::ptr;

use crate::abi::{
    pack_version_instance, QmiElemInfo, QmiHeader, QrtrCtrlPkt, QrtrPacket, SockaddrQrtr,
    AF_QIPCRTR, EFAULT, EINVAL, EMSGSIZE, NO_ARRAY, QMI_DATA_LEN, QMI_EOTI, QMI_OPT_FLAG,
    QMI_RESPONSE_TYPE_V01_EI, QMI_SIGNED_2_BYTE_ENUM, QMI_STRING, QMI_STRUCT, QMI_UNSIGNED_1_BYTE,
    QMI_UNSIGNED_2_BYTE, QMI_UNSIGNED_4_BYTE, QMI_UNSIGNED_8_BYTE, QRTR_CTRL_PKT_SIZE,
    QRTR_PORT_CTRL, QRTR_TYPE_BYE, QRTR_TYPE_DATA, QRTR_TYPE_DEL_CLIENT, QRTR_TYPE_DEL_LOOKUP,
    QRTR_TYPE_DEL_SERVER, QRTR_TYPE_HELLO, QRTR_TYPE_NEW_LOOKUP, QRTR_TYPE_NEW_SERVER,
    QRTR_TYPE_RESUME_TX, STATIC_ARRAY, VAR_LEN_ARRAY,
};
use crate::neon;
use crate::qmi::{yasvara_qmi_decode_header, yasvara_qmi_decode_message, yasvara_qmi_encode_message};
use crate::socket::{
    build_new_lookup_pkt, build_new_server_pkt, build_remove_lookup_pkt, build_remove_server_pkt,
    yasvara_qrtr_decode,
};

#[test]
fn test_abi_layouts_and_offsets() {
    assert_eq!(mem::size_of::<SockaddrQrtr>(), 12);
    assert_eq!(offset_of!(SockaddrQrtr, sq_family), 0);
    assert_eq!(offset_of!(SockaddrQrtr, sq_node), 4);
    assert_eq!(offset_of!(SockaddrQrtr, sq_port), 8);

    assert_eq!(mem::size_of::<QrtrCtrlPkt>(), 20);
    assert_eq!(mem::size_of::<QrtrPacket>(), 40);
    assert_eq!(offset_of!(QrtrPacket, pkt_type), 0x00);
    assert_eq!(offset_of!(QrtrPacket, node), 0x04);
    assert_eq!(offset_of!(QrtrPacket, port), 0x08);
    assert_eq!(offset_of!(QrtrPacket, service), 0x0c);
    assert_eq!(offset_of!(QrtrPacket, instance), 0x10);
    assert_eq!(offset_of!(QrtrPacket, version), 0x14);
    assert_eq!(offset_of!(QrtrPacket, data), 0x18);
    assert_eq!(offset_of!(QrtrPacket, data_len), 0x20);

    assert_eq!(mem::size_of::<QmiHeader>(), 7);
    assert_eq!(mem::size_of::<QmiElemInfo>(), 32);
    assert_eq!(offset_of!(QmiElemInfo, tlv_type), 0x10);
    assert_eq!(offset_of!(QmiElemInfo, offset), 0x14);
    assert_eq!(offset_of!(QmiElemInfo, ei_array), 0x18);

    // Exported qmi_response_type_v01_ei exact 96B structure
    assert_eq!(mem::size_of_val(&QMI_RESPONSE_TYPE_V01_EI), 96);
    assert_eq!(QMI_RESPONSE_TYPE_V01_EI[0].data_type, QMI_SIGNED_2_BYTE_ENUM);
    assert_eq!(QMI_RESPONSE_TYPE_V01_EI[0].elem_len, 1);
    assert_eq!(QMI_RESPONSE_TYPE_V01_EI[0].elem_size, 2);
    assert_eq!(QMI_RESPONSE_TYPE_V01_EI[0].offset, 0);
    assert_eq!(QMI_RESPONSE_TYPE_V01_EI[1].data_type, QMI_SIGNED_2_BYTE_ENUM);
    assert_eq!(QMI_RESPONSE_TYPE_V01_EI[1].offset, 2);
    assert_eq!(QMI_RESPONSE_TYPE_V01_EI[2].data_type, QMI_EOTI);
}

#[test]
fn test_ctrl_packet_builders_and_lookup_differences() {
    // NEW_SERVER (4) & DEL_SERVER (5) include own (node, port)
    let new_srv = build_new_server_pkt(5006, 0x01, 0x02, 7, 100);
    assert_eq!(u32::from_le_bytes(new_srv[0..4].try_into().unwrap()), QRTR_TYPE_NEW_SERVER as u32);
    assert_eq!(u32::from_le_bytes(new_srv[4..8].try_into().unwrap()), 5006);
    assert_eq!(u32::from_le_bytes(new_srv[8..12].try_into().unwrap()), 0x0000_0201);
    assert_eq!(u32::from_le_bytes(new_srv[12..16].try_into().unwrap()), 7);
    assert_eq!(u32::from_le_bytes(new_srv[16..20].try_into().unwrap()), 100);

    let del_srv = build_remove_server_pkt(5006, 0x01, 0x02, 7, 100);
    assert_eq!(u32::from_le_bytes(del_srv[0..4].try_into().unwrap()), QRTR_TYPE_DEL_SERVER as u32);
    assert_eq!(&del_srv[4..20], &new_srv[4..20]);

    // NEW_LOOKUP (10) MUST send node = 0, port = 0
    let new_lkp = build_new_lookup_pkt(5006, 1, 1);
    assert_eq!(u32::from_le_bytes(new_lkp[0..4].try_into().unwrap()), QRTR_TYPE_NEW_LOOKUP as u32);
    assert_eq!(u32::from_le_bytes(new_lkp[4..8].try_into().unwrap()), 5006);
    assert_eq!(u32::from_le_bytes(new_lkp[8..12].try_into().unwrap()), 0x0000_0101);
    assert_eq!(u32::from_le_bytes(new_lkp[12..16].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(new_lkp[16..20].try_into().unwrap()), 0);

    // DEL_LOOKUP (11) MUST send own sq_node, sq_port
    let del_lkp = build_remove_lookup_pkt(5006, 1, 1, 3, 4096);
    assert_eq!(u32::from_le_bytes(del_lkp[0..4].try_into().unwrap()), QRTR_TYPE_DEL_LOOKUP as u32);
    assert_eq!(u32::from_le_bytes(del_lkp[4..8].try_into().unwrap()), 5006);
    assert_eq!(u32::from_le_bytes(del_lkp[8..12].try_into().unwrap()), 0x0000_0101);
    assert_eq!(u32::from_le_bytes(del_lkp[12..16].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(del_lkp[16..20].try_into().unwrap()), 4096);

    // Parity with scalar pack
    assert_eq!(
        new_srv,
        neon::pack_ctrl_pkt_scalar(
            QRTR_TYPE_NEW_SERVER as u32,
            5006,
            pack_version_instance(1, 2),
            7,
            100
        )
    );
}

#[test]
fn test_qrtr_decode_all_packet_types() {
    let ctrl_sq = SockaddrQrtr {
        sq_family: AF_QIPCRTR as u16,
        sq_node: 1,
        sq_port: QRTR_PORT_CTRL,
    };

    // Short ctrl packet (< 20B) returns -EMSGSIZE (-90)
    let mut short_buf = [0u8; 19];
    let mut pkt = QrtrPacket::default();
    let rc = unsafe {
        yasvara_qrtr_decode(
            &mut pkt,
            short_buf.as_mut_ptr().cast::<c_void>(),
            short_buf.len(),
            &ctrl_sq,
        )
    };
    assert_eq!(rc, -EMSGSIZE);

    // NEW_SERVER with wire instance = 0x1234_5678 => instance = 0x123456, version = 0x78
    let mut raw = neon::pack_ctrl_pkt(
        QRTR_TYPE_NEW_SERVER as u32,
        0x0000_138e,
        0x1234_5678,
        42,
        777,
    );
    let mut pkt_neon = QrtrPacket::default();
    let mut pkt_scalar = QrtrPacket::default();
    let rc = unsafe {
        yasvara_qrtr_decode(
            &mut pkt_neon,
            raw.as_mut_ptr().cast::<c_void>(),
            QRTR_CTRL_PKT_SIZE,
            &ctrl_sq,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(pkt_neon.pkt_type, QRTR_TYPE_NEW_SERVER);
    assert_eq!(pkt_neon.node, 42);
    assert_eq!(pkt_neon.port, 777);
    assert_eq!(pkt_neon.service, 0x0000_138e);
    assert_eq!(pkt_neon.instance, 0x0012_3456);
    assert_eq!(pkt_neon.version, 0x78);

    unsafe {
        neon::decode_server_ctrl_scalar(raw.as_ptr(), &mut pkt_scalar);
    }
    assert_eq!(pkt_neon.node, pkt_scalar.node);
    assert_eq!(pkt_neon.port, pkt_scalar.port);
    assert_eq!(pkt_neon.service, pkt_scalar.service);
    assert_eq!(pkt_neon.instance, pkt_scalar.instance);
    assert_eq!(pkt_neon.version, pkt_scalar.version);

    // DEL_SERVER
    raw[0..4].copy_from_slice(&(QRTR_TYPE_DEL_SERVER as u32).to_le_bytes());
    let rc = unsafe {
        yasvara_qrtr_decode(
            &mut pkt,
            raw.as_mut_ptr().cast::<c_void>(),
            QRTR_CTRL_PKT_SIZE,
            &ctrl_sq,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(pkt.pkt_type, QRTR_TYPE_DEL_SERVER);
    assert_eq!(pkt.instance, 0x0012_3456);
    assert_eq!(pkt.version, 0x78);

    // DEL_CLIENT (6)
    let mut del_client = neon::pack_ctrl_pkt(QRTR_TYPE_DEL_CLIENT as u32, 9, 1234, 0, 0);
    let rc = unsafe {
        yasvara_qrtr_decode(
            &mut pkt,
            del_client.as_mut_ptr().cast::<c_void>(),
            QRTR_CTRL_PKT_SIZE,
            &ctrl_sq,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(pkt.pkt_type, QRTR_TYPE_DEL_CLIENT);
    assert_eq!(pkt.node, 9);
    assert_eq!(pkt.port, 1234);

    // BYE (3)
    let mut bye = neon::pack_ctrl_pkt(QRTR_TYPE_BYE as u32, 11, 0, 0, 0);
    let rc = unsafe {
        yasvara_qrtr_decode(
            &mut pkt,
            bye.as_mut_ptr().cast::<c_void>(),
            QRTR_CTRL_PKT_SIZE,
            &ctrl_sq,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(pkt.pkt_type, QRTR_TYPE_BYE);
    assert_eq!(pkt.node, 11);

    // Unrecognized / collapsed control types (HELLO=2, RESUME_TX=7) -> type = 0
    for collapsed in [QRTR_TYPE_HELLO, QRTR_TYPE_RESUME_TX] {
        let mut msg = neon::pack_ctrl_pkt(collapsed as u32, 1, 2, 3, 4);
        let rc = unsafe {
            yasvara_qrtr_decode(
                &mut pkt,
                msg.as_mut_ptr().cast::<c_void>(),
                QRTR_CTRL_PKT_SIZE,
                &ctrl_sq,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(pkt.pkt_type, 0);
    }

    // DATA packet (sq_port != QRTR_PORT_CTRL)
    let data_sq = SockaddrQrtr {
        sq_family: AF_QIPCRTR as u16,
        sq_node: 5,
        sq_port: 88,
    };
    let mut payload = [0xAAu8, 0xBB, 0xCC];
    let rc = unsafe {
        yasvara_qrtr_decode(
            &mut pkt,
            payload.as_mut_ptr().cast::<c_void>(),
            payload.len(),
            &data_sq,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(pkt.pkt_type, QRTR_TYPE_DATA);
    assert_eq!(pkt.node, 5);
    assert_eq!(pkt.port, 88);
    assert_eq!(pkt.data, payload.as_mut_ptr().cast::<c_void>());
    assert_eq!(pkt.data_len, 3);
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct QmiResponseTypeV01 {
    result: u16,
    error: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NestedInfo {
    tag: u16,
    name: [u8; 32],
}

impl Default for NestedInfo {
    fn default() -> Self {
        Self {
            tag: 0,
            name: [0u8; 32],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ComplexMsg {
    resp: QmiResponseTypeV01,
    fixed_bytes: [u8; 72],
    has_opt_u64: u8,
    opt_u64: u64,
    var_arr_len: u32,
    var_arr: [u32; 20],
    label: [u8; 64],
    has_nested: u8,
    nested: NestedInfo,
}

impl Default for ComplexMsg {
    fn default() -> Self {
        Self {
            resp: QmiResponseTypeV01::default(),
            fixed_bytes: [0u8; 72],
            has_opt_u64: 0,
            opt_u64: 0,
            var_arr_len: 0,
            var_arr: [0u32; 20],
            label: [0u8; 64],
            has_nested: 0,
            nested: NestedInfo::default(),
        }
    }
}

#[test]
fn test_qmi_roundtrip_all_types_and_response_v01() {
    let mut resp_ei = QMI_RESPONSE_TYPE_V01_EI;
    let mut nested_ei = [
        QmiElemInfo {
            data_type: QMI_UNSIGNED_2_BYTE,
            elem_len: 1,
            elem_size: 2,
            array_type: NO_ARRAY,
            tlv_type: 0,
            offset: offset_of!(NestedInfo, tag) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo {
            data_type: QMI_STRING, // Userspace 11!
            elem_len: 31,
            elem_size: 1,
            array_type: NO_ARRAY,
            tlv_type: 0,
            offset: offset_of!(NestedInfo, name) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo::EOTI,
    ];

    let mut msg_ei = [
        QmiElemInfo {
            data_type: QMI_STRUCT, // Userspace 10!
            elem_len: 1,
            elem_size: mem::size_of::<QmiResponseTypeV01>() as u32,
            array_type: NO_ARRAY,
            tlv_type: 0x02,
            offset: offset_of!(ComplexMsg, resp) as u32,
            ei_array: resp_ei.as_mut_ptr(),
        },
        QmiElemInfo {
            data_type: QMI_UNSIGNED_1_BYTE,
            elem_len: 72,
            elem_size: 1,
            array_type: STATIC_ARRAY,
            tlv_type: 0x03,
            offset: offset_of!(ComplexMsg, fixed_bytes) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo {
            data_type: QMI_OPT_FLAG,
            elem_len: 1,
            elem_size: 1,
            array_type: NO_ARRAY,
            tlv_type: 0x10,
            offset: offset_of!(ComplexMsg, has_opt_u64) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo {
            data_type: QMI_UNSIGNED_8_BYTE,
            elem_len: 1,
            elem_size: 8,
            array_type: NO_ARRAY,
            tlv_type: 0x10,
            offset: offset_of!(ComplexMsg, opt_u64) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo {
            data_type: QMI_DATA_LEN,
            elem_len: 1,
            elem_size: 1,
            array_type: NO_ARRAY,
            tlv_type: 0x11,
            offset: offset_of!(ComplexMsg, var_arr_len) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo {
            data_type: QMI_UNSIGNED_4_BYTE,
            elem_len: 20,
            elem_size: 4,
            array_type: VAR_LEN_ARRAY,
            tlv_type: 0x11,
            offset: offset_of!(ComplexMsg, var_arr) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo {
            data_type: QMI_STRING, // Userspace 11!
            elem_len: 63,
            elem_size: 1,
            array_type: NO_ARRAY,
            tlv_type: 0x12,
            offset: offset_of!(ComplexMsg, label) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo {
            data_type: QMI_OPT_FLAG,
            elem_len: 1,
            elem_size: 1,
            array_type: NO_ARRAY,
            tlv_type: 0x13,
            offset: offset_of!(ComplexMsg, has_nested) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo {
            data_type: QMI_STRUCT, // Userspace 10!
            elem_len: 1,
            elem_size: mem::size_of::<NestedInfo>() as u32,
            array_type: NO_ARRAY,
            tlv_type: 0x13,
            offset: offset_of!(ComplexMsg, nested) as u32,
            ei_array: nested_ei.as_mut_ptr(),
        },
        QmiElemInfo::EOTI,
    ];

    let mut input = ComplexMsg::default();
    input.resp = QmiResponseTypeV01 {
        result: 1,
        error: 0x0023,
    };
    for (i, b) in input.fixed_bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(3).wrapping_add(7);
    }
    input.has_opt_u64 = 1;
    input.opt_u64 = 0x1122_3344_5566_7788;
    input.var_arr_len = 5;
    input.var_arr[0..5].copy_from_slice(&[10, 20, 30, 40, 50]);
    let s = b"yasvara_qrtr_neon128_string";
    input.label[..s.len()].copy_from_slice(s);
    input.has_nested = 1;
    input.nested.tag = 0xBEEF;
    let ns = b"nested_str";
    input.nested.name[..ns.len()].copy_from_slice(ns);

    let mut wire = [0u8; 512];
    let mut pkt = QrtrPacket {
        data: wire.as_mut_ptr().cast::<c_void>(),
        data_len: wire.len(),
        ..Default::default()
    };

    let enc_len = unsafe {
        yasvara_qmi_encode_message(
            &mut pkt,
            2,      // QMI_RESPONSE
            0x0042, // msg_id
            0x0009, // txn_id
            (&input as *const ComplexMsg).cast::<c_void>(),
            msg_ei.as_mut_ptr(),
        )
    };
    assert!(enc_len > 7, "encode failed: {enc_len}");
    assert_eq!(pkt.pkt_type, QRTR_TYPE_DATA);
    assert_eq!(pkt.data_len, enc_len as usize);

    // Header check
    let mut dec_msg_id: u32 = 0;
    assert_eq!(unsafe { yasvara_qmi_decode_header(&pkt, &mut dec_msg_id) }, 0);
    assert_eq!(dec_msg_id, 0x0042);

    // Decode into fresh struct (with poisoned var_arr_len to confirm u32 overwrite)
    let mut output = ComplexMsg::default();
    output.var_arr_len = 0xDEAD_BEEF;
    let mut dec_txn_id: u32 = 0;
    let dec_bytes = unsafe {
        yasvara_qmi_decode_message(
            (&mut output as *mut ComplexMsg).cast::<c_void>(),
            &mut dec_txn_id,
            &pkt,
            2,
            0x0042,
            msg_ei.as_mut_ptr(),
        )
    };
    assert_eq!(dec_bytes as usize, enc_len as usize - 7);
    assert_eq!(dec_txn_id, 0x0009);
    assert_eq!(output, input);

    // Inject unknown optional TLV (0x2a, len=4) -> must be skipped cleanly
    let orig_len = pkt.data_len;
    wire[orig_len] = 0x2a;
    wire[orig_len + 1] = 4;
    wire[orig_len + 2] = 0;
    wire[orig_len + 3..orig_len + 7].copy_from_slice(&[1, 2, 3, 4]);
    let new_body = (orig_len - 7 + 7) as u16;
    wire[5..7].copy_from_slice(&new_body.to_le_bytes());
    pkt.data_len = orig_len + 7;

    let mut output2 = ComplexMsg::default();
    let dec2 = unsafe {
        yasvara_qmi_decode_message(
            (&mut output2 as *mut ComplexMsg).cast::<c_void>(),
            ptr::null_mut(),
            &pkt,
            2,
            0x0042,
            msg_ei.as_mut_ptr(),
        )
    };
    assert_eq!(dec2 as usize, pkt.data_len - 7);
    assert_eq!(output2, input);

    // Unknown mandatory TLV (0x05 <= 0x0f) -> must return -EINVAL
    wire[orig_len] = 0x05;
    pkt.data = wire.as_mut_ptr().cast::<c_void>();
    let dec_bad = unsafe {
        yasvara_qmi_decode_message(
            (&mut output2 as *mut ComplexMsg).cast::<c_void>(),
            ptr::null_mut(),
            &pkt,
            2,
            0x0042,
            msg_ei.as_mut_ptr(),
        )
    };
    assert_eq!(dec_bad, -EINVAL);
}

#[test]
fn test_qmi_null_struct_and_error_cases() {
    // Empty message (all optional fields) with NULL c_struct succeeds
    let mut opt_only = [
        QmiElemInfo {
            data_type: QMI_OPT_FLAG,
            elem_len: 1,
            elem_size: 1,
            array_type: NO_ARRAY,
            tlv_type: 0x10,
            offset: 0,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo {
            data_type: QMI_UNSIGNED_4_BYTE,
            elem_len: 1,
            elem_size: 4,
            array_type: NO_ARRAY,
            tlv_type: 0x10,
            offset: 4,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo::EOTI,
    ];
    let mut buf = [0u8; 16];
    let mut pkt = QrtrPacket {
        data: buf.as_mut_ptr().cast::<c_void>(),
        data_len: buf.len(),
        ..Default::default()
    };
    let rc = unsafe {
        yasvara_qmi_encode_message(&mut pkt, 0, 0x100, 1, ptr::null(), opt_only.as_mut_ptr())
    };
    assert_eq!(rc, 7);
    assert_eq!(pkt.data_len, 7);

    // Mandatory field with NULL c_struct returns -EINVAL
    let mut mand = [
        QmiElemInfo {
            data_type: QMI_UNSIGNED_4_BYTE,
            elem_len: 1,
            elem_size: 4,
            array_type: NO_ARRAY,
            tlv_type: 0x01,
            offset: 0,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo::EOTI,
    ];
    pkt.data_len = buf.len();
    let rc = unsafe {
        yasvara_qmi_encode_message(&mut pkt, 0, 0x100, 1, ptr::null(), mand.as_mut_ptr())
    };
    assert_eq!(rc, -(EINVAL as isize));

    // Tiny buffer (< 7B) returns -EMSGSIZE
    pkt.data_len = 6;
    let rc = unsafe {
        yasvara_qmi_encode_message(&mut pkt, 0, 0x100, 1, ptr::null(), opt_only.as_mut_ptr())
    };
    assert_eq!(rc, -(EMSGSIZE as isize));

    // Truncated struct TLV returns -EFAULT
    let mut resp_ei = QMI_RESPONSE_TYPE_V01_EI;
    let mut wrap_ei = [
        QmiElemInfo {
            data_type: QMI_STRUCT,
            elem_len: 1,
            elem_size: 4,
            array_type: NO_ARRAY,
            tlv_type: 0x02,
            offset: 0,
            ei_array: resp_ei.as_mut_ptr(),
        },
        QmiElemInfo::EOTI,
    ];
    // Header + TLV(0x02, len=6 > 4 bytes of struct) -> dec_level=2 mismatch -> -EFAULT
    let mut bad_wire = [
        2u8, 1, 0, 0x20, 0, 9, 0, // header: type=2, txn=1, msg=0x20, len=9
        0x02, 6, 0, // TLV 0x02, len=6
        0, 0, 0, 0, 0, 0,
    ];
    let bad_pkt = QrtrPacket {
        data: bad_wire.as_mut_ptr().cast::<c_void>(),
        data_len: bad_wire.len(),
        ..Default::default()
    };
    let mut resp = QmiResponseTypeV01::default();
    let dec = unsafe {
        yasvara_qmi_decode_message(
            (&mut resp as *mut QmiResponseTypeV01).cast::<c_void>(),
            ptr::null_mut(),
            &bad_pkt,
            2,
            0x20,
            wrap_ei.as_mut_ptr(),
        )
    };
    assert_eq!(dec, -EFAULT);
}

#[test]
fn test_neon_helpers_parity_and_boundaries() {
    // Bulk copy across all size buckets (0..257)
    for len in [0usize, 1, 2, 3, 4, 7, 8, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 193, 257] {
        let mut src = [0u8; 300];
        let mut dst_a = [0xEEu8; 300];
        let mut dst_b = [0xEEu8; 300];
        for (i, b) in src[..len].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(5);
        }
        unsafe {
            neon::bulk_copy(dst_a.as_mut_ptr().add(3), src.as_ptr().add(1), len);
            neon::bulk_copy_scalar(dst_b.as_mut_ptr().add(3), src.as_ptr().add(1), len);
        }
        assert_eq!(dst_a, dst_b, "bulk_copy mismatch at len={len}");
    }

    // Bounded strnlen across 16B boundaries & missing NUL
    let mut sbuf = [b'x'; 80];
    for pos in [0usize, 1, 15, 16, 17, 31, 32, 63, 79] {
        sbuf.fill(b'a');
        sbuf[pos] = 0;
        let a = unsafe { neon::bounded_strnlen(sbuf.as_ptr(), sbuf.len()) };
        let b = unsafe { neon::bounded_strnlen_scalar(sbuf.as_ptr(), sbuf.len()) };
        assert_eq!(a, pos);
        assert_eq!(a, b);
    }
    sbuf.fill(b'z');
    assert_eq!(unsafe { neon::bounded_strnlen(sbuf.as_ptr(), 45) }, 45);

    // 4-way find_ei across table lengths 1..9 (testing exact EOTI stops)
    let mut table = [QmiElemInfo::EOTI; 10];
    for i in 0..9 {
        table[i] = QmiElemInfo {
            data_type: QMI_UNSIGNED_4_BYTE,
            elem_len: 1,
            elem_size: 4,
            array_type: NO_ARRAY,
            tlv_type: (0x10 + i) as u8,
            offset: (i * 4) as u32,
            ei_array: ptr::null_mut(),
        };
    }
    for i in 0..9 {
        let tag = (0x10 + i) as u8;
        let p1 = unsafe { neon::find_ei(table.as_ptr(), tag) };
        let p2 = unsafe { neon::find_ei_scalar(table.as_ptr(), tag) };
        assert_eq!(p1, p2);
        assert_eq!(p1, unsafe { table.as_ptr().add(i) });
    }
    assert!(unsafe { neon::find_ei(table.as_ptr(), 0xFE) }.is_null());
}

#[test]
fn test_qmi_zero_len_var_array_and_wide_nested_string() {
    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct WideNested {
        text: [u8; 270],
    }

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct EdgeMsg {
        items_len: u32,
        items: [u16; 8],
        wide: WideNested,
    }

    let mut wide_ei = [
        QmiElemInfo {
            data_type: QMI_STRING,
            elem_len: 269, // > 256 => 2-byte inner length prefix at dec_level >= 2!
            elem_size: 1,
            array_type: NO_ARRAY,
            tlv_type: 0,
            offset: offset_of!(WideNested, text) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo::EOTI,
    ];

    let mut edge_ei = [
        QmiElemInfo {
            data_type: QMI_DATA_LEN,
            elem_len: 1,
            elem_size: 2, // 2-byte wire count
            array_type: NO_ARRAY,
            tlv_type: 0x01,
            offset: offset_of!(EdgeMsg, items_len) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo {
            data_type: QMI_UNSIGNED_2_BYTE,
            elem_len: 8,
            elem_size: 2,
            array_type: VAR_LEN_ARRAY,
            tlv_type: 0x01,
            offset: offset_of!(EdgeMsg, items) as u32,
            ei_array: ptr::null_mut(),
        },
        QmiElemInfo {
            data_type: QMI_STRUCT,
            elem_len: 1,
            elem_size: mem::size_of::<WideNested>() as u32,
            array_type: NO_ARRAY,
            tlv_type: 0x02,
            offset: offset_of!(EdgeMsg, wide) as u32,
            ei_array: wide_ei.as_mut_ptr(),
        },
        QmiElemInfo::EOTI,
    ];

    let mut input = EdgeMsg {
        items_len: 0, // Zero-length var array must emit TLV 0x01 with 2-byte 0x0000 length!
        items: [0u16; 8],
        wide: WideNested { text: [0u8; 270] },
    };
    let s = b"two_byte_length_prefixed_nested_qmi_string_over_256_max";
    input.wide.text[..s.len()].copy_from_slice(s);

    let mut wire = [0u8; 512];
    let mut pkt = QrtrPacket {
        data: wire.as_mut_ptr().cast::<c_void>(),
        data_len: wire.len(),
        ..Default::default()
    };

    let enc = unsafe {
        yasvara_qmi_encode_message(
            &mut pkt,
            0,
            0x0099,
            0x0003,
            (&input as *const EdgeMsg).cast::<c_void>(),
            edge_ei.as_mut_ptr(),
        )
    };
    // 7 (hdr) + (3 + 2) (TLV 0x01 zero-len 2B) + (3 + 2 + s.len()) (TLV 0x02 wide nested string)
    let expected_len = 7 + 5 + 3 + 2 + s.len();
    assert_eq!(enc as usize, expected_len);
    assert_eq!(&wire[7..12], &[0x01, 2, 0, 0, 0]);
    assert_eq!(wire[12], 0x02);
    assert_eq!(u16::from_le_bytes([wire[15], wire[16]]) as usize, s.len());

    let mut out = EdgeMsg {
        items_len: 0xFFFF,
        items: [0x1111u16; 8],
        wide: WideNested { text: [0xAAu8; 270] },
    };
    let dec = unsafe {
        yasvara_qmi_decode_message(
            (&mut out as *mut EdgeMsg).cast::<c_void>(),
            ptr::null_mut(),
            &pkt,
            0,
            0x0099,
            edge_ei.as_mut_ptr(),
        )
    };
    assert_eq!(dec as usize, expected_len - 7);
    assert_eq!(out.items_len, 0);
    assert_eq!(&out.wide.text[..s.len()], s);
    assert_eq!(out.wide.text[s.len()], 0);
}
