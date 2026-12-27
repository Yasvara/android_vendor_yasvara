// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact C ABI types and protocol constants for Qualcomm SM8735 `libqrtr.so`.

use core::ffi::c_void;
use core::mem::{self, offset_of};
use core::ptr;

// Socket / POSIX constants (Linux & Android AArch64 / x86_64)
pub const AF_QIPCRTR: i32 = 42;
pub const SOCK_DGRAM: i32 = 2;
pub const SOL_SOCKET: i32 = 1;
pub const SO_RCVTIMEO: i32 = 20;

pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;

// Negative errno return values
pub const EFAULT: i32 = 14;
pub const EINVAL: i32 = 22;
pub const EMSGSIZE: i32 = 90;

// QRTR special node / port addresses
pub const QRTR_NODE_BCAST: u32 = 0xffff_ffff;
pub const QRTR_PORT_CTRL: u32 = 0xffff_fffe;

// QRTR packet types (wire `cmd` & decoded `qrtr_packet.type`)
pub const QRTR_TYPE_DATA: i32 = 1;
pub const QRTR_TYPE_HELLO: i32 = 2;
pub const QRTR_TYPE_BYE: i32 = 3;
pub const QRTR_TYPE_NEW_SERVER: i32 = 4;
pub const QRTR_TYPE_DEL_SERVER: i32 = 5;
pub const QRTR_TYPE_DEL_CLIENT: i32 = 6;
pub const QRTR_TYPE_RESUME_TX: i32 = 7;
pub const QRTR_TYPE_EXIT: i32 = 8;
pub const QRTR_TYPE_PING: i32 = 9;
pub const QRTR_TYPE_NEW_LOOKUP: i32 = 10;
pub const QRTR_TYPE_DEL_LOOKUP: i32 = 11;

pub const QRTR_CTRL_PKT_SIZE: usize = 20;
pub const QMI_HEADER_SIZE: usize = 7;
pub const QMI_TLV_HEADER_SIZE: usize = 3;

// Userspace `libqrtr.so` QMI element types (NOTE: QMI_STRUCT = 10, QMI_STRING = 11!)
pub const QMI_EOTI: u32 = 0;
pub const QMI_OPT_FLAG: u32 = 1;
pub const QMI_DATA_LEN: u32 = 2;
pub const QMI_UNSIGNED_1_BYTE: u32 = 3;
pub const QMI_UNSIGNED_2_BYTE: u32 = 4;
pub const QMI_UNSIGNED_4_BYTE: u32 = 5;
pub const QMI_UNSIGNED_8_BYTE: u32 = 6;
pub const QMI_SIGNED_4_BYTE_ENUM: u32 = 7;
pub const QMI_SIGNED_2_BYTE_ENUM: u32 = 8;
pub const QMI_UNSIGNED_4_BYTE_ENUM: u32 = 9;
pub const QMI_STRUCT: u32 = 10;
pub const QMI_STRING: u32 = 11;

// QMI array types
pub const NO_ARRAY: u32 = 0;
pub const STATIC_ARRAY: u32 = 1;
pub const VAR_LEN_ARRAY: u32 = 2;

/// Kernel UAPI `struct sockaddr_qrtr` (12 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockaddrQrtr {
    pub sq_family: u16,
    pub sq_node: u32,
    pub sq_port: u32,
}

const _: () = {
    assert!(mem::size_of::<SockaddrQrtr>() == 12);
    assert!(mem::align_of::<SockaddrQrtr>() == 4);
    assert!(offset_of!(SockaddrQrtr, sq_family) == 0);
    assert!(offset_of!(SockaddrQrtr, sq_node) == 4);
    assert!(offset_of!(SockaddrQrtr, sq_port) == 8);
};

/// Wire `struct qrtr_ctrl_pkt` (20 bytes, packed LE).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QrtrCtrlPkt {
    pub cmd: u32,
    pub service: u32,
    pub instance: u32,
    pub node: u32,
    pub port: u32,
}

const _: () = {
    assert!(mem::size_of::<QrtrCtrlPkt>() == QRTR_CTRL_PKT_SIZE);
    assert!(offset_of!(QrtrCtrlPkt, cmd) == 0);
    assert!(offset_of!(QrtrCtrlPkt, service) == 4);
    assert!(offset_of!(QrtrCtrlPkt, instance) == 8);
    assert!(offset_of!(QrtrCtrlPkt, node) == 12);
    assert!(offset_of!(QrtrCtrlPkt, port) == 16);
};

/// Bit-exact 40-byte userspace `struct qrtr_packet` layout.
///
/// Critical ABI ordering: `instance` (+0x10) precedes `version` (+0x14).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QrtrPacket {
    pub pkt_type: i32,
    pub node: u32,
    pub port: u32,
    pub service: u32,
    pub instance: u32,
    pub version: u32,
    pub data: *mut c_void,
    pub data_len: usize,
}

impl Default for QrtrPacket {
    #[inline]
    fn default() -> Self {
        Self {
            pkt_type: 0,
            node: 0,
            port: 0,
            service: 0,
            instance: 0,
            version: 0,
            data: ptr::null_mut(),
            data_len: 0,
        }
    }
}

const _: () = {
    assert!(mem::size_of::<QrtrPacket>() == 40);
    assert!(mem::align_of::<QrtrPacket>() == 8);
    assert!(offset_of!(QrtrPacket, pkt_type) == 0x00);
    assert!(offset_of!(QrtrPacket, node) == 0x04);
    assert!(offset_of!(QrtrPacket, port) == 0x08);
    assert!(offset_of!(QrtrPacket, service) == 0x0c);
    assert!(offset_of!(QrtrPacket, instance) == 0x10);
    assert!(offset_of!(QrtrPacket, version) == 0x14);
    assert!(offset_of!(QrtrPacket, data) == 0x18);
    assert!(offset_of!(QrtrPacket, data_len) == 0x20);
};

/// 7-byte packed QMI wire header.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QmiHeader {
    pub msg_type: u8,
    pub txn_id: u16,
    pub msg_id: u16,
    pub msg_len: u16,
}

const _: () = {
    assert!(mem::size_of::<QmiHeader>() == QMI_HEADER_SIZE);
    assert!(offset_of!(QmiHeader, msg_type) == 0);
    assert!(offset_of!(QmiHeader, txn_id) == 1);
    assert!(offset_of!(QmiHeader, msg_id) == 3);
    assert!(offset_of!(QmiHeader, msg_len) == 5);
};

/// 32-byte userspace `struct qmi_elem_info` descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct QmiElemInfo {
    pub data_type: u32,
    pub elem_len: u32,
    pub elem_size: u32,
    pub array_type: u32,
    pub tlv_type: u8,
    pub offset: u32,
    pub ei_array: *mut QmiElemInfo,
}

// SAFETY: `QmiElemInfo` descriptor tables are static read-only metadata in practice.
unsafe impl Sync for QmiElemInfo {}

impl QmiElemInfo {
    pub const EOTI: Self = Self {
        data_type: QMI_EOTI,
        elem_len: 0,
        elem_size: 0,
        array_type: NO_ARRAY,
        tlv_type: 0,
        offset: 0,
        ei_array: ptr::null_mut(),
    };
}

const _: () = {
    assert!(mem::size_of::<QmiElemInfo>() == 32);
    assert!(mem::align_of::<QmiElemInfo>() == 8);
    assert!(offset_of!(QmiElemInfo, data_type) == 0x00);
    assert!(offset_of!(QmiElemInfo, elem_len) == 0x04);
    assert!(offset_of!(QmiElemInfo, elem_size) == 0x08);
    assert!(offset_of!(QmiElemInfo, array_type) == 0x0c);
    assert!(offset_of!(QmiElemInfo, tlv_type) == 0x10);
    assert!(offset_of!(QmiElemInfo, offset) == 0x14);
    assert!(offset_of!(QmiElemInfo, ei_array) == 0x18);
};

/// Bit-exact 96-byte `qmi_response_type_v01_ei` descriptor table
/// (`struct qmi_response_type_v01 { uint16_t result; uint16_t error; };`).
pub const QMI_RESPONSE_TYPE_V01_EI: [QmiElemInfo; 3] = [
    QmiElemInfo {
        data_type: QMI_SIGNED_2_BYTE_ENUM,
        elem_len: 1,
        elem_size: 2,
        array_type: NO_ARRAY,
        tlv_type: 0,
        offset: 0,
        ei_array: ptr::null_mut(),
    },
    QmiElemInfo {
        data_type: QMI_SIGNED_2_BYTE_ENUM,
        elem_len: 1,
        elem_size: 2,
        array_type: NO_ARRAY,
        tlv_type: 0,
        offset: 2,
        ei_array: ptr::null_mut(),
    },
    QmiElemInfo::EOTI,
];

const _: () = assert!(mem::size_of::<[QmiElemInfo; 3]>() == 96);

/// Bit-exact wire packing matching stock `libqrtr.so`:
/// `(version & 0xffff) | ((instance & 0xffff) << 8)`.
#[inline]
pub const fn pack_version_instance(version: u32, instance: u32) -> u32 {
    (version & 0xffff) | ((instance & 0xffff) << 8)
}

/// Bit-exact wire unpacking matching stock `qrtr_decode`:
/// returns `(instance = wire >> 8, version = wire & 0xff)`.
#[inline]
pub const fn unpack_instance_version(wire: u32) -> (u32, u32) {
    (wire >> 8, wire & 0xff)
}
