// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact ABI types, `AF_QIPCRTR` wire constants, and C++ shim callback ops
//! for `libqrtrclient.so`.

use core::ffi::{c_int, c_void};
use core::mem::{self, offset_of};

pub const AF_QIPCRTR: c_int = 42;
pub const SOCK_DGRAM: c_int = 2;
pub const SOL_SOCKET: c_int = 1;
pub const SO_RCVTIMEO: c_int = 20;

pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;

pub const EINTR: c_int = 4;
pub const EAGAIN: c_int = 11;
pub const ENOMEM: c_int = 12;
pub const ENODEV: c_int = 19;
pub const EINVAL: c_int = 22;
pub const EMSGSIZE: c_int = 90;

pub const QRTR_PORT_CTRL: u32 = 0xffff_fffe;
pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
pub const QRTR_TYPE_DEL_SERVER: u32 = 5;
pub const QRTR_TYPE_NEW_LOOKUP: u32 = 10;
pub const QRTR_TYPE_DEL_LOOKUP: u32 = 11;

pub const QRTR_CTRL_PKT_SIZE: usize = 20;
pub const QRTR_MAX_RSP_SIZE: usize = 4096;

/// Bit-exact `sdm::QRTRConfig` (12 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QrtrConfig {
    pub server_id: i32,
    pub server_version: i32,
    pub server_instance: i32,
}

impl Default for QrtrConfig {
    #[inline]
    fn default() -> Self {
        Self {
            server_id: -1,
            server_version: 1,
            server_instance: 1,
        }
    }
}

const _: () = {
    assert!(mem::size_of::<QrtrConfig>() == 12);
    assert!(mem::align_of::<QrtrConfig>() == 4);
    assert!(offset_of!(QrtrConfig, server_id) == 0);
    assert!(offset_of!(QrtrConfig, server_version) == 4);
    assert!(offset_of!(QrtrConfig, server_instance) == 8);
};

/// C function pointers provided by `qrtr_client_shim.cpp` that dispatch into
/// `sdm::QRTRCallbackInterface` virtual slots `[0]`, `[1]`, `[2]`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct QrtrCallbackOps {
    pub on_server_ready: extern "C" fn(ctx: *mut c_void),
    pub on_server_exit: extern "C" fn(ctx: *mut c_void),
    pub on_response: extern "C" fn(ctx: *mut c_void, rsp: *mut c_void, rsp_size: usize) -> c_int,
}

/// Kernel `struct sockaddr_qrtr` (12 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockaddrQrtr {
    pub sq_family: u16,
    pub sq_node: u32,
    pub sq_port: u32,
}

const _: () = {
    assert!(mem::size_of::<SockaddrQrtr>() == 12);
    assert!(offset_of!(SockaddrQrtr, sq_family) == 0);
    assert!(offset_of!(SockaddrQrtr, sq_node) == 4);
    assert!(offset_of!(SockaddrQrtr, sq_port) == 8);
};

#[inline]
pub const fn pack_version_instance(version: u32, instance: u32) -> u32 {
    (version & 0xffff) | ((instance & 0xffff) << 8)
}

#[inline]
pub const fn pack_u32_pair(lo: u32, hi: u32) -> u64 {
    (lo as u64) | ((hi as u64) << 32)
}

/// Packs a 20-byte QRTR control packet directly without `libqrtr.so`.
#[inline]
pub fn pack_ctrl_pkt(
    cmd: u32,
    service: u32,
    version: u32,
    instance: u32,
    node: u32,
    port: u32,
) -> [u8; QRTR_CTRL_PKT_SIZE] {
    let inst_ver = pack_version_instance(version, instance);
    let mut pkt = [0u8; QRTR_CTRL_PKT_SIZE];
    pkt[0..4].copy_from_slice(&cmd.to_le_bytes());
    pkt[4..8].copy_from_slice(&service.to_le_bytes());
    pkt[8..12].copy_from_slice(&inst_ver.to_le_bytes());
    pkt[12..16].copy_from_slice(&node.to_le_bytes());
    pkt[16..20].copy_from_slice(&port.to_le_bytes());
    pkt
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedServerCtrl {
    pub cmd: u32,
    pub service: u32,
    pub instance: u32,
    pub version: u32,
    pub node: u32,
    pub port: u32,
}

/// Decodes a 20-byte QRTR control packet (`NEW_SERVER` / `DEL_SERVER`).
#[inline]
pub fn decode_ctrl_pkt(buf: &[u8]) -> Option<DecodedServerCtrl> {
    if buf.len() < QRTR_CTRL_PKT_SIZE {
        return None;
    }
    let cmd = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let service = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let inst_ver = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let node = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let port = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    Some(DecodedServerCtrl {
        cmd,
        service,
        instance: inst_ver >> 8,
        version: inst_ver & 0xff,
        node,
        port,
    })
}
