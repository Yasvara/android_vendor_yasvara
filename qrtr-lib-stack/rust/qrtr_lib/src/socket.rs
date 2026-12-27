// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact QRTR socket and control-packet implementation for `libqrtr.so`
//! (all 13 QRTR functions, libc-only).

use core::ffi::{c_int, c_void};
use core::mem;
use core::ptr;

use crate::abi::{
    pack_version_instance, QrtrPacket, SockaddrQrtr, AF_QIPCRTR, EINVAL, EMSGSIZE, POLLERR, POLLIN,
    QRTR_CTRL_PKT_SIZE, QRTR_PORT_CTRL, QRTR_TYPE_BYE, QRTR_TYPE_DATA, QRTR_TYPE_DEL_CLIENT,
    QRTR_TYPE_DEL_LOOKUP, QRTR_TYPE_DEL_SERVER, QRTR_TYPE_NEW_LOOKUP, QRTR_TYPE_NEW_SERVER,
    SOCK_DGRAM, SOL_SOCKET, SO_RCVTIMEO,
};
use crate::neon;

#[repr(C)]
#[derive(Clone, Copy)]
struct Timeval {
    tv_sec: i64,
    tv_usec: i64,
}

const _: () = assert!(mem::size_of::<Timeval>() == 16);

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

const _: () = assert!(mem::size_of::<PollFd>() == 8);

mod sys {
    use super::PollFd;
    use core::ffi::{c_int, c_void};

    extern "C" {
        pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        pub fn setsockopt(
            sockfd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
        pub fn bind(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
        pub fn getsockname(sockfd: c_int, addr: *mut c_void, addrlen: *mut u32) -> c_int;
        pub fn sendto(
            sockfd: c_int,
            buf: *const c_void,
            len: usize,
            flags: c_int,
            dest_addr: *const c_void,
            addrlen: u32,
        ) -> isize;
        pub fn recvfrom(
            sockfd: c_int,
            buf: *mut c_void,
            len: usize,
            flags: c_int,
            src_addr: *mut c_void,
            addrlen: *mut u32,
        ) -> isize;
        pub fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
        pub fn close(fd: c_int) -> c_int;
    }
}

/// Pure wire builder for `QRTR_TYPE_NEW_SERVER` (4).
#[inline]
pub fn build_new_server_pkt(
    service: u32,
    version: u32,
    instance: u32,
    sq_node: u32,
    sq_port: u32,
) -> [u8; QRTR_CTRL_PKT_SIZE] {
    neon::pack_ctrl_pkt(
        QRTR_TYPE_NEW_SERVER as u32,
        service,
        pack_version_instance(version, instance),
        sq_node,
        sq_port,
    )
}

/// Pure wire builder for `QRTR_TYPE_DEL_SERVER` (5).
#[inline]
pub fn build_remove_server_pkt(
    service: u32,
    version: u32,
    instance: u32,
    sq_node: u32,
    sq_port: u32,
) -> [u8; QRTR_CTRL_PKT_SIZE] {
    neon::pack_ctrl_pkt(
        QRTR_TYPE_DEL_SERVER as u32,
        service,
        pack_version_instance(version, instance),
        sq_node,
        sq_port,
    )
}

/// Pure wire builder for `QRTR_TYPE_NEW_LOOKUP` (10) — sends `node = 0, port = 0`.
#[inline]
pub fn build_new_lookup_pkt(
    service: u32,
    version: u32,
    instance: u32,
) -> [u8; QRTR_CTRL_PKT_SIZE] {
    neon::pack_ctrl_pkt(
        QRTR_TYPE_NEW_LOOKUP as u32,
        service,
        pack_version_instance(version, instance),
        0,
        0,
    )
}

/// Pure wire builder for `QRTR_TYPE_DEL_LOOKUP` (11) — sends own `(sq_node, sq_port)`.
#[inline]
pub fn build_remove_lookup_pkt(
    service: u32,
    version: u32,
    instance: u32,
    sq_node: u32,
    sq_port: u32,
) -> [u8; QRTR_CTRL_PKT_SIZE] {
    neon::pack_ctrl_pkt(
        QRTR_TYPE_DEL_LOOKUP as u32,
        service,
        pack_version_instance(version, instance),
        sq_node,
        sq_port,
    )
}

#[inline]
unsafe fn qrtr_getname(sock: c_int, sq: &mut SockaddrQrtr) -> c_int {
    *sq = SockaddrQrtr::default();
    let mut sl = mem::size_of::<SockaddrQrtr>() as u32;
    let rc = sys::getsockname(sock, (sq as *mut SockaddrQrtr).cast::<c_void>(), &mut sl);
    if rc != 0 || sq.sq_family != AF_QIPCRTR as u16 || sl != mem::size_of::<SockaddrQrtr>() as u32 {
        return -1;
    }
    0
}

#[inline]
unsafe fn send_ctrl_and_normalize(
    sock: c_int,
    dest_node: u32,
    pkt: &[u8; QRTR_CTRL_PKT_SIZE],
) -> c_int {
    let rc = yasvara_qrtr_sendto(
        sock,
        dest_node,
        QRTR_PORT_CTRL,
        pkt.as_ptr().cast::<c_void>(),
        QRTR_CTRL_PKT_SIZE as u32,
    );
    if rc < 0 {
        -1
    } else {
        0
    }
}

/// Bit-exact `qrtr_open(rport)`:
/// - `socket(AF_QIPCRTR, SOCK_DGRAM, 0)`
/// - `setsockopt(SO_RCVTIMEO, {1, 0})`
/// - if `rport != 0`: `bind({AF_QIPCRTR, sq_node = 1, sq_port = rport})`
#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_open(rport: u32) -> c_int {
    let fd = sys::socket(AF_QIPCRTR, SOCK_DGRAM, 0);
    if fd < 0 {
        return -1;
    }

    let tv = Timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    if sys::setsockopt(
        fd,
        SOL_SOCKET,
        SO_RCVTIMEO,
        (&tv as *const Timeval).cast::<c_void>(),
        mem::size_of::<Timeval>() as u32,
    ) != 0
    {
        let _ = sys::close(fd);
        return -1;
    }

    if rport != 0 {
        let sq = SockaddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: 1,
            sq_port: rport,
        };
        if sys::bind(
            fd,
            (&sq as *const SockaddrQrtr).cast::<c_void>(),
            mem::size_of::<SockaddrQrtr>() as u32,
        ) < 0
        {
            let _ = sys::close(fd);
            return -1;
        }
    }

    fd
}

/// Bit-exact `qrtr_close(sock)`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_close(sock: c_int) {
    let _ = sys::close(sock);
}

/// Bit-exact `qrtr_sendto(sock, node, port, data, sz)`:
/// returns byte count (`>= 0`) on success or `-1` on error.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_sendto(
    sock: c_int,
    node: u32,
    port: u32,
    data: *const c_void,
    sz: u32,
) -> c_int {
    let sq = SockaddrQrtr {
        sq_family: AF_QIPCRTR as u16,
        sq_node: node,
        sq_port: port,
    };
    let rc = sys::sendto(
        sock,
        data,
        sz as usize,
        0,
        (&sq as *const SockaddrQrtr).cast::<c_void>(),
        mem::size_of::<SockaddrQrtr>() as u32,
    );
    if (rc as c_int) < 0 {
        -1
    } else {
        rc as c_int
    }
}

/// Bit-exact `qrtr_new_server` (and `qrtr_publish` alias).
#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_new_server(
    sock: c_int,
    service: u32,
    version: u32,
    instance: u32,
) -> c_int {
    let mut sq = SockaddrQrtr::default();
    if qrtr_getname(sock, &mut sq) != 0 {
        return -1;
    }
    let pkt = build_new_server_pkt(service, version, instance, sq.sq_node, sq.sq_port);
    send_ctrl_and_normalize(sock, sq.sq_node, &pkt)
}

/// Bit-exact `qrtr_remove_server` (and `qrtr_bye` alias).
#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_remove_server(
    sock: c_int,
    service: u32,
    version: u32,
    instance: u32,
) -> c_int {
    let mut sq = SockaddrQrtr::default();
    if qrtr_getname(sock, &mut sq) != 0 {
        return -1;
    }
    let pkt = build_remove_server_pkt(service, version, instance, sq.sq_node, sq.sq_port);
    send_ctrl_and_normalize(sock, sq.sq_node, &pkt)
}

/// Bit-exact `qrtr_new_lookup` (sends `node = 0, port = 0`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_new_lookup(
    sock: c_int,
    service: u32,
    version: u32,
    instance: u32,
) -> c_int {
    let mut sq = SockaddrQrtr::default();
    if qrtr_getname(sock, &mut sq) != 0 {
        return -1;
    }
    let pkt = build_new_lookup_pkt(service, version, instance);
    send_ctrl_and_normalize(sock, sq.sq_node, &pkt)
}

/// Bit-exact `qrtr_remove_lookup` (sends own `sq_node, sq_port`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_remove_lookup(
    sock: c_int,
    service: u32,
    version: u32,
    instance: u32,
) -> c_int {
    let mut sq = SockaddrQrtr::default();
    if qrtr_getname(sock, &mut sq) != 0 {
        return -1;
    }
    let pkt = build_remove_lookup_pkt(service, version, instance, sq.sq_node, sq.sq_port);
    send_ctrl_and_normalize(sock, sq.sq_node, &pkt)
}

/// Bit-exact `qrtr_poll(sock, ms)` (`POLLIN | POLLERR`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_poll(sock: c_int, ms: u32) -> c_int {
    let mut pfd = PollFd {
        fd: sock,
        events: POLLIN | POLLERR,
        revents: 0,
    };
    sys::poll(&mut pfd, 1, ms as c_int)
}

/// Bit-exact `qrtr_recv(sock, buf, bsize)`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_recv(sock: c_int, buf: *mut c_void, bsize: u32) -> c_int {
    sys::recvfrom(sock, buf, bsize as usize, 0, ptr::null_mut(), ptr::null_mut()) as c_int
}

/// Bit-exact `qrtr_recvfrom(sock, buf, bsize, node, port)`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_recvfrom(
    sock: c_int,
    buf: *mut c_void,
    bsize: u32,
    node: *mut u32,
    port: *mut u32,
) -> c_int {
    let mut sq = SockaddrQrtr::default();
    let mut sl = mem::size_of::<SockaddrQrtr>() as u32;
    let rc = sys::recvfrom(
        sock,
        buf,
        bsize as usize,
        0,
        (&mut sq as *mut SockaddrQrtr).cast::<c_void>(),
        &mut sl,
    ) as c_int;
    if rc >= 0 {
        if !node.is_null() {
            *node = sq.sq_node;
        }
        if !port.is_null() {
            *port = sq.sq_port;
        }
    }
    rc
}

/// Bit-exact `qrtr_decode(dest, buf, len, sq)`:
/// - `sq->sq_port != QRTR_PORT_CTRL`: populates `QRTR_TYPE_DATA`, `node`, `port`, `data`, `data_len`.
/// - `sq->sq_port == QRTR_PORT_CTRL`:
///   - `len < 20`: returns `-EMSGSIZE (-90)`.
///   - `NEW_SERVER (4)` / `DEL_SERVER (5)`: NEON128 decode into `node, port, service, instance=wire>>8, version=wire&0xff`.
///   - `DEL_CLIENT (6)`: `node`, `port`.
///   - `BYE (3)`: `node`.
///   - Any other control `cmd`: sets `dest->type = 0` and returns `0`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtr_decode(
    dest: *mut QrtrPacket,
    buf: *mut c_void,
    len: usize,
    sq: *const SockaddrQrtr,
) -> c_int {
    if dest.is_null() || sq.is_null() {
        return -EINVAL;
    }

    let dest_ref = &mut *dest;
    let sq_ref = &*sq;

    if sq_ref.sq_port != QRTR_PORT_CTRL {
        dest_ref.pkt_type = QRTR_TYPE_DATA;
        dest_ref.node = sq_ref.sq_node;
        dest_ref.port = sq_ref.sq_port;
        dest_ref.data = buf;
        dest_ref.data_len = len;
        return 0;
    }

    if len < QRTR_CTRL_PKT_SIZE {
        return -EMSGSIZE;
    }
    if buf.is_null() {
        return -EINVAL;
    }

    let bytes = buf as *const u8;
    let cmd = u32::from_le_bytes(*(bytes as *const [u8; 4])) as i32;
    dest_ref.pkt_type = cmd;

    match cmd {
        QRTR_TYPE_NEW_SERVER | QRTR_TYPE_DEL_SERVER => {
            neon::decode_server_ctrl(bytes, dest_ref);
            0
        }
        QRTR_TYPE_DEL_CLIENT => {
            dest_ref.node = u32::from_le_bytes(*(bytes.add(4) as *const [u8; 4]));
            dest_ref.port = u32::from_le_bytes(*(bytes.add(8) as *const [u8; 4]));
            0
        }
        QRTR_TYPE_BYE => {
            dest_ref.node = u32::from_le_bytes(*(bytes.add(4) as *const [u8; 4]));
            0
        }
        _ => {
            dest_ref.pkt_type = 0;
            0
        }
    }
}
