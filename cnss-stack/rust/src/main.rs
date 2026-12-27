// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Full-Rust OSS replacement for Qualcomm cnss-daemon.
// Single-epoll event loop:
//   1. AF_QIPCRTR client for cnss_plat_ipc_qmi_svc (Service ID 0x042E v1):
//      coldboot caldata (wlfw_cal_%02d.bin) & QDSS file upload/download.
//   2. Pure-Rust Generic Netlink "cnss-genl" / "cnss-genl-grp" bounded FW/SSR dump writer.
//   3. NETLINK_ROUTE default-gateway IPv4/MAC monitor -> nl80211 vendor cmd.
//   4. Pure-Rust Generic Netlink "cld80211" / "svc_msgs" WLAN_SVC_RPS_ENABLE_IND (0x10A) sysfs writer.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_uint, CStr};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::mem;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::RawFd;

use yasvara_qrtr::log::Logger;
use yasvara_qrtr::qmi::{
    QmiHeader, QmiTlvIter, QmiWriter, QMI_CTL_IND, QMI_CTL_REQ, QMI_CTL_RESP,
};
use yasvara_qrtr::qrtr::{
    QrtrCtrlPkt, QrtrSocket, SockAddrQrtr, QRTR_NODE_BCAST, QRTR_PORT_CTRL, QRTR_TYPE_DEL_SERVER,
    QRTR_TYPE_NEW_LOOKUP, QRTR_TYPE_NEW_SERVER,
};
use yasvara_qrtr::sys::{
    self, EpollEvent, OwnedFd, AF_INET, AF_NETLINK, EAGAIN, EINTR, EPOLLIN, EPOLL_CLOEXEC,
    EPOLL_CTL_ADD, EWOULDBLOCK, NETLINK_GENERIC, NETLINK_ROUTE, SOCK_CLOEXEC, SOCK_NONBLOCK,
    SOCK_RAW, SOL_SOCKET, SO_RCVBUF,
};

static LOG: Logger = Logger::new("cnss-daemon");

// ---------------------------------------------------------------------------
// Protocol Constants
// ---------------------------------------------------------------------------

const CNSS_PLAT_SERVICE_ID: u32 = 0x042E;
const CNSS_PLAT_CLIENT_ID_DAEMON: i32 = 1;

const QMI_MSG_INIT_SETUP: u16 = 0x0001;
const QMI_MSG_FILE_DOWNLOAD_IND: u16 = 0x0002;
const QMI_MSG_FILE_DOWNLOAD: u16 = 0x0003;
const QMI_MSG_FILE_UPLOAD_IND: u16 = 0x0004;
const QMI_MSG_FILE_UPLOAD: u16 = 0x0005;
const QMI_MSG_REG_CLIENT: u16 = 0x0006;

const QMI_MAX_FILE_NAME_LEN: usize = 32;
const QMI_MAX_DATA_SIZE: usize = 61440;
const QMI_MAX_MSG_SIZE: usize = 65535;
const QMI_MAX_TRANSFER_FILE_SIZE: usize = 64 * 1024 * 1024;

// Netlink & Generic Netlink ABI constants
const SOL_NETLINK: c_int = 270;
const NETLINK_ADD_MEMBERSHIP: c_int = 1;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;
const NLA_TYPE_MASK: u16 = 0x3FFF;
const NLA_F_NESTED: u16 = 1 << 15;

// cnss-genl
const CNSS_GENL_FAMILY: &str = "cnss-genl";
const CNSS_GENL_MCAST_GROUP: &str = "cnss-genl-grp";
const CNSS_GENL_CMD_MSG: u8 = 1;
const CNSS_GENL_ATTR_MSG_FILE_NAME: u16 = 2;
const CNSS_GENL_ATTR_MSG_SEG_ID: u16 = 4;
const CNSS_GENL_ATTR_MSG_END: u16 = 5;
const CNSS_GENL_ATTR_MSG_DATA_LEN: u16 = 6;
const CNSS_GENL_ATTR_MSG_DATA: u16 = 7;

// nl80211 vendor GW_PARAM_CONFIG
const NL80211_CMD_VENDOR: u8 = 103;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_VENDOR_ID: u16 = 195;
const NL80211_ATTR_VENDOR_SUBCMD: u16 = 196;
const NL80211_ATTR_VENDOR_DATA: u16 = 197;
const QCA_NL80211_VENDOR_ID: u32 = 0x001374;
const QCA_SUBCMD_GW_PARAM_CONFIG: u32 = 102;
const GW_ATTR_MAC_ADDR: u16 = 1;
const GW_ATTR_IPV4_ADDR: u16 = 2;

// cld80211
const CLD80211_FAMILY: &str = "cld80211";
const CLD80211_MCAST_SVC_MSGS: &str = "svc_msgs";
const CLD80211_ATTR_VENDOR_DATA: u16 = 1;
const CLD80211_ATTR_DATA: u16 = 2;
const WLAN_SVC_RPS_ENABLE_IND: u16 = 0x010A;
const WLAN_SVC_MAX_RPS_QUEUES: usize = 6;
const IFNAMSIZ: usize = 16;

// RTNETLINK
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const RTM_GETNEIGH: u16 = 30;
const RTMGRP_LINK: u32 = 1;
const RTMGRP_NEIGH: u32 = 4;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const IFF_RUNNING: u32 = 0x40;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NUD_REACHABLE: u16 = 0x02;
const NUD_STALE: u16 = 0x04;
const NUD_FAILED: u16 = 0x20;
const NUD_PERMANENT: u16 = 0x80;

const WIFI_DATA_DIR: &str = "/data/vendor/wifi";
const WLAN_LOGS_DIR: &str = "/data/vendor/wlan_logs";

const DEFAULT_MAX_FILE_COUNT: u32 = 3;
const DEFAULT_MAX_FILE_SIZE_MB: u32 = 20;

const TAG_SIGNAL: u64 = 1;
const TAG_QRTR: u64 = 2;
const TAG_CNSS_GENL: u64 = 3;
const TAG_RTNETLINK: u64 = 4;
const TAG_CLD80211: u64 = 5;

extern "C" {
    fn if_indextoname(ifindex: c_uint, ifname: *mut c_char) -> *mut c_char;
    fn daemon(nochdir: c_int, noclose: c_int) -> c_int;
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NlMsgHdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct GenlMsgHdr {
    cmd: u8,
    version: u8,
    reserved: u16,
}

// ---------------------------------------------------------------------------
// Safe Validation & Atomic File Helpers
// ---------------------------------------------------------------------------

fn is_safe_filename(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 || name == "." || name == ".." || name.contains("..") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_safe_ifname(name: &str) -> bool {
    if name.is_empty() || name.len() >= IFNAMSIZ {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn resolve_ipc_path(fname: &str) -> String {
    if fname == "qdss_trace.bin" || fname.starts_with("pcss_") || fname.starts_with("fw_") {
        format!("{}/{}", WLAN_LOGS_DIR, fname)
    } else {
        format!("{}/{}", WIFI_DATA_DIR, fname)
    }
}

fn read_file_bounded(path: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let meta = fs::metadata(path).ok()?;
    let len = usize::try_from(meta.len()).ok()?;
    if len == 0 || len > max_bytes {
        return None;
    }
    let data = fs::read(path).ok()?;
    if data.is_empty() || data.len() > max_bytes {
        None
    } else {
        Some(data)
    }
}

fn write_file_atomic(path: &str, data: &[u8]) -> bool {
    let tmp = format!("{}.tmp", path);
    let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o660)
        .open(&tmp)
    else {
        return false;
    };
    if f.write_all(data).is_err() || f.sync_data().is_err() {
        let _ = fs::remove_file(&tmp);
        return false;
    }
    drop(f);
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// Pure-Rust Netlink / Generic Netlink Codec (zero libnl dependency)
// ---------------------------------------------------------------------------

#[inline]
const fn nl_align(n: usize) -> usize {
    (n + 3) & !3
}

struct NlaIter<'a> {
    rem: &'a [u8],
}

impl<'a> NlaIter<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { rem: buf }
    }
}

impl<'a> Iterator for NlaIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.rem.len() < 4 {
            self.rem = &[];
            return None;
        }
        let nla_len = u16::from_ne_bytes([self.rem[0], self.rem[1]]) as usize;
        let nla_type = u16::from_ne_bytes([self.rem[2], self.rem[3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || nla_len > self.rem.len() {
            self.rem = &[];
            return None;
        }
        let val = &self.rem[4..nla_len];
        let step = nl_align(nla_len).min(self.rem.len());
        self.rem = &self.rem[step..];
        Some((nla_type, val))
    }
}

fn nla_put(buf: &mut Vec<u8>, attr_type: u16, data: &[u8]) {
    let total = 4 + data.len();
    buf.extend_from_slice(&(total as u16).to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(data);
    let pad = nl_align(total) - total;
    for _ in 0..pad {
        buf.push(0);
    }
}

fn nla_put_str(buf: &mut Vec<u8>, attr_type: u16, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    nla_put(buf, attr_type, &bytes);
}

fn nla_put_u32(buf: &mut Vec<u8>, attr_type: u16, v: u32) {
    nla_put(buf, attr_type, &v.to_ne_bytes());
}

fn open_netlink_socket(proto: c_int, groups: u32, nonblock: bool) -> Option<OwnedFd> {
    let mut flags = SOCK_RAW | SOCK_CLOEXEC;
    if nonblock {
        flags |= SOCK_NONBLOCK;
    }
    let raw = unsafe { sys::socket(AF_NETLINK, flags, proto) };
    let fd = OwnedFd::from_raw(raw)?;
    let rcvbuf: c_int = 256 * 1024;
    unsafe {
        let _ = sys::setsockopt(
            fd.as_raw(),
            SOL_SOCKET,
            SO_RCVBUF,
            (&rcvbuf as *const c_int).cast(),
            mem::size_of::<c_int>() as u32,
        );
    }
    let sa = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: groups,
    };
    let rc = unsafe {
        sys::bind(
            fd.as_raw(),
            (&sa as *const SockAddrNl).cast(),
            mem::size_of::<SockAddrNl>() as u32,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(fd)
}

/// Resolves a Linux Generic Netlink family ID and optional multicast group ID.
fn resolve_genl_family(family_name: &str, mcast_group: Option<&str>) -> Option<(u16, Option<u32>)> {
    let fd = open_netlink_socket(NETLINK_GENERIC, 0, false)?;
    let tv = sys::TimeVal {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        let _ = sys::setsockopt(
            fd.as_raw(),
            SOL_SOCKET,
            sys::SO_RCVTIMEO,
            (&tv as *const sys::TimeVal).cast(),
            mem::size_of::<sys::TimeVal>() as u32,
        );
    }

    let mut msg = Vec::with_capacity(64);
    msg.resize(mem::size_of::<NlMsgHdr>() + mem::size_of::<GenlMsgHdr>(), 0);
    nla_put_str(&mut msg, CTRL_ATTR_FAMILY_NAME, family_name);

    let total_len = msg.len() as u32;
    let nlh = NlMsgHdr {
        nlmsg_len: total_len,
        nlmsg_type: GENL_ID_CTRL,
        nlmsg_flags: NLM_F_REQUEST,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
    };
    let gnlh = GenlMsgHdr {
        cmd: CTRL_CMD_GETFAMILY,
        version: 1,
        reserved: 0,
    };
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&nlh as *const NlMsgHdr).cast::<u8>(),
            msg.as_mut_ptr(),
            mem::size_of::<NlMsgHdr>(),
        );
        std::ptr::copy_nonoverlapping(
            (&gnlh as *const GenlMsgHdr).cast::<u8>(),
            msg.as_mut_ptr().add(mem::size_of::<NlMsgHdr>()),
            mem::size_of::<GenlMsgHdr>(),
        );
    }

    let dst = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    let sent = unsafe {
        sys::sendto(
            fd.as_raw(),
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&dst as *const SockAddrNl).cast(),
            mem::size_of::<SockAddrNl>() as u32,
        )
    };
    if sent < 0 {
        return None;
    }

    let mut rx = vec![0u8; 4096];
    let n = unsafe { sys::recv(fd.as_raw(), rx.as_mut_ptr().cast(), rx.len(), 0) };
    if n < (mem::size_of::<NlMsgHdr>() + mem::size_of::<GenlMsgHdr>()) as isize {
        return None;
    }
    let rx = &rx[..n as usize];
    let msg_type = u16::from_ne_bytes([rx[4], rx[5]]);
    if msg_type == NLMSG_ERROR {
        return None;
    }

    let attr_start = mem::size_of::<NlMsgHdr>() + mem::size_of::<GenlMsgHdr>();
    let mut fam_id: Option<u16> = None;
    let mut grp_id: Option<u32> = None;

    for (ty, val) in NlaIter::new(&rx[attr_start..]) {
        if ty == CTRL_ATTR_FAMILY_ID && val.len() >= 2 {
            fam_id = Some(u16::from_ne_bytes([val[0], val[1]]));
        } else if ty == CTRL_ATTR_MCAST_GROUPS {
            if let Some(target_grp) = mcast_group {
                for (_, entry) in NlaIter::new(val) {
                    let mut gname: Option<&str> = None;
                    let mut gid: Option<u32> = None;
                    for (gt, gv) in NlaIter::new(entry) {
                        if gt == CTRL_ATTR_MCAST_GRP_NAME {
                            let nul = gv.iter().position(|&b| b == 0).unwrap_or(gv.len());
                            gname = std::str::from_utf8(&gv[..nul]).ok();
                        } else if gt == CTRL_ATTR_MCAST_GRP_ID && gv.len() >= 4 {
                            gid = Some(u32::from_ne_bytes([gv[0], gv[1], gv[2], gv[3]]));
                        }
                    }
                    if gname == Some(target_grp) {
                        grp_id = gid;
                    }
                }
            }
        }
    }

    Some((fam_id?, grp_id))
}

fn open_genl_mcast(family: &str, group: &str) -> Option<(OwnedFd, u16)> {
    let (fam_id, grp_opt) = resolve_genl_family(family, Some(group))?;
    let grp_id = grp_opt?;
    let fd = open_netlink_socket(NETLINK_GENERIC, 0, true)?;
    let grp_c = grp_id as c_int;
    let rc = unsafe {
        sys::setsockopt(
            fd.as_raw(),
            SOL_NETLINK,
            NETLINK_ADD_MEMBERSHIP,
            (&grp_c as *const c_int).cast(),
            mem::size_of::<c_int>() as u32,
        )
    };
    if rc != 0 {
        return None;
    }
    Some((fd, fam_id))
}

// ---------------------------------------------------------------------------
// Subsystem 1: AF_QIPCRTR Client for cnss_plat_ipc_qmi_svc (0x042E)
// ---------------------------------------------------------------------------

struct DownloadSession {
    active: bool,
    file_id: u32,
    seg_index: u32,
    #[allow(dead_code)]
    file_name: String,
    data: Vec<u8>,
}

impl Default for DownloadSession {
    fn default() -> Self {
        Self {
            active: false,
            file_id: 0,
            seg_index: 0,
            file_name: String::new(),
            data: Vec::new(),
        }
    }
}

struct UploadSession {
    active: bool,
    file_id: u32,
    next_seg_index: u32,
    file_name: String,
    data: Vec<u8>,
}

impl Default for UploadSession {
    fn default() -> Self {
        Self {
            active: false,
            file_id: 0,
            next_seg_index: 0,
            file_name: String::new(),
            data: Vec::new(),
        }
    }
}

struct PlatIpcQmiClient {
    sock: QrtrSocket,
    server: Option<SockAddrQrtr>,
    txn_id: u16,
    dl: DownloadSession,
    ul: UploadSession,
    rx_buf: Vec<u8>,
    tx_buf: Vec<u8>,
}

impl PlatIpcQmiClient {
    fn init() -> Option<Self> {
        let sock = QrtrSocket::open(true).ok()?;
        sock.set_rcvbuf(256 * 1024);
        let pkt = QrtrCtrlPkt::server(QRTR_TYPE_NEW_LOOKUP, CNSS_PLAT_SERVICE_ID, 0, 0, 0);
        if sock
            .send_to(QRTR_NODE_BCAST, QRTR_PORT_CTRL, &pkt.to_le_bytes(), false)
            .is_err()
        {
            return None;
        }
        LOG.info("QRTR lookup registered for cnss_plat_ipc_qmi_svc (0x042e v1)");
        Some(Self {
            sock,
            server: None,
            txn_id: 0,
            dl: DownloadSession::default(),
            ul: UploadSession::default(),
            rx_buf: vec![0u8; QMI_MAX_MSG_SIZE + 64],
            tx_buf: vec![0u8; QMI_MAX_MSG_SIZE + 64],
        })
    }

    fn fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }

    fn next_txn(&mut self) -> u16 {
        self.txn_id = self.txn_id.wrapping_add(1);
        if self.txn_id == 0 {
            self.txn_id = 1;
        }
        self.txn_id
    }

    fn send_qmi(&self, len: usize) -> bool {
        let Some(srv) = self.server else {
            return false;
        };
        self.sock
            .send_to(srv.sq_node, srv.sq_port, &self.tx_buf[..len], false)
            .is_ok()
    }

    fn scan_caldata_bitmask() -> u32 {
        let mut mask = 0u32;
        for idx in 0..32u32 {
            let path = format!("{}/wlfw_cal_{:02}.bin", WIFI_DATA_DIR, idx);
            if let Some(data) = read_file_bounded(&path, QMI_MAX_TRANSFER_FILE_SIZE) {
                let _crc = sys::crc32c(0, &data);
                mask |= 1u32 << idx;
            }
        }
        mask
    }

    fn send_reg_client_req(&mut self) {
        let txn = self.next_txn();
        let Some(mut w) = QmiWriter::new(&mut self.tx_buf, QMI_CTL_REQ, txn, QMI_MSG_REG_CLIENT)
        else {
            return;
        };
        w.put_tlv(0x10, &CNSS_PLAT_CLIENT_ID_DAEMON.to_le_bytes());
        let len = w.finish();
        if self.send_qmi(len) {
            LOG.info("Sent CNSS_PLAT_IPC_QMI_REG_CLIENT_REQ");
        }
    }

    fn send_init_setup_req(&mut self) {
        let hw_trc: u8 = sys::get_property("persist.vendor.cnss-daemon.hw_trc_disable_override")
            .map(|v| if v == "1" || v == "true" { 1 } else { 0 })
            .unwrap_or(0);
        let cal_mask = Self::scan_caldata_bitmask();
        let txn = self.next_txn();
        let Some(mut w) = QmiWriter::new(&mut self.tx_buf, QMI_CTL_REQ, txn, QMI_MSG_INIT_SETUP)
        else {
            return;
        };
        w.put_u8(0x01, 0);
        w.put_u8(0x02, hw_trc);
        w.put_u32(0x03, cal_mask);
        let len = w.finish();
        if self.send_qmi(len) {
            LOG.info(&format!(
                "Sent CNSS_PLAT_IPC_QMI_INIT_SETUP_REQ (hw_trc={} cal_mask=0x{:08x})",
                hw_trc, cal_mask
            ));
        }
    }

    fn handle_ctrl_pkt(&mut self, pkt: &[u8]) {
        let Some(ctrl) = QrtrCtrlPkt::from_le_bytes(pkt) else {
            return;
        };
        if ctrl.cmd == QRTR_TYPE_NEW_SERVER && ctrl.arg0 == CNSS_PLAT_SERVICE_ID {
            self.server = Some(SockAddrQrtr::new(ctrl.arg2, ctrl.arg3));
            LOG.info(&format!(
                "CNSS Platform QMI service connected (node={} port={})",
                ctrl.arg2, ctrl.arg3
            ));
            self.send_reg_client_req();
            self.send_init_setup_req();
        } else if ctrl.cmd == QRTR_TYPE_DEL_SERVER && ctrl.arg0 == CNSS_PLAT_SERVICE_ID {
            LOG.warn("CNSS Platform QMI service disconnected");
            self.server = None;
            self.dl = DownloadSession::default();
            self.ul = UploadSession::default();
        }
    }

    fn send_next_download_segment(&mut self) {
        if !self.dl.active {
            return;
        }
        let offset = (self.dl.seg_index as usize).saturating_mul(QMI_MAX_DATA_SIZE);
        if offset >= self.dl.data.len() {
            self.dl.active = false;
            return;
        }
        let rem = self.dl.data.len() - offset;
        let chunk = rem.min(QMI_MAX_DATA_SIZE) as u16;
        let end_flag: u8 = if offset + (chunk as usize) >= self.dl.data.len() {
            1
        } else {
            0
        };

        let mut blob = Vec::with_capacity(2 + chunk as usize);
        blob.extend_from_slice(&chunk.to_le_bytes());
        blob.extend_from_slice(&self.dl.data[offset..offset + chunk as usize]);

        let txn = self.next_txn();
        let file_id = self.dl.file_id;
        let file_size = self.dl.data.len() as u32;
        let seg_index = self.dl.seg_index;

        let Some(mut w) =
            QmiWriter::new(&mut self.tx_buf, QMI_CTL_REQ, txn, QMI_MSG_FILE_DOWNLOAD)
        else {
            self.dl.active = false;
            return;
        };
        if !w.put_u32(0x01, file_id)
            || !w.put_u32(0x02, file_size)
            || !w.put_u8(0x03, end_flag)
            || !w.put_u32(0x04, seg_index)
            || !w.put_tlv(0x05, &blob)
        {
            self.dl.active = false;
            return;
        }
        let len = w.finish();
        if !self.send_qmi(len) {
            self.dl.active = false;
            return;
        }
        if end_flag != 0 {
            self.dl.active = false;
        } else {
            self.dl.seg_index += 1;
        }
    }

    fn send_file_upload_req(&mut self) {
        if !self.ul.active {
            return;
        }
        let txn = self.next_txn();
        let file_id = self.ul.file_id;
        let seg = self.ul.next_seg_index;
        let Some(mut w) = QmiWriter::new(&mut self.tx_buf, QMI_CTL_REQ, txn, QMI_MSG_FILE_UPLOAD)
        else {
            self.ul.active = false;
            return;
        };
        w.put_u32(0x01, file_id);
        w.put_u32(0x02, seg);
        let len = w.finish();
        if !self.send_qmi(len) {
            self.ul.active = false;
        }
    }

    fn handle_qmi_pkt(&mut self, pkt: &[u8]) {
        let Some((hdr, payload)) = QmiHeader::decode(pkt) else {
            return;
        };
        if hdr.ctl_flag == QMI_CTL_IND {
            match hdr.msg_id {
                QMI_MSG_FILE_DOWNLOAD_IND => {
                    let mut fname = String::new();
                    let mut file_id = None;
                    for (t, v) in QmiTlvIter::new(payload) {
                        if t == 0x01 && !v.is_empty() {
                            let lim = v.len().min(QMI_MAX_FILE_NAME_LEN);
                            let nul = v[..lim].iter().position(|&b| b == 0).unwrap_or(lim);
                            if let Ok(s) = std::str::from_utf8(&v[..nul]) {
                                fname = s.to_owned();
                            }
                        } else if t == 0x02 && v.len() == 4 {
                            file_id = Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
                        }
                    }
                    let Some(fid) = file_id else { return };
                    if !is_safe_filename(&fname) {
                        LOG.error(&format!("Rejected unsafe FILE_DOWNLOAD_IND name: {}", fname));
                        return;
                    }
                    let path = resolve_ipc_path(&fname);
                    let Some(data) = read_file_bounded(&path, QMI_MAX_TRANSFER_FILE_SIZE) else {
                        LOG.warn(&format!("IPC file not readable: {}", path));
                        return;
                    };
                    let crc = sys::crc32c(0, &data);
                    LOG.info(&format!(
                        "Starting QMI download {} (file_id={} size={} crc32c=0x{:08x})",
                        path,
                        fid,
                        data.len(),
                        crc
                    ));
                    self.dl = DownloadSession {
                        active: true,
                        file_id: fid,
                        seg_index: 0,
                        file_name: fname,
                        data,
                    };
                    self.send_next_download_segment();
                }
                QMI_MSG_FILE_UPLOAD_IND => {
                    let mut fname = String::new();
                    let mut file_id = None;
                    let mut file_size = 0u32;
                    for (t, v) in QmiTlvIter::new(payload) {
                        if t == 0x01 && !v.is_empty() {
                            let lim = v.len().min(QMI_MAX_FILE_NAME_LEN);
                            let nul = v[..lim].iter().position(|&b| b == 0).unwrap_or(lim);
                            if let Ok(s) = std::str::from_utf8(&v[..nul]) {
                                fname = s.to_owned();
                            }
                        } else if t == 0x02 && v.len() == 4 {
                            file_id = Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
                        } else if t == 0x03 && v.len() == 4 {
                            file_size = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
                        }
                    }
                    let Some(fid) = file_id else { return };
                    if !is_safe_filename(&fname)
                        || file_size == 0
                        || (file_size as usize) > QMI_MAX_TRANSFER_FILE_SIZE
                    {
                        LOG.error(&format!(
                            "Invalid FILE_UPLOAD_IND (name={} size={})",
                            fname, file_size
                        ));
                        return;
                    }
                    self.ul = UploadSession {
                        active: true,
                        file_id: fid,
                        next_seg_index: 0,
                        file_name: fname,
                        data: Vec::with_capacity(file_size as usize),
                    };
                    self.send_file_upload_req();
                }
                _ => {}
            }
        } else if hdr.ctl_flag == QMI_CTL_RESP {
            match hdr.msg_id {
                QMI_MSG_FILE_DOWNLOAD => {
                    let mut result = 1u16;
                    let mut file_id = 0u32;
                    for (t, v) in QmiTlvIter::new(payload) {
                        if t == 0x02 && v.len() >= 4 {
                            result = u16::from_le_bytes([v[0], v[1]]);
                        } else if t == 0x03 && v.len() == 4 {
                            file_id = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
                        }
                    }
                    if result != 0 {
                        self.dl.active = false;
                    } else if self.dl.active && file_id == self.dl.file_id {
                        self.send_next_download_segment();
                    }
                }
                QMI_MSG_FILE_UPLOAD => {
                    if !self.ul.active {
                        return;
                    }
                    let mut result = 0u16;
                    let mut file_id = 0u32;
                    let mut end_flag = 0u8;
                    let mut seg_idx = 0u32;
                    let mut seg_slice: &[u8] = &[];
                    for (t, v) in QmiTlvIter::new(payload) {
                        if t == 0x02 && v.len() >= 4 {
                            result = u16::from_le_bytes([v[0], v[1]]);
                        } else if t == 0x03 && v.len() == 4 {
                            file_id = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
                        } else if t == 0x04 && !v.is_empty() {
                            end_flag = v[0];
                        } else if t == 0x05 && v.len() == 4 {
                            seg_idx = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
                        } else if t == 0x06 && v.len() >= 2 {
                            let declared = u16::from_le_bytes([v[0], v[1]]) as usize;
                            if 2 + declared <= v.len() && declared <= QMI_MAX_DATA_SIZE {
                                seg_slice = &v[2..2 + declared];
                            }
                        }
                    }
                    if result != 0
                        || file_id != self.ul.file_id
                        || seg_idx != self.ul.next_seg_index
                    {
                        self.ul.active = false;
                        return;
                    }
                    if self.ul.data.len().saturating_add(seg_slice.len())
                        > QMI_MAX_TRANSFER_FILE_SIZE
                    {
                        self.ul.active = false;
                        return;
                    }
                    self.ul.data.extend_from_slice(seg_slice);
                    if end_flag != 0 {
                        let out_path = resolve_ipc_path(&self.ul.file_name);
                        let _ = fs::create_dir_all(WIFI_DATA_DIR);
                        let _ = fs::create_dir_all(WLAN_LOGS_DIR);
                        let crc = sys::crc32c(0, &self.ul.data);
                        if write_file_atomic(&out_path, &self.ul.data) {
                            LOG.info(&format!(
                                "Saved uploaded {} ({} bytes, crc32c=0x{:08x})",
                                out_path,
                                self.ul.data.len(),
                                crc
                            ));
                        }
                        self.ul = UploadSession::default();
                    } else {
                        self.ul.next_seg_index += 1;
                        self.send_file_upload_req();
                    }
                }
                _ => {}
            }
        }
    }

    fn on_readable(&mut self) {
        loop {
            match self.sock.recv_from(&mut self.rx_buf, true) {
                Ok((len, from)) if len > 0 => {
                    let pkt = self.rx_buf[..len].to_vec();
                    if from.sq_port == QRTR_PORT_CTRL {
                        self.handle_ctrl_pkt(&pkt);
                    } else {
                        self.handle_qmi_pkt(&pkt);
                    }
                }
                Ok(_) => continue,
                Err(e) if e == EAGAIN || e == EWOULDBLOCK || e == EINTR => break,
                Err(_) => break,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Subsystem 2: cnss-genl Bounded FW/SSR Dump Writer
// ---------------------------------------------------------------------------

struct ActiveDump {
    file: Option<File>,
    path: String,
    bytes_written: usize,
}

struct CnssGenlDumpWriter {
    fd: OwnedFd,
    max_file_count: u32,
    max_file_bytes: usize,
    ring_idx: HashMap<String, u32>,
    dumps: HashMap<String, ActiveDump>,
    rx_buf: Vec<u8>,
}

impl CnssGenlDumpWriter {
    fn init(max_file_count: u32, max_file_size_mb: u32) -> Option<Self> {
        let (fd, fam_id) = open_genl_mcast(CNSS_GENL_FAMILY, CNSS_GENL_MCAST_GROUP)?;
        let count = max_file_count.max(1);
        let max_bytes = (max_file_size_mb.max(1) as usize) * 1024 * 1024;
        LOG.info(&format!(
            "cnss-genl attached (family={} max_files={} max_mb={})",
            fam_id, count, max_file_size_mb
        ));
        Some(Self {
            fd,
            max_file_count: count,
            max_file_bytes: max_bytes,
            ring_idx: HashMap::new(),
            dumps: HashMap::new(),
            rx_buf: vec![0u8; 32768],
        })
    }

    fn fd(&self) -> RawFd {
        self.fd.as_raw()
    }

    fn make_rotated_path(&mut self, raw_name: &str) -> String {
        let entry = self.ring_idx.entry(raw_name.to_owned()).or_insert(0);
        let cur = *entry % self.max_file_count;
        *entry = (cur + 1) % self.max_file_count;
        if let Some(dot) = raw_name.rfind('.') {
            if dot > 0 && dot + 1 < raw_name.len() {
                return format!(
                    "{}/{}_{:03}.{}",
                    WLAN_LOGS_DIR,
                    &raw_name[..dot],
                    cur,
                    &raw_name[dot + 1..]
                );
            }
        }
        format!("{}/{}_{:03}", WLAN_LOGS_DIR, raw_name, cur)
    }

    fn handle_genl_msg(&mut self, buf: &[u8]) {
        let hdr_len = mem::size_of::<NlMsgHdr>() + mem::size_of::<GenlMsgHdr>();
        if buf.len() < hdr_len {
            return;
        }
        let cmd = buf[mem::size_of::<NlMsgHdr>()];
        if cmd != CNSS_GENL_CMD_MSG {
            return;
        }

        let mut fname = "default".to_owned();
        let mut seg_id = 0u32;
        let mut end_flag = 1u8;
        let mut declared_len: Option<usize> = None;
        let mut data_slice: Option<&[u8]> = None;

        for (ty, val) in NlaIter::new(&buf[hdr_len..]) {
            match ty {
                CNSS_GENL_ATTR_MSG_FILE_NAME => {
                    let nul = val.iter().position(|&b| b == 0).unwrap_or(val.len());
                    if let Ok(s) = std::str::from_utf8(&val[..nul]) {
                        if is_safe_filename(s) {
                            fname = s.to_owned();
                        }
                    }
                }
                CNSS_GENL_ATTR_MSG_SEG_ID if val.len() >= 4 => {
                    seg_id = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                CNSS_GENL_ATTR_MSG_END if !val.is_empty() => {
                    end_flag = val[0];
                }
                CNSS_GENL_ATTR_MSG_DATA_LEN if val.len() >= 4 => {
                    declared_len =
                        Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]) as usize);
                }
                CNSS_GENL_ATTR_MSG_DATA => {
                    data_slice = Some(val);
                }
                _ => {}
            }
        }

        let Some(mut data) = data_slice else { return };
        if let Some(decl) = declared_len {
            data = &data[..data.len().min(decl)];
        }

        let need_open = seg_id == 0
            || self
                .dumps
                .get(&fname)
                .map(|d| d.file.is_none())
                .unwrap_or(true);
        if need_open {
            let _ = fs::create_dir_all(WLAN_LOGS_DIR);
            let path = self.make_rotated_path(&fname);
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o660)
                .open(&path)
                .ok();
            self.dumps.insert(
                fname.clone(),
                ActiveDump {
                    file,
                    path,
                    bytes_written: 0,
                },
            );
        }

        if let Some(active) = self.dumps.get_mut(&fname) {
            if let Some(ref mut f) = active.file {
                if active.bytes_written < self.max_file_bytes && !data.is_empty() {
                    let avail = self.max_file_bytes - active.bytes_written;
                    let to_write = data.len().min(avail);
                    if f.write_all(&data[..to_write]).is_ok() {
                        active.bytes_written += to_write;
                    }
                }
            }
            if end_flag != 0 {
                LOG.info(&format!(
                    "cnss-genl: completed dump {} ({} bytes)",
                    active.path, active.bytes_written
                ));
                active.file = None;
            }
        }
    }

    fn on_readable(&mut self) {
        loop {
            let n = unsafe {
                sys::recv(
                    self.fd.as_raw(),
                    self.rx_buf.as_mut_ptr().cast(),
                    self.rx_buf.len(),
                    0,
                )
            };
            if n <= 0 {
                break;
            }
            let pkt = self.rx_buf[..n as usize].to_vec();
            self.handle_genl_msg(&pkt);
        }
    }
}

// ---------------------------------------------------------------------------
// Subsystem 3: NETLINK_ROUTE Default-Gateway Monitor -> nl80211 Vendor Cmd
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct GwState {
    ifindex: i32,
    ipv4_be: u32,
    mac: [u8; 6],
    has_route: bool,
    has_mac: bool,
}

struct GatewayMonitor {
    rt_fd: OwnedFd,
    nl80211_fd: Option<OwnedFd>,
    nl80211_id: Option<u16>,
    rt_seq: u32,
    gw: GwState,
    last_sent: GwState,
    neigh_cache: HashMap<u32, [u8; 6]>,
    rx_buf: Vec<u8>,
}

impl GatewayMonitor {
    fn init() -> Option<Self> {
        let rt_fd = open_netlink_socket(
            NETLINK_ROUTE,
            RTMGRP_IPV4_ROUTE | RTMGRP_NEIGH | RTMGRP_LINK,
            true,
        )?;
        let nl80211_id = resolve_genl_family("nl80211", None).map(|(id, _)| id);
        let nl80211_fd = open_netlink_socket(NETLINK_GENERIC, 0, true);

        let mut mon = Self {
            rt_fd,
            nl80211_fd,
            nl80211_id,
            rt_seq: 0,
            gw: GwState::default(),
            last_sent: GwState::default(),
            neigh_cache: HashMap::new(),
            rx_buf: vec![0u8; 16384],
        };
        mon.send_rt_dump(RTM_GETROUTE);
        mon.send_rt_dump(RTM_GETNEIGH);
        LOG.info(&format!(
            "NETLINK_ROUTE gateway monitor initialized (nl80211={:?})",
            mon.nl80211_id
        ));
        Some(mon)
    }

    fn fd(&self) -> RawFd {
        self.rt_fd.as_raw()
    }

    fn send_rt_dump(&mut self, msg_type: u16) {
        #[repr(C)]
        struct RtDumpReq {
            nlh: NlMsgHdr,
            rtgen_family: u8,
            _pad: [u8; 3],
        }
        self.rt_seq = self.rt_seq.wrapping_add(1);
        let req = RtDumpReq {
            nlh: NlMsgHdr {
                nlmsg_len: mem::size_of::<RtDumpReq>() as u32,
                nlmsg_type: msg_type,
                nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
                nlmsg_seq: self.rt_seq,
                nlmsg_pid: 0,
            },
            rtgen_family: AF_INET as u8,
            _pad: [0; 3],
        };
        unsafe {
            let _ = sys::send(
                self.rt_fd.as_raw(),
                (&req as *const RtDumpReq).cast(),
                mem::size_of::<RtDumpReq>(),
                0,
            );
        }
    }

    fn is_wlan_ifindex(ifindex: i32) -> bool {
        if ifindex <= 0 {
            return false;
        }
        let mut buf = [0u8; IFNAMSIZ];
        let p = unsafe { if_indextoname(ifindex as c_uint, buf.as_mut_ptr().cast()) };
        if p.is_null() {
            return false;
        }
        let Ok(name) = unsafe { CStr::from_ptr(p) }.to_str() else {
            return false;
        };
        name.starts_with("wlan") || name.starts_with("p2p")
    }

    fn maybe_push_gateway_update(&mut self) {
        if !self.gw.has_route || !self.gw.has_mac || self.gw == self.last_sent {
            return;
        }
        if self.nl80211_id.is_none() {
            self.nl80211_id = resolve_genl_family("nl80211", None).map(|(id, _)| id);
        }
        let (Some(fam_id), Some(ref fd)) = (self.nl80211_id, &self.nl80211_fd) else {
            return;
        };

        let mut vdata = Vec::with_capacity(32);
        nla_put(&mut vdata, GW_ATTR_MAC_ADDR, &self.gw.mac);
        nla_put(&mut vdata, GW_ATTR_IPV4_ADDR, &self.gw.ipv4_be.to_ne_bytes());

        let mut msg = Vec::with_capacity(128);
        msg.resize(mem::size_of::<NlMsgHdr>() + mem::size_of::<GenlMsgHdr>(), 0);
        nla_put_u32(&mut msg, NL80211_ATTR_IFINDEX, self.gw.ifindex as u32);
        nla_put_u32(&mut msg, NL80211_ATTR_VENDOR_ID, QCA_NL80211_VENDOR_ID);
        nla_put_u32(
            &mut msg,
            NL80211_ATTR_VENDOR_SUBCMD,
            QCA_SUBCMD_GW_PARAM_CONFIG,
        );
        nla_put(
            &mut msg,
            NL80211_ATTR_VENDOR_DATA | NLA_F_NESTED,
            &vdata,
        );

        let nlh = NlMsgHdr {
            nlmsg_len: msg.len() as u32,
            nlmsg_type: fam_id,
            nlmsg_flags: NLM_F_REQUEST,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        };
        let gnlh = GenlMsgHdr {
            cmd: NL80211_CMD_VENDOR,
            version: 0,
            reserved: 0,
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&nlh as *const NlMsgHdr).cast::<u8>(),
                msg.as_mut_ptr(),
                mem::size_of::<NlMsgHdr>(),
            );
            std::ptr::copy_nonoverlapping(
                (&gnlh as *const GenlMsgHdr).cast::<u8>(),
                msg.as_mut_ptr().add(mem::size_of::<NlMsgHdr>()),
                mem::size_of::<GenlMsgHdr>(),
            );
        }

        let dst = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let rc = unsafe {
            sys::sendto(
                fd.as_raw(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&dst as *const SockAddrNl).cast(),
                mem::size_of::<SockAddrNl>() as u32,
            )
        };
        // Drain any non-blocking kernel netlink error/ack replies so the socket RX queue
        // never accumulates unread messages over long uptime.
        let mut drain_buf = [0u8; 256];
        loop {
            let drained = unsafe {
                sys::recv(
                    fd.as_raw(),
                    drain_buf.as_mut_ptr().cast(),
                    drain_buf.len(),
                    0,
                )
            };
            if drained <= 0 {
                break;
            }
        }
        if rc >= 0 {
            self.last_sent = self.gw;
            LOG.info(&format!(
                "Updated nl80211 gateway params (ifindex={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
                self.gw.ifindex,
                self.gw.mac[0], self.gw.mac[1], self.gw.mac[2],
                self.gw.mac[3], self.gw.mac[4], self.gw.mac[5],
            ));
        }
    }

    fn parse_rtnetlink(&mut self, buf: &[u8]) {
        self.parse_rtnetlink_with(buf, Self::is_wlan_ifindex);
    }

    fn parse_rtnetlink_with<F: Fn(i32) -> bool>(&mut self, buf: &[u8], is_wlan: F) {
        let mut off = 0usize;
        while off + mem::size_of::<NlMsgHdr>() <= buf.len() {
            let nlmsg_len =
                u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            if nlmsg_len < mem::size_of::<NlMsgHdr>() || off + nlmsg_len > buf.len() {
                break;
            }
            if nlmsg_type == NLMSG_DONE || nlmsg_type == NLMSG_ERROR {
                break;
            }
            let body = &buf[off + mem::size_of::<NlMsgHdr>()..off + nlmsg_len];
            if (nlmsg_type == RTM_NEWLINK || nlmsg_type == RTM_DELLINK) && body.len() >= 16 {
                let ifindex = i32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
                let ifi_flags = u32::from_ne_bytes([body[8], body[9], body[10], body[11]]);
                if self.gw.has_route && self.gw.ifindex == ifindex {
                    if nlmsg_type == RTM_DELLINK {
                        self.gw = GwState::default();
                        self.last_sent = GwState::default();
                    } else if (ifi_flags & IFF_RUNNING) == 0 {
                        // Carrier dropped (disconnect / roam / NUD flap): force re-push once
                        // the link comes back up even if the gateway IP/MAC did not change.
                        self.last_sent = GwState::default();
                    } else {
                        self.maybe_push_gateway_update();
                    }
                }
            } else if (nlmsg_type == RTM_NEWROUTE || nlmsg_type == RTM_DELROUTE) && body.len() >= 12 {
                let family = body[0] as c_int;
                let dst_len = body[1];
                if family == AF_INET && dst_len == 0 {
                    let mut oif = 0i32;
                    let mut gw_ip = None;
                    for (t, v) in NlaIter::new(&body[12..]) {
                        if t == RTA_OIF && v.len() >= 4 {
                            oif = i32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
                        } else if t == RTA_GATEWAY && v.len() >= 4 {
                            gw_ip = Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
                        }
                    }
                    if let Some(ip) = gw_ip {
                        if is_wlan(oif) {
                            if nlmsg_type == RTM_DELROUTE {
                                if self.gw.has_route
                                    && self.gw.ifindex == oif
                                    && self.gw.ipv4_be == ip
                                {
                                    self.gw = GwState::default();
                                    self.last_sent = GwState::default();
                                }
                            } else if !self.gw.has_route
                                || self.gw.ifindex != oif
                                || self.gw.ipv4_be != ip
                            {
                                self.gw.ifindex = oif;
                                self.gw.ipv4_be = ip;
                                self.gw.has_route = true;
                                if let Some(&mac) = self.neigh_cache.get(&ip) {
                                    self.gw.mac = mac;
                                    self.gw.has_mac = true;
                                    self.maybe_push_gateway_update();
                                } else {
                                    self.gw.has_mac = false;
                                    self.send_rt_dump(RTM_GETNEIGH);
                                }
                            }
                        }
                    }
                }
            } else if (nlmsg_type == RTM_NEWNEIGH || nlmsg_type == RTM_DELNEIGH) && body.len() >= 12 {
                let family = body[0] as c_int;
                let ifindex = i32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
                let state = u16::from_ne_bytes([body[8], body[9]]);
                if family == AF_INET {
                    let mut dst_ip = None;
                    let mut mac = None;
                    for (t, v) in NlaIter::new(&body[12..]) {
                        if t == NDA_DST && v.len() >= 4 {
                            dst_ip = Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
                        } else if t == NDA_LLADDR && v.len() >= 6 {
                            let mut m = [0u8; 6];
                            m.copy_from_slice(&v[..6]);
                            mac = Some(m);
                        }
                    }
                    if nlmsg_type == RTM_DELNEIGH || (state & NUD_FAILED) != 0 {
                        if let Some(ip) = dst_ip {
                            if self.gw.has_route
                                && self.gw.ifindex == ifindex
                                && self.gw.ipv4_be == ip
                            {
                                self.last_sent = GwState::default();
                            }
                        }
                    } else if (state & (NUD_REACHABLE | NUD_STALE | NUD_PERMANENT)) != 0 {
                        if let (Some(ip), Some(m)) = (dst_ip, mac) {
                            self.neigh_cache.insert(ip, m);
                            if self.gw.has_route
                                && self.gw.ifindex == ifindex
                                && self.gw.ipv4_be == ip
                            {
                                self.gw.mac = m;
                                self.gw.has_mac = true;
                                self.maybe_push_gateway_update();
                            }
                        }
                    }
                }
            }
            off += nl_align(nlmsg_len);
        }
    }

    fn on_readable(&mut self) {
        loop {
            let n = unsafe {
                sys::recv(
                    self.rt_fd.as_raw(),
                    self.rx_buf.as_mut_ptr().cast(),
                    self.rx_buf.len(),
                    0,
                )
            };
            if n <= 0 {
                break;
            }
            let pkt = self.rx_buf[..n as usize].to_vec();
            self.parse_rtnetlink(&pkt);
        }
    }
}

// ---------------------------------------------------------------------------
// Subsystem 4: cld80211 WLAN_SVC_RPS_ENABLE_IND (0x10A) Sysfs Writer
// ---------------------------------------------------------------------------

struct Cld80211SvcListener {
    fd: OwnedFd,
    rx_buf: Vec<u8>,
}

impl Cld80211SvcListener {
    fn init() -> Option<Self> {
        let (fd, fam_id) = open_genl_mcast(CLD80211_FAMILY, CLD80211_MCAST_SVC_MSGS)?;
        LOG.info(&format!(
            "cld80211 attached (family={} group={})",
            fam_id, CLD80211_MCAST_SVC_MSGS
        ));
        Some(Self {
            fd,
            rx_buf: vec![0u8; 8192],
        })
    }

    fn fd(&self) -> RawFd {
        self.fd.as_raw()
    }

    fn apply_rps(body: &[u8]) {
        if body.len() < IFNAMSIZ + 2 + 2 * WLAN_SVC_MAX_RPS_QUEUES {
            return;
        }
        let nul = body[..IFNAMSIZ]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(IFNAMSIZ - 1);
        let Ok(ifname) = std::str::from_utf8(&body[..nul]) else {
            return;
        };
        if !is_safe_ifname(ifname) {
            return;
        }
        let num_queues =
            (u16::from_le_bytes([body[IFNAMSIZ], body[IFNAMSIZ + 1]]) as usize)
                .min(WLAN_SVC_MAX_RPS_QUEUES);
        for q in 0..num_queues {
            let off = IFNAMSIZ + 2 + q * 2;
            let cpu_map = u16::from_le_bytes([body[off], body[off + 1]]);
            let path = format!("/sys/class/net/{}/queues/rx-{}/rps_cpus", ifname, q);
            if let Ok(mut f) = OpenOptions::new().write(true).open(&path) {
                let _ = write!(f, "{:x}\n", cpu_map);
            }
        }
    }

    fn on_readable(&mut self) {
        let hdr_len = mem::size_of::<NlMsgHdr>() + mem::size_of::<GenlMsgHdr>();
        loop {
            let n = unsafe {
                sys::recv(
                    self.fd.as_raw(),
                    self.rx_buf.as_mut_ptr().cast(),
                    self.rx_buf.len(),
                    0,
                )
            };
            if n <= hdr_len as isize {
                break;
            }
            let payload = &self.rx_buf[hdr_len..n as usize];
            let mut data_attr: Option<&[u8]> = None;
            for (ty, val) in NlaIter::new(payload) {
                if ty == CLD80211_ATTR_DATA {
                    data_attr = Some(val);
                    break;
                } else if ty == CLD80211_ATTR_VENDOR_DATA {
                    for (nt, nv) in NlaIter::new(val) {
                        if nt == CLD80211_ATTR_DATA {
                            data_attr = Some(nv);
                            break;
                        }
                    }
                }
            }
            if let Some(raw) = data_attr {
                if raw.len() >= 4 {
                    let ani_type = u16::from_le_bytes([raw[0], raw[1]]);
                    if ani_type == WLAN_SVC_RPS_ENABLE_IND {
                        Self::apply_rps(&raw[4..]);
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// CLI & Single-epoll Main Loop
// ---------------------------------------------------------------------------

struct DaemonConfig {
    no_daemon: bool,
    max_file_count: u32,
    max_file_size_mb: u32,
}

fn parse_cli(args: &[String]) -> Result<Option<DaemonConfig>, ()> {
    let mut cfg = DaemonConfig {
        no_daemon: false,
        max_file_count: DEFAULT_MAX_FILE_COUNT,
        max_file_size_mb: DEFAULT_MAX_FILE_SIZE_MB,
    };
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-n" | "--nodaemon" => cfg.no_daemon = true,
            "-l" | "-d" | "-dd" => {}
            "-i" | "--interface" => {
                i += 1;
            }
            "-b" | "--max_file_size" => {
                i += 1;
                let v = args.get(i).and_then(|s| s.parse::<u32>().ok()).ok_or(())?;
                if v == 0 {
                    return Err(());
                }
                cfg.max_file_size_mb = v;
            }
            "-c" | "--max_file_count" => {
                i += 1;
                let v = args.get(i).and_then(|s| s.parse::<u32>().ok()).ok_or(())?;
                if v == 0 {
                    return Err(());
                }
                cfg.max_file_count = v;
            }
            "-h" | "--help" => {
                eprintln!("Usage: cnss-daemon [-n] [-l] [-d] [-b MB] [-c count] [-i iface]");
                return Ok(None);
            }
            _ => {}
        }
        i += 1;
    }
    Ok(Some(cfg))
}

fn epoll_add(epfd: RawFd, fd: RawFd, tag: u64) {
    if fd < 0 {
        return;
    }
    let mut ev = EpollEvent {
        events: EPOLLIN,
        data: tag,
    };
    unsafe {
        let _ = sys::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg = match parse_cli(&args) {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(()) => std::process::exit(1),
    };

    if !cfg.no_daemon && unsafe { daemon(0, 0) } != 0 {
        LOG.error("daemon() failed");
        std::process::exit(1);
    }

    let ep_raw = unsafe { sys::epoll_create1(EPOLL_CLOEXEC) };
    let Some(epfd) = OwnedFd::from_raw(ep_raw) else {
        LOG.error("epoll_create1 failed");
        std::process::exit(1);
    };

    let sig_raw = sys::create_shutdown_signalfd();
    let _sigfd = sig_raw.and_then(OwnedFd::from_raw);
    if let Some(sfd) = sig_raw {
        epoll_add(epfd.as_raw(), sfd, TAG_SIGNAL);
    }

    let mut qmi_client = PlatIpcQmiClient::init();
    if let Some(ref c) = qmi_client {
        epoll_add(epfd.as_raw(), c.fd(), TAG_QRTR);
    }
    let mut genl_writer = CnssGenlDumpWriter::init(cfg.max_file_count, cfg.max_file_size_mb);
    if let Some(ref g) = genl_writer {
        epoll_add(epfd.as_raw(), g.fd(), TAG_CNSS_GENL);
    }
    let mut gw_monitor = GatewayMonitor::init();
    if let Some(ref m) = gw_monitor {
        epoll_add(epfd.as_raw(), m.fd(), TAG_RTNETLINK);
    }
    let mut cld_listener = Cld80211SvcListener::init();
    if let Some(ref l) = cld_listener {
        epoll_add(epfd.as_raw(), l.fd(), TAG_CLD80211);
    }

    LOG.info(&format!(
        "yasvara cnss-daemon (Rust) running (max_files={} max_size_mb={})",
        cfg.max_file_count, cfg.max_file_size_mb
    ));

    let mut events = [EpollEvent::default(); 16];
    loop {
        let n = unsafe { sys::epoll_wait(epfd.as_raw(), events.as_mut_ptr(), 16, -1) };
        if n < 0 {
            if sys::last_errno() == EINTR {
                continue;
            }
            break;
        }
        let mut stop = false;
        for ev in &events[..n as usize] {
            match ev.data {
                TAG_SIGNAL => stop = true,
                TAG_QRTR => {
                    if let Some(ref mut c) = qmi_client {
                        c.on_readable();
                    }
                }
                TAG_CNSS_GENL => {
                    if let Some(ref mut g) = genl_writer {
                        g.on_readable();
                    }
                }
                TAG_RTNETLINK => {
                    if let Some(ref mut m) = gw_monitor {
                        m.on_readable();
                    }
                }
                TAG_CLD80211 => {
                    if let Some(ref mut l) = cld_listener {
                        l.on_readable();
                    }
                }
                _ => {}
            }
        }
        if stop {
            break;
        }
    }

    LOG.info("yasvara cnss-daemon exiting cleanly");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filename_and_ifname_sanitization() {
        assert!(is_safe_filename("wlfw_cal_00.bin"));
        assert!(is_safe_filename("qdss_trace.bin"));
        assert!(!is_safe_filename("../evil.bin"));
        assert!(!is_safe_filename("a/b.bin"));
        assert!(!is_safe_filename(""));
        assert!(is_safe_ifname("wlan0"));
        assert!(!is_safe_ifname("wlan0/../../etc"));
    }

    #[test]
    fn test_nla_roundtrip_and_malformed_bounds() {
        let mut buf = Vec::new();
        nla_put_u32(&mut buf, 4, 0x1234_5678);
        nla_put_str(&mut buf, 2, "cnss-genl");
        let attrs: Vec<(u16, &[u8])> = NlaIter::new(&buf).collect();
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0].0, 4);
        assert_eq!(u32::from_ne_bytes(attrs[0].1.try_into().unwrap()), 0x1234_5678);
        assert_eq!(attrs[1].0, 2);
        assert_eq!(attrs[1].1, b"cnss-genl\0");

        // Truncated/oversized NLA length must terminate cleanly without panic
        let bad = [0xFFu8, 0x00, 0x01, 0x00, 0xAA];
        assert_eq!(NlaIter::new(&bad).count(), 0);
    }

    #[test]
    fn test_ipc_path_routing() {
        assert_eq!(resolve_ipc_path("qdss_trace.bin"), "/data/vendor/wlan_logs/qdss_trace.bin");
        assert_eq!(resolve_ipc_path("fw_dump.bin"), "/data/vendor/wlan_logs/fw_dump.bin");
        assert_eq!(resolve_ipc_path("wlfw_cal_00.bin"), "/data/vendor/wifi/wlfw_cal_00.bin");
    }

    #[test]
    fn test_gateway_monitor_resets_last_sent_on_disconnect_and_nud_fail() {
        extern "C" {
            fn dup(fd: c_int) -> c_int;
        }
        let mut mon = GatewayMonitor {
            rt_fd: OwnedFd::from_raw(unsafe { dup(0) }).unwrap(),
            nl80211_fd: None,
            nl80211_id: None,
            rt_seq: 0,
            gw: GwState {
                ifindex: 7,
                ipv4_be: 0x0101_A8C0,
                mac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
                has_route: true,
                has_mac: true,
            },
            last_sent: GwState {
                ifindex: 7,
                ipv4_be: 0x0101_A8C0,
                mac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
                has_route: true,
                has_mac: true,
            },
            neigh_cache: HashMap::new(),
            rx_buf: Vec::new(),
        };

        let make_msg = |msg_type: u16, body: &[u8]| -> Vec<u8> {
            let total = mem::size_of::<NlMsgHdr>() + body.len();
            let mut pkt = vec![0u8; total];
            let nlh = NlMsgHdr {
                nlmsg_len: total as u32,
                nlmsg_type: msg_type,
                nlmsg_flags: 0,
                nlmsg_seq: 1,
                nlmsg_pid: 0,
            };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (&nlh as *const NlMsgHdr).cast::<u8>(),
                    pkt.as_mut_ptr(),
                    mem::size_of::<NlMsgHdr>(),
                );
            }
            pkt[mem::size_of::<NlMsgHdr>()..].copy_from_slice(body);
            pkt
        };

        // 1. RTM_NEWLINK with carrier down (!IFF_RUNNING) clears last_sent while preserving gw.
        let mut link_down = vec![0u8; 16];
        link_down[4..8].copy_from_slice(&7i32.to_ne_bytes());
        link_down[8..12].copy_from_slice(&1u32.to_ne_bytes()); // IFF_UP only, no IFF_RUNNING
        mon.parse_rtnetlink_with(&make_msg(RTM_NEWLINK, &link_down), |idx| idx == 7);
        assert!(mon.gw.has_route);
        assert!(!mon.last_sent.has_route);

        // 2. NUD_FAILED clears last_sent so ARP recovery re-pushes gateway params.
        mon.last_sent = mon.gw;
        let mut nud_fail = vec![0u8; 12];
        nud_fail[0] = AF_INET as u8;
        nud_fail[4..8].copy_from_slice(&7i32.to_ne_bytes());
        nud_fail[8..10].copy_from_slice(&NUD_FAILED.to_ne_bytes());
        nla_put(&mut nud_fail, NDA_DST, &0x0101_A8C0u32.to_ne_bytes());
        mon.parse_rtnetlink_with(&make_msg(RTM_NEWNEIGH, &nud_fail), |idx| idx == 7);
        assert!(!mon.last_sent.has_route);

        // 3. RTM_DELROUTE clears BOTH gw and last_sent so reconnect to same AP re-pushes!
        mon.last_sent = mon.gw;
        let mut del_route = vec![0u8; 12];
        del_route[0] = AF_INET as u8;
        del_route[1] = 0; // dst_len == 0 (default route)
        nla_put_u32(&mut del_route, RTA_OIF, 7);
        nla_put(&mut del_route, RTA_GATEWAY, &0x0101_A8C0u32.to_ne_bytes());
        mon.parse_rtnetlink_with(&make_msg(RTM_DELROUTE, &del_route), |idx| idx == 7);
        assert!(!mon.gw.has_route);
        assert!(!mon.last_sent.has_route);
    }
}
