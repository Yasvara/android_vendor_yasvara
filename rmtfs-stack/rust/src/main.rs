// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Full-Rust OSS replacement for proprietary vendor/bin/rmt_storage.
// Direct AF_QIPCRTR QMI RMTFS v1 (service 0x0E) server with strict
// checked arithmetic on all modem-supplied sector & shared-memory offsets.

use std::ffi::{c_int, c_ulong, c_void, CString};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;
use std::ptr;

use yasvara_qrtr::log::Logger;
use yasvara_qrtr::qmi::{
    find_tlv, QmiHeader, QmiWriter, QMI_CTL_REQ, QMI_CTL_RESP, QMI_ERR_INTERNAL,
    QMI_ERR_INVALID_ARG, QMI_ERR_MALFORMED_MSG, QMI_ERR_NOT_SUPPORTED,
};
use yasvara_qrtr::qrtr::{
    QrtrCtrlPkt, QrtrSocket, SockAddrQrtr, QRTR_PORT_CTRL, QRTR_TYPE_BYE, QRTR_TYPE_DEL_CLIENT,
};
use yasvara_qrtr::sys::{
    self, EpollEvent, OwnedFd, EAGAIN, EINTR, EPOLLIN, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EWOULDBLOCK,
};

static LOG: Logger = Logger::new("rmt_storage");

const RMTFS_QMI_SERVICE_ID: u32 = 0x0E;
const RMTFS_QMI_SERVICE_VER: u32 = 1;
const RMTFS_QMI_INSTANCE_ID: u32 = 0;
const RMTFS_QRTR_INSTANCE: u32 = (RMTFS_QMI_INSTANCE_ID << 8) | RMTFS_QMI_SERVICE_VER;

const QMI_RMTFS_OPEN_REQ: u16 = 0x0001;
const QMI_RMTFS_CLOSE_REQ: u16 = 0x0002;
const QMI_RMTFS_RW_IOVEC_REQ: u16 = 0x0003;
const QMI_RMTFS_ALLOC_BUFF_REQ: u16 = 0x0004;
const QMI_RMTFS_GET_DEV_ERROR_REQ: u16 = 0x0005;
const QMI_RMTFS_FORCE_SYNC_REQ: u16 = 0x0006;

const SECTOR_SIZE: u64 = 512;
const MAX_CLIENTS: usize = 32;
const MAX_IOVEC_ENTRIES: usize = 255;
const STAGING_BUF_BYTES: usize = 64 * 1024;
const BLKGETSIZE64: c_ulong = 0x8008_1272;

const PROT_READ: c_int = 0x1;
const PROT_WRITE: c_int = 0x2;
const MAP_SHARED: c_int = 0x01;
const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

const O_RDWR: c_int = 0o2;
const O_SYNC: c_int = 0o4010000;
const O_CLOEXEC: c_int = 0o2000000;

extern "C" {
    fn open(path: *const std::ffi::c_char, oflag: c_int, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: isize,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
    fn fdatasync(fd: c_int) -> c_int;
}

#[derive(Clone, Copy)]
struct PartitionSpec {
    virtual_path: &'static str,
    block_path: &'static str,
    allow_ro_fallback: bool,
}

const PARTITIONS: [PartitionSpec; 4] = [
    PartitionSpec {
        virtual_path: "/boot/modem_fs1",
        block_path: "/dev/block/bootdevice/by-name/modemst1",
        allow_ro_fallback: false,
    },
    PartitionSpec {
        virtual_path: "/boot/modem_fs2",
        block_path: "/dev/block/bootdevice/by-name/modemst2",
        allow_ro_fallback: false,
    },
    PartitionSpec {
        virtual_path: "/boot/modem_fsg",
        block_path: "/dev/block/bootdevice/by-name/fsg",
        allow_ro_fallback: true,
    },
    PartitionSpec {
        virtual_path: "/boot/modem_fsc",
        block_path: "/dev/block/bootdevice/by-name/fsc",
        allow_ro_fallback: false,
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RmtfsIovecEntry {
    sector_addr: u32,
    data_phy_addr_offset: u32,
    num_sector: u32,
}

#[inline]
fn memory_barrier_dsb() {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
}

fn parse_u64_auto(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Safe RAII wrapper around the modem RMTFS DMA shared memory region.
struct SharedMem {
    _fd: OwnedFd,
    base: *mut u8,
    phys_addr: u64,
    size: usize,
}

impl SharedMem {
    fn open() -> Option<Self> {
        if let Some(shm) = Self::probe_uio() {
            return Some(shm);
        }
        Self::probe_qcom_rmtfs_mem()
    }

    fn map_device(dev_path: &str, phys_addr: u64, size: usize) -> Option<Self> {
        if size == 0 || phys_addr == 0 {
            return None;
        }
        let cpath = CString::new(dev_path).ok()?;
        let raw_fd = unsafe { open(cpath.as_ptr(), O_RDWR | O_SYNC | O_CLOEXEC) };
        let fd = OwnedFd::from_raw(raw_fd)?;
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                size,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd.as_raw(),
                0,
            )
        };
        if ptr == MAP_FAILED || ptr.is_null() {
            LOG.error(&format!(
                "mmap({}, size={}) failed errno={}",
                dev_path,
                size,
                sys::last_errno()
            ));
            return None;
        }
        LOG.info(&format!(
            "Mapped RMTFS shared memory {}: phys=0x{:x} size={} bytes",
            dev_path, phys_addr, size
        ));
        Some(Self {
            _fd: fd,
            base: ptr.cast::<u8>(),
            phys_addr,
            size,
        })
    }

    fn probe_uio() -> Option<Self> {
        let entries = fs::read_dir("/sys/class/uio").ok()?;
        for entry in entries.flatten() {
            let name_os = entry.file_name();
            let Some(uio_name) = name_os.to_str() else {
                continue;
            };
            if !uio_name.starts_with("uio") {
                continue;
            }
            let sys_base = format!("/sys/class/uio/{}", uio_name);
            let Ok(kind) = fs::read_to_string(format!("{}/name", sys_base)) else {
                continue;
            };
            if kind.trim() != "rmtfs" {
                continue;
            }
            let Ok(addr_s) = fs::read_to_string(format!("{}/maps/map0/addr", sys_base)) else {
                continue;
            };
            let Ok(size_s) = fs::read_to_string(format!("{}/maps/map0/size", sys_base)) else {
                continue;
            };
            let Some(phys) = parse_u64_auto(&addr_s) else {
                continue;
            };
            let Some(sz) = parse_u64_auto(&size_s).and_then(|v| usize::try_from(v).ok()) else {
                continue;
            };
            let dev_path = format!("/dev/{}", uio_name);
            if let Some(shm) = Self::map_device(&dev_path, phys, sz) {
                return Some(shm);
            }
        }
        None
    }

    fn probe_qcom_rmtfs_mem() -> Option<Self> {
        for dev_name in ["qcom_rmtfs_mem1", "qcom_rmtfs_mem"] {
            let dev_path = format!("/dev/{}", dev_name);
            if !Path::new(&dev_path).exists() {
                continue;
            }
            let sys_base = format!("/sys/class/rmtfs_mem/{}", dev_name);
            let Ok(addr_s) = fs::read_to_string(format!("{}/phys_addr", sys_base)) else {
                continue;
            };
            let Ok(size_s) = fs::read_to_string(format!("{}/size", sys_base)) else {
                continue;
            };
            let Some(phys) = parse_u64_auto(&addr_s) else {
                continue;
            };
            let Some(sz) = parse_u64_auto(&size_s).and_then(|v| usize::try_from(v).ok()) else {
                continue;
            };
            if let Some(shm) = Self::map_device(&dev_path, phys, sz) {
                return Some(shm);
            }
        }
        None
    }

    #[inline]
    fn phys_addr(&self) -> u64 {
        self.phys_addr
    }

    #[inline]
    fn size(&self) -> usize {
        self.size
    }

    /// Bounds-checked copy from shared memory into `dst`.
    fn read_checked(&self, offset: usize, dst: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.size {
            return false;
        }
        memory_barrier_dsb();
        unsafe {
            ptr::copy_nonoverlapping(self.base.add(offset), dst.as_mut_ptr(), dst.len());
        }
        true
    }

    /// Bounds-checked copy from `src` into shared memory with DSB barrier.
    fn write_checked(&self, offset: usize, src: &[u8]) -> bool {
        let Some(end) = offset.checked_add(src.len()) else {
            return false;
        };
        if end > self.size {
            return false;
        }
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), self.base.add(offset), src.len());
        }
        memory_barrier_dsb();
        true
    }
}

impl Drop for SharedMem {
    fn drop(&mut self) {
        if !self.base.is_null() && self.size > 0 {
            unsafe {
                munmap(self.base.cast::<c_void>(), self.size);
            }
            self.base = ptr::null_mut();
        }
    }
}

struct WakeLockGuard;

impl WakeLockGuard {
    fn acquire() -> Self {
        if let Ok(mut f) = OpenOptions::new().write(true).open("/sys/power/wake_lock") {
            let _ = f.write_all(b"rmt_storage");
        }
        Self
    }
}

impl Drop for WakeLockGuard {
    fn drop(&mut self) {
        if let Ok(mut f) = OpenOptions::new()
            .write(true)
            .open("/sys/power/wake_unlock")
        {
            let _ = f.write_all(b"rmt_storage");
        }
    }
}

struct ClientSlot {
    active: bool,
    caller_id: u32,
    peer_node: u32,
    #[allow(dead_code)]
    peer_port: u32,
    virtual_path: &'static str,
    file: Option<File>,
    partition_bytes: u64,
    read_only: bool,
    last_dev_error: u8,
}

impl Default for ClientSlot {
    fn default() -> Self {
        Self {
            active: false,
            caller_id: 0,
            peer_node: 0,
            peer_port: 0,
            virtual_path: "",
            file: None,
            partition_bytes: 0,
            read_only: false,
            last_dev_error: 0,
        }
    }
}

fn query_partition_size(fd: RawFd) -> u64 {
    let mut bytes: u64 = 0;
    let rc = unsafe { sys::ioctl(fd, BLKGETSIZE64, &mut bytes as *mut u64) };
    if rc == 0 && bytes > 0 {
        return bytes;
    }
    0
}

fn decode_virtual_path(raw: &[u8]) -> Option<&str> {
    if raw.is_empty() {
        return None;
    }
    // QMI RMTFS OPEN TLV 0x01 may carry either a direct ASCII/NUL-terminated string
    // or a 1-byte length prefix followed by ASCII bytes.
    let slice = if raw[0] != b'/' && raw.len() > 1 && (raw[0] as usize) <= raw.len() - 1 {
        &raw[1..1 + raw[0] as usize]
    } else {
        raw
    };
    let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..nul_pos]).ok()
}

fn parse_iovec_tlv(raw: &[u8]) -> Option<Vec<RmtfsIovecEntry>> {
    if raw.is_empty() {
        return None;
    }
    let count = raw[0] as usize;
    if count == 0 || count > MAX_IOVEC_ENTRIES {
        return None;
    }
    let needed = 1usize.checked_add(count.checked_mul(12)?)?;
    if raw.len() < needed {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    let mut off = 1usize;
    for _ in 0..count {
        let sector_addr = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        let data_phy_addr_offset =
            u32::from_le_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]]);
        let num_sector =
            u32::from_le_bytes([raw[off + 8], raw[off + 9], raw[off + 10], raw[off + 11]]);
        entries.push(RmtfsIovecEntry {
            sector_addr,
            data_phy_addr_offset,
            num_sector,
        });
        off += 12;
    }
    Some(entries)
}

fn validate_iovec_bounds(
    entry: RmtfsIovecEntry,
    partition_bytes: u64,
    shm_phys_addr: u64,
    shm_size: usize,
) -> Option<(u64, usize, usize)> {
    let byte_len_u64 = (entry.num_sector as u64).checked_mul(SECTOR_SIZE)?;
    let byte_len = usize::try_from(byte_len_u64).ok()?;
    let part_off = (entry.sector_addr as u64).checked_mul(SECTOR_SIZE)?;
    let part_end = part_off.checked_add(byte_len_u64)?;
    if partition_bytes > 0 && part_end > partition_bytes {
        return None;
    }
    // Qualcomm MPSS sends either a 0-based relative offset or an absolute
    // physical address (shm_phys_addr + offset, e.g. SM8735 0xF1A00000 + off)
    // in data_phy_addr_offset. Normalize absolute addresses against shm_phys_addr.
    let raw_off = u64::from(entry.data_phy_addr_offset);
    let rel_off_u64 = if shm_phys_addr != 0 && raw_off >= shm_phys_addr {
        raw_off - shm_phys_addr
    } else {
        raw_off
    };
    let shm_off = usize::try_from(rel_off_u64).ok()?;
    let shm_end = shm_off.checked_add(byte_len)?;
    if shm_end > shm_size {
        return None;
    }
    Some((part_off, shm_off, byte_len))
}

fn parse_force_sync_ids(raw: &[u8]) -> Vec<u32> {
    if raw.len() == 4 {
        return vec![u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])];
    }
    if raw.len() >= 5 {
        let count = raw[0] as usize;
        let max_fit = (raw.len() - 1) / 4;
        let n = count.min(max_fit);
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let o = 1 + i * 4;
            out.push(u32::from_le_bytes([
                raw[o],
                raw[o + 1],
                raw[o + 2],
                raw[o + 3],
            ]));
        }
        return out;
    }
    Vec::new()
}

struct RmtfsServer {
    sock: QrtrSocket,
    shm: SharedMem,
    slots: Vec<ClientSlot>,
    next_caller_id: u32,
    staging: Vec<u8>,
}

impl RmtfsServer {
    fn new(sock: QrtrSocket, shm: SharedMem) -> Self {
        let mut slots = Vec::with_capacity(MAX_CLIENTS);
        for _ in 0..MAX_CLIENTS {
            slots.push(ClientSlot::default());
        }
        Self {
            sock,
            shm,
            slots,
            next_caller_id: 1,
            staging: vec![0u8; STAGING_BUF_BYTES],
        }
    }

    fn alloc_caller_id(&mut self) -> u32 {
        loop {
            let cand = self.next_caller_id;
            self.next_caller_id = self.next_caller_id.wrapping_add(1);
            if self.next_caller_id == 0 {
                self.next_caller_id = 1;
            }
            if !self.slots.iter().any(|s| s.active && s.caller_id == cand) {
                return cand;
            }
        }
    }

    fn find_slot_mut(&mut self, caller_id: u32) -> Option<&mut ClientSlot> {
        self.slots
            .iter_mut()
            .find(|s| s.active && s.caller_id == caller_id)
    }

    fn close_node_slots(&mut self, node: u32) {
        let mut closed = 0usize;
        for slot in &mut self.slots {
            if slot.active && slot.peer_node == node {
                *slot = ClientSlot::default();
                closed += 1;
            }
        }
        if closed > 0 {
            LOG.info(&format!(
                "Closed {} RMTFS slot(s) on QRTR_TYPE_BYE from node {}",
                closed, node
            ));
        }
    }

    fn send_qmi_err(&self, peer: SockAddrQrtr, txn_id: u16, msg_id: u16, err: u16) {
        let mut buf = [0u8; 32];
        if let Some(mut w) = QmiWriter::new(&mut buf, QMI_CTL_RESP, txn_id, msg_id) {
            w.put_err(err);
            let n = w.finish();
            let _ = self.sock.send_to(peer.sq_node, peer.sq_port, &buf[..n], true);
        }
    }

    fn handle_open(&mut self, peer: SockAddrQrtr, txn_id: u16, payload: &[u8]) {
        let Some(path_tlv) = find_tlv(payload, 0x01) else {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_OPEN_REQ, QMI_ERR_MALFORMED_MSG);
            return;
        };
        let Some(vpath) = decode_virtual_path(path_tlv) else {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_OPEN_REQ, QMI_ERR_INVALID_ARG);
            return;
        };
        let Some(spec) = PARTITIONS.iter().find(|p| p.virtual_path == vpath) else {
            LOG.warn(&format!("OPEN rejected unknown virtual path: {}", vpath));
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_OPEN_REQ, QMI_ERR_INVALID_ARG);
            return;
        };

        let (file, read_only) = match OpenOptions::new()
            .read(true)
            .write(true)
            .open(spec.block_path)
        {
            Ok(f) => (f, false),
            Err(e) if spec.allow_ro_fallback => match File::open(spec.block_path) {
                Ok(f) => {
                    LOG.warn(&format!(
                        "Opened {} read-only fallback (rw err={})",
                        spec.block_path, e
                    ));
                    (f, true)
                }
                Err(e2) => {
                    LOG.error(&format!("Failed to open {}: {}", spec.block_path, e2));
                    self.send_qmi_err(peer, txn_id, QMI_RMTFS_OPEN_REQ, QMI_ERR_INTERNAL);
                    return;
                }
            },
            Err(e) => {
                LOG.error(&format!("Failed to open {}: {}", spec.block_path, e));
                self.send_qmi_err(peer, txn_id, QMI_RMTFS_OPEN_REQ, QMI_ERR_INTERNAL);
                return;
            }
        };

        let part_bytes = query_partition_size(file.as_raw_fd());
        let caller_id = self.alloc_caller_id();

        let Some(slot) = self.slots.iter_mut().find(|s| !s.active) else {
            LOG.error("OPEN failed: no free client slots");
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_OPEN_REQ, QMI_ERR_INTERNAL);
            return;
        };

        *slot = ClientSlot {
            active: true,
            caller_id,
            peer_node: peer.sq_node,
            peer_port: peer.sq_port,
            virtual_path: spec.virtual_path,
            file: Some(file),
            partition_bytes: part_bytes,
            read_only,
            last_dev_error: 0,
        };

        LOG.info(&format!(
            "OPEN {} -> {} (caller_id={} size={} ro={})",
            spec.virtual_path, spec.block_path, caller_id, part_bytes, read_only
        ));

        let mut buf = [0u8; 64];
        if let Some(mut w) = QmiWriter::new(&mut buf, QMI_CTL_RESP, txn_id, QMI_RMTFS_OPEN_REQ) {
            w.put_ok();
            w.put_u32(0x10, caller_id);
            let n = w.finish();
            let _ = self.sock.send_to(peer.sq_node, peer.sq_port, &buf[..n], true);
        }
    }

    fn handle_close(&mut self, peer: SockAddrQrtr, txn_id: u16, payload: &[u8]) {
        let Some(id_tlv) = find_tlv(payload, 0x01) else {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_CLOSE_REQ, QMI_ERR_MALFORMED_MSG);
            return;
        };
        if id_tlv.len() < 4 {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_CLOSE_REQ, QMI_ERR_MALFORMED_MSG);
            return;
        }
        let caller_id = u32::from_le_bytes([id_tlv[0], id_tlv[1], id_tlv[2], id_tlv[3]]);
        if let Some(slot) = self.find_slot_mut(caller_id) {
            LOG.info(&format!(
                "CLOSE {} (caller_id={})",
                slot.virtual_path, caller_id
            ));
            *slot = ClientSlot::default();
        }
        let mut buf = [0u8; 32];
        if let Some(mut w) = QmiWriter::new(&mut buf, QMI_CTL_RESP, txn_id, QMI_RMTFS_CLOSE_REQ) {
            w.put_ok();
            let n = w.finish();
            let _ = self.sock.send_to(peer.sq_node, peer.sq_port, &buf[..n], true);
        }
    }

    fn handle_alloc_buff(&mut self, peer: SockAddrQrtr, txn_id: u16, payload: &[u8]) {
        let Some(id_tlv) = find_tlv(payload, 0x01) else {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_ALLOC_BUFF_REQ, QMI_ERR_MALFORMED_MSG);
            return;
        };
        let Some(sz_tlv) = find_tlv(payload, 0x02) else {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_ALLOC_BUFF_REQ, QMI_ERR_MALFORMED_MSG);
            return;
        };
        if id_tlv.len() < 4 || sz_tlv.len() < 4 {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_ALLOC_BUFF_REQ, QMI_ERR_MALFORMED_MSG);
            return;
        }
        let caller_id = u32::from_le_bytes([id_tlv[0], id_tlv[1], id_tlv[2], id_tlv[3]]);
        let req_size = u32::from_le_bytes([sz_tlv[0], sz_tlv[1], sz_tlv[2], sz_tlv[3]]) as usize;

        if self.find_slot_mut(caller_id).is_none() || req_size > self.shm.size() {
            LOG.warn(&format!(
                "ALLOC_BUFF denied: caller_id={} req_size={} shm_size={}",
                caller_id,
                req_size,
                self.shm.size()
            ));
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_ALLOC_BUFF_REQ, QMI_ERR_INVALID_ARG);
            return;
        }

        let mut buf = [0u8; 64];
        if let Some(mut w) =
            QmiWriter::new(&mut buf, QMI_CTL_RESP, txn_id, QMI_RMTFS_ALLOC_BUFF_REQ)
        {
            w.put_ok();
            w.put_u64(0x10, self.shm.phys_addr());
            let n = w.finish();
            let _ = self.sock.send_to(peer.sq_node, peer.sq_port, &buf[..n], true);
        }
    }

    fn handle_rw_iovec(&mut self, peer: SockAddrQrtr, txn_id: u16, payload: &[u8]) {
        let Some(id_tlv) = find_tlv(payload, 0x01) else {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_RW_IOVEC_REQ, QMI_ERR_MALFORMED_MSG);
            return;
        };
        let Some(dir_tlv) = find_tlv(payload, 0x02) else {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_RW_IOVEC_REQ, QMI_ERR_MALFORMED_MSG);
            return;
        };
        let Some(iov_tlv) = find_tlv(payload, 0x03) else {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_RW_IOVEC_REQ, QMI_ERR_MALFORMED_MSG);
            return;
        };
        if id_tlv.len() < 4 || dir_tlv.is_empty() {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_RW_IOVEC_REQ, QMI_ERR_MALFORMED_MSG);
            return;
        }
        let caller_id = u32::from_le_bytes([id_tlv[0], id_tlv[1], id_tlv[2], id_tlv[3]]);
        let direction = dir_tlv[0]; // 0 = read from block->shm, 1 = write from shm->block
        let is_force_sync = find_tlv(payload, 0x04)
            .and_then(|v| v.first().copied())
            .unwrap_or(0)
            != 0;

        let Some(entries) = parse_iovec_tlv(iov_tlv) else {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_RW_IOVEC_REQ, QMI_ERR_MALFORMED_MSG);
            return;
        };

        let Some(slot_idx) = self
            .slots
            .iter()
            .position(|s| s.active && s.caller_id == caller_id)
        else {
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_RW_IOVEC_REQ, QMI_ERR_INVALID_ARG);
            return;
        };

        if direction == 1 && self.slots[slot_idx].read_only {
            self.slots[slot_idx].last_dev_error = 1;
            self.send_qmi_err(peer, txn_id, QMI_RMTFS_RW_IOVEC_REQ, QMI_ERR_INVALID_ARG);
            return;
        }

        let _wl = WakeLockGuard::acquire();
        let part_bytes = self.slots[slot_idx].partition_bytes;
        let shm_phys = self.shm.phys_addr();
        let shm_size = self.shm.size();

        // Pre-validate every iovec entry before performing any I/O.
        for &e in &entries {
            if validate_iovec_bounds(e, part_bytes, shm_phys, shm_size).is_none() {
                LOG.error(&format!(
                    "RW_IOVEC bounds violation: caller={} sec={} num={} shm_off={} phys=0x{:x} part={} shm={}",
                    caller_id, e.sector_addr, e.num_sector, e.data_phy_addr_offset, shm_phys, part_bytes, shm_size
                ));
                self.slots[slot_idx].last_dev_error = 1;
                self.send_qmi_err(peer, txn_id, QMI_RMTFS_RW_IOVEC_REQ, QMI_ERR_INVALID_ARG);
                return;
            }
        }

        let mut io_ok = true;
        if let Some(file) = self.slots[slot_idx].file.as_ref() {
            for &e in &entries {
                let Some((mut part_off, mut shm_off, mut rem)) =
                    validate_iovec_bounds(e, part_bytes, shm_phys, shm_size)
                else {
                    io_ok = false;
                    break;
                };
                while rem > 0 {
                    let chunk = rem.min(self.staging.len());
                    if direction == 0 {
                        // Read from block device -> staging -> shared memory
                        if file.read_exact_at(&mut self.staging[..chunk], part_off).is_err()
                            || !self.shm.write_checked(shm_off, &self.staging[..chunk])
                        {
                            io_ok = false;
                            break;
                        }
                    } else if direction == 1 {
                        // Write from shared memory -> staging -> block device
                        if !self.shm.read_checked(shm_off, &mut self.staging[..chunk])
                            || file.write_all_at(&self.staging[..chunk], part_off).is_err()
                        {
                            io_ok = false;
                            break;
                        }
                    } else {
                        io_ok = false;
                        break;
                    }
                    part_off += chunk as u64;
                    shm_off += chunk;
                    rem -= chunk;
                }
                if !io_ok {
                    break;
                }
            }
            if io_ok && direction == 1 && is_force_sync {
                unsafe {
                    let _ = fdatasync(file.as_raw_fd());
                }
            }
        } else {
            io_ok = false;
        }

        self.slots[slot_idx].last_dev_error = if io_ok { 0 } else { 1 };

        let mut buf = [0u8; 32];
        if let Some(mut w) = QmiWriter::new(&mut buf, QMI_CTL_RESP, txn_id, QMI_RMTFS_RW_IOVEC_REQ)
        {
            if io_ok {
                w.put_ok();
            } else {
                w.put_err(QMI_ERR_INTERNAL);
            }
            let n = w.finish();
            let _ = self.sock.send_to(peer.sq_node, peer.sq_port, &buf[..n], true);
        }
    }

    fn handle_get_dev_error(&mut self, peer: SockAddrQrtr, txn_id: u16, payload: &[u8]) {
        let Some(id_tlv) = find_tlv(payload, 0x01) else {
            self.send_qmi_err(
                peer,
                txn_id,
                QMI_RMTFS_GET_DEV_ERROR_REQ,
                QMI_ERR_MALFORMED_MSG,
            );
            return;
        };
        if id_tlv.len() < 4 {
            self.send_qmi_err(
                peer,
                txn_id,
                QMI_RMTFS_GET_DEV_ERROR_REQ,
                QMI_ERR_MALFORMED_MSG,
            );
            return;
        }
        let caller_id = u32::from_le_bytes([id_tlv[0], id_tlv[1], id_tlv[2], id_tlv[3]]);
        let status = self
            .find_slot_mut(caller_id)
            .map(|s| s.last_dev_error)
            .unwrap_or(1);

        let mut buf = [0u8; 48];
        if let Some(mut w) = QmiWriter::new(
            &mut buf,
            QMI_CTL_RESP,
            txn_id,
            QMI_RMTFS_GET_DEV_ERROR_REQ,
        ) {
            w.put_ok();
            w.put_u8(0x10, status);
            let n = w.finish();
            let _ = self.sock.send_to(peer.sq_node, peer.sq_port, &buf[..n], true);
        }
    }

    fn handle_force_sync(&mut self, peer: SockAddrQrtr, txn_id: u16, payload: &[u8]) {
        let _wl = WakeLockGuard::acquire();
        if let Some(tlv) = find_tlv(payload, 0x01) {
            for cid in parse_force_sync_ids(tlv) {
                if let Some(slot) = self.find_slot_mut(cid) {
                    if let Some(file) = slot.file.as_ref() {
                        unsafe {
                            let _ = fdatasync(file.as_raw_fd());
                        }
                    }
                }
            }
        }
        let mut buf = [0u8; 32];
        if let Some(mut w) =
            QmiWriter::new(&mut buf, QMI_CTL_RESP, txn_id, QMI_RMTFS_FORCE_SYNC_REQ)
        {
            w.put_ok();
            let n = w.finish();
            let _ = self.sock.send_to(peer.sq_node, peer.sq_port, &buf[..n], true);
        }
    }

    fn handle_packet(&mut self, peer: SockAddrQrtr, pkt: &[u8]) {
        if peer.sq_port == QRTR_PORT_CTRL {
            if let Some(ctrl) = QrtrCtrlPkt::from_le_bytes(pkt) {
                if ctrl.cmd == QRTR_TYPE_BYE {
                    self.close_node_slots(ctrl.arg0);
                } else if ctrl.cmd == QRTR_TYPE_DEL_CLIENT {
                    // Modem opens partitions on ephemeral QMI client ports and reuses caller_id
                    // across subsequent ports; only close slots on explicit CLOSE or BYE.
                }
            }
            return;
        }

        let Some((hdr, payload)) = QmiHeader::decode(pkt) else {
            return;
        };
        if hdr.ctl_flag != QMI_CTL_REQ {
            return;
        }

        match hdr.msg_id {
            QMI_RMTFS_OPEN_REQ => self.handle_open(peer, hdr.txn_id, payload),
            QMI_RMTFS_CLOSE_REQ => self.handle_close(peer, hdr.txn_id, payload),
            QMI_RMTFS_RW_IOVEC_REQ => self.handle_rw_iovec(peer, hdr.txn_id, payload),
            QMI_RMTFS_ALLOC_BUFF_REQ => self.handle_alloc_buff(peer, hdr.txn_id, payload),
            QMI_RMTFS_GET_DEV_ERROR_REQ => self.handle_get_dev_error(peer, hdr.txn_id, payload),
            QMI_RMTFS_FORCE_SYNC_REQ => self.handle_force_sync(peer, hdr.txn_id, payload),
            _ => self.send_qmi_err(peer, hdr.txn_id, hdr.msg_id, QMI_ERR_NOT_SUPPORTED),
        }
    }
}

fn main() {
    if let Some(bb) = sys::get_property("ro.baseband") {
        if bb == "apq" || bb == "sda" {
            LOG.info(&format!("ro.baseband={} (no modem); exiting cleanly", bb));
            return;
        }
    }

    let Some(shm) = SharedMem::open() else {
        LOG.error("Failed to locate/map RMTFS shared memory (uio/rmtfs_mem)");
        std::process::exit(1);
    };

    let sock = match QrtrSocket::open(true) {
        Ok(s) => s,
        Err(e) => {
            LOG.error(&format!("Failed to open AF_QIPCRTR socket: errno={}", e));
            std::process::exit(1);
        }
    };
    sock.set_rcvbuf(256 * 1024);

    if let Err(e) = sock.publish_service(RMTFS_QMI_SERVICE_ID, RMTFS_QRTR_INSTANCE) {
        LOG.error(&format!("Failed to publish RMTFS QMI service: errno={}", e));
        std::process::exit(1);
    }

    let epfd = unsafe { sys::epoll_create1(EPOLL_CLOEXEC) };
    let Some(ep_guard) = OwnedFd::from_raw(epfd) else {
        LOG.error("epoll_create1 failed");
        std::process::exit(1);
    };

    let sigfd = sys::create_shutdown_signalfd();
    let _sig_guard = sigfd.and_then(OwnedFd::from_raw);

    let mut ev_sock = EpollEvent {
        events: EPOLLIN,
        data: 1,
    };
    unsafe {
        sys::epoll_ctl(ep_guard.as_raw(), EPOLL_CTL_ADD, sock.as_raw_fd(), &mut ev_sock);
    }
    if let Some(sfd) = sigfd {
        let mut ev_sig = EpollEvent {
            events: EPOLLIN,
            data: 2,
        };
        unsafe {
            sys::epoll_ctl(ep_guard.as_raw(), EPOLL_CTL_ADD, sfd, &mut ev_sig);
        }
    }

    LOG.info(&format!(
        "rmt_storage (Rust) listening on QRTR service=0x{:02x} inst={} node={} port={}",
        RMTFS_QMI_SERVICE_ID,
        RMTFS_QRTR_INSTANCE,
        sock.local_addr().sq_node,
        sock.local_addr().sq_port
    ));

    let mut server = RmtfsServer::new(sock, shm);
    let mut rx_buf = vec![0u8; 8192];
    let mut events = [EpollEvent::default(); 8];

    loop {
        let n = unsafe { sys::epoll_wait(ep_guard.as_raw(), events.as_mut_ptr(), 8, -1) };
        if n < 0 {
            if sys::last_errno() == EINTR {
                continue;
            }
            break;
        }
        let mut shutdown = false;
        for ev in &events[..n as usize] {
            if ev.data == 2 {
                shutdown = true;
            } else if ev.data == 1 {
                loop {
                    match server.sock.recv_from(&mut rx_buf, true) {
                        Ok((len, peer)) if len > 0 => server.handle_packet(peer, &rx_buf[..len]),
                        Ok(_) => continue,
                        Err(e) if e == EAGAIN || e == EWOULDBLOCK || e == EINTR => break,
                        Err(_) => break,
                    }
                }
            }
        }
        if shutdown {
            break;
        }
    }

    let _ = server
        .sock
        .del_service(RMTFS_QMI_SERVICE_ID, RMTFS_QRTR_INSTANCE);
    LOG.info("rmt_storage exiting cleanly");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_virtual_path_variants() {
        assert_eq!(
            decode_virtual_path(b"/boot/modem_fs1\0"),
            Some("/boot/modem_fs1")
        );
        // 1-byte length prefixed variant
        let mut prefixed = vec![15u8];
        prefixed.extend_from_slice(b"/boot/modem_fs2");
        assert_eq!(decode_virtual_path(&prefixed), Some("/boot/modem_fs2"));
        assert_eq!(decode_virtual_path(b""), None);
    }

    #[test]
    fn test_iovec_parse_and_overflow_rejection() {
        let mut raw = vec![1u8];
        raw.extend_from_slice(&10u32.to_le_bytes()); // sector_addr
        raw.extend_from_slice(&4096u32.to_le_bytes()); // shm_offset
        raw.extend_from_slice(&4u32.to_le_bytes()); // num_sector = 2048 bytes
        let entries = parse_iovec_tlv(&raw).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            validate_iovec_bounds(entries[0], 1024 * 1024, 0xF1A0_0000, 65536),
            Some((5120, 4096, 2048))
        );

        // SM8735 MPSS sends absolute physical address (shm_phys_addr + offset)
        let phys_entry = RmtfsIovecEntry {
            sector_addr: 1,
            data_phy_addr_offset: 0xF1A0_0200,
            num_sector: 1,
        };
        assert_eq!(
            validate_iovec_bounds(phys_entry, 8 * 1024 * 1024, 0xF1A0_0000, 4 * 1024 * 1024),
            Some((512, 512, 512))
        );

        // Out-of-bounds absolute physical address past shm_phys_addr + shm_size
        let bad_phys = RmtfsIovecEntry {
            sector_addr: 0,
            data_phy_addr_offset: 0xF1E0_0000,
            num_sector: 1,
        };
        assert_eq!(
            validate_iovec_bounds(bad_phys, 8 * 1024 * 1024, 0xF1A0_0000, 4 * 1024 * 1024),
            None
        );

        // Adversarial integer overflow: sector_addr * 512 or shm_off + len > shm_size
        let bad_shm = RmtfsIovecEntry {
            sector_addr: 0,
            data_phy_addr_offset: u32::MAX,
            num_sector: 2,
        };
        assert_eq!(
            validate_iovec_bounds(bad_shm, 1024 * 1024, 0xF1A0_0000, 65536),
            None
        );

        let bad_part = RmtfsIovecEntry {
            sector_addr: 2048,
            data_phy_addr_offset: 0,
            num_sector: 2,
        };
        assert_eq!(
            validate_iovec_bounds(bad_part, 1024 * 1024, 0xF1A0_0000, 65536),
            None
        );

        // Truncated iovec TLV
        assert_eq!(parse_iovec_tlv(&[2u8, 0, 0, 0]), None);
    }

    #[test]
    fn test_parse_force_sync_ids() {
        assert_eq!(parse_force_sync_ids(&42u32.to_le_bytes()), vec![42]);
        let mut multi = vec![2u8];
        multi.extend_from_slice(&7u32.to_le_bytes());
        multi.extend_from_slice(&9u32.to_le_bytes());
        assert_eq!(parse_force_sync_ids(&multi), vec![7, 9]);
    }
}
