// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation Rust Kernel Proxy (`/dev/btfmcodec_dev`) <-> ADSP Connectivity
//! Proxy (`/dev/bt_cp_ctrl`) Audio Bridge for SM8735 (`onyx` / WCN7750).
//!
//! On SM8735, all Bluetooth offload audio (A2DP, HFP/SCO, LE Audio) uses the ADSP
//! `BTFM_PROXY-RX-0` / `btfmswr_slave` backend. When PAL/AGM prepares a BT audio
//! stream, `btfmcodec` emits `BTM_BTFMCODEC_CODEC_CONFIG_DMA_REQ` (`0x5800_0006`)
//! on `/dev/btfmcodec_dev`. This bridge translates it (appending the controller's
//! `cop_ver` byte queried from HCI `0xFC17/0x19`) to `/dev/bt_cp_ctrl` (`0x2000_1003`)
//! and relays ADSP's `BTM_CP_CTRL_CODEC_DMA_RSP` (`0x2100_2003`) back to
//! `/dev/btfmcodec_dev` (`0x5800_0007`), without pulling in XPAN Wi-Fi or `mbedtls`.
//!
//! Bit-exact opcodes, packet lengths, and CoP version decoding verified via Ghidra
//! against `XMPacketizer` / `GlinkTransport` / `KernelProxyTransport` / `XpanManager`
//! in `android.hardware.bluetooth@1.0-impl-qti.so` and kernel `btfm_codec.c`.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use log::{debug, error, info, warn};

use crate::btpower::BTFMCODEC_DEV_PATH;
use crate::protocol::{ENH_LOG_SUBCMD_GET_COP_VER, HCI_EVT_COMMAND_COMPLETE, HCI_VS_ENH_LOG_OPCODE};

pub const BT_CP_CTRL_DEV_PATH: &CStr = c"/dev/bt_cp_ctrl";

/// Common KP/CP header size: `[opcode: u32 LE][len: u32 LE]`.
pub const BTM_HEADER_LEN: usize = 8;
pub const MAX_COP_RAW_LEN: usize = 245;

// ---------------------------------------------------------------------------
// Kernel Proxy (/dev/btfmcodec_dev) Opcodes (from btfm_codec_pkt.h)
// ---------------------------------------------------------------------------

pub const BTM_KP_MASTER_CONFIG_REQ: u32 = 0x5000_0002;
pub const BTM_KP_MASTER_CONFIG_RSP: u32 = 0x5000_0003;
pub const BTM_KP_MASTER_SHUTDOWN_REQ: u32 = 0x5000_0004;
pub const BTM_KP_MASTER_SHUTDOWN_RSP: u32 = 0x5000_0005;
pub const BTM_KP_ADSP_STATE_IND: u32 = 0x5800_0003;
pub const BTM_KP_CODEC_CONFIG_DMA_REQ: u32 = 0x5800_0006;
pub const BTM_KP_CODEC_CONFIG_DMA_RSP: u32 = 0x5800_0007;

// ---------------------------------------------------------------------------
// Connectivity Proxy (/dev/bt_cp_ctrl GLINK) Opcodes (from XMPacketizer)
// ---------------------------------------------------------------------------

pub const BTM_CP_COP_VER_IND: u32 = 0x2000_0002;
pub const BTM_CP_MASTER_CONFIG_REQ: u32 = 0x2000_1000;
pub const BTM_CP_MASTER_SHUTDOWN_REQ: u32 = 0x2000_1001;
pub const BTM_CP_CODEC_DMA_REQ: u32 = 0x2000_1003;

pub const BTM_CP_ADSP_STATE_IND: u32 = 0x2100_0002;
pub const BTM_CP_MASTER_CONFIG_RSP: u32 = 0x2100_2000;
pub const BTM_CP_MASTER_SHUTDOWN_RSP: u32 = 0x2100_2001;
pub const BTM_CP_CODEC_DMA_RSP: u32 = 0x2100_2003;

/// Default `Cp_Cop_Ver_Info_Init()` fallback table (17 bytes = 1 count + 8 pairs)
/// extracted bit-exact from `XpanManager::Cp_Cop_Ver_Info_Init` @ `0x253768`.
pub const DEFAULT_COP_VER_RAW: [u8; 17] = [
    0x08, // 8 codec entries
    0x04, 0x02, // idx 0
    0x02, 0x00, // idx 1
    0x02, 0x04, // idx 2
    0x00, 0x00, // idx 3
    0x01, 0x01, // idx 4
    0x01, 0x00, // idx 5
    0x01, 0x04, // idx 6
    0x00, 0x00, // idx 7
];

/// Stack-allocated CoP version table (`[num_codecs, use_0, sup_0, ...]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopVersionInfo {
    raw: [u8; MAX_COP_RAW_LEN],
    len: usize,
}

impl Default for CopVersionInfo {
    fn default() -> Self {
        let mut raw = [0u8; MAX_COP_RAW_LEN];
        raw[..DEFAULT_COP_VER_RAW.len()].copy_from_slice(&DEFAULT_COP_VER_RAW);
        Self { raw, len: DEFAULT_COP_VER_RAW.len() }
    }
}

impl CopVersionInfo {
    /// Creates a `CopVersionInfo` from raw `[num_codecs, use_0, sup_0, ...]` bytes.
    pub fn from_raw(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > MAX_COP_RAW_LEN {
            return None;
        }
        let num = bytes[0] as usize;
        if num == 0 || bytes.len() < 1 + num * 2 {
            return None;
        }
        let exact = (1 + num * 2).min(MAX_COP_RAW_LEN);
        let mut raw = [0u8; MAX_COP_RAW_LEN];
        raw[..exact].copy_from_slice(&bytes[..exact]);
        Some(Self { raw, len: exact })
    }

    /// Parses the Command Complete payload (WITHOUT leading H4 `0x04`) from
    /// `HCI_VS_ENH_LOG_OPCODE` (`0xFC17`) sub-cmd `0x19` (`GetCoPVersion`),
    /// matching `PatchDLManager::GetCoPVersion` @ `0x1c29ac`.
    pub fn parse_hci_event(evt: &[u8]) -> Option<Self> {
        if evt.len() < 9 || evt[0] != HCI_EVT_COMMAND_COMPLETE {
            return None;
        }
        let opcode = u16::from_le_bytes([evt[3], evt[4]]);
        let status = evt[5];
        let subcmd = evt[6];
        if opcode != HCI_VS_ENH_LOG_OPCODE || status != 0 || subcmd != ENH_LOG_SUBCMD_GET_COP_VER {
            return None;
        }
        let num = (evt[7] & 0x7F) as usize;
        if num == 0 {
            return None;
        }
        let needed = (num * 2 + 1).min(MAX_COP_RAW_LEN);
        if 7 + needed > evt.len() {
            return None;
        }
        Self::from_raw(&evt[7..7 + needed])
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw[..self.len]
    }

    /// Decodes `GetCopVersionInUse()[idx]` (`raw[1 + 2*idx]`):
    /// `(b & 3) != 0 => 2`, else `(b & 4) != 0 => 3`, else `b`.
    #[inline]
    fn in_use_at(&self, idx: usize) -> u8 {
        let num = self.raw[0] as usize;
        let off = 1 + idx * 2;
        if idx >= num || off >= self.len {
            return 0;
        }
        let b = self.raw[off];
        if (b & 0x03) != 0 {
            2
        } else if (b & 0x04) != 0 {
            3
        } else {
            b
        }
    }

    /// Decodes `GetCopVersionSupported()[idx]` (`raw[2 + 2*idx]`):
    /// `(b & 1) != 0 => 1`, else `(b & 2) != 0 => 2`, else `(b & 4) != 0 => 3`, else `b`.
    #[inline]
    fn supported_at(&self, idx: usize) -> u8 {
        let num = self.raw[0] as usize;
        let off = 2 + idx * 2;
        if idx >= num || off >= self.len {
            return 0;
        }
        let b = self.raw[off];
        if (b & 0x01) != 0 {
            1
        } else if (b & 0x02) != 0 {
            2
        } else if (b & 0x04) != 0 {
            3
        } else {
            b
        }
    }

    /// Bit-exact equivalent of `XMPacketizer::conn_proxy_transport_mngr_get_cop_ver`
    /// (`stream_id`: `1` = `BTAUDIO_TX` source, `2` = `BTAUDIO_RX` sink).
    pub fn resolve_cop_ver(&self, codec_id: u8, sample_rate: u32, stream_id: u8) -> u8 {
        match stream_id {
            1 => self.resolve_src_cop_ver(codec_id, sample_rate),
            2 => self.resolve_sink_cop_ver(codec_id, sample_rate),
            _ => 0,
        }
    }

    fn resolve_src_cop_ver(&self, codec_id: u8, sample_rate: u32) -> u8 {
        match codec_id {
            1 | 2 | 12 | 13 | 14 => self.in_use_at(2),
            5 => self.in_use_at(1),
            6 | 8 | 9 | 10 => self.in_use_at(5),
            7 | 11 => self.in_use_at(4),
            15 => {
                if sample_rate == 8000 || sample_rate == 16000 {
                    4
                } else {
                    self.in_use_at(4)
                }
            }
            _ => 0,
        }
    }

    fn resolve_sink_cop_ver(&self, codec_id: u8, sample_rate: u32) -> u8 {
        match codec_id {
            0..=4 | 12 | 13 | 14 => self.supported_at(0),
            5 => self.supported_at(1),
            6 | 8 | 9 | 10 => self.supported_at(5),
            7 | 11 => self.supported_at(4),
            15 => {
                if sample_rate == 8000 || sample_rate == 16000 {
                    4
                } else {
                    self.supported_at(4)
                }
            }
            _ => 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Pure Zero-Alloc Packet Translation (Host Unit-Testable)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeAction {
    /// Write `len` bytes from caller's `out` buffer to `/dev/bt_cp_ctrl`.
    SendToCp(usize),
    /// Write `len` bytes from caller's `out` buffer to `/dev/btfmcodec_dev`.
    SendToKp(usize),
    /// ADSP transitioned back online: re-send cached CoP version (`0x2000_0002`) to CP.
    ResendCopToCp,
    /// Packet logged or ignored (not applicable to non-XPAN BT offload).
    Ignore,
}

/// Frames `XM_CP_COP_VER_IND` (`0x2000_0002`) into `out`. Returns total byte length.
pub fn build_cp_cop_ver_pkt(cop: &CopVersionInfo, out: &mut [u8; 264]) -> usize {
    let payload = cop.as_bytes();
    out[0..4].copy_from_slice(&BTM_CP_COP_VER_IND.to_le_bytes());
    out[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out[8..8 + payload.len()].copy_from_slice(payload);
    BTM_HEADER_LEN + payload.len()
}

/// Translates an incoming Kernel Proxy (`/dev/btfmcodec_dev`) packet into a CP packet.
pub fn translate_kp_packet(pkt: &[u8], cop: &CopVersionInfo, out: &mut [u8; 264]) -> BridgeAction {
    if pkt.len() < BTM_HEADER_LEN + 1 {
        return BridgeAction::Ignore;
    }
    let opcode = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    let plen = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]) as usize;
    if BTM_HEADER_LEN + plen > pkt.len() || BTM_HEADER_LEN + plen + 1 > out.len() {
        return BridgeAction::Ignore;
    }
    let payload = &pkt[BTM_HEADER_LEN..BTM_HEADER_LEN + plen];

    match opcode {
        BTM_KP_CODEC_CONFIG_DMA_REQ if plen == 11 => {
            let stream_id = payload[0];
            let sample_rate = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
            let codec_id = payload[7];
            let cop_ver = cop.resolve_cop_ver(codec_id, sample_rate, stream_id);

            let out_plen = (plen + 1) as u32;
            out[0..4].copy_from_slice(&BTM_CP_CODEC_DMA_REQ.to_le_bytes());
            out[4..8].copy_from_slice(&out_plen.to_le_bytes());
            out[8..8 + plen].copy_from_slice(payload);
            out[8 + plen] = cop_ver;

            info!(
                "KP->CP CODEC_DMA_REQ: stream={} rate={} bits={} ch={} codec={} lpaif={} inf={} mask=0x{:02x} cop_ver={}",
                stream_id,
                sample_rate,
                payload[5],
                payload[6],
                codec_id,
                payload[8],
                payload[9],
                payload[10],
                cop_ver,
            );
            BridgeAction::SendToCp(BTM_HEADER_LEN + plen + 1)
        }
        BTM_KP_MASTER_CONFIG_REQ if plen == 13 => {
            let stream_id = payload[0];
            let sample_rate = u32::from_le_bytes([payload[5], payload[6], payload[7], payload[8]]);
            let codec_id = payload[12];
            let cop_ver = cop.resolve_cop_ver(codec_id, sample_rate, stream_id);

            let out_plen = (plen + 1) as u32;
            out[0..4].copy_from_slice(&BTM_CP_MASTER_CONFIG_REQ.to_le_bytes());
            out[4..8].copy_from_slice(&out_plen.to_le_bytes());
            out[8..8 + plen].copy_from_slice(payload);
            out[8 + plen] = cop_ver;

            info!(
                "KP->CP MASTER_CONFIG_REQ: stream={} rate={} codec={} cop_ver={}",
                stream_id, sample_rate, codec_id, cop_ver
            );
            BridgeAction::SendToCp(BTM_HEADER_LEN + plen + 1)
        }
        BTM_KP_MASTER_SHUTDOWN_REQ if plen >= 1 => {
            out[0..4].copy_from_slice(&BTM_CP_MASTER_SHUTDOWN_REQ.to_le_bytes());
            out[4..8].copy_from_slice(&(plen as u32).to_le_bytes());
            out[8..8 + plen].copy_from_slice(payload);
            info!("KP->CP MASTER_SHUTDOWN_REQ: stream={}", payload[0]);
            BridgeAction::SendToCp(BTM_HEADER_LEN + plen)
        }
        BTM_KP_ADSP_STATE_IND if plen >= 4 => {
            let action = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            info!("KP ADSP_STATE_IND: action={action}");
            if action == 1 {
                BridgeAction::ResendCopToCp
            } else {
                BridgeAction::Ignore
            }
        }
        _ => {
            debug!("Ignoring KP packet opcode=0x{opcode:08x} len={plen}");
            BridgeAction::Ignore
        }
    }
}

/// Translates an incoming Connectivity Proxy (`/dev/bt_cp_ctrl`) packet into a KP packet.
pub fn translate_cp_packet(pkt: &[u8], out: &mut [u8; 264]) -> BridgeAction {
    if pkt.len() < BTM_HEADER_LEN + 1 {
        return BridgeAction::Ignore;
    }
    let opcode = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    let plen = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]) as usize;
    if BTM_HEADER_LEN + plen > pkt.len() || BTM_HEADER_LEN + plen > out.len() {
        return BridgeAction::Ignore;
    }
    let payload = &pkt[BTM_HEADER_LEN..BTM_HEADER_LEN + plen];

    match opcode {
        BTM_CP_CODEC_DMA_RSP if plen == 2 => {
            out[0..4].copy_from_slice(&BTM_KP_CODEC_CONFIG_DMA_RSP.to_le_bytes());
            out[4..8].copy_from_slice(&(plen as u32).to_le_bytes());
            out[8..8 + plen].copy_from_slice(payload);
            info!("CP->KP CODEC_DMA_RSP: stream={} status={}", payload[0], payload[1]);
            BridgeAction::SendToKp(BTM_HEADER_LEN + plen)
        }
        BTM_CP_MASTER_CONFIG_RSP if plen == 2 => {
            out[0..4].copy_from_slice(&BTM_KP_MASTER_CONFIG_RSP.to_le_bytes());
            out[4..8].copy_from_slice(&(plen as u32).to_le_bytes());
            out[8..8 + plen].copy_from_slice(payload);
            info!("CP->KP MASTER_CONFIG_RSP: stream={} status={}", payload[0], payload[1]);
            BridgeAction::SendToKp(BTM_HEADER_LEN + plen)
        }
        BTM_CP_MASTER_SHUTDOWN_RSP if plen == 2 => {
            out[0..4].copy_from_slice(&BTM_KP_MASTER_SHUTDOWN_RSP.to_le_bytes());
            out[4..8].copy_from_slice(&(plen as u32).to_le_bytes());
            out[8..8 + plen].copy_from_slice(payload);
            info!("CP->KP MASTER_SHUTDOWN_RSP: stream={} status={}", payload[0], payload[1]);
            BridgeAction::SendToKp(BTM_HEADER_LEN + plen)
        }
        BTM_CP_ADSP_STATE_IND if plen >= 1 => {
            let active = payload[0] == 1;
            info!("CP ADSP_STATE_IND: active={active}");
            if active {
                BridgeAction::ResendCopToCp
            } else {
                BridgeAction::Ignore
            }
        }
        _ => {
            debug!("Ignoring CP packet opcode=0x{opcode:08x} len={plen}");
            BridgeAction::Ignore
        }
    }
}

// ---------------------------------------------------------------------------
// Single-`epoll` Live KP <-> CP Audio Bridge Thread
// ---------------------------------------------------------------------------

const TOK_KP: u64 = 1;
const TOK_CP: u64 = 2;
const TOK_NOTIFY: u64 = 3;
const TOK_STOP: u64 = 4;

struct SharedCopState {
    cop: CopVersionInfo,
    has_controller_cop: bool,
}

/// Long-lived daemon handle to the KP (`/dev/btfmcodec_dev`) <-> CP (`/dev/bt_cp_ctrl`)
/// audio offload proxy bridge.
pub struct CpAudioBridge {
    cop_state: Arc<Mutex<SharedCopState>>,
    notify_evt: OwnedFd,
    stop_evt: OwnedFd,
    worker: Option<JoinHandle<()>>,
}

impl CpAudioBridge {
    /// Spawns the single-`epoll` KP<->CP audio bridge thread.
    /// Must be called AFTER `sync_btfmcodec_cp_support(true)` has closed its ioctl fd.
    pub fn start() -> io::Result<Arc<Self>> {
        let notify_evt = create_eventfd()?;
        let stop_evt = create_eventfd()?;
        let notify_worker = dup_cloexec(notify_evt.as_raw_fd())?;
        let stop_worker = dup_cloexec(stop_evt.as_raw_fd())?;
        let cop_state = Arc::new(Mutex::new(SharedCopState {
            cop: CopVersionInfo::default(),
            has_controller_cop: false,
        }));

        let worker_state = Arc::clone(&cop_state);
        let worker = thread::Builder::new()
            .name("bt_cp_bridge".into())
            .spawn(move || {
                run_bridge_loop(worker_state, notify_worker, stop_worker);
            })?;

        Ok(Arc::new(Self {
            cop_state,
            notify_evt,
            stop_evt,
            worker: Some(worker),
        }))
    }

    /// Updates the cached controller CoP version table (from HCI `0xFC17/0x19`) and
    /// immediately pushes `XM_CP_COP_VER_IND` (`0x2000_0002`) to `/dev/bt_cp_ctrl`.
    pub fn update_cop_version(&self, cop: CopVersionInfo) {
        {
            let mut g = self.cop_state.lock().unwrap_or_else(|e| e.into_inner());
            g.cop = cop;
            g.has_controller_cop = true;
        }
        signal_eventfd(self.notify_evt.as_raw_fd());
    }
}

impl Drop for CpAudioBridge {
    fn drop(&mut self) {
        signal_eventfd(self.stop_evt.as_raw_fd());
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn open_char_dev(path: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: `path` is a valid static NUL-terminated CStr.
    let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: `raw` is a newly opened valid file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn write_all_fd(fd: RawFd, data: &[u8]) -> io::Result<()> {
    let mut off = 0usize;
    while off < data.len() {
        // SAFETY: `data[off..]` is valid readable memory.
        let n = unsafe {
            libc::write(fd, data[off..].as_ptr().cast::<libc::c_void>(), data.len() - off)
        };
        if n > 0 {
            off += n as usize;
        } else if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short zero write"));
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
                // SAFETY: `pfd` is a valid `pollfd`.
                let _ = unsafe { libc::poll(&mut pfd, 1, 50) };
                continue;
            }
            return Err(err);
        }
    }
    Ok(())
}

fn send_cop_ind(cp_fd: RawFd, cop: &CopVersionInfo) {
    let mut pkt = [0u8; 264];
    let n = build_cp_cop_ver_pkt(cop, &mut pkt);
    match write_all_fd(cp_fd, &pkt[..n]) {
        Ok(()) => info!("Sent XM_CP_COP_VER_IND (0x20000002, {} bytes) to /dev/bt_cp_ctrl", n),
        Err(e) => warn!("Failed sending XM_CP_COP_VER_IND to /dev/bt_cp_ctrl: {e}"),
    }
}

fn run_bridge_loop(
    cop_state: Arc<Mutex<SharedCopState>>,
    notify_evt: OwnedFd,
    stop_evt: OwnedFd,
) {
    let kp_fd = match open_char_dev(BTFMCODEC_DEV_PATH) {
        Ok(fd) => {
            info!("CpAudioBridge opened /dev/btfmcodec_dev (fd={})", fd.as_raw_fd());
            fd
        }
        Err(e) => {
            warn!("CpAudioBridge: unable to open /dev/btfmcodec_dev: {e}; bridge disabled");
            return;
        }
    };

    let mut cp_fd: Option<OwnedFd> = match open_char_dev(BT_CP_CTRL_DEV_PATH) {
        Ok(fd) => {
            info!("CpAudioBridge opened /dev/bt_cp_ctrl (fd={})", fd.as_raw_fd());
            Some(fd)
        }
        Err(e) => {
            warn!("CpAudioBridge: unable to open /dev/bt_cp_ctrl: {e}");
            None
        }
    };

    let Ok(epfd) = create_epoll() else {
        error!("CpAudioBridge: epoll_create1 failed");
        return;
    };

    let _ = epoll_add(epfd.as_raw_fd(), kp_fd.as_raw_fd(), libc::EPOLLIN as u32, TOK_KP);
    let _ = epoll_add(epfd.as_raw_fd(), notify_evt.as_raw_fd(), libc::EPOLLIN as u32, TOK_NOTIFY);
    let _ = epoll_add(epfd.as_raw_fd(), stop_evt.as_raw_fd(), libc::EPOLLIN as u32, TOK_STOP);
    if let Some(ref cp) = cp_fd {
        let _ = epoll_add(
            epfd.as_raw_fd(),
            cp.as_raw_fd(),
            (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP) as u32,
            TOK_CP,
        );
    }

    // Push initial CoP version if controller bringup already populated it before open completed.
    if let Some(ref cp) = cp_fd {
        let snap = {
            let g = cop_state.lock().unwrap_or_else(|e| e.into_inner());
            if g.has_controller_cop { Some(g.cop) } else { None }
        };
        if let Some(cop) = snap {
            send_cop_ind(cp.as_raw_fd(), &cop);
        }
    }

    let mut rx_buf = [0u8; 264];
    let mut tx_buf = [0u8; 264];
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 8];
    let mut adsp_in_reset = false;

    'bridge: loop {
        // SAFETY: `events` is a valid writable array.
        let n = unsafe {
            libc::epoll_wait(
                epfd.as_raw_fd(),
                events.as_mut_ptr(),
                events.len() as libc::c_int,
                -1,
            )
        };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            error!("CpAudioBridge: epoll_wait error: {}", io::Error::last_os_error());
            break;
        }

        for ev in &events[..n as usize] {
            match ev.u64 {
                TOK_STOP => {
                    drain_u64_fd(stop_evt.as_raw_fd());
                    break 'bridge;
                }
                TOK_NOTIFY => {
                    drain_u64_fd(notify_evt.as_raw_fd());
                    if cp_fd.is_none() {
                        if let Ok(fd) = open_char_dev(BT_CP_CTRL_DEV_PATH) {
                            info!("CpAudioBridge opened /dev/bt_cp_ctrl (fd={})", fd.as_raw_fd());
                            let _ = epoll_add(
                                epfd.as_raw_fd(),
                                fd.as_raw_fd(),
                                (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP) as u32,
                                TOK_CP,
                            );
                            cp_fd = Some(fd);
                        }
                    }
                    if let Some(ref cp) = cp_fd {
                        let cop = cop_state.lock().unwrap_or_else(|e| e.into_inner()).cop;
                        send_cop_ind(cp.as_raw_fd(), &cop);
                    }
                }
                TOK_KP => {
                    // SAFETY: `rx_buf` is valid writable stack memory.
                    let r = unsafe {
                        libc::read(
                            kp_fd.as_raw_fd(),
                            rx_buf.as_mut_ptr().cast::<libc::c_void>(),
                            rx_buf.len(),
                        )
                    };
                    if r <= 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() != io::ErrorKind::Interrupted
                            && err.kind() != io::ErrorKind::WouldBlock
                        {
                            warn!("CpAudioBridge: /dev/btfmcodec_dev read error: {err}");
                        }
                        continue;
                    }
                    let cop = cop_state.lock().unwrap_or_else(|e| e.into_inner()).cop;
                    match translate_kp_packet(&rx_buf[..r as usize], &cop, &mut tx_buf) {
                        BridgeAction::SendToCp(len) => {
                            if cp_fd.is_none() {
                                if let Ok(fd) = open_char_dev(BT_CP_CTRL_DEV_PATH) {
                                    let _ = epoll_add(
                                        epfd.as_raw_fd(),
                                        fd.as_raw_fd(),
                                        (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP) as u32,
                                        TOK_CP,
                                    );
                                    cp_fd = Some(fd);
                                }
                            }
                            if let Some(ref cp) = cp_fd {
                                if let Err(e) = write_all_fd(cp.as_raw_fd(), &tx_buf[..len]) {
                                    error!("CpAudioBridge: write to /dev/bt_cp_ctrl failed: {e}");
                                }
                            } else {
                                warn!("CpAudioBridge: /dev/bt_cp_ctrl unavailable for KP packet");
                            }
                        }
                        BridgeAction::ResendCopToCp => {
                            if let Some(ref cp) = cp_fd {
                                send_cop_ind(cp.as_raw_fd(), &cop);
                            }
                        }
                        BridgeAction::SendToKp(_) | BridgeAction::Ignore => {}
                    }
                }
                TOK_CP => {
                    let Some(ref cp) = cp_fd else {
                        continue;
                    };
                    // SAFETY: `rx_buf` is valid writable stack memory.
                    let r = unsafe {
                        libc::read(
                            cp.as_raw_fd(),
                            rx_buf.as_mut_ptr().cast::<libc::c_void>(),
                            rx_buf.len(),
                        )
                    };
                    if r < 0 {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::ENETRESET) {
                            if !adsp_in_reset {
                                warn!("CpAudioBridge: /dev/bt_cp_ctrl GLINK in reset (ENETRESET)");
                                adsp_in_reset = true;
                            }
                        } else if err.kind() != io::ErrorKind::Interrupted
                            && err.kind() != io::ErrorKind::WouldBlock
                        {
                            warn!("CpAudioBridge: /dev/bt_cp_ctrl read error: {err}");
                        }
                        continue;
                    }
                    if adsp_in_reset {
                        info!("CpAudioBridge: ADSP GLINK back online; re-sending CoP version");
                        adsp_in_reset = false;
                        let cop = cop_state.lock().unwrap_or_else(|e| e.into_inner()).cop;
                        send_cop_ind(cp.as_raw_fd(), &cop);
                    }
                    if r == 0 {
                        continue;
                    }
                    match translate_cp_packet(&rx_buf[..r as usize], &mut tx_buf) {
                        BridgeAction::SendToKp(len) => {
                            if let Err(e) = write_all_fd(kp_fd.as_raw_fd(), &tx_buf[..len]) {
                                error!("CpAudioBridge: write to /dev/btfmcodec_dev failed: {e}");
                            }
                        }
                        BridgeAction::ResendCopToCp => {
                            let cop = cop_state.lock().unwrap_or_else(|e| e.into_inner()).cop;
                            send_cop_ind(cp.as_raw_fd(), &cop);
                        }
                        BridgeAction::SendToCp(_) | BridgeAction::Ignore => {}
                    }
                }
                _ => {}
            }
        }
    }

    info!("CpAudioBridge stopped cleanly");
}

fn create_eventfd() -> io::Result<OwnedFd> {
    let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn create_epoll() -> io::Result<OwnedFd> {
    let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn dup_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
    let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn epoll_add(epfd: RawFd, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
    let mut ev = libc::epoll_event { events, u64: token };
    let rc = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut ev) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[inline]
fn signal_eventfd(fd: RawFd) {
    let val: u64 = 1;
    let _ = unsafe { libc::write(fd, (&val as *const u64).cast::<libc::c_void>(), 8) };
}

#[inline]
fn drain_u64_fd(fd: RawFd) {
    let mut val: u64 = 0;
    let _ = unsafe { libc::read(fd, (&mut val as *mut u64).cast::<libc::c_void>(), 8) };
}
