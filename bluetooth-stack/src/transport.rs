// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Single-`epoll` real-time UART + IBS transport engine, Orne/Hamilton firmware
//! bringup orchestrator, Powered-Off Finder (FMD) shutdown path, and deterministic
//! SSR recovery.
//!
//! Architecture:
//! - **Control plane** (`open`/`close`/FMD/LMP registration) is strictly decoupled from the
//!   **data plane** via pre-allocated lock-free packet rings (`MpscPacketRing<128>` TX,
//!   `SpscPacketRing<128>` RX).
//! - **UART I/O thread**: single `epoll_wait` loop multiplexing:
//!   - `uart_fd` (`EPOLLIN | EPOLLERR | EPOLLHUP`, dynamically adding `EPOLLOUT` on backpressure)
//!   - `tx_eventfd` (coalesced Binder TX wakeup)
//!   - `stop_eventfd` (graceful shutdown / SSR cancellation)
//!   - 5 `CLOCK_MONOTONIC` `timerfd`s (TX idle 250 ms, WACK retransmit 10 ms,
//!     UART clock vote-off 100 ms, RX spurious-wake 3000 ms, wakelock release delay 150 ms)
//! - **RX Dispatch thread**: lock-free consumer of `SpscPacketRing<128>` woken by `rx_eventfd`,
//!   delivering borrowed `&[u8]` slices to AIDL `IBluetoothHciCallbacks` with ZERO heap
//!   allocation and ZERO blocking of UART RX or IBS `0xFD`/`0xFC` acks.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use log::{debug, error, info, warn};

use crate::btpower::{BtPower, FMD_OP_ENABLE};
use crate::cp_bridge::CopVersionInfo;
use crate::h4_neon::{
    H4Parser, H4Sink, MpscPacketRing, RingError, SpscPacketRing, H4_CMD, H4_EVT, IBS_SLEEP_IND,
    IBS_WAKE_ACK, IBS_WAKE_IND, MAX_HCI_PACKET_LEN,
};
use crate::ibs::{
    IbsActions, IbsFsm, CLOSE_SLEEP_IND_WAIT_MS, DEFAULT_WAKELOCK_RELEASE_DELAY_MS,
    IDLE_TIMEOUT_MS, SPURIOUS_WAKE_TIMEOUT_MS, VOTE_OFF_DELAY_MS, WACK_RETRANS_MS,
};
use crate::patch::{
    inspect_patch_image, load_ble_rssi_offsets, load_local_bd_addr, patch_nvm_in_place,
    resolve_firmware_set, wrap_nvm_with_calibration, FirmwareSet, NvmPatchConfig, PatchKind,
    SocType, FW_SEARCH_DIRS,
};
use crate::protocol::{
    build_fmd_config_v2_cmd, build_fmd_set_mode_cmd, build_fmd_write_eids_cmd,
    cmd_enh_controller_log, cmd_get_addon_features, cmd_get_board_id, cmd_get_build_info,
    cmd_get_cop_version, cmd_hci_reset, cmd_patch_config, cmd_patch_ver_req, cmd_set_baudrate,
    frame_acl_patch_chunk, frame_edl_patch_chunk, is_get_dbg_info_cmd, is_lmp_async_event,
    is_lmp_register_event, match_command_complete, parse_board_id_event,
    parse_bqr_root_inflammation, parse_build_info_event, parse_lmp_async_event,
    parse_patch_ver_event, FmdConfig, ParsedLmpAsyncEvent, ACL_PATCH_CHUNK_MAX,
    EDL_GET_BOARD_ID_CMD, EDL_GET_BUILD_INFO_CMD, EDL_PATCH_CHUNK_MAX, ENH_LOG_SUBCMD_GET_COP_VER,
    ENH_LOG_SUBCMD_SET, FMD_EID_LEN, FMD_MAX_EIDS, FMD_WRITE_CHUNK_MAX, HCI_EVT_COMMAND_COMPLETE,
    HCI_EVT_VENDOR_SPECIFIC, HCI_RESET_OPCODE, HCI_RESET_PAYLOAD, HCI_VS_EDL_OPCODE,
    HCI_VS_ENH_LOG_OPCODE, HCI_VS_FMD_OPCODE, HCI_VS_GET_ADDON_FEATURES_OPCODE,
    HCI_VS_PRE_SHUTDOWN_OPCODE, HCI_VS_PRE_SHUTDOWN_PAYLOAD, HCI_VS_SET_BAUDRATE_OPCODE,
    ORNE_ELF_PATCH_CONFIG_ACL_OPT, ORNE_NVM_PATCH_CONFIG_ACL_OPT,
};
use crate::uart::UartPort;
use crate::wakelock::WakeLock;

const RING_CAPACITY: usize = 64;
const BRINGUP_IO_TIMEOUT: Duration = Duration::from_millis(3000);
const BRINGUP_OPT_CMD_TIMEOUT: Duration = Duration::from_millis(500);
const SHUTDOWN_CMD_TIMEOUT: Duration = Duration::from_millis(1000);
const FMD_CMD_TIMEOUT: Duration = Duration::from_millis(2000);
const TX_RING_FULL_TIMEOUT: Duration = Duration::from_millis(200);
const UART_RX_CHUNK_BYTES: usize = 2048;
const CLOSE_SLEEP_WAIT_CAP_MS: u64 = 200;
const VOTE_OFF_RETRY_MS: u64 = 50;

// Epoll event tokens (low integers, zero heap pointers).
const TOK_UART: u64 = 1;
const TOK_TX_EVT: u64 = 2;
const TOK_STOP_EVT: u64 = 3;
const TOK_TMR_IDLE: u64 = 4;
const TOK_TMR_WACK: u64 = 5;
const TOK_TMR_VOTE_OFF: u64 = 6;
const TOK_TMR_SPURIOUS: u64 = 7;
const TOK_TMR_WAKELOCK: u64 = 8;

/// Static configuration probed once from Android system properties (read-only).
#[derive(Debug, Clone)]
pub struct HalConfig {
    pub sibs_enabled: bool,
    pub wakelock_delay_ms: u64,
    pub is_onyx_device: bool,
    pub is_cn_hwc: bool,
    pub nvm_overwrite_enabled: bool,
    pub bdaddr_prop_fallback: Option<String>,
    pub soclog_enable: u8,
    pub patch_through_acl_override: Option<bool>,
}

impl Default for HalConfig {
    fn default() -> Self {
        Self {
            sibs_enabled: true,
            wakelock_delay_ms: DEFAULT_WAKELOCK_RELEASE_DELAY_MS,
            is_onyx_device: true,
            is_cn_hwc: false,
            nvm_overwrite_enabled: true,
            bdaddr_prop_fallback: None,
            soclog_enable: 0,
            patch_through_acl_override: None,
        }
    }
}

/// Callback sink delivered to the RX Dispatch thread (implemented by AIDL layer).
pub trait HciEventReceiver: Send + Sync + 'static {
    fn on_hci_packet(&self, pkt_type: u8, payload: &[u8]);
    fn on_lmp_register_status(&self, success: bool);
    fn on_lmp_async_event(&self, evt: ParsedLmpAsyncEvent);
    fn on_controller_error(&self, hw_error_code: u8);
}

/// Shared Powered-Off Finder (FMD) state accessed by `IBluetoothFinder` and shutdown teardown.
pub struct FmdState {
    inner: Mutex<FmdStateInner>,
}

struct FmdStateInner {
    enabled: bool,
    num_eids: usize,
    eids_raw: [u8; FMD_MAX_EIDS * FMD_EID_LEN],
    cfg: FmdConfig,
}

impl FmdState {
    pub fn new(initial_enabled: bool) -> Self {
        Self {
            inner: Mutex::new(FmdStateInner {
                enabled: initial_enabled,
                num_eids: 0,
                eids_raw: [0u8; FMD_MAX_EIDS * FMD_EID_LEN],
                cfg: FmdConfig::default(),
            }),
        }
    }

    pub fn set_mode(&self, enabled: bool) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.enabled = enabled;
    }

    pub fn get_mode(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).enabled
    }

    pub fn set_eids(&self, eids: &[[u8; FMD_EID_LEN]]) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let count = eids.len().min(FMD_MAX_EIDS);
        for (i, eid) in eids[..count].iter().enumerate() {
            let off = i * FMD_EID_LEN;
            g.eids_raw[off..off + FMD_EID_LEN].copy_from_slice(eid);
        }
        g.num_eids = count;
    }

    pub fn eid_count(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).num_eids
    }

    fn snapshot_if_ready(&self) -> Option<(u8, Vec<u8>, FmdConfig)> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.enabled || g.num_eids == 0 {
            return None;
        }
        let total = g.num_eids * FMD_EID_LEN;
        Some((g.num_eids as u8, g.eids_raw[..total].to_vec(), g.cfg))
    }
}

/// Controller metadata captured during bringup (exposed in `dumpsys`).
#[derive(Debug, Clone)]
pub struct ControllerInfo {
    pub soc_type: SocType,
    pub chipset_ver: u64,
    pub soc_ver: u32,
    pub baud_bps: u32,
    pub bd_addr_lsb: [u8; 6],
    pub fw_build_info: String,
    pub cop_ver: CopVersionInfo,
    pub rxd_wakeup_enabled: bool,
    pub unified_hci: bool,
    pub patch_through_acl: bool,
}

/// Lock-free atomic transport counters (exposed in `dumpsys`).
#[derive(Default)]
pub struct TransportStats {
    pub tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
    pub ibs_tx_wakes: AtomicU64,
    pub ibs_tx_sleeps: AtomicU64,
    pub ibs_rx_wakes: AtomicU64,
    pub ibs_rx_sleeps: AtomicU64,
    pub ssr_events: AtomicU64,
}

/// Waiter used to synchronize internal FMD `0xFC37` command completions during shutdown.
struct InternalCmdWaiter {
    lock: Mutex<Option<u8>>,
    cv: Condvar,
}

impl InternalCmdWaiter {
    fn new() -> Self {
        Self { lock: Mutex::new(None), cv: Condvar::new() }
    }

    fn reset(&self) {
        *self.lock.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn signal(&self, status: u8) {
        let mut g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some(status);
        self.cv.notify_all();
    }

    fn wait_timeout(&self, timeout: Duration) -> Option<u8> {
        let g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let (res, _) = self
            .cv
            .wait_timeout_while(g, timeout, |v| v.is_none())
            .unwrap_or_else(|e| e.into_inner());
        *res
    }
}

/// Waiter signaled when RX `SLEEP_IND` (`0xFE`) arrives during graceful `close()`.
struct SleepIndWaiter {
    lock: Mutex<bool>,
    cv: Condvar,
}

impl SleepIndWaiter {
    fn new() -> Self {
        Self { lock: Mutex::new(false), cv: Condvar::new() }
    }

    fn reset(&self) {
        *self.lock.lock().unwrap_or_else(|e| e.into_inner()) = false;
    }

    fn signal(&self) {
        let mut g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        *g = true;
        self.cv.notify_all();
    }

    fn wait_timeout(&self, timeout: Duration) -> bool {
        let g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let (res, _) = self
            .cv
            .wait_timeout_while(g, timeout, |v| !*v)
            .unwrap_or_else(|e| e.into_inner());
        *res
    }
}

/// Active running Bluetooth transport session (created on `initialize()`, destroyed on `close()`).
pub struct BluetoothTransport {
    info: ControllerInfo,
    stats: Arc<TransportStats>,
    tx_ring: Arc<MpscPacketRing<RING_CAPACITY>>,
    tx_eventfd: OwnedFd,
    stop_eventfd: OwnedFd,
    rx_stop_eventfd: OwnedFd,
    ibs: Arc<IbsFsm>,
    ssr_triggered: Arc<AtomicBool>,
    bqr_root_infl_enabled: AtomicBool,
    internal_cmd_waiter: Arc<InternalCmdWaiter>,
    internal_cmd_opcode: Arc<AtomicU16>,
    sleep_waiter: Arc<SleepIndWaiter>,
    force_sleep_flag: Arc<AtomicBool>,
    io_thread: Option<JoinHandle<()>>,
    rx_thread: Option<JoinHandle<()>>,
    btpower: Option<BtPower>,
    fmd_state: Arc<FmdState>,
    closed: AtomicBool,
}

impl BluetoothTransport {
    /// Powers on the SoC, runs the bit-exact Orne/Hamilton UART bringup + firmware/NVM
    /// download + HCI Reset, and spawns the `epoll` UART thread and RX dispatch thread.
    pub fn open(
        cfg: &HalConfig,
        receiver: Arc<dyn HciEventReceiver>,
        fmd_state: Arc<FmdState>,
    ) -> io::Result<Self> {
        let wakelock = Arc::new(WakeLock::open());
        wakelock.acquire();

        let mut btpower = BtPower::open()?;
        let chipset_id =
            btpower.get_chipset_id().unwrap_or_else(|_| "qcom,wcn7750-bt".to_string());
        let soc_type = SocType::from_chipset_id(&chipset_id);
        info!("BtPower chipset_id='{}' -> soc={:?}", chipset_id, soc_type);

        btpower.power_cycle_on()?;
        let mut uart = UartPort::open()?;

        let info = match run_soc_bringup(&btpower, &mut uart, soc_type, cfg) {
            Ok(info) => info,
            Err(e) => {
                error!("SoC bringup failed: {e}");
                uart.reset_to_boot_baud();
                drop(uart);
                let _ = btpower.set_power(false, false);
                wakelock.release();
                return Err(e);
            }
        };

        if info.soc_type.supports_power_retention() {
            match btpower.set_power(true, true) {
                Ok(state) => info!(
                    "BtPower retention enabled for {:?} (power_states=0x{:x})",
                    info.soc_type, state
                ),
                Err(e) => warn!("BtPower POWER_RETENTION failed (non-fatal): {e}"),
            }
        }

        info!(
            "Bluetooth SoC ready: {:?} chipset=0x{:016x} baud={} bps acl_dl={} fw='{}' sibs={} rxd_wake={}",
            info.soc_type,
            info.chipset_ver,
            info.baud_bps,
            info.patch_through_acl,
            info.fw_build_info,
            cfg.sibs_enabled,
            info.rxd_wakeup_enabled,
        );

        let stats = Arc::new(TransportStats::default());
        let tx_ring = Arc::new(MpscPacketRing::<RING_CAPACITY>::new());
        let rx_ring = Arc::new(SpscPacketRing::<RING_CAPACITY>::new_boxed());

        let tx_eventfd = create_eventfd()?;
        let stop_eventfd = create_eventfd()?;
        let rx_eventfd = create_eventfd()?;
        let rx_stop_eventfd = create_eventfd()?;

        // Duplicate all FDs needed by worker threads BEFORE transferring ownership.
        let tx_evt_io = dup_cloexec(tx_eventfd.as_raw_fd())?;
        let stop_evt_io = dup_cloexec(stop_eventfd.as_raw_fd())?;
        let rx_evt_io = dup_cloexec(rx_eventfd.as_raw_fd())?;
        let rx_stop_worker = dup_cloexec(rx_stop_eventfd.as_raw_fd())?;

        let ibs = Arc::new(IbsFsm::new(cfg.sibs_enabled, info.rxd_wakeup_enabled));
        let ssr_triggered = Arc::new(AtomicBool::new(false));
        let internal_cmd_waiter = Arc::new(InternalCmdWaiter::new());
        let internal_cmd_opcode = Arc::new(AtomicU16::new(0));
        let sleep_waiter = Arc::new(SleepIndWaiter::new());
        let force_sleep_flag = Arc::new(AtomicBool::new(false));

        // 1. Spawn RX Dispatch thread (delivers borrowed `&[u8]` to Binder callbacks).
        let rx_thread = {
            let rx_ring = Arc::clone(&rx_ring);
            let receiver = Arc::clone(&receiver);
            let stats = Arc::clone(&stats);
            thread::Builder::new()
                .name("bt_rx_dispatch".into())
                .spawn(move || {
                    run_rx_dispatch_loop(rx_eventfd, rx_stop_worker, &rx_ring, &receiver, &stats);
                })?
        };

        // 2. Spawn single-epoll UART + IBS thread.
        let io_thread = {
            let tx_ring = Arc::clone(&tx_ring);
            let rx_ring = Arc::clone(&rx_ring);
            let ibs = Arc::clone(&ibs);
            let ssr_triggered = Arc::clone(&ssr_triggered);
            let internal_cmd_waiter = Arc::clone(&internal_cmd_waiter);
            let internal_cmd_opcode = Arc::clone(&internal_cmd_opcode);
            let sleep_waiter = Arc::clone(&sleep_waiter);
            let force_sleep_flag = Arc::clone(&force_sleep_flag);
            let wakelock = Arc::clone(&wakelock);
            let receiver = Arc::clone(&receiver);
            let stats = Arc::clone(&stats);
            let target_bps = info.baud_bps;
            let wakelock_delay_ms = cfg.wakelock_delay_ms;

            thread::Builder::new().name("bt_uart_epoll".into()).spawn(move || {
                run_uart_epoll_loop(UartLoopCtx {
                    uart,
                    tx_ring,
                    rx_ring,
                    tx_evt_fd: tx_evt_io,
                    stop_evt_fd: stop_evt_io,
                    rx_evt_fd: rx_evt_io,
                    ibs,
                    ssr_triggered,
                    internal_cmd_waiter,
                    internal_cmd_opcode,
                    sleep_waiter,
                    force_sleep_flag,
                    wakelock,
                    receiver,
                    stats,
                    target_bps,
                    wakelock_delay_ms,
                });
            })
        };
        let io_thread = match io_thread {
            Ok(handle) => handle,
            Err(e) => {
                signal_eventfd(rx_stop_eventfd.as_raw_fd());
                let _ = rx_thread.join();
                let _ = btpower.set_power(false, false);
                wakelock.release();
                return Err(e);
            }
        };

        Ok(Self {
            info,
            stats,
            tx_ring,
            tx_eventfd,
            stop_eventfd,
            rx_stop_eventfd,
            ibs,
            ssr_triggered,
            bqr_root_infl_enabled: AtomicBool::new(false),
            internal_cmd_waiter,
            internal_cmd_opcode,
            sleep_waiter,
            force_sleep_flag,
            io_thread: Some(io_thread),
            rx_thread: Some(rx_thread),
            btpower: Some(btpower),
            fmd_state,
            closed: AtomicBool::new(false),
        })
    }

    pub fn info(&self) -> &ControllerInfo {
        &self.info
    }

    pub fn stats(&self) -> &Arc<TransportStats> {
        &self.stats
    }

    pub fn ibs(&self) -> &Arc<IbsFsm> {
        &self.ibs
    }

    /// Zero-allocation hot-path packet enqueue from AIDL `sendHciCommand`/`sendAclData`/
    /// `sendScoData`/`sendIsoData`. Copies straight into the pre-allocated TX slab via NEON128
    /// and coalesces `eventfd` wakes.
    #[inline]
    pub fn send_packet(&self, pkt_type: u8, payload: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) || self.ssr_triggered.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "BT transport closed/SSR"));
        }

        // Snoop BQR Root Inflammation enable/disable and `Get_DBG_INFO` on HCI commands.
        if pkt_type == H4_CMD {
            if let Some(enabled) = parse_bqr_root_inflammation(payload) {
                self.bqr_root_infl_enabled.store(enabled, Ordering::Release);
            } else if is_get_dbg_info_cmd(payload) {
                warn!("Host requested Get_DBG_INFO (0xFD5B); initiating deterministic SSR");
                self.ssr_triggered.store(true, Ordering::Release);
                self.stats.ssr_events.fetch_add(1, Ordering::Relaxed);
                signal_eventfd(self.stop_eventfd.as_raw_fd());
                return Ok(());
            }
        }

        self.enqueue_tx_slot(pkt_type, payload, false)
    }

    /// Enqueues an internal vendor HCI command (used by `IBluetoothLmpEvent`).
    pub fn send_internal_cmd(&self, cmd_payload: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) || self.ssr_triggered.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "BT transport closed/SSR"));
        }
        self.enqueue_tx_slot(H4_CMD, cmd_payload, false)
    }

    #[inline]
    fn enqueue_tx_slot(&self, pkt_type: u8, payload: &[u8], allow_closing: bool) -> io::Result<()> {
        let mut deadline: Option<Instant> = None;
        loop {
            match self.tx_ring.try_push(pkt_type, payload) {
                Ok(was_empty) => {
                    if was_empty {
                        signal_eventfd(self.tx_eventfd.as_raw_fd());
                    }
                    return Ok(());
                }
                Err(RingError::Oversized) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "HCI packet exceeds MAX_HCI_PACKET_LEN",
                    ));
                }
                Err(RingError::Full) => {
                    if (!allow_closing && self.closed.load(Ordering::Acquire))
                        || self.ssr_triggered.load(Ordering::Acquire)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "BT transport closed while TX ring full",
                        ));
                    }
                    signal_eventfd(self.tx_eventfd.as_raw_fd());
                    let dl = *deadline.get_or_insert_with(|| Instant::now() + TX_RING_FULL_TIMEOUT);
                    if Instant::now() >= dl {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "UART TX ring backpressure timeout",
                        ));
                    }
                    thread::yield_now();
                }
            }
        }
    }

    /// Sends one internal HCI command synchronously through the live `epoll` loop
    /// (used for shutdown `HCI_RESET`, FMD `0xFC37`, and `HCI_VS_PRE_SHUTDOWN_CMD` `0xFC08`)
    /// and waits for its matching `0x0E` Command Complete status.
    fn send_internal_cmd_sync(&self, opcode: u16, cmd: &[u8], timeout: Duration) -> io::Result<()> {
        self.internal_cmd_waiter.reset();
        self.internal_cmd_opcode.store(opcode, Ordering::Release);
        let send_res = self.enqueue_tx_slot(H4_CMD, cmd, true);
        if let Err(e) = send_res {
            self.internal_cmd_opcode.store(0, Ordering::Release);
            return Err(e);
        }
        let status = self.internal_cmd_waiter.wait_timeout(timeout);
        self.internal_cmd_opcode.store(0, Ordering::Release);
        match status {
            Some(0) => Ok(()),
            Some(code) => Err(io::Error::new(
                io::ErrorKind::Other,
                format!("Internal HCI cmd 0x{opcode:04x} failed with status 0x{code:02x}"),
            )),
            None => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("Internal HCI cmd 0x{opcode:04x} CC timed out"),
            )),
        }
    }

    /// Executes the Powered-Off Finder (FMD) shutdown beacon handoff if the device is
    /// powering off and FMD is enabled with stored EIDs. Returns `true` if controller
    /// power must be retained for offline beaconing.
    fn try_arm_powered_off_finder(&mut self, system_shutdown: bool) -> bool {
        if !system_shutdown || self.ssr_triggered.load(Ordering::Acquire) {
            return false;
        }
        let Some((num_eids, eids_raw, fmd_cfg)) = self.fmd_state.snapshot_if_ready() else {
            return false;
        };

        info!(
            "Arming Powered-Off Finder (FMD): {} EIDs ({} bytes) for {:?}",
            num_eids,
            eids_raw.len(),
            self.info.soc_type
        );

        let mut cfg_buf = [0u8; 40];
        let cfg_len = build_fmd_config_v2_cmd(num_eids, eids_raw.len() as u16, &fmd_cfg, &mut cfg_buf);
        if let Err(e) = self.send_internal_cmd_sync(HCI_VS_FMD_OPCODE, &cfg_buf[..cfg_len], FMD_CMD_TIMEOUT) {
            error!("FMD config V2 failed: {e}");
            return false;
        }

        let mut chunk_buf = [0u8; 5 + FMD_WRITE_CHUNK_MAX];
        for chunk in eids_raw.chunks(FMD_WRITE_CHUNK_MAX) {
            let n = build_fmd_write_eids_cmd(chunk, &mut chunk_buf);
            if let Err(e) = self.send_internal_cmd_sync(HCI_VS_FMD_OPCODE, &chunk_buf[..n], FMD_CMD_TIMEOUT) {
                error!("FMD write EIDs chunk failed: {e}");
                return false;
            }
        }

        let mode_cmd = build_fmd_set_mode_cmd(true);
        if let Err(e) = self.send_internal_cmd_sync(HCI_VS_FMD_OPCODE, &mode_cmd, FMD_CMD_TIMEOUT) {
            error!("FMD set mode enable failed: {e}");
            return false;
        }

        if let Some(ref mut btpower) = self.btpower {
            if let Err(e) = btpower.notify_fmd(FMD_OP_ENABLE, self.info.soc_type.fmd_soc_fw_ver()) {
                warn!("btpower BT_CMD_FMD_OPERATION(ENABLE) returned error: {e}");
            }
            btpower.set_retain_on_drop(true);
        }
        info!("Powered-Off Finder armed; retaining Bluetooth SoC power");
        true
    }

    /// Cleanly tears down the Bluetooth transport:
    /// 1. Sends synchronous `HCI_RESET` (`0x0C03`) so all active RF/ACL/SCO/scan & PTA
    ///    coex requests stop cleanly even on rapid BT OFF/ON toggles.
    /// 2. Optionally arms Powered-Off Finder (FMD) on device shutdown.
    /// 3. For non-FMD close, sends Qualcomm `HCI_VS_PRE_SHUTDOWN_CMD` (`0xFC08`) so
    ///    WCN7750/WCN7850 releases shared combo BT/WLAN RF & coex arbiter state before
    ///    IBS sleep (`0xFE`) and `/dev/btpower` `BT_EN` deassertion.
    /// 4. Stops worker threads, resets UART to 115200 bps, and powers off `/dev/btpower`.
    pub fn close(&mut self, system_shutdown: bool) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }

        // 1. Always issue synchronous HCI Reset (0x0C03) matching QTI DataHandler::Close().
        if !self.ssr_triggered.load(Ordering::Acquire) {
            match self.send_internal_cmd_sync(
                HCI_RESET_OPCODE,
                &HCI_RESET_PAYLOAD,
                SHUTDOWN_CMD_TIMEOUT,
            ) {
                Ok(()) => debug!("close(): HCI_RESET (0x0C03) completed"),
                Err(e) => warn!("close(): HCI_RESET (0x0C03) warning: {e}"),
            }
        }

        // 2. If device is shutting down and FMD has EIDs armed, program beacons before stopping loop.
        let retain_power_for_fmd = self.try_arm_powered_off_finder(system_shutdown);

        // 3. Notify combo SoC firmware (`0xFC08`) to cleanly release shared WLAN/BT coex & RF
        //    resources before entering IBS sleep and pulling BT_EN low.
        if !retain_power_for_fmd && !self.ssr_triggered.load(Ordering::Acquire) {
            match self.send_internal_cmd_sync(
                HCI_VS_PRE_SHUTDOWN_OPCODE,
                &HCI_VS_PRE_SHUTDOWN_PAYLOAD,
                SHUTDOWN_CMD_TIMEOUT,
            ) {
                Ok(()) => info!("close(): HCI_VS_PRE_SHUTDOWN (0xFC08) completed"),
                Err(e) => warn!("close(): HCI_VS_PRE_SHUTDOWN (0xFC08) warning: {e}"),
            }
        }

        // 4. If SIBS is enabled and no SSR occurred, force TX sleep (`0xFE`) and wait up to 200 ms
        //    for the controller's RX `SLEEP_IND` (`0xFE`) before closing UART.
        if !retain_power_for_fmd
            && self.ibs.is_enabled()
            && !self.ssr_triggered.load(Ordering::Acquire)
        {
            self.sleep_waiter.reset();
            self.force_sleep_flag.store(true, Ordering::Release);
            signal_eventfd(self.tx_eventfd.as_raw_fd());
            if !self.ibs.is_rx_asleep() {
                let got_sleep = self.sleep_waiter.wait_timeout(Duration::from_millis(
                    CLOSE_SLEEP_WAIT_CAP_MS.min(CLOSE_SLEEP_IND_WAIT_MS),
                ));
                debug!("close() waited for RX SLEEP_IND: got_sleep={got_sleep}");
            }
        }

        // 3. Stop UART epoll thread first (it resets UART to 115200, votes GENI clock OFF,
        //    releases wakelock, and drops `/dev/ttyHS0`).
        signal_eventfd(self.stop_eventfd.as_raw_fd());
        if let Some(handle) = self.io_thread.take() {
            let _ = handle.join();
        }

        // 4. Stop RX dispatch thread cleanly.
        signal_eventfd(self.rx_stop_eventfd.as_raw_fd());
        if let Some(handle) = self.rx_thread.take() {
            let _ = handle.join();
        }

        // 5. Power off SoC via `/dev/btpower` (unless FMD retains power for offline beaconing).
        if let Some(mut btpower) = self.btpower.take() {
            if !retain_power_for_fmd {
                if let Err(e) = btpower.set_power(false, false) {
                    warn!("BtPower power-off returned error: {e}");
                }
            }
        }

        info!(
            "BluetoothTransport closed cleanly (tx_pkts={} rx_pkts={} fmd_retained={})",
            self.stats.tx_packets.load(Ordering::Relaxed),
            self.stats.rx_packets.load(Ordering::Relaxed),
            retain_power_for_fmd
        );
    }
}

impl Drop for BluetoothTransport {
    fn drop(&mut self) {
        self.close(false);
    }
}

// ---------------------------------------------------------------------------
// Stage 1 Bit-Exact SoC Bringup (Orne WCN7750 ELF/ACL + Hamilton TLV/EDL)
// ---------------------------------------------------------------------------

/// Reads one H4 Event frame during synchronous bringup, handling inline IBS `0xFD`
/// (`WAKE_IND` -> immediately reply `0xFC`) and ignoring `0xFE`/`0xFC` just like
/// `PatchDLManager::ReadNewHciEvent`. Returns event payload WITHOUT leading `0x04`.
fn read_bringup_event(uart: &UartPort, timeout: Duration, out: &mut [u8; 260]) -> io::Result<usize> {
    let deadline = Instant::now() + timeout;
    let mut byte = [0u8; 1];

    // Scan until we see H4_EVT (0x04), responding to IBS 0xFD if SIBS just activated.
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "Bringup HCI event timed out"));
        }
        uart.read_exact_timeout(&mut byte, rem)?;
        match byte[0] {
            H4_EVT => break,
            IBS_WAKE_IND => {
                debug!("Bringup received IBS WAKE_IND (0xFD), replying WAKE_ACK (0xFC)");
                let _ = uart.write_all_timeout(&[IBS_WAKE_ACK], Duration::from_millis(50));
            }
            IBS_SLEEP_IND | IBS_WAKE_ACK => continue,
            other => {
                debug!("Ignoring unexpected bringup leading byte 0x{other:02x}");
            }
        }
    }

    let rem = deadline.saturating_duration_since(Instant::now());
    uart.read_exact_timeout(&mut out[..2], rem)?;
    let plen = out[1] as usize;
    if 2 + plen > out.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Bringup HCI event > 260 bytes"));
    }
    if plen > 0 {
        let rem = deadline.saturating_duration_since(Instant::now());
        uart.read_exact_timeout(&mut out[2..2 + plen], rem)?;
    }
    Ok(2 + plen)
}

/// Sends a bringup HCI command and waits for its Command Complete (`0x0E`) event,
/// validating the expected opcode, optional sub-opcode (`evt[6]`), and status == 0.
fn send_bringup_cmd_expect_cc_sub(
    uart: &UartPort,
    cmd: &[u8],
    expected_opcode: u16,
    expected_subcmd: Option<u8>,
    timeout: Duration,
    unified: bool,
    out: &mut [u8; 260],
) -> io::Result<usize> {
    uart.write_all_timeout(cmd, timeout)?;
    let mut attempts = 0u32;
    loop {
        let len = read_bringup_event(uart, timeout, out)?;
        if out[0] == HCI_EVT_COMMAND_COMPLETE {
            match match_command_complete(&out[..len], expected_opcode) {
                Some(status) => {
                    if let Some(sub) = expected_subcmd {
                        if len < 7 || out[6] != sub {
                            debug!(
                                "Bringup skipping CC for 0x{expected_opcode:04x} sub=0x{:02x} (expected 0x{sub:02x})",
                                out.get(6).copied().unwrap_or(0xFF)
                            );
                            attempts += 1;
                            if attempts >= 32 {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "No CC received for bringup cmd 0x{expected_opcode:04x}/0x{sub:02x}"
                                    ),
                                ));
                            }
                            continue;
                        }
                    }
                    if status == 0 {
                        return Ok(len);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!(
                            "Bringup cmd 0x{expected_opcode:04x} failed with status 0x{status:02x}"
                        ),
                    ));
                }
                None => {
                    debug!(
                        "Bringup skipping CC for unrelated opcode (expected 0x{expected_opcode:04x})"
                    );
                }
            }
        } else if !unified && out[0] == HCI_EVT_VENDOR_SPECIFIC {
            // Legacy controllers emit VS event (0xFF) followed by CC (0x0E); return the VS event
            // after draining its companion CC if needed.
            return Ok(len);
        }
        attempts += 1;
        if attempts >= 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("No CC received for bringup cmd 0x{expected_opcode:04x}"),
            ));
        }
    }
}

fn send_bringup_cmd_expect_cc(
    uart: &UartPort,
    cmd: &[u8],
    expected_opcode: u16,
    unified: bool,
    out: &mut [u8; 260],
) -> io::Result<usize> {
    send_bringup_cmd_expect_cc_sub(
        uart,
        cmd,
        expected_opcode,
        None,
        BRINGUP_IO_TIMEOUT,
        unified,
        out,
    )
}

/// Locates and loads a firmware/NVM file across `FW_SEARCH_DIRS`.
fn load_firmware_file(filename: &str) -> io::Result<(PathBuf, Vec<u8>)> {
    for dir in FW_SEARCH_DIRS {
        let path = PathBuf::from(dir).join(filename);
        if let Ok(bytes) = std::fs::read(&path) {
            return Ok((path, bytes));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("Firmware file '{filename}' not found in standard vendor image paths"),
    ))
}

/// Streams a firmware or NVM buffer using Orne H4 ACL frames (`0x0EDD`, 1014 B chunks).
/// When `skip_intermediate` is true (`PatchConfigReq` bit 0/2 set), waits for the
/// controller's `0x0E` event ONLY on the final chunk, matching `TlvDnldReqACL`.
fn download_buffer_acl(
    uart: &UartPort,
    data: &[u8],
    skip_intermediate: bool,
    label: &str,
) -> io::Result<()> {
    if data.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Empty patch buffer"));
    }
    let total_chunks = data.len().div_ceil(ACL_PATCH_CHUNK_MAX);
    let mut frame_buf = [0u8; 5 + ACL_PATCH_CHUNK_MAX];
    let mut evt_buf = [0u8; 260];

    info!(
        "ACL download '{label}': {} bytes in {} chunks (skip_intermediate={})",
        data.len(),
        total_chunks,
        skip_intermediate
    );

    for (idx, chunk) in data.chunks(ACL_PATCH_CHUNK_MAX).enumerate() {
        let is_last = idx + 1 == total_chunks;
        let frame_len = frame_acl_patch_chunk(chunk, &mut frame_buf);
        uart.write_all_timeout(&frame_buf[..frame_len], BRINGUP_IO_TIMEOUT)?;

        if !skip_intermediate || is_last {
            let ev_len = read_bringup_event(uart, BRINGUP_IO_TIMEOUT, &mut evt_buf)?;
            if evt_buf[0] != HCI_EVT_COMMAND_COMPLETE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "ACL '{label}' chunk {idx}/{total_chunks} unexpected evt 0x{:02x}",
                        evt_buf[0]
                    ),
                ));
            }
            // Note: on Orne ACL download (`this[0x4df] != 0`), stock `ReadHciEvent` skips
            // `GetVsHciEvent` and accepts any `0x0E` Command Complete frame.
            debug!(
                "ACL '{label}' final CC ({ev_len} B): {:02x?}",
                &evt_buf[..ev_len.min(12)]
            );
        }
    }
    Ok(())
}

/// Streams a firmware or NVM buffer using legacy EDL HCI command frames (`0xFC00/0x1E`, 243 B).
fn download_buffer_edl(
    uart: &UartPort,
    data: &[u8],
    skip_intermediate: bool,
    unified: bool,
    label: &str,
) -> io::Result<()> {
    if data.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Empty EDL patch buffer"));
    }
    let total_chunks = data.len().div_ceil(EDL_PATCH_CHUNK_MAX);
    let mut frame_buf = [0u8; 6 + EDL_PATCH_CHUNK_MAX];
    let mut evt_buf = [0u8; 260];

    info!(
        "EDL download '{label}': {} bytes in {} chunks (skip_intermediate={})",
        data.len(),
        total_chunks,
        skip_intermediate
    );

    for (idx, chunk) in data.chunks(EDL_PATCH_CHUNK_MAX).enumerate() {
        let is_last = idx + 1 == total_chunks;
        let frame_len = frame_edl_patch_chunk(chunk, &mut frame_buf);
        uart.write_all_timeout(&frame_buf[..frame_len], BRINGUP_IO_TIMEOUT)?;

        if !skip_intermediate || is_last {
            let ev_len = read_bringup_event(uart, BRINGUP_IO_TIMEOUT, &mut evt_buf)?;
            if unified && evt_buf[0] == HCI_EVT_COMMAND_COMPLETE {
                if ev_len >= 6 && evt_buf[5] != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!(
                            "EDL '{label}' chunk {idx}/{total_chunks} failed status 0x{:02x}",
                            evt_buf[5]
                        ),
                    ));
                }
            } else if !unified && evt_buf[0] == HCI_EVT_VENDOR_SPECIFIC {
                // Drain trailing CC if legacy controller emits VSE + CC.
                let _ = read_bringup_event(uart, Duration::from_millis(500), &mut evt_buf);
            }
        }
    }
    Ok(())
}

/// Executes the complete Stage 1 verified bringup sequence on `/dev/ttyHS0`.
fn run_soc_bringup(
    btpower: &BtPower,
    uart: &mut UartPort,
    soc_type: SocType,
    cfg: &HalConfig,
) -> io::Result<ControllerInfo> {
    let mut evt = [0u8; 260];

    // Step 1: EDL_PATCH_VER_REQ_CMD (0xFC00 / 0x19) at 115200 bps.
    uart.write_all_timeout(&cmd_patch_ver_req(), BRINGUP_IO_TIMEOUT)?;
    let ver_len = read_bringup_event(uart, BRINGUP_IO_TIMEOUT, &mut evt)?;
    let ver = parse_patch_ver_event(&evt[..ver_len]).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid PatchVerReq response ({ver_len} bytes, evt=0x{:02x})", evt[0]),
        )
    })?;
    if !ver.unified_hci {
        // Legacy SoC sends VS event followed by CC(0xFC00).
        let _ = read_bringup_event(uart, BRINGUP_IO_TIMEOUT, &mut evt)?;
    }

    info!(
        "PatchVerReq: unified={} product=0x{:08x} patch=0x{:04x} rom=0x{:04x} soc_ver=0x{:08x} chipset=0x{:016x}",
        ver.unified_hci,
        ver.product_id,
        ver.patch_ver,
        ver.rom_ver,
        ver.soc_ver,
        ver.chipset_ver
    );

    if let Err(e) = btpower.send_soc_version(ver.soc_ver) {
        warn!("BT_CMD_CHIPSET_VERS(0x{:08x}) failed (non-fatal): {e}", ver.soc_ver);
    }

    let fw_set: FirmwareSet = resolve_firmware_set(ver.chipset_ver, soc_type);
    let baud_code = soc_type.max_baud_code();
    let target_bps = soc_type.max_baud_bps();
    let use_acl = cfg.patch_through_acl_override.unwrap_or_else(|| soc_type.default_patch_through_acl());

    // Step 2: Baudrate ramp (`0xFC48` -> 8,000,000 bps on Orne, 3,200,000 bps on Hamilton).
    uart.set_flow_control(false)?;
    uart.write_all_timeout(&cmd_set_baudrate(baud_code), BRINGUP_IO_TIMEOUT)?;
    thread::sleep(Duration::from_millis(20));
    uart.drain_tx();
    uart.set_baudrate(target_bps)?;
    uart.set_flow_control(true)?;

    if ver.unified_hci {
        let len = read_bringup_event(uart, BRINGUP_IO_TIMEOUT, &mut evt)?;
        // Qualcomm Unified HCI `SetBaudRateReq` (`0xFC48`) returns `status == 0x01`
        // (`BAUDRATE_CHANGE_SUCCESS`, verified in `PatchDLManager::GetVsHciEvent`).
        match match_command_complete(&evt[..len], HCI_VS_SET_BAUDRATE_OPCODE) {
            Some(0x01) | Some(0x00) => {
                info!("UART baudrate switched to {} bps (code 0x{:02x})", target_bps, baud_code);
            }
            Some(st) => {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("SetBaudRateReq failed with HCI status 0x{st:02x}"),
                ));
            }
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unexpected event 0x{:02x} after SetBaudRateReq", evt[0]),
                ));
            }
        }
    } else {
        let _ = read_bringup_event(uart, BRINGUP_IO_TIMEOUT, &mut evt)?;
        let _ = read_bringup_event(uart, BRINGUP_IO_TIMEOUT, &mut evt)?;
    }

    // Step 3: Load & download primary firmware image (`ornbtfw10.mbn` ELF or fallback `.tlv`).
    let (fw_path, fw_bytes) = load_firmware_file(fw_set.primary_patch).or_else(|primary_err| {
        if let Some(fb) = fw_set.fallback_patch {
            warn!("Primary patch '{}' missing ({primary_err}); falling back to '{fb}'", fw_set.primary_patch);
            load_firmware_file(fb)
        } else {
            Err(primary_err)
        }
    })?;
    let (patch_kind, fw_crc) = inspect_patch_image(&fw_bytes).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("Invalid patch image {fw_path:?}: {e:?}"))
    })?;
    info!(
        "Loaded patch {} ({} bytes, kind={:?}, crc32c=0x{:08x})",
        fw_path.display(),
        fw_bytes.len(),
        patch_kind,
        fw_crc
    );

    match patch_kind {
        PatchKind::Elf { .. } if use_acl => {
            send_bringup_cmd_expect_cc(
                uart,
                &cmd_patch_config(ORNE_ELF_PATCH_CONFIG_ACL_OPT),
                HCI_VS_EDL_OPCODE,
                ver.unified_hci,
                &mut evt,
            )?;
            download_buffer_acl(uart, &fw_bytes, true, fw_set.primary_patch)?;
        }
        PatchKind::Elf { .. } => {
            // EDL mode with skip-intermediate optimization (`0x01`).
            send_bringup_cmd_expect_cc(
                uart,
                &cmd_patch_config(0x0000_0001),
                HCI_VS_EDL_OPCODE,
                ver.unified_hci,
                &mut evt,
            )?;
            download_buffer_edl(uart, &fw_bytes, true, ver.unified_hci, fw_set.primary_patch)?;
        }
        PatchKind::TlvPatch { event_handling, .. } => {
            let skip = event_handling == 3;
            if use_acl {
                download_buffer_acl(uart, &fw_bytes, skip, fw_set.primary_patch)?;
            } else {
                download_buffer_edl(uart, &fw_bytes, skip, ver.unified_hci, fw_set.primary_patch)?;
            }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unexpected firmware container kind: {other:?}"),
            ));
        }
    }

    // Step 4: Query Board ID (`0xFC00` / `0x23`) to check for board-specific `.b<bid>` NVM.
    let bid_suffix = match send_bringup_cmd_expect_cc_sub(
        uart,
        &cmd_get_board_id(),
        HCI_VS_EDL_OPCODE,
        Some(EDL_GET_BOARD_ID_CMD),
        BRINGUP_OPT_CMD_TIMEOUT,
        ver.unified_hci,
        &mut evt,
    ) {
        Ok(len) => parse_board_id_event(&evt[..len], ver.unified_hci),
        Err(e) => {
            warn!("GetBoardIdReq optional/failed ({e}); using default NVM");
            None
        }
    };

    // Step 5: Load NVM (preferring `.b<bid>` if present, falling back to `.bin`), optionally
    // wrap with `/data/vendor/bluetooth/calibration.bin`, and patch in-place.
    let (nvm_path, mut nvm_bytes) = {
        let mut loaded = None;
        if let Some(ref bid) = bid_suffix {
            if let Some(stem) = fw_set.nvm_file.strip_suffix(".bin") {
                let candidate = format!("{stem}.b{bid}");
                if let Ok(found) = load_firmware_file(&candidate) {
                    loaded = Some(found);
                }
            }
        }
        match loaded {
            Some(found) => found,
            None => load_firmware_file(fw_set.nvm_file)?,
        }
    };

    if let Ok(cal_bytes) = std::fs::read("/data/vendor/bluetooth/calibration.bin") {
        if let Some(wrapped) = wrap_nvm_with_calibration(&nvm_bytes, &cal_bytes) {
            info!("Appended calibration.bin ({} bytes) into NVM container", cal_bytes.len());
            nvm_bytes = wrapped;
        } else {
            warn!("Ignoring invalid /data/vendor/bluetooth/calibration.bin");
        }
    }

    let bd_addr_lsb = load_local_bd_addr(cfg.bdaddr_prop_fallback.as_deref());
    let ble_rssi_offsets = load_ble_rssi_offsets("/mnt/vendor/persist/bluetooth/adjust_ble_rssi.txt");
    let nvm_cfg = NvmPatchConfig {
        bd_addr_lsb,
        baud_code,
        sibs_enabled: cfg.sibs_enabled,
        onyx_rf_overwrite: cfg.is_onyx_device && cfg.nvm_overwrite_enabled,
        is_cn_hwc: cfg.is_cn_hwc,
        ble_rssi_offsets,
    };
    let nvm_report = patch_nvm_in_place(&mut nvm_bytes, &nvm_cfg).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("NVM patch error {nvm_path:?}: {e:?}"))
    })?;
    info!(
        "Patched NVM {} ({} bytes, tags={}, bd={}, baud={}, sibs={}, rxd_wake={}, onyx_rf={}, crc 0x{:08x}->0x{:08x})",
        nvm_path.display(),
        nvm_bytes.len(),
        nvm_report.tags_scanned,
        nvm_report.bd_addr_patched,
        nvm_report.baud_patched,
        nvm_report.sibs_patched,
        nvm_report.rxd_wakeup_enabled,
        nvm_report.onyx_tags_patched,
        nvm_report.crc32c_before,
        nvm_report.crc32c_after,
    );

    if use_acl {
        send_bringup_cmd_expect_cc(
            uart,
            &cmd_patch_config(ORNE_NVM_PATCH_CONFIG_ACL_OPT),
            HCI_VS_EDL_OPCODE,
            ver.unified_hci,
            &mut evt,
        )?;
        download_buffer_acl(uart, &nvm_bytes, true, fw_set.nvm_file)?;
    } else {
        download_buffer_edl(uart, &nvm_bytes, false, ver.unified_hci, fw_set.nvm_file)?;
    }

    // Step 6: Post-patch info & initialization commands.
    let fw_build_info = match send_bringup_cmd_expect_cc_sub(
        uart,
        &cmd_get_build_info(),
        HCI_VS_EDL_OPCODE,
        Some(EDL_GET_BUILD_INFO_CMD),
        BRINGUP_OPT_CMD_TIMEOUT,
        ver.unified_hci,
        &mut evt,
    ) {
        Ok(len) => parse_build_info_event(&evt[..len], ver.unified_hci).unwrap_or_default(),
        Err(e) => {
            warn!("GetBuildInfoReq failed (non-fatal): {e}");
            String::new()
        }
    };

    if let Err(e) = send_bringup_cmd_expect_cc_sub(
        uart,
        &cmd_get_addon_features(),
        HCI_VS_GET_ADDON_FEATURES_OPCODE,
        None,
        BRINGUP_OPT_CMD_TIMEOUT,
        ver.unified_hci,
        &mut evt,
    ) {
        warn!("GetAddOnFeatureList non-fatal error: {e}");
    }

    if let Err(e) = send_bringup_cmd_expect_cc_sub(
        uart,
        &cmd_enh_controller_log(cfg.soclog_enable),
        HCI_VS_ENH_LOG_OPCODE,
        Some(ENH_LOG_SUBCMD_SET),
        BRINGUP_OPT_CMD_TIMEOUT,
        ver.unified_hci,
        &mut evt,
    ) {
        warn!("EnableEnhControllerLog non-fatal error: {e}");
    }

    let cop_ver = match send_bringup_cmd_expect_cc_sub(
        uart,
        &cmd_get_cop_version(),
        HCI_VS_ENH_LOG_OPCODE,
        Some(ENH_LOG_SUBCMD_GET_COP_VER),
        BRINGUP_OPT_CMD_TIMEOUT,
        ver.unified_hci,
        &mut evt,
    ) {
        Ok(len) => match CopVersionInfo::parse_hci_event(&evt[..len]) {
            Some(parsed) => {
                info!("GetCoPVersion parsed ({} bytes): {:02x?}", parsed.as_bytes().len(), parsed.as_bytes());
                parsed
            }
            None => {
                warn!(
                    "GetCoPVersion response ({len} B: {:02x?}) unparseable; using default CoP table",
                    &evt[..len.min(24)]
                );
                CopVersionInfo::default()
            }
        },
        Err(e) => {
            debug!("GetCoPVersion non-fatal error: {e}; using default CoP table");
            CopVersionInfo::default()
        }
    };

    // Step 7: Final standard HCI Reset (`0x0C03`).
    send_bringup_cmd_expect_cc(uart, &cmd_hci_reset(), HCI_RESET_OPCODE, ver.unified_hci, &mut evt)?;

    Ok(ControllerInfo {
        soc_type,
        chipset_ver: ver.chipset_ver,
        soc_ver: ver.soc_ver,
        baud_bps: target_bps,
        bd_addr_lsb,
        fw_build_info,
        cop_ver,
        rxd_wakeup_enabled: nvm_report.rxd_wakeup_enabled,
        unified_hci: ver.unified_hci,
        patch_through_acl: use_acl,
    })
}

// ---------------------------------------------------------------------------
// Single-`epoll` Real-Time UART + IBS Event Loop (Zero Heap Alloc Hot Path)
// ---------------------------------------------------------------------------

struct UartLoopCtx {
    uart: UartPort,
    tx_ring: Arc<MpscPacketRing<RING_CAPACITY>>,
    rx_ring: Arc<Box<SpscPacketRing<RING_CAPACITY>>>,
    tx_evt_fd: OwnedFd,
    stop_evt_fd: OwnedFd,
    rx_evt_fd: OwnedFd,
    ibs: Arc<IbsFsm>,
    ssr_triggered: Arc<AtomicBool>,
    internal_cmd_waiter: Arc<InternalCmdWaiter>,
    internal_cmd_opcode: Arc<AtomicU16>,
    sleep_waiter: Arc<SleepIndWaiter>,
    force_sleep_flag: Arc<AtomicBool>,
    wakelock: Arc<WakeLock>,
    receiver: Arc<dyn HciEventReceiver>,
    stats: Arc<TransportStats>,
    target_bps: u32,
    wakelock_delay_ms: u64,
}

struct EpollTimers {
    idle: OwnedFd,
    wack: OwnedFd,
    vote_off: OwnedFd,
    spurious: OwnedFd,
    wakelock: OwnedFd,
}

/// Zero-allocation bounded FIFO queue for IBS bytes deferred while mid-H4 TX frame.
#[derive(Default)]
struct PendingIbsQueue {
    buf: [u8; 8],
    head: usize,
    len: usize,
}

impl PendingIbsQueue {
    #[inline]
    fn push(&mut self, byte: u8) {
        if self.len < self.buf.len() {
            let idx = (self.head + self.len) % self.buf.len();
            self.buf[idx] = byte;
            self.len += 1;
        } else {
            warn!("Pending IBS TX queue full; dropping deferred byte 0x{byte:02x}");
        }
    }

    #[inline]
    fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let byte = self.buf[self.head];
        self.head = (self.head + 1) % self.buf.len();
        self.len -= 1;
        Some(byte)
    }
}

/// Sink passed into `H4Parser::feed` during UART RX bursts (strictly zero-alloc).
struct EpollRxSink<'a> {
    ctx: &'a mut UartLoopCtx,
    timers: &'a EpollTimers,
    pending_ibs_tx: &'a mut PendingIbsQueue,
    tx_mid_frame: bool,
    need_tx_drain: bool,
    fatal_ssr: bool,
}

impl H4Sink for EpollRxSink<'_> {
    #[inline]
    fn on_ibs_byte(&mut self, byte: u8) {
        match byte {
            IBS_WAKE_IND => {
                self.ctx.stats.ibs_rx_wakes.fetch_add(1, Ordering::Relaxed);
            }
            IBS_SLEEP_IND => {
                self.ctx.stats.ibs_rx_sleeps.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        let actions = self.ctx.ibs.on_rx_ibs_byte(byte);
        let outcome = execute_ibs_actions(
            actions,
            self.ctx,
            self.timers,
            self.pending_ibs_tx,
            self.tx_mid_frame,
        );
        if outcome.tx_ready {
            self.need_tx_drain = true;
        }
        if outcome.ssr {
            self.fatal_ssr = true;
        }
    }

    #[inline]
    fn on_packet(&mut self, pkt_type: u8, payload: &[u8]) {
        // Refresh RX spurious-wake watchdog on real HCI data.
        let rx_act = self.ctx.ibs.on_rx_hci_data();
        if rx_act.arm_spurious_timer {
            arm_timerfd_oneshot(self.timers.spurious.as_raw_fd(), SPURIOUS_WAKE_TIMEOUT_MS);
        }

        // Intercept internal sync shutdown/FMD CC and LMP Event control/async traffic.
        if pkt_type == H4_EVT {
            let expected_op = self.ctx.internal_cmd_opcode.load(Ordering::Acquire);
            if expected_op != 0 {
                if let Some(status) = match_command_complete(payload, expected_op) {
                    self.ctx.internal_cmd_opcode.store(0, Ordering::Release);
                    self.ctx.internal_cmd_waiter.signal(status);
                    return;
                }
            }
            if is_lmp_register_event(payload) {
                let ok = payload.get(2).copied().unwrap_or(1) == 0;
                self.ctx.receiver.on_lmp_register_status(ok);
                return;
            }
            if is_lmp_async_event(payload) {
                if let Some(parsed) = parse_lmp_async_event(payload) {
                    self.ctx.receiver.on_lmp_async_event(parsed);
                }
                return;
            }
        }

        // Push to lock-free SPSC RX ring (strictly single-producer: this epoll thread!).
        self.ctx.stats.rx_packets.fetch_add(1, Ordering::Relaxed);
        let mut spins = 0u32;
        loop {
            // SAFETY: `bt_uart_epoll` is the sole producer of `rx_ring`.
            match unsafe { self.ctx.rx_ring.try_push_unchecked(pkt_type, payload) } {
                Ok(was_empty) => {
                    if was_empty {
                        signal_eventfd(self.ctx.rx_evt_fd.as_raw_fd());
                    }
                    break;
                }
                Err(RingError::Full) => {
                    signal_eventfd(self.ctx.rx_evt_fd.as_raw_fd());
                    spins += 1;
                    if spins >= 200 {
                        warn!("RX ring full after backoff; dropping packet type=0x{pkt_type:02x}");
                        break;
                    }
                    thread::yield_now();
                }
                Err(RingError::Oversized) => {
                    warn!("RX packet oversized (len={}); dropping", payload.len());
                    break;
                }
            }
        }
    }

    fn on_out_of_sync(&mut self, bad_byte: u8, invalid_count: u32) {
        error!(
            "UART H4 out-of-sync (byte=0x{bad_byte:02x}, invalid={invalid_count}); triggering SSR"
        );
        self.fatal_ssr = true;
    }
}

struct IbsExecOutcome {
    tx_ready: bool,
    ssr: bool,
}

fn execute_ibs_actions(
    actions: IbsActions,
    ctx: &mut UartLoopCtx,
    timers: &EpollTimers,
    pending_ibs_tx: &mut PendingIbsQueue,
    tx_mid_frame: bool,
) -> IbsExecOutcome {
    let mut outcome = IbsExecOutcome { tx_ready: actions.tx_ready_to_drain, ssr: false };

    if actions.disarm_vote_off_timer {
        disarm_timerfd(timers.vote_off.as_raw_fd());
    }
    if actions.disarm_wakelock_release_timer {
        disarm_timerfd(timers.wakelock.as_raw_fd());
    }
    if actions.disarm_idle_timer {
        disarm_timerfd(timers.idle.as_raw_fd());
    }
    if actions.disarm_wack_timer {
        disarm_timerfd(timers.wack.as_raw_fd());
    }
    if actions.disarm_spurious_timer {
        disarm_timerfd(timers.spurious.as_raw_fd());
    }

    if actions.acquire_wakelock {
        ctx.wakelock.acquire();
    }
    if actions.vote_clock_on {
        if let Err(e) = ctx.uart.vote_clock_on() {
            error!("UART TIOCPMGET failed: {e}; aborting IBS UART I/O and triggering SSR");
            outcome.tx_ready = false;
            outcome.ssr = true;
            return outcome;
        }
    }
    if actions.trigger_rxd_wakeup {
        debug!("Executing SocRxDWakeup at {} bps", ctx.target_bps);
        if let Err(e) = ctx.uart.rxd_wakeup(ctx.target_bps) {
            warn!("SocRxDWakeup failed: {e}");
        }
    }

    if let Some(byte) = actions.write_byte {
        match byte {
            IBS_WAKE_IND => {
                ctx.stats.ibs_tx_wakes.fetch_add(1, Ordering::Relaxed);
            }
            IBS_SLEEP_IND => {
                ctx.stats.ibs_tx_sleeps.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        if tx_mid_frame {
            // Never inject an IBS byte mid-H4 frame; flush it cleanly at frame boundary!
            pending_ibs_tx.push(byte);
        } else if let Err(e) = ctx.uart.write_all_timeout(&[byte], Duration::from_millis(50)) {
            error!("Failed writing IBS byte 0x{byte:02x}: {e}");
            outcome.ssr = true;
        }
    }

    if actions.arm_idle_timer {
        arm_timerfd_oneshot(timers.idle.as_raw_fd(), IDLE_TIMEOUT_MS);
    }
    if actions.arm_wack_timer {
        arm_timerfd_oneshot(timers.wack.as_raw_fd(), WACK_RETRANS_MS);
    }
    if actions.arm_vote_off_timer {
        arm_timerfd_oneshot(timers.vote_off.as_raw_fd(), VOTE_OFF_DELAY_MS);
    }
    if actions.arm_spurious_timer {
        arm_timerfd_oneshot(timers.spurious.as_raw_fd(), SPURIOUS_WAKE_TIMEOUT_MS);
    }
    if actions.arm_wakelock_release_timer {
        arm_timerfd_oneshot(timers.wakelock.as_raw_fd(), ctx.wakelock_delay_ms);
    }
    if actions.rx_sleep_ind_received {
        ctx.sleep_waiter.signal();
    }
    if actions.wake_timeout_ssr {
        error!("IBS WACK retries exhausted (776 attempts); triggering SSR");
        outcome.ssr = true;
    }

    outcome
}

fn run_uart_epoll_loop(mut ctx: UartLoopCtx) {
    // Promote UART epoll thread to real-time SCHED_FIFO(2) (CAP_SYS_NICE granted in init .rc)
    // to eliminate HCI/coex control jitter under heavy gaming CPU load; fall back to nice -10.
    // SAFETY: `sched_setscheduler(0, ...)` and `setpriority(PRIO_PROCESS, 0, -10)` affect only
    // the current `bt_uart_epoll` thread.
    unsafe {
        let param = libc::sched_param { sched_priority: 2 };
        if libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) == 0 {
            info!("bt_uart_epoll promoted to SCHED_FIFO(2)");
        } else {
            let _ = libc::setpriority(libc::PRIO_PROCESS, 0, -10);
            warn!("bt_uart_epoll SCHED_FIFO(2) denied; using SCHED_OTHER nice=-10");
        }
    }

    let Ok(epfd) = create_epoll() else {
        error!("Failed to create epoll instance for UART loop");
        trigger_ssr(&ctx, 0x01);
        cleanup_uart_on_exit(&mut ctx);
        return;
    };

    let timers = match (
        create_timerfd(),
        create_timerfd(),
        create_timerfd(),
        create_timerfd(),
        create_timerfd(),
    ) {
        (Ok(idle), Ok(wack), Ok(vote_off), Ok(spurious), Ok(wakelock)) => {
            EpollTimers { idle, wack, vote_off, spurious, wakelock }
        }
        _ => {
            error!("Failed to create monotonic timerfds");
            trigger_ssr(&ctx, 0x01);
            cleanup_uart_on_exit(&mut ctx);
            return;
        }
    };

    let uart_fd = ctx.uart.as_raw_fd();
    let mut uart_epoll_out = false;
    let base_uart_events = (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP) as u32;

    if epoll_add(epfd.as_raw_fd(), uart_fd, base_uart_events, TOK_UART).is_err()
        || epoll_add(epfd.as_raw_fd(), ctx.tx_evt_fd.as_raw_fd(), libc::EPOLLIN as u32, TOK_TX_EVT)
            .is_err()
        || epoll_add(
            epfd.as_raw_fd(),
            ctx.stop_evt_fd.as_raw_fd(),
            libc::EPOLLIN as u32,
            TOK_STOP_EVT,
        )
        .is_err()
        || epoll_add(epfd.as_raw_fd(), timers.idle.as_raw_fd(), libc::EPOLLIN as u32, TOK_TMR_IDLE)
            .is_err()
        || epoll_add(epfd.as_raw_fd(), timers.wack.as_raw_fd(), libc::EPOLLIN as u32, TOK_TMR_WACK)
            .is_err()
        || epoll_add(
            epfd.as_raw_fd(),
            timers.vote_off.as_raw_fd(),
            libc::EPOLLIN as u32,
            TOK_TMR_VOTE_OFF,
        )
        .is_err()
        || epoll_add(
            epfd.as_raw_fd(),
            timers.spurious.as_raw_fd(),
            libc::EPOLLIN as u32,
            TOK_TMR_SPURIOUS,
        )
        .is_err()
        || epoll_add(
            epfd.as_raw_fd(),
            timers.wakelock.as_raw_fd(),
            libc::EPOLLIN as u32,
            TOK_TMR_WAKELOCK,
        )
        .is_err()
    {
        error!("Failed registering fds into UART epoll instance");
        trigger_ssr(&ctx, 0x01);
        cleanup_uart_on_exit(&mut ctx);
        return;
    }

    // Arm initial TX idle & RX spurious timers so an idle post-boot chip sleeps cleanly.
    if ctx.ibs.is_enabled() {
        arm_timerfd_oneshot(timers.idle.as_raw_fd(), IDLE_TIMEOUT_MS);
        arm_timerfd_oneshot(timers.spurious.as_raw_fd(), SPURIOUS_WAKE_TIMEOUT_MS);
    }

    let mut parser = H4Parser::new(ctx.ibs.is_enabled());
    let mut rx_buf = [0u8; UART_RX_CHUNK_BYTES];
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 16];
    let mut tx_offset: usize = 0;
    let mut pending_ibs_tx = PendingIbsQueue::default();
    let mut vote_off_err_retries: u8 = 0;

    'event_loop: loop {
        // SAFETY: `events` is a valid writable array of 16 `epoll_event`s.
        let n = unsafe {
            libc::epoll_wait(
                epfd.as_raw_fd(),
                events.as_mut_ptr(),
                events.len() as libc::c_int,
                -1,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            error!("UART epoll_wait failed: {err}");
            trigger_ssr(&ctx, 0x01);
            break;
        }

        let mut try_drain_tx = false;
        let mut ssr_hit = false;

        for ev in &events[..n as usize] {
            let ev_token = ev.u64;
            let ev_mask = ev.events;
            match ev_token {
                TOK_STOP_EVT => {
                    drain_u64_fd(ctx.stop_evt_fd.as_raw_fd());
                    break 'event_loop;
                }
                TOK_UART => {
                    if (ev_mask & (libc::EPOLLERR as u32 | libc::EPOLLHUP as u32)) != 0 {
                        let fault = ctx.uart.check_fault_code();
                        error!("UART EPOLLERR/EPOLLHUP (events=0x{:x}, fault=0x{:x})", ev_mask, fault);
                        ssr_hit = true;
                        break;
                    }
                    if (ev_mask & (libc::EPOLLIN as u32)) != 0 {
                        // Drain all immediately available bytes from `/dev/ttyHS0`.
                        loop {
                            match ctx.uart.read_nonblock(&mut rx_buf) {
                                Ok(0) => {
                                    error!("UART EOF");
                                    ssr_hit = true;
                                    break;
                                }
                                Ok(read_len) => {
                                    let mut sink = EpollRxSink {
                                        ctx: &mut ctx,
                                        timers: &timers,
                                        pending_ibs_tx: &mut pending_ibs_tx,
                                        tx_mid_frame: tx_offset > 0,
                                        need_tx_drain: false,
                                        fatal_ssr: false,
                                    };
                                    parser.feed(&rx_buf[..read_len], &mut sink);
                                    if sink.need_tx_drain {
                                        try_drain_tx = true;
                                    }
                                    if sink.fatal_ssr {
                                        ssr_hit = true;
                                        break;
                                    }
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(e) => {
                                    error!("UART read_nonblock error: {e}");
                                    ssr_hit = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (ev_mask & (libc::EPOLLOUT as u32)) != 0 {
                        try_drain_tx = true;
                    }
                }
                TOK_TX_EVT => {
                    drain_u64_fd(ctx.tx_evt_fd.as_raw_fd());
                    if ctx.force_sleep_flag.swap(false, Ordering::AcqRel) {
                        let act = ctx.ibs.force_tx_sleep();
                        let out = execute_ibs_actions(
                            act,
                            &mut ctx,
                            &timers,
                            &mut pending_ibs_tx,
                            tx_offset > 0,
                        );
                        if out.ssr {
                            ssr_hit = true;
                        }
                    } else if !ctx.tx_ring.is_empty() {
                        let act = ctx.ibs.prepare_tx();
                        let out = execute_ibs_actions(
                            act,
                            &mut ctx,
                            &timers,
                            &mut pending_ibs_tx,
                            tx_offset > 0,
                        );
                        if out.tx_ready {
                            try_drain_tx = true;
                        }
                        if out.ssr {
                            ssr_hit = true;
                        }
                    }
                }
                TOK_TMR_IDLE => {
                    drain_u64_fd(timers.idle.as_raw_fd());
                    let empty = tx_offset == 0 && ctx.tx_ring.is_empty();
                    let act = ctx.ibs.on_idle_timeout(empty);
                    let out = execute_ibs_actions(
                        act,
                        &mut ctx,
                        &timers,
                        &mut pending_ibs_tx,
                        tx_offset > 0,
                    );
                    if out.ssr {
                        ssr_hit = true;
                    }
                }
                TOK_TMR_WACK => {
                    drain_u64_fd(timers.wack.as_raw_fd());
                    let act = ctx.ibs.on_wack_timeout();
                    let out = execute_ibs_actions(
                        act,
                        &mut ctx,
                        &timers,
                        &mut pending_ibs_tx,
                        tx_offset > 0,
                    );
                    if out.ssr {
                        ssr_hit = true;
                    }
                }
                TOK_TMR_VOTE_OFF => {
                    drain_u64_fd(timers.vote_off.as_raw_fd());
                    if ctx.ibs.clock_votes() == 0 {
                        match ctx.uart.vote_clock_off() {
                            Ok(()) => {
                                vote_off_err_retries = 0;
                            }
                            Err(e)
                                if e.kind() == io::ErrorKind::WouldBlock
                                    || e.kind() == io::ErrorKind::Interrupted =>
                            {
                                debug!("UART TIOCPMPUT deferred ({e}); re-arming vote_off timer");
                                arm_timerfd_oneshot(timers.vote_off.as_raw_fd(), VOTE_OFF_RETRY_MS);
                            }
                            Err(e) => {
                                let raw = e.raw_os_error();
                                if raw != Some(libc::EPERM)
                                    && raw != Some(libc::ENOTTY)
                                    && vote_off_err_retries < 5
                                {
                                    vote_off_err_retries += 1;
                                    warn!(
                                        "UART TIOCPMPUT failed ({e}); retry {vote_off_err_retries}/5"
                                    );
                                    arm_timerfd_oneshot(
                                        timers.vote_off.as_raw_fd(),
                                        VOTE_OFF_RETRY_MS,
                                    );
                                } else {
                                    warn!("UART TIOCPMPUT failed: {e}");
                                    vote_off_err_retries = 0;
                                }
                            }
                        }
                    } else {
                        vote_off_err_retries = 0;
                    }
                }
                TOK_TMR_SPURIOUS => {
                    drain_u64_fd(timers.spurious.as_raw_fd());
                    let act = ctx.ibs.on_spurious_wake_timeout();
                    let out = execute_ibs_actions(
                        act,
                        &mut ctx,
                        &timers,
                        &mut pending_ibs_tx,
                        tx_offset > 0,
                    );
                    if out.ssr {
                        ssr_hit = true;
                    }
                }
                TOK_TMR_WAKELOCK => {
                    drain_u64_fd(timers.wakelock.as_raw_fd());
                    if ctx.ibs.clock_votes() == 0 {
                        ctx.wakelock.release();
                    }
                }
                _ => {}
            }
            if ssr_hit {
                break;
            }
        }

        if ssr_hit {
            trigger_ssr(&ctx, 0x01);
            break;
        }

        // Drain TX ring when UART is awake (zero allocations, non-blocking EPOLLOUT backpressure).
        if try_drain_tx {
            let mut need_epoll_out = false;
            while !ctx.tx_ring.is_empty() {
                if ctx.ibs.is_enabled() && ctx.ibs.tx_state() != crate::ibs::TxState::Awake {
                    let act = ctx.ibs.prepare_tx();
                    let out = execute_ibs_actions(
                        act,
                        &mut ctx,
                        &timers,
                        &mut pending_ibs_tx,
                        tx_offset > 0,
                    );
                    if out.ssr {
                        ssr_hit = true;
                        break;
                    }
                    if !out.tx_ready {
                        break;
                    }
                }

                // SAFETY: `bt_uart_epoll` is the sole consumer of `tx_ring`.
                let Some(slot) = (unsafe { ctx.tx_ring.peek_front() }) else {
                    break;
                };
                let wire = slot.wire_frame();
                let remaining = &wire[tx_offset..];
                match ctx.uart.write_nonblock(remaining) {
                    Ok(0) => {
                        error!("UART write_nonblock returned 0");
                        ssr_hit = true;
                        break;
                    }
                    Ok(written) => {
                        tx_offset += written;
                        if tx_offset >= wire.len() {
                            tx_offset = 0;
                            // SAFETY: sole consumer advancing completed slot.
                            unsafe { ctx.tx_ring.advance_head() };
                            ctx.stats.tx_packets.fetch_add(1, Ordering::Relaxed);

                            // Flush any deferred IBS control bytes cleanly at frame boundary.
                            while let Some(ibs_b) = pending_ibs_tx.pop() {
                                if let Err(e) =
                                    ctx.uart.write_all_timeout(&[ibs_b], Duration::from_millis(50))
                                {
                                    error!("Failed flushing deferred IBS byte 0x{ibs_b:02x}: {e}");
                                    ssr_hit = true;
                                    break;
                                }
                            }
                            if ssr_hit {
                                break;
                            }
                        } else {
                            need_epoll_out = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        need_epoll_out = true;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        error!("UART write_nonblock failed: {e}");
                        ssr_hit = true;
                        break;
                    }
                }
            }

            if ssr_hit {
                trigger_ssr(&ctx, 0x01);
                break;
            }

            if need_epoll_out != uart_epoll_out {
                let mask = if need_epoll_out {
                    base_uart_events | (libc::EPOLLOUT as u32)
                } else {
                    base_uart_events
                };
                let _ = epoll_mod(epfd.as_raw_fd(), uart_fd, mask, TOK_UART);
                uart_epoll_out = need_epoll_out;
            }

            if !need_epoll_out && tx_offset == 0 && ctx.tx_ring.is_empty() {
                let act = ctx.ibs.on_tx_queue_drained();
                let _ = execute_ibs_actions(act, &mut ctx, &timers, &mut pending_ibs_tx, false);
            }
        }
    }

    cleanup_uart_on_exit(&mut ctx);
}

fn trigger_ssr(ctx: &UartLoopCtx, hw_error_code: u8) {
    if !ctx.ssr_triggered.swap(true, Ordering::AcqRel) {
        ctx.stats.ssr_events.fetch_add(1, Ordering::Relaxed);
        ctx.sleep_waiter.signal();
        ctx.internal_cmd_waiter.signal(0xFF);
        ctx.receiver.on_controller_error(hw_error_code);
    }
}

fn cleanup_uart_on_exit(ctx: &mut UartLoopCtx) {
    if let Err(e) = ctx.uart.vote_clock_on() {
        warn!("cleanup_uart_on_exit: UART TIOCPMGET failed: {e}");
    } else {
        ctx.uart.reset_to_boot_baud();
    }
    if let Err(e) = ctx.uart.vote_clock_off_with_retry(5, Duration::from_millis(20)) {
        warn!("cleanup_uart_on_exit: UART TIOCPMPUT failed: {e}");
    }
    ctx.wakelock.release();
}

// ---------------------------------------------------------------------------
// Lock-Free RX Dispatch Thread (Decouples Binder IPC from UART Epoll)
// ---------------------------------------------------------------------------

fn run_rx_dispatch_loop(
    rx_evt_fd: OwnedFd,
    rx_stop_fd: OwnedFd,
    rx_ring: &SpscPacketRing<RING_CAPACITY>,
    receiver: &Arc<dyn HciEventReceiver>,
    _stats: &Arc<TransportStats>,
) {
    let mut pfds = [
        libc::pollfd { fd: rx_evt_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: rx_stop_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
    ];

    loop {
        // Drain every packet currently queued in the lock-free SPSC RX ring before blocking.
        loop {
            // SAFETY: `bt_rx_dispatch` is the sole consumer of `rx_ring`.
            let popped = unsafe {
                rx_ring.try_pop_with_unchecked(|pkt_type, payload| {
                    receiver.on_hci_packet(pkt_type, payload);
                })
            };
            if !popped {
                break;
            }
        }

        // SAFETY: `pfds` is a valid 2-element `pollfd` slice.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if (pfds[0].revents & libc::POLLIN) != 0 {
            drain_u64_fd(rx_evt_fd.as_raw_fd());
        }
        if (pfds[1].revents & libc::POLLIN) != 0 {
            drain_u64_fd(rx_stop_fd.as_raw_fd());
            // Drain any final queued packets (e.g., Hardware Error 0x10) before exiting.
            while unsafe {
                rx_ring.try_pop_with_unchecked(|pkt_type, payload| {
                    receiver.on_hci_packet(pkt_type, payload);
                })
            } {}
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Low-Level Linux `epoll` / `eventfd` / `timerfd` Helpers (Zero Dependencies)
// ---------------------------------------------------------------------------

fn create_eventfd() -> io::Result<OwnedFd> {
    // SAFETY: `EFD_NONBLOCK | EFD_CLOEXEC` are standard Linux flags.
    let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: `raw` is a newly created valid fd.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn create_epoll() -> io::Result<OwnedFd> {
    // SAFETY: `EPOLL_CLOEXEC` is a standard Linux flag.
    let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: `raw` is a newly created valid fd.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn create_timerfd() -> io::Result<OwnedFd> {
    // SAFETY: `CLOCK_MONOTONIC` + `TFD_NONBLOCK | TFD_CLOEXEC` are standard Linux flags.
    let raw = unsafe {
        libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC)
    };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: `raw` is a newly created valid fd.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn dup_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates an existing valid fd atomically with CLOEXEC.
    let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: `raw` is a newly created valid fd.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

fn epoll_add(epfd: RawFd, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
    let mut ev = libc::epoll_event { events, u64: token };
    // SAFETY: `ev` is valid initialized memory.
    let rc = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut ev) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn epoll_mod(epfd: RawFd, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
    let mut ev = libc::epoll_event { events, u64: token };
    // SAFETY: `ev` is valid initialized memory.
    let rc = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_MOD, fd, &mut ev) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[inline]
fn arm_timerfd_oneshot(fd: RawFd, ms: u64) {
    let spec = libc::itimerspec {
        it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
        it_value: libc::timespec {
            tv_sec: (ms / 1000) as libc::time_t,
            tv_nsec: ((ms % 1000) * 1_000_000) as libc::c_long,
        },
    };
    // SAFETY: `spec` is a valid initialized `itimerspec`.
    let _ = unsafe { libc::timerfd_settime(fd, 0, &spec, core::ptr::null_mut()) };
}

#[inline]
fn disarm_timerfd(fd: RawFd) {
    let spec = libc::itimerspec {
        it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
        it_value: libc::timespec { tv_sec: 0, tv_nsec: 0 },
    };
    // SAFETY: `spec` is a valid initialized zero `itimerspec`.
    let _ = unsafe { libc::timerfd_settime(fd, 0, &spec, core::ptr::null_mut()) };
}

#[inline]
fn signal_eventfd(fd: RawFd) {
    let val: u64 = 1;
    // SAFETY: `val` is a valid 8-byte integer for `eventfd` write.
    let _ = unsafe { libc::write(fd, (&val as *const u64).cast::<libc::c_void>(), 8) };
}

#[inline]
fn drain_u64_fd(fd: RawFd) {
    let mut val: u64 = 0;
    // SAFETY: `val` is a valid 8-byte buffer for `eventfd`/`timerfd` read.
    let _ = unsafe { libc::read(fd, (&mut val as *mut u64).cast::<libc::c_void>(), 8) };
}

/// Ensures `MAX_HCI_PACKET_LEN` stays aligned with the 4 KiB UART RX chunk size.
const _: () = assert!(MAX_HCI_PACKET_LEN >= UART_RX_CHUNK_BYTES);
