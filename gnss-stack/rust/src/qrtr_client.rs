// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Non-blocking Linux `AF_QIPCRTR` (`42`) epoll worker connecting directly to
//! QMI LOC v02 (Service ID `0x10`) with zero `remoteproc/state` sysfs polling.
//!
//! Modem Sub-System Restart (SSR) is detected directly from QRTR kernel control
//! notifications (`QRTR_TYPE_DEL_SERVER` / `QRTR_TYPE_BYE`) and automatically
//! recovered upon `QRTR_TYPE_NEW_SERVER` without touching `/sys/class/remoteproc/*`,
//! completely eliminating the 3 SELinux AVCs logged on every boot by stock QTI HAL.

use std::collections::VecDeque;
use std::ffi::{c_int, c_long, c_void};
use std::mem;
use std::os::unix::io::RawFd;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::qmi_loc::{
    decode_energy_consumed_ind, decode_engine_state_ind, decode_fix_session_state_ind,
    decode_get_engine_lock_ind, decode_gnss_measurement_report_ind, decode_gnss_sv_info_ind,
    decode_loc_server_conn_req_ind, decode_nmea_ind, decode_position_report_ind,
    encode_delete_assist_data, encode_get_engine_lock, encode_inform_client_revision,
    encode_inform_server_conn_status, encode_inject_orbits_chunk, encode_inject_position,
    encode_inject_utc_time, encode_query_gnss_energy_consumed, encode_reg_events,
    encode_set_blacklist_sv, encode_set_constellation_control, encode_set_low_power_mode,
    encode_set_nmea_types, encode_set_operation_mode, encode_set_position_engine_config,
    encode_set_protocol_config, encode_set_server, encode_start, encode_stop, find_tlv,
    read_result_tlv, InjectPositionParams, PositionEngineConfigParams, ProtocolConfigParams,
    QmiHeader, QMI_CTL_IND, QMI_CTL_RESP, QMI_LOC_ENGINE_STATE_OFF, QMI_LOC_ENGINE_STATE_ON,
    QMI_LOC_EVENT_ENGINE_STATE_IND_V02, QMI_LOC_EVENT_FIX_SESSION_STATE_IND_V02,
    QMI_LOC_EVENT_GNSS_MEASUREMENT_REPORT_IND_V02, QMI_LOC_EVENT_GNSS_SV_INFO_IND_V02,
    QMI_LOC_EVENT_INJECT_POSITION_REQ_IND_V02, QMI_LOC_EVENT_INJECT_PREDICTED_ORBITS_REQ_IND_V02,
    QMI_LOC_EVENT_INJECT_TIME_REQ_IND_V02, QMI_LOC_EVENT_LOCATION_SERVER_CONNECTION_REQ_IND_V02,
    QMI_LOC_EVENT_NMEA_IND_V02, QMI_LOC_EVENT_POSITION_REPORT_IND_V02,
    QMI_LOC_FIX_SESSION_FINISHED, QMI_LOC_FIX_SESSION_STARTED, QMI_LOC_GET_ENGINE_LOCK_REQ_V02,
    QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_REQ_V02, QMI_LOC_INJECT_XTRA_DATA_REQ_V02,
    QMI_LOC_NMEA_MASK_ALL_STANDARD, QMI_LOC_ORBITS_CHUNK_MAX, QMI_LOC_ORBITS_FORMAT_XTRA,
    QMI_LOC_QUERY_GNSS_ENERGY_CONSUMED_REQ_V02, QMI_LOC_SERVER_CONN_STATUS_FAILURE,
    QMI_LOC_SERVER_CONN_STATUS_SUCCESS, QMI_LOC_SERVER_REQUEST_CLOSE, QMI_LOC_SERVER_REQUEST_OPEN,
    QMI_LOC_SERVER_TYPE_CDMA_PDE, QMI_LOC_SERVER_TYPE_UMTS_SLP, QMI_LOC_SERVICE_ID,
};
use crate::state::{
    BlocklistedSourcePod, GnssDataPod, GnssLocationPod, GnssPositionModePod, GnssPowerStatsPod,
    GnssSessionState, GnssSvListPod, ELAPSED_HAS_TIMESTAMP_NS, ELAPSED_HAS_TIME_UNCERTAINTY_NS,
    GNSS_STATUS_ENGINE_OFF, GNSS_STATUS_ENGINE_ON, GNSS_STATUS_SESSION_BEGIN,
    GNSS_STATUS_SESSION_END,
};

// ---------------------------------------------------------------------------
// Minimal Linux/Bionic Syscalls (Zero External Crates)
// ---------------------------------------------------------------------------

pub const AF_QIPCRTR: c_int = 42;
const SOCK_DGRAM: c_int = 2;
const SOCK_NONBLOCK: c_int = 0o0004000;
const SOCK_CLOEXEC: c_int = 0o2000000;
const SOL_SOCKET: c_int = 1;
const SO_RCVBUF: c_int = 8;
const MSG_DONTWAIT: c_int = 0x40;

const EPOLL_CLOEXEC: c_int = 0o2000000;
const EPOLL_CTL_ADD: c_int = 1;
const EPOLLIN: u32 = 0x001;
const EFD_NONBLOCK: c_int = 0o0004000;
const EFD_CLOEXEC: c_int = 0o2000000;
const TFD_NONBLOCK: c_int = 0o0004000;
const TFD_CLOEXEC: c_int = 0o2000000;

const CLOCK_REALTIME: c_int = 0;
const CLOCK_MONOTONIC: c_int = 1;
const CLOCK_BOOTTIME: c_int = 7;

const EINTR: c_int = 4;
const EAGAIN: c_int = 11;

pub const QRTR_PORT_CTRL: u32 = 0xFFFF_FFFE;
pub const QRTR_TYPE_BYE: u32 = 3;
pub const QRTR_TYPE_NEW_SERVER: u32 = 4;
pub const QRTR_TYPE_DEL_SERVER: u32 = 5;
pub const QRTR_TYPE_NEW_LOOKUP: u32 = 10;
pub const QRTR_CTRL_PKT_SIZE: usize = 20;

const TAG_QRTR: u64 = 1;
const TAG_WAKE: u64 = 2;
const TAG_TIMER: u64 = 3;

const MAX_PSDS_PAYLOAD_BYTES: usize = 512 * 1024;
const RELOOKUP_INTERVAL_SEC: c_long = 5;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockAddrQrtr {
    pub sq_family: u16,
    pub sq_node: u32,
    pub sq_port: u32,
}

impl SockAddrQrtr {
    #[inline]
    pub const fn new(node: u32, port: u32) -> Self {
        Self {
            sq_family: AF_QIPCRTR as u16,
            sq_node: node,
            sq_port: port,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QrtrCtrlPkt {
    pub cmd: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub arg2: u32,
    pub arg3: u32,
}

impl QrtrCtrlPkt {
    #[inline]
    pub const fn lookup(service: u32, instance: u32) -> Self {
        Self {
            cmd: QRTR_TYPE_NEW_LOOKUP,
            arg0: service,
            arg1: instance,
            arg2: 0,
            arg3: 0,
        }
    }

    #[inline]
    pub fn to_le_bytes(self) -> [u8; QRTR_CTRL_PKT_SIZE] {
        let mut b = [0u8; QRTR_CTRL_PKT_SIZE];
        b[0..4].copy_from_slice(&self.cmd.to_le_bytes());
        b[4..8].copy_from_slice(&self.arg0.to_le_bytes());
        b[8..12].copy_from_slice(&self.arg1.to_le_bytes());
        b[12..16].copy_from_slice(&self.arg2.to_le_bytes());
        b[16..20].copy_from_slice(&self.arg3.to_le_bytes());
        b
    }

    #[inline]
    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 4 {
            return None;
        }
        let rd = |off: usize| -> u32 {
            if off + 4 <= buf.len() {
                u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
            } else {
                0
            }
        };
        Some(Self {
            cmd: rd(0),
            arg0: rd(4),
            arg1: rd(8),
            arg2: rd(12),
            arg3: rd(16),
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timespec {
    tv_sec: c_long,
    tv_nsec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ITimerSpec {
    it_interval: Timespec,
    it_value: Timespec,
}

#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct EpollEvent {
    events: u32,
    data: u64,
}

#[cfg(not(target_arch = "x86_64"))]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct EpollEvent {
    events: u32,
    data: u64,
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn getsockname(fd: c_int, addr: *mut c_void, len: *mut u32) -> c_int;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        len: usize,
        flags: c_int,
        addr: *mut c_void,
        addrlen: *mut u32,
    ) -> isize;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
    fn epoll_create1(flags: c_int) -> c_int;
    fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int;
    fn epoll_wait(epfd: c_int, events: *mut EpollEvent, maxevents: c_int, timeout: c_int) -> c_int;
    fn eventfd(initval: u32, flags: c_int) -> c_int;
    fn timerfd_create(clockid: c_int, flags: c_int) -> c_int;
    fn timerfd_settime(
        fd: c_int,
        flags: c_int,
        new_value: *const ITimerSpec,
        old_value: *mut ITimerSpec,
    ) -> c_int;
    fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;
    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut c_int;
}

#[inline]
fn last_errno() -> c_int {
    #[cfg(target_os = "android")]
    unsafe {
        *__errno()
    }
    #[cfg(not(target_os = "android"))]
    unsafe {
        *__errno_location()
    }
}

#[inline]
pub fn boottime_ns() -> i64 {
    let mut ts = Timespec::default();
    unsafe {
        let _ = clock_gettime(CLOCK_BOOTTIME, &mut ts);
    }
    (ts.tv_sec as i64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as i64)
}

#[inline]
pub fn realtime_ms() -> i64 {
    let mut ts = Timespec::default();
    unsafe {
        let _ = clock_gettime(CLOCK_REALTIME, &mut ts);
    }
    (ts.tv_sec as i64)
        .saturating_mul(1000)
        .saturating_add((ts.tv_nsec as i64) / 1_000_000)
}

struct OwnedFd(RawFd);

impl OwnedFd {
    fn from_raw(fd: RawFd) -> Option<Self> {
        if fd >= 0 {
            Some(Self(fd))
        } else {
            None
        }
    }

    fn as_raw(&self) -> RawFd {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                let _ = close(self.0);
            }
            self.0 = -1;
        }
    }
}

// ---------------------------------------------------------------------------
// Callback Table (Rust -> C++ AIDL V4 Dispatcher)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GnssCallbacksC {
    pub ctx: *mut c_void,
    pub on_location: Option<unsafe extern "C" fn(ctx: *mut c_void, loc: *const GnssLocationPod)>,
    pub on_status: Option<unsafe extern "C" fn(ctx: *mut c_void, status: i32)>,
    pub on_sv_status: Option<unsafe extern "C" fn(ctx: *mut c_void, sv_list: *const GnssSvListPod)>,
    pub on_nmea: Option<
        unsafe extern "C" fn(ctx: *mut c_void, timestamp_ms: i64, nmea: *const u8, len: usize),
    >,
    pub on_request_time: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    pub on_request_location: Option<
        unsafe extern "C" fn(ctx: *mut c_void, independent_from_gnss: u8, is_user_emergency: u8),
    >,
    pub on_psds_download_req: Option<unsafe extern "C" fn(ctx: *mut c_void, psds_type: i32)>,
    pub on_agnss_status:
        Option<unsafe extern "C" fn(ctx: *mut c_void, agnss_type: i32, status: i32)>,
    pub on_power_stats:
        Option<unsafe extern "C" fn(ctx: *mut c_void, stats: *const GnssPowerStatsPod)>,
    pub on_measurement: Option<unsafe extern "C" fn(ctx: *mut c_void, data: *const GnssDataPod)>,
}

impl Default for GnssCallbacksC {
    fn default() -> Self {
        Self {
            ctx: std::ptr::null_mut(),
            on_location: None,
            on_status: None,
            on_sv_status: None,
            on_nmea: None,
            on_request_time: None,
            on_request_location: None,
            on_psds_download_req: None,
            on_agnss_status: None,
            on_power_stats: None,
            on_measurement: None,
        }
    }
}

// SAFETY: `ctx` is an opaque thread-safe C++ GnssService singleton pointer owned for HAL lifetime.
unsafe impl Send for GnssCallbacksC {}
unsafe impl Sync for GnssCallbacksC {}

// ---------------------------------------------------------------------------
// Command Queue (AIDL Binder Threads -> Epoll QRTR Worker)
// ---------------------------------------------------------------------------

pub enum WorkerCommand {
    Start,
    Stop,
    SetPositionMode(GnssPositionModePod),
    StartSvStatus,
    StopSvStatus,
    StartNmea,
    StopNmea,
    InjectTime {
        time_ms: i64,
        uncertainty_ms: i32,
    },
    InjectLocation(GnssLocationPod),
    DeleteAidingData(u32),
    InjectPsds(Vec<u8>),
    SetServer {
        agnss_type: i32,
        url: String,
    },
    DataConnOpen {
        network_handle: i64,
        apn: String,
        apn_ip_type: i32,
    },
    DataConnClosed,
    DataConnFailed,
    SetProtocolConfig(ProtocolConfigParams),
    SetBlocklist(Vec<BlocklistedSourcePod>),
    RequestPowerStats,
    SetMeasurement {
        enabled: bool,
        full_tracking: bool,
        interval_ms: i32,
    },
    Shutdown,
}

#[derive(Default)]
struct PsdsTxState {
    active: bool,
    use_xtra_v2: bool,
    payload: Vec<u8>,
    total_parts: u16,
    current_part: u16,
}

impl PsdsTxState {
    fn reset(&mut self) {
        self.active = false;
        self.payload.clear();
        self.total_parts = 0;
        self.current_part = 0;
    }
}

struct SharedControl {
    state: Mutex<GnssSessionState>,
    callbacks: Mutex<GnssCallbacksC>,
    queue: Mutex<VecDeque<WorkerCommand>>,
    wake_fd: OwnedFd,
}

impl SharedControl {
    fn push_cmd(&self, cmd: WorkerCommand) {
        {
            let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.push_back(cmd);
        }
        let one: u64 = 1;
        unsafe {
            let _ = write(
                self.wake_fd.as_raw(),
                (&one as *const u64).cast::<c_void>(),
                8,
            );
        }
    }
}

/// Top-level GNSS HAL engine managed behind an opaque FFI handle.
pub struct GnssEngine {
    shared: Arc<SharedControl>,
    worker: Option<JoinHandle<()>>,
}

impl GnssEngine {
    /// Creates the GNSS engine, parses `gps_conf_path`, and optionally spawns
    /// the non-blocking `AF_QIPCRTR` epoll worker thread.
    pub fn new(gps_conf_path: &str, spawn_worker: bool) -> Option<Self> {
        let cfg = crate::state::load_gps_conf(gps_conf_path);
        let efd = OwnedFd::from_raw(unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) })?;
        let shared = Arc::new(SharedControl {
            state: Mutex::new(GnssSessionState::new(cfg)),
            callbacks: Mutex::new(GnssCallbacksC::default()),
            queue: Mutex::new(VecDeque::with_capacity(32)),
            wake_fd: efd,
        });

        let worker = if spawn_worker {
            let shared_bg = Arc::clone(&shared);
            thread::Builder::new()
                .name("yasvara-gnss-qrtr".to_owned())
                .spawn(move || run_qrtr_worker(shared_bg))
                .ok()
        } else {
            None
        };

        Some(Self { shared, worker })
    }

    pub fn set_callbacks(&self, cbs: GnssCallbacksC) {
        let mut guard = self
            .shared
            .callbacks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = cbs;
    }

    pub fn state_lock(&self) -> std::sync::MutexGuard<'_, GnssSessionState> {
        self.shared.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn enqueue(&self, cmd: WorkerCommand) {
        self.shared.push_cmd(cmd);
    }
}

impl Drop for GnssEngine {
    fn drop(&mut self) {
        self.shared.push_cmd(WorkerCommand::Shutdown);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

// ---------------------------------------------------------------------------
// QRTR Worker Thread Loop
// ---------------------------------------------------------------------------

struct QrtrSession {
    sock: Option<OwnedFd>,
    local_addr: SockAddrQrtr,
    service: Option<SockAddrQrtr>,
    next_txn: u16,
    psds: PsdsTxState,
    rx_buf: Vec<u8>,
}

impl QrtrSession {
    fn open() -> Self {
        let raw = unsafe { socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        let sock = OwnedFd::from_raw(raw);
        let mut local_addr = SockAddrQrtr::default();
        if let Some(ref s) = sock {
            let rcvbuf: i32 = 256 * 1024;
            unsafe {
                let _ = setsockopt(
                    s.as_raw(),
                    SOL_SOCKET,
                    SO_RCVBUF,
                    (&rcvbuf as *const i32).cast::<c_void>(),
                    mem::size_of::<i32>() as u32,
                );
                let mut len = mem::size_of::<SockAddrQrtr>() as u32;
                let _ = getsockname(
                    s.as_raw(),
                    (&mut local_addr as *mut SockAddrQrtr).cast::<c_void>(),
                    &mut len,
                );
            }
        }
        Self {
            sock,
            local_addr,
            service: None,
            next_txn: 1,
            psds: PsdsTxState::default(),
            rx_buf: vec![0u8; 16 * 1024],
        }
    }

    fn fd(&self) -> Option<RawFd> {
        self.sock.as_ref().map(|s| s.as_raw())
    }

    fn next_txn_id(&mut self) -> u16 {
        let id = self.next_txn;
        self.next_txn = if self.next_txn == u16::MAX {
            1
        } else {
            self.next_txn + 1
        };
        id
    }

    fn send_lookup(&self) {
        let Some(ref sock) = self.sock else { return };
        let pkt = QrtrCtrlPkt::lookup(QMI_LOC_SERVICE_ID, 0).to_le_bytes();
        let dst = SockAddrQrtr::new(self.local_addr.sq_node, QRTR_PORT_CTRL);
        unsafe {
            let _ = sendto(
                sock.as_raw(),
                pkt.as_ptr().cast::<c_void>(),
                pkt.len(),
                MSG_DONTWAIT,
                (&dst as *const SockAddrQrtr).cast::<c_void>(),
                mem::size_of::<SockAddrQrtr>() as u32,
            );
        }
    }

    fn send_qmi(&self, pkt: &[u8]) -> bool {
        let (Some(ref sock), Some(srv)) = (&self.sock, self.service) else {
            return false;
        };
        let rc = unsafe {
            sendto(
                sock.as_raw(),
                pkt.as_ptr().cast::<c_void>(),
                pkt.len(),
                MSG_DONTWAIT,
                (&srv as *const SockAddrQrtr).cast::<c_void>(),
                mem::size_of::<SockAddrQrtr>() as u32,
            )
        };
        rc >= 0
    }

    fn bootstrap_modem(&mut self, shared: &SharedControl) {
        let mut buf = [0u8; 256];
        let txn = self.next_txn_id();
        if let Some(n) = encode_inform_client_revision(&mut buf, txn, 1) {
            let _ = self.send_qmi(&buf[..n]);
        }

        let (event_mask, cfg, tracking, oper_mode, start_params) = {
            let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.desired_event_mask(),
                st.config.clone(),
                st.tracking_active,
                st.operation_mode_qmi(),
                st.build_start_params(),
            )
        };

        let txn = self.next_txn_id();
        if let Some(n) = encode_reg_events(&mut buf, txn, event_mask) {
            let _ = self.send_qmi(&buf[..n]);
        }

        let txn = self.next_txn_id();
        if let Some(n) = encode_get_engine_lock(&mut buf, txn) {
            let _ = self.send_qmi(&buf[..n]);
        }

        let pcfg = ProtocolConfigParams {
            supl_version: Some(cfg.supl_ver),
            lpp_profile: Some(cfg.lpp_profile),
            glonass_protocol: Some(cfg.glonass_pos_protocol),
            supl_mode: Some(cfg.supl_mode),
            es_extension_sec: None,
        };
        let txn = self.next_txn_id();
        if let Some(n) = encode_set_protocol_config(&mut buf, txn, &pcfg) {
            let _ = self.send_qmi(&buf[..n]);
        }

        if !cfg.supl_host.is_empty() {
            let url = format!("{}:{}", cfg.supl_host, cfg.supl_port);
            let txn = self.next_txn_id();
            let mut sbuf = [0u8; 320];
            if let Some(n) = encode_set_server(&mut sbuf, txn, QMI_LOC_SERVER_TYPE_UMTS_SLP, &url) {
                let _ = self.send_qmi(&sbuf[..n]);
            }
        }

        let txn = self.next_txn_id();
        if let Some(n) = encode_set_nmea_types(&mut buf, txn, QMI_LOC_NMEA_MASK_ALL_STANDARD) {
            let _ = self.send_qmi(&buf[..n]);
        }

        // Automatically resume tracking session across Modem SSR.
        if tracking {
            let txn = self.next_txn_id();
            if let Some(n) = encode_set_operation_mode(&mut buf, txn, oper_mode) {
                let _ = self.send_qmi(&buf[..n]);
            }
            let txn = self.next_txn_id();
            if let Some(n) = encode_start(&mut buf, txn, &start_params) {
                let _ = self.send_qmi(&buf[..n]);
            }
        }
    }

    fn send_next_psds_chunk(&mut self) -> bool {
        if !self.psds.active || self.service.is_none() {
            return false;
        }
        let off = (self.psds.current_part as usize - 1) * QMI_LOC_ORBITS_CHUNK_MAX;
        if off >= self.psds.payload.len() {
            self.psds.reset();
            return false;
        }
        let end = (off + QMI_LOC_ORBITS_CHUNK_MAX).min(self.psds.payload.len());
        let txn = self.next_txn_id();
        let chunk = &self.psds.payload[off..end];
        let mut buf = [0u8; 1152];
        let Some(n) = encode_inject_orbits_chunk(
            &mut buf,
            txn,
            self.psds.use_xtra_v2,
            self.psds.payload.len() as u32,
            self.psds.total_parts,
            self.psds.current_part,
            chunk,
            QMI_LOC_ORBITS_FORMAT_XTRA,
        ) else {
            self.psds.reset();
            return false;
        };
        self.send_qmi(&buf[..n])
    }

    fn handle_command(&mut self, shared: &SharedControl, cmd: WorkerCommand) -> bool {
        let mut buf = [0u8; 384];
        match cmd {
            WorkerCommand::Shutdown => return true,
            WorkerCommand::Start => {
                let (mask, oper, sp) = {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.tracking_active = true;
                    (
                        st.desired_event_mask(),
                        st.operation_mode_qmi(),
                        st.build_start_params(),
                    )
                };
                let t1 = self.next_txn_id();
                if let Some(n) = encode_reg_events(&mut buf, t1, mask) {
                    let _ = self.send_qmi(&buf[..n]);
                }
                let t2 = self.next_txn_id();
                if let Some(n) = encode_set_operation_mode(&mut buf, t2, oper) {
                    let _ = self.send_qmi(&buf[..n]);
                }
                let t3 = self.next_txn_id();
                if let Some(n) = encode_set_low_power_mode(&mut buf, t3, sp.low_power_mode) {
                    let _ = self.send_qmi(&buf[..n]);
                }
                let t4 = self.next_txn_id();
                if let Some(n) = encode_start(&mut buf, t4, &sp) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::Stop => {
                let sid = {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.tracking_active = false;
                    st.session_id
                };
                let txn = self.next_txn_id();
                if let Some(n) = encode_stop(&mut buf, txn, sid) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::SetPositionMode(pm) => {
                let (tracking, oper, sp) = {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.position_mode = pm;
                    (
                        st.tracking_active,
                        st.operation_mode_qmi(),
                        st.build_start_params(),
                    )
                };
                let t1 = self.next_txn_id();
                if let Some(n) = encode_set_operation_mode(&mut buf, t1, oper) {
                    let _ = self.send_qmi(&buf[..n]);
                }
                if tracking {
                    let t2 = self.next_txn_id();
                    if let Some(n) = encode_start(&mut buf, t2, &sp) {
                        let _ = self.send_qmi(&buf[..n]);
                    }
                }
            }
            WorkerCommand::StartSvStatus => {
                let mask = {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.sv_status_active = true;
                    st.desired_event_mask()
                };
                let txn = self.next_txn_id();
                if let Some(n) = encode_reg_events(&mut buf, txn, mask) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::StopSvStatus => {
                let mask = {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.sv_status_active = false;
                    st.desired_event_mask()
                };
                let txn = self.next_txn_id();
                if let Some(n) = encode_reg_events(&mut buf, txn, mask) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::StartNmea => {
                let mask = {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.nmea_active = true;
                    st.desired_event_mask()
                };
                let t1 = self.next_txn_id();
                if let Some(n) = encode_reg_events(&mut buf, t1, mask) {
                    let _ = self.send_qmi(&buf[..n]);
                }
                let t2 = self.next_txn_id();
                if let Some(n) = encode_set_nmea_types(&mut buf, t2, QMI_LOC_NMEA_MASK_ALL_STANDARD)
                {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::StopNmea => {
                let mask = {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.nmea_active = false;
                    st.desired_event_mask()
                };
                let txn = self.next_txn_id();
                if let Some(n) = encode_reg_events(&mut buf, txn, mask) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::InjectTime {
                time_ms,
                uncertainty_ms,
            } => {
                {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.last_time_estimate_ms = time_ms;
                    st.last_time_unc_ns = (uncertainty_ms.max(0) as f32) * 1_000_000.0;
                }
                if time_ms > 0 {
                    let txn = self.next_txn_id();
                    if let Some(n) =
                        encode_inject_utc_time(&mut buf, txn, time_ms as u64, uncertainty_ms.max(1) as u32)
                    {
                        let _ = self.send_qmi(&buf[..n]);
                    }
                }
            }
            WorkerCommand::InjectLocation(loc) => {
                let params = InjectPositionParams {
                    has_lat_lon: (loc.gnss_location_flags & 0x01) != 0,
                    latitude_deg: loc.latitude_deg,
                    longitude_deg: loc.longitude_deg,
                    has_hor_unc: (loc.gnss_location_flags & 0x10) != 0,
                    hor_unc_circular_m: loc.horizontal_accuracy_m as f32,
                    has_altitude: (loc.gnss_location_flags & 0x02) != 0,
                    altitude_ellipsoid_m: loc.altitude_m as f32,
                    has_vert_unc: (loc.gnss_location_flags & 0x20) != 0,
                    vert_unc_m: loc.vertical_accuracy_m as f32,
                    timestamp_utc_ms: loc.timestamp_ms.max(0) as u64,
                    position_src: 0, // CPI
                };
                let txn = self.next_txn_id();
                if let Some(n) = encode_inject_position(&mut buf, txn, &params) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::DeleteAidingData(flags) => {
                let txn = self.next_txn_id();
                if let Some(n) = encode_delete_assist_data(&mut buf, txn, flags) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::InjectPsds(data) => {
                if !data.is_empty() && data.len() <= MAX_PSDS_PAYLOAD_BYTES {
                    let parts = (data.len() + QMI_LOC_ORBITS_CHUNK_MAX - 1) / QMI_LOC_ORBITS_CHUNK_MAX;
                    if parts > 0 && parts <= u16::MAX as usize {
                        self.psds = PsdsTxState {
                            active: true,
                            use_xtra_v2: true,
                            payload: data,
                            total_parts: parts as u16,
                            current_part: 1,
                        };
                        let _ = self.send_next_psds_chunk();
                    }
                }
            }
            WorkerCommand::SetServer { agnss_type, url } => {
                let qmi_type = if agnss_type == 2 {
                    QMI_LOC_SERVER_TYPE_CDMA_PDE
                } else {
                    QMI_LOC_SERVER_TYPE_UMTS_SLP
                };
                let txn = self.next_txn_id();
                if let Some(n) = encode_set_server(&mut buf, txn, qmi_type, &url) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::DataConnOpen {
                network_handle,
                apn,
                apn_ip_type,
            } => {
                let handle = {
                    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.last_server_conn_handle
                };
                let txn = self.next_txn_id();
                if let Some(n) = encode_inform_server_conn_status(
                    &mut buf,
                    txn,
                    handle,
                    QMI_LOC_SERVER_REQUEST_OPEN,
                    QMI_LOC_SERVER_CONN_STATUS_SUCCESS,
                    Some((apn_ip_type.max(0) as u32, &apn)),
                    Some(network_handle as u64),
                ) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::DataConnClosed => {
                let handle = {
                    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.last_server_conn_handle
                };
                let txn = self.next_txn_id();
                if let Some(n) = encode_inform_server_conn_status(
                    &mut buf,
                    txn,
                    handle,
                    QMI_LOC_SERVER_REQUEST_CLOSE,
                    QMI_LOC_SERVER_CONN_STATUS_SUCCESS,
                    None,
                    None,
                ) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::DataConnFailed => {
                let handle = {
                    let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.last_server_conn_handle
                };
                let txn = self.next_txn_id();
                if let Some(n) = encode_inform_server_conn_status(
                    &mut buf,
                    txn,
                    handle,
                    QMI_LOC_SERVER_REQUEST_OPEN,
                    QMI_LOC_SERVER_CONN_STATUS_FAILURE,
                    None,
                    None,
                ) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::SetProtocolConfig(pcfg) => {
                let txn = self.next_txn_id();
                if let Some(n) = encode_set_protocol_config(&mut buf, txn, &pcfg) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::SetBlocklist(list) => {
                let (sv_masks, const_mask, is_empty) = {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.blocklist = list;
                    let (sm, cm) = st.compute_qmi_blocklist_masks();
                    (sm, cm, st.blocklist.is_empty())
                };
                let t1 = self.next_txn_id();
                if let Some(n) = encode_set_blacklist_sv(&mut buf, t1, &sv_masks) {
                    let _ = self.send_qmi(&buf[..n]);
                }
                let t2 = self.next_txn_id();
                if let Some(n) = encode_set_constellation_control(&mut buf, t2, is_empty, const_mask)
                {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
            WorkerCommand::RequestPowerStats => {
                if self.service.is_some() {
                    let txn = self.next_txn_id();
                    if let Some(n) = encode_query_gnss_energy_consumed(&mut buf, txn) {
                        let _ = self.send_qmi(&buf[..n]);
                    }
                } else {
                    // Modem offline: report cached power stats with fresh boot timestamp.
                    let stats = {
                        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.last_power_stats.elapsed_realtime_flags =
                            ELAPSED_HAS_TIMESTAMP_NS | ELAPSED_HAS_TIME_UNCERTAINTY_NS;
                        st.last_power_stats.elapsed_realtime_ns = boottime_ns();
                        st.last_power_stats.elapsed_realtime_unc_ns = 1_000_000.0;
                        st.last_power_stats
                    };
                    let cbs = *shared.callbacks.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(cb) = cbs.on_power_stats {
                        unsafe { cb(cbs.ctx, &stats) };
                    }
                }
            }
            WorkerCommand::SetMeasurement {
                enabled,
                full_tracking,
                interval_ms,
            } => {
                let mask = {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.measurement_active = enabled;
                    st.measurement_full_tracking = full_tracking;
                    st.measurement_interval_ms = interval_ms;
                    st.desired_event_mask()
                };
                let t1 = self.next_txn_id();
                if let Some(n) = encode_reg_events(&mut buf, t1, mask) {
                    let _ = self.send_qmi(&buf[..n]);
                }
                let t2 = self.next_txn_id();
                let pec = PositionEngineConfigParams {
                    enable_measurements: Some(u8::from(enabled)),
                    ..Default::default()
                };
                if let Some(n) = encode_set_position_engine_config(&mut buf, t2, &pec) {
                    let _ = self.send_qmi(&buf[..n]);
                }
            }
        }
        false
    }

    fn handle_qrtr_readable(&mut self, shared: &SharedControl) {
        let Some(fd) = self.fd() else { return };
        loop {
            let mut src = SockAddrQrtr::default();
            let mut sl = mem::size_of::<SockAddrQrtr>() as u32;
            let rc = unsafe {
                recvfrom(
                    fd,
                    self.rx_buf.as_mut_ptr().cast::<c_void>(),
                    self.rx_buf.len(),
                    MSG_DONTWAIT,
                    (&mut src as *mut SockAddrQrtr).cast::<c_void>(),
                    &mut sl,
                )
            };
            if rc < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                if err == EAGAIN {
                    break;
                }
                break;
            }
            if rc == 0 {
                break;
            }
            let pkt = self.rx_buf[..rc as usize].to_vec();
            if src.sq_port == QRTR_PORT_CTRL {
                self.handle_ctrl_pkt(shared, &pkt);
            } else if let Some(srv) = self.service {
                if srv.sq_node == src.sq_node && srv.sq_port == src.sq_port {
                    self.handle_qmi_pkt(shared, &pkt);
                }
            }
        }
    }

    fn handle_ctrl_pkt(&mut self, shared: &SharedControl, pkt: &[u8]) {
        let Some(ctrl) = QrtrCtrlPkt::from_le_bytes(pkt) else {
            return;
        };
        if ctrl.cmd == QRTR_TYPE_NEW_SERVER && ctrl.arg0 == QMI_LOC_SERVICE_ID && ctrl.arg3 != 0 {
            self.service = Some(SockAddrQrtr::new(ctrl.arg2, ctrl.arg3));
            self.psds.reset();
            self.bootstrap_modem(shared);
        } else if (ctrl.cmd == QRTR_TYPE_DEL_SERVER && ctrl.arg0 == QMI_LOC_SERVICE_ID)
            || ctrl.cmd == QRTR_TYPE_BYE
        {
            let matches = match self.service {
                Some(srv) if ctrl.cmd == QRTR_TYPE_DEL_SERVER => {
                    srv.sq_node == ctrl.arg2 && srv.sq_port == ctrl.arg3
                }
                Some(srv) => srv.sq_node == ctrl.arg0,
                None => false,
            };
            if matches {
                self.service = None;
                self.psds.reset();
                {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.ssr_reconnect_count = st.ssr_reconnect_count.saturating_add(1);
                }
                let cbs = *shared.callbacks.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(cb) = cbs.on_status {
                    unsafe { cb(cbs.ctx, GNSS_STATUS_ENGINE_OFF) };
                }
            }
        }
    }

    fn handle_qmi_pkt(&mut self, shared: &SharedControl, pkt: &[u8]) {
        let Some((hdr, payload)) = QmiHeader::decode(pkt) else {
            return;
        };
        if hdr.ctl_flag == QMI_CTL_RESP {
            if (hdr.msg_id == QMI_LOC_INJECT_XTRA_DATA_REQ_V02
                || hdr.msg_id == QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_REQ_V02)
                && self.psds.active
            {
                if let Some((r, err)) = read_result_tlv(payload) {
                    if r != 0 {
                        // Fallback once from 0x00A7 to legacy 0x0035 if unsupported.
                        if self.psds.use_xtra_v2 && err == crate::qmi_loc::QMI_ERR_NOT_SUPPORTED {
                            self.psds.use_xtra_v2 = false;
                            self.psds.current_part = 1;
                            let _ = self.send_next_psds_chunk();
                        } else {
                            self.psds.reset();
                        }
                    }
                }
            }
            return;
        }
        if hdr.ctl_flag != QMI_CTL_IND {
            return;
        }

        let cbs = *shared.callbacks.lock().unwrap_or_else(|e| e.into_inner());

        match hdr.msg_id {
            QMI_LOC_EVENT_POSITION_REPORT_IND_V02 => {
                if let Some(rep) = decode_position_report_ind(payload) {
                    let loc_opt = {
                        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.apply_position_report(&rep, boottime_ns(), realtime_ms())
                    };
                    if let (Some(loc), Some(cb)) = (loc_opt, cbs.on_location) {
                        unsafe { cb(cbs.ctx, &loc) };
                    }
                }
            }
            QMI_LOC_EVENT_GNSS_SV_INFO_IND_V02 => {
                if let Some(rep) = decode_gnss_sv_info_ind(payload) {
                    let sv_list = {
                        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.apply_sv_info_report(&rep)
                    };
                    if let Some(cb) = cbs.on_sv_status {
                        unsafe { cb(cbs.ctx, &sv_list) };
                    }
                }
            }
            QMI_LOC_EVENT_NMEA_IND_V02 => {
                if let Some(nmea) = decode_nmea_ind(payload) {
                    let allowed = {
                        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.filter_nmea(nmea).is_some()
                    };
                    if allowed {
                        if let Some(cb) = cbs.on_nmea {
                            unsafe { cb(cbs.ctx, realtime_ms(), nmea.as_ptr(), nmea.len()) };
                        }
                    }
                }
            }
            QMI_LOC_EVENT_ENGINE_STATE_IND_V02 => {
                if let Some(es) = decode_engine_state_ind(payload) {
                    let status = match es {
                        QMI_LOC_ENGINE_STATE_ON => GNSS_STATUS_ENGINE_ON,
                        QMI_LOC_ENGINE_STATE_OFF => GNSS_STATUS_ENGINE_OFF,
                        _ => return,
                    };
                    if let Some(cb) = cbs.on_status {
                        unsafe { cb(cbs.ctx, status) };
                    }
                }
            }
            QMI_LOC_EVENT_FIX_SESSION_STATE_IND_V02 => {
                if let Some((ss, _sid)) = decode_fix_session_state_ind(payload) {
                    let status = match ss {
                        QMI_LOC_FIX_SESSION_STARTED => GNSS_STATUS_SESSION_BEGIN,
                        QMI_LOC_FIX_SESSION_FINISHED => GNSS_STATUS_SESSION_END,
                        _ => return,
                    };
                    if let Some(cb) = cbs.on_status {
                        unsafe { cb(cbs.ctx, status) };
                    }
                }
            }
            QMI_LOC_EVENT_INJECT_TIME_REQ_IND_V02 => {
                if let Some(cb) = cbs.on_request_time {
                    unsafe { cb(cbs.ctx) };
                }
            }
            QMI_LOC_EVENT_INJECT_PREDICTED_ORBITS_REQ_IND_V02 => {
                if let Some(cb) = cbs.on_psds_download_req {
                    unsafe { cb(cbs.ctx, 1 /* PsdsType::LONG_TERM */) };
                }
            }
            QMI_LOC_EVENT_INJECT_POSITION_REQ_IND_V02 => {
                if let Some(cb) = cbs.on_request_location {
                    unsafe { cb(cbs.ctx, 1, 0) };
                }
            }
            QMI_LOC_EVENT_LOCATION_SERVER_CONNECTION_REQ_IND_V02 => {
                if let Some(req) = decode_loc_server_conn_req_ind(payload) {
                    {
                        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.last_server_conn_handle = req.conn_handle;
                    }
                    let agnss_status = if req.request_type == QMI_LOC_SERVER_REQUEST_CLOSE {
                        2 // RELEASE_AGNSS_DATA_CONN
                    } else {
                        1 // REQUEST_AGNSS_DATA_CONN
                    };
                    if let Some(cb) = cbs.on_agnss_status {
                        unsafe { cb(cbs.ctx, 1 /* SUPL */, agnss_status) };
                    }
                }
            }
            QMI_LOC_GET_ENGINE_LOCK_REQ_V02 => {
                if let Some((0, lock)) = decode_get_engine_lock_ind(payload) {
                    let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.engine_lock_state = lock;
                }
            }
            QMI_LOC_QUERY_GNSS_ENERGY_CONSUMED_REQ_V02 => {
                if let Some((total_0p1_mj, _since)) = decode_energy_consumed_ind(payload) {
                    let stats = {
                        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.last_power_stats = GnssPowerStatsPod {
                            elapsed_realtime_flags: ELAPSED_HAS_TIMESTAMP_NS
                                | ELAPSED_HAS_TIME_UNCERTAINTY_NS,
                            _pad: 0,
                            elapsed_realtime_ns: boottime_ns(),
                            elapsed_realtime_unc_ns: 1_000_000.0,
                            total_energy_mj: (total_0p1_mj as f64) * 0.1,
                            singleband_tracking_mj: 0.0,
                            multiband_tracking_mj: 0.0,
                            singleband_acquisition_mj: 0.0,
                            multiband_acquisition_mj: 0.0,
                        };
                        st.last_power_stats
                    };
                    if let Some(cb) = cbs.on_power_stats {
                        unsafe { cb(cbs.ctx, &stats) };
                    }
                }
            }
            QMI_LOC_EVENT_GNSS_MEASUREMENT_REPORT_IND_V02 => {
                if let Some(rep) = decode_gnss_measurement_report_ind(payload) {
                    let data_pod = {
                        let st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                        if !st.measurement_active {
                            None
                        } else {
                            Some(st.build_gnss_data_pod(&rep, boottime_ns()))
                        }
                    };
                    if let (Some(pod), Some(cb)) = (data_pod, cbs.on_measurement) {
                        unsafe { cb(cbs.ctx, &pod) };
                    }
                }
            }
            QMI_LOC_INJECT_XTRA_DATA_REQ_V02 | QMI_LOC_INJECT_PREDICTED_ORBITS_DATA_REQ_V02 => {
                if self.psds.active {
                    let status = find_tlv(payload, 0x01)
                        .filter(|v| v.len() >= 4)
                        .map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
                        .unwrap_or(1);
                    if status != 0 || self.psds.current_part >= self.psds.total_parts {
                        self.psds.reset();
                    } else {
                        self.psds.current_part += 1;
                        let _ = self.send_next_psds_chunk();
                    }
                }
            }
            _ => {}
        }
    }
}

fn add_epoll_fd(epfd: RawFd, fd: RawFd, tag: u64) {
    let mut ev = EpollEvent {
        events: EPOLLIN,
        data: tag,
    };
    unsafe {
        let _ = epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev);
    }
}

fn run_qrtr_worker(shared: Arc<SharedControl>) {
    let Some(epfd) = OwnedFd::from_raw(unsafe { epoll_create1(EPOLL_CLOEXEC) }) else {
        return;
    };
    add_epoll_fd(epfd.as_raw(), shared.wake_fd.as_raw(), TAG_WAKE);

    let tfd = OwnedFd::from_raw(unsafe {
        timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC)
    });
    if let Some(ref t) = tfd {
        let its = ITimerSpec {
            it_value: Timespec {
                tv_sec: RELOOKUP_INTERVAL_SEC,
                tv_nsec: 0,
            },
            it_interval: Timespec {
                tv_sec: RELOOKUP_INTERVAL_SEC,
                tv_nsec: 0,
            },
        };
        unsafe {
            let _ = timerfd_settime(t.as_raw(), 0, &its, std::ptr::null_mut());
        }
        add_epoll_fd(epfd.as_raw(), t.as_raw(), TAG_TIMER);
    }

    let mut session = QrtrSession::open();
    if let Some(qfd) = session.fd() {
        add_epoll_fd(epfd.as_raw(), qfd, TAG_QRTR);
        session.send_lookup();
    }

    let mut events = [EpollEvent::default(); 8];
    loop {
        let n = unsafe { epoll_wait(epfd.as_raw(), events.as_mut_ptr(), 8, -1) };
        if n < 0 {
            if last_errno() == EINTR {
                continue;
            }
            break;
        }
        let mut should_exit = false;
        for ev in &events[..n as usize] {
            let tag = ev.data;
            match tag {
                TAG_QRTR => {
                    session.handle_qrtr_readable(&shared);
                }
                TAG_WAKE => {
                    let mut val = 0u64;
                    while unsafe {
                        read(
                            shared.wake_fd.as_raw(),
                            (&mut val as *mut u64).cast::<c_void>(),
                            8,
                        )
                    } > 0
                    {}
                    loop {
                        let cmd_opt = {
                            let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                            q.pop_front()
                        };
                        let Some(cmd) = cmd_opt else { break };
                        if session.handle_command(&shared, cmd) {
                            should_exit = true;
                            break;
                        }
                    }
                }
                TAG_TIMER => {
                    if let Some(ref t) = tfd {
                        let mut exp = 0u64;
                        while unsafe {
                            read(t.as_raw(), (&mut exp as *mut u64).cast::<c_void>(), 8)
                        } > 0
                        {}
                    }
                    if session.service.is_none() {
                        if session.sock.is_none() {
                            session = QrtrSession::open();
                            if let Some(qfd) = session.fd() {
                                add_epoll_fd(epfd.as_raw(), qfd, TAG_QRTR);
                            }
                        }
                        session.send_lookup();
                    }
                }
                _ => {}
            }
            if should_exit {
                break;
            }
        }
        if should_exit {
            break;
        }
    }
}
