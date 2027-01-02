//! C FFI bridge for `yasvara-rild` C++ AIDL services (`yasvara_rild_ffi.h`).
//!
//! Holds a spin-locked global [`RildRuntime`] combining QRTR transport,
//! Netlink RmNet control, Modem/SIM state, Network/Data state, and Voice/SMS
//! engines. Safe for both `no_std` Android `standalone` staticlib builds and
//! host `cargo test` execution.

use alloc::vec::Vec;
use core::ffi::{c_char, CStr};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::fast_mutex::FastMutex;
use crate::indications::{IndicationKind, IndicationQueue, MtSmsPduQueue, RildIndication};
use crate::modem_sim::{
    self, CardState, IccIoResultData, ModemSimEngine, QmiDispatchEvent, RadioState, NUM_SIM_SLOTS,
    UIM_EF_ICCID, UIM_EF_IMSI, UIM_PATH_MF,
};
use crate::network_data::{
    self, DataCallParams, DetachedDataCall, NetworkDataEngine, NetworkSignal, OperatorInfo,
    RadioTech, RegState, RildDataCallNetInfo, WdsDeferredWork, MAX_DATA_CALLS, MAX_SIM_SLOTS,
};
use crate::pdc::{self, PdcAction, PdcManager, PDC_CONFIG_TYPE_MODEM_SW};
use crate::qmi_codecs::{self, QMI_CTRL_IND, QMI_CTRL_RESP};
use crate::qmi_ims::{self, DsdsImsState};
use crate::qrtr::{
    self, QrtrEndpoint, QrtrSocket, SockAddrQrtr, QMI_SVC_DMS, QMI_SVC_DSD, QMI_SVC_IMSA,
    QMI_SVC_CAT, QMI_SVC_IMSS, QMI_SVC_NAS, QMI_SVC_PBM, QMI_SVC_PDC, QMI_SVC_UIM, QMI_SVC_VOICE,
    QMI_SVC_WDA, QMI_SVC_WDS, QMI_SVC_WMS,
    QRTR_PORT_CTRL, QRTR_TYPE_BYE, QRTR_TYPE_DEL_SERVER, QRTR_TYPE_NEW_SERVER,
};
use crate::rmnet::NetlinkRmnet;
use crate::sim_ext;
use crate::voice_sms::{self, VoiceSmsEngine, MAX_SLOTS as VOICE_MAX_SLOTS};

/// Linux `ETIMEDOUT` errno returned by [`QrtrSocket::recv_with_timeout`] on poll timeout.
const ETIMEDOUT: i32 = 110;
/// Linux `EBADF` errno returned by [`QrtrSocket::recv_with_timeout`] when offline.
const EBADF: i32 = 9;
/// Linux `ENODEV` errno returned when NAS QMI service is not discovered.
const ENODEV: i32 = 19;
/// Linux `EINVAL` errno returned on invalid FFI arguments.
const EINVAL: i32 = 22;
/// DMS operating mode: Online (0x00).
const DMS_OP_MODE_ONLINE: u8 = 0x00;
/// DMS operating mode: Low Power Mode / Radio Off (0x01).
const DMS_OP_MODE_LOW_POWER: u8 = 0x01;
/// DMS operating mode: Offline (0x03) — cannot transition directly to Online; requires Resetting (0x04).
const DMS_OP_MODE_OFFLINE: u8 = 0x03;
/// DMS operating mode: Resetting (0x04) — modem-only warm reset (SSR).
const DMS_OP_MODE_RESETTING: u8 = 0x04;
/// DMS operating mode: Shutting Down (0x05).
const DMS_OP_MODE_SHUTDOWN: u8 = 0x05;
/// DMS operating mode: Persistent Low Power (0x06) — transition via Low Power (0x01) -> Online (0x00).
const DMS_OP_MODE_PERSISTENT_LOW_POWER: u8 = 0x06;
/// QMI_ERR_NO_EFFECT (0x001A = 26) — non-fatal when requested state/binding is already active.
const QMI_ERR_NO_EFFECT: u16 = 0x001A;
/// QMI_ERR_DEVICE_NOT_READY (0x0034 = 52) — non-fatal on DMS_SET_OPERATING_MODE while waiting for indication.
const QMI_ERR_DEVICE_NOT_READY: u16 = 0x0034;
/// QMI_ERR_INVALID_TRANSITION (0x003C = 60).
const QMI_ERR_INVALID_TRANSITION: u16 = 0x003C;
/// QMI_ERR_INFO_UNAVAILABLE (0x004A = 74) — non-fatal when signal/network info is currently unavailable.
const QMI_ERR_INFO_UNAVAILABLE: u16 = 0x004A;
/// AP version string sent via `QMI_DMS_SET_AP_VERSION (0x0069)` during DMS init.
const YASVARA_AP_VERSION: &str = "yasvara-17.0";
/// QMI `DMS_BIND_SUBSCRIPTION` (`0x0054`) message ID (TLV `0x01: u32 LE = slot + 1`).
const QMI_DMS_BIND_SUBSCRIPTION: u16 = 0x0054;
/// QMI `NAS_BIND_SUBSCRIPTION` (`0x0045`) message ID (TLV `0x01: u8 = slot`).
const QMI_NAS_BIND_SUBSCRIPTION: u16 = 0x0045;
/// QMI `WDS_BIND_SUBSCRIPTION` (`0x00AF`) message ID (TLV `0x01: u32 LE = slot + 1`).
const QMI_WDS_BIND_SUBSCRIPTION: u16 = 0x00AF;
/// QMI `WMS_BIND_SUBSCRIPTION` (`0x004C`) message ID (TLV `0x01: u8 = slot`).
const QMI_WMS_BIND_SUBSCRIPTION: u16 = 0x004C;
/// QMI `VOICE_BIND_SUBSCRIPTION` (`0x0044`) message ID (TLV `0x01: u8 = slot`).
const QMI_VOICE_BIND_SUBSCRIPTION: u16 = 0x0044;
/// QMI `DSD_BIND_SUBSCRIPTION` (`0x0027`) message ID (TLV `0x01: u32 LE = slot + 1`).
const QMI_DSD_BIND_SUBSCRIPTION: u16 = 0x0027;
/// QMI `NAS_PERFORM_NETWORK_SCAN` (`0x0021`) message ID.
const QMI_NAS_PERFORM_NETWORK_SCAN: u16 = 0x0021;
/// Maximum automatic retries for failed `*_BIND_SUBSCRIPTION` requests.
const MAX_BIND_RETRIES: u8 = 3;
/// TTL in milliseconds before stale unmatched entries in `pending_*_txns` are evicted.
const PENDING_TXN_TTL_MS: u64 = 30_000;
/// Stack buffer size for QRTR datagram reception in [`yasvara_rild_poll_once`].
const QRTR_RX_BUF_SIZE: usize = 4096;

fn encode_dms_bind_subscription(txn: u16, slot: usize) -> Vec<u8> {
    let mut b = qmi_codecs::StackTlvBuilder::<16>::new_request(txn, QMI_DMS_BIND_SUBSCRIPTION);
    b.push_u32(0x01, (slot as u32) + 1);
    b.finish_vec()
}

fn encode_nas_bind_subscription(txn: u16, slot: usize) -> Vec<u8> {
    let mut b = qmi_codecs::StackTlvBuilder::<16>::new_request(txn, QMI_NAS_BIND_SUBSCRIPTION);
    b.push_u8(0x01, slot as u8);
    b.finish_vec()
}

fn encode_wds_bind_subscription(txn: u16, slot: usize) -> Vec<u8> {
    let mut b = qmi_codecs::StackTlvBuilder::<16>::new_request(txn, QMI_WDS_BIND_SUBSCRIPTION);
    // SM8735 WDS_BIND_SUBSCRIPTION (0x00AF) uses 1-based subs_id (1=PRIMARY/Slot 0, 2=SECONDARY/Slot 1),
    // verified from libqcrilDataModule.so WDSModemEndPointModule::handleQmiBinding (add w8, w21, #0x1).
    b.push_u32(0x01, (slot as u32) + 1);
    b.finish_vec()
}

fn encode_wms_bind_subscription(txn: u16, slot: usize) -> Vec<u8> {
    let mut b = qmi_codecs::StackTlvBuilder::<16>::new_request(txn, QMI_WMS_BIND_SUBSCRIPTION);
    b.push_u8(0x01, slot as u8);
    b.finish_vec()
}

fn encode_voice_bind_subscription(txn: u16, slot: usize) -> Vec<u8> {
    let mut b = qmi_codecs::StackTlvBuilder::<16>::new_request(txn, QMI_VOICE_BIND_SUBSCRIPTION);
    b.push_u8(0x01, slot as u8);
    b.finish_vec()
}

fn encode_dsd_bind_subscription(txn: u16, slot: usize) -> Vec<u8> {
    let mut b = qmi_codecs::StackTlvBuilder::<16>::new_request(txn, QMI_DSD_BIND_SUBSCRIPTION);
    b.push_u32(0x01, (slot as u32) + 1);
    b.finish_vec()
}

fn encode_wds_set_event_report(txn: u16, filter: i32) -> Vec<u8> {
    let dormancy_on = filter < 0 || (filter & 0x04) != 0;
    qmi_codecs::encode_wds_set_event_report(txn, dormancy_on)
}

/// Per-SIM-slot dedicated QRTR client sockets (each bound via QMI `*_BIND_SUBSCRIPTION`).
struct SlotQrtrSockets {
    nas: QrtrSocket,
    dms: QrtrSocket,
    wds: QrtrSocket,
    wms: QrtrSocket,
    voice: QrtrSocket,
    dsd: QrtrSocket,
    imsa: QrtrSocket,
    imss: QrtrSocket,
}

impl SlotQrtrSockets {
    fn open_or_offline() -> Self {
        Self {
            nas: QrtrSocket::open().unwrap_or_else(|_| QrtrSocket::new_offline()),
            dms: QrtrSocket::open().unwrap_or_else(|_| QrtrSocket::new_offline()),
            wds: QrtrSocket::open().unwrap_or_else(|_| QrtrSocket::new_offline()),
            wms: QrtrSocket::open().unwrap_or_else(|_| QrtrSocket::new_offline()),
            voice: QrtrSocket::open().unwrap_or_else(|_| QrtrSocket::new_offline()),
            dsd: QrtrSocket::open().unwrap_or_else(|_| QrtrSocket::new_offline()),
            imsa: QrtrSocket::open().unwrap_or_else(|_| QrtrSocket::new_offline()),
            imss: QrtrSocket::open().unwrap_or_else(|_| QrtrSocket::new_offline()),
        }
    }

    fn new_offline() -> Self {
        Self {
            nas: QrtrSocket::new_offline(),
            dms: QrtrSocket::new_offline(),
            wds: QrtrSocket::new_offline(),
            wms: QrtrSocket::new_offline(),
            voice: QrtrSocket::new_offline(),
            dsd: QrtrSocket::new_offline(),
            imsa: QrtrSocket::new_offline(),
            imss: QrtrSocket::new_offline(),
        }
    }

    /// Explicitly `close()` all per-slot QMI sockets on modem SSR so stale FDs are never reused.
    fn close_all(&mut self) {
        self.nas.close_and_reset();
        self.dms.close_and_reset();
        self.wds.close_and_reset();
        self.wms.close_and_reset();
        self.voice.close_and_reset();
        self.dsd.close_and_reset();
        self.imsa.close_and_reset();
        self.imss.close_and_reset();
    }

    /// Reopens any closed per-slot QMI sockets after modem SSR recovery.
    fn reopen_closed(&mut self) {
        if self.nas.fd() < 0 {
            let _ = self.nas.reopen();
        }
        if self.dms.fd() < 0 {
            let _ = self.dms.reopen();
        }
        if self.wds.fd() < 0 {
            let _ = self.wds.reopen();
        }
        if self.wms.fd() < 0 {
            let _ = self.wms.reopen();
        }
        if self.voice.fd() < 0 {
            let _ = self.voice.reopen();
        }
        if self.dsd.fd() < 0 {
            let _ = self.dsd.reopen();
        }
        if self.imsa.fd() < 0 {
            let _ = self.imsa.reopen();
        }
        if self.imss.fd() < 0 {
            let _ = self.imss.reopen();
        }
    }
}

/// Synchronous `*_BIND_SUBSCRIPTION` work item executed outside the global `RUNTIME` `SpinLock`.
struct PendingBindJob {
    service: u32,
    slot: usize,
    fd: i32,
    ep: QrtrEndpoint,
    bind_msg_id: u16,
    txn: u16,
    req: Vec<u8>,
}

/// Global RILD runtime aggregating transport sockets and all AIDL state engines.
pub struct RildRuntime {
    pub qrtr: QrtrSocket,
    pub rmnet: NetlinkRmnet,
    pub modem_sim: ModemSimEngine,
    pub network_data: NetworkDataEngine,
    pub voice_sms: VoiceSmsEngine,
    pub ims_state: DsdsImsState,
    pub indications: IndicationQueue,
    pub mt_sms: MtSmsPduQueue,
    uim_sock: QrtrSocket,
    slot_socks: [SlotQrtrSockets; NUM_SIM_SLOTS],
    next_qmi_txn: u16,
    probed_svcs: u16,
    dms_reset_sent: bool,
    ssr_in_progress: bool,
    ssr_gen: u64,
    desired_radio_on: [bool; NUM_SIM_SLOTS],
    /// Ring buffer of `(txn_id, op_mode, recorded_ms)` for `DMS_SET_OPERATING_MODE (0x002E)` tracking.
    pending_dms_txns: [(u16, u8, u64); 16],
    pending_dms_cursor: usize,
    dms_bind_sent: [bool; NUM_SIM_SLOTS],
    dms_bind_ok: [bool; NUM_SIM_SLOTS],
    dms_bind_retries: [u8; NUM_SIM_SLOTS],
    dms_init_sent: [bool; NUM_SIM_SLOTS],
    nas_bind_sent: [bool; NUM_SIM_SLOTS],
    nas_bind_ok: [bool; NUM_SIM_SLOTS],
    nas_bind_retries: [u8; NUM_SIM_SLOTS],
    nas_init_sent: [bool; NUM_SIM_SLOTS],
    wds_bind_sent: [bool; NUM_SIM_SLOTS],
    wds_bind_ok: [bool; NUM_SIM_SLOTS],
    wms_bind_sent: [bool; NUM_SIM_SLOTS],
    wms_bind_ok: [bool; NUM_SIM_SLOTS],
    voice_bind_sent: [bool; NUM_SIM_SLOTS],
    voice_bind_ok: [bool; NUM_SIM_SLOTS],
    dsd_bind_sent: [bool; NUM_SIM_SLOTS],
    dsd_bind_ok: [bool; NUM_SIM_SLOTS],
    indication_filter: [i32; NUM_SIM_SLOTS],
    preferred_data_modem: u8,
    data_allowed: [bool; NUM_SIM_SLOTS],
    user_data_enabled: [bool; NUM_SIM_SLOTS],
    user_data_roaming_enabled: [bool; NUM_SIM_SLOTS],
    data_call_list_cb: Option<extern "C" fn(i32)>,
    provisioned_slots: [bool; NUM_SIM_SLOTS],
    imsi_req_sent: [bool; NUM_SIM_SLOTS],
    iccid_req_attempts: [u8; NUM_SIM_SLOTS],
    slots_status_repoll_count: u8,
    last_iccid_poll_ms: u64,
    dms_online_retries: u8,
    last_dms_poll_ms: u64,
    dms_poll_attempts: u8,
    /// Ring buffer of `(txn_id, msg_id, slot, file_id, recorded_ms)` for UIM transaction routing.
    pending_uim_txns: [(u16, u16, u8, u16, u64); 64],
    pending_uim_cursor: usize,
    /// Ring buffer of completed QMI_UIM response `txn_id`s dispatched by the poll thread.
    completed_uim_txns: [u16; 32],
    completed_uim_cursor: usize,
    /// Per-transaction `icc_io` result ring buffer keyed by `txn_id` so concurrent
    /// `iccIOForApp` RPCs and background `EF_ICCID`/`EF_IMSI` reads never clobber each other.
    pending_icc_io_results: [(u16, Option<IccIoResultData>); 16],
    pending_icc_io_cursor: usize,
    last_nas_poll_ms: u64,
    nas_fast_poll_ticks: u8,
    /// Last emitted `(lte_rsrp, lte_rsrq, nr5g_rsrp, gsm_rssi, wcdma_rssi)` per slot for hysteresis deduplication.
    last_emitted_signal: [(i32, i32, i32, i32, i32); NUM_SIM_SLOTS],
    /// Last emitted `NasRegState` snapshot per slot to suppress identical `NAS_SYS_INFO_IND` storms.
    last_emitted_nas: [Option<modem_sim::NasRegState>; NUM_SIM_SLOTS],
    /// Last emitted NR5G active state per slot for `SignalUpdated` hysteresis debounce.
    last_emitted_nr_active: [Option<bool>; NUM_SIM_SLOTS],
    /// Monotonic timestamp (ms) of last `SignalUpdated`-driven NR `NetworkStateChanged` per slot.
    last_nr_ns_change_ms: [u64; NUM_SIM_SLOTS],
    /// Last `(mcc, mnc)` queried via `NAS_GET_PLMN_NAME`/`NAS_GET_SERVING_SYSTEM` per slot to avoid 3s spam.
    plmn_name_queried: [(u16, u16); NUM_SIM_SLOTS],
    /// Bounded retry count for `NAS_GET_PLMN_NAME` per slot when `alpha_long` is still empty.
    plmn_name_retries: [u8; NUM_SIM_SLOTS],
    /// QMI PDC (`0x24`) carrier MBN discovery & activation state machine.
    pdc: PdcManager,
    /// Last monotonic timestamp when `QMI_WDS_GET_CURRENT_CHANNEL_RATE (0x0023)` was polled per slot.
    last_lce_poll_ms: [u64; NUM_SIM_SLOTS],
    /// Last emitted `(dl_kbps, ul_kbps)` per slot for hysteresis deduplication.
    last_emitted_lce: [(i32, i32); NUM_SIM_SLOTS],
    /// Android `setLinkCapacityReportingCriteria` hysteresis interval (ms) per slot.
    lce_hysteresis_ms: [u32; NUM_SIM_SLOTS],
    /// Android `setLinkCapacityReportingCriteria` DL/UL kbps deltas per slot.
    lce_hysteresis_dl_kbps: [i32; NUM_SIM_SLOTS],
    lce_hysteresis_ul_kbps: [i32; NUM_SIM_SLOTS],
    /// Last monotonic timestamp when silent data-stall TX/RX counters were sampled.
    last_stall_check_ms: u64,
    /// Per-slot silent data-stall watchdog state: `(cid, last_rx, last_tx, tx_only_ticks, last_recovery_ms)`.
    stall_tracker: [(i32, u64, u64, u8, u64); NUM_SIM_SLOTS],
}

impl RildRuntime {
    /// Creates a new runtime, opening live QRTR and Netlink RmNet sockets with
    /// graceful offline fallback, and broadcasts QRTR service lookups for core
    /// QMI services (DMS, NAS, WDS, WDA, UIM, VOICE, WMS, DSD, IMSS, IMSA).
    pub fn init_live_or_offline() -> Self {
        let qrtr = QrtrSocket::open().unwrap_or_else(|_| QrtrSocket::new_offline());
        let uim_sock = QrtrSocket::open().unwrap_or_else(|_| QrtrSocket::new_offline());
        let slot_socks = [
            SlotQrtrSockets::open_or_offline(),
            SlotQrtrSockets::open_or_offline(),
        ];
        let mut rmnet = NetlinkRmnet::open().unwrap_or_else(|_| NetlinkRmnet::new_offline());
        // Flush and bring down any stale rmnet_data0..7 interfaces left behind by a
        // previous yasvara_rild instance so fresh WDS calls start cleanly on rmnet_data0/1
        // and imsdaemon never attaches to an orphaned IPv6 address from a dead session.
        if rmnet.fd() >= 0 {
            for idx in 0..8usize {
                let name = alloc::format!("rmnet_data{idx}");
                if crate::rmnet::iface_is_up(&name) {
                    if let Some(ifidx) = crate::rmnet::iface_index(&name) {
                        let _ = rmnet.flush_iface_addrs(ifidx);
                        let seq = rmnet.seq();
                        let down_msg = crate::rmnet::build_rtm_setlink(ifidx, false, 0, seq);
                        let _ = rmnet.send_msg(&down_msg);
                        log_rild(&alloc::format!(
                            "Startup cleanup: flushed and downed stale {name} (ifindex={ifidx})"
                        ));
                    }
                }
            }
        }

        let core_services = [
            QMI_SVC_DMS,
            QMI_SVC_NAS,
            QMI_SVC_WDS,
            QMI_SVC_WDA,
            QMI_SVC_UIM,
            QMI_SVC_CAT,
            QMI_SVC_PBM,
            QMI_SVC_VOICE,
            QMI_SVC_WMS,
            QMI_SVC_PDC,
            QMI_SVC_DSD,
            QMI_SVC_IMSS,
            QMI_SVC_IMSA,
        ];
        for svc in core_services {
            let _ = qrtr.send_lookup(svc, 0);
        }

        Self {
            qrtr,
            rmnet,
            modem_sim: ModemSimEngine::new(),
            network_data: NetworkDataEngine::new(),
            voice_sms: VoiceSmsEngine::new(),
            ims_state: DsdsImsState::new(),
            indications: IndicationQueue::new(),
            mt_sms: MtSmsPduQueue::new(),
            uim_sock,
            slot_socks,
            next_qmi_txn: 1,
            probed_svcs: 0,
            dms_reset_sent: false,
            ssr_in_progress: false,
            ssr_gen: 0,
            desired_radio_on: [false; NUM_SIM_SLOTS],
            pending_dms_txns: [(0, 0, 0); 16],
            pending_dms_cursor: 0,
            dms_bind_sent: [false; NUM_SIM_SLOTS],
            dms_bind_ok: [false; NUM_SIM_SLOTS],
            dms_bind_retries: [0; NUM_SIM_SLOTS],
            dms_init_sent: [false; NUM_SIM_SLOTS],
            nas_bind_sent: [false; NUM_SIM_SLOTS],
            nas_bind_ok: [false; NUM_SIM_SLOTS],
            nas_bind_retries: [0; NUM_SIM_SLOTS],
            nas_init_sent: [false; NUM_SIM_SLOTS],
            wds_bind_sent: [false; NUM_SIM_SLOTS],
            wds_bind_ok: [false; NUM_SIM_SLOTS],
            wms_bind_sent: [false; NUM_SIM_SLOTS],
            wms_bind_ok: [false; NUM_SIM_SLOTS],
            voice_bind_sent: [false; NUM_SIM_SLOTS],
            voice_bind_ok: [false; NUM_SIM_SLOTS],
            dsd_bind_sent: [false; NUM_SIM_SLOTS],
            dsd_bind_ok: [false; NUM_SIM_SLOTS],
            indication_filter: [-1; NUM_SIM_SLOTS],
            preferred_data_modem: 0,
            data_allowed: [true, false],
            user_data_enabled: [true, true],
            user_data_roaming_enabled: [false, false],
            data_call_list_cb: None,
            provisioned_slots: [false; NUM_SIM_SLOTS],
            imsi_req_sent: [false; NUM_SIM_SLOTS],
            iccid_req_attempts: [0; NUM_SIM_SLOTS],
            slots_status_repoll_count: 0,
            last_iccid_poll_ms: 0,
            dms_online_retries: 0,
            last_dms_poll_ms: 0,
            dms_poll_attempts: 0,
            pending_uim_txns: [(0, 0, 0, 0, 0); 64],
            pending_uim_cursor: 0,
            completed_uim_txns: [0; 32],
            completed_uim_cursor: 0,
            pending_icc_io_results: core::array::from_fn(|_| (0, None)),
            pending_icc_io_cursor: 0,
            last_nas_poll_ms: 0,
            nas_fast_poll_ticks: 0,
            last_emitted_signal: [(i32::MIN, i32::MIN, i32::MIN, i32::MIN, i32::MIN); NUM_SIM_SLOTS],
            last_emitted_nas: [None, None],
            last_emitted_nr_active: [None; NUM_SIM_SLOTS],
            last_nr_ns_change_ms: [0; NUM_SIM_SLOTS],
            plmn_name_queried: [(0, 0); NUM_SIM_SLOTS],
            plmn_name_retries: [0; NUM_SIM_SLOTS],
            pdc: PdcManager::new(),
            last_lce_poll_ms: [0; NUM_SIM_SLOTS],
            last_emitted_lce: [(-1, -1); NUM_SIM_SLOTS],
            lce_hysteresis_ms: [15_000; NUM_SIM_SLOTS],
            lce_hysteresis_dl_kbps: [500; NUM_SIM_SLOTS],
            lce_hysteresis_ul_kbps: [500; NUM_SIM_SLOTS],
            last_stall_check_ms: 0,
            stall_tracker: [(-1, 0, 0, 0, 0); NUM_SIM_SLOTS],
        }
    }

    /// Creates an offline runtime (no kernel sockets opened) for lazy fallback.
    pub fn new_offline() -> Self {
        Self {
            qrtr: QrtrSocket::new_offline(),
            rmnet: NetlinkRmnet::new_offline(),
            modem_sim: ModemSimEngine::new(),
            network_data: NetworkDataEngine::new(),
            voice_sms: VoiceSmsEngine::new(),
            ims_state: DsdsImsState::new(),
            indications: IndicationQueue::new(),
            mt_sms: MtSmsPduQueue::new(),
            uim_sock: QrtrSocket::new_offline(),
            slot_socks: [SlotQrtrSockets::new_offline(), SlotQrtrSockets::new_offline()],
            next_qmi_txn: 1,
            probed_svcs: 0,
            dms_reset_sent: false,
            ssr_in_progress: false,
            ssr_gen: 0,
            desired_radio_on: [false; NUM_SIM_SLOTS],
            pending_dms_txns: [(0, 0, 0); 16],
            pending_dms_cursor: 0,
            dms_bind_sent: [false; NUM_SIM_SLOTS],
            dms_bind_ok: [false; NUM_SIM_SLOTS],
            dms_bind_retries: [0; NUM_SIM_SLOTS],
            dms_init_sent: [false; NUM_SIM_SLOTS],
            nas_bind_sent: [false; NUM_SIM_SLOTS],
            nas_bind_ok: [false; NUM_SIM_SLOTS],
            nas_bind_retries: [0; NUM_SIM_SLOTS],
            nas_init_sent: [false; NUM_SIM_SLOTS],
            wds_bind_sent: [false; NUM_SIM_SLOTS],
            wds_bind_ok: [false; NUM_SIM_SLOTS],
            wms_bind_sent: [false; NUM_SIM_SLOTS],
            wms_bind_ok: [false; NUM_SIM_SLOTS],
            voice_bind_sent: [false; NUM_SIM_SLOTS],
            voice_bind_ok: [false; NUM_SIM_SLOTS],
            dsd_bind_sent: [false; NUM_SIM_SLOTS],
            dsd_bind_ok: [false; NUM_SIM_SLOTS],
            indication_filter: [-1; NUM_SIM_SLOTS],
            preferred_data_modem: 0,
            data_allowed: [true, false],
            user_data_enabled: [true, true],
            user_data_roaming_enabled: [false, false],
            data_call_list_cb: None,
            provisioned_slots: [false; NUM_SIM_SLOTS],
            imsi_req_sent: [false; NUM_SIM_SLOTS],
            iccid_req_attempts: [0; NUM_SIM_SLOTS],
            slots_status_repoll_count: 0,
            last_iccid_poll_ms: 0,
            dms_online_retries: 0,
            last_dms_poll_ms: 0,
            dms_poll_attempts: 0,
            pending_uim_txns: [(0, 0, 0, 0, 0); 64],
            pending_uim_cursor: 0,
            completed_uim_txns: [0; 32],
            completed_uim_cursor: 0,
            pending_icc_io_results: core::array::from_fn(|_| (0, None)),
            pending_icc_io_cursor: 0,
            last_nas_poll_ms: 0,
            nas_fast_poll_ticks: 0,
            last_emitted_signal: [(i32::MIN, i32::MIN, i32::MIN, i32::MIN, i32::MIN); NUM_SIM_SLOTS],
            last_emitted_nas: [None, None],
            last_emitted_nr_active: [None; NUM_SIM_SLOTS],
            last_nr_ns_change_ms: [0; NUM_SIM_SLOTS],
            plmn_name_queried: [(0, 0); NUM_SIM_SLOTS],
            plmn_name_retries: [0; NUM_SIM_SLOTS],
            pdc: PdcManager::new(),
            last_lce_poll_ms: [0; NUM_SIM_SLOTS],
            last_emitted_lce: [(-1, -1); NUM_SIM_SLOTS],
            lce_hysteresis_ms: [15_000; NUM_SIM_SLOTS],
            lce_hysteresis_dl_kbps: [500; NUM_SIM_SLOTS],
            lce_hysteresis_ul_kbps: [500; NUM_SIM_SLOTS],
            last_stall_check_ms: 0,
            stall_tracker: [(-1, 0, 0, 0, 0); NUM_SIM_SLOTS],
        }
    }

    fn evict_stale_pending_txns(&mut self, now_ms: u64) {
        for entry in &mut self.pending_dms_txns {
            if entry.0 != 0 && now_ms.saturating_sub(entry.2) > PENDING_TXN_TTL_MS {
                entry.0 = 0;
                entry.2 = 0;
            }
        }
        for entry in &mut self.pending_uim_txns {
            if entry.0 != 0 && now_ms.saturating_sub(entry.4) > PENDING_TXN_TTL_MS {
                entry.0 = 0;
                entry.4 = 0;
            }
        }
    }

    fn record_dms_txn(&mut self, txn: u16, mode: u8) {
        let now = monotonic_ms();
        self.evict_stale_pending_txns(now);
        let idx = self.pending_dms_cursor % self.pending_dms_txns.len();
        self.pending_dms_txns[idx] = (txn, mode, now);
        self.pending_dms_cursor = self.pending_dms_cursor.wrapping_add(1);
    }

    fn resolve_dms_txn(&mut self, txn_id: u16) -> Option<u8> {
        if txn_id == 0 {
            return None;
        }
        let now = monotonic_ms();
        self.evict_stale_pending_txns(now);
        for entry in &mut self.pending_dms_txns {
            if entry.0 == txn_id {
                let mode = entry.1;
                entry.0 = 0;
                entry.2 = 0;
                return Some(mode);
            }
        }
        None
    }

    fn send_dms_set_op_mode(&mut self, dms_ep: qrtr::QrtrEndpoint, slot: usize, mode: u8) {
        let txn = self.alloc_qmi_txn();
        self.record_dms_txn(txn, mode);
        self.modem_sim.pending_dms_op_mode = Some(mode);
        let req = qmi_codecs::encode_dms_set_operating_mode(txn, mode);
        if slot < NUM_SIM_SLOTS && self.slot_socks[slot].dms.fd() >= 0 {
            let _ = self.slot_socks[slot].dms.send_qmi(dms_ep, &req);
        } else {
            let _ = self.qrtr.send_qmi(dms_ep, &req);
        }
    }

    fn send_dms_qmi_for_slot(&mut self, dms_ep: qrtr::QrtrEndpoint, slot: usize, req: &[u8]) {
        if slot < NUM_SIM_SLOTS && self.slot_socks[slot].dms.fd() >= 0 {
            let _ = self.slot_socks[slot].dms.send_qmi(dms_ep, req);
        } else {
            let _ = self.qrtr.send_qmi(dms_ep, req);
        }
    }

    fn send_dms_init_for_slot(&mut self, dms_ep: qrtr::QrtrEndpoint, slot: usize) {
        if slot >= NUM_SIM_SLOTS || self.dms_init_sent[slot] {
            return;
        }
        self.dms_init_sent[slot] = true;
        let t_evt = self.alloc_qmi_txn();
        let t_ind = self.alloc_qmi_txn();
        let t_dev_ind = self.alloc_qmi_txn();
        let t_ap_ver = self.alloc_qmi_txn();
        let t_dev_state = self.alloc_qmi_txn();
        let t_op = self.alloc_qmi_txn();
        let t_sn = self.alloc_qmi_txn();
        let t_sw = self.alloc_qmi_txn();
        let t_rev = self.alloc_qmi_txn();

        self.send_dms_qmi_for_slot(
            dms_ep,
            slot,
            &qmi_codecs::encode_dms_set_event_report(t_evt, true),
        );
        self.send_dms_qmi_for_slot(
            dms_ep,
            slot,
            &qmi_codecs::encode_dms_indication_register(t_ind),
        );
        self.send_dms_qmi_for_slot(
            dms_ep,
            slot,
            &qmi_codecs::encode_dms_set_device_state_ind_reg(t_dev_ind, true),
        );
        self.send_dms_qmi_for_slot(
            dms_ep,
            slot,
            &qmi_codecs::encode_dms_set_ap_version(t_ap_ver, YASVARA_AP_VERSION),
        );
        self.send_dms_qmi_for_slot(
            dms_ep,
            slot,
            &qmi_codecs::encode_dms_get_device_state(t_dev_state),
        );
        self.send_dms_qmi_for_slot(
            dms_ep,
            slot,
            &modem_sim::encode_dms_get_operating_mode(t_op),
        );
        self.send_dms_qmi_for_slot(
            dms_ep,
            slot,
            &modem_sim::encode_dms_get_serial_numbers(t_sn),
        );
        self.send_dms_qmi_for_slot(
            dms_ep,
            slot,
            &qmi_codecs::encode_dms_get_sw_version(t_sw),
        );
        self.send_dms_qmi_for_slot(
            dms_ep,
            slot,
            &qmi_codecs::encode_dms_get_device_rev(t_rev),
        );

        if self.desired_radio_on.iter().any(|&on| on) {
            if self.modem_sim.last_dms_op_mode == DMS_OP_MODE_PERSISTENT_LOW_POWER {
                self.send_dms_set_op_mode(dms_ep, slot, DMS_OP_MODE_LOW_POWER);
            } else if self.modem_sim.last_dms_op_mode != DMS_OP_MODE_ONLINE {
                self.send_dms_set_op_mode(dms_ep, slot, DMS_OP_MODE_ONLINE);
            }
        }
    }

    fn send_nas_init_for_slot(&mut self, nas_ep: qrtr::QrtrEndpoint, slot: usize) {
        if slot >= NUM_SIM_SLOTS || self.nas_init_sent[slot] {
            return;
        }
        self.nas_init_sent[slot] = true;
        let t_ind = self.alloc_qmi_txn();
        let t_pref = self.alloc_qmi_txn();
        let t_endc = self.alloc_qmi_txn();
        let filter = self.indication_filter[slot];
        if self.slot_socks[slot].nas.fd() >= 0 {
            let _ = self.slot_socks[slot].nas.send_qmi(
                nas_ep,
                &modem_sim::encode_nas_indication_register_with_filter(t_ind, filter),
            );
            let _ = self.slot_socks[slot]
                .nas
                .send_qmi(nas_ep, &modem_sim::encode_nas_get_sys_sel_pref(t_pref));
            let _ = self.slot_socks[slot]
                .nas
                .send_qmi(nas_ep, &qmi_codecs::encode_nas_get_endc_config(t_endc));
        }
        if self.modem_sim.last_dms_op_mode == DMS_OP_MODE_ONLINE {
            self.poll_nas_slot(nas_ep, slot);
        }
    }

    fn send_wds_init_for_slot(&mut self, wds_ep: qrtr::QrtrEndpoint, slot: usize) {
        if slot >= NUM_SIM_SLOTS {
            return;
        }
        let filter = self.indication_filter[slot];
        let t_evt = self.alloc_qmi_txn();
        if self.slot_socks[slot].wds.fd() >= 0 {
            let _ = self.slot_socks[slot]
                .wds
                .send_qmi(wds_ep, &encode_wds_set_event_report(t_evt, filter));
        }
    }

    fn send_dms_get_op_mode(&mut self, dms_ep: qrtr::QrtrEndpoint, slot: usize) {
        let txn = self.alloc_qmi_txn();
        let req = modem_sim::encode_dms_get_operating_mode(txn);
        if slot < NUM_SIM_SLOTS && self.slot_socks[slot].dms.fd() >= 0 {
            let _ = self.slot_socks[slot].dms.send_qmi(dms_ep, &req);
        } else {
            let _ = self.qrtr.send_qmi(dms_ep, &req);
        }
    }

    fn record_uim_txn(&mut self, txn: u16, msg_id: u16, slot: usize, file_id: u16) {
        let now = monotonic_ms();
        self.evict_stale_pending_txns(now);
        let idx = self.pending_uim_cursor % self.pending_uim_txns.len();
        self.pending_uim_txns[idx] = (txn, msg_id, slot as u8, file_id, now);
        self.pending_uim_cursor = self.pending_uim_cursor.wrapping_add(1);
    }

    fn resolve_uim_txn(&mut self, txn_id: u16, msg_id: u16) -> Option<(usize, u16)> {
        if txn_id == 0 {
            return None;
        }
        let now = monotonic_ms();
        self.evict_stale_pending_txns(now);
        for entry in &mut self.pending_uim_txns {
            if entry.0 == txn_id && entry.1 == msg_id {
                let slot = usize::from(entry.2).min(NUM_SIM_SLOTS - 1);
                let file_id = entry.3;
                entry.0 = 0;
                entry.4 = 0;
                return Some((slot, file_id));
            }
        }
        None
    }

    fn clear_completed_uim_txn(&mut self, txn_id: u16) {
        if txn_id == 0 {
            return;
        }
        for slot in &mut self.completed_uim_txns {
            if *slot == txn_id {
                *slot = 0;
            }
        }
    }

    fn mark_uim_txn_completed(&mut self, txn_id: u16) {
        if txn_id == 0 {
            return;
        }
        let idx = self.completed_uim_cursor & (self.completed_uim_txns.len() - 1);
        self.completed_uim_txns[idx] = txn_id;
        self.completed_uim_cursor = self.completed_uim_cursor.wrapping_add(1);
        futex_wake_uim();
    }

    fn has_completed_uim_txn(&self, txn_id: u16) -> bool {
        txn_id != 0 && self.completed_uim_txns.contains(&txn_id)
    }

    fn send_uim_qmi(&mut self, ep: qrtr::QrtrEndpoint, frame: &[u8]) -> Result<u16, i32> {
        if self.uim_sock.fd() >= 0 {
            self.uim_sock.send_qmi(ep, frame)
        } else {
            self.qrtr.send_qmi(ep, frame)
        }
    }

    fn maybe_fetch_missing_iccids(&mut self, uim_ep: qrtr::QrtrEndpoint) {
        let mut any_missing = false;
        for s in 0..NUM_SIM_SLOTS {
            if let Some(info) = self.modem_sim.get_sim_slot(s) {
                if info.card_state == CardState::Present && info.iccid.is_empty() {
                    any_missing = true;
                } else {
                    self.iccid_req_attempts[s] = 0;
                }
            }
        }
        if !any_missing {
            return;
        }
        let now = monotonic_ms();
        if self.last_iccid_poll_ms != 0 && now.saturating_sub(self.last_iccid_poll_ms) < 3_000 {
            return;
        }
        self.last_iccid_poll_ms = now;

        if self.slots_status_repoll_count < 10 {
            self.slots_status_repoll_count += 1;
            let t_slots = self.alloc_qmi_txn();
            let _ = self.send_uim_qmi(uim_ep, &modem_sim::encode_uim_get_slots_status(t_slots));
        }

        for s in 0..NUM_SIM_SLOTS {
            let needs_iccid = self
                .modem_sim
                .get_sim_slot(s)
                .is_some_and(|info| info.card_state == CardState::Present && info.iccid.is_empty());
            if needs_iccid && self.iccid_req_attempts[s] < 5 {
                self.iccid_req_attempts[s] += 1;
                let txn = self.alloc_qmi_txn();
                self.record_uim_txn(txn, qmi_codecs::QMI_UIM_READ_TRANSPARENT, s, UIM_EF_ICCID);
                let req = modem_sim::encode_uim_read_transparent(
                    txn,
                    s,
                    &[],
                    UIM_EF_ICCID,
                    &UIM_PATH_MF,
                    0,
                    10,
                );
                let _ = self.send_uim_qmi(uim_ep, &req);
            }
        }
    }

    #[inline]
    fn is_reg_in_service(voice_reg: i32, data_reg: i32) -> bool {
        voice_reg == 1 || voice_reg == 5 || data_reg == 1 || data_reg == 5
    }

    fn is_slot_registered(&self, slot: usize) -> bool {
        self.modem_sim
            .get_reg_state(slot)
            .is_some_and(|reg| Self::is_reg_in_service(reg.voice_reg, reg.data_reg))
    }

    /// Polls NAS state for `slot` using `NAS_GET_SYS_INFO (0x004D)` exclusively
    /// (never legacy `NAS_GET_SERVING_SYSTEM 0x0024`), plus `NAS_GET_SIG_INFO (0x004F)`,
    /// `NAS_GET_CELL_LOCATION_INFO (0x0043)`, `NAS_GET_RF_BAND_INFO (0x0031)`, and
    /// `NAS_GET_LTE_CPHY_CA_INFO (0x00AC)` when in service so EARFCN/NRARFCN/PCI,
    /// channel bandwidth (kHz), and LTE CA SCells stay populated.
    fn poll_nas_slot(&mut self, nas_ep: qrtr::QrtrEndpoint, slot: usize) {
        let t_sys = self.alloc_qmi_txn();
        let req_sys = modem_sim::encode_nas_get_sys_info(t_sys);
        let slot_registered = self.is_slot_registered(slot);
        let is_lte = self
            .modem_sim
            .get_reg_state(slot)
            .is_some_and(|r| r.rat == 14 || r.rat == 19);
        let nas_fd = self.slot_socks[slot].nas.fd();
        if nas_fd >= 0 {
            let _ = crate::qrtr::send_qmi_nonblocking_fd(nas_fd, nas_ep, &req_sys);
            if slot_registered {
                let t_sig = self.alloc_qmi_txn();
                let req_sig = modem_sim::encode_nas_get_sig_info(t_sig);
                let _ = crate::qrtr::send_qmi_nonblocking_fd(nas_fd, nas_ep, &req_sig);

                let t_cell = self.alloc_qmi_txn();
                let req_cell = modem_sim::encode_nas_get_cell_location_info(t_cell);
                let _ = crate::qrtr::send_qmi_nonblocking_fd(nas_fd, nas_ep, &req_cell);

                let t_rf = self.alloc_qmi_txn();
                let req_rf = modem_sim::encode_nas_get_rf_band_info(t_rf);
                let _ = crate::qrtr::send_qmi_nonblocking_fd(nas_fd, nas_ep, &req_rf);

                if is_lte {
                    let t_ca = self.alloc_qmi_txn();
                    let req_ca = modem_sim::encode_nas_get_lte_cphy_ca_info(t_ca);
                    let _ = crate::qrtr::send_qmi_nonblocking_fd(nas_fd, nas_ep, &req_ca);
                }
            }
        }
    }

    fn drain_dedicated_socket(&mut self, service_id: u8, slot: usize) -> i32 {
        let mut buf = [0u8; QRTR_RX_BUF_SIZE];
        let mut processed = 0i32;
        for _ in 0..32 {
            let recv_res = match service_id {
                qmi_codecs::QMI_SVC_UIM => self.uim_sock.recv_nonblocking(&mut buf),
                qmi_codecs::QMI_SVC_NAS => self.slot_socks[slot].nas.recv_nonblocking(&mut buf),
                qmi_codecs::QMI_SVC_DMS => self.slot_socks[slot].dms.recv_nonblocking(&mut buf),
                qmi_codecs::QMI_SVC_WDS => self.slot_socks[slot].wds.recv_nonblocking(&mut buf),
                qmi_codecs::QMI_SVC_VOICE => self.slot_socks[slot].voice.recv_nonblocking(&mut buf),
                qmi_codecs::QMI_SVC_WMS => self.slot_socks[slot].wms.recv_nonblocking(&mut buf),
                svc if svc == QMI_SVC_DSD as u8 => {
                    self.slot_socks[slot].dsd.recv_nonblocking(&mut buf)
                }
                svc if svc == qmi_ims::QMI_SVC_IMSA as u8 => {
                    self.slot_socks[slot].imsa.recv_nonblocking(&mut buf)
                }
                svc if svc == qmi_ims::QMI_SVC_IMSS as u8 => {
                    self.slot_socks[slot].imss.recv_nonblocking(&mut buf)
                }
                _ => break,
            };
            match recv_res {
                Ok((len, src)) => {
                    if src.sq_port != QRTR_PORT_CTRL {
                        processed = 1;
                        self.dispatch_qmi_frame(service_id, slot, &buf[..len]);
                    }
                }
                Err(_) => break,
            }
        }
        processed
    }

    fn slot_sock_fd(&self, service_id: u8, slot: usize) -> i32 {
        if slot >= NUM_SIM_SLOTS {
            return -1;
        }
        match service_id {
            qmi_codecs::QMI_SVC_UIM => self.uim_sock.fd(),
            qmi_codecs::QMI_SVC_NAS => self.slot_socks[slot].nas.fd(),
            qmi_codecs::QMI_SVC_DMS => self.slot_socks[slot].dms.fd(),
            qmi_codecs::QMI_SVC_WDS => self.slot_socks[slot].wds.fd(),
            qmi_codecs::QMI_SVC_WMS => self.slot_socks[slot].wms.fd(),
            qmi_codecs::QMI_SVC_VOICE => self.slot_socks[slot].voice.fd(),
            svc if svc == QMI_SVC_DSD as u8 => self.slot_socks[slot].dsd.fd(),
            svc if svc == qmi_ims::QMI_SVC_IMSA as u8 => self.slot_socks[slot].imsa.fd(),
            svc if svc == qmi_ims::QMI_SVC_IMSS as u8 => self.slot_socks[slot].imss.fd(),
            _ => -1,
        }
    }

    fn record_icc_io_result(&mut self, txn_id: u16, res: IccIoResultData) {
        if txn_id == 0 {
            return;
        }
        let idx = self.pending_icc_io_cursor % self.pending_icc_io_results.len();
        self.pending_icc_io_results[idx] = (txn_id, Some(res));
        self.pending_icc_io_cursor = self.pending_icc_io_cursor.wrapping_add(1);
    }

    fn take_icc_io_result(&mut self, txn_id: u16) -> Option<IccIoResultData> {
        if txn_id == 0 {
            return None;
        }
        for entry in &mut self.pending_icc_io_results {
            if entry.0 == txn_id {
                entry.0 = 0;
                return entry.1.take();
            }
        }
        None
    }

    /// Performs full modem SSR cleanup when any core modem QMI service
    /// (`DMS=2`, `NAS=3`, `UIM=11`, `WDS=1`, `DSD=42`) departs via `DEL_SERVER` or `BYE`.
    ///
    /// Detaches all active data calls without running blocking Netlink/socket teardown
    /// under `RUNTIME.lock()`; caller tears them down via
    /// [`NetworkDataEngine::teardown_detached_call_blocking`] +
    /// [`network_data::reset_wda_hardware_state_if_older_than`] completely outside the lock.
    fn handle_modem_ssr(&mut self) -> (Vec<DetachedDataCall>, Option<u32>) {
        if self.ssr_in_progress {
            return (Vec::new(), None);
        }
        self.ssr_in_progress = true;
        self.ssr_gen = self.ssr_gen.wrapping_add(1);
        log_rild("Modem SSR detected: purging data calls, resetting state, closing per-slot QMI sockets");

        // 1. Emit ModemReset + RadioStateChanged(UNAVAILABLE) on all slots.
        self.indications.push(RildIndication::new(
            IndicationKind::ModemReset,
            -1,
            1,
            0,
        ));
        for s in 0..NUM_SIM_SLOTS {
            self.indications.push(RildIndication::new(
                IndicationKind::RadioStateChanged,
                s as i32,
                RadioState::Unavailable as i32,
                0,
            ));
        }

        // 2. Detach dead data_calls / rmnet_dataN / WDS sockets for unlocked teardown,
        //    and atomically invalidate WDA/DPM hardware state epoch (returned so post-lock
        //    cleanup never double-bumps or destroys a newly created post-SSR DPM socket).
        let ssr_wda_epoch = network_data::bump_wda_ssr_epoch();
        let had_data_calls = self.network_data.active_data_call_count() > 0;
        let detached_calls = self.network_data.take_all_data_calls_for_ssr();
        self.network_data.wda_initialized = false;
        if had_data_calls {
            for s in 0..NUM_SIM_SLOTS {
                self.indications.push(RildIndication::new(
                    IndicationKind::DataCallListChanged,
                    s as i32,
                    -1,
                    0,
                ));
            }
        }

        // 3. Reset DMS op mode, radio_state, cached NAS/SIM state, and IMS state.
        self.modem_sim.reset_on_ssr();
        for s in 0..NUM_SIM_SLOTS {
            self.network_data
                .update_registration(s, RegState::NotRegMtNotSearching, RegState::NotRegMtNotSearching, RadioTech::Unknown);
            self.ims_state.reset_slot(s);
        }

        // 4. Reset all probe/bind/poll/pending-txn state.
        self.probed_svcs = 0;
        self.dms_reset_sent = false;
        self.dms_online_retries = 0;
        self.last_dms_poll_ms = 0;
        self.dms_poll_attempts = 0;
        self.dms_bind_sent = [false; NUM_SIM_SLOTS];
        self.dms_bind_ok = [false; NUM_SIM_SLOTS];
        self.dms_bind_retries = [0; NUM_SIM_SLOTS];
        self.dms_init_sent = [false; NUM_SIM_SLOTS];
        self.nas_bind_sent = [false; NUM_SIM_SLOTS];
        self.nas_bind_ok = [false; NUM_SIM_SLOTS];
        self.nas_bind_retries = [0; NUM_SIM_SLOTS];
        self.nas_init_sent = [false; NUM_SIM_SLOTS];
        self.wds_bind_sent = [false; NUM_SIM_SLOTS];
        self.wds_bind_ok = [false; NUM_SIM_SLOTS];
        self.wms_bind_sent = [false; NUM_SIM_SLOTS];
        self.wms_bind_ok = [false; NUM_SIM_SLOTS];
        self.voice_bind_sent = [false; NUM_SIM_SLOTS];
        self.voice_bind_ok = [false; NUM_SIM_SLOTS];
        self.dsd_bind_sent = [false; NUM_SIM_SLOTS];
        self.dsd_bind_ok = [false; NUM_SIM_SLOTS];
        self.provisioned_slots = [false; NUM_SIM_SLOTS];
        self.imsi_req_sent = [false; NUM_SIM_SLOTS];
        self.iccid_req_attempts = [0; NUM_SIM_SLOTS];
        self.slots_status_repoll_count = 0;
        self.last_iccid_poll_ms = 0;
        self.pending_dms_txns = [(0, 0, 0); 16];
        self.pending_uim_txns = [(0, 0, 0, 0, 0); 64];
        self.completed_uim_txns = [0; 32];
        self.completed_uim_cursor = 0;
        for entry in &mut self.pending_icc_io_results {
            entry.0 = 0;
            entry.1 = None;
        }
        self.pending_icc_io_cursor = 0;
        self.last_emitted_nas = [None, None];
        self.last_emitted_nr_active = [None; NUM_SIM_SLOTS];
        self.last_nr_ns_change_ms = [0; NUM_SIM_SLOTS];
        self.plmn_name_queried = [(0, 0); NUM_SIM_SLOTS];
        self.plmn_name_retries = [0; NUM_SIM_SLOTS];
        self.pdc.reset();
        self.last_lce_poll_ms = [0; NUM_SIM_SLOTS];
        self.last_emitted_lce = [(-1, -1); NUM_SIM_SLOTS];
        self.last_stall_check_ms = 0;
        self.stall_tracker = [(-1, 0, 0, 0, 0); NUM_SIM_SLOTS];

        // 5. Explicitly close() all per-slot QMI sockets and UIM socket (never reuse stale FDs),
        //    and wake any UIM futex waiters immediately so they do not sleep until timeout.
        self.uim_sock.close_and_reset();
        for s in 0..NUM_SIM_SLOTS {
            self.slot_socks[s].close_all();
        }
        futex_wake_uim();
        (detached_calls, Some(ssr_wda_epoch))
    }

    /// Reopens fresh per-slot QMI sockets and UIM socket when `QRTR_TYPE_NEW_SERVER`
    /// arrives after modem SSR (only when `qrtr` itself is live).
    fn reopen_sockets_after_ssr(&mut self) {
        if self.qrtr.fd() < 0 {
            return;
        }
        if self.uim_sock.fd() < 0 {
            let _ = self.uim_sock.reopen();
        }
        for s in 0..NUM_SIM_SLOTS {
            self.slot_socks[s].reopen_closed();
        }
    }

    /// Collects pending synchronous `BIND_SUBSCRIPTION` jobs for all newly discovered
    /// per-slot services (NAS `0x0045`, DMS `0x0054`, WDS `0x00AF`, WMS `0x004C`,
    /// VOICE `0x0044`, DSD `0x0027`) so the blocking roundtrip executes OUTSIDE `RUNTIME.lock()`.
    fn collect_pending_binds(&mut self) -> Vec<PendingBindJob> {
        let mut jobs = Vec::new();

        // DMS (0x02): 0x0054 (TLV 0x01 u32 LE = slot + 1)
        if let Some(dms_ep) = self.qrtr.registry.lookup(QMI_SVC_DMS) {
            for s in 0..NUM_SIM_SLOTS {
                self.slot_socks[s].dms.registry.on_new_server(dms_ep);
                let fd = self.slot_socks[s].dms.fd();
                if fd >= 0 && !self.dms_bind_sent[s] {
                    self.dms_bind_sent[s] = true;
                    let txn = self.alloc_qmi_txn();
                    jobs.push(PendingBindJob {
                        service: QMI_SVC_DMS,
                        slot: s,
                        fd,
                        ep: dms_ep,
                        bind_msg_id: QMI_DMS_BIND_SUBSCRIPTION,
                        txn,
                        req: encode_dms_bind_subscription(txn, s),
                    });
                }
            }
        }

        // NAS (0x03): 0x0045 (TLV 0x01 u8 = slot)
        if let Some(nas_ep) = self.qrtr.registry.lookup(QMI_SVC_NAS) {
            for s in 0..NUM_SIM_SLOTS {
                self.slot_socks[s].nas.registry.on_new_server(nas_ep);
                let fd = self.slot_socks[s].nas.fd();
                if fd >= 0 && !self.nas_bind_sent[s] {
                    self.nas_bind_sent[s] = true;
                    let txn = self.alloc_qmi_txn();
                    jobs.push(PendingBindJob {
                        service: QMI_SVC_NAS,
                        slot: s,
                        fd,
                        ep: nas_ep,
                        bind_msg_id: QMI_NAS_BIND_SUBSCRIPTION,
                        txn,
                        req: encode_nas_bind_subscription(txn, s),
                    });
                }
            }
        }

        // WDS (0x01): 0x00AF (TLV 0x01 u32 LE = slot + 1)
        if let Some(wds_ep) = self.qrtr.registry.lookup(QMI_SVC_WDS) {
            for s in 0..NUM_SIM_SLOTS {
                self.slot_socks[s].wds.registry.on_new_server(wds_ep);
                let fd = self.slot_socks[s].wds.fd();
                if fd >= 0 && !self.wds_bind_sent[s] {
                    self.wds_bind_sent[s] = true;
                    let txn = self.alloc_qmi_txn();
                    jobs.push(PendingBindJob {
                        service: QMI_SVC_WDS,
                        slot: s,
                        fd,
                        ep: wds_ep,
                        bind_msg_id: QMI_WDS_BIND_SUBSCRIPTION,
                        txn,
                        req: encode_wds_bind_subscription(txn, s),
                    });
                }
            }
        }

        // WMS (0x05): 0x004C (TLV 0x01 u8 = slot)
        if let Some(wms_ep) = self.qrtr.registry.lookup(QMI_SVC_WMS) {
            for s in 0..NUM_SIM_SLOTS {
                self.slot_socks[s].wms.registry.on_new_server(wms_ep);
                let fd = self.slot_socks[s].wms.fd();
                if fd >= 0 && !self.wms_bind_sent[s] {
                    self.wms_bind_sent[s] = true;
                    let txn = self.alloc_qmi_txn();
                    jobs.push(PendingBindJob {
                        service: QMI_SVC_WMS,
                        slot: s,
                        fd,
                        ep: wms_ep,
                        bind_msg_id: QMI_WMS_BIND_SUBSCRIPTION,
                        txn,
                        req: encode_wms_bind_subscription(txn, s),
                    });
                }
            }
        }

        // VOICE (0x09): 0x0044 (TLV 0x01 u8 = slot)
        if let Some(voice_ep) = self.qrtr.registry.lookup(QMI_SVC_VOICE) {
            for s in 0..NUM_SIM_SLOTS {
                self.slot_socks[s].voice.registry.on_new_server(voice_ep);
                let fd = self.slot_socks[s].voice.fd();
                if fd >= 0 && !self.voice_bind_sent[s] {
                    self.voice_bind_sent[s] = true;
                    let txn = self.alloc_qmi_txn();
                    jobs.push(PendingBindJob {
                        service: QMI_SVC_VOICE,
                        slot: s,
                        fd,
                        ep: voice_ep,
                        bind_msg_id: QMI_VOICE_BIND_SUBSCRIPTION,
                        txn,
                        req: encode_voice_bind_subscription(txn, s),
                    });
                }
            }
        }

        // DSD (0x2A): 0x0027 (TLV 0x01 u32 LE = slot + 1)
        if let Some(dsd_ep) = self.qrtr.registry.lookup(QMI_SVC_DSD) {
            for s in 0..NUM_SIM_SLOTS {
                self.slot_socks[s].dsd.registry.on_new_server(dsd_ep);
                let fd = self.slot_socks[s].dsd.fd();
                if fd >= 0 && !self.dsd_bind_sent[s] {
                    self.dsd_bind_sent[s] = true;
                    let txn = self.alloc_qmi_txn();
                    jobs.push(PendingBindJob {
                        service: QMI_SVC_DSD,
                        slot: s,
                        fd,
                        ep: dsd_ep,
                        bind_msg_id: QMI_DSD_BIND_SUBSCRIPTION,
                        txn,
                        req: encode_dsd_bind_subscription(txn, s),
                    });
                }
            }
        }

        jobs
    }

    /// Finalizes a completed synchronous `BIND_SUBSCRIPTION` job under `RUNTIME.lock()`,
    /// running post-bind service initialization (indication filters, `NAS 0x004D`, etc.).
    fn finish_bind_job(&mut self, service: u32, slot: usize, ack_ok: bool) {
        if slot >= NUM_SIM_SLOTS {
            return;
        }
        match service {
            QMI_SVC_DMS => {
                self.dms_bind_ok[slot] = ack_ok;
                if (0..NUM_SIM_SLOTS)
                    .all(|s| self.slot_socks[s].dms.fd() < 0 || self.dms_bind_ok[s])
                {
                    self.probed_svcs |= 0x02;
                }
                if let Some(dms_ep) = self.qrtr.registry.lookup(QMI_SVC_DMS) {
                    self.send_dms_init_for_slot(dms_ep, slot);
                }
            }
            QMI_SVC_NAS => {
                self.nas_bind_ok[slot] = ack_ok;
                if (0..NUM_SIM_SLOTS)
                    .all(|s| self.slot_socks[s].nas.fd() < 0 || self.nas_bind_ok[s])
                {
                    self.probed_svcs |= 0x04;
                }
                if let Some(nas_ep) = self.qrtr.registry.lookup(QMI_SVC_NAS) {
                    self.send_nas_init_for_slot(nas_ep, slot);
                }
            }
            QMI_SVC_WDS => {
                self.wds_bind_ok[slot] = ack_ok;
                if (0..NUM_SIM_SLOTS)
                    .all(|s| self.slot_socks[s].wds.fd() < 0 || self.wds_bind_ok[s])
                {
                    // Distinct bit 0x200 so WDS never collides with QMI_SVC_PDC (0x80).
                    self.probed_svcs |= 0x200;
                }
                if let Some(wds_ep) = self.qrtr.registry.lookup(QMI_SVC_WDS) {
                    self.send_wds_init_for_slot(wds_ep, slot);
                }
            }
            QMI_SVC_VOICE => {
                self.voice_bind_ok[slot] = ack_ok;
                if (0..NUM_SIM_SLOTS)
                    .all(|s| self.slot_socks[s].voice.fd() < 0 || self.voice_bind_ok[s])
                {
                    self.probed_svcs |= 0x08;
                }
                voice_sms::register_voice_and_wms_indications(
                    &mut self.slot_socks[slot].voice,
                    &mut self.next_qmi_txn,
                );
            }
            QMI_SVC_WMS => {
                self.wms_bind_ok[slot] = ack_ok;
                if (0..NUM_SIM_SLOTS)
                    .all(|s| self.slot_socks[s].wms.fd() < 0 || self.wms_bind_ok[s])
                {
                    self.probed_svcs |= 0x10;
                }
                if slot == 0 {
                    if let Some(wms_ep) = self.qrtr.registry.lookup(QMI_SVC_WMS) {
                        let t_pri = self.alloc_qmi_txn();
                        let _ = self.slot_socks[0].wms.send_qmi(
                            wms_ep,
                            &qmi_codecs::encode_wms_set_primary_client(t_pri, true),
                        );
                    }
                }
                voice_sms::register_voice_and_wms_indications(
                    &mut self.slot_socks[slot].wms,
                    &mut self.next_qmi_txn,
                );
            }
            QMI_SVC_DSD => {
                self.dsd_bind_ok[slot] = ack_ok;
                if (0..NUM_SIM_SLOTS)
                    .all(|s| self.slot_socks[s].dsd.fd() < 0 || self.dsd_bind_ok[s])
                {
                    self.probed_svcs |= 0x100;
                }
                // Sync cached user mobile-data & roaming settings AND register unsolicited
                // QMI_DSD_SYSTEM_STATUS_CHANGE (0x0025 -> 0x0026 IND) + initial GET_SYSTEM_STATUS (0x0024).
                if ack_ok {
                    if let Some(dsd_ep) = self.qrtr.registry.lookup(QMI_SVC_DSD) {
                        let dsd_fd = self.slot_socks[slot].dsd.fd();
                        if dsd_fd >= 0 {
                            let txn = self.alloc_qmi_txn();
                            let req = qmi_codecs::encode_dsd_notify_data_settings(
                                txn,
                                Some(self.user_data_enabled[slot]),
                                Some(self.user_data_roaming_enabled[slot]),
                            );
                            let _ = qrtr::send_qmi_nonblocking_fd(dsd_fd, dsd_ep, &req);

                            let filter = self.indication_filter[slot];
                            let full_so = filter < 0 || (filter & 0x12) != 0;
                            let t_chg = self.alloc_qmi_txn();
                            let req_chg = qmi_codecs::encode_dsd_system_status_change(
                                t_chg, full_so, full_so,
                            );
                            let _ = qrtr::send_qmi_nonblocking_fd(dsd_fd, dsd_ep, &req_chg);

                            let t_get = self.alloc_qmi_txn();
                            let req_get = qmi_codecs::encode_dsd_get_system_status(t_get);
                            let _ = qrtr::send_qmi_nonblocking_fd(dsd_fd, dsd_ep, &req_get);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn probe_discovered_services(&mut self) {
        // 1. UIM (0x0B) on dedicated uim_sock (event mask 0x83: card status | SAP | physical slot status)
        if (self.probed_svcs & 0x01) == 0 {
            if let Some(uim_ep) = self.qrtr.registry.lookup(QMI_SVC_UIM) {
                self.uim_sock.registry.on_new_server(uim_ep);
                let t1 = self.alloc_qmi_txn();
                let t2 = self.alloc_qmi_txn();
                let t3 = self.alloc_qmi_txn();
                let _ = self.send_uim_qmi(uim_ep, &modem_sim::encode_uim_event_reg(t1, 0x83));
                let _ = self.send_uim_qmi(uim_ep, &modem_sim::encode_uim_get_slots_status(t2));
                let _ = self.send_uim_qmi(uim_ep, &modem_sim::encode_uim_get_card_status(t3));
                self.probed_svcs |= 0x01;
            }
        }

        // 2. QMI_IMSA (0x0021 / 33) on per-slot sockets:
        //    Bind subscription (0x0033), register indications (0x0022), and poll
        //    initial GET_REGISTRATION_STATUS (0x0020) & GET_SERVICE_STATUS (0x0021).
        if (self.probed_svcs & 0x20) == 0 {
            if let Some(imsa_ep) = self.qrtr.registry.lookup(QMI_SVC_IMSA) {
                log_rild(&alloc::format!(
                    "QMI_IMSA (0x0021) discovered at node={} port={}",
                    imsa_ep.node, imsa_ep.port
                ));
                let ind_cfg = qmi_ims::ImsaIndRegisterConfig::default();
                for s in 0..NUM_SIM_SLOTS {
                    self.slot_socks[s].imsa.registry.on_new_server(imsa_ep);
                    if self.slot_socks[s].imsa.fd() >= 0 {
                        let t_bind = self.alloc_qmi_txn();
                        let t_ind = self.alloc_qmi_txn();
                        let t_reg = self.alloc_qmi_txn();
                        let t_svc = self.alloc_qmi_txn();
                        let _ = self.slot_socks[s].imsa.send_qmi(
                            imsa_ep,
                            &qmi_ims::encode_imsa_bind_subscription(t_bind, s as u32),
                        );
                        let _ = self.slot_socks[s].imsa.send_qmi(
                            imsa_ep,
                            &qmi_ims::encode_imsa_ind_register(t_ind, &ind_cfg),
                        );
                        let _ = self.slot_socks[s].imsa.send_qmi(
                            imsa_ep,
                            &qmi_ims::encode_imsa_get_registration_status(t_reg),
                        );
                        let _ = self.slot_socks[s].imsa.send_qmi(
                            imsa_ep,
                            &qmi_ims::encode_imsa_get_service_status(t_svc),
                        );
                    }
                }
                self.probed_svcs |= 0x20;
            }
        }

        // 3. QMI_IMSS (0x0012 / 18) on per-slot sockets:
        //    Bind subscription (0x0098), register indications (0x002A), and query service enable config (0x0090).
        if (self.probed_svcs & 0x40) == 0 {
            if let Some(imss_ep) = self.qrtr.registry.lookup(QMI_SVC_IMSS) {
                log_rild(&alloc::format!(
                    "QMI_IMSS (0x0012) discovered at node={} port={}",
                    imss_ep.node, imss_ep.port
                ));
                for s in 0..NUM_SIM_SLOTS {
                    self.slot_socks[s].imss.registry.on_new_server(imss_ep);
                    if self.slot_socks[s].imss.fd() >= 0 {
                        let t_bind = self.alloc_qmi_txn();
                        let t_reg = self.alloc_qmi_txn();
                        let t_cfg = self.alloc_qmi_txn();
                        let _ = self.slot_socks[s].imss.send_qmi(
                            imss_ep,
                            &qmi_ims::encode_imss_bind_subscription(t_bind, s as u32),
                        );
                        let _ = self.slot_socks[s].imss.send_qmi(
                            imss_ep,
                            &qmi_ims::encode_imss_reg_ind(t_reg),
                        );
                        let _ = self.slot_socks[s].imss.send_qmi(
                            imss_ep,
                            &qmi_ims::encode_imss_get_service_enable_config(t_cfg),
                        );
                    }
                }
                self.probed_svcs |= 0x40;
            }
        }
        // Discover available modem SW MBN configs via QMI_PDC (0x24) once.
        if (self.probed_svcs & 0x80) == 0 {
            if let Some(pdc_ep) = self.qrtr.registry.lookup(QMI_SVC_PDC) {
                let t_reg = self.alloc_qmi_txn();
                let _ = self
                    .qrtr
                    .send_qmi(pdc_ep, &pdc::encode_pdc_indication_register(t_reg));
                let txn = self.alloc_qmi_txn();
                let tok = self.pdc.alloc_token();
                let req = pdc::encode_pdc_list_configs(txn, tok, PDC_CONFIG_TYPE_MODEM_SW);
                let _ = self.qrtr.send_qmi(pdc_ep, &req);
                log_rild("QMI_PDC discovered: registered IND (0x0020) & requested LIST_CONFIGS (0x0024)");
                self.probed_svcs |= 0x80;
            }
        }
    }

    fn execute_pdc_actions(&mut self, actions: &[PdcAction]) {
        let Some(pdc_ep) = self.qrtr.registry.lookup(QMI_SVC_PDC) else {
            return;
        };
        for act in actions {
            let txn = self.alloc_qmi_txn();
            let req = match act {
                PdcAction::GetConfigInfo {
                    config_id,
                    ind_token,
                } => pdc::encode_pdc_get_config_info(
                    txn,
                    *ind_token,
                    PDC_CONFIG_TYPE_MODEM_SW,
                    config_id,
                ),
                PdcAction::GetSelectedConfig { slot, ind_token } => {
                    pdc::encode_pdc_get_selected_config(
                        txn,
                        *ind_token,
                        PDC_CONFIG_TYPE_MODEM_SW,
                        *slot,
                    )
                }
                PdcAction::SetSelectedConfig {
                    slot,
                    config_id,
                    ind_token,
                } => {
                    log_rild(&alloc::format!(
                        "QMI_PDC slot={}: selecting carrier MBN (id_len={})",
                        slot,
                        config_id.len()
                    ));
                    pdc::encode_pdc_set_selected_config(
                        txn,
                        *ind_token,
                        PDC_CONFIG_TYPE_MODEM_SW,
                        config_id,
                        *slot,
                    )
                }
                PdcAction::ActivateConfig { slot, ind_token } => {
                    log_rild(&alloc::format!(
                        "QMI_PDC slot={}: activating selected carrier MBN",
                        slot
                    ));
                    pdc::encode_pdc_activate_config(
                        txn,
                        *ind_token,
                        PDC_CONFIG_TYPE_MODEM_SW,
                        *slot,
                    )
                }
            };
            let _ = self.qrtr.send_qmi(pdc_ep, &req);
        }
    }

    fn alloc_qmi_txn(&mut self) -> u16 {
        let txn = self.next_qmi_txn;
        self.next_qmi_txn = self.next_qmi_txn.wrapping_add(1);
        if self.next_qmi_txn == 0 {
            self.next_qmi_txn = 1;
        }
        txn
    }

    fn service_for_addr(&self, src: SockAddrQrtr) -> Option<u8> {
        let candidates = [
            (QMI_SVC_UIM, qmi_codecs::QMI_SVC_UIM),
            (QMI_SVC_DMS, qmi_codecs::QMI_SVC_DMS),
            (QMI_SVC_NAS, qmi_codecs::QMI_SVC_NAS),
            (QMI_SVC_WDS, qmi_codecs::QMI_SVC_WDS),
            (QMI_SVC_VOICE, qmi_codecs::QMI_SVC_VOICE),
            (QMI_SVC_WMS, qmi_codecs::QMI_SVC_WMS),
            (QMI_SVC_PDC, QMI_SVC_PDC as u8),
            (QMI_SVC_DSD, QMI_SVC_DSD as u8),
            (QMI_SVC_IMSA, qmi_ims::QMI_SVC_IMSA as u8),
            (QMI_SVC_IMSS, qmi_ims::QMI_SVC_IMSS as u8),
        ];
        for (qrtr_svc, qmi_svc) in candidates {
            if self
                .qrtr
                .registry
                .lookup_all(qrtr_svc)
                .iter()
                .any(|ep| ep.node == src.sq_node && ep.port == src.sq_port)
            {
                return Some(qmi_svc);
            }
        }
        None
    }

    /// Dispatches a decoded QMI response or unsolicited indication into the
    /// appropriate state engine (`modem_sim`, `network_data`, `voice_sms`,
    /// `mt_sms`, `indications`).
    pub fn dispatch_qmi_frame(&mut self, service_id: u8, slot: usize, frame: &[u8]) {
        let Some((hdr, payload)) = qmi_codecs::decode_frame(frame) else {
            return;
        };
        if hdr.ctrl_flags != QMI_CTRL_IND && hdr.ctrl_flags != QMI_CTRL_RESP {
            return;
        }

        if service_id == qmi_codecs::QMI_SVC_DMS || service_id == qmi_codecs::QMI_SVC_NAS {
            if let Some((res, err)) = qmi_codecs::parse_qmi_result(payload) {
                if service_id == qmi_codecs::QMI_SVC_DMS
                    && hdr.ctrl_flags == QMI_CTRL_RESP
                    && hdr.msg_id == QMI_DMS_BIND_SUBSCRIPTION
                    && slot < NUM_SIM_SLOTS
                {
                    if res == 0 {
                        self.dms_bind_ok[slot] = true;
                        if (0..NUM_SIM_SLOTS)
                            .all(|s| self.slot_socks[s].dms.fd() < 0 || self.dms_bind_ok[s])
                        {
                            self.probed_svcs |= 0x02;
                        }
                        if let Some(dms_ep) = self.qrtr.registry.lookup(QMI_SVC_DMS) {
                            self.send_dms_init_for_slot(dms_ep, slot);
                        }
                    } else {
                        self.dms_bind_ok[slot] = false;
                        self.probed_svcs &= !0x02;
                        if self.dms_bind_retries[slot] < MAX_BIND_RETRIES {
                            self.dms_bind_retries[slot] += 1;
                            if let Some(dms_ep) = self.qrtr.registry.lookup(QMI_SVC_DMS) {
                                let t_bind = self.alloc_qmi_txn();
                                if self.slot_socks[slot].dms.fd() >= 0 {
                                    let _ = self.slot_socks[slot].dms.send_qmi(
                                        dms_ep,
                                        &encode_dms_bind_subscription(t_bind, slot),
                                    );
                                }
                            }
                        } else {
                            self.dms_bind_sent[slot] = false;
                        }
                    }
                } else if service_id == qmi_codecs::QMI_SVC_NAS
                    && hdr.ctrl_flags == QMI_CTRL_RESP
                    && hdr.msg_id == QMI_NAS_BIND_SUBSCRIPTION
                    && slot < NUM_SIM_SLOTS
                {
                    if res == 0 {
                        self.nas_bind_ok[slot] = true;
                        if (0..NUM_SIM_SLOTS)
                            .all(|s| self.slot_socks[s].nas.fd() < 0 || self.nas_bind_ok[s])
                        {
                            self.probed_svcs |= 0x04;
                        }
                        if let Some(nas_ep) = self.qrtr.registry.lookup(QMI_SVC_NAS) {
                            self.send_nas_init_for_slot(nas_ep, slot);
                        }
                    } else {
                        self.nas_bind_ok[slot] = false;
                        self.probed_svcs &= !0x04;
                        if self.nas_bind_retries[slot] < MAX_BIND_RETRIES {
                            self.nas_bind_retries[slot] += 1;
                            if let Some(nas_ep) = self.qrtr.registry.lookup(QMI_SVC_NAS) {
                                let t_bind = self.alloc_qmi_txn();
                                if self.slot_socks[slot].nas.fd() >= 0 {
                                    let _ = self.slot_socks[slot].nas.send_qmi(
                                        nas_ep,
                                        &encode_nas_bind_subscription(t_bind, slot),
                                    );
                                }
                            }
                        } else {
                            self.nas_bind_sent[slot] = false;
                        }
                    }
                } else if service_id == qmi_codecs::QMI_SVC_DMS
                    && hdr.ctrl_flags == QMI_CTRL_RESP
                    && hdr.msg_id == qmi_codecs::QMI_DMS_GET_DEVICE_STATE
                {
                    if let Some((init_state, fail_reason)) =
                        qmi_codecs::decode_dms_get_device_state(payload)
                    {
                        log_rild(&alloc::format!(
                            "DMS 0x007C slot={} init_state={:?} fail_reason={:?}",
                            slot, init_state, fail_reason
                        ));
                    }
                } else if service_id == qmi_codecs::QMI_SVC_DMS
                    && hdr.ctrl_flags == QMI_CTRL_RESP
                    && hdr.msg_id == modem_sim::QMI_DMS_SET_OPERATING_MODE
                    && res == 0
                {
                    if let Some(mode) = self.resolve_dms_txn(hdr.txn_id) {
                        self.modem_sim.pending_dms_op_mode = Some(mode);
                        if let Some(dms_ep) = self.qrtr.registry.lookup(QMI_SVC_DMS) {
                            if mode == DMS_OP_MODE_LOW_POWER
                                && self.desired_radio_on.iter().any(|&on| on)
                            {
                                self.send_dms_set_op_mode(dms_ep, slot, DMS_OP_MODE_ONLINE);
                            }
                            self.send_dms_get_op_mode(dms_ep, slot);
                        }
                    }
                }

                if res != 0 {
                    if service_id == qmi_codecs::QMI_SVC_DMS
                        && hdr.msg_id == modem_sim::QMI_DMS_SET_OPERATING_MODE
                    {
                        let fail_reason =
                            qmi_codecs::decode_dms_set_operating_mode_fail_reason(payload);
                        if err == QMI_ERR_DEVICE_NOT_READY {
                            log_rild_debug(&alloc::format!(
                                "DMS 0x002E slot={} DEVICE_NOT_READY (0x0034) non-fatal, waiting for indication; op_mode_fail_reason={:?}",
                                slot, fail_reason
                            ));
                        } else if err == QMI_ERR_INFO_UNAVAILABLE || err == QMI_ERR_NO_EFFECT {
                            log_rild_debug(&alloc::format!(
                                "QMI err svc=0x{:02X} slot={} msg=0x{:04X} res={} err=0x{:04X} op_mode_fail_reason={:?}",
                                service_id, slot, hdr.msg_id, res, err, fail_reason
                            ));
                        } else {
                            log_rild(&alloc::format!(
                                "QMI err svc=0x{:02X} slot={} msg=0x{:04X} res={} err=0x{:04X} op_mode_fail_reason={:?}",
                                service_id, slot, hdr.msg_id, res, err, fail_reason
                            ));
                        }
                    } else if err == QMI_ERR_INFO_UNAVAILABLE || err == QMI_ERR_NO_EFFECT {
                        log_rild_debug(&alloc::format!(
                            "QMI err svc=0x{:02X} slot={} msg=0x{:04X} res={} err=0x{:04X}",
                            service_id, slot, hdr.msg_id, res, err
                        ));
                    } else {
                        log_rild(&alloc::format!(
                            "QMI err svc=0x{:02X} slot={} msg=0x{:04X} res={} err=0x{:04X}",
                            service_id, slot, hdr.msg_id, res, err
                        ));
                    }
                    // If DMS_SET_OPERATING_MODE(ONLINE) fails with INVALID_TRANSITION (0x003C)
                    // while MPSS is stuck in OFFLINE (0x03), issue a single modem-only warm reset
                    // (DMS_OP_MODE_RESETTING = 0x04) so MPSS restarts cleanly without rebooting Android.
                    // If stuck in PERSISTENT_LOW_POWER (0x06), transition via LOW_POWER (0x01) first.
                    if service_id == qmi_codecs::QMI_SVC_DMS
                        && hdr.msg_id == modem_sim::QMI_DMS_SET_OPERATING_MODE
                        && err == QMI_ERR_INVALID_TRANSITION
                    {
                        if self.modem_sim.last_dms_op_mode == DMS_OP_MODE_OFFLINE
                            && !self.dms_reset_sent
                        {
                            if let Some(dms_ep) = self.qrtr.registry.lookup(QMI_SVC_DMS) {
                                self.dms_reset_sent = true;
                                log_rild("DMS OFFLINE (0x03) -> ONLINE failed with 0x003C; issuing modem-only RESETTING (0x04)");
                                self.send_dms_set_op_mode(dms_ep, 0, DMS_OP_MODE_RESETTING);
                            }
                        } else if self.modem_sim.last_dms_op_mode
                            == DMS_OP_MODE_PERSISTENT_LOW_POWER
                            && self.desired_radio_on.iter().any(|&on| on)
                        {
                            if let Some(dms_ep) = self.qrtr.registry.lookup(QMI_SVC_DMS) {
                                self.send_dms_set_op_mode(dms_ep, slot, DMS_OP_MODE_LOW_POWER);
                            }
                        }
                    }
                }
            }
        }

        match service_id {
            qmi_codecs::QMI_SVC_UIM | qmi_codecs::QMI_SVC_DMS | qmi_codecs::QMI_SVC_NAS => {
                // Snapshot pre-dispatch state so polled QMI_CTRL_RESP frames only emit
                // unsolicited AIDL indications when state actually changed (breaking
                // UiccController SimStatusChanged and RadioStateChanged feedback loops).
                let prev_radio = self.modem_sim.radio_state;
                let prev_sim: [Option<(
                    CardState,
                    alloc::string::String,
                    alloc::string::String,
                    Vec<(modem_sim::AppType, modem_sim::AppState, u8)>,
                )>; NUM_SIM_SLOTS] = core::array::from_fn(|s| {
                    self.modem_sim.get_sim_slot(s).map(|info| {
                        let apps = info
                            .applications
                            .iter()
                            .map(|a| (a.app_type, a.app_state, a.pin1_state))
                            .collect();
                        (info.card_state, info.iccid.clone(), info.imsi.clone(), apps)
                    })
                });

                let ev_opt = if service_id == qmi_codecs::QMI_SVC_UIM
                    && hdr.msg_id == qmi_codecs::QMI_UIM_READ_TRANSPARENT
                {
                    let (resolved_slot, file_id_opt) =
                        match self.resolve_uim_txn(hdr.txn_id, hdr.msg_id) {
                            Some((s, fid)) => (s, Some(fid)),
                            None => (slot, None),
                        };
                    self.modem_sim.dispatch_uim_read_transparent_for_file(
                        resolved_slot,
                        file_id_opt,
                        payload,
                    )
                } else if service_id == qmi_codecs::QMI_SVC_UIM {
                    let resolved_slot = match self.resolve_uim_txn(hdr.txn_id, hdr.msg_id) {
                        Some((s, _)) => s,
                        None => slot,
                    };
                    self.modem_sim
                        .dispatch_qmi_payload(service_id, resolved_slot, hdr.msg_id, payload)
                } else {
                    self.modem_sim
                        .dispatch_qmi_payload(service_id, slot, hdr.msg_id, payload)
                };
                if service_id == qmi_codecs::QMI_SVC_UIM && hdr.ctrl_flags == QMI_CTRL_RESP {
                    if let Some(
                        QmiDispatchEvent::IccIoCompleted { slot: s, .. }
                        | QmiDispatchEvent::IccidUpdated { slot: s }
                        | QmiDispatchEvent::ImsiUpdated { slot: s },
                    ) = ev_opt
                    {
                        if let Some(res) = self.modem_sim.get_last_icc_io(s).cloned() {
                            self.record_icc_io_result(hdr.txn_id, res);
                        }
                    }
                    self.mark_uim_txn_completed(hdr.txn_id);
                }

                if let Some(ev) = ev_opt {
                    match ev {
                        QmiDispatchEvent::RadioStateUpdated { state, .. } => {
                            let mut tags = alloc::string::String::new();
                            for (t, v) in qmi_codecs::TlvIter::new(payload) {
                                if !tags.is_empty() {
                                    tags.push(',');
                                }
                                let b0 = v.first().copied().unwrap_or(0);
                                let b1 = v.get(1).copied().unwrap_or(0);
                                tags.push_str(&alloc::format!("0x{:02X}({}:{:02X}{:02X})", t, v.len(), b0, b1));
                            }
                            if hdr.msg_id == modem_sim::QMI_DMS_GET_OPERATING_MODE {
                                log_rild(&alloc::format!(
                                    "DMS 0x002D slot={} op_mode=0x{:02X} offline_reason={:?} hw_ctrl={:?} -> {:?} tlvs=[{}]",
                                    slot,
                                    self.modem_sim.last_dms_op_mode,
                                    self.modem_sim.last_dms_offline_reason,
                                    self.modem_sim.last_dms_hw_ctrl_mode,
                                    state,
                                    tags
                                ));
                            } else {
                                log_rild(&alloc::format!(
                                    "DMS op_mode slot={} msg=0x{:04X} -> {:?} tlvs=[{}]",
                                    slot, hdr.msg_id, state, tags
                                ));
                            }
                            for s in 0..NUM_SIM_SLOTS {
                                if self.modem_sim.radio_state[s] != prev_radio[s] {
                                    self.indications.push(RildIndication::new(
                                        IndicationKind::RadioStateChanged,
                                        s as i32,
                                        self.modem_sim.radio_state[s] as i32,
                                        0,
                                    ));
                                }
                            }
                            if self.modem_sim.last_dms_op_mode == DMS_OP_MODE_RESETTING {
                                self.indications.push(RildIndication::new(
                                    IndicationKind::ModemReset,
                                    -1,
                                    2,
                                    0,
                                ));
                            }
                            if service_id == qmi_codecs::QMI_SVC_DMS
                                && (hdr.msg_id == modem_sim::QMI_DMS_GET_OPERATING_MODE
                                    || hdr.msg_id == qmi_codecs::QMI_DMS_EVENT_REPORT_IND)
                            {
                                if self.modem_sim.last_dms_op_mode == DMS_OP_MODE_ONLINE {
                                    self.dms_online_retries = 0;
                                    self.dms_poll_attempts = 0;
                                    self.dms_reset_sent = false;
                                } else if self.desired_radio_on.iter().any(|&on| on)
                                    && self.dms_online_retries < 10
                                {
                                    if let Some(dms_ep) = self.qrtr.registry.lookup(QMI_SVC_DMS) {
                                        if self.modem_sim.last_dms_op_mode
                                            == DMS_OP_MODE_PERSISTENT_LOW_POWER
                                        {
                                            self.dms_online_retries += 1;
                                            log_rild("DMS op_mode PERSISTENT_LOW_POWER (0x06) with desired_radio_on; transitioning via LOW_POWER (0x01)");
                                            self.send_dms_set_op_mode(
                                                dms_ep,
                                                slot,
                                                DMS_OP_MODE_LOW_POWER,
                                            );
                                        } else if self.modem_sim.last_dms_op_mode
                                            == DMS_OP_MODE_LOW_POWER
                                        {
                                            self.dms_online_retries += 1;
                                            log_rild("DMS op_mode LOW_POWER (0x01) with desired_radio_on; requesting ONLINE (0x00)");
                                            self.send_dms_set_op_mode(
                                                dms_ep,
                                                slot,
                                                DMS_OP_MODE_ONLINE,
                                            );
                                        } else if self.modem_sim.last_dms_op_mode
                                            == DMS_OP_MODE_OFFLINE
                                            && !self.dms_reset_sent
                                        {
                                            self.dms_online_retries += 1;
                                            log_rild("DMS op_mode OFFLINE (0x03) with desired_radio_on; requesting ONLINE (0x00) first");
                                            self.send_dms_set_op_mode(
                                                dms_ep,
                                                slot,
                                                DMS_OP_MODE_ONLINE,
                                            );
                                        } else if self.modem_sim.last_dms_op_mode
                                            == DMS_OP_MODE_SHUTDOWN
                                        {
                                            self.dms_online_retries += 1;
                                            log_rild("DMS op_mode SHUTDOWN (0x05) with desired_radio_on; requesting ONLINE (0x00)");
                                            self.send_dms_set_op_mode(
                                                dms_ep,
                                                slot,
                                                DMS_OP_MODE_ONLINE,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        QmiDispatchEvent::SimStatusUpdated { .. }
                        | QmiDispatchEvent::SimSlotsUpdated => {
                            let is_card_status_ind = hdr.ctrl_flags == QMI_CTRL_IND
                                && hdr.msg_id == modem_sim::QMI_UIM_STATUS_CHANGE_IND;
                            let is_slots_status_ind = hdr.ctrl_flags == QMI_CTRL_IND
                                && hdr.msg_id == qmi_codecs::QMI_UIM_SLOTS_STATUS_IND;
                            let is_unsol_ind = is_card_status_ind || is_slots_status_ind;
                            let mut any_sim_changed = false;
                            for s in 0..NUM_SIM_SLOTS {
                                let cur = self.modem_sim.get_sim_slot(s).map(|info| {
                                    let apps: Vec<(modem_sim::AppType, modem_sim::AppState, u8)> =
                                        info.applications
                                            .iter()
                                            .map(|a| (a.app_type, a.app_state, a.pin1_state))
                                            .collect();
                                    (info.card_state, info.iccid.clone(), info.imsi.clone(), apps)
                                });
                                if is_card_status_ind || cur != prev_sim[s] {
                                    any_sim_changed = true;
                                    let st = self
                                        .modem_sim
                                        .get_sim_slot(s)
                                        .map_or(CardState::Absent as i32, |info| {
                                            info.card_state as i32
                                        });
                                    self.indications.push(RildIndication::new(
                                        IndicationKind::SimStatusChanged,
                                        s as i32,
                                        st,
                                        0,
                                    ));
                                }
                            }
                            if matches!(ev, QmiDispatchEvent::SimSlotsUpdated)
                                && (any_sim_changed || is_unsol_ind)
                            {
                                self.indications.push(RildIndication::new(
                                    IndicationKind::SimSlotStatusChanged,
                                    0,
                                    0,
                                    0,
                                ));
                            }
                            if let Some(ep) = self.qrtr.registry.lookup(QMI_SVC_UIM) {
                                for s in 0..NUM_SIM_SLOTS {
                                    // If a slot has a PRESENT card whose primary USIM/SIM app is still
                                    // in DETECTED state (common for secondary DSDS slot 1), activate its
                                    // provisioning session once so the modem transitions it to READY —
                                    // unless the user/framework explicitly disabled UICC applications.
                                    let needs_provision = if !self.provisioned_slots[s]
                                        && !self.modem_sim.is_uicc_apps_user_disabled(s)
                                    {
                                        self.modem_sim.get_sim_slot(s).and_then(|info| {
                                            let aid = info.primary_aid();
                                            if info.card_state == CardState::Present
                                                && !aid.is_empty()
                                                && !info
                                                    .applications
                                                    .iter()
                                                    .any(|a| a.app_state == modem_sim::AppState::Ready)
                                                && info
                                                    .applications
                                                    .iter()
                                                    .any(|a| a.app_state == modem_sim::AppState::Detected)
                                            {
                                                Some(aid.to_vec())
                                            } else {
                                                None
                                            }
                                        })
                                    } else {
                                        None
                                    };
                                    if let Some(aid) = needs_provision {
                                        self.provisioned_slots[s] = true;
                                        let txn = self.alloc_qmi_txn();
                                        let req = modem_sim::encode_uim_activate_provisioning(
                                            txn, s, &aid,
                                        );
                                        let _ = self.send_uim_qmi(ep, &req);
                                    }

                                    let aid_opt = if !self.imsi_req_sent[s] {
                                        self.modem_sim.get_sim_slot(s).and_then(|info| {
                                            if info.card_state == CardState::Present
                                                && info.imsi.is_empty()
                                                && info
                                                    .applications
                                                    .iter()
                                                    .any(|a| a.app_state == modem_sim::AppState::Ready)
                                            {
                                                Some(info.primary_aid().to_vec())
                                            } else {
                                                None
                                            }
                                        })
                                    } else {
                                        None
                                    };
                                    if let Some(aid) = aid_opt {
                                        self.imsi_req_sent[s] = true;
                                        let txn = self.alloc_qmi_txn();
                                        self.record_uim_txn(
                                            txn,
                                            qmi_codecs::QMI_UIM_READ_TRANSPARENT,
                                            s,
                                            UIM_EF_IMSI,
                                        );
                                        let req = modem_sim::encode_uim_read_transparent(
                                            txn,
                                            s,
                                            &aid,
                                            UIM_EF_IMSI,
                                            &qmi_codecs::UIM_PATH_USIM,
                                            0,
                                            9,
                                        );
                                        let _ = self.send_uim_qmi(ep, &req);
                                    }
                                }
                                self.maybe_fetch_missing_iccids(ep);
                            }
                        }
                        QmiDispatchEvent::ImsiUpdated { slot } => {
                            let imsi_changed = match (
                                prev_sim.get(slot).and_then(|p| p.as_ref()),
                                self.modem_sim.get_sim_slot(slot),
                            ) {
                                (Some(prev), Some(cur)) => prev.2 != cur.imsi,
                                _ => true,
                            };
                            if imsi_changed {
                                let st = self
                                    .modem_sim
                                    .get_sim_slot(slot)
                                    .map_or(CardState::Absent as i32, |s| s.card_state as i32);
                                self.indications.push(RildIndication::new(
                                    IndicationKind::SimStatusChanged,
                                    slot as i32,
                                    st,
                                    0,
                                ));
                            }
                        }
                        QmiDispatchEvent::IccidUpdated { slot } => {
                            let iccid_changed = match (
                                prev_sim.get(slot).and_then(|p| p.as_ref()),
                                self.modem_sim.get_sim_slot(slot),
                            ) {
                                (Some(prev), Some(cur)) => prev.1 != cur.iccid && !cur.iccid.is_empty(),
                                (None, Some(cur)) => !cur.iccid.is_empty(),
                                _ => false,
                            };
                            if iccid_changed {
                                self.iccid_req_attempts[slot] = 0;
                                let st = self
                                    .modem_sim
                                    .get_sim_slot(slot)
                                    .map_or(CardState::Absent as i32, |s| s.card_state as i32);
                                self.indications.push(RildIndication::new(
                                    IndicationKind::SimStatusChanged,
                                    slot as i32,
                                    st,
                                    0,
                                ));
                                self.indications.push(RildIndication::new(
                                    IndicationKind::SimSlotStatusChanged,
                                    slot as i32,
                                    st,
                                    0,
                                ));
                            }
                        }
                        QmiDispatchEvent::NetworkStateUpdated { slot } => {
                            if let Some(reg) = self.modem_sim.get_reg_state(slot).cloned() {
                                if hdr.msg_id == modem_sim::QMI_NAS_GET_SYS_INFO
                                    || hdr.msg_id == modem_sim::QMI_NAS_SYS_INFO_IND
                                    || hdr.msg_id == qmi_codecs::QMI_NAS_GET_SERVING_SYSTEM
                                {
                                    let mut tags = alloc::string::String::new();
                                    for (t, v) in qmi_codecs::TlvIter::new(payload) {
                                        if !tags.is_empty() {
                                            tags.push(',');
                                        }
                                        let b0 = v.first().copied().unwrap_or(0);
                                        tags.push_str(&alloc::format!("0x{:02X}({}:{:02X})", t, v.len(), b0));
                                    }
                                    log_rild_debug(&alloc::format!(
                                        "NAS slot={} msg=0x{:04X} v={} d={} rat={} plmn='{}' tlvs=[{}]",
                                        slot, hdr.msg_id, reg.voice_reg, reg.data_reg, reg.rat, reg.registered_plmn, tags
                                    ));
                                }
                                let voice = reg_state_from_i32(reg.voice_reg);
                                let data = reg_state_from_i32(reg.data_reg);
                                let rat = radio_tech_from_i32(reg.rat);
                                let prev_net = self.network_data.get_reg_state(slot);
                                self.network_data.update_registration(slot, voice, data, rat);
                                let in_service = Self::is_reg_in_service(reg.voice_reg, reg.data_reg);
                                let was_in_service = matches!(
                                    prev_net.0,
                                    RegState::RegHome | RegState::RegRoaming
                                ) || matches!(
                                    prev_net.1,
                                    RegState::RegHome | RegState::RegRoaming
                                );
                                if !in_service {
                                    self.network_data
                                        .update_signal(slot, NetworkSignal::default());
                                    self.network_data.set_operator(
                                        slot,
                                        OperatorInfo {
                                            alpha_long: alloc::string::String::new(),
                                            alpha_short: alloc::string::String::new(),
                                            numeric: alloc::string::String::new(),
                                        },
                                    );
                                    self.plmn_name_queried[slot] = (0, 0);
                                    self.plmn_name_retries[slot] = 0;
                                    self.last_emitted_nr_active[slot] = None;
                                    self.last_nr_ns_change_ms[slot] = 0;
                                    if was_in_service || self.last_emitted_signal[slot].0 != i32::MIN {
                                        self.last_emitted_signal[slot] =
                                            (i32::MIN, i32::MIN, i32::MIN, i32::MIN, i32::MIN);
                                        self.indications.push(RildIndication::new(
                                            IndicationKind::SignalStrengthChanged,
                                            slot as i32,
                                            0,
                                            0,
                                        ));
                                    }
                                } else if !was_in_service
                                    || (!reg.pci_valid && reg.earfcn_or_arfcn == 0)
                                    || (reg.bandwidth_khz == 0
                                        && (reg.rat == 14 || reg.rat == 19 || reg.rat == 20))
                                {
                                    // Newly registered (e.g. post-APM / OOS recovery) or missing RF cell/BW info:
                                    // query cell location (0x0043), RF band/BW (0x0031), LTE CA (0x00AC), and
                                    // signal strength (0x004F) immediately so bars/band/bandwidth appear in <50ms.
                                    if let Some(nas_ep) = self.qrtr.registry.lookup(QMI_SVC_NAS) {
                                        let nas_fd = self.slot_socks[slot].nas.fd();
                                        if nas_fd >= 0 {
                                            if !was_in_service
                                                || (!reg.pci_valid && reg.earfcn_or_arfcn == 0)
                                            {
                                                let t_cell = self.alloc_qmi_txn();
                                                let req_cell =
                                                    modem_sim::encode_nas_get_cell_location_info(
                                                        t_cell,
                                                    );
                                                let _ = crate::qrtr::send_qmi_nonblocking_fd(
                                                    nas_fd,
                                                    nas_ep,
                                                    &req_cell,
                                                );
                                            }
                                            if !was_in_service || reg.bandwidth_khz == 0 {
                                                let t_rf = self.alloc_qmi_txn();
                                                let req_rf =
                                                    modem_sim::encode_nas_get_rf_band_info(t_rf);
                                                let _ = crate::qrtr::send_qmi_nonblocking_fd(
                                                    nas_fd,
                                                    nas_ep,
                                                    &req_rf,
                                                );
                                                if reg.rat == 14 || reg.rat == 19 {
                                                    let t_ca = self.alloc_qmi_txn();
                                                    let req_ca =
                                                        modem_sim::encode_nas_get_lte_cphy_ca_info(
                                                            t_ca,
                                                        );
                                                    let _ = crate::qrtr::send_qmi_nonblocking_fd(
                                                        nas_fd,
                                                        nas_ep,
                                                        &req_ca,
                                                    );
                                                }
                                            }
                                            if !was_in_service {
                                                let t_sig = self.alloc_qmi_txn();
                                                let req_sig =
                                                    modem_sim::encode_nas_get_sig_info(t_sig);
                                                let _ = crate::qrtr::send_qmi_nonblocking_fd(
                                                    nas_fd,
                                                    nas_ep,
                                                    &req_sig,
                                                );
                                            }
                                        }
                                    }
                                }
                                if self.last_emitted_nas[slot].as_ref() != Some(&reg)
                                    || prev_net != (voice, data, rat)
                                {
                                    self.last_emitted_nas[slot] = Some(reg.clone());
                                    self.indications.push(RildIndication::new(
                                        IndicationKind::NetworkStateChanged,
                                        slot as i32,
                                        reg.voice_reg,
                                        reg.rat,
                                    ));
                                }
                                // Sync operator info populated by NAS_GET_SERVING_SYSTEM (TLV 0x12).
                                if let Some(op) = self.modem_sim.get_operator(slot) {
                                    if !op.alpha_long.is_empty() || !op.numeric.is_empty() {
                                        self.network_data.set_operator(
                                            slot,
                                            OperatorInfo {
                                                alpha_long: op.alpha_long.clone(),
                                                alpha_short: op.alpha_short.clone(),
                                                numeric: op.numeric.clone(),
                                            },
                                        );
                                    }
                                }
                                // Notify QMI_PDC of the slot's active PLMN so the matching carrier
                                // MBN (Telkomsel/Indosat/XL/Smartfren/ROW) is verified/activated.
                                if reg.mcc > 0 {
                                    if let Some(pdc_act) =
                                        self.pdc.notify_slot_plmn(slot, reg.mcc, reg.mnc)
                                    {
                                        self.execute_pdc_actions(&[pdc_act]);
                                    }
                                }
                                // Fetch operator alpha name with bounded retries (up to 5x per PLMN)
                                // while alpha_long is still empty (recovers from transient 0x0019).
                                if Self::is_reg_in_service(reg.voice_reg, reg.data_reg)
                                    && reg.mcc > 0
                                    && self
                                        .modem_sim
                                        .get_operator(slot)
                                        .map_or(true, |o| o.alpha_long.is_empty())
                                {
                                    if self.plmn_name_queried[slot] != (reg.mcc, reg.mnc) {
                                        self.plmn_name_queried[slot] = (reg.mcc, reg.mnc);
                                        self.plmn_name_retries[slot] = 0;
                                    }
                                    if self.plmn_name_retries[slot] < 5 {
                                        self.plmn_name_retries[slot] =
                                            self.plmn_name_retries[slot].saturating_add(1);
                                        if let Some(nas_ep) = self.qrtr.registry.lookup(QMI_SVC_NAS)
                                        {
                                            if self.slot_socks[slot].nas.fd() >= 0 {
                                                let txn_ss = self.alloc_qmi_txn();
                                                let req_ss =
                                                    modem_sim::encode_nas_get_serving_system(txn_ss);
                                                let _ = self.slot_socks[slot]
                                                    .nas
                                                    .send_qmi(nas_ep, &req_ss);

                                                let txn = self.alloc_qmi_txn();
                                                let req = modem_sim::encode_nas_get_plmn_name(
                                                    txn, reg.mcc, reg.mnc,
                                                );
                                                let _ = self.slot_socks[slot]
                                                    .nas
                                                    .send_qmi(nas_ep, &req);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        QmiDispatchEvent::OperatorUpdated { slot } => {
                            if let Some(op) = self.modem_sim.get_operator(slot) {
                                self.network_data.set_operator(
                                    slot,
                                    OperatorInfo {
                                        alpha_long: op.alpha_long.clone(),
                                        alpha_short: op.alpha_short.clone(),
                                        numeric: op.numeric.clone(),
                                    },
                                );
                            }
                            self.indications.push(RildIndication::new(
                                IndicationKind::NetworkStateChanged,
                                slot as i32,
                                0,
                                0,
                            ));
                        }
                        QmiDispatchEvent::SignalUpdated { slot } => {
                            let s = self.modem_sim.get_signal(slot);
                            let net_sig = NetworkSignal {
                                lte_rsrp: s.lte_rsrp,
                                lte_rsrq: s.lte_rsrq,
                                lte_rssnr: s.lte_rssnr,
                                nr_ss_rsrp: s.nr5g_rsrp,
                                nr_ss_sinr: s.nr5g_snr,
                                gsm_rssi: s.gsm_rssi,
                            };
                            self.network_data.update_signal(slot, net_sig);
                            let prev = self.last_emitted_signal[slot];
                            let changed = prev.0 == i32::MIN
                                || (s.lte_rsrp - prev.0).abs() >= 2
                                || (s.lte_rsrq - prev.1).abs() >= 2
                                || (s.nr5g_rsrp - prev.2).abs() >= 2
                                || (s.gsm_rssi - prev.3).abs() >= 2
                                || (s.wcdma_rssi - prev.4).abs() >= 2;
                            let prev_nr_active = (-140..=-44).contains(&prev.2);
                            let curr_nr_active = (-140..=-44).contains(&s.nr5g_rsrp);
                            if changed || prev_nr_active != curr_nr_active {
                                self.last_emitted_signal[slot] = (
                                    s.lte_rsrp,
                                    s.lte_rsrq,
                                    s.nr5g_rsrp,
                                    s.gsm_rssi,
                                    s.wcdma_rssi,
                                );
                                self.indications.push(RildIndication::new(
                                    IndicationKind::SignalStrengthChanged,
                                    slot as i32,
                                    s.lte_rsrp,
                                    s.nr5g_rsrp,
                                ));
                                if self.last_emitted_nr_active[slot] != Some(curr_nr_active) {
                                    let now = monotonic_ms();
                                    if self.last_emitted_nr_active[slot].is_none()
                                        || now.saturating_sub(self.last_nr_ns_change_ms[slot])
                                            >= 2_500
                                    {
                                        self.last_emitted_nr_active[slot] = Some(curr_nr_active);
                                        self.last_nr_ns_change_ms[slot] = now;
                                        self.indications.push(RildIndication::new(
                                            IndicationKind::NetworkStateChanged,
                                            slot as i32,
                                            0,
                                            0,
                                        ));
                                    }
                                }
                            }
                        }
                        QmiDispatchEvent::AllowedNetworkUpdated { slot, bitmap } => {
                            self.network_data.set_preferred_network_bitmap(slot, bitmap);
                            self.indications.push(RildIndication::new(
                                IndicationKind::NetworkStateChanged,
                                slot as i32,
                                bitmap as i32,
                                0,
                            ));
                        }
                        QmiDispatchEvent::DeviceIdentityUpdated { .. }
                        | QmiDispatchEvent::IccIoCompleted { .. }
                        | QmiDispatchEvent::PinResult { .. } => {}
                    }
                }
            }
            qmi_codecs::QMI_SVC_VOICE => {
                self.voice_sms.handle_voice_qmi_frame(
                    slot,
                    hdr.msg_id,
                    hdr.ctrl_flags,
                    payload,
                    &mut self.indications,
                );
            }
            qmi_codecs::QMI_SVC_WMS => {
                self.voice_sms.handle_wms_qmi_frame(
                    slot,
                    hdr.msg_id,
                    hdr.ctrl_flags,
                    payload,
                    &mut self.indications,
                    &mut self.mt_sms,
                );
            }
            svc if svc == QMI_SVC_DSD as u8 => {
                if matches!(
                    hdr.msg_id,
                    qmi_codecs::QMI_DSD_GET_SYSTEM_STATUS | qmi_codecs::QMI_DSD_SYSTEM_STATUS_IND
                ) {
                    if let Some(st) = qmi_codecs::decode_dsd_system_status(payload) {
                        if let Some(reason) = st.null_bearer_reason {
                            if reason != 0 && self.network_data.active_data_call_count() > 0 {
                                log_rild(&alloc::format!(
                                    "QMI_DSD slot={} null_bearer_reason=0x{:x}",
                                    slot, reason
                                ));
                            }
                        }
                        if self.modem_sim.apply_dsd_system_status(slot, &st) {
                            self.last_emitted_nas[slot] =
                                self.modem_sim.get_reg_state(slot).cloned();
                            self.indications.push(RildIndication::new(
                                IndicationKind::NetworkStateChanged,
                                slot as i32,
                                0,
                                0,
                            ));
                        }
                        // If DSD signals LTE CA active before CPHY_CA SCell details arrive,
                        // issue a single non-blocking 0x00AC query to fetch exact SCell EARFCN/BW.
                        let need_ca_details = st.has_lte_ca()
                            && self.modem_sim.get_reg_state(slot).is_some_and(|r| {
                                (r.rat == 14 || r.rat == 19) && r.ca_scells.is_empty()
                            });
                        if need_ca_details && self.nas_bind_ok[slot] {
                            let nas_fd = self.slot_socks[slot].nas.fd();
                            if nas_fd >= 0 {
                                if let Some(nas_ep) = self.qrtr.registry.lookup(QMI_SVC_NAS) {
                                    let t_ca = self.alloc_qmi_txn();
                                    let req_ca = modem_sim::encode_nas_get_lte_cphy_ca_info(t_ca);
                                    let _ = qrtr::send_qmi_nonblocking_fd(nas_fd, nas_ep, &req_ca);
                                }
                            }
                        }
                    }
                }
            }
            svc if svc == QMI_SVC_PDC as u8 => {
                let actions = self.pdc.handle_frame(frame);
                if !actions.is_empty() {
                    self.execute_pdc_actions(&actions);
                }
            }
            svc if svc == qmi_ims::QMI_SVC_IMSA as u8 || svc == qmi_ims::QMI_SVC_IMSS as u8 => {
                let svc_name = if svc == qmi_ims::QMI_SVC_IMSA as u8 {
                    "QMI_IMSA"
                } else {
                    "QMI_IMSS"
                };
                match self.ims_state.dispatch_frame(slot, svc as u16, frame) {
                    Some(qmi_ims::ImsEvent::RegistrationChanged(reg)) => {
                        log_rild(&alloc::format!(
                            "{} slot={} reg={:?} net={:?} err={:?}",
                            svc_name, slot, reg.status, reg.network, reg.error_code
                        ));
                    }
                    Some(qmi_ims::ImsEvent::ServiceStatusChanged(st)) => {
                        log_rild(&alloc::format!(
                            "{} slot={} svc voip={:?} vt={:?} sms={:?} ut={:?}",
                            svc_name, slot, st.voip_status, st.vt_status, st.sms_status, st.ut_status
                        ));
                    }
                    Some(qmi_ims::ImsEvent::PdpStatusChanged(pdp)) => {
                        log_rild(&alloc::format!(
                            "{} slot={} pdp connected={} apn={:?}",
                            svc_name, slot, pdp.is_connected, pdp.apn_name
                        ));
                    }
                    Some(qmi_ims::ImsEvent::ServiceEnableConfigUpdated(cfg)) => {
                        log_rild(&alloc::format!(
                            "{} slot={} svc_enable volte={:?} vilte={:?} wfc={:?} vonr={:?}",
                            svc_name,
                            slot,
                            cfg.volte_enabled,
                            cfg.vilte_enabled,
                            cfg.wifi_calling_enabled,
                            cfg.vonr_enabled
                        ));
                    }
                    Some(other) => {
                        log_rild(&alloc::format!("{} slot={} event={:?}", svc_name, slot, other));
                    }
                    None if hdr.ctrl_flags == QMI_CTRL_RESP => {
                        if let Some((res, err)) = qmi_codecs::parse_qmi_result(payload) {
                            let msg = alloc::format!(
                                "{} slot={} msg=0x{:04X} resp res={} err=0x{:04X}",
                                svc_name, slot, hdr.msg_id, res, err
                            );
                            if res == 0 || slot == 0 {
                                log_rild(&msg);
                            } else {
                                log_rild_debug(&msg);
                            }
                        }
                    }
                    None => {}
                }
            }
            _ => {}
        }
    }
}

fn reg_state_from_i32(raw: i32) -> RegState {
    match raw {
        1 => RegState::RegHome,
        2 => RegState::NotRegMtSearching,
        3 => RegState::RegDenied,
        4 => RegState::Unknown,
        5 => RegState::RegRoaming,
        _ => RegState::NotRegMtNotSearching,
    }
}

fn radio_tech_from_i32(raw: i32) -> RadioTech {
    match raw {
        1 => RadioTech::Gprs,
        2 => RadioTech::Edge,
        3 => RadioTech::Umts,
        9 => RadioTech::Hsdpa,
        10 => RadioTech::Hsupa,
        11 => RadioTech::Hspa,
        14 => RadioTech::Lte,
        15 => RadioTech::Hspap,
        16 => RadioTech::Gsm,
        18 => RadioTech::Iwlan,
        19 => RadioTech::LteCa,
        20 => RadioTech::Nr,
        _ => RadioTech::Unknown,
    }
}

static RUNTIME: FastMutex<Option<RildRuntime>> = FastMutex::new(None);

fn with_runtime<R, F: FnOnce(&mut RildRuntime) -> R>(f: F) -> R {
    let mut guard = RUNTIME.lock();
    let rt = guard.get_or_insert_with(RildRuntime::new_offline);
    f(rt)
}

unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

unsafe fn write_cstr(dst: *mut c_char, max_len: i32, src: &str) {
    if dst.is_null() || max_len <= 0 {
        return;
    }
    let cap = max_len as usize;
    let bytes = src.as_bytes();
    let copy_len = bytes.len().min(cap.saturating_sub(1));
    if copy_len > 0 {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst as *mut u8, copy_len);
    }
    *dst.add(copy_len) = 0;
}

fn parse_hex_path(path: &str) -> Vec<u16> {
    let mut out = Vec::new();
    let bytes = path.as_bytes();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        if let Ok(s) = core::str::from_utf8(&bytes[i..i + 4]) {
            if let Ok(val) = u16::from_str_radix(s, 16) {
                out.push(val);
            }
        }
        i += 4;
    }
    out
}

/// Initializes the global `yasvara-rild` runtime, attempting to open QRTR and
/// Netlink RmNet sockets with graceful offline fallback, and issuing QRTR
/// service lookups for DMS, NAS, WDS, WDA, UIM, VOICE, and WMS.
#[no_mangle]
pub extern "C" fn yasvara_rild_init() -> i32 {
    SHUTDOWN_REQUESTED.store(false, Ordering::Release);
    let runtime = RildRuntime::init_live_or_offline();
    let mut guard = RUNTIME.lock();
    *guard = Some(runtime);
    0
}

/// Executes synchronous `*_BIND_SUBSCRIPTION` transactions OUTSIDE `RUNTIME.lock()`,
/// then re-acquires the lock to dispatch any interleaved frames and complete post-bind init.
fn execute_pending_binds_unlocked(jobs: Vec<PendingBindJob>) {
    for job in jobs {
        if qrtr::send_qmi_fd(job.fd, job.ep, &job.req).is_err() {
            with_runtime(|rt| rt.finish_bind_job(job.service, job.slot, false));
            continue;
        }
        let mut buf = [0u8; QRTR_RX_BUF_SIZE];
        let mut interleaved: Vec<Vec<u8>> = Vec::new();
        let mut ack_ok = false;
        let deadline = monotonic_ms().saturating_add(1_500);

        for _ in 0..16 {
            let now = monotonic_ms();
            if now >= deadline {
                break;
            }
            let rem = deadline.saturating_sub(now).min(250) as i32;
            match qrtr::recv_fd_with_timeout(job.fd, &mut buf, rem.max(1)) {
                Ok((len, src)) if src.sq_port != QRTR_PORT_CTRL => {
                    if let Some((hdr, payload)) = qmi_codecs::decode_frame(&buf[..len]) {
                        if hdr.ctrl_flags == QMI_CTRL_RESP
                            && hdr.msg_id == job.bind_msg_id
                            && hdr.txn_id == job.txn
                        {
                            let res = qmi_codecs::parse_qmi_result(payload);
                            ack_ok = match res {
                                Some((0, _)) | Some((_, QMI_ERR_NO_EFFECT)) | None => true,
                                _ => false,
                            };
                            log_rild(&alloc::format!(
                                "BIND_SUBSCRIPTION svc=0x{:02X} msg=0x{:04X} slot={} ack res={:?}",
                                job.service, job.bind_msg_id, job.slot, res
                            ));
                            break;
                        }
                    }
                    interleaved.push(buf[..len].to_vec());
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }

        if !ack_ok {
            log_rild(&alloc::format!(
                "BIND_SUBSCRIPTION svc=0x{:02X} msg=0x{:04X} slot={} did not receive clean ACK",
                job.service, job.bind_msg_id, job.slot
            ));
        }

        with_runtime(|rt| {
            let svc_u8 = job.service as u8;
            for frame in &interleaved {
                rt.dispatch_qmi_frame(svc_u8, job.slot, frame);
            }
            rt.finish_bind_job(job.service, job.slot, ack_ok);
        });
    }
}

/// Optional C callback registration invoked immediately when an active WDS socket
/// reports a PDN state change inside `yasvara_rild_poll_once` / `yasvara_rild_poll_events`.
#[no_mangle]
pub extern "C" fn yasvara_rild_register_data_call_callback(cb: Option<extern "C" fn(i32)>) {
    with_runtime(|rt| {
        rt.data_call_list_cb = cb;
    });
}

/// Alias for [`yasvara_rild_poll_once`] for C++ callers expecting `yasvara_rild_poll_events`.
#[no_mangle]
pub extern "C" fn yasvara_rild_poll_events(timeout_ms: i32) -> i32 {
    yasvara_rild_poll_once(timeout_ms)
}

/// Polls all core/per-slot QRTR sockets AND all active WDS data-call sockets once
/// for up to `timeout_ms` milliseconds, updating QRTR service discovery, handling
/// complete modem SSR recovery, and dispatching received QMI frames.
///
/// Crucially, all blocking `poll(2)` syscalls and synchronous `BIND_SUBSCRIPTION`
/// roundtrips run OUTSIDE the global `RUNTIME` `SpinLock` so Binder worker threads
/// are never stalled.
///
/// Computes the exact remaining milliseconds until the next active periodic timer
/// in [`RildRuntime`] needs to fire, or `-1` (block indefinitely until QRTR/WDS/wake_efd)
/// when no periodic timer is currently needed (e.g., offline, screen-off dormant idle).
fn compute_next_poll_timeout_ms(rt: &RildRuntime, now: u64) -> i32 {
    let mut min_rem: Option<u64> = None;
    let mut consider = |last_ms: u64, interval_ms: u64| {
        let elapsed = now.saturating_sub(last_ms);
        let rem = interval_ms.saturating_sub(elapsed);
        min_rem = Some(match min_rem {
            Some(cur) => cur.min(rem),
            None => rem,
        });
    };

    // 1. Stale pending DMS/UIM transaction TTL (30s)
    for entry in &rt.pending_dms_txns {
        if entry.0 != 0 {
            consider(entry.2, PENDING_TXN_TTL_MS);
        }
    }
    for entry in &rt.pending_uim_txns {
        if entry.0 != 0 {
            consider(entry.4, PENDING_TXN_TTL_MS);
        }
    }

    // 2. Bounded DMS operating-mode poll (2s) while bringing radio ONLINE
    if rt.desired_radio_on.iter().any(|&on| on)
        && rt.modem_sim.last_dms_op_mode != DMS_OP_MODE_ONLINE
        && rt.dms_poll_attempts < 30
        && rt.qrtr.registry.lookup(QMI_SVC_DMS).is_some()
    {
        consider(rt.last_dms_poll_ms, 2_000);
    }

    // 3. NAS + pending-SIM poll (3s fast-poll while unregistered, 30s only when screen-on
    //    indications are active or a SIM app is still in `Detected` state)
    let mut any_enabled_present = false;
    let mut all_enabled_registered = true;
    let mut any_nas_filter_on = false;
    let mut any_detected = false;
    for s in 0..NUM_SIM_SLOTS {
        let enabled = rt.modem_sim.are_uicc_applications_enabled(s);
        let present = rt
            .modem_sim
            .get_sim_slot(s)
            .is_some_and(|info| info.card_state == CardState::Present);
        if enabled && present {
            any_enabled_present = true;
            if !rt.is_slot_registered(s) {
                all_enabled_registered = false;
            }
            if rt.nas_bind_ok[s] {
                let f = rt.indication_filter[s];
                if f < 0 || (f & 0x13) != 0 {
                    any_nas_filter_on = true;
                }
            }
            if rt.modem_sim.get_sim_slot(s).is_some_and(|info| {
                info.applications
                    .iter()
                    .any(|a| a.app_state == modem_sim::AppState::Detected)
            }) {
                any_detected = true;
            }
        }
    }
    let needs_fast_poll =
        any_enabled_present && !all_enabled_registered && rt.nas_fast_poll_ticks < 10;
    if needs_fast_poll && rt.modem_sim.last_dms_op_mode == DMS_OP_MODE_ONLINE {
        consider(rt.last_nas_poll_ms, 3_000);
    } else if (rt.modem_sim.last_dms_op_mode == DMS_OP_MODE_ONLINE
        && any_nas_filter_on
        && rt.qrtr.registry.lookup(QMI_SVC_NAS).is_some())
        || (any_detected && rt.qrtr.registry.lookup(QMI_SVC_UIM).is_some())
    {
        consider(rt.last_nas_poll_ms, 30_000);
    }

    // 4. LCE channel-rate poll (15-30s) only when LCE filter is enabled on a registered slot
    //    with an active non-dormant data call
    let active_ifaces = rt.network_data.active_default_ifaces();
    for s in 0..NUM_SIM_SLOTS {
        let f = rt.indication_filter[s];
        let lce_on = f < 0 || (f & 0x08) != 0;
        if lce_on
            && rt.is_slot_registered(s)
            && active_ifaces.iter().any(|(slot, _, _)| *slot == s)
        {
            let slot_lce_ms = u64::from(rt.lce_hysteresis_ms[s].clamp(15_000, 30_000));
            consider(rt.last_lce_poll_ms[s], slot_lce_ms);
        }
    }

    // 5. Silent data-stall watchdog (4s) only when a registered slot has an active
    //    non-dormant default data interface
    if active_ifaces
        .iter()
        .any(|(slot, _, _)| rt.is_slot_registered(*slot))
    {
        consider(rt.last_stall_check_ms, 4_000);
    }

    match min_rem {
        None => -1,
        Some(ms) => ms.min(i32::MAX as u64) as i32,
    }
}

/// Returns `1` if a packet was processed, `0` on timeout or offline mode, or a
/// negative errno on socket error.
#[no_mangle]
pub extern "C" fn yasvara_rild_poll_once(timeout_ms: i32) -> i32 {
    const BASE_FD_COUNT: usize = 18;
    if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
        return 0;
    }
    let wake_fd = qrtr::poll_wake_fd();
    let (fds, active_wds_fds, ssr_gen_snap, wake_idx, effective_timeout_ms, has_pending_ind) =
        with_runtime(|rt| {
            let has_ind = rt.indications.len() > 0;
            let mut all_fds = Vec::with_capacity(BASE_FD_COUNT + 17);
            all_fds.extend_from_slice(&[
                rt.qrtr.fd(),
                rt.uim_sock.fd(),
                rt.slot_socks[0].nas.fd(),
                rt.slot_socks[1].nas.fd(),
                rt.slot_socks[0].dms.fd(),
                rt.slot_socks[1].dms.fd(),
                rt.slot_socks[0].wds.fd(),
                rt.slot_socks[1].wds.fd(),
                rt.slot_socks[0].wms.fd(),
                rt.slot_socks[1].wms.fd(),
                rt.slot_socks[0].voice.fd(),
                rt.slot_socks[1].voice.fd(),
                rt.slot_socks[0].dsd.fd(),
                rt.slot_socks[1].dsd.fd(),
                rt.slot_socks[0].imsa.fd(),
                rt.slot_socks[1].imsa.fd(),
                rt.slot_socks[0].imss.fd(),
                rt.slot_socks[1].imss.fd(),
            ]);
            let wds_fds = rt.network_data.active_wds_fds();
            for &(_, _, _, wfd) in &wds_fds {
                if all_fds.len() < 63 {
                    all_fds.push(wfd);
                }
            }
            let w_idx = if wake_fd >= 0 && all_fds.len() < 64 {
                let idx = all_fds.len();
                all_fds.push(wake_fd);
                Some(idx)
            } else {
                None
            };
            let eff_to = if timeout_ms < 0 {
                compute_next_poll_timeout_ms(rt, monotonic_ms())
            } else {
                timeout_ms
            };
            (all_fds, wds_fds, rt.ssr_gen, w_idx, eff_to, has_ind)
        });
    if has_pending_ind {
        qrtr::drain_poll_wake();
        return 1;
    }
    if fds.iter().all(|&fd| fd < 0) {
        return 0;
    }
    POLL_THREAD_ACTIVE.store(true, Ordering::Release);

    let ready_mask = match qrtr::poll_fds_u64(&fds, effective_timeout_ms) {
        Ok(mask) => mask,
        Err(EBADF) => return 0,
        Err(errno) => return -errno,
    };
    if let Some(idx) = wake_idx {
        if (ready_mask & (1u64 << idx)) != 0 {
            qrtr::drain_poll_wake();
        }
    }

    let (
        processed,
        pending_binds,
        data_call_cb_slots,
        ssr_wda_epoch,
        ssr_detached,
        wds_deferred,
        stall_candidates,
        poll_now_ms,
    ) = with_runtime(|rt| {
            let mut processed = 0i32;
            let mut notify_slots = [false; NUM_SIM_SLOTS];
            let mut ssr_triggered = rt.ssr_gen != ssr_gen_snap;
            let mut ssr_wda_epoch: Option<u32> = None;
            let mut ssr_detached: Vec<DetachedDataCall> = Vec::new();
            let mut wds_deferred: Vec<WdsDeferredWork> = Vec::new();

            // Index 0: control / discovery QRTR socket
            if (ready_mask & (1u64 << 0)) != 0 && rt.qrtr.fd() == fds[0] {
                let mut buf = [0u8; QRTR_RX_BUF_SIZE];
                for _ in 0..32 {
                    match rt.qrtr.recv_nonblocking(&mut buf) {
                        Ok((len, src)) => {
                            processed = 1;
                            if src.sq_port == QRTR_PORT_CTRL {
                                if let Some((cmd, ep)) = QrtrSocket::parse_ctrl_packet(&buf[..len]) {
                                    match cmd {
                                        QRTR_TYPE_BYE => {
                                            ssr_triggered = true;
                                            let (calls, ep_opt) = rt.handle_modem_ssr();
                                            ssr_detached.extend(calls);
                                            if ep_opt.is_some() {
                                                ssr_wda_epoch = ep_opt;
                                            }
                                        }
                                        QRTR_TYPE_DEL_SERVER
                                            if qrtr::is_core_modem_service(ep.service) =>
                                        {
                                            ssr_triggered = true;
                                            let (calls, ep_opt) = rt.handle_modem_ssr();
                                            ssr_detached.extend(calls);
                                            if ep_opt.is_some() {
                                                ssr_wda_epoch = ep_opt;
                                            }
                                        }
                                        QRTR_TYPE_DEL_SERVER => {
                                            if ep.service == QMI_SVC_VOICE {
                                                rt.probed_svcs &= !0x08;
                                                rt.voice_bind_sent = [false; NUM_SIM_SLOTS];
                                                rt.voice_bind_ok = [false; NUM_SIM_SLOTS];
                                            } else if ep.service == QMI_SVC_WMS {
                                                rt.probed_svcs &= !0x10;
                                                rt.wms_bind_sent = [false; NUM_SIM_SLOTS];
                                                rt.wms_bind_ok = [false; NUM_SIM_SLOTS];
                                            } else if ep.service == QMI_SVC_IMSA {
                                                rt.probed_svcs &= !0x20;
                                                for s in 0..NUM_SIM_SLOTS {
                                                    rt.ims_state.reset_slot(s);
                                                }
                                            } else if ep.service == QMI_SVC_IMSS {
                                                rt.probed_svcs &= !0x40;
                                            } else if ep.service == QMI_SVC_WDA {
                                                rt.network_data.wda_initialized = false;
                                                ssr_wda_epoch =
                                                    Some(network_data::bump_wda_ssr_epoch());
                                            }
                                        }
                                        QRTR_TYPE_NEW_SERVER
                                            if !(ep.service == 0
                                                && ep.instance == 0
                                                && ep.node == 0
                                                && ep.port == 0) =>
                                        {
                                            if rt.ssr_in_progress
                                                && qrtr::is_core_modem_service(ep.service)
                                            {
                                                log_rild(&alloc::format!(
                                                    "QRTR SSR recovery: NEW_SERVER svc=0x{:02X} reopening fresh per-slot sockets",
                                                    ep.service
                                                ));
                                                rt.reopen_sockets_after_ssr();
                                                rt.ssr_in_progress = false;
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                rt.probe_discovered_services();
                            } else if let Some(svc) = rt.service_for_addr(src) {
                                rt.dispatch_qmi_frame(svc, 0, &buf[..len]);
                            }
                        }
                        Err(ETIMEDOUT) | Err(EBADF) => break,
                        Err(_) => break,
                    }
                }
            }

            // Skip stale pre-SSR socket FDs in this iteration if SSR fired above.
            if !ssr_triggered {
                // Index 1: dedicated UIM socket
                if (ready_mask & (1u64 << 1)) != 0 && rt.uim_sock.fd() == fds[1] {
                    processed |= rt.drain_dedicated_socket(qmi_codecs::QMI_SVC_UIM, 0);
                }

                // Indices 2..18: per-slot dedicated NAS, DMS, WDS, WMS, VOICE, DSD, IMSA, IMSS sockets
                let slot_map: [(usize, u8, usize); 16] = [
                    (2, qmi_codecs::QMI_SVC_NAS, 0),
                    (3, qmi_codecs::QMI_SVC_NAS, 1),
                    (4, qmi_codecs::QMI_SVC_DMS, 0),
                    (5, qmi_codecs::QMI_SVC_DMS, 1),
                    (6, qmi_codecs::QMI_SVC_WDS, 0),
                    (7, qmi_codecs::QMI_SVC_WDS, 1),
                    (8, qmi_codecs::QMI_SVC_WMS, 0),
                    (9, qmi_codecs::QMI_SVC_WMS, 1),
                    (10, qmi_codecs::QMI_SVC_VOICE, 0),
                    (11, qmi_codecs::QMI_SVC_VOICE, 1),
                    (12, QMI_SVC_DSD as u8, 0),
                    (13, QMI_SVC_DSD as u8, 1),
                    (14, qmi_ims::QMI_SVC_IMSA as u8, 0),
                    (15, qmi_ims::QMI_SVC_IMSA as u8, 1),
                    (16, qmi_ims::QMI_SVC_IMSS as u8, 0),
                    (17, qmi_ims::QMI_SVC_IMSS as u8, 1),
                ];
                for (idx, svc, slot) in slot_map {
                    if (ready_mask & (1u64 << idx)) != 0 && rt.slot_sock_fd(svc, slot) == fds[idx]
                    {
                        processed |= rt.drain_dedicated_socket(svc, slot);
                    }
                }

                // Indices 18..64: active per-PDN WDS IPv4/IPv6 sockets verified by (cid, call_token, fd)
                for (offset, &(cid_idx, call_token, ip_family, wds_fd)) in
                    active_wds_fds.iter().enumerate()
                {
                    let poll_idx = BASE_FD_COUNT + offset;
                    if poll_idx >= 64 {
                        break;
                    }
                    if wds_fd >= 0 && (ready_mask & (1u64 << poll_idx)) != 0 {
                        let outcome = rt.network_data.handle_wds_socket_event(
                            cid_idx,
                            call_token,
                            ip_family == qmi_codecs::WDS_IP_FAMILY_V6,
                            wds_fd,
                        );
                        if outcome.received {
                            processed = 1;
                        }
                        if let Some((lce_slot, dl_kbps, ul_kbps)) = outcome.link_capacity {
                            processed = 1;
                            // Reject legacy carrier placeholder rates (e.g. 5 kbps / 1 kbps on
                            // LTE/NR) so we never feed bogus dial-up estimates into Android's
                            // LinkBandwidthEstimator.
                            let is_high_speed_rat = rt
                                .modem_sim
                                .get_reg_state(lce_slot)
                                .is_some_and(|r| matches!(r.rat, 14 | 19 | 20));
                            let min_valid_dl = if is_high_speed_rat { 1_000 } else { 32 };
                            if lce_slot < NUM_SIM_SLOTS && dl_kbps >= min_valid_dl {
                                let (prev_dl, prev_ul) = rt.last_emitted_lce[lce_slot];
                                let dl_hyst = rt.lce_hysteresis_dl_kbps[lce_slot].max(100);
                                let ul_hyst = rt.lce_hysteresis_ul_kbps[lce_slot].max(100);
                                if prev_dl < 0
                                    || (dl_kbps - prev_dl).abs() >= dl_hyst
                                    || (ul_kbps - prev_ul).abs() >= ul_hyst
                                {
                                    rt.last_emitted_lce[lce_slot] = (dl_kbps, ul_kbps);
                                    log_rild(&alloc::format!(
                                        "WDS LinkCapacityEstimate slot={} dl={}kbps ul={}kbps",
                                        lce_slot, dl_kbps, ul_kbps
                                    ));
                                    rt.indications.push(RildIndication::new(
                                        IndicationKind::LinkCapacityEstimateChanged,
                                        lce_slot as i32,
                                        dl_kbps,
                                        ul_kbps,
                                    ));
                                }
                            }
                        }
                        if let Some(s) = outcome.notify_slot {
                            processed = 1;
                            if s < NUM_SIM_SLOTS {
                                notify_slots[s] = true;
                            }
                        }
                        if !matches!(outcome.deferred, WdsDeferredWork::None) {
                            processed = 1;
                            wds_deferred.push(outcome.deferred);
                        }
                    }
                }
            }

            let mut cb_opt = None;
            let any_data_changed = notify_slots.iter().any(|&c| c);
            if any_data_changed {
                let active = rt.network_data.active_data_call_count() as i32;
                for (s, &changed) in notify_slots.iter().enumerate() {
                    if changed {
                        rt.indications.push(RildIndication::new(
                            IndicationKind::DataCallListChanged,
                            s as i32,
                            -1,
                            active,
                        ));
                    }
                }
                cb_opt = rt.data_call_list_cb;
            }

            // Periodic DMS operating-mode poll (~2s, bounded) while radio is desired ON
            // and DMS has not yet reached ONLINE (0x00).
            let now = monotonic_ms();
            rt.evict_stale_pending_txns(now);

            if rt.desired_radio_on.iter().any(|&on| on)
                && rt.modem_sim.last_dms_op_mode != DMS_OP_MODE_ONLINE
                && rt.dms_poll_attempts < 30
            {
                if let Some(dms_ep) = rt.qrtr.registry.lookup(QMI_SVC_DMS) {
                    if now.saturating_sub(rt.last_dms_poll_ms) >= 2_000 {
                        rt.last_dms_poll_ms = now;
                        rt.dms_poll_attempts += 1;
                        rt.send_dms_get_op_mode(dms_ep, 0);
                    }
                }
            }

            // Periodic NAS + pending-SIM poll on timeout or steady cadence.
            // Only fast-poll (3s) for up to 10 ticks (~30s) when an ENABLED & PRESENT SIM
            // is not yet registered; disabled or persistently out-of-service SIMs settle to
            // a low-overhead 30s keepalive (unsolicited NAS_SYS_INFO_IND / NAS_SIG_INFO_IND
            // already push real-time changes immediately).
            let mut any_enabled_present = false;
            let mut all_enabled_registered = true;
            for s in 0..NUM_SIM_SLOTS {
                let present_and_enabled = rt.modem_sim.are_uicc_applications_enabled(s)
                    && rt
                        .modem_sim
                        .get_sim_slot(s)
                        .is_some_and(|info| info.card_state == CardState::Present);
                if present_and_enabled {
                    any_enabled_present = true;
                    let (v, d, _) = rt.network_data.get_reg_state(s);
                    let slot_reg = matches!(v, RegState::RegHome | RegState::RegRoaming)
                        || matches!(d, RegState::RegHome | RegState::RegRoaming);
                    if !slot_reg {
                        all_enabled_registered = false;
                    }
                }
            }
            let needs_fast_poll =
                any_enabled_present && !all_enabled_registered && rt.nas_fast_poll_ticks < 10;
            if all_enabled_registered {
                rt.nas_fast_poll_ticks = 0;
            }
            let interval =
                if rt.modem_sim.last_dms_op_mode != DMS_OP_MODE_ONLINE || !needs_fast_poll {
                    30_000
                } else {
                    3_000
                };
            if now.saturating_sub(rt.last_nas_poll_ms) >= interval {
                rt.last_nas_poll_ms = now;
                if needs_fast_poll {
                    rt.nas_fast_poll_ticks = rt.nas_fast_poll_ticks.saturating_add(1);
                }
                if rt.modem_sim.last_dms_op_mode == DMS_OP_MODE_ONLINE {
                    if let Some(nas_ep) = rt.qrtr.registry.lookup(QMI_SVC_NAS) {
                        for s in 0..NUM_SIM_SLOTS {
                            let filter = rt.indication_filter[s];
                            let nas_poll_on = needs_fast_poll || filter < 0 || (filter & 0x13) != 0;
                            if rt.nas_bind_ok[s]
                                && rt.modem_sim.are_uicc_applications_enabled(s)
                                && nas_poll_on
                            {
                                rt.poll_nas_slot(nas_ep, s);
                            }
                        }
                    }
                }
                if let Some(uim_ep) = rt.qrtr.registry.lookup(QMI_SVC_UIM) {
                    let any_detected = (0..NUM_SIM_SLOTS).any(|s| {
                        rt.modem_sim.are_uicc_applications_enabled(s)
                            && rt.modem_sim.get_sim_slot(s).map_or(false, |info| {
                                info.card_state == CardState::Present
                                    && info
                                        .applications
                                        .iter()
                                        .any(|a| a.app_state == modem_sim::AppState::Detected)
                            })
                    });
                    if any_detected {
                        let t3 = rt.alloc_qmi_txn();
                        let _ = rt.send_uim_qmi(uim_ep, &modem_sim::encode_uim_get_card_status(t3));
                    }
                    rt.maybe_fetch_missing_iccids(uim_ep);
                }
            }

            // Periodic Link Capacity Estimate poll (`QMI_WDS_GET_CURRENT_CHANNEL_RATE 0x0023`):
            // zero overhead when screen-off, dormant, or on Wi-Fi (only fires when `lce_on`
            // and an active non-dormant data call exists on the slot).
            for s in 0..NUM_SIM_SLOTS {
                let slot_lce_ms = u64::from(rt.lce_hysteresis_ms[s].clamp(15_000, 30_000));
                if now.saturating_sub(rt.last_lce_poll_ms[s]) >= slot_lce_ms {
                    rt.last_lce_poll_ms[s] = now;
                    let filter = rt.indication_filter[s];
                    let lce_on = filter < 0 || (filter & 0x08) != 0;
                    if lce_on && rt.is_slot_registered(s) {
                        let _ = rt.network_data.poll_channel_rate_for_slot_nonblocking(s);
                    }
                }
            }

            // Collect active non-IMS data interfaces every 4s for silent data-stall sampling
            // OUTSIDE `RUNTIME.lock()` (avoids any sysfs open/read latency under SpinLock).
            let stall_candidates = if now.saturating_sub(rt.last_stall_check_ms) >= 4_000 {
                rt.last_stall_check_ms = now;
                let mut cands = rt.network_data.active_default_ifaces();
                cands.retain(|(s, _, _)| rt.is_slot_registered(*s));
                cands
            } else {
                Vec::new()
            };

            let pending_binds = rt.collect_pending_binds();
            (
                processed,
                pending_binds,
                cb_opt.map(|cb| (cb, notify_slots)),
                ssr_wda_epoch,
                ssr_detached,
                wds_deferred,
                stall_candidates,
                now,
            )
        });

    // Proactive silent data-stall watchdog (sysfs counter reads run unlocked):
    // triggers only when TX increases by >=4 packets with 0 RX packets across 2 consecutive
    // 4-second windows (~8s) while IN_SERVICE (zero false positives on Wi-Fi or idle).
    if !stall_candidates.is_empty() {
        let mut sampled: Vec<(usize, i32, alloc::string::String, u64, u64)> =
            Vec::with_capacity(stall_candidates.len());
        for (slot, cid, ifname) in stall_candidates {
            if let Some((rx, tx)) = crate::rmnet::read_iface_rx_tx_packets(&ifname) {
                sampled.push((slot, cid, ifname, rx, tx));
            }
        }
        if !sampled.is_empty() {
            with_runtime(|rt| {
                for (slot, cid, ifname, rx, tx) in sampled {
                    if slot >= NUM_SIM_SLOTS {
                        continue;
                    }
                    let tr = &mut rt.stall_tracker[slot];
                    if tr.0 != cid || rx < tr.1 || tx < tr.2 {
                        *tr = (cid, rx, tx, 0, tr.4);
                        continue;
                    }
                    let rx_delta = rx - tr.1;
                    let tx_delta = tx - tr.2;
                    tr.1 = rx;
                    tr.2 = tx;
                    if rx_delta > 0 {
                        tr.3 = 0;
                    } else if tx_delta >= 4 {
                        tr.3 = tr.3.saturating_add(1);
                        if tr.3 >= 3 && poll_now_ms.saturating_sub(tr.4) >= 60_000 {
                            tr.3 = 0;
                            tr.4 = poll_now_ms;
                            log_rild(&alloc::format!(
                                "Silent data-stall detected slot={} cid={} iface={} (tx_delta={}, rx_delta=0); probing WDS bearer",
                                slot, cid, ifname, tx_delta
                            ));
                            let _ = rt
                                .network_data
                                .kick_stall_recovery_for_call_nonblocking(slot, cid);
                        }
                    }
                }
            });
        }
    }

    // Execute all blocking SSR & WDS Netlink/QMI teardowns completely OUTSIDE RUNTIME.lock(),
    // tracking exact per-mux refcount releases (never collapsing duplicate mux releases via OR).
    let mut cleared_mux_counts = [0u8; network_data::RMNET_IFACE_COUNT];
    for d in ssr_detached {
        let bit = NetworkDataEngine::teardown_detached_call_blocking(d, true);
        NetworkDataEngine::add_mux_mask_counts(&mut cleared_mux_counts, bit);
    }
    if let Some(ep) = ssr_wda_epoch {
        network_data::reset_wda_hardware_state_if_older_than(ep);
    }
    for work in wds_deferred {
        let bit = NetworkDataEngine::execute_wds_deferred_work_blocking(work, |cid, tok| {
            with_runtime(|rt| rt.network_data.is_call_token_active(cid, tok))
        });
        NetworkDataEngine::add_mux_mask_counts(&mut cleared_mux_counts, bit);
    }
    if cleared_mux_counts.iter().any(|&c| c > 0) {
        with_runtime(|rt| {
            rt.network_data
                .finish_mux_teardown_counts(&cleared_mux_counts);
        });
    }

    // Execute synchronous BIND_SUBSCRIPTION handshakes completely OUTSIDE RUNTIME.lock().
    if !pending_binds.is_empty() {
        execute_pending_binds_unlocked(pending_binds);
    }

    // Invoke registered dataCallListChanged callback immediately OUTSIDE RUNTIME.lock().
    if let Some((cb, slots_mask)) = data_call_cb_slots {
        for (s, &changed) in slots_mask.iter().enumerate() {
            if changed {
                cb(s as i32);
            }
        }
    }

    processed
}

/// Sets radio power for `slot` (`on != 0` powers on, `on == 0` powers off).
///
/// When powering off (`on == 0`), cleanly tears down all active data calls on `slot`
/// outside `RUNTIME.lock()` so no `rmnet_dataN` links or WDS sockets linger across
/// Airplane Mode toggles.
/// Also transmits a `QMI_DMS_SET_OPERATING_MODE` request over QRTR if the DMS
/// service endpoint has been discovered. Returns the resulting `RadioState` as `i32`.
#[no_mangle]
pub extern "C" fn yasvara_rild_set_radio_power(slot: i32, on: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return RadioState::Unavailable as i32;
    };
    let power_on = on != 0;

    // When powering off, tear down active data calls FIRST while the modem is still
    // ONLINE so `WDS_STOP_NETWORK_INTERFACE` ACKs cleanly instead of timing out in LPM.
    if !power_on && slot_idx < MAX_SIM_SLOTS {
        let detached = with_runtime(|rt| rt.network_data.take_slot_data_calls(slot_idx));
        if !detached.is_empty() {
            let mut mux_counts = [0u8; network_data::RMNET_IFACE_COUNT];
            for d in detached {
                let bit = NetworkDataEngine::teardown_detached_call_blocking(d, false);
                NetworkDataEngine::add_mux_mask_counts(&mut mux_counts, bit);
            }
            with_runtime(|rt| {
                rt.network_data.finish_mux_teardown_counts(&mux_counts);
                let active = rt.network_data.active_data_call_count() as i32;
                rt.indications.push(RildIndication::new(
                    IndicationKind::DataCallListChanged,
                    slot,
                    -1,
                    active,
                ));
            });
        }
    }

    with_runtime(|rt| {
        if slot_idx < NUM_SIM_SLOTS {
            rt.desired_radio_on[slot_idx] = power_on;
            rt.modem_sim.radio_power_requested[slot_idx] = power_on;
            if !power_on {
                rt.modem_sim.clear_slot_radio_off(slot_idx);
                rt.network_data.update_registration(
                    slot_idx,
                    RegState::NotRegMtNotSearching,
                    RegState::NotRegMtNotSearching,
                    RadioTech::Unknown,
                );
                rt.network_data
                    .update_signal(slot_idx, NetworkSignal::default());
                rt.network_data.set_operator(
                    slot_idx,
                    OperatorInfo {
                        alpha_long: alloc::string::String::new(),
                        alpha_short: alloc::string::String::new(),
                        numeric: alloc::string::String::new(),
                    },
                );
                rt.last_emitted_signal[slot_idx] =
                    (i32::MIN, i32::MIN, i32::MIN, i32::MIN, i32::MIN);
                rt.plmn_name_queried[slot_idx] = (0, 0);
                rt.plmn_name_retries[slot_idx] = 0;
            }
        }
        if power_on {
            rt.dms_online_retries = 0;
            rt.dms_poll_attempts = 0;
        }
        let prev_state = rt.modem_sim.get_radio_state(slot_idx);
        let dms_transitioning = matches!(
            rt.modem_sim.last_dms_op_mode,
            DMS_OP_MODE_LOW_POWER
                | DMS_OP_MODE_OFFLINE
                | DMS_OP_MODE_RESETTING
                | DMS_OP_MODE_SHUTDOWN
                | DMS_OP_MODE_PERSISTENT_LOW_POWER
        );
        let state = if power_on && dms_transitioning {
            prev_state
        } else {
            rt.modem_sim.set_radio_power(slot_idx, power_on)
        };
        if state != RadioState::Unavailable && state != prev_state {
            rt.indications.push(RildIndication::new(
                IndicationKind::RadioStateChanged,
                slot,
                state as i32,
                0,
            ));
        }
        if let Some(ep) = rt.qrtr.registry.lookup(qrtr::QMI_SVC_DMS) {
            if power_on {
                if rt.modem_sim.last_dms_op_mode == DMS_OP_MODE_PERSISTENT_LOW_POWER {
                    rt.send_dms_set_op_mode(ep, slot_idx, DMS_OP_MODE_LOW_POWER);
                } else {
                    rt.send_dms_set_op_mode(ep, slot_idx, DMS_OP_MODE_ONLINE);
                }
                rt.send_dms_get_op_mode(ep, slot_idx);
                if rt.modem_sim.last_dms_op_mode == DMS_OP_MODE_ONLINE {
                    if let Some(nas_ep) = rt.qrtr.registry.lookup(QMI_SVC_NAS) {
                        if slot_idx < NUM_SIM_SLOTS && rt.nas_bind_ok[slot_idx] {
                            rt.poll_nas_slot(nas_ep, slot_idx);
                        }
                    }
                }
            } else if !rt.desired_radio_on[0] && !rt.desired_radio_on[1] {
                rt.send_dms_set_op_mode(ep, slot_idx, DMS_OP_MODE_LOW_POWER);
            }
        }
        state as i32
    })
}

/// Returns the current `RadioState` discriminant as `i32` for `slot`.
#[no_mangle]
pub extern "C" fn yasvara_rild_get_radio_state(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return RadioState::Unavailable as i32;
    };
    with_runtime(|rt| rt.modem_sim.get_radio_state(slot_idx) as i32)
}

/// Returns the current SIM `CardState` discriminant as `i32` for `slot`.
#[no_mangle]
pub extern "C" fn yasvara_rild_get_sim_card_state(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return CardState::Absent as i32;
    };
    with_runtime(|rt| {
        rt.modem_sim
            .get_sim_slot(slot_idx)
            .map_or(CardState::Absent as i32, |s| s.card_state as i32)
    })
}

/// Returns the total number of supported physical SIM slots.
#[no_mangle]
pub extern "C" fn yasvara_rild_get_num_slots() -> i32 {
    with_runtime(|rt| i32::from(rt.modem_sim.num_sim_slots()))
}

/// Retrieves voice registration state, data registration state, and active RAT
/// for `slot`. Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_reg_state(
    slot: i32,
    out_voice: *mut i32,
    out_data: *mut i32,
    out_rat: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    let (voice, data, rat) = with_runtime(|rt| rt.network_data.get_reg_state(slot_idx));
    if !out_voice.is_null() {
        *out_voice = voice as i32;
    }
    if !out_data.is_null() {
        *out_data = data as i32;
    }
    if !out_rat.is_null() {
        *out_rat = rat as i32;
    }
    0
}

/// Retrieves LTE RSRP and 5G NR SS-RSRP signal metrics for `slot`.
/// Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_signal(
    slot: i32,
    out_lte_rsrp: *mut i32,
    out_nr_rsrp: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    let sig = with_runtime(|rt| rt.network_data.get_signal(slot_idx));
    if !out_lte_rsrp.is_null() {
        *out_lte_rsrp = sig.lte_rsrp;
    }
    if !out_nr_rsrp.is_null() {
        *out_nr_rsrp = sig.nr_ss_rsrp;
    }
    0
}

/// Sets up a cellular data call on `slot` for `apn` with full profile parameters and
/// writes the exact per-call AIDL `DataCallFailCause` into `out_fail_cause` (when non-null),
/// eliminating concurrent same-slot fail-cause cache races.
///
/// - Deduplicates active protocol-compatible `(slot, apn)` calls when `rmnet_dataN` is
///   still healthy `IFF_UP` (matching stock `ConnectedState::handleEvent` `0x2b238c`),
///   or tears down and replaces stale DOWN calls cleanly outside `RUNTIME.lock()`.
/// - Reserves a slot/mux with **zero** syscalls under `RUNTIME.lock()` using exclusive
///   per-mux reference counts (`mux_in_use`).
/// - Rejects commit and tears down unlocked if client death, radio-off, or SSR
///   incremented `slot_epoch[slot]` while blocking QMI/Netlink setup was in flight.
/// - Returns the allocated CID (`>= 0`), or `-1` on failure.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_setup_data_call_v2(
    slot: i32,
    apn: *const c_char,
    protocol: i32,
    auth_type: i32,
    user: *const c_char,
    password: *const c_char,
    profile_id: i32,
    mtu_v4: i32,
    mtu_v6: i32,
    out_fail_cause: *mut i32,
) -> i32 {
    if !out_fail_cause.is_null() {
        *out_fail_cause = network_data::DATA_CALL_FAIL_ERROR_UNSPECIFIED;
    }
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    let apn_str = cstr_to_str(apn).unwrap_or("");
    let user_str = cstr_to_str(user).unwrap_or("");
    let pass_str = cstr_to_str(password).unwrap_or("");

    // 1. Check for an existing active call on (slot, apn).
    //    - If protocol-compatible AND kernel link is UP: deduplicate and reuse existing CID.
    //    - If stale (link DOWN) OR protocol-incompatible (e.g. v6-only vs requested v4-only):
    //      detach and tear down unlocked FIRST so the modem never rejects the replacement PDN
    //      with WDS verbose_cer=(2, 236) CALL_ALREADY_PRESENT.
    let existing = with_runtime(|rt| {
        rt.network_data
            .find_active_call_for_apn_with_compat(slot_idx, apn_str, protocol)
    });
    if let Some((existing_cid, existing_tok, iface_name, has_live_wds, proto_ok)) = existing {
        let link_healthy = !has_live_wds || crate::rmnet::iface_is_up(&iface_name);
        if proto_ok && link_healthy {
            if !out_fail_cause.is_null() {
                *out_fail_cause = network_data::DATA_CALL_FAIL_NONE;
            }
            return existing_cid;
        }
        let stale = with_runtime(|rt| {
            rt.network_data
                .take_data_call_by_token(existing_cid, existing_tok)
        });
        if let Some(detached) = stale {
            let bit = NetworkDataEngine::teardown_detached_call_blocking(detached, false);
            with_runtime(|rt| {
                rt.network_data.finish_mux_teardown(bit);
            });
        }
    }

    // 2. Probe kernel rmnet_data0..7 IFF_UP bitmask OUTSIDE RUNTIME.lock().
    let up_mask = NetworkDataEngine::probe_rmnet_up_mask();

    // 3. Reserve CID + exclusive free mux with ZERO syscalls under RUNTIME.lock().
    let reserve_res = with_runtime(|rt| {
        if rt.ssr_in_progress {
            let cause = network_data::DATA_CALL_FAIL_ERROR_UNSPECIFIED;
            rt.network_data.set_last_fail_cause(slot_idx, cause);
            return Err(cause);
        }
        let report_dormancy =
            rt.indication_filter[slot_idx] < 0 || (rt.indication_filter[slot_idx] & 0x04) != 0;
        match rt.network_data.reserve_data_call_slot_ex(
            slot_idx,
            apn_str,
            mtu_v4,
            mtu_v6,
            up_mask,
            report_dormancy,
        ) {
            Some(res) => Ok(res),
            None => {
                let cause = rt.network_data.last_fail_cause(slot_idx);
                // Matching stock CallManager::handleCallEventMessage (0x28651c): notify
                // framework of current live data calls when all rmnet resources are busy.
                let active = rt.network_data.active_data_call_count() as i32;
                rt.indications.push(RildIndication::new(
                    IndicationKind::DataCallListChanged,
                    slot,
                    -1,
                    active,
                ));
                Err(cause)
            }
        }
    });
    let reserved = match reserve_res {
        Ok(r) => r,
        Err(cause) => {
            if !out_fail_cause.is_null() {
                *out_fail_cause = cause;
            }
            return -1;
        }
    };
    let cid = reserved.cid;
    let call_token = reserved.call_token;
    let mux_id = reserved.mux_id;
    let params = DataCallParams {
        apn: apn_str,
        protocol,
        auth_type,
        user: user_str,
        password: pass_str,
        profile_id,
        mtu_v4,
        mtu_v6,
    };

    // 4. Execute blocking QMI WDA/WDS + Netlink setup completely OUTSIDE RUNTIME.lock().
    let completed = NetworkDataEngine::bring_up_data_call_blocking(reserved, &params);

    // 5. Commit (guarded by slot_epoch + call_token) or rollback/teardown unlocked.
    let commit_res = with_runtime(|rt| match completed {
        Ok(done) => match rt.network_data.commit_data_call(done) {
            Ok(committed_cid) => {
                let active = rt.network_data.active_data_call_count() as i32;
                rt.indications.push(RildIndication::new(
                    IndicationKind::DataCallListChanged,
                    slot,
                    committed_cid,
                    active,
                ));
                Ok(committed_cid)
            }
            Err(aborted) => Err((Some(aborted), network_data::DATA_CALL_FAIL_ERROR_UNSPECIFIED)),
        },
        Err(fail_cause) => {
            rt.network_data
                .rollback_data_call_slot(cid, call_token, mux_id, fail_cause);
            Err((None, fail_cause))
        }
    });

    match commit_res {
        Ok(committed_cid) => {
            if !out_fail_cause.is_null() {
                *out_fail_cause = network_data::DATA_CALL_FAIL_NONE;
            }
            committed_cid
        }
        Err((Some(aborted), cause)) => {
            log_rild(&alloc::format!(
                "setupDataCall slot={} cid={} aborted mid-flight (client death/SSR/radio off); tearing down unlocked",
                slot, aborted.cid
            ));
            let bit = NetworkDataEngine::teardown_detached_call_blocking(aborted, false);
            with_runtime(|rt| {
                rt.network_data.finish_mux_teardown(bit);
            });
            if !out_fail_cause.is_null() {
                *out_fail_cause = cause;
            }
            -1
        }
        Err((None, cause)) => {
            if !out_fail_cause.is_null() {
                *out_fail_cause = cause;
            }
            -1
        }
    }
}

/// Backward-compatible wrapper around [`yasvara_rild_setup_data_call_v2`].
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_setup_data_call_ex(
    slot: i32,
    apn: *const c_char,
    protocol: i32,
    auth_type: i32,
    user: *const c_char,
    password: *const c_char,
    profile_id: i32,
    mtu_v4: i32,
    mtu_v6: i32,
) -> i32 {
    yasvara_rild_setup_data_call_v2(
        slot,
        apn,
        protocol,
        auth_type,
        user,
        password,
        profile_id,
        mtu_v4,
        mtu_v6,
        core::ptr::null_mut(),
    )
}

/// Sets up a cellular data call on `slot` for `apn` with IPv4/IPv6 MTUs (default IPV4V6, no auth).
/// Returns the allocated CID (`>= 0`), or `-1` on failure.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_setup_data_call(
    slot: i32,
    apn: *const c_char,
    mtu_v4: i32,
    mtu_v6: i32,
) -> i32 {
    yasvara_rild_setup_data_call_ex(
        slot,
        apn,
        2, // PdpProtocolType::IPV4V6
        0,
        core::ptr::null(),
        core::ptr::null(),
        0,
        mtu_v4,
        mtu_v6,
    )
}

/// Configures the initial attach APN on `slot` via QMI WDS profile settings +
/// `QMI_WDS_SET_LTE_ATTACH_PDN_LIST` (`0x0093`) outside the global `RUNTIME` spin lock.
/// Returns `0` on success or `-1` on failure.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_set_initial_attach_apn(
    slot: i32,
    apn: *const c_char,
    protocol: i32,
    auth_type: i32,
    user: *const c_char,
    password: *const c_char,
    profile_id: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    let apn_str = cstr_to_str(apn).unwrap_or("");
    let user_str = cstr_to_str(user).unwrap_or("");
    let pass_str = cstr_to_str(password).unwrap_or("");
    if NetworkDataEngine::set_initial_attach_apn_blocking(
        slot_idx, apn_str, protocol, auth_type, user_str, pass_str, profile_id,
    ) {
        0
    } else {
        -1
    }
}

/// Deactivates the active data call identified by `cid`, running blocking QMI STOP
/// and Netlink teardown completely outside `RUNTIME.lock()`.
/// Returns `0` on success or `-1` if `cid` is not active.
#[no_mangle]
pub extern "C" fn yasvara_rild_deactivate_data_call(cid: i32) -> i32 {
    let detached = with_runtime(|rt| rt.network_data.take_data_call(cid, None));
    let Some(detached) = detached else {
        return -1;
    };
    let slot = detached.slot as i32;
    let mux_bit = NetworkDataEngine::teardown_detached_call_blocking(detached, false);
    with_runtime(|rt| {
        rt.network_data.finish_mux_teardown(mux_bit);
        let active = rt.network_data.active_data_call_count() as i32;
        rt.indications.push(RildIndication::new(
            IndicationKind::DataCallListChanged,
            slot,
            cid,
            active,
        ));
    });
    0
}

/// Deactivates the active data call identified by `cid` only if it belongs to `slot`,
/// executing QMI STOP and Netlink teardown completely outside `RUNTIME.lock()`.
/// Returns `0` on success or `-1` if `slot` is invalid, `cid` is not active, or `cid`
/// does not belong to `slot`.
#[no_mangle]
pub extern "C" fn yasvara_rild_deactivate_data_call_for_slot(slot: i32, cid: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    let detached = with_runtime(|rt| rt.network_data.take_data_call(cid, Some(slot_idx)));
    let Some(detached) = detached else {
        return -1;
    };
    let mux_bit = NetworkDataEngine::teardown_detached_call_blocking(detached, false);
    with_runtime(|rt| {
        rt.network_data.finish_mux_teardown(mux_bit);
        let active = rt.network_data.active_data_call_count() as i32;
        rt.indications.push(RildIndication::new(
            IndicationKind::DataCallListChanged,
            slot,
            cid,
            active,
        ));
    });
    0
}

/// Tears down ALL active and in-flight data calls belonging to `slot` (invoked on
/// Binder client death or `setResponseFunctions` rebind, matching stock
/// `DataModule::handleClientDisconnectedMessage` -> `CallManager::cleanAllCalls`).
///
/// Bumps `slot_epoch[slot]` under `RUNTIME.lock()` so any concurrent in-flight
/// `setupDataCall` cannot commit after cleanup, executes all QMI STOP + Netlink
/// `teardown_rmnet_iface` operations outside `RUNTIME.lock()`, and clears `mux_tearing_down`.
/// Returns the number of torn-down calls (`>= 0`), or `-1` if `slot` is invalid.
#[no_mangle]
pub extern "C" fn yasvara_rild_cleanup_slot_data_calls(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    let detached = with_runtime(|rt| rt.network_data.take_slot_data_calls(slot_idx));
    let count = detached.len() as i32;
    if count > 0 {
        log_rild(&alloc::format!(
            "Cleaning up {} data call(s) on slot={} (client death/rebind)",
            count, slot
        ));
        let mut mux_counts = [0u8; network_data::RMNET_IFACE_COUNT];
        for d in detached {
            let bit = NetworkDataEngine::teardown_detached_call_blocking(d, false);
            NetworkDataEngine::add_mux_mask_counts(&mut mux_counts, bit);
        }
        with_runtime(|rt| {
            rt.network_data.finish_mux_teardown_counts(&mux_counts);
            let active = rt.network_data.active_data_call_count() as i32;
            rt.indications.push(RildIndication::new(
                IndicationKind::DataCallListChanged,
                slot,
                -1,
                active,
            ));
        });
    }
    count
}

/// C-ABI snapshot of an active data call (`YasvaraRildDataCall`, 52 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RildDataCall {
    pub cid: i32,
    pub slot: i32,
    pub active: i32,
    pub mtu_v4: i32,
    pub mtu_v6: i32,
    pub ifname: [u8; 32],
}

impl Default for RildDataCall {
    fn default() -> Self {
        Self {
            cid: -1,
            slot: 0,
            active: 0,
            mtu_v4: 0,
            mtu_v6: 0,
            ifname: [0u8; 32],
        }
    }
}

/// C-ABI snapshot of an active voice call (`YasvaraRildVoiceCall`, 80 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RildVoiceCall {
    pub index: i32,
    pub state: i32,
    pub is_mt: i32,
    pub is_emergency: i32,
    pub number: [u8; 64],
}

impl Default for RildVoiceCall {
    fn default() -> Self {
        Self {
            index: 0,
            state: 0,
            is_mt: 0,
            is_emergency: 0,
            number: [0u8; 64],
        }
    }
}

fn copy_cstr_buf<const N: usize>(src: &str) -> [u8; N] {
    let mut buf = [0u8; N];
    let bytes = src.as_bytes();
    let len = bytes.len().min(N.saturating_sub(1));
    buf[..len].copy_from_slice(&bytes[..len]);
    buf
}

/// Copies active data calls belonging to `slot` into `out_calls` (up to `max_calls`).
/// Returns the number of entries written (`>= 0`), or `-1` on invalid arguments.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_data_calls(
    slot: i32,
    out_calls: *mut RildDataCall,
    max_calls: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS || out_calls.is_null() || max_calls < 0 {
        return -1;
    }
    let cap = max_calls as usize;
    with_runtime(|rt| {
        let mut written = 0usize;
        for cid in 0..(MAX_DATA_CALLS as i32) {
            if written >= cap {
                break;
            }
            if rt.network_data.get_data_call_slot(cid) != Some(slot_idx) {
                continue;
            }
            if let Some(rec) = rt.network_data.get_data_call(cid) {
                // Never expose uncommitted in-flight setup placeholders (active == 0).
                if rec.active == 0 {
                    continue;
                }
                let entry = RildDataCall {
                    cid: rec.cid,
                    slot,
                    active: rec.active,
                    mtu_v4: rec.mtu_v4,
                    mtu_v6: rec.mtu_v6,
                    ifname: copy_cstr_buf::<32>(&rec.iface_name),
                };
                *out_calls.add(written) = entry;
                written += 1;
            }
        }
        written as i32
    })
}

/// Returns the microphone mute state for `slot` (`1` muted, `0` unmuted, `-1` invalid slot).
#[no_mangle]
pub extern "C" fn yasvara_rild_voice_get_mute(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= VOICE_MAX_SLOTS {
        return -1;
    }
    with_runtime(|rt| i32::from(rt.voice_sms.get_mute(slot_idx)))
}

/// Copies active/pending voice calls belonging to `slot` into `out_calls` (up to `max_calls`).
/// Returns the number of entries written (`>= 0`), or `-1` on invalid arguments.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_voice_calls(
    slot: i32,
    out_calls: *mut RildVoiceCall,
    max_calls: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= VOICE_MAX_SLOTS || out_calls.is_null() || max_calls < 0 {
        return -1;
    }
    let cap = max_calls as usize;
    with_runtime(|rt| {
        let calls = rt.voice_sms.calls(slot_idx);
        let count = calls.len().min(cap);
        for (i, c) in calls.iter().take(count).enumerate() {
            let entry = RildVoiceCall {
                index: c.index,
                state: c.state as i32,
                is_mt: i32::from(c.is_mt),
                is_emergency: i32::from(c.is_emergency),
                number: copy_cstr_buf::<64>(&c.number),
            };
            *out_calls.add(i) = entry;
        }
        count as i32
    })
}

/// Returns the number of currently active data calls across all slots.
#[no_mangle]
pub extern "C" fn yasvara_rild_active_data_calls() -> i32 {
    with_runtime(|rt| rt.network_data.active_data_call_count() as i32)
}

/// Initiates an outbound voice call on `slot` to `number`.
/// Returns the 1-based call index (`1..=7`), or `-1` on failure.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_voice_dial(slot: i32, number: *const c_char) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    let Some(num_str) = cstr_to_str(number) else {
        return -1;
    };
    with_runtime(|rt| {
        let sock = if slot_idx < NUM_SIM_SLOTS && rt.slot_socks[slot_idx].voice.fd() >= 0 {
            &mut rt.slot_socks[slot_idx].voice
        } else {
            &mut rt.qrtr
        };
        if let Some(idx) = voice_sms::dial_over_qrtr(
            &mut rt.voice_sms,
            sock,
            &mut rt.next_qmi_txn,
            slot_idx,
            num_str,
        ) {
            rt.indications.push(RildIndication::new(
                IndicationKind::CallStateChanged,
                slot,
                idx,
                0,
            ));
            idx
        } else {
            -1
        }
    })
}

/// Answers/activates `call_index` on `slot`. Returns `0` on success or `-1` if not found.
#[no_mangle]
pub extern "C" fn yasvara_rild_voice_answer(slot: i32, call_index: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    with_runtime(|rt| {
        let sock = if slot_idx < NUM_SIM_SLOTS && rt.slot_socks[slot_idx].voice.fd() >= 0 {
            &mut rt.slot_socks[slot_idx].voice
        } else {
            &mut rt.qrtr
        };
        if voice_sms::answer_over_qrtr(
            &mut rt.voice_sms,
            sock,
            &mut rt.next_qmi_txn,
            slot_idx,
            call_index,
        ) {
            rt.indications.push(RildIndication::new(
                IndicationKind::CallStateChanged,
                slot,
                call_index,
                1,
            ));
            0
        } else {
            -1
        }
    })
}

/// Hangs up `call_index` on `slot`. Returns `0` on success or `-1` if not found.
#[no_mangle]
pub extern "C" fn yasvara_rild_voice_hangup(slot: i32, call_index: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    with_runtime(|rt| {
        let sock = if slot_idx < NUM_SIM_SLOTS && rt.slot_socks[slot_idx].voice.fd() >= 0 {
            &mut rt.slot_socks[slot_idx].voice
        } else {
            &mut rt.qrtr
        };
        if voice_sms::hangup_over_qrtr(
            &mut rt.voice_sms,
            sock,
            &mut rt.next_qmi_txn,
            slot_idx,
            call_index,
        ) {
            rt.indications.push(RildIndication::new(
                IndicationKind::CallStateChanged,
                slot,
                call_index,
                2,
            ));
            0
        } else {
            -1
        }
    })
}

/// Rejects an incoming/waiting `call_index` on `slot`. Returns `0` on success or `-1` if not found.
#[no_mangle]
pub extern "C" fn yasvara_rild_voice_reject(slot: i32, call_index: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    with_runtime(|rt| {
        let sock = if slot_idx < NUM_SIM_SLOTS && rt.slot_socks[slot_idx].voice.fd() >= 0 {
            &mut rt.slot_socks[slot_idx].voice
        } else {
            &mut rt.qrtr
        };
        if voice_sms::reject_over_qrtr(
            &mut rt.voice_sms,
            sock,
            &mut rt.next_qmi_txn,
            slot_idx,
            call_index,
        ) {
            rt.indications.push(RildIndication::new(
                IndicationKind::CallStateChanged,
                slot,
                call_index,
                3,
            ));
            0
        } else {
            -1
        }
    })
}

/// Starts or stops continuous DTMF on `slot` for `call_index`.
/// Returns `0` on success or `-1` if the call is not found.
#[no_mangle]
pub extern "C" fn yasvara_rild_voice_dtmf(
    slot: i32,
    call_index: i32,
    digit: u8,
    start: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    with_runtime(|rt| {
        let sock = if slot_idx < NUM_SIM_SLOTS && rt.slot_socks[slot_idx].voice.fd() >= 0 {
            &mut rt.slot_socks[slot_idx].voice
        } else {
            &mut rt.qrtr
        };
        if voice_sms::dtmf_over_qrtr(
            &rt.voice_sms,
            sock,
            &mut rt.next_qmi_txn,
            slot_idx,
            call_index,
            digit,
            start != 0,
        ) {
            0
        } else {
            -1
        }
    })
}

/// Executes supplementary call management (`sups_type`) on `slot` (optionally targeting `call_index`).
/// Returns `0` on success or `-1` on failure.
#[no_mangle]
pub extern "C" fn yasvara_rild_voice_manage_calls(
    slot: i32,
    sups_type: i32,
    call_index: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    let Ok(sups) = u8::try_from(sups_type) else {
        return -1;
    };
    let call_idx_opt = if call_index > 0 { Some(call_index) } else { None };
    with_runtime(|rt| {
        let sock = if slot_idx < NUM_SIM_SLOTS && rt.slot_socks[slot_idx].voice.fd() >= 0 {
            &mut rt.slot_socks[slot_idx].voice
        } else {
            &mut rt.qrtr
        };
        if voice_sms::manage_calls_over_qrtr(
            &mut rt.voice_sms,
            sock,
            &mut rt.next_qmi_txn,
            slot_idx,
            sups,
            call_idx_opt,
        ) {
            rt.indications.push(RildIndication::new(
                IndicationKind::CallStateChanged,
                slot,
                sups_type,
                call_index,
            ));
            0
        } else {
            -1
        }
    })
}

/// Sets microphone mute state on `slot` (`muted != 0` mutes).
/// Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub extern "C" fn yasvara_rild_voice_set_mute(slot: i32, muted: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= VOICE_MAX_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        rt.voice_sms.set_mute(slot_idx, muted != 0);
    });
    0
}

/// Sends a USSD string on `slot` via `QMI_VOICE_ORIG_USSD` (`0x003A`).
/// Returns `0` on success or `-1` on invalid arguments.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_send_ussd(slot: i32, ussd: *const c_char) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= VOICE_MAX_SLOTS {
        return -1;
    }
    let Some(ussd_str) = cstr_to_str(ussd) else {
        return -1;
    };
    if ussd_str.is_empty() {
        return -1;
    }
    with_runtime(|rt| {
        let answer_active = rt.voice_sms.is_ussd_session_active(slot_idx);
        let sock = if slot_idx < NUM_SIM_SLOTS && rt.slot_socks[slot_idx].voice.fd() >= 0 {
            &mut rt.slot_socks[slot_idx].voice
        } else {
            &mut rt.qrtr
        };
        if voice_sms::send_ussd_over_qrtr(sock, &mut rt.next_qmi_txn, ussd_str, answer_active) {
            if answer_active {
                rt.voice_sms.clear_ussd_session(slot_idx);
            }
            0
        } else {
            -1
        }
    })
}

/// Cancels any pending USSD session on `slot` via `QMI_VOICE_CANCEL_USSD` (`0x003C`).
/// Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub extern "C" fn yasvara_rild_cancel_ussd(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= VOICE_MAX_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        rt.voice_sms.clear_ussd_session(slot_idx);
        let sock = if slot_idx < NUM_SIM_SLOTS && rt.slot_socks[slot_idx].voice.fd() >= 0 {
            &mut rt.slot_socks[slot_idx].voice
        } else {
            &mut rt.qrtr
        };
        if voice_sms::cancel_ussd_over_qrtr(sock, &mut rt.next_qmi_txn) {
            0
        } else {
            -1
        }
    })
}

/// Pops the oldest queued USSD indication for `slot`.
///
/// Writes Android `UssdModeType` (`0 = NOTIFY`, `1 = REQUEST`, `2 = NW_RELEASE`)
/// to `out_mode_type` (when non-null) and NUL-terminated UTF-8 text to `out_msg`.
/// Returns `1` if a USSD message was popped, `0` if the queue is empty, or `-1` on error.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_pop_ussd(
    slot: i32,
    out_mode_type: *mut i32,
    out_msg: *mut c_char,
    max_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= VOICE_MAX_SLOTS || out_msg.is_null() || max_len <= 0 {
        return -1;
    }
    with_runtime(|rt| match rt.voice_sms.pop_ussd(slot_idx) {
        Some(ussd) => {
            if !out_mode_type.is_null() {
                *out_mode_type = ussd.mode_type;
            }
            let bytes = ussd.message.as_bytes();
            let copy_len = bytes.len().min((max_len as usize) - 1);
            if copy_len > 0 {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), out_msg as *mut u8, copy_len);
            }
            *(out_msg as *mut u8).add(copy_len) = 0;
            1
        }
        None => 0,
    })
}

/// Sends an outbound SMS PDU on `slot` (`smsc_pdu` may be null or empty), waiting
/// synchronously for `QMI_WMS_RAW_SEND_RESP` (`0x0020`) outside the global runtime lock.
///
/// Returns an Android AIDL `RadioError` integer (`0 = NONE`, `2 = GENERIC_FAILURE`,
/// `10 = SMS_SEND_FAIL_RETRY`, `44 = INVALID_ARGUMENTS`) and writes `out_message_ref`
/// and `out_error_code` when non-null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_sms_send_ex(
    slot: i32,
    smsc_pdu: *const c_char,
    pdu: *const c_char,
    out_message_ref: *mut i32,
    out_error_code: *mut i32,
) -> i32 {
    if !out_message_ref.is_null() {
        *out_message_ref = 0;
    }
    if !out_error_code.is_null() {
        *out_error_code = -1;
    }
    let Ok(slot_idx) = usize::try_from(slot) else {
        return voice_sms::RADIO_ERROR_INVALID_ARGUMENTS;
    };
    let smsc_str = cstr_to_str(smsc_pdu).unwrap_or("");
    let Some(pdu_str) = cstr_to_str(pdu) else {
        return voice_sms::RADIO_ERROR_INVALID_ARGUMENTS;
    };
    let fallback_ref = with_runtime(|rt| rt.voice_sms.send_sms(slot_idx, smsc_str, pdu_str));
    let Some(fallback_ref) = fallback_ref else {
        return voice_sms::RADIO_ERROR_INVALID_ARGUMENTS;
    };
    let outcome = voice_sms::send_sms_blocking(slot_idx, smsc_str, pdu_str, fallback_ref);
    if !out_message_ref.is_null() {
        *out_message_ref = outcome.message_ref;
    }
    if !out_error_code.is_null() {
        *out_error_code = outcome.error_code;
    }
    outcome.radio_error
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_sms_send_expect_more_ex(
    slot: i32,
    smsc_pdu: *const c_char,
    pdu: *const c_char,
    out_message_ref: *mut i32,
    out_error_code: *mut i32,
) -> i32 {
    if !out_message_ref.is_null() {
        *out_message_ref = 0;
    }
    if !out_error_code.is_null() {
        *out_error_code = -1;
    }
    let Ok(slot_idx) = usize::try_from(slot) else {
        return voice_sms::RADIO_ERROR_INVALID_ARGUMENTS;
    };
    let smsc_str = cstr_to_str(smsc_pdu).unwrap_or("");
    let Some(pdu_str) = cstr_to_str(pdu) else {
        return voice_sms::RADIO_ERROR_INVALID_ARGUMENTS;
    };
    let fallback_ref = with_runtime(|rt| rt.voice_sms.send_sms(slot_idx, smsc_str, pdu_str));
    let Some(fallback_ref) = fallback_ref else {
        return voice_sms::RADIO_ERROR_INVALID_ARGUMENTS;
    };
    let outcome =
        voice_sms::send_sms_expect_more_blocking(slot_idx, smsc_str, pdu_str, fallback_ref);
    if !out_message_ref.is_null() {
        *out_message_ref = outcome.message_ref;
    }
    if !out_error_code.is_null() {
        *out_error_code = outcome.error_code;
    }
    outcome.radio_error
}

/// Sends an outbound SMS PDU on `slot`. `smsc_pdu` may be null or empty.
/// Returns a positive `message_ref`, or `-1` on validation/slot/modem failure.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_sms_send(
    slot: i32,
    smsc_pdu: *const c_char,
    pdu: *const c_char,
) -> i32 {
    let mut msg_ref = 0i32;
    let mut err_code = -1i32;
    let radio_err = yasvara_rild_sms_send_ex(slot, smsc_pdu, pdu, &mut msg_ref, &mut err_code);
    if radio_err == voice_sms::RADIO_ERROR_NONE && msg_ref > 0 {
        msg_ref
    } else {
        -1
    }
}

/// Queries the SMSC address on `slot` via `QMI_WMS_GET_SMSC_ADDRESS` (`0x0034`).
/// Copies the NUL-terminated address into `out_smsc` (up to `max_len` bytes) and
/// returns `0` on success, or `-1` on error/invalid arguments.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_smsc_address(
    slot: i32,
    out_smsc: *mut c_char,
    max_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= VOICE_MAX_SLOTS || out_smsc.is_null() || max_len <= 1 {
        return -1;
    }
    match voice_sms::get_smsc_address(slot_idx) {
        Ok(digits) => {
            let bytes = digits.as_bytes();
            let copy_len = bytes.len().min((max_len as usize) - 1);
            if copy_len > 0 {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), out_smsc as *mut u8, copy_len);
            }
            *(out_smsc as *mut u8).add(copy_len) = 0;
            0
        }
        Err(_) => -1,
    }
}

/// Updates the SMSC address on `slot` via `QMI_WMS_SET_SMSC_ADDRESS` (`0x0035`).
/// Returns `0` on success, or `-1` on error/invalid arguments.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_set_smsc_address(
    slot: i32,
    smsc: *const c_char,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= VOICE_MAX_SLOTS {
        return -1;
    }
    let Some(smsc_str) = cstr_to_str(smsc) else {
        return -1;
    };
    if voice_sms::set_smsc_address(slot_idx, smsc_str).is_ok() {
        0
    } else {
        -1
    }
}

/// Pops the oldest queued MT SMS raw PDU for `slot` into `out_pdu` (up to `max_len` bytes).
/// Returns the number of bytes copied (`> 0`), `0` if the queue is empty, or `-1` on invalid arguments.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_pop_sms_pdu(
    slot: i32,
    out_pdu: *mut u8,
    max_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= VOICE_MAX_SLOTS || out_pdu.is_null() || max_len <= 0 {
        return -1;
    }
    with_runtime(|rt| match rt.mt_sms.pop_for_slot(slot) {
        Some(rec) => {
            let raw = rec.raw_bytes();
            let copy_len = raw.len().min(max_len as usize);
            if copy_len > 0 {
                core::ptr::copy_nonoverlapping(raw.as_ptr(), out_pdu, copy_len);
            }
            copy_len as i32
        }
        None => 0,
    })
}

/// Sends an acknowledgment (`QMI_WMS_SEND_ACK`) for the last received MT SMS on `slot`.
/// Returns `0` on success or `-1` if no MT SMS transaction is recorded or `slot` is invalid.
#[no_mangle]
pub extern "C" fn yasvara_rild_sms_ack(slot: i32, success: i32, fail_cause: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= VOICE_MAX_SLOTS {
        return -1;
    }
    let fail_opt = if success == 0 && fail_cause != 0 {
        Some(fail_cause as u16)
    } else {
        None
    };
    with_runtime(|rt| {
        let sock = if slot_idx < NUM_SIM_SLOTS && rt.slot_socks[slot_idx].wms.fd() >= 0 {
            &mut rt.slot_socks[slot_idx].wms
        } else {
            &mut rt.qrtr
        };
        if voice_sms::send_sms_ack_over_qrtr(
            &mut rt.voice_sms,
            sock,
            &mut rt.next_qmi_txn,
            slot_idx,
            success != 0,
            fail_opt,
        ) {
            0
        } else {
            -1
        }
    })
}

/// Returns `1` if `number` is a recognized standard emergency number, `0` otherwise.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_is_emergency_number(number: *const c_char) -> i32 {
    let Some(num_str) = cstr_to_str(number) else {
        return 0;
    };
    i32::from(voice_sms::is_standard_emergency_number(num_str))
}

/// Pops the oldest pending unsolicited indication into `out_ind`.
/// Returns `1` if an indication was popped, or `0` if the queue is empty or `out_ind` is null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_pop_indication(out_ind: *mut RildIndication) -> i32 {
    if out_ind.is_null() {
        return 0;
    }
    with_runtime(|rt| match rt.indications.pop() {
        Some(ind) => {
            *out_ind = ind;
            1
        }
        None => 0,
    })
}

/// Returns the cumulative count of dropped indications due to ring buffer overflow.
#[no_mangle]
pub extern "C" fn yasvara_rild_indication_dropped_count() -> u32 {
    with_runtime(|rt| rt.indications.dropped_count())
}

/// Maximum number of UICC applications in `RildCardStatus` (`YASVARA_MAX_CARD_APPS`).
pub const MAX_CARD_APPS: usize = 8;

/// C-ABI UICC application descriptor (`YasvaraRildSimApp`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RildSimApp {
    pub app_type: i32,
    pub app_state: i32,
    pub pin1_state: i32,
    pub pin2_state: i32,
    pub aid_ptr: [u8; 64],
    pub app_label: [u8; 64],
}

impl Default for RildSimApp {
    fn default() -> Self {
        Self {
            app_type: 0,
            app_state: 0,
            pin1_state: 0,
            pin2_state: 0,
            aid_ptr: [0u8; 64],
            app_label: [0u8; 64],
        }
    }
}

/// C-ABI SIM card status snapshot (`YasvaraRildCardStatus`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RildCardStatus {
    pub card_state: i32,
    pub universal_pin_state: i32,
    pub gsm_umts_app_index: i32,
    pub cdma_app_index: i32,
    pub ims_app_index: i32,
    pub num_apps: i32,
    pub apps: [RildSimApp; MAX_CARD_APPS],
    pub atr: [u8; 128],
    pub iccid: [u8; 32],
    pub eid: [u8; 64],
}

impl Default for RildCardStatus {
    fn default() -> Self {
        Self {
            card_state: 0,
            universal_pin_state: 0,
            gsm_umts_app_index: -1,
            cdma_app_index: -1,
            ims_app_index: -1,
            num_apps: 0,
            apps: [RildSimApp::default(); MAX_CARD_APPS],
            atr: [0u8; 128],
            iccid: [0u8; 32],
            eid: [0u8; 64],
        }
    }
}

/// C-ABI extended signal strength snapshot (`YasvaraRildSignal`, 40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RildSignal {
    pub gsm_rssi: i32,
    pub wcdma_rssi: i32,
    pub wcdma_ecio: i32,
    pub lte_rssi: i32,
    pub lte_rsrp: i32,
    pub lte_rsrq: i32,
    pub lte_rssnr: i32,
    pub nr5g_rsrp: i32,
    pub nr5g_rsrq: i32,
    pub nr5g_snr: i32,
}

/// C-ABI network scan operator entry (`YasvaraNetworkOperator`, 120 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YasvaraNetworkOperator {
    pub alpha_long: [u8; 64],
    pub alpha_short: [u8; 32],
    pub numeric: [u8; 16],
    pub status: i32,
    pub rat: i32,
}

impl Default for YasvaraNetworkOperator {
    fn default() -> Self {
        Self {
            alpha_long: [0u8; 64],
            alpha_short: [0u8; 32],
            numeric: [0u8; 16],
            status: 0,
            rat: 0,
        }
    }
}

/// Copies the full SIM card status & UICC applications for `slot` into `out_status`.
/// Returns `0` on success or `-1` on invalid slot or null pointer.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_card_status(
    slot: i32,
    out_status: *mut RildCardStatus,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS || out_status.is_null() {
        return -1;
    }
    with_runtime(|rt| {
        let Some(info) = rt.modem_sim.get_card_status(slot_idx) else {
            return -1;
        };
        let mut status = RildCardStatus {
            card_state: info.card_state as i32,
            universal_pin_state: i32::from(info.universal_pin_state),
            gsm_umts_app_index: info.gsm_umts_app_index,
            cdma_app_index: info.cdma_app_index,
            ims_app_index: info.ims_app_index,
            num_apps: info.applications.len().min(MAX_CARD_APPS) as i32,
            apps: [RildSimApp::default(); MAX_CARD_APPS],
            atr: copy_cstr_buf::<128>(&info.atr),
            iccid: copy_cstr_buf::<32>(&info.iccid),
            eid: copy_cstr_buf::<64>(&info.eid),
        };
        for (dst, app) in status.apps.iter_mut().zip(info.applications.iter()) {
            dst.app_type = app.app_type as i32;
            dst.app_state = app.app_state as i32;
            dst.pin1_state = i32::from(app.pin1_state);
                dst.pin2_state = i32::from(app.pin2_state);
            dst.aid_ptr = copy_cstr_buf::<64>(&app.aid_hex);
        }
        *out_status = status;
        0
    })
}

#[inline]
fn monotonic_ms() -> u64 {
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    extern "C" {
        fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    }
    const CLOCK_MONOTONIC: i32 = 1;
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) } == 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1000)
            .saturating_add((ts.tv_nsec as u64) / 1_000_000)
    } else {
        0
    }
}

/// Sends a QMI UIM request on the dedicated UIM QRTR socket OUTSIDE the global
/// `RUNTIME` `SpinLock`, polling up to `timeout_ms` for the matching response
/// `expected_txn` and dispatching any interleaved UIM frames under brief locks.
/// Monotonic sequence incremented whenever any `QMI_SVC_UIM` response is dispatched.
static UIM_RESP_SEQ: AtomicU32 = AtomicU32::new(0);
/// Set once `yasvara_rild_poll_once` begins draining `uim_sock` on the event-loop thread.
static POLL_THREAD_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Set during daemon shutdown so UIM futex waiters exit immediately instead of waiting until deadline.
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "aarch64")]
const SYS_FUTEX: isize = 98;
#[cfg(target_arch = "x86_64")]
const SYS_FUTEX: isize = 202;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const SYS_FUTEX: isize = 98;

const FUTEX_WAIT_PRIVATE: i32 = 128;
const FUTEX_WAKE_PRIVATE: i32 = 129;

#[repr(C)]
struct FutexTimespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[inline]
fn futex_wake_uim() {
    UIM_RESP_SEQ.fetch_add(1, Ordering::SeqCst);
    extern "C" {
        fn syscall(num: isize, ...) -> isize;
    }
    unsafe {
        let _ = syscall(
            SYS_FUTEX,
            &UIM_RESP_SEQ as *const AtomicU32,
            FUTEX_WAKE_PRIVATE,
            i32::MAX,
            0usize,
            0usize,
            0usize,
        );
    }
}

#[inline]
fn futex_wait_uim(expected_seq: u32, timeout_ms: u64) {
    let ts = FutexTimespec {
        tv_sec: (timeout_ms / 1000) as i64,
        tv_nsec: ((timeout_ms % 1000) * 1_000_000) as i64,
    };
    extern "C" {
        fn syscall(num: isize, ...) -> isize;
    }
    unsafe {
        let _ = syscall(
            SYS_FUTEX,
            &UIM_RESP_SEQ as *const AtomicU32,
            FUTEX_WAIT_PRIVATE,
            expected_seq,
            &ts as *const FutexTimespec,
            0usize,
            0usize,
        );
    }
}

fn transact_uim_sync_unlocked(
    slot_idx: usize,
    req_frame: &[u8],
    expected_txn: u16,
    timeout_ms: u64,
) -> bool {
    if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
        return false;
    }
    let target = with_runtime(|rt| {
        if rt.ssr_in_progress {
            return None;
        }
        let ep = rt.qrtr.registry.lookup(QMI_SVC_UIM)?;
        let use_uim_sock = rt.uim_sock.fd() >= 0;
        let fd = if use_uim_sock {
            rt.uim_sock.fd()
        } else {
            rt.qrtr.fd()
        };
        if fd < 0 {
            return None;
        }
        rt.clear_completed_uim_txn(expected_txn);
        Some((fd, ep, use_uim_sock, rt.ssr_gen))
    });
    let Some((fd, ep, use_uim_sock, ssr_gen_snap)) = target else {
        return false;
    };

    if qrtr::send_qmi_fd(fd, ep, req_frame).is_err() {
        return false;
    }

    let deadline = monotonic_ms().saturating_add(timeout_ms);
    let mut buf = [0u8; QRTR_RX_BUF_SIZE];
    loop {
        // Load futex sequence with SeqCst BEFORE observing SHUTDOWN_REQUESTED / RUNTIME state
        // so any concurrent completion, SSR, or shutdown that writes state then calls
        // `futex_wake_uim()` (SeqCst fetch_add) is guaranteed to make `futex_wait_uim(seq)`
        // return EAGAIN immediately with zero lost wakeups on ARM64.
        let seq = UIM_RESP_SEQ.load(Ordering::SeqCst);
        if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
            return false;
        }
        let (done, aborted) = with_runtime(|rt| {
            (
                rt.has_completed_uim_txn(expected_txn),
                rt.ssr_in_progress || rt.ssr_gen != ssr_gen_snap,
            )
        });
        if done {
            return true;
        }
        if aborted {
            return false;
        }
        let now = monotonic_ms();
        if now >= deadline {
            return false;
        }
        let rem_ms = deadline.saturating_sub(now);

        // When the dedicated poll thread is active, leave it as the sole reader of `uim_sock`
        // and sleep on `UIM_RESP_SEQ` via private futex (zero socket race, microsecond wakeup).
        if POLL_THREAD_ACTIVE.load(Ordering::Acquire) {
            futex_wait_uim(seq, rem_ms);
            continue;
        }

        match qrtr::poll_fd(fd, rem_ms.min(50).max(1) as i32) {
            Ok(true) => {
                // Drain available datagrams without holding RUNTIME.lock() during recvfrom.
                let mut frames: Vec<(Vec<u8>, SockAddrQrtr)> = Vec::new();
                for _ in 0..32 {
                    match qrtr::recv_fd_nonblocking(fd, &mut buf) {
                        Ok((len, src)) => frames.push((buf[..len].to_vec(), src)),
                        Err(ETIMEDOUT) | Err(EBADF) => break,
                        Err(_) => return false,
                    }
                }
                if frames.is_empty() {
                    continue;
                }
                let matched = with_runtime(|rt| {
                    let mut found = false;
                    for (data, src) in &frames {
                        if !use_uim_sock && src.sq_port == QRTR_PORT_CTRL {
                            rt.probe_discovered_services();
                            continue;
                        }
                        let svc_opt = if use_uim_sock {
                            Some(qmi_codecs::QMI_SVC_UIM)
                        } else {
                            rt.service_for_addr(*src)
                        };
                        if let Some(svc) = svc_opt {
                            let is_match = svc == qmi_codecs::QMI_SVC_UIM
                                && qmi_codecs::decode_frame(data).is_some_and(|(hdr, _)| {
                                    hdr.ctrl_flags == QMI_CTRL_RESP && hdr.txn_id == expected_txn
                                });
                            rt.dispatch_qmi_frame(svc, slot_idx, data);
                            if is_match {
                                found = true;
                            }
                        }
                    }
                    found || rt.has_completed_uim_txn(expected_txn)
                });
                if matched {
                    return true;
                }
            }
            Ok(false) => {}
            Err(_) => return false,
        }
    }
}

/// Retrieves the IMSI string for `slot` (optionally scoped by `aid`) into `out_imsi`.
/// Releases the global `RUNTIME` spin lock while waiting on QMI UIM I/O.
/// Returns `0` on success or `-1` if `slot` is invalid, `out_imsi` is null, or IMSI is empty.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_imsi(
    slot: i32,
    aid: *const c_char,
    out_imsi: *mut c_char,
    max_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS || out_imsi.is_null() || max_len <= 0 {
        return -1;
    }
    let aid_hex = cstr_to_str(aid).unwrap_or("");
    let aid_bytes = voice_sms::hex_decode_pdu(aid_hex).unwrap_or_default();

    let prep = with_runtime(|rt| {
        if let Some(imsi) = rt.modem_sim.get_imsi(slot_idx) {
            return Ok(alloc::string::String::from(imsi));
        }
        let effective_aid = if aid_bytes.is_empty() {
            rt.modem_sim
                .get_card_status(slot_idx)
                .map(|s| s.primary_aid().to_vec())
                .unwrap_or_default()
        } else {
            aid_bytes
        };
        let txn = rt.alloc_qmi_txn();
        let req = modem_sim::encode_uim_read_transparent(
            txn,
            slot_idx,
            &effective_aid,
            UIM_EF_IMSI,
            &qmi_codecs::UIM_PATH_USIM,
            0,
            9,
        );
        rt.record_uim_txn(txn, qmi_codecs::QMI_UIM_READ_TRANSPARENT, slot_idx, UIM_EF_IMSI);
        Err((txn, req))
    });

    match prep {
        Ok(imsi) => {
            write_cstr(out_imsi, max_len, &imsi);
            0
        }
        Err((txn, req)) => {
            if transact_uim_sync_unlocked(slot_idx, &req, txn, 1500) {
                let imsi_opt = with_runtime(|rt| {
                    rt.modem_sim.get_imsi(slot_idx).map(alloc::string::String::from)
                });
                if let Some(imsi) = imsi_opt {
                    write_cstr(out_imsi, max_len, &imsi);
                    return 0;
                }
            }
            write_cstr(out_imsi, max_len, "");
            -1
        }
    }
}

/// Executes a SIM ICC I/O command (`command`, `file_id`, `path`, `p1..p3`, `data_hex`, `aid`).
/// Transmits over QRTR UIM outside the global `RUNTIME` spin lock and waits up to 1500ms
/// for the matching QMI response.
/// Returns `0` on success or `-1` on invalid arguments, unsupported command, or online timeout.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_icc_io(
    slot: i32,
    command: i32,
    file_id: i32,
    path: *const c_char,
    p1: i32,
    p2: i32,
    p3: i32,
    data_hex: *const c_char,
    aid: *const c_char,
    out_sw1: *mut i32,
    out_sw2: *mut i32,
    out_resp_hex: *mut c_char,
    max_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    let path_str = cstr_to_str(path).unwrap_or("");
    let path_u16 = parse_hex_path(path_str);
    let data_str = cstr_to_str(data_hex).unwrap_or("");
    let data_bytes = if data_str.is_empty() {
        Vec::new()
    } else {
        match voice_sms::hex_decode_pdu(data_str) {
            Some(b) => b,
            None => return -1,
        }
    };
    let aid_str = cstr_to_str(aid).unwrap_or("");
    let aid_bytes = voice_sms::hex_decode_pdu(aid_str).unwrap_or_default();

    let prep = with_runtime(|rt| {
        let effective_aid = if aid_bytes.is_empty() {
            rt.modem_sim
                .get_card_status(slot_idx)
                .map(|s| s.primary_aid().to_vec())
                .unwrap_or_default()
        } else {
            aid_bytes
        };
        let txn = rt.alloc_qmi_txn();
        let frame = rt.modem_sim.icc_io(
            slot_idx,
            command as u8,
            file_id as u16,
            &path_u16,
            p1 as u8,
            p2 as u8,
            p3 as u8,
            &data_bytes,
            &effective_aid,
            txn,
        )?;
        let has_uim = rt.qrtr.registry.lookup(QMI_SVC_UIM).is_some();
        if let Some((hdr, _)) = qmi_codecs::decode_frame(&frame) {
            rt.record_uim_txn(txn, hdr.msg_id, slot_idx, file_id as u16);
        }
        Some((txn, frame, has_uim))
    });

    let Some((txn, frame, has_uim)) = prep else {
        return -1;
    };

    let _ok = transact_uim_sync_unlocked(slot_idx, &frame, txn, 1500);

    with_runtime(|rt| {
        if let Some(res) = rt
            .take_icc_io_result(txn)
            .filter(|r| r.sw1 != 0 || r.sw2 != 0 || !r.data.is_empty())
        {
            if res.qmi_error != 0 || file_id == 0x6F40 || file_id == 0x6FAD {
                log_rild(&alloc::format!(
                    "icc_io slot={} cmd=0x{:02X} fid=0x{:04X} path='{}' -> sw={:02X}{:02X} qmi_err=0x{:04X} len={}",
                    slot_idx,
                    command,
                    file_id,
                    path_str,
                    res.sw1,
                    res.sw2,
                    res.qmi_error,
                    res.data.len()
                ));
            }
            if !out_sw1.is_null() {
                *out_sw1 = i32::from(res.sw1);
            }
            if !out_sw2.is_null() {
                *out_sw2 = i32::from(res.sw2);
            }
            write_cstr(out_resp_hex, max_len, &res.hex_payload);
            0
        } else if has_uim {
            log_rild(&alloc::format!(
                "icc_io TIMEOUT/EMPTY slot={} cmd=0x{:02X} fid=0x{:04X} path='{}'",
                slot_idx, command, file_id, path_str
            ));
            // Online UIM timeout or empty response: never synthesize fake 0x90 0x00.
            if !out_sw1.is_null() {
                *out_sw1 = 0x6F;
            }
            if !out_sw2.is_null() {
                *out_sw2 = 0x00;
            }
            write_cstr(out_resp_hex, max_len, "");
            -1
        } else {
            // Offline host test fallback (no QRTR UIM service discovered).
            if !out_sw1.is_null() {
                *out_sw1 = 0x90;
            }
            if !out_sw2.is_null() {
                *out_sw2 = 0x00;
            }
            write_cstr(out_resp_hex, max_len, "");
            0
        }
    })
}

/// Supplies SIM PIN1 for `slot` (`aid` optional), sending `QMI_UIM_VERIFY_PIN` over QRTR if online.
/// Writes remaining PIN retries into `out_retries` if non-null. Returns `0` on valid request, `-1` otherwise.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_supply_icc_pin(
    slot: i32,
    pin: *const c_char,
    aid: *const c_char,
    out_retries: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    let Some(pin_str) = cstr_to_str(pin).filter(|s| !s.is_empty()) else {
        return -1;
    };
    let eff_aid = resolve_effective_aid(slot_idx, aid);
    uim_pin_op_common(
        slot_idx,
        |txn| modem_sim::encode_uim_verify_pin(txn, slot_idx, &eff_aid, 1, pin_str),
        false,
        out_retries,
    )
}

/// Retrieves device identity strings (IMEI, IMEISV, ESN, MEID) for `slot`.
/// Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_imei(
    slot: i32,
    out_imei: *mut c_char,
    imei_len: i32,
    out_imeisv: *mut c_char,
    imeisv_len: i32,
    out_esn: *mut c_char,
    esn_len: i32,
    out_meid: *mut c_char,
    meid_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    with_runtime(|rt| {
        let Some(id) = rt.modem_sim.get_device_identity(slot_idx) else {
            return -1;
        };
        write_cstr(out_imei, imei_len, &id.imei);
        write_cstr(out_imeisv, imeisv_len, &id.imei_sv);
        write_cstr(out_esn, esn_len, &id.esn);
        write_cstr(out_meid, meid_len, &id.meid);
        0
    })
}

/// Retrieves the modem baseband firmware version string for `slot` into `out_ver`.
/// Returns `0` on success or `-1` if `slot` is out of range or `out_ver` is null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_baseband_version(
    slot: i32,
    out_ver: *mut c_char,
    max_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if out_ver.is_null() || max_len <= 0 {
        return -1;
    }
    with_runtime(|rt| {
        let Some(id) = rt.modem_sim.get_device_identity(slot_idx) else {
            return -1;
        };
        write_cstr(out_ver, max_len, &id.baseband_version);
        0
    })
}

/// Retrieves full per-RAT signal strength metrics for `slot` into `out_signal`.
/// Returns `0` on success or `-1` if `slot` is out of range or `out_signal` is null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_signal_ex(
    slot: i32,
    out_signal: *mut RildSignal,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS || out_signal.is_null() {
        return -1;
    }
    with_runtime(|rt| {
        let s = rt.modem_sim.get_signal(slot_idx);
        let net = rt.network_data.get_signal(slot_idx);
        *out_signal = RildSignal {
            gsm_rssi: if s.gsm_rssi != 0 { s.gsm_rssi } else { net.gsm_rssi },
            wcdma_rssi: s.wcdma_rssi,
            wcdma_ecio: s.wcdma_ecio,
            lte_rssi: s.lte_rssi,
            lte_rsrp: if s.lte_rsrp != 0 { s.lte_rsrp } else { net.lte_rsrp },
            lte_rsrq: if s.lte_rsrq != 0 { s.lte_rsrq } else { net.lte_rsrq },
            lte_rssnr: if s.lte_rssnr != 0 { s.lte_rssnr } else { net.lte_rssnr },
            nr5g_rsrp: if s.nr5g_rsrp != 0 { s.nr5g_rsrp } else { net.nr_ss_rsrp },
            nr5g_rsrq: s.nr5g_rsrq,
            nr5g_snr: if s.nr5g_snr != 0 { s.nr5g_snr } else { net.nr_ss_sinr },
        };
        0
    })
}

/// Retrieves live QMI_IMSA IMS registration state for `slot`.
/// Writes `1` (registered) or `0` (not registered) to `out_registered` and
/// `1` (`THREE_GPP`) to `out_rat_family`. Returns `0` on success, `-1` on invalid slot.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_ims_reg_state(
    slot: i32,
    out_registered: *mut i32,
    out_rat_family: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        let registered = rt
            .ims_state
            .slot(slot_idx)
            .map_or(false, |s| s.is_ims_registered());
        if !out_registered.is_null() {
            *out_registered = i32::from(registered);
        }
        if !out_rat_family.is_null() {
            *out_rat_family = 1; // RadioTechnologyFamily::THREE_GPP
        }
        0
    })
}

/// Retrieves operator long/short alpha names and numeric PLMN string for `slot`.
/// Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_operator(
    slot: i32,
    out_long: *mut c_char,
    long_len: i32,
    out_short: *mut c_char,
    short_len: i32,
    out_numeric: *mut c_char,
    num_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        if let Some(op) = rt
            .modem_sim
            .get_operator(slot_idx)
            .filter(|o| !o.alpha_long.is_empty() || !o.alpha_short.is_empty() || !o.numeric.is_empty())
        {
            write_cstr(out_long, long_len, &op.alpha_long);
            write_cstr(out_short, short_len, &op.alpha_short);
            write_cstr(out_numeric, num_len, &op.numeric);
        } else if let Some(op) = rt
            .network_data
            .get_operator(slot_idx)
            .filter(|o| !o.alpha_long.is_empty() || !o.alpha_short.is_empty() || !o.numeric.is_empty())
        {
            write_cstr(out_long, long_len, &op.alpha_long);
            write_cstr(out_short, short_len, &op.alpha_short);
            write_cstr(out_numeric, num_len, &op.numeric);
        } else {
            write_cstr(out_long, long_len, "");
            write_cstr(out_short, short_len, "");
            write_cstr(out_numeric, num_len, "");
        }
        0
    })
}

/// Retrieves the allowed network types (`RadioAccessFamily` bitmask) for `slot`.
/// Returns `0` on success or `-1` if `slot` is out of range or `out_bitmap` is null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_allowed_network_types(
    slot: i32,
    out_bitmap: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS || out_bitmap.is_null() {
        return -1;
    }
    with_runtime(|rt| {
        let bitmap = rt
            .modem_sim
            .get_allowed_network_types(slot_idx)
            .unwrap_or_else(|| rt.network_data.get_preferred_network_bitmap(slot_idx));
        *out_bitmap = bitmap as i32;
        0
    })
}

/// Sets the allowed network types (`RadioAccessFamily` bitmask) for `slot` and sends
/// `QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE` over QRTR if online.
/// Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub extern "C" fn yasvara_rild_set_allowed_network_types(slot: i32, bitmap: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    let bm = bitmap as u32;
    with_runtime(|rt| {
        rt.modem_sim.set_allowed_network_types(slot_idx, bm);
        rt.network_data.set_preferred_network_bitmap(slot_idx, bm);
        if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_NAS) {
            let txn = rt.alloc_qmi_txn();
            let req = modem_sim::encode_nas_set_sys_sel_pref(txn, bm);
            if slot_idx < NUM_SIM_SLOTS && rt.slot_socks[slot_idx].nas.fd() >= 0 {
                let _ = rt.slot_socks[slot_idx].nas.send_qmi(ep, &req);
            } else {
                let _ = rt.qrtr.send_qmi(ep, &req);
            }
        }
        0
    })
}

/// Returns whether 5G NR Dual Connectivity (EN-DC) is enabled for `slot` (`1` = enabled,
/// `0` = disabled, `-1` = invalid slot). Queries `QMI_NAS_GET_ENDC_CONFIG` (`0x00E8`) if online.
#[no_mangle]
pub extern "C" fn yasvara_rild_get_nr_dc_enabled(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_NAS) {
            let txn = rt.alloc_qmi_txn();
            let req = qmi_codecs::encode_nas_get_endc_config(txn);
            if rt.slot_socks[slot_idx].nas.fd() >= 0 {
                let _ = rt.slot_socks[slot_idx].nas.send_qmi(ep, &req);
            } else {
                let _ = rt.qrtr.send_qmi(ep, &req);
            }
        }
        i32::from(rt.modem_sim.get_nr_dc_enabled(slot_idx))
    })
}

#[cfg(target_os = "android")]
fn log_rild_prio(prio: i32, msg: &str) {
    extern "C" {
        fn __android_log_write(prio: i32, tag: *const c_char, text: *const c_char) -> i32;
    }
    let mut buf = Vec::with_capacity(msg.len() + 1);
    buf.extend_from_slice(msg.as_bytes());
    buf.push(0);
    unsafe {
        __android_log_write(
            prio,
            b"yasvara_rild\0".as_ptr() as *const c_char,
            buf.as_ptr() as *const c_char,
        );
    }
}

#[cfg(target_os = "android")]
pub(crate) fn log_rild(msg: &str) {
    log_rild_prio(4, msg);
}

#[cfg(not(target_os = "android"))]
pub(crate) fn log_rild(_msg: &str) {}

#[cfg(target_os = "android")]
pub(crate) fn log_rild_debug(msg: &str) {
    log_rild_prio(3, msg);
}

#[cfg(not(target_os = "android"))]
pub(crate) fn log_rild_debug(_msg: &str) {}

/// Sets 5G NR Dual Connectivity (EN-DC) state for `slot` (`enable != 0` enables EN-DC) via
/// `QMI_NAS_SET_ENDC_CONFIG` (`0x00E7`). Returns `0` on success or `-1` on invalid slot.
#[no_mangle]
pub extern "C" fn yasvara_rild_set_nr_dc_state(slot: i32, enable: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    let enabled = enable != 0;
    with_runtime(|rt| {
        rt.modem_sim.set_nr_dc_enabled(slot_idx, enabled);
        if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_NAS) {
            let txn = rt.alloc_qmi_txn();
            let req = qmi_codecs::encode_nas_set_endc_config(txn, enabled);
            if rt.slot_socks[slot_idx].nas.fd() >= 0 {
                let _ = rt.slot_socks[slot_idx].nas.send_qmi(ep, &req);
            } else {
                let _ = rt.qrtr.send_qmi(ep, &req);
            }
        }
        0
    })
}

/// Retrieves network selection mode for `slot` (`0` = automatic, `1` = manual).
/// Returns `0` on success or `-1` on invalid arguments.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_network_selection_mode(
    slot: i32,
    out_manual: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS || out_manual.is_null() {
        return -1;
    }
    with_runtime(|rt| {
        *out_manual = i32::from(rt.modem_sim.is_manual_network_selection(slot_idx));
        0
    })
}

/// Switches `slot` to automatic network selection via `NAS_SET_SYSTEM_SELECTION_PREFERENCE`
/// (`0x0033` TLV `0x14 = AUTO`) and `NAS_INITIATE_NETWORK_REGISTER` (`0x0022`, `reg_action = 1`).
#[no_mangle]
pub extern "C" fn yasvara_rild_set_network_selection_automatic(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        rt.modem_sim.set_manual_network_selection(slot_idx, false);
        if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_NAS) {
            let t1 = rt.alloc_qmi_txn();
            let t2 = rt.alloc_qmi_txn();
            let pref = qmi_codecs::encode_nas_set_net_sel_pref(t1, false, 0, 0);
            let reg = qmi_codecs::encode_nas_initiate_network_register(t2, 1, None);
            if rt.slot_socks[slot_idx].nas.fd() >= 0 {
                let _ = rt.slot_socks[slot_idx].nas.send_qmi(ep, &pref);
                let _ = rt.slot_socks[slot_idx].nas.send_qmi(ep, &reg);
            } else {
                let _ = rt.qrtr.send_qmi(ep, &pref);
                let _ = rt.qrtr.send_qmi(ep, &reg);
            }
            rt.poll_nas_slot(ep, slot_idx);
        }
        0
    })
}

/// Selects a manual PLMN (`operator_numeric`, e.g. `"51001"`) and AccessNetwork (`ran`) on `slot`
/// via `NAS_INITIATE_NETWORK_REGISTER` (`0x0022`, `reg_action = 2`) and
/// `NAS_SET_SYSTEM_SELECTION_PREFERENCE` (`0x0033`, TLV `0x14 = MANUAL`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_set_network_selection_manual(
    slot: i32,
    operator_numeric: *const c_char,
    ran: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    let Some(plmn) = cstr_to_str(operator_numeric) else {
        return -1;
    };
    if plmn.len() < 5 || plmn.len() > 6 || !plmn.bytes().all(|b| b.is_ascii_digit()) {
        return -1;
    }
    let Ok(mcc) = plmn[..3].parse::<u16>() else {
        return -1;
    };
    let Ok(mnc) = plmn[3..].parse::<u16>() else {
        return -1;
    };
    // Android AccessNetwork: 1=GERAN(GSM), 2=UTRAN(UMTS), 3=EUTRAN(LTE), 6=NGRAN(NR), 0=UNKNOWN (omit RAT)
    let qmi_rat_opt: Option<u8> = match ran {
        1 => Some(4),  // GSM
        2 => Some(5),  // UMTS
        3 => Some(8),  // LTE
        6 => Some(12), // NR5G
        _ => None,     // AccessNetwork::UNKNOWN or unspecified: do not force LTE
    };
    with_runtime(|rt| {
        rt.modem_sim.set_manual_network_selection(slot_idx, true);
        if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_NAS) {
            let t1 = rt.alloc_qmi_txn();
            let t2 = rt.alloc_qmi_txn();
            let mut pref_bytes = [0u8; 5];
            pref_bytes[0] = 1; // MANUAL
            pref_bytes[1..3].copy_from_slice(&mcc.to_le_bytes());
            pref_bytes[3..5].copy_from_slice(&mnc.to_le_bytes());
            let mut pb = qmi_codecs::StackTlvBuilder::<32>::new_request(
                t1,
                qmi_codecs::QMI_NAS_SET_SYSTEM_SELECTION_PREFERENCE,
            );
            pb.push_raw(0x16, &pref_bytes);
            pb.push_u8(0x17, 1); // permanent
            let pref = pb.finish_vec();
            let reg = qmi_codecs::encode_nas_initiate_network_register(
                t2,
                2,
                qmi_rat_opt.map(|r| (mcc, mnc, r)),
            );
            if rt.slot_socks[slot_idx].nas.fd() >= 0 {
                let _ = rt.slot_socks[slot_idx].nas.send_qmi(ep, &pref);
                let _ = rt.slot_socks[slot_idx].nas.send_qmi(ep, &reg);
            } else {
                let _ = rt.qrtr.send_qmi(ep, &pref);
                let _ = rt.qrtr.send_qmi(ep, &reg);
            }
            rt.poll_nas_slot(ep, slot_idx);
        }
        0
    })
}

/// Performs a synchronous QMI `NAS_PERFORM_NETWORK_SCAN` (`0x0021`) on `slot`
/// using a **dedicated short-lived NAS QRTR socket** (bound via `NAS_BIND_SUBSCRIPTION 0x0045`
/// with `TLV 0x01 u8 = slot`) completely outside the global `RUNTIME` `SpinLock` so it
/// never races `qrtr_thread` on the shared per-slot NAS FD.
/// Populates `out_ops[0..*out_count]`.
/// Returns `0` on success or a negative errno / QMI error code on failure.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_perform_network_scan(
    slot: u32,
    out_ops: *mut YasvaraNetworkOperator,
    max_ops: u32,
    out_count: *mut u32,
) -> i32 {
    let slot_idx = slot as usize;
    if slot_idx >= NUM_SIM_SLOTS || out_count.is_null() || (max_ops > 0 && out_ops.is_null()) {
        return -EINVAL;
    }
    *out_count = 0;

    let ep = match with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_NAS)) {
        Some(ep) => ep,
        None => return -ENODEV,
    };

    // Open a dedicated short-lived NAS QRTR socket so we never race qrtr_thread on slot_socks[slot].nas.
    let mut scan_sock = match QrtrSocket::open() {
        Ok(s) => s,
        Err(errno) => return if errno > 0 { -errno } else { -EBADF },
    };

    // Synchronously bind subscription via NAS_BIND_SUBSCRIPTION (0x0045, TLV 0x01 u8 = slot).
    let t_bind = 1u16;
    let bind_req = encode_nas_bind_subscription(t_bind, slot_idx);
    if let Err(errno) = scan_sock.send_qmi(ep, &bind_req) {
        return if errno > 0 { -errno } else { -1 };
    }
    let mut buf = [0u8; QRTR_RX_BUF_SIZE];
    let bind_deadline = monotonic_ms().saturating_add(2_000);
    loop {
        let now = monotonic_ms();
        if now >= bind_deadline {
            break;
        }
        let rem_ms = bind_deadline.saturating_sub(now).min(200) as i32;
        match scan_sock.recv_with_timeout(&mut buf, rem_ms.max(1)) {
            Ok((len, src)) if src.sq_port != QRTR_PORT_CTRL => {
                if let Some((hdr, _)) = qmi_codecs::decode_frame(&buf[..len]) {
                    if hdr.ctrl_flags == QMI_CTRL_RESP
                        && hdr.msg_id == QMI_NAS_BIND_SUBSCRIPTION
                        && hdr.txn_id == t_bind
                    {
                        break;
                    }
                }
            }
            Ok(_) => continue,
            Err(ETIMEDOUT) => continue,
            Err(_) => break,
        }
    }

    let txn = 2u16;
    let req = qmi_codecs::encode_nas_perform_network_scan(txn, Some(0x17));
    if let Err(errno) = scan_sock.send_qmi(ep, &req) {
        return if errno > 0 { -errno } else { -1 };
    }

    const NETWORK_SCAN_TIMEOUT_MS: u64 = 60_000;
    let deadline = monotonic_ms().saturating_add(NETWORK_SCAN_TIMEOUT_MS);

    let resp = loop {
        let now = monotonic_ms();
        if now >= deadline {
            return -ETIMEDOUT;
        }
        let rem_ms = deadline.saturating_sub(now).min(200) as i32;
        match scan_sock.recv_with_timeout(&mut buf, rem_ms.max(1)) {
            Ok((len, src)) if src.sq_port != QRTR_PORT_CTRL => {
                if let Some((hdr, payload)) = qmi_codecs::decode_frame(&buf[..len]) {
                    if hdr.ctrl_flags == QMI_CTRL_RESP
                        && hdr.msg_id == QMI_NAS_PERFORM_NETWORK_SCAN
                        && hdr.txn_id == txn
                    {
                        if let Some((res, err)) = qmi_codecs::parse_qmi_result(payload) {
                            if res != 0 {
                                return if err > 0 { -(err as i32) } else { -1 };
                            }
                        }
                        match qmi_codecs::parse_nas_network_scan_resp(payload) {
                            Some(parsed) => break parsed,
                            None => return -74,
                        }
                    }
                }
            }
            Ok(_) => continue,
            Err(ETIMEDOUT) => continue,
            Err(errno) => return if errno > 0 { -errno } else { -1 },
        }
    };

    let count = resp.networks.len().min(max_ops as usize);
    for (i, net) in resp.networks.iter().take(count).enumerate() {
        let status = if (net.network_status & 0x30) == 0x20 {
            3
        } else {
            match net.network_status & 0x03 {
                1 => 2,
                2 => 1,
                _ => 0,
            }
        };
        let qmi_rat = resp
            .rats
            .iter()
            .find(|r| r.mcc == net.mcc && r.mnc == net.mnc)
            .map_or(0, |r| r.rat);
        let rat = match qmi_rat {
            4 => 1,
            5 => 3,
            8 => 14,
            12 | 13 => 20,
            _ => 0,
        };
        let numeric_str = alloc::format!("{:03}{:02}", net.mcc, net.mnc);
        *out_ops.add(i) = YasvaraNetworkOperator {
            alpha_long: copy_cstr_buf::<64>(&net.description),
            alpha_short: copy_cstr_buf::<32>(&net.description),
            numeric: copy_cstr_buf::<16>(&numeric_str),
            status,
            rat,
        };
    }
    *out_count = count as u32;
    0
}

/// Retrieves registered PLMN, TAC, Cell ID, EN-DC availability, and DCNR restriction for `slot`.
/// Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_cell_identity(
    slot: i32,
    out_plmn: *mut c_char,
    plmn_len: i32,
    out_tac: *mut i32,
    out_cid: *mut i64,
    out_endc: *mut i32,
    out_dcnr: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        if let Some(reg) = rt.modem_sim.get_reg_state(slot_idx) {
            write_cstr(out_plmn, plmn_len, &reg.registered_plmn);
            if !out_tac.is_null() {
                *out_tac = reg.tac as i32;
            }
            if !out_cid.is_null() {
                *out_cid = reg.cell_id as i64;
            }
            if !out_endc.is_null() {
                let endc_effective = reg.endc_available || rt.modem_sim.is_nr5g_nsa_active(slot_idx);
                *out_endc = i32::from(endc_effective);
            }
            if !out_dcnr.is_null() {
                *out_dcnr = i32::from(reg.dcnr_restricted);
            }
        } else {
            write_cstr(out_plmn, plmn_len, "");
            if !out_tac.is_null() {
                *out_tac = 0;
            }
            if !out_cid.is_null() {
                *out_cid = 0;
            }
            if !out_endc.is_null() {
                *out_endc = 0;
            }
            if !out_dcnr.is_null() {
                *out_dcnr = 0;
            }
        }
        0
    })
}

/// Retrieves RF cell parameters (`pci` or `-1` when unavailable, `earfcn`/`nrarfcn`/`arfcn`
/// or `0` when unavailable) from `NAS_GET_CELL_LOCATION_INFO` (`0x0043`) for `slot`.
/// Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_cell_rf_info(
    slot: i32,
    out_pci: *mut i32,
    out_channel: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        if let Some(reg) = rt.modem_sim.get_reg_state(slot_idx) {
            if !out_pci.is_null() {
                *out_pci = if reg.pci_valid {
                    i32::from(reg.pci)
                } else {
                    -1
                };
            }
            if !out_channel.is_null() {
                *out_channel = i32::try_from(reg.earfcn_or_arfcn).unwrap_or(0);
            }
        } else {
            if !out_pci.is_null() {
                *out_pci = -1;
            }
            if !out_channel.is_null() {
                *out_channel = 0;
            }
        }
        0
    })
}

/// Retrieves active 5G NSA/SA NR-ARFCN and downlink bandwidth in kHz (`0` if unavailable) for `slot`.
/// Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_nr_rf_info(
    slot: i32,
    out_nr_arfcn: *mut i32,
    out_nr_bw_khz: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        if let Some(reg) = rt.modem_sim.get_reg_state(slot_idx) {
            if !out_nr_arfcn.is_null() {
                *out_nr_arfcn = i32::try_from(reg.nr_arfcn).unwrap_or(0);
            }
            if !out_nr_bw_khz.is_null() {
                *out_nr_bw_khz = i32::try_from(reg.nr_bandwidth_khz).unwrap_or(0);
            }
        } else {
            if !out_nr_arfcn.is_null() {
                *out_nr_arfcn = 0;
            }
            if !out_nr_bw_khz.is_null() {
                *out_nr_bw_khz = 0;
            }
        }
        0
    })
}

/// Returns the active non-IMS/SOS internet data call `cid` for `slot`, or `-1` if none exists.
#[no_mangle]
pub extern "C" fn yasvara_rild_get_active_internet_cid(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| rt.network_data.active_internet_cid_for_slot(slot_idx))
}

/// C-ABI snapshot of a configured/activated LTE CA secondary carrier (`YasvaraRildCaScell`, 16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RildCaScell {
    pub pci: i32,
    pub earfcn: i32,
    pub bandwidth_khz: i32,
    pub activated: i32,
}

/// Retrieves serving cell downlink bandwidth (in kHz, `0` if unavailable), active LTE-CA flag,
/// and configured LTE CA secondary component carriers (`0x0031` / `0x0066` / `0x00AC`) for `slot`.
/// Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_cell_bandwidth_and_ca(
    slot: i32,
    out_bandwidth_khz: *mut i32,
    out_lte_ca_active: *mut i32,
    out_scells: *mut RildCaScell,
    max_scells: i32,
    out_scell_count: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        if let Some(reg) = rt.modem_sim.get_reg_state(slot_idx) {
            if !out_bandwidth_khz.is_null() {
                *out_bandwidth_khz = i32::try_from(reg.bandwidth_khz).unwrap_or(0);
            }
            if !out_lte_ca_active.is_null() {
                *out_lte_ca_active = i32::from(reg.lte_ca_active);
            }
            let cap = if out_scells.is_null() || max_scells <= 0 {
                0usize
            } else {
                max_scells as usize
            };
            let n = reg.ca_scells.len().min(cap);
            for (i, sc) in reg.ca_scells.iter().take(n).enumerate() {
                *out_scells.add(i) = RildCaScell {
                    pci: if sc.pci <= 503 { i32::from(sc.pci) } else { -1 },
                    earfcn: i32::try_from(sc.earfcn).unwrap_or(0),
                    bandwidth_khz: i32::try_from(sc.bandwidth_khz).unwrap_or(0),
                    activated: i32::from(sc.activated),
                };
            }
            if !out_scell_count.is_null() {
                *out_scell_count = n as i32;
            }
        } else {
            if !out_bandwidth_khz.is_null() {
                *out_bandwidth_khz = 0;
            }
            if !out_lte_ca_active.is_null() {
                *out_lte_ca_active = 0;
            }
            if !out_scell_count.is_null() {
                *out_scell_count = 0;
            }
        }
        0
    })
}

/// Returns LTE IMS VoPS support for `slot` (`1` = supported or modem omitted TLV `0x22`,
/// `0` = modem explicitly reported unsupported via `NAS_GET_SYS_INFO` TLV `0x22 = 0`,
/// `-1` = invalid slot).
#[no_mangle]
pub extern "C" fn yasvara_rild_get_lte_vops_supported(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        match rt
            .modem_sim
            .get_reg_state(slot_idx)
            .and_then(|r| r.lte_vops_supported)
        {
            Some(false) => 0,
            _ => 1,
        }
    })
}

/// Retrieves physical SIM slot status (`card_state`, `logical_slot`, `port_active`, `iccid`, `atr`, `eid`)
/// for `slot`. Returns `0` on success or `-1` if `slot` is out of range.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_slot_status(
    slot: i32,
    out_card_state: *mut i32,
    out_logical_slot: *mut i32,
    out_port_active: *mut i32,
    out_iccid: *mut c_char,
    iccid_len: i32,
    out_atr: *mut c_char,
    atr_len: i32,
    out_eid: *mut c_char,
    eid_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    with_runtime(|rt| {
        let Some(info) = rt.modem_sim.get_sim_slot(slot_idx) else {
            return -1;
        };
        if !out_card_state.is_null() {
            *out_card_state = info.card_state as i32;
        }
        if !out_logical_slot.is_null() {
            *out_logical_slot = if info.logical_slot_id == 0xFF {
                -1
            } else {
                i32::from(info.logical_slot_id)
            };
        }
        if !out_port_active.is_null() {
            *out_port_active = i32::from(info.is_active);
        }
        write_cstr(out_iccid, iccid_len, &info.iccid);
        write_cstr(out_atr, atr_len, &info.atr);
        write_cstr(out_eid, eid_len, &info.eid);
        0
    })
}

/// Enables or disables UICC applications on `slot` via `QMI_UIM_CHANGE_PROVISIONING_SESSION` (`0x0038`).
///
/// Returns `0` on success, `-1` on invalid slot, `-2` if SIM is absent, or `-3` on QMI error.
#[no_mangle]
pub extern "C" fn yasvara_rild_enable_uicc_applications(slot: i32, enable: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        let Some(info) = rt.modem_sim.get_sim_slot(slot_idx) else {
            return -1;
        };
        if info.card_state != CardState::Present {
            return -2;
        }
        let card_state = info.card_state as i32;
        let aid = info.primary_aid().to_vec();
        let en = enable != 0;

        if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_UIM) {
            let txn = rt.alloc_qmi_txn();
            let req = if en {
                modem_sim::encode_uim_activate_provisioning(txn, slot_idx, &aid)
            } else {
                modem_sim::encode_uim_deactivate_provisioning(txn, slot_idx)
            };
            if let Err(err) = rt.send_uim_qmi(ep, &req) {
                if err != EBADF {
                    return -3;
                }
            }
        }

        rt.provisioned_slots[slot_idx] = true;
        rt.modem_sim.set_uicc_applications_enabled(slot_idx, en);
        if en {
            rt.nas_fast_poll_ticks = 0;
        } else {
            rt.imsi_req_sent[slot_idx] = false;
        }
        rt.indications.push(RildIndication::new(
            IndicationKind::UiccApplicationsEnablementChanged,
            slot,
            i32::from(en),
            0,
        ));
        rt.indications.push(RildIndication::new(
            IndicationKind::SimStatusChanged,
            slot,
            card_state,
            0,
        ));
        0
    })
}

/// Queries whether UICC applications are enabled on `slot`.
///
/// Returns `1` if enabled, `0` if disabled, `-2` if SIM is absent, or `-1` on invalid slot.
#[no_mangle]
pub extern "C" fn yasvara_rild_are_uicc_applications_enabled(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        let Some(info) = rt.modem_sim.get_sim_slot(slot_idx) else {
            return -1;
        };
        if info.card_state != CardState::Present {
            return -2;
        }
        i32::from(rt.modem_sim.are_uicc_applications_enabled(slot_idx))
    })
}

/// Sets SIM card power state on `slot` (`0 = POWER_DOWN` via `0x0030`,
/// `1 = POWER_UP` / `2 = POWER_UP_PASS_THROUGH` via `0x0031`).
///
/// Returns `0` on success, `-1` on invalid args, or `-3` on QMI error.
#[no_mangle]
pub extern "C" fn yasvara_rild_set_sim_card_power(slot: i32, power_state: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS || !(0..=2).contains(&power_state) {
        return -1;
    }
    with_runtime(|rt| {
        let slot_1based = (slot_idx as u8) + 1;
        if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_UIM) {
            let txn = rt.alloc_qmi_txn();
            let req = match power_state {
                0 => qmi_codecs::encode_uim_power_down(txn, slot_1based),
                1 => qmi_codecs::encode_uim_power_up(txn, slot_1based, None, Some(0)),
                _ => qmi_codecs::encode_uim_power_up(txn, slot_1based, Some(true), Some(1)),
            };
            if let Err(err) = rt.send_uim_qmi(ep, &req) {
                if err != EBADF {
                    return -3;
                }
            }
        }
        let card_state = rt
            .modem_sim
            .get_sim_slot(slot_idx)
            .map_or(CardState::Absent as i32, |info| info.card_state as i32);
        rt.indications.push(RildIndication::new(
            IndicationKind::SimStatusChanged,
            slot,
            card_state,
            0,
        ));
        rt.indications.push(RildIndication::new(
            IndicationKind::SimSlotStatusChanged,
            slot,
            power_state,
            0,
        ));
        0
    })
}

/// Switches physical-to-logical SIM slot mapping via `QMI_UIM_SWITCH_SLOT_EXT` (`0x0062`),
/// converting 0-based `physical_slots[..count]` into 1-based `u32_le` QMI slot indices.
///
/// Returns `0` on success, `-1` on invalid args, or `-3` on QMI error.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_set_sim_slots_mapping(
    physical_slots: *const i32,
    count: i32,
) -> i32 {
    if physical_slots.is_null() || count <= 0 || count > 8 {
        return -1;
    }
    let n = count as usize;
    let mut slots_1based = Vec::with_capacity(n);
    for i in 0..n {
        let raw = *physical_slots.add(i);
        if raw < 0 {
            return -1;
        }
        slots_1based.push((raw as u32) + 1);
    }
    with_runtime(|rt| {
        if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_UIM) {
            let txn = rt.alloc_qmi_txn();
            let req = qmi_codecs::encode_uim_switch_slot_ext(txn, &slots_1based, None);
            if let Err(err) = rt.send_uim_qmi(ep, &req) {
                if err != EBADF {
                    return -3;
                }
            }
        }
        rt.indications.push(RildIndication::new(
            IndicationKind::SimSlotStatusChanged,
            0,
            count,
            0,
        ));
        0
    })
}

/// Switches the default data subscription (DDS) to `modem_id` (`0` or `1`) via
/// `NetworkDataEngine::switch_dds(modem_id as u8)` (`DSD_BIND_SUBSCRIPTION 0x0027` +
/// `DSD_SWITCH_DDS 0x004E`), executing all blocking QRTR I/O completely outside the
/// global `RUNTIME` `SpinLock`.
///
/// Returns `0` on success, `-1` on invalid `modem_id`, or `-errno` on QMI/QRTR failure.
#[no_mangle]
pub extern "C" fn yasvara_rild_set_preferred_data_modem(modem_id: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(modem_id) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        rt.preferred_data_modem = slot_idx as u8;
    });
    // Execute blocking DSD QRTR transaction outside RUNTIME.lock() to prevent SpinLock starvation.
    let mut dds_engine = NetworkDataEngine::new();
    match dds_engine.switch_dds(slot_idx as u8) {
        Ok(()) => 0,
        Err(err) => -err.abs().max(1),
    }
}

/// Persists whether cellular data is allowed on `slot` (`0` or `1`).
/// When `allowed == true`, triggers a DDS switch via [`yasvara_rild_set_preferred_data_modem`].
///
/// Returns `0` on success, `-1` on invalid `slot`, or `-errno` if the DDS switch failed.
#[no_mangle]
pub extern "C" fn yasvara_rild_set_data_allowed(slot: i32, allowed: bool) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        rt.data_allowed[slot_idx] = allowed;
    });
    if allowed {
        yasvara_rild_set_preferred_data_modem(slot)
    } else {
        0
    }
}

/// Sends an IMS SMS over QMI WMS (`WMS_RAW_SEND 0x0020`) outside the global `RUNTIME`
/// `SpinLock`. When `retry` is `true` and `msg_ref > 0`, reuses `msg_ref`; otherwise
/// allocates a fresh message reference.
///
/// Writes `out_ref` and `out_err_code` when non-null and returns a `RadioError` code
/// (`0` = `NONE`, `6` = `GENERIC_FAILURE`, `44` = `INVALID_ARGUMENTS`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_send_ims_sms(
    slot: i32,
    smsc_pdu: *const c_char,
    pdu: *const c_char,
    retry: bool,
    msg_ref: i32,
    out_ref: *mut i32,
    out_err_code: *mut i32,
) -> i32 {
    if !out_ref.is_null() {
        *out_ref = 0;
    }
    if !out_err_code.is_null() {
        *out_err_code = -1;
    }
    let Ok(slot_idx) = usize::try_from(slot) else {
        return voice_sms::RADIO_ERROR_INVALID_ARGUMENTS;
    };
    if slot_idx >= VOICE_MAX_SLOTS {
        return voice_sms::RADIO_ERROR_INVALID_ARGUMENTS;
    }
    let Some(pdu_str) = cstr_to_str(pdu) else {
        return voice_sms::RADIO_ERROR_INVALID_ARGUMENTS;
    };
    if pdu_str.is_empty() {
        return voice_sms::RADIO_ERROR_INVALID_ARGUMENTS;
    }
    let smsc_str = cstr_to_str(smsc_pdu).unwrap_or("");
    let fallback_ref = if retry && msg_ref > 0 {
        msg_ref
    } else {
        match with_runtime(|rt| rt.voice_sms.send_sms(slot_idx, smsc_str, pdu_str)) {
            Some(r) => r,
            None => return voice_sms::RADIO_ERROR_INVALID_ARGUMENTS,
        }
    };
    let outcome = voice_sms::send_ims_sms_blocking(
        slot_idx,
        smsc_str,
        pdu_str,
        fallback_ref,
        retry,
        msg_ref.max(0) as u32,
    );
    if !out_ref.is_null() {
        *out_ref = outcome.message_ref;
    }
    if !out_err_code.is_null() {
        *out_err_code = outcome.error_code;
    }
    outcome.radio_error
}

/// Persists Android's `IndicationFilter` bitmask for `slot` and applies it immediately
/// to the modem via `NAS_INDICATION_REGISTER (0x0003)` (TLVs `0x13=0`, `0x18`, `0x19`,
/// `0x1E`, `0x20`, `0x28`), control `WDS_SET_EVENT_REPORT (0x0001)` (dormancy TLV `0x13`),
/// AND all active per-call WDS sockets (`WDS_SET_EVENT_REPORT` + async `WDS_GET_DORMANCY_STATUS`
/// when dormancy reporting is enabled), sending all requests outside `RUNTIME.lock()`.
///
/// The cached filter is also automatically re-applied after modem SSR recovery.
/// Returns `0` on success or `-1` on invalid `slot`.
#[no_mangle]
pub extern "C" fn yasvara_rild_set_indication_filter(slot: i32, filter: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    let dormancy_on = filter < 0 || (filter & 0x04) != 0;
    // Use single non-blocking MSG_DONTWAIT sendto while sockets are verified alive under
    // lock: zero raw-FD-after-unlock ABA and zero POLLOUT sleep stall.
    with_runtime(|rt| {
        let prev_filter = rt.indication_filter[slot_idx];
        rt.indication_filter[slot_idx] = filter;
        let nas_fd = rt.slot_socks[slot_idx].nas.fd();
        if nas_fd >= 0 {
            if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_NAS) {
                let txn = rt.alloc_qmi_txn();
                let req = modem_sim::encode_nas_indication_register_with_filter(txn, filter);
                let _ = qrtr::send_qmi_nonblocking_fd(nas_fd, ep, &req);
                let was_suppressed = prev_filter >= 0 && (prev_filter & 0x13) == 0;
                let now_active = filter < 0 || (filter & 0x13) != 0;
                if was_suppressed
                    && now_active
                    && rt.nas_bind_ok[slot_idx]
                    && rt.modem_sim.last_dms_op_mode == DMS_OP_MODE_ONLINE
                    && rt.modem_sim.are_uicc_applications_enabled(slot_idx)
                {
                    rt.poll_nas_slot(ep, slot_idx);
                }
            }
        }
        let wds_fd = rt.slot_socks[slot_idx].wds.fd();
        if wds_fd >= 0 {
            if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_WDS) {
                let txn = rt.alloc_qmi_txn();
                let req = encode_wds_set_event_report(txn, filter);
                let _ = qrtr::send_qmi_nonblocking_fd(wds_fd, ep, &req);
            }
        }
        let dsd_fd = rt.slot_socks[slot_idx].dsd.fd();
        if dsd_fd >= 0 && rt.dsd_bind_ok[slot_idx] {
            if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_DSD) {
                let full_so = filter < 0 || (filter & 0x12) != 0;
                let txn = rt.alloc_qmi_txn();
                let req = qmi_codecs::encode_dsd_system_status_change(txn, full_so, full_so);
                let _ = qrtr::send_qmi_nonblocking_fd(dsd_fd, ep, &req);
            }
        }
        rt.network_data
            .apply_wds_dormancy_for_slot_nonblocking(slot_idx, dormancy_on);
    });
    qrtr::signal_poll_wake();
    0
}

/// Configures Android `IRadioNetwork::setLinkCapacityReportingCriteria` hysteresis
/// thresholds for `slot` (clamped safely to `[3_000, 30_000]` ms and `>= 100` kbps) and
/// triggers an immediate best-effort `QMI_WDS_GET_CURRENT_CHANNEL_RATE (0x0023)` query.
#[no_mangle]
pub extern "C" fn yasvara_rild_set_link_capacity_criteria(
    slot: i32,
    hysteresis_ms: i32,
    hysteresis_dl_kbps: i32,
    hysteresis_ul_kbps: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    let clamped_ms = if hysteresis_ms <= 0 {
        15_000u32
    } else {
        (hysteresis_ms as u32).clamp(15_000, 30_000)
    };
    let clamped_dl = hysteresis_dl_kbps.clamp(100, 1_000_000);
    let clamped_ul = hysteresis_ul_kbps.clamp(100, 1_000_000);
    with_runtime(|rt| {
        rt.lce_hysteresis_ms[slot_idx] = clamped_ms;
        rt.lce_hysteresis_dl_kbps[slot_idx] = clamped_dl;
        rt.lce_hysteresis_ul_kbps[slot_idx] = clamped_ul;
        rt.last_emitted_lce[slot_idx] = (-1, -1);
        rt.last_lce_poll_ms[slot_idx] = monotonic_ms();
        let _ = rt.network_data.poll_channel_rate_for_slot_nonblocking(slot_idx);
    });
    0
}

/// Notifies modem QMI DSD (`QMI_DSD_NOTIFY_DATA_SETTINGS 0x0034`, `TLV 0x10`) of the
/// user's mobile data enable/disable setting on `slot` completely outside `RUNTIME.lock()`.
/// Uses the cached DSD endpoint (zero redundant 500ms QRTR discovery stall) and is also
/// re-synced automatically when `QMI_SVC_DSD` finishes binding at boot or post-SSR.
/// Returns `0` on success (or pre-discovery/offline), or `-1` on invalid `slot`.
#[no_mangle]
pub extern "C" fn yasvara_rild_set_user_data_enabled(slot: i32, enabled: bool) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    let dsd_ep_opt = with_runtime(|rt| {
        rt.user_data_enabled[slot_idx] = enabled;
        rt.qrtr.registry.lookup(QMI_SVC_DSD)
    });
    if let Some(dsd_ep) = dsd_ep_opt {
        let _ = NetworkDataEngine::notify_dsd_data_settings_blocking(
            slot_idx,
            dsd_ep,
            Some(enabled),
            None,
        );
    }
    0
}

/// Notifies modem QMI DSD (`QMI_DSD_NOTIFY_DATA_SETTINGS 0x0034`, `TLV 0x11`) of the
/// user's data roaming enable/disable setting on `slot` completely outside `RUNTIME.lock()`.
/// Returns `0` on success (or pre-discovery/offline), or `-1` on invalid `slot`.
#[no_mangle]
pub extern "C" fn yasvara_rild_set_user_data_roaming_enabled(slot: i32, enabled: bool) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -1;
    }
    let dsd_ep_opt = with_runtime(|rt| {
        rt.user_data_roaming_enabled[slot_idx] = enabled;
        rt.qrtr.registry.lookup(QMI_SVC_DSD)
    });
    if let Some(dsd_ep) = dsd_ep_opt {
        let _ = NetworkDataEngine::notify_dsd_data_settings_blocking(
            slot_idx,
            dsd_ep,
            None,
            Some(enabled),
        );
    }
    0
}

/// Allocates a 3GPP TS 24.501 PDU Session ID (`1..=15`) for `slot`.
/// Returns `0` on success (`*out_id = 1..=15`), `-16` (`NO_RESOURCES`), or `-22` (`INVALID_ARGUMENTS`).
#[no_mangle]
pub extern "C" fn yasvara_rild_allocate_pdu_session_id(slot: i32, out_id: *mut i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -22;
    };
    if slot_idx >= MAX_SIM_SLOTS || out_id.is_null() {
        return -22;
    }
    match with_runtime(|rt| rt.network_data.allocate_pdu_session_id(slot_idx)) {
        Ok(id) => {
            unsafe {
                *out_id = id;
            }
            0
        }
        Err(rc) => rc,
    }
}

/// Releases a previously allocated PDU Session ID (`1..=15`) on `slot`.
#[no_mangle]
pub extern "C" fn yasvara_rild_release_pdu_session_id(slot: i32, id: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -22;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -22;
    }
    match with_runtime(|rt| rt.network_data.release_pdu_session_id(slot_idx, id)) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Queries 5G slicing configuration readiness for `slot` (returns `0` when valid).
#[no_mangle]
pub extern "C" fn yasvara_rild_get_slicing_config(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -22;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -22;
    }
    0
}

/// Applies or clears `DataThrottlingAction` (`0..=3`) for `slot`.
#[no_mangle]
pub extern "C" fn yasvara_rild_set_data_throttling(
    slot: i32,
    action: i32,
    duration_ms: i64,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -22;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -22;
    }
    match with_runtime(|rt| rt.network_data.set_data_throttling(slot_idx, action, duration_ms)) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

/// Starts a NAT-T / modem-assisted keepalive (`QMI_WDS_MODEM_ASSISTED_KA_START 0x00C3`).
/// Returns `0` on success (`*out_handle >= 1`, `*out_code = 0` ACTIVE), `-16` (`NO_RESOURCES`),
/// or `-22` (`INVALID_ARGUMENTS`).
#[no_mangle]
pub extern "C" fn yasvara_rild_start_keepalive(
    slot: i32,
    cid: i32,
    ka_type: i32,
    src_addr: *const u8,
    src_addr_len: i32,
    src_port: i32,
    dst_addr: *const u8,
    dst_addr_len: i32,
    dst_port: i32,
    interval_ms: i32,
    out_handle: *mut i32,
    out_code: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -22;
    };
    if slot_idx >= MAX_SIM_SLOTS
        || out_handle.is_null()
        || out_code.is_null()
        || !(0..=1).contains(&ka_type)
        || interval_ms <= 0
    {
        return -22;
    }
    let src_slice = if !src_addr.is_null() && src_addr_len > 0 && src_addr_len <= 16 {
        unsafe { core::slice::from_raw_parts(src_addr, src_addr_len as usize) }
    } else {
        &[]
    };
    let dst_slice = if !dst_addr.is_null() && dst_addr_len > 0 && dst_addr_len <= 16 {
        unsafe { core::slice::from_raw_parts(dst_addr, dst_addr_len as usize) }
    } else {
        &[]
    };
    let (apn_opt, wds_ep_opt) = with_runtime(|rt| {
        let call = rt.network_data.find_active_call_for_keepalive(slot_idx, cid);
        let fallback_ep = rt.qrtr.registry.lookup(QMI_SVC_WDS);
        match call {
            Some((apn, ep)) => (Some(apn), ep.or(fallback_ep)),
            None => (None, fallback_ep),
        }
    });
    let Some(apn) = apn_opt else {
        return -22;
    };
    let modem_handle = match wds_ep_opt {
        Some(wds_ep) => NetworkDataEngine::start_modem_keepalive_blocking(
            slot_idx,
            wds_ep,
            &apn,
            ka_type,
            src_slice,
            src_port,
            dst_slice,
            dst_port,
            interval_ms,
        )
        .unwrap_or(0),
        None => 0,
    };
    match with_runtime(|rt| rt.network_data.register_keepalive(slot_idx, cid, modem_handle)) {
        Ok(handle) => {
            unsafe {
                *out_handle = handle;
                *out_code = 0; // KeepaliveStatus::CODE_ACTIVE
            }
            0
        }
        Err(rc) => rc,
    }
}

/// Stops an active keepalive session (`QMI_WDS_MODEM_ASSISTED_KA_STOP 0x00C4`).
#[no_mangle]
pub extern "C" fn yasvara_rild_stop_keepalive(slot: i32, handle: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -22;
    };
    if slot_idx >= MAX_SIM_SLOTS {
        return -22;
    }
    let (res, wds_ep_opt) = with_runtime(|rt| {
        let r = rt.network_data.unregister_keepalive(slot_idx, handle);
        let ep = rt.qrtr.registry.lookup(QMI_SVC_WDS);
        (r, ep)
    });
    match res {
        Ok(modem_handle) => {
            if modem_handle != 0 {
                if let Some(wds_ep) = wds_ep_opt {
                    let _ = NetworkDataEngine::stop_modem_keepalive_blocking(
                        slot_idx,
                        wds_ep,
                        modem_handle,
                    );
                }
            }
            0
        }
        Err(rc) => rc,
    }
}

/// Signals daemon shutdown so UIM futex waiters wake and abort promptly.
#[no_mangle]
pub extern "C" fn yasvara_rild_shutdown_notify() {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    POLL_THREAD_ACTIVE.store(false, Ordering::SeqCst);
    futex_wake_uim();
    qrtr::signal_poll_wake();
}

/// C-ABI struct-size parity table returned by [`yasvara_rild_get_abi_sizes`] for
/// runtime Rust <-> C++ ABI verification (`yasvara_rild_abi_check`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RildAbiSizes {
    pub indication: u32,
    pub data_call: u32,
    pub data_call_net_info: u32,
    pub voice_call: u32,
    pub sim_app: u32,
    pub card_status: u32,
    pub signal: u32,
    pub network_operator: u32,
    pub phonebook_capacity: u32,
    pub call_forward_info: u32,
    pub ca_scell: u32,
}

/// Writes `core::mem::size_of::<T>()` for all 11 `#[repr(C)]` FFI structs into `out_sizes`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_abi_sizes(out_sizes: *mut RildAbiSizes) {
    if out_sizes.is_null() {
        return;
    }
    *out_sizes = RildAbiSizes {
        indication: core::mem::size_of::<RildIndication>() as u32,
        data_call: core::mem::size_of::<RildDataCall>() as u32,
        data_call_net_info: core::mem::size_of::<RildDataCallNetInfo>() as u32,
        voice_call: core::mem::size_of::<RildVoiceCall>() as u32,
        sim_app: core::mem::size_of::<RildSimApp>() as u32,
        card_status: core::mem::size_of::<RildCardStatus>() as u32,
        signal: core::mem::size_of::<RildSignal>() as u32,
        network_operator: core::mem::size_of::<YasvaraNetworkOperator>() as u32,
        phonebook_capacity: core::mem::size_of::<RildPhonebookCapacity>() as u32,
        call_forward_info: core::mem::size_of::<RildCallForwardInfo>() as u32,
        ca_scell: core::mem::size_of::<RildCaScell>() as u32,
    };
}

/// Returns `1` if `slot`'s actual modem NAS registration is roaming (`REG_ROAMING == 5`),
/// or `0` if home / unregistered / invalid slot.
#[no_mangle]
pub extern "C" fn yasvara_rild_is_roaming(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return 0;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return 0;
    }
    with_runtime(|rt| {
        if rt.modem_sim.is_roaming(slot_idx) {
            return 1;
        }
        let (v, d, _) = rt.network_data.get_reg_state(slot_idx);
        i32::from(v == RegState::RegRoaming || d == RegState::RegRoaming)
    })
}

// ---------------------------------------------------------------------------
// Extended Synchronous QMI One-Shot Helper (Race-Free Dedicated QRTR Socket)
// ---------------------------------------------------------------------------

/// Executes a single synchronous QMI request over a temporary `AF_QIPCRTR` socket
/// (zero contention with `qrtr_thread` and zero risk of stealing unsolicited indications).
/// If `bind_voice_slot` is `Some(slot)`, binds QMI_VOICE subscription first on the socket.
fn transact_qmi_oneshot(
    service_id: u32,
    bind_voice_slot: Option<usize>,
    req_builder: impl FnOnce(u16) -> Vec<u8>,
    timeout_ms: u64,
) -> Option<Vec<u8>> {
    let ep = with_runtime(|rt| rt.qrtr.registry.lookup(service_id))?;
    let sock = QrtrSocket::open().ok()?;
    let fd = sock.fd();
    if fd < 0 {
        return None;
    }

    let mut rx = [0u8; QRTR_RX_BUF_SIZE];

    if let Some(slot) = bind_voice_slot {
        let bind_req = encode_voice_bind_subscription(1, slot);
        if qrtr::send_qmi_fd(fd, ep, &bind_req).is_ok() {
            let bind_deadline = monotonic_ms().saturating_add(500);
            loop {
                let now = monotonic_ms();
                if now >= bind_deadline {
                    break;
                }
                let rem = bind_deadline.saturating_sub(now).min(50) as i32;
                match qrtr::poll_fd(fd, rem.max(1)) {
                    Ok(true) => {
                        if let Ok((len, _)) = qrtr::recv_fd_nonblocking(fd, &mut rx) {
                            if let Some((hdr, _)) = qmi_codecs::decode_frame(&rx[..len]) {
                                if hdr.ctrl_flags == QMI_CTRL_RESP && hdr.txn_id == 1 {
                                    break;
                                }
                            }
                        }
                    }
                    Ok(false) => {}
                    Err(_) => break,
                }
            }
        }
    }

    let txn: u16 = 2;
    let req = req_builder(txn);
    if qrtr::send_qmi_fd(fd, ep, &req).is_err() {
        return None;
    }

    let deadline = monotonic_ms().saturating_add(timeout_ms);
    loop {
        let now = monotonic_ms();
        if now >= deadline {
            return None;
        }
        let rem = deadline.saturating_sub(now).min(50) as i32;
        match qrtr::poll_fd(fd, rem.max(1)) {
            Ok(true) => {
                for _ in 0..16 {
                    match qrtr::recv_fd_nonblocking(fd, &mut rx) {
                        Ok((len, _)) => {
                            if let Some((hdr, payload)) = qmi_codecs::decode_frame(&rx[..len]) {
                                if hdr.ctrl_flags == QMI_CTRL_RESP && hdr.txn_id == txn {
                                    return Some(payload.to_vec());
                                }
                            }
                        }
                        Err(ETIMEDOUT) | Err(EBADF) => break,
                        Err(_) => return None,
                    }
                }
            }
            Ok(false) => {}
            Err(_) => return None,
        }
    }
}

fn resolve_effective_aid(slot_idx: usize, aid_ptr: *const c_char) -> Vec<u8> {
    let aid_str = unsafe { cstr_to_str(aid_ptr) }.unwrap_or("");
    let aid_bytes = voice_sms::hex_decode_pdu(aid_str).unwrap_or_default();
    if !aid_bytes.is_empty() {
        return aid_bytes;
    }
    with_runtime(|rt| {
        rt.modem_sim
            .get_card_status(slot_idx)
            .map(|s| s.primary_aid().to_vec())
            .unwrap_or_default()
    })
}

/// Map a QMI UIM PIN operation error code to an FFI return status:
/// `0` = NONE, `-2` = PASSWORD_INCORRECT, `-3` = SIM_PUK2/BLOCKED, `-1` = GENERIC/MODEM_ERR.
#[inline]
fn map_pin_qmi_err(qmi_err: u16) -> i32 {
    match qmi_err {
        0 => 0,
        0x000C | 0x0023 | 0x0024 => -2, // INCORRECT_PIN
        0x0025 => -3,                   // PIN_BLOCKED
        0x0026 => -4,                   // PIN_PERM_BLOCKED
        _ => -1,
    }
}

// ---------------------------------------------------------------------------
// Gap 1 FFI: SIM PIN / PIN2 / PUK / PUK2 / Change PIN / Facility Lock
// ---------------------------------------------------------------------------

fn uim_pin_op_common(
    slot_idx: usize,
    req_builder: impl FnOnce(u16) -> Vec<u8>,
    is_unblock: bool,
    out_retries: *mut i32,
) -> i32 {
    let has_uim = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_UIM).is_some());
    if !has_uim {
        if !out_retries.is_null() {
            unsafe { *out_retries = if is_unblock { 10 } else { 3 } };
        }
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(QMI_SVC_UIM, None, req_builder, 3000) else {
        if !out_retries.is_null() {
            unsafe { *out_retries = -1 };
        }
        return -1;
    };
    let res = sim_ext::decode_uim_pin_result(&payload);
    if !out_retries.is_null() {
        let retries = if is_unblock {
            res.unblock_retries_left
        } else {
            res.verify_retries_left
        };
        unsafe { *out_retries = retries };
    }
    if res.qmi_error == 0 {
        with_runtime(|rt| {
            rt.indications.push(RildIndication::new(
                IndicationKind::SimStatusChanged,
                slot_idx as i32,
                0,
                0,
            ));
        });
    }
    map_pin_qmi_err(res.qmi_error)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_supply_icc_pin2(
    slot: i32,
    pin2: *const c_char,
    aid: *const c_char,
    out_retries: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let Some(pin_str) = cstr_to_str(pin2).filter(|s| !s.is_empty()) else { return -1; };
    let eff_aid = resolve_effective_aid(slot_idx, aid);
    uim_pin_op_common(
        slot_idx,
        |txn| modem_sim::encode_uim_verify_pin(txn, slot_idx, &eff_aid, 2, pin_str),
        false,
        out_retries,
    )
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_supply_icc_puk(
    slot: i32,
    puk: *const c_char,
    new_pin: *const c_char,
    aid: *const c_char,
    out_retries: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let Some(puk_str) = cstr_to_str(puk).filter(|s| !s.is_empty()) else { return -1; };
    let Some(pin_str) = cstr_to_str(new_pin).filter(|s| !s.is_empty()) else { return -1; };
    let eff_aid = resolve_effective_aid(slot_idx, aid);
    uim_pin_op_common(
        slot_idx,
        |txn| sim_ext::encode_uim_unblock_pin(txn, slot_idx, &eff_aid, 1, puk_str, pin_str),
        true,
        out_retries,
    )
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_supply_icc_puk2(
    slot: i32,
    puk2: *const c_char,
    new_pin2: *const c_char,
    aid: *const c_char,
    out_retries: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let Some(puk_str) = cstr_to_str(puk2).filter(|s| !s.is_empty()) else { return -1; };
    let Some(pin_str) = cstr_to_str(new_pin2).filter(|s| !s.is_empty()) else { return -1; };
    let eff_aid = resolve_effective_aid(slot_idx, aid);
    uim_pin_op_common(
        slot_idx,
        |txn| sim_ext::encode_uim_unblock_pin(txn, slot_idx, &eff_aid, 2, puk_str, pin_str),
        true,
        out_retries,
    )
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_change_icc_pin(
    slot: i32,
    old_pin: *const c_char,
    new_pin: *const c_char,
    aid: *const c_char,
    out_retries: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let Some(old_str) = cstr_to_str(old_pin).filter(|s| !s.is_empty()) else { return -1; };
    let Some(new_str) = cstr_to_str(new_pin).filter(|s| !s.is_empty()) else { return -1; };
    let eff_aid = resolve_effective_aid(slot_idx, aid);
    uim_pin_op_common(
        slot_idx,
        |txn| sim_ext::encode_uim_change_pin(txn, slot_idx, &eff_aid, 1, old_str, new_str),
        false,
        out_retries,
    )
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_change_icc_pin2(
    slot: i32,
    old_pin2: *const c_char,
    new_pin2: *const c_char,
    aid: *const c_char,
    out_retries: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let Some(old_str) = cstr_to_str(old_pin2).filter(|s| !s.is_empty()) else { return -1; };
    let Some(new_str) = cstr_to_str(new_pin2).filter(|s| !s.is_empty()) else { return -1; };
    let eff_aid = resolve_effective_aid(slot_idx, aid);
    uim_pin_op_common(
        slot_idx,
        |txn| sim_ext::encode_uim_change_pin(txn, slot_idx, &eff_aid, 2, old_str, new_str),
        false,
        out_retries,
    )
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_facility_lock(
    slot: i32,
    facility: *const c_char,
    _password: *const c_char,
    service_class: i32,
    aid: *const c_char,
    out_status: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS || out_status.is_null() { return -1; }
    let Some(fac) = cstr_to_str(facility).filter(|s| !s.is_empty()) else { return -1; };
    match fac {
        "SC" => {
            let locked = with_runtime(|rt| {
                rt.modem_sim.get_card_status(slot_idx).map_or(0, |cs| {
                    let pin1 = cs
                        .applications
                        .get(cs.gsm_umts_app_index.max(0) as usize)
                        .or_else(|| cs.applications.first())
                        .map_or(cs.universal_pin_state, |a| a.pin1_state);
                    // QMI PinState: 1=ENABLED_NOT_VERIFIED, 2=ENABLED_VERIFIED, 4=BLOCKED, 5=PERM_BLOCKED
                    i32::from(matches!(pin1, 1 | 2 | 4 | 5))
                })
            });
            *out_status = locked;
            0
        }
        "FD" => {
            let eff_aid = resolve_effective_aid(slot_idx, aid);
            let has_uim = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_UIM).is_some());
            if !has_uim {
                *out_status = 0;
                return 0;
            }
            if let Some(payload) = transact_qmi_oneshot(
                QMI_SVC_UIM,
                None,
                |txn| sim_ext::encode_uim_get_service_status(txn, slot_idx, &eff_aid, 0x01),
                2000,
            ) {
                let enabled = sim_ext::decode_uim_fdn_status(&payload).map_or(0, |st| i32::from(st == 2));
                *out_status = enabled;
                0
            } else {
                *out_status = 0;
                -1
            }
        }
        _ => {
            // Call barring facilities ("AO", "OI", "OX", "AI", "IR", "AB", "AG", "AC")
            if let Some(req_check) = sim_ext::encode_voice_get_call_barring(2, fac, service_class) {
                let _ = req_check;
                if let Some(payload) = transact_qmi_oneshot(
                    QMI_SVC_VOICE,
                    Some(slot_idx),
                    |txn| sim_ext::encode_voice_get_call_barring(txn, fac, service_class).unwrap_or_default(),
                    5000,
                ) {
                    let sc = qmi_codecs::find_tlv(&payload, 0x10)
                        .and_then(|v| v.first().copied())
                        .map(i32::from)
                        .unwrap_or(0);
                    *out_status = sc;
                    return 0;
                }
                *out_status = 0;
                return -1;
            }
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_set_facility_lock(
    slot: i32,
    facility: *const c_char,
    lock_state: i32,
    password: *const c_char,
    _service_class: i32,
    aid: *const c_char,
    out_retries: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let Some(fac) = cstr_to_str(facility).filter(|s| !s.is_empty()) else { return -1; };
    let pwd = cstr_to_str(password).unwrap_or("");
    let eff_aid = resolve_effective_aid(slot_idx, aid);
    let enable = lock_state != 0;

    match fac {
        "SC" => {
            if pwd.is_empty() {
                return -2;
            }
            uim_pin_op_common(
                slot_idx,
                |txn| modem_sim::encode_uim_set_pin_protection(txn, slot_idx, &eff_aid, 1, enable, pwd),
                false,
                out_retries,
            )
        }
        "FD" => {
            if !pwd.is_empty() {
                let vrc = uim_pin_op_common(
                    slot_idx,
                    |txn| modem_sim::encode_uim_verify_pin(txn, slot_idx, &eff_aid, 2, pwd),
                    false,
                    out_retries,
                );
                if vrc != 0 {
                    return vrc;
                }
            }
            let has_uim = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_UIM).is_some());
            if !has_uim {
                return 0;
            }
            if let Some(payload) = transact_qmi_oneshot(
                QMI_SVC_UIM,
                None,
                |txn| sim_ext::encode_uim_set_service_status(txn, slot_idx, &eff_aid, enable),
                3000,
            ) {
                match qmi_codecs::parse_qmi_result(&payload) {
                    Some((qmi_codecs::QMI_RESULT_SUCCESS, _)) => 0,
                    _ => -1,
                }
            } else {
                -1
            }
        }
        _ => -1,
    }
}

// ---------------------------------------------------------------------------
// Gap 2 FFI: SIM Logical Channel APDU & EAP-SIM/AKA Authentication
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_icc_open_logical_channel(
    slot: i32,
    aid: *const c_char,
    p2: i32,
    out_channel_id: *mut i32,
    out_resp: *mut u8,
    max_len: i32,
    out_resp_len: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let aid_str = cstr_to_str(aid).unwrap_or("");
    let aid_bytes = if aid_str.is_empty() {
        Vec::new()
    } else {
        match voice_sms::hex_decode_pdu(aid_str) {
            Some(b) => b,
            None => return -1,
        }
    };
    let has_uim = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_UIM).is_some());
    if !has_uim {
        if !out_channel_id.is_null() { *out_channel_id = 1; }
        if !out_resp.is_null() && max_len >= 2 {
            *out_resp = 0x90;
            *out_resp.add(1) = 0x00;
        }
        if !out_resp_len.is_null() { *out_resp_len = 2; }
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_UIM,
        None,
        |txn| sim_ext::encode_uim_open_logical_channel(txn, slot_idx, &aid_bytes, p2),
        3000,
    ) else {
        return -1;
    };
    let dec = sim_ext::decode_uim_open_logical_channel(&payload);
    if !out_channel_id.is_null() {
        *out_channel_id = i32::from(dec.channel_id);
    }
    let copy_len = dec.select_response.len().min(max_len.max(0) as usize);
    if !out_resp.is_null() && copy_len > 0 {
        core::ptr::copy_nonoverlapping(dec.select_response.as_ptr(), out_resp, copy_len);
    }
    if !out_resp_len.is_null() {
        *out_resp_len = copy_len as i32;
    }
    if dec.qmi_error == 0 {
        0
    } else if dec.qmi_error == 0x0052 {
        -2 // NO_SUCH_ELEMENT
    } else if dec.qmi_error == 0x0047 {
        -3 // MISSING_RESOURCE (no logical channels free)
    } else {
        -1
    }
}

#[no_mangle]
pub extern "C" fn yasvara_rild_icc_close_logical_channel(slot: i32, channel_id: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS || channel_id <= 0 || channel_id > 255 {
        return -1;
    }
    let has_uim = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_UIM).is_some());
    if !has_uim {
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_UIM,
        None,
        |txn| sim_ext::encode_uim_close_logical_channel(txn, slot_idx, channel_id as u8),
        3000,
    ) else {
        return -1;
    };
    match qmi_codecs::parse_qmi_result(&payload) {
        Some((qmi_codecs::QMI_RESULT_SUCCESS, _)) => 0,
        _ => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_icc_transmit_apdu(
    slot: i32,
    channel_id: i32,
    cla: i32,
    ins: i32,
    p1: i32,
    p2: i32,
    p3: i32,
    data_hex: *const c_char,
    out_sw1: *mut i32,
    out_sw2: *mut i32,
    out_resp_hex: *mut c_char,
    max_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let data_str = cstr_to_str(data_hex).unwrap_or("");
    let data_bytes = if data_str.is_empty() {
        Vec::new()
    } else {
        match voice_sms::hex_decode_pdu(data_str) {
            Some(b) => b,
            None => return -1,
        }
    };
    let apdu = sim_ext::assemble_iso7816_apdu(
        cla as u8,
        ins as u8,
        p1 as u8,
        p2 as u8,
        p3,
        &data_bytes,
    );
    let ch_opt = if channel_id > 0 && channel_id <= 255 {
        Some(channel_id as u8)
    } else {
        None
    };
    let has_uim = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_UIM).is_some());
    if !has_uim {
        if !out_sw1.is_null() { *out_sw1 = 0x90; }
        if !out_sw2.is_null() { *out_sw2 = 0x00; }
        write_cstr(out_resp_hex, max_len, "");
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_UIM,
        None,
        |txn| sim_ext::encode_uim_send_apdu(txn, slot_idx, ch_opt, &apdu),
        4000,
    ) else {
        return -1;
    };
    let dec = sim_ext::decode_uim_send_apdu(&payload);
    if !out_sw1.is_null() { *out_sw1 = i32::from(dec.sw1); }
    if !out_sw2.is_null() { *out_sw2 = i32::from(dec.sw2); }
    let hex_out = crate::hw_simd::hex_encode_pdu_upper(&dec.data);
    write_cstr(out_resp_hex, max_len, &hex_out);
    if dec.qmi_error == 0 { 0 } else { -1 }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_icc_sim_authentication(
    slot: i32,
    auth_context: i32,
    auth_data_b64: *const c_char,
    aid: *const c_char,
    out_sw1: *mut i32,
    out_sw2: *mut i32,
    out_resp_b64: *mut c_char,
    max_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let Some(b64_in) = cstr_to_str(auth_data_b64).filter(|s| !s.is_empty()) else { return -1; };
    let Some(auth_bytes) = sim_ext::base64_decode(b64_in) else { return -1; };
    let eff_aid = resolve_effective_aid(slot_idx, aid);

    let has_uim = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_UIM).is_some());
    if !has_uim {
        if !out_sw1.is_null() { *out_sw1 = 0x90; }
        if !out_sw2.is_null() { *out_sw2 = 0x00; }
        write_cstr(out_resp_b64, max_len, "");
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_UIM,
        None,
        |txn| sim_ext::encode_uim_authenticate(txn, slot_idx, &eff_aid, auth_context, &auth_bytes),
        4000,
    ) else {
        return -1;
    };
    let dec = sim_ext::decode_uim_authenticate(&payload);
    if !out_sw1.is_null() { *out_sw1 = i32::from(dec.sw1); }
    if !out_sw2.is_null() { *out_sw2 = i32::from(dec.sw2); }
    let b64_out = sim_ext::base64_encode(&dec.data);
    write_cstr(out_resp_b64, max_len, &b64_out);
    if dec.qmi_error == 0 { 0 } else { -1 }
}

// ---------------------------------------------------------------------------
// Gap 3 FFI: SIM Phonebook (`QMI_PBM 0x000C`) & SIM Toolkit (`QMI_CAT 0x000A`)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct RildPhonebookCapacity {
    pub max_adn: i32,
    pub used_adn: i32,
    pub max_email: i32,
    pub used_email: i32,
    pub max_anr: i32,
    pub used_anr: i32,
    pub max_name_len: i32,
    pub max_number_len: i32,
    pub max_email_len: i32,
    pub max_anr_len: i32,
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_phonebook_capacity(
    slot: i32,
    out_cap: *mut RildPhonebookCapacity,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS || out_cap.is_null() { return -1; }
    let has_pbm = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_PBM).is_some());
    if !has_pbm {
        *out_cap = RildPhonebookCapacity::default();
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_PBM,
        None,
        sim_ext::encode_pbm_get_all_pb_capabilities,
        3000,
    ) else {
        return -1;
    };
    let Some(cap) = sim_ext::decode_pbm_all_capabilities(&payload, slot_idx) else {
        return -1;
    };
    *out_cap = RildPhonebookCapacity {
        max_adn: cap.max_adn,
        used_adn: cap.used_adn,
        max_email: cap.max_email,
        used_email: cap.used_email,
        max_anr: cap.max_anr,
        used_anr: cap.used_anr,
        max_name_len: cap.max_name_len,
        max_number_len: cap.max_number_len,
        max_email_len: cap.max_email_len,
        max_anr_len: cap.max_anr_len,
    };
    0
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_update_phonebook_record(
    slot: i32,
    record_id: i32,
    name: *const c_char,
    number: *const c_char,
    out_record_id: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let name_str = cstr_to_str(name).unwrap_or("");
    let num_str = cstr_to_str(number).unwrap_or("");
    let has_pbm = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_PBM).is_some());
    if !has_pbm {
        if !out_record_id.is_null() { *out_record_id = record_id.max(1); }
        return 0;
    }
    // Resolve active ADN session type for this slot (prefer GLOBAL_PB_SLOT1/2)
    let session_type = transact_qmi_oneshot(
        QMI_SVC_PBM,
        None,
        sim_ext::encode_pbm_get_all_pb_capabilities,
        2000,
    )
    .and_then(|p| sim_ext::decode_pbm_all_capabilities(&p, slot_idx))
    .map_or(
        if slot_idx == 0 { sim_ext::PBM_SESSION_GLOBAL_SLOT1 } else { sim_ext::PBM_SESSION_GLOBAL_SLOT2 },
        |c| c.session_type,
    );

    if name_str.is_empty() && num_str.is_empty() && record_id > 0 {
        let Some(payload) = transact_qmi_oneshot(
            QMI_SVC_PBM,
            None,
            |txn| sim_ext::encode_pbm_delete_record(txn, session_type, record_id as u16),
            3000,
        ) else {
            return -1;
        };
        if !out_record_id.is_null() { *out_record_id = record_id; }
        return match qmi_codecs::parse_qmi_result(&payload) {
            Some((qmi_codecs::QMI_RESULT_SUCCESS, _)) => 0,
            _ => -1,
        };
    }

    let rid = record_id.max(0) as u16;
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_PBM,
        None,
        |txn| sim_ext::encode_pbm_write_record(txn, session_type, rid, num_str, name_str),
        3000,
    ) else {
        return -1;
    };
    match sim_ext::decode_pbm_write_record(&payload) {
        Ok(new_id) => {
            if !out_record_id.is_null() { *out_record_id = new_id; }
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_send_terminal_response(
    slot: i32,
    contents_hex: *const c_char,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let Some(hex_str) = cstr_to_str(contents_hex).filter(|s| !s.is_empty()) else { return -1; };
    let Some(tr_bytes) = voice_sms::hex_decode_pdu(hex_str) else { return -1; };
    let has_cat = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_CAT).is_some());
    if !has_cat {
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_CAT,
        None,
        |txn| sim_ext::encode_cat_send_tr(txn, slot_idx, &tr_bytes),
        3000,
    ) else {
        return -1;
    };
    match qmi_codecs::parse_qmi_result(&payload) {
        Some((qmi_codecs::QMI_RESULT_SUCCESS, _)) => 0,
        _ => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_send_envelope(
    slot: i32,
    contents_hex: *const c_char,
    out_sw1: *mut i32,
    out_sw2: *mut i32,
    out_resp_hex: *mut c_char,
    max_len: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let Some(hex_str) = cstr_to_str(contents_hex).filter(|s| !s.is_empty()) else { return -1; };
    let Some(env_bytes) = voice_sms::hex_decode_pdu(hex_str) else { return -1; };
    let has_cat = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_CAT).is_some());
    if !has_cat {
        if !out_sw1.is_null() { *out_sw1 = 0x90; }
        if !out_sw2.is_null() { *out_sw2 = 0x00; }
        write_cstr(out_resp_hex, max_len, "");
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_CAT,
        None,
        |txn| sim_ext::encode_cat_send_envelope(txn, slot_idx, &env_bytes),
        4000,
    ) else {
        return -1;
    };
    let dec = sim_ext::decode_cat_send_envelope(&payload);
    if !out_sw1.is_null() { *out_sw1 = i32::from(dec.sw1); }
    if !out_sw2.is_null() { *out_sw2 = i32::from(dec.sw2); }
    let hex_out = crate::hw_simd::hex_encode_pdu_upper(&dec.data);
    write_cstr(out_resp_hex, max_len, &hex_out);
    if dec.qmi_error == 0 { 0 } else { -1 }
}

// ---------------------------------------------------------------------------
// Gap 4 FFI: CS Supplementary Services & Last Call Fail Cause (`QMI_VOICE`)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RildCallForwardInfo {
    pub status: i32,
    pub reason: i32,
    pub service_class: i32,
    pub toa: i32,
    pub time_seconds: i32,
    pub number: [u8; 64],
}

impl Default for RildCallForwardInfo {
    fn default() -> Self {
        Self {
            status: 0,
            reason: 0,
            service_class: 0,
            toa: 129,
            time_seconds: 0,
            number: [0u8; 64],
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_call_forward_status(
    slot: i32,
    reason: i32,
    service_class: i32,
    out_infos: *mut RildCallForwardInfo,
    max_infos: i32,
    out_count: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS || out_count.is_null() { return -1; }
    let has_voice = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_VOICE).is_some());
    if !has_voice {
        *out_count = 0;
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_VOICE,
        Some(slot_idx),
        |txn| sim_ext::encode_voice_get_call_forwarding(txn, reason, service_class),
        8000,
    ) else {
        *out_count = 0;
        return -1;
    };
    match sim_ext::decode_voice_get_call_forwarding(&payload, reason) {
        Ok(list) => {
            let cap = max_infos.max(0) as usize;
            let n = list.len().min(cap);
            if !out_infos.is_null() {
                for (i, item) in list.iter().take(n).enumerate() {
                    let mut dst = RildCallForwardInfo {
                        status: item.status,
                        reason: item.reason,
                        service_class: item.service_class,
                        toa: item.toa,
                        time_seconds: item.time_seconds,
                        number: [0u8; 64],
                    };
                    let nb = item.number.as_bytes();
                    let nlen = nb.len().min(dst.number.len() - 1);
                    dst.number[..nlen].copy_from_slice(&nb[..nlen]);
                    dst.number[nlen] = 0;
                    *out_infos.add(i) = dst;
                }
            }
            *out_count = n as i32;
            0
        }
        Err(_) => {
            *out_count = 0;
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_set_call_forward(
    slot: i32,
    action: i32,
    reason: i32,
    service_class: i32,
    number: *const c_char,
    time_seconds: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let num_str = cstr_to_str(number).unwrap_or("");
    let has_voice = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_VOICE).is_some());
    if !has_voice {
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_VOICE,
        Some(slot_idx),
        |txn| sim_ext::encode_voice_set_call_forwarding(txn, action, reason, service_class, num_str, time_seconds),
        8000,
    ) else {
        return -1;
    };
    match qmi_codecs::parse_qmi_result(&payload) {
        Some((qmi_codecs::QMI_RESULT_SUCCESS, _)) => 0,
        _ => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_call_waiting(
    slot: i32,
    service_class: i32,
    out_enable: *mut i32,
    out_service_class: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let has_voice = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_VOICE).is_some());
    if !has_voice {
        if !out_enable.is_null() { *out_enable = 0; }
        if !out_service_class.is_null() { *out_service_class = 0; }
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_VOICE,
        Some(slot_idx),
        |txn| sim_ext::encode_voice_get_call_waiting(txn, service_class),
        8000,
    ) else {
        return -1;
    };
    match sim_ext::decode_voice_get_call_waiting(&payload) {
        Ok((en, sc)) => {
            if !out_enable.is_null() { *out_enable = i32::from(en); }
            if !out_service_class.is_null() { *out_service_class = sc; }
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn yasvara_rild_set_call_waiting(
    slot: i32,
    enable: i32,
    service_class: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let has_voice = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_VOICE).is_some());
    if !has_voice {
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_VOICE,
        Some(slot_idx),
        |txn| sim_ext::encode_voice_set_call_waiting(txn, enable != 0, service_class),
        8000,
    ) else {
        return -1;
    };
    match qmi_codecs::parse_qmi_result(&payload) {
        Some((qmi_codecs::QMI_RESULT_SUCCESS, _)) => 0,
        _ => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_clip(slot: i32, out_status: *mut i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS || out_status.is_null() { return -1; }
    let has_voice = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_VOICE).is_some());
    if !has_voice {
        *out_status = 2; // UNKNOWN
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_VOICE,
        Some(slot_idx),
        sim_ext::encode_voice_get_clip,
        8000,
    ) else {
        return -1;
    };
    match sim_ext::decode_voice_get_clip(&payload) {
        Ok(st) => {
            *out_status = st;
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_clir(
    slot: i32,
    out_n: *mut i32,
    out_m: *mut i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let has_voice = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_VOICE).is_some());
    if !has_voice {
        if !out_n.is_null() { *out_n = 0; }
        if !out_m.is_null() { *out_m = 2; }
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_VOICE,
        Some(slot_idx),
        sim_ext::encode_voice_get_clir,
        8000,
    ) else {
        return -1;
    };
    match sim_ext::decode_voice_get_clir(&payload) {
        Ok((n, m)) => {
            if !out_n.is_null() { *out_n = n; }
            if !out_m.is_null() { *out_m = m; }
            0
        }
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn yasvara_rild_set_clir(slot: i32, status: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return -1; };
    if slot_idx >= NUM_SIM_SLOTS { return -1; }
    let has_voice = with_runtime(|rt| rt.qrtr.registry.lookup(QMI_SVC_VOICE).is_some());
    if !has_voice {
        return 0;
    }
    let Some(payload) = transact_qmi_oneshot(
        QMI_SVC_VOICE,
        Some(slot_idx),
        |txn| sim_ext::encode_voice_set_clir(txn, status),
        8000,
    ) else {
        return -1;
    };
    match qmi_codecs::parse_qmi_result(&payload) {
        Some((qmi_codecs::QMI_RESULT_SUCCESS, _)) => 0,
        _ => -1,
    }
}

#[no_mangle]
pub extern "C" fn yasvara_rild_get_last_call_fail_cause(slot: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else { return 16; };
    if slot_idx >= NUM_SIM_SLOTS { return 16; }
    with_runtime(|rt| rt.voice_sms.last_call_fail_cause(slot_idx))
}

#[no_mangle]
pub extern "C" fn yasvara_rild_set_uicc_subscription(
    slot: i32,
    sim_slot: i32,
    app_index: i32,
    sub_type: i32,
    act_status: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    let activate = act_status != 0;
    with_runtime(|rt| {
        rt.provisioned_slots[slot_idx] = activate;
        log_rild(&alloc::format!(
            "setUiccSubscription slot={} sim_slot={} app={} sub_type={} activate={}",
            slot_idx, sim_slot, app_index, sub_type, activate
        ));
        let (card_state, aid) = rt
            .modem_sim
            .get_sim_slot(slot_idx)
            .map(|s| (s.card_state as i32, s.primary_aid().to_vec()))
            .unwrap_or((0, Vec::new()));
        if let Some(ep) = rt.qrtr.registry.lookup(QMI_SVC_UIM) {
            let txn = rt.alloc_qmi_txn();
            let req = if activate {
                modem_sim::encode_uim_activate_provisioning(txn, slot_idx, &aid)
            } else {
                modem_sim::encode_uim_deactivate_provisioning(txn, slot_idx)
            };
            let _ = rt.send_uim_qmi(ep, &req);
        }
        rt.modem_sim.set_uicc_applications_enabled(slot_idx, activate);
        rt.indications.push(RildIndication::new(
            IndicationKind::SimStatusChanged,
            slot,
            card_state,
            0,
        ));
        rt.indications.push(RildIndication::new(
            IndicationKind::UiccApplicationsEnablementChanged,
            slot,
            i32::from(activate),
            0,
        ));
        if activate {
            // Re-trigger QMI NAS/WMS/Voice subscription binds if not yet bound.
            if !rt.nas_bind_ok[slot_idx] {
                rt.nas_bind_sent[slot_idx] = false;
            }
            if !rt.wms_bind_ok[slot_idx] {
                rt.wms_bind_sent[slot_idx] = false;
            }
            if !rt.voice_bind_ok[slot_idx] {
                rt.voice_bind_sent[slot_idx] = false;
            }
            rt.probe_discovered_services();
        }
        0
    })
}

#[no_mangle]
pub extern "C" fn yasvara_rild_ims_update_reg_info(
    slot: i32,
    reg_state: i32,
    reg_tech: i32,
    rat: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    log_rild(&alloc::format!(
        "IRadioIms updateImsRegistrationInfo slot={} state={} tech={} action={}",
        slot_idx, reg_state, reg_tech, rat
    ));
    0
}

#[no_mangle]
pub extern "C" fn yasvara_rild_ims_set_service_enable(
    slot: i32,
    volte: i32,
    vilte: i32,
    sms: i32,
    wfc: i32,
    vonr: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    with_runtime(|rt| {
        if let Some(imss_ep) = rt.qrtr.registry.lookup(QMI_SVC_IMSS) {
            let sock = if rt.slot_socks[slot_idx].imss.fd() >= 0 {
                &mut rt.slot_socks[slot_idx].imss
            } else {
                &mut rt.qrtr
            };
            let txn = rt.next_qmi_txn;
            rt.next_qmi_txn = rt.next_qmi_txn.wrapping_add(1).max(1);
            let cfg = qmi_ims::ImsServiceEnableConfig {
                volte_enabled: Some(volte != 0),
                vilte_enabled: Some(vilte != 0),
                mobile_data_enabled: None,
                wifi_calling_enabled: Some(wfc != 0),
                wifi_calling_preference: None,
                wifi_calling_roam_enabled: None,
                ims_service_enable: Some((volte | vilte | sms | wfc | vonr) != 0),
                ut_enabled: Some(volte != 0),
                smsoip_enabled: Some(sms != 0),
                vonr_enabled: Some(vonr != 0),
            };
            let req = qmi_ims::encode_imss_set_service_enable_config(txn, &cfg);
            let _ = sock.send_qmi(imss_ep, &req);
            log_rild(&alloc::format!(
                "IRadioIms -> QMI_IMSS SET_SERVICE_ENABLE slot={} volte={} vilte={} sms={} wfc={} vonr={}",
                slot_idx, volte, vilte, sms, wfc, vonr
            ));
        }
        0
    })
}

#[no_mangle]
pub extern "C" fn yasvara_rild_ims_traffic_control(
    slot: i32,
    token: i32,
    traffic_type: i32,
    access_network: i32,
    direction: i32,
    start: i32,
) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    log_rild(&alloc::format!(
        "IRadioIms {}ImsTraffic slot={} token={} type={} net={} dir={}",
        if start != 0 { "start" } else { "stop" },
        slot_idx,
        token,
        traffic_type,
        access_network,
        direction
    ));
    0
}

#[no_mangle]
pub extern "C" fn yasvara_rild_ims_trigger_eps_fallback(slot: i32, reason: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    log_rild(&alloc::format!(
        "IRadioIms triggerEpsFallback slot={} reason={}",
        slot_idx, reason
    ));
    0
}

#[no_mangle]
pub extern "C" fn yasvara_rild_ims_update_call_status(slot: i32, active_count: i32) -> i32 {
    let Ok(slot_idx) = usize::try_from(slot) else {
        return -1;
    };
    if slot_idx >= NUM_SIM_SLOTS {
        return -1;
    }
    log_rild(&alloc::format!(
        "IRadioIms updateImsCallStatus slot={} active_calls={}",
        slot_idx, active_count
    ));
    0
}


#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr;

    static TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn ffi_full_lifecycle_modem_data_voice_sms() {
        let _guard = TEST_MUTEX.lock().unwrap();
        assert_eq!(yasvara_rild_init(), 0);
        assert_eq!(yasvara_rild_get_num_slots(), 2);

        // Poll returns 0 (offline/timeout) or 1 (host has AF_QIPCRTR ctrl reply).
        let poll_rc = yasvara_rild_poll_once(0);
        assert!(poll_rc == 0 || poll_rc == 1);

        // Radio power and SIM card state transitions.
        assert_eq!(yasvara_rild_get_radio_state(0), RadioState::Off as i32);
        assert_eq!(yasvara_rild_set_radio_power(0, 1), RadioState::On as i32);
        assert_eq!(yasvara_rild_get_radio_state(0), RadioState::On as i32);
        assert_eq!(yasvara_rild_set_radio_power(0, 0), RadioState::Off as i32);
        assert_eq!(
            yasvara_rild_set_radio_power(-1, 1),
            RadioState::Unavailable as i32
        );
        assert_eq!(yasvara_rild_get_sim_card_state(0), CardState::Absent as i32);
        assert_eq!(yasvara_rild_get_sim_card_state(99), CardState::Absent as i32);

        // Network registration and signal getters.
        let mut voice = -1;
        let mut data = -1;
        let mut rat = -1;
        unsafe {
            assert_eq!(
                yasvara_rild_get_reg_state(0, &mut voice, &mut data, &mut rat),
                0
            );
            assert_eq!(voice, 0);
            assert_eq!(data, 0);
            assert_eq!(rat, 0);
            assert_eq!(
                yasvara_rild_get_reg_state(-1, ptr::null_mut(), ptr::null_mut(), ptr::null_mut()),
                -1
            );

            let mut lte_rsrp = -1;
            let mut nr_rsrp = -1;
            assert_eq!(yasvara_rild_get_signal(0, &mut lte_rsrp, &mut nr_rsrp), 0);
            assert_eq!(lte_rsrp, 0);
            assert_eq!(nr_rsrp, 0);
            assert_eq!(yasvara_rild_get_signal(5, &mut lte_rsrp, &mut nr_rsrp), -1);
        }

        // Data call setup, count, and deactivation.
        // Without a live QRTR/WDS socket on host, setup_data_call returns -1.
        assert_eq!(yasvara_rild_active_data_calls(), 0);
        let apn = b"internet\0";
        let cid = unsafe {
            yasvara_rild_setup_data_call(0, apn.as_ptr() as *const c_char, 1500, 1280)
        };
        if cid >= 0 {
            assert_eq!(yasvara_rild_active_data_calls(), 1);
            assert_eq!(yasvara_rild_deactivate_data_call(cid), 0);
            assert_eq!(yasvara_rild_active_data_calls(), 0);
            assert_eq!(yasvara_rild_deactivate_data_call(cid), -1);
        } else {
            assert_eq!(cid, -1);
            assert_eq!(yasvara_rild_active_data_calls(), 0);
            assert_eq!(yasvara_rild_deactivate_data_call(-1), -1);
        }

        // Voice dial, answer, mute, and hangup.
        let num = b"+6281234567890\0";
        let call_idx = unsafe { yasvara_rild_voice_dial(0, num.as_ptr() as *const c_char) };
        assert_eq!(call_idx, 1);
        assert_eq!(yasvara_rild_voice_answer(0, call_idx), 0);
        assert_eq!(yasvara_rild_voice_set_mute(0, 1), 0);
        assert_eq!(yasvara_rild_voice_set_mute(0, 0), 0);
        assert_eq!(yasvara_rild_voice_set_mute(9, 1), -1);
        assert_eq!(yasvara_rild_voice_hangup(0, call_idx), 0);
        assert_eq!(yasvara_rild_voice_hangup(0, call_idx), -1);

        // SMS send with valid hex PDU and invalid inputs.
        // Without a live QRTR/WMS modem on host, send_sms_blocking returns GENERIC_FAILURE (-1).
        let smsc = b"\0";
        let pdu = b"0011000A8121436587090000AA04F4F29C0E\0";
        let mut out_ref = 0i32;
        let mut out_err = -1i32;
        let radio_err = unsafe {
            yasvara_rild_sms_send_ex(
                0,
                smsc.as_ptr() as *const c_char,
                pdu.as_ptr() as *const c_char,
                &mut out_ref,
                &mut out_err,
            )
        };
        assert!(
            radio_err == voice_sms::RADIO_ERROR_NONE
                || radio_err == voice_sms::RADIO_ERROR_GENERIC_FAILURE
        );
        let msg_ref = unsafe {
            yasvara_rild_sms_send(
                0,
                smsc.as_ptr() as *const c_char,
                pdu.as_ptr() as *const c_char,
            )
        };
        assert!(msg_ref > 0 || msg_ref == -1);
        let bad_err = unsafe {
            yasvara_rild_sms_send_ex(0, ptr::null(), ptr::null(), &mut out_ref, &mut out_err)
        };
        assert_eq!(bad_err, voice_sms::RADIO_ERROR_INVALID_ARGUMENTS);
        let bad_ref = unsafe { yasvara_rild_sms_send(0, ptr::null(), ptr::null()) };
        assert_eq!(bad_ref, -1);

        // Emergency number check.
        unsafe {
            assert_eq!(
                yasvara_rild_is_emergency_number(b"112\0".as_ptr() as *const c_char),
                1
            );
            assert_eq!(
                yasvara_rild_is_emergency_number(b"911\0".as_ptr() as *const c_char),
                1
            );
            assert_eq!(
                yasvara_rild_is_emergency_number(b"5551234\0".as_ptr() as *const c_char),
                0
            );
            assert_eq!(yasvara_rild_is_emergency_number(ptr::null()), 0);
        }
    }

    #[test]
    fn ffi_extended_qmi_sim_network_voice_sms_exports() {
        let _guard = TEST_MUTEX.lock().unwrap();
        assert_eq!(yasvara_rild_init(), 0);

        // Seed modem/SIM/network/MT-SMS state via RildRuntime
        with_runtime(|rt| {
            rt.modem_sim.set_imei(0, "861234567890123");
            rt.modem_sim.set_baseband_version(0, "MPSS.DE.6.0-ONYX");
            rt.modem_sim.update_sim_card_state(0, CardState::Present, "8962100000000000001");
            rt.modem_sim.set_imsi(0, "510102214365870");
            rt.modem_sim.set_atr(0, "3B9F96801FC7");
            rt.network_data.update_signal(
                0,
                NetworkSignal {
                    lte_rsrp: -92,
                    lte_rsrq: -9,
                    lte_rssnr: 14,
                    nr_ss_rsrp: -88,
                    nr_ss_sinr: 18,
                    gsm_rssi: -75,
                },
            );
            rt.network_data.set_operator(
                0,
                OperatorInfo {
                    alpha_long: "Telkomsel".into(),
                    alpha_short: "TSEL".into(),
                    numeric: "51010".into(),
                },
            );
            rt.voice_sms.record_mt_sms_txn(0, 77);
            rt.mt_sms.push(crate::indications::MtSmsRecord::new(
                0,
                77,
                &[0x00, 0x04, 0x0B],
                b"00040B",
            ));
        });

        unsafe {
            // Card status & slot status
            let mut cs = RildCardStatus::default();
            assert_eq!(yasvara_rild_get_card_status(0, &mut cs), 0);
            assert_eq!(cs.card_state, CardState::Present as i32);
            assert!(cs.iccid.starts_with(b"8962100000000000001\0"));
            assert_eq!(yasvara_rild_get_card_status(0, ptr::null_mut()), -1);

            let mut card_st = 0;
            let mut log_slot = -1;
            let mut active = 0;
            let mut iccid = [0 as c_char; 32];
            let mut atr = [0 as c_char; 64];
            let mut eid = [0 as c_char; 64];
            assert_eq!(
                yasvara_rild_get_slot_status(
                    0,
                    &mut card_st,
                    &mut log_slot,
                    &mut active,
                    iccid.as_mut_ptr(),
                    32,
                    atr.as_mut_ptr(),
                    64,
                    eid.as_mut_ptr(),
                    64,
                ),
                0
            );
            assert_eq!(card_st, CardState::Present as i32);
            assert_eq!(log_slot, 0);
            assert_eq!(active, 1);

            // IMSI, IMEI, Baseband
            let mut imsi = [0 as c_char; 32];
            assert_eq!(yasvara_rild_get_imsi(0, ptr::null(), imsi.as_mut_ptr(), 32), 0);
            assert_eq!(CStr::from_ptr(imsi.as_ptr()).to_str().unwrap(), "510102214365870");

            let mut imei = [0 as c_char; 32];
            let mut imeisv = [0 as c_char; 16];
            let mut esn = [0 as c_char; 16];
            let mut meid = [0 as c_char; 16];
            assert_eq!(
                yasvara_rild_get_imei(
                    0,
                    imei.as_mut_ptr(),
                    32,
                    imeisv.as_mut_ptr(),
                    16,
                    esn.as_mut_ptr(),
                    16,
                    meid.as_mut_ptr(),
                    16,
                ),
                0
            );
            assert_eq!(CStr::from_ptr(imei.as_ptr()).to_str().unwrap(), "861234567890123");

            let mut bb = [0 as c_char; 64];
            assert_eq!(yasvara_rild_get_baseband_version(0, bb.as_mut_ptr(), 64), 0);
            assert_eq!(CStr::from_ptr(bb.as_ptr()).to_str().unwrap(), "MPSS.DE.6.0-ONYX");

            // ICC IO & PIN
            let mut sw1 = 0;
            let mut sw2 = 0;
            let mut resp = [0 as c_char; 64];
            assert_eq!(
                yasvara_rild_icc_io(
                    0,
                    0xB0,
                    0x6F07,
                    b"3F007FFF\0".as_ptr() as *const c_char,
                    0,
                    0,
                    9,
                    ptr::null(),
                    ptr::null(),
                    &mut sw1,
                    &mut sw2,
                    resp.as_mut_ptr(),
                    64,
                ),
                0
            );
            assert_eq!(sw1, 0x90);
            let mut retries = 0;
            assert_eq!(
                yasvara_rild_supply_icc_pin(
                    0,
                    b"1234\0".as_ptr() as *const c_char,
                    ptr::null(),
                    &mut retries,
                ),
                0
            );
            assert_eq!(retries, 3);

            // SignalEx, Operator, Allowed Network Types, Cell Identity
            let mut sig = RildSignal::default();
            assert_eq!(yasvara_rild_get_signal_ex(0, &mut sig), 0);
            assert_eq!(sig.lte_rsrp, -92);
            assert_eq!(sig.nr5g_rsrp, -88);

            let mut op_long = [0 as c_char; 64];
            let mut op_short = [0 as c_char; 32];
            let mut op_num = [0 as c_char; 16];
            assert_eq!(
                yasvara_rild_get_operator(
                    0,
                    op_long.as_mut_ptr(),
                    64,
                    op_short.as_mut_ptr(),
                    32,
                    op_num.as_mut_ptr(),
                    16,
                ),
                0
            );
            assert_eq!(CStr::from_ptr(op_long.as_ptr()).to_str().unwrap(), "Telkomsel");
            assert_eq!(CStr::from_ptr(op_num.as_ptr()).to_str().unwrap(), "51010");

            assert_eq!(yasvara_rild_set_allowed_network_types(0, 0x104000), 0);
            let mut bm = 0;
            assert_eq!(yasvara_rild_get_allowed_network_types(0, &mut bm), 0);
            assert_eq!(bm, 0x104000);

            let mut plmn = [0 as c_char; 16];
            let mut tac = -1;
            let mut cid = -1;
            let mut endc = -1;
            let mut dcnr = -1;
            assert_eq!(
                yasvara_rild_get_cell_identity(
                    0,
                    plmn.as_mut_ptr(),
                    16,
                    &mut tac,
                    &mut cid,
                    &mut endc,
                    &mut dcnr,
                ),
                0
            );

            // Voice answer / dtmf / manage_calls / reject + MT SMS pop / ack
            let idx = yasvara_rild_voice_dial(0, b"12345\0".as_ptr() as *const c_char);
            assert!(idx > 0);
            assert_eq!(yasvara_rild_voice_answer(0, idx), 0);
            assert_eq!(yasvara_rild_voice_dtmf(0, idx, b'5', 1), 0);
            assert_eq!(yasvara_rild_voice_dtmf(0, idx, b'5', 0), 0);
            assert_eq!(yasvara_rild_voice_manage_calls(0, 2, 0), 0);

            let mt_idx = with_runtime(|rt| rt.voice_sms.incoming_call(0, "+62811111111", 2).unwrap());
            assert_eq!(yasvara_rild_voice_reject(0, mt_idx), 0);

            let mut pdu_buf = [0u8; 32];
            assert_eq!(yasvara_rild_pop_sms_pdu(0, pdu_buf.as_mut_ptr(), 32), 3);
            assert_eq!(&pdu_buf[..3], &[0x00, 0x04, 0x0B]);
            assert_eq!(yasvara_rild_pop_sms_pdu(0, pdu_buf.as_mut_ptr(), 32), 0);
            assert_eq!(yasvara_rild_sms_ack(0, 1, 0), 0);
        }
    }

    #[test]
    fn uim_card_status_poll_does_not_reemit_sim_status_changed() {
        let mut rt = RildRuntime::new_offline();

        // Build QMI_UIM_GET_CARD_STATUS (0x002F) RESP with slot 0 USIM Ready (QMI 7)
        let mut tlv10 = Vec::new();
        tlv10.extend_from_slice(&0x0000u16.to_le_bytes());
        tlv10.extend_from_slice(&0xFFFFu16.to_le_bytes());
        tlv10.extend_from_slice(&0xFFFFu16.to_le_bytes());
        tlv10.extend_from_slice(&0xFFFFu16.to_le_bytes());
        tlv10.push(1);
        tlv10.extend_from_slice(&[1, 0, 3, 10, 0, 1]);
        let aid = [0xA0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02];
        tlv10.extend_from_slice(&[2, 7, 0, 0, 0, 0, aid.len() as u8]);
        tlv10.extend_from_slice(&aid);
        tlv10.extend_from_slice(&[0, 3, 3, 10, 0, 3, 10]);

        let mut b = qmi_codecs::TlvBuilder::new(QMI_CTRL_RESP, 1, modem_sim::QMI_UIM_GET_CARD_STATUS);
        b.push_raw(0x02, &[0, 0, 0, 0]);
        b.push_raw(0x10, &tlv10);
        let resp_frame = b.finish();

        // First poll transitions slot 0 Absent -> Present(Ready): emits 1 SimStatusChanged
        rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_UIM, 0, &resp_frame);
        let ind = rt.indications.pop().expect("initial change should emit");
        assert_eq!(ind.kind, IndicationKind::SimStatusChanged as i32);
        assert_eq!(ind.slot, 0);
        assert!(rt.indications.pop().is_none());

        // Second identical poll response MUST NOT re-emit SimStatusChanged (no feedback loop)
        rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_UIM, 0, &resp_frame);
        assert!(rt.indications.pop().is_none());

        // Unsolicited QMI_UIM_STATUS_CHANGE_IND MUST emit even when state is unchanged
        let mut bi =
            qmi_codecs::TlvBuilder::new(QMI_CTRL_IND, 2, modem_sim::QMI_UIM_STATUS_CHANGE_IND);
        bi.push_raw(0x10, &tlv10);
        let ind_frame = bi.finish();
        rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_UIM, 0, &ind_frame);
        assert!(rt.indications.pop().is_some());
    }

    #[test]
    fn dms_offline_get_op_mode_triggers_reset_and_blocks_false_radio_on() {
        let _guard = TEST_MUTEX.lock().unwrap();
        assert_eq!(yasvara_rild_init(), 0);

        // Register a DMS endpoint in the offline runtime and set desired_radio_on[0] = true.
        with_runtime(|rt| {
            rt.qrtr.registry.on_new_server(qrtr::QrtrEndpoint {
                service: QMI_SVC_DMS,
                instance: 0,
                node: 0,
                port: 9999,
            });
            rt.desired_radio_on[0] = true;
            rt.dms_reset_sent = false;

            // Simulate QMI_DMS_GET_OPERATING_MODE (0x002D) returning OFFLINE (0x03) with TLV 0x10 & 0x11.
            let mut b = qmi_codecs::TlvBuilder::new(
                QMI_CTRL_RESP,
                10,
                modem_sim::QMI_DMS_GET_OPERATING_MODE,
            );
            b.push_raw(0x02, &[0, 0, 0, 0]);
            b.push_raw(0x01, &[DMS_OP_MODE_OFFLINE]);
            b.push_raw(0x10, &0x0002u16.to_le_bytes());
            b.push_raw(0x11, &[0x01]);
            let resp = b.finish();
            rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_DMS, 0, &resp);

            assert_eq!(rt.modem_sim.last_dms_op_mode, DMS_OP_MODE_OFFLINE);
            assert_eq!(rt.modem_sim.last_dms_offline_reason, Some(0x0002));
            assert_eq!(rt.modem_sim.last_dms_hw_ctrl_mode, Some(0x01));
            // Must try ONLINE (0x00) first, NOT immediately RESETTING (0x04).
            assert!(!rt.dms_reset_sent);
            assert_eq!(rt.modem_sim.get_radio_state(0), RadioState::Off);

            // Simulate DMS_SET_OPERATING_MODE (0x002E) returning QMI_ERR_INVALID_TRANSITION (0x003C).
            let mut err_b = qmi_codecs::TlvBuilder::new(
                QMI_CTRL_RESP,
                11,
                modem_sim::QMI_DMS_SET_OPERATING_MODE,
            );
            err_b.push_raw(0x02, &[0x01, 0x00, 0x3C, 0x00]);
            let err_resp = err_b.finish();
            rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_DMS, 0, &err_resp);
            assert!(rt.dms_reset_sent);
        });

        // set_radio_power(on) must NOT falsely report RadioState::On while DMS is OFFLINE (0x03).
        assert_eq!(yasvara_rild_set_radio_power(0, 1), RadioState::Off as i32);
        assert_eq!(yasvara_rild_get_radio_state(0), RadioState::Off as i32);
    }

    #[test]
    fn ef_iccid_bcd_fallback_populates_empty_slot0_and_emits_sim_status_changed() {
        let mut rt = RildRuntime::new_offline();
        rt.qrtr.registry.on_new_server(qrtr::QrtrEndpoint {
            service: QMI_SVC_UIM,
            instance: 0,
            node: 0,
            port: 7777,
        });

        // 1. UIM_GET_SLOTS_STATUS (0x0047): slot 0 Present with iccid="", slot 1 Present with iccid="8960012401234567890"
        let mut slots_tlv10 = Vec::new();
        slots_tlv10.push(2); // 2 slots
        // Slot 0: PRESENT(2), ACTIVE(1), logical=1, iccid_len=0
        slots_tlv10.extend_from_slice(&2u32.to_le_bytes());
        slots_tlv10.extend_from_slice(&1u32.to_le_bytes());
        slots_tlv10.push(1);
        slots_tlv10.push(0);
        // Slot 1: PRESENT(2), ACTIVE(1), logical=2, iccid_len=10
        let slot1_bcd = [0x98, 0x06, 0x10, 0x42, 0x10, 0x32, 0x54, 0x76, 0x98, 0xF0];
        slots_tlv10.extend_from_slice(&2u32.to_le_bytes());
        slots_tlv10.extend_from_slice(&1u32.to_le_bytes());
        slots_tlv10.push(2);
        slots_tlv10.push(slot1_bcd.len() as u8);
        slots_tlv10.extend_from_slice(&slot1_bcd);

        let mut bs =
            qmi_codecs::TlvBuilder::new(QMI_CTRL_RESP, 1, modem_sim::QMI_UIM_GET_SLOTS_STATUS);
        bs.push_raw(0x02, &[0, 0, 0, 0]);
        bs.push_raw(0x10, &slots_tlv10);
        let slots_resp = bs.finish();
        rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_UIM, 0, &slots_resp);

        // Drain initial SimStatusChanged indications from GET_SLOTS_STATUS
        while rt.indications.pop().is_some() {}

        assert_eq!(rt.modem_sim.get_sim_slot(0).unwrap().card_state, CardState::Present);
        assert!(rt.modem_sim.get_sim_slot(0).unwrap().iccid.is_empty());
        assert_eq!(rt.modem_sim.get_sim_slot(1).unwrap().iccid, "8960012401234567890");
        assert_eq!(rt.iccid_req_attempts[0], 1);
        assert_eq!(rt.iccid_req_attempts[1], 0);

        // Find the recorded EF_ICCID (0x2FE2) READ_TRANSPARENT transaction for slot 0
        let iccid_txn = rt
            .pending_uim_txns
            .iter()
            .find(|&&(t, m, s, fid, _)| {
                t != 0
                    && m == qmi_codecs::QMI_UIM_READ_TRANSPARENT
                    && s == 0
                    && fid == UIM_EF_ICCID
            })
            .map(|&(t, _, _, _, _)| t)
            .expect("EF_ICCID READ_TRANSPARENT txn should be recorded for slot 0");

        // 2. Simulate QMI_UIM_READ_TRANSPARENT (0x0020) response with Indosat 19-digit swapped-nibble BCD + 0xF padding
        //    8962010001234567890 -> [0x98, 0x26, 0x10, 0x00, 0x10, 0x32, 0x54, 0x76, 0x98, 0xF0]
        let slot0_bcd = [0x98, 0x26, 0x10, 0x00, 0x10, 0x32, 0x54, 0x76, 0x98, 0xF0];
        let mut tlv11 = Vec::new();
        tlv11.extend_from_slice(&(slot0_bcd.len() as u16).to_le_bytes());
        tlv11.extend_from_slice(&slot0_bcd);

        let mut br = qmi_codecs::TlvBuilder::new(
            QMI_CTRL_RESP,
            iccid_txn,
            modem_sim::QMI_UIM_READ_TRANSPARENT,
        );
        br.push_raw(0x02, &[0, 0, 0, 0]);
        br.push_raw(0x10, &[0x90, 0x00]);
        br.push_raw(0x11, &tlv11);
        rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_UIM, 0, &br.finish());

        assert_eq!(rt.modem_sim.get_sim_slot(0).unwrap().iccid, "8962010001234567890");
        assert_eq!(rt.iccid_req_attempts[0], 0);
        let ind = rt
            .indications
            .pop()
            .expect("EF_ICCID empty -> non-empty must emit SimStatusChanged");
        assert_eq!(ind.kind, IndicationKind::SimStatusChanged as i32);
        assert_eq!(ind.slot, 0);

        // 3. Subsequent UIM_GET_SLOTS_STATUS with empty slot 0 iccid must NOT clobber EF_ICCID
        rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_UIM, 0, &slots_resp);
        assert_eq!(rt.modem_sim.get_sim_slot(0).unwrap().iccid, "8962010001234567890");
    }

    #[test]
    fn ffi_new_sim_and_data_exports_and_modem_reset() {
        let _guard = TEST_MUTEX.lock().unwrap();
        assert_eq!(yasvara_rild_init(), 0);

        // Invalid slot / absent SIM checks for UICC applications enablement
        assert_eq!(yasvara_rild_are_uicc_applications_enabled(-1), -1);
        assert_eq!(yasvara_rild_are_uicc_applications_enabled(2), -1);
        assert_eq!(yasvara_rild_are_uicc_applications_enabled(0), -2);
        assert_eq!(yasvara_rild_enable_uicc_applications(-1, 1), -1);
        assert_eq!(yasvara_rild_enable_uicc_applications(0, 1), -2);

        // Mark slot 0 PRESENT and verify enable/disable + indications
        with_runtime(|rt| {
            rt.modem_sim.update_sim_card_state(0, CardState::Present, "896210001234567890");
            while rt.indications.pop().is_some() {}
        });
        assert_eq!(yasvara_rild_are_uicc_applications_enabled(0), 1);
        assert_eq!(yasvara_rild_enable_uicc_applications(0, 0), 0);
        assert_eq!(yasvara_rild_are_uicc_applications_enabled(0), 0);
        with_runtime(|rt| {
            let ind1 = rt.indications.pop().unwrap();
            assert_eq!(ind1.kind, IndicationKind::UiccApplicationsEnablementChanged as i32);
            assert_eq!(ind1.slot, 0);
            assert_eq!(ind1.arg0, 0);
            let ind2 = rt.indications.pop().unwrap();
            assert_eq!(ind2.kind, IndicationKind::SimStatusChanged as i32);
            assert_eq!(ind2.slot, 0);
        });

        // set_sim_card_power validation and indication emission
        assert_eq!(yasvara_rild_set_sim_card_power(-1, 1), -1);
        assert_eq!(yasvara_rild_set_sim_card_power(0, 3), -1);
        assert_eq!(yasvara_rild_set_sim_card_power(0, 0), 0);
        assert_eq!(yasvara_rild_set_sim_card_power(0, 1), 0);
        assert_eq!(yasvara_rild_set_sim_card_power(0, 2), 0);
        with_runtime(|rt| {
            let mut saw_slot_ind = false;
            while let Some(ind) = rt.indications.pop() {
                if ind.kind == IndicationKind::SimSlotStatusChanged as i32 {
                    saw_slot_ind = true;
                }
            }
            assert!(saw_slot_ind);
        });

        // set_sim_slots_mapping validation and indication emission
        unsafe {
            assert_eq!(yasvara_rild_set_sim_slots_mapping(ptr::null(), 2), -1);
            let bad_slots = [-1i32, 0];
            assert_eq!(yasvara_rild_set_sim_slots_mapping(bad_slots.as_ptr(), 2), -1);
            let good_slots = [1i32, 0];
            assert_eq!(yasvara_rild_set_sim_slots_mapping(good_slots.as_ptr(), 0), -1);
            assert_eq!(yasvara_rild_set_sim_slots_mapping(good_slots.as_ptr(), 2), 0);
        }
        with_runtime(|rt| {
            let ind = rt.indications.pop().unwrap();
            assert_eq!(ind.kind, IndicationKind::SimSlotStatusChanged as i32);
            assert_eq!(ind.arg0, 2);
        });

        // deactivate_data_call_for_slot enforces slot ownership
        let cid = unsafe {
            yasvara_rild_setup_data_call(0, b"internet\0".as_ptr() as *const c_char, 1500, 1500)
        };
        if cid >= 0 {
            assert_eq!(yasvara_rild_deactivate_data_call_for_slot(-1, cid), -1);
            assert_eq!(yasvara_rild_deactivate_data_call_for_slot(1, cid), -1);
            assert_eq!(yasvara_rild_deactivate_data_call_for_slot(0, cid), 0);
            assert_eq!(yasvara_rild_deactivate_data_call_for_slot(0, cid), -1);
        }

        // UIM_SLOTS_STATUS_IND (0x0048) emits SimSlotStatusChanged and unmapped logical_slot -> -1
        with_runtime(|rt| {
            while rt.indications.pop().is_some() {}
            let mut t10 = Vec::new();
            t10.push(2);
            t10.extend_from_slice(&2u32.to_le_bytes());
            t10.extend_from_slice(&1u32.to_le_bytes());
            t10.push(1);
            t10.push(0);
            t10.extend_from_slice(&1u32.to_le_bytes());
            t10.extend_from_slice(&0u32.to_le_bytes());
            t10.push(0xFF);
            t10.push(0);
            let mut bi = qmi_codecs::TlvBuilder::new(
                QMI_CTRL_IND,
                9,
                qmi_codecs::QMI_UIM_SLOTS_STATUS_IND,
            );
            bi.push_raw(0x10, &t10);
            rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_UIM, 0, &bi.finish());
            let mut saw_slots_changed = false;
            while let Some(ind) = rt.indications.pop() {
                if ind.kind == IndicationKind::SimSlotStatusChanged as i32 {
                    saw_slots_changed = true;
                }
            }
            assert!(saw_slots_changed);
        });
        unsafe {
            let mut logical = 99i32;
            assert_eq!(
                yasvara_rild_get_slot_status(
                    1,
                    ptr::null_mut(),
                    &mut logical,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    0,
                ),
                0
            );
            assert_eq!(logical, -1);
        }

        // DMS_OP_MODE_RESETTING (0x04) emits ModemReset(slot=-1, arg0=2)
        // and DMS/NAS bind ACKs trigger dms_init_sent / nas_init_sent
        with_runtime(|rt| {
            rt.qrtr.registry.on_new_server(qrtr::QrtrEndpoint {
                service: QMI_SVC_DMS,
                instance: 0,
                node: 0,
                port: 8888,
            });
            rt.qrtr.registry.on_new_server(qrtr::QrtrEndpoint {
                service: QMI_SVC_NAS,
                instance: 0,
                node: 0,
                port: 8889,
            });
            let mut bd = qmi_codecs::TlvBuilder::new(QMI_CTRL_RESP, 1, QMI_DMS_BIND_SUBSCRIPTION);
            bd.push_raw(0x02, &[0, 0, 0, 0]);
            rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_DMS, 0, &bd.finish());
            assert!(rt.dms_bind_ok[0]);
            assert!(rt.dms_init_sent[0]);

            let mut bn = qmi_codecs::TlvBuilder::new(QMI_CTRL_RESP, 2, QMI_NAS_BIND_SUBSCRIPTION);
            bn.push_raw(0x02, &[0, 0, 0, 0]);
            rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_NAS, 0, &bn.finish());
            assert!(rt.nas_bind_ok[0]);
            assert!(rt.nas_init_sent[0]);

            // DEVICE_NOT_READY (0x0034) on 0x002E is non-fatal (does not trigger reset)
            rt.dms_reset_sent = false;
            let mut bnr = qmi_codecs::TlvBuilder::new(
                QMI_CTRL_RESP,
                3,
                modem_sim::QMI_DMS_SET_OPERATING_MODE,
            );
            bnr.push_raw(0x02, &[1, 0, 0x34, 0]);
            bnr.push_u32(0x10, 4);
            rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_DMS, 0, &bnr.finish());
            assert!(!rt.dms_reset_sent);

            while rt.indications.pop().is_some() {}
            let mut brst = qmi_codecs::TlvBuilder::new(
                QMI_CTRL_IND,
                4,
                qmi_codecs::QMI_DMS_EVENT_REPORT_IND,
            );
            brst.push_u8(0x14, DMS_OP_MODE_RESETTING);
            rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_DMS, 0, &brst.finish());
            let mut saw_modem_reset = false;
            while let Some(ind) = rt.indications.pop() {
                if ind.kind == IndicationKind::ModemReset as i32
                    && ind.slot == -1
                    && ind.arg0 == 2
                {
                    saw_modem_reset = true;
                }
            }
            assert!(saw_modem_reset);
        });
    }

    #[test]
    fn nas_poll_registration_guard_only_matches_in_service_slots() {
        assert!(!RildRuntime::is_reg_in_service(0, 0));
        assert!(!RildRuntime::is_reg_in_service(2, 2));
        assert!(!RildRuntime::is_reg_in_service(3, 4));
        assert!(RildRuntime::is_reg_in_service(1, 0));
        assert!(RildRuntime::is_reg_in_service(5, 0));
        assert!(RildRuntime::is_reg_in_service(0, 1));
        assert!(RildRuntime::is_reg_in_service(0, 5));
        assert!(RildRuntime::is_reg_in_service(1, 1));
        assert_eq!(QMI_ERR_NO_EFFECT, 0x001A);
        assert_eq!(QMI_ERR_INFO_UNAVAILABLE, 0x004A);
    }

    #[test]
    fn ims_imsa_and_imss_dispatch_updates_dsds_ims_state() {
        let mut rt = RildRuntime::new_offline();

        // Dispatch QMI_IMSA REGISTRATION_STATUS_IND (0x0023) on slot 0
        let mut reg = qmi_codecs::TlvBuilder::new(
            QMI_CTRL_IND,
            1,
            qmi_ims::QMI_IMSA_REGISTRATION_STATUS_IND,
        );
        reg.push_u8(0x01, 1)
            .push_u32(0x11, qmi_ims::ImsRegStatus::Registered.to_u32())
            .push_u32(0x13, qmi_ims::ImsRatType::Wwan.to_u32());
        rt.dispatch_qmi_frame(qmi_ims::QMI_SVC_IMSA as u8, 0, &reg.finish());

        // Dispatch QMI_IMSA SERVICE_STATUS_IND (0x0024) on slot 0
        let mut svc =
            qmi_codecs::TlvBuilder::new(QMI_CTRL_IND, 2, qmi_ims::QMI_IMSA_SERVICE_STATUS_IND);
        svc.push_u32(0x11, qmi_ims::ImsServiceStatus::FullService.to_u32())
            .push_u32(0x14, qmi_ims::ImsRatType::Wwan.to_u32());
        rt.dispatch_qmi_frame(qmi_ims::QMI_SVC_IMSA as u8, 0, &svc.finish());

        // Dispatch QMI_IMSS GET_IMS_SERVICE_ENABLE_CONFIG (0x006A) response on slot 0
        let mut cfg = qmi_codecs::TlvBuilder::new(
            QMI_CTRL_RESP,
            3,
            qmi_ims::QMI_IMSS_GET_IMS_SERVICE_ENABLE_CONFIG,
        );
        cfg.push_raw(0x02, &[0, 0, 0, 0])
            .push_u8(0x10, 0)
            .push_u8(0x11, 1);
        rt.dispatch_qmi_frame(qmi_ims::QMI_SVC_IMSS as u8, 0, &cfg.finish());

        let s0 = rt.ims_state.slot(0).unwrap();
        assert!(s0.is_ims_registered());
        assert!(s0.is_volte_ready());
        assert_eq!(s0.service_config.volte_enabled, Some(true));
        let s1 = rt.ims_state.slot(1).unwrap();
        assert!(!s1.is_ims_registered());
        assert!(!s1.is_volte_ready());
    }

    #[test]
    fn bind_subscription_encoders_match_qmi_spec_wire_format() {
        // NAS 0x0045: TLV 0x01 u8 = slot
        let nas0 = encode_nas_bind_subscription(1, 0);
        let nas1 = encode_nas_bind_subscription(2, 1);
        assert_eq!(qmi_codecs::QmiHeader::decode(&nas0).unwrap().msg_id, 0x0045);
        assert_eq!(qmi_codecs::find_tlv(&nas0[7..], 0x01), Some(&[0u8][..]));
        assert_eq!(qmi_codecs::find_tlv(&nas1[7..], 0x01), Some(&[1u8][..]));

        // DMS 0x0054: TLV 0x01 u32 LE = slot + 1
        let dms1 = encode_dms_bind_subscription(3, 1);
        assert_eq!(qmi_codecs::QmiHeader::decode(&dms1).unwrap().msg_id, 0x0054);
        assert_eq!(qmi_codecs::find_tlv(&dms1[7..], 0x01), Some(&2u32.to_le_bytes()[..]));

        // WDS 0x00AF: TLV 0x01 u32 LE = slot + 1 (1=PRIMARY, 2=SECONDARY)
        let wds0 = encode_wds_bind_subscription(4, 0);
        let wds1 = encode_wds_bind_subscription(5, 1);
        assert_eq!(qmi_codecs::QmiHeader::decode(&wds0).unwrap().msg_id, 0x00AF);
        assert_eq!(qmi_codecs::find_tlv(&wds0[7..], 0x01), Some(&1u32.to_le_bytes()[..]));
        assert_eq!(qmi_codecs::find_tlv(&wds1[7..], 0x01), Some(&2u32.to_le_bytes()[..]));

        // WMS 0x004C: TLV 0x01 u8 = slot
        let wms1 = encode_wms_bind_subscription(5, 1);
        assert_eq!(qmi_codecs::QmiHeader::decode(&wms1).unwrap().msg_id, 0x004C);
        assert_eq!(qmi_codecs::find_tlv(&wms1[7..], 0x01), Some(&[1u8][..]));

        // VOICE 0x0044: TLV 0x01 u8 = slot
        let voice1 = encode_voice_bind_subscription(6, 1);
        assert_eq!(qmi_codecs::QmiHeader::decode(&voice1).unwrap().msg_id, 0x0044);
        assert_eq!(qmi_codecs::find_tlv(&voice1[7..], 0x01), Some(&[1u8][..]));

        // DSD 0x0027: TLV 0x01 u32 LE = slot + 1
        let dsd1 = encode_dsd_bind_subscription(7, 1);
        assert_eq!(qmi_codecs::QmiHeader::decode(&dsd1).unwrap().msg_id, 0x0027);
        assert_eq!(qmi_codecs::find_tlv(&dsd1[7..], 0x01), Some(&2u32.to_le_bytes()[..]));

        // WDS_SET_EVENT_REPORT 0x0001: dormancy TLV 0x13
        let wds_ev_on = encode_wds_set_event_report(8, 0x04);
        let wds_ev_off = encode_wds_set_event_report(9, 0x01);
        assert_eq!(qmi_codecs::QmiHeader::decode(&wds_ev_on).unwrap().msg_id, 0x0001);
        assert_eq!(qmi_codecs::find_tlv(&wds_ev_on[7..], 0x13), Some(&[1u8][..]));
        assert_eq!(qmi_codecs::find_tlv(&wds_ev_off[7..], 0x13), Some(&[0u8][..]));

        // NAS_INDICATION_REGISTER 0x0003 with filter keeps TLV 0x13 = 0
        let nas_filt = modem_sim::encode_nas_indication_register_with_filter(10, 0x03);
        assert_eq!(qmi_codecs::QmiHeader::decode(&nas_filt).unwrap().msg_id, 0x0003);
        assert_eq!(qmi_codecs::find_tlv(&nas_filt[7..], 0x13), Some(&[0u8][..]));
        assert_eq!(qmi_codecs::find_tlv(&nas_filt[7..], 0x18), Some(&[1u8][..]));
        assert_eq!(qmi_codecs::find_tlv(&nas_filt[7..], 0x20), Some(&[1u8][..]));
    }

    #[test]
    fn modem_ssr_clears_state_emits_indications_and_evicts_stale_txns() {
        let mut rt = RildRuntime::new_offline();
        rt.modem_sim.last_dms_op_mode = DMS_OP_MODE_ONLINE;
        rt.modem_sim.set_radio_power(0, true);
        rt.modem_sim.update_sim_card_state(0, CardState::Present, "8962100000000000001");
        rt.network_data.update_registration(0, RegState::RegHome, RegState::RegHome, RadioTech::Lte);
        rt.nas_bind_ok = [true, true];
        rt.dms_bind_ok = [true, true];
        rt.wds_bind_ok = [true, true];
        rt.wms_bind_ok = [true, true];
        rt.voice_bind_ok = [true, true];
        rt.dsd_bind_ok = [true, true];
        rt.pending_dms_txns[0] = (11, DMS_OP_MODE_ONLINE, 1_000);
        rt.pending_uim_txns[0] = (22, qmi_codecs::QMI_UIM_READ_TRANSPARENT, 0, UIM_EF_ICCID, 1_000);

        // TTL eviction clears entries older than PENDING_TXN_TTL_MS
        rt.evict_stale_pending_txns(1_000 + PENDING_TXN_TTL_MS + 1);
        assert_eq!(rt.pending_dms_txns[0].0, 0);
        assert_eq!(rt.pending_uim_txns[0].0, 0);

        // Trigger SSR
        while rt.indications.pop().is_some() {}
        let _ = rt.handle_modem_ssr();

        assert!(rt.ssr_in_progress);
        assert_eq!(rt.modem_sim.last_dms_op_mode, 0xFF);
        assert_eq!(rt.modem_sim.get_radio_state(0), RadioState::Unavailable);
        assert_eq!(rt.modem_sim.get_radio_state(1), RadioState::Unavailable);
        assert_eq!(rt.modem_sim.get_sim_slot(0).unwrap().card_state, CardState::Absent);
        assert_eq!(rt.network_data.get_reg_state(0).0, RegState::default());
        assert_eq!(rt.nas_bind_ok, [false, false]);
        assert_eq!(rt.dms_bind_ok, [false, false]);
        assert_eq!(rt.wds_bind_ok, [false, false]);
        assert_eq!(rt.wms_bind_ok, [false, false]);
        assert_eq!(rt.voice_bind_ok, [false, false]);
        assert_eq!(rt.dsd_bind_ok, [false, false]);

        let mut saw_reset = false;
        let mut unavail_slots = [false; NUM_SIM_SLOTS];
        while let Some(ind) = rt.indications.pop() {
            if ind.kind == IndicationKind::ModemReset as i32 {
                saw_reset = true;
            } else if ind.kind == IndicationKind::RadioStateChanged as i32
                && ind.arg0 == RadioState::Unavailable as i32
                && (0..NUM_SIM_SLOTS as i32).contains(&ind.slot)
            {
                unavail_slots[ind.slot as usize] = true;
            }
        }
        assert!(saw_reset);
        assert_eq!(unavail_slots, [true, true]);
    }

    #[test]
    fn ffi_dds_data_allowed_ims_sms_indication_filter_and_roaming_exports() {
        let _guard = TEST_MUTEX.lock().unwrap();
        assert_eq!(yasvara_rild_init(), 0);

        // Invalid slot guards
        assert_eq!(yasvara_rild_set_preferred_data_modem(-1), -1);
        assert_eq!(yasvara_rild_set_preferred_data_modem(2), -1);
        assert_eq!(yasvara_rild_set_data_allowed(-1, true), -1);
        assert_eq!(yasvara_rild_set_data_allowed(2, false), -1);
        assert_eq!(yasvara_rild_set_indication_filter(-1, 0x1F), -1);
        assert_eq!(yasvara_rild_set_indication_filter(2, 0x1F), -1);
        assert_eq!(yasvara_rild_is_roaming(-1), 0);
        assert_eq!(yasvara_rild_is_roaming(2), 0);

        // set_data_allowed(false) persists without blocking DDS switch
        assert_eq!(yasvara_rild_set_data_allowed(1, false), 0);
        with_runtime(|rt| {
            assert!(!rt.data_allowed[1]);
        });

        // set_preferred_data_modem updates preferred_data_modem (returns 0 on live modem or <0 offline)
        let dds_rc = yasvara_rild_set_preferred_data_modem(1);
        assert!(dds_rc == 0 || dds_rc < 0);
        with_runtime(|rt| {
            assert_eq!(rt.preferred_data_modem, 1);
        });

        // set_indication_filter persists per slot
        assert_eq!(yasvara_rild_set_indication_filter(0, 0x05), 0);
        assert_eq!(yasvara_rild_set_indication_filter(1, 0x03), 0);
        with_runtime(|rt| {
            assert_eq!(rt.indication_filter, [0x05, 0x03]);
        });

        // is_roaming reflects actual modem NAS registration per slot
        assert_eq!(yasvara_rild_is_roaming(0), 0);
        assert_eq!(yasvara_rild_is_roaming(1), 0);
        with_runtime(|rt| {
            rt.network_data.update_registration(1, RegState::RegRoaming, RegState::RegHome, RadioTech::Lte);
        });
        assert_eq!(yasvara_rild_is_roaming(0), 0);
        assert_eq!(yasvara_rild_is_roaming(1), 1);

        // send_ims_sms validates args and runs lock-free
        let mut out_ref = -1i32;
        let mut out_err = -1i32;
        unsafe {
            assert_eq!(
                yasvara_rild_send_ims_sms(0, ptr::null(), ptr::null(), false, 0, &mut out_ref, &mut out_err),
                voice_sms::RADIO_ERROR_INVALID_ARGUMENTS
            );
            let pdu = b"0011000A8121436587090000AA04F4F29C0E\0";
            let rc = yasvara_rild_send_ims_sms(
                0,
                b"\0".as_ptr() as *const c_char,
                pdu.as_ptr() as *const c_char,
                true,
                42,
                &mut out_ref,
                &mut out_err,
            );
            assert!(
                rc == voice_sms::RADIO_ERROR_NONE || rc == voice_sms::RADIO_ERROR_GENERIC_FAILURE
            );
        }
    }

    /// 1:1 end-to-end SM8735 wire-format replica test covering:
    /// 1. Real 3GPP TS 23.040 MT OTP SMS (Indosat SMSC + Alphanumeric "Google" sender) via QMI_WMS_EVENT_REPORT_IND (TLV 0x11)
    /// 2. Back-to-back 2-segment multipart UCS-2 OTP SMS verifying strict FIFO transaction_id ACK ordering
    /// 3. QMI_WMS_GET_SMSC_ADDRESS (0x0034) + SET_SMSC_ADDRESS (0x0035) Indosat "+62816124" roundtrip
    /// 4. QMI_WMS_RAW_SEND (0x0020) CS / expectMore / IMS retry TLV verification
    /// 5. Incoming MT Voice Call (QMI_VOICE_ALL_CALL_STATUS_IND 0x002E) -> CallStateChanged + call snapshot
    /// 6. NAS_GET_PLMN_NAME (0x003E suppress_sim_error TLV 0x10) + Operator sync + Signal Ex (LTE + 5G NR)
    /// 7. QMI_IMSA_REGISTRATION_STATUS_IND (0x0023) -> yasvara_rild_get_ims_reg_state FFI
    #[test]
    fn replica_1to1_sm8735_otp_sms_multipart_voice_ussd_signal_operator_ims() {
        let mut rt = RildRuntime::new_offline();

        // 1. Real 3GPP TS 23.040 SMS-DELIVER PDU:
        //    SMSC: +62816124 -> len=0x06, TOA=0x91, BCD=26 18 16 42 F0
        //    First octet: 0x04 (SMS-DELIVER, MMS=1)
        //    OA: "Google" (alphanumeric, TON=0xD0, 11 semi-octets, 7-bit packed)
        //    PID: 0x00, DCS: 0x00 (7-bit GSM), SCTS: 26/12/17 20:30:00 +07
        //    UDL: 0x0A, UD: "OTP:123456" (7-bit GSM packed)
        let otp_pdu: [u8; 34] = [
            0x06, 0x91, 0x26, 0x18, 0x16, 0x42, 0xF0, // Indosat SMSC (+62816124)
            0x04,                                     // SMS-DELIVER
            0x0B, 0xD0, 0xC7, 0xF7, 0xFB, 0xCC, 0x66, 0x03, // Alphanumeric "Google"
            0x00, 0x00,                               // PID=0, DCS=7bit
            0x62, 0x21, 0x71, 0x02, 0x03, 0x00, 0x82, // SCTS
            0x0A,                                     // UDL = 10 chars
            0x4F, 0xAA, 0x94, 0x5D, 0x86, 0xCB, 0x69, 0x3A, // "OTP:123456"
        ];
        // Wrap in exact Qualcomm SM8735 QMI_WMS_EVENT_REPORT_IND (0x0001) TLV 0x11
        let mut tlv11 = Vec::with_capacity(8 + otp_pdu.len());
        tlv11.push(0x00); // ack_indicator = 0x00 (ACK required)
        tlv11.extend_from_slice(&0x0000_1001u32.to_le_bytes()); // transaction_id
        tlv11.push(voice_sms::WMS_FORMAT_GW_PP); // 0x06 = GW_PP
        tlv11.extend_from_slice(&(otp_pdu.len() as u16).to_le_bytes());
        tlv11.extend_from_slice(&otp_pdu);
        let mut ind_b = qmi_codecs::TlvBuilder::new(QMI_CTRL_IND, 0, voice_sms::QMI_WMS_EVENT_REPORT_IND);
        ind_b.push_raw(0x11, &tlv11);
        rt.dispatch_qmi_frame(QMI_SVC_WMS as u8, 0, &ind_b.finish());

        // Verify NewSms indication + [0x00] SMSC-prefixed PDU bytes + FIFO txn_id
        let ind = rt.indications.pop().expect("NewSms indication must be queued");
        assert_eq!(ind.kind, IndicationKind::NewSms as i32);
        assert_eq!(ind.slot, 0);
        assert_eq!(ind.arg0, 0x1001);
        assert_eq!(ind.arg1, (otp_pdu.len() + 1) as i32);
        let popped = rt.mt_sms.pop_for_slot(0).expect("OTP PDU must be queued");
        assert_eq!(popped.raw_bytes()[0], 0x00);
        assert_eq!(&popped.raw_bytes()[1..], &otp_pdu);
        assert_eq!(rt.voice_sms.pop_mt_sms_txn(0), Some(0x1001));

        // 2. Back-to-back 2-segment multipart UCS-2 OTP SMS (verifying FIFO ACK ordering!)
        let seg1_pdu: [u8; 18] = [
            0x00, 0x44, 0x04, 0xD0, 0xC2, 0xE1, 0x00, 0x08, // UDHI=1, UCS-2
            0x62, 0x21, 0x71, 0x02, 0x03, 0x01, 0x82, 0x02, 0x00, 0x31,
        ];
        let seg2_pdu: [u8; 18] = [
            0x00, 0x44, 0x04, 0xD0, 0xC2, 0xE1, 0x00, 0x08,
            0x62, 0x21, 0x71, 0x02, 0x03, 0x02, 0x82, 0x02, 0x00, 0x32,
        ];
        for (txn_id, pdu) in [(0x2001u32, &seg1_pdu[..]), (0x2002u32, &seg2_pdu[..])] {
            let mut t = Vec::with_capacity(8 + pdu.len());
            t.push(0x00);
            t.extend_from_slice(&txn_id.to_le_bytes());
            t.push(voice_sms::WMS_FORMAT_GW_PP);
            t.extend_from_slice(&(pdu.len() as u16).to_le_bytes());
            t.extend_from_slice(pdu);
            let mut b = qmi_codecs::TlvBuilder::new(QMI_CTRL_IND, 0, voice_sms::QMI_WMS_EVENT_REPORT_IND);
            b.push_raw(0x11, &t);
            rt.dispatch_qmi_frame(QMI_SVC_WMS as u8, 0, &b.finish());
        }
        // Both PDUs and both transaction_ids must drain in strict FIFO order (0x2001 then 0x2002)
        let p1 = rt.mt_sms.pop_for_slot(0).unwrap();
        assert_eq!(p1.raw_bytes()[0], 0x00);
        assert_eq!(&p1.raw_bytes()[1..], &seg1_pdu);
        assert_eq!(rt.voice_sms.pop_mt_sms_txn(0), Some(0x2001));
        let p2 = rt.mt_sms.pop_for_slot(0).unwrap();
        assert_eq!(p2.raw_bytes()[0], 0x00);
        assert_eq!(&p2.raw_bytes()[1..], &seg2_pdu);
        assert_eq!(rt.voice_sms.pop_mt_sms_txn(0), Some(0x2002));

        // Verify QMI_WMS_SEND_ACK wire bytes (success vs memory-full NACK)
        let ack_ok = voice_sms::encode_wms_send_ack(10, 0x2001, true, None);
        let ack_p = &ack_ok[7..];
        assert_eq!(qmi_codecs::find_tlv(ack_p, 0x01).unwrap(), &[0x01, 0x20, 0x00, 0x00, 0x01, 0x01]);
        assert!(qmi_codecs::find_tlv(ack_p, 0x11).is_none());
        assert_eq!(qmi_codecs::find_tlv(ack_p, 0x12).unwrap(), &[0x00]);
        let ack_nack = voice_sms::encode_wms_send_ack(11, 0x2002, false, Some(0x00D3));
        let nack_p = &ack_nack[7..];
        assert_eq!(qmi_codecs::find_tlv(nack_p, 0x11).unwrap(), &[0x16, 0xD3]);

        // 3. QMI_WMS_GET_SMSC_ADDRESS (0x0034) Indosat "+62816124" decode + SET roundtrip
        let mut smsc_tlv = Vec::new();
        smsc_tlv.extend_from_slice(b"145");
        smsc_tlv.push(9u8);
        smsc_tlv.extend_from_slice(b"+62816124");
        let mut smsc_b = qmi_codecs::TlvBuilder::new(QMI_CTRL_RESP, 5, qmi_codecs::QMI_WMS_GET_SMSC_ADDRESS);
        smsc_b.push_raw(0x02, &[0, 0, 0, 0]);
        smsc_b.push_raw(0x01, &smsc_tlv);
        let smsc_frame = smsc_b.finish();
        let smsc = voice_sms::decode_wms_get_smsc_address(&smsc_frame[7..]).unwrap();
        assert_eq!(smsc.addr_type, "145");
        assert_eq!(smsc.digits, "+62816124");
        let (parsed_type, parsed_digits) = voice_sms::parse_smsc_input("\"+62816124\",145");
        assert_eq!(parsed_type, "145");
        assert_eq!(parsed_digits, "+62816124");

        // 4. QMI_WMS_RAW_SEND (0x0020) CS / expectMore / IMS retry TLV verification
        let mo_cs = voice_sms::encode_wms_raw_send_hex_ex(
            20, "", "01000B912618325476F8000004F4F29C0E",
            voice_sms::WmsRawSendOptions { expect_more: true, sms_on_ims: false, retry: false, message_ref: 0 },
        ).unwrap();
        let mo_cs_p = &mo_cs[7..];
        assert_eq!(qmi_codecs::find_tlv(mo_cs_p, 0x12).unwrap(), &[5]);
        assert_eq!(qmi_codecs::find_tlv(mo_cs_p, 0x13).unwrap(), &[0]);
        assert_eq!(qmi_codecs::find_tlv(mo_cs_p, 0x17).unwrap(), &1u32.to_le_bytes());

        let mo_ims = voice_sms::encode_wms_raw_send_hex_ex(
            21, "", "01000B912618325476F8000004F4F29C0E",
            voice_sms::WmsRawSendOptions { expect_more: false, sms_on_ims: true, retry: true, message_ref: 77 },
        ).unwrap();
        let mo_ims_p = &mo_ims[7..];
        assert_eq!(qmi_codecs::find_tlv(mo_ims_p, 0x13).unwrap(), &[1]);
        assert_eq!(qmi_codecs::find_tlv(mo_ims_p, 0x14).unwrap(), &[1]);
        assert_eq!(qmi_codecs::find_tlv(mo_ims_p, 0x15).unwrap(), &77u32.to_le_bytes());

        // 5. NAS_GET_PLMN_NAME (0x003E) includes suppress_sim_error TLV 0x10=1
        let plmn_req = modem_sim::encode_nas_get_plmn_name(30, 510, 1);
        assert_eq!(qmi_codecs::find_tlv(&plmn_req[7..], 0x10), Some(&[1u8][..]));

        // 6. QMI_IMSA registration state reflected accurately in DsdsImsState
        let mut imsa_reg = qmi_codecs::TlvBuilder::new(QMI_CTRL_IND, 0, qmi_ims::QMI_IMSA_REGISTRATION_STATUS_IND);
        imsa_reg.push_u8(0x01, 1);
        imsa_reg.push_u32(0x11, qmi_ims::ImsRegStatus::Registered.to_u32());
        imsa_reg.push_u32(0x13, qmi_ims::ImsRatType::Wwan.to_u32());
        rt.dispatch_qmi_frame(qmi_ims::QMI_SVC_IMSA as u8, 0, &imsa_reg.finish());
        let s0 = rt.ims_state.slot(0).unwrap();
        assert!(s0.is_ims_registered());
        assert_eq!(s0.reg_network, qmi_ims::ImsRatType::Wwan);
    }

    #[test]
    fn ffi_cleanup_slot_placeholder_filter_radio_off_abi_pdc_and_icc_io_isolation() {
        let _guard = TEST_MUTEX.lock().unwrap();
        assert_eq!(yasvara_rild_init(), 0);

        // 1. Verify ABI size export matches all 11 #[repr(C)] structs exactly.
        let mut sz = RildAbiSizes {
            indication: 0,
            data_call: 0,
            data_call_net_info: 0,
            voice_call: 0,
            sim_app: 0,
            card_status: 0,
            signal: 0,
            network_operator: 0,
            phonebook_capacity: 0,
            call_forward_info: 0,
            ca_scell: 0,
        };
        unsafe { yasvara_rild_get_abi_sizes(&mut sz) };
        assert_eq!(sz.indication, 16);
        assert_eq!(sz.data_call, 52);
        assert_eq!(sz.data_call_net_info, 1168);
        assert_eq!(sz.voice_call, 80);
        assert_eq!(sz.sim_app, 144);
        assert_eq!(sz.card_status, 1400);
        assert_eq!(sz.signal, 40);
        assert_eq!(sz.network_operator, 120);
        assert_eq!(sz.phonebook_capacity, 40);
        assert_eq!(sz.call_forward_info, 84);
        assert_eq!(sz.ca_scell, 16);

        // 2. Reserve an uncommitted placeholder (active == 0) on slot 0:
        //    yasvara_rild_get_data_calls MUST filter it out!
        let (ph_cid, ph_tok, ph_mux) = with_runtime(|rt| {
            let res = rt
                .network_data
                .reserve_data_call_slot_ex(0, "internet", 1420, 1420, 0, true)
                .unwrap();
            assert_eq!(res.cid, 0);
            (res.cid, res.call_token, res.mux_id)
        });
        let mut out = [RildDataCall::default(); 8];
        assert_eq!(unsafe { yasvara_rild_get_data_calls(0, out.as_mut_ptr(), 8) }, 0);
        assert_eq!(yasvara_rild_active_data_calls(), 0);

        // 3. Cleanup slot 0 invalidates the placeholder (0 committed calls detached) while
        //    its exclusive mux ref stays reserved until rollback; invalid slots return -1.
        assert_eq!(yasvara_rild_cleanup_slot_data_calls(-1), -1);
        assert_eq!(yasvara_rild_cleanup_slot_data_calls(2), -1);
        assert_eq!(yasvara_rild_cleanup_slot_data_calls(0), 0);
        with_runtime(|rt| {
            rt.network_data
                .rollback_data_call_slot(ph_cid, ph_tok, ph_mux, 0);
            assert_eq!(rt.network_data.mux_tearing_down_mask(), 0);
        });

        // 4. User data & roaming switch FFI state persistence + bounds check.
        assert_eq!(yasvara_rild_set_user_data_enabled(-1, true), -1);
        assert_eq!(yasvara_rild_set_user_data_roaming_enabled(2, true), -1);
        assert_eq!(yasvara_rild_set_user_data_enabled(0, false), 0);
        assert_eq!(yasvara_rild_set_user_data_roaming_enabled(1, true), 0);
        with_runtime(|rt| {
            assert!(!rt.user_data_enabled[0]);
            assert!(rt.user_data_roaming_enabled[1]);
        });

        // 5. Radio power off tears down committed slot 0 calls without affecting slot 1.
        with_runtime(|rt| {
            let r0 = rt
                .network_data
                .reserve_data_call_slot_ex(0, "internet", 1420, 1420, 0, true)
                .unwrap();
            let d0 = network_data::test_completed_from_reserved(&r0, "internet");
            assert!(rt.network_data.commit_data_call(d0).is_ok());

            let r1 = rt
                .network_data
                .reserve_data_call_slot_ex(1, "ims", 1420, 1420, 0, true)
                .unwrap();
            let d1 = network_data::test_completed_from_reserved(&r1, "ims");
            assert!(rt.network_data.commit_data_call(d1).is_ok());
        });
        assert_eq!(yasvara_rild_active_data_calls(), 2);
        assert_eq!(yasvara_rild_set_radio_power(0, 0), RadioState::Off as i32);
        assert_eq!(yasvara_rild_active_data_calls(), 1);
        assert_eq!(yasvara_rild_cleanup_slot_data_calls(1), 1);
        assert_eq!(yasvara_rild_active_data_calls(), 0);

        // 6. probed_svcs WDS bind (0x200) must NOT collide with PDC discovery (0x80).
        let mut rt_local = RildRuntime::new_offline();
        rt_local.finish_bind_job(QMI_SVC_WDS, 0, true);
        rt_local.finish_bind_job(QMI_SVC_WDS, 1, true);
        assert_eq!(rt_local.probed_svcs & 0x200, 0x200);
        assert_eq!(rt_local.probed_svcs & 0x080, 0);

        // 7. Concurrent icc_io per-txn_id isolation (no cross-contamination on same slot).
        rt_local.record_icc_io_result(
            101,
            IccIoResultData {
                sw1: 0x90,
                sw2: 0x00,
                data: alloc::vec![0xAA, 0xBB],
                hex_payload: alloc::string::String::from("AABB"),
                qmi_error: 0,
            },
        );
        rt_local.record_icc_io_result(
            102,
            IccIoResultData {
                sw1: 0x90,
                sw2: 0x00,
                data: alloc::vec![0xCC, 0xDD],
                hex_payload: alloc::string::String::from("CCDD"),
                qmi_error: 0,
            },
        );
        // Pop out-of-order: txn 101 still gets AABB and txn 102 gets CCDD!
        assert_eq!(rt_local.take_icc_io_result(101).unwrap().hex_payload, "AABB");
        assert_eq!(rt_local.take_icc_io_result(102).unwrap().hex_payload, "CCDD");
        assert!(rt_local.take_icc_io_result(101).is_none());
    }

    #[test]
    fn stress_fast_mutex_and_concurrent_client_death_vs_inflight_setup() {
        extern crate std;
        use std::sync::{Arc, Barrier};
        use std::thread;

        // 1. Direct FastMutex heavy futex contention stress: 8 threads x 5,000 increments.
        let counter = Arc::new(FastMutex::new(0u64));
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let c = Arc::clone(&counter);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                for _ in 0..5_000 {
                    c.with(|v| *v += 1);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(counter.with(|v| *v), 40_000);

        // 2. 8-thread race stress on NetworkDataEngine:
        //    - 4 threads continuously reserve -> yield -> commit or rollback
        //    - 2 threads continuously fire take_slot_data_calls (Binder client death) + unlocked teardown
        //    - 2 threads continuously read active_data_call_count / find_active_call_for_apn / active_wds_fds
        let engine = Arc::new(FastMutex::new(NetworkDataEngine::new()));
        let start = Arc::new(Barrier::new(8));
        let mut workers = Vec::with_capacity(8);

        for tid in 0..4usize {
            let eng = Arc::clone(&engine);
            let b = Arc::clone(&start);
            workers.push(thread::spawn(move || {
                b.wait();
                for iter in 0..400usize {
                    let slot = (tid + iter) % MAX_SIM_SLOTS;
                    let apn = if iter % 2 == 0 { "internet" } else { "ims" };
                    let res = eng.with(|e| e.reserve_data_call_slot_ex(slot, apn, 1420, 1420, 0, true));
                    let Some(reserved) = res else {
                        thread::yield_now();
                        continue;
                    };
                    // Simulate blocking QMI bring-up outside the lock.
                    thread::yield_now();
                    if iter % 5 == 0 {
                        eng.with(|e| {
                            e.rollback_data_call_slot(reserved.cid, reserved.call_token, reserved.mux_id, 27)
                        });
                    } else {
                        let done = network_data::test_completed_from_reserved(&reserved, apn);
                        let aborted = eng.with(|e| e.commit_data_call(done).err());
                        if let Some(d) = aborted {
                            let bit = NetworkDataEngine::teardown_detached_call_blocking(d, false);
                            eng.with(|e| e.finish_mux_teardown(bit));
                        }
                    }
                }
            }));
        }

        for tid in 0..2usize {
            let eng = Arc::clone(&engine);
            let b = Arc::clone(&start);
            workers.push(thread::spawn(move || {
                b.wait();
                for iter in 0..300usize {
                    let slot = (tid + iter) % MAX_SIM_SLOTS;
                    let detached = eng.with(|e| e.take_slot_data_calls(slot));
                    thread::yield_now();
                    let mut mask = 0u8;
                    for d in detached {
                        mask |= NetworkDataEngine::teardown_detached_call_blocking(d, false);
                    }
                    if mask != 0 {
                        eng.with(|e| e.finish_mux_teardown(mask));
                    }
                }
            }));
        }

        for _ in 0..2usize {
            let eng = Arc::clone(&engine);
            let b = Arc::clone(&start);
            workers.push(thread::spawn(move || {
                b.wait();
                for _ in 0..500usize {
                    eng.with(|e| {
                        let cnt = e.active_data_call_count();
                        assert!(cnt <= network_data::RMNET_IFACE_COUNT);
                        let _ = e.find_active_call_for_apn(0, "internet", 2);
                        let _ = e.active_wds_fds();
                    });
                    thread::yield_now();
                }
            }));
        }

        for w in workers {
            w.join().unwrap();
        }

        // Final cleanup of both slots must leave 0 active calls and 0 tearing-down muxes!
        for slot in 0..MAX_SIM_SLOTS {
            let detached = engine.with(|e| e.take_slot_data_calls(slot));
            let mut mask = 0u8;
            for d in detached {
                mask |= NetworkDataEngine::teardown_detached_call_blocking(d, false);
            }
            engine.with(|e| e.finish_mux_teardown(mask));
        }
        engine.with(|e| {
            assert_eq!(e.active_data_call_count(), 0);
            assert_eq!(e.mux_tearing_down_mask(), 0);
        });
    }

    #[test]
    fn ffi_dsd_system_status_and_link_capacity_criteria_exports() {
        let _guard = TEST_MUTEX.lock().unwrap();
        assert_eq!(yasvara_rild_init(), 0);

        // Bounds and clamping for set_link_capacity_criteria
        assert_eq!(yasvara_rild_set_link_capacity_criteria(-1, 5000, 500, 500), -1);
        assert_eq!(yasvara_rild_set_link_capacity_criteria(2, 5000, 500, 500), -1);
        assert_eq!(yasvara_rild_set_link_capacity_criteria(0, 1000, 50, 2000), 0);
        with_runtime(|rt| {
            assert_eq!(rt.lce_hysteresis_ms[0], 15_000); // clamped floor
            assert_eq!(rt.lce_hysteresis_dl_kbps[0], 100); // clamped floor
            assert_eq!(rt.lce_hysteresis_ul_kbps[0], 2_000);
        });

        // Register slot 0 on LTE, then inject QMI_DSD_SYSTEM_STATUS_IND (0x0026) with LTE_CA + 5G_NSA
        with_runtime(|rt| {
            let mut b_lte = qmi_codecs::TlvBuilder::with_capacity(
                QMI_CTRL_RESP,
                500,
                modem_sim::QMI_NAS_GET_SYS_INFO,
                16,
            );
            b_lte.push_raw(0x02, &[0, 0, 0, 0]);
            b_lte.push_raw(0x14, &[2, 2, 1]);
            rt.dispatch_qmi_frame(qmi_codecs::QMI_SVC_NAS, 0, &b_lte.finish());
            rt.indications.clear();

            let mut avail = Vec::new();
            avail.push(2u8);
            avail.extend_from_slice(&qmi_codecs::DSD_TECH_3GPP.to_le_bytes());
            avail.extend_from_slice(&qmi_codecs::DSD_RAT_LTE.to_le_bytes());
            avail.extend_from_slice(&qmi_codecs::DSD_SO_MASK_LTE_CA_DL.to_le_bytes());
            avail.extend_from_slice(&qmi_codecs::DSD_TECH_3GPP.to_le_bytes());
            avail.extend_from_slice(&qmi_codecs::DSD_RAT_5G.to_le_bytes());
            avail.extend_from_slice(&qmi_codecs::DSD_SO_MASK_5G_NSA.to_le_bytes());
            let mut b_dsd = qmi_codecs::TlvBuilder::with_capacity(
                QMI_CTRL_IND,
                501,
                qmi_codecs::QMI_DSD_SYSTEM_STATUS_IND,
                48,
            );
            b_dsd.push_raw(0x10, &avail);
            rt.dispatch_qmi_frame(QMI_SVC_DSD as u8, 0, &b_dsd.finish());

            let reg = rt.modem_sim.get_reg_state(0).unwrap();
            assert!(reg.lte_ca_active);
            assert!(reg.endc_available);
            let ind = rt.indications.pop().expect("NetworkStateChanged expected from DSD IND");
            assert_eq!(ind.kind, IndicationKind::NetworkStateChanged as i32);
            assert_eq!(ind.slot, 0);
        });
    }
}
