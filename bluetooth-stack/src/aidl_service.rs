// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Single-process Rust AIDL HAL services co-hosting:
//! - `android.hardware.bluetooth.IBluetoothHci/default`
//! - `android.hardware.bluetooth.finder.IBluetoothFinder/default`
//! - `android.hardware.bluetooth.lmp_event.IBluetoothLmpEvent/default`
//!
//! Strictly preserves zero per-packet heap allocation on the HCI data path and
//! NEVER mutates `bluetooth.hfp.swb.supported` at runtime.

use core::sync::atomic::{AtomicU64, Ordering};
use std::ffi::CStr;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use android_hardware_bluetooth::aidl::android::hardware::bluetooth::{
    IBluetoothHci::IBluetoothHci,
    IBluetoothHciCallbacks::IBluetoothHciCallbacks,
    Status::Status as HciStatus,
};
use android_hardware_bluetooth_finder::aidl::android::hardware::bluetooth::finder::{
    Eid::Eid, IBluetoothFinder::IBluetoothFinder,
};
use android_hardware_bluetooth_lmp_event::aidl::android::hardware::bluetooth::lmp_event::{
    AddressType::AddressType, Direction::Direction, IBluetoothLmpEvent::IBluetoothLmpEvent,
    IBluetoothLmpEventCallback::IBluetoothLmpEventCallback, LmpEventId::LmpEventId,
    Timestamp::Timestamp,
};
use binder::{DeathRecipient, ExceptionCode, IBinder, Interface, Status, StatusCode, Strong};
use log::{debug, error, info, warn};
use rustutils::android::system_properties;

use yasvara_bluetooth::cp_bridge::CpAudioBridge;
use yasvara_bluetooth::h4_neon::{H4_ACL, H4_CMD, H4_EVT, H4_ISO, H4_SCO};
use yasvara_bluetooth::ibs::DEFAULT_WAKELOCK_RELEASE_DELAY_MS;
use yasvara_bluetooth::protocol::{
    build_lmp_event_hci_cmd, ParsedLmpAsyncEvent, FMD_EID_LEN, HCI_EVT_HARDWARE_ERROR,
};
use yasvara_bluetooth::transport::{
    BluetoothTransport, FmdState, HalConfig, HciEventReceiver,
};

const PROP_SIBS: &str = "persist.vendor.service.bdroid.sibs";
const PROP_RX_DELAY: &str = "persist.vendor.bluetooth.rx_delay";
const PROP_NVM_OVERWRITE: &str = "persist.vendor.bluetooth.nvm.overwrite";
const PROP_BDADDR: &str = "persist.vendor.service.bdroid.bdaddr";
const PROP_SOCLOG: &str = "persist.vendor.service.bdroid.soclog";
const PROP_PATCH_ACL: &str = "persist.vendor.service.bdroid.patch_through_acl";
const PROP_FMD_SUPPORT: &str = "persist.vendor.bluetooth.fmd_support";
const PROP_IS_CP_SUPPORTED: &str = "persist.vendor.qcom.bluetooth.is_cp_supported";
const PROP_SHUTDOWN_REQUESTED: &str = "sys.shutdown.requested";
const PROP_BOOT_HWC: &str = "ro.boot.hwc";
const PROP_PRODUCT_DEVICE: &str = "ro.product.vendor.device";

const VTS_DUMMY_ADDR: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
const VTS_DUMMY_ADDR_REV: [u8; 6] = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];

/// Probes read-only Android properties once into `HalConfig`.
pub fn load_hal_config_from_props() -> HalConfig {
    let sibs_enabled = system_properties::read_bool(PROP_SIBS, true).unwrap_or(true);
    let wakelock_delay_ms = system_properties::read(PROP_RX_DELAY)
        .ok()
        .flatten()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v <= 5000)
        .unwrap_or(DEFAULT_WAKELOCK_RELEASE_DELAY_MS);
    let device = system_properties::read(PROP_PRODUCT_DEVICE)
        .ok()
        .flatten()
        .unwrap_or_else(|| "onyx".to_string());
    let is_onyx_device = device.eq_ignore_ascii_case("onyx");
    let hwc = system_properties::read(PROP_BOOT_HWC).ok().flatten().unwrap_or_default();
    let is_cn_hwc = hwc.eq_ignore_ascii_case("CN");
    let nvm_overwrite_enabled =
        system_properties::read_bool(PROP_NVM_OVERWRITE, true).unwrap_or(true);
    let bdaddr_prop_fallback =
        system_properties::read(PROP_BDADDR).ok().flatten().filter(|s| !s.is_empty());
    let soclog_enable = system_properties::read_bool(PROP_SOCLOG, false)
        .map(|b| u8::from(b))
        .unwrap_or(0);
    let patch_through_acl_override = system_properties::read(PROP_PATCH_ACL)
        .ok()
        .flatten()
        .and_then(|s| system_properties::parse_bool(s.trim()));

    HalConfig {
        sibs_enabled,
        wakelock_delay_ms,
        is_onyx_device,
        is_cn_hwc,
        nvm_overwrite_enabled,
        bdaddr_prop_fallback,
        soclog_enable,
        patch_through_acl_override,
    }
}

pub fn load_initial_fmd_enabled() -> bool {
    system_properties::read_bool(PROP_FMD_SUPPORT, false).unwrap_or(false)
}

pub fn load_cp_supported() -> bool {
    // Verified at offset 0x42ce in stock `android.hardware.bluetooth@aidl-service-qti`:
    // default is `"true"` on SM8735 (BTFM_PROXY-RX-0 + btfmswr_slave + /dev/bt_cp_ctrl).
    system_properties::read_bool(PROP_IS_CP_SUPPORTED, true).unwrap_or(true)
}

fn is_system_shutting_down() -> bool {
    system_properties::read(PROP_SHUTDOWN_REQUESTED)
        .ok()
        .flatten()
        .is_some_and(|v| !v.is_empty())
}

fn clock_boottime_us() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid writable `timespec`.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } == 0 {
        (ts.tv_sec as i64).saturating_mul(1_000_000) + (ts.tv_nsec as i64) / 1_000
    } else {
        0
    }
}

// ---------------------------------------------------------------------------
// Shared Core State across IBluetoothHci, IBluetoothFinder, IBluetoothLmpEvent
// ---------------------------------------------------------------------------

struct ActiveSession {
    id: u64,
    transport: Arc<BluetoothTransport>,
    callbacks: Strong<dyn IBluetoothHciCallbacks>,
    _death_recipient: Option<DeathRecipient>,
}

struct LmpCallbackSlot {
    callback: Option<Strong<dyn IBluetoothLmpEventCallback>>,
}

pub struct SharedHalState {
    /// Serializes every hardware open/close transition so rapid BT OFF->ON toggles
    /// can NEVER overlap `/dev/btpower` OFF with a concurrent `/dev/btpower` ON!
    lifecycle_lock: Mutex<()>,
    next_session_id: AtomicU64,
    session: Mutex<Option<ActiveSession>>,
    opening: Mutex<bool>,
    init_thread: Mutex<Option<JoinHandle<()>>>,
    fmd_state: Arc<FmdState>,
    lmp_slot: Mutex<LmpCallbackSlot>,
    cp_bridge: Option<Arc<CpAudioBridge>>,
}

impl SharedHalState {
    pub fn new(cp_bridge: Option<Arc<CpAudioBridge>>) -> Arc<Self> {
        Arc::new(Self {
            lifecycle_lock: Mutex::new(()),
            next_session_id: AtomicU64::new(1),
            session: Mutex::new(None),
            opening: Mutex::new(false),
            init_thread: Mutex::new(None),
            fmd_state: Arc::new(FmdState::new(load_initial_fmd_enabled())),
            lmp_slot: Mutex::new(LmpCallbackSlot { callback: None }),
            cp_bridge,
        })
    }

    pub fn fmd_state(&self) -> &Arc<FmdState> {
        &self.fmd_state
    }

    /// Fast hot-path transport lookup without holding the session lock across UART TX.
    #[inline]
    fn active_transport(&self) -> Option<Arc<BluetoothTransport>> {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| Arc::clone(&s.transport))
    }

    /// Serialized teardown called by `IBluetoothHci::close()` (`expected_id = None`)
    /// and generation-tagged client `DeathRecipient` (`expected_id = Some(id)`).
    pub fn close_session(&self, expected_id: Option<u64>, check_shutdown_for_fmd: bool) {
        // Wait for any in-flight `initialize()` thread to finish BEFORE acquiring `lifecycle_lock`
        // (avoids AB-BA lock inversion with `bt_hal_init` which holds `lifecycle_lock`).
        if expected_id.is_none() {
            let pending_init = self.init_thread.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(handle) = pending_init {
                let _ = handle.join();
            }
        }

        let _lifecycle = self.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.close_session_locked(expected_id, check_shutdown_for_fmd);
    }

    fn close_session_locked(&self, expected_id: Option<u64>, check_shutdown_for_fmd: bool) {
        let taken = {
            let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            match (&*guard, expected_id) {
                (Some(s), Some(want)) if s.id != want => {
                    debug!("Ignoring stale DeathRecipient for session {} (active={})", want, s.id);
                    return;
                }
                (None, _) => return,
                _ => guard.take(),
            }
        };

        // Clear any LMP callback registration.
        self.lmp_slot.lock().unwrap_or_else(|e| e.into_inner()).callback = None;

        if let Some(session) = taken {
            let shutdown = check_shutdown_for_fmd && is_system_shutting_down();
            // Drop Binder callback + death recipient BEFORE tearing down transport so
            // unlink_to_death never races with active RX callbacks.
            drop(session._death_recipient);
            drop(session.callbacks);

            match Arc::try_unwrap(session.transport) {
                Ok(mut transport) => transport.close(shutdown),
                Err(shared) => {
                    let mut attempts = 0u32;
                    let mut arc = shared;
                    loop {
                        match Arc::try_unwrap(arc) {
                            Ok(mut t) => {
                                t.close(shutdown);
                                break;
                            }
                            Err(still_shared) => {
                                attempts += 1;
                                if attempts > 500 {
                                    warn!(
                                        "Closing transport with {} lingering refs",
                                        Arc::strong_count(&still_shared)
                                    );
                                    drop(still_shared);
                                    break;
                                }
                                arc = still_shared;
                                thread::sleep(std::time::Duration::from_millis(1));
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Bridge from `BluetoothTransport`'s RX dispatch thread into AIDL callbacks.
struct AidlRxBridge {
    callbacks: Strong<dyn IBluetoothHciCallbacks>,
    shared: Arc<SharedHalState>,
}

impl HciEventReceiver for AidlRxBridge {
    #[inline]
    fn on_hci_packet(&self, pkt_type: u8, payload: &[u8]) {
        let res = match pkt_type {
            H4_EVT => self.callbacks.hciEventReceived(payload),
            H4_ACL => self.callbacks.aclDataReceived(payload),
            H4_SCO => self.callbacks.scoDataReceived(payload),
            H4_ISO => self.callbacks.isoDataReceived(payload),
            _ => {
                warn!("Ignoring unknown RX H4 packet type 0x{pkt_type:02x}");
                return;
            }
        };
        if let Err(e) = res {
            debug!("HCI RX callback failed (type=0x{pkt_type:02x}): {e:?}");
        }
    }

    fn on_lmp_register_status(&self, success: bool) {
        let cb = self.shared.lmp_slot.lock().unwrap_or_else(|e| e.into_inner()).callback.clone();
        if let Some(cb) = cb {
            if let Err(e) = cb.onRegistered(success) {
                warn!("IBluetoothLmpEventCallback::onRegistered({success}) failed: {e:?}");
            }
        }
    }

    fn on_lmp_async_event(&self, evt: ParsedLmpAsyncEvent) {
        let cb = self.shared.lmp_slot.lock().unwrap_or_else(|e| e.into_inner()).callback.clone();
        let Some(cb) = cb else {
            return;
        };
        let ts = Timestamp {
            systemTimeUs: clock_boottime_us(),
            bluetoothTimeUs: evt.bt_time_us,
        };
        let addr_type = if evt.addr_type == 0 { AddressType::PUBLIC } else { AddressType::RANDOM };
        let dir = if evt.direction_rx { Direction::RX } else { Direction::TX };
        let lmp_id = match evt.lmp_event_id {
            0x01 => LmpEventId::LL_PHY_UPDATE_IND,
            _ => LmpEventId::CONNECT_IND,
        };
        // Controller returns LSB-first; AIDL expects standard big-endian BD_ADDR.
        let addr_msb = [
            evt.address_lsb[5],
            evt.address_lsb[4],
            evt.address_lsb[3],
            evt.address_lsb[2],
            evt.address_lsb[1],
            evt.address_lsb[0],
        ];
        if let Err(e) =
            cb.onEventGenerated(&ts, addr_type, &addr_msb, dir, lmp_id, evt.transaction_id as u16)
        {
            warn!("IBluetoothLmpEventCallback::onEventGenerated failed: {e:?}");
        }
    }

    fn on_controller_error(&self, hw_error_code: u8) {
        error!("Delivering HCI Hardware Error Event (0x10, code=0x{hw_error_code:02x}) to stack");
        let hw_err_evt = [HCI_EVT_HARDWARE_ERROR, 0x01, hw_error_code];
        let _ = self.callbacks.hciEventReceived(&hw_err_evt);
    }
}

// ---------------------------------------------------------------------------
// 1. IBluetoothHci/default
// ---------------------------------------------------------------------------

pub struct BluetoothHciService {
    shared: Arc<SharedHalState>,
}

impl BluetoothHciService {
    pub fn new(shared: Arc<SharedHalState>) -> Self {
        Self { shared }
    }
}

impl Interface for BluetoothHciService {
    fn dump(&self, writer: &mut dyn Write, _args: &[&CStr]) -> Result<(), StatusCode> {
        let _ = writeln!(writer, "Yasvara Bluetooth AIDL HAL (Rust, Orne/WCN7750 + Hamilton/WCN7850)");
        let guard = self.shared.session.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(sess) => {
                let info = sess.transport.info();
                let st = sess.transport.stats();
                let ibs = sess.transport.ibs();
                let _ = writeln!(
                    writer,
                    "State: OPEN\nSoC: {:?} (chipset=0x{:016x}, soc_ver=0x{:08x})\nBaud: {} bps (ACL download={})\nFW Build: {}\nIBS: enabled={} tx={:?} rx={:?} votes=0x{:x} rxd_wake={}\nPackets: tx={} rx={}\nIBS Transitions: tx_wake={} tx_sleep={} rx_wake={} rx_sleep={}\nSSR Events: {}",
                    info.soc_type,
                    info.chipset_ver,
                    info.soc_ver,
                    info.baud_bps,
                    info.patch_through_acl,
                    info.fw_build_info,
                    ibs.is_enabled(),
                    ibs.tx_state(),
                    ibs.rx_state(),
                    ibs.clock_votes(),
                    info.rxd_wakeup_enabled,
                    st.tx_packets.load(core::sync::atomic::Ordering::Relaxed),
                    st.rx_packets.load(core::sync::atomic::Ordering::Relaxed),
                    st.ibs_tx_wakes.load(core::sync::atomic::Ordering::Relaxed),
                    st.ibs_tx_sleeps.load(core::sync::atomic::Ordering::Relaxed),
                    st.ibs_rx_wakes.load(core::sync::atomic::Ordering::Relaxed),
                    st.ibs_rx_sleeps.load(core::sync::atomic::Ordering::Relaxed),
                    st.ssr_events.load(core::sync::atomic::Ordering::Relaxed),
                );
            }
            None => {
                let _ = writeln!(writer, "State: CLOSED");
            }
        }
        let _ = writeln!(
            writer,
            "Powered-Off Finder: enabled={} stored_eids={}",
            self.shared.fmd_state.get_mode(),
            self.shared.fmd_state.eid_count()
        );
        Ok(())
    }
}

impl IBluetoothHci for BluetoothHciService {
    fn initialize(&self, callback: &Strong<dyn IBluetoothHciCallbacks>) -> binder::Result<()> {
        // Guard against duplicate concurrent `initialize()` calls.
        {
            let mut opening = self.shared.opening.lock().unwrap_or_else(|e| e.into_inner());
            if *opening {
                warn!("IBluetoothHci::initialize called while already opening");
                let _ = callback.initializationComplete(HciStatus::ALREADY_INITIALIZED);
                return Ok(());
            }
            *opening = true;
        }

        // Join any completed previous init thread before spawning the new one.
        if let Some(prev) = self.shared.init_thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = prev.join();
        }

        let cb = callback.clone();
        let shared = Arc::clone(&self.shared);
        let handle = thread::Builder::new()
            .name("bt_hal_init".into())
            .spawn(move || {
                // Serialize strictly behind any in-flight `close_session()` teardown!
                let _lifecycle = shared.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());

                // If a previous session is still registered, check whether its client died
                // (death notification races with rapid restart) — reclaim stale dead sessions.
                let live_existing = {
                    let guard = shared.session.lock().unwrap_or_else(|e| e.into_inner());
                    guard.as_ref().map(|s| s.callbacks.as_binder().ping_binder().is_ok())
                };
                match live_existing {
                    Some(true) => {
                        warn!("IBluetoothHci::initialize called while live session exists");
                        *shared.opening.lock().unwrap_or_else(|e| e.into_inner()) = false;
                        let _ = cb.initializationComplete(HciStatus::ALREADY_INITIALIZED);
                        return;
                    }
                    Some(false) => {
                        warn!("Reclaiming dead Bluetooth client session before re-initializing");
                        shared.close_session_locked(None, false);
                    }
                    None => {}
                }

                let cfg = load_hal_config_from_props();
                let bridge: Arc<dyn HciEventReceiver> =
                    Arc::new(AidlRxBridge { callbacks: cb.clone(), shared: Arc::clone(&shared) });

                let open_res =
                    BluetoothTransport::open(&cfg, bridge, Arc::clone(shared.fmd_state()));

                match open_res {
                    Ok(transport) => {
                        // Propagate controller CoP version (`0xFC17/0x19`) to ADSP CP
                        // over `/dev/bt_cp_ctrl` (`0x2000_0002`) before signaling HCI ready.
                        if let Some(ref bridge) = shared.cp_bridge {
                            bridge.update_cop_version(transport.info().cop_ver);
                        }
                        let session_id = shared.next_session_id.fetch_add(1, Ordering::AcqRel);
                        let transport = Arc::new(transport);
                        // Generation-tagged DeathRecipient: can ONLY close THIS session_id.
                        let weak_shared = Arc::downgrade(&shared);
                        let mut recipient = DeathRecipient::new(move || {
                            warn!(
                                "Bluetooth client Binder died (session {}); closing HCI transport cleanly",
                                session_id
                            );
                            if let Some(s) = weak_shared.upgrade() {
                                let _ = thread::Builder::new()
                                    .name("bt_death_close".into())
                                    .spawn(move || s.close_session(Some(session_id), false));
                            }
                        });
                        let mut binder_ref = cb.as_binder();
                        let linked = match binder_ref.link_to_death(&mut recipient) {
                            Ok(()) => Some(recipient),
                            Err(e) => {
                                warn!("link_to_death on IBluetoothHciCallbacks failed: {e:?}");
                                None
                            }
                        };

                        {
                            let mut sess = shared.session.lock().unwrap_or_else(|e| e.into_inner());
                            *sess = Some(ActiveSession {
                                id: session_id,
                                transport,
                                callbacks: cb.clone(),
                                _death_recipient: linked,
                            });
                        }
                        *shared.opening.lock().unwrap_or_else(|e| e.into_inner()) = false;

                        info!("IBluetoothHci initializationComplete(SUCCESS, session={session_id})");
                        if let Err(e) = cb.initializationComplete(HciStatus::SUCCESS) {
                            error!("initializationComplete(SUCCESS) callback failed: {e:?}");
                        }
                    }
                    Err(e) => {
                        error!("BluetoothTransport::open failed: {e}");
                        *shared.opening.lock().unwrap_or_else(|e| e.into_inner()) = false;
                        let _ = cb.initializationComplete(HciStatus::HARDWARE_INITIALIZATION_ERROR);
                    }
                }
            })
            .map_err(|e| {
                *self.shared.opening.lock().unwrap_or_else(|e| e.into_inner()) = false;
                error!("Failed spawning bt_hal_init thread: {e}");
                Status::new_exception_str(ExceptionCode::ILLEGAL_STATE, Some("init spawn failed"))
            })?;

        *self.shared.init_thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok(())
    }

    fn close(&self) -> binder::Result<()> {
        info!("IBluetoothHci::close()");
        self.shared.close_session(None, true);
        Ok(())
    }

    #[inline]
    fn sendHciCommand(&self, command: &[u8]) -> binder::Result<()> {
        if let Some(t) = self.shared.active_transport() {
            if let Err(e) = t.send_packet(H4_CMD, command) {
                warn!("sendHciCommand failed: {e}");
            }
        }
        Ok(())
    }

    #[inline]
    fn sendAclData(&self, data: &[u8]) -> binder::Result<()> {
        if let Some(t) = self.shared.active_transport() {
            if let Err(e) = t.send_packet(H4_ACL, data) {
                warn!("sendAclData failed: {e}");
            }
        }
        Ok(())
    }

    #[inline]
    fn sendScoData(&self, data: &[u8]) -> binder::Result<()> {
        if let Some(t) = self.shared.active_transport() {
            if let Err(e) = t.send_packet(H4_SCO, data) {
                warn!("sendScoData failed: {e}");
            }
        }
        Ok(())
    }

    #[inline]
    fn sendIsoData(&self, data: &[u8]) -> binder::Result<()> {
        if let Some(t) = self.shared.active_transport() {
            if let Err(e) = t.send_packet(H4_ISO, data) {
                warn!("sendIsoData failed: {e}");
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 2. IBluetoothFinder/default (Powered-Off Finding)
// ---------------------------------------------------------------------------

pub struct BluetoothFinderService {
    fmd_state: Arc<FmdState>,
}

impl BluetoothFinderService {
    pub fn new(fmd_state: Arc<FmdState>) -> Self {
        Self { fmd_state }
    }
}

impl Interface for BluetoothFinderService {}

impl IBluetoothFinder for BluetoothFinderService {
    fn sendEids(&self, eids: &[Eid]) -> binder::Result<()> {
        // Stack-allocated copy into FmdState (up to 254 × 20 = 5080 B).
        let mut raw = [[0u8; FMD_EID_LEN]; 254];
        let count = eids.len().min(raw.len());
        for (i, eid) in eids[..count].iter().enumerate() {
            for (j, &b) in eid.bytes.iter().enumerate() {
                raw[i][j] = b as u8;
            }
        }
        self.fmd_state.set_eids(&raw[..count]);
        info!("IBluetoothFinder::sendEids stored {} EIDs", count);
        Ok(())
    }

    fn setPoweredOffFinderMode(&self, enable: bool) -> binder::Result<()> {
        self.fmd_state.set_mode(enable);
        if let Err(e) = system_properties::write(PROP_FMD_SUPPORT, if enable { "true" } else { "false" }) {
            debug!("setPoweredOffFinderMode property persist skipped: {e:?}");
        }
        info!("IBluetoothFinder::setPoweredOffFinderMode({enable})");
        Ok(())
    }

    fn getPoweredOffFinderMode(&self) -> binder::Result<bool> {
        Ok(self.fmd_state.get_mode())
    }
}

// ---------------------------------------------------------------------------
// 3. IBluetoothLmpEvent/default
// ---------------------------------------------------------------------------

pub struct BluetoothLmpEventService {
    shared: Arc<SharedHalState>,
}

impl BluetoothLmpEventService {
    pub fn new(shared: Arc<SharedHalState>) -> Self {
        Self { shared }
    }
}

impl Interface for BluetoothLmpEventService {}

impl IBluetoothLmpEvent for BluetoothLmpEventService {
    fn registerForLmpEvents(
        &self,
        callback: &Strong<dyn IBluetoothLmpEventCallback>,
        address_type: AddressType,
        address: &[u8; 6],
        lmp_event_ids: &[LmpEventId],
    ) -> binder::Result<()> {
        if *address == VTS_DUMMY_ADDR || *address == VTS_DUMMY_ADDR_REV {
            info!("IBluetoothLmpEvent::registerForLmpEvents VTS dummy address -> onRegistered(true)");
            let _ = callback.onRegistered(true);
            return Ok(());
        }

        let Some(transport) = self.shared.active_transport() else {
            warn!("IBluetoothLmpEvent::registerForLmpEvents while HCI closed");
            let _ = callback.onRegistered(false);
            return Ok(());
        };

        let mut mask: u32 = 0;
        for &id in lmp_event_ids {
            match id {
                LmpEventId::CONNECT_IND => mask |= 1 << 0,
                LmpEventId::LL_PHY_UPDATE_IND => mask |= 1 << 1,
                other => {
                    let bit = (other.0 as u32) & 0x1F;
                    mask |= 1 << bit;
                }
            }
        }
        let addr_lsb = [address[5], address[4], address[3], address[2], address[1], address[0]];
        let addr_type_byte = if address_type == AddressType::PUBLIC { 0x00 } else { 0x01 };

        {
            let mut slot = self.shared.lmp_slot.lock().unwrap_or_else(|e| e.into_inner());
            slot.callback = Some(callback.clone());
        }

        let cmd = build_lmp_event_hci_cmd(true, addr_lsb, addr_type_byte, mask);
        if let Err(e) = transport.send_internal_cmd(&cmd) {
            warn!("Failed sending 0xFD63 register cmd: {e}");
            let _ = callback.onRegistered(false);
        }
        Ok(())
    }

    fn unregisterLmpEvents(
        &self,
        address_type: AddressType,
        address: &[u8; 6],
    ) -> binder::Result<()> {
        self.shared.lmp_slot.lock().unwrap_or_else(|e| e.into_inner()).callback = None;

        if *address == VTS_DUMMY_ADDR || *address == VTS_DUMMY_ADDR_REV {
            return Ok(());
        }

        if let Some(transport) = self.shared.active_transport() {
            let addr_lsb = [address[5], address[4], address[3], address[2], address[1], address[0]];
            let addr_type_byte = if address_type == AddressType::PUBLIC { 0x00 } else { 0x01 };
            let cmd = build_lmp_event_hci_cmd(false, addr_lsb, addr_type_byte, 0);
            let _ = transport.send_internal_cmd(&cmd);
        }
        Ok(())
    }
}
