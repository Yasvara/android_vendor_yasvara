//! Pure-OSS state engines and live QMI WDA/WDS/DSD + Netlink `rmnet` data path
//! for Android `IRadioNetwork` V3 and `IRadioData` V3 (SM8735 zero-shim `nicmd` port).
//!
//! Designed for `#![no_std]` with `extern crate alloc;` (DSDS 2 SIM slots,
//! 20 concurrent data call CIDs mapped across 8 `rmnet_data` interfaces plus
//! 4 reverse-tethering `r_rmnet_data0..3` interfaces).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::fast_mutex::FastMutex;
use crate::qmi_codecs::{
    self, QMI_CTRL_IND, QMI_CTRL_RESP, QMI_DSD_NOTIFY_DATA_SETTINGS, QMI_RESULT_SUCCESS,
    QMI_WDS_EVENT_REPORT_IND, QMI_WDS_GET_DORMANCY_STATUS, QMI_WDS_GET_RUNTIME_SETTINGS,
    QMI_WDS_SET_EVENT_REPORT, QMI_WDS_STOP_NETWORK_INTERFACE, TlvBuilder, WDS_IP_FAMILY_V4,
    WDS_IP_FAMILY_V6,
};
use crate::qrtr::{QrtrEndpoint, QrtrSocket, QMI_SVC_DSD, QMI_SVC_WDS, QRTR_PORT_CTRL};
use crate::rmnet::{self, NetlinkRmnet};

/// Maximum number of SIM slots supported (DSDS).
pub const MAX_SIM_SLOTS: usize = 2;

/// Maximum number of concurrent data call slots (CID `0..20`).
pub const MAX_DATA_CALLS: usize = 20;

/// Number of `rmnet_data` network interfaces (`rmnet_data0..rmnet_data7`).
pub const RMNET_IFACE_COUNT: usize = 8;

/// Number of reverse-tethering `r_rmnet_data` interfaces (`r_rmnet_data0..3`).
pub const REV_RMNET_IFACE_COUNT: usize = 4;

/// Starting mux ID for reverse-tethering `r_rmnet_data0..3` (`18..=21`).
pub const REV_RMNET_MUX_ID_BASE: u8 = 18;

/// SM8735 reverse-tethering `IFLA_RMNET_FLAGS` (`0xB400_0071`).
pub const REV_RMNET_FLAGS: u32 = 0xB400_0071;

/// Number of TX queues provisioned on reverse-tethering `r_rmnet_data0..3`.
pub const REV_RMNET_NUM_TX_QUEUES: u32 = 31;

/// Parent IPA interface MTU (`rmnet_ipa0`, 9216 bytes).
pub const RMNET_IPA0_MTU: u32 = 9216;

/// Minimum IPv6 MTU per RFC 8200 / Android `IRadioData` V3.
pub const MIN_IPV6_MTU: i32 = 1280;

/// Android `DataProfileInfo.profileId` OEM base (`>= 1000`).
pub const ANDROID_OEM_PROFILE_ID_BASE: i32 = 1000;

/// AIDL `DataCallFailCause::NONE`.
pub const DATA_CALL_FAIL_NONE: i32 = 0;

/// AIDL `DataCallFailCause::INSUFFICIENT_RESOURCES` (`0x1A` = 26).
pub const DATA_CALL_FAIL_INSUFFICIENT_RESOURCES: i32 = 0x1A;

/// AIDL `DataCallFailCause::ERROR_UNSPECIFIED` (`0xFFFF`).
pub const DATA_CALL_FAIL_ERROR_UNSPECIFIED: i32 = 0xFFFF;

/// QMI WDA (Wireless Data Administrative) Service ID (`0x1A`).
pub const QMI_SVC_WDA: u32 = 0x1A;
/// QMI DPM (Data Port Mapper) Service ID (`0x2F` = 47).
pub const QMI_SVC_DPM: u32 = 0x2F;
/// QMI DPM Indication Register message ID (`0x0001`).
pub const QMI_DPM_INDICATION_REGISTER: u16 = 0x0001;
/// QMI DPM Open Port message ID (`0x0020`).
pub const QMI_DPM_OPEN_PORT: u16 = 0x0020;
/// QMI DPM Port Status Indication message ID (`0x0023`).
pub const QMI_DPM_PORT_STATUS_IND: u16 = 0x0023;
/// QMI WDA Set Data Format message ID (`0x0020`).
pub const QMI_WDA_SET_DATA_FORMAT: u16 = 0x0020;
/// QMI WDA Set QMAP Settings message ID (`0x002B`).
pub const QMI_WDA_SET_QMAP_SETTINGS: u16 = 0x002B;
/// QMI WDA Set Capability message ID (`0x0030`).
pub const QMI_WDA_SET_CAPABILITY: u16 = 0x0030;

/// QMI WDS Indication Register message ID (`0x0003`).
pub const QMI_WDS_INDICATION_REGISTER: u16 = 0x0003;
/// QMI WDS Packet Service Status Indication (`0x0022`).
pub const QMI_WDS_PKT_SRVC_STATUS_IND: u16 = 0x0022;
/// QMI WDS Create Profile message ID (`0x0027`).
pub const QMI_WDS_CREATE_PROFILE: u16 = 0x0027;
/// QMI WDS Delete Profile message ID (`0x0029`).
pub const QMI_WDS_DELETE_PROFILE: u16 = 0x0029;
/// QMI WDS Get Profile List message ID (`0x002A`).
pub const QMI_WDS_GET_PROFILE_LIST: u16 = 0x002A;
/// QMI WDS Get Profile Settings message ID (`0x002B`).
pub const QMI_WDS_GET_PROFILE_SETTINGS: u16 = 0x002B;
/// QMI WDS Get Default Profile Number message ID (`0x0049`).
pub const QMI_WDS_GET_DEFAULT_PROFILE_NUM: u16 = 0x0049;
/// QMI WDS Extended IP Config Indication (`0x008C`).
pub const QMI_WDS_EXTENDED_IP_CONFIG_IND: u16 = 0x008C;
/// QMI WDS Modem-Assisted Keepalive Start (`0x00C3`).
pub const QMI_WDS_MODEM_ASSISTED_KA_START: u16 = 0x00C3;
/// QMI WDS Modem-Assisted Keepalive Stop (`0x00C4`).
pub const QMI_WDS_MODEM_ASSISTED_KA_STOP: u16 = 0x00C4;

/// Maximum concurrent modem-assisted keepalive sessions across slots.
pub const MAX_KEEPALIVES: usize = 8;

/// QMI DSD Bind Subscription message ID (`0x0027`).
pub const QMI_DSD_BIND_SUBSCRIPTION: u16 = 0x0027;
/// QMI DSD Switch DDS message ID (`0x004E`).
pub const QMI_DSD_SWITCH_DDS: u16 = 0x004E;

/// SM8735 WDA / WDS / DPM endpoint parameters for `rmnet_ipa0`.
pub const WDA_EP_TYPE_EMBEDDED: u32 = 4;
pub const WDA_IFACE_ID_RMNET_IPA0: u32 = 1;
pub const WDA_IFACE_ID_RMNET_IPA_LL: u32 = 5;
pub const WDA_LINK_PROT_IP: u32 = 2;
pub const WDA_DATA_AGG_QMAP_V5: u32 = 9;
pub const WDA_DATA_AGG_QMAP_V1: u32 = 5;
pub const WDA_DL_MAX_DATAGRAMS: u32 = 63;
pub const WDA_DL_MAX_SIZE: u32 = 64844;
pub const WDA_UL_MAX_DATAGRAMS: u32 = 32;
pub const WDA_UL_MAX_SIZE: u32 = 16384;

/// Linux ioctl / Netlink constants for `rmnet_ipa0` & `r_rmnet_data0..3` bring-up
/// (verified against `include/uapi/linux/msm_rmnet.h`).
const SIOCETHTOOL: u64 = 0x8946;
const ETHTOOL_SRXCSUM: u32 = 0x0000_0015;
const ETHTOOL_GSTRINGS: u32 = 0x0000_001B;
const ETHTOOL_GSSET_INFO: u32 = 0x0000_0037;
const ETHTOOL_SFEATURES: u32 = 0x0000_003B;
const ETH_SS_FEATURES: u32 = 4;
const ETH_GSTRING_LEN: usize = 32;
const RMNET_IOCTL_SET_LLP_IP: u64 = 0x89F2;
const RMNET_IOCTL_OPEN: u64 = 0x89F8;
const RMNET_IOCTL_EXTENDED: u64 = 0x89FD;
const RMNET_IOCTL_EXTENDED_V2: u64 = 0x89FE;
const RMNET_IOCTL_GET_SUPPORTED_FEATURES: u32 = 0x0000;
const RMNET_IOCTL_SET_MRU: u32 = 0x0001;
const RMNET_IOCTL_GET_EPID: u32 = 0x0003;
const RMNET_IOCTL_ADD_MUX_CHANNEL: u32 = 0x0005;
const RMNET_IOCTL_SET_EGRESS_DATA_FORMAT: u32 = 0x0006;
const RMNET_IOCTL_SET_INGRESS_DATA_FORMAT: u32 = 0x0007;
const RMNET_IOCTL_GET_EP_PAIR: u32 = 0x0010;
const RMNET_IOCTL_GET_SG_SUPPORT: u32 = 0x0017;
const RMNET_IOCTL_GET_EPID_LL: u32 = 0x0021;
const RMNET_IOCTL_GET_EP_PAIR_LL: u32 = 0x0022;
const RMNET_IOCTL_SET_EGRESS_DATA_FORMAT_V2: u32 = 0;
const RMNET_IOCTL_SET_INGRESS_DATA_FORMAT_V2: u32 = 1;
const RMNET_EGRESS_DEFAULT: u32 = 0;
const RMNET_EGRESS_LOW_LAT_CTRL: u32 = 1;
const RMNET_EGRESS_LOW_LAT_DATA: u32 = 2;
const RMNET_INGRESS_COALS: u32 = 0;
const RMNET_INGRESS_DEFAULT: u32 = 1;
const RMNET_INGRESS_LOW_LAT_CTRL: u32 = 2;
const RMNET_INGRESS_LOW_LAT_DATA: u32 = 3;
const RMNET_EGRESS_FORMAT_MAP: u32 = 1 << 1;
const RMNET_EGRESS_FORMAT_AGGREGATION: u32 = 1 << 2;
const RMNET_EGRESS_FORMAT_MUXING: u32 = 1 << 3;
const RMNET_EGRESS_FORMAT_CHECKSUM: u32 = 1 << 4;
const RMNET_INGRESS_FORMAT_MAP: u32 = 1 << 1;
const RMNET_INGRESS_FORMAT_DEAGGREGATION: u32 = 1 << 2;
const RMNET_INGRESS_FORMAT_DEMUXING: u32 = 1 << 3;
const RMNET_INGRESS_FORMAT_CHECKSUM: u32 = 1 << 4;
const IFLA_NUM_TX_QUEUES: u16 = 31;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const ETIMEDOUT: i32 = 110;

const QMI_WAIT_TIMEOUT_MS: i32 = 2_000;
const QMI_START_WAIT_TIMEOUT_MS: i32 = 12_000;
const QRTR_LOOKUP_TIMEOUT_MS: i32 = 500;
const QRTR_RX_BUF_SIZE: usize = 2048;

/// Extended parameters for `setupDataCall` (mirroring Android `DataProfileInfo`).
#[derive(Debug, Clone)]
pub struct DataCallParams<'a> {
    pub apn: &'a str,
    /// Android `PdpProtocolType`: `0 = IP`, `1 = IPV6`, `2 = IPV4V6` (default).
    pub protocol: i32,
    /// Android `ApnAuthType`: `0 = NONE`, `1 = PAP`, `2 = CHAP`, `3 = PAP_OR_CHAP`.
    pub auth_type: i32,
    pub user: &'a str,
    pub password: &'a str,
    /// Modem profile ID (`>= 1000` for OEM IDs; `0..4` Android IDs are ignored).
    pub profile_id: i32,
    pub mtu_v4: i32,
    pub mtu_v6: i32,
}

/// Negotiated WDA data format parameters returned by `WDA_SET_DATA_FORMAT` (`0x0020`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WdaNegotiatedFormat {
    pub link_protocol: u32,
    pub ul_agg: u32,
    pub dl_agg: u32,
    pub dl_max_pkts: u32,
    pub dl_max_size: u32,
    pub ul_max_pkts: u32,
    pub ul_max_size: u32,
    pub flow_control: u8,
}

impl Default for WdaNegotiatedFormat {
    fn default() -> Self {
        Self {
            link_protocol: WDA_LINK_PROT_IP,
            ul_agg: WDA_DATA_AGG_QMAP_V5,
            dl_agg: WDA_DATA_AGG_QMAP_V5,
            dl_max_pkts: WDA_DL_MAX_DATAGRAMS,
            dl_max_size: WDA_DL_MAX_SIZE,
            ul_max_pkts: WDA_UL_MAX_DATAGRAMS,
            ul_max_size: WDA_UL_MAX_SIZE,
            flow_control: 1,
        }
    }
}

/// Reserved slot/CID/mux tuple returned while blocking QMI/Netlink setup runs lock-free.
#[derive(Debug, Clone)]
pub struct ReservedDataCall {
    pub cid: i32,
    pub slot: usize,
    pub mux_id: u8,
    pub iface_name: String,
    pub clamped_mtu_v4: i32,
    pub clamped_mtu_v6: i32,
    pub fallback_pkt_handle: u32,
    pub wda_initialized: bool,
    pub default_epid: u32,
    pub ll_enabled: bool,
    pub txn_base: u16,
    pub call_token: u64,
    pub epoch: u64,
    pub report_dormancy: bool,
    pub needs_stale_reclaim: bool,
}

/// Completed live data call bring-up ready to commit into `NetworkDataEngine`.
pub struct CompletedDataCall {
    pub cid: i32,
    pub call_token: u64,
    pub epoch: u64,
    pub wda_initialized: bool,
    pub wda_negotiated: Option<WdaNegotiatedFormat>,
    pub default_epid: u32,
    pub ll_enabled: bool,
    entry: DataCallEntry,
}

/// Detached data call removed from `NetworkDataEngine` under lock for unlocked
/// QMI `WDS_STOP_NETWORK_INTERFACE` + Netlink teardown outside `RUNTIME.lock()`.
pub struct DetachedDataCall {
    entry: DataCallEntry,
    pub slot: usize,
    pub cid: i32,
    pub mux_bit: u8,
}

impl core::fmt::Debug for DetachedDataCall {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DetachedDataCall")
            .field("slot", &self.slot)
            .field("cid", &self.cid)
            .field("mux_bit", &self.mux_bit)
            .finish()
    }
}

/// Deferred Netlink address/MTU update computed under lock from async
/// `WDS_GET_RUNTIME_SETTINGS` and executed outside `RUNTIME.lock()`.
#[derive(Debug, Clone)]
pub struct NetlinkAddrUpdate {
    pub cid: i32,
    pub call_token: u64,
    pub mux_id: u8,
    pub iface_name: String,
    pub is_v6: bool,
    pub old_ip4: Option<([u8; 4], u8)>,
    pub new_ip4: Option<([u8; 4], u8, u32)>,
    pub old_ip6: Option<([u8; 16], u8)>,
    pub new_ip6: Option<([u8; 16], u8, u32)>,
}

/// Blocking Netlink/QMI/socket teardown work produced by a non-blocking WDS poll
/// event and executed completely outside `RUNTIME.lock()`.
pub enum WdsDeferredWork {
    None,
    TeardownCall(DetachedDataCall),
    DelSingleAddr {
        iface_name: String,
        ip4: Option<([u8; 4], u8)>,
        ip6: Option<([u8; 16], u8)>,
        closed_sock: Option<QrtrSocket>,
    },
    ApplyNetlink(NetlinkAddrUpdate),
}

/// Outcome of processing a single readable WDS data-call socket frame.
pub struct WdsEventOutcome {
    /// True whenever a datagram was read from the WDS socket (even if it produced no
    /// observable link-property change), preventing spurious 50ms poll-loop sleeps.
    pub received: bool,
    pub notify_slot: Option<usize>,
    pub deferred: WdsDeferredWork,
    /// Optional `(slot, dl_kbps, ul_kbps)` decoded from `QMI_WDS_GET_CURRENT_CHANNEL_RATE (0x0023)`.
    pub link_capacity: Option<(usize, i32, i32)>,
}

/// Android `IRadioNetwork` V3 registration state (`RegState`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegState {
    #[default]
    NotRegMtNotSearching = 0,
    RegHome = 1,
    NotRegMtSearching = 2,
    RegDenied = 3,
    Unknown = 4,
    RegRoaming = 5,
}

/// Android `IRadioNetwork` V3 radio access technology (`RadioTechnology`).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RadioTech {
    #[default]
    Unknown = 0,
    Gprs = 1,
    Edge = 2,
    Umts = 3,
    Hsdpa = 9,
    Hsupa = 10,
    Hspa = 11,
    Lte = 14,
    Hspap = 15,
    Gsm = 16,
    Iwlan = 18,
    LteCa = 19,
    Nr = 20,
}

/// Consolidated cellular signal strength metrics across GSM, LTE, and 5G NR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkSignal {
    pub lte_rsrp: i32,
    pub lte_rsrq: i32,
    pub lte_rssnr: i32,
    pub nr_ss_rsrp: i32,
    pub nr_ss_sinr: i32,
    pub gsm_rssi: i32,
}

/// Operator naming and PLMN numeric identifier (`OperatorInfo`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OperatorInfo {
    pub alpha_long: String,
    pub alpha_short: String,
    pub numeric: String,
}

/// Active data call state record (`SetupDataCallResult` backing state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataCallRecord {
    pub cid: i32,
    pub active: i32,
    pub iface_name: String,
    pub ipv4_addr: String,
    pub ipv6_addr: String,
    pub dns_v4: String,
    pub dns_v6: String,
    pub gateway_v4: String,
    pub gateway_v6: String,
    pub pcscf_v4: String,
    pub pcscf_v6: String,
    pub prefix_v4: u8,
    pub prefix_v6: u8,
    pub mtu_v4: i32,
    pub mtu_v6: i32,
    pub pkt_data_handle: u32,
    pub pkt_data_handle_v6: u32,
    pub mux_id: u8,
    pub ephemeral_profile_idx: Option<u8>,
    pub fail_cause: i32,
}

/// Decoded `QMI_WDS_GET_RUNTIME_SETTINGS` (`0x002D`) IP/DNS/Gateway/P-CSCF/MTU fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WdsRuntimeSettings {
    pub ipv4_addr: Option<[u8; 4]>,
    pub ipv4_gw: Option<[u8; 4]>,
    pub ipv4_prefix: u8,
    pub dns_v4_primary: Option<[u8; 4]>,
    pub dns_v4_secondary: Option<[u8; 4]>,
    pub ipv6_addr: Option<([u8; 16], u8)>,
    pub ipv6_gw: Option<([u8; 16], u8)>,
    pub dns_v6_primary: Option<[u8; 16]>,
    pub dns_v6_secondary: Option<[u8; 16]>,
    pub pcscf_v4: Vec<[u8; 4]>,
    pub pcscf_v6: Vec<[u8; 16]>,
    pub mtu: Option<u32>,
}

/// C-ABI network metadata snapshot for `SetupDataCallResult` (`YasvaraRildDataCallNetInfo`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RildDataCallNetInfo {
    pub cid: i32,
    pub mtu_v4: i32,
    pub mtu_v6: i32,
    pub prefix_v4: u8,
    pub prefix_v6: u8,
    pub ipv4_addr: [u8; 32],
    pub ipv6_addr: [u8; 64],
    pub gateway_v4: [u8; 32],
    pub gateway_v6: [u8; 64],
    pub dns_v4: [u8; 64],
    pub dns_v6: [u8; 128],
    pub pcscf_v4: [u8; 256],
    pub pcscf_v6: [u8; 512],
}

impl Default for RildDataCallNetInfo {
    fn default() -> Self {
        Self {
            cid: -1,
            mtu_v4: 0,
            mtu_v6: 0,
            prefix_v4: 0,
            prefix_v6: 0,
            ipv4_addr: [0u8; 32],
            ipv6_addr: [0u8; 64],
            gateway_v4: [0u8; 32],
            gateway_v6: [0u8; 64],
            dns_v4: [0u8; 64],
            dns_v6: [0u8; 128],
            pcscf_v4: [0u8; 256],
            pcscf_v6: [0u8; 512],
        }
    }
}

static DATA_CALL_NET_CACHE: FastMutex<[Option<RildDataCallNetInfo>; MAX_DATA_CALLS]> =
    FastMutex::new([None; MAX_DATA_CALLS]);

static DATA_CALL_FAIL_CAUSE_CACHE: FastMutex<[i32; MAX_SIM_SLOTS]> =
    FastMutex::new([DATA_CALL_FAIL_NONE; MAX_SIM_SLOTS]);

struct WdaHardwareState {
    epoch: u32,
    negotiated: WdaNegotiatedFormat,
    default_epid: u32,
    ll_enabled: bool,
    _dpm_sock: Option<QrtrSocket>,
}

/// Monotonic epoch bumped atomically on modem SSR or `DEL_SERVER(WDA)` so a stale
/// in-flight WDA/DPM bring-up can never poison post-SSR hardware state, and `qrtr_thread`
/// never blocks on dead-modem WDA timeouts.
static WDA_SSR_EPOCH: AtomicU32 = AtomicU32::new(0);

/// Single lock protecting BOTH negotiated WDA format and persistent DPM QRTR socket,
/// eliminating lock-ordering gaps between `WDA_INIT_STATE` and `DPM_CLIENT_SOCK`.
static WDA_HW_STATE: FastMutex<Option<WdaHardwareState>> = FastMutex::new(None);

/// Serializes DSD `switch_dds` / `notify_data_settings` transactions across Binder threads.
static DDS_LOCK: FastMutex<()> = FastMutex::new(());

/// Atomically invalidates cached WDA/DPM state (callable under `RUNTIME.lock()` with zero blocking)
/// and returns the new post-SSR epoch value.
pub fn bump_wda_ssr_epoch() -> u32 {
    WDA_SSR_EPOCH.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
}

/// Best-effort non-blocking reset of cached WDA/DPM hardware state older than `ssr_epoch`.
/// Called **outside** `RUNTIME.lock()` after [`bump_wda_ssr_epoch`] already ran under lock,
/// so a post-SSR Binder thread that already initialized at `epoch >= ssr_epoch` never has its
/// live DPM socket destroyed or epoch double-bumped, and `qrtr_thread` never stalls.
pub fn reset_wda_hardware_state_if_older_than(ssr_epoch: u32) {
    let dropped = if let Some(mut guard) = WDA_HW_STATE.try_lock() {
        let is_older = guard
            .as_ref()
            .is_some_and(|st| st.epoch != ssr_epoch && ssr_epoch.wrapping_sub(st.epoch) < (u32::MAX / 2));
        if is_older {
            guard.take()
        } else {
            None
        }
    } else {
        None
    };
    drop(dropped);
}

/// Convenience standalone reset (bumps epoch and drops any older cached WDA/DPM state).
pub fn reset_wda_hardware_state_unlocked() {
    let ep = bump_wda_ssr_epoch();
    reset_wda_hardware_state_if_older_than(ep);
}

fn copy_cstr<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    let len = bytes.len().min(N.saturating_sub(1));
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

fn cache_net_info(rec: &DataCallRecord) {
    if let Ok(idx) = usize::try_from(rec.cid) {
        if idx < MAX_DATA_CALLS {
            let info = RildDataCallNetInfo {
                cid: rec.cid,
                mtu_v4: rec.mtu_v4,
                mtu_v6: rec.mtu_v6,
                prefix_v4: rec.prefix_v4,
                prefix_v6: rec.prefix_v6,
                ipv4_addr: copy_cstr::<32>(&rec.ipv4_addr),
                ipv6_addr: copy_cstr::<64>(&rec.ipv6_addr),
                gateway_v4: copy_cstr::<32>(&rec.gateway_v4),
                gateway_v6: copy_cstr::<64>(&rec.gateway_v6),
                dns_v4: copy_cstr::<64>(&rec.dns_v4),
                dns_v6: copy_cstr::<128>(&rec.dns_v6),
                pcscf_v4: copy_cstr::<256>(&rec.pcscf_v4),
                pcscf_v6: copy_cstr::<512>(&rec.pcscf_v6),
            };
            DATA_CALL_NET_CACHE.with(|cache| {
                cache[idx] = Some(info);
            });
        }
    }
}

fn clear_net_info(cid: i32) {
    if let Ok(idx) = usize::try_from(cid) {
        if idx < MAX_DATA_CALLS {
            DATA_CALL_NET_CACHE.with(|cache| {
                cache[idx] = None;
            });
        }
    }
}

fn store_slot_fail_cause(slot: usize, cause: i32) {
    if slot < MAX_SIM_SLOTS {
        DATA_CALL_FAIL_CAUSE_CACHE.with(|c| {
            c[slot] = cause;
        });
    }
}

fn load_slot_fail_cause(slot: usize) -> i32 {
    if slot < MAX_SIM_SLOTS {
        DATA_CALL_FAIL_CAUSE_CACHE.with(|c| c[slot])
    } else {
        DATA_CALL_FAIL_ERROR_UNSPECIFIED
    }
}

/// Fetches the IPv4/IPv6 addresses, gateways, DNS servers, and MTUs for `cid`.
/// Returns `0` on success, or `-1` if `cid` is inactive or `out_info` is null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rild_get_data_call_net_info(
    cid: i32,
    out_info: *mut RildDataCallNetInfo,
) -> i32 {
    if out_info.is_null() {
        return -1;
    }
    let Ok(idx) = usize::try_from(cid) else {
        return -1;
    };
    if idx >= MAX_DATA_CALLS {
        return -1;
    }
    DATA_CALL_NET_CACHE.with(|cache| match cache[idx] {
        Some(info) => {
            *out_info = info;
            0
        }
        None => -1,
    })
}

/// Returns the most recent mapped AIDL `DataCallFailCause` for `slot`
/// so `radio_data_service.cpp` can return `RadioError::NONE` + `SetupDataCallResult.cause`.
#[no_mangle]
pub extern "C" fn yasvara_rild_get_last_data_call_fail_cause(slot: i32) -> i32 {
    let Ok(idx) = usize::try_from(slot) else {
        return DATA_CALL_FAIL_ERROR_UNSPECIFIED;
    };
    load_slot_fail_cause(idx)
}

// ---------------------------------------------------------------------------
// Monotonic Clock & Low-Level Linux ioctl / Netlink Helpers (`no_std`)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", target_os = "android"))]
fn monotonic_time_ms() -> i64 {
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    const CLOCK_MONOTONIC: i32 = 1;
    extern "C" {
        fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    }
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) } == 0 {
        ts.tv_sec
            .saturating_mul(1000)
            .saturating_add(ts.tv_nsec / 1_000_000)
    } else {
        0
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn monotonic_time_ms() -> i64 {
    0
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod net_ioctl {
    use super::*;

    const AF_INET: i32 = 2;
    const SOCK_DGRAM: i32 = 2;
    const SOCK_CLOEXEC: i32 = 0x80000;

    #[repr(C)]
    struct IfReqData {
        ifr_name: [u8; 16],
        ifr_data: *mut c_void,
        _pad: [u8; 16],
    }

    #[repr(C)]
    struct EthtoolValue {
        cmd: u32,
        data: u32,
    }

    #[repr(C)]
    struct RmnetIoctlExtended {
        extended_ioctl: u32,
        data: u32,
        data2: u32,
        _pad: [u8; 16],
    }

    extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        #[cfg(target_os = "android")]
        fn ioctl(fd: i32, request: i32, ...) -> i32;
        #[cfg(not(target_os = "android"))]
        fn ioctl(fd: i32, request: usize, ...) -> i32;
        fn close(fd: i32) -> i32;
        fn open(pathname: *const core::ffi::c_char, flags: i32, ...) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        fn usleep(usec: u32) -> i32;
        #[cfg(target_os = "android")]
        fn __errno() -> *mut i32;
        #[cfg(not(target_os = "android"))]
        fn __errno_location() -> *mut i32;
    }

    #[inline]
    fn last_errno() -> i32 {
        #[cfg(target_os = "android")]
        unsafe {
            let p = __errno();
            if p.is_null() { 5 } else { *p }
        }
        #[cfg(not(target_os = "android"))]
        unsafe {
            let p = __errno_location();
            if p.is_null() { 5 } else { *p }
        }
    }

    const O_RDONLY: i32 = 0;
    const O_WRONLY: i32 = 1;
    const O_CLOEXEC: i32 = 0x80000;

    /// Sleeps for `ms` milliseconds (`#![no_std]` libc `usleep`).
    #[allow(dead_code)]
    pub fn sleep_ms(ms: u32) {
        let _ = unsafe { usleep(ms.saturating_mul(1000)) };
    }

    /// Writes `val` to a NUL-terminated procfs/sysfs path (best-effort).
    #[allow(dead_code)]
    pub fn write_proc_sys(path_nul: &[u8], val: &[u8]) -> bool {
        if !path_nul.ends_with(&[0]) {
            return false;
        }
        let fd = unsafe { open(path_nul.as_ptr().cast(), O_WRONLY | O_CLOEXEC) };
        if fd < 0 {
            return false;
        }
        let n = unsafe { write(fd, val.as_ptr().cast(), val.len()) };
        unsafe { close(fd) };
        n == val.len() as isize
    }

    /// Reads `/sys/devices/soc0/soc_id` as a `u32` (used for SM8735 `soc_id == 659` buffer sizing).
    pub fn read_soc_id() -> Option<u32> {
        let fd = unsafe { open(b"/sys/devices/soc0/soc_id\0".as_ptr().cast(), O_RDONLY | O_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        let mut buf = [0u8; 32];
        let n = unsafe { read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        unsafe { close(fd) };
        if n <= 0 {
            return None;
        }
        core::str::from_utf8(&buf[..n as usize]).ok()?.trim().parse::<u32>().ok()
    }

    #[inline]
    unsafe fn ioctl_ifr(fd: i32, req: u64, ifr: *mut IfReqData) -> i32 {
        #[cfg(target_os = "android")]
        {
            ioctl(fd, req as i32, ifr)
        }
        #[cfg(not(target_os = "android"))]
        {
            ioctl(fd, req as usize, ifr)
        }
    }

    fn copy_ifname(ifname: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        let b = ifname.as_bytes();
        let n = b.len().min(15);
        out[..n].copy_from_slice(&b[..n]);
        out
    }

    /// Enables ethtool `rx-checksum` (`ETHTOOL_SRXCSUM = 1`) on `ifname`.
    pub fn set_ethtool_rx_checksum(ifname: &str, enable: bool) -> bool {
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return false;
        }
        let mut eval = EthtoolValue {
            cmd: ETHTOOL_SRXCSUM,
            data: u32::from(enable),
        };
        let mut ifr = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: (&mut eval as *mut EthtoolValue).cast::<c_void>(),
            _pad: [0u8; 16],
        };
        let rc = unsafe { ioctl_ifr(fd, SIOCETHTOOL, &mut ifr as *mut IfReqData) };
        unsafe { close(fd) };
        rc == 0
    }

    /// Queries Qualcomm `RMNET_IOCTL_GET_EPID` + `RMNET_IOCTL_GET_EP_PAIR` (or their `_LL`
    /// variants) on `ifname`, returning `(epid, consumer_pipe_num, producer_pipe_num)` for
    /// `QMI_DPM_OPEN_PORT (0x0020)`.
    pub fn get_rmnet_ep_info(ifname: &str, is_ll: bool) -> Option<(u32, u32, u32)> {
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return None;
        }
        let epid_cmd = if is_ll {
            RMNET_IOCTL_GET_EPID_LL
        } else {
            RMNET_IOCTL_GET_EPID
        };
        let pair_cmd = if is_ll {
            RMNET_IOCTL_GET_EP_PAIR_LL
        } else {
            RMNET_IOCTL_GET_EP_PAIR
        };

        let mut ext_epid = RmnetIoctlExtended {
            extended_ioctl: epid_cmd,
            data: 0,
            data2: 0,
            _pad: [0u8; 16],
        };
        let mut ifr_epid = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: (&mut ext_epid as *mut RmnetIoctlExtended).cast::<c_void>(),
            _pad: [0u8; 16],
        };
        let rc_epid = unsafe { ioctl_ifr(fd, RMNET_IOCTL_EXTENDED, &mut ifr_epid as *mut IfReqData) };

        let mut ext_pair = RmnetIoctlExtended {
            extended_ioctl: pair_cmd,
            data: 0,
            data2: 0,
            _pad: [0u8; 16],
        };
        let mut ifr_pair = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: (&mut ext_pair as *mut RmnetIoctlExtended).cast::<c_void>(),
            _pad: [0u8; 16],
        };
        let rc_pair = unsafe { ioctl_ifr(fd, RMNET_IOCTL_EXTENDED, &mut ifr_pair as *mut IfReqData) };
        unsafe { close(fd) };

        if rc_epid == 0 && rc_pair == 0 {
            Some((ext_epid.data, ext_pair.data, ext_pair.data2))
        } else {
            None
        }
    }

    #[repr(C)]
    struct RmnetIoctlAddMux {
        extended_ioctl: u32,
        mux_id: u32,
        vchannel_name: [u8; 16],
        _pad: [u8; 4],
    }

    /// Enables named kernel netdev ethtool features (e.g. `rx-checksum`, `tx-checksum-ipv4`,
    /// `tx-checksum-ipv6`, `tx-scatter-gather`, `rx-gro-hw`) via `ETHTOOL_GSSET_INFO` +
    /// `ETHTOOL_GSTRINGS` + `ETHTOOL_SFEATURES`. Returns the count of matched features applied.
    pub fn set_ethtool_features(ifname: &str, feature_names: &[&str], enable: bool) -> usize {
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return 0;
        }

        // 1. ETHTOOL_GSSET_INFO for ETH_SS_FEATURES
        let mut sset_buf = [0u8; 24];
        sset_buf[0..4].copy_from_slice(&ETHTOOL_GSSET_INFO.to_ne_bytes());
        sset_buf[8..16].copy_from_slice(&(1u64 << ETH_SS_FEATURES).to_ne_bytes());
        let mut ifr = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: sset_buf.as_mut_ptr().cast::<c_void>(),
            _pad: [0u8; 16],
        };
        if unsafe { ioctl_ifr(fd, SIOCETHTOOL, &mut ifr as *mut IfReqData) } != 0 {
            unsafe { close(fd) };
            return 0;
        }
        let sset_mask = u64::from_ne_bytes([
            sset_buf[8],
            sset_buf[9],
            sset_buf[10],
            sset_buf[11],
            sset_buf[12],
            sset_buf[13],
            sset_buf[14],
            sset_buf[15],
        ]);
        if (sset_mask & (1u64 << ETH_SS_FEATURES)) == 0 {
            unsafe { close(fd) };
            return 0;
        }
        let n_features = u32::from_ne_bytes([
            sset_buf[16],
            sset_buf[17],
            sset_buf[18],
            sset_buf[19],
        ]) as usize;
        if n_features == 0 || n_features > 1024 {
            unsafe { close(fd) };
            return 0;
        }

        // 2. ETHTOOL_GSTRINGS (header: cmd u32, string_set u32, len u32; followed by len * 32B)
        let mut gstr_buf = alloc::vec![0u8; 12 + n_features * ETH_GSTRING_LEN];
        gstr_buf[0..4].copy_from_slice(&ETHTOOL_GSTRINGS.to_ne_bytes());
        gstr_buf[4..8].copy_from_slice(&ETH_SS_FEATURES.to_ne_bytes());
        gstr_buf[8..12].copy_from_slice(&(n_features as u32).to_ne_bytes());
        let mut ifr_gstr = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: gstr_buf.as_mut_ptr().cast::<c_void>(),
            _pad: [0u8; 16],
        };
        if unsafe { ioctl_ifr(fd, SIOCETHTOOL, &mut ifr_gstr as *mut IfReqData) } != 0 {
            unsafe { close(fd) };
            return 0;
        }

        // 3. ETHTOOL_SFEATURES (header: cmd u32, size u32; followed by size * {valid: u32, requested: u32})
        let n_blocks = n_features.div_ceil(32);
        let mut sfeat_buf = alloc::vec![0u8; 8 + n_blocks * 8];
        sfeat_buf[0..4].copy_from_slice(&ETHTOOL_SFEATURES.to_ne_bytes());
        sfeat_buf[4..8].copy_from_slice(&(n_blocks as u32).to_ne_bytes());

        let mut matched = 0usize;
        for idx in 0..n_features {
            let off = 12 + idx * ETH_GSTRING_LEN;
            let raw = &gstr_buf[off..off + ETH_GSTRING_LEN];
            let nul = raw.iter().position(|&b| b == 0).unwrap_or(ETH_GSTRING_LEN);
            if let Ok(name) = core::str::from_utf8(&raw[..nul]) {
                if feature_names.iter().any(|&want| want == name) {
                    let blk = idx / 32;
                    let bit = 1u32 << (idx % 32);
                    let valid_off = 8 + blk * 8;
                    let req_off = valid_off + 4;
                    let mut valid = u32::from_ne_bytes([
                        sfeat_buf[valid_off],
                        sfeat_buf[valid_off + 1],
                        sfeat_buf[valid_off + 2],
                        sfeat_buf[valid_off + 3],
                    ]);
                    let mut req = u32::from_ne_bytes([
                        sfeat_buf[req_off],
                        sfeat_buf[req_off + 1],
                        sfeat_buf[req_off + 2],
                        sfeat_buf[req_off + 3],
                    ]);
                    valid |= bit;
                    if enable {
                        req |= bit;
                    } else {
                        req &= !bit;
                    }
                    sfeat_buf[valid_off..valid_off + 4].copy_from_slice(&valid.to_ne_bytes());
                    sfeat_buf[req_off..req_off + 4].copy_from_slice(&req.to_ne_bytes());
                    matched += 1;
                }
            }
        }

        let mut applied = 0usize;
        if matched > 0 {
            let mut ifr_sf = IfReqData {
                ifr_name: copy_ifname(ifname),
                ifr_data: sfeat_buf.as_mut_ptr().cast::<c_void>(),
                _pad: [0u8; 16],
            };
            if unsafe { ioctl_ifr(fd, SIOCETHTOOL, &mut ifr_sf as *mut IfReqData) } >= 0 {
                applied = matched;
            }
        }
        unsafe { close(fd) };
        applied
    }

    /// Registers `(mux_id, vchannel_name)` on `rmnet_ipa0` via `RMNET_IOCTL_ADD_MUX_CHANNEL (0x0005)`.
    pub fn add_rmnet_mux_channel(phys_ifname: &str, mux_id: u8, vchannel_name: &str) -> bool {
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return false;
        }
        let mut ext = RmnetIoctlAddMux {
            extended_ioctl: RMNET_IOCTL_ADD_MUX_CHANNEL,
            mux_id: u32::from(mux_id),
            vchannel_name: copy_ifname(vchannel_name),
            _pad: [0u8; 4],
        };
        let mut ifr = IfReqData {
            ifr_name: copy_ifname(phys_ifname),
            ifr_data: (&mut ext as *mut RmnetIoctlAddMux).cast::<c_void>(),
            _pad: [0u8; 16],
        };
        let rc = unsafe { ioctl_ifr(fd, RMNET_IOCTL_EXTENDED, &mut ifr as *mut IfReqData) };
        unsafe { close(fd) };
        rc == 0
    }

    /// Issues Qualcomm `RMNET_IOCTL_SET_LLP_IP` (`0x89F2`), `RMNET_IOCTL_SET_MRU` (`0x89FD`/`0x0001`),
    /// and `RMNET_IOCTL_OPEN` (`0x89F8`) on `ifname` BEFORE bringing `rmnet_ipa0` UP
    /// (matching `Nicm::PhysicalDevice::configurePhysicalDevice`).
    pub fn rmnet_pre_up_ioctl(ifname: &str, mru: u32) -> (i32, i32, i32) {
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return (-1, -1, -1);
        }

        let mut ifr_llp = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: core::ptr::null_mut(),
            _pad: [0u8; 16],
        };
        let rc_llp = unsafe { ioctl_ifr(fd, RMNET_IOCTL_SET_LLP_IP, &mut ifr_llp as *mut IfReqData) };

        let mut ext_mru = RmnetIoctlExtended {
            extended_ioctl: RMNET_IOCTL_SET_MRU,
            data: mru,
            data2: 0,
            _pad: [0u8; 16],
        };
        let mut ifr_mru = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: (&mut ext_mru as *mut RmnetIoctlExtended).cast::<c_void>(),
            _pad: [0u8; 16],
        };
        let rc_mru = unsafe { ioctl_ifr(fd, RMNET_IOCTL_EXTENDED, &mut ifr_mru as *mut IfReqData) };

        let mut ifr_open = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: core::ptr::null_mut(),
            _pad: [0u8; 16],
        };
        let rc_open = unsafe { ioctl_ifr(fd, RMNET_IOCTL_OPEN, &mut ifr_open as *mut IfReqData) };

        unsafe { close(fd) };
        (rc_llp, rc_mru, rc_open)
    }

    /// Queries `RMNET_IOCTL_GET_SG_SUPPORT` (`0x0017`) and `RMNET_IOCTL_GET_SUPPORTED_FEATURES` (`0x0000`).
    pub fn query_rmnet_capabilities(ifname: &str) -> (u32, u32) {
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return (0, 0);
        }
        let mut ext_sg = RmnetIoctlExtended {
            extended_ioctl: RMNET_IOCTL_GET_SG_SUPPORT,
            data: 0,
            data2: 0,
            _pad: [0u8; 16],
        };
        let mut ifr_sg = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: (&mut ext_sg as *mut RmnetIoctlExtended).cast::<c_void>(),
            _pad: [0u8; 16],
        };
        let sg = if unsafe { ioctl_ifr(fd, RMNET_IOCTL_EXTENDED, &mut ifr_sg as *mut IfReqData) } == 0 {
            ext_sg.data
        } else {
            0
        };

        let mut ext_feat = RmnetIoctlExtended {
            extended_ioctl: RMNET_IOCTL_GET_SUPPORTED_FEATURES,
            data: 0,
            data2: 0,
            _pad: [0u8; 16],
        };
        let mut ifr_feat = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: (&mut ext_feat as *mut RmnetIoctlExtended).cast::<c_void>(),
            _pad: [0u8; 16],
        };
        let feat = if unsafe { ioctl_ifr(fd, RMNET_IOCTL_EXTENDED, &mut ifr_feat as *mut IfReqData) } == 0 {
            ext_feat.data
        } else {
            0
        };
        unsafe { close(fd) };
        (sg, feat)
    }

    /// Issues Qualcomm SM8735 `RMNET_IOCTL_EXTENDED_V2` (`0x89FE`) for Egress V2 (`0`)
    /// then Ingress V2 (`1`), matching `Nicm::PhysicalDevice::setDataFormatV2` (`0x17a18c`)
    /// and `include/uapi/linux/msm_rmnet.h:158-289`.
    ///
    /// Takes `&mut` slices because the kernel writes back `pipe_setup_status` via
    /// `copy_to_user` (`0 = SUCCESS, 1 = FAILURE, 2 = EXISTS`), avoiding Rust aliasing UB,
    /// and returns `(rc_egress, errno_egress, rc_ingress, errno_ingress)`.
    pub fn configure_rmnet_ioctl_v2(
        ifname: &str,
        egress_params: &mut [super::RmnetEgressParam],
        ingress_params: &mut [super::RmnetIngressParam],
    ) -> (i32, i32, i32, i32) {
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            let e = last_errno();
            return (-1, e, -1, e);
        }

        let mut eg_fmt = super::EgressFormatV2 {
            egress_param_ptr: egress_params.as_mut_ptr() as u64,
            egress_param_size: core::mem::size_of::<super::RmnetEgressParam>() as u32,
            number_of_eps: egress_params.len() as u32,
        };
        let mut ext_eg = super::RmnetIoctlExtendedV2 {
            ioctl_ptr: (&mut eg_fmt as *mut super::EgressFormatV2) as u64,
            ioctl_data_size: core::mem::size_of::<super::EgressFormatV2>() as u32,
            extended_v2_ioctl_type: RMNET_IOCTL_SET_EGRESS_DATA_FORMAT_V2,
        };
        let mut ifr_eg = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: (&mut ext_eg as *mut super::RmnetIoctlExtendedV2).cast::<c_void>(),
            _pad: [0u8; 16],
        };
        let rc_e = unsafe { ioctl_ifr(fd, RMNET_IOCTL_EXTENDED_V2, &mut ifr_eg as *mut IfReqData) };
        let err_e = if rc_e < 0 { last_errno() } else { 0 };

        let mut ing_fmt = super::IngressFormatV2 {
            ingress_param_ptr: ingress_params.as_mut_ptr() as u64,
            ingress_param_size: core::mem::size_of::<super::RmnetIngressParam>() as u32,
            number_of_eps: ingress_params.len() as u32,
        };
        let mut ext_ing = super::RmnetIoctlExtendedV2 {
            ioctl_ptr: (&mut ing_fmt as *mut super::IngressFormatV2) as u64,
            ioctl_data_size: core::mem::size_of::<super::IngressFormatV2>() as u32,
            extended_v2_ioctl_type: RMNET_IOCTL_SET_INGRESS_DATA_FORMAT_V2,
        };
        let mut ifr_ing = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: (&mut ext_ing as *mut super::RmnetIoctlExtendedV2).cast::<c_void>(),
            _pad: [0u8; 16],
        };
        let rc_i = unsafe { ioctl_ifr(fd, RMNET_IOCTL_EXTENDED_V2, &mut ifr_ing as *mut IfReqData) };
        let err_i = if rc_i < 0 { last_errno() } else { 0 };

        unsafe { close(fd) };
        (rc_e, err_e, rc_i, err_i)
    }

    /// Fallback V1 Qualcomm `RMNET_IOCTL_EXTENDED` (`0x89FD`) `SET_EGRESS_DATA_FORMAT` (`0x0006`) +
    /// `SET_INGRESS_DATA_FORMAT` (`0x0007`) for kernels without `RMNET_IOCTL_EXTENDED_V2` (`0x89FE`).
    pub fn configure_rmnet_ioctl_extended(ifname: &str, egress_flags: u32, ingress_flags: u32) -> (i32, i32) {
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return (-1, -1);
        }

        let mut ext_egress = RmnetIoctlExtended {
            extended_ioctl: RMNET_IOCTL_SET_EGRESS_DATA_FORMAT,
            data: egress_flags,
            data2: 0,
            _pad: [0u8; 16],
        };
        let mut ifr_e = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: (&mut ext_egress as *mut RmnetIoctlExtended).cast::<c_void>(),
            _pad: [0u8; 16],
        };
        let rc_e = unsafe { ioctl_ifr(fd, RMNET_IOCTL_EXTENDED, &mut ifr_e as *mut IfReqData) };

        let mut ext_ingress = RmnetIoctlExtended {
            extended_ioctl: RMNET_IOCTL_SET_INGRESS_DATA_FORMAT,
            data: ingress_flags,
            data2: 0,
            _pad: [0u8; 16],
        };
        let mut ifr_i = IfReqData {
            ifr_name: copy_ifname(ifname),
            ifr_data: (&mut ext_ingress as *mut RmnetIoctlExtended).cast::<c_void>(),
            _pad: [0u8; 16],
        };
        let rc_i = unsafe { ioctl_ifr(fd, RMNET_IOCTL_EXTENDED, &mut ifr_i as *mut IfReqData) };

        unsafe { close(fd) };
        (rc_e, rc_i)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod net_ioctl {
    pub fn sleep_ms(_ms: u32) {}

    #[allow(dead_code)]
    pub fn write_proc_sys(_path_nul: &[u8], _val: &[u8]) -> bool {
        false
    }

    pub fn read_soc_id() -> Option<u32> {
        None
    }

    pub fn set_ethtool_rx_checksum(_ifname: &str, _enable: bool) -> bool {
        false
    }

    pub fn set_ethtool_features(_ifname: &str, _feature_names: &[&str], _enable: bool) -> usize {
        0
    }

    pub fn get_rmnet_ep_info(_ifname: &str, _is_ll: bool) -> Option<(u32, u32, u32)> {
        None
    }

    pub fn add_rmnet_mux_channel(_phys_ifname: &str, _mux_id: u8, _vchannel_name: &str) -> bool {
        false
    }

    pub fn rmnet_pre_up_ioctl(_ifname: &str, _mru: u32) -> (i32, i32, i32) {
        (-1, -1, -1)
    }

    pub fn query_rmnet_capabilities(_ifname: &str) -> (u32, u32) {
        (0, 0)
    }

    pub fn configure_rmnet_ioctl_v2(
        _ifname: &str,
        _egress_params: &mut [super::RmnetEgressParam],
        _ingress_params: &mut [super::RmnetIngressParam],
    ) -> (i32, i32, i32, i32) {
        (-1, 38, -1, 38)
    }

    pub fn configure_rmnet_ioctl_extended(
        _ifname: &str,
        _egress_flags: u32,
        _ingress_flags: u32,
    ) -> (i32, i32) {
        (-1, -1)
    }
}

/// Binary-verified SM8735 `struct rmnet_ioctl_extended_s_v2` (16 bytes, `msm_rmnet.h:270`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RmnetIoctlExtendedV2 {
    pub ioctl_ptr: u64,
    pub ioctl_data_size: u32,
    pub extended_v2_ioctl_type: u32,
}

/// Binary-verified SM8735 `struct egress_format_v2` (16 bytes, `msm_rmnet.h:248`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressFormatV2 {
    pub egress_param_ptr: u64,
    pub egress_param_size: u32,
    pub number_of_eps: u32,
}

/// Binary-verified SM8735 `struct rmnet_egress_param` (32 bytes, `msm_rmnet.h:236`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RmnetEgressParam {
    pub egress_ep_type: u32,
    pub pipe_setup_status: u32,
    pub cs_offload_en: u32,
    pub aggr_en: u32,
    pub ulso_en: u32,
    pub ipid_min_max_idx: u32,
    pub int_modt: u32,
    pub int_modc: u32,
}

/// Binary-verified SM8735 `struct ingress_format_v2` (16 bytes, `msm_rmnet.h:261`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngressFormatV2 {
    pub ingress_param_ptr: u64,
    pub ingress_param_size: u32,
    pub number_of_eps: u32,
}

/// Binary-verified SM8735 `struct rmnet_ingress_param` (40 bytes, `msm_rmnet.h:221`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RmnetIngressParam {
    pub ingress_ep_type: u32,
    pub pipe_setup_status: u32,
    pub cs_offload_en: u32,
    pub buff_size: u32,
    pub agg_byte_limit: u32,
    pub agg_time_limit: u32,
    pub agg_pkt_limit: u32,
    pub int_modt: u32,
    pub int_modc: u32,
    pub padding: u32,
}

/// Builds the exact SM8735 `RMNET_IOCTL_EXTENDED_V2` (`0x89FE`) egress & ingress EP arrays
/// matching `Nicm::PhysicalDevice::setDataFormatV2` (`0x17a18c`) and `rmnet_ipa.c:2049-2061`.
///
/// Critical kernel invariant: `RMNET_INGRESS_COALS (0)` MUST precede `RMNET_INGRESS_DEFAULT (1)`
/// in the ingress array or `rmnet_ipa.c` returns `-EFAULT`.
pub fn build_rmnet_v2_params(
    negotiated: &WdaNegotiatedFormat,
    ll_enabled: bool,
    coal_en: bool,
    ulso_en: bool,
    soc_id_659: bool,
) -> (Vec<RmnetEgressParam>, Vec<RmnetIngressParam>) {
    let ul_aggr = u32::from(negotiated.ul_agg == WDA_DATA_AGG_QMAP_V5);
    let mut egress = Vec::with_capacity(if ll_enabled { 3 } else { 2 });
    egress.push(RmnetEgressParam {
        egress_ep_type: RMNET_EGRESS_DEFAULT,
        pipe_setup_status: 1,
        cs_offload_en: 1,
        aggr_en: ul_aggr,
        ulso_en: u32::from(ulso_en),
        ipid_min_max_idx: 0,
        int_modt: 4,
        int_modc: 4,
    });
    egress.push(RmnetEgressParam {
        egress_ep_type: RMNET_EGRESS_LOW_LAT_CTRL,
        pipe_setup_status: 1,
        cs_offload_en: 0,
        aggr_en: 0,
        ulso_en: 0,
        ipid_min_max_idx: 0,
        int_modt: 16,
        int_modc: 1,
    });
    if ll_enabled {
        // Hardware Low-Latency data pipe (epid=5): use aggressive IRQ moderation
        // (`int_modt = 4` [125 us at 32 KHz], `int_modc = 1` [immediate 1-pkt IRQ]) so
        // gaming/VoIP/DNS/TCP-ACK traffic wakes AP with sub-ms jitter.
        egress.push(RmnetEgressParam {
            egress_ep_type: RMNET_EGRESS_LOW_LAT_DATA,
            pipe_setup_status: 1,
            cs_offload_en: 1,
            aggr_en: 0,
            ulso_en: 0,
            ipid_min_max_idx: 0,
            int_modt: 4,
            int_modc: 1,
        });
    }

    let buff_size = if soc_id_659 { 16_384 } else { 32_768 };
    // SM8735 IPA (`ipa_dp.c:5814`) computes `((agg_byte_limit - IPA_MTU) / 1000)` using
    // unsigned u32 arithmetic and allocates `sys->rx_buff_sz` from `buff_size`.
    // Clamping to `[min(16384, buff_size), buff_size]` prevents unsigned underflow (< 1500)
    // and ensures aggregated frames never exceed the IPA RX buffer.
    let agg_byte_limit = negotiated.dl_max_size.clamp(16_384.min(buff_size), buff_size);
    let agg_pkt_limit = negotiated.dl_max_pkts.clamp(1, WDA_DL_MAX_DATAGRAMS);

    let mut ingress = Vec::with_capacity(if ll_enabled { 4 } else { 3 });
    if coal_en {
        ingress.push(RmnetIngressParam {
            ingress_ep_type: RMNET_INGRESS_COALS,
            pipe_setup_status: 1,
            cs_offload_en: 1,
            buff_size,
            agg_byte_limit,
            agg_time_limit: 500,
            agg_pkt_limit,
            int_modt: 4,
            int_modc: 4,
            padding: 0,
        });
    }
    ingress.push(RmnetIngressParam {
        ingress_ep_type: RMNET_INGRESS_DEFAULT,
        pipe_setup_status: 1,
        cs_offload_en: 1,
        buff_size,
        agg_byte_limit,
        agg_time_limit: 500,
        agg_pkt_limit,
        int_modt: 4,
        int_modc: 4,
        padding: 0,
    });
    ingress.push(RmnetIngressParam {
        ingress_ep_type: RMNET_INGRESS_LOW_LAT_CTRL,
        pipe_setup_status: 1,
        cs_offload_en: 0,
        buff_size: 4_096,
        agg_byte_limit: 0,
        agg_time_limit: 0,
        agg_pkt_limit: 0,
        int_modt: 16,
        int_modc: 1,
        padding: 0,
    });
    if ll_enabled {
        ingress.push(RmnetIngressParam {
            ingress_ep_type: RMNET_INGRESS_LOW_LAT_DATA,
            pipe_setup_status: 1,
            cs_offload_en: 1,
            buff_size: 4_096,
            agg_byte_limit: 4_096,
            agg_time_limit: 0,
            agg_pkt_limit: 1,
            int_modt: 4,
            int_modc: 1,
            padding: 0,
        });
    }

    (egress, ingress)
}

#[inline]
const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

fn push_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());
}

fn push_rtattr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&rta_len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let aligned = nlmsg_align(4 + payload.len());
    for _ in 0..(aligned - (4 + payload.len())) {
        buf.push(0);
    }
}

fn push_nested_rtattr(buf: &mut Vec<u8>, rta_type: u16, f: impl FnOnce(&mut Vec<u8>)) {
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    f(buf);
    let rta_len = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&rta_len.to_ne_bytes());
    let aligned = nlmsg_align(buf.len());
    while buf.len() < aligned {
        buf.push(0);
    }
}

fn finalize_nlmsg(buf: &mut Vec<u8>) {
    let aligned = nlmsg_align(buf.len());
    while buf.len() < aligned {
        buf.push(0);
    }
    let total_len = buf.len() as u32;
    buf[0..4].copy_from_slice(&total_len.to_ne_bytes());
}

/// Builds an `RTM_NEWLINK` message creating a reverse-tethering `r_rmnet_data0..3`
/// link over `parent_ifindex` (`rmnet_ipa0`) with `mux_id` (`18..=21`),
/// `IFLA_RMNET_FLAGS = 0xB400_0071`, `IFLA_NUM_TX_QUEUES = 31`, and UL aggregation
/// parameters (`IFLA_RMNET_UL_AGG_PARAMS` when supported).
pub fn build_rtm_newlink_rev_rmnet(
    parent_ifindex: u32,
    ifname: &str,
    mux_id: u8,
    flags: u32,
    num_tx_queues: u32,
    seq: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(160);
    push_nlmsghdr(
        &mut buf,
        rmnet::RTM_NEWLINK,
        rmnet::NLM_F_REQUEST | rmnet::NLM_F_ACK | rmnet::NLM_F_CREATE | rmnet::NLM_F_EXCL,
        seq,
    );

    // struct ifinfomsg (16 bytes)
    buf.push(0); // AF_UNSPEC
    buf.push(0);
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&0i32.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // keep admin down until tethering activates
    buf.extend_from_slice(&0u32.to_ne_bytes());

    push_rtattr(&mut buf, rmnet::IFLA_LINK, &parent_ifindex.to_ne_bytes());

    let mut name_buf = [0u8; 16];
    let nlen = ifname.len().min(15);
    name_buf[..nlen].copy_from_slice(&ifname.as_bytes()[..nlen]);
    push_rtattr(&mut buf, rmnet::IFLA_IFNAME, &name_buf[..nlen + 1]);

    push_rtattr(&mut buf, IFLA_NUM_TX_QUEUES, &num_tx_queues.to_ne_bytes());

    push_nested_rtattr(&mut buf, rmnet::IFLA_LINKINFO, |b| {
        push_rtattr(b, rmnet::IFLA_INFO_KIND, b"rmnet\0");
        push_nested_rtattr(b, rmnet::IFLA_INFO_DATA, |data| {
            let mux_u16 = u16::from(mux_id);
            push_rtattr(data, rmnet::IFLA_RMNET_MUX_ID, &mux_u16.to_ne_bytes());
            let mut flags_payload = [0u8; 8];
            flags_payload[0..4].copy_from_slice(&flags.to_ne_bytes());
            flags_payload[4..8].copy_from_slice(&flags.to_ne_bytes());
            push_rtattr(data, rmnet::IFLA_RMNET_FLAGS, &flags_payload);
        });
    });

    finalize_nlmsg(&mut buf);
    buf
}

// ---------------------------------------------------------------------------
// SM8735 WDA / WDS / DSD Wire Encoders & Decoders (Self-Contained)
// ---------------------------------------------------------------------------

/// Encodes `QMI_WDA_SET_CAPABILITY` (`0x0030` on service `0x1A`) for a specific default EP:
/// `TLV 0x01` `ep_id = {4, iface_id}`, `TLV 0x10` `flow_control = 1u32`, `TLV 0x12` `ssc_m3 = 1u8`.
pub fn encode_wda_set_capability_ep(txn: u16, iface_id: u32) -> Vec<u8> {
    qmi_codecs::encode_wda_set_capability(txn, WDA_EP_TYPE_EMBEDDED, iface_id, true, true)
}

/// Encodes `QMI_WDA_SET_CAPABILITY` (`0x0030` on service `0x1A`) for SM8735 default EP (`{4, 1}`).
pub fn encode_wda_set_capability(txn: u16) -> Vec<u8> {
    encode_wda_set_capability_ep(txn, WDA_IFACE_ID_RMNET_IPA0)
}

/// Encodes `QMI_WDA_SET_CAPABILITY` (`0x0030` on service `0x1A`) for SM8735 Low-Latency (LL) EP:
/// `TLV 0x01` `ep_id = {4, iface_id}`, `TLV 0x11` `low_latency_capability = 1u8` (no `TLV 0x10`).
pub fn encode_wda_set_capability_ll(txn: u16, iface_id: u32) -> Vec<u8> {
    qmi_codecs::encode_wda_set_capability_ll(txn, WDA_EP_TYPE_EMBEDDED, iface_id, true)
}

/// Encodes `QMI_WDA_SET_DATA_FORMAT` (`0x0020` on service `0x1A`) with explicit
/// endpoint, aggregation protocol, and UL/DL datagram limits (omitting `TLV 0x19`).
#[allow(clippy::too_many_arguments)]
pub fn encode_wda_set_data_format_ex(
    txn: u16,
    ep_type: u32,
    iface_id: u32,
    ul_agg: u32,
    dl_agg: u32,
    dl_max_pkts: u32,
    dl_max_size: u32,
    ul_max_pkts: u32,
    ul_max_size: u32,
    coalescing: Option<[u8; 2]>,
) -> Vec<u8> {
    let mut ep = [0u8; 8];
    ep[0..4].copy_from_slice(&ep_type.to_le_bytes());
    ep[4..8].copy_from_slice(&iface_id.to_le_bytes());

    let mut b = TlvBuilder::new_request(txn, QMI_WDA_SET_DATA_FORMAT, 84);
    b.push_u32(0x11, WDA_LINK_PROT_IP);
    b.push_u32(0x12, ul_agg);
    b.push_u32(0x13, dl_agg);
    b.push_u32(0x15, dl_max_pkts);
    b.push_u32(0x16, dl_max_size);
    b.push_raw(0x17, &ep);
    // TLV 0x19 (dl_minimum_padding) intentionally omitted for SM8735 IPA.
    b.push_u8(0x1A, 1); // flow_control = 1
    b.push_u32(0x1B, ul_max_pkts);
    b.push_u32(0x1C, ul_max_size);
    if let Some(c) = coalescing {
        b.push_raw(0x1D, &c);
    }
    b.finish()
}

/// Encodes `QMI_WDA_SET_DATA_FORMAT` (`0x0020` on service `0x1A`) for SM8735
/// default EP (`ep_type = 4`, `iface_id = 1`), QMAP_V5 UL/DL (`9`),
/// `dl_max_datagrams = 63`, `dl_max_size = 64844`, `flow_control = 1` (`0x1A`),
/// `ul_max_datagrams = 32`, `ul_max_size = 16384`, `coalescing_info = [1, 1]` (`0x1D`).
pub fn encode_wda_set_data_format(txn: u16) -> Vec<u8> {
    encode_wda_set_data_format_ex(
        txn,
        WDA_EP_TYPE_EMBEDDED,
        WDA_IFACE_ID_RMNET_IPA0,
        WDA_DATA_AGG_QMAP_V5,
        WDA_DATA_AGG_QMAP_V5,
        WDA_DL_MAX_DATAGRAMS,
        WDA_DL_MAX_SIZE,
        WDA_UL_MAX_DATAGRAMS,
        WDA_UL_MAX_SIZE,
        Some([1u8, 1u8]),
    )
}

/// Encodes `QMI_WDA_SET_DATA_FORMAT` (`0x0020`) for SM8735 Low-Latency (LL) EP
/// (`ep_type = 4`, `iface_id = epid_ll`, `ul_agg = 9`, `dl_agg = 9`, `max_pkts = 1`, `max_size = 0`).
pub fn encode_wda_set_data_format_ll_ep(txn: u16, iface_id: u32) -> Vec<u8> {
    encode_wda_set_data_format_ex(
        txn,
        WDA_EP_TYPE_EMBEDDED,
        iface_id,
        WDA_DATA_AGG_QMAP_V5,
        WDA_DATA_AGG_QMAP_V5,
        1,
        0,
        1,
        0,
        None,
    )
}

/// Encodes `QMI_WDA_SET_DATA_FORMAT` (`0x0020`) for SM8735 Low-Latency (LL) EP (default `iface_id = 5`).
pub fn encode_wda_set_data_format_ll(txn: u16) -> Vec<u8> {
    encode_wda_set_data_format_ll_ep(txn, WDA_IFACE_ID_RMNET_IPA_LL)
}

/// Parses negotiated response TLVs from `WDA_SET_DATA_FORMAT` (`0x0020`), clamping
/// `dl_max_pkts`, `dl_max_size`, `ul_max_pkts`, and `ul_max_size` to SM8735 bounds.
pub fn decode_wda_set_data_format_resp(
    payload: &[u8],
    requested: &WdaNegotiatedFormat,
) -> Result<WdaNegotiatedFormat, u16> {
    if let Some((res, err)) = qmi_codecs::parse_qmi_result(payload) {
        if res != QMI_RESULT_SUCCESS && err != 0x001A {
            return Err(err);
        }
    }

    let read_u32 = |tag: u8| -> Option<u32> {
        let v = qmi_codecs::find_tlv(payload, tag)?;
        (v.len() >= 4).then(|| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
    };

    let mut negotiated = *requested;
    if let Some(lp) = read_u32(0x11) {
        negotiated.link_protocol = lp;
    }
    if let Some(ul) = read_u32(0x12) {
        negotiated.ul_agg = ul;
    }
    if let Some(dl) = read_u32(0x13) {
        negotiated.dl_agg = dl;
    }
    if let Some(dl_pkts) = read_u32(0x15) {
        if dl_pkts > 0 {
            negotiated.dl_max_pkts = dl_pkts.min(WDA_DL_MAX_DATAGRAMS);
        }
    }
    if let Some(dl_sz) = read_u32(0x16) {
        // Guard against small/non-byte values (e.g. datagram count 63) corrupting byte size
        // and triggering unsigned underflow in IPA `IPA_ADJUST_AGGR_BYTE_LIMIT`.
        if dl_sz >= 2048 {
            negotiated.dl_max_size = dl_sz.min(WDA_DL_MAX_SIZE);
        }
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x1A) {
        if !v.is_empty() {
            negotiated.flow_control = v[0];
        }
    }
    if let Some(ul_pkts) = read_u32(0x1B) {
        if ul_pkts > 0 {
            negotiated.ul_max_pkts = ul_pkts.min(WDA_UL_MAX_DATAGRAMS);
        }
    }
    if let Some(ul_sz) = read_u32(0x1C) {
        if ul_sz > 0 {
            negotiated.ul_max_size = ul_sz.min(WDA_UL_MAX_SIZE);
        }
    }

    Ok(negotiated)
}

/// Encodes `QMI_WDA_SET_QMAP_SETTINGS` (`0x002B` on service `0x1A`) for a specific EP:
/// `TLV 0x10` `in_band_flow_control = 1`, `TLV 0x11` `ep_id = {4, iface_id}`.
pub fn encode_wda_set_qmap_settings_ep(txn: u16, iface_id: u32) -> Vec<u8> {
    let mut ep = [0u8; 8];
    ep[0..4].copy_from_slice(&WDA_EP_TYPE_EMBEDDED.to_le_bytes());
    ep[4..8].copy_from_slice(&iface_id.to_le_bytes());

    let mut b = TlvBuilder::new_request(txn, QMI_WDA_SET_QMAP_SETTINGS, 24);
    b.push_u8(0x10, 1); // in_band_flow_control = enabled
    b.push_raw(0x11, &ep);
    b.finish()
}

/// Encodes `QMI_WDA_SET_QMAP_SETTINGS` (`0x002B` on service `0x1A`) for default EP `{4, 1}`.
pub fn encode_wda_set_qmap_settings(txn: u16) -> Vec<u8> {
    encode_wda_set_qmap_settings_ep(txn, WDA_IFACE_ID_RMNET_IPA0)
}

/// Encodes `QMI_WDS_INDICATION_REGISTER` (`0x0003`):
/// `TLV 0x12 = 1` (`WDS_EXTENDED_IP_CONFIG_IND 0x008C`), `TLV 0x15 = 1`, `TLV 0x38 = 1`.
pub fn encode_wds_indication_register(txn: u16) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_WDS_INDICATION_REGISTER, 24);
    b.push_u8(0x12, 1);
    b.push_u8(0x15, 1);
    b.push_u8(0x38, 1);
    b.finish()
}

/// Encodes `QMI_WDS_GET_DEFAULT_PROFILE_NUM` (`0x0049`) read-only for 3GPP embedded family.
pub fn encode_wds_get_default_profile_num(txn: u16) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_WDS_GET_DEFAULT_PROFILE_NUM, 16);
    b.push_raw(0x01, &[0u8, 0u8]); // profile_type = 0 (3GPP), profile_family = 0 (EMBEDDED)
    b.finish()
}

/// Decodes `QMI_WDS_GET_DEFAULT_PROFILE_NUM` (`0x0049`) response TLV `0x01`.
pub fn decode_wds_default_profile_num(payload: &[u8]) -> Option<u8> {
    if let Some((res, _)) = qmi_codecs::parse_qmi_result(payload) {
        if res != QMI_RESULT_SUCCESS {
            return None;
        }
    }
    let v = qmi_codecs::find_tlv(payload, 0x01)?;
    (!v.is_empty() && v[0] > 0).then_some(v[0])
}

/// Encodes `QMI_WDS_GET_PROFILE_LIST` (`0x002A`) for 3GPP profiles (`profile_type = 0`).
pub fn encode_wds_get_profile_list(txn: u16) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_WDS_GET_PROFILE_LIST, 16);
    b.push_u8(0x10, 0); // 3GPP profile list
    b.finish()
}

/// Decodes 3GPP profile indices from `QMI_WDS_GET_PROFILE_LIST` (`0x002A`) response TLV `0x01`.
pub fn decode_wds_profile_list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some((res, _)) = qmi_codecs::parse_qmi_result(payload) {
        if res != QMI_RESULT_SUCCESS {
            return out;
        }
    }
    let Some(v) = qmi_codecs::find_tlv(payload, 0x01) else {
        return out;
    };
    if v.is_empty() {
        return out;
    }
    let count = v[0] as usize;
    let mut off = 1usize;
    for _ in 0..count {
        if off + 3 > v.len() {
            break;
        }
        let prof_type = v[off];
        let prof_idx = v[off + 1];
        let name_len = v[off + 2] as usize;
        off = off + 3 + name_len;
        if off > v.len() {
            break;
        }
        if prof_type == 0 && prof_idx > 0 {
            out.push(prof_idx);
        }
    }
    out
}

/// Encodes `QMI_WDS_GET_PROFILE_SETTINGS` (`0x002B`) for 3GPP `profile_index`.
pub fn encode_wds_get_profile_settings(txn: u16, profile_index: u8) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_WDS_GET_PROFILE_SETTINGS, 16);
    b.push_raw(0x01, &[0u8, profile_index]); // (profile_type = 0 (3GPP), profile_index)
    b.finish()
}

/// Extracts `(apn_string, pdp_type)` from `QMI_WDS_GET_PROFILE_SETTINGS` (`0x002B`).
pub fn decode_wds_profile_apn(payload: &[u8]) -> Option<(String, Option<u8>)> {
    if let Some((res, _)) = qmi_codecs::parse_qmi_result(payload) {
        if res != QMI_RESULT_SUCCESS {
            return None;
        }
    }
    let apn_bytes = qmi_codecs::find_tlv(payload, 0x14)?;
    let trimmed_len = apn_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(apn_bytes.len());
    let apn_str = core::str::from_utf8(&apn_bytes[..trimmed_len]).ok()?;
    let pdp_type = qmi_codecs::find_tlv(payload, 0x11)
        .and_then(|v| (!v.is_empty()).then_some(v[0]));
    Some((String::from(apn_str), pdp_type))
}

/// Encodes `QMI_WDS_CREATE_PROFILE` (`0x0027`) with `TLV 0x8F = 0` (`is_persistent = false`)
/// so modem NV profiles (especially Profile #1) are never overwritten or polluted.
/// Strictly omits username (`0x1B`) / password (`0x1C`) unless `auth_pref` (`0x1D`) is present.
pub fn encode_wds_create_ephemeral_profile(
    txn: u16,
    apn: &str,
    pdp_type: u8,
    auth_pref: Option<u8>,
    username: &str,
    password: &str,
) -> Vec<u8> {
    let cap = 32 + apn.len() + username.len() + password.len();
    let mut b = TlvBuilder::new_request(txn, QMI_WDS_CREATE_PROFILE, cap);
    b.push_u8(0x01, 0); // 3GPP
    b.push_u8(0x11, pdp_type);
    if !apn.is_empty() {
        b.push_str(0x14, apn);
    }
    if let Some(auth) = auth_pref {
        b.push_u8(0x1D, auth);
        if !username.is_empty() {
            b.push_str(0x1B, username);
        }
        if !password.is_empty() {
            b.push_str(0x1C, password);
        }
    }
    b.push_u8(0x8F, 0); // is_persistent = false (ephemeral)
    b.finish()
}

/// Encodes `QMI_WDS_DELETE_PROFILE` (`0x0029`) for 3GPP `profile_index`.
pub fn encode_wds_delete_profile(txn: u16, profile_index: u8) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_WDS_DELETE_PROFILE, 16);
    b.push_raw(0x01, &[0u8, profile_index]); // (profile_type = 0 (3GPP), profile_index)
    b.finish()
}

/// Encodes `QMI_WDS_START_NETWORK_INTERFACE` (`0x0020`) enforcing strict auth rules:
/// never sends username (`0x17`) or password (`0x18`) without `TLV 0x16` (`auth_pref`).
pub fn encode_wds_start_network_iface_checked(
    txn: u16,
    apn: &str,
    auth_pref: Option<u8>,
    username: &str,
    password: &str,
    ip_family: u8,
    profile_index: Option<u8>,
) -> Vec<u8> {
    let cap = 20 + apn.len() + username.len() + password.len();
    let mut b = TlvBuilder::new_request(txn, qmi_codecs::QMI_WDS_START_NETWORK_INTERFACE, cap);
    if !apn.is_empty() {
        b.push_str(0x14, apn);
    }
    if let Some(auth) = auth_pref {
        b.push_u8(0x16, auth);
        if !username.is_empty() {
            b.push_str(0x17, username);
        }
        if !password.is_empty() {
            b.push_str(0x18, password);
        }
    }
    b.push_u8(0x19, ip_family);
    if let Some(prof) = profile_index {
        b.push_u8(0x31, prof);
    }
    b.finish()
}

/// Encodes `QMI_DPM_INDICATION_REGISTER` (`0x0001`, service `0x2F`) matching
/// `Nicm::QmiDpmClient::registerPortStatus` (`0x1444d4`) & `libnicm_internal.so` IDL bytecode:
/// - `TLV 0x10`: `report_port_status = 1u8`
/// - `TLV 0x11`: `[count: u8, (ep_type: u32 LE, iface_id: u32 LE) * count]`
pub fn encode_dpm_indication_register(txn: u16, eps: &[(u32, u32)]) -> Vec<u8> {
    let mut ep_list = Vec::with_capacity(1 + eps.len() * 8);
    ep_list.push(eps.len().min(u8::MAX as usize) as u8);
    for &(ep_type, iface_id) in eps.iter().take(u8::MAX as usize) {
        ep_list.extend_from_slice(&ep_type.to_le_bytes());
        ep_list.extend_from_slice(&iface_id.to_le_bytes());
    }
    let mut b = TlvBuilder::new_request(txn, QMI_DPM_INDICATION_REGISTER, ep_list.len() + 12);
    b.push_u8(0x10, 1); // report_port_status = 1
    b.push_raw(0x11, &ep_list);
    b.finish()
}

/// Encodes `QMI_DPM_OPEN_PORT` (`0x0020`, service `0x2F`) with `TLV 0x11` (`hw_data_port_list`).
/// Each tuple is `(ep_type, iface_id, consumer_pipe_num, producer_pipe_num)` matching
/// `libnicm_internal.so` (`dpm_open_port_req_msg_v01`).
pub fn encode_dpm_open_port(txn: u16, ports: &[(u32, u32, u32, u32)]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + ports.len() * 16);
    payload.push(ports.len().min(u8::MAX as usize) as u8);
    for &(ep_type, iface_id, cons_pipe, prod_pipe) in ports.iter().take(u8::MAX as usize) {
        payload.extend_from_slice(&ep_type.to_le_bytes());
        payload.extend_from_slice(&iface_id.to_le_bytes());
        payload.extend_from_slice(&cons_pipe.to_le_bytes());
        payload.extend_from_slice(&prod_pipe.to_le_bytes());
    }
    let mut b = TlvBuilder::new_request(txn, QMI_DPM_OPEN_PORT, payload.len() + 8);
    b.push_raw(0x11, &payload);
    b.finish()
}

/// Encodes `QMI_DSD_BIND_SUBSCRIPTION` (`0x0027` on service `0x2A`).
pub fn encode_dsd_bind_subscription(txn: u16, subs_id: u32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_DSD_BIND_SUBSCRIPTION, 16);
    b.push_u32(0x01, subs_id);
    b.finish()
}

/// Encodes `QMI_DSD_SWITCH_DDS` (`0x004E` on service `0x2A`):
/// `TLV 0x01` = `target_slot + 1` (u32 LE), `TLV 0x10` = `0` (PERMANENT, u32 LE).
pub fn encode_dsd_switch_dds(txn: u16, subs_id: u32, switch_type: u32) -> Vec<u8> {
    let mut b = TlvBuilder::new_request(txn, QMI_DSD_SWITCH_DDS, 20);
    b.push_u32(0x01, subs_id);
    b.push_u32(0x10, switch_type);
    b.finish()
}

/// Validates an Android `DataProfileInfo.profileId` before use as QMI `TLV 0x31`.
/// Android standard profile IDs (`0..=4`) and `< 1000` are NEVER passed as `TLV 0x31`;
/// only OEM IDs `>= 1000` (mapping `1001..=1255` -> `1..=255`) are permitted.
pub fn resolve_oem_profile_index(profile_id: i32) -> Option<u8> {
    if profile_id >= ANDROID_OEM_PROFILE_ID_BASE {
        let idx = profile_id - ANDROID_OEM_PROFILE_ID_BASE;
        if (1..=255).contains(&idx) {
            return Some(idx as u8);
        }
    }
    None
}

/// Maps QMI `verbose_call_end_reason` (`TLV 0x11`: `(cer_type, cer_reason)`) to
/// exact Android AIDL `DataCallFailCause` (`i32`), verified 1:1 against stock SM8735
/// `libqcrilDataModule.so` (`CallEndReason::internalReasonMap` at `0x5972c..0x598f4`).
///
/// - `cer_type == 0x06` (3GPP ESM): maps directly to AIDL `DataCallFailCause`,
///   with `{47, 124..=128}` and unknown/unmapped codes mapped to `0xFFFF`.
/// - `cer_type == 0x02` (Internal): maps all Qualcomm internal codes `205..=259`
///   to exact AIDL `2030..=2071` (`236` `CALL_ALREADY_PRESENT` -> `0xFFFF` as in stock).
pub fn map_verbose_cer_to_fail_cause(cer_type: u16, cer_reason: u16) -> i32 {
    match cer_type {
        0x06 => match cer_reason {
            8 | 14 | 24..=46 | 50..=55 | 65..=66 | 81 | 95..=101 | 111..=123 => {
                i32::from(cer_reason)
            }
            // Explicitly map 47, 124..=128, and all unknown ESM codes to ERROR_UNSPECIFIED.
            47 | 124..=128 => DATA_CALL_FAIL_ERROR_UNSPECIFIED,
            _ => DATA_CALL_FAIL_ERROR_UNSPECIFIED,
        },
        0x02 => match cer_reason {
            205..=224 => 2030 + i32::from(cer_reason - 205),
            226..=230 => 2050 + i32::from(cer_reason - 226),
            231 => 2055, // IP_VERSION_MISMATCH
            232 => 2056, // DUN_CALL_DISALLOWED
            234 => 2057, // INTERNAL_EPC_NONEPC_TRANSITION
            237 => 2058, // INTERFACE_IN_USE
            239 => 2059, // APN_DISALLOWED_ON_ROAMING
            240 => 2060, // APN_PARAMETERS_CHANGED
            242 => 2061, // NULL_APN_DISALLOWED
            243 => 2062, // THERMAL_MITIGATION
            245 => 2063, // DATA_SETTINGS_DISABLED
            246 => 2064, // DATA_ROAMING_SETTINGS_DISABLED
            247 => 2066, // FORBIDDEN_APN_NAME
            248 => 2065, // DDS_SWITCHED
            254 => 2067, // DDS_SWITCH_IN_PROGRESS
            255 => 2068, // CALL_DISALLOWED_IN_ROAMING
            257 => 2069, // NON_IP_NOT_SUPPORTED
            258 => 2070, // PDN_NON_IP_CALL_THROTTLED
            259 => 2071, // PDN_NON_IP_CALL_DISALLOWED
            _ => DATA_CALL_FAIL_ERROR_UNSPECIFIED,
        },
        _ => DATA_CALL_FAIL_ERROR_UNSPECIFIED,
    }
}

/// Extracts `TLV 0x11` (`verbose_call_end_reason`) from a QMI WDS payload and maps it
/// to an AIDL `DataCallFailCause`.
pub fn extract_wds_fail_cause(payload: &[u8]) -> i32 {
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x11) {
        if v.len() >= 4 {
            let cer_type = u16::from_le_bytes([v[0], v[1]]);
            let cer_reason = u16::from_le_bytes([v[2], v[3]]);
            return map_verbose_cer_to_fail_cause(cer_type, cer_reason);
        }
    }
    DATA_CALL_FAIL_ERROR_UNSPECIFIED
}

#[inline]
fn decode_qmi_ipv4(bytes: &[u8]) -> Option<[u8; 4]> {
    if bytes.len() < 4 {
        return None;
    }
    let host = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    Some(host.to_be_bytes())
}

/// Decodes `QMI_WDS_GET_RUNTIME_SETTINGS` (`0x002D`) response TLVs into
/// IPv4/IPv6 addresses, gateways, subnet mask, DNS (`0x15..0x18`), and MTU (`0x29`).
pub fn decode_wds_runtime_settings(payload: &[u8]) -> WdsRuntimeSettings {
    let mut out = WdsRuntimeSettings {
        ipv4_prefix: 32,
        ..WdsRuntimeSettings::default()
    };
    if let Some((res, _)) = qmi_codecs::parse_qmi_result(payload) {
        if res != QMI_RESULT_SUCCESS {
            return out;
        }
    }

    if let Some(v) = qmi_codecs::find_tlv(payload, 0x15) {
        out.dns_v4_primary = decode_qmi_ipv4(v);
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x16) {
        out.dns_v4_secondary = decode_qmi_ipv4(v);
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x27) {
        if v.len() >= 16 {
            let mut a = [0u8; 16];
            a.copy_from_slice(&v[..16]);
            out.dns_v6_primary = Some(a);
        }
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x28) {
        if v.len() >= 16 {
            let mut a = [0u8; 16];
            a.copy_from_slice(&v[..16]);
            out.dns_v6_secondary = Some(a);
        }
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x1E) {
        out.ipv4_addr = decode_qmi_ipv4(v);
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x20) {
        out.ipv4_gw = decode_qmi_ipv4(v);
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x21) {
        if v.len() >= 4 {
            let mask = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
            let ones = mask.count_ones() as u8;
            if ones > 0 {
                out.ipv4_prefix = ones;
            }
        }
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x25) {
        if v.len() >= 17 {
            let mut a = [0u8; 16];
            a.copy_from_slice(&v[..16]);
            let pfx = v[16].min(128);
            out.ipv6_addr = Some((a, if pfx == 0 { 64 } else { pfx }));
        }
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x26) {
        if v.len() >= 17 {
            let mut a = [0u8; 16];
            a.copy_from_slice(&v[..16]);
            let pfx = v[16].min(128);
            out.ipv6_gw = Some((a, pfx));
        }
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x22) {
        if !v.is_empty() {
            let count = v[0] as usize;
            for i in 0..count {
                let start = 1 + i * 16;
                if let Some(slice) = v.get(start..start + 16) {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(slice);
                    out.pcscf_v6.push(a);
                }
            }
        }
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x23) {
        if !v.is_empty() {
            let count = v[0] as usize;
            for i in 0..count {
                let start = 1 + i * 4;
                if let Some(slice) = v.get(start..start + 4) {
                    if let Some(ip) = decode_qmi_ipv4(slice) {
                        out.pcscf_v4.push(ip);
                    }
                }
            }
        }
    }
    if let Some(v) = qmi_codecs::find_tlv(payload, 0x29) {
        if v.len() >= 4 {
            out.mtu = Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
        }
    }

    out
}

/// Formats an IPv4 address `[a, b, c, d]` as dotted-decimal string.
pub fn format_ipv4(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// Formats an IPv6 address as standard colon-hexadecimal string.
pub fn format_ipv6(ip: [u8; 16]) -> String {
    let mut s = String::with_capacity(39);
    for i in 0..8 {
        if i > 0 {
            s.push(':');
        }
        let seg = u16::from_be_bytes([ip[i * 2], ip[i * 2 + 1]]);
        let _ = write!(s, "{seg:x}");
    }
    s
}

#[derive(Debug, Clone)]
struct ResolvedProfile {
    profile_index: Option<u8>,
    ephemeral_profile_idx: Option<u8>,
    dial_apn: String,
}

#[derive(Debug, Clone, Default)]
struct SlotNetworkState {
    voice_reg: RegState,
    data_reg: RegState,
    rat: RadioTech,
    signal: NetworkSignal,
    operator: Option<OperatorInfo>,
    preferred_network_bitmap: u32,
    last_fail_cause: i32,
}

struct DataCallEntry {
    slot: usize,
    call_token: u64,
    apn: String,
    v4_active: i32,
    v6_active: i32,
    pending_rt_txn_v4: u16,
    pending_rt_txn_v6: u16,
    pending_dorm_txn_v4: u16,
    pending_dorm_txn_v6: u16,
    record: DataCallRecord,
    wds_ep: Option<QrtrEndpoint>,
    wds_v4_sock: Option<QrtrSocket>,
    wds_v6_sock: Option<QrtrSocket>,
    ip4_raw: Option<[u8; 4]>,
    _gw4_raw: Option<[u8; 4]>,
    ip6_raw: Option<[u8; 16]>,
    _gw6_raw: Option<[u8; 16]>,
}

impl DataCallEntry {
    /// Consolidates per-family `(v4_active, v6_active)` into Android
    /// `SetupDataCallResult.active` (`2 = ACTIVE`, `1 = DORMANT`, `0 = INACTIVE`),
    /// matching stock `CallInfo::calculateConsolidatedActive` (`0x275c80`).
    #[inline]
    fn recompute_consolidated_active(&mut self) -> i32 {
        let consolidated = if self.v4_active == 2 || self.v6_active == 2 {
            2
        } else if self.v4_active == 1 || self.v6_active == 1 {
            1
        } else {
            0
        };
        self.record.active = consolidated;
        consolidated
    }
}

/// Active NAT-T / modem-assisted keepalive session entry.
#[derive(Debug, Clone, Copy)]
pub struct KeepaliveEntry {
    pub slot: usize,
    pub handle: i32,
    pub modem_handle: u32,
    pub cid: i32,
}

/// Combined DSDS `IRadioNetwork` V3 and `IRadioData` V3 state engine.
pub struct NetworkDataEngine {
    slots: [SlotNetworkState; MAX_SIM_SLOTS],
    slot_epoch: [u64; MAX_SIM_SLOTS],
    /// Per-slot 3GPP TS 24.501 PDU Session ID allocation bitmask (bits `1..=15`).
    pdu_session_mask: [u16; MAX_SIM_SLOTS],
    /// Per-slot data throttling action (`DataThrottlingAction`: `0..=3`) & duration (ms).
    data_throttling_action: [i32; MAX_SIM_SLOTS],
    data_throttling_duration_ms: [i64; MAX_SIM_SLOTS],
    /// Active modem-assisted keepalive sessions (`startKeepalive` / `stopKeepalive`).
    keepalives: [Option<KeepaliveEntry>; MAX_KEEPALIVES],
    next_ka_handle: i32,
    /// Per-mux exclusive ownership / in-flight reference counts for `rmnet_data0..7`.
    /// Incremented in [`Self::reserve_data_call_slot_ex`], transferred to active calls
    /// and [`DetachedDataCall`] teardowns, and decremented ONLY when rollback or unlocked
    /// teardown completes — mathematically preventing concurrent `rmnet_dataN` reuse.
    mux_in_use: [u8; RMNET_IFACE_COUNT],
    data_calls: [Option<DataCallEntry>; MAX_DATA_CALLS],
    next_pkt_handle: u32,
    next_call_token: u64,
    pub wda_initialized: bool,
    pub wda_negotiated: Option<WdaNegotiatedFormat>,
    pub default_epid: u32,
    pub ll_enabled: bool,
    next_qmi_txn: u16,
}

impl Default for NetworkDataEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkDataEngine {
    /// Creates a new `NetworkDataEngine` with 2 DSDS slots and 20 empty data call slots.
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| SlotNetworkState::default()),
            slot_epoch: [0; MAX_SIM_SLOTS],
            pdu_session_mask: [0; MAX_SIM_SLOTS],
            data_throttling_action: [0; MAX_SIM_SLOTS],
            data_throttling_duration_ms: [0; MAX_SIM_SLOTS],
            keepalives: [None; MAX_KEEPALIVES],
            next_ka_handle: 1,
            mux_in_use: [0; RMNET_IFACE_COUNT],
            data_calls: core::array::from_fn(|_| None),
            next_pkt_handle: 1,
            next_call_token: 1,
            wda_initialized: false,
            wda_negotiated: None,
            default_epid: WDA_IFACE_ID_RMNET_IPA0,
            ll_enabled: false,
            next_qmi_txn: 1,
        }
    }

    #[inline]
    fn alloc_call_token(&mut self) -> u64 {
        let tok = self.next_call_token;
        self.next_call_token = self.next_call_token.wrapping_add(1);
        if self.next_call_token == 0 {
            self.next_call_token = 1;
        }
        tok
    }

    #[inline]
    fn mux_id_idx(mux_id: u8) -> Option<usize> {
        let idx = mux_id.checked_sub(1)? as usize;
        (idx < RMNET_IFACE_COUNT).then_some(idx)
    }

    #[inline]
    fn mux_id_bit(mux_id: u8) -> u8 {
        match Self::mux_id_idx(mux_id) {
            Some(idx) => 1u8 << idx,
            None => 0,
        }
    }

    #[inline]
    fn inc_mux_ref(&mut self, mux_id: u8) {
        if let Some(idx) = Self::mux_id_idx(mux_id) {
            self.mux_in_use[idx] = self.mux_in_use[idx].saturating_add(1);
        }
    }

    /// Releases a single reference on `mux_id` (`1..=8`) once rollback or unlocked teardown finishes.
    #[inline]
    pub fn release_mux_ref(&mut self, mux_id: u8) {
        if let Some(idx) = Self::mux_id_idx(mux_id) {
            self.mux_in_use[idx] = self.mux_in_use[idx].saturating_sub(1);
        }
    }

    /// Accumulates every set bit in `mux_mask` into a per-mux refcount array so multiple
    /// teardowns touching the same `mux_id` in one batch never collapse via bitwise OR.
    #[inline]
    pub fn add_mux_mask_counts(counts: &mut [u8; RMNET_IFACE_COUNT], mux_mask: u8) {
        if mux_mask == 0 {
            return;
        }
        for (idx, count) in counts.iter_mut().enumerate() {
            if (mux_mask & (1u8 << idx)) != 0 {
                *count = count.saturating_add(1);
            }
        }
    }

    /// Releases the exact per-mux refcounts accumulated in `counts`.
    pub fn finish_mux_teardown_counts(&mut self, counts: &[u8; RMNET_IFACE_COUNT]) {
        for (idx, &n) in counts.iter().enumerate() {
            if n > 0 {
                self.mux_in_use[idx] = self.mux_in_use[idx].saturating_sub(n);
            }
        }
    }

    /// Releases one reference for every set bit in `mux_mask` (convenience batch release).
    pub fn finish_mux_teardown(&mut self, mux_mask: u8) {
        for idx in 0..RMNET_IFACE_COUNT {
            if (mux_mask & (1u8 << idx)) != 0 {
                self.mux_in_use[idx] = self.mux_in_use[idx].saturating_sub(1);
            }
        }
    }

    /// Returns a bitmask of muxes with non-zero in-use / tearing-down refcounts (diagnostic/test helper).
    pub fn mux_tearing_down_mask(&self) -> u8 {
        let mut mask = 0u8;
        for (idx, &refs) in self.mux_in_use.iter().enumerate() {
            if refs > 0 {
                mask |= 1u8 << idx;
            }
        }
        mask
    }

    /// Returns `true` if `cid` is still committed with matching `call_token`.
    pub fn is_call_token_active(&self, cid: i32, call_token: u64) -> bool {
        usize::try_from(cid)
            .ok()
            .and_then(|idx| self.data_calls.get(idx))
            .and_then(|e| e.as_ref())
            .is_some_and(|e| e.call_token == call_token && e.record.active > 0)
    }

    /// Probes `/sys/class/net/rmnet_data0..7/flags` **outside** `RUNTIME.lock()` using
    /// a stack buffer (zero heap allocation) and returns an 8-bit bitmask of links
    /// currently `IFF_UP`.
    pub fn probe_rmnet_up_mask() -> u8 {
        let mut mask = 0u8;
        let mut name_buf = *b"rmnet_data0";
        for idx in 0..RMNET_IFACE_COUNT {
            name_buf[10] = b'0' + (idx as u8);
            if let Ok(name) = core::str::from_utf8(&name_buf) {
                if rmnet::iface_is_up(name) {
                    mask |= 1u8 << idx;
                }
            }
        }
        mask
    }

    /// Returns the current epoch counter for `slot` (diagnostic/test helper).
    pub fn slot_epoch(&self, slot: usize) -> u64 {
        self.slot_epoch.get(slot).copied().unwrap_or(0)
    }

    fn alloc_qmi_txn(&mut self) -> u16 {
        let txn = self.next_qmi_txn;
        self.next_qmi_txn = self.next_qmi_txn.wrapping_add(1);
        if self.next_qmi_txn == 0 {
            self.next_qmi_txn = 1;
        }
        txn
    }

    fn alloc_txn_local(counter: &mut u16) -> u16 {
        let txn = *counter;
        *counter = counter.wrapping_add(1);
        if *counter == 0 {
            *counter = 1;
        }
        txn
    }

    fn discover_service(
        sock: &mut QrtrSocket,
        service: u32,
        timeout_ms: i32,
    ) -> Option<QrtrEndpoint> {
        if let Some(ep) = sock.registry.lookup(service) {
            return Some(ep);
        }
        sock.send_lookup(service, 0).ok()?;
        let mut buf = [0u8; QRTR_RX_BUF_SIZE];
        let start = monotonic_time_ms();
        let deadline = start.saturating_add(i64::from(timeout_ms.max(1)));
        loop {
            let now = monotonic_time_ms();
            let remaining = if start == 0 {
                i64::from(timeout_ms)
            } else {
                deadline.saturating_sub(now)
            };
            if remaining <= 0 {
                break;
            }
            let wait_ms = remaining.min(i64::from(i32::MAX)) as i32;
            if sock.recv_with_timeout(&mut buf, wait_ms).is_err() {
                break;
            }
            if let Some(ep) = sock.registry.lookup(service) {
                return Some(ep);
            }
            if start == 0 {
                break;
            }
        }
        sock.registry.lookup(service)
    }

    /// Sends a QMI request and loops until the monotonic deadline expires, cleanly
    /// skipping QRTR control packets and unsolicited QMI indications (`ctrl_flags == 0x04`)
    /// until the matching `(expected_msg_id, expected_txn)` response arrives.
    fn send_qmi_and_wait(
        sock: &mut QrtrSocket,
        ep: QrtrEndpoint,
        req: &[u8],
        expected_msg_id: u16,
        expected_txn: u16,
        timeout_ms: i32,
    ) -> Result<Vec<u8>, i32> {
        sock.send_qmi(ep, req)?;
        let mut buf = [0u8; QRTR_RX_BUF_SIZE];
        let start = monotonic_time_ms();
        let deadline = start.saturating_add(i64::from(timeout_ms.max(1)));

        loop {
            let wait_ms = if start == 0 {
                timeout_ms.max(1)
            } else {
                let remaining = deadline.saturating_sub(monotonic_time_ms());
                if remaining <= 0 {
                    return Err(ETIMEDOUT);
                }
                remaining.min(i64::from(i32::MAX)) as i32
            };

            let (len, src) = sock.recv_with_timeout(&mut buf, wait_ms)?;
            if src.sq_port == QRTR_PORT_CTRL {
                continue;
            }
            if let Some((hdr, payload)) = qmi_codecs::decode_frame(&buf[..len]) {
                if hdr.ctrl_flags == QMI_CTRL_IND {
                    // Unsolicited indication arrived while awaiting a synchronous response;
                    // skip cleanly without counting against any fixed packet cap.
                    continue;
                }
                if hdr.ctrl_flags == QMI_CTRL_RESP
                    && hdr.msg_id == expected_msg_id
                    && hdr.txn_id == expected_txn
                {
                    return Ok(payload.to_vec());
                }
            }
        }
    }

    fn qmi_result_ok_or_no_effect(payload: &[u8]) -> bool {
        match qmi_codecs::parse_qmi_result(payload) {
            Some((res, err)) => res == QMI_RESULT_SUCCESS || err == 0x001A,
            None => true,
        }
    }

    /// Configures `rmnet_ipa0` (MTU 9216, UP, ethtool hardware offload features including
    /// `rx-gro-hw` when coalescing is negotiated, `RMNET_IOCTL_SET_LLP_IP` / `SET_EDF` /
    /// `SET_IDF` / `OPEN`) and pre-provisions reverse-tethering interfaces `r_rmnet_data0..3`
    /// (mux `18..=21`) with `IFLA_RMNET_FLAGS = 0xB400_0071`, `numtxqueues = 31`, and
    /// `RMNET_IOCTL_ADD_MUX_CHANNEL`.
    ///
    /// Must be called **after** `QMI_DPM_OPEN_PORT` and `WDA_SET_DATA_FORMAT` (matching
    /// `Nicm::NetDeviceManager::modemIS` -> `PhysicalDevice::configurePhysicalDevice`).
    fn configure_rmnet_ipa_hardware_blocking(negotiated: &WdaNegotiatedFormat, ll_enabled: bool) {
        let Some(parent_idx) = rmnet::iface_index("rmnet_ipa0") else {
            crate::ffi::log_rild("WDA bringup: rmnet_ipa0 not present; skipping IPA Netlink setup");
            return;
        };

        // Note: `/proc/sys/net/core/{rmem_max,wmem_max}` are already configured by `init`
        // in `yasvara_rild.rc`; writing them from `yasvara_rild` triggers SELinux AVC denials.

        let (rc_llp, rc_mru, rc_open) = net_ioctl::rmnet_pre_up_ioctl("rmnet_ipa0", RMNET_IPA0_MTU);
        crate::ffi::log_rild(&format!(
            "WDA bringup: rmnet_ipa0 pre-up ioctl (LLP_IP/MRU={}/OPEN) rc=({}, {}, {})",
            RMNET_IPA0_MTU, rc_llp, rc_mru, rc_open
        ));

        if let Ok(mut nl) = NetlinkRmnet::open() {
            let mut seq = nl.seq().wrapping_add(1);
            let up_msg = rmnet::build_rtm_setlink(parent_idx, true, RMNET_IPA0_MTU, seq);
            if let Err(e) = nl.send_msg(&up_msg) {
                crate::ffi::log_rild(&format!(
                    "WDA bringup: rmnet_ipa0 MTU={} UP failed err={}",
                    RMNET_IPA0_MTU, e
                ));
            }

            let (sg_support, supported_features) =
                net_ioctl::query_rmnet_capabilities("rmnet_ipa0");

            // Enable hardware offload features BEFORE SET_EDF_V2/SET_IDF_V2 so `rmnet_ipa.c`
            // sees `NETIF_F_GRO_HW` (coalescing pipe setup), UL/DL checksum offload, and full
            // ULSO TCP/UDP segmentation offload (`tx-tcp*-segmentation`, `tx-udp-segmentation`,
            // `tx-generic-segmentation`, matching stock `nicmd` `NetDevice::setHWFeatureFlags`).
            let _ = net_ioctl::set_ethtool_rx_checksum("rmnet_ipa0", true);
            let coal_en = negotiated.ul_agg == WDA_DATA_AGG_QMAP_V5
                && negotiated.dl_agg == WDA_DATA_AGG_QMAP_V5;
            let applied = if coal_en {
                net_ioctl::set_ethtool_features(
                    "rmnet_ipa0",
                    &[
                        "rx-checksum",
                        "tx-checksum-ipv4",
                        "tx-checksum-ipv6",
                        "tx-scatter-gather",
                        "tx-tcp-segmentation",
                        "tx-tcp6-segmentation",
                        "tx-udp-segmentation",
                        "tx-generic-segmentation",
                        "rx-gro-hw",
                    ],
                    true,
                )
            } else {
                net_ioctl::set_ethtool_features(
                    "rmnet_ipa0",
                    &[
                        "rx-checksum",
                        "tx-checksum-ipv4",
                        "tx-checksum-ipv6",
                        "tx-scatter-gather",
                        "tx-tcp-segmentation",
                        "tx-tcp6-segmentation",
                        "tx-udp-segmentation",
                        "tx-generic-segmentation",
                    ],
                    true,
                )
            };
            crate::ffi::log_rild(&format!(
                "WDA bringup: rmnet_ipa0 ethtool features applied={} coal={} sg={} feat=0x{:x}",
                applied, coal_en, sg_support, supported_features
            ));

            let soc_id = net_ioctl::read_soc_id();
            let soc_id_659 = soc_id == Some(659);
            let ulso_en = sg_support != 0;
            let (mut egress_v2, mut ingress_v2) =
                build_rmnet_v2_params(negotiated, ll_enabled, coal_en, ulso_en, soc_id_659);
            let (rc_e2, err_e2, rc_i2, err_i2) = net_ioctl::configure_rmnet_ioctl_v2(
                "rmnet_ipa0",
                &mut egress_v2,
                &mut ingress_v2,
            );
            let (ing_buf, ing_agg) = ingress_v2
                .first()
                .map(|p| (p.buff_size, p.agg_byte_limit))
                .unwrap_or((0, 0));
            // On SM8735 `rmnet_ipa.c:2322-2328`, re-issuing `SET_IDF_V2` after daemon restart
            // (without kernel IPA SSR) writes `pipe_setup_status = 2 (IPA_PIPE_SETUP_EXISTS)`
            // for every pipe and returns `-EPERM (1)` because `wan_rt_table_setup` is already
            // active. Treat that exact signature as healthy V2 state and skip broken V1 fallback.
            let idf_already_configured = rc_e2 == 0
                && rc_i2 != 0
                && err_i2 == 1
                && !ingress_v2.is_empty()
                && ingress_v2.iter().all(|p| p.pipe_setup_status == 2);
            let v2_ok = (rc_e2 == 0 && rc_i2 == 0) || idf_already_configured;
            crate::ffi::log_rild(&format!(
                "WDA bringup: rmnet_ipa0 SET_EDF_V2/IDF_V2 (eg_eps={} ing_eps={} buf={} agg_lim={} ll={} ulso={} soc={:?}) rc=({}, {}) errno=({}, {}) already_cfg={}",
                egress_v2.len(),
                ingress_v2.len(),
                ing_buf,
                ing_agg,
                ll_enabled,
                ulso_en,
                soc_id,
                rc_e2,
                rc_i2,
                err_e2,
                err_i2,
                idf_already_configured
            ));

            if !v2_ok {
                let egress_flags = RMNET_EGRESS_FORMAT_MAP
                    | RMNET_EGRESS_FORMAT_AGGREGATION
                    | RMNET_EGRESS_FORMAT_MUXING
                    | RMNET_EGRESS_FORMAT_CHECKSUM;
                let ingress_flags = RMNET_INGRESS_FORMAT_MAP
                    | RMNET_INGRESS_FORMAT_DEAGGREGATION
                    | RMNET_INGRESS_FORMAT_DEMUXING
                    | RMNET_INGRESS_FORMAT_CHECKSUM;
                let (rc_e, rc_i) = net_ioctl::configure_rmnet_ioctl_extended(
                    "rmnet_ipa0",
                    egress_flags,
                    ingress_flags,
                );
                crate::ffi::log_rild(&format!(
                    "WDA bringup: rmnet_ipa0 fallback V1 SET_EDF/IDF (0x{:x}/0x{:x}) rc=({}, {})",
                    egress_flags, ingress_flags, rc_e, rc_i
                ));
            }

            // Best-effort RPS pin for physical rmnet_ipa0 (CPU 1 = `02`, matching rmnet_shs DEF_PHY_CPU=1).
            rmnet::configure_rmnet_ipa0_rps();

            // Pre-provision reverse-tethering r_rmnet_data0..3 (mux 18..=21).
            for i in 0..REV_RMNET_IFACE_COUNT {
                let ifname = format!("r_rmnet_data{i}");
                let mux_id = REV_RMNET_MUX_ID_BASE + (i as u8);
                seq = seq.wrapping_add(1);
                let msg = build_rtm_newlink_rev_rmnet(
                    parent_idx,
                    &ifname,
                    mux_id,
                    REV_RMNET_FLAGS,
                    REV_RMNET_NUM_TX_QUEUES,
                    seq,
                );
                match nl.send_msg(&msg) {
                    Ok(_) | Err(EEXIST) => {
                        let _ = net_ioctl::add_rmnet_mux_channel("rmnet_ipa0", mux_id, &ifname);
                    }
                    Err(e) => {
                        crate::ffi::log_rild(&format!(
                            "WDA bringup: pre-provision {} (mux={}) non-fatal err={}",
                            ifname, mux_id, e
                        ));
                    }
                }
            }
        }
    }

    /// Runs the full SM8735 DPM + WDA + IPA hardware bring-up sequence (matching `nicmd`
    /// `NetDeviceManager::modemIS` exact ordering), serialized via [`WDA_INIT_STATE`] so
    /// concurrent `setupDataCall` RPCs (e.g. `internet` + `ims`) never double-open
    /// `QMI_DPM_OPEN_PORT` or drop each other's live DPM socket:
    /// a) `QMI_DPM_OPEN_PORT (0x0020)` on `QMI_SVC_DPM (0x2F)` with `rmnet_ipa0` default & LL
    ///    hardware IPA endpoints (kept open in [`DPM_CLIENT_SOCK`] until SSR).
    /// b) `WDA_SET_CAPABILITY (0x0030)` (`ep_id = {4, default_epid}`, `flow_control = 1`, `ssc_m3 = 1`).
    /// c) `WDA_SET_DATA_FORMAT (0x0020)` for default EP with response clamping and `9 -> 5` downgrade.
    /// d) `WDA_SET_DATA_FORMAT (0x0020)` for Low-Latency (LL) EP (non-fatal if unsupported).
    /// e) `WDA_SET_QMAP_SETTINGS (0x002B)` (`ep_id = {4, default_epid}`, `in_band_flow_control = 1`).
    /// f) `rmnet_ipa0` (MTU 9216, UP, ethtool `rx-checksum`/`tx-checksum`/`sg`/`rx-gro-hw`,
    ///    `RMNET_IOCTL_SET_LLP_IP` / `SET_EDF` / `SET_IDF` / `OPEN`) + `r_rmnet_data0..3`.
    fn ensure_wda_initialized_blocking(
        txn_counter: &mut u16,
    ) -> Result<(WdaNegotiatedFormat, u32, bool), i32> {
        let mut hw_guard = WDA_HW_STATE.lock();
        let cur_epoch = WDA_SSR_EPOCH.load(Ordering::Acquire);
        if let Some(ref cached) = *hw_guard {
            if cached.epoch == cur_epoch {
                return Ok((cached.negotiated, cached.default_epid, cached.ll_enabled));
            }
            // Stale pre-SSR state: drop old DPM socket before reopening fresh ports.
            *hw_guard = None;
        }

        // Step (a): Open modem IPA hardware data ports via QMI_DPM_OPEN_PORT (svc 0x2F, msg 0x0020)
        // before WDA_SET_DATA_FORMAT / WDS_BIND_MUX_DATA_PORT / IPA pipe setup.
        let mut dpm_ports: Vec<(u32, u32, u32, u32)> = Vec::new();
        let mut default_epid = WDA_IFACE_ID_RMNET_IPA0;
        let mut ll_epid: Option<u32> = None;
        let mut dpm_sock_opt: Option<QrtrSocket> = None;
        if let Some((epid, cons_pipe, prod_pipe)) = net_ioctl::get_rmnet_ep_info("rmnet_ipa0", false)
        {
            crate::ffi::log_rild(&format!(
                "rmnet_ipa0 default EP: epid={} cons={} prod={}",
                epid, cons_pipe, prod_pipe
            ));
            if epid != 0 {
                default_epid = epid;
            }
            dpm_ports.push((WDA_EP_TYPE_EMBEDDED, epid, cons_pipe, prod_pipe));
        } else {
            crate::ffi::log_rild("rmnet_ipa0 GET_EPID/GET_EP_PAIR failed");
        }
        if let Some((epid_ll, cons_ll, prod_ll)) = net_ioctl::get_rmnet_ep_info("rmnet_ipa0", true)
        {
            crate::ffi::log_rild(&format!(
                "rmnet_ipa0 LL EP: epid={} cons={} prod={}",
                epid_ll, cons_ll, prod_ll
            ));
            if epid_ll != 0 {
                ll_epid = Some(epid_ll);
                dpm_ports.push((WDA_EP_TYPE_EMBEDDED, epid_ll, cons_ll, prod_ll));
            }
        }
        if !dpm_ports.is_empty() {
            if let Ok(mut dpm_sock) = QrtrSocket::open() {
                if let Some(dpm_ep) =
                    Self::discover_service(&mut dpm_sock, QMI_SVC_DPM, QRTR_LOOKUP_TIMEOUT_MS)
                {
                    let txn_dpm = Self::alloc_txn_local(txn_counter);
                    let req_dpm = encode_dpm_open_port(txn_dpm, &dpm_ports);
                    match Self::send_qmi_and_wait(
                        &mut dpm_sock,
                        dpm_ep,
                        &req_dpm,
                        QMI_DPM_OPEN_PORT,
                        txn_dpm,
                        QMI_WAIT_TIMEOUT_MS,
                    ) {
                        Ok(resp) => {
                            crate::ffi::log_rild(&format!(
                                "QMI_DPM_OPEN_PORT (0x0020) ports={} res={:?}",
                                dpm_ports.len(),
                                qmi_codecs::parse_qmi_result(&resp)
                            ));
                        }
                        Err(e) => {
                            crate::ffi::log_rild(&format!(
                                "QMI_DPM_OPEN_PORT (0x0020) transport err={}",
                                e
                            ));
                        }
                    }
                    // Keep the DPM QRTR client open inside WDA_HW_STATE until SSR.
                    dpm_sock_opt = Some(dpm_sock);
                } else {
                    crate::ffi::log_rild("QMI_SVC_DPM (0x2F) service discovery timed out");
                }
            }
        }

        let mut sock = QrtrSocket::open()?;
        let Some(ep) = Self::discover_service(&mut sock, QMI_SVC_WDA, QRTR_LOOKUP_TIMEOUT_MS)
        else {
            return Err(ETIMEDOUT);
        };

        // Step (b): WDA_SET_CAPABILITY (0x0030) for default EP + optional LL EP
        let txn_cap = Self::alloc_txn_local(txn_counter);
        let req_cap = encode_wda_set_capability_ep(txn_cap, default_epid);
        match Self::send_qmi_and_wait(
            &mut sock,
            ep,
            &req_cap,
            QMI_WDA_SET_CAPABILITY,
            txn_cap,
            QMI_WAIT_TIMEOUT_MS,
        ) {
            Ok(resp) if !Self::qmi_result_ok_or_no_effect(&resp) => {
                crate::ffi::log_rild(&format!(
                    "WDA_SET_CAPABILITY (0x0030) non-fatal QMI res={:?}",
                    qmi_codecs::parse_qmi_result(&resp)
                ));
            }
            Err(e) => {
                crate::ffi::log_rild(&format!(
                    "WDA_SET_CAPABILITY (0x0030) non-fatal transport err={}",
                    e
                ));
            }
            Ok(_) => {}
        }
        if let Some(ep_ll) = ll_epid {
            let txn_cap_ll = Self::alloc_txn_local(txn_counter);
            let req_cap_ll = encode_wda_set_capability_ll(txn_cap_ll, ep_ll);
            let _ = Self::send_qmi_and_wait(
                &mut sock,
                ep,
                &req_cap_ll,
                QMI_WDA_SET_CAPABILITY,
                txn_cap_ll,
                QMI_WAIT_TIMEOUT_MS,
            );
        }

        // Step (c): WDA_SET_DATA_FORMAT (0x0020) for default EP (QMAP_V5 = 9, downgrade 9 -> 5 on mismatch)
        let requested_v5 = WdaNegotiatedFormat::default();
        let txn_fmt = Self::alloc_txn_local(txn_counter);
        let req_fmt = encode_wda_set_data_format_ex(
            txn_fmt,
            WDA_EP_TYPE_EMBEDDED,
            default_epid,
            WDA_DATA_AGG_QMAP_V5,
            WDA_DATA_AGG_QMAP_V5,
            WDA_DL_MAX_DATAGRAMS,
            WDA_DL_MAX_SIZE,
            WDA_UL_MAX_DATAGRAMS,
            WDA_UL_MAX_SIZE,
            Some([1u8, 0u8]),
        );
        let resp_fmt = Self::send_qmi_and_wait(
            &mut sock,
            ep,
            &req_fmt,
            QMI_WDA_SET_DATA_FORMAT,
            txn_fmt,
            QMI_WAIT_TIMEOUT_MS,
        )?;

        let resp_tlvs: Vec<String> = qmi_codecs::TlvIter::new(&resp_fmt)
            .map(|(t, v)| {
                if v.len() == 4 {
                    let n = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
                    format!("0x{:02x}={}", t, n)
                } else {
                    format!("0x{:02x}[len={}]", t, v.len())
                }
            })
            .collect();
        crate::ffi::log_rild(&format!("WDA_SET_DATA_FORMAT resp TLVs: {}", resp_tlvs.join(" ")));

        let negotiated = match decode_wda_set_data_format_resp(&resp_fmt, &requested_v5) {
            Ok(neg)
                if neg.ul_agg == WDA_DATA_AGG_QMAP_V5 && neg.dl_agg == WDA_DATA_AGG_QMAP_V5 =>
            {
                neg
            }
            other => {
                crate::ffi::log_rild(&format!(
                    "WDA_SET_DATA_FORMAT QMAP_V5 (9) mismatch/err ({:?}); retrying QMAP_V5 without coalescing",
                    other
                ));
                let txn_nc = Self::alloc_txn_local(txn_counter);
                let req_nc = encode_wda_set_data_format_ex(
                    txn_nc,
                    WDA_EP_TYPE_EMBEDDED,
                    default_epid,
                    WDA_DATA_AGG_QMAP_V5,
                    WDA_DATA_AGG_QMAP_V5,
                    WDA_DL_MAX_DATAGRAMS,
                    WDA_DL_MAX_SIZE,
                    WDA_UL_MAX_DATAGRAMS,
                    WDA_UL_MAX_SIZE,
                    None,
                );
                let resp_nc = Self::send_qmi_and_wait(
                    &mut sock,
                    ep,
                    &req_nc,
                    QMI_WDA_SET_DATA_FORMAT,
                    txn_nc,
                    QMI_WAIT_TIMEOUT_MS,
                )?;
                match decode_wda_set_data_format_resp(&resp_nc, &requested_v5) {
                    Ok(neg) => neg,
                    Err(err_nc) => {
                        crate::ffi::log_rild(&format!(
                            "WDA_SET_DATA_FORMAT QMAP_V5 (no-coal) err={}; downgrading to agg=5",
                            err_nc
                        ));
                        let requested_v1 = WdaNegotiatedFormat {
                            ul_agg: WDA_DATA_AGG_QMAP_V1,
                            dl_agg: WDA_DATA_AGG_QMAP_V1,
                            ..requested_v5
                        };
                        let txn_fb = Self::alloc_txn_local(txn_counter);
                        let req_fb = encode_wda_set_data_format_ex(
                            txn_fb,
                            WDA_EP_TYPE_EMBEDDED,
                            default_epid,
                            WDA_DATA_AGG_QMAP_V1,
                            WDA_DATA_AGG_QMAP_V1,
                            WDA_DL_MAX_DATAGRAMS,
                            WDA_DL_MAX_SIZE,
                            WDA_UL_MAX_DATAGRAMS,
                            WDA_UL_MAX_SIZE,
                            None,
                        );
                        let resp_fb = Self::send_qmi_and_wait(
                            &mut sock,
                            ep,
                            &req_fb,
                            QMI_WDA_SET_DATA_FORMAT,
                            txn_fb,
                            QMI_WAIT_TIMEOUT_MS,
                        )?;
                        decode_wda_set_data_format_resp(&resp_fb, &requested_v1).map_err(|e| {
                            crate::ffi::log_rild(&format!(
                                "WDA_SET_DATA_FORMAT agg=5 failed err={}",
                                e
                            ));
                            5
                        })?
                    }
                }
            }
        };

        // Step (d): WDA_SET_DATA_FORMAT (0x0020) for Low-Latency (LL) EP (non-fatal)
        let mut ll_enabled = false;
        let ll_target = ll_epid.unwrap_or(WDA_IFACE_ID_RMNET_IPA_LL);
        let txn_ll = Self::alloc_txn_local(txn_counter);
        let req_ll = encode_wda_set_data_format_ll_ep(txn_ll, ll_target);
        if let Ok(resp_ll) = Self::send_qmi_and_wait(
            &mut sock,
            ep,
            &req_ll,
            QMI_WDA_SET_DATA_FORMAT,
            txn_ll,
            QMI_WAIT_TIMEOUT_MS,
        ) {
            if Self::qmi_result_ok_or_no_effect(&resp_ll) {
                ll_enabled = ll_epid.is_some();
            } else {
                crate::ffi::log_rild("WDA_SET_DATA_FORMAT LL EP unsupported (non-fatal)");
            }
        }

        // Step (e): WDA_SET_QMAP_SETTINGS (0x002B) (in_band_flow_control = 1)
        let txn_qmap = Self::alloc_txn_local(txn_counter);
        let req_qmap = encode_wda_set_qmap_settings_ep(txn_qmap, default_epid);
        match Self::send_qmi_and_wait(
            &mut sock,
            ep,
            &req_qmap,
            QMI_WDA_SET_QMAP_SETTINGS,
            txn_qmap,
            QMI_WAIT_TIMEOUT_MS,
        ) {
            Ok(resp) if !Self::qmi_result_ok_or_no_effect(&resp) => {
                crate::ffi::log_rild("WDA_SET_QMAP_SETTINGS (0x002B) returned non-fatal error");
            }
            Err(e) => {
                crate::ffi::log_rild(&format!(
                    "WDA_SET_QMAP_SETTINGS (0x002B) non-fatal transport err={}",
                    e
                ));
            }
            Ok(_) => {}
        }

        // Step (f): Configure rmnet_ipa0 (ethtool offload + SET_EDF/SET_IDF + OPEN) and
        // pre-provision reverse-tethering r_rmnet_data0..3 AFTER DPM + WDA negotiation.
        crate::ffi::log_rild(&format!(
            "WDA negotiated: epid={} ul_agg={} dl_agg={} dl_max_sz={} dl_max_pkts={} ul_max_sz={} ul_max_pkts={}",
            default_epid,
            negotiated.ul_agg,
            negotiated.dl_agg,
            negotiated.dl_max_size,
            negotiated.dl_max_pkts,
            negotiated.ul_max_size,
            negotiated.ul_max_pkts
        ));
        Self::configure_rmnet_ipa_hardware_blocking(&negotiated, ll_enabled);

        // If SSR fired while WDA/DPM bring-up ran, discard the stale socket rather than
        // caching it for post-SSR callers.
        if WDA_SSR_EPOCH.load(Ordering::Acquire) != cur_epoch {
            drop(dpm_sock_opt);
            return Err(ETIMEDOUT);
        }

        *hw_guard = Some(WdaHardwareState {
            epoch: cur_epoch,
            negotiated,
            default_epid,
            ll_enabled,
            _dpm_sock: dpm_sock_opt,
        });
        Ok((negotiated, default_epid, ll_enabled))
    }

    /// Ensures SM8735 WDA + IPA hardware bring-up has completed (once at boot and again after SSR).
    pub fn ensure_wda_initialized(&mut self) -> Result<(), i32> {
        if self.wda_initialized {
            return Ok(());
        }
        let mut txn_c = self.alloc_qmi_txn();
        let (negotiated, epid, ll_en) = Self::ensure_wda_initialized_blocking(&mut txn_c)?;
        self.next_qmi_txn = txn_c;
        self.wda_negotiated = Some(negotiated);
        self.default_epid = epid;
        self.ll_enabled = ll_en;
        self.wda_initialized = true;
        Ok(())
    }

    /// Initializes `QMI_WDA_SET_DATA_FORMAT` and full SM8735 WDA/IPA bring-up
    /// (backward-compatible alias for [`Self::ensure_wda_initialized`]).
    pub fn init_wda_data_format(&mut self) -> Result<(), i32> {
        self.ensure_wda_initialized()
    }

    fn delete_ephemeral_profile_blocking(
        txn_counter: &mut u16,
        sock: &mut QrtrSocket,
        wds_ep: QrtrEndpoint,
        profile_idx: u8,
    ) {
        let txn = Self::alloc_txn_local(txn_counter);
        let req = encode_wds_delete_profile(txn, profile_idx);
        let _ = Self::send_qmi_and_wait(
            sock,
            wds_ep,
            &req,
            QMI_WDS_DELETE_PROFILE,
            txn,
            QMI_WAIT_TIMEOUT_MS,
        );
    }

    /// Resolves a 3GPP WDS profile index without ever overwriting NV Profile #1 or
    /// passing Android `DataProfileInfo.profileId` (`0..4`) as QMI `TLV 0x31`.
    fn resolve_wds_profile_blocking(
        txn_counter: &mut u16,
        sock: &mut QrtrSocket,
        wds_ep: QrtrEndpoint,
        slot: usize,
        params: &DataCallParams<'_>,
        apn_override: Option<&str>,
    ) -> ResolvedProfile {
        let eff_apn = apn_override.unwrap_or(params.apn);

        // Bind subscription on the lookup socket before querying/creating profiles (1=PRIMARY, 2=SECONDARY).
        let t_sub = Self::alloc_txn_local(txn_counter);
        let req_sub = qmi_codecs::encode_wds_bind_subscription(t_sub, (slot as u32) + 1);
        let _ = Self::send_qmi_and_wait(
            sock,
            wds_ep,
            &req_sub,
            qmi_codecs::QMI_WDS_BIND_SUBSCRIPTION,
            t_sub,
            QMI_WAIT_TIMEOUT_MS,
        );

        // 1. Explicit OEM profile ID >= 1000 (never Android 0..4).
        if apn_override.is_none() {
            if let Some(oem_idx) = resolve_oem_profile_index(params.profile_id) {
                return ResolvedProfile {
                    profile_index: Some(oem_idx),
                    ephemeral_profile_idx: None,
                    dial_apn: String::from(eff_apn),
                };
            }
        }

        // 2. Empty APN: read-only WDS_GET_DEFAULT_PROFILE_NUM (0x0049), fallback index 1.
        if eff_apn.is_empty() {
            let t_def = Self::alloc_txn_local(txn_counter);
            let req_def = encode_wds_get_default_profile_num(t_def);
            let default_idx = Self::send_qmi_and_wait(
                sock,
                wds_ep,
                &req_def,
                QMI_WDS_GET_DEFAULT_PROFILE_NUM,
                t_def,
                QMI_WAIT_TIMEOUT_MS,
            )
            .ok()
            .and_then(|p| decode_wds_default_profile_num(&p))
            .unwrap_or(1);

            return ResolvedProfile {
                profile_index: Some(default_idx),
                ephemeral_profile_idx: None,
                dial_apn: String::new(),
            };
        }

        // 3. Non-empty APN: search existing 3GPP profiles via 0x002A + 0x002B.
        let t_list = Self::alloc_txn_local(txn_counter);
        let req_list = encode_wds_get_profile_list(t_list);
        if let Ok(list_resp) = Self::send_qmi_and_wait(
            sock,
            wds_ep,
            &req_list,
            QMI_WDS_GET_PROFILE_LIST,
            t_list,
            QMI_WAIT_TIMEOUT_MS,
        ) {
            for idx in decode_wds_profile_list(&list_resp) {
                let t_get = Self::alloc_txn_local(txn_counter);
                let req_get = encode_wds_get_profile_settings(t_get, idx);
                if let Ok(settings_resp) = Self::send_qmi_and_wait(
                    sock,
                    wds_ep,
                    &req_get,
                    QMI_WDS_GET_PROFILE_SETTINGS,
                    t_get,
                    QMI_WAIT_TIMEOUT_MS,
                ) {
                    if let Some((prof_apn, _pdp)) = decode_wds_profile_apn(&settings_resp) {
                        if prof_apn.eq_ignore_ascii_case(eff_apn) {
                            return ResolvedProfile {
                                profile_index: Some(idx),
                                ephemeral_profile_idx: None,
                                dial_apn: String::from(eff_apn),
                            };
                        }
                    }
                }
            }
        }

        // 4. No existing match: create ephemeral 3GPP profile (TLV 0x8F = 0) so NV Profile #1 is untouched.
        let pdp_type: u8 = match params.protocol {
            0 => 0,
            1 => 2,
            _ => 3,
        };
        let auth_pref = if params.auth_type > 0 && params.auth_type <= 3 {
            Some(params.auth_type as u8)
        } else {
            None
        };
        let t_create = Self::alloc_txn_local(txn_counter);
        let req_create = encode_wds_create_ephemeral_profile(
            t_create,
            eff_apn,
            pdp_type,
            auth_pref,
            params.user,
            params.password,
        );
        if let Ok(resp) = Self::send_qmi_and_wait(
            sock,
            wds_ep,
            &req_create,
            QMI_WDS_CREATE_PROFILE,
            t_create,
            QMI_WAIT_TIMEOUT_MS,
        ) {
            if Self::qmi_result_ok_or_no_effect(&resp) {
                if let Some(v) = qmi_codecs::find_tlv(&resp, 0x01) {
                    if v.len() >= 2 && v[1] > 0 {
                        let eph_idx = v[1];
                        return ResolvedProfile {
                            profile_index: Some(eph_idx),
                            ephemeral_profile_idx: Some(eph_idx),
                            dial_apn: String::from(eff_apn),
                        };
                    }
                }
            }
        }

        ResolvedProfile {
            profile_index: None,
            ephemeral_profile_idx: None,
            dial_apn: String::from(eff_apn),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_wds_family_blocking(
        txn_counter: &mut u16,
        sock: &mut QrtrSocket,
        wds_ep: QrtrEndpoint,
        slot: usize,
        default_epid: u32,
        mux_id: u8,
        report_dormancy: bool,
        params: &DataCallParams<'_>,
        resolved: &ResolvedProfile,
        ipv6: bool,
    ) -> Result<(u32, WdsRuntimeSettings), i32> {
        // 1. 0x00A2 BIND_MUX_DATA_PORT (ep_type=4 EMBEDDED, iface_id=default_epid, mux_id=1..8)
        // Must run before BIND_SUBSCRIPTION on a clean WDS client socket.
        let txn_mux = Self::alloc_txn_local(txn_counter);
        let req_mux = qmi_codecs::encode_wds_bind_mux_port(
            txn_mux,
            WDA_EP_TYPE_EMBEDDED,
            default_epid,
            mux_id,
        );
        let resp_mux = Self::send_qmi_and_wait(
            sock,
            wds_ep,
            &req_mux,
            qmi_codecs::QMI_WDS_BIND_MUX_DATA_PORT,
            txn_mux,
            QMI_WAIT_TIMEOUT_MS,
        )
        .map_err(|e| {
            crate::ffi::log_rild(&format!("WDS_BIND_MUX_DATA_PORT transport err={}", e));
            DATA_CALL_FAIL_ERROR_UNSPECIFIED
        })?;
        if !Self::qmi_result_ok_or_no_effect(&resp_mux) {
            crate::ffi::log_rild(&format!(
                "WDS_BIND_MUX_DATA_PORT failed slot={} mux={} res={:?}",
                slot,
                mux_id,
                qmi_codecs::parse_qmi_result(&resp_mux)
            ));
            return Err(DATA_CALL_FAIL_ERROR_UNSPECIFIED);
        }

        // 2. 0x00AF BIND_SUBSCRIPTION (1=PRIMARY, 2=SECONDARY)
        let txn_sub = Self::alloc_txn_local(txn_counter);
        let req_sub = qmi_codecs::encode_wds_bind_subscription(txn_sub, (slot as u32) + 1);
        let resp_sub = Self::send_qmi_and_wait(
            sock,
            wds_ep,
            &req_sub,
            qmi_codecs::QMI_WDS_BIND_SUBSCRIPTION,
            txn_sub,
            QMI_WAIT_TIMEOUT_MS,
        )
        .map_err(|e| {
            crate::ffi::log_rild(&format!("WDS_BIND_SUBSCRIPTION transport err={}", e));
            DATA_CALL_FAIL_ERROR_UNSPECIFIED
        })?;
        if !Self::qmi_result_ok_or_no_effect(&resp_sub) {
            crate::ffi::log_rild(&format!(
                "WDS_BIND_SUBSCRIPTION failed slot={} res={:?}",
                slot,
                qmi_codecs::parse_qmi_result(&resp_sub)
            ));
            return Err(DATA_CALL_FAIL_ERROR_UNSPECIFIED);
        }

        // 3. 0x004D SET_CLIENT_IP_FAMILY_PREF (0x04 / 0x06)
        let txn_fam = Self::alloc_txn_local(txn_counter);
        let req_fam = qmi_codecs::encode_wds_set_ip_family(txn_fam, ipv6);
        let resp_fam = Self::send_qmi_and_wait(
            sock,
            wds_ep,
            &req_fam,
            qmi_codecs::QMI_WDS_SET_CLIENT_IP_FAMILY,
            txn_fam,
            QMI_WAIT_TIMEOUT_MS,
        )
        .map_err(|e| {
            crate::ffi::log_rild(&format!("WDS_SET_CLIENT_IP_FAMILY transport err={}", e));
            DATA_CALL_FAIL_ERROR_UNSPECIFIED
        })?;
        if !Self::qmi_result_ok_or_no_effect(&resp_fam) {
            crate::ffi::log_rild(&format!(
                "WDS_SET_CLIENT_IP_FAMILY failed slot={} v6={} res={:?}",
                slot,
                ipv6,
                qmi_codecs::parse_qmi_result(&resp_fam)
            ));
            return Err(DATA_CALL_FAIL_ERROR_UNSPECIFIED);
        }

        // 4. 0x0003 WDS_INDICATION_REGISTER (TLV 0x12=1, 0x15=1, 0x38=1)
        let txn_ind = Self::alloc_txn_local(txn_counter);
        let req_ind = encode_wds_indication_register(txn_ind);
        if let Ok(resp_ind) = Self::send_qmi_and_wait(
            sock,
            wds_ep,
            &req_ind,
            QMI_WDS_INDICATION_REGISTER,
            txn_ind,
            QMI_WAIT_TIMEOUT_MS,
        ) {
            if !Self::qmi_result_ok_or_no_effect(&resp_ind) {
                crate::ffi::log_rild("WDS_INDICATION_REGISTER (0x0003) returned non-fatal error");
            }
        }

        // 4b. 0x0001 WDS_SET_EVENT_REPORT (TLV 0x13 = report_dormancy_status) matching
        // stock WDSCallModemEndPoint::updateLinkStateChangeReport (0x2369dc).
        let txn_evt = Self::alloc_txn_local(txn_counter);
        let req_evt = qmi_codecs::encode_wds_set_event_report(txn_evt, report_dormancy);
        let _ = Self::send_qmi_and_wait(
            sock,
            wds_ep,
            &req_evt,
            QMI_WDS_SET_EVENT_REPORT,
            txn_evt,
            QMI_WAIT_TIMEOUT_MS,
        );

        // 5. 0x0020 START_NETWORK_INTERFACE (12s timeout)
        let ip_fam = if ipv6 {
            WDS_IP_FAMILY_V6
        } else {
            WDS_IP_FAMILY_V4
        };
        let auth_pref = if params.auth_type > 0 && params.auth_type <= 3 {
            Some(params.auth_type as u8)
        } else {
            None
        };
        let txn_start = Self::alloc_txn_local(txn_counter);
        let req_start = encode_wds_start_network_iface_checked(
            txn_start,
            &resolved.dial_apn,
            auth_pref,
            params.user,
            params.password,
            ip_fam,
            resolved.profile_index,
        );
        let start_payload = Self::send_qmi_and_wait(
            sock,
            wds_ep,
            &req_start,
            qmi_codecs::QMI_WDS_START_NETWORK_INTERFACE,
            txn_start,
            QMI_START_WAIT_TIMEOUT_MS,
        )
        .map_err(|_| DATA_CALL_FAIL_ERROR_UNSPECIFIED)?;

        let pkt_handle = match qmi_codecs::decode_wds_start_resp(&start_payload) {
            Ok(h) => h,
            Err(qmi_err) => {
                let cer = qmi_codecs::find_tlv(&start_payload, 0x10)
                    .and_then(|v| (v.len() >= 2).then(|| u16::from_le_bytes([v[0], v[1]])));
                let vcer = qmi_codecs::find_tlv(&start_payload, 0x11).and_then(|v| {
                    (v.len() >= 4).then(|| {
                        (
                            u16::from_le_bytes([v[0], v[1]]),
                            u16::from_le_bytes([v[2], v[3]]),
                        )
                    })
                });
                let fail_cause = extract_wds_fail_cause(&start_payload);
                crate::ffi::log_rild(&format!(
                    "WDS_START_NETWORK_INTERFACE failed slot={} apn='{}' fam={} qmi_err=0x{:04X} cer={:?} verbose_cer={:?} fail_cause={}",
                    slot,
                    resolved.dial_apn,
                    if ipv6 { "v6" } else { "v4" },
                    qmi_err,
                    cer,
                    vcer,
                    fail_cause,
                ));
                return Err(fail_cause);
            }
        };

        // 6. 0x002D GET_RUNTIME_SETTINGS — must succeed and provide a valid address for this family.
        let txn_rt = Self::alloc_txn_local(txn_counter);
        let req_rt = qmi_codecs::encode_wds_get_runtime_settings(txn_rt);
        let rt_payload = match Self::send_qmi_and_wait(
            sock,
            wds_ep,
            &req_rt,
            QMI_WDS_GET_RUNTIME_SETTINGS,
            txn_rt,
            QMI_WAIT_TIMEOUT_MS,
        ) {
            Ok(p) => p,
            Err(e) => {
                crate::ffi::log_rild(&format!(
                    "WDS_GET_RUNTIME_SETTINGS failed slot={} fam={} err={}; stopping handle=0x{:x}",
                    slot,
                    if ipv6 { "v6" } else { "v4" },
                    e,
                    pkt_handle
                ));
                let txn_stop = Self::alloc_txn_local(txn_counter);
                let req_stop = qmi_codecs::encode_wds_stop_network_iface(txn_stop, pkt_handle);
                let _ = Self::send_qmi_and_wait(
                    sock,
                    wds_ep,
                    &req_stop,
                    QMI_WDS_STOP_NETWORK_INTERFACE,
                    txn_stop,
                    QMI_WAIT_TIMEOUT_MS,
                );
                return Err(DATA_CALL_FAIL_ERROR_UNSPECIFIED);
            }
        };

        if let Some((res, err)) = qmi_codecs::parse_qmi_result(&rt_payload) {
            if res != QMI_RESULT_SUCCESS {
                crate::ffi::log_rild(&format!(
                    "WDS_GET_RUNTIME_SETTINGS QMI error=0x{:04X}; stopping handle=0x{:x}",
                    err, pkt_handle
                ));
                let txn_stop = Self::alloc_txn_local(txn_counter);
                let req_stop = qmi_codecs::encode_wds_stop_network_iface(txn_stop, pkt_handle);
                let _ = Self::send_qmi_and_wait(
                    sock,
                    wds_ep,
                    &req_stop,
                    QMI_WDS_STOP_NETWORK_INTERFACE,
                    txn_stop,
                    QMI_WAIT_TIMEOUT_MS,
                );
                return Err(DATA_CALL_FAIL_ERROR_UNSPECIFIED);
            }
        }

        let rt_settings = decode_wds_runtime_settings(&rt_payload);
        let has_addr = if ipv6 {
            rt_settings.ipv6_addr.is_some()
        } else {
            rt_settings.ipv4_addr.is_some()
        };
        if !has_addr {
            crate::ffi::log_rild(&format!(
                "WDS_GET_RUNTIME_SETTINGS returned no {} address; stopping handle=0x{:x}",
                if ipv6 { "IPv6" } else { "IPv4" },
                pkt_handle
            ));
            let txn_stop = Self::alloc_txn_local(txn_counter);
            let req_stop = qmi_codecs::encode_wds_stop_network_iface(txn_stop, pkt_handle);
            let _ = Self::send_qmi_and_wait(
                sock,
                wds_ep,
                &req_stop,
                QMI_WDS_STOP_NETWORK_INTERFACE,
                txn_stop,
                QMI_WAIT_TIMEOUT_MS,
            );
            return Err(DATA_CALL_FAIL_ERROR_UNSPECIFIED);
        }

        Ok((pkt_handle, rt_settings))
    }

    /// Configures initial attach APN profile on `slot` without ever overwriting NV Profile #1.
    /// Searches existing 3GPP profiles (or creates a new profile if absent) and updates
    /// `QMI_WDS_SET_LTE_ATTACH_PDN_LIST` (`0x0093`). Designed to run outside the global `RUNTIME` lock.
    pub fn set_initial_attach_apn_blocking(
        slot: usize,
        apn: &str,
        protocol: i32,
        auth_type: i32,
        user: &str,
        password: &str,
        profile_id: i32,
    ) -> bool {
        if slot >= MAX_SIM_SLOTS {
            return false;
        }
        let Ok(mut sock) = QrtrSocket::open() else {
            return true; // Offline / test mode
        };
        let Some(wds_ep) = Self::discover_service(&mut sock, QMI_SVC_WDS, QRTR_LOOKUP_TIMEOUT_MS)
        else {
            return true;
        };
        let mut txn_c = 1u16;

        let params = DataCallParams {
            apn,
            protocol,
            auth_type,
            user,
            password,
            profile_id,
            mtu_v4: 0,
            mtu_v6: 0,
        };
        let resolved = Self::resolve_wds_profile_blocking(
            &mut txn_c,
            &mut sock,
            wds_ep,
            slot,
            &params,
            None,
        );
        let Some(target_idx) = resolved.profile_index else {
            return false;
        };

        // Preserve existing attach PDNs (e.g. carrier IMS PDN) when updating the
        // initial attach list so dual-PDN carriers like Telkomsel do not lose IMS.
        let t_get = Self::alloc_txn_local(&mut txn_c);
        let req_get = qmi_codecs::encode_wds_get_lte_attach_pdn_list(t_get);
        let existing = Self::send_qmi_and_wait(
            &mut sock,
            wds_ep,
            &req_get,
            qmi_codecs::QMI_WDS_GET_LTE_ATTACH_PDN_LIST,
            t_get,
            QMI_WAIT_TIMEOUT_MS,
        )
        .map(|p| qmi_codecs::decode_wds_get_lte_attach_pdn_list(&p))
        .unwrap_or_default();

        let target_u16 = u16::from(target_idx);
        let mut attach_list = Vec::with_capacity(existing.len().saturating_add(1));
        attach_list.push(target_u16);
        for id in existing {
            if id != target_u16 && id != 0 {
                attach_list.push(id);
            }
        }

        let t_attach = Self::alloc_txn_local(&mut txn_c);
        let req_attach =
            qmi_codecs::encode_wds_set_lte_attach_pdn_list(t_attach, &attach_list);
        Self::send_qmi_and_wait(
            &mut sock,
            wds_ep,
            &req_attach,
            qmi_codecs::QMI_WDS_SET_LTE_ATTACH_PDN_LIST,
            t_attach,
            QMI_WAIT_TIMEOUT_MS,
        )
        .map(|p| Self::qmi_result_ok_or_no_effect(&p))
        .unwrap_or(false)
    }

    /// Switches the Default Data Subscription (DDS) to `target_slot` (`0` or `1`) via
    /// `QMI_SVC_DSD (0x2A)`: `DSD_BIND_SUBSCRIPTION (0x0027)` + `DSD_SWITCH_DDS (0x004E)`
    /// (`TLV 0x01 = target_slot + 1`, `TLV 0x10 = 0`), serialized via [`DDS_LOCK`].
    pub fn switch_dds(&mut self, target_slot: u8) -> Result<(), i32> {
        if usize::from(target_slot) >= MAX_SIM_SLOTS {
            return Err(EINVAL);
        }
        let _dds_guard = DDS_LOCK.lock();
        let mut sock = QrtrSocket::open()?;
        let Some(dsd_ep) = Self::discover_service(&mut sock, QMI_SVC_DSD, QRTR_LOOKUP_TIMEOUT_MS)
        else {
            return Err(ETIMEDOUT);
        };

        let subs_id = u32::from(target_slot) + 1;

        let txn_bind = self.alloc_qmi_txn();
        let req_bind = encode_dsd_bind_subscription(txn_bind, subs_id);
        let resp_bind = Self::send_qmi_and_wait(
            &mut sock,
            dsd_ep,
            &req_bind,
            QMI_DSD_BIND_SUBSCRIPTION,
            txn_bind,
            QMI_WAIT_TIMEOUT_MS,
        )?;
        if !Self::qmi_result_ok_or_no_effect(&resp_bind) {
            return Err(5);
        }

        let txn_sw = self.alloc_qmi_txn();
        let req_sw = encode_dsd_switch_dds(txn_sw, subs_id, 0);
        let resp_sw = Self::send_qmi_and_wait(
            &mut sock,
            dsd_ep,
            &req_sw,
            QMI_DSD_SWITCH_DDS,
            txn_sw,
            QMI_WAIT_TIMEOUT_MS,
        )?;
        if !Self::qmi_result_ok_or_no_effect(&resp_sw) {
            return Err(5);
        }

        Ok(())
    }

    /// Notifies modem QMI DSD of user mobile-data (`TLV 0x10`) and/or data-roaming
    /// (`TLV 0x11`) switch changes via `QMI_DSD_NOTIFY_DATA_SETTINGS` (`0x0034`),
    /// matching stock `DSDModemEndPoint::setIsDataEnabled`/`setIsDataRoamingEnabled`.
    /// Executes completely outside `RUNTIME.lock()`, serialized via [`DDS_LOCK`], using
    /// the already-discovered `dsd_ep` (zero redundant 500ms QRTR lookup stall).
    pub fn notify_dsd_data_settings_blocking(
        slot: usize,
        dsd_ep: QrtrEndpoint,
        data_enabled: Option<bool>,
        roaming_enabled: Option<bool>,
    ) -> Result<(), i32> {
        if slot >= MAX_SIM_SLOTS {
            return Err(EINVAL);
        }
        let _dds_guard = DDS_LOCK.lock();
        let mut sock = QrtrSocket::open()?;

        let subs_id = (slot as u32) + 1;
        let req_bind = encode_dsd_bind_subscription(1, subs_id);
        let resp_bind = Self::send_qmi_and_wait(
            &mut sock,
            dsd_ep,
            &req_bind,
            QMI_DSD_BIND_SUBSCRIPTION,
            1,
            QMI_WAIT_TIMEOUT_MS,
        )?;
        if !Self::qmi_result_ok_or_no_effect(&resp_bind) {
            return Err(5);
        }

        let req_notify =
            qmi_codecs::encode_dsd_notify_data_settings(2, data_enabled, roaming_enabled);
        let resp_notify = Self::send_qmi_and_wait(
            &mut sock,
            dsd_ep,
            &req_notify,
            QMI_DSD_NOTIFY_DATA_SETTINGS,
            2,
            QMI_WAIT_TIMEOUT_MS,
        )?;
        if !Self::qmi_result_ok_or_no_effect(&resp_notify) {
            return Err(5);
        }
        Ok(())
    }

    /// Allocates the lowest available 3GPP TS 24.501 PDU Session ID (`1..=15`) for `slot`.
    /// Returns `Ok(id)` or `Err(-16)` (`NO_RESOURCES`) when all 15 IDs are in use.
    pub fn allocate_pdu_session_id(&mut self, slot: usize) -> Result<i32, i32> {
        if slot >= MAX_SIM_SLOTS {
            return Err(-EINVAL);
        }
        let mask = &mut self.pdu_session_mask[slot];
        for id in 1u16..=15 {
            let bit = 1u16 << id;
            if (*mask & bit) == 0 {
                *mask |= bit;
                return Ok(i32::from(id));
            }
        }
        Err(-16) // RadioError::NO_RESOURCES
    }

    /// Releases a previously allocated PDU Session ID (`1..=15`) on `slot`.
    pub fn release_pdu_session_id(&mut self, slot: usize, id: i32) -> Result<(), i32> {
        if slot >= MAX_SIM_SLOTS || !(1..=15).contains(&id) {
            return Err(-EINVAL);
        }
        let bit = 1u16 << (id as u16);
        let mask = &mut self.pdu_session_mask[slot];
        if (*mask & bit) == 0 {
            return Err(-EINVAL);
        }
        *mask &= !bit;
        Ok(())
    }

    /// Records the requested `DataThrottlingAction` (`0..=3`) and duration (ms) for `slot`.
    pub fn set_data_throttling(
        &mut self,
        slot: usize,
        action: i32,
        duration_ms: i64,
    ) -> Result<(), i32> {
        if slot >= MAX_SIM_SLOTS || !(0..=3).contains(&action) || duration_ms < 0 {
            return Err(-EINVAL);
        }
        self.data_throttling_action[slot] = action;
        self.data_throttling_duration_ms[slot] = if action == 0 { 0 } else { duration_ms };
        Ok(())
    }

    /// Looks up `(apn, wds_ep)` for an active data call `(slot, cid)` if present.
    pub fn find_active_call_for_keepalive(
        &self,
        slot: usize,
        cid: i32,
    ) -> Option<(String, Option<QrtrEndpoint>)> {
        if slot >= MAX_SIM_SLOTS || cid < 0 || (cid as usize) >= MAX_DATA_CALLS {
            return None;
        }
        let entry = self.data_calls[cid as usize].as_ref()?;
        if entry.slot != slot || entry.record.active == 0 {
            return None;
        }
        Some((entry.apn.clone(), entry.wds_ep))
    }

    /// Registers a keepalive session and returns its unique session handle (`>= 1`).
    pub fn register_keepalive(
        &mut self,
        slot: usize,
        cid: i32,
        modem_handle: u32,
    ) -> Result<i32, i32> {
        if slot >= MAX_SIM_SLOTS {
            return Err(-EINVAL);
        }
        let free_idx = self
            .keepalives
            .iter()
            .position(|k| k.is_none())
            .ok_or(-16)?; // NO_RESOURCES
        let handle = self.next_ka_handle;
        self.next_ka_handle = self.next_ka_handle.wrapping_add(1);
        if self.next_ka_handle <= 0 {
            self.next_ka_handle = 1;
        }
        self.keepalives[free_idx] = Some(KeepaliveEntry {
            slot,
            handle,
            modem_handle,
            cid,
        });
        Ok(handle)
    }

    /// Removes a keepalive session by `(slot, handle)` and returns its `modem_handle` (if any).
    pub fn unregister_keepalive(&mut self, slot: usize, handle: i32) -> Result<u32, i32> {
        if slot >= MAX_SIM_SLOTS || handle <= 0 {
            return Err(-EINVAL);
        }
        for slot_entry in &mut self.keepalives {
            if let Some(ka) = *slot_entry {
                if ka.slot == slot && ka.handle == handle {
                    *slot_entry = None;
                    return Ok(ka.modem_handle);
                }
            }
        }
        Err(-EINVAL)
    }

    /// Sends `QMI_WDS_MODEM_ASSISTED_KA_START` (`0x00C3`) outside `RUNTIME.lock()`.
    /// Returns `Some(modem_handle)` if the modem accepted hardware-offloaded keepalive.
    #[allow(clippy::too_many_arguments)]
    pub fn start_modem_keepalive_blocking(
        slot: usize,
        wds_ep: QrtrEndpoint,
        apn: &str,
        ka_type: i32,
        src_addr: &[u8],
        src_port: i32,
        dst_addr: &[u8],
        dst_port: i32,
        interval_ms: i32,
    ) -> Option<u32> {
        if slot >= MAX_SIM_SLOTS || interval_ms <= 0 {
            return None;
        }
        let mut sock = QrtrSocket::open().ok()?;
        let subs_id = (slot as u32) + 1;
        let req_bind = qmi_codecs::encode_wds_bind_subscription(1, subs_id);
        let resp_bind = Self::send_qmi_and_wait(
            &mut sock,
            wds_ep,
            &req_bind,
            qmi_codecs::QMI_WDS_BIND_SUBSCRIPTION,
            1,
            QMI_WAIT_TIMEOUT_MS,
        )
        .ok()?;
        if !Self::qmi_result_ok_or_no_effect(&resp_bind) {
            return None;
        }

        let mut b = TlvBuilder::new_request(2, QMI_WDS_MODEM_ASSISTED_KA_START, 128);
        b.push_u32(0x01, 0); // WDS_KEEPALIVE_TYPE_NAT_V01
        b.push_u32(0x10, interval_ms as u32);
        if ka_type == 0 && dst_addr.len() == 4 && src_addr.len() == 4 {
            let dst_v4 = u32::from_be_bytes([dst_addr[0], dst_addr[1], dst_addr[2], dst_addr[3]]);
            let src_v4 = u32::from_be_bytes([src_addr[0], src_addr[1], src_addr[2], src_addr[3]]);
            b.push_u32(0x11, dst_v4);
            b.push_u32(0x12, src_v4);
        }
        if (0..=65535).contains(&dst_port) {
            b.push_u16(0x13, dst_port as u16);
        }
        if (0..=65535).contains(&src_port) {
            b.push_u16(0x14, src_port as u16);
        }
        if !apn.is_empty() {
            b.push_raw(0x15, apn.as_bytes());
        }
        let req = b.finish();
        let resp = Self::send_qmi_and_wait(
            &mut sock,
            wds_ep,
            &req,
            QMI_WDS_MODEM_ASSISTED_KA_START,
            2,
            QMI_WAIT_TIMEOUT_MS,
        )
        .ok()?;
        if let Some((res, _)) = qmi_codecs::parse_qmi_result(&resp) {
            if res != QMI_RESULT_SUCCESS {
                return None;
            }
        }
        let v = qmi_codecs::find_tlv(&resp, 0x01)?;
        if v.len() >= 4 {
            Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
        } else {
            None
        }
    }

    /// Sends `QMI_WDS_MODEM_ASSISTED_KA_STOP` (`0x00C4`) outside `RUNTIME.lock()`.
    pub fn stop_modem_keepalive_blocking(
        slot: usize,
        wds_ep: QrtrEndpoint,
        modem_handle: u32,
    ) -> Result<(), i32> {
        if slot >= MAX_SIM_SLOTS || modem_handle == 0 {
            return Ok(());
        }
        let mut sock = QrtrSocket::open()?;
        let subs_id = (slot as u32) + 1;
        let req_bind = qmi_codecs::encode_wds_bind_subscription(1, subs_id);
        let _ = Self::send_qmi_and_wait(
            &mut sock,
            wds_ep,
            &req_bind,
            qmi_codecs::QMI_WDS_BIND_SUBSCRIPTION,
            1,
            QMI_WAIT_TIMEOUT_MS,
        );
        let mut b = TlvBuilder::new_request(2, QMI_WDS_MODEM_ASSISTED_KA_STOP, 16);
        b.push_u32(0x01, modem_handle);
        let req = b.finish();
        let _ = Self::send_qmi_and_wait(
            &mut sock,
            wds_ep,
            &req,
            QMI_WDS_MODEM_ASSISTED_KA_STOP,
            2,
            QMI_WAIT_TIMEOUT_MS,
        );
        Ok(())
    }

    /// Detaches all committed data calls for unlocked SSR teardown, increments every slot
    /// epoch (invalidating any in-flight `setupDataCall`), and resets WDA/fail-cause state
    /// with **zero** syscalls under `RUNTIME.lock()`.
    ///
    /// Note: uncommitted in-flight placeholders (`active == 0 && wds_ep.is_none()`) are
    /// removed from `data_calls` without releasing their `mux_in_use` refcount; the owning
    /// bring-up thread retains exclusive ownership of that mux until it finishes rollback or
    /// aborted-commit teardown.
    pub fn take_all_data_calls_for_ssr(&mut self) -> Vec<DetachedDataCall> {
        let mut detached = Vec::new();
        for slot in 0..MAX_SIM_SLOTS {
            self.slot_epoch[slot] = self.slot_epoch[slot].wrapping_add(1);
            self.slots[slot].last_fail_cause = DATA_CALL_FAIL_NONE;
            self.pdu_session_mask[slot] = 0;
            self.data_throttling_action[slot] = 0;
            self.data_throttling_duration_ms[slot] = 0;
            store_slot_fail_cause(slot, DATA_CALL_FAIL_NONE);
        }
        for ka in &mut self.keepalives {
            *ka = None;
        }
        for cid_idx in 0..MAX_DATA_CALLS {
            if let Some(entry) = self.data_calls[cid_idx].take() {
                clear_net_info(entry.record.cid);
                if entry.record.active > 0 || entry.wds_ep.is_some() {
                    let mux_bit = Self::mux_id_bit(entry.record.mux_id);
                    detached.push(DetachedDataCall {
                        slot: entry.slot,
                        cid: entry.record.cid,
                        mux_bit,
                        entry,
                    });
                }
            }
        }
        self.wda_initialized = false;
        self.wda_negotiated = None;
        self.ll_enabled = false;
        detached
    }

    /// Detaches all committed data calls belonging to `slot` (used on Binder client death,
    /// `setResponseFunctions` rebind, and `setRadioPower(off)`), increments `slot_epoch[slot]`
    /// to reject any concurrent in-flight `setupDataCall`, and preserves `mux_in_use` refcounts
    /// for in-flight placeholders until their owning threads complete rollback/abort teardown.
    pub fn take_slot_data_calls(&mut self, slot: usize) -> Vec<DetachedDataCall> {
        let mut detached = Vec::new();
        if slot >= MAX_SIM_SLOTS {
            return detached;
        }
        self.slot_epoch[slot] = self.slot_epoch[slot].wrapping_add(1);
        for cid_idx in 0..MAX_DATA_CALLS {
            let matches_slot = self.data_calls[cid_idx]
                .as_ref()
                .is_some_and(|e| e.slot == slot);
            if !matches_slot {
                continue;
            }
            if let Some(entry) = self.data_calls[cid_idx].take() {
                clear_net_info(entry.record.cid);
                if entry.record.active > 0 || entry.wds_ep.is_some() {
                    let mux_bit = Self::mux_id_bit(entry.record.mux_id);
                    detached.push(DetachedDataCall {
                        slot: entry.slot,
                        cid: entry.record.cid,
                        mux_bit,
                        entry,
                    });
                }
            }
        }
        detached
    }

    /// Detaches a single committed data call `cid` (optionally verifying `expected_slot`)
    /// for unlocked teardown outside `RUNTIME.lock()`.
    ///
    /// If `cid` holds an uncommitted placeholder (`active == 0 && wds_ep.is_none()`),
    /// invalidates the placeholder so the in-flight bring-up aborts on commit while keeping
    /// its exclusive `mux_in_use` refcount intact, and returns `None`.
    pub fn take_data_call(
        &mut self,
        cid: i32,
        expected_slot: Option<usize>,
    ) -> Option<DetachedDataCall> {
        let idx = usize::try_from(cid).ok()?;
        let entry_ref = self.data_calls.get(idx)?.as_ref()?;
        if let Some(exp) = expected_slot {
            if entry_ref.slot != exp {
                return None;
            }
        }
        let entry = self.data_calls[idx].take()?;
        clear_net_info(cid);
        if entry.record.active == 0 && entry.wds_ep.is_none() {
            return None;
        }
        let mux_bit = Self::mux_id_bit(entry.record.mux_id);
        Some(DetachedDataCall {
            slot: entry.slot,
            cid,
            mux_bit,
            entry,
        })
    }

    /// Detaches a single data call only if its `call_token` still matches (race-free stale cleanup).
    pub fn take_data_call_by_token(
        &mut self,
        cid: i32,
        call_token: u64,
    ) -> Option<DetachedDataCall> {
        let idx = usize::try_from(cid).ok()?;
        if self.data_calls.get(idx)?.as_ref()?.call_token != call_token {
            return None;
        }
        self.take_data_call(cid, None)
    }

    /// Looks up any existing committed (`active > 0`) data call on `slot` matching `apn`
    /// (case-insensitive) and reports whether its active IP family matches `protocol`
    /// (`0 = IP`, `1 = IPV6`, `2+ = IPV4V6`).
    /// Returns `(cid, call_token, iface_name, has_live_wds, proto_compatible)`.
    pub fn find_active_call_for_apn_with_compat(
        &self,
        slot: usize,
        apn: &str,
        protocol: i32,
    ) -> Option<(i32, u64, String, bool, bool)> {
        if slot >= MAX_SIM_SLOTS || apn.is_empty() {
            return None;
        }
        for entry in self.data_calls.iter().flatten() {
            if entry.slot == slot
                && entry.record.active > 0
                && entry.apn.eq_ignore_ascii_case(apn)
            {
                let proto_ok = match protocol {
                    0 => entry.v4_active > 0,
                    1 => entry.v6_active > 0,
                    _ => entry.v4_active > 0 || entry.v6_active > 0,
                };
                return Some((
                    entry.record.cid,
                    entry.call_token,
                    entry.record.iface_name.clone(),
                    entry.wds_ep.is_some(),
                    proto_ok,
                ));
            }
        }
        None
    }

    /// Looks up an existing committed (`active > 0`) data call on `slot` matching `apn`
    /// (case-insensitive) and compatible with requested `protocol` (`0 = IP`, `1 = IPV6`,
    /// `2+ = IPV4V6`). Returns `(cid, call_token, iface_name, has_live_wds)`.
    pub fn find_active_call_for_apn(
        &self,
        slot: usize,
        apn: &str,
        protocol: i32,
    ) -> Option<(i32, u64, String, bool)> {
        let (cid, tok, iface, live, compat) =
            self.find_active_call_for_apn_with_compat(slot, apn, protocol)?;
        compat.then_some((cid, tok, iface, live))
    }

    /// Executes blocking QMI + Netlink teardown for a detached data call **completely outside**
    /// `RUNTIME.lock()`, returning `detached.mux_bit` to pass to [`Self::finish_mux_teardown`].
    ///
    /// - Normal teardown (`is_ssr == false`): sends `WDS_STOP_NETWORK_INTERFACE` (`0x0021`),
    ///   deletes ephemeral profile (`0x0029`), and reuses `rmnet_dataN` via
    ///   [`NetlinkRmnet::teardown_rmnet_iface`] (flush addrs + `IFF_DOWN`, **zero** `RTM_DELLINK`
    ///   RCU stalls).
    /// - SSR teardown (`is_ssr == true`): skips QMI STOP on the dead modem, closes WDS sockets,
    ///   and issues `RTM_DELLINK` (matching stock `libnicm_internal.so` `modemOOS`).
    pub fn teardown_detached_call_blocking(mut detached: DetachedDataCall, is_ssr: bool) -> u8 {
        let mux_bit = detached.mux_bit;
        let entry = &mut detached.entry;
        let mut txn_c: u16 = 0x7000u16.wrapping_add((detached.cid as u16) & 0x0FFF);
        if txn_c == 0 {
            txn_c = 1;
        }

        if !is_ssr {
            if let Some(wds_ep) = entry.wds_ep {
                if entry.record.pkt_data_handle != 0 {
                    if let Some(ref mut s4) = entry.wds_v4_sock {
                        let txn = Self::alloc_txn_local(&mut txn_c);
                        let req = qmi_codecs::encode_wds_stop_network_iface(
                            txn,
                            entry.record.pkt_data_handle,
                        );
                        let _ = Self::send_qmi_and_wait(
                            s4,
                            wds_ep,
                            &req,
                            QMI_WDS_STOP_NETWORK_INTERFACE,
                            txn,
                            QMI_WAIT_TIMEOUT_MS,
                        );
                    }
                }
                if entry.record.pkt_data_handle_v6 != 0 {
                    if let Some(ref mut s6) = entry.wds_v6_sock {
                        let txn = Self::alloc_txn_local(&mut txn_c);
                        let req = qmi_codecs::encode_wds_stop_network_iface(
                            txn,
                            entry.record.pkt_data_handle_v6,
                        );
                        let _ = Self::send_qmi_and_wait(
                            s6,
                            wds_ep,
                            &req,
                            QMI_WDS_STOP_NETWORK_INTERFACE,
                            txn,
                            QMI_WAIT_TIMEOUT_MS,
                        );
                    }
                }
                if let Some(eph_idx) = entry.record.ephemeral_profile_idx {
                    if let Some(ref mut s) = entry
                        .wds_v4_sock
                        .as_mut()
                        .or(entry.wds_v6_sock.as_mut())
                    {
                        Self::delete_ephemeral_profile_blocking(&mut txn_c, s, wds_ep, eph_idx);
                    } else if let Ok(mut s) = QrtrSocket::open() {
                        Self::delete_ephemeral_profile_blocking(&mut txn_c, &mut s, wds_ep, eph_idx);
                    }
                }
            }
        }

        if entry.record.active > 0 || entry.wds_ep.is_some() || is_ssr {
            if let (Some(ifindex), Ok(mut nl)) =
                (rmnet::iface_index(&entry.record.iface_name), NetlinkRmnet::open())
            {
                let ip4 = entry.ip4_raw.map(|ip| (ip, entry.record.prefix_v4));
                let ip6 = entry.ip6_raw.map(|ip| (ip, entry.record.prefix_v6));
                if is_ssr {
                    if let Some((addr, pfx)) = ip4 {
                        let _ = nl.del_addr_v4(ifindex, addr, pfx);
                    }
                    if let Some((addr, pfx)) = ip6 {
                        let _ = nl.del_addr_v6(ifindex, addr, pfx);
                    }
                    let _ = nl.delete_rmnet_link(ifindex);
                } else {
                    nl.teardown_rmnet_iface(ifindex, ip4, ip6);
                }
            }
        }

        // Explicitly drop sockets outside RUNTIME.lock().
        drop(detached);
        mux_bit
    }

    /// Executes deferred Netlink / QMI / socket teardown work returned by
    /// [`Self::handle_wds_socket_event`] completely outside `RUNTIME.lock()`.
    /// `is_active_fn` verifies `(cid, call_token)` is still committed before applying
    /// `ApplyNetlink` (preventing zombie IPs on a concurrently deactivated call).
    /// Returns any `mux_bit` mask to release via [`Self::finish_mux_teardown`].
    pub fn execute_wds_deferred_work_blocking(
        work: WdsDeferredWork,
        is_active_fn: impl FnOnce(i32, u64) -> bool,
    ) -> u8 {
        match work {
            WdsDeferredWork::None => 0,
            WdsDeferredWork::TeardownCall(detached) => {
                Self::teardown_detached_call_blocking(detached, false)
            }
            WdsDeferredWork::DelSingleAddr {
                iface_name,
                ip4,
                ip6,
                closed_sock,
            } => {
                drop(closed_sock);
                if let (Some(ifindex), Ok(mut nl)) =
                    (rmnet::iface_index(&iface_name), NetlinkRmnet::open())
                {
                    if let Some((addr, pfx)) = ip4 {
                        let _ = nl.del_addr_v4(ifindex, addr, pfx);
                    }
                    if let Some((addr, pfx)) = ip6 {
                        let _ = nl.del_addr_v6(ifindex, addr, pfx);
                    }
                }
                0
            }
            WdsDeferredWork::ApplyNetlink(upd) => {
                let mux_bit = Self::mux_id_bit(upd.mux_id);
                if is_active_fn(upd.cid, upd.call_token) {
                    if let (Some(ifindex), Ok(mut nl)) =
                        (rmnet::iface_index(&upd.iface_name), NetlinkRmnet::open())
                    {
                        if !upd.is_v6 {
                            if let Some((old, old_pfx)) = upd.old_ip4 {
                                let _ = nl.del_addr_v4(ifindex, old, old_pfx);
                            }
                            if let Some((new, pfx, mtu)) = upd.new_ip4 {
                                let _ = nl.bring_up_v4(ifindex, new, pfx, mtu);
                            }
                        } else {
                            if let Some((old, old_pfx)) = upd.old_ip6 {
                                let _ = nl.del_addr_v6(ifindex, old, old_pfx);
                            }
                            if let Some((new, pfx, mtu)) = upd.new_ip6 {
                                let _ = nl.bring_up_v6(ifindex, new, pfx, mtu);
                            }
                        }
                    }
                }
                mux_bit
            }
        }
    }

    /// Full Subsystem Restart (SSR) cleanup convenience method (tears down all calls
    /// and resets WDA/DPM state). Production FFI splits [`Self::take_all_data_calls_for_ssr`]
    /// under lock and [`Self::teardown_detached_call_blocking`] + [`reset_wda_hardware_state_unlocked`]
    /// outside `RUNTIME.lock()`.
    pub fn cleanup_on_ssr(&mut self) {
        let detached = self.take_all_data_calls_for_ssr();
        let mut counts = [0u8; RMNET_IFACE_COUNT];
        for d in detached {
            Self::add_mux_mask_counts(&mut counts, Self::teardown_detached_call_blocking(d, true));
        }
        self.finish_mux_teardown_counts(&counts);
        reset_wda_hardware_state_unlocked();
    }

    /// Returns `(cid_idx, call_token, ip_family, fd)` for every active per-call WDS QRTR
    /// socket (`ip_family`: `4` = IPv4, `6` = IPv6). Including `call_token` prevents FD-reuse
    /// ABA races when a call is deactivated concurrently with `poll(2)`.
    pub fn active_wds_fds(&self) -> Vec<(usize, u64, u8, i32)> {
        let mut out = Vec::new();
        for (cid_idx, slot_entry) in self.data_calls.iter().enumerate() {
            let Some(entry) = slot_entry.as_ref() else {
                continue;
            };
            if let Some(ref s4) = entry.wds_v4_sock {
                let fd = s4.fd();
                if fd >= 0 {
                    out.push((cid_idx, entry.call_token, WDS_IP_FAMILY_V4, fd));
                }
            }
            if let Some(ref s6) = entry.wds_v6_sock {
                let fd = s6.fd();
                if fd >= 0 {
                    out.push((cid_idx, entry.call_token, WDS_IP_FAMILY_V6, fd));
                }
            }
        }
        out
    }

    /// Sends per-call `WDS_SET_EVENT_REPORT` (`0x0001`, `TLV 0x13`) and (when `enable` is
    /// true) `WDS_GET_DORMANCY_STATUS` (`0x0030`) on all active calls of `slot` using single
    /// non-blocking `MSG_DONTWAIT` `sendto` while the sockets are verified alive under lock
    /// (zero raw-FD-after-unlock ABA and zero `POLLOUT` stall).
    ///
    /// Matches stock `DataModule::handleSetIndicationFilter` (`0x1e09ec`) ->
    /// `CallManager::updateLinkStateChangeReport` (`0x29d0f8`) ->
    /// `WDSCallModemEndPoint::updateLinkStateChangeReport` (`0x2369dc`).
    pub fn apply_wds_dormancy_for_slot_nonblocking(&mut self, slot: usize, enable: bool) {
        if slot >= MAX_SIM_SLOTS {
            return;
        }
        let mut next_txn = self.next_qmi_txn;
        for entry in self.data_calls.iter_mut().flatten() {
            if entry.slot != slot || entry.record.active == 0 {
                continue;
            }
            let Some(wds_ep) = entry.wds_ep else {
                continue;
            };
            if let Some(ref s4) = entry.wds_v4_sock {
                let fd = s4.fd();
                if fd >= 0 {
                    let t_evt = Self::alloc_txn_local(&mut next_txn);
                    let req_evt = qmi_codecs::encode_wds_set_event_report(t_evt, enable);
                    let _ = crate::qrtr::send_qmi_nonblocking_fd(fd, wds_ep, &req_evt);
                    if enable {
                        let t_get = Self::alloc_txn_local(&mut next_txn);
                        entry.pending_dorm_txn_v4 = t_get;
                        let req_get = qmi_codecs::encode_wds_get_dormancy_status(t_get);
                        let _ = crate::qrtr::send_qmi_nonblocking_fd(fd, wds_ep, &req_get);
                    }
                }
            }
            if let Some(ref s6) = entry.wds_v6_sock {
                let fd = s6.fd();
                if fd >= 0 {
                    let t_evt = Self::alloc_txn_local(&mut next_txn);
                    let req_evt = qmi_codecs::encode_wds_set_event_report(t_evt, enable);
                    let _ = crate::qrtr::send_qmi_nonblocking_fd(fd, wds_ep, &req_evt);
                    if enable {
                        let t_get = Self::alloc_txn_local(&mut next_txn);
                        entry.pending_dorm_txn_v6 = t_get;
                        let req_get = qmi_codecs::encode_wds_get_dormancy_status(t_get);
                        let _ = crate::qrtr::send_qmi_nonblocking_fd(fd, wds_ep, &req_get);
                    }
                }
            }
        }
        self.next_qmi_txn = next_txn;
    }

    /// Sends a single non-blocking `QMI_WDS_GET_CURRENT_CHANNEL_RATE (0x0023)` query on the
    /// primary active data call of `slot` (preferring non-IMS internet PDNs) so Android
    /// receives real-time modem `LinkCapacityEstimate` indications.
    pub fn poll_channel_rate_for_slot_nonblocking(&mut self, slot: usize) -> bool {
        if slot >= MAX_SIM_SLOTS {
            return false;
        }
        let mut best: Option<(i32, QrtrEndpoint)> = None;
        for entry in self.data_calls.iter().flatten() {
            if entry.slot != slot || entry.record.active != 2 {
                continue;
            }
            let Some(ep) = entry.wds_ep else {
                continue;
            };
            let fd_opt = entry
                .wds_v4_sock
                .as_ref()
                .map(|s| s.fd())
                .filter(|&f| f >= 0)
                .or_else(|| {
                    entry
                        .wds_v6_sock
                        .as_ref()
                        .map(|s| s.fd())
                        .filter(|&f| f >= 0)
                });
            let Some(fd) = fd_opt else {
                continue;
            };
            let is_ims = entry.apn.eq_ignore_ascii_case("ims")
                || entry.apn.eq_ignore_ascii_case("sos");
            if !is_ims {
                best = Some((fd, ep));
                break;
            }
            if best.is_none() {
                best = Some((fd, ep));
            }
        }
        let Some((fd, ep)) = best else {
            return false;
        };
        let txn = self.alloc_qmi_txn();
        let req = qmi_codecs::encode_wds_get_current_channel_rate(txn);
        crate::qrtr::send_qmi_nonblocking_fd(fd, ep, &req).is_ok()
    }

    /// Returns `(slot, cid, iface_name)` for every active, non-dormant (`active == 2`)
    /// non-IMS data call so the silent data-stall watchdog can sample kernel `rx_packets`/`tx_packets`.
    pub fn active_default_ifaces(&self) -> Vec<(usize, i32, String)> {
        let mut out = Vec::new();
        for entry in self.data_calls.iter().flatten() {
            if entry.record.active != 2 || entry.record.iface_name.is_empty() {
                continue;
            }
            if entry.apn.eq_ignore_ascii_case("ims")
                || entry.apn.eq_ignore_ascii_case("sos")
            {
                continue;
            }
            out.push((entry.slot, entry.record.cid, entry.record.iface_name.clone()));
        }
        out
    }

    /// Returns the `cid` of the first active (connected or dormant, `active > 0`) non-IMS/SOS
    /// internet data call on `slot`, or `-1` if none exists. Used to populate Android 17
    /// `PhysicalChannelConfig.contextIds` so `ServiceStateTracker` promotes `NR_STATE_CONNECTED`.
    pub fn active_internet_cid_for_slot(&self, slot: usize) -> i32 {
        for entry in self.data_calls.iter().flatten() {
            if entry.slot != slot || entry.record.active <= 0 {
                continue;
            }
            if entry.apn.eq_ignore_ascii_case("ims")
                || entry.apn.eq_ignore_ascii_case("sos")
            {
                continue;
            }
            return entry.record.cid;
        }
        -1
    }

    /// Proactive silent-stall bearer probe: issues non-blocking `GET_RUNTIME_SETTINGS (0x002D)`,
    /// `GET_DORMANCY_STATUS (0x0030)`, and `GET_CURRENT_CHANNEL_RATE (0x0023)` on the active
    /// WDS sockets of `(slot, cid)` so silent PGW IP/MTU changes or stuck dormancy are detected
    /// and refreshed within seconds instead of waiting 45–60s for Android's recovery timer.
    pub fn kick_stall_recovery_for_call_nonblocking(&mut self, slot: usize, cid: i32) -> bool {
        let Ok(cid_idx) = usize::try_from(cid) else {
            return false;
        };
        let mut next_txn = self.next_qmi_txn;
        let mut sent = false;
        if let Some(Some(entry)) = self.data_calls.get_mut(cid_idx) {
            if entry.slot == slot && entry.record.active > 0 {
                if let Some(wds_ep) = entry.wds_ep {
                    if let Some(ref s4) = entry.wds_v4_sock {
                        let fd = s4.fd();
                        if fd >= 0 {
                            let t_rt = Self::alloc_txn_local(&mut next_txn);
                            entry.pending_rt_txn_v4 = t_rt;
                            let _ = crate::qrtr::send_qmi_nonblocking_fd(
                                fd,
                                wds_ep,
                                &qmi_codecs::encode_wds_get_runtime_settings(t_rt),
                            );
                            let t_dorm = Self::alloc_txn_local(&mut next_txn);
                            entry.pending_dorm_txn_v4 = t_dorm;
                            let _ = crate::qrtr::send_qmi_nonblocking_fd(
                                fd,
                                wds_ep,
                                &qmi_codecs::encode_wds_get_dormancy_status(t_dorm),
                            );
                            let t_rate = Self::alloc_txn_local(&mut next_txn);
                            let _ = crate::qrtr::send_qmi_nonblocking_fd(
                                fd,
                                wds_ep,
                                &qmi_codecs::encode_wds_get_current_channel_rate(t_rate),
                            );
                            sent = true;
                        }
                    }
                    if let Some(ref s6) = entry.wds_v6_sock {
                        let fd = s6.fd();
                        if fd >= 0 {
                            let t_rt = Self::alloc_txn_local(&mut next_txn);
                            entry.pending_rt_txn_v6 = t_rt;
                            let _ = crate::qrtr::send_qmi_nonblocking_fd(
                                fd,
                                wds_ep,
                                &qmi_codecs::encode_wds_get_runtime_settings(t_rt),
                            );
                            let t_dorm = Self::alloc_txn_local(&mut next_txn);
                            entry.pending_dorm_txn_v6 = t_dorm;
                            let _ = crate::qrtr::send_qmi_nonblocking_fd(
                                fd,
                                wds_ep,
                                &qmi_codecs::encode_wds_get_dormancy_status(t_dorm),
                            );
                            sent = true;
                        }
                    }
                }
            }
        }
        self.next_qmi_txn = next_txn;
        sent
    }

    /// Updates in-memory `DataCallEntry` fields from `WdsRuntimeSettings` (pure in-memory,
    /// zero Netlink syscalls) and returns `(changed, optional_netlink_update)`.
    fn apply_runtime_settings_in_memory(
        entry: &mut DataCallEntry,
        is_v6: bool,
        rt: &WdsRuntimeSettings,
    ) -> (bool, Option<NetlinkAddrUpdate>) {
        let mut changed = false;
        let mut netlink_changed = false;
        let old_ip4 = entry.ip4_raw;
        let old_pfx4 = entry.record.prefix_v4;
        let old_ip6 = entry.ip6_raw;
        let old_pfx6 = entry.record.prefix_v6;

        if !is_v6 {
            if let Some(ip) = rt.ipv4_addr {
                let new_str = format!("{}/{}", format_ipv4(ip), rt.ipv4_prefix);
                if entry.record.ipv4_addr != new_str || entry.record.prefix_v4 != rt.ipv4_prefix {
                    entry.ip4_raw = Some(ip);
                    entry.record.prefix_v4 = rt.ipv4_prefix;
                    entry.record.ipv4_addr = new_str;
                    changed = true;
                    netlink_changed = true;
                }
            }
            if let Some(gw) = rt.ipv4_gw {
                let new_gw = format_ipv4(gw);
                if entry.record.gateway_v4 != new_gw {
                    entry._gw4_raw = Some(gw);
                    entry.record.gateway_v4 = new_gw;
                    changed = true;
                }
            }
            let new_dns4 = match (rt.dns_v4_primary, rt.dns_v4_secondary) {
                (Some(d1), Some(d2)) => format!("{},{}", format_ipv4(d1), format_ipv4(d2)),
                (Some(d1), None) => format_ipv4(d1),
                (None, Some(d2)) => format_ipv4(d2),
                (None, None) => entry.record.dns_v4.clone(),
            };
            if entry.record.dns_v4 != new_dns4 {
                entry.record.dns_v4 = new_dns4;
                changed = true;
            }
            if let Some(m) = rt.mtu {
                if m > 0 {
                    let new_mtu = rmnet::clamp_mtu(m, false) as i32;
                    if entry.record.mtu_v4 != new_mtu {
                        entry.record.mtu_v4 = new_mtu;
                        changed = true;
                        netlink_changed = true;
                    }
                }
            }
        } else {
            if let Some((ip, pfx)) = rt.ipv6_addr {
                let new_str = format!("{}/{}", format_ipv6(ip), pfx);
                if entry.record.ipv6_addr != new_str || entry.record.prefix_v6 != pfx {
                    entry.ip6_raw = Some(ip);
                    entry.record.prefix_v6 = pfx;
                    entry.record.ipv6_addr = new_str;
                    changed = true;
                    netlink_changed = true;
                }
            }
            if let Some((gw, _)) = rt.ipv6_gw {
                let new_gw = format_ipv6(gw);
                if entry.record.gateway_v6 != new_gw {
                    entry._gw6_raw = Some(gw);
                    entry.record.gateway_v6 = new_gw;
                    changed = true;
                }
            }
            let new_dns6 = match (rt.dns_v6_primary, rt.dns_v6_secondary) {
                (Some(d1), Some(d2)) => format!("{},{}", format_ipv6(d1), format_ipv6(d2)),
                (Some(d1), None) => format_ipv6(d1),
                (None, Some(d2)) => format_ipv6(d2),
                (None, None) => entry.record.dns_v6.clone(),
            };
            if entry.record.dns_v6 != new_dns6 {
                entry.record.dns_v6 = new_dns6;
                changed = true;
            }
            if let Some(m) = rt.mtu {
                if m > 0 {
                    let new_mtu = rmnet::clamp_mtu(m, true) as i32;
                    if entry.record.mtu_v6 != new_mtu {
                        entry.record.mtu_v6 = new_mtu;
                        changed = true;
                        netlink_changed = true;
                    }
                }
            }
        }

        if changed {
            cache_net_info(&entry.record);
        }

        let nl_upd = if netlink_changed {
            if !is_v6 {
                let del_old = match (old_ip4, entry.ip4_raw) {
                    (Some(old), Some(new)) if old != new || old_pfx4 != entry.record.prefix_v4 => {
                        Some((old, old_pfx4))
                    }
                    _ => None,
                };
                Some(NetlinkAddrUpdate {
                    cid: entry.record.cid,
                    call_token: entry.call_token,
                    mux_id: entry.record.mux_id,
                    iface_name: entry.record.iface_name.clone(),
                    is_v6: false,
                    old_ip4: del_old,
                    new_ip4: entry.ip4_raw.map(|ip| {
                        (ip, entry.record.prefix_v4, entry.record.mtu_v4.max(0) as u32)
                    }),
                    old_ip6: None,
                    new_ip6: None,
                })
            } else {
                let del_old = match (old_ip6, entry.ip6_raw) {
                    (Some(old), Some(new)) if old != new || old_pfx6 != entry.record.prefix_v6 => {
                        Some((old, old_pfx6))
                    }
                    _ => None,
                };
                Some(NetlinkAddrUpdate {
                    cid: entry.record.cid,
                    call_token: entry.call_token,
                    mux_id: entry.record.mux_id,
                    iface_name: entry.record.iface_name.clone(),
                    is_v6: true,
                    old_ip4: None,
                    new_ip4: None,
                    old_ip6: del_old,
                    new_ip6: entry.ip6_raw.map(|ip| {
                        (ip, entry.record.prefix_v6, entry.record.mtu_v6.max(0) as u32)
                    }),
                })
            }
        } else {
            None
        };

        (changed, nl_upd)
    }

    /// Processes a single decoded QMI frame received on a per-call WDS socket (`cid_idx`,
    /// `call_token`, `is_v6`). Completely **non-blocking** — never runs Netlink or blocking
    /// QMI waits under `RUNTIME.lock()`.
    ///
    /// Handles:
    /// - `QMI_WDS_PKT_SRVC_STATUS_IND (0x0022)`: `DISCONNECTED (1)`, `CONNECTED (2)` +
    ///   `reconfig=1` (dispatches async `GET_RUNTIME_SETTINGS`), `SUSPENDED (3)` (dormant)
    /// - `QMI_WDS_EVENT_REPORT_IND (0x0001)`: `TLV 0x18`/`0x2E` dormancy (`1=DORMANT, 2=ACTIVE`)
    /// - `QMI_WDS_EXTENDED_IP_CONFIG_IND (0x008C)`: dispatches async `GET_RUNTIME_SETTINGS`
    /// - `QMI_WDS_GET_RUNTIME_SETTINGS (0x002D)` response: updates in-memory IP/DNS/MTU +
    ///   returns `WdsDeferredWork::ApplyNetlink`
    /// - `QMI_WDS_GET_DORMANCY_STATUS (0x0030)` response: updates per-family dormancy & consolidated `active`
    pub fn handle_wds_frame_for_call(
        &mut self,
        cid_idx: usize,
        call_token: u64,
        is_v6: bool,
        frame: &[u8],
    ) -> WdsEventOutcome {
        let none = WdsEventOutcome {
            received: true,
            notify_slot: None,
            deferred: WdsDeferredWork::None,
            link_capacity: None,
        };
        let Some((hdr, payload)) = qmi_codecs::decode_frame(frame) else {
            return none;
        };
        let Some(entry_ref) = self.data_calls.get(cid_idx).and_then(|e| e.as_ref()) else {
            return none;
        };
        if entry_ref.call_token != call_token {
            return none;
        }

        if hdr.ctrl_flags == QMI_CTRL_RESP {
            match hdr.msg_id {
                QMI_WDS_GET_RUNTIME_SETTINGS => {
                    let (changed, slot, nl_upd) = {
                        let Some(entry) = self.data_calls[cid_idx].as_mut() else {
                            return none;
                        };
                        let expected_txn = if is_v6 {
                            entry.pending_rt_txn_v6
                        } else {
                            entry.pending_rt_txn_v4
                        };
                        if expected_txn == 0 || hdr.txn_id != expected_txn {
                            return none;
                        }
                        if is_v6 {
                            entry.pending_rt_txn_v6 = 0;
                        } else {
                            entry.pending_rt_txn_v4 = 0;
                        }
                        if let Some((res, _)) = qmi_codecs::parse_qmi_result(payload) {
                            if res != QMI_RESULT_SUCCESS {
                                return none;
                            }
                        }
                        let rt = decode_wds_runtime_settings(payload);
                        let slot = entry.slot;
                        let (changed, nl_upd) =
                            Self::apply_runtime_settings_in_memory(entry, is_v6, &rt);
                        (changed, slot, nl_upd)
                    };
                    if let Some(ref upd) = nl_upd {
                        self.inc_mux_ref(upd.mux_id);
                    }
                    return WdsEventOutcome {
                        received: true,
                        notify_slot: changed.then_some(slot),
                        deferred: match nl_upd {
                            Some(upd) => WdsDeferredWork::ApplyNetlink(upd),
                            None => WdsDeferredWork::None,
                        },
                        link_capacity: None,
                    };
                }
                qmi_codecs::QMI_WDS_GET_CURRENT_CHANNEL_RATE => {
                    let Some(rate) = qmi_codecs::decode_wds_current_channel_rate(payload) else {
                        return none;
                    };
                    let Some(entry) = self.data_calls[cid_idx].as_ref() else {
                        return none;
                    };
                    return WdsEventOutcome {
                        received: true,
                        notify_slot: None,
                        deferred: WdsDeferredWork::None,
                        link_capacity: Some((entry.slot, rate.dl_kbps(), rate.ul_kbps())),
                    };
                }
                QMI_WDS_GET_DORMANCY_STATUS => {
                    let Some(dorm_raw) = qmi_codecs::decode_wds_get_dormancy_status(payload) else {
                        return none;
                    };
                    let Some(entry) = self.data_calls[cid_idx].as_mut() else {
                        return none;
                    };
                    let expected_txn = if is_v6 {
                        entry.pending_dorm_txn_v6
                    } else {
                        entry.pending_dorm_txn_v4
                    };
                    if expected_txn != 0 && hdr.txn_id != expected_txn {
                        return none;
                    }
                    if is_v6 {
                        entry.pending_dorm_txn_v6 = 0;
                    } else {
                        entry.pending_dorm_txn_v4 = 0;
                    }
                    let fam_active = if dorm_raw == 2 { 2 } else { 1 };
                    let prev = entry.record.active;
                    if is_v6 {
                        if entry.v6_active > 0 {
                            entry.v6_active = fam_active;
                        }
                    } else if entry.v4_active > 0 {
                        entry.v4_active = fam_active;
                    }
                    let now_active = entry.recompute_consolidated_active();
                    return WdsEventOutcome {
                        received: true,
                        notify_slot: (now_active != prev).then_some(entry.slot),
                        deferred: WdsDeferredWork::None,
                        link_capacity: None,
                    };
                }
                _ => return none,
            }
        }

        if hdr.ctrl_flags != QMI_CTRL_IND {
            return none;
        }

        match hdr.msg_id {
            QMI_WDS_EVENT_REPORT_IND => {
                let Some(dorm_raw) = qmi_codecs::decode_wds_event_report_dormancy(payload) else {
                    return none;
                };
                let Some(entry) = self.data_calls[cid_idx].as_mut() else {
                    return none;
                };
                let fam_active = if dorm_raw == 2 { 2 } else { 1 };
                let prev = entry.record.active;
                if is_v6 {
                    if entry.v6_active > 0 {
                        entry.v6_active = fam_active;
                    }
                } else if entry.v4_active > 0 {
                    entry.v4_active = fam_active;
                }
                let now_active = entry.recompute_consolidated_active();
                WdsEventOutcome {
                    received: true,
                    notify_slot: (now_active != prev).then_some(entry.slot),
                    deferred: WdsDeferredWork::None,
                    link_capacity: None,
                }
            }
            QMI_WDS_PKT_SRVC_STATUS_IND => {
                let Some(st_tlv) = qmi_codecs::find_tlv(payload, 0x01) else {
                    return none;
                };
                if st_tlv.is_empty() {
                    return none;
                }
                let status = st_tlv[0];
                let reconfig = st_tlv.get(1).copied().unwrap_or(0);

                // CONNECTED + reconfig_required=1: fire single non-blocking MSG_DONTWAIT
                // GET_RUNTIME_SETTINGS while socket is verified alive under lock; response
                // arrives asynchronously on next poll wakeup (zero ABA, zero lock stall).
                if status == 2 && reconfig == 1 {
                    let txn_rt = self.alloc_qmi_txn();
                    let req_rt = qmi_codecs::encode_wds_get_runtime_settings(txn_rt);
                    if let Some(entry) = self.data_calls[cid_idx].as_mut() {
                        if let Some(wds_ep) = entry.wds_ep {
                            let fd_opt = if is_v6 {
                                entry.pending_rt_txn_v6 = txn_rt;
                                entry.wds_v6_sock.as_ref().map(|s| s.fd()).filter(|&fd| fd >= 0)
                            } else {
                                entry.pending_rt_txn_v4 = txn_rt;
                                entry.wds_v4_sock.as_ref().map(|s| s.fd()).filter(|&fd| fd >= 0)
                            };
                            if let Some(fd) = fd_opt {
                                let _ = crate::qrtr::send_qmi_nonblocking_fd(fd, wds_ep, &req_rt);
                            }
                        }
                    }
                    return none;
                }

                // CONNECTED (2, reconfig=0) or SUSPENDED/DORMANT (3): update consolidated active.
                if status == 2 || status == 3 {
                    let fam_active = if status == 2 { 2 } else { 1 };
                    let Some(entry) = self.data_calls[cid_idx].as_mut() else {
                        return none;
                    };
                    let prev = entry.record.active;
                    if is_v6 {
                        if entry.record.pkt_data_handle_v6 != 0 {
                            entry.v6_active = fam_active;
                        }
                    } else if entry.record.pkt_data_handle != 0 {
                        entry.v4_active = fam_active;
                    }
                    let now_active = entry.recompute_consolidated_active();
                    return WdsEventOutcome {
                        received: true,
                        notify_slot: (now_active != prev).then_some(entry.slot),
                        deferred: WdsDeferredWork::None,
                        link_capacity: None,
                    };
                }

                // DISCONNECTED (1): detach full call or single IP family for unlocked teardown.
                if status == 1 {
                    let fail_cause = extract_wds_fail_cause(payload);
                    let mut tear_down_all = false;
                    let mut entry_slot = 0usize;
                    let mut single_del = WdsDeferredWork::None;

                    if let Some(entry) = self.data_calls[cid_idx].as_mut() {
                        entry_slot = entry.slot;
                        entry.record.fail_cause = fail_cause;
                        if is_v6 {
                            let closed_sock = entry.wds_v6_sock.take();
                            entry.record.pkt_data_handle_v6 = 0;
                            entry.v6_active = 0;
                            entry.pending_rt_txn_v6 = 0;
                            entry.pending_dorm_txn_v6 = 0;
                            let ip6_del = entry.ip6_raw.take().map(|a| (a, entry.record.prefix_v6));
                            entry.record.ipv6_addr.clear();
                            entry.record.gateway_v6.clear();
                            entry.record.dns_v6.clear();
                            entry.record.pcscf_v6.clear();
                            entry.record.prefix_v6 = 0;
                            entry.record.mtu_v6 = 0;
                            if entry.record.pkt_data_handle == 0 {
                                entry.wds_v6_sock = closed_sock;
                                tear_down_all = true;
                            } else {
                                entry.recompute_consolidated_active();
                                cache_net_info(&entry.record);
                                single_del = WdsDeferredWork::DelSingleAddr {
                                    iface_name: entry.record.iface_name.clone(),
                                    ip4: None,
                                    ip6: ip6_del,
                                    closed_sock,
                                };
                            }
                        } else {
                            let closed_sock = entry.wds_v4_sock.take();
                            entry.record.pkt_data_handle = 0;
                            entry.v4_active = 0;
                            entry.pending_rt_txn_v4 = 0;
                            entry.pending_dorm_txn_v4 = 0;
                            let ip4_del = entry.ip4_raw.take().map(|a| (a, entry.record.prefix_v4));
                            entry.record.ipv4_addr.clear();
                            entry.record.gateway_v4.clear();
                            entry.record.dns_v4.clear();
                            entry.record.pcscf_v4.clear();
                            entry.record.prefix_v4 = 0;
                            entry.record.mtu_v4 = 0;
                            if entry.record.pkt_data_handle_v6 == 0 {
                                entry.wds_v4_sock = closed_sock;
                                tear_down_all = true;
                            } else {
                                entry.recompute_consolidated_active();
                                cache_net_info(&entry.record);
                                single_del = WdsDeferredWork::DelSingleAddr {
                                    iface_name: entry.record.iface_name.clone(),
                                    ip4: ip4_del,
                                    ip6: None,
                                    closed_sock,
                                };
                            }
                        }
                    }

                    self.set_last_fail_cause(entry_slot, fail_cause);

                    if tear_down_all {
                        if let Some(mut entry) = self.data_calls[cid_idx].take() {
                            clear_net_info(entry.record.cid);
                            entry.record.active = 0;
                            // Transfer the call's existing mux_in_use refcount into DetachedDataCall.
                            let mux_bit = Self::mux_id_bit(entry.record.mux_id);
                            entry.record.pkt_data_handle = 0;
                            entry.record.pkt_data_handle_v6 = 0;
                            return WdsEventOutcome {
                                received: true,
                                notify_slot: Some(entry_slot),
                                deferred: WdsDeferredWork::TeardownCall(DetachedDataCall {
                                    slot: entry.slot,
                                    cid: entry.record.cid,
                                    mux_bit,
                                    entry,
                                }),
                                link_capacity: None,
                            };
                        }
                    }
                    return WdsEventOutcome {
                        received: true,
                        notify_slot: Some(entry_slot),
                        deferred: single_del,
                        link_capacity: None,
                    };
                }
                none
            }
            QMI_WDS_EXTENDED_IP_CONFIG_IND => {
                // Single non-blocking MSG_DONTWAIT GET_RUNTIME_SETTINGS while socket is verified alive.
                let txn_rt = self.alloc_qmi_txn();
                let req_rt = qmi_codecs::encode_wds_get_runtime_settings(txn_rt);
                if let Some(entry) = self.data_calls[cid_idx].as_mut() {
                    if let Some(wds_ep) = entry.wds_ep {
                        let fd_opt = if is_v6 {
                            entry.pending_rt_txn_v6 = txn_rt;
                            entry.wds_v6_sock.as_ref().map(|s| s.fd()).filter(|&fd| fd >= 0)
                        } else {
                            entry.pending_rt_txn_v4 = txn_rt;
                            entry.wds_v4_sock.as_ref().map(|s| s.fd()).filter(|&fd| fd >= 0)
                        };
                        if let Some(fd) = fd_opt {
                            let _ = crate::qrtr::send_qmi_nonblocking_fd(fd, wds_ep, &req_rt);
                        }
                    }
                }
                none
            }
            _ => none,
        }
    }

    /// Processes a readable per-call WDS QRTR socket verified by `(cid_idx, call_token,
    /// is_v6, expected_fd)` — zero FD-reuse ABA and zero blocking I/O under `RUNTIME.lock()`.
    pub fn handle_wds_socket_event(
        &mut self,
        cid_idx: usize,
        call_token: u64,
        is_v6: bool,
        expected_fd: i32,
    ) -> WdsEventOutcome {
        let not_received = WdsEventOutcome {
            received: false,
            notify_slot: None,
            deferred: WdsDeferredWork::None,
            link_capacity: None,
        };
        let mut buf = [0u8; QRTR_RX_BUF_SIZE];
        let (len, src) = {
            let Some(entry) = self.data_calls.get_mut(cid_idx).and_then(|e| e.as_mut()) else {
                return not_received;
            };
            if entry.call_token != call_token {
                return not_received;
            }
            let sock = if is_v6 {
                entry.wds_v6_sock.as_mut()
            } else {
                entry.wds_v4_sock.as_mut()
            };
            let Some(sock) = sock else {
                return not_received;
            };
            if sock.fd() != expected_fd {
                return not_received;
            }
            match sock.recv_nonblocking(&mut buf) {
                Ok(r) => r,
                Err(_) => return not_received,
            }
        };

        if src.sq_port == QRTR_PORT_CTRL {
            return WdsEventOutcome {
                received: true,
                notify_slot: None,
                deferred: WdsDeferredWork::None,
                link_capacity: None,
            };
        }
        self.handle_wds_frame_for_call(cid_idx, call_token, is_v6, &buf[..len])
    }

    /// Returns the last recorded AIDL `DataCallFailCause` for `slot`.
    pub fn last_fail_cause(&self, slot: usize) -> i32 {
        self.slots
            .get(slot)
            .map(|s| s.last_fail_cause)
            .unwrap_or_else(|| load_slot_fail_cause(slot))
    }

    /// Records the latest AIDL `DataCallFailCause` for `slot`.
    pub fn set_last_fail_cause(&mut self, slot: usize, cause: i32) {
        if let Some(s) = self.slots.get_mut(slot) {
            s.last_fail_cause = cause;
        }
        store_slot_fail_cause(slot, cause);
    }

    /// Updates voice registration, data registration, and active RAT for `slot`.
    pub fn update_registration(
        &mut self,
        slot: usize,
        voice_reg: RegState,
        data_reg: RegState,
        rat: RadioTech,
    ) {
        if let Some(s) = self.slots.get_mut(slot) {
            s.voice_reg = voice_reg;
            s.data_reg = data_reg;
            s.rat = rat;
        }
    }

    /// Returns `(voice_reg, data_reg, rat)` for `slot`, or `Unknown` if out of range.
    pub fn get_reg_state(&self, slot: usize) -> (RegState, RegState, RadioTech) {
        match self.slots.get(slot) {
            Some(s) => (s.voice_reg, s.data_reg, s.rat),
            None => (RegState::Unknown, RegState::Unknown, RadioTech::Unknown),
        }
    }

    /// Updates signal strength metrics for `slot`.
    pub fn update_signal(&mut self, slot: usize, sig: NetworkSignal) {
        if let Some(s) = self.slots.get_mut(slot) {
            s.signal = sig;
        }
    }

    /// Returns the latest signal strength metrics for `slot`.
    pub fn get_signal(&self, slot: usize) -> NetworkSignal {
        self.slots
            .get(slot)
            .map(|s| s.signal)
            .unwrap_or_default()
    }

    /// Sets the current registered operator information for `slot`.
    pub fn set_operator(&mut self, slot: usize, op: OperatorInfo) {
        if let Some(s) = self.slots.get_mut(slot) {
            s.operator = Some(op);
        }
    }

    /// Returns the current operator information for `slot`, if set.
    pub fn get_operator(&self, slot: usize) -> Option<&OperatorInfo> {
        self.slots.get(slot).and_then(|s| s.operator.as_ref())
    }

    /// Reserves a CID slot and unique `rmnet_data0..7` mux ID under `RUNTIME.lock()`
    /// with **zero syscalls** (`up_mask` is pre-probed lock-free via [`Self::probe_rmnet_up_mask`]).
    ///
    /// Respects [`Self::mux_tearing_down`] so a mux undergoing unlocked teardown is never
    /// prematurely reused. Sets `last_fail_cause = DATA_CALL_FAIL_INSUFFICIENT_RESOURCES (0x1A)`
    /// if all 8 `rmnet_data0..7` slots are genuinely occupied or tearing down.
    pub fn reserve_data_call_slot_ex(
        &mut self,
        slot: usize,
        apn: &str,
        mtu_v4: i32,
        mtu_v6: i32,
        up_mask: u8,
        report_dormancy: bool,
    ) -> Option<ReservedDataCall> {
        if slot >= MAX_SIM_SLOTS {
            return None;
        }
        let Some(cid_idx) = self.data_calls.iter().position(|c| c.is_none()) else {
            self.set_last_fail_cause(slot, DATA_CALL_FAIL_INSUFFICIENT_RESOURCES);
            return None;
        };
        let cid = cid_idx as i32;

        let mut busy_mux: u8 = 0;
        for (idx, &refs) in self.mux_in_use.iter().enumerate() {
            if refs > 0 {
                busy_mux |= 1u8 << idx;
            }
        }
        for entry in self.data_calls.iter().flatten() {
            busy_mux |= Self::mux_id_bit(entry.record.mux_id);
        }

        // Prefer an unowned, non-in-use rmnet_dataN that is currently DOWN.
        // If every unowned slot is stale IFF_UP (e.g. left over from an external process),
        // pick the first unowned slot and flag `needs_stale_reclaim` so
        // `bring_up_data_call_blocking` flushes/downs it OUTSIDE `RUNTIME.lock()`.
        let preferred_free = !(busy_mux | up_mask);
        let fallback_free = !busy_mux;
        let (iface_idx, needs_stale_reclaim) = if preferred_free != 0 {
            (preferred_free.trailing_zeros() as usize, false)
        } else if fallback_free != 0 {
            (fallback_free.trailing_zeros() as usize, true)
        } else {
            self.set_last_fail_cause(slot, DATA_CALL_FAIL_INSUFFICIENT_RESOURCES);
            return None;
        };
        if iface_idx >= RMNET_IFACE_COUNT {
            self.set_last_fail_cause(slot, DATA_CALL_FAIL_INSUFFICIENT_RESOURCES);
            return None;
        }

        let mux_id = (iface_idx as u8) + 1;
        // Acquire exclusive in-use reference on mux_id until rollback or unlocked teardown finishes.
        self.inc_mux_ref(mux_id);
        let iface_name = format!("rmnet_data{iface_idx}");

        let clamped_mtu_v4 = if mtu_v4 < 0 { 0 } else { mtu_v4 };
        let clamped_mtu_v6 = if mtu_v6 <= 0 {
            0
        } else if mtu_v6 < MIN_IPV6_MTU {
            MIN_IPV6_MTU
        } else {
            mtu_v6
        };
        let fallback_pkt_handle = self.allocate_pkt_handle();
        let call_token = self.alloc_call_token();
        let epoch = self.slot_epoch[slot];
        let txn_base = self.alloc_qmi_txn();
        self.next_qmi_txn = self.next_qmi_txn.wrapping_add(64);
        if self.next_qmi_txn == 0 {
            self.next_qmi_txn = 1;
        }

        let placeholder = DataCallRecord {
            cid,
            active: 0,
            iface_name: iface_name.clone(),
            ipv4_addr: String::new(),
            ipv6_addr: String::new(),
            dns_v4: String::new(),
            dns_v6: String::new(),
            gateway_v4: String::new(),
            gateway_v6: String::new(),
            pcscf_v4: String::new(),
            pcscf_v6: String::new(),
            prefix_v4: 0,
            prefix_v6: 0,
            mtu_v4: clamped_mtu_v4,
            mtu_v6: clamped_mtu_v6,
            pkt_data_handle: 0,
            pkt_data_handle_v6: 0,
            mux_id,
            ephemeral_profile_idx: None,
            fail_cause: DATA_CALL_FAIL_NONE,
        };
        self.data_calls[cid_idx] = Some(DataCallEntry {
            slot,
            call_token,
            apn: String::from(apn),
            v4_active: 0,
            v6_active: 0,
            pending_rt_txn_v4: 0,
            pending_rt_txn_v6: 0,
            pending_dorm_txn_v4: 0,
            pending_dorm_txn_v6: 0,
            record: placeholder,
            wds_ep: None,
            wds_v4_sock: None,
            wds_v6_sock: None,
            ip4_raw: None,
            _gw4_raw: None,
            ip6_raw: None,
            _gw6_raw: None,
        });

        Some(ReservedDataCall {
            cid,
            slot,
            mux_id,
            iface_name,
            clamped_mtu_v4,
            clamped_mtu_v6,
            fallback_pkt_handle,
            wda_initialized: self.wda_initialized,
            default_epid: self.default_epid,
            ll_enabled: self.ll_enabled,
            txn_base,
            call_token,
            epoch,
            report_dormancy,
            needs_stale_reclaim,
        })
    }

    /// Convenience wrapper around [`Self::reserve_data_call_slot_ex`].
    pub fn reserve_data_call_slot(
        &mut self,
        slot: usize,
        mtu_v4: i32,
        mtu_v6: i32,
    ) -> Option<ReservedDataCall> {
        self.reserve_data_call_slot_ex(slot, "", mtu_v4, mtu_v6, 0, true)
    }

    /// Executes the blocking QMI WDA + WDS + Netlink `rmnet` bring-up outside `RUNTIME` lock.
    /// Returns `Ok(CompletedDataCall)` or `Err(mapped_aidl_fail_cause)` (per-call error,
    /// avoiding shared per-slot fail-cause clobber under concurrent `setupDataCall`).
    ///
    /// Never commits `active = 2` if `WDS_GET_RUNTIME_SETTINGS` or Netlink setup fails;
    /// immediately tears down `rmnet_dataN`, stops WDS handles, and deletes any ephemeral profile.
    pub fn bring_up_data_call_blocking(
        reserved: ReservedDataCall,
        params: &DataCallParams<'_>,
    ) -> Result<CompletedDataCall, i32> {
        let mut txn_c = reserved.txn_base;
        let mut wda_initialized = reserved.wda_initialized;
        let mut wda_negotiated: Option<WdaNegotiatedFormat> = None;
        let mut default_epid = reserved.default_epid;
        let mut ll_enabled = reserved.ll_enabled;
        let mut clamped_mtu_v4 = reserved.clamped_mtu_v4;
        let mut clamped_mtu_v6 = reserved.clamped_mtu_v6;

        // Reclaim stale IFF_UP interface OUTSIDE RUNTIME.lock() if flagged during reservation.
        if reserved.needs_stale_reclaim {
            crate::ffi::log_rild(&format!(
                "Reclaiming stale IFF_UP interface {} outside lock",
                reserved.iface_name
            ));
            if let (Some(ifidx), Ok(mut nl)) =
                (rmnet::iface_index(&reserved.iface_name), NetlinkRmnet::open())
            {
                nl.teardown_rmnet_iface(ifidx, None, None);
            }
        }

        let mut pkt_data_handle = 0u32;
        let mut pkt_data_handle_v6 = 0u32;
        let mut wds_v4_sock: Option<QrtrSocket> = None;
        let mut wds_v6_sock: Option<QrtrSocket> = None;

        let mut ipv4_addr = String::new();
        let mut ipv6_addr = String::new();
        let mut dns_v4 = String::new();
        let mut dns_v6 = String::new();
        let mut gateway_v4 = String::new();
        let mut gateway_v6 = String::new();
        let mut pcscf_v4 = String::new();
        let mut pcscf_v6 = String::new();
        let mut prefix_v4 = 0u8;
        let mut prefix_v6 = 0u8;
        let mut ip4_raw: Option<[u8; 4]> = None;
        let mut gw4_raw: Option<[u8; 4]> = None;
        let mut ip6_raw: Option<[u8; 16]> = None;
        let mut gw6_raw: Option<[u8; 16]> = None;

        // Android PdpProtocolType: 0 = IP (v4 only), 1 = IPV6 (v6 only), 2+ = IPV4V6 (dual-stack)
        let want_v4 = params.protocol != 1;
        let want_v6 = params.protocol != 0;

        let Ok(mut sock_v4) = QrtrSocket::open() else {
            return Err(DATA_CALL_FAIL_ERROR_UNSPECIFIED);
        };
        let Some(wds_ep) =
            Self::discover_service(&mut sock_v4, QMI_SVC_WDS, QRTR_LOOKUP_TIMEOUT_MS)
        else {
            return Err(DATA_CALL_FAIL_ERROR_UNSPECIFIED);
        };

        if !wda_initialized {
            if let Ok((neg, epid, ll_en)) = Self::ensure_wda_initialized_blocking(&mut txn_c) {
                wda_initialized = true;
                wda_negotiated = Some(neg);
                default_epid = epid;
                ll_enabled = ll_en;
            }
        }
        let _ = sock_v4.send_lookup(QMI_SVC_DSD, 0);

        // Resolve profile on a dedicated lookup socket so sock_v4 stays clean for BIND_MUX_DATA_PORT.
        let mut resolved = if let Ok(mut prof_sock) = QrtrSocket::open() {
            Self::resolve_wds_profile_blocking(
                &mut txn_c,
                &mut prof_sock,
                wds_ep,
                reserved.slot,
                params,
                None,
            )
        } else {
            Self::resolve_wds_profile_blocking(
                &mut txn_c,
                &mut sock_v4,
                wds_ep,
                reserved.slot,
                params,
                None,
            )
        };

        let mut last_fail_cause = DATA_CALL_FAIL_ERROR_UNSPECIFIED;

        let mut v4_res: Option<(u32, WdsRuntimeSettings)> = if want_v4 {
            match Self::start_wds_family_blocking(
                &mut txn_c,
                &mut sock_v4,
                wds_ep,
                reserved.slot,
                default_epid,
                reserved.mux_id,
                reserved.report_dormancy,
                params,
                &resolved,
                false,
            ) {
                Ok(ok) => Some(ok),
                Err(cause) => {
                    last_fail_cause = cause;
                    None
                }
            }
        } else {
            None
        };

        let mut v6_res: Option<(u32, WdsRuntimeSettings)> = None;
        if want_v6 {
            if let Ok(mut sock_v6) = QrtrSocket::open() {
                let _ = sock_v6.send_lookup(QMI_SVC_WDS, 0);
                match Self::start_wds_family_blocking(
                    &mut txn_c,
                    &mut sock_v6,
                    wds_ep,
                    reserved.slot,
                    default_epid,
                    reserved.mux_id,
                    reserved.report_dormancy,
                    params,
                    &resolved,
                    true,
                ) {
                    Ok(ok) => {
                        v6_res = Some(ok);
                        wds_v6_sock = Some(sock_v6);
                    }
                    Err(cause) => {
                        if v4_res.is_none() {
                            last_fail_cause = cause;
                        }
                    }
                }
            }
        }

        // Fallback: if carrier rejected explicit internet APN string, clean up any ephemeral profile
        // and retry default attach profile on FRESH WDS QRTR sockets (never reusing an already-bound
        // socket where `BIND_MUX_DATA_PORT` / `BIND_SUBSCRIPTION` already ran).
        // Never fall back to the default internet attach profile for special APNs (ims/sos/emergency/xcap),
        // or a transient IMS failure would hijack the internet PDN without P-CSCF and suppress IMS retry.
        if v4_res.is_none()
            && v6_res.is_none()
            && !params.apn.is_empty()
            && !is_special_non_fallback_apn(params.apn)
        {
            if let Some(eph_idx) = resolved.ephemeral_profile_idx.take() {
                Self::delete_ephemeral_profile_blocking(&mut txn_c, &mut sock_v4, wds_ep, eph_idx);
            }
            if let Ok(mut prof_sock) = QrtrSocket::open() {
                resolved = Self::resolve_wds_profile_blocking(
                    &mut txn_c,
                    &mut prof_sock,
                    wds_ep,
                    reserved.slot,
                    params,
                    Some(""),
                );
            } else {
                resolved = Self::resolve_wds_profile_blocking(
                    &mut txn_c,
                    &mut sock_v4,
                    wds_ep,
                    reserved.slot,
                    params,
                    Some(""),
                );
            }
            if want_v4 {
                if let Ok(fresh_v4) = QrtrSocket::open() {
                    sock_v4 = fresh_v4;
                    let _ = sock_v4.send_lookup(QMI_SVC_WDS, 0);
                }
                match Self::start_wds_family_blocking(
                    &mut txn_c,
                    &mut sock_v4,
                    wds_ep,
                    reserved.slot,
                    default_epid,
                    reserved.mux_id,
                    reserved.report_dormancy,
                    params,
                    &resolved,
                    false,
                ) {
                    Ok(ok) => v4_res = Some(ok),
                    Err(cause) => last_fail_cause = cause,
                }
            }
            if want_v6 {
                if let Ok(mut sock_v6) = QrtrSocket::open() {
                    let _ = sock_v6.send_lookup(QMI_SVC_WDS, 0);
                    match Self::start_wds_family_blocking(
                        &mut txn_c,
                        &mut sock_v6,
                        wds_ep,
                        reserved.slot,
                        default_epid,
                        reserved.mux_id,
                        reserved.report_dormancy,
                        params,
                        &resolved,
                        true,
                    ) {
                        Ok(ok) => {
                            v6_res = Some(ok);
                            wds_v6_sock = Some(sock_v6);
                        }
                        Err(cause) => {
                            if v4_res.is_none() {
                                last_fail_cause = cause;
                            }
                        }
                    }
                }
            }
        }

        if v4_res.is_none() && v6_res.is_none() {
            if let Some(eph_idx) = resolved.ephemeral_profile_idx {
                Self::delete_ephemeral_profile_blocking(&mut txn_c, &mut sock_v4, wds_ep, eph_idx);
            }
            return Err(last_fail_cause);
        }

        if let Some((h4, rt4)) = v4_res {
            pkt_data_handle = h4;
            wds_v4_sock = Some(sock_v4);
            if let Some(ip) = rt4.ipv4_addr {
                ip4_raw = Some(ip);
                prefix_v4 = rt4.ipv4_prefix;
                ipv4_addr = format!("{}/{}", format_ipv4(ip), prefix_v4);
            }
            if let Some(gw) = rt4.ipv4_gw {
                gw4_raw = Some(gw);
                gateway_v4 = format_ipv4(gw);
            }
            match (rt4.dns_v4_primary, rt4.dns_v4_secondary) {
                (Some(d1), Some(d2)) => {
                    dns_v4 = format!("{},{}", format_ipv4(d1), format_ipv4(d2));
                }
                (Some(d1), None) => dns_v4 = format_ipv4(d1),
                (None, Some(d2)) => dns_v4 = format_ipv4(d2),
                (None, None) => {}
            }
            for ip in &rt4.pcscf_v4 {
                if !pcscf_v4.is_empty() {
                    pcscf_v4.push(',');
                }
                pcscf_v4.push_str(&format_ipv4(*ip));
            }
            for ip in &rt4.pcscf_v6 {
                if !pcscf_v6.is_empty() {
                    pcscf_v6.push(',');
                }
                pcscf_v6.push_str(&format_ipv6(*ip));
            }
            if let Some(m) = rt4.mtu {
                if m > 0 {
                    clamped_mtu_v4 = rmnet::clamp_mtu(m, false) as i32;
                }
            }
        } else {
            clamped_mtu_v4 = 0;
        }

        if let Some((h6, rt6)) = v6_res {
            pkt_data_handle_v6 = h6;
            if let Some((ip, pfx)) = rt6.ipv6_addr {
                ip6_raw = Some(ip);
                prefix_v6 = pfx;
                ipv6_addr = format!("{}/{}", format_ipv6(ip), pfx);
            }
            if let Some((gw, _)) = rt6.ipv6_gw {
                gw6_raw = Some(gw);
                gateway_v6 = format_ipv6(gw);
            }
            match (rt6.dns_v6_primary, rt6.dns_v6_secondary) {
                (Some(d1), Some(d2)) => {
                    dns_v6 = format!("{},{}", format_ipv6(d1), format_ipv6(d2));
                }
                (Some(d1), None) => dns_v6 = format_ipv6(d1),
                (None, Some(d2)) => dns_v6 = format_ipv6(d2),
                (None, None) => {}
            }
            if pcscf_v6.is_empty() {
                for ip in &rt6.pcscf_v6 {
                    if !pcscf_v6.is_empty() {
                        pcscf_v6.push(',');
                    }
                    pcscf_v6.push_str(&format_ipv6(*ip));
                }
            }
            if pcscf_v4.is_empty() {
                for ip in &rt6.pcscf_v4 {
                    if !pcscf_v4.is_empty() {
                        pcscf_v4.push(',');
                    }
                    pcscf_v4.push_str(&format_ipv4(*ip));
                }
            }
            if let Some(m) = rt6.mtu {
                if m > 0 {
                    clamped_mtu_v6 = rmnet::clamp_mtu(m, true) as i32;
                }
            }
        } else {
            clamped_mtu_v6 = 0;
        }

        // Configure Linux datarmnet interface via Netlink (link + IP only; netd owns routing).
        // Must succeed; otherwise immediately clean up rmnet_dataN + WDS sockets + ephemeral profile.
        let mut netlink_ok = false;
        let mut created_ifindex: Option<u32> = None;

        match (rmnet::iface_index("rmnet_ipa0"), NetlinkRmnet::open()) {
            (Some(parent_idx), Ok(mut nl)) => {
                let effective_v4_mtu = if ip4_raw.is_some() {
                    clamped_mtu_v4.max(0) as u32
                } else {
                    0
                };
                let effective_v6_mtu = if ip6_raw.is_some() {
                    clamped_mtu_v6.max(0) as u32
                } else {
                    0
                };
                let link_mtu = effective_v4_mtu.max(effective_v6_mtu);
                match nl.create_rmnet_link(parent_idx, reserved.mux_id, link_mtu, ll_enabled) {
                    Ok(ifindex) => {
                        created_ifindex = Some(ifindex);
                        let mux_ok = net_ioctl::add_rmnet_mux_channel(
                            "rmnet_ipa0",
                            reserved.mux_id,
                            &reserved.iface_name,
                        );
                        crate::ffi::log_rild(&format!(
                            "Data call netlink setup: iface={} ifindex={} mux={} mtu={} add_mux_ok={} v4={} v6={}",
                            reserved.iface_name,
                            ifindex,
                            reserved.mux_id,
                            link_mtu,
                            mux_ok,
                            ip4_raw.is_some(),
                            ip6_raw.is_some()
                        ));
                        let v4_ok = match ip4_raw {
                            Some(ip4) => nl
                                .bring_up_v4(ifindex, ip4, prefix_v4, effective_v4_mtu)
                                .map_err(|e| {
                                    crate::ffi::log_rild(&format!(
                                        "Netlink bring_up_v4 failed iface={} ifindex={} err={}",
                                        reserved.iface_name, ifindex, e
                                    ));
                                })
                                .is_ok(),
                            None => true,
                        };
                        let v6_ok = match ip6_raw {
                            Some(ip6) => nl
                                .bring_up_v6(ifindex, ip6, prefix_v6, link_mtu)
                                .map_err(|e| {
                                    crate::ffi::log_rild(&format!(
                                        "Netlink bring_up_v6 failed iface={} ifindex={} err={}",
                                        reserved.iface_name, ifindex, e
                                    ));
                                })
                                .is_ok(),
                            None => true,
                        };
                        netlink_ok = v4_ok && v6_ok;
                        if netlink_ok {
                            rmnet::configure_rmnet_rps(&reserved.iface_name);
                        }
                        crate::ffi::log_rild(&format!(
                            "Data call netlink done: iface={} ifindex={} v4_ok={} v6_ok={}",
                            reserved.iface_name, ifindex, v4_ok, v6_ok
                        ));
                    }
                    Err(e) => {
                        crate::ffi::log_rild(&format!(
                            "Netlink create_rmnet_link failed iface={} parent={} mux={} err={}",
                            reserved.iface_name, parent_idx, reserved.mux_id, e
                        ));
                    }
                }
            }
            (None, _) => {
                crate::ffi::log_rild(&format!(
                    "Netlink setup failed for {}: rmnet_ipa0 iface_index not found",
                    reserved.iface_name
                ));
            }
            (Some(_), Err(e)) => {
                crate::ffi::log_rild(&format!(
                    "Netlink open failed for {}: err={}",
                    reserved.iface_name, e
                ));
            }
        }

        if !netlink_ok {
            if let (Some(ifindex), Ok(mut nl)) = (created_ifindex, NetlinkRmnet::open()) {
                nl.teardown_rmnet_iface(
                    ifindex,
                    ip4_raw.map(|a| (a, prefix_v4)),
                    ip6_raw.map(|a| (a, prefix_v6)),
                );
            }
            if pkt_data_handle != 0 {
                if let Some(ref mut s4) = wds_v4_sock {
                    let txn_stop = Self::alloc_txn_local(&mut txn_c);
                    let req_stop =
                        qmi_codecs::encode_wds_stop_network_iface(txn_stop, pkt_data_handle);
                    let _ = Self::send_qmi_and_wait(
                        s4,
                        wds_ep,
                        &req_stop,
                        QMI_WDS_STOP_NETWORK_INTERFACE,
                        txn_stop,
                        QMI_WAIT_TIMEOUT_MS,
                    );
                }
            }
            if pkt_data_handle_v6 != 0 {
                if let Some(ref mut s6) = wds_v6_sock {
                    let txn_stop = Self::alloc_txn_local(&mut txn_c);
                    let req_stop =
                        qmi_codecs::encode_wds_stop_network_iface(txn_stop, pkt_data_handle_v6);
                    let _ = Self::send_qmi_and_wait(
                        s6,
                        wds_ep,
                        &req_stop,
                        QMI_WDS_STOP_NETWORK_INTERFACE,
                        txn_stop,
                        QMI_WAIT_TIMEOUT_MS,
                    );
                }
            }
            if let Some(eph_idx) = resolved.ephemeral_profile_idx {
                if let Some(ref mut s) = wds_v4_sock.as_mut().or(wds_v6_sock.as_mut()) {
                    Self::delete_ephemeral_profile_blocking(&mut txn_c, s, wds_ep, eph_idx);
                }
            }
            return Err(DATA_CALL_FAIL_ERROR_UNSPECIFIED);
        }

        let v4_active = if pkt_data_handle != 0 { 2 } else { 0 };
        let v6_active = if pkt_data_handle_v6 != 0 { 2 } else { 0 };
        let record = DataCallRecord {
            cid: reserved.cid,
            active: 2,
            iface_name: reserved.iface_name,
            ipv4_addr,
            ipv6_addr,
            dns_v4,
            dns_v6,
            gateway_v4,
            gateway_v6,
            pcscf_v4,
            pcscf_v6,
            prefix_v4,
            prefix_v6,
            mtu_v4: clamped_mtu_v4,
            mtu_v6: clamped_mtu_v6,
            pkt_data_handle,
            pkt_data_handle_v6,
            mux_id: reserved.mux_id,
            ephemeral_profile_idx: resolved.ephemeral_profile_idx,
            fail_cause: DATA_CALL_FAIL_NONE,
        };

        Ok(CompletedDataCall {
            cid: reserved.cid,
            call_token: reserved.call_token,
            epoch: reserved.epoch,
            wda_initialized,
            wda_negotiated,
            default_epid,
            ll_enabled,
            entry: DataCallEntry {
                slot: reserved.slot,
                call_token: reserved.call_token,
                apn: String::from(params.apn),
                v4_active,
                v6_active,
                pending_rt_txn_v4: 0,
                pending_rt_txn_v6: 0,
                pending_dorm_txn_v4: 0,
                pending_dorm_txn_v6: 0,
                record,
                wds_ep: Some(wds_ep),
                wds_v4_sock,
                wds_v6_sock,
                ip4_raw,
                _gw4_raw: gw4_raw,
                ip6_raw,
                _gw6_raw: gw6_raw,
            },
        })
    }

    /// Commits a completed data call into the engine if and only if its `(slot_epoch,
    /// call_token)` reservation is still valid.
    ///
    /// If client death, radio power-off, deactivation, or SSR invalidated the reservation
    /// while blocking QMI/Netlink bring-up ran, returns `Err(DetachedDataCall)` (marking
    /// `mux_tearing_down` only when no newer call owns that mux) so the caller tears down
    /// the aborted call completely outside `RUNTIME.lock()`.
    pub fn commit_data_call(
        &mut self,
        completed: CompletedDataCall,
    ) -> Result<i32, DetachedDataCall> {
        let slot = completed.entry.slot;
        let idx = completed.cid as usize;
        let reservation_valid = slot < MAX_SIM_SLOTS
            && idx < MAX_DATA_CALLS
            && self.slot_epoch[slot] == completed.epoch
            && self.data_calls[idx]
                .as_ref()
                .is_some_and(|e| e.call_token == completed.call_token);

        if !reservation_valid {
            // Ownership of the mux_in_use refcount acquired at reservation transfers
            // directly into DetachedDataCall: NO other call could have been assigned
            // this mux_id while this bring-up was in flight, so unlocked teardown is
            // guaranteed exclusive and safe!
            let mux_bit = Self::mux_id_bit(completed.entry.record.mux_id);
            return Err(DetachedDataCall {
                slot,
                cid: completed.cid,
                mux_bit,
                entry: completed.entry,
            });
        }

        if completed.wda_initialized {
            self.wda_initialized = true;
            self.ll_enabled = completed.ll_enabled;
        }
        if let Some(neg) = completed.wda_negotiated {
            self.wda_negotiated = Some(neg);
        }
        if completed.default_epid != 0 {
            self.default_epid = completed.default_epid;
        }
        self.set_last_fail_cause(slot, completed.entry.record.fail_cause);
        cache_net_info(&completed.entry.record);
        self.data_calls[idx] = Some(completed.entry);
        Ok(completed.cid)
    }

    /// Releases a previously reserved CID slot and its exclusive `mux_in_use` refcount
    /// if blocking bring-up failed — verified by `call_token` so a stale failed bring-up
    /// can NEVER clobber a newer call that reused `cid`.
    pub fn rollback_data_call_slot(
        &mut self,
        cid: i32,
        call_token: u64,
        mux_id: u8,
        fail_cause: i32,
    ) {
        self.release_mux_ref(mux_id);
        if let Ok(idx) = usize::try_from(cid) {
            if idx < MAX_DATA_CALLS {
                if self.data_calls[idx]
                    .as_ref()
                    .is_some_and(|e| e.call_token == call_token)
                {
                    if let Some(entry) = self.data_calls[idx].take() {
                        self.set_last_fail_cause(entry.slot, fail_cause);
                    }
                }
            }
        }
    }

    /// Allocates a data call slot (`0..20`) and a unique, unoccupied `rmnet_data0..7`
    /// interface (`mux_id = 1..=8`), clamping any non-zero IPv6 MTU to at least `1280` bytes.
    pub fn setup_data_call(
        &mut self,
        slot: usize,
        apn: &str,
        mtu_v4: i32,
        mtu_v6: i32,
    ) -> Option<i32> {
        let params = DataCallParams {
            apn,
            protocol: 2, // IPV4V6
            auth_type: 0,
            user: "",
            password: "",
            profile_id: -1,
            mtu_v4,
            mtu_v6,
        };
        let up_mask = Self::probe_rmnet_up_mask();
        let reserved = self.reserve_data_call_slot_ex(slot, apn, mtu_v4, mtu_v6, up_mask, true)?;
        let cid = reserved.cid;
        let call_token = reserved.call_token;
        let mux_id = reserved.mux_id;
        match Self::bring_up_data_call_blocking(reserved, &params) {
            Ok(done) => match self.commit_data_call(done) {
                Ok(committed_cid) => Some(committed_cid),
                Err(detached) => {
                    let bit = Self::teardown_detached_call_blocking(detached, false);
                    self.finish_mux_teardown(bit);
                    None
                }
            },
            Err(cause) => {
                self.rollback_data_call_slot(cid, call_token, mux_id, cause);
                None
            }
        }
    }

    /// Deactivates and frees the data call identified by `cid`.
    /// Production FFI calls [`Self::take_data_call`] under lock and
    /// [`Self::teardown_detached_call_blocking`] outside `RUNTIME.lock()`.
    pub fn deactivate_data_call(&mut self, cid: i32) -> bool {
        let Some(detached) = self.take_data_call(cid, None) else {
            return false;
        };
        let bit = Self::teardown_detached_call_blocking(detached, false);
        self.finish_mux_teardown(bit);
        true
    }

    /// Returns the active `DataCallRecord` for `cid`, if present.
    pub fn get_data_call(&self, cid: i32) -> Option<&DataCallRecord> {
        let idx = usize::try_from(cid).ok()?;
        self.data_calls
            .get(idx)
            .and_then(|entry| entry.as_ref())
            .map(|entry| &entry.record)
    }

    /// Returns the APN associated with an active data call `cid`, if present.
    pub fn get_data_call_apn(&self, cid: i32) -> Option<&str> {
        let idx = usize::try_from(cid).ok()?;
        self.data_calls
            .get(idx)
            .and_then(|entry| entry.as_ref())
            .map(|entry| entry.apn.as_str())
    }

    /// Returns the SIM slot index associated with an active data call `cid`, if present.
    pub fn get_data_call_slot(&self, cid: i32) -> Option<usize> {
        let idx = usize::try_from(cid).ok()?;
        self.data_calls
            .get(idx)
            .and_then(|entry| entry.as_ref())
            .map(|entry| entry.slot)
    }

    /// Returns the number of currently active (committed, `active > 0`) data calls.
    pub fn active_data_call_count(&self) -> usize {
        self.data_calls
            .iter()
            .flatten()
            .filter(|e| e.record.active > 0)
            .count()
    }

    /// Sets the preferred network type bitmap (`RadioAccessFamily` bitmask) for `slot`.
    pub fn set_preferred_network_bitmap(&mut self, slot: usize, bitmap: u32) {
        if let Some(s) = self.slots.get_mut(slot) {
            s.preferred_network_bitmap = bitmap;
        }
    }

    /// Returns the preferred network type bitmap for `slot`, or `0` if out of range.
    pub fn get_preferred_network_bitmap(&self, slot: usize) -> u32 {
        self.slots
            .get(slot)
            .map(|s| s.preferred_network_bitmap)
            .unwrap_or(0)
    }

    fn allocate_pkt_handle(&mut self) -> u32 {
        let handle = self.next_pkt_handle;
        self.next_pkt_handle = self.next_pkt_handle.wrapping_add(1);
        if self.next_pkt_handle == 0 {
            self.next_pkt_handle = 1;
        }
        handle
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn enum_discriminants_match_aidl_v3() {
        assert_eq!(RegState::NotRegMtNotSearching as i32, 0);
        assert_eq!(RegState::RegHome as i32, 1);
        assert_eq!(RegState::NotRegMtSearching as i32, 2);
        assert_eq!(RegState::RegDenied as i32, 3);
        assert_eq!(RegState::Unknown as i32, 4);
        assert_eq!(RegState::RegRoaming as i32, 5);

        assert_eq!(RadioTech::Unknown as i32, 0);
        assert_eq!(RadioTech::Gprs as i32, 1);
        assert_eq!(RadioTech::Edge as i32, 2);
        assert_eq!(RadioTech::Umts as i32, 3);
        assert_eq!(RadioTech::Hsdpa as i32, 9);
        assert_eq!(RadioTech::Hsupa as i32, 10);
        assert_eq!(RadioTech::Hspa as i32, 11);
        assert_eq!(RadioTech::Lte as i32, 14);
        assert_eq!(RadioTech::Hspap as i32, 15);
        assert_eq!(RadioTech::Gsm as i32, 16);
        assert_eq!(RadioTech::Iwlan as i32, 18);
        assert_eq!(RadioTech::LteCa as i32, 19);
        assert_eq!(RadioTech::Nr as i32, 20);
    }

    #[test]
    fn registration_dsds_isolation_and_bounds() {
        let mut engine = NetworkDataEngine::new();
        assert_eq!(
            engine.get_reg_state(0),
            (
                RegState::NotRegMtNotSearching,
                RegState::NotRegMtNotSearching,
                RadioTech::Unknown
            )
        );

        engine.update_registration(0, RegState::RegHome, RegState::RegHome, RadioTech::Nr);
        engine.update_registration(
            1,
            RegState::RegRoaming,
            RegState::NotRegMtSearching,
            RadioTech::Lte,
        );
        engine.update_registration(2, RegState::RegDenied, RegState::RegDenied, RadioTech::Gsm);

        assert_eq!(
            engine.get_reg_state(0),
            (RegState::RegHome, RegState::RegHome, RadioTech::Nr)
        );
        assert_eq!(
            engine.get_reg_state(1),
            (
                RegState::RegRoaming,
                RegState::NotRegMtSearching,
                RadioTech::Lte
            )
        );
        assert_eq!(
            engine.get_reg_state(99),
            (RegState::Unknown, RegState::Unknown, RadioTech::Unknown)
        );
    }

    #[test]
    fn signal_and_operator_per_slot() {
        let mut engine = NetworkDataEngine::new();
        assert_eq!(engine.get_signal(0), NetworkSignal::default());
        assert!(engine.get_operator(0).is_none());

        let sig0 = NetworkSignal {
            lte_rsrp: -92,
            lte_rsrq: -10,
            lte_rssnr: 150,
            nr_ss_rsrp: -85,
            nr_ss_sinr: 22,
            gsm_rssi: -70,
        };
        engine.update_signal(0, sig0);
        engine.update_signal(5, sig0);
        assert_eq!(engine.get_signal(0), sig0);
        assert_eq!(engine.get_signal(1), NetworkSignal::default());
        assert_eq!(engine.get_signal(5), NetworkSignal::default());

        let op1 = OperatorInfo {
            alpha_long: "Telkomsel".to_string(),
            alpha_short: "TSEL".to_string(),
            numeric: "51010".to_string(),
        };
        engine.set_operator(1, op1.clone());
        assert!(engine.get_operator(0).is_none());
        assert_eq!(engine.get_operator(1), Some(&op1));
        assert!(engine.get_operator(2).is_none());
    }

    #[test]
    fn preferred_network_bitmap_per_slot() {
        let mut engine = NetworkDataEngine::new();
        assert_eq!(engine.get_preferred_network_bitmap(0), 0);
        assert_eq!(engine.get_preferred_network_bitmap(1), 0);

        engine.set_preferred_network_bitmap(0, 0x0008_4000);
        engine.set_preferred_network_bitmap(1, 0x0000_4000);
        engine.set_preferred_network_bitmap(3, 0xFFFF_FFFF);

        assert_eq!(engine.get_preferred_network_bitmap(0), 0x0008_4000);
        assert_eq!(engine.get_preferred_network_bitmap(1), 0x0000_4000);
        assert_eq!(engine.get_preferred_network_bitmap(3), 0);
    }

    fn commit_reserved_for_test(
        engine: &mut NetworkDataEngine,
        slot: usize,
        apn: &str,
        mtu_v4: i32,
        mtu_v6: i32,
    ) -> Option<i32> {
        let reserved = engine.reserve_data_call_slot_ex(slot, apn, mtu_v4, mtu_v6, 0, true)?;
        let record = DataCallRecord {
            cid: reserved.cid,
            active: 2,
            iface_name: reserved.iface_name,
            ipv4_addr: String::new(),
            ipv6_addr: String::new(),
            dns_v4: String::new(),
            dns_v6: String::new(),
            gateway_v4: String::new(),
            gateway_v6: String::new(),
            pcscf_v4: String::new(),
            pcscf_v6: String::new(),
            prefix_v4: 0,
            prefix_v6: 0,
            mtu_v4: reserved.clamped_mtu_v4,
            mtu_v6: reserved.clamped_mtu_v6,
            pkt_data_handle: reserved.fallback_pkt_handle,
            pkt_data_handle_v6: 0,
            mux_id: reserved.mux_id,
            ephemeral_profile_idx: None,
            fail_cause: DATA_CALL_FAIL_NONE,
        };
        engine
            .commit_data_call(CompletedDataCall {
                cid: reserved.cid,
                call_token: reserved.call_token,
                epoch: reserved.epoch,
                wda_initialized: reserved.wda_initialized,
                wda_negotiated: None,
                default_epid: reserved.default_epid,
                ll_enabled: false,
                entry: DataCallEntry {
                    slot: reserved.slot,
                    call_token: reserved.call_token,
                    apn: String::from(apn),
                    v4_active: 2,
                    v6_active: 0,
                    pending_rt_txn_v4: 0,
                    pending_rt_txn_v6: 0,
                    pending_dorm_txn_v4: 0,
                    pending_dorm_txn_v6: 0,
                    record,
                    wds_ep: None,
                    wds_v4_sock: None,
                    wds_v6_sock: None,
                    ip4_raw: None,
                    _gw4_raw: None,
                    ip6_raw: None,
                    _gw6_raw: None,
                },
            })
            .ok()
    }

    #[test]
    fn setup_data_call_ipv6_mtu_clamping_and_iface_mapping() {
        let mut engine = NetworkDataEngine::new();

        let cid0 = commit_reserved_for_test(&mut engine, 0, "internet", 1500, 1200).unwrap();
        assert_eq!(cid0, 0);
        let rec0 = engine.get_data_call(cid0).unwrap();
        assert_eq!(rec0.cid, 0);
        assert_eq!(rec0.active, 2);
        assert_eq!(rec0.iface_name, "rmnet_data0");
        assert_eq!(rec0.mtu_v4, 1500);
        assert_eq!(rec0.mtu_v6, 1280);
        assert_eq!(rec0.mux_id, 1);
        assert_eq!(rec0.pkt_data_handle, 1);
        assert_eq!(engine.get_data_call_apn(cid0), Some("internet"));
        assert_eq!(engine.get_data_call_slot(cid0), Some(0));

        let cid1 = commit_reserved_for_test(&mut engine, 1, "ims", 1420, 0).unwrap();
        assert_eq!(cid1, 1);
        let rec1 = engine.get_data_call(cid1).unwrap();
        assert_eq!(rec1.iface_name, "rmnet_data1");
        assert_eq!(rec1.mtu_v6, 0);
        assert_eq!(rec1.mux_id, 2);
        assert_eq!(engine.get_data_call_slot(cid1), Some(1));

        let cid2 = commit_reserved_for_test(&mut engine, 0, "xcap", 1500, 1440).unwrap();
        assert_eq!(engine.get_data_call(cid2).unwrap().mtu_v6, 1440);

        assert!(commit_reserved_for_test(&mut engine, 2, "internet", 1500, 1500).is_none());

        // Without live QRTR/WDS on host, setup_data_call must fail cleanly (no offline active=2 fallback).
        assert!(engine.setup_data_call(0, "internet", 1500, 1200).is_none());
    }

    #[test]
    fn data_call_capacity_wrap_and_reuse() {
        let mut engine = NetworkDataEngine::new();

        for expected_cid in 0..RMNET_IFACE_COUNT as i32 {
            let cid = commit_reserved_for_test(
                &mut engine,
                expected_cid as usize % MAX_SIM_SLOTS,
                "internet",
                1500,
                1500,
            )
            .unwrap();
            assert_eq!(cid, expected_cid);
            let rec = engine.get_data_call(cid).unwrap();
            let expected_iface = format!("rmnet_data{}", expected_cid);
            assert_eq!(rec.iface_name, expected_iface);
            assert_eq!(rec.mux_id, (expected_cid as u8) + 1);
        }

        assert_eq!(engine.active_data_call_count(), RMNET_IFACE_COUNT);
        assert!(commit_reserved_for_test(&mut engine, 0, "mms", 1500, 1500).is_none());

        assert!(engine.deactivate_data_call(3));
        assert!(!engine.deactivate_data_call(3));
        assert!(!engine.deactivate_data_call(-1));
        assert!(!engine.deactivate_data_call(MAX_DATA_CALLS as i32));
        assert!(engine.get_data_call(3).is_none());
        assert_eq!(engine.active_data_call_count(), RMNET_IFACE_COUNT - 1);

        let reused = commit_reserved_for_test(&mut engine, 1, "mms", 1400, 1000).unwrap();
        assert_eq!(reused, 3);
        let rec3 = engine.get_data_call(3).unwrap();
        assert_eq!(rec3.iface_name, "rmnet_data3");
        assert_eq!(rec3.mux_id, 4);
        assert_eq!(rec3.mtu_v6, 1280);
        assert_eq!(engine.active_data_call_count(), RMNET_IFACE_COUNT);
    }

    #[test]
    fn wda_set_data_format_encodes_sm8735_qmap_v5_params_and_omits_0x19() {
        let frame = encode_wda_set_data_format(42);
        let (hdr, payload) = qmi_codecs::decode_frame(&frame).unwrap();
        assert_eq!(hdr.msg_id, QMI_WDA_SET_DATA_FORMAT);
        assert_eq!(hdr.txn_id, 42);
        assert_eq!(qmi_codecs::find_tlv(payload, 0x11), Some(&2u32.to_le_bytes()[..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x12), Some(&9u32.to_le_bytes()[..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x13), Some(&9u32.to_le_bytes()[..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x15), Some(&63u32.to_le_bytes()[..]));
        assert_eq!(
            qmi_codecs::find_tlv(payload, 0x16),
            Some(&64844u32.to_le_bytes()[..])
        );
        let ep = qmi_codecs::find_tlv(payload, 0x17).unwrap();
        assert_eq!(&ep[0..4], &4u32.to_le_bytes());
        assert_eq!(&ep[4..8], &1u32.to_le_bytes());
        assert_eq!(qmi_codecs::find_tlv(payload, 0x19), None);
        assert_eq!(qmi_codecs::find_tlv(payload, 0x1A), Some(&[1u8][..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x1B), Some(&32u32.to_le_bytes()[..]));
        assert_eq!(
            qmi_codecs::find_tlv(payload, 0x1C),
            Some(&16384u32.to_le_bytes()[..])
        );
        assert_eq!(qmi_codecs::find_tlv(payload, 0x1D), Some(&[1u8, 1u8][..]));
    }

    #[test]
    fn wda_capability_qmap_settings_and_ll_ep_encode_correctly() {
        let cap_frame = encode_wda_set_capability(7);
        let (hdr, payload) = qmi_codecs::decode_frame(&cap_frame).unwrap();
        assert_eq!(hdr.msg_id, QMI_WDA_SET_CAPABILITY);
        let ep = qmi_codecs::find_tlv(payload, 0x01).unwrap();
        assert_eq!(&ep[0..4], &4u32.to_le_bytes());
        assert_eq!(&ep[4..8], &1u32.to_le_bytes());
        assert_eq!(qmi_codecs::find_tlv(payload, 0x10), Some(&1u32.to_le_bytes()[..]));

        let dpm_frame = encode_dpm_open_port(6, &[(4, 1, 20, 21), (4, 5, 22, 23)]);
        let (hdr, payload) = qmi_codecs::decode_frame(&dpm_frame).unwrap();
        assert_eq!(hdr.msg_id, QMI_DPM_OPEN_PORT);
        let hw_list = qmi_codecs::find_tlv(payload, 0x11).unwrap();
        assert_eq!(hw_list.len(), 1 + 2 * 16);
        assert_eq!(hw_list[0], 2);
        assert_eq!(&hw_list[1..5], &4u32.to_le_bytes());
        assert_eq!(&hw_list[5..9], &1u32.to_le_bytes());
        assert_eq!(&hw_list[9..13], &20u32.to_le_bytes());
        assert_eq!(&hw_list[13..17], &21u32.to_le_bytes());
        assert_eq!(&hw_list[21..25], &5u32.to_le_bytes());

        let qmap_frame = encode_wda_set_qmap_settings(8);
        let (hdr, payload) = qmi_codecs::decode_frame(&qmap_frame).unwrap();
        assert_eq!(hdr.msg_id, QMI_WDA_SET_QMAP_SETTINGS);
        assert_eq!(qmi_codecs::find_tlv(payload, 0x10), Some(&[1u8][..]));
        let ep = qmi_codecs::find_tlv(payload, 0x11).unwrap();
        assert_eq!(&ep[0..4], &4u32.to_le_bytes());
        assert_eq!(&ep[4..8], &1u32.to_le_bytes());

        let ll_frame = encode_wda_set_data_format_ll(9);
        let (_, payload) = qmi_codecs::decode_frame(&ll_frame).unwrap();
        assert_eq!(qmi_codecs::find_tlv(payload, 0x12), Some(&9u32.to_le_bytes()[..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x15), Some(&1u32.to_le_bytes()[..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x16), Some(&0u32.to_le_bytes()[..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x1B), Some(&1u32.to_le_bytes()[..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x1C), Some(&0u32.to_le_bytes()[..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x19), None);
    }

    #[test]
    fn wda_negotiated_response_clamps_limits() {
        let mut b = TlvBuilder::new(QMI_CTRL_RESP, 1, QMI_WDA_SET_DATA_FORMAT);
        b.push_raw(0x02, &[0, 0, 0, 0]);
        b.push_u32(0x12, 9);
        b.push_u32(0x13, 9);
        b.push_u32(0x15, 128); // exceeds 63 -> clamp to 63
        b.push_u32(0x16, 100_000); // exceeds 64844 -> clamp to 64844
        b.push_u32(0x1B, 64); // exceeds 32 -> clamp to 32
        b.push_u32(0x1C, 32768); // exceeds 16384 -> clamp to 16384
        let frame = b.finish();
        let (_, payload) = qmi_codecs::decode_frame(&frame).unwrap();
        let neg = decode_wda_set_data_format_resp(payload, &WdaNegotiatedFormat::default()).unwrap();
        assert_eq!(neg.dl_max_pkts, 63);
        assert_eq!(neg.dl_max_size, 64844);
        assert_eq!(neg.ul_max_pkts, 32);
        assert_eq!(neg.ul_max_size, 16384);
    }

    #[test]
    fn nv_profile_protection_and_auth_type_gating() {
        // Android standard profileId 0..4 and negative IDs must never become TLV 0x31
        for id in [-1, 0, 1, 2, 3, 4, 999, 1000] {
            assert_eq!(resolve_oem_profile_index(id), None);
        }
        assert_eq!(resolve_oem_profile_index(1001), Some(1));
        assert_eq!(resolve_oem_profile_index(1042), Some(42));
        assert_eq!(resolve_oem_profile_index(1256), None);

        // auth_type <= 0 (auth_pref = None) must NEVER emit TLV 0x17 or 0x18
        let f_no_auth = encode_wds_start_network_iface_checked(
            1,
            "internet",
            None,
            "alice",
            "secret",
            WDS_IP_FAMILY_V4,
            None,
        );
        let (_, payload) = qmi_codecs::decode_frame(&f_no_auth).unwrap();
        assert_eq!(qmi_codecs::find_tlv(payload, 0x16), None);
        assert_eq!(qmi_codecs::find_tlv(payload, 0x17), None);
        assert_eq!(qmi_codecs::find_tlv(payload, 0x18), None);

        // Ephemeral profile creation must set TLV 0x8F = 0 and gate 0x1B/0x1C on 0x1D
        let f_eph = encode_wds_create_ephemeral_profile(2, "ims", 3, None, "u", "p");
        let (_, payload) = qmi_codecs::decode_frame(&f_eph).unwrap();
        assert_eq!(qmi_codecs::find_tlv(payload, 0x8F), Some(&[0u8][..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x1D), None);
        assert_eq!(qmi_codecs::find_tlv(payload, 0x1B), None);
        assert_eq!(qmi_codecs::find_tlv(payload, 0x1C), None);
    }

    #[test]
    fn wds_indication_register_and_dsd_switch_dds_wire_format() {
        let ind = encode_wds_indication_register(11);
        let (hdr, payload) = qmi_codecs::decode_frame(&ind).unwrap();
        assert_eq!(hdr.msg_id, QMI_WDS_INDICATION_REGISTER);
        assert_eq!(qmi_codecs::find_tlv(payload, 0x12), Some(&[1u8][..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x15), Some(&[1u8][..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x38), Some(&[1u8][..]));

        let dsd = encode_dsd_switch_dds(12, 2, 0);
        let (hdr, payload) = qmi_codecs::decode_frame(&dsd).unwrap();
        assert_eq!(hdr.msg_id, QMI_DSD_SWITCH_DDS);
        assert_eq!(qmi_codecs::find_tlv(payload, 0x01), Some(&2u32.to_le_bytes()[..]));
        assert_eq!(qmi_codecs::find_tlv(payload, 0x10), Some(&0u32.to_le_bytes()[..]));
    }

    #[test]
    fn esm_and_internal_verbose_cer_fail_cause_mapping() {
        // 3GPP ESM (type = 0x06) direct mapping
        assert_eq!(map_verbose_cer_to_fail_cause(0x06, 27), 27); // MISSING_UNKNOWN_APN
        assert_eq!(map_verbose_cer_to_fail_cause(0x06, 29), 29); // USER_AUTHENTICATION
        assert_eq!(map_verbose_cer_to_fail_cause(0x06, 33), 33); // SERVICE_OPTION_NOT_SUBSCRIBED
        assert_eq!(map_verbose_cer_to_fail_cause(0x06, 50), 50); // ONLY_IPV4_ALLOWED
        assert_eq!(map_verbose_cer_to_fail_cause(0x06, 123), 123);
        // Excluded & unknown ESM codes -> 0xFFFF
        assert_eq!(map_verbose_cer_to_fail_cause(0x06, 47), 0xFFFF);
        for c in 124..=128 {
            assert_eq!(map_verbose_cer_to_fail_cause(0x06, c), 0xFFFF);
        }
        assert_eq!(map_verbose_cer_to_fail_cause(0x06, 999), 0xFFFF);

        // Internal (type = 0x02) range mappings matching stock libqcrilDataModule.so (0x5972c..0x598f4)
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 205), 2030);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 224), 2049);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 225), 0xFFFF);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 226), 2050);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 230), 2054);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 231), 2055);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 232), 2056);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 234), 2057);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 236), 0xFFFF); // CALL_ALREADY_PRESENT
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 237), 2058); // INTERFACE_IN_USE
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 239), 2059);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 240), 2060);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 242), 2061);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 243), 2062);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 245), 2063); // DATA_SETTINGS_DISABLED
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 246), 2064); // DATA_ROAMING_SETTINGS_DISABLED
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 247), 2066); // FORBIDDEN_APN_NAME
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 248), 2065); // DDS_SWITCHED
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 254), 2067); // DDS_SWITCH_IN_PROGRESS
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 255), 2068);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 257), 2069);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 258), 2070);
        assert_eq!(map_verbose_cer_to_fail_cause(0x02, 259), 2071);
    }

    #[test]
    fn mux_refcount_counts_never_collapse_and_wda_epoch_guards_post_ssr_state() {
        let mut engine = NetworkDataEngine::new();
        engine.inc_mux_ref(1);
        engine.inc_mux_ref(1);
        engine.inc_mux_ref(3);
        let mut counts = [0u8; RMNET_IFACE_COUNT];
        NetworkDataEngine::add_mux_mask_counts(&mut counts, 1u8 << 0);
        NetworkDataEngine::add_mux_mask_counts(&mut counts, 1u8 << 0);
        NetworkDataEngine::add_mux_mask_counts(&mut counts, 1u8 << 2);
        assert_eq!(counts[0], 2);
        assert_eq!(counts[2], 1);
        engine.finish_mux_teardown_counts(&counts);
        assert_eq!(engine.mux_tearing_down_mask(), 0);

        // Verify post-SSR WDA state at epoch == ssr_epoch is NOT destroyed by delayed reset
        let ssr_ep = bump_wda_ssr_epoch();
        {
            let mut g = WDA_HW_STATE.lock();
            *g = Some(WdaHardwareState {
                epoch: ssr_ep,
                negotiated: WdaNegotiatedFormat::default(),
                default_epid: 1,
                ll_enabled: false,
                _dpm_sock: None,
            });
        }
        reset_wda_hardware_state_if_older_than(ssr_ep);
        assert!(WDA_HW_STATE.lock().is_some());
        let next_ep = bump_wda_ssr_epoch();
        reset_wda_hardware_state_if_older_than(next_ep);
        assert!(WDA_HW_STATE.lock().is_none());
    }

    #[test]
    fn ssr_cleanup_clears_calls_and_resets_wda() {
        let mut engine = NetworkDataEngine::new();
        engine.wda_initialized = true;
        engine.wda_negotiated = Some(WdaNegotiatedFormat::default());
        let cid0 = commit_reserved_for_test(&mut engine, 0, "internet", 1500, 1440).unwrap();
        let cid1 = commit_reserved_for_test(&mut engine, 1, "ims", 1420, 1280).unwrap();
        assert_eq!(engine.active_data_call_count(), 2);
        assert!(engine.get_data_call(cid0).is_some());
        assert!(engine.get_data_call(cid1).is_some());

        engine.cleanup_on_ssr();
        assert_eq!(engine.active_data_call_count(), 0);
        assert!(!engine.wda_initialized);
        assert!(engine.wda_negotiated.is_none());
        assert!(engine.active_wds_fds().is_empty());
    }

    #[test]
    fn decode_wds_runtime_settings_parses_v4_v6_dns_mtu() {
        let mut b = TlvBuilder::new(QMI_CTRL_RESP, 1, QMI_WDS_GET_RUNTIME_SETTINGS);
        b.push_raw(0x02, &[0, 0, 0, 0]);
        // IPv4 10.64.12.34 = 0x0A40_0C22
        b.push_u32(0x1E, 0x0A40_0C22);
        b.push_u32(0x20, 0x0A40_0C01); // GW 10.64.12.1
        b.push_u32(0x21, 0xFFFF_FFFC); // /30
        b.push_u32(0x15, 0x0808_0808); // 8.8.8.8
        b.push_u32(0x16, 0x0808_0404); // 8.8.4.4
        let mut ip6 = [0u8; 17];
        ip6[0..2].copy_from_slice(&[0x20, 0x01]);
        ip6[15] = 0x42;
        ip6[16] = 64;
        b.push_raw(0x25, &ip6);
        let mut dns6 = [0u8; 16];
        dns6[0..2].copy_from_slice(&[0x20, 0x01]);
        dns6[15] = 0x88;
        b.push_raw(0x27, &dns6);
        let mut pcscf6 = [0u8; 17];
        pcscf6[0] = 1;
        pcscf6[1..3].copy_from_slice(&[0x20, 0x01]);
        pcscf6[16] = 0x77;
        b.push_raw(0x22, &pcscf6);
        let mut pcscf4 = [0u8; 5];
        pcscf4[0] = 1;
        pcscf4[1..5].copy_from_slice(&0x0A40_0C63u32.to_le_bytes()); // 10.64.12.99
        b.push_raw(0x23, &pcscf4);
        b.push_u32(0x29, 1420);

        let frame = b.finish();
        let (_, payload) = qmi_codecs::decode_frame(&frame).unwrap();
        let rt = decode_wds_runtime_settings(payload);

        assert_eq!(rt.ipv4_addr, Some([10, 64, 12, 34]));
        assert_eq!(rt.ipv4_gw, Some([10, 64, 12, 1]));
        assert_eq!(rt.ipv4_prefix, 30);
        assert_eq!(rt.dns_v4_primary, Some([8, 8, 8, 8]));
        assert_eq!(rt.dns_v4_secondary, Some([8, 8, 4, 4]));
        assert_eq!(rt.ipv6_addr.unwrap().1, 64);
        assert!(rt.dns_v6_primary.is_some());
        assert_eq!(rt.pcscf_v4, alloc::vec![[10, 64, 12, 99]]);
        assert_eq!(rt.pcscf_v6.len(), 1);
        assert_eq!(rt.pcscf_v6[0][15], 0x77);
        assert_eq!(rt.mtu, Some(1420));
    }

    #[test]
    fn special_apns_never_fallback_to_default_internet_profile() {
        assert!(is_special_non_fallback_apn("ims"));
        assert!(is_special_non_fallback_apn("IMS"));
        assert!(is_special_non_fallback_apn("sos"));
        assert!(is_special_non_fallback_apn("emergency"));
        assert!(is_special_non_fallback_apn("xcap"));
        assert!(!is_special_non_fallback_apn("jionet"));
        assert!(!is_special_non_fallback_apn("internet"));
        assert!(!is_special_non_fallback_apn(""));
    }

    fn make_completed_for_test(
        reserved: &ReservedDataCall,
        apn: &str,
        has_v4: bool,
        has_v6: bool,
    ) -> CompletedDataCall {
        let mut record = DataCallRecord {
            cid: reserved.cid,
            active: 2,
            iface_name: reserved.iface_name.clone(),
            ipv4_addr: if has_v4 { String::from("10.10.0.2/30") } else { String::new() },
            ipv6_addr: if has_v6 { String::from("2001:db8::2/64") } else { String::new() },
            dns_v4: if has_v4 { String::from("8.8.8.8") } else { String::new() },
            dns_v6: if has_v6 { String::from("2001:4860:4860::8888") } else { String::new() },
            gateway_v4: if has_v4 { String::from("10.10.0.1") } else { String::new() },
            gateway_v6: if has_v6 { String::from("2001:db8::1") } else { String::new() },
            pcscf_v4: String::new(),
            pcscf_v6: String::new(),
            prefix_v4: if has_v4 { 30 } else { 0 },
            prefix_v6: if has_v6 { 64 } else { 0 },
            mtu_v4: if has_v4 { reserved.clamped_mtu_v4 } else { 0 },
            mtu_v6: if has_v6 { reserved.clamped_mtu_v6 } else { 0 },
            pkt_data_handle: if has_v4 { reserved.fallback_pkt_handle } else { 0 },
            pkt_data_handle_v6: if has_v6 { reserved.fallback_pkt_handle + 100 } else { 0 },
            mux_id: reserved.mux_id,
            ephemeral_profile_idx: None,
            fail_cause: DATA_CALL_FAIL_NONE,
        };
        if !has_v4 && !has_v6 {
            record.active = 0;
        }
        CompletedDataCall {
            cid: reserved.cid,
            call_token: reserved.call_token,
            epoch: reserved.epoch,
            wda_initialized: true,
            wda_negotiated: Some(WdaNegotiatedFormat::default()),
            default_epid: reserved.default_epid,
            ll_enabled: false,
            entry: DataCallEntry {
                slot: reserved.slot,
                call_token: reserved.call_token,
                apn: String::from(apn),
                v4_active: if has_v4 { 2 } else { 0 },
                v6_active: if has_v6 { 2 } else { 0 },
                pending_rt_txn_v4: 0,
                pending_rt_txn_v6: 0,
                pending_dorm_txn_v4: 0,
                pending_dorm_txn_v6: 0,
                record,
                wds_ep: None,
                wds_v4_sock: None,
                wds_v6_sock: None,
                ip4_raw: has_v4.then_some([10, 10, 0, 2]),
                _gw4_raw: has_v4.then_some([10, 10, 0, 1]),
                ip6_raw: has_v6.then_some([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
                _gw6_raw: has_v6.then_some([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            },
        }
    }

    #[test]
    fn slot_epoch_rejects_inflight_setup_and_protects_mux_exclusively() {
        let mut engine = NetworkDataEngine::new();
        let res = engine
            .reserve_data_call_slot_ex(0, "internet", 1420, 1420, 0, true)
            .unwrap();
        assert_eq!(res.mux_id, 1);
        assert_eq!(engine.active_data_call_count(), 0); // placeholder is active == 0
        assert_eq!(engine.mux_tearing_down_mask(), 1u8 << 0);

        // Simulate client death / rebind while bring-up is STILL in flight:
        // placeholder is invalidated, returning 0 committed detached calls, while mux 1
        // STAYS exclusively reserved until the in-flight bring-up finishes abort teardown!
        let detached = engine.take_slot_data_calls(0);
        assert_eq!(detached.len(), 0);
        assert_eq!(engine.slot_epoch(0), 1);
        assert_eq!(engine.mux_tearing_down_mask(), 1u8 << 0);

        // A new call arriving while Thread A is still in flight MUST get mux 2 (NEVER mux 1!).
        let res_b = engine
            .reserve_data_call_slot_ex(0, "internet", 1420, 1420, 0, true)
            .unwrap();
        assert_eq!(res_b.mux_id, 2);
        let done_b = make_completed_for_test(&res_b, "internet", true, true);
        let cid_b = engine.commit_data_call(done_b).unwrap();
        assert_eq!(engine.active_data_call_count(), 1);

        // Now stale Thread A finishes and attempts commit: MUST be rejected & tear down mux 1 ONLY!
        let completed_a = make_completed_for_test(&res, "internet", true, true);
        let aborted = match engine.commit_data_call(completed_a) {
            Ok(_) => panic!("stale commit must fail after epoch bump"),
            Err(d) => d,
        };
        assert_eq!(aborted.mux_bit, 1u8 << 0);
        assert_eq!(engine.active_data_call_count(), 1);
        assert_eq!(engine.get_data_call(cid_b).unwrap().mux_id, 2);
        engine.finish_mux_teardown(aborted.mux_bit);
        // Mux 1 is now free, mux 2 (cid_b) remains exclusively owned!
        assert_eq!(engine.mux_tearing_down_mask(), 1u8 << 1);
    }

    #[test]
    fn mux_tearing_down_prevents_premature_reuse_during_unlocked_teardown() {
        let mut engine = NetworkDataEngine::new();
        let cid0 = commit_reserved_for_test(&mut engine, 0, "internet", 1500, 1420).unwrap();
        assert_eq!(engine.get_data_call(cid0).unwrap().mux_id, 1);

        // Detach cid0 under lock: bit 0 (mux_id 1 -> rmnet_data0) stays exclusively owned.
        let detached = engine.take_data_call(cid0, Some(0)).unwrap();
        assert_eq!(detached.mux_bit, 1u8 << 0);
        assert_eq!(engine.mux_tearing_down_mask(), 1u8 << 0);

        // Concurrent setupDataCall MUST NOT reuse rmnet_data0 until teardown finishes!
        let res1 = engine
            .reserve_data_call_slot_ex(0, "ims", 1500, 1420, 0, true)
            .unwrap();
        assert_eq!(res1.mux_id, 2);
        assert_eq!(res1.iface_name, "rmnet_data1");

        // Finish unlocked teardown of mux 1 -> next reservation reuses rmnet_data0 cleanly.
        engine.finish_mux_teardown(detached.mux_bit);
        assert_eq!(engine.mux_tearing_down_mask(), 1u8 << 1);
        let res2 = engine
            .reserve_data_call_slot_ex(0, "internet", 1500, 1420, 0, true)
            .unwrap();
        assert_eq!(res2.mux_id, 1);
        assert_eq!(res2.iface_name, "rmnet_data0");
    }

    #[test]
    fn rmnet_exhaustion_sets_insufficient_resources_0x1a_and_recovers() {
        let mut engine = NetworkDataEngine::new();
        for i in 0..RMNET_IFACE_COUNT {
            let apn = format!("apn{i}");
            assert!(commit_reserved_for_test(&mut engine, 0, &apn, 1500, 1420).is_some());
        }
        assert_eq!(engine.active_data_call_count(), RMNET_IFACE_COUNT);

        // 9th call must fail and report DATA_CALL_FAIL_INSUFFICIENT_RESOURCES (0x1A = 26).
        assert!(engine
            .reserve_data_call_slot_ex(0, "apn8", 1500, 1420, 0, true)
            .is_none());
        assert_eq!(
            engine.last_fail_cause(0),
            DATA_CALL_FAIL_INSUFFICIENT_RESOURCES
        );
        assert_eq!(
            yasvara_rild_get_last_data_call_fail_cause(0),
            DATA_CALL_FAIL_INSUFFICIENT_RESOURCES
        );

        // Client death cleanup releases all 8 mux slots -> immediate recovery.
        let detached = engine.take_slot_data_calls(0);
        assert_eq!(detached.len(), RMNET_IFACE_COUNT);
        let mut mask = 0u8;
        for d in detached {
            mask |= d.mux_bit;
        }
        assert_eq!(mask, 0xFF);
        engine.finish_mux_teardown(mask);
        assert_eq!(engine.active_data_call_count(), 0);

        let recovered = commit_reserved_for_test(&mut engine, 0, "internet", 1420, 1420).unwrap();
        assert_eq!(recovered, 0);
        assert_eq!(engine.get_data_call(recovered).unwrap().iface_name, "rmnet_data0");
    }

    #[test]
    fn rollback_verifies_call_token_and_never_clobbers_reused_cid() {
        let mut engine = NetworkDataEngine::new();
        let res_old = engine
            .reserve_data_call_slot_ex(0, "internet", 1420, 1420, 0, true)
            .unwrap();
        assert_eq!(res_old.cid, 0);

        // SSR wipes slot 0 and a new call commits into cid 0 with a new call_token.
        engine.cleanup_on_ssr();
        let res_new = engine
            .reserve_data_call_slot_ex(0, "internet", 1420, 1420, 0, true)
            .unwrap();
        assert_eq!(res_new.cid, 0);
        assert_ne!(res_new.call_token, res_old.call_token);
        let done_new = make_completed_for_test(&res_new, "internet", true, false);
        assert!(engine.commit_data_call(done_new).is_ok());

        // Stale rollback from pre-SSR call releases its mux_id (1), NEVER clobbers live post-SSR call (mux 2)!
        assert_eq!(res_new.mux_id, 2);
        engine.rollback_data_call_slot(res_old.cid, res_old.call_token, res_old.mux_id, 27);
        assert_eq!(engine.active_data_call_count(), 1);
        assert_eq!(engine.get_data_call(0).unwrap().active, 2);
        assert_eq!(engine.last_fail_cause(0), DATA_CALL_FAIL_NONE);
        assert_eq!(engine.mux_tearing_down_mask(), 1u8 << 1);
    }

    #[test]
    fn duplicate_apn_lookup_ignores_placeholders_and_isolates_slots() {
        let mut engine = NetworkDataEngine::new();
        let res = engine
            .reserve_data_call_slot_ex(0, "internet", 1420, 1420, 0, true)
            .unwrap();
        // Uncommitted placeholder must NOT match duplicate lookup.
        assert!(engine.find_active_call_for_apn(0, "internet", 2).is_none());

        let done = make_completed_for_test(&res, "internet", true, false);
        assert!(engine.commit_data_call(done).is_ok());

        // Case-insensitive match on slot 0 for IPV4/IPV4V6, rejects IPV6-only (protocol=1), isolated from slot 1.
        let found = engine.find_active_call_for_apn(0, "INTERNET", 2).unwrap();
        assert_eq!(found.0, res.cid);
        assert_eq!(found.1, res.call_token);
        assert!(engine.find_active_call_for_apn(0, "INTERNET", 0).is_some());
        assert!(engine.find_active_call_for_apn(0, "INTERNET", 1).is_none());
        assert!(engine.find_active_call_for_apn(1, "internet", 2).is_none());
    }

    #[test]
    fn dormancy_per_family_consolidation_event_report_and_pkt_srvc_suspended() {
        let mut engine = NetworkDataEngine::new();
        let res = engine
            .reserve_data_call_slot_ex(0, "internet", 1420, 1420, 0, true)
            .unwrap();
        let tok = res.call_token;
        let done = make_completed_for_test(&res, "internet", true, true);
        let cid = engine.commit_data_call(done).unwrap() as usize;
        assert_eq!(engine.get_data_call(cid as i32).unwrap().active, 2);

        // 1. WDS_EVENT_REPORT_IND (0x0001) TLV 0x18 = 1 (DORMANT) on IPv4 only:
        //    IPv6 is still ACTIVE (2), so consolidated active MUST stay 2 (no spurious indication).
        let mut b_v4_dorm = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WDS_EVENT_REPORT_IND);
        b_v4_dorm.push_u8(0x18, 1);
        let out1 = engine.handle_wds_frame_for_call(cid, tok, false, &b_v4_dorm.finish());
        assert_eq!(out1.notify_slot, None);
        assert_eq!(engine.get_data_call(cid as i32).unwrap().active, 2);

        // 2. WDS_EVENT_REPORT_IND TLV 0x18 = 1 (DORMANT) on IPv6 too:
        //    Both families dormant -> consolidated active drops to 1 (DORMANT) + notifies slot 0!
        let mut b_v6_dorm = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WDS_EVENT_REPORT_IND);
        b_v6_dorm.push_u8(0x18, 1);
        let out2 = engine.handle_wds_frame_for_call(cid, tok, true, &b_v6_dorm.finish());
        assert_eq!(out2.notify_slot, Some(0));
        assert_eq!(engine.get_data_call(cid as i32).unwrap().active, 1);

        // 3. WDS_GET_DORMANCY_STATUS (0x0030) response TLV 0x01 = 2 (ACTIVE) on IPv4:
        //    Consolidated wakes back to 2 (ACTIVE) + notifies slot 0!
        let mut b_wake = TlvBuilder::new(QMI_CTRL_RESP, 55, QMI_WDS_GET_DORMANCY_STATUS);
        b_wake.push_raw(0x02, &[0, 0, 0, 0]);
        b_wake.push_u8(0x01, 2);
        let out3 = engine.handle_wds_frame_for_call(cid, tok, false, &b_wake.finish());
        assert_eq!(out3.notify_slot, Some(0));
        assert_eq!(engine.get_data_call(cid as i32).unwrap().active, 2);

        // 4. WDS_PKT_SRVC_STATUS_IND (0x0022) SUSPENDED (3) on IPv4 (IPv6 still dormant -> 1):
        let mut b_susp = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WDS_PKT_SRVC_STATUS_IND);
        b_susp.push_raw(0x01, &[3u8, 0u8]);
        let out4 = engine.handle_wds_frame_for_call(cid, tok, false, &b_susp.finish());
        assert_eq!(out4.notify_slot, Some(0));
        assert_eq!(engine.get_data_call(cid as i32).unwrap().active, 1);

        // 5. WDS_PKT_SRVC_STATUS_IND CONNECTED (2, reconfig=0) on IPv6 wakes call back to 2:
        let mut b_conn = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WDS_PKT_SRVC_STATUS_IND);
        b_conn.push_raw(0x01, &[2u8, 0u8]);
        let out5 = engine.handle_wds_frame_for_call(cid, tok, true, &b_conn.finish());
        assert_eq!(out5.notify_slot, Some(0));
        assert_eq!(engine.get_data_call(cid as i32).unwrap().active, 2);
    }

    #[test]
    fn wds_async_runtime_settings_and_single_vs_full_disconnect_unlocked() {
        let mut engine = NetworkDataEngine::new();
        let res = engine
            .reserve_data_call_slot_ex(0, "internet", 1420, 1420, 0, true)
            .unwrap();
        let tok = res.call_token;
        let done = make_completed_for_test(&res, "internet", true, true);
        let cid = engine.commit_data_call(done).unwrap() as usize;

        // Arm pending_rt_txn_v4 and deliver async QMI_WDS_GET_RUNTIME_SETTINGS response.
        engine.data_calls[cid].as_mut().unwrap().pending_rt_txn_v4 = 77;
        let mut b_rt = TlvBuilder::new(QMI_CTRL_RESP, 77, QMI_WDS_GET_RUNTIME_SETTINGS);
        b_rt.push_raw(0x02, &[0, 0, 0, 0]);
        b_rt.push_u32(0x1E, 0x0A14_0005); // 10.20.0.5
        b_rt.push_u32(0x21, 0xFFFF_FFFC); // /30
        b_rt.push_u32(0x29, 1380);
        let out_rt = engine.handle_wds_frame_for_call(cid, tok, false, &b_rt.finish());
        assert!(out_rt.received);
        assert_eq!(out_rt.notify_slot, Some(0));
        match out_rt.deferred {
            WdsDeferredWork::ApplyNetlink(upd) => {
                // Release the extra mux ref acquired for ApplyNetlink.
                engine.release_mux_ref(upd.mux_id);
            }
            _ => panic!("expected WdsDeferredWork::ApplyNetlink"),
        }
        assert_eq!(engine.get_data_call(cid as i32).unwrap().ipv4_addr, "10.20.0.5/30");
        assert_eq!(engine.get_data_call(cid as i32).unwrap().mtu_v4, 1380);

        // Stale call_token frame must be ignored (zero FD-reuse ABA).
        let mut b_disc_v6 = TlvBuilder::new(QMI_CTRL_IND, 0, QMI_WDS_PKT_SRVC_STATUS_IND);
        b_disc_v6.push_raw(0x01, &[1u8, 0u8]);
        b_disc_v6.push_raw(0x11, &[0x06, 0x00, 0x1B, 0x00]); // ESM 27
        let disc_frame = b_disc_v6.finish();
        let out_stale = engine.handle_wds_frame_for_call(cid, tok + 999, true, &disc_frame);
        assert_eq!(out_stale.notify_slot, None);
        assert!(matches!(out_stale.deferred, WdsDeferredWork::None));

        // Disconnect IPv6 only -> IPv4 stays active, returns DelSingleAddr.
        let out_v6 = engine.handle_wds_frame_for_call(cid, tok, true, &disc_frame);
        assert_eq!(out_v6.notify_slot, Some(0));
        assert!(matches!(out_v6.deferred, WdsDeferredWork::DelSingleAddr { .. }));
        assert_eq!(engine.active_data_call_count(), 1);
        assert_eq!(engine.get_data_call(cid as i32).unwrap().ipv6_addr, "");
        assert_eq!(engine.get_data_call(cid as i32).unwrap().active, 2);

        // Disconnect remaining IPv4 -> full detached teardown, mux marked tearing down!
        let out_v4 = engine.handle_wds_frame_for_call(cid, tok, false, &disc_frame);
        assert_eq!(out_v4.notify_slot, Some(0));
        assert_eq!(engine.active_data_call_count(), 0);
        assert_eq!(engine.last_fail_cause(0), 27);
        match out_v4.deferred {
            WdsDeferredWork::TeardownCall(detached) => {
                assert_eq!(engine.mux_tearing_down_mask(), detached.mux_bit);
                engine.finish_mux_teardown(detached.mux_bit);
                assert_eq!(engine.mux_tearing_down_mask(), 0);
            }
            _ => panic!("expected WdsDeferredWork::TeardownCall"),
        }
    }

    #[test]
    fn stale_up_mask_prefers_down_mux_and_flags_reclaim_when_all_up() {
        let mut engine = NetworkDataEngine::new();
        // If mux 1 & 2 (bits 0..1) are externally UP, reservation picks mux 3 (rmnet_data2) with no reclaim.
        let r1 = engine
            .reserve_data_call_slot_ex(0, "internet", 1420, 1420, 0b0000_0011, true)
            .unwrap();
        assert_eq!(r1.mux_id, 3);
        assert!(!r1.needs_stale_reclaim);

        // If ALL 8 muxes report UP (0xFF), picks first unowned mux (mux 1) and flags needs_stale_reclaim.
        let r2 = engine
            .reserve_data_call_slot_ex(0, "ims", 1420, 1420, 0xFF, true)
            .unwrap();
        assert_eq!(r2.mux_id, 1);
        assert!(r2.needs_stale_reclaim);
    }
}

/// Test-only helper constructing a `CompletedDataCall` directly from a `ReservedDataCall`
/// for multi-threaded concurrency stress tests in `ffi::tests`.
#[cfg(test)]
pub(crate) fn test_completed_from_reserved(
    reserved: &ReservedDataCall,
    apn: &str,
) -> CompletedDataCall {
    let record = DataCallRecord {
        cid: reserved.cid,
        active: 2,
        iface_name: reserved.iface_name.clone(),
        ipv4_addr: String::from("10.1.0.2/30"),
        ipv6_addr: String::new(),
        dns_v4: String::from("8.8.8.8"),
        dns_v6: String::new(),
        gateway_v4: String::from("10.1.0.1"),
        gateway_v6: String::new(),
        pcscf_v4: String::new(),
        pcscf_v6: String::new(),
        prefix_v4: 30,
        prefix_v6: 0,
        mtu_v4: reserved.clamped_mtu_v4,
        mtu_v6: reserved.clamped_mtu_v6,
        pkt_data_handle: reserved.fallback_pkt_handle,
        pkt_data_handle_v6: 0,
        mux_id: reserved.mux_id,
        ephemeral_profile_idx: None,
        fail_cause: DATA_CALL_FAIL_NONE,
    };
    CompletedDataCall {
        cid: reserved.cid,
        call_token: reserved.call_token,
        epoch: reserved.epoch,
        wda_initialized: true,
        wda_negotiated: Some(WdaNegotiatedFormat::default()),
        default_epid: reserved.default_epid,
        ll_enabled: false,
        entry: DataCallEntry {
            slot: reserved.slot,
            call_token: reserved.call_token,
            apn: String::from(apn),
            v4_active: 2,
            v6_active: 0,
            pending_rt_txn_v4: 0,
            pending_rt_txn_v6: 0,
            pending_dorm_txn_v4: 0,
            pending_dorm_txn_v6: 0,
            record,
            wds_ep: None,
            wds_v4_sock: None,
            wds_v6_sock: None,
            ip4_raw: Some([10, 1, 0, 2]),
            _gw4_raw: Some([10, 1, 0, 1]),
            ip6_raw: None,
            _gw6_raw: None,
        },
    }
}

/// Returns `true` for special-purpose APNs that must NEVER silently fall back to the modem's
/// default attach profile (`""`, typically the internet APN) on a transient setup failure.
fn is_special_non_fallback_apn(apn: &str) -> bool {
    apn.eq_ignore_ascii_case("ims")
        || apn.eq_ignore_ascii_case("sos")
        || apn.eq_ignore_ascii_case("emergency")
        || apn.eq_ignore_ascii_case("xcap")
}
