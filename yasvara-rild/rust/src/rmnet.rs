//! Linux `AF_NETLINK` (`NETLINK_ROUTE`) configurator for Qualcomm `rmnet_data0..7` interfaces.
//!
//! Compiles under `#![no_std]` with `alloc` and zero external crate dependencies.

use alloc::vec::Vec;

/// Address family for Linux netlink sockets.
pub const AF_NETLINK: i32 = 16;
/// Netlink routing/link protocol (`NETLINK_ROUTE`).
pub const NETLINK_ROUTE: i32 = 0;

/// Rtnetlink message types.
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;

/// Netlink message header flags.
pub const NLM_F_REQUEST: u16 = 1;
pub const NLM_F_MULTI: u16 = 2;
pub const NLM_F_ACK: u16 = 4;
pub const NLM_F_ROOT: u16 = 0x100;
pub const NLM_F_MATCH: u16 = 0x200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;

/// Interface flags.
pub const IFF_UP: u32 = 1;

/// Link attribute types (`IFLA_*`).
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_LINK: u16 = 5;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_NUM_TX_QUEUES: u16 = 31;

/// Default multi-queue TX queue count matching `librmnetctl.c` (`RMNETCTL_NUM_TX_QUEUES`).
pub const RMNETCTL_NUM_TX_QUEUES: u32 = 31;

/// Physical `rmnet_ipa0` jumbo MTU matching stock `nicmd`.
pub const RMNET_IPA0_MTU: u32 = 9216;

/// Qualcomm `rmnet_ipa0` private ioctls (`msm_rmnet.h`).
pub const RMNET_IOCTL_SET_LLP_IP: u32 = 0x89F2;
pub const RMNET_IOCTL_EXTENDED: u32 = 0x89FD;
pub const RMNET_IOCTL_SET_INGRESS_DATA_FORMAT: u32 = 0x0007;

/// Linux ethtool ioctl constants for RX checksum offload.
pub const SIOCETHTOOL: u32 = 0x8946;
pub const ETHTOOL_SRXCSUM: u32 = 0x0000_0015;

/// Nested `IFLA_LINKINFO` attribute types (`IFLA_INFO_*`).
pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;

/// Nested `IFLA_INFO_DATA` attribute types for `kind = "rmnet"`.
pub const IFLA_RMNET_MUX_ID: u16 = 1;
pub const IFLA_RMNET_FLAGS: u16 = 2;
pub const IFLA_RMNET_DFC_QOS: u16 = 3;
pub const IFLA_RMNET_UL_AGG_PARAMS: u16 = 4;
pub const IFLA_RMNET_UL_AGG_STATE_ID: u16 = 5;

/// SM8735 `datarmnet/core/rmnet_private.h` flags (matching stock `nicmd`):
/// BIT(0) ingress deagg (`0x0000_0001`) |
/// BIT(4) ingress coalesce (`0x0000_0010`) |
/// BIT(5) ingress cksumv5 (`0x0000_0020`) |
/// BIT(6) egress cksumv5 (`0x0000_0040`) |
/// BIT(26) PS notif (`0x0400_0000`) |
/// BIT(28) egress priority (`0x1000_0000`) |
/// BIT(29) ingress DL marker v2 (`0x2000_0000`) |
/// BIT(31) egress agg (`0x8000_0000`) = `0xB400_0071`.
pub const RMNET_FLAGS_INGRESS_DEAGGREGATION: u32 = 0x0000_0001;
pub const RMNET_FLAGS_INGRESS_MAP_COMMANDS: u32 = 0x0000_0002;
pub const RMNET_FLAGS_INGRESS_COALESCE: u32 = 0x0000_0010;
pub const RMNET_PRIV_FLAGS_INGRESS_MAP_CKSUMV5: u32 = 0x0000_0020;
pub const RMNET_PRIV_FLAGS_EGRESS_MAP_CKSUMV5: u32 = 0x0000_0040;
pub const RMNET_FLAGS_INGRESS_MAP_CKSUMV5: u32 = RMNET_PRIV_FLAGS_INGRESS_MAP_CKSUMV5;
pub const RMNET_FLAGS_EGRESS_MAP_CKSUMV5: u32 = RMNET_PRIV_FLAGS_EGRESS_MAP_CKSUMV5;
pub const RMNET_FORMAT_PS_NOTIF: u32 = 0x0400_0000;
pub const RMNET_EGRESS_FORMAT_PRIORITY: u32 = 0x1000_0000;
pub const RMNET_INGRESS_FORMAT_DL_MARKER_V2: u32 = 0x2000_0000;
pub const RMNET_EGRESS_FORMAT_AGGREGATION: u32 = 0x8000_0000;
pub const RMNET_FLAGS_EGRESS_AGGREGATION: u32 = RMNET_EGRESS_FORMAT_AGGREGATION;
pub const SM8735_RMNET_FLAGS: u32 = RMNET_FLAGS_INGRESS_DEAGGREGATION
    | RMNET_FLAGS_INGRESS_COALESCE
    | RMNET_PRIV_FLAGS_INGRESS_MAP_CKSUMV5
    | RMNET_PRIV_FLAGS_EGRESS_MAP_CKSUMV5
    | RMNET_FORMAT_PS_NOTIF
    | RMNET_EGRESS_FORMAT_PRIORITY
    | RMNET_INGRESS_FORMAT_DL_MARKER_V2
    | RMNET_EGRESS_FORMAT_AGGREGATION;

/// Default Linux `main` routing table ID.
pub const RT_TABLE_MAIN: u32 = 254;

/// Address attribute types (`IFA_*`).
pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_FLAGS: u16 = 8;

/// Address flags (`IFA_F_*`).
pub const IFA_F_NODAD: u32 = 0x0000_0002;
pub const IFA_F_NOPREFIXROUTE: u32 = 0x0000_0200;

/// Reverse tethering `r_rmnet_data0..3` mux ID range (`18..=21`).
pub const REVERSE_RMNET_MUX_BASE: u8 = 18;
pub const REVERSE_RMNET_IFACE_COUNT: usize = 4;

/// Route attribute types (`RTA_*`).
pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_TABLE: u16 = 15;

/// Minimum MTU required by IPv6 (RFC 8200).
pub const IPV6_MIN_MTU: u32 = 1280;
/// Minimum MTU required by IPv4 (RFC 791).
pub const IPV4_MIN_MTU: u32 = 68;
/// Maximum supported IP packet MTU.
pub const MAX_MTU: u32 = 65535;

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RT_TABLE_UNSPEC: u8 = 0;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;

const SOCK_DGRAM: i32 = 2;
const SOCK_RAW: i32 = 3;
const SOCK_CLOEXEC: i32 = 0x80000;
const ENOENT: i32 = 2;
const EINTR: i32 = 4;
const EBADF: i32 = 9;
const EEXIST: i32 = 17;
const ENODEV: i32 = 19;
const EADDRNOTAVAIL: i32 = 99;

const NLMSG_HDRLEN: usize = 16;
const RTA_HDRLEN: usize = 4;

/// Aligns a netlink length up to a 4-byte boundary (`NLMSG_ALIGN` / `RTA_ALIGN`).
#[inline]
const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Clamps a non-zero interface MTU to valid IPv4 (`68..=65535`) or IPv6 (`1280..=65535`) bounds.
/// Preserves `0` ("unspecified / do not override kernel MTU").
pub fn clamp_mtu(mtu: u32, is_ipv6: bool) -> u32 {
    if mtu == 0 {
        return 0;
    }
    let min = if is_ipv6 { IPV6_MIN_MTU } else { IPV4_MIN_MTU };
    mtu.clamp(min, MAX_MTU)
}

/// Maps a QMI mux ID (`1..=8`) to a NUL-terminated 16-byte Linux interface name
/// (`"rmnet_data0\0"` .. `"rmnet_data7\0"`). Out-of-range IDs are clamped to `1..=8`.
pub fn rmnet_iface_name(mux_id: u8) -> [u8; 16] {
    let mut name = [0u8; 16];
    let prefix = b"rmnet_data";
    name[..prefix.len()].copy_from_slice(prefix);
    let idx = mux_id.clamp(1, 8) - 1;
    name[prefix.len()] = b'0' + idx;
    name
}

/// Maps a reverse-tethering mux ID (`18..=21`) to a NUL-terminated 16-byte Linux
/// interface name (`"r_rmnet_data0\0"` .. `"r_rmnet_data3\0"`).
pub fn reverse_rmnet_iface_name(mux_id: u8) -> [u8; 16] {
    let mut name = [0u8; 16];
    let prefix = b"r_rmnet_data";
    name[..prefix.len()].copy_from_slice(prefix);
    let idx = mux_id.clamp(
        REVERSE_RMNET_MUX_BASE,
        REVERSE_RMNET_MUX_BASE + (REVERSE_RMNET_IFACE_COUNT as u8) - 1,
    ) - REVERSE_RMNET_MUX_BASE;
    name[prefix.len()] = b'0' + idx;
    name
}

fn push_nlmsghdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len (patched in finalize_nlmsg)
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid (0 = kernel/auto)
}

fn push_rtattr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = (RTA_HDRLEN + payload.len()) as u16;
    buf.extend_from_slice(&rta_len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);

    let aligned = nlmsg_align(RTA_HDRLEN + payload.len());
    let pad = aligned - (RTA_HDRLEN + payload.len());
    for _ in 0..pad {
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

/// Builds an `RTM_NEWLINK` message creating a `datarmnet` virtual interface
/// (`rmnet_data0..7` or `r_rmnet_data0..3`) over `parent_ifindex` (`rmnet_ipa0`)
/// with `IFLA_NUM_TX_QUEUES = 31` (`mq` multi-queue) and SM8735 `IFLA_RMNET_FLAGS`
/// (`flags = mask = 0xB400_0071`).
///
/// Leaves the interface administratively DOWN (`ifi_flags = 0`, `ifi_change = 0`)
/// so sysctls and IP addresses can be configured before `bring_up_link`.
pub fn build_rtm_newlink_rmnet(
    parent_ifindex: u32,
    ifname: &str,
    mux_id: u8,
    mtu: u32,
    seq: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(144);
    push_nlmsghdr(
        &mut buf,
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );

    // struct ifinfomsg (16 bytes): keep link DOWN until addresses/sysctls are ready.
    buf.push(AF_UNSPEC); // ifi_family
    buf.push(0); // __ifi_pad
    buf.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    buf.extend_from_slice(&0i32.to_ne_bytes()); // ifi_index
    buf.extend_from_slice(&0u32.to_ne_bytes()); // ifi_flags (DOWN)
    buf.extend_from_slice(&0u32.to_ne_bytes()); // ifi_change

    push_rtattr(&mut buf, IFLA_LINK, &parent_ifindex.to_ne_bytes());

    let mut name_buf = [0u8; 16];
    let nlen = ifname.len().min(15);
    name_buf[..nlen].copy_from_slice(&ifname.as_bytes()[..nlen]);
    push_rtattr(&mut buf, IFLA_IFNAME, &name_buf[..nlen + 1]);

    if mtu > 0 {
        push_rtattr(&mut buf, IFLA_MTU, &mtu.to_ne_bytes());
    }

    push_rtattr(
        &mut buf,
        IFLA_NUM_TX_QUEUES,
        &RMNETCTL_NUM_TX_QUEUES.to_ne_bytes(),
    );

    push_nested_rtattr(&mut buf, IFLA_LINKINFO, |b| {
        push_rtattr(b, IFLA_INFO_KIND, b"rmnet\0");
        push_nested_rtattr(b, IFLA_INFO_DATA, |data| {
            let clamped_mux = u16::from(mux_id.clamp(1, 254));
            push_rtattr(data, IFLA_RMNET_MUX_ID, &clamped_mux.to_ne_bytes());
            let mut flags_payload = [0u8; 8];
            flags_payload[0..4].copy_from_slice(&SM8735_RMNET_FLAGS.to_ne_bytes());
            flags_payload[4..8].copy_from_slice(&SM8735_RMNET_FLAGS.to_ne_bytes());
            push_rtattr(data, IFLA_RMNET_FLAGS, &flags_payload);
        });
    });

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_NEWLINK` (`NLM_F_REQUEST | NLM_F_ACK`) message configuring
/// SM8735 uplink aggregation parameters (`IFLA_RMNET_UL_AGG_PARAMS` and optional
/// `IFLA_RMNET_UL_AGG_STATE_ID`) on an existing `rmnet` virtual interface.
#[allow(clippy::too_many_arguments)]
pub fn build_rtm_set_ul_agg_params(
    ifindex: u32,
    parent_ifindex: u32,
    byte_count: u16,
    packet_count: u8,
    features: u8,
    time_limit_ns: u32,
    state_id: Option<u8>,
    seq: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(104);
    push_nlmsghdr(&mut buf, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);

    // struct ifinfomsg (16 bytes)
    buf.push(AF_UNSPEC); // ifi_family
    buf.push(0); // __ifi_pad
    buf.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    buf.extend_from_slice(&(ifindex as i32).to_ne_bytes()); // ifi_index
    buf.extend_from_slice(&0u32.to_ne_bytes()); // ifi_flags
    buf.extend_from_slice(&0u32.to_ne_bytes()); // ifi_change

    // CRITICAL: Qualcomm datarmnet `rmnet_changelink()` unconditionally calls
    // `nla_get_u32(tb[IFLA_LINK])` without a NULL check; omitting IFLA_LINK causes
    // a kernel NULL pointer dereference at 0x0000000000000004.
    push_rtattr(&mut buf, IFLA_LINK, &parent_ifindex.to_ne_bytes());

    push_nested_rtattr(&mut buf, IFLA_LINKINFO, |b| {
        push_rtattr(b, IFLA_INFO_KIND, b"rmnet\0");
        push_nested_rtattr(b, IFLA_INFO_DATA, |data| {
            // struct rmnet_egress_agg_params { u16 agg_size; u8 agg_count; u8 agg_features; u32 agg_time; }
            let mut agg_payload = [0u8; 8];
            agg_payload[0..2].copy_from_slice(&byte_count.to_ne_bytes());
            agg_payload[2] = packet_count;
            agg_payload[3] = features;
            agg_payload[4..8].copy_from_slice(&time_limit_ns.to_ne_bytes());
            push_rtattr(data, IFLA_RMNET_UL_AGG_PARAMS, &agg_payload);
            if let Some(sid) = state_id {
                push_rtattr(data, IFLA_RMNET_UL_AGG_STATE_ID, &[sid]);
            }
        });
    });

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_GETADDR` (`NLM_F_REQUEST | NLM_F_DUMP`) message to dump
/// all interface addresses for stale global IPv4/IPv6 cleanup.
pub fn build_rtm_getaddr_dump(seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + 8);
    push_nlmsghdr(&mut buf, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);

    // struct ifaddrmsg (8 bytes)
    buf.push(AF_UNSPEC); // ifa_family
    buf.push(0); // ifa_prefixlen
    buf.push(0); // ifa_flags
    buf.push(0); // ifa_scope
    buf.extend_from_slice(&0u32.to_ne_bytes()); // ifa_index

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_DELLINK` message removing the interface identified by `ifindex`.
pub fn build_rtm_dellink(ifindex: u32, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + 16);
    push_nlmsghdr(&mut buf, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);

    buf.push(AF_UNSPEC);
    buf.push(0);
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_NEWLINK` message (`nlmsghdr` + `ifinfomsg` + optional `IFLA_MTU` `rtattr`)
/// to bring an interface up/down and optionally set its MTU (when `mtu > 0`).
pub fn build_rtm_setlink(ifindex: u32, up: bool, mtu: u32, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + 16 + if mtu > 0 { 8 } else { 0 });
    push_nlmsghdr(&mut buf, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);

    // struct ifinfomsg (16 bytes)
    let ifi_flags: u32 = if up { IFF_UP } else { 0 };
    let ifi_change: u32 = IFF_UP;
    buf.push(AF_UNSPEC); // ifi_family
    buf.push(0); // __ifi_pad
    buf.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    buf.extend_from_slice(&(ifindex as i32).to_ne_bytes()); // ifi_index
    buf.extend_from_slice(&ifi_flags.to_ne_bytes()); // ifi_flags
    buf.extend_from_slice(&ifi_change.to_ne_bytes()); // ifi_change

    if mtu > 0 {
        push_rtattr(&mut buf, IFLA_MTU, &mtu.to_ne_bytes());
    }

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_NEWADDR` message adding/replacing an IPv4 address on `ifindex`.
pub fn build_rtm_newaddr_v4(ifindex: u32, ip: [u8; 4], prefix_len: u8, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + 8 + 8 + 8);
    push_nlmsghdr(
        &mut buf,
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );

    // struct ifaddrmsg (8 bytes)
    buf.push(AF_INET); // ifa_family
    buf.push(prefix_len.min(32)); // ifa_prefixlen
    buf.push(0); // ifa_flags
    buf.push(RT_SCOPE_UNIVERSE); // ifa_scope
    buf.extend_from_slice(&ifindex.to_ne_bytes()); // ifa_index

    push_rtattr(&mut buf, IFA_LOCAL, &ip);
    push_rtattr(&mut buf, IFA_ADDRESS, &ip);

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_DELADDR` message removing an IPv4 address from `ifindex`.
pub fn build_rtm_deladdr_v4(ifindex: u32, ip: [u8; 4], prefix_len: u8, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + 8 + 8 + 8);
    push_nlmsghdr(&mut buf, RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK, seq);

    buf.push(AF_INET);
    buf.push(prefix_len.min(32));
    buf.push(0);
    buf.push(RT_SCOPE_UNIVERSE);
    buf.extend_from_slice(&ifindex.to_ne_bytes());

    push_rtattr(&mut buf, IFA_LOCAL, &ip);
    push_rtattr(&mut buf, IFA_ADDRESS, &ip);

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_NEWADDR` message adding/replacing an IPv6 address on `ifindex`.
///
/// Sets `IFA_F_NODAD | IFA_F_NOPREFIXROUTE` via `IFA_FLAGS` (with `ifa_flags = IFA_F_NODAD`
/// for legacy kernel compatibility) and emits `IFA_LOCAL` only (omitting `IFA_ADDRESS`
/// so Linux does not create a bogus self-peer `/128` route).
pub fn build_rtm_newaddr_v6(ifindex: u32, ip: [u8; 16], prefix_len: u8, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + 8 + 20 + 8);
    push_nlmsghdr(
        &mut buf,
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );

    // struct ifaddrmsg (8 bytes)
    buf.push(AF_INET6); // ifa_family
    buf.push(prefix_len.min(128)); // ifa_prefixlen
    buf.push(IFA_F_NODAD as u8); // ifa_flags (compat)
    buf.push(RT_SCOPE_UNIVERSE); // ifa_scope
    buf.extend_from_slice(&ifindex.to_ne_bytes()); // ifa_index

    push_rtattr(&mut buf, IFA_LOCAL, &ip);
    let flags32: u32 = IFA_F_NODAD | IFA_F_NOPREFIXROUTE;
    push_rtattr(&mut buf, IFA_FLAGS, &flags32.to_ne_bytes());

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_DELADDR` message removing an IPv6 address from `ifindex`.
pub fn build_rtm_deladdr_v6(ifindex: u32, ip: [u8; 16], prefix_len: u8, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + 8 + 20);
    push_nlmsghdr(&mut buf, RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK, seq);

    buf.push(AF_INET6);
    buf.push(prefix_len.min(128));
    buf.push(0);
    buf.push(RT_SCOPE_UNIVERSE);
    buf.extend_from_slice(&ifindex.to_ne_bytes());

    push_rtattr(&mut buf, IFA_LOCAL, &ip);

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_NEWROUTE` message adding/replacing an IPv4 default route (`0.0.0.0/0`)
/// in routing `table` (supports full 32-bit Android `netd` tables > 255 via `RTA_TABLE`)
/// via `ifindex` and optional `gw` (omitted if `0.0.0.0`, using `RT_SCOPE_LINK`).
pub fn build_rtm_default_route_v4(ifindex: u32, gw: [u8; 4], table: u32, seq: u32) -> Vec<u8> {
    let has_gw = gw != [0, 0, 0, 0];
    let use_rta_table = table > 255;
    let mut buf = Vec::with_capacity(
        NLMSG_HDRLEN
            + 12
            + 8
            + if has_gw { 8 } else { 0 }
            + if use_rta_table { 8 } else { 0 },
    );
    push_nlmsghdr(
        &mut buf,
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );

    // struct rtmsg (12 bytes)
    buf.push(AF_INET); // rtm_family
    buf.push(0); // rtm_dst_len (0.0.0.0/0)
    buf.push(0); // rtm_src_len
    buf.push(0); // rtm_tos
    buf.push(if use_rta_table {
        RT_TABLE_UNSPEC
    } else {
        table as u8
    }); // rtm_table
    buf.push(RTPROT_BOOT); // rtm_protocol
    buf.push(if has_gw {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    }); // rtm_scope
    buf.push(RTN_UNICAST); // rtm_type
    buf.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags

    if use_rta_table {
        push_rtattr(&mut buf, RTA_TABLE, &table.to_ne_bytes());
    }
    push_rtattr(&mut buf, RTA_OIF, &ifindex.to_ne_bytes());
    if has_gw {
        push_rtattr(&mut buf, RTA_GATEWAY, &gw);
    }

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_DELROUTE` message removing an IPv4 default route (`0.0.0.0/0`).
pub fn build_rtm_del_default_route_v4(ifindex: u32, gw: [u8; 4], table: u32, seq: u32) -> Vec<u8> {
    let has_gw = gw != [0, 0, 0, 0];
    let use_rta_table = table > 255;
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + 12 + 24);
    push_nlmsghdr(&mut buf, RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, seq);

    buf.push(AF_INET);
    buf.push(0);
    buf.push(0);
    buf.push(0);
    buf.push(if use_rta_table { RT_TABLE_UNSPEC } else { table as u8 });
    buf.push(RTPROT_BOOT);
    buf.push(if has_gw { RT_SCOPE_UNIVERSE } else { RT_SCOPE_LINK });
    buf.push(RTN_UNICAST);
    buf.extend_from_slice(&0u32.to_ne_bytes());

    if use_rta_table {
        push_rtattr(&mut buf, RTA_TABLE, &table.to_ne_bytes());
    }
    push_rtattr(&mut buf, RTA_OIF, &ifindex.to_ne_bytes());
    if has_gw {
        push_rtattr(&mut buf, RTA_GATEWAY, &gw);
    }

    finalize_nlmsg(&mut buf);
    buf
}

fn build_rtm_route_v6_inner(
    msg_type: u16,
    flags: u16,
    ifindex: u32,
    gw: [u8; 16],
    table: u32,
    seq: u32,
) -> Vec<u8> {
    let has_gw = gw != [0u8; 16];
    let use_rta_table = table > 255;
    let mut buf = Vec::with_capacity(NLMSG_HDRLEN + 12 + 36);
    push_nlmsghdr(&mut buf, msg_type, flags, seq);

    buf.push(AF_INET6); // rtm_family
    buf.push(0); // rtm_dst_len (::/0)
    buf.push(0); // rtm_src_len
    buf.push(0); // rtm_tos
    buf.push(if use_rta_table { RT_TABLE_UNSPEC } else { table as u8 });
    buf.push(RTPROT_BOOT);
    buf.push(if has_gw { RT_SCOPE_UNIVERSE } else { RT_SCOPE_LINK });
    buf.push(RTN_UNICAST);
    buf.extend_from_slice(&0u32.to_ne_bytes());

    if use_rta_table {
        push_rtattr(&mut buf, RTA_TABLE, &table.to_ne_bytes());
    }
    push_rtattr(&mut buf, RTA_OIF, &ifindex.to_ne_bytes());
    if has_gw {
        push_rtattr(&mut buf, RTA_GATEWAY, &gw);
    }

    finalize_nlmsg(&mut buf);
    buf
}

/// Builds an `RTM_NEWROUTE` message adding/replacing an IPv6 default route (`::/0`).
pub fn build_rtm_default_route_v6(ifindex: u32, gw: [u8; 16], table: u32, seq: u32) -> Vec<u8> {
    build_rtm_route_v6_inner(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        ifindex,
        gw,
        table,
        seq,
    )
}

/// Builds an `RTM_DELROUTE` message removing an IPv6 default route (`::/0`).
pub fn build_rtm_del_default_route_v6(
    ifindex: u32,
    gw: [u8; 16],
    table: u32,
    seq: u32,
) -> Vec<u8> {
    build_rtm_route_v6_inner(
        RTM_DELROUTE,
        NLM_F_REQUEST | NLM_F_ACK,
        ifindex,
        gw,
        table,
        seq,
    )
}

#[repr(C)]
#[allow(dead_code)]
struct SockaddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys {
    use core::ffi::c_void;

    unsafe extern "C" {
        pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        pub fn bind(sockfd: i32, addr: *const c_void, addrlen: u32) -> i32;
        pub fn send(sockfd: i32, buf: *const c_void, len: usize, flags: i32) -> isize;
        pub fn recv(sockfd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
        pub fn close(fd: i32) -> i32;
        pub fn open(pathname: *const core::ffi::c_char, flags: i32, ...) -> i32;
        pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        pub fn if_nametoindex(ifname: *const u8) -> u32;
        pub fn if_indextoname(ifindex: u32, ifname: *mut u8) -> *mut u8;

        #[cfg(target_os = "android")]
        fn ioctl(fd: i32, request: i32, ...) -> i32;

        #[cfg(not(target_os = "android"))]
        fn ioctl(fd: i32, request: usize, ...) -> i32;

        #[cfg(target_os = "android")]
        fn __errno() -> *mut i32;

        #[cfg(not(target_os = "android"))]
        fn __errno_location() -> *mut i32;
    }

    #[inline]
    pub unsafe fn ioctl_ptr(fd: i32, request: u32, arg: *mut c_void) -> i32 {
        #[cfg(target_os = "android")]
        {
            ioctl(fd, request as i32, arg)
        }
        #[cfg(not(target_os = "android"))]
        {
            ioctl(fd, request as usize, arg)
        }
    }

    #[inline]
    pub fn last_errno() -> i32 {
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
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod sys {
    use core::ffi::c_void;

    pub unsafe fn socket(_domain: i32, _ty: i32, _protocol: i32) -> i32 {
        -1
    }
    pub unsafe fn bind(_sockfd: i32, _addr: *const c_void, _addrlen: u32) -> i32 {
        -1
    }
    pub unsafe fn send(_sockfd: i32, _buf: *const c_void, _len: usize, _flags: i32) -> isize {
        -1
    }
    pub unsafe fn recv(_sockfd: i32, _buf: *mut c_void, _len: usize, _flags: i32) -> isize {
        -1
    }
    pub unsafe fn close(_fd: i32) -> i32 {
        0
    }
    pub unsafe fn open(_pathname: *const u8, _flags: i32) -> i32 {
        -1
    }
    pub unsafe fn read(_fd: i32, _buf: *mut c_void, _count: usize) -> isize {
        -1
    }
    pub unsafe fn write(_fd: i32, _buf: *const c_void, _count: usize) -> isize {
        -1
    }
    pub unsafe fn if_nametoindex(_ifname: *const u8) -> u32 {
        0
    }
    pub unsafe fn if_indextoname(_ifindex: u32, _ifname: *mut u8) -> *mut u8 {
        core::ptr::null_mut()
    }
    pub unsafe fn ioctl_ptr(_fd: i32, _request: u32, _arg: *mut c_void) -> i32 {
        -1
    }
    pub fn last_errno() -> i32 {
        38 // ENOSYS
    }
}

#[repr(C)]
struct IfreqData {
    ifr_name: [u8; 16],
    ifr_data: *mut core::ffi::c_void,
    _pad: [u8; 16],
}

#[repr(C)]
struct RmnetIoctlExtended {
    extended_ioctl: u32,
    data: u32,
    _pad: [u8; 28],
}

#[repr(C)]
struct EthtoolValue {
    cmd: u32,
    data: u32,
}

/// Parses a sysfs `/sys/class/net/<name>/flags` hex string (e.g., `"0x1043\n"`).
fn parse_sysfs_iface_flags(raw: &[u8]) -> Option<u32> {
    let text = core::str::from_utf8(raw).ok()?.trim();
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if hex.is_empty() {
        return None;
    }
    u32::from_str_radix(hex, 16).ok()
}

/// Checks `/sys/class/net/<name>/flags` to determine whether a Linux network
/// interface already exists in the kernel and has `IFF_UP` (`flags & 1 != 0`).
///
/// Returns `false` if the interface does not exist (including host unit tests)
/// or if sysfs cannot be read.
pub fn iface_is_up(name: &str) -> bool {
    const O_RDONLY: i32 = 0;
    const O_CLOEXEC: i32 = 0x80000;

    if name.is_empty()
        || name.len() >= 32
        || name.as_bytes().iter().any(|&b| b == b'/' || b == 0)
    {
        return false;
    }

    let prefix = b"/sys/class/net/";
    let suffix = b"/flags\0";
    let mut path = [0u8; 64];
    let mut off = 0usize;
    path[off..off + prefix.len()].copy_from_slice(prefix);
    off += prefix.len();
    path[off..off + name.len()].copy_from_slice(name.as_bytes());
    off += name.len();
    path[off..off + suffix.len()].copy_from_slice(suffix);

    let fd = unsafe { sys::open(path.as_ptr().cast(), O_RDONLY | O_CLOEXEC) };
    if fd < 0 {
        return false;
    }
    let mut buf = [0u8; 32];
    let n = unsafe { sys::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    unsafe {
        sys::close(fd);
    }
    if n <= 0 {
        return false;
    }
    parse_sysfs_iface_flags(&buf[..n as usize]).is_some_and(|flags| (flags & IFF_UP) != 0)
}

/// Resolves a Linux network interface name (e.g., `"rmnet_ipa0"`, `"rmnet_data0"`)
/// to its kernel `ifindex`, returning `None` if not present.
pub fn iface_index(name: &str) -> Option<u32> {
    if name.is_empty() || name.len() >= 32 {
        return None;
    }
    let mut buf = [0u8; 32];
    buf[..name.len()].copy_from_slice(name.as_bytes());
    let idx = unsafe { sys::if_nametoindex(buf.as_ptr()) };
    if idx == 0 {
        None
    } else {
        Some(idx)
    }
}

/// Resolves a kernel `ifindex` back to a NUL-terminated 16-byte interface name buffer.
pub fn iface_name_by_index(ifindex: u32) -> Option<[u8; 16]> {
    if ifindex == 0 {
        return None;
    }
    let mut buf = [0u8; 16];
    let ptr = unsafe { sys::if_indextoname(ifindex, buf.as_mut_ptr()) };
    if ptr.is_null() {
        None
    } else {
        Some(buf)
    }
}

fn write_proc_sysctl(path_nul: &[u8], value: &[u8]) -> bool {
    const O_WRONLY: i32 = 1;
    const O_CLOEXEC: i32 = 0x80000;

    let fd = unsafe { sys::open(path_nul.as_ptr().cast(), O_WRONLY | O_CLOEXEC) };
    if fd < 0 {
        return false;
    }
    let n = unsafe { sys::write(fd, value.as_ptr().cast(), value.len()) };
    unsafe {
        sys::close(fd);
    }
    n == value.len() as isize
}

fn write_ipv6_conf_sysctl(ifname: &str, key: &[u8], value: &[u8]) -> bool {
    if ifname.is_empty()
        || ifname.len() >= 16
        || ifname.as_bytes().iter().any(|&b| b == b'/' || b == 0)
    {
        return false;
    }
    let prefix = b"/proc/sys/net/ipv6/conf/";
    let total = prefix.len() + ifname.len() + 1 + key.len() + 1;
    if total > 96 {
        return false;
    }
    let mut path = [0u8; 96];
    let mut off = 0usize;
    path[off..off + prefix.len()].copy_from_slice(prefix);
    off += prefix.len();
    path[off..off + ifname.len()].copy_from_slice(ifname.as_bytes());
    off += ifname.len();
    path[off] = b'/';
    off += 1;
    path[off..off + key.len()].copy_from_slice(key);
    off += key.len();
    path[off] = 0;
    write_proc_sysctl(&path[..off + 1], value)
}

/// Configures `/proc/sys/net/ipv6/conf/<iface>/disable_ipv6=0` and `accept_ra=2`
/// before bringing an RmNet interface `IFF_UP` for IPv6.
pub fn configure_ipv6_sysctls(ifname: &str) {
    let _ = write_ipv6_conf_sysctl(ifname, b"disable_ipv6", b"0\n");
    let _ = write_ipv6_conf_sysctl(ifname, b"accept_ra", b"2\n");
}

/// Parses an `RTM_GETADDR` dump buffer and collects all `RT_SCOPE_UNIVERSE` (global)
/// IPv4 and IPv6 addresses belonging to `target_ifindex`.
fn parse_global_addrs_from_dump(
    buf: &[u8],
    target_ifindex: u32,
) -> (Vec<([u8; 4], u8)>, Vec<([u8; 16], u8)>, bool) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut done = false;
    let mut off = 0usize;

    while off + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
            as usize;
        if nlmsg_len < NLMSG_HDRLEN || off + nlmsg_len > buf.len() {
            break;
        }
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if nlmsg_type == NLMSG_DONE || nlmsg_type == NLMSG_ERROR {
            done = true;
            break;
        }
        if nlmsg_type == RTM_NEWADDR && nlmsg_len >= NLMSG_HDRLEN + 8 {
            let hdr_off = off + NLMSG_HDRLEN;
            let family = buf[hdr_off];
            let prefix_len = buf[hdr_off + 1];
            let scope = buf[hdr_off + 3];
            let ifa_index = u32::from_ne_bytes([
                buf[hdr_off + 4],
                buf[hdr_off + 5],
                buf[hdr_off + 6],
                buf[hdr_off + 7],
            ]);

            if ifa_index == target_ifindex && scope == RT_SCOPE_UNIVERSE {
                let mut attr_off = hdr_off + 8;
                let msg_end = off + nlmsg_len;
                let mut local_slice: Option<&[u8]> = None;
                let mut addr_slice: Option<&[u8]> = None;

                while attr_off + RTA_HDRLEN <= msg_end {
                    let rta_len =
                        u16::from_ne_bytes([buf[attr_off], buf[attr_off + 1]]) as usize;
                    let rta_type =
                        u16::from_ne_bytes([buf[attr_off + 2], buf[attr_off + 3]]);
                    if rta_len < RTA_HDRLEN || attr_off + rta_len > msg_end {
                        break;
                    }
                    let payload = &buf[attr_off + RTA_HDRLEN..attr_off + rta_len];
                    if rta_type == IFA_LOCAL {
                        local_slice = Some(payload);
                    } else if rta_type == IFA_ADDRESS {
                        addr_slice = Some(payload);
                    }
                    let step = nlmsg_align(rta_len);
                    if step == 0 {
                        break;
                    }
                    attr_off += step;
                }

                let chosen = local_slice.or(addr_slice);
                if family == AF_INET {
                    if let Some(p) = chosen {
                        if p.len() == 4 {
                            v4.push(([p[0], p[1], p[2], p[3]], prefix_len));
                        }
                    }
                } else if family == AF_INET6 {
                    if let Some(p) = chosen {
                        if p.len() == 16 {
                            let mut a = [0u8; 16];
                            a.copy_from_slice(p);
                            v6.push((a, prefix_len));
                        }
                    }
                }
            }
        }

        let step = nlmsg_align(nlmsg_len);
        if step == 0 {
            break;
        }
        off += step;
    }

    (v4, v6, done)
}

/// Live `AF_NETLINK` (`NETLINK_ROUTE`) handle for bringing up `rmnet_data*` links.
pub struct NetlinkRmnet {
    fd: i32,
    seq: u32,
}

impl NetlinkRmnet {
    /// Opens and binds a `NETLINK_ROUTE` raw socket with `SOCK_CLOEXEC`.
    pub fn open() -> Result<Self, i32> {
        let fd = unsafe { sys::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE) };
        if fd < 0 {
            return Err(sys::last_errno());
        }

        let addr = SockaddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let rc = unsafe {
            sys::bind(
                fd,
                (&addr as *const SockaddrNl).cast(),
                core::mem::size_of::<SockaddrNl>() as u32,
            )
        };
        if rc < 0 {
            let err = sys::last_errno();
            unsafe {
                sys::close(fd);
            }
            return Err(err);
        }

        Ok(Self { fd, seq: 1 })
    }

    /// Creates an offline (unbound, `fd = -1`) instance for testing or deferred setup.
    pub fn new_offline() -> Self {
        Self { fd: -1, seq: 1 }
    }

    /// Returns the underlying socket file descriptor (`-1` when offline).
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// Returns the current netlink sequence counter.
    pub fn seq(&self) -> u32 {
        self.seq
    }

    #[inline]
    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    /// Sends a serialized netlink message over the open socket and drains
    /// the `NLMSG_ERROR` ACK when `NLM_F_ACK` is set so kernel errors are
    /// propagated and `SO_RCVBUF` never leaks.
    pub fn send_msg(&mut self, msg: &[u8]) -> Result<usize, i32> {
        if self.fd < 0 {
            return Err(EBADF);
        }
        let sent = loop {
            let n = unsafe { sys::send(self.fd, msg.as_ptr().cast(), msg.len(), 0) };
            if n < 0 {
                let err = sys::last_errno();
                if err == EINTR {
                    continue;
                }
                return Err(err);
            }
            break n as usize;
        };

        let expects_ack = msg.len() >= NLMSG_HDRLEN
            && (u16::from_ne_bytes([msg[6], msg[7]]) & NLM_F_ACK) != 0;
        if expects_ack {
            let mut ack = [0u8; 256];
            loop {
                let r = unsafe { sys::recv(self.fd, ack.as_mut_ptr().cast(), ack.len(), 0) };
                if r < 0 {
                    let err = sys::last_errno();
                    if err == EINTR {
                        continue;
                    }
                    return Err(err);
                }
                let rlen = r as usize;
                if rlen >= NLMSG_HDRLEN + 4 {
                    let msg_type = u16::from_ne_bytes([ack[4], ack[5]]);
                    if msg_type == NLMSG_ERROR {
                        let nl_err = i32::from_ne_bytes([ack[16], ack[17], ack[18], ack[19]]);
                        if nl_err < 0 {
                            return Err(-nl_err);
                        }
                    }
                }
                break;
            }
        }
        Ok(sent)
    }

    /// Brings `ifindex` administratively `IFF_UP` with optional `mtu` (when `mtu > 0`).
    pub fn bring_up_link(&mut self, ifindex: u32, mtu: u32) -> Result<(), i32> {
        let link_seq = self.next_seq();
        let link_msg = build_rtm_setlink(ifindex, true, mtu, link_seq);
        self.send_msg(&link_msg)?;
        Ok(())
    }

    /// Assigns an IPv4 address (`ip/prefix`) to `ifindex` via `RTM_NEWADDR`.
    pub fn add_ipv4_addr(&mut self, ifindex: u32, ip: [u8; 4], prefix: u8) -> Result<(), i32> {
        let addr_seq = self.next_seq();
        let addr_msg = build_rtm_newaddr_v4(ifindex, ip, prefix, addr_seq);
        self.send_msg(&addr_msg)?;
        Ok(())
    }

    /// Assigns an IPv6 address (`ip/prefix`) to `ifindex` via `RTM_NEWADDR`
    /// with `IFA_F_NODAD | IFA_F_NOPREFIXROUTE` and `IFA_LOCAL` only.
    pub fn add_ipv6_addr(&mut self, ifindex: u32, ip: [u8; 16], prefix: u8) -> Result<(), i32> {
        let addr_seq = self.next_seq();
        let addr_msg = build_rtm_newaddr_v6(ifindex, ip, prefix, addr_seq);
        self.send_msg(&addr_msg)?;
        Ok(())
    }

    /// Brings `ifindex` up with a clamped IPv4 MTU and assigns the given IPv4 address.
    pub fn bring_up_v4(
        &mut self,
        ifindex: u32,
        ip: [u8; 4],
        prefix: u8,
        mtu: u32,
    ) -> Result<(), i32> {
        let clamped_mtu = clamp_mtu(mtu, false);
        self.bring_up_link(ifindex, clamped_mtu)?;
        self.add_ipv4_addr(ifindex, ip, prefix)?;
        Ok(())
    }

    /// Configures IPv6 sysctls (`disable_ipv6=0`, `accept_ra=2`) before bringing `ifindex`
    /// up with a clamped IPv6 MTU (`>= 1280`), then assigns the given IPv6 address.
    pub fn bring_up_v6(
        &mut self,
        ifindex: u32,
        ip: [u8; 16],
        prefix: u8,
        mtu: u32,
    ) -> Result<(), i32> {
        if let Some(name_buf) = iface_name_by_index(ifindex) {
            let nul_pos = name_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_buf.len());
            if let Ok(ifname) = core::str::from_utf8(&name_buf[..nul_pos]) {
                configure_ipv6_sysctls(ifname);
            }
        }
        let clamped_mtu = clamp_mtu(mtu, true);
        self.bring_up_link(ifindex, clamped_mtu)?;
        self.add_ipv6_addr(ifindex, ip, prefix)?;
        Ok(())
    }

    /// Flushes all stale global (`RT_SCOPE_UNIVERSE`) IPv4 and IPv6 addresses on `ifindex`.
    /// Preserves link-local (`fe80::`) addresses.
    pub fn flush_iface_addrs(&mut self, ifindex: u32) -> Result<(), i32> {
        if self.fd < 0 {
            return Err(EBADF);
        }
        let dump_seq = self.next_seq();
        let dump_req = build_rtm_getaddr_dump(dump_seq);
        loop {
            let n = unsafe { sys::send(self.fd, dump_req.as_ptr().cast(), dump_req.len(), 0) };
            if n < 0 {
                let err = sys::last_errno();
                if err == EINTR {
                    continue;
                }
                return Err(err);
            }
            break;
        }

        let mut stale_v4: Vec<([u8; 4], u8)> = Vec::new();
        let mut stale_v6: Vec<([u8; 16], u8)> = Vec::new();
        let mut recv_buf = alloc::vec![0u8; 8192];

        loop {
            let r = unsafe {
                sys::recv(
                    self.fd,
                    recv_buf.as_mut_ptr().cast(),
                    recv_buf.len(),
                    0,
                )
            };
            if r < 0 {
                let err = sys::last_errno();
                if err == EINTR {
                    continue;
                }
                return Err(err);
            }
            let rlen = r as usize;
            if rlen < NLMSG_HDRLEN {
                break;
            }
            let (mut v4_chunk, mut v6_chunk, done) =
                parse_global_addrs_from_dump(&recv_buf[..rlen], ifindex);
            stale_v4.append(&mut v4_chunk);
            stale_v6.append(&mut v6_chunk);
            let is_multi =
                (u16::from_ne_bytes([recv_buf[6], recv_buf[7]]) & NLM_F_MULTI) != 0;
            if done || !is_multi {
                break;
            }
        }

        for (ip, prefix) in stale_v4 {
            match self.del_addr_v4(ifindex, ip, prefix) {
                Ok(()) | Err(EADDRNOTAVAIL) | Err(ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        for (ip, prefix) in stale_v6 {
            match self.del_addr_v6(ifindex, ip, prefix) {
                Ok(()) | Err(EADDRNOTAVAIL) | Err(ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Configures SM8735 uplink aggregation parameters (`IFLA_RMNET_UL_AGG_PARAMS` and
    /// optional `IFLA_RMNET_UL_AGG_STATE_ID`) on `ifindex`.
    #[allow(clippy::too_many_arguments)]
    pub fn set_ul_agg_params(
        &mut self,
        ifindex: u32,
        parent_ifindex: u32,
        byte_count: u16,
        packet_count: u8,
        features: u8,
        time_limit_ns: u32,
        state_id: Option<u8>,
    ) -> Result<(), i32> {
        let seq = self.next_seq();
        let msg = build_rtm_set_ul_agg_params(
            ifindex,
            parent_ifindex,
            byte_count,
            packet_count,
            features,
            time_limit_ns,
            state_id,
            seq,
        );
        self.send_msg(&msg)?;
        Ok(())
    }

    /// Applies SM8735 default UL aggregation pipe `{16384, 32, 0, 1_000_000}` and
    /// low-latency (LL) pipe `{0, 1, 0, 1_000_000, Some(1)}` best-effort.
    fn apply_default_ul_agg_params(&mut self, ifindex: u32, parent_ifindex: u32) {
        let _ = self.set_ul_agg_params(ifindex, parent_ifindex, 16384, 32, 0, 1_000_000, None);
        let _ = self.set_ul_agg_params(ifindex, parent_ifindex, 0, 1, 0, 1_000_000, Some(1));
    }

    /// Configures the physical `rmnet_ipa0` interface matching stock `nicmd`:
    /// resolves `rmnet_ipa0` ifindex, sets MTU `9216`, brings it `IFF_UP`,
    /// issues `RMNET_IOCTL_EXTENDED (0x89FD)` IP link-layer mode (non-fatal if
    /// `EOPNOTSUPP`/already set), and enables ethtool `rx-checksum` if supported.
    pub fn configure_physical_rmnet_ipa0(&mut self) -> Result<u32, i32> {
        let ifindex = iface_index("rmnet_ipa0").ok_or(ENODEV)?;
        let seq = self.next_seq();
        let msg = build_rtm_setlink(ifindex, true, RMNET_IPA0_MTU, seq);
        self.send_msg(&msg)?;

        let ioctl_fd = unsafe { sys::socket(AF_INET as i32, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
        if ioctl_fd >= 0 {
            let mut ifr_name = [0u8; 16];
            let name = b"rmnet_ipa0";
            ifr_name[..name.len()].copy_from_slice(name);

            // 1. Direct IP link-layer mode ioctl (non-fatal if unsupported/already set).
            let mut ifr_llp = IfreqData {
                ifr_name,
                ifr_data: core::ptr::null_mut(),
                _pad: [0u8; 16],
            };
            unsafe {
                let _ = sys::ioctl_ptr(
                    ioctl_fd,
                    RMNET_IOCTL_SET_LLP_IP,
                    (&mut ifr_llp as *mut IfreqData).cast(),
                );
            }

            // 2. RMNET_IOCTL_EXTENDED (0x89FD) valid V1 ingress format flags
            //    (MAP | DEAGGREGATION | DEMUXING | CHECKSUM = 0x1E; never pass Netlink
            //    IFLA_RMNET_FLAGS 0xB400_0071 here. Full SM8735 V2 0x89FE pipe setup
            //    runs in `network_data.rs` after DPM + WDA negotiation).
            const RMNET_IOCTL_INGRESS_FLAGS_V1: u32 = 0x1E;
            let mut ext = RmnetIoctlExtended {
                extended_ioctl: RMNET_IOCTL_SET_INGRESS_DATA_FORMAT,
                data: RMNET_IOCTL_INGRESS_FLAGS_V1,
                _pad: [0u8; 28],
            };
            let mut ifr_ext = IfreqData {
                ifr_name,
                ifr_data: (&mut ext as *mut RmnetIoctlExtended).cast(),
                _pad: [0u8; 16],
            };
            unsafe {
                let _ = sys::ioctl_ptr(
                    ioctl_fd,
                    RMNET_IOCTL_EXTENDED,
                    (&mut ifr_ext as *mut IfreqData).cast(),
                );
            }

            // 3. Enable ethtool rx-checksum if supported (non-fatal).
            let mut eval = EthtoolValue {
                cmd: ETHTOOL_SRXCSUM,
                data: 1,
            };
            let mut ifr_eth = IfreqData {
                ifr_name,
                ifr_data: (&mut eval as *mut EthtoolValue).cast(),
                _pad: [0u8; 16],
            };
            unsafe {
                let _ = sys::ioctl_ptr(
                    ioctl_fd,
                    SIOCETHTOOL,
                    (&mut ifr_eth as *mut IfreqData).cast(),
                );
                sys::close(ioctl_fd);
            }
        }

        Ok(ifindex)
    }

    /// Provisions reverse-tethering `r_rmnet_data0..3` virtual interfaces with mux IDs
    /// `18..=21`, `SM8735_RMNET_FLAGS = 0xB400_0071`, `IFLA_NUM_TX_QUEUES = 31`, and
    /// default + LL UL aggregation parameters (tolerates `EEXIST`).
    pub fn provision_reverse_rmnet_links(
        &mut self,
        parent_ifindex: u32,
    ) -> Result<[u32; REVERSE_RMNET_IFACE_COUNT], i32> {
        let mut indices = [0u32; REVERSE_RMNET_IFACE_COUNT];
        for slot in 0..REVERSE_RMNET_IFACE_COUNT {
            let mux_id = REVERSE_RMNET_MUX_BASE + (slot as u8);
            let name_bytes = reverse_rmnet_iface_name(mux_id);
            let nul_pos = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            let ifname =
                core::str::from_utf8(&name_bytes[..nul_pos]).unwrap_or("r_rmnet_data0");

            let seq = self.next_seq();
            let msg = build_rtm_newlink_rmnet(parent_ifindex, ifname, mux_id, 0, seq);
            match self.send_msg(&msg) {
                Ok(_) => {}
                Err(EEXIST) => {
                    if let Some(existing_idx) = iface_index(ifname) {
                        let _ = self.flush_iface_addrs(existing_idx);
                    }
                }
                Err(e) => return Err(e),
            }

            if let Some(idx) = iface_index(ifname) {
                self.apply_default_ul_agg_params(idx, parent_ifindex);
                indices[slot] = idx;
            }
        }
        Ok(indices)
    }

    /// Creates `rmnet_data{mux_id-1}` over `parent_ifindex` (`rmnet_ipa0`) with
    /// `IFLA_NUM_TX_QUEUES = 31` and SM8735 `IFLA_RMNET_FLAGS` (`0xB400_0071`),
    /// returning its `ifindex`.
    ///
    /// Keeps the child link administratively DOWN until `bring_up_link` / `bring_up_v4` /
    /// `bring_up_v6` configures sysctls and addresses. On `EEXIST`, flushes stale global
    /// IPv4/IPv6 addresses so previous PGW/UPF IPs never linger, and automatically
    /// applies SM8735 default + LL UL aggregation parameters.
    pub fn create_rmnet_link(
        &mut self,
        parent_ifindex: u32,
        mux_id: u8,
        mtu: u32,
    ) -> Result<u32, i32> {
        let parent_up_seq = self.next_seq();
        let parent_up_msg = build_rtm_setlink(parent_ifindex, true, 0, parent_up_seq);
        self.send_msg(&parent_up_msg)?;

        let name_bytes = rmnet_iface_name(mux_id);
        let nul_pos = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
        let ifname = core::str::from_utf8(&name_bytes[..nul_pos]).unwrap_or("rmnet_data0");

        let seq = self.next_seq();
        let msg = build_rtm_newlink_rmnet(parent_ifindex, ifname, mux_id, mtu, seq);
        let ifindex = match self.send_msg(&msg) {
            Ok(_) => iface_index(ifname).ok_or(ENODEV)?,
            Err(EEXIST) => {
                let existing_idx = iface_index(ifname).ok_or(EEXIST)?;
                let _ = self.flush_iface_addrs(existing_idx);
                if mtu > 0 {
                    let mtu_seq = self.next_seq();
                    let mtu_msg = build_rtm_setlink(existing_idx, false, mtu, mtu_seq);
                    self.send_msg(&mtu_msg)?;
                }
                existing_idx
            }
            Err(e) => return Err(e),
        };

        self.apply_default_ul_agg_params(ifindex, parent_ifindex);
        Ok(ifindex)
    }

    /// Deletes the virtual `rmnet_data*` interface identified by `ifindex`.
    pub fn delete_rmnet_link(&mut self, ifindex: u32) -> Result<(), i32> {
        let seq = self.next_seq();
        let msg = build_rtm_dellink(ifindex, seq);
        self.send_msg(&msg)?;
        Ok(())
    }

    /// Removes an IPv4 address from `ifindex`.
    pub fn del_addr_v4(&mut self, ifindex: u32, ip: [u8; 4], prefix: u8) -> Result<(), i32> {
        let seq = self.next_seq();
        let msg = build_rtm_deladdr_v4(ifindex, ip, prefix, seq);
        self.send_msg(&msg)?;
        Ok(())
    }

    /// Removes an IPv6 address from `ifindex`.
    pub fn del_addr_v6(&mut self, ifindex: u32, ip: [u8; 16], prefix: u8) -> Result<(), i32> {
        let seq = self.next_seq();
        let msg = build_rtm_deladdr_v6(ifindex, ip, prefix, seq);
        self.send_msg(&msg)?;
        Ok(())
    }

    /// Adds/replaces an IPv4 default route (`0.0.0.0/0`) via `ifindex`.
    pub fn add_route_v4(&mut self, ifindex: u32, gw: [u8; 4], table: u32) -> Result<(), i32> {
        let seq = self.next_seq();
        let msg = build_rtm_default_route_v4(ifindex, gw, table, seq);
        self.send_msg(&msg)?;
        Ok(())
    }

    /// Removes an IPv4 default route (`0.0.0.0/0`) via `ifindex`.
    pub fn del_route_v4(&mut self, ifindex: u32, gw: [u8; 4], table: u32) -> Result<(), i32> {
        let seq = self.next_seq();
        let msg = build_rtm_del_default_route_v4(ifindex, gw, table, seq);
        self.send_msg(&msg)?;
        Ok(())
    }

    /// Adds/replaces an IPv6 default route (`::/0`) via `ifindex`.
    pub fn add_route_v6(&mut self, ifindex: u32, gw: [u8; 16], table: u32) -> Result<(), i32> {
        let seq = self.next_seq();
        let msg = build_rtm_default_route_v6(ifindex, gw, table, seq);
        self.send_msg(&msg)?;
        Ok(())
    }

    /// Removes an IPv6 default route (`::/0`) via `ifindex`.
    pub fn del_route_v6(&mut self, ifindex: u32, gw: [u8; 16], table: u32) -> Result<(), i32> {
        let seq = self.next_seq();
        let msg = build_rtm_del_default_route_v6(ifindex, gw, table, seq);
        self.send_msg(&msg)?;
        Ok(())
    }
}

impl Drop for NetlinkRmnet {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                sys::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_u16(buf: &[u8], off: usize) -> u16 {
        u16::from_ne_bytes([buf[off], buf[off + 1]])
    }

    fn read_u32(buf: &[u8], off: usize) -> u32 {
        u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    #[test]
    fn test_nlmsg_align_and_rtattr_padding() {
        assert_eq!(nlmsg_align(0), 0);
        assert_eq!(nlmsg_align(1), 4);
        assert_eq!(nlmsg_align(4), 4);
        assert_eq!(nlmsg_align(5), 8);

        let mut buf = Vec::new();
        push_rtattr(&mut buf, RTA_DST, &[0xAA, 0xBB, 0xCC]);
        assert_eq!(buf.len(), 8);
        assert_eq!(read_u16(&buf, 0), 7); // unaligned rta_len = 4 + 3
        assert_eq!(read_u16(&buf, 2), RTA_DST);
        assert_eq!(&buf[4..7], &[0xAA, 0xBB, 0xCC]);
        assert_eq!(buf[7], 0); // alignment pad byte
    }

    #[test]
    fn test_clamp_mtu_v4_and_v6() {
        assert_eq!(clamp_mtu(0, false), 0);
        assert_eq!(clamp_mtu(67, false), IPV4_MIN_MTU);
        assert_eq!(clamp_mtu(1500, false), 1500);
        assert_eq!(clamp_mtu(100_000, false), MAX_MTU);

        assert_eq!(clamp_mtu(0, true), 0);
        assert_eq!(clamp_mtu(1279, true), IPV6_MIN_MTU);
        assert_eq!(clamp_mtu(1280, true), 1280);
        assert_eq!(clamp_mtu(1420, true), 1420);
        assert_eq!(clamp_mtu(u32::MAX, true), MAX_MTU);
    }

    #[test]
    fn test_rmnet_iface_naming() {
        for mux_id in 1..=8u8 {
            let name = rmnet_iface_name(mux_id);
            let nul_pos = name.iter().position(|&b| b == 0).expect("NUL-terminated");
            let s = core::str::from_utf8(&name[..nul_pos]).expect("valid ASCII");
            let expected = alloc::format!("rmnet_data{}", mux_id - 1);
            assert_eq!(s, expected);
            assert!(name[nul_pos..].iter().all(|&b| b == 0));
        }

        // Clamping behavior for out-of-range mux IDs.
        assert_eq!(rmnet_iface_name(0), rmnet_iface_name(1));
        assert_eq!(rmnet_iface_name(9), rmnet_iface_name(8));
        assert_eq!(rmnet_iface_name(255), rmnet_iface_name(8));
    }

    #[test]
    fn test_build_rtm_setlink_with_and_without_mtu() {
        let msg = build_rtm_setlink(7, true, 1420, 42);
        assert_eq!(msg.len() % 4, 0);
        assert_eq!(msg.len(), 16 + 16 + 8);
        assert_eq!(read_u32(&msg, 0), msg.len() as u32);
        assert_eq!(read_u16(&msg, 4), RTM_NEWLINK);
        assert_eq!(read_u16(&msg, 6), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(read_u32(&msg, 8), 42);
        assert_eq!(read_u32(&msg, 12), 0);

        // ifinfomsg
        assert_eq!(msg[16], AF_UNSPEC);
        assert_eq!(read_u32(&msg, 20), 7);
        assert_eq!(read_u32(&msg, 24), IFF_UP);
        assert_eq!(read_u32(&msg, 28), IFF_UP);

        // IFLA_MTU rtattr
        assert_eq!(read_u16(&msg, 32), 8);
        assert_eq!(read_u16(&msg, 34), IFLA_MTU);
        assert_eq!(read_u32(&msg, 36), 1420);

        // Down + mtu=0 omits IFLA_MTU
        let msg_down = build_rtm_setlink(7, false, 0, 43);
        assert_eq!(msg_down.len() % 4, 0);
        assert_eq!(msg_down.len(), 16 + 16);
        assert_eq!(read_u32(&msg_down, 0), 32);
        assert_eq!(read_u32(&msg_down, 24), 0);
        assert_eq!(read_u32(&msg_down, 28), IFF_UP);
    }

    #[test]
    fn test_build_rtm_newaddr_v4() {
        let ip = [10, 64, 12, 34];
        let msg = build_rtm_newaddr_v4(3, ip, 30, 100);
        assert_eq!(msg.len() % 4, 0);
        assert_eq!(msg.len(), 16 + 8 + 8 + 8);
        assert_eq!(read_u32(&msg, 0), msg.len() as u32);
        assert_eq!(read_u16(&msg, 4), RTM_NEWADDR);
        assert_eq!(
            read_u16(&msg, 6),
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
        );
        assert_eq!(read_u32(&msg, 8), 100);

        // ifaddrmsg
        assert_eq!(msg[16], AF_INET);
        assert_eq!(msg[17], 30);
        assert_eq!(msg[18], 0);
        assert_eq!(msg[19], RT_SCOPE_UNIVERSE);
        assert_eq!(read_u32(&msg, 20), 3);

        // IFA_LOCAL
        assert_eq!(read_u16(&msg, 24), 8);
        assert_eq!(read_u16(&msg, 26), IFA_LOCAL);
        assert_eq!(&msg[28..32], &ip);

        // IFA_ADDRESS
        assert_eq!(read_u16(&msg, 32), 8);
        assert_eq!(read_u16(&msg, 34), IFA_ADDRESS);
        assert_eq!(&msg[36..40], &ip);
    }

    #[test]
    fn test_build_rtm_newaddr_v6() {
        let ip: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x42,
        ];
        let msg = build_rtm_newaddr_v6(5, ip, 64, 101);
        assert_eq!(msg.len() % 4, 0);
        // nlmsghdr(16) + ifaddrmsg(8) + IFA_LOCAL(20) + IFA_FLAGS(8) = 52
        assert_eq!(msg.len(), 16 + 8 + 20 + 8);
        assert_eq!(read_u32(&msg, 0), msg.len() as u32);
        assert_eq!(read_u16(&msg, 4), RTM_NEWADDR);
        assert_eq!(read_u32(&msg, 8), 101);

        // ifaddrmsg
        assert_eq!(msg[16], AF_INET6);
        assert_eq!(msg[17], 64);
        assert_eq!(msg[18], IFA_F_NODAD as u8);
        assert_eq!(msg[19], RT_SCOPE_UNIVERSE);
        assert_eq!(read_u32(&msg, 20), 5);

        // IFA_LOCAL only (no IFA_ADDRESS to avoid bogus self-peer /128 route)
        assert_eq!(read_u16(&msg, 24), 20);
        assert_eq!(read_u16(&msg, 26), IFA_LOCAL);
        assert_eq!(&msg[28..44], &ip);

        // IFA_FLAGS = IFA_F_NODAD (0x02) | IFA_F_NOPREFIXROUTE (0x200)
        assert_eq!(read_u16(&msg, 44), 8);
        assert_eq!(read_u16(&msg, 46), IFA_FLAGS);
        assert_eq!(read_u32(&msg, 48), IFA_F_NODAD | IFA_F_NOPREFIXROUTE);
        assert_eq!(read_u32(&msg, 48), 0x0000_0202);
    }

    #[test]
    fn test_build_rtm_default_route_v4() {
        let gw = [10, 64, 12, 1];
        let msg = build_rtm_default_route_v4(3, gw, 254, 200);
        assert_eq!(msg.len() % 4, 0);
        assert_eq!(msg.len(), 16 + 12 + 8 + 8);
        assert_eq!(read_u32(&msg, 0), msg.len() as u32);
        assert_eq!(read_u16(&msg, 4), RTM_NEWROUTE);
        assert_eq!(
            read_u16(&msg, 6),
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE
        );
        assert_eq!(read_u32(&msg, 8), 200);

        // rtmsg
        assert_eq!(msg[16], AF_INET);
        assert_eq!(msg[17], 0); // dst_len
        assert_eq!(msg[20], 254); // table
        assert_eq!(msg[21], RTPROT_BOOT);
        assert_eq!(msg[22], RT_SCOPE_UNIVERSE);
        assert_eq!(msg[23], RTN_UNICAST);

        // RTA_OIF
        assert_eq!(read_u16(&msg, 28), 8);
        assert_eq!(read_u16(&msg, 30), RTA_OIF);
        assert_eq!(read_u32(&msg, 32), 3);

        // RTA_GATEWAY
        assert_eq!(read_u16(&msg, 36), 8);
        assert_eq!(read_u16(&msg, 38), RTA_GATEWAY);
        assert_eq!(&msg[40..44], &gw);

        // Zero gateway omits RTA_GATEWAY and uses RT_SCOPE_LINK
        let onlink = build_rtm_default_route_v4(3, [0, 0, 0, 0], 100, 201);
        assert_eq!(onlink.len() % 4, 0);
        assert_eq!(onlink.len(), 16 + 12 + 8);
        assert_eq!(read_u32(&onlink, 0), 36);
        assert_eq!(onlink[20], 100);
        assert_eq!(onlink[22], RT_SCOPE_LINK);

        // Android netd routing table > 255 uses RT_TABLE_UNSPEC + RTA_TABLE
        let netd_route = build_rtm_default_route_v4(3, [0, 0, 0, 0], 1042, 202);
        assert_eq!(netd_route.len(), 16 + 12 + 8 + 8);
        assert_eq!(netd_route[20], RT_TABLE_UNSPEC);
        assert_eq!(read_u16(&netd_route, 30), RTA_TABLE);
        assert_eq!(read_u32(&netd_route, 32), 1042);
    }

    #[test]
    fn test_netlink_rmnet_offline_behavior() {
        let mut nl = NetlinkRmnet::new_offline();
        assert_eq!(nl.fd(), -1);
        assert_eq!(nl.seq(), 1);
        assert_eq!(nl.send_msg(&[0u8; 16]), Err(EBADF));
        assert_eq!(nl.bring_up_v4(2, [10, 0, 0, 2], 24, 1500), Err(EBADF));
        assert_eq!(nl.bring_up_v6(2, [0u8; 16], 64, 1000), Err(EBADF));
        // Sequence incremented once per failed bring_up attempt (link_msg send failed first)
        assert_eq!(nl.seq(), 3);
    }

    #[test]
    fn test_build_rtm_newlink_rmnet_sm8735_flags_and_dellink() {
        assert_eq!(SM8735_RMNET_FLAGS, 0xB400_0071);
        assert_eq!(SM8735_RMNET_FLAGS & RMNET_FLAGS_INGRESS_MAP_COMMANDS, 0);

        let msg = build_rtm_newlink_rmnet(12, "rmnet_data0", 1, 1500, 77);
        assert_eq!(msg.len() % 4, 0);
        assert_eq!(read_u32(&msg, 0), msg.len() as u32);
        assert_eq!(read_u16(&msg, 4), RTM_NEWLINK);
        assert_eq!(
            read_u16(&msg, 6),
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        );
        assert_eq!(read_u32(&msg, 8), 77);

        // Link must remain administratively DOWN until bring_up_link / address config
        assert_eq!(read_u32(&msg, 24), 0); // ifi_flags
        assert_eq!(read_u32(&msg, 28), 0); // ifi_change

        // Verify IFLA_NUM_TX_QUEUES (31) = 31u32 is encoded
        let mut expected_txq = [0u8; 8];
        expected_txq[0..2].copy_from_slice(&8u16.to_ne_bytes());
        expected_txq[2..4].copy_from_slice(&IFLA_NUM_TX_QUEUES.to_ne_bytes());
        expected_txq[4..8].copy_from_slice(&31u32.to_ne_bytes());
        assert!(
            msg.windows(8).any(|w| w == expected_txq),
            "IFLA_NUM_TX_QUEUES = 31 missing"
        );

        // Verify IFLA_RMNET_FLAGS (flags = mask = 0xB400_0071) is embedded in IFLA_INFO_DATA
        let mut expected_flags = [0u8; 8];
        expected_flags[0..4].copy_from_slice(&0xB400_0071u32.to_ne_bytes());
        expected_flags[4..8].copy_from_slice(&0xB400_0071u32.to_ne_bytes());
        assert!(
            msg.windows(8).any(|w| w == expected_flags),
            "IFLA_RMNET_FLAGS (0xB400_0071, 0xB400_0071) missing"
        );
        assert!(msg.windows(6).any(|w| w == b"rmnet\0"));
        assert!(msg.windows(12).any(|w| w == b"rmnet_data0\0"));

        // Verify reverse-tethering r_rmnet_data0..3 preserves mux IDs 18..=21
        for (slot, mux_id) in (18u8..=21u8).enumerate() {
            let name = reverse_rmnet_iface_name(mux_id);
            let nul_pos = name.iter().position(|&b| b == 0).expect("NUL-terminated");
            let s = core::str::from_utf8(&name[..nul_pos]).expect("valid ASCII");
            assert_eq!(s, alloc::format!("r_rmnet_data{slot}"));

            let rev_msg = build_rtm_newlink_rmnet(12, s, mux_id, 0, 80 + slot as u32);
            let mut expected_mux_attr = [0u8; 6];
            expected_mux_attr[0..2].copy_from_slice(&6u16.to_ne_bytes());
            expected_mux_attr[2..4].copy_from_slice(&IFLA_RMNET_MUX_ID.to_ne_bytes());
            expected_mux_attr[4..6].copy_from_slice(&u16::from(mux_id).to_ne_bytes());
            assert!(
                rev_msg.windows(6).any(|w| w == expected_mux_attr),
                "mux_id {mux_id} missing from reverse rmnet message"
            );
        }

        let del = build_rtm_dellink(99, 78);
        assert_eq!(del.len(), 32);
        assert_eq!(read_u16(&del, 4), RTM_DELLINK);
        assert_eq!(read_u32(&del, 20), 99);
    }

    #[test]
    fn test_build_rtm_set_ul_agg_params_default_and_ll_pipes() {
        // Default pipe: {16384, 32, 0, 1_000_000}, no state_id
        let def_msg = build_rtm_set_ul_agg_params(15, 14, 16384, 32, 0, 1_000_000, None, 90);
        assert_eq!(def_msg.len() % 4, 0);
        assert_eq!(read_u32(&def_msg, 0), def_msg.len() as u32);
        assert_eq!(read_u16(&def_msg, 4), RTM_NEWLINK);
        assert_eq!(read_u16(&def_msg, 6), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(read_u32(&def_msg, 20), 15);
        assert!(def_msg.windows(6).any(|w| w == b"rmnet\0"));

        let mut expected_def = [0u8; 12];
        expected_def[0..2].copy_from_slice(&12u16.to_ne_bytes());
        expected_def[2..4].copy_from_slice(&IFLA_RMNET_UL_AGG_PARAMS.to_ne_bytes());
        expected_def[4..6].copy_from_slice(&16384u16.to_ne_bytes());
        expected_def[6] = 32;
        expected_def[7] = 0;
        expected_def[8..12].copy_from_slice(&1_000_000u32.to_ne_bytes());
        assert!(
            def_msg.windows(12).any(|w| w == expected_def),
            "default IFLA_RMNET_UL_AGG_PARAMS payload missing"
        );

        // LL pipe: {0, 1, 0, 1_000_000, Some(1)}
        let ll_msg = build_rtm_set_ul_agg_params(15, 14, 0, 1, 0, 1_000_000, Some(1), 91);
        assert_eq!(ll_msg.len() % 4, 0);
        assert_eq!(ll_msg.len(), def_msg.len() + 8); // +1 rtattr (5 bytes aligned to 8)

        let mut expected_ll = [0u8; 12];
        expected_ll[0..2].copy_from_slice(&12u16.to_ne_bytes());
        expected_ll[2..4].copy_from_slice(&IFLA_RMNET_UL_AGG_PARAMS.to_ne_bytes());
        expected_ll[4..6].copy_from_slice(&0u16.to_ne_bytes());
        expected_ll[6] = 1;
        expected_ll[7] = 0;
        expected_ll[8..12].copy_from_slice(&1_000_000u32.to_ne_bytes());
        assert!(
            ll_msg.windows(12).any(|w| w == expected_ll),
            "LL IFLA_RMNET_UL_AGG_PARAMS payload missing"
        );

        let mut expected_state = [0u8; 8];
        expected_state[0..2].copy_from_slice(&5u16.to_ne_bytes());
        expected_state[2..4].copy_from_slice(&IFLA_RMNET_UL_AGG_STATE_ID.to_ne_bytes());
        expected_state[4] = 1;
        assert!(
            ll_msg.windows(8).any(|w| w == expected_state),
            "IFLA_RMNET_UL_AGG_STATE_ID = 1 missing"
        );
    }

    #[test]
    fn test_parse_global_addrs_from_dump_filters_scope_and_ifindex() {
        let mut dump = Vec::new();
        // Global IPv4 on target ifindex 7 (should be collected)
        dump.extend_from_slice(&build_rtm_newaddr_v4(7, [10, 1, 2, 3], 30, 1));
        // Global IPv6 on target ifindex 7 (should be collected)
        let ip6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9];
        dump.extend_from_slice(&build_rtm_newaddr_v6(7, ip6, 64, 2));
        // Global IPv4 on other ifindex 8 (should be ignored)
        dump.extend_from_slice(&build_rtm_newaddr_v4(8, [10, 9, 9, 9], 24, 3));
        // Link-local IPv6 on target ifindex 7 (should be ignored)
        let mut ll6 = build_rtm_newaddr_v6(
            7,
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
            4,
        );
        ll6[19] = RT_SCOPE_LINK;
        dump.extend_from_slice(&ll6);
        // NLMSG_DONE trailer
        let mut done_msg = Vec::new();
        push_nlmsghdr(&mut done_msg, NLMSG_DONE, NLM_F_MULTI, 5);
        finalize_nlmsg(&mut done_msg);
        dump.extend_from_slice(&done_msg);

        let (v4, v6, done) = parse_global_addrs_from_dump(&dump, 7);
        assert!(done);
        assert_eq!(v4, alloc::vec![([10, 1, 2, 3], 30)]);
        assert_eq!(v6, alloc::vec![(ip6, 64)]);
    }

    #[test]
    fn test_build_rtm_deladdr_and_routes_v4_v6() {
        let v4 = build_rtm_deladdr_v4(3, [10, 64, 12, 34], 30, 300);
        assert_eq!(read_u16(&v4, 4), RTM_DELADDR);
        assert_eq!(v4[16], AF_INET);

        let ip6 = [0x20, 0x01, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2];
        let v6 = build_rtm_deladdr_v6(3, ip6, 64, 301);
        assert_eq!(read_u16(&v6, 4), RTM_DELADDR);
        assert_eq!(v6[16], AF_INET6);

        let del_r4 = build_rtm_del_default_route_v4(3, [10, 64, 12, 1], RT_TABLE_MAIN, 302);
        assert_eq!(read_u16(&del_r4, 4), RTM_DELROUTE);
        assert_eq!(del_r4[16], AF_INET);

        let gw6 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let new_r6 = build_rtm_default_route_v6(3, gw6, RT_TABLE_MAIN, 303);
        assert_eq!(read_u16(&new_r6, 4), RTM_NEWROUTE);
        assert_eq!(new_r6[16], AF_INET6);
        assert!(new_r6.windows(16).any(|w| w == gw6));

        let del_r6 = build_rtm_del_default_route_v6(3, gw6, RT_TABLE_MAIN, 304);
        assert_eq!(read_u16(&del_r6, 4), RTM_DELROUTE);
        assert_eq!(del_r6[16], AF_INET6);
    }

    #[test]
    fn test_iface_is_up_and_sysfs_flags_parsing() {
        assert_eq!(parse_sysfs_iface_flags(b"0x1043\n"), Some(0x1043));
        assert_eq!(parse_sysfs_iface_flags(b"0x1042\n"), Some(0x1042));
        assert_eq!(parse_sysfs_iface_flags(b"0X1\r\n"), Some(1));
        assert_eq!(parse_sysfs_iface_flags(b"0x0\n"), Some(0));
        assert_eq!(parse_sysfs_iface_flags(b""), None);
        assert_eq!(parse_sysfs_iface_flags(b"not-hex"), None);

        assert!(!iface_is_up("rmnet_data_nonexistent"));
        assert!(!iface_is_up(""));
        assert!(!iface_is_up("../lo"));
    }
}
