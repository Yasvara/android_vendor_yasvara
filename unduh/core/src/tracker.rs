// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` BitTorrent Tracker Client:
//! - BEP-3 / BEP-23 HTTP & HTTPS tracker announce (compact 6B peers + dict list)
//! - BEP-15 UDP tracker (`connect` + `announce` with exponential retransmit)

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::bencode::{parse_bencode, percent_encode_bytes, BVal};
use crate::http::http_get_bytes;
use crate::sys::{
    monotonic_ms, parse_ipv4_literal, resolve_ipv4, resolve_ipv6, sleep_ms, spawn_thread, Mutex,
    UdpSocket,
};
use crate::tls::rand_bytes;

const BEP15_PROTOCOL_ID: u64 = 0x0000_0417_2710_1980;
const BEP15_ACTION_CONNECT: u32 = 0;
const BEP15_ACTION_ANNOUNCE: u32 = 1;
const BEP15_ACTION_ERROR: u32 = 3;
const BEP15_EVENT_STARTED: u32 = 2;
const BEP15_RETRANSMIT_MS: [u64; 2] = [2_000, 4_000];
const UDP_POLL_INTERVAL_MS: u64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerAddr {
    pub ip: [u8; 4],
    pub ip6: Option<[u8; 16]>,
    pub port: u16,
}

impl PeerAddr {
    pub const fn new(ip: [u8; 4], port: u16) -> Self {
        Self {
            ip,
            ip6: None,
            port,
        }
    }

    pub const fn new_v6(ip6: [u8; 16], port: u16) -> Self {
        Self {
            ip: [0, 0, 0, 0],
            ip6: Some(ip6),
            port,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AnnounceParams {
    pub info_hash: [u8; 20],
    pub peer_id: [u8; 20],
    pub port: u16,
    pub uploaded: u64,
    pub downloaded: u64,
    pub left: u64,
}

pub fn parse_compact_peers(bytes: &[u8]) -> Vec<PeerAddr> {
    let mut out = Vec::with_capacity(bytes.len() / 6);
    for chunk in bytes.chunks_exact(6) {
        let ip = [chunk[0], chunk[1], chunk[2], chunk[3]];
        let port = u16::from_be_bytes([chunk[4], chunk[5]]);
        if port != 0 && ip != [0, 0, 0, 0] {
            out.push(PeerAddr::new(ip, port));
        }
    }
    out
}

pub fn parse_compact_peers6(bytes: &[u8]) -> Vec<PeerAddr> {
    let mut out = Vec::with_capacity(bytes.len() / 18);
    for chunk in bytes.chunks_exact(18) {
        let mut ip6 = [0u8; 16];
        ip6.copy_from_slice(&chunk[0..16]);
        let port = u16::from_be_bytes([chunk[16], chunk[17]]);
        if port != 0 && ip6 != [0u8; 16] {
            out.push(PeerAddr::new_v6(ip6, port));
        }
    }
    out
}

pub fn announce_http(tracker_url: &str, params: &AnnounceParams) -> Result<Vec<PeerAddr>, String> {
    if !tracker_url.starts_with("http://") && !tracker_url.starts_with("https://") {
        return Err(String::from("tracker: unsupported HTTP scheme"));
    }
    let sep = if tracker_url.contains('?') { '&' } else { '?' };
    let ih_enc = percent_encode_bytes(&params.info_hash);
    let pid_enc = percent_encode_bytes(&params.peer_id);
    let url = format!(
        "{tracker_url}{sep}info_hash={ih_enc}&peer_id={pid_enc}&port={}&uploaded={}&downloaded={}&left={}&compact=1&event=started",
        params.port, params.uploaded, params.downloaded, params.left
    );

    let body = http_get_bytes(&url, 4_500, true)?;
    let (root, _) = parse_bencode(&body)?;
    if let Some(reason) = root.dict_get(b"failure reason").and_then(|v| v.as_str()) {
        return Err(format!("tracker: {reason}"));
    }

    let mut peers = BTreeSet::new();
    let mut has_any_key = false;
    match root.dict_get(b"peers") {
        Some(BVal::Bytes(compact)) => {
            has_any_key = true;
            for p in parse_compact_peers(compact) {
                peers.insert(p);
            }
        }
        Some(BVal::List(entries)) => {
            has_any_key = true;
            for entry in entries {
                let port = match entry.dict_get(b"port").and_then(|v| v.as_int()) {
                    Some(v) if v > 0 && v <= u16::MAX as i64 => v as u16,
                    _ => continue,
                };
                let host = match entry.dict_get(b"ip").and_then(|v| v.as_str()) {
                    Some(s) => s,
                    None => continue,
                };
                let ip = match parse_ipv4_literal(host).or_else(|| resolve_ipv4(host).ok()) {
                    Some(addr) if addr != [0, 0, 0, 0] => addr,
                    _ => continue,
                };
                peers.insert(PeerAddr::new(ip, port));
            }
        }
        Some(_) => return Err(String::from("tracker: unexpected peers type")),
        None => {}
    }
    if let Some(BVal::Bytes(compact6)) = root.dict_get(b"peers6") {
        has_any_key = true;
        for p in parse_compact_peers6(compact6) {
            peers.insert(p);
        }
    }
    if !has_any_key {
        return Err(String::from("tracker: missing peers key"));
    }
    Ok(peers.into_iter().collect())
}

pub fn announce_udp(tracker_url: &str, params: &AnnounceParams) -> Result<Vec<PeerAddr>, String> {
    let (host, port) = parse_udp_url(tracker_url)?;
    let ip = resolve_ipv4(host)?;
    let sock = UdpSocket::bind_ephemeral()?;

    // 1. BEP-15 Connect
    let connect_tx = rand_u32();
    let mut connect_req = [0u8; 16];
    connect_req[0..8].copy_from_slice(&BEP15_PROTOCOL_ID.to_be_bytes());
    connect_req[8..12].copy_from_slice(&BEP15_ACTION_CONNECT.to_be_bytes());
    connect_req[12..16].copy_from_slice(&connect_tx.to_be_bytes());

    let mut resp_buf = [0u8; 2048];
    let n = udp_send_and_recv(&sock, ip, port, &connect_req, &mut resp_buf)?;
    if n < 16 {
        return Err(String::from("tracker: UDP connect too short"));
    }
    let action = u32::from_be_bytes([resp_buf[0], resp_buf[1], resp_buf[2], resp_buf[3]]);
    let tx_id = u32::from_be_bytes([resp_buf[4], resp_buf[5], resp_buf[6], resp_buf[7]]);
    if action == BEP15_ACTION_ERROR {
        let msg = core::str::from_utf8(&resp_buf[8..n]).unwrap_or("UDP error");
        return Err(format!("tracker: {msg}"));
    }
    if action != BEP15_ACTION_CONNECT || tx_id != connect_tx {
        return Err(String::from("tracker: UDP connect mismatch"));
    }
    let conn_id = u64::from_be_bytes([
        resp_buf[8],
        resp_buf[9],
        resp_buf[10],
        resp_buf[11],
        resp_buf[12],
        resp_buf[13],
        resp_buf[14],
        resp_buf[15],
    ]);

    // 2. BEP-15 Announce
    let announce_tx = rand_u32();
    let key = rand_u32();
    let mut req = [0u8; 98];
    req[0..8].copy_from_slice(&conn_id.to_be_bytes());
    req[8..12].copy_from_slice(&BEP15_ACTION_ANNOUNCE.to_be_bytes());
    req[12..16].copy_from_slice(&announce_tx.to_be_bytes());
    req[16..36].copy_from_slice(&params.info_hash);
    req[36..56].copy_from_slice(&params.peer_id);
    req[56..64].copy_from_slice(&params.downloaded.to_be_bytes());
    req[64..72].copy_from_slice(&params.left.to_be_bytes());
    req[72..80].copy_from_slice(&params.uploaded.to_be_bytes());
    req[80..84].copy_from_slice(&BEP15_EVENT_STARTED.to_be_bytes());
    req[84..88].copy_from_slice(&0u32.to_be_bytes());
    req[88..92].copy_from_slice(&key.to_be_bytes());
    req[92..96].copy_from_slice(&(-1i32).to_be_bytes());
    req[96..98].copy_from_slice(&params.port.to_be_bytes());

    let n = udp_send_and_recv(&sock, ip, port, &req, &mut resp_buf)?;
    if n < 20 {
        return Err(String::from("tracker: UDP announce too short"));
    }
    let action = u32::from_be_bytes([resp_buf[0], resp_buf[1], resp_buf[2], resp_buf[3]]);
    let tx_id = u32::from_be_bytes([resp_buf[4], resp_buf[5], resp_buf[6], resp_buf[7]]);
    if action == BEP15_ACTION_ERROR {
        let msg = core::str::from_utf8(&resp_buf[8..n]).unwrap_or("UDP error");
        return Err(format!("tracker: {msg}"));
    }
    if action != BEP15_ACTION_ANNOUNCE || tx_id != announce_tx {
        return Err(String::from("tracker: UDP announce mismatch"));
    }

    let mut peers = BTreeSet::new();
    for p in parse_compact_peers(&resp_buf[20..n]) {
        peers.insert(p);
    }
    Ok(peers.into_iter().collect())
}

pub fn announce_udp_v6(
    tracker_url: &str,
    params: &AnnounceParams,
) -> Result<Vec<PeerAddr>, String> {
    let (host, port) = parse_udp_url(tracker_url)?;
    let ip6 = resolve_ipv6(host)?;
    let sock = UdpSocket::bind_ephemeral_v6()?;

    // 1. BEP-15 Connect over IPv6
    let connect_tx = rand_u32();
    let mut connect_req = [0u8; 16];
    connect_req[0..8].copy_from_slice(&BEP15_PROTOCOL_ID.to_be_bytes());
    connect_req[8..12].copy_from_slice(&BEP15_ACTION_CONNECT.to_be_bytes());
    connect_req[12..16].copy_from_slice(&connect_tx.to_be_bytes());

    let mut resp_buf = [0u8; 4096];
    let n = udp_send_and_recv_v6(&sock, ip6, port, &connect_req, &mut resp_buf)?;
    if n < 16 {
        return Err(String::from("tracker: UDPv6 connect too short"));
    }
    let action = u32::from_be_bytes([resp_buf[0], resp_buf[1], resp_buf[2], resp_buf[3]]);
    let tx_id = u32::from_be_bytes([resp_buf[4], resp_buf[5], resp_buf[6], resp_buf[7]]);
    if action == BEP15_ACTION_ERROR {
        let msg = core::str::from_utf8(&resp_buf[8..n]).unwrap_or("UDPv6 error");
        return Err(format!("tracker: {msg}"));
    }
    if action != BEP15_ACTION_CONNECT || tx_id != connect_tx {
        return Err(String::from("tracker: UDPv6 connect mismatch"));
    }
    let conn_id = u64::from_be_bytes([
        resp_buf[8],
        resp_buf[9],
        resp_buf[10],
        resp_buf[11],
        resp_buf[12],
        resp_buf[13],
        resp_buf[14],
        resp_buf[15],
    ]);

    // 2. BEP-15 Announce over IPv6 (returns 18-byte compact IPv6 peers)
    let announce_tx = rand_u32();
    let key = rand_u32();
    let mut req = [0u8; 98];
    req[0..8].copy_from_slice(&conn_id.to_be_bytes());
    req[8..12].copy_from_slice(&BEP15_ACTION_ANNOUNCE.to_be_bytes());
    req[12..16].copy_from_slice(&announce_tx.to_be_bytes());
    req[16..36].copy_from_slice(&params.info_hash);
    req[36..56].copy_from_slice(&params.peer_id);
    req[56..64].copy_from_slice(&params.downloaded.to_be_bytes());
    req[64..72].copy_from_slice(&params.left.to_be_bytes());
    req[72..80].copy_from_slice(&params.uploaded.to_be_bytes());
    req[80..84].copy_from_slice(&BEP15_EVENT_STARTED.to_be_bytes());
    req[84..88].copy_from_slice(&0u32.to_be_bytes());
    req[88..92].copy_from_slice(&key.to_be_bytes());
    req[92..96].copy_from_slice(&(-1i32).to_be_bytes());
    req[96..98].copy_from_slice(&params.port.to_be_bytes());

    let n = udp_send_and_recv_v6(&sock, ip6, port, &req, &mut resp_buf)?;
    if n < 20 {
        return Err(String::from("tracker: UDPv6 announce too short"));
    }
    let action = u32::from_be_bytes([resp_buf[0], resp_buf[1], resp_buf[2], resp_buf[3]]);
    let tx_id = u32::from_be_bytes([resp_buf[4], resp_buf[5], resp_buf[6], resp_buf[7]]);
    if action == BEP15_ACTION_ERROR {
        let msg = core::str::from_utf8(&resp_buf[8..n]).unwrap_or("UDPv6 error");
        return Err(format!("tracker: {msg}"));
    }
    if action != BEP15_ACTION_ANNOUNCE || tx_id != announce_tx {
        return Err(String::from("tracker: UDPv6 announce mismatch"));
    }

    let mut peers = BTreeSet::new();
    for p in parse_compact_peers6(&resp_buf[20..n]) {
        peers.insert(p);
    }
    Ok(peers.into_iter().collect())
}

pub fn announce_all(trackers: &[String], params: &AnnounceParams) -> Vec<PeerAddr> {
    if trackers.is_empty() {
        return Vec::new();
    }
    let unique = Arc::new(Mutex::new(BTreeSet::new()));
    let mut handles = Vec::new();
    for url in trackers {
        if !(url.starts_with("udp://") || url.starts_with("http://") || url.starts_with("https://")) {
            continue;
        }
        let url_owned = url.clone();
        let params_owned = *params;
        let unique_ref = Arc::clone(&unique);
        if let Ok(h) = spawn_thread(move || {
            let res = if url_owned.starts_with("udp://") {
                announce_udp(&url_owned, &params_owned)
            } else {
                announce_http(&url_owned, &params_owned)
            };
            if let Ok(list) = res {
                let mut set = unique_ref.lock();
                for peer in list {
                    set.insert(peer);
                }
            }
        }) {
            handles.push(h);
        }
        if url.starts_with("udp://") {
            let url_v6 = url.clone();
            let params_v6 = *params;
            let unique_v6 = Arc::clone(&unique);
            if let Ok(h) = spawn_thread(move || {
                if let Ok(list) = announce_udp_v6(&url_v6, &params_v6) {
                    let mut set = unique_v6.lock();
                    for peer in list {
                        set.insert(peer);
                    }
                }
            }) {
                handles.push(h);
            }
        }
    }
    for h in handles {
        h.join();
    }
    let set = unique.lock();
    set.iter().copied().collect()
}

fn udp_send_and_recv(
    sock: &UdpSocket,
    expected_ip: [u8; 4],
    expected_port: u16,
    payload: &[u8],
    buf: &mut [u8],
) -> Result<usize, String> {
    for &timeout_ms in &BEP15_RETRANSMIT_MS {
        sock.send_to(payload, expected_ip, expected_port)?;
        let deadline = monotonic_ms().saturating_add(timeout_ms);
        loop {
            if let Ok(Some((n, src_ip, src_port))) = sock.try_recv_from(buf) {
                if src_ip == expected_ip && src_port == expected_port && n >= 8 {
                    return Ok(n);
                }
            }
            if monotonic_ms() >= deadline {
                break;
            }
            sleep_ms(UDP_POLL_INTERVAL_MS);
        }
    }
    Err("tracker: UDP request timed out".to_string())
}

fn udp_send_and_recv_v6(
    sock: &UdpSocket,
    expected_ip: [u8; 16],
    expected_port: u16,
    payload: &[u8],
    buf: &mut [u8],
) -> Result<usize, String> {
    for &timeout_ms in &BEP15_RETRANSMIT_MS {
        sock.send_to_v6(payload, expected_ip, expected_port)?;
        let deadline = monotonic_ms().saturating_add(timeout_ms);
        loop {
            if let Ok(Some((n, src_ip, src_port))) = sock.try_recv_from_v6(buf) {
                if src_ip == expected_ip && src_port == expected_port && n >= 8 {
                    return Ok(n);
                }
            }
            if monotonic_ms() >= deadline {
                break;
            }
            sleep_ms(UDP_POLL_INTERVAL_MS);
        }
    }
    Err("tracker: UDPv6 request timed out".to_string())
}

fn parse_udp_url(url: &str) -> Result<(&str, u16), String> {
    let rest = url
        .strip_prefix("udp://")
        .ok_or_else(|| String::from("tracker: invalid udp://"))?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let (host, port_s) = authority
        .rsplit_once(':')
        .ok_or_else(|| String::from("tracker: missing UDP port"))?;
    if host.is_empty() {
        return Err(String::from("tracker: empty UDP host"));
    }
    let port = port_s
        .parse::<u16>()
        .map_err(|_| String::from("tracker: invalid UDP port"))?;
    if port == 0 {
        return Err(String::from("tracker: UDP port 0"));
    }
    Ok((host, port))
}

fn rand_u32() -> u32 {
    let mut b = [0u8; 4];
    rand_bytes(&mut b);
    u32::from_be_bytes(b)
}
