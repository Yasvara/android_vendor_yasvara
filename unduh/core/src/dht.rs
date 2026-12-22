// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` BEP-5 Kademlia DHT UDP client (KRPC `get_peers` / `find_node`,
//! 160-bit XOR metric, iterative `alpha=8` closest-first lookup).

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

use crate::bencode::{encode_bencode, parse_bencode, BVal};
use crate::sys::{monotonic_ms, resolve_ipv4, sleep_ms, UdpSocket};
use crate::tls::rand_bytes;
use crate::tracker::{parse_compact_peers, PeerAddr};

pub const DHT_BOOTSTRAP_NODES: &[(&str, u16)] = &[
    ("router.bittorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
    ("router.utorrent.com", 6881),
    ("dht.aelitis.com", 6881),
    ("dht.libtorrent.org", 25401),
];

pub const DHT_ALPHA: usize = 16;
const MAX_FRONTIER_NODES: usize = 512;
const MAX_VISITED_NODES: usize = 2048;
const ROUND_WAIT_MS: u64 = 250;
const POLL_SLEEP_MS: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhtNode {
    pub id: [u8; 20],
    pub addr: PeerAddr,
}

pub fn xor_distance(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut d = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        d[i] = a[i] ^ b[i];
        i += 1;
    }
    d
}

pub fn parse_compact_nodes(data: &[u8]) -> Vec<DhtNode> {
    let mut out = Vec::with_capacity(data.len() / 26);
    for chunk in data.chunks_exact(26) {
        let mut id = [0u8; 20];
        id.copy_from_slice(&chunk[0..20]);
        let ip = [chunk[20], chunk[21], chunk[22], chunk[23]];
        let port = u16::from_be_bytes([chunk[24], chunk[25]]);
        if port != 0 && ip != [0, 0, 0, 0] {
            out.push(DhtNode {
                id,
                addr: PeerAddr::new(ip, port),
            });
        }
    }
    out
}

pub fn build_get_peers(tx_id: &[u8], node_id: &[u8; 20], info_hash: &[u8; 20]) -> Vec<u8> {
    let args = BVal::Dict(vec![
        (b"id".as_slice(), BVal::Bytes(node_id.as_slice())),
        (b"info_hash".as_slice(), BVal::Bytes(info_hash.as_slice())),
    ]);
    let msg = BVal::Dict(vec![
        (b"a".as_slice(), args),
        (b"q".as_slice(), BVal::Bytes(b"get_peers")),
        (b"t".as_slice(), BVal::Bytes(tx_id)),
        (b"y".as_slice(), BVal::Bytes(b"q")),
    ]);
    encode_bencode(&msg)
}

pub fn build_find_node(tx_id: &[u8], node_id: &[u8; 20], target: &[u8; 20]) -> Vec<u8> {
    let args = BVal::Dict(vec![
        (b"id".as_slice(), BVal::Bytes(node_id.as_slice())),
        (b"target".as_slice(), BVal::Bytes(target.as_slice())),
    ]);
    let msg = BVal::Dict(vec![
        (b"a".as_slice(), args),
        (b"q".as_slice(), BVal::Bytes(b"find_node")),
        (b"t".as_slice(), BVal::Bytes(tx_id)),
        (b"y".as_slice(), BVal::Bytes(b"q")),
    ]);
    encode_bencode(&msg)
}

pub struct DhtClient {
    pub node_id: [u8; 20],
}

impl Default for DhtClient {
    fn default() -> Self {
        Self::new()
    }
}

impl DhtClient {
    pub fn new() -> Self {
        let mut node_id = [0u8; 20];
        rand_bytes(&mut node_id);
        Self { node_id }
    }

    pub fn discover_peers(info_hash: [u8; 20], max_peers: usize, timeout_ms: u64) -> Vec<PeerAddr> {
        Self::new().discover_peers_inner(info_hash, max_peers, timeout_ms)
    }

    pub fn discover_peers_inner(
        &self,
        info_hash: [u8; 20],
        max_peers: usize,
        timeout_ms: u64,
    ) -> Vec<PeerAddr> {
        if max_peers == 0 || timeout_ms == 0 {
            return Vec::new();
        }
        let Ok(sock) = UdpSocket::bind_ephemeral() else {
            return Vec::new();
        };

        let deadline = monotonic_ms().saturating_add(timeout_ms);
        let mut tx_seq: u16 = 1;
        let mut visited: BTreeSet<PeerAddr> = BTreeSet::new();
        let mut queued: BTreeSet<PeerAddr> = BTreeSet::new();
        let mut frontier: Vec<DhtNode> = Vec::new();
        let mut peers: BTreeSet<PeerAddr> = BTreeSet::new();

        for &(host, port) in DHT_BOOTSTRAP_NODES {
            if let Ok(ip) = resolve_ipv4(host) {
                let addr = PeerAddr::new(ip, port);
                if visited.insert(addr) {
                    let fn_pkt = build_find_node(&tx_seq.to_be_bytes(), &self.node_id, &info_hash);
                    tx_seq = tx_seq.wrapping_add(1);
                    let _ = sock.send_to(&fn_pkt, ip, port);
                    let gp_pkt = build_get_peers(&tx_seq.to_be_bytes(), &self.node_id, &info_hash);
                    tx_seq = tx_seq.wrapping_add(1);
                    let _ = sock.send_to(&gp_pkt, ip, port);
                }
            }
        }

        let mut recv_buf = [0u8; 4096];
        loop {
            if peers.len() >= max_peers || monotonic_ms() >= deadline {
                break;
            }
            frontier.sort_unstable_by_key(|n| xor_distance(&n.id, &info_hash));
            let mut sent = 0usize;
            let mut remaining = Vec::with_capacity(frontier.len());
            for node in frontier.drain(..) {
                if sent < DHT_ALPHA && visited.len() < MAX_VISITED_NODES {
                    if visited.insert(node.addr) {
                        let pkt = build_get_peers(&tx_seq.to_be_bytes(), &self.node_id, &info_hash);
                        tx_seq = tx_seq.wrapping_add(1);
                        let _ = sock.send_to(&pkt, node.addr.ip, node.addr.port);
                        sent += 1;
                        continue;
                    }
                }
                remaining.push(node);
            }
            frontier = remaining;

            let round_end = monotonic_ms().saturating_add(ROUND_WAIT_MS).min(deadline);
            let mut received_any = false;
            loop {
                if peers.len() >= max_peers || monotonic_ms() >= round_end {
                    break;
                }
                match sock.try_recv_from(&mut recv_buf) {
                    Ok(Some((n, _, _))) => {
                        received_any = true;
                        handle_krpc_response(
                            &recv_buf[..n],
                            &mut peers,
                            &mut frontier,
                            &visited,
                            &mut queued,
                            max_peers,
                        );
                    }
                    _ => sleep_ms(POLL_SLEEP_MS),
                }
            }

            if frontier.len() > MAX_FRONTIER_NODES {
                frontier.sort_unstable_by_key(|n| xor_distance(&n.id, &info_hash));
                frontier.truncate(MAX_FRONTIER_NODES);
            }
            if sent == 0 && !received_any && frontier.is_empty() {
                break;
            }
        }
        peers.into_iter().take(max_peers).collect()
    }
}

fn handle_krpc_response(
    raw: &[u8],
    peers: &mut BTreeSet<PeerAddr>,
    frontier: &mut Vec<DhtNode>,
    visited: &BTreeSet<PeerAddr>,
    queued: &mut BTreeSet<PeerAddr>,
    max_peers: usize,
) {
    let Ok((root, _)) = parse_bencode(raw) else {
        return;
    };
    if root.dict_get(b"y").and_then(|v| v.as_bytes()) != Some(b"r") {
        return;
    }
    let Some(r_dict) = root.dict_get(b"r") else {
        return;
    };
    if let Some(values) = r_dict.dict_get(b"values").and_then(|v| v.as_list()) {
        for val in values {
            if let Some(b) = val.as_bytes() {
                for p in parse_compact_peers(b) {
                    if peers.len() >= max_peers {
                        return;
                    }
                    peers.insert(p);
                }
            }
        }
    }
    if let Some(nodes_blob) = r_dict.dict_get(b"nodes").and_then(|v| v.as_bytes()) {
        for node in parse_compact_nodes(nodes_blob) {
            if !visited.contains(&node.addr) && queued.insert(node.addr) {
                frontier.push(node);
            }
        }
    }
}
