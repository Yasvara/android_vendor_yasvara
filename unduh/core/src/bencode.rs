// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-copy `#![no_std]` Bencode parser/encoder, BEP-3/BEP-12 `.torrent` metainfo,
//! and BEP-9 `magnet:` URI parser (hex & base32).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

const MAX_BENCODE_DEPTH: usize = 64;
const PIECE_HASH_LEN: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BVal<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    List(Vec<BVal<'a>>),
    Dict(Vec<(&'a [u8], BVal<'a>)>),
}

impl<'a> BVal<'a> {
    #[inline]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            BVal::Int(v) => Some(*v),
            _ => None,
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            BVal::Bytes(b) => Some(*b),
            _ => None,
        }
    }

    #[inline]
    pub fn as_str(&self) -> Option<&'a str> {
        self.as_bytes().and_then(|b| core::str::from_utf8(b).ok())
    }

    #[inline]
    pub fn as_list(&self) -> Option<&[BVal<'a>]> {
        match self {
            BVal::List(l) => Some(l.as_slice()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_dict(&self) -> Option<&[(&'a [u8], BVal<'a>)]> {
        match self {
            BVal::Dict(d) => Some(d.as_slice()),
            _ => None,
        }
    }

    pub fn dict_get(&self, key: &[u8]) -> Option<&BVal<'a>> {
        self.as_dict()?
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
    }
}

pub fn parse_bencode(input: &[u8]) -> Result<(BVal<'_>, usize), String> {
    parse_bencode_depth(input, 0)
}

fn parse_bencode_depth(input: &[u8], depth: usize) -> Result<(BVal<'_>, usize), String> {
    if depth > MAX_BENCODE_DEPTH {
        return Err(String::from("bencode: max depth exceeded"));
    }
    let first = *input
        .first()
        .ok_or_else(|| String::from("bencode: unexpected EOF"))?;
    match first {
        b'i' => {
            let end = input[1..]
                .iter()
                .position(|&b| b == b'e')
                .ok_or_else(|| String::from("bencode: unterminated int"))?
                + 1;
            let raw = &input[1..end];
            if raw.is_empty() || raw == b"-0" || raw == b"-" {
                return Err(String::from("bencode: invalid int"));
            }
            if raw.len() > 1 && raw[0] == b'0' {
                return Err(String::from("bencode: leading zero"));
            }
            let digits = if raw[0] == b'-' { &raw[1..] } else { raw };
            if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
                return Err(String::from("bencode: non-digit in int"));
            }
            let s = core::str::from_utf8(raw).map_err(|_| String::from("bencode: utf8"))?;
            let val = s
                .parse::<i64>()
                .map_err(|_| String::from("bencode: int overflow"))?;
            Ok((BVal::Int(val), end + 1))
        }
        b'l' => {
            let mut pos = 1usize;
            let mut items = Vec::new();
            loop {
                if pos >= input.len() {
                    return Err(String::from("bencode: unterminated list"));
                }
                if input[pos] == b'e' {
                    return Ok((BVal::List(items), pos + 1));
                }
                let (item, consumed) = parse_bencode_depth(&input[pos..], depth + 1)?;
                items.push(item);
                pos += consumed;
            }
        }
        b'd' => {
            let mut pos = 1usize;
            let mut entries = Vec::new();
            loop {
                if pos >= input.len() {
                    return Err(String::from("bencode: unterminated dict"));
                }
                if input[pos] == b'e' {
                    return Ok((BVal::Dict(entries), pos + 1));
                }
                let (key, klen) = parse_bytes(&input[pos..])?;
                pos += klen;
                if pos >= input.len() {
                    return Err(String::from("bencode: missing dict value"));
                }
                let (val, vlen) = parse_bencode_depth(&input[pos..], depth + 1)?;
                pos += vlen;
                entries.push((key, val));
            }
        }
        b'0'..=b'9' => {
            let (bytes, consumed) = parse_bytes(input)?;
            Ok((BVal::Bytes(bytes), consumed))
        }
        _ => Err(format!("bencode: unexpected byte 0x{first:02x}")),
    }
}

fn parse_bytes(input: &[u8]) -> Result<(&[u8], usize), String> {
    let colon = input
        .iter()
        .position(|&b| b == b':')
        .ok_or_else(|| String::from("bencode: missing ':'"))?;
    let len_raw = &input[..colon];
    if len_raw.is_empty() || !len_raw.iter().all(|b| b.is_ascii_digit()) {
        return Err(String::from("bencode: invalid string len"));
    }
    let len_str = core::str::from_utf8(len_raw).map_err(|_| String::from("bencode: utf8"))?;
    let len = len_str
        .parse::<usize>()
        .map_err(|_| String::from("bencode: len overflow"))?;
    let start = colon + 1;
    let end = start
        .checked_add(len)
        .ok_or_else(|| String::from("bencode: end overflow"))?;
    if end > input.len() {
        return Err(String::from("bencode: truncated bytes"));
    }
    Ok((&input[start..end], end))
}

pub fn encode_bencode(val: &BVal<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_bencode_into(val, &mut out);
    out
}

fn encode_bencode_into(val: &BVal<'_>, out: &mut Vec<u8>) {
    match val {
        BVal::Int(n) => {
            out.push(b'i');
            out.extend_from_slice(format!("{n}").as_bytes());
            out.push(b'e');
        }
        BVal::Bytes(b) => {
            out.extend_from_slice(format!("{}", b.len()).as_bytes());
            out.push(b':');
            out.extend_from_slice(b);
        }
        BVal::List(items) => {
            out.push(b'l');
            for item in items {
                encode_bencode_into(item, out);
            }
            out.push(b'e');
        }
        BVal::Dict(entries) => {
            out.push(b'd');
            let mut sorted: Vec<&(&[u8], BVal<'_>)> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            for (k, v) in sorted {
                out.extend_from_slice(format!("{}", k.len()).as_bytes());
                out.push(b':');
                out.extend_from_slice(k);
                encode_bencode_into(v, out);
            }
            out.push(b'e');
        }
    }
}

fn skip_bencode_value(input: &[u8], depth: usize) -> Result<usize, String> {
    if depth > MAX_BENCODE_DEPTH {
        return Err(String::from("bencode: max depth"));
    }
    let first = *input
        .first()
        .ok_or_else(|| String::from("bencode: unexpected EOF"))?;
    match first {
        b'i' => {
            let end = input[1..]
                .iter()
                .position(|&b| b == b'e')
                .ok_or_else(|| String::from("bencode: unterminated int"))?
                + 1;
            Ok(end + 1)
        }
        b'l' => {
            let mut pos = 1usize;
            loop {
                if pos >= input.len() {
                    return Err(String::from("bencode: unterminated list"));
                }
                if input[pos] == b'e' {
                    return Ok(pos + 1);
                }
                pos += skip_bencode_value(&input[pos..], depth + 1)?;
            }
        }
        b'd' => {
            let mut pos = 1usize;
            loop {
                if pos >= input.len() {
                    return Err(String::from("bencode: unterminated dict"));
                }
                if input[pos] == b'e' {
                    return Ok(pos + 1);
                }
                let (_, klen) = parse_bytes(&input[pos..])?;
                pos += klen;
                pos += skip_bencode_value(&input[pos..], depth + 1)?;
            }
        }
        b'0'..=b'9' => Ok(parse_bytes(input)?.1),
        _ => Err(format!("bencode: unexpected byte 0x{first:02x}")),
    }
}

fn find_dict_value_span(raw: &[u8], target_key: &[u8]) -> Result<(usize, usize), String> {
    if raw.first() != Some(&b'd') {
        return Err(String::from("bencode: root is not dict"));
    }
    let mut pos = 1usize;
    while pos < raw.len() {
        if raw[pos] == b'e' {
            break;
        }
        let (key, klen) = parse_bytes(&raw[pos..])?;
        pos += klen;
        let val_start = pos;
        let vlen = skip_bencode_value(&raw[pos..], 1)?;
        let val_end = pos + vlen;
        if key == target_key {
            return Ok((val_start, val_end));
        }
        pos = val_end;
    }
    Err(String::from("bencode: missing 'info' dict"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentFile {
    pub path: Vec<String>,
    pub length: u64,
    pub offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentMeta {
    pub info_hash: [u8; 20],
    pub name: String,
    pub piece_length: u64,
    pub pieces: Vec<[u8; 20]>,
    pub total_length: u64,
    pub files: Vec<TorrentFile>,
    pub trackers: Vec<String>,
}

impl TorrentMeta {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        let (root, _) = parse_bencode(raw)?;
        let (info_start, info_end) = find_dict_value_span(raw, b"info")?;
        let info_hash = crate::tls::sha1(&raw[info_start..info_end]);
        let info_val = root
            .dict_get(b"info")
            .ok_or_else(|| String::from("torrent: missing info"))?;

        let mut trackers = Vec::new();
        if let Some(ann) = root.dict_get(b"announce").and_then(|v| v.as_str()) {
            let t = ann.trim();
            if !t.is_empty() {
                push_unique(&mut trackers, String::from(t));
            }
        }
        if let Some(tiers) = root.dict_get(b"announce-list").and_then(|v| v.as_list()) {
            for tier in tiers {
                if let Some(urls) = tier.as_list() {
                    for u in urls {
                        if let Some(s) = u.as_str() {
                            let t = s.trim();
                            if !t.is_empty() {
                                push_unique(&mut trackers, String::from(t));
                            }
                        }
                    }
                }
            }
        }
        parse_info_dict(info_val, info_hash, trackers)
    }

    pub fn from_info_dict(
        info_bytes: &[u8],
        expected_hash: [u8; 20],
        trackers: Vec<String>,
    ) -> Result<Self, String> {
        if crate::tls::sha1(info_bytes) != expected_hash {
            return Err(String::from("torrent: info_hash mismatch"));
        }
        let (info_val, _) = parse_bencode(info_bytes)?;
        parse_info_dict(&info_val, expected_hash, trackers)
    }
}

fn parse_info_dict(
    info_val: &BVal<'_>,
    info_hash: [u8; 20],
    trackers: Vec<String>,
) -> Result<TorrentMeta, String> {
    let name_bytes = info_val
        .dict_get(b"name")
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| String::from("torrent: missing info.name"))?;
    let name = sanitize_segment(&String::from_utf8_lossy(name_bytes))
        .unwrap_or_else(|| String::from("download"));

    let pl = info_val
        .dict_get(b"piece length")
        .and_then(|v| v.as_int())
        .ok_or_else(|| String::from("torrent: missing piece length"))?;
    if pl <= 0 {
        return Err(String::from("torrent: piece length <= 0"));
    }
    let piece_length = pl as u64;

    let pieces_raw = info_val
        .dict_get(b"pieces")
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| String::from("torrent: missing pieces"))?;
    if pieces_raw.len() % PIECE_HASH_LEN != 0 {
        return Err(String::from("torrent: pieces not multiple of 20"));
    }
    let mut pieces = Vec::with_capacity(pieces_raw.len() / PIECE_HASH_LEN);
    for chunk in pieces_raw.chunks_exact(PIECE_HASH_LEN) {
        let mut h = [0u8; 20];
        h.copy_from_slice(chunk);
        pieces.push(h);
    }

    let mut files = Vec::new();
    let total_length: u64;
    if let Some(file_list) = info_val.dict_get(b"files").and_then(|v| v.as_list()) {
        let mut offset = 0u64;
        for entry in file_list {
            let len = entry
                .dict_get(b"length")
                .and_then(|v| v.as_int())
                .ok_or_else(|| String::from("torrent: missing file.length"))?;
            if len < 0 {
                return Err(String::from("torrent: negative file.length"));
            }
            let path_list = entry
                .dict_get(b"path")
                .and_then(|v| v.as_list())
                .ok_or_else(|| String::from("torrent: missing file.path"))?;
            let mut path = Vec::with_capacity(path_list.len());
            for seg in path_list {
                let raw_seg = seg
                    .as_bytes()
                    .ok_or_else(|| String::from("torrent: bad path segment"))?;
                let clean = sanitize_segment(&String::from_utf8_lossy(raw_seg))
                    .ok_or_else(|| String::from("torrent: unsafe path segment"))?;
                path.push(clean);
            }
            files.push(TorrentFile {
                path,
                length: len as u64,
                offset,
            });
            offset = offset
                .checked_add(len as u64)
                .ok_or_else(|| String::from("torrent: size overflow"))?;
        }
        total_length = offset;
    } else if let Some(len) = info_val.dict_get(b"length").and_then(|v| v.as_int()) {
        if len < 0 {
            return Err(String::from("torrent: negative length"));
        }
        files.push(TorrentFile {
            path: vec![name.clone()],
            length: len as u64,
            offset: 0,
        });
        total_length = len as u64;
    } else {
        return Err(String::from("torrent: missing length/files"));
    }

    Ok(TorrentMeta {
        info_hash,
        name,
        piece_length,
        pieces,
        total_length,
        files,
        trackers,
    })
}

fn sanitize_segment(s: &str) -> Option<String> {
    if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\\') {
        return None;
    }
    Some(String::from(s))
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.iter().any(|x| x == &item) {
        list.push(item);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MagnetUri {
    pub info_hash: [u8; 20],
    pub display_name: Option<String>,
    pub trackers: Vec<String>,
    pub peers: Vec<([u8; 4], u16)>,
}

impl MagnetUri {
    pub fn parse(uri: &str) -> Result<Self, String> {
        let trimmed = uri.trim();
        if trimmed.len() < 8 || !trimmed[..8].eq_ignore_ascii_case("magnet:?") {
            return Err(String::from("magnet: must start with magnet:?"));
        }
        let mut info_hash: Option<[u8; 20]> = None;
        let mut display_name: Option<String> = None;
        let mut trackers = Vec::new();
        let mut peers = Vec::new();

        for part in trimmed[8..].split('&') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            if k.eq_ignore_ascii_case("xt") {
                if v.len() > 9 && v[..9].eq_ignore_ascii_case("urn:btih:") {
                    info_hash = Some(parse_btih(&v[9..])?);
                }
            } else if k.eq_ignore_ascii_case("dn") && display_name.is_none() {
                display_name = Some(percent_decode(&v.replace('+', " ")));
            } else if k.eq_ignore_ascii_case("tr") {
                let d = percent_decode(v);
                if !d.is_empty() {
                    push_unique(&mut trackers, d);
                }
            } else if k.eq_ignore_ascii_case("x.pe") {
                let d = percent_decode(v);
                if let Some((host, p_str)) = d.rsplit_once(':') {
                    if let (Some(ip), Ok(port)) =
                        (crate::sys::parse_ipv4_literal(host), p_str.parse::<u16>())
                    {
                        if port != 0 {
                            peers.push((ip, port));
                        }
                    }
                }
            }
        }
        let info_hash = info_hash.ok_or_else(|| String::from("magnet: missing urn:btih"))?;
        Ok(Self {
            info_hash,
            display_name,
            trackers,
            peers,
        })
    }
}

fn parse_btih(s: &str) -> Result<[u8; 20], String> {
    let b = s.as_bytes();
    if b.len() == 40 {
        let mut out = [0u8; 20];
        for i in 0..20 {
            let hi = hex_val(b[i * 2]).ok_or_else(|| String::from("magnet: bad hex"))?;
            let lo = hex_val(b[i * 2 + 1]).ok_or_else(|| String::from("magnet: bad hex"))?;
            out[i] = (hi << 4) | lo;
        }
        Ok(out)
    } else if b.len() == 32 {
        let mut out = [0u8; 20];
        let mut acc: u64 = 0;
        let mut bits: u32 = 0;
        let mut idx = 0usize;
        for &ch in b {
            let v = match ch {
                b'A'..=b'Z' => ch - b'A',
                b'a'..=b'z' => ch - b'a',
                b'2'..=b'7' => ch - b'2' + 26,
                _ => return Err(String::from("magnet: bad base32")),
            };
            acc = (acc << 5) | (v as u64);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out[idx] = ((acc >> bits) & 0xff) as u8;
                idx += 1;
            }
        }
        Ok(out)
    } else {
        Err(format!("magnet: invalid btih len {}", b.len()))
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn percent_encode_bytes(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(data.len() * 3);
    for &b in data {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~' {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}
