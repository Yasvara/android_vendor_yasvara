// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

//! Zero-dependency Digest-AKAv1-MD5 (RFC 3310) & Digest-AKAv2-SHA-256 (RFC 4169)
//! authentication challenge parser, response builder, pure-Rust MD5/SHA-256/HMAC/Base64,
//! and USIM/ISIM Milenage delegation trait for `yasvara_rild` ICC SIM auth.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// Errors produced during AKA challenge parsing or response generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AkaError {
    NotDigestChallenge,
    MissingField(&'static str),
    UnsupportedAlgorithm(String),
    InvalidBase64,
    NonceTooShort(usize),
    InvalidUsimResponse(String),
    UsimBackendError(String),
}

impl fmt::Display for AkaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotDigestChallenge => write!(f, "WWW-Authenticate is not a Digest challenge"),
            Self::MissingField(k) => write!(f, "missing Digest challenge parameter: {k}"),
            Self::UnsupportedAlgorithm(a) => write!(f, "unsupported Digest algorithm: {a}"),
            Self::InvalidBase64 => write!(f, "invalid Base64 encoding"),
            Self::NonceTooShort(n) => {
                write!(f, "AKA nonce too short: expected >= 32 bytes, got {n}")
            }
            Self::InvalidUsimResponse(m) => write!(f, "invalid USIM/ISIM auth response: {m}"),
            Self::UsimBackendError(m) => write!(f, "USIM backend error: {m}"),
        }
    }
}

/// Supported SIP Digest authentication algorithms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestAlgorithm {
    AkaV1Md5,
    AkaV2Md5,
    AkaV2Sha256,
    Md5,
    Sha256,
}

impl DigestAlgorithm {
    pub fn parse(s: &str) -> Result<Self, AkaError> {
        if s.eq_ignore_ascii_case("AKAv1-MD5") {
            Ok(Self::AkaV1Md5)
        } else if s.eq_ignore_ascii_case("AKAv2-MD5") {
            Ok(Self::AkaV2Md5)
        } else if s.eq_ignore_ascii_case("AKAv2-SHA-256")
            || s.eq_ignore_ascii_case("AKAv2-SHA256")
        {
            Ok(Self::AkaV2Sha256)
        } else if s.eq_ignore_ascii_case("MD5") {
            Ok(Self::Md5)
        } else if s.eq_ignore_ascii_case("SHA-256") || s.eq_ignore_ascii_case("SHA256") {
            Ok(Self::Sha256)
        } else {
            Err(AkaError::UnsupportedAlgorithm(s.to_string()))
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AkaV1Md5 => "AKAv1-MD5",
            Self::AkaV2Md5 => "AKAv2-MD5",
            Self::AkaV2Sha256 => "AKAv2-SHA-256",
            Self::Md5 => "MD5",
            Self::Sha256 => "SHA-256",
        }
    }
}

/// Parsed `WWW-Authenticate: Digest ...` challenge from a `401 Unauthorized` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WwwAuthenticate {
    pub realm: String,
    pub nonce: String,
    pub algorithm: DigestAlgorithm,
    pub qop: Option<String>,
    pub opaque: Option<String>,
    pub stale: bool,
}

impl WwwAuthenticate {
    pub fn parse(header_value: &str) -> Result<Self, AkaError> {
        let trimmed = header_value.trim();
        let rest = trimmed
            .strip_prefix("Digest")
            .or_else(|| trimmed.strip_prefix("digest"))
            .or_else(|| trimmed.strip_prefix("DIGEST"))
            .ok_or(AkaError::NotDigestChallenge)?
            .trim();

        let mut realm: Option<String> = None;
        let mut nonce: Option<String> = None;
        let mut algorithm = DigestAlgorithm::AkaV1Md5;
        let mut qop: Option<String> = None;
        let mut opaque: Option<String> = None;
        let mut stale = false;

        for (k, v) in parse_digest_params(rest) {
            if k.eq_ignore_ascii_case("realm") {
                realm = Some(v);
            } else if k.eq_ignore_ascii_case("nonce") {
                nonce = Some(v);
            } else if k.eq_ignore_ascii_case("algorithm") {
                algorithm = DigestAlgorithm::parse(&v)?;
            } else if k.eq_ignore_ascii_case("qop") {
                // Pick "auth" if offered in a comma-separated qop list.
                let chosen = v
                    .split(',')
                    .map(|s| s.trim())
                    .find(|s| s.eq_ignore_ascii_case("auth"))
                    .or_else(|| v.split(',').next().map(|s| s.trim()))
                    .unwrap_or("auth");
                qop = Some(chosen.to_string());
            } else if k.eq_ignore_ascii_case("opaque") {
                opaque = Some(v);
            } else if k.eq_ignore_ascii_case("stale") {
                stale = v.eq_ignore_ascii_case("true");
            }
        }

        Ok(Self {
            realm: realm.ok_or(AkaError::MissingField("realm"))?,
            nonce: nonce.ok_or(AkaError::MissingField("nonce"))?,
            algorithm,
            qop,
            opaque,
            stale,
        })
    }

    /// Decode the Base64-encoded 3GPP AKA nonce into `(RAND, AUTN, server_data)`.
    pub fn decode_aka_nonce(&self) -> Result<AkaNonce, AkaError> {
        AkaNonce::decode_base64(&self.nonce)
    }
}

/// Decoded RFC 3310 AKA nonce: `RAND (16B) || AUTN (16B) [|| server_specific_data]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AkaNonce {
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub server_data: Vec<u8>,
}

impl AkaNonce {
    pub fn decode_base64(nonce_b64: &str) -> Result<Self, AkaError> {
        let raw = base64_decode(nonce_b64)?;
        if raw.len() < 32 {
            return Err(AkaError::NonceTooShort(raw.len()));
        }
        let mut rand = [0u8; 16];
        let mut autn = [0u8; 16];
        rand.copy_from_slice(&raw[0..16]);
        autn.copy_from_slice(&raw[16..32]);
        let server_data = raw[32..].to_vec();
        Ok(Self {
            rand,
            autn,
            server_data,
        })
    }

    pub fn encode_base64(&self) -> String {
        let mut raw = Vec::with_capacity(32 + self.server_data.len());
        raw.extend_from_slice(&self.rand);
        raw.extend_from_slice(&self.autn);
        raw.extend_from_slice(&self.server_data);
        base64_encode(&raw)
    }
}

/// Result returned by the USIM/ISIM Milenage `AUTHENTICATE` command (3GPP TS 31.102).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsimAuthResult {
    /// Successful 3G security context authentication (`0xDB` tag).
    Success {
        res: Vec<u8>,
        ck: [u8; 16],
        ik: [u8; 16],
    },
    /// SQN synchronization failure (`0xDC` tag); UE must re-REGISTER with `auts`.
    SyncFailure { auts: [u8; 14] },
}

/// Trait delegating Milenage USIM/ISIM `AUTHENTICATE` to `yasvara_rild` ICC SIM auth.
///
/// Implementors forward `encode_3gpp_sim_auth_challenge(rand, autn)` via
/// `RIL_REQUEST_SIM_AUTHENTICATION` (ISIM/USIM 3G security context `0x81`) and decode
/// the UICC response with `decode_3gpp_sim_auth_response`.
pub trait UsimAkaAuthenticator {
    fn authenticate(&mut self, rand: &[u8; 16], autn: &[u8; 16])
        -> Result<UsimAuthResult, AkaError>;
}

/// Encode `(RAND, AUTN)` into the 3GPP TS 31.102 / Android RIL `SIM_AUTHENTICATION`
/// challenge payload: `[16, RAND(16), 16, AUTN(16)]`.
pub fn encode_3gpp_sim_auth_challenge(rand: &[u8; 16], autn: &[u8; 16]) -> [u8; 34] {
    let mut buf = [0u8; 34];
    buf[0] = 16;
    buf[1..17].copy_from_slice(rand);
    buf[17] = 16;
    buf[18..34].copy_from_slice(autn);
    buf
}

/// Decode a raw UICC `AUTHENTICATE` response (3GPP TS 31.102 Section 7.1.2.1):
/// - `0xDB <L_res> <RES> <L_ck> <CK(16)> <L_ik> <IK(16)> [Kc]` -> `Success`
/// - `0xDC <L_auts=14> <AUTS(14)>` -> `SyncFailure`
pub fn decode_3gpp_sim_auth_response(raw: &[u8]) -> Result<UsimAuthResult, AkaError> {
    if raw.is_empty() {
        return Err(AkaError::InvalidUsimResponse("empty response".into()));
    }
    match raw[0] {
        0xDB => {
            if raw.len() < 2 {
                return Err(AkaError::InvalidUsimResponse("truncated 0xDB".into()));
            }
            let res_len = raw[1] as usize;
            let ck_pos = 2 + res_len;
            if raw.len() < ck_pos + 1 {
                return Err(AkaError::InvalidUsimResponse("truncated RES".into()));
            }
            let res = raw[2..ck_pos].to_vec();
            let ck_len = raw[ck_pos] as usize;
            if ck_len != 16 || raw.len() < ck_pos + 1 + 16 + 1 {
                return Err(AkaError::InvalidUsimResponse("invalid CK".into()));
            }
            let mut ck = [0u8; 16];
            ck.copy_from_slice(&raw[ck_pos + 1..ck_pos + 17]);
            let ik_pos = ck_pos + 17;
            let ik_len = raw[ik_pos] as usize;
            if ik_len != 16 || raw.len() < ik_pos + 1 + 16 {
                return Err(AkaError::InvalidUsimResponse("invalid IK".into()));
            }
            let mut ik = [0u8; 16];
            ik.copy_from_slice(&raw[ik_pos + 1..ik_pos + 17]);
            Ok(UsimAuthResult::Success { res, ck, ik })
        }
        0xDC => {
            if raw.len() < 16 || raw[1] != 14 {
                return Err(AkaError::InvalidUsimResponse("invalid 0xDC AUTS".into()));
            }
            let mut auts = [0u8; 14];
            auts.copy_from_slice(&raw[2..16]);
            Ok(UsimAuthResult::SyncFailure { auts })
        }
        tag => Err(AkaError::InvalidUsimResponse(format!(
            "unexpected USIM auth tag 0x{tag:02X}"
        ))),
    }
}

/// Constructed SIP `Authorization: Digest ...` header plus optional IPsec AKA keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestAuthorization {
    pub username: String,
    pub realm: String,
    pub nonce: String,
    pub uri: String,
    pub response: String,
    pub algorithm: DigestAlgorithm,
    pub qop: Option<String>,
    pub nc: Option<String>,
    pub cnonce: Option<String>,
    pub opaque: Option<String>,
    pub auts: Option<String>,
    /// Derived IPsec keys `(CK, IK)` when USIM authentication succeeded.
    pub aka_keys: Option<([u8; 16], [u8; 16])>,
}

impl DigestAuthorization {
    /// Build an initial (unauthenticated) IMS REGISTER `Authorization` header per 3GPP TS 24.229.
    pub fn initial_empty(username: &str, realm: &str, uri: &str) -> String {
        format!(
            "Digest username=\"{username}\", realm=\"{realm}\", nonce=\"\", uri=\"{uri}\", response=\"\""
        )
    }

    /// Solve a `WWW-Authenticate` AKA challenge by delegating `(RAND, AUTN)` to `usim`.
    pub fn solve_aka(
        challenge: &WwwAuthenticate,
        username: &str,
        method: &str,
        uri: &str,
        cnonce: &str,
        nc: u32,
        usim: &mut dyn UsimAkaAuthenticator,
    ) -> Result<Self, AkaError> {
        let aka_nonce = challenge.decode_aka_nonce()?;
        let usim_res = usim.authenticate(&aka_nonce.rand, &aka_nonce.autn)?;

        let (password_bytes, auts_b64, aka_keys) = match usim_res {
            UsimAuthResult::Success { res, ck, ik } => {
                let pwd = match challenge.algorithm {
                    DigestAlgorithm::AkaV1Md5 | DigestAlgorithm::Md5 | DigestAlgorithm::Sha256 => {
                        res
                    }
                    DigestAlgorithm::AkaV2Md5 => {
                        let mut key = Vec::with_capacity(res.len() + 32);
                        key.extend_from_slice(&res);
                        key.extend_from_slice(&ik);
                        key.extend_from_slice(&ck);
                        let mac = hmac_md5(&key, b"http-digest-akav2-password");
                        base64_encode(&mac).into_bytes()
                    }
                    DigestAlgorithm::AkaV2Sha256 => {
                        let mut key = Vec::with_capacity(res.len() + 32);
                        key.extend_from_slice(&res);
                        key.extend_from_slice(&ik);
                        key.extend_from_slice(&ck);
                        let mac = hmac_sha256(&key, b"http-digest-akav2-password");
                        base64_encode(&mac).into_bytes()
                    }
                };
                (pwd, None, Some((ck, ik)))
            }
            UsimAuthResult::SyncFailure { auts } => {
                // RFC 3310 Section 3.4: empty password, include `auts="<base64(AUTS)>"`.
                (Vec::new(), Some(base64_encode(&auts)), None)
            }
        };

        let nc_str = format!("{nc:08x}");
        let response = compute_digest_response(
            &challenge.algorithm,
            username,
            &challenge.realm,
            &password_bytes,
            method,
            uri,
            &challenge.nonce,
            challenge.qop.as_deref(),
            &nc_str,
            cnonce,
        );

        let (nc_opt, cnonce_opt) = if challenge.qop.is_some() {
            (Some(nc_str), Some(cnonce.to_string()))
        } else {
            (None, None)
        };

        Ok(Self {
            username: username.to_string(),
            realm: challenge.realm.clone(),
            nonce: challenge.nonce.clone(),
            uri: uri.to_string(),
            response,
            algorithm: challenge.algorithm.clone(),
            qop: challenge.qop.clone(),
            nc: nc_opt,
            cnonce: cnonce_opt,
            opaque: challenge.opaque.clone(),
            auts: auts_b64,
            aka_keys,
        })
    }

    /// Serialize into a SIP `Authorization` header value.
    pub fn to_header_value(&self) -> String {
        let mut s = format!(
            "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\", algorithm={}",
            self.username,
            self.realm,
            self.nonce,
            self.uri,
            self.response,
            self.algorithm.as_str()
        );
        if let Some(ref qop) = self.qop {
            s.push_str(&format!(", qop={qop}"));
        }
        if let Some(ref nc) = self.nc {
            s.push_str(&format!(", nc={nc}"));
        }
        if let Some(ref cnonce) = self.cnonce {
            s.push_str(&format!(", cnonce=\"{cnonce}\""));
        }
        if let Some(ref opaque) = self.opaque {
            s.push_str(&format!(", opaque=\"{opaque}\""));
        }
        if let Some(ref auts) = self.auts {
            s.push_str(&format!(", auts=\"{auts}\""));
        }
        s
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_digest_response(
    alg: &DigestAlgorithm,
    username: &str,
    realm: &str,
    password: &[u8],
    method: &str,
    uri: &str,
    nonce: &str,
    qop: Option<&str>,
    nc: &str,
    cnonce: &str,
) -> String {
    let mut a1 = Vec::with_capacity(username.len() + realm.len() + password.len() + 2);
    a1.extend_from_slice(username.as_bytes());
    a1.push(b':');
    a1.extend_from_slice(realm.as_bytes());
    a1.push(b':');
    a1.extend_from_slice(password);

    let a2 = format!("{method}:{uri}");

    let use_sha256 = matches!(alg, DigestAlgorithm::AkaV2Sha256 | DigestAlgorithm::Sha256);
    let ha1 = hash_hex(&a1, use_sha256);
    let ha2 = hash_hex(a2.as_bytes(), use_sha256);

    let final_in = match qop {
        Some(q) => format!("{ha1}:{nonce}:{nc}:{cnonce}:{q}:{ha2}"),
        None => format!("{ha1}:{nonce}:{ha2}"),
    };
    hash_hex(final_in.as_bytes(), use_sha256)
}

fn hash_hex(data: &[u8], use_sha256: bool) -> String {
    if use_sha256 {
        hex_lower(&sha256(data))
    } else {
        hex_lower(&md5(data))
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut buf = alloc::vec![0u8; bytes.len() * 2];
    let n = yasvara_hw::simd::hex_encode_neon(bytes, &mut buf).unwrap_or(0);
    buf.truncate(n);
    // SAFETY: `yasvara_hw::simd::hex_encode_neon` writes only ASCII lowercase hex (`0-9`, `a-f`).
    unsafe { String::from_utf8_unchecked(buf) }
}

fn parse_digest_params(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        while i < len && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b',') {
            i += 1;
        }
        if i >= len {
            break;
        }
        let k_start = i;
        while i < len && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = input[k_start..i].trim().to_string();
        if i >= len || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < len && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        let val = if i < len && bytes[i] == b'"' {
            i += 1;
            let mut v = String::new();
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    v.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    v.push(bytes[i] as char);
                    i += 1;
                }
            }
            v
        } else {
            let v_start = i;
            while i < len && bytes[i] != b',' {
                i += 1;
            }
            input[v_start..i].trim().to_string()
        };
        if !key.is_empty() {
            out.push((key, val));
        }
    }
    out
}

// ============================================================================
// Base64 (RFC 4648) via `yasvara_hw::neon_ops`
// ============================================================================

pub fn base64_encode(input: &[u8]) -> String {
    let out_len = yasvara_hw::neon_ops::base64_encoded_len(input.len())
        .unwrap_or_else(|| input.len().div_ceil(3) * 4);
    let mut buf = alloc::vec![0u8; out_len];
    let n = yasvara_hw::neon_ops::base64_encode(input, &mut buf);
    buf.truncate(n);
    // SAFETY: `yasvara_hw::neon_ops::base64_encode` writes only RFC 4648 ASCII Base64 bytes.
    unsafe { String::from_utf8_unchecked(buf) }
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, AkaError> {
    let compact: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Ok(Vec::new());
    }
    let max_out = (compact.len() / 4 + 1) * 3;
    let mut out = alloc::vec![0u8; max_out];
    let n = yasvara_hw::neon_ops::base64_decode(&compact, &mut out)
        .map_err(|()| AkaError::InvalidBase64)?;
    out.truncate(n);
    Ok(out)
}

// ============================================================================
// Pure-Rust no_std MD5 (RFC 1321) + HMAC-MD5 (RFC 2104)
// ============================================================================

pub fn md5(msg: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bit_len = (msg.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(msg.len() + 72);
    padded.extend_from_slice(msg);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for block in padded.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        k_block[..16].copy_from_slice(&md5(key));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    yasvara_hw::neon_ops::xor_blocks(&mut i_pad, &k_block);
    yasvara_hw::neon_ops::xor_blocks(&mut o_pad, &k_block);
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&i_pad);
    inner.extend_from_slice(data);
    let inner_hash = md5(&inner);

    let mut outer = Vec::with_capacity(64 + 16);
    outer.extend_from_slice(&o_pad);
    outer.extend_from_slice(&inner_hash);
    md5(&outer)
}

// ============================================================================
// SHA-256 (FIPS 180-4) via `yasvara_hw::hw_crypto` + HMAC-SHA-256 (RFC 2104)
// ============================================================================

#[inline]
pub fn sha256(msg: &[u8]) -> [u8; 32] {
    yasvara_hw::hw_crypto::sha256(msg)
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        k_block[..32].copy_from_slice(&sha256(key));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    yasvara_hw::neon_ops::xor_blocks(&mut i_pad, &k_block);
    yasvara_hw::neon_ops::xor_blocks(&mut o_pad, &k_block);
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&i_pad);
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&o_pad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockUsim {
        sync_fail: bool,
    }

    impl UsimAkaAuthenticator for MockUsim {
        fn authenticate(
            &mut self,
            _rand: &[u8; 16],
            _autn: &[u8; 16],
        ) -> Result<UsimAuthResult, AkaError> {
            if self.sync_fail {
                Ok(UsimAuthResult::SyncFailure { auts: [0x5Au8; 14] })
            } else {
                Ok(UsimAuthResult::Success {
                    res: alloc::vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
                    ck: [0xAA; 16],
                    ik: [0xBB; 16],
                })
            }
        }
    }

    #[test]
    fn rfc1321_md5_vectors() {
        assert_eq!(hex_lower(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex_lower(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex_lower(&md5(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn fips180_sha256_vectors() {
        assert_eq!(
            hex_lower(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sim_auth_3gpp_codec_roundtrip() {
        let rand = [0x12u8; 16];
        let autn = [0x34u8; 16];
        let ch = encode_3gpp_sim_auth_challenge(&rand, &autn);
        assert_eq!(ch[0], 16);
        assert_eq!(ch[17], 16);

        let mut ok_resp = Vec::new();
        ok_resp.push(0xDB);
        ok_resp.push(8);
        ok_resp.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        ok_resp.push(16);
        ok_resp.extend_from_slice(&[0xAA; 16]);
        ok_resp.push(16);
        ok_resp.extend_from_slice(&[0xBB; 16]);
        assert_eq!(
            decode_3gpp_sim_auth_response(&ok_resp).unwrap(),
            UsimAuthResult::Success {
                res: alloc::vec![1, 2, 3, 4, 5, 6, 7, 8],
                ck: [0xAA; 16],
                ik: [0xBB; 16],
            }
        );

        let mut sync_resp = Vec::new();
        sync_resp.push(0xDC);
        sync_resp.push(14);
        sync_resp.extend_from_slice(&[0x77; 14]);
        assert_eq!(
            decode_3gpp_sim_auth_response(&sync_resp).unwrap(),
            UsimAuthResult::SyncFailure { auts: [0x77; 14] }
        );
    }

    #[test]
    fn solve_akav1_md5_and_akav2_sha256_and_sync_failure() {
        let nonce = AkaNonce {
            rand: [0x01; 16],
            autn: [0x02; 16],
            server_data: alloc::vec![0x99, 0x88],
        };
        let nonce_b64 = nonce.encode_base64();

        let hdr_v1 = format!(
            "Digest realm=\"ims.mnc010.mcc510.3gppnetwork.org\", nonce=\"{nonce_b64}\", algorithm=AKAv1-MD5, qop=\"auth\", opaque=\"op123\""
        );
        let ch_v1 = WwwAuthenticate::parse(&hdr_v1).unwrap();
        let mut usim = MockUsim { sync_fail: false };
        let auth_v1 = DigestAuthorization::solve_aka(
            &ch_v1,
            "510101234567890@ims.mnc010.mcc510.3gppnetwork.org",
            "REGISTER",
            "sip:ims.mnc010.mcc510.3gppnetwork.org",
            "cnonce123",
            1,
            &mut usim,
        )
        .unwrap();
        assert_eq!(auth_v1.response.len(), 32);
        assert!(auth_v1.aka_keys.is_some());
        assert!(auth_v1.auts.is_none());
        let val = auth_v1.to_header_value();
        assert!(val.contains("algorithm=AKAv1-MD5"));
        assert!(val.contains("opaque=\"op123\""));

        let hdr_v2 = format!(
            "Digest realm=\"ims.mnc010.mcc510.3gppnetwork.org\", nonce=\"{nonce_b64}\", algorithm=AKAv2-SHA-256, qop=\"auth\""
        );
        let ch_v2 = WwwAuthenticate::parse(&hdr_v2).unwrap();
        let auth_v2 = DigestAuthorization::solve_aka(
            &ch_v2,
            "510101234567890@ims.mnc010.mcc510.3gppnetwork.org",
            "REGISTER",
            "sip:ims.mnc010.mcc510.3gppnetwork.org",
            "cnonce456",
            1,
            &mut usim,
        )
        .unwrap();
        assert_eq!(auth_v2.response.len(), 64);
        assert!(auth_v2.to_header_value().contains("algorithm=AKAv2-SHA-256"));

        let mut usim_sync = MockUsim { sync_fail: true };
        let auth_sync = DigestAuthorization::solve_aka(
            &ch_v1,
            "510101234567890@ims.mnc010.mcc510.3gppnetwork.org",
            "REGISTER",
            "sip:ims.mnc010.mcc510.3gppnetwork.org",
            "cnonce789",
            1,
            &mut usim_sync,
        )
        .unwrap();
        assert!(auth_sync.auts.is_some());
        assert!(auth_sync.aka_keys.is_none());
        assert!(auth_sync.to_header_value().contains("auts=\""));
    }
}
