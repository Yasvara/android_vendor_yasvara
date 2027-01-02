// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! FastRPC scalar encoding/decoding, C ABI argument PODs, and domain URI parsing.

use core::ffi::c_void;

pub type RemoteHandle = u32;
pub type RemoteHandle64 = u64;

pub const INVALID_HANDLE32: RemoteHandle = u32::MAX;
pub const INVALID_HANDLE64: RemoteHandle64 = u64::MAX;

/// FastRPC hardware domain IDs (`ADSP=0`, `MDSP=1`, `SDSP=2`, `CDSP=3`, `CDSP1=4`).
pub const ADSP_DOMAIN_ID: i32 = 0;
pub const MDSP_DOMAIN_ID: i32 = 1;
pub const SDSP_DOMAIN_ID: i32 = 2;
pub const CDSP_DOMAIN_ID: i32 = 3;
pub const CDSP1_DOMAIN_ID: i32 = 4;

pub const NUM_DOMAINS: usize = 4;
pub const NUM_SESSIONS: usize = 4;
pub const NUM_DOMAINS_EXTEND: usize = 16;
pub const DOMAIN_ID_MASK: i32 = 3;
pub const INVALID_DOMAIN_ID: i32 = -1;

/// Well-known DSP static handles.
pub const REMOTECTL_HANDLE: RemoteHandle = 0;
pub const ADSP_CURRENT_PROCESS_HANDLE: RemoteHandle = 1;
pub const ADSP_LISTENER_HANDLE: RemoteHandle = 3;
pub const ADSP_DEFAULT_LISTENER_HANDLE: RemoteHandle = 4;
pub const CONST_HANDLE_THRESHOLD: u64 = 0xFF;

/// Internal transport URI prefix (`ITRANSPORT_PREFIX` from `remote.h`).
pub const ITRANSPORT_PREFIX: &[u8] = b"'\":;./\\";

/// `remote_buf` (`16` bytes on LP64).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct RemoteBuf {
    pub pv: *mut c_void,
    pub len: usize,
}

/// `remote_dma_handle` (`8` bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct RemoteDmaHandle {
    pub fd: i32,
    pub offset: u32,
}

/// `remote_arg` union (`16` bytes on LP64).
#[repr(C)]
#[derive(Copy, Clone)]
pub union RemoteArg {
    pub buf: RemoteBuf,
    pub h: RemoteHandle,
    pub h64: RemoteHandle64,
    pub dma: RemoteDmaHandle,
}

const _: [(); 16] = [(); core::mem::size_of::<RemoteBuf>()];
const _: [(); 8] = [(); core::mem::size_of::<RemoteDmaHandle>()];
const _: [(); 16] = [(); core::mem::size_of::<RemoteArg>()];

/// Pack a FastRPC 32-bit scalar word (`REMOTE_SCALARS_MAKEX`).
///
/// Bit layout:
/// - `[31:29]` (3 bits): method attribute (`attr`)
/// - `[28:24]` (5 bits): method index (`method`, `0..=31`; `31` = extended method ID in `inbuf[0]`)
/// - `[23:16]` (8 bits): number of input buffers (`in_bufs`)
/// - `[15:8]`  (8 bits): number of output buffers (`out_bufs`)
/// - `[7:4]`   (4 bits): number of input DMA/object handles (`in_handles`)
/// - `[3:0]`   (4 bits): number of output handles (`out_handles`)
#[inline]
pub const fn remote_scalars_makex(
    attr: u32,
    method: u32,
    in_bufs: u32,
    out_bufs: u32,
    in_handles: u32,
    out_handles: u32,
) -> u32 {
    ((attr & 0x7) << 29)
        | ((method & 0x1F) << 24)
        | ((in_bufs & 0xFF) << 16)
        | ((out_bufs & 0xFF) << 8)
        | ((in_handles & 0x0F) << 4)
        | (out_handles & 0x0F)
}

/// Pack a standard FastRPC scalar word with `attr = 0` and zero handles (`REMOTE_SCALARS_MAKE`).
#[inline]
pub const fn remote_scalars_make(method: u32, in_bufs: u32, out_bufs: u32) -> u32 {
    remote_scalars_makex(0, method, in_bufs, out_bufs, 0, 0)
}

#[inline]
pub const fn remote_scalars_method_attr(sc: u32) -> u32 {
    (sc >> 29) & 0x7
}

#[inline]
pub const fn remote_scalars_method(sc: u32) -> u32 {
    (sc >> 24) & 0x1F
}

#[inline]
pub const fn remote_scalars_inbufs(sc: u32) -> usize {
    ((sc >> 16) & 0xFF) as usize
}

#[inline]
pub const fn remote_scalars_outbufs(sc: u32) -> usize {
    ((sc >> 8) & 0xFF) as usize
}

#[inline]
pub const fn remote_scalars_inhandles(sc: u32) -> usize {
    ((sc >> 4) & 0x0F) as usize
}

#[inline]
pub const fn remote_scalars_outhandles(sc: u32) -> usize {
    (sc & 0x0F) as usize
}

/// Total `remote_arg` elements described by `sc`.
#[inline]
pub const fn remote_scalars_length(sc: u32) -> usize {
    remote_scalars_inbufs(sc)
        + remote_scalars_outbufs(sc)
        + remote_scalars_inhandles(sc)
        + remote_scalars_outhandles(sc)
}

/// Find a needle subsequence in `haystack`.
#[inline]
pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0usize;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Parse standalone domain name (`"adsp"`, `"mdsp"`, `"sdsp"`, `"cdsp"`, `"cdsp1"`).
pub fn parse_standalone_domain(name: &[u8]) -> Option<i32> {
    if name == b"adsp" {
        Some(ADSP_DOMAIN_ID)
    } else if name == b"mdsp" {
        Some(MDSP_DOMAIN_ID)
    } else if name == b"sdsp" {
        Some(SDSP_DOMAIN_ID)
    } else if name == b"cdsp1" {
        Some(CDSP1_DOMAIN_ID)
    } else if name == b"cdsp" {
        Some(CDSP_DOMAIN_ID)
    } else {
        None
    }
}

/// Parse an effective domain ID (`0..15`) from a FastRPC URI containing `&_dom=...`
/// and optional `&_session=N` (`0..3`).
///
/// Mirrors Qualcomm `fastrpc_common.h::get_domain_from_name(..., DOMAIN_NAME_IN_URI)`
/// verified against `libadsp_default_listener.so` disassembly (`0x543c`).
pub fn parse_domain_from_uri(uri: &[u8]) -> Option<i32> {
    let base_dom = if find_subslice(uri, b"&_dom=adsp").is_some() {
        ADSP_DOMAIN_ID
    } else if find_subslice(uri, b"&_dom=mdsp").is_some() {
        MDSP_DOMAIN_ID
    } else if find_subslice(uri, b"&_dom=sdsp").is_some() {
        SDSP_DOMAIN_ID
    } else if find_subslice(uri, b"&_dom=cdsp1").is_some() {
        CDSP1_DOMAIN_ID
    } else if find_subslice(uri, b"&_dom=cdsp").is_some() {
        CDSP_DOMAIN_ID
    } else {
        return None;
    };

    let mut effective = base_dom;
    if let Some(pos) = find_subslice(uri, b"&_session=") {
        let rest = &uri[pos + b"&_session=".len()..];
        let mut sess: i32 = 0;
        let mut digits = 0usize;
        for &b in rest {
            if b.is_ascii_digit() {
                sess = sess.saturating_mul(10).saturating_add((b - b'0') as i32);
                digits += 1;
            } else {
                break;
            }
        }
        if digits == 0 || sess < 0 || sess >= NUM_SESSIONS as i32 {
            return None;
        }
        effective = base_dom + (sess << 2);
        if effective < 0 || effective >= NUM_DOMAINS_EXTEND as i32 {
            return None;
        }
    }
    Some(effective)
}

/// Return the canonical URI suffix (`&_dom=...`) for a domain ID.
#[inline]
pub const fn domain_uri_suffix(domain_id: i32) -> Option<&'static [u8]> {
    match domain_id {
        ADSP_DOMAIN_ID => Some(b"&_dom=adsp"),
        MDSP_DOMAIN_ID => Some(b"&_dom=mdsp"),
        SDSP_DOMAIN_ID => Some(b"&_dom=sdsp"),
        CDSP_DOMAIN_ID => Some(b"&_dom=cdsp"),
        CDSP1_DOMAIN_ID => Some(b"&_dom=cdsp1"),
        _ => None,
    }
}

/// Return the secure device node basename (without `/dev/`) for `domain_id`.
#[inline]
pub const fn secure_device_basename(domain_id: i32) -> &'static [u8] {
    match domain_id & DOMAIN_ID_MASK {
        ADSP_DOMAIN_ID => b"fastrpc-adsp-secure\0",
        MDSP_DOMAIN_ID => b"fastrpc-mdsp-secure\0",
        SDSP_DOMAIN_ID => b"fastrpc-sdsp-secure\0",
        CDSP_DOMAIN_ID => b"fastrpc-cdsp-secure\0",
        _ => b"fastrpc-adsp-secure\0",
    }
}

/// Return the ordered list of `/dev/fastrpc-*` candidate paths for a domain.
///
/// Matches SM8735 Onyx `/dev` layout (`/dev/fastrpc-adsp-secure`,
/// `/dev/fastrpc-cdsp`, `/dev/fastrpc-cdsp-secure`) and legacy fallbacks.
#[inline]
pub const fn device_node_candidates(domain_id: i32) -> [&'static [u8]; 3] {
    match domain_id & DOMAIN_ID_MASK {
        ADSP_DOMAIN_ID => [
            b"/dev/fastrpc-adsp-secure\0",
            b"/dev/fastrpc-adsp\0",
            b"/dev/adsprpc-smd\0",
        ],
        MDSP_DOMAIN_ID => [
            b"/dev/fastrpc-mdsp-secure\0",
            b"/dev/fastrpc-mdsp\0",
            b"/dev/fastrpc-adsp-secure\0",
        ],
        SDSP_DOMAIN_ID => [
            b"/dev/fastrpc-sdsp-secure\0",
            b"/dev/fastrpc-sdsp\0",
            b"/dev/fastrpc-adsp-secure\0",
        ],
        CDSP_DOMAIN_ID => [
            b"/dev/fastrpc-cdsp\0",
            b"/dev/fastrpc-cdsp-secure\0",
            b"/dev/fastrpc-adsp-secure\0",
        ],
        _ => [
            b"/dev/fastrpc-adsp-secure\0",
            b"/dev/fastrpc-adsp\0",
            b"/dev/adsprpc-smd\0",
        ],
    }
}

/// Return the domain-specific DSP firmware directory (with trailing slash).
#[inline]
pub const fn domain_dsp_subdir(domain_id: i32) -> &'static [u8] {
    match domain_id & DOMAIN_ID_MASK {
        ADSP_DOMAIN_ID => b"/vendor/dsp/adsp/",
        MDSP_DOMAIN_ID => b"/vendor/dsp/mdsp/",
        SDSP_DOMAIN_ID => b"/vendor/dsp/sdsp/",
        CDSP_DOMAIN_ID => b"/vendor/dsp/cdsp/",
        _ => b"/vendor/dsp/adsp/",
    }
}

/// Return true if `domain` is a valid extended domain index (`0..16`).
#[inline]
pub const fn is_valid_effective_domain(domain: i32) -> bool {
    domain >= 0 && (domain as usize) < NUM_DOMAINS_EXTEND
}
