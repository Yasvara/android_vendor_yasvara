// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` Rust core for Yasvara HW-DSP (SM8735 / Hexagon ADSP).
//!
//! Exposes a zero-allocation C ABI consumed by `libhwdapaidl_yasvara` to drive
//! the Hexagon ADSP DAP module directly through Qualcomm GEF (`libqtigefar.so`).

#![cfg_attr(not(test), no_std)]

pub mod onyx_tuning;
pub mod packet;
pub mod qdsp;
pub mod state;

use core::fmt::{self, Write};
use core::slice;

use packet::{live_to_cache_in_place, pack_single_ar_param, BatchPacketBuilder};
use qdsp::{PARAM_ID_MODULE_ENABLE, TAG_MODULE_DAP};
use state::{HwDspState, Route};

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// Opaque C-facing engine state handle (fixed-size, stack/member-embeddable).
#[repr(C)]
pub struct YasvaraHwDsp {
    inner: HwDspState,
}

const _: () = assert!(core::mem::size_of::<YasvaraHwDsp>() <= 4096);
const _: () = assert!(core::mem::align_of::<YasvaraHwDsp>() <= 8);

/// Magic header for binary raw QDSP passthrough (`"YDSP"` little-endian).
pub const YDSP_BINARY_MAGIC: u32 = 0x5053_4459;

/// Initializes a `YasvaraHwDsp` state struct in place.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hwdsp_init(ctx: *mut YasvaraHwDsp) {
    if ctx.is_null() {
        return;
    }
    (*ctx).inner = HwDspState::new();
}

/// Sets the active audio output route (0=speaker_landscape, 1=speaker_portrait,
/// 2=headphone, 3=bluetooth, 4=usb). Returns 1 if route changed, 0 otherwise.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hwdsp_set_route(ctx: *mut YasvaraHwDsp, route_id: u32) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    let next = Route::from_u32(route_id);
    if (*ctx).inner.route != next {
        (*ctx).inner.route = next;
        (*ctx).inner.revision = (*ctx).inner.revision.wrapping_add(1);
        1
    } else {
        0
    }
}

/// Sets master HW-DSP enable state. Returns 1 if changed, 0 otherwise.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hwdsp_set_enabled(ctx: *mut YasvaraHwDsp, enabled: bool) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    if (*ctx).inner.enabled != enabled {
        (*ctx).inner.enabled = enabled;
        (*ctx).inner.revision = (*ctx).inner.revision.wrapping_add(1);
        1
    } else {
        0
    }
}

/// Returns current master enable state.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hwdsp_is_enabled(ctx: *const YasvaraHwDsp) -> bool {
    if ctx.is_null() {
        return false;
    }
    (*ctx).inner.enabled
}

/// Sets system volume in Q4 dB (`vol_q4`, clamped to `-1536..=0`).
/// Returns 1 if changed, 0 otherwise.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hwdsp_set_volume_q4(ctx: *mut YasvaraHwDsp, vol_q4: i32) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    let clamped = vol_q4.clamp(-1536, 0);
    if (*ctx).inner.volume_q4 != clamped {
        (*ctx).inner.volume_q4 = clamped;
        1
    } else {
        0
    }
}

/// Builds a 36-byte live batch packet updating only `VOL` (`0x1072A`) for zero-overhead volume ramps.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hwdsp_build_volume_pkt(
    vol_q4: i32,
    out: *mut u8,
    out_cap: usize,
) -> usize {
    if out.is_null() || out_cap < 40 {
        return 0;
    }
    let buf = slice::from_raw_parts_mut(out, out_cap);
    let mut b = BatchPacketBuilder::new(buf);
    b.push_scalar(qdsp::param::VOL, vol_q4.clamp(-1536, 0));
    b.finish()
}

/// Applies either a UTF-8 KV configuration string (`enable=1;beb=112;...`) or a
/// binary `YDSP` raw QDSP override packet (`[magic:u32, param_id:u32, count:u32, vals:i32[]]`).
/// Returns number of applied parameters, or negative on error.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hwdsp_apply_payload(
    ctx: *mut YasvaraHwDsp,
    data: *const u8,
    len: usize,
) -> i32 {
    if ctx.is_null() || data.is_null() || len == 0 {
        return -1;
    }
    let bytes = slice::from_raw_parts(data, len);

    // 1. Check binary YDSP raw QDSP packet: [magic=YDSP, param_id, count, vals...]
    if bytes.len() >= 16 {
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic == YDSP_BINARY_MAGIC {
            let param_id = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            let count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            if count == 0 || count > state::MAX_RAW_VALS || bytes.len() < 12 + count * 4 {
                return -2;
            }
            let mut vals = [0i32; state::MAX_RAW_VALS];
            for i in 0..count {
                let o = 12 + i * 4;
                vals[i] = i32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
            }
            return if (*ctx).inner.set_raw_override(param_id, &vals[..count]) {
                1
            } else {
                -3
            };
        }
    }

    // 2. Otherwise parse as UTF-8 Nada-style KV string (strip trailing NULs).
    let mut trimmed = bytes;
    while trimmed.last() == Some(&0) {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    match core::str::from_utf8(trimmed) {
        Ok(s) => (*ctx).inner.apply_kv_str(s),
        Err(_) => -4,
    }
}

/// Builds the 24-byte SPF/AR `PARAM_ID_MODULE_ENABLE` packet (`0x08001026`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_hwdsp_build_enable_pkt(
    enabled: bool,
    out: *mut u8,
    out_cap: usize,
) -> usize {
    if out.is_null() || out_cap < 24 {
        return 0;
    }
    let buf = slice::from_raw_parts_mut(out, out_cap);
    let payload = (enabled as u32).to_le_bytes();
    pack_single_ar_param(buf, TAG_MODULE_DAP, PARAM_ID_MODULE_ENABLE, &payload)
}

/// Builds the complete live SPF/AR batch commit packet for the active route.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hwdsp_build_commit_pkt(
    ctx: *const YasvaraHwDsp,
    out: *mut u8,
    out_cap: usize,
) -> usize {
    if ctx.is_null() || out.is_null() || out_cap == 0 {
        return 0;
    }
    let buf = slice::from_raw_parts_mut(out, out_cap);
    (*ctx).inner.build_commit_packet(buf)
}

/// Converts a finalized live batch packet in `buf` into a `gef_store_ar_cacheparam`
/// packet in-place. Returns the new total byte length, or 0 on error.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hwdsp_live_to_cache_pkt(
    buf: *mut u8,
    buf_cap: usize,
    live_len: usize,
) -> usize {
    if buf.is_null() || buf_cap == 0 {
        return 0;
    }
    let slice = slice::from_raw_parts_mut(buf, buf_cap);
    live_to_cache_in_place(slice, live_len)
}

struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Write for BufWriter<'a> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
        Ok(())
    }
}

/// Formats a compact UTF-8 state dump (`enable=1;route=speaker_landscape;...`) into `out`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_hwdsp_dump_state(
    ctx: *const YasvaraHwDsp,
    out: *mut u8,
    out_cap: usize,
) -> usize {
    if ctx.is_null() || out.is_null() || out_cap == 0 {
        return 0;
    }
    let s = &(*ctx).inner;
    let p = s.active_profile();
    let buf = slice::from_raw_parts_mut(out, out_cap);
    let mut w = BufWriter { buf, pos: 0 };
    let _ = write!(
        w,
        "enable={};route={};preset={};rev={};vol={};aoon={};aron={};bmde={};beon={};beb={};bef={};vbm={};svm={};hvm={};deon={};dea={};dvle={};dvla={};geq_en={};preg={};pstg={}",
        s.enabled as u8,
        s.route.name(),
        p.preset.name(),
        s.revision,
        s.volume_q4,
        p.aob_enable,
        p.reg_enable,
        p.mbdrc_enable,
        p.be_enable,
        p.be_boost,
        p.be_cutoff,
        p.vb_mode,
        p.spk_virt_mode,
        p.hp_virt_mode,
        p.de_enable,
        p.de_amount,
        p.dvle_enable,
        p.dvle_amount,
        p.geq_enable,
        p.pregain,
        p.postgain,
    );
    w.pos
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qdsp::{AR_BUF_CAP, MODULE_ID_DAP};

    #[test]
    fn enable_packet_matches_gef_wire_format() {
        let mut buf = [0u8; 64];
        let n = unsafe { yasvara_hwdsp_build_enable_pkt(true, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(n, 24);
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 20);
        assert_eq!(u32::from_le_bytes(buf[4..8].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            TAG_MODULE_DAP
        );
        assert_eq!(u32::from_le_bytes(buf[12..16].try_into().unwrap()), 8);
        assert_eq!(
            u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            PARAM_ID_MODULE_ENABLE
        );
        assert_eq!(u32::from_le_bytes(buf[20..24].try_into().unwrap()), 1);
    }

    #[test]
    fn speaker_landscape_commit_and_cache_packet_valid() {
        let mut ctx = YasvaraHwDsp {
            inner: HwDspState::new(),
        };
        let mut buf = [0u8; AR_BUF_CAP];
        let live_len =
            unsafe { yasvara_hwdsp_build_commit_pkt(&ctx, buf.as_mut_ptr(), buf.len()) };
        assert!(live_len > 600 && live_len < AR_BUF_CAP - 4);
        let hdr0 = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
        let tag = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        let param_len = u32::from_le_bytes(buf[12..16].try_into().unwrap()) as usize;
        assert_eq!(hdr0 + 4, live_len);
        assert_eq!(tag, TAG_MODULE_DAP);
        assert_eq!(param_len + 16, live_len);
        // Verify first entry module ID = MODULE_ID_DAP
        let first_mod = u32::from_le_bytes(buf[20..24].try_into().unwrap());
        assert_eq!(first_mod, MODULE_ID_DAP);

        // Convert to cache packet in-place
        let cache_len =
            unsafe { yasvara_hwdsp_live_to_cache_pkt(buf.as_mut_ptr(), buf.len(), live_len) };
        assert_eq!(cache_len, live_len + 4);
        assert_eq!(
            u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize,
            param_len + 16
        );
        assert_eq!(u32::from_le_bytes(buf[12..16].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(buf[16..20].try_into().unwrap()) as usize,
            param_len
        );
        assert_eq!(u32::from_le_bytes(buf[20..24].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(buf[24..28].try_into().unwrap()),
            MODULE_ID_DAP
        );

        // Switch route to headphone and verify smaller packet (MBDRC/AOBS disabled by default)
        assert_eq!(unsafe { yasvara_hwdsp_set_route(&mut ctx, 2) }, 1);
        let hp_len =
            unsafe { yasvara_hwdsp_build_commit_pkt(&ctx, buf.as_mut_ptr(), buf.len()) };
        assert!(hp_len > 200 && hp_len < live_len);
    }

    #[test]
    fn kv_parser_and_binary_raw_override() {
        let mut ctx = YasvaraHwDsp {
            inner: HwDspState::new(),
        };
        let kv = b"route=headphone;beon=1;beb=128;deon=1;dea=8;dvle=1;dvla=6;geq=16,32,0,-16;raw=0x10728:-16";
        let applied = unsafe { yasvara_hwdsp_apply_payload(&mut ctx, kv.as_ptr(), kv.len()) };
        assert_eq!(applied, 9);
        assert_eq!(ctx.inner.route, Route::Headphone);
        let p = ctx.inner.active_profile();
        assert_eq!(p.be_enable, 1);
        assert_eq!(p.be_boost, 128);
        assert_eq!(p.de_enable, 1);
        assert_eq!(p.de_amount, 8);
        assert_eq!(p.dvle_enable, 1);
        assert_eq!(p.dvle_amount, 6);
        assert_eq!(p.geq_enable, 1);
        assert_eq!(p.geq_gains[0], 16);
        assert_eq!(p.geq_gains[1], 32);
        assert_eq!(p.geq_gains[3], -16);

        // Binary YDSP packet
        let mut pkt = [0u8; 20];
        pkt[0..4].copy_from_slice(&YDSP_BINARY_MAGIC.to_le_bytes());
        pkt[4..8].copy_from_slice(&qdsp::param::PSTG.to_le_bytes());
        pkt[8..12].copy_from_slice(&2u32.to_le_bytes());
        pkt[12..16].copy_from_slice(&16i32.to_le_bytes());
        pkt[16..20].copy_from_slice(&32i32.to_le_bytes());
        let rc = unsafe { yasvara_hwdsp_apply_payload(&mut ctx, pkt.as_ptr(), pkt.len()) };
        assert_eq!(rc, 1);

        // Dump state
        let mut dump = [0u8; 512];
        let dlen = unsafe { yasvara_hwdsp_dump_state(&ctx, dump.as_mut_ptr(), dump.len()) };
        let s = core::str::from_utf8(&dump[..dlen]).unwrap();
        assert!(s.contains("route=headphone"));
        assert!(s.contains("beb=128"));
        assert!(s.contains("geq_en=1"));
        assert!(s.contains("preset=custom"));
    }

    #[test]
    fn volume_packet_is_36_bytes_single_param() {
        let mut buf = [0u8; 64];
        let n = unsafe { yasvara_hwdsp_build_volume_pkt(-96, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(n, 36);
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 32);
        assert_eq!(u32::from_le_bytes(buf[8..12].try_into().unwrap()), TAG_MODULE_DAP);
        assert_eq!(u32::from_le_bytes(buf[12..16].try_into().unwrap()), 20);
        assert_eq!(u32::from_le_bytes(buf[20..24].try_into().unwrap()), MODULE_ID_DAP);
        assert_eq!(u32::from_le_bytes(buf[24..28].try_into().unwrap()), qdsp::param::VOL);
        assert_eq!(u16::from_le_bytes(buf[28..30].try_into().unwrap()), 4);
        assert_eq!(i32::from_le_bytes(buf[32..36].try_into().unwrap()), -96);
    }

    #[test]
    fn enable_packet_live_to_cache_is_28_bytes() {
        let mut buf = [0u8; 64];
        let live_n = unsafe { yasvara_hwdsp_build_enable_pkt(true, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(live_n, 24);
        let cache_n = unsafe { yasvara_hwdsp_live_to_cache_pkt(buf.as_mut_ptr(), buf.len(), live_n) };
        assert_eq!(cache_n, 28);
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 24);
        assert_eq!(u32::from_le_bytes(buf[8..12].try_into().unwrap()), TAG_MODULE_DAP);
        assert_eq!(u32::from_le_bytes(buf[12..16].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(buf[16..20].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(buf[20..24].try_into().unwrap()), PARAM_ID_MODULE_ENABLE);
        assert_eq!(u32::from_le_bytes(buf[24..28].try_into().unwrap()), 1);
    }

    #[test]
    fn presets_coop_flat_voice_cinema_work() {
        let mut ctx = YasvaraHwDsp {
            inner: HwDspState::new(),
        };
        let kv = b"preset=coop";
        assert_eq!(unsafe { yasvara_hwdsp_apply_payload(&mut ctx, kv.as_ptr(), kv.len()) }, 1);
        let p = ctx.inner.active_profile();
        assert_eq!(p.preset, state::Preset::Coop);
        assert_eq!(p.aob_enable, 1);
        assert_eq!(p.reg_enable, 1);
        assert_eq!(p.mbdrc_enable, 1);
        assert_eq!(p.be_enable, 0);
        assert_eq!(p.vb_mode, 0);
        assert_eq!(p.spk_virt_mode, 0);
        assert_eq!(p.geq_enable, 0);

        let flat = b"preset=flat";
        assert_eq!(unsafe { yasvara_hwdsp_apply_payload(&mut ctx, flat.as_ptr(), flat.len()) }, 1);
        let p = ctx.inner.active_profile();
        assert_eq!(p.aob_enable, 0);
        assert_eq!(p.reg_enable, 0);
        assert_eq!(p.mbdrc_enable, 0);

        let full = b"preset=full";
        assert_eq!(unsafe { yasvara_hwdsp_apply_payload(&mut ctx, full.as_ptr(), full.len()) }, 1);
        let p = ctx.inner.active_profile();
        assert_eq!(p.preset, state::Preset::Full);
        assert_eq!(p.aob_enable, 1);
        assert_eq!(p.be_enable, 1);
    }

    #[test]
    fn commit_packet_wire_layouts_match_adsp_contract() {
        let mut ctx = YasvaraHwDsp {
            inner: HwDspState::new(),
        };
        let mut buf = [0u8; AR_BUF_CAP];
        let n = unsafe { yasvara_hwdsp_build_commit_pkt(&ctx, buf.as_mut_ptr(), buf.len()) };
        assert!(n > 20 && n < AR_BUF_CAP);

        // Walk all TLV entries starting at offset 20:
        // [module_id: u32][param_id: u32][size: u16][reserved: u16][payload: size bytes]
        let mut off = 20usize;
        let mut found_dom = false;
        let mut found_aobs = false;
        let mut found_arsa = false;
        let mut found_arbs = false;
        let mut found_ceon = false;
        while off + 12 <= n {
            let mod_id = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            let pid = u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap());
            let sz = u16::from_le_bytes(buf[off + 8..off + 10].try_into().unwrap()) as usize;
            assert_eq!(mod_id, MODULE_ID_DAP);
            let pay = &buf[off + 12..off + 12 + sz];
            let i32_at = |idx: usize| -> i32 {
                i32::from_le_bytes(pay[idx * 4..idx * 4 + 4].try_into().unwrap())
            };
            match pid {
                qdsp::param::DOM => {
                    assert_eq!(sz, 26 * 4);
                    assert_eq!(i32_at(0), 10); // Speaker with virtualizer mode 2 -> 10
                    assert_eq!(i32_at(1), 2);  // 2 output channels
                    assert_eq!(i32_at(2), 16384);
                    found_dom = true;
                }
                qdsp::param::AOBS => {
                    assert_eq!(sz, 62 * 4);
                    assert_eq!(i32_at(0), 20); // nb_bands
                    assert_eq!(i32_at(1), 2);  // ch=2 right after nb_bands
                    assert_eq!(i32_at(2), 47); // first band freq
                    found_aobs = true;
                }
                qdsp::param::ARSA => {
                    assert_eq!(sz, 3 * 4);
                    assert_eq!(i32_at(0), 2);   // ch=2
                    assert_eq!(i32_at(1), 240); // stress_l
                    assert_eq!(i32_at(2), 240); // stress_r
                    found_arsa = true;
                }
                qdsp::param::ARBS => {
                    assert_eq!(sz, 81 * 4);
                    assert_eq!(i32_at(0), 20); // nb_bands directly (no leading mode word)
                    assert_eq!(i32_at(1), 47); // first band freq
                    found_arbs = true;
                }
                qdsp::param::VBHG => {
                    assert_eq!(sz, 3 * 4); // 3 subgains, not 4 harmgains
                    assert_eq!(i32_at(0), -32);
                }
                qdsp::param::VBHM => {
                    assert_eq!(sz, 4 * 4); // 4 harmgains
                    assert_eq!(i32_at(0), -160);
                }
                qdsp::param::AVSB => {
                    assert_eq!(sz, 4);
                    assert_eq!(i32_at(0), 16);
                }
                qdsp::param::CEON => {
                    assert_eq!(sz, 4);
                    assert_eq!(i32_at(0), 0); // disabled because CEQT is not emitted
                    found_ceon = true;
                }
                _ => {}
            }
            off += 12 + sz;
        }
        assert_eq!(off, n);
        assert!(found_dom && found_aobs && found_arsa && found_arbs && found_ceon);
        let _ = &mut ctx;
    }
}
