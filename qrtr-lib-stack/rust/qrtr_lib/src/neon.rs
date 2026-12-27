// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! ARM64 NEON128 hot-path primitives for `libqrtr` with parity-tested scalar fallbacks:
//! - Control packet pack (`vld1q_u32` / `vst1q_u8`) & server decode (`vextq_u32` + `vst1q_u32`)
//! - 64 B/iter NEON128 bulk copy for `qmi_{encode,decode}_basic_elem`
//! - Bounded 16 B/iter NEON128 `vceqzq_u8` NUL string scan
//! - Page-safe 4-way unrolled NEON128 `find_ei` TLV descriptor lookup

use core::ptr;

use crate::abi::{unpack_instance_version, QmiElemInfo, QrtrPacket, QMI_EOTI, QRTR_CTRL_PKT_SIZE};

// ============================================================================
// 1. QRTR Control Packet Pack (20 B)
// ============================================================================

#[inline]
pub fn pack_ctrl_pkt_scalar(
    cmd: u32,
    service: u32,
    inst_ver: u32,
    node: u32,
    port: u32,
) -> [u8; QRTR_CTRL_PKT_SIZE] {
    let mut out = [0u8; QRTR_CTRL_PKT_SIZE];
    out[0..4].copy_from_slice(&cmd.to_le_bytes());
    out[4..8].copy_from_slice(&service.to_le_bytes());
    out[8..12].copy_from_slice(&inst_ver.to_le_bytes());
    out[12..16].copy_from_slice(&node.to_le_bytes());
    out[16..20].copy_from_slice(&port.to_le_bytes());
    out
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn pack_ctrl_pkt_aarch64(
    cmd: u32,
    service: u32,
    inst_ver: u32,
    node: u32,
    port: u32,
) -> [u8; QRTR_CTRL_PKT_SIZE] {
    use core::arch::aarch64::{vld1q_u32, vreinterpretq_u8_u32, vst1q_u8};

    let mut out = [0u8; QRTR_CTRL_PKT_SIZE];
    let body_words = [service, inst_ver, node, port];
    let body_vec = vld1q_u32(body_words.as_ptr());
    ptr::copy_nonoverlapping(cmd.to_le_bytes().as_ptr(), out.as_mut_ptr(), 4);
    vst1q_u8(out.as_mut_ptr().add(4), vreinterpretq_u8_u32(body_vec));
    out
}

#[inline]
pub fn pack_ctrl_pkt(
    cmd: u32,
    service: u32,
    inst_ver: u32,
    node: u32,
    port: u32,
) -> [u8; QRTR_CTRL_PKT_SIZE] {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON (ASIMD) is baseline on AArch64; stack arrays are in-bounds.
        unsafe { pack_ctrl_pkt_aarch64(cmd, service, inst_ver, node, port) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        pack_ctrl_pkt_scalar(cmd, service, inst_ver, node, port)
    }
}

// ============================================================================
// 2. QRTR NEW_SERVER / DEL_SERVER Decode
// ============================================================================

/// Scalar decode of `[service, inst_ver, node, port]` at `buf + 4..buf + 20`
/// into `dest.{node, port, service, instance, version}`.
#[inline]
pub unsafe fn decode_server_ctrl_scalar(buf: *const u8, dest: &mut QrtrPacket) {
    let service = u32::from_le_bytes(*(buf.add(4) as *const [u8; 4]));
    let inst_ver = u32::from_le_bytes(*(buf.add(8) as *const [u8; 4]));
    let node = u32::from_le_bytes(*(buf.add(12) as *const [u8; 4]));
    let port = u32::from_le_bytes(*(buf.add(16) as *const [u8; 4]));
    let (instance, version) = unpack_instance_version(inst_ver);
    dest.node = node;
    dest.port = port;
    dest.service = service;
    dest.instance = instance;
    dest.version = version;
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn decode_server_ctrl_aarch64(buf: *const u8, dest: &mut QrtrPacket) {
    use core::arch::aarch64::{
        vextq_u32, vgetq_lane_u32, vld1q_u8, vreinterpretq_u32_u8, vreinterpretq_u8_u32,
        vsetq_lane_u32, vst1q_u8,
    };

    // Load [service, inst_ver, node, port] unaligned-safe as single 128-bit vector.
    let v = vreinterpretq_u32_u8(vld1q_u8(buf.add(4)));
    let inst_ver = vgetq_lane_u32::<1>(v);
    let (instance, version) = unpack_instance_version(inst_ver);

    // Rotate left by 2 lanes -> [node, port, service, inst_ver], then patch lane 3 = instance.
    let rotated = vextq_u32::<2>(v, v);
    let packed = vsetq_lane_u32::<3>(instance, rotated);

    // Store [node, port, service, instance] into dest+0x04..dest+0x14 in 1 instruction.
    let dst_ptr = ptr::addr_of_mut!(dest.node) as *mut u8;
    vst1q_u8(dst_ptr, vreinterpretq_u8_u32(packed));
    dest.version = version;
}

#[inline]
pub unsafe fn decode_server_ctrl(buf: *const u8, dest: &mut QrtrPacket) {
    #[cfg(target_arch = "aarch64")]
    {
        decode_server_ctrl_aarch64(buf, dest);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        decode_server_ctrl_scalar(buf, dest);
    }
}

// ============================================================================
// 3. 64 B/iter NEON128 Bulk Copy (`qmi_{encode,decode}_basic_elem`)
// ============================================================================

#[inline]
pub unsafe fn bulk_copy_scalar(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    ptr::copy_nonoverlapping(src, dst, len);
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn bulk_copy_aarch64(dst: *mut u8, src: *const u8, len: usize) {
    use core::arch::aarch64::{vld1q_u8, vst1q_u8};

    if len == 0 {
        return;
    }

    if len >= 64 {
        let mut i = 0usize;
        while i + 64 <= len {
            let v0 = vld1q_u8(src.add(i));
            let v1 = vld1q_u8(src.add(i + 16));
            let v2 = vld1q_u8(src.add(i + 32));
            let v3 = vld1q_u8(src.add(i + 48));
            vst1q_u8(dst.add(i), v0);
            vst1q_u8(dst.add(i + 16), v1);
            vst1q_u8(dst.add(i + 32), v2);
            vst1q_u8(dst.add(i + 48), v3);
            i += 64;
        }
        while i + 16 <= len {
            let v = vld1q_u8(src.add(i));
            vst1q_u8(dst.add(i), v);
            i += 16;
        }
        if i < len {
            // Overlapping final 16-byte copy (safe since len >= 64 >= 16).
            let tail = len - 16;
            let v = vld1q_u8(src.add(tail));
            vst1q_u8(dst.add(tail), v);
        }
        return;
    }

    if len >= 16 {
        let mut i = 0usize;
        while i + 16 <= len {
            let v = vld1q_u8(src.add(i));
            vst1q_u8(dst.add(i), v);
            i += 16;
        }
        if i < len {
            let tail = len - 16;
            let v = vld1q_u8(src.add(tail));
            vst1q_u8(dst.add(tail), v);
        }
        return;
    }

    if len >= 8 {
        let head = ptr::read_unaligned(src as *const u64);
        let tail = ptr::read_unaligned(src.add(len - 8) as *const u64);
        ptr::write_unaligned(dst as *mut u64, head);
        ptr::write_unaligned(dst.add(len - 8) as *mut u64, tail);
    } else if len >= 4 {
        let head = ptr::read_unaligned(src as *const u32);
        let tail = ptr::read_unaligned(src.add(len - 4) as *const u32);
        ptr::write_unaligned(dst as *mut u32, head);
        ptr::write_unaligned(dst.add(len - 4) as *mut u32, tail);
    } else if len >= 2 {
        let head = ptr::read_unaligned(src as *const u16);
        let tail = ptr::read_unaligned(src.add(len - 2) as *const u16);
        ptr::write_unaligned(dst as *mut u16, head);
        ptr::write_unaligned(dst.add(len - 2) as *mut u16, tail);
    } else {
        *dst = *src;
    }
}

#[inline]
pub unsafe fn bulk_copy(dst: *mut u8, src: *const u8, len: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        bulk_copy_aarch64(dst, src, len);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        bulk_copy_scalar(dst, src, len);
    }
}

// ============================================================================
// 4. Bounded 16 B/iter NEON128 `vceqzq_u8` String Length Scan
// ============================================================================

#[inline]
pub unsafe fn bounded_strnlen_scalar(s: *const u8, max_len: usize) -> usize {
    let mut i = 0usize;
    while i < max_len {
        if *s.add(i) == 0 {
            return i;
        }
        i += 1;
    }
    max_len
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn bounded_strnlen_aarch64(s: *const u8, max_len: usize) -> usize {
    use core::arch::aarch64::{
        vceqzq_u8, vget_lane_u64, vld1q_u8, vmaxvq_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8,
        vshrn_n_u16,
    };

    let mut i = 0usize;
    while i + 16 <= max_len {
        let chunk = vld1q_u8(s.add(i));
        let eq = vceqzq_u8(chunk);
        if vmaxvq_u8(eq) != 0 {
            let shrn = vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq));
            let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(shrn));
            return i + ((mask.trailing_zeros() >> 2) as usize);
        }
        i += 16;
    }

    while i < max_len {
        if *s.add(i) == 0 {
            return i;
        }
        i += 1;
    }
    max_len
}

#[inline]
pub unsafe fn bounded_strnlen(s: *const u8, max_len: usize) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        bounded_strnlen_aarch64(s, max_len)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        bounded_strnlen_scalar(s, max_len)
    }
}

// ============================================================================
// 5. Page-Safe 4-Way Unrolled `find_ei`
// ============================================================================

#[inline]
pub unsafe fn find_ei_scalar(mut ei: *const QmiElemInfo, tlv_type: u8) -> *const QmiElemInfo {
    if ei.is_null() {
        return ptr::null();
    }
    loop {
        if (*ei).data_type == QMI_EOTI {
            return ptr::null();
        }
        if (*ei).tlv_type == tlv_type {
            return ei;
        }
        ei = ei.add(1);
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn find_ei_aarch64(mut ei: *const QmiElemInfo, tlv_type: u8) -> *const QmiElemInfo {
    use core::arch::aarch64::{
        vceqq_u32, vdupq_n_u32, vget_lane_u64, vld1q_u32, vreinterpret_u64_u8,
        vreinterpretq_u16_u32, vshrn_n_u16,
    };

    if ei.is_null() {
        return ptr::null();
    }

    let needle = vdupq_n_u32(tlv_type as u32);
    loop {
        // Strictly check EOTI in order so we NEVER read past the terminating entry.
        let e0 = &*ei;
        if e0.data_type == QMI_EOTI {
            return ptr::null();
        }
        let e1 = &*ei.add(1);
        if e1.data_type == QMI_EOTI {
            return if e0.tlv_type == tlv_type {
                ei
            } else {
                ptr::null()
            };
        }
        let e2 = &*ei.add(2);
        if e2.data_type == QMI_EOTI {
            if e0.tlv_type == tlv_type {
                return ei;
            }
            if e1.tlv_type == tlv_type {
                return ei.add(1);
            }
            return ptr::null();
        }
        let e3 = &*ei.add(3);
        if e3.data_type == QMI_EOTI {
            if e0.tlv_type == tlv_type {
                return ei;
            }
            if e1.tlv_type == tlv_type {
                return ei.add(1);
            }
            if e2.tlv_type == tlv_type {
                return ei.add(2);
            }
            return ptr::null();
        }

        let tags = [
            e0.tlv_type as u32,
            e1.tlv_type as u32,
            e2.tlv_type as u32,
            e3.tlv_type as u32,
        ];
        let cmp = vceqq_u32(vld1q_u32(tags.as_ptr()), needle);
        let shrn = vshrn_n_u16::<4>(vreinterpretq_u16_u32(cmp));
        let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(shrn));
        if mask != 0 {
            let lane = (mask.trailing_zeros() >> 4) as usize;
            return ei.add(lane);
        }
        ei = ei.add(4);
    }
}

/// 4-way unrolled page-safe `find_ei` lookup (NEON128 on AArch64, 4-way unrolled scalar on host).
#[inline]
pub unsafe fn find_ei(ei: *const QmiElemInfo, tlv_type: u8) -> *const QmiElemInfo {
    #[cfg(target_arch = "aarch64")]
    {
        find_ei_aarch64(ei, tlv_type)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        if ei.is_null() {
            return ptr::null();
        }
        let mut ei = ei;
        loop {
            let e0 = &*ei;
            if e0.data_type == QMI_EOTI {
                return ptr::null();
            }
            if e0.tlv_type == tlv_type {
                return ei;
            }
            let e1 = &*ei.add(1);
            if e1.data_type == QMI_EOTI {
                return ptr::null();
            }
            if e1.tlv_type == tlv_type {
                return ei.add(1);
            }
            let e2 = &*ei.add(2);
            if e2.data_type == QMI_EOTI {
                return ptr::null();
            }
            if e2.tlv_type == tlv_type {
                return ei.add(2);
            }
            let e3 = &*ei.add(3);
            if e3.data_type == QMI_EOTI {
                return ptr::null();
            }
            if e3.tlv_type == tlv_type {
                return ei.add(3);
            }
            ei = ei.add(4);
        }
    }
}
