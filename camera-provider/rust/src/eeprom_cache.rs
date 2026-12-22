// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Boot-scoped Hardware EEPROM Cache Header & Integrity Validator (`#![no_std]`).
//!
//! Uses ARMv8 hardware CRC32C (`__crc32cd/w/h/b`) for tamper/corruption detection and
//! hand-written AArch64 NEON (`bytes_eq_neon` + `memcpy_neon`) for boot-ID matching
//! and payload blitting into `CamxCalloc` buffers.

use crate::neon::{bytes_eq_neon, crc32c_hw, memcpy_neon};

pub const YASVARA_EEPROM_MAGIC: [u8; 4] = *b"YVE1";
pub const YASVARA_EEPROM_VERSION: u32 = 1;
pub const YASVARA_EEPROM_MIN_SIZE: usize = 64;
pub const YASVARA_EEPROM_MAX_SIZE: usize = 262_144; // 256 KiB safety cap

/// 64-byte cache-line aligned header prefixed to cached EEPROM OTP payloads.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct YasvaraEepromHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub payload_size: u32,
    pub payload_crc32c: u32,
    pub boot_id: [u8; 36],
    pub num_maps: u32,
    pub header_crc32c: u32,
    pub _pad: u32,
}

const _: () = assert!(core::mem::size_of::<YasvaraEepromHeader>() == 64);

#[inline]
fn compute_header_crc(hdr: &YasvaraEepromHeader) -> u32 {
    // SAFETY: `YasvaraEepromHeader` is `#[repr(C)]`, POD, 64 bytes; first 56 bytes precede `header_crc32c`.
    let raw = unsafe {
        core::slice::from_raw_parts((hdr as *const YasvaraEepromHeader).cast::<u8>(), 56)
    };
    crc32c_hw(raw, 0)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_eeprom_build_header(
    out_hdr: *mut YasvaraEepromHeader,
    boot_id_36: *const u8,
    num_maps: u32,
    payload: *const u8,
    payload_len: usize,
) -> bool {
    if out_hdr.is_null()
        || boot_id_36.is_null()
        || payload.is_null()
        || payload_len < YASVARA_EEPROM_MIN_SIZE
        || payload_len > YASVARA_EEPROM_MAX_SIZE
    {
        return false;
    }

    let mut hdr = YasvaraEepromHeader {
        magic: YASVARA_EEPROM_MAGIC,
        version: YASVARA_EEPROM_VERSION,
        payload_size: payload_len as u32,
        payload_crc32c: crc32c_hw(core::slice::from_raw_parts(payload, payload_len), 0),
        boot_id: [0u8; 36],
        num_maps,
        header_crc32c: 0,
        _pad: 0,
    };
    memcpy_neon(&mut hdr.boot_id, core::slice::from_raw_parts(boot_id_36, 36));
    hdr.header_crc32c = compute_header_crc(&hdr);
    *out_hdr = hdr;
    true
}

/// Validates a cached EEPROM file image (`hdr || payload`) against `expected_boot_id_36` and
/// `expected_num_maps`. Returns the validated `payload_size` (> 0) on success, or `0` on mismatch.
#[no_mangle]
pub unsafe extern "C" fn yasvara_micam_eeprom_validate_image(
    file_buf: *const u8,
    file_len: usize,
    expected_boot_id_36: *const u8,
    expected_num_maps: u32,
) -> u32 {
    if file_buf.is_null()
        || expected_boot_id_36.is_null()
        || file_len < 64 + YASVARA_EEPROM_MIN_SIZE
    {
        return 0;
    }

    let mut hdr = YasvaraEepromHeader {
        magic: [0u8; 4],
        version: 0,
        payload_size: 0,
        payload_crc32c: 0,
        boot_id: [0u8; 36],
        num_maps: 0,
        header_crc32c: 0,
        _pad: 0,
    };
    let hdr_bytes =
        core::slice::from_raw_parts_mut((&mut hdr as *mut YasvaraEepromHeader).cast::<u8>(), 64);
    memcpy_neon(hdr_bytes, core::slice::from_raw_parts(file_buf, 64));

    if hdr.magic != YASVARA_EEPROM_MAGIC
        || hdr.version != YASVARA_EEPROM_VERSION
        || hdr.num_maps != expected_num_maps
    {
        return 0;
    }

    let payload_len = hdr.payload_size as usize;
    if payload_len < YASVARA_EEPROM_MIN_SIZE
        || payload_len > YASVARA_EEPROM_MAX_SIZE
        || file_len != 64 + payload_len
    {
        return 0;
    }

    if compute_header_crc(&hdr) != hdr.header_crc32c {
        return 0;
    }

    let expected_boot = core::slice::from_raw_parts(expected_boot_id_36, 36);
    if !bytes_eq_neon(&hdr.boot_id, expected_boot) {
        return 0;
    }

    let payload = core::slice::from_raw_parts(file_buf.add(64), payload_len);
    if crc32c_hw(payload, 0) != hdr.payload_crc32c {
        return 0;
    }

    hdr.payload_size
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eeprom_cache_roundtrip_and_tamper_detection() {
        let boot_id = *b"12345678-1234-4123-8123-123456789abc";
        let other_boot = *b"ffffffff-1234-4123-8123-123456789abc";
        let payload: [u8; 256] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));

        let mut hdr = YasvaraEepromHeader {
            magic: [0; 4],
            version: 0,
            payload_size: 0,
            payload_crc32c: 0,
            boot_id: [0; 36],
            num_maps: 0,
            header_crc32c: 0,
            _pad: 0,
        };
        unsafe {
            assert!(yasvara_micam_eeprom_build_header(
                &mut hdr,
                boot_id.as_ptr(),
                3,
                payload.as_ptr(),
                payload.len(),
            ));
        }

        let mut img = [0u8; 64 + 256];
        unsafe {
            let hdr_slice =
                core::slice::from_raw_parts((&hdr as *const YasvaraEepromHeader).cast::<u8>(), 64);
            memcpy_neon(&mut img[..64], hdr_slice);
            memcpy_neon(&mut img[64..], &payload);
            assert_eq!(
                yasvara_micam_eeprom_validate_image(img.as_ptr(), img.len(), boot_id.as_ptr(), 3),
                256
            );
            // Boot ID mismatch invalidates cache across reboots
            assert_eq!(
                yasvara_micam_eeprom_validate_image(
                    img.as_ptr(),
                    img.len(),
                    other_boot.as_ptr(),
                    3
                ),
                0
            );
            // Map count mismatch invalidates cache
            assert_eq!(
                yasvara_micam_eeprom_validate_image(img.as_ptr(), img.len(), boot_id.as_ptr(), 4),
                0
            );
            // Bit flip in payload caught by CRC32C
            img[120] ^= 0x01;
            assert_eq!(
                yasvara_micam_eeprom_validate_image(img.as_ptr(), img.len(), boot_id.as_ptr(), 3),
                0
            );
        }
    }
}
