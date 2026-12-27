// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Firmware / NVM / ELF patch parser, BD_ADDR resolution, and hardware CRC32C
//! verification for Qualcomm Orne (WCN7750) and Hamilton (WCN7850) on Poco F7 (`onyx`).
//!
//! All chip IDs, firmware filenames, tag offsets, and Xiaomi `onyx` RF calibration
//! tables are extracted bit-exact from Stage 1 Ghidra analysis and live device images.

use yasvara_hw::simd::crc32c_hw;

/// Supported Qualcomm Bluetooth SoCs (matching `BluetoothSocType` enum in QTI HAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SocType {
    Hamilton = 7, // WCN7850 / Kiwi
    Orne = 9,     // WCN7750 (actual live chip on Poco F7 / onyx)
}

impl SocType {
    /// Identifies SoC type from `/dev/btpower` `BT_CMD_GET_CHIPSET_ID` (`0xBFAF`) string.
    pub fn from_chipset_id(id: &str) -> Self {
        let lower = id.trim_matches(char::from(0));
        if lower.contains("wcn7750") || lower.contains("orne") {
            Self::Orne
        } else if lower.contains("kiwi") || lower.contains("wcn7850") || lower.contains("hamilton") {
            Self::Hamilton
        } else {
            // Default to Orne on onyx (SM8735).
            Self::Orne
        }
    }

    /// Target vendor baudrate code (`0xFC48` & NVM Tag 17).
    /// - Orne (WCN7750): `0x15` = 8,000,000 bps
    /// - Hamilton (WCN7850): `0x11` = 3,200,000 bps
    #[inline(always)]
    pub const fn max_baud_code(self) -> u8 {
        match self {
            Self::Orne => 0x15,
            Self::Hamilton => 0x11,
        }
    }

    /// Target UART bitrate in bits per second.
    #[inline(always)]
    pub const fn max_baud_bps(self) -> u32 {
        match self {
            Self::Orne => 8_000_000,
            Self::Hamilton => 3_200_000,
        }
    }

    /// Whether patch & NVM download uses H4 ACL frames (`0x0EDD`, 1014-byte chunks) by default.
    #[inline(always)]
    pub const fn default_patch_through_acl(self) -> bool {
        matches!(self, Self::Orne)
    }

    /// Kernel `fmdOperationStruct.socFwVer` identifier (`0xBFB2`).
    #[inline(always)]
    pub const fn fmd_soc_fw_ver(self) -> u8 {
        match self {
            Self::Orne => 3, // OTHER_FMD_SUPPORTED_BT_SOC
            Self::Hamilton => 0,
        }
    }

    /// Whether the SoC supports PMIC voltage retention (`POWER_RETENTION = 2`)
    /// after firmware download, releasing APSS rail voltage floors so WCN7750/WCN7850
    /// PDC/WDCVS and AOP OL CPR manage shared WLAN/BT rails cleanly.
    #[inline(always)]
    pub const fn supports_power_retention(self) -> bool {
        matches!(self, Self::Orne | Self::Hamilton)
    }

    pub const fn prop_name(self) -> &'static str {
        match self {
            Self::Orne => "orne",
            Self::Hamilton => "hamilton",
        }
    }
}

/// Known 64-bit `chipset_ver = (soc_ver << 32) | (product_id << 16) | rom_ver` entries.
pub const CHIPSET_ORNE_1_1: u64 = 0x4026_2100_0020_0100;
pub const CHIPSET_HAMILTON_1_0: u64 = 0x4017_0100_0019_0100;
pub const CHIPSET_HAMILTON_1_1: u64 = 0x4017_0101_0019_0100;
pub const CHIPSET_HAMILTON_2_0: u64 = 0x4017_0200_0019_0200;

/// Firmware filenames resolved from `chipset_ver`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareSet {
    pub name: &'static str,
    pub primary_patch: &'static str,
    pub fallback_patch: Option<&'static str>,
    pub nvm_file: &'static str,
}

/// Maps `chipset_ver` (with `SocType` fallback) to its exact firmware filenames.
pub fn resolve_firmware_set(chipset_ver: u64, soc: SocType) -> FirmwareSet {
    match chipset_ver {
        CHIPSET_ORNE_1_1 => FirmwareSet {
            name: "ORN_1_1",
            primary_patch: "ornbtfw10.mbn",
            fallback_patch: Some("ornbtfw10.tlv"),
            nvm_file: "ornnv10.bin",
        },
        CHIPSET_HAMILTON_1_0 | CHIPSET_HAMILTON_1_1 => FirmwareSet {
            name: "HAM1_0_1",
            primary_patch: "hmtbtfw10.tlv",
            fallback_patch: None,
            nvm_file: "hmtnv10.bin",
        },
        CHIPSET_HAMILTON_2_0 => FirmwareSet {
            name: "HAM2_0",
            primary_patch: "hmtbtfw20.tlv",
            fallback_patch: None,
            nvm_file: "hmtnv20.bin",
        },
        _ => match soc {
            SocType::Orne => FirmwareSet {
                name: "ORN_DEFAULT",
                primary_patch: "ornbtfw10.mbn",
                fallback_patch: Some("ornbtfw10.tlv"),
                nvm_file: "ornnv10.bin",
            },
            SocType::Hamilton => FirmwareSet {
                name: "HAM_DEFAULT",
                primary_patch: "hmtbtfw20.tlv",
                fallback_patch: None,
                nvm_file: "hmtnv20.bin",
            },
        },
    }
}

/// Firmware search root directories (matching `SetRampatchRegularPaths`).
pub const FW_SEARCH_DIRS: &[&str] = &[
    "/bt_firmware/image/",
    "/vendor/bt_firmware/image/",
    "/vendor/firmware/",
];

/// Detected patch / NVM binary container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchKind {
    /// ELF binary (`7F 45 4C 46`, `tlv_type = 6`, e.g., `ornbtfw10.mbn`).
    Elf { elf_class: u8, data_encoding: u8, file_version: u8 },
    /// Standard Qualcomm TLV rampatch (`type = 0x01`, e.g., `ornbtfw10.tlv` / `hmtbtfw20.tlv`).
    TlvPatch { payload_len: usize, event_handling: u8 },
    /// Qualcomm NVM tag table (`type = 0x02`, e.g., `ornnv10.bin` / `hmtnv20.bin`).
    Nvm { payload_len: usize },
    /// Combined NVM + calibration container (`type = 0x04`).
    NvmWithCal { payload_len: usize },
}

/// Header validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchError {
    TooShort,
    UnknownType(u8),
    LengthMismatch { declared: usize, actual: usize },
    TruncatedTag { offset: usize },
}

/// Inspects a loaded patch or NVM image header and computes its hardware CRC32C digest.
pub fn inspect_patch_image(data: &[u8]) -> Result<(PatchKind, u32), PatchError> {
    if data.len() < 7 {
        return Err(PatchError::TooShort);
    }
    let digest = crc32c_hw(0, data);

    if data[0] == 0x7F && data[1] == b'E' && data[2] == b'L' && data[3] == b'F' {
        return Ok((
            PatchKind::Elf {
                elf_class: data[4],
                data_encoding: data[5],
                file_version: data[6],
            },
            digest,
        ));
    }

    let tlv_type = data[0];
    let declared_len = (data[1] as usize) | ((data[2] as usize) << 8) | ((data[3] as usize) << 16);
    if 4 + declared_len > data.len() {
        return Err(PatchError::LengthMismatch { declared: 4 + declared_len, actual: data.len() });
    }

    match tlv_type {
        0x01 | 0x05 => {
            if data.len() < 16 {
                return Err(PatchError::TooShort);
            }
            Ok((
                PatchKind::TlvPatch {
                    payload_len: declared_len,
                    event_handling: data[14],
                },
                digest,
            ))
        }
        0x02 => Ok((PatchKind::Nvm { payload_len: declared_len }, digest)),
        0x04 => Ok((PatchKind::NvmWithCal { payload_len: declared_len }, digest)),
        other => Err(PatchError::UnknownType(other)),
    }
}

/// Wraps a primary NVM image (`type=0x02`) and optional calibration file (`type=0x02`)
/// inside a `type=0x04` container, matching `PatchDLManager::GetTlvFile`.
pub fn wrap_nvm_with_calibration(nvm: &[u8], cal: &[u8]) -> Option<Vec<u8>> {
    if nvm.first().copied() != Some(0x02) || cal.first().copied() != Some(0x02) {
        return None;
    }
    let body_len = nvm.len().checked_add(cal.len())?;
    if body_len > 0xFF_FFFF {
        return None;
    }
    let mut out = Vec::with_capacity(4 + body_len);
    out.push(0x04);
    out.push((body_len & 0xFF) as u8);
    out.push(((body_len >> 8) & 0xFF) as u8);
    out.push(((body_len >> 16) & 0xFF) as u8);
    out.extend_from_slice(nvm);
    out.extend_from_slice(cal);
    Some(out)
}

// ---------------------------------------------------------------------------
// BD_ADDR Validation & Parsing (LSB-first for Qualcomm NVM Tag 2)
// ---------------------------------------------------------------------------

/// Invalid sentinel BD_ADDRs rejected by `BluetoothAddress::GetLocalAddress`.
pub const INVALID_BD_ADDR_ZERO: [u8; 6] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
pub const INVALID_BD_ADDR_SEQ: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
pub const INVALID_BD_ADDR_SEQ_REV: [u8; 6] = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
pub const INVALID_BD_ADDR_BD00: [u8; 6] = [0x00, 0x00, 0x00, 0x00, 0xBD, 0x00];
pub const INVALID_BD_ADDR_BD00_REV: [u8; 6] = [0x00, 0xBD, 0x00, 0x00, 0x00, 0x00];

/// Returns `true` if `addr` is a usable Bluetooth device address.
#[inline]
pub fn is_valid_bd_addr(addr: &[u8; 6]) -> bool {
    *addr != INVALID_BD_ADDR_ZERO
        && *addr != INVALID_BD_ADDR_SEQ
        && *addr != INVALID_BD_ADDR_SEQ_REV
        && *addr != INVALID_BD_ADDR_BD00
        && *addr != INVALID_BD_ADDR_BD00_REV
}

/// Converts a 6-byte raw on-disk MAC (`/data/vendor/mac_addr/bt.mac` or `.bt_nv.bin`,
/// stored MSB-first) to Qualcomm NVM Tag 2 LSB-first order and validates it.
#[inline]
pub fn raw_mac_msb_to_lsb(raw: &[u8]) -> Option<[u8; 6]> {
    if raw.len() < 6 {
        return None;
    }
    let lsb = [raw[5], raw[4], raw[3], raw[2], raw[1], raw[0]];
    if is_valid_bd_addr(&lsb) { Some(lsb) } else { None }
}

/// Parses an ASCII colon-separated MAC (`"12:5c:e3:a7:f0:86"`, MSB-first) to LSB-first `[u8; 6]`.
pub fn parse_mac_str_to_lsb(s: &str) -> Option<[u8; 6]> {
    let trimmed = s.trim();
    let mut msb = [0u8; 6];
    let mut count = 0usize;
    for part in trimmed.split(':') {
        if count >= 6 || part.len() != 2 {
            return None;
        }
        msb[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    if count != 6 {
        return None;
    }
    raw_mac_msb_to_lsb(&msb)
}

/// Generates a deterministic-format locally-administered random BD_ADDR as last-resort fallback.
pub fn generate_fallback_bd_addr() -> [u8; 6] {
    let mut bytes = [0x22, 0x22, 0x10, 0x07, 0x35, 0x87];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut bytes);
    }
    // Set locally-administered bit (bit 1 of MSB byte = bytes[5] in LSB order), clear multicast bit 0.
    bytes[5] = (bytes[5] & 0xFE) | 0x02;
    if is_valid_bd_addr(&bytes) { bytes } else { [0x01, 0x02, 0x03, 0x04, 0x05, 0x02] }
}

/// Reads up to 32 bytes via raw `open(O_RDONLY) + read() + close()` without `fstat()`,
/// avoiding SELinux `getattr` denials on `vendor_mac_vendor_data_file` (`bt.mac`) and
/// zeroing heap allocations.
fn read_small_file_no_stat(path: &std::ffi::CStr, buf: &mut [u8; 32]) -> Option<usize> {
    // SAFETY: `path` is a valid static NUL-terminated C string.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    // SAFETY: `buf` is a valid writable 32-byte stack array.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
    // SAFETY: `fd` is owned by this function.
    unsafe { libc::close(fd) };
    if n > 0 { Some(n as usize) } else { None }
}

/// Resolves the device's local BD_ADDR (returned LSB-first for NVM Tag 2) following
/// `BluetoothAddress::GetLocalAddress` priority:
/// 1. `/mnt/vendor/persist/bluetooth/.bt_nv.bin`
/// 2. `/data/vendor/mac_addr/bt.mac` (`vendor_mac_vendor_data_file` written by Yasvara `nv_mac`)
/// 3. Optional caller-supplied property string (e.g. `persist.vendor.service.bdroid.bdaddr`)
/// 4. Locally-administered random fallback
pub fn load_local_bd_addr(prop_fallback: Option<&str>) -> [u8; 6] {
    let mut stack_buf = [0u8; 32];
    for path in &[
        c"/mnt/vendor/persist/bluetooth/.bt_nv.bin",
        c"/data/vendor/mac_addr/bt.mac",
    ] {
        if let Some(n) = read_small_file_no_stat(path, &mut stack_buf) {
            let raw = &stack_buf[..n];
            // ASCII MAC strings ("12:5c:e3:a7:f0:86") are >= 17 bytes; raw binary MAC is 6 bytes.
            if n >= 17 {
                if let Ok(txt) = core::str::from_utf8(raw) {
                    if let Some(addr) = parse_mac_str_to_lsb(txt) {
                        return addr;
                    }
                }
            }
            if let Some(addr) = raw_mac_msb_to_lsb(raw) {
                return addr;
            }
        }
    }
    if let Some(prop) = prop_fallback {
        if let Some(addr) = parse_mac_str_to_lsb(prop) {
            return addr;
        }
    }
    generate_fallback_bd_addr()
}

// ---------------------------------------------------------------------------
// Xiaomi `onyx` RF Calibration NVM Overrides (Verified from ReadTlvInfo)
// ---------------------------------------------------------------------------

/// `onyx` Tag 36 (108 bytes) for Global / India (`ro.boot.hwc != CN`, rodata `0x69c93`).
pub const ONYX_TAG36_GLOBAL: [u8; 108] = [
    0xff, 0x0f, 0x00, 0x09, 0x0b, 0x0b, 0x0b, 0x00, 0x00, 0x09, 0x08, 0x01,
    0x0b, 0x0b, 0x08, 0x08, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x80,
    0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x66, 0x16, 0x51, 0xa7, 0x02,
    0x00, 0x00, 0x40, 0x66, 0x16, 0x51, 0xa7, 0x02, 0x54, 0x01, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// `onyx` Tag 36 (108 bytes) for China (`ro.boot.hwc == CN`, rodata `0x69c27`).
pub const ONYX_TAG36_CN: [u8; 108] = [
    0xff, 0x0f, 0x00, 0x09, 0x0b, 0x0b, 0x0b, 0x00, 0x00, 0x09, 0x08, 0x01,
    0x0b, 0x0b, 0x00, 0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x80,
    0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x66, 0x16, 0x51, 0xa7, 0x02,
    0x00, 0x00, 0x40, 0x66, 0x16, 0x51, 0xa7, 0x02, 0x54, 0x01, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// `onyx` Tag 39 (61 bytes, rodata `0x41530` + `0x100c0703` + `0xFF*12` + `0xF3*12` × 2 + `0x00`).
pub const ONYX_TAG39: [u8; 61] = [
    0xdf, 0xe2, 0xe7, 0xed, 0xf1, 0xf6, 0xfa, 0xff,
    0x03, 0x07, 0x0c, 0x10,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3,
    0x00,
];

/// `onyx` Tag 87 (160 bytes, rodata `0x6a6b3`).
pub const ONYX_TAG87: [u8; 160] = [
    0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf9,
    0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf9, 0xf9, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8, 0xf8,
    0xf8, 0xf8, 0xfc, 0xfc, 0xfc, 0xfc, 0xfc, 0xfc, 0xf6, 0xf6, 0xf6, 0xf7, 0xf9, 0xfa, 0xfa, 0xfb,
    0xfc, 0xfd, 0xfd, 0xfd, 0xfd, 0xfd, 0xfd, 0xfd, 0xfd, 0xfd, 0xfc, 0xfb, 0xfb, 0xfb, 0xfb, 0xfa,
    0xf9, 0xf8, 0xf5, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf3, 0xf2, 0xf0, 0xea, 0xe1, 0xe1, 0xe1,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x03, 0x04, 0x04, 0x05, 0x05, 0x06,
    0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06, 0x05, 0x04, 0x04, 0x04, 0x03,
    0x03, 0x03, 0x03, 0x03, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x01, 0x01, 0x00, 0xff, 0xfe, 0xfc,
];

/// Configuration passed into [`patch_nvm_in_place`].
#[derive(Debug, Clone, Copy)]
pub struct NvmPatchConfig {
    /// Local BD_ADDR in LSB-first order (for Tag 2).
    pub bd_addr_lsb: [u8; 6],
    /// Target vendor baudrate code (for Tag 17 `data[1]`, e.g., `0x15` for Orne).
    pub baud_code: u8,
    /// Whether SIBS (In-Band Sleep) is enabled (for Tag 27 `data[1]` bit 0).
    pub sibs_enabled: bool,
    /// Apply Xiaomi `onyx` RF calibration overrides (Tags 35/36/39/87/217).
    pub onyx_rf_overwrite: bool,
    /// `true` when `ro.boot.hwc` is `CN`/`cn` (selects CN Tag 36 & Tag 35 limits).
    pub is_cn_hwc: bool,
    /// Signed BLE RSSI adjustment offsets `[low_band, high_band]` from `adjust_ble_rssi.txt`.
    pub ble_rssi_offsets: [i32; 2],
}

/// Summary returned by [`patch_nvm_in_place`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NvmPatchReport {
    pub tags_scanned: usize,
    pub bd_addr_patched: bool,
    pub baud_patched: bool,
    pub sibs_patched: bool,
    pub rxd_wakeup_enabled: bool,
    pub onyx_tags_patched: u32,
    pub crc32c_before: u32,
    pub crc32c_after: u32,
}

/// Reads `/mnt/vendor/persist/bluetooth/adjust_ble_rssi.txt` (`"<off0> <off1>"`).
pub fn load_ble_rssi_offsets(path: &str) -> [i32; 2] {
    let Ok(txt) = std::fs::read_to_string(path) else {
        return [0, 0];
    };
    let mut it = txt.split_whitespace().filter_map(|t| t.parse::<i32>().ok());
    let a = it.next().unwrap_or(0);
    let b = it.next().unwrap_or(0);
    [a, b]
}

/// Patches a Qualcomm NVM image (`type=0x02` or `type=0x04` container) in-place,
/// updating Tags `2`, `17`, `27`, and (when enabled) Xiaomi `onyx` RF calibration
/// Tags `35`, `36`, `39`, `87`, and `217`.
pub fn patch_nvm_in_place(buf: &mut [u8], cfg: &NvmPatchConfig) -> Result<NvmPatchReport, PatchError> {
    let mut report = NvmPatchReport {
        crc32c_before: crc32c_hw(0, buf),
        ..Default::default()
    };
    if buf.len() < 4 {
        return Err(PatchError::TooShort);
    }

    let root_type = buf[0];
    let root_len = (buf[1] as usize) | ((buf[2] as usize) << 8) | ((buf[3] as usize) << 16);
    if 4 + root_len > buf.len() {
        return Err(PatchError::LengthMismatch { declared: 4 + root_len, actual: buf.len() });
    }

    match root_type {
        0x02 => {
            patch_nvm_section(&mut buf[4..4 + root_len], cfg, &mut report)?;
        }
        0x04 => {
            let mut cursor = 4usize;
            let end = 4 + root_len;
            while cursor + 4 <= end {
                let sub_type = buf[cursor];
                let sub_len = (buf[cursor + 1] as usize)
                    | ((buf[cursor + 2] as usize) << 8)
                    | ((buf[cursor + 3] as usize) << 16);
                let next = cursor + 4 + sub_len;
                if next > end {
                    return Err(PatchError::LengthMismatch { declared: next, actual: end });
                }
                if sub_type == 0x02 {
                    patch_nvm_section(&mut buf[cursor + 4..next], cfg, &mut report)?;
                }
                cursor = next;
            }
        }
        other => return Err(PatchError::UnknownType(other)),
    }

    report.crc32c_after = crc32c_hw(0, buf);
    Ok(report)
}

fn patch_nvm_section(
    section: &mut [u8],
    cfg: &NvmPatchConfig,
    report: &mut NvmPatchReport,
) -> Result<(), PatchError> {
    let mut off = 0usize;
    while off + 12 <= section.len() {
        let tag_id = u16::from_le_bytes([section[off], section[off + 1]]);
        let tag_len = u16::from_le_bytes([section[off + 2], section[off + 3]]) as usize;
        let data_start = off + 12;
        let data_end = data_start.checked_add(tag_len).ok_or(PatchError::TruncatedTag { offset: off })?;
        if data_end > section.len() {
            return Err(PatchError::TruncatedTag { offset: off });
        }

        let data = &mut section[data_start..data_end];
        report.tags_scanned += 1;

        match tag_id {
            // Tag 2: Local BD_ADDR (6 bytes, LSB-first)
            2 if data.len() >= 6 => {
                data[..6].copy_from_slice(&cfg.bd_addr_lsb);
                report.bd_addr_patched = true;
            }
            // Tag 17 (0x11): UART Baudrate (`UpdateNewNvmFormat`: `data[1]` = baud_code)
            17 if data.len() >= 2 => {
                data[1] = cfg.baud_code;
                report.baud_patched = true;
            }
            // Tag 27 (0x1B): SIBS sleep configuration (`UpdateNewNvmFormat`)
            27 if data.len() >= 5 => {
                if cfg.sibs_enabled {
                    data[1] |= 0x01;
                    if ((data[4] >> 2) & 0x03) == 1 {
                        report.rxd_wakeup_enabled = true;
                    }
                } else {
                    data[1] &= 0xFE;
                }
                report.sibs_patched = true;
            }
            // Xiaomi `onyx` Tag 35 (0x23): Power control limits
            35 if cfg.onyx_rf_overwrite && data.len() >= 131 => {
                // Offsets relative to tag header: 0x80 -> data[116], 0x8e -> data[130],
                // CN-only: 0x82 -> data[118], 0x84 -> data[120].
                data[116] = 0x10;
                data[130] = 0x0C;
                if cfg.is_cn_hwc {
                    data[118] = 0x0E;
                    data[120] = 0x0E;
                }
                report.onyx_tags_patched += 1;
            }
            // Xiaomi `onyx` Tag 36 (0x24): RF TX power configuration table (108 bytes)
            36 if cfg.onyx_rf_overwrite && data.len() >= 108 => {
                let table = if cfg.is_cn_hwc { &ONYX_TAG36_CN } else { &ONYX_TAG36_GLOBAL };
                data[..108].copy_from_slice(table);
                report.onyx_tags_patched += 1;
            }
            // Xiaomi `onyx` Tag 39 (0x27): TX power step table (61 bytes)
            39 if cfg.onyx_rf_overwrite && data.len() >= 61 => {
                data[..61].copy_from_slice(&ONYX_TAG39);
                report.onyx_tags_patched += 1;
            }
            // Xiaomi `onyx` Tag 87 (0x57): Channel power backoff table (160 bytes)
            87 if cfg.onyx_rf_overwrite && data.len() >= 160 => {
                data[..160].copy_from_slice(&ONYX_TAG87);
                report.onyx_tags_patched += 1;
            }
            // Xiaomi `onyx` Tag 217 (0xD9): BLE RSSI path-loss table (80 bytes) + persist offset
            217 if cfg.onyx_rf_overwrite && data.len() >= 80 => {
                for b in &mut data[..40] {
                    *b = (0x15i32.saturating_add(cfg.ble_rssi_offsets[0])).clamp(0, 255) as u8;
                }
                for b in &mut data[40..80] {
                    *b = (0x10i32.saturating_add(cfg.ble_rssi_offsets[1])).clamp(0, 255) as u8;
                }
                report.onyx_tags_patched += 1;
            }
            _ => {}
        }

        off = data_end;
    }

    if off != section.len() {
        return Err(PatchError::TruncatedTag { offset: off });
    }
    Ok(())
}
