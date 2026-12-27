// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Subsystem B: Target, SoC, Endpoint & Kernel Info (7 exports).
//!
//! - O(1) 57-entry direct indexed `TARGET_NAMES` table (`ds_get_target_str`)
//! - O(1) 464-byte L1-resident dense `SOC_TO_TARGET` LUT covering all 110 stock `soc_id`s
//!   plus SM8735/kera `686` & `694` -> `52` (`"lanai"`)
//! - Lock-free atomic double-checked target cache with direct Tier 1 (`/sys/bus/esoc/devices`),
//!   Tier 2 (`/sys/devices/soc0/soc_id`), and Tier 3 (`__system_property_get`) resolution
//!   — zero `libmdmdetect`, `libcutils`, or `libdiag` dependencies!

use core::ffi::{c_char, c_int, c_uint};
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::neon;
use crate::sys::{self, UtsName, O_CLOEXEC, O_RDONLY};

pub const DS_TARGET_INVALID: c_int = -1;
pub const DS_TARGET_UNDEFINED: c_int = 0;
pub const DS_TARGET_LANAI: c_int = 52;
pub const DS_TARGET_PAKALA: c_int = 55;

pub const DATA_EP_TYPE_PCIE: c_int = 3;
pub const DATA_EP_TYPE_EMBEDDED: c_int = 4;
pub const DATA_EP_TYPE_BAM_DMUX: c_int = 5;

/// All 57 Ghidra-verified `ds_target_t` strings (`0..=56`), O(1) direct indexed.
pub const TARGET_NAMES: [&[u8]; 57] = [
    b"undefined\0",                // 0
    b"msm\0",                      // 1
    b"msm8994\0",                  // 2
    b"apq\0",                      // 3
    b"svlte1\0",                   // 4
    b"svlte2a\0",                  // 5
    b"csfb\0",                     // 6
    b"sglte\0",                    // 7
    b"sglte2\0",                   // 8
    b"dsda\0",                     // 9
    b"dsda2\0",                    // 10
    b"dsda3\0",                    // 11
    b"mdm\0",                      // 12
    b"fusion4_5_pcie\0",           // 13
    b"mdm9x35-le\0",               // 14
    b"mdm9x25-le\0",               // 15
    b"mdm9x15-le\0",               // 16
    b"legacy-le\0",                // 17
    b"dpm_2_0\0",                  // 18
    b"jolokia\0",                  // 19
    b"msm8992\0",                  // 20
    b"tesla\0",                    // 21
    b"tabasco\0",                  // 22
    b"msm8996\0",                  // 23
    b"fusion_8084_9x45_pcie\0",    // 24
    b"Eldarion\0",                 // 25
    b"jacala\0",                   // 26
    b"atlas\0",                    // 27
    b"fusion_8096_9x55_pcie\0",    // 28
    b"lykan\0",                    // 29
    b"feero\0",                    // 30
    b"msm8998\0",                  // 31
    b"feero6\0",                   // 32
    b"feerolite6\0",               // 33
    b"SDM845\0",                   // 34
    b"msmnile\0",                  // 35
    b"Starlord\0",                 // 36
    b"Starhawk\0",                 // 37
    b"Warlock\0",                  // 38
    b"msmsteppe\0",                // 39
    b"fusion_8998_sdx50_sa\0",     // 40
    b"fusion_sm8150_sdx50\0",      // 41
    b"fusion_sdm845_sdx24_pcie\0", // 42
    b"off_target\0",               // 43
    b"fusion_sda855_sdx55\0",      // 44
    b"fusion_sda865_sdx55\0",      // 45
    b"lito\0",                     // 46
    b"lahaina\0",                  // 47
    b"waipio\0",                   // 48
    b"waipio_vt\0",                // 49
    b"fusion_waipio_sdxlemur\0",   // 50
    b"kailua\0",                   // 51
    b"lanai\0",                    // 52 (SM8735 / onyx)
    b"blair\0",                    // 53
    b"monaco\0",                   // 54
    b"pakala\0",                   // 55
    b"parrot\0",                   // 56
];

const SOC_LUT_MIN: i32 = 234;
const SOC_LUT_LEN: usize = 464; // covers 234..=697 (includes 681, 686, 694)

/// Compile-time builder for the dense 464-byte L1-resident `soc_id -> ds_target_t` LUT.
const fn build_soc_lut() -> [i8; SOC_LUT_LEN] {
    let mut lut = [-1i8; SOC_LUT_LEN];
    const PAIRS: &[(i32, i8)] = &[
        // 20 (msm8992)
        (251, 20),
        // 19 (jolokia)
        (245, 19), (258, 19), (259, 19), (262, 19), (275, 19), (353, 19), (354, 19),
        // 21 (tesla)
        (234, 21), (235, 21), (236, 21), (237, 21), (238, 21),
        // 22 (tabasco)
        (264, 22),
        // 23 (msm8996)
        (246, 23), (302, 23), (305, 23), (310, 23), (315, 23),
        // 25 (Eldarion)
        (266, 25), (278, 25),
        // 26 (jacala)
        (293, 26), (338, 26), (349, 26),
        // 27 (atlas)
        (279, 27), (283, 27), (284, 27), (285, 27), (286, 27),
        // 29 (lykan)
        (290, 29), (296, 29), (297, 29), (298, 29), (299, 29),
        // 30 (feero)
        (294, 30), (303, 30), (308, 30), (309, 30), (386, 30), (416, 30), (436, 30),
        // 31 (msm8998)
        (292, 31),
        // 32 (feero6)
        (313, 32),
        // 33 (feerolite6)
        (320, 33),
        // 34 (SDM845)
        (321, 34),
        // 35 (msmnile)
        (339, 35),
        // 36 (Starlord)
        (317, 36), (345, 36),
        // 37 (Starhawk)
        (318, 37), (385, 37),
        // 38 (Warlock)
        (336, 38), (360, 38), (393, 38),
        // 39 (msmsteppe)
        (355, 39), (365, 39), (394, 39), (407, 39), (417, 39), (441, 39),
        (443, 39), (444, 39), (469, 39), (473, 39), (487, 39), (518, 39),
        // 44 (fusion_sda855_sdx55)
        (361, 44),
        // 45 (fusion_sda865_sdx55)
        (356, 45),
        // 46 (lito)
        (400, 46), (434, 46), (440, 46), (459, 46), (476, 46),
        // 47 (lahaina)
        (415, 47), (439, 47), (450, 47), (475, 47), (497, 47),
        // 48 (waipio)
        (457, 48), (482, 48),
        // 49 (waipio_vt)
        (506, 49), (530, 49), (540, 49), (552, 49),
        // 51 (kailua)
        (519, 51), (536, 51), (600, 51), (601, 51),
        // 52 (lanai — includes SM8735 onyx/tuna 655/659/681 + extended 686/694)
        (557, 52), (577, 52), (614, 52), (632, 52), (655, 52), (659, 52), (681, 52),
        (686, 52), (694, 52),
        // 53 (blair)
        (454, 53), (472, 53), (507, 53), (578, 53),
        // 54 (monaco)
        (486, 54),
        // 55 (pakala — base IDs; extended 0x100026a & 0x100027f handled in lookup fn)
        (618, 55), (639, 55),
        // 56 (parrot)
        (537, 56), (568, 56), (581, 56), (613, 56), (633, 56), (653, 56), (663, 56),
    ];

    let mut i = 0;
    while i < PAIRS.len() {
        let (soc, tgt) = PAIRS[i];
        lut[(soc - SOC_LUT_MIN) as usize] = tgt;
        i += 1;
    }
    lut
}

static SOC_TO_TARGET_LUT: [i8; SOC_LUT_LEN] = build_soc_lut();

static CACHED_TARGET: AtomicI32 = AtomicI32::new(DS_TARGET_INVALID);
static CACHED_SOC_ID: AtomicI32 = AtomicI32::new(0);
static TARGET_INIT_LOCK: AtomicI32 = AtomicI32::new(0);

/// O(1) lookup from Qualcomm `soc_id` to `ds_target_t`.
#[inline]
pub fn target_from_soc_id(soc_id: c_int) -> c_int {
    let idx = soc_id.wrapping_sub(SOC_LUT_MIN) as u32;
    if (idx as usize) < SOC_LUT_LEN {
        return SOC_TO_TARGET_LUT[idx as usize] as c_int;
    }
    match soc_id {
        0x0100_026a | 0x0100_027f => DS_TARGET_PAKALA,
        _ => DS_TARGET_INVALID,
    }
}

/// Read a small trimmed ASCII file via raw `open`/`read`/`close`.
fn read_sysfs_file(path_nul: &[u8], out: &mut [u8]) -> Option<usize> {
    if out.is_empty() {
        return None;
    }
    let fd = unsafe { sys::open(path_nul.as_ptr() as *const c_char, O_RDONLY | O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let n = unsafe { sys::read(fd, out.as_mut_ptr().cast(), out.len() - 1) };
    unsafe {
        let _ = sys::close(fd);
    }
    if n <= 0 {
        return None;
    }
    let mut len = n as usize;
    while len > 0 && matches!(out[len - 1], b'\n' | b'\r' | b' ' | b'\t' | 0) {
        len -= 1;
    }
    out[len] = 0;
    Some(len)
}

fn parse_decimal_i32(bytes: &[u8]) -> Option<c_int> {
    let mut i = 0;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let mut neg = false;
    if bytes[i] == b'-' {
        neg = true;
        i += 1;
    } else if bytes[i] == b'+' {
        i += 1;
    }
    let start = i;
    let mut acc: i64 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        acc = acc.saturating_mul(10).saturating_add((bytes[i] - b'0') as i64);
        i += 1;
    }
    if i == start {
        return None;
    }
    Some(if neg { -acc as c_int } else { acc as c_int })
}

/// Read `/sys/devices/soc0/soc_id` with exact stock error/cache semantics.
#[no_mangle]
pub extern "C" fn ds_get_soc_id() -> c_int {
    let mut buf = [0u8; 32];
    match read_sysfs_file(b"/sys/devices/soc0/soc_id\0", &mut buf) {
        Some(len) => {
            let val = parse_decimal_i32(&buf[..len]).unwrap_or(0);
            CACHED_SOC_ID.store(val, Ordering::Relaxed);
            val
        }
        None => CACHED_SOC_ID.load(Ordering::Relaxed),
    }
}

/// Tier 1: Direct `/sys/bus/esoc/devices` scan for external fusion modems (zero `libmdmdetect`).
/// On internal-modem SoCs like SM8735 (`onyx`), `/sys/bus/esoc/devices` is absent or empty
/// and this returns `DS_TARGET_INVALID` immediately.
fn target_from_esoc_sysfs(soc_target: c_int) -> c_int {
    #[repr(C)]
    struct Dirent64 {
        _d_ino: u64,
        _d_off: i64,
        _d_reclen: u16,
        _d_type: u8,
        d_name: [u8; 256],
    }

    let dir = unsafe { sys::opendir(b"/sys/bus/esoc/devices\0".as_ptr() as *const c_char) };
    if dir.is_null() {
        return DS_TARGET_INVALID;
    }

    let mut ext_count = 0usize;
    let mut ext_name = [0u8; 64];
    let mut ext_name_len = 0usize;
    let mut ext_link = [0u8; 64];
    let mut ext_link_len = 0usize;

    loop {
        let ent = unsafe { sys::readdir(dir) as *const Dirent64 };
        if ent.is_null() {
            break;
        }
        let d_name = unsafe { &(*ent).d_name };
        let name_len = d_name.iter().position(|&b| b == 0).unwrap_or(d_name.len());
        let name = &d_name[..name_len];
        if name.is_empty() || name == b"." || name == b".." {
            continue;
        }
        if !name.starts_with(b"esoc") {
            continue;
        }

        // Build `/sys/bus/esoc/devices/<name>/esoc_name` and `esoc_link`.
        let mut path = [0u8; 160];
        let prefix = b"/sys/bus/esoc/devices/";
        let mut pos = 0usize;
        if prefix.len() + name_len + 12 >= path.len() {
            continue;
        }
        path[pos..pos + prefix.len()].copy_from_slice(prefix);
        pos += prefix.len();
        path[pos..pos + name_len].copy_from_slice(name);
        pos += name_len;

        let mut p_name = path;
        let suffix_name = b"/esoc_name\0";
        p_name[pos..pos + suffix_name.len()].copy_from_slice(suffix_name);
        let mut nbuf = [0u8; 64];
        let Some(nlen) = read_sysfs_file(&p_name, &mut nbuf) else {
            continue;
        };

        let mut p_link = path;
        let suffix_link = b"/esoc_link\0";
        p_link[pos..pos + suffix_link.len()].copy_from_slice(suffix_link);
        let mut lbuf = [0u8; 64];
        let llen = read_sysfs_file(&p_link, &mut lbuf).unwrap_or(0);

        ext_count += 1;
        ext_name[..nlen].copy_from_slice(&nbuf[..nlen]);
        ext_name_len = nlen;
        ext_link[..llen].copy_from_slice(&lbuf[..llen]);
        ext_link_len = llen;
    }

    unsafe {
        let _ = sys::closedir(dir);
    }

    if ext_count == 0 {
        return DS_TARGET_INVALID;
    }

    let mdm = &ext_name[..ext_name_len];
    let link = &ext_link[..ext_link_len];

    if mdm == b"MDM9x25" {
        return 12; // mdm
    }
    if mdm == b"MDM9x35" {
        return if link == b"PCIe" || link == b"HSIC+PCIe" {
            13 // fusion4_5_pcie
        } else {
            12 // mdm
        };
    }
    if mdm == b"MDM9x45" && link == b"PCIe" {
        return 24; // fusion_8084_9x45_pcie
    }
    if mdm == b"MDM9x55" && link == b"PCIe" {
        return 28; // fusion_8096_9x55_pcie
    }
    if mdm == b"SDXPOORWILLS" && link == b"PCIe" {
        return 42; // fusion_sdm845_sdx24_pcie
    }
    if mdm == b"SDX50M" {
        return if soc_target == 35 { 41 } else { 40 };
    }
    if mdm == b"SDXLEMUR" {
        return 50; // fusion_waipio_sdxlemur
    }
    if (mdm == b"SDX55M" || mdm == b"SDXPRAIRIE") && soc_target == 35 {
        return 44; // fusion_sda855_sdx55
    }
    DS_TARGET_INVALID
}

/// Tier 3: Android property fallback (`ro.baseband`, `ro.board.platform`, `persist.vendor.data.target`).
pub fn target_from_properties(baseband: &[u8], platform: &[u8], data_target: &[u8]) -> c_int {
    match baseband {
        b"msm" => {
            if data_target == b"dpm1" {
                return 1;
            }
            match platform {
                b"msm8994" => 2,
                b"msm8916" | b"msm8936" | b"msm8939" => 18,
                b"msm8909" | b"msm8609" => 19,
                _ => 1,
            }
        }
        b"apq" => 3,
        b"svlte1" => 4,
        b"svlte2a" => 5,
        b"csfb" => 6,
        b"sglte" => 7,
        b"sglte2" => 8,
        b"dsda" => 9,
        b"dsda2" => 10,
        b"dsda3" => 11,
        b"mdm" | b"mdm2" => {
            if data_target == b"fusion4_5_pcie" {
                13
            } else {
                12
            }
        }
        _ => DS_TARGET_INVALID,
    }
}

fn target_from_android_properties() -> c_int {
    let mut bb = [0u8; 92];
    let mut plat = [0u8; 92];
    let mut dt = [0u8; 92];
    let bb_len = sys::get_system_property(b"ro.baseband\0", &mut bb);
    if bb_len == 0 {
        return DS_TARGET_INVALID;
    }
    let plat_len = sys::get_system_property(b"ro.board.platform\0", &mut plat);
    let dt_len = sys::get_system_property(b"persist.vendor.data.target\0", &mut dt);
    target_from_properties(&bb[..bb_len], &plat[..plat_len], &dt[..dt_len])
}

/// O(1) direct indexed `ds_target_t -> const char *` (`"undefined"` for out-of-range).
#[no_mangle]
pub extern "C" fn ds_get_target_str(target: c_int) -> *const c_char {
    let idx = target as u32 as usize;
    let s = if idx < TARGET_NAMES.len() {
        TARGET_NAMES[idx]
    } else {
        TARGET_NAMES[DS_TARGET_UNDEFINED as usize]
    };
    s.as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn ds_get_target_offtarget() -> c_int {
    DS_TARGET_INVALID
}

/// Atomic double-checked cached 3-tier target detection (`libqmi_client_qmux.so` HOT PATH).
#[no_mangle]
pub extern "C" fn ds_get_target() -> c_int {
    let cached = CACHED_TARGET.load(Ordering::Acquire);
    if cached != DS_TARGET_INVALID {
        return cached;
    }

    // Lightweight spinlock protecting first-time initialization (avoids static pthread mutex init).
    while TARGET_INIT_LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }

    let cached_again = CACHED_TARGET.load(Ordering::Acquire);
    let result = if cached_again != DS_TARGET_INVALID {
        cached_again
    } else {
        let soc_id = ds_get_soc_id();
        let soc_target = target_from_soc_id(soc_id);

        let mut tgt = target_from_esoc_sysfs(soc_target);
        if tgt == DS_TARGET_INVALID {
            tgt = soc_target;
        }
        if tgt == DS_TARGET_INVALID {
            tgt = target_from_android_properties();
        }
        if tgt != DS_TARGET_INVALID {
            CACHED_TARGET.store(tgt, Ordering::Release);
        }
        tgt
    };

    TARGET_INIT_LOCK.store(0, Ordering::Release);
    result
}

/// Prefix-based endpoint ID lookup (`libqmi_client_qmux.so` HOT PATH).
#[no_mangle]
pub unsafe extern "C" fn ds_get_epid(
    net_dev: *const c_char,
    ep_type: *mut c_int,
    epid: *mut c_int,
) {
    if net_dev.is_null() || ep_type.is_null() || epid.is_null() {
        return;
    }
    *ep_type = -1;
    *epid = -1;

    let len = sys::strnlen(net_dev, 16);
    let bytes = core::slice::from_raw_parts(net_dev as *const u8, len);

    if bytes.starts_with(b"rmnet_mhi") {
        *ep_type = DATA_EP_TYPE_PCIE;
        *epid = 4;
    } else if bytes.starts_with(b"rmnet_ipa") {
        *ep_type = DATA_EP_TYPE_EMBEDDED;
        *epid = 1;
    } else if bytes.starts_with(b"rmnet0") {
        *ep_type = DATA_EP_TYPE_BAM_DMUX;
        *epid = 0;
    }
}

#[inline]
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Kernel image type (`1` = debug, `2` = perf, `-1` = error), cached in `global_imtype`.
#[no_mangle]
pub unsafe extern "C" fn ds_get_image_type() -> c_int {
    let target = ds_get_target();
    let cur = ptr::read_volatile(&raw const sys::global_imtype);
    if cur >= 0 {
        return cur;
    }

    let mut u = core::mem::MaybeUninit::<UtsName>::zeroed();
    if sys::uname(u.as_mut_ptr()) != 0 {
        return -1;
    }
    let u = u.assume_init();
    let rel_len = u
        .release
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(u.release.len());
    let release = core::slice::from_raw_parts(u.release.as_ptr() as *const u8, rel_len);

    // Ghidra-verified bitmask 0x009b800000000000ULL: {47, 48, 49, 51, 52, 55}.
    const MODERN_MASK: u64 = 0x009b_8000_0000_0000;
    let is_modern = (target as u32) < 64 && ((MODERN_MASK >> (target as u32)) & 1) != 0;

    let imtype = if is_modern {
        if contains_bytes(release, b"debug") || contains_bytes(release, b"consolidate") {
            1
        } else {
            2
        }
    } else if contains_bytes(release, b"perf+") {
        2
    } else {
        1
    };

    ptr::write_volatile(&raw mut sys::global_imtype, imtype);
    imtype
}

#[no_mangle]
pub unsafe extern "C" fn ds_get_kernel_version(buf: *mut c_char, buf_len: c_uint) -> c_int {
    if buf.is_null() || buf_len < 2 {
        return -1;
    }
    neon::ds_memset(buf as *mut u8, 0, buf_len as usize);

    let mut u = core::mem::MaybeUninit::<UtsName>::zeroed();
    if sys::uname(u.as_mut_ptr()) != 0 {
        return -1;
    }
    let u = u.assume_init();
    let rel_len = u
        .release
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(u.release.len());
    let copy_len = rel_len.min((buf_len as usize) - 1);
    if copy_len > 0 {
        ptr::copy_nonoverlapping(u.release.as_ptr() as *const u8, buf as *mut u8, copy_len);
    }
    *buf.add(copy_len) = 0;
    0
}
