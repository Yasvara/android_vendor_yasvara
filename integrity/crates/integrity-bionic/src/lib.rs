// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

//! `#![no_std]` zero-alloc, zero-TLS, lock-free Rust implementation of Bionic's Yasvara
//! property-hiding & spoofing hooks (`libc.so` only).
//!
//! Linked directly into `libc_common_shared` (`no_stdlibs: true`, identical to AOSP's
//! `libicu4x_bionic`). All policy, tables, prefix/suffix matchers, canonical digest validation,
//! and flavor normalization come straight from `yasvara_integrity_core` (Single Source of Truth).

#![no_std]

#[cfg(feature = "panic_abort")]
#[panic_handler]
fn panic_abort(_info: &core::panic::PanicInfo) -> ! {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        // Immediate hardware trap instead of spinning 100% CPU inside libc.so.
        core::arch::asm!("brk #1", options(noreturn));
    }
    #[cfg(not(target_arch = "aarch64"))]
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(feature = "panic_abort")]
#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

use core::ffi::{c_char, c_int};
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use yasvara_integrity_core::contract::{
    AID_APP_START, AID_USER_OFFSET, AID_WEBVIEW_ZYGOTE, PROP_OVERRIDE_MAX, PROP_VALUE_MAX,
};
use yasvara_integrity_core::digest::is_canonical_hex;
use yasvara_integrity_core::prop_policy::{
    assemble_fingerprint, boot_story_value_cstr, build_identity_story_cstr, classify_app_cmdline,
    cmdline_is_collector, cmdline_is_placeholder, cmdline_is_rkp_mfg_exempt, cmdline_is_zygote,
    csv_contains_token, find_boot_story, find_collector_story_cstr, is_boot_digest_prop,
    is_eng_incremental, is_hidden_marker, is_pif_staging, is_product_manufacturer_prop,
    is_rkp_mfg_staging, normalize_build_flavor, parse_fingerprint_product,
    parse_fingerprint_segments,
    staging_for_identity_cstr, PropVerdict, ROLE_APP, ROLE_COLLECTOR, ROLE_NONE,
    ROLE_RKP_MFG_EXEMPT, ROLE_RKP_MFG_TARGET, ROLE_VENDING,
};
use yasvara_integrity_core::version::patch_date_to_utc_seconds;

// Thin platform primitives provided by `bionic/libc/bionic/system_property_api.cpp` &
// `yasvara_prop_hide.cpp` (or by the host test harness).
extern "C" {
    fn yasvara_prop_raw_get(name: *const c_char, value: *mut c_char) -> c_int;
    fn yasvara_prop_raw_get_ro(name: *const c_char) -> *const c_char;
    fn yasvara_prop_area_serial() -> u32;
    fn yasvara_bionic_getpid() -> c_int;
    fn yasvara_bionic_getuid() -> u32;
    fn yasvara_bionic_read_cmdline(out: *mut u8, out_size: usize) -> bool;
}

const K_BOOT_DIGEST_PROP: &[u8] = b"ro.yasvara.boot.digest\0";
const K_STEALTH_PROP: &[u8] = b"persist.sys.yasvara.stealth\0";
const K_PIF_ENABLED_PROP: &[u8] = b"persist.sys.yasvara.pif.enabled\0";
const K_LEGACY_PIF_PROP: &[u8] = b"persist.sys.yasvara.pif\0";
const K_TRICKY_PROP: &[u8] = b"persist.sys.yasvara.trickystore\0";
const K_PATCH_OVERRIDE_PROP: &[u8] = b"persist.sys.yasvara.trickystore.patch_override\0";
const K_RO_FINGERPRINT_PROP: &[u8] = b"ro.build.fingerprint\0";
const K_RO_SECURITY_PATCH_PROP: &[u8] = b"ro.build.version.security_patch\0";
const K_RO_VENDOR_DEVICE_PROP: &[u8] = b"ro.product.vendor.device\0";
const K_RO_DEVICE_PROP: &[u8] = b"ro.product.device\0";
const K_PIF_DEVICE_PROP: &[u8] = b"persist.sys.yasvara.pif.device\0";
const K_PIF_SECURITY_PATCH_PROP: &[u8] = b"persist.sys.yasvara.pif.security_patch\0";
const K_RKP_MFG_PROP: &[u8] = b"persist.sys.yasvara.rkp_manufacturer\0";
const K_RKP_EXEMPT_SLOTS: [&[u8]; 8] = [
    b"persist.sys.yasvara.rkp_exempt.0\0",
    b"persist.sys.yasvara.rkp_exempt.1\0",
    b"persist.sys.yasvara.rkp_exempt.2\0",
    b"persist.sys.yasvara.rkp_exempt.3\0",
    b"persist.sys.yasvara.rkp_exempt.4\0",
    b"persist.sys.yasvara.rkp_exempt.5\0",
    b"persist.sys.yasvara.rkp_exempt.6\0",
    b"persist.sys.yasvara.rkp_exempt.7\0",
];
const K_PIF_FINGERPRINT_PROP: &[u8] = b"persist.sys.yasvara.pif.fingerprint\0";
const K_EMPTY_CSTR: &[u8] = b"\0";

const K_FP_COMPONENTS: [&[u8]; 8] = [
    b"persist.sys.yasvara.pif.brand\0",
    b"persist.sys.yasvara.pif.name\0",
    b"persist.sys.yasvara.pif.device\0",
    b"persist.sys.yasvara.pif.release\0",
    b"persist.sys.yasvara.pif.build_id\0",
    b"persist.sys.yasvara.pif.incremental\0",
    b"persist.sys.yasvara.pif.build_type\0",
    b"persist.sys.yasvara.pif.build_tags\0",
];

// ---------------------------------------------------------------------------
// Lock-free PID-cached ProcessRole & append-only .bss string intern pool
// ---------------------------------------------------------------------------

// Single-word packed `(pid << 32) | role` so hotpath reads cost 1 relaxed `ldr` (zero `ldar`).
static CACHED_PID_ROLE: AtomicU64 = AtomicU64::new(u64::MAX);

// Lock-free AreaSerial-keyed policy toggle cache (invalidates automatically on any prop write
// or fork; bypassed when AreaSerial() == 0 so uninitialized/host mocks stay live).
const FLAG_STEALTH: u32 = 1 << 0;
const FLAG_PIF: u32 = 1 << 1;
const FLAG_HAS_RKP_MFG: u32 = 1 << 2;
const FLAG_PIF_EVALUATED: u32 = 1 << 3;

// Packed `(serial << 32) | (pid << 8) | flags` for PID < 2^24 (4x Linux PID_MAX_LIMIT).
static CACHED_FLAGS_PACKED: AtomicU64 = AtomicU64::new(0);
static CACHED_DIGEST_PID: AtomicI32 = AtomicI32::new(-1);
static CACHED_DIGEST_SERIAL: AtomicU32 = AtomicU32::new(0);
static CACHED_DIGEST_PTR: AtomicPtr<c_char> = AtomicPtr::new(ptr::null_mut());

const INTERN_POOL_BYTES: usize = 8192;
const MAX_INTERN_STRINGS: usize = 128;

// SAFETY: Every byte range `[off..off+len]` is exclusively reserved via CAS on `INTERN_OFFSET`,
// fully initialized before its pointer is published with `Ordering::Release` in `INTERN_PTRS`,
// and immutable forever after. Zero mutexes, zero ELF TLS, zero heap allocation.
#[repr(transparent)]
struct SyncPool(core::cell::UnsafeCell<[u8; INTERN_POOL_BYTES]>);
unsafe impl Sync for SyncPool {}

static INTERN_POOL: SyncPool = SyncPool(core::cell::UnsafeCell::new([0u8; INTERN_POOL_BYTES]));
static INTERN_OFFSET: AtomicUsize = AtomicUsize::new(0);
static INTERN_PTRS: [AtomicPtr<u8>; MAX_INTERN_STRINGS] = {
    const NULL: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
    [NULL; MAX_INTERN_STRINGS]
};

#[inline(always)]
unsafe fn may_intercept_cstr(p: *const c_char) -> bool {
    if p.is_null() || (p as usize) < 0x1000 {
        return false;
    }
    // SAFETY: Caller guarantees valid NUL-terminated C string above low guard page.
    // Short-circuits left-to-right so 1-2 byte strings never read past NUL.
    let b0 = unsafe { *(p as *const u8) };
    match b0 {
        b'r' => unsafe { *(p.add(1) as *const u8) == b'o' && *(p.add(2) as *const u8) == b'.' },
        b'p' => unsafe { *(p.add(1) as *const u8) == b'e' && *(p.add(2) as *const u8) == b'r' },
        b'i' => unsafe { *(p.add(1) as *const u8) == b'n' && *(p.add(2) as *const u8) == b'i' },
        b's' => unsafe {
            let b1 = *(p.add(1) as *const u8);
            (b1 == b'y' && *(p.add(2) as *const u8) == b's')
                || (b1 == b'e' && *(p.add(2) as *const u8) == b'r')
        },
        b'v' => unsafe { *(p.add(1) as *const u8) == b'e' && *(p.add(2) as *const u8) == b'n' },
        b'd' => unsafe {
            *(p.add(1) as *const u8) == b'e' && {
                let b2 = *(p.add(2) as *const u8);
                b2 == b'v' || b2 == b'b'
            }
        },
        b'y' => unsafe { *(p.add(1) as *const u8) == b'a' && *(p.add(2) as *const u8) == b's' },
        _ => false,
    }
}

/// Fast-path filter for `ro.*` properties on normal apps (`!ROLE_COLLECTOR && !ROLE_RKP_MFG_TARGET`).
/// Returns `false` iff `bytes` (guaranteed `ro.` prefix) cannot match any hidden marker,
/// boot story, build identity story, `.build.flavor`, or `.build.version.incremental`.
#[inline(always)]
fn normal_app_ro_maybe_affected(bytes: &[u8]) -> bool {
    if bytes.len() < 5 {
        return false;
    }
    let c3 = bytes[3];
    if matches!(c3, b'b' | b'c' | b'e' | b'l' | b'm' | b's' | b'v' | b'y') {
        return true;
    }
    let last = bytes[bytes.len() - 1];
    matches!(last, b'e' | b'r' | b's' | b't') || (last == b'l' && bytes.len() > 26)
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn cstr_len_neon_512(p: *const u8) -> usize {
    use core::arch::aarch64::{
        vceqzq_u8, vget_lane_u64, vld1q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshrn_n_u16,
    };
    let addr = p as usize;
    let misalign = addr & 15;
    let mut cur = (addr & !15) as *const u8;

    // 16-byte aligned load never crosses a 4 KiB page boundary.
    let v = unsafe { vld1q_u8(cur) };
    let eq0 = unsafe { vceqzq_u8(v) };
    let narrow = unsafe { vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq0)) };
    let mask = unsafe { vget_lane_u64::<0>(vreinterpret_u64_u8(narrow)) } >> (misalign * 4);
    if mask != 0 {
        return (mask.trailing_zeros() >> 2) as usize;
    }

    let mut scanned = 16 - misalign;
    cur = unsafe { cur.add(16) };
    while scanned < 512 {
        let v = unsafe { vld1q_u8(cur) };
        let eq0 = unsafe { vceqzq_u8(v) };
        let narrow = unsafe { vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq0)) };
        let mask = unsafe { vget_lane_u64::<0>(vreinterpret_u64_u8(narrow)) };
        if mask != 0 {
            let n = scanned + ((mask.trailing_zeros() >> 2) as usize);
            return if n < 512 { n } else { 512 };
        }
        cur = unsafe { cur.add(16) };
        scanned += 16;
    }
    512
}

#[inline(always)]
unsafe fn cstr_bytes<'a>(p: *const c_char) -> Option<&'a [u8]> {
    if p.is_null() || (p as usize) < 0x1000 {
        return None;
    }
    #[cfg(target_arch = "aarch64")]
    let len = unsafe { cstr_len_neon_512(p as *const u8) };
    #[cfg(not(target_arch = "aarch64"))]
    let len = {
        let mut n = 0usize;
        // Bounded scan to prevent runaway reads on malformed pointers.
        while n < 512 {
            // SAFETY: Caller guarantees valid C string pointer above low guard page.
            if unsafe { *p.add(n) } == 0 {
                break;
            }
            n += 1;
        }
        n
    };
    // SAFETY: `p` is valid for `len` bytes.
    Some(unsafe { core::slice::from_raw_parts(p as *const u8, len) })
}

#[inline(always)]
unsafe fn copy_cstr_len(dst: *mut c_char, dst_size: usize, src_bytes: &[u8]) -> c_int {
    if dst.is_null() || dst_size == 0 {
        return 0;
    }
    let max_copy = dst_size - 1;
    let n = if src_bytes.len() < max_copy { src_bytes.len() } else { max_copy };
    // SAFETY: Caller guarantees `dst` has capacity `dst_size`.
    unsafe {
        ptr::copy_nonoverlapping(src_bytes.as_ptr(), dst as *mut u8, n);
        *dst.add(n) = 0;
    }
    n as c_int
}

#[inline(always)]
unsafe fn copy_cstr(dst: *mut c_char, dst_size: usize, src_bytes: &[u8]) {
    let _ = unsafe { copy_cstr_len(dst, dst_size, src_bytes) };
}

#[inline]
fn raw_get_prop<'a>(name_cstr: &[u8], buf: &'a mut [u8; PROP_VALUE_MAX]) -> Option<&'a [u8]> {
    // SAFETY: `name_cstr` is NUL-terminated; `buf` has PROP_VALUE_MAX capacity.
    let len = unsafe {
        yasvara_prop_raw_get(name_cstr.as_ptr() as *const c_char, buf.as_mut_ptr() as *mut c_char)
    };
    if len <= 0 {
        return None;
    }
    let n = (len as usize).min(PROP_VALUE_MAX - 1);
    Some(&buf[..n])
}

fn intern_override_bytes(s: &[u8]) -> *const c_char {
    // Fast scan for an already-interned identical string.
    let mut i = 0;
    while i < MAX_INTERN_STRINGS {
        let cur = INTERN_PTRS[i].load(Ordering::Acquire);
        if cur.is_null() {
            break;
        }
        // SAFETY: Every non-null entry points to an immutable NUL-terminated slice in INTERN_POOL.
        if let Some(existing) = unsafe { cstr_bytes(cur as *const c_char) } {
            if existing == s {
                return cur as *const c_char;
            }
        }
        i += 1;
    }

    let needed = s.len() + 1;
    let mut off = INTERN_OFFSET.load(Ordering::Acquire);
    loop {
        if off > INTERN_POOL_BYTES || needed > INTERN_POOL_BYTES - off {
            return K_EMPTY_CSTR.as_ptr() as *const c_char;
        }
        match INTERN_OFFSET.compare_exchange_weak(
            off,
            off + needed,
            Ordering::Acquire,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => off = actual,
        }
    }

    // SAFETY: Exclusive reservation `[off..off+needed]` inside `INTERN_POOL`.
    let dst = unsafe {
        let base = (*INTERN_POOL.0.get()).as_mut_ptr().add(off);
        ptr::copy_nonoverlapping(s.as_ptr(), base, s.len());
        *base.add(s.len()) = 0;
        base
    };

    let mut slot = 0;
    while slot < MAX_INTERN_STRINGS {
        match INTERN_PTRS[slot].compare_exchange(
            ptr::null_mut(),
            dst,
            Ordering::Release,
            Ordering::Acquire,
        ) {
            Ok(_) => return dst as *const c_char,
            Err(existing_ptr) => {
                if !existing_ptr.is_null() {
                    // SAFETY: Published immutable C string in `INTERN_POOL`.
                    if let Some(existing) = unsafe { cstr_bytes(existing_ptr as *const c_char) } {
                        if existing == s {
                            let _ = INTERN_OFFSET.compare_exchange(
                                off + needed,
                                off,
                                Ordering::AcqRel,
                                Ordering::Relaxed,
                            );
                            return existing_ptr as *const c_char;
                        }
                    }
                }
            }
        }
        slot += 1;
    }
    K_EMPTY_CSTR.as_ptr() as *const c_char
}

fn is_dynamic_rkp_exempt(name: &[u8]) -> bool {
    let mut buf = [0u8; PROP_VALUE_MAX];
    let mut i = 0usize;
    while i < K_RKP_EXEMPT_SLOTS.len() {
        let Some(slot) = raw_get_prop(K_RKP_EXEMPT_SLOTS[i], &mut buf) else {
            break;
        };
        if csv_contains_token(slot, name) {
            return true;
        }
        i += 1;
    }
    false
}

#[inline(always)]
fn resolve_role_with_pid(cur: i32) -> i32 {
    let packed = CACHED_PID_ROLE.load(Ordering::Relaxed);
    if (packed >> 32) as u32 == cur as u32 {
        return (packed as u32) as i32;
    }
    resolve_process_role_and_pid_slow(cur).0
}

#[inline(always)]
fn resolve_process_role_and_pid() -> (i32, i32) {
    // SAFETY: External libc/host syscall trampoline.
    let cur = unsafe { yasvara_bionic_getpid() };
    (resolve_role_with_pid(cur), cur)
}

#[cold]
#[inline(never)]
fn resolve_process_role_and_pid_slow(cur: i32) -> (i32, i32) {
    // SAFETY: External libc/host syscall trampoline.
    let app_id = unsafe { yasvara_bionic_getuid() } % AID_USER_OFFSET;
    let mut cmdline = [0u8; 256];
    if app_id < AID_APP_START {
        if cur == 1 || (app_id != 0 && app_id != AID_WEBVIEW_ZYGOTE) {
            CACHED_PID_ROLE.store(
                ((cur as u32 as u64) << 32) | (ROLE_NONE as u32 as u64),
                Ordering::Relaxed,
            );
            return (ROLE_NONE, cur);
        }
        // SAFETY: `cmdline` is a valid writable stack buffer.
        if unsafe { yasvara_bionic_read_cmdline(cmdline.as_mut_ptr(), cmdline.len()) } {
            let name = slice_until_nul(&cmdline);
            if !cmdline_is_zygote(name) && !cmdline_is_placeholder(name) {
                CACHED_PID_ROLE.store(
                    ((cur as u32 as u64) << 32) | (ROLE_NONE as u32 as u64),
                    Ordering::Relaxed,
                );
            }
        }
        return (ROLE_NONE, cur);
    }

    // SAFETY: `cmdline` is a valid writable stack buffer.
    if !unsafe { yasvara_bionic_read_cmdline(cmdline.as_mut_ptr(), cmdline.len()) } {
        return (ROLE_NONE, cur);
    }
    let name = slice_until_nul(&cmdline);
    let mut role = classify_app_cmdline(name);
    if role == ROLE_NONE {
        return (ROLE_NONE, cur);
    }
    if (role & (ROLE_COLLECTOR | ROLE_RKP_MFG_EXEMPT)) == 0 && is_dynamic_rkp_exempt(name) {
        role |= ROLE_RKP_MFG_EXEMPT;
    }
    CACHED_PID_ROLE.store(
        ((cur as u32 as u64) << 32) | (role as u32 as u64),
        Ordering::Relaxed,
    );
    (role, cur)
}

#[inline]
fn slice_until_nul(buf: &[u8]) -> &[u8] {
    let mut n = 0;
    while n < buf.len() && buf[n] != 0 {
        n += 1;
    }
    &buf[..n]
}

fn compute_policy_flags(include_pif: bool) -> u32 {
    let mut buf = [0u8; PROP_VALUE_MAX];
    let stealth = if let Some(v) = raw_get_prop(K_STEALTH_PROP, &mut buf) {
        v[0] != b'0'
    } else if let Some(v) = raw_get_prop(K_LEGACY_PIF_PROP, &mut buf) {
        v[0] != b'0'
    } else {
        true
    };
    let tricky = match raw_get_prop(K_TRICKY_PROP, &mut buf) {
        Some(v) => v[0] != b'0',
        None => true,
    };
    let has_rkp_mfg = tricky && raw_get_prop(K_RKP_MFG_PROP, &mut buf).is_some();

    let mut bits = 0u32;
    if stealth {
        bits |= FLAG_STEALTH;
    }
    if include_pif {
        // Only collectors (GMS/Play Store) hold SELinux read access on yasvara_pif_prop;
        // skipping this read for ordinary apps avoids spurious avc denials in logcat.
        let pif = if let Some(v) = raw_get_prop(K_PIF_ENABLED_PROP, &mut buf) {
            v[0] != b'0'
        } else {
            stealth
        };
        bits |= FLAG_PIF_EVALUATED;
        if pif {
            bits |= FLAG_PIF;
        }
    }
    if has_rkp_mfg {
        bits |= FLAG_HAS_RKP_MFG;
    }
    bits
}

#[inline(always)]
fn cached_policy_flags_with_serial(cur_pid: i32, serial: u32, need_pif: bool) -> u32 {
    let pid_u = cur_pid as u32;
    if serial != 0 && pid_u < (1 << 24) {
        let key = ((serial as u64) << 24) | (pid_u as u64);
        let packed = CACHED_FLAGS_PACKED.load(Ordering::Relaxed);
        if (packed >> 8) == key {
            let cached = (packed & 0xff) as u32;
            if !need_pif || (cached & FLAG_PIF_EVALUATED) != 0 {
                return cached;
            }
        }
        return cached_policy_flags_slow(serial, pid_u, need_pif);
    }
    compute_policy_flags_cold(need_pif)
}

#[inline(always)]
fn cached_policy_flags(cur_pid: i32, need_pif: bool) -> u32 {
    // SAFETY: External libc/host trampoline returning atomic global property serial.
    let serial = unsafe { yasvara_prop_area_serial() };
    cached_policy_flags_with_serial(cur_pid, serial, need_pif)
}

#[cold]
#[inline(never)]
fn compute_policy_flags_cold(need_pif: bool) -> u32 {
    compute_policy_flags(need_pif)
}

#[cold]
#[inline(never)]
fn cached_policy_flags_slow(serial: u32, pid_u: u32, need_pif: bool) -> u32 {
    let flags = compute_policy_flags(need_pif);
    CACHED_FLAGS_PACKED.store(
        ((serial as u64) << 32) | ((pid_u as u64) << 8) | ((flags & 0xff) as u64),
        Ordering::Relaxed,
    );
    flags
}

/// Returns the immutable mapped RO pointer to `ro.yasvara.boot.digest` iff it is a valid
/// canonical 64/128 lowercase non-zero hex digest. Cached per `(pid, AreaSerial)`.
fn canonical_boot_digest_ptr() -> *const c_char {
    let serial = unsafe { yasvara_prop_area_serial() };
    let cur_pid = if serial != 0 { unsafe { yasvara_bionic_getpid() } } else { -1 };
    if serial != 0
        && CACHED_DIGEST_SERIAL.load(Ordering::Acquire) == serial
        && CACHED_DIGEST_PID.load(Ordering::Relaxed) == cur_pid
    {
        return CACHED_DIGEST_PTR.load(Ordering::Relaxed);
    }
    // SAFETY: NUL-terminated static property name.
    let ptr = unsafe { yasvara_prop_raw_get_ro(K_BOOT_DIGEST_PROP.as_ptr() as *const c_char) };
    let res = match unsafe { cstr_bytes(ptr) } {
        Some(bytes) if is_canonical_hex(bytes) => ptr,
        _ => ptr::null(),
    };
    if serial != 0 {
        CACHED_DIGEST_PTR.store(res as *mut c_char, Ordering::Relaxed);
        CACHED_DIGEST_PID.store(cur_pid, Ordering::Relaxed);
        CACHED_DIGEST_SERIAL.store(serial, Ordering::Release);
    }
    res
}

unsafe fn emit_dynamic(
    val: &[u8],
    buffer: *mut c_char,
    size: usize,
    intern: bool,
) -> *const c_char {
    if !buffer.is_null() {
        // SAFETY: Caller guarantees `buffer` holds `size` bytes.
        unsafe { copy_cstr(buffer, size, val) };
    }
    if intern {
        intern_override_bytes(val)
    } else {
        buffer as *const c_char
    }
}

unsafe fn rkp_manufacturer_override(
    role: i32,
    flags: u32,
    name: &[u8],
    buffer: *mut c_char,
    size: usize,
    intern: bool,
) -> *const c_char {
    if (role & ROLE_RKP_MFG_TARGET) == 0 || (role & (ROLE_COLLECTOR | ROLE_RKP_MFG_EXEMPT)) != 0 {
        return ptr::null();
    }
    if (flags & FLAG_HAS_RKP_MFG) == 0 || !is_product_manufacturer_prop(name) {
        return ptr::null();
    }
    let mut raw = [0u8; PROP_VALUE_MAX];
    let Some(mfg) = raw_get_prop(K_RKP_MFG_PROP, &mut raw) else {
        return ptr::null();
    };
    // SAFETY: Caller upholds `buffer`/`size` contract.
    unsafe { emit_dynamic(mfg, buffer, size, intern) }
}

unsafe fn assemble_pif_fingerprint_into(out: &mut [u8; PROP_OVERRIDE_MAX]) -> Option<usize> {
    let mut b0 = [0u8; PROP_VALUE_MAX];
    let mut b1 = [0u8; PROP_VALUE_MAX];
    let mut b2 = [0u8; PROP_VALUE_MAX];
    let mut b3 = [0u8; PROP_VALUE_MAX];
    let mut b4 = [0u8; PROP_VALUE_MAX];
    let mut b5 = [0u8; PROP_VALUE_MAX];
    let mut b6 = [0u8; PROP_VALUE_MAX];
    let mut b7 = [0u8; PROP_VALUE_MAX];
    let parts = [
        raw_get_prop(K_FP_COMPONENTS[0], &mut b0)?,
        raw_get_prop(K_FP_COMPONENTS[1], &mut b1)?,
        raw_get_prop(K_FP_COMPONENTS[2], &mut b2)?,
        raw_get_prop(K_FP_COMPONENTS[3], &mut b3)?,
        raw_get_prop(K_FP_COMPONENTS[4], &mut b4)?,
        raw_get_prop(K_FP_COMPONENTS[5], &mut b5)?,
        raw_get_prop(K_FP_COMPONENTS[6], &mut b6)?,
        raw_get_prop(K_FP_COMPONENTS[7], &mut b7)?,
    ];
    assemble_fingerprint(parts, out)
}

#[inline]
fn parse_two_digit_u8(val: &[u8]) -> Option<u8> {
    if val.len() != 2 || !val[0].is_ascii_digit() || !val[1].is_ascii_digit() {
        return None;
    }
    Some((val[0] - b'0') * 10 + (val[1] - b'0'))
}

#[inline]
fn is_grf_sdk_value(val: &[u8]) -> bool {
    parse_two_digit_u8(val).is_some_and(|sdk| sdk >= 35)
}

fn format_u64_ascii(mut n: u64, out: &mut [u8; 24]) -> &[u8] {
    if n == 0 {
        out[0] = b'0';
        return &out[..1];
    }
    let mut rev = [0u8; 24];
    let mut len = 0usize;
    while n > 0 && len < rev.len() {
        rev[len] = b'0' + (n % 10) as u8;
        n /= 10;
        len += 1;
    }
    let mut i = 0usize;
    while i < len {
        out[i] = rev[len - 1 - i];
        i += 1;
    }
    &out[..len]
}

fn is_same_device_pif() -> bool {
    let mut pif_buf = [0u8; PROP_VALUE_MAX];
    let Some(pif_dev) = raw_get_prop(K_PIF_DEVICE_PROP, &mut pif_buf) else {
        return false;
    };
    let host_ptr = unsafe { yasvara_prop_raw_get_ro(K_RO_VENDOR_DEVICE_PROP.as_ptr() as *const c_char) };
    let host_dev = unsafe { cstr_bytes(host_ptr) }.filter(|b| !b.is_empty()).or_else(|| {
        let p = unsafe { yasvara_prop_raw_get_ro(K_RO_DEVICE_PROP.as_ptr() as *const c_char) };
        unsafe { cstr_bytes(p) }.filter(|b| !b.is_empty())
    });
    host_dev.is_some_and(|h| h == pif_dev)
}

unsafe fn story_override(
    role: i32,
    flags: u32,
    name: &[u8],
    name_ptr: *const c_char,
    buffer: *mut c_char,
    size: usize,
    intern: bool,
) -> *const c_char {
    if let Some(idx) = find_boot_story(name) {
        if let Some(cstr) = boot_story_value_cstr(idx) {
            return cstr.as_ptr() as *const c_char;
        }
    }
    if name.len() < 3 || &name[..3] != b"ro." {
        return ptr::null();
    }
    if let Some(cstr) = build_identity_story_cstr(name) {
        return cstr.as_ptr() as *const c_char;
    }

    if (role & ROLE_COLLECTOR) != 0 {
        if let Some(cstr) = find_collector_story_cstr(name) {
            return cstr.as_ptr() as *const c_char;
        }
        let same_dev = is_same_device_pif();
        let vending_stock = (role & ROLE_VENDING) != 0 && !same_dev;
        if (flags & FLAG_PIF) != 0 && !vending_stock {
            if name.len() > 18 && &name[name.len() - 18..] == b".build.fingerprint" {
                let mut raw = [0u8; PROP_VALUE_MAX];
                if let Some(fp) = raw_get_prop(K_PIF_FINGERPRINT_PROP, &mut raw) {
                    // SAFETY: Caller upholds `buffer`/`size` contract.
                    return unsafe { emit_dynamic(fp, buffer, size, intern) };
                }
                let mut assembled = [0u8; PROP_OVERRIDE_MAX];
                let limit = size.min(PROP_OVERRIDE_MAX);
                if let Some(n) = unsafe { assemble_pif_fingerprint_into(&mut assembled) } {
                    if n < limit {
                        // SAFETY: Caller upholds `buffer`/`size` contract.
                        return unsafe { emit_dynamic(&assembled[..n], buffer, size, intern) };
                    }
                    // Oversized (>=92B) PIF fingerprint cannot fit in legacy 92-byte
                    // __system_property_get buffers: return empty string (AOSP kLongFlag
                    // semantics) rather than falling through to leak the real host fingerprint.
                    // SAFETY: Caller upholds `buffer`/`size` contract.
                    return unsafe { emit_dynamic(b"", buffer, size, intern) };
                }
            }
            if name.len() > 15 && &name[name.len() - 15..] == b".build.date.utc" {
                let mut sp_buf = [0u8; PROP_VALUE_MAX];
                if let Some(sp) = raw_get_prop(K_PIF_SECURITY_PATCH_PROP, &mut sp_buf) {
                    if let Ok(sp_str) = core::str::from_utf8(sp) {
                        if let Some(utc) = patch_date_to_utc_seconds(sp_str) {
                            let mut num_buf = [0u8; 24];
                            let ascii = format_u64_ascii(utc, &mut num_buf);
                            // SAFETY: Caller upholds `buffer`/`size` contract.
                            return unsafe { emit_dynamic(ascii, buffer, size, intern) };
                        }
                    }
                }
            }
            if !same_dev {
                if name == b"ro.bootloader" {
                    let mut dev_buf = [0u8; PROP_VALUE_MAX];
                    if let Some(dev) = raw_get_prop(K_PIF_DEVICE_PROP, &mut dev_buf) {
                        let mut bl = [0u8; PROP_VALUE_MAX];
                        let needed = dev.len() + 4;
                        if needed < bl.len() {
                            bl[..dev.len()].copy_from_slice(dev);
                            bl[dev.len()..needed].copy_from_slice(b"-1.0");
                            // SAFETY: Caller upholds `buffer`/`size` contract.
                            return unsafe { emit_dynamic(&bl[..needed], buffer, size, intern) };
                        }
                    }
                } else if name == b"ro.product.board"
                    || name == b"ro.hardware"
                    || name == b"ro.boot.hardware"
                    || name == b"ro.boot.hardware.sku"
                    || name == b"ro.boot.product.hardware.sku"
                {
                    let mut dev_buf = [0u8; PROP_VALUE_MAX];
                    if let Some(dev) = raw_get_prop(K_PIF_DEVICE_PROP, &mut dev_buf) {
                        // SAFETY: Caller upholds `buffer`/`size` contract.
                        return unsafe { emit_dynamic(dev, buffer, size, intern) };
                    }
                }
            }
            if let Some(staging_cstr) = staging_for_identity_cstr(name) {
                let mut raw = [0u8; PROP_VALUE_MAX];
                if let Some(val) = raw_get_prop(staging_cstr, &mut raw) {
                    if name == b"ro.board.first_api_level" {
                        if same_dev {
                            // Preserve native GRF ro.board.first_api_level (e.g. 202404) on
                            // same-device PIF (e.g. HOS4 on onyx).
                            return ptr::null();
                        }
                        // Match PlayIntegrityFork v19 enforced prop check for foreign PIF profiles
                        // while keeping ro.product.first_api_level at DEVICE_INITIAL_SDK_INT.
                        // SAFETY: Caller upholds `buffer`/`size` contract.
                        return unsafe { emit_dynamic(b"32", buffer, size, intern) };
                    }
                    // Android 15+ GRF devices store 6-digit YYYYMM (e.g. 202404) in
                    // ro.vendor/odm.first_api_level; never overwrite with a 2-digit SDK >= 35.
                    if name.len() > 16
                        && &name[name.len() - 16..] == b".first_api_level"
                        && name != b"ro.product.first_api_level"
                        && is_grf_sdk_value(val)
                    {
                        return ptr::null();
                    }
                    // SAFETY: Caller upholds `buffer`/`size` contract.
                    return unsafe { emit_dynamic(val, buffer, size, intern) };
                }
            }
        } else {
            // Foreign-device PIF with stock Play Store UI: still serve PIF first_api_level &
            // board.first_api_level=32 to Vending's ahbr.java (bxyq) while keeping Build.* stock.
            if (flags & FLAG_PIF) != 0 && vending_stock {
                if name == b"ro.board.first_api_level" {
                    return unsafe { emit_dynamic(b"32", buffer, size, intern) };
                }
                if name == b"ro.product.first_api_level" {
                    let mut raw = [0u8; PROP_VALUE_MAX];
                    if let Some(val) =
                        raw_get_prop(b"persist.sys.yasvara.pif.first_api_level\0", &mut raw)
                    {
                        return unsafe { emit_dynamic(val, buffer, size, intern) };
                    }
                }
            }
            // Stock-fingerprint collector alignment (PIF off or foreign-PIF Vending): keep native Bionic props
            // byte-for-byte consistent with Java Build.* and KeyMint attestation cert.
            if name.len() > 15 && &name[name.len() - 15..] == b".security_patch" {
                let mut raw = [0u8; PROP_VALUE_MAX];
                if let Some(po) = raw_get_prop(K_PATCH_OVERRIDE_PROP, &mut raw) {
                    return unsafe { emit_dynamic(po, buffer, size, intern) };
                }
                if name != b"ro.build.version.security_patch" {
                    let sp_ptr = unsafe {
                        yasvara_prop_raw_get_ro(K_RO_SECURITY_PATCH_PROP.as_ptr() as *const c_char)
                    };
                    if let Some(sp) = unsafe { cstr_bytes(sp_ptr) } {
                        if !sp.is_empty() {
                            return unsafe { emit_dynamic(sp, buffer, size, intern) };
                        }
                    }
                }
            }
            let fp_ptr = unsafe {
                yasvara_prop_raw_get_ro(K_RO_FINGERPRINT_PROP.as_ptr() as *const c_char)
            };
            if let Some(fp) = unsafe { cstr_bytes(fp_ptr) } {
                if name.len() > 18
                    && &name[name.len() - 18..] == b".build.fingerprint"
                    && name != b"ro.build.fingerprint"
                {
                    return unsafe { emit_dynamic(fp, buffer, size, intern) };
                }
                if name.len() > 13 && &name[name.len() - 13..] == b".build.flavor" {
                    if let Some(product) = parse_fingerprint_product(fp) {
                        let mut flavor = [0u8; PROP_OVERRIDE_MAX];
                        let needed = product.len() + 5;
                        if needed < flavor.len() {
                            flavor[..product.len()].copy_from_slice(product);
                            flavor[product.len()..needed].copy_from_slice(b"-user");
                            // SAFETY: Caller upholds `buffer`/`size` contract.
                            return unsafe { emit_dynamic(&flavor[..needed], buffer, size, intern) };
                        }
                    }
                }
                if let Some((rel, build_id, inc)) = parse_fingerprint_segments(fp) {
                    if (name.len() > 9 && &name[name.len() - 9..] == b".build.id")
                        || name == b"ro.build.display.id"
                    {
                        return unsafe { emit_dynamic(build_id, buffer, size, intern) };
                    }
                    if name.len() > 26 && &name[name.len() - 26..] == b".build.version.incremental" {
                        return unsafe { emit_dynamic(inc, buffer, size, intern) };
                    }
                    if (name.len() > 22 && &name[name.len() - 22..] == b".build.version.release")
                        || (name.len() > 34
                            && &name[name.len() - 34..] == b".build.version.release_or_codename")
                        || (name.len() > 41
                            && &name[name.len() - 41..]
                                == b".build.version.release_or_preview_display")
                    {
                        return unsafe { emit_dynamic(rel, buffer, size, intern) };
                    }
                }
            }
        }
    } else {
        // SAFETY: Caller upholds `buffer`/`size` contract.
        let mfg = unsafe { rkp_manufacturer_override(role, flags, name, buffer, size, intern) };
        if !mfg.is_null() {
            return mfg;
        }
    }

    if name.len() > 13 && &name[name.len() - 13..] == b".build.flavor" {
        // SAFETY: `name_ptr` is a valid NUL-terminated `ro.*` property name.
        let raw_ptr = unsafe { yasvara_prop_raw_get_ro(name_ptr) };
        if let Some(raw_bytes) = unsafe { cstr_bytes(raw_ptr) } {
            let mut scratch = [0u8; PROP_VALUE_MAX];
            let cap = size.min(PROP_VALUE_MAX);
            if let Some(n) = normalize_build_flavor(raw_bytes, &mut scratch[..cap]) {
                // SAFETY: Caller upholds `buffer`/`size` contract.
                return unsafe { emit_dynamic(&scratch[..n], buffer, size, intern) };
            }
        }
    }
    if name.len() > 26 && &name[name.len() - 26..] == b".build.version.incremental" {
        // SAFETY: `name_ptr` is a valid NUL-terminated `ro.*` property name.
        let raw_ptr = unsafe { yasvara_prop_raw_get_ro(name_ptr) };
        if let Some(raw_bytes) = unsafe { cstr_bytes(raw_ptr) } {
            if is_eng_incremental(raw_bytes) {
                let fp_ptr = unsafe {
                    yasvara_prop_raw_get_ro(K_RO_FINGERPRINT_PROP.as_ptr() as *const c_char)
                };
                if let Some(fp) = unsafe { cstr_bytes(fp_ptr) } {
                    if let Some((_, _, inc)) = parse_fingerprint_segments(fp) {
                        // SAFETY: Caller upholds `buffer`/`size` contract.
                        return unsafe { emit_dynamic(inc, buffer, size, intern) };
                    }
                }
            }
        }
    }
    ptr::null()
}

// ---------------------------------------------------------------------------
// Exported C ABI (exact symbols consumed by Bionic libc.so & host tests)
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn yasvara_prop_is_app_process() -> bool {
    (resolve_process_role_and_pid().0 & ROLE_APP) != 0
}

#[no_mangle]
pub extern "C" fn yasvara_prop_is_non_collector_app_process() -> bool {
    (resolve_process_role_and_pid().0 & (ROLE_APP | ROLE_COLLECTOR)) == ROLE_APP
}

/// Leaf-hotpath hide check taking `(cur_pid, area_serial)` directly from Bionic so the common
/// path executes zero cross-TU `bl` calls and zero stack frame spills.
///
/// # Safety
/// `name` may be null or a valid C string.
#[no_mangle]
pub unsafe extern "C" fn yasvara_prop_should_hide_fast(
    name: *const c_char,
    cur_pid: c_int,
    area_serial: u32,
) -> bool {
    let Some(bytes) = (unsafe { cstr_bytes(name) }) else {
        return false;
    };
    if bytes.is_empty() {
        return false;
    }
    let role = resolve_role_with_pid(cur_pid);
    if (role & ROLE_APP) == 0 {
        return false;
    }
    if bytes[0] == b'p' {
        if is_pif_staging(bytes) {
            return (role & ROLE_COLLECTOR) == 0;
        }
        if is_rkp_mfg_staging(bytes) {
            return true;
        }
    }
    if !is_hidden_marker(bytes) {
        return false;
    }
    (cached_policy_flags_with_serial(cur_pid, area_serial, false) & FLAG_STEALTH) != 0
}

/// # Safety
/// `name` may be null or a valid C string.
#[no_mangle]
pub unsafe extern "C" fn yasvara_prop_should_hide(name: *const c_char) -> bool {
    if !unsafe { may_intercept_cstr(name) } {
        return false;
    }
    let cur_pid = unsafe { yasvara_bionic_getpid() };
    let area_serial = unsafe { yasvara_prop_area_serial() };
    unsafe { yasvara_prop_should_hide_fast(name, cur_pid, area_serial) }
}

/// # Safety
/// `name` may be null or a valid C string; `buffer` may be null or have `PROP_OVERRIDE_MAX` bytes;
/// `value` must be a valid non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn yasvara_prop_resolve(
    name: *const c_char,
    buffer: *mut c_char,
    value: *mut *const c_char,
) -> PropVerdict {
    if value.is_null() || !unsafe { may_intercept_cstr(name) } {
        return PropVerdict::Real;
    }
    // SAFETY: Checked inside `may_intercept_cstr` & `cstr_bytes`.
    let Some(bytes) = (unsafe { cstr_bytes(name) }) else {
        return PropVerdict::Real;
    };
    if bytes[0] == b'r' && is_boot_digest_prop(bytes) {
        let digest_ptr = canonical_boot_digest_ptr();
        // SAFETY: `value` checked non-null above.
        unsafe { *value = digest_ptr };
        return if digest_ptr.is_null() { PropVerdict::Real } else { PropVerdict::Overridden };
    }
    let (role, pid) = resolve_process_role_and_pid();
    if (role & ROLE_APP) == 0 {
        return PropVerdict::Real;
    }
    if bytes[0] == b'p' {
        if is_pif_staging(bytes) {
            return if (role & ROLE_COLLECTOR) != 0 { PropVerdict::Real } else { PropVerdict::Hidden };
        }
        if is_rkp_mfg_staging(bytes) {
            return PropVerdict::Hidden;
        }
    }
    let is_ro = bytes[0] == b'r';
    if (role & (ROLE_COLLECTOR | ROLE_RKP_MFG_TARGET)) == 0 {
        if is_ro && !normal_app_ro_maybe_affected(bytes) {
            return PropVerdict::RealAppRo;
        }
        if is_hidden_marker(bytes) {
            if (cached_policy_flags(pid, false) & FLAG_STEALTH) != 0 {
                return PropVerdict::Hidden;
            }
            return if is_ro { PropVerdict::RealAppRo } else { PropVerdict::Real };
        }
        if let Some(idx) = find_boot_story(bytes) {
            if (cached_policy_flags(pid, false) & FLAG_STEALTH) != 0 {
                if let Some(cstr) = boot_story_value_cstr(idx) {
                    unsafe { *value = cstr.as_ptr() as *const c_char };
                    return PropVerdict::Overridden;
                }
            }
            return if is_ro { PropVerdict::RealAppRo } else { PropVerdict::Real };
        }
        if !is_ro {
            return PropVerdict::Real;
        }
        if let Some(cstr) = build_identity_story_cstr(bytes) {
            if (cached_policy_flags(pid, false) & FLAG_STEALTH) != 0 {
                unsafe { *value = cstr.as_ptr() as *const c_char };
                return PropVerdict::Overridden;
            }
            return PropVerdict::RealAppRo;
        }
        let is_flavor = bytes.len() > 13 && &bytes[bytes.len() - 13..] == b".build.flavor";
        let is_inc = !is_flavor
            && bytes.len() > 26
            && &bytes[bytes.len() - 26..] == b".build.version.incremental";
        if !is_flavor && !is_inc {
            return PropVerdict::RealAppRo;
        }
        let flags = cached_policy_flags(pid, false);
        if (flags & FLAG_STEALTH) != 0 {
            let v = unsafe { story_override(role, flags, bytes, name, buffer, PROP_OVERRIDE_MAX, true) };
            if !v.is_null() {
                unsafe { *value = v };
                return PropVerdict::Overridden;
            }
        }
        return PropVerdict::RealAppRo;
    }

    let flags = cached_policy_flags(pid, (role & ROLE_COLLECTOR) != 0);
    if (flags & FLAG_STEALTH) != 0 {
        if is_hidden_marker(bytes) {
            return PropVerdict::Hidden;
        }
        // SAFETY: Caller guarantees `buffer` (if non-null) has `PROP_OVERRIDE_MAX` bytes.
        let v = unsafe { story_override(role, flags, bytes, name, buffer, PROP_OVERRIDE_MAX, true) };
        if !v.is_null() {
            // SAFETY: `value` is non-null.
            unsafe { *value = v };
            return PropVerdict::Overridden;
        }
    } else {
        // SAFETY: Caller guarantees `buffer` (if non-null) has `PROP_OVERRIDE_MAX` bytes.
        let v = unsafe { rkp_manufacturer_override(role, flags, bytes, buffer, PROP_OVERRIDE_MAX, true) };
        if !v.is_null() {
            // SAFETY: `value` is non-null.
            unsafe { *value = v };
            return PropVerdict::Overridden;
        }
    }
    if is_ro { PropVerdict::RealAppRo } else { PropVerdict::Real }
}

#[cold]
#[inline(never)]
unsafe fn spoof_boot_digest_slow(value: *mut c_char) -> c_int {
    let digest_ptr = canonical_boot_digest_ptr();
    let Some(digest_bytes) = (unsafe { cstr_bytes(digest_ptr) }) else {
        return -1;
    };
    if digest_bytes.len() >= PROP_VALUE_MAX {
        unsafe { *value = 0 };
        return 0;
    }
    unsafe { copy_cstr_len(value, PROP_VALUE_MAX, digest_bytes) }
}

#[cold]
#[inline(never)]
unsafe fn spoof_dynamic_slow(
    role: i32,
    pid: i32,
    area_serial: u32,
    bytes: &[u8],
    name: *const c_char,
    value: *mut c_char,
) -> c_int {
    if (role & (ROLE_COLLECTOR | ROLE_RKP_MFG_TARGET)) == 0 {
        let is_flavor = bytes.len() > 13 && &bytes[bytes.len() - 13..] == b".build.flavor";
        let is_inc = !is_flavor
            && bytes.len() > 26
            && &bytes[bytes.len() - 26..] == b".build.version.incremental";
        if !is_flavor && !is_inc {
            return -1;
        }
        let flags = cached_policy_flags_with_serial(pid, area_serial, false);
        if (flags & FLAG_STEALTH) == 0 {
            return -1;
        }
        let v = unsafe { story_override(role, flags, bytes, name, value, PROP_VALUE_MAX, false) };
        if v.is_null() {
            return -1;
        }
        if v != value as *const c_char {
            if let Some(vb) = unsafe { cstr_bytes(v) } {
                return unsafe { copy_cstr_len(value, PROP_VALUE_MAX, vb) };
            }
            return 0;
        }
        return unsafe { cstr_bytes(value as *const c_char) }.map_or(0, |b| b.len() as c_int);
    }

    let flags = cached_policy_flags_with_serial(pid, area_serial, (role & ROLE_COLLECTOR) != 0);
    if (flags & FLAG_STEALTH) == 0 {
        let v =
            unsafe { rkp_manufacturer_override(role, flags, bytes, value, PROP_VALUE_MAX, false) };
        if v.is_null() {
            return -1;
        }
        if v != value as *const c_char {
            if let Some(vb) = unsafe { cstr_bytes(v) } {
                return unsafe { copy_cstr_len(value, PROP_VALUE_MAX, vb) };
            }
            return 0;
        }
        return unsafe { cstr_bytes(value as *const c_char) }.map_or(0, |b| b.len() as c_int);
    }
    if is_hidden_marker(bytes) {
        unsafe { *value = 0 };
        return 0;
    }
    let v = unsafe { story_override(role, flags, bytes, name, value, PROP_VALUE_MAX, false) };
    if v.is_null() {
        return -1;
    }
    if v != value as *const c_char {
        if let Some(vb) = unsafe { cstr_bytes(v) } {
            return unsafe { copy_cstr_len(value, PROP_VALUE_MAX, vb) };
        }
        return 0;
    }
    unsafe { cstr_bytes(value as *const c_char) }.map_or(0, |b| b.len() as c_int)
}

/// Leaf-hotpath spoof resolver taking `(cur_pid, area_serial)` directly from Bionic so the common
/// path executes zero cross-TU `bl` calls, zero `ldar`, and enables LLVM shrink-wrapping.
/// Returns `-1` if not spoofed, or `>= 0` exact byte length written into `value`.
///
/// # Safety
/// `name` may be null or a valid C string; `value` must have `PROP_VALUE_MAX` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_prop_should_spoof_fast(
    name: *const c_char,
    value: *mut c_char,
    cur_pid: c_int,
    area_serial: u32,
) -> c_int {
    if value.is_null() {
        return -1;
    }
    // SAFETY: `cstr_bytes` validates non-null pointer above low guard page.
    let Some(bytes) = (unsafe { cstr_bytes(name) }) else {
        return -1;
    };
    if bytes.is_empty() {
        return -1;
    }
    if bytes[0] == b'r' && is_boot_digest_prop(bytes) {
        return unsafe { spoof_boot_digest_slow(value) };
    }
    let role = resolve_role_with_pid(cur_pid);
    if (role & ROLE_APP) == 0 {
        return -1;
    }
    if bytes[0] == b'p' {
        if is_pif_staging(bytes) {
            if (role & ROLE_COLLECTOR) != 0 {
                return -1;
            }
            unsafe { *value = 0 };
            return 0;
        }
        if is_rkp_mfg_staging(bytes) {
            unsafe { *value = 0 };
            return 0;
        }
    }
    if (role & (ROLE_COLLECTOR | ROLE_RKP_MFG_TARGET)) == 0 {
        let is_ro = bytes[0] == b'r';
        if is_ro && !normal_app_ro_maybe_affected(bytes) {
            return -1;
        }
        if is_hidden_marker(bytes) {
            if (cached_policy_flags_with_serial(cur_pid, area_serial, false) & FLAG_STEALTH) != 0 {
                unsafe { *value = 0 };
                return 0;
            }
            return -1;
        }
        if let Some(idx) = find_boot_story(bytes) {
            if (cached_policy_flags_with_serial(cur_pid, area_serial, false) & FLAG_STEALTH) != 0 {
                if let Some(cstr) = boot_story_value_cstr(idx) {
                    return unsafe { copy_cstr_len(value, PROP_VALUE_MAX, &cstr[..cstr.len() - 1]) };
                }
            }
            return -1;
        }
        if !is_ro {
            return -1;
        }
        if let Some(cstr) = build_identity_story_cstr(bytes) {
            if (cached_policy_flags_with_serial(cur_pid, area_serial, false) & FLAG_STEALTH) != 0 {
                return unsafe { copy_cstr_len(value, PROP_VALUE_MAX, &cstr[..cstr.len() - 1]) };
            }
            return -1;
        }
    }
    unsafe { spoof_dynamic_slow(role, cur_pid, area_serial, bytes, name, value) }
}

/// Fast-path spoof resolver returning `-1` if not spoofed, or `>= 0` exact byte length written.
///
/// # Safety
/// `name` may be null or a valid C string; `value` must have `PROP_VALUE_MAX` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_prop_should_spoof_len(
    name: *const c_char,
    value: *mut c_char,
) -> c_int {
    let cur_pid = unsafe { yasvara_bionic_getpid() };
    let area_serial = unsafe { yasvara_prop_area_serial() };
    unsafe { yasvara_prop_should_spoof_fast(name, value, cur_pid, area_serial) }
}

/// # Safety
/// `name` may be null or a valid C string; `value` must have `PROP_VALUE_MAX` bytes when non-null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_prop_should_spoof(
    name: *const c_char,
    value: *mut c_char,
) -> bool {
    if !unsafe { may_intercept_cstr(name) } {
        return false;
    }
    unsafe { yasvara_prop_should_spoof_len(name, value) >= 0 }
}

/// # Safety
/// `name` may be null or a valid C string.
#[no_mangle]
pub unsafe extern "C" fn yasvara_prop_synth_absent_index(name: *const c_char) -> c_int {
    if !unsafe { may_intercept_cstr(name) } {
        return -1;
    }
    // SAFETY: Checked inside `may_intercept_cstr` & `cstr_bytes`.
    let Some(bytes) = (unsafe { cstr_bytes(name) }) else {
        return -1;
    };
    let (role, pid) = resolve_process_role_and_pid();
    if (role & ROLE_APP) == 0 {
        return -1;
    }
    let Some(idx) = find_boot_story(bytes) else {
        return -1;
    };
    if (cached_policy_flags(pid, false) & FLAG_STEALTH) == 0 {
        return -1;
    }
    idx as c_int
}

/// # Safety
/// `name` may be null or a valid C string.
#[no_mangle]
pub unsafe extern "C" fn yasvara_prop_synth_digest_value(name: *const c_char) -> *const c_char {
    // SAFETY: Checked inside `cstr_bytes`.
    let Some(bytes) = (unsafe { cstr_bytes(name) }) else {
        return ptr::null();
    };
    if !is_boot_digest_prop(bytes) {
        return ptr::null();
    }
    canonical_boot_digest_ptr()
}

/// # Safety
/// `name` must be a valid C string or null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_cmdline_is_zygote_ffi(name: *const c_char) -> bool {
    unsafe { cstr_bytes(name) }.is_some_and(cmdline_is_zygote)
}

/// # Safety
/// `name` must be a valid C string or null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_cmdline_is_placeholder_ffi(name: *const c_char) -> bool {
    unsafe { cstr_bytes(name) }.is_some_and(cmdline_is_placeholder)
}

/// # Safety
/// `name` must be a valid C string or null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_cmdline_is_collector_ffi(name: *const c_char) -> bool {
    unsafe { cstr_bytes(name) }.is_some_and(cmdline_is_collector)
}

/// # Safety
/// `name` must be a valid C string or null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_cmdline_is_rkp_mfg_exempt_ffi(name: *const c_char) -> bool {
    unsafe { cstr_bytes(name) }.is_some_and(cmdline_is_rkp_mfg_exempt)
}
