// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

//! ELF64 PLT/GOT hooker for Zygisk `pltHookRegister` (v4+: dev/ino, v1–v3: path regex) and
//! `pltHookCommit`. Walks loaded objects with `dl_iterate_phdr`, reads `PT_DYNAMIC` in memory
//! (`DT_JMPREL`, `DT_RELA`, packed `DT_ANDROID_RELA`) and swaps GLOB_DAT / JUMP_SLOT slots,
//! restoring each page's original protection.

use std::ffi::{c_char, c_int, c_void, CStr};
use std::sync::Mutex;

#[derive(Clone)]
enum HookSel {
    DevIno { dev: u64, ino: u64 },
    /// v1/v2: POSIX regex matched against the loaded object's path.
    Regex(String),
}

#[derive(Clone)]
struct PltHookReq {
    sel: HookSel,
    symbol: String,
    sym_hash: u32,
    new_func: usize,
    old_func_out: usize,
}

/// Hardware Castagnoli CRC32C on `aarch64` (`+crc`), FNV-1a 32-bit fallback on host.
#[inline]
fn sym_hash(bytes: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `+crc` target feature is enabled at compile time.
        unsafe { crc32c_aarch64(bytes) }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("crc") {
            // SAFETY: `crc` feature verified at runtime.
            return unsafe { crc32c_aarch64(bytes) };
        }
        fnv1a_32(bytes)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn crc32c_aarch64(bytes: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd};
    let mut crc = !0u32;
    let mut i = 0usize;
    let n = bytes.len();
    while i + 8 <= n {
        let word = u64::from_le_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        crc = __crc32cd(crc, word);
        i += 8;
    }
    while i < n {
        crc = __crc32cb(crc, bytes[i]);
        i += 1;
    }
    !crc
}

#[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
#[inline]
fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h = 0x811c_9dc5u32;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// 16-byte NEON byte search on `aarch64` (`vld1q_u8` + `vceqq_u8` + `vshrn_n_u16::<4>`
/// + `trailing_zeros() >> 2`), scalar fallback on host.
#[inline]
fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{
            vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vreinterpret_u64_u8,
            vreinterpretq_u16_u8, vshrn_n_u16,
        };
        let n = haystack.len();
        let ptr = haystack.as_ptr();
        let mut i = 0usize;
        // SAFETY: NEON (ASIMD) is mandatory on aarch64; `i + 16 <= n` guarantees valid reads.
        unsafe {
            let v_needle = vdupq_n_u8(needle);
            while i + 16 <= n {
                let chunk = vld1q_u8(ptr.add(i));
                let eq = vceqq_u8(chunk, v_needle);
                let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq));
                let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
                if mask != 0 {
                    return Some(i + (mask.trailing_zeros() >> 2) as usize);
                }
                i += 16;
            }
        }
        while i < n {
            if haystack[i] == needle {
                return Some(i);
            }
            i += 1;
        }
        return None;
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        haystack.iter().position(|&b| b == needle)
    }
}

/// Returns the NUL-terminated symbol slice from `ptr` without calling libc `strlen`.
/// On `aarch64`, uses 16-byte aligned NEON loads (safe against page boundaries).
#[inline]
unsafe fn cstr_bytes<'a>(ptr: *const u8) -> &'a [u8] {
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{
            vceqq_u8, vdupq_n_u8, vget_lane_u64, vld1q_u8, vreinterpret_u64_u8,
            vreinterpretq_u16_u8, vshrn_n_u16,
        };
        let addr = ptr as usize;
        let misalign = addr & 15;
        let mut cur = (addr & !15) as *const u8;
        let zero = vdupq_n_u8(0);

        let v = vld1q_u8(cur);
        let eq = vceqq_u8(v, zero);
        let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq));
        let mut mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
        mask >>= misalign * 4;
        let len = if mask != 0 {
            (mask.trailing_zeros() >> 2) as usize
        } else {
            cur = cur.add(16);
            loop {
                let v = vld1q_u8(cur);
                let eq = vceqq_u8(v, zero);
                let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq));
                let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
                if mask != 0 {
                    break (cur as usize - addr) + (mask.trailing_zeros() >> 2) as usize;
                }
                cur = cur.add(16);
            }
        };
        return std::slice::from_raw_parts(ptr, len);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(ptr, len)
    }
}

/// 16-byte NEON byte-slice equality on `aarch64`, scalar slice equality on host.
#[inline]
fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{veorq_u8, vld1q_u8, vmaxvq_u8};
        let n = a.len();
        let mut i = 0usize;
        // SAFETY: `a.len() == b.len() == n` and `i + 16 <= n`.
        unsafe {
            while i + 16 <= n {
                let va = vld1q_u8(a.as_ptr().add(i));
                let vb = vld1q_u8(b.as_ptr().add(i));
                if vmaxvq_u8(veorq_u8(va, vb)) != 0 {
                    return false;
                }
                i += 16;
            }
        }
        return a[i..] == b[i..];
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        a == b
    }
}

#[derive(Clone)]
struct PltExclude {
    regex: String,
    /// Empty means every symbol in a matching library.
    symbol: String,
}

static PENDING_HOOKS: Mutex<Vec<PltHookReq>> = Mutex::new(Vec::new());
static PENDING_EXCLUDES: Mutex<Vec<PltExclude>> = Mutex::new(Vec::new());

pub unsafe fn register(
    dev: libc::dev_t,
    ino: libc::ino_t,
    symbol: *const c_char,
    new_func: *mut c_void,
    old_func: *mut *mut c_void,
) {
    if symbol.is_null() || new_func.is_null() {
        return;
    }
    let Ok(sym_str) = CStr::from_ptr(symbol).to_str() else { return };
    if let Ok(mut list) = PENDING_HOOKS.lock() {
        list.push(PltHookReq {
            sel: HookSel::DevIno { dev: dev as u64, ino: ino as u64 },
            sym_hash: sym_hash(sym_str.as_bytes()),
            symbol: sym_str.to_string(),
            new_func: new_func as usize,
            old_func_out: old_func as usize,
        });
    }
}

/// v1 `pltHookRegister(regex, symbol, new, old)`.
pub unsafe fn register_regex(
    regex: *const c_char,
    symbol: *const c_char,
    new_func: *mut c_void,
    old_func: *mut *mut c_void,
) {
    if regex.is_null() || symbol.is_null() || new_func.is_null() {
        return;
    }
    let Ok(re) = CStr::from_ptr(regex).to_str() else { return };
    let Ok(sym) = CStr::from_ptr(symbol).to_str() else { return };
    if let Ok(mut list) = PENDING_HOOKS.lock() {
        list.push(PltHookReq {
            sel: HookSel::Regex(re.to_string()),
            sym_hash: sym_hash(sym.as_bytes()),
            symbol: sym.to_string(),
            new_func: new_func as usize,
            old_func_out: old_func as usize,
        });
    }
}

/// v1 `pltHookExclude(regex, symbol)`. An empty symbol excludes the whole library.
pub unsafe fn exclude(regex: *const c_char, symbol: *const c_char) {
    if regex.is_null() {
        return;
    }
    let Ok(re) = CStr::from_ptr(regex).to_str() else { return };
    let sym = if symbol.is_null() {
        String::new()
    } else {
        CStr::from_ptr(symbol).to_str().unwrap_or("").to_string()
    };
    if let Ok(mut list) = PENDING_EXCLUDES.lock() {
        list.push(PltExclude { regex: re.to_string(), symbol: sym });
    }
}

pub unsafe fn commit() -> bool {
    let hooks = match PENDING_HOOKS.lock() {
        Ok(mut list) => std::mem::take(&mut *list),
        Err(_) => return false,
    };
    if hooks.is_empty() {
        return true;
    }
    let excludes = PENDING_EXCLUDES.lock().map(|mut l| std::mem::take(&mut *l)).unwrap_or_default();
    // One maps read and one regcomp per pattern per commit; no stat per loaded object.
    let maps = Maps::read_self();
    let regexes = Regexes::compile(
        hooks
            .iter()
            .filter_map(|h| match &h.sel {
                HookSel::Regex(r) => Some(r.as_str()),
                HookSel::DevIno { .. } => None,
            })
            .chain(excludes.iter().map(|e| e.regex.as_str())),
    );
    let mut state = CommitCtx {
        hooks: &hooks,
        excludes: &excludes,
        maps: &maps,
        regexes: &regexes,
        applied: 0,
        backups_written: Vec::new(),
        pending_writes: Vec::new(),
    };
    libc::dl_iterate_phdr(Some(phdr_cb), &mut state as *mut CommitCtx as *mut c_void);
    state.flush_slots();
    // A library that is not loaded yet is not an error. Callers that treat false as fatal
    // would otherwise disable themselves. mprotect failures are counted, not fatal.
    let _ = state.applied;
    true
}

struct PendingSlotWrite {
    page_addr: usize,
    slot_addr: usize,
    new_func: usize,
    old_func_out: usize,
}

struct CommitCtx<'a> {
    hooks: &'a [PltHookReq],
    excludes: &'a [PltExclude],
    maps: &'a Maps,
    regexes: &'a Regexes,
    applied: usize,
    backups_written: Vec<usize>,
    pending_writes: Vec<PendingSlotWrite>,
}

struct MapEntry {
    start: usize,
    end: usize,
    prot: i32,
    dev: u64,
    ino: u64,
    path_start: u32,
    path_len: u32,
}

/// `/proc/self/maps`, read once per commit. Sorted by address (kernel order).
/// Keeps one raw byte buffer and slices paths by offset (zero `String` allocation per line).
pub(crate) struct Maps {
    raw: Vec<u8>,
    entries: Vec<MapEntry>,
}

#[inline]
fn parse_hex_usize(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0usize;
    for &b in bytes {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            _ => return None,
        };
        val = val.checked_shl(4)?.checked_add(d)?;
    }
    Some(val)
}

#[inline]
fn parse_hex_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'f' => (b - b'a' + 10) as u32,
            b'A'..=b'F' => (b - b'A' + 10) as u32,
            _ => return None,
        };
        val = val.checked_shl(4)?.checked_add(d)?;
    }
    Some(val)
}

#[inline]
fn parse_dec_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(val)
}

#[inline]
fn skip_spaces(line: &[u8], mut i: usize) -> usize {
    while i < line.len() && (line[i] == b' ' || line[i] == b'\t') {
        i += 1;
    }
    i
}

#[inline]
fn next_field(line: &[u8], pos: &mut usize) -> Option<(usize, usize)> {
    let start = skip_spaces(line, *pos);
    if start >= line.len() {
        *pos = line.len();
        return None;
    }
    let end = match find_byte(&line[start..], b' ') {
        Some(rel) => start + rel,
        None => line.len(),
    };
    *pos = end;
    Some((start, end))
}

impl Maps {
    fn read_self() -> Self {
        Self::parse_bytes(std::fs::read("/proc/self/maps").unwrap_or_default())
    }

    #[cfg(test)]
    pub(crate) fn parse(text: &str) -> Self {
        Self::parse_bytes(text.as_bytes().to_vec())
    }

    pub(crate) fn parse_bytes(raw: Vec<u8>) -> Self {
        let mut entries = Vec::with_capacity(raw.len() / 80);
        let mut line_start = 0usize;
        while line_start < raw.len() {
            let line_end = match find_byte(&raw[line_start..], b'\n') {
                Some(rel) => line_start + rel,
                None => raw.len(),
            };
            let next_line = if line_end < raw.len() { line_end + 1 } else { raw.len() };
            let mut end_trim = line_end;
            if end_trim > line_start && raw[end_trim - 1] == b'\r' {
                end_trim -= 1;
            }
            let line = &raw[line_start..end_trim];
            let mut p = 0usize;

            let (Some((r0, r1)), Some((p0, p1)), Some(_off), Some((d0, d1)), Some((i0, i1))) = (
                next_field(line, &mut p),
                next_field(line, &mut p),
                next_field(line, &mut p),
                next_field(line, &mut p),
                next_field(line, &mut p),
            ) else {
                line_start = next_line;
                continue;
            };

            let range = &line[r0..r1];
            let Some(dash) = find_byte(range, b'-') else {
                line_start = next_line;
                continue;
            };
            let (Some(start), Some(end)) =
                (parse_hex_usize(&range[..dash]), parse_hex_usize(&range[dash + 1..]))
            else {
                line_start = next_line;
                continue;
            };

            let perms = &line[p0..p1];
            let mut prot = 0;
            if perms.first() == Some(&b'r') {
                prot |= libc::PROT_READ;
            }
            if perms.get(1) == Some(&b'w') {
                prot |= libc::PROT_WRITE;
            }
            if perms.get(2) == Some(&b'x') {
                prot |= libc::PROT_EXEC;
            }

            let dev_bytes = &line[d0..d1];
            let (maj, min) = match find_byte(dev_bytes, b':') {
                Some(colon) => (
                    parse_hex_u32(&dev_bytes[..colon]).unwrap_or(0),
                    parse_hex_u32(&dev_bytes[colon + 1..]).unwrap_or(0),
                ),
                None => (0, 0),
            };
            let ino = parse_dec_u64(&line[i0..i1]).unwrap_or(0);

            let (path_start, path_len) = if ino == 0 {
                (0u32, 0u32)
            } else {
                let ps = skip_spaces(line, p);
                let mut pe = line.len();
                while pe > ps && (line[pe - 1] == b' ' || line[pe - 1] == b'\t') {
                    pe -= 1;
                }
                if pe > ps {
                    ((line_start + ps) as u32, (pe - ps) as u32)
                } else {
                    (0u32, 0u32)
                }
            };

            entries.push(MapEntry {
                start,
                end,
                prot,
                dev: libc::makedev(maj, min) as u64,
                ino,
                path_start,
                path_len,
            });
            line_start = next_line;
        }
        Self { raw, entries }
    }

    #[inline]
    fn path_bytes(&self, m: &MapEntry) -> &[u8] {
        if m.path_len == 0 {
            return &[];
        }
        let s = m.path_start as usize;
        &self.raw[s..s + m.path_len as usize]
    }

    /// Protection of the mapping holding `addr`; `PROT_READ` (RELRO) when unknown.
    pub(crate) fn prot_at(&self, addr: usize) -> i32 {
        let i = self.entries.partition_point(|m| m.end <= addr);
        match self.entries.get(i) {
            Some(m) if m.start <= addr && m.prot != 0 => m.prot,
            _ => libc::PROT_READ,
        }
    }

    /// File identity of a loaded object, from the mapping at its load base.
    pub(crate) fn dev_ino(&self, base: usize, path: &str) -> Option<(u64, u64)> {
        let path_b = path.as_bytes();
        let i = self.entries.partition_point(|m| m.end <= base);
        if let Some(m) = self.entries.get(i) {
            if m.start <= base && m.ino != 0 && self.path_bytes(m) == path_b {
                return Some((m.dev, m.ino));
            }
        }
        self.entries
            .iter()
            .find(|m| m.ino != 0 && self.path_bytes(m) == path_b)
            .map(|m| (m.dev, m.ino))
    }
}

struct Regexes(Vec<(String, Option<Box<libc::regex_t>>)>);

impl Regexes {
    fn compile<'a>(patterns: impl Iterator<Item = &'a str>) -> Self {
        let mut out: Vec<(String, Option<Box<libc::regex_t>>)> = Vec::new();
        for p in patterns {
            if out.iter().any(|(k, _)| k == p) {
                continue;
            }
            let re = std::ffi::CString::new(p).ok().and_then(|c| unsafe {
                let mut re: Box<libc::regex_t> = Box::new(std::mem::zeroed());
                (libc::regcomp(&mut *re, c.as_ptr(), libc::REG_NOSUB | libc::REG_EXTENDED) == 0).then_some(re)
            });
            out.push((p.to_string(), re));
        }
        Self(out)
    }

    fn is_match(&self, pattern: &str, text: &str) -> bool {
        let Some((_, Some(re))) = self.0.iter().find(|(k, _)| k == pattern) else { return false };
        let Ok(hay) = std::ffi::CString::new(text) else { return false };
        unsafe { libc::regexec(&**re, hay.as_ptr(), 0, std::ptr::null_mut(), 0) == 0 }
    }
}

impl Drop for Regexes {
    fn drop(&mut self) {
        for (_, re) in self.0.iter_mut() {
            if let Some(re) = re {
                unsafe { libc::regfree(&mut **re) };
            }
        }
    }
}

mod elf_arch {
    pub const PT_DYNAMIC: u32 = 2;
    pub const DT_NULL: i64 = 0;
    pub const DT_PLTRELSZ: i64 = 2;
    pub const DT_STRTAB: i64 = 5;
    pub const DT_SYMTAB: i64 = 6;
    pub const DT_RELA: i64 = 7;
    pub const DT_RELASZ: i64 = 8;
    pub const DT_JMPREL: i64 = 23;
    pub const DT_ANDROID_RELA: i64 = 0x6000_0011;
    pub const DT_ANDROID_RELASZ: i64 = 0x6000_0012;
    pub const R_JUMP_SLOT_AARCH64: u32 = 1026;
    pub const R_GLOB_DAT_AARCH64: u32 = 1025;
    pub const R_JUMP_SLOT_X86_64: u32 = 7;
    pub const R_GLOB_DAT_X86_64: u32 = 6;

    #[repr(C)]
    pub struct Dyn {
        pub d_tag: i64,
        pub d_val: u64,
    }

    #[repr(C)]
    pub struct Sym {
        pub st_name: u32,
        pub st_info: u8,
        pub st_other: u8,
        pub st_shndx: u16,
        pub st_value: u64,
        pub st_size: u64,
    }

    #[repr(C)]
    pub struct Rela {
        pub r_offset: u64,
        pub r_info: u64,
        pub r_addend: i64,
    }

    pub fn rel_sym(info: u64) -> usize {
        (info >> 32) as usize
    }

    pub fn rel_type(info: u64) -> u32 {
        (info & 0xffff_ffff) as u32
    }

    pub fn is_got_or_plt_rel(ty: u32) -> bool {
        matches!(
            ty,
            R_JUMP_SLOT_AARCH64 | R_GLOB_DAT_AARCH64 | R_JUMP_SLOT_X86_64 | R_GLOB_DAT_X86_64
        )
    }
}


fn page_size() -> usize {
    static PAGE_SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *PAGE_SIZE.get_or_init(|| unsafe { libc::sysconf(libc::_SC_PAGESIZE).max(4096) as usize })
}

impl CommitCtx<'_> {
    /// Queues `slot` for `h` to be patched in a single page-batched `mprotect` pass.
    fn hook_slot(&mut self, slot: usize, h: &PltHookReq) {
        if h.new_func == 0 {
            return;
        }
        let ps = page_size();
        self.pending_writes.push(PendingSlotWrite {
            page_addr: slot & !(ps - 1),
            slot_addr: slot,
            new_func: h.new_func,
            old_func_out: h.old_func_out,
        });
    }

    /// Applies all queued GOT slot writes grouped by page (`page_addr = slot_addr & !(page_size - 1)`),
    /// running `mprotect` `2 × unique_pages` times instead of `2 × slots` while preserving each page's
    /// original permissions and storing the first original pointer seen per backup slot.
    unsafe fn flush_slots(&mut self) {
        if self.pending_writes.is_empty() {
            return;
        }
        // Stable sort groups writes by page while preserving per-slot registration/discovery order.
        self.pending_writes.sort_by_key(|w| w.page_addr);
        let ps = page_size();
        let mut i = 0usize;
        let n = self.pending_writes.len();
        while i < n {
            let page_addr = self.pending_writes[i].page_addr;
            let mut j = i + 1;
            while j < n && self.pending_writes[j].page_addr == page_addr {
                j += 1;
            }
            let restore = self.maps.prot_at(page_addr);
            if libc::mprotect(page_addr as *mut c_void, ps, libc::PROT_READ | libc::PROT_WRITE) == 0
            {
                for w in &self.pending_writes[i..j] {
                    let slot = w.slot_addr as *mut usize;
                    let prev = std::ptr::read_volatile(slot);
                    std::ptr::write_volatile(slot, w.new_func);
                    self.applied += 1;
                    if w.old_func_out != 0 && !self.backups_written.contains(&w.old_func_out) {
                        self.backups_written.push(w.old_func_out);
                        *(w.old_func_out as *mut usize) = prev;
                    }
                }
                std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
                let _ = libc::mprotect(page_addr as *mut c_void, ps, restore);
            }
            i = j;
        }
        self.pending_writes.clear();
    }
}

fn excluded(ctx: &CommitCtx<'_>, path: &str, symbol: &str) -> bool {
    ctx.excludes.iter().any(|e| {
        (e.symbol.is_empty() || e.symbol == symbol) && ctx.regexes.is_match(&e.regex, path)
    })
}

unsafe extern "C" fn phdr_cb(
    info: *mut libc::dl_phdr_info,
    _size: libc::size_t,
    data: *mut c_void,
) -> c_int {
    let ctx = &mut *(data as *mut CommitCtx<'_>);
    let info = &*info;
    if info.dlpi_name.is_null() || *info.dlpi_name == 0 {
        return 0;
    }
    let path = CStr::from_ptr(info.dlpi_name).to_str().unwrap_or("");
    let base = info.dlpi_addr as usize;
    let id = ctx.maps.dev_ino(base, path).or_else(|| {
        let mut st: libc::stat = std::mem::zeroed();
        (libc::stat(info.dlpi_name, &mut st) == 0).then_some((st.st_dev as u64, st.st_ino as u64))
    });
    let matching: Vec<&PltHookReq> = ctx
        .hooks
        .iter()
        .filter(|h| match &h.sel {
            HookSel::DevIno { dev: d, ino: i } => id == Some((*d, *i)),
            HookSel::Regex(re) => ctx.regexes.is_match(re, path) && !excluded(ctx, path, &h.symbol),
        })
        .collect();
    if matching.is_empty() {
        return 0;
    }

    let phdrs = std::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
    let mut dyn_ptr: *const elf_arch::Dyn = std::ptr::null();
    for ph in phdrs {
        if ph.p_type == elf_arch::PT_DYNAMIC {
            dyn_ptr = (base.wrapping_add(ph.p_vaddr as usize)) as *const elf_arch::Dyn;
            break;
        }
    }
    if dyn_ptr.is_null() {
        return 0;
    }

    let mut strtab: usize = 0;
    let mut symtab: usize = 0;
    let mut jmprel: usize = 0;
    let mut pltrelsz: usize = 0;
    let mut rel_tab: usize = 0;
    let mut rel_sz: usize = 0;
    let mut android_rela: usize = 0;
    let mut android_relasz: usize = 0;
    let mut d = dyn_ptr;
    while (*d).d_tag != elf_arch::DT_NULL {
        let val = (*d).d_val as usize;
        // On Android/Bionic, DT_* pointers in memory may already be relocated absolute addresses
        // or still relative to `base`; normalize safely.
        let norm = |v: usize| -> usize { if v < base { base.wrapping_add(v) } else { v } };
        match (*d).d_tag {
            elf_arch::DT_STRTAB => strtab = norm(val),
            elf_arch::DT_SYMTAB => symtab = norm(val),
            elf_arch::DT_JMPREL => jmprel = norm(val),
            elf_arch::DT_PLTRELSZ => pltrelsz = val,
            elf_arch::DT_RELA => rel_tab = norm(val),
            elf_arch::DT_RELASZ => rel_sz = val,
            elf_arch::DT_ANDROID_RELA => android_rela = norm(val),
            elf_arch::DT_ANDROID_RELASZ => android_relasz = val,
            _ => {}
        }
        d = d.add(1);
    }
    if strtab == 0 || symtab == 0 {
        return 0;
    }

    for (tab, sz) in [(jmprel, pltrelsz), (rel_tab, rel_sz)] {
        if tab == 0 || sz == 0 {
            continue;
        }
        let rels = std::slice::from_raw_parts(tab as *const elf_arch::Rela, sz / std::mem::size_of::<elf_arch::Rela>());
        for r in rels {
            hook_reloc(ctx, &matching, base, symtab, strtab, r.r_offset, r.r_info);
        }
    }
    if android_rela != 0 && android_relasz > 4 && strtab != 0 && symtab != 0 {
        apply_packed_rela(base, android_rela, android_relasz, symtab, strtab, &matching, ctx);
    }
    0
}

/// Hooks one relocation when it is a GLOB_DAT / JUMP_SLOT for a requested symbol.
/// Uses aligned NEON NUL scan + pre-hashed CRC32C/FNV + 16B NEON equality to skip
/// `CStr::from_ptr` / `strlen` on non-matching entries.
#[inline]
unsafe fn hook_reloc(
    ctx: &mut CommitCtx<'_>,
    matching: &[&PltHookReq],
    base: usize,
    symtab: usize,
    strtab: usize,
    offset: u64,
    info: u64,
) {
    if !elf_arch::is_got_or_plt_rel(elf_arch::rel_type(info)) {
        return;
    }
    let sym = &*(symtab as *const elf_arch::Sym).add(elf_arch::rel_sym(info));
    let name = cstr_bytes((strtab + sym.st_name as usize) as *const u8);
    let hash = sym_hash(name);
    for h in matching {
        if h.sym_hash == hash && bytes_eq(h.symbol.as_bytes(), name) {
            ctx.hook_slot(base.wrapping_add(offset as usize), h);
        }
    }
}

/// Walk an Android packed RELA blob (`APS2`) and patch GLOB_DAT / JUMP_SLOT slots.
unsafe fn apply_packed_rela(
    base: usize,
    start: usize,
    size: usize,
    symtab: usize,
    strtab: usize,
    matching: &[&PltHookReq],
    ctx: &mut CommitCtx<'_>,
) {
    let bytes = std::slice::from_raw_parts(start as *const u8, size);
    if bytes.len() < 4 || &bytes[..4] != b"APS2" {
        return;
    }
    let mut p = 4usize;
    let Some(num_relocs) = pop_sleb(bytes, &mut p) else { return };
    if (num_relocs as i64) < 0 {
        return;
    }
    let Some(mut offset) = pop_sleb(bytes, &mut p) else { return };
    let mut info: u64 = 0;
    let mut done = 0u64;
    while done < num_relocs {
        let Some(group_size) = pop_sleb(bytes, &mut p) else { return };
        let Some(group_flags) = pop_sleb(bytes, &mut p) else { return };
        if (group_size as i64) <= 0 {
            return;
        }
        let mut group_delta = 0u64;
        if group_flags & 2 != 0 {
            let Some(d) = pop_sleb(bytes, &mut p) else { return };
            group_delta = d;
        }
        if group_flags & 1 != 0 {
            let Some(inf) = pop_sleb(bytes, &mut p) else { return };
            info = inf;
        }
        let has_addend = group_flags & 8 != 0;
        let grouped_addend = group_flags & 4 != 0;
        if has_addend && grouped_addend && pop_sleb(bytes, &mut p).is_none() {
            return;
        }
        if !has_addend && grouped_addend {
            return;
        }
        for _ in 0..group_size {
            if group_flags & 2 != 0 {
                offset = offset.wrapping_add(group_delta);
            } else {
                let Some(d) = pop_sleb(bytes, &mut p) else { return };
                offset = offset.wrapping_add(d);
            }
            if group_flags & 1 == 0 {
                let Some(inf) = pop_sleb(bytes, &mut p) else { return };
                info = inf;
            }
            if has_addend && !grouped_addend && pop_sleb(bytes, &mut p).is_none() {
                return;
            }
            hook_reloc(ctx, matching, base, symtab, strtab, offset, info);
        }
        done += group_size;
    }
}

fn pop_sleb(bytes: &[u8], p: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        if *p >= bytes.len() || shift >= 64 {
            return None;
        }
        let byte = bytes[*p];
        *p += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= !0u64 << shift;
            }
            return Some(result);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAPS: &str = "\
7a0000000000-7a0000010000 r--p 00000000 fd:2b 1234 /system/lib64/libc.so
7a0000010000-7a0000020000 r-xp 00010000 fd:2b 1234 /system/lib64/libc.so
7a0000020000-7a0000021000 rw-p 00020000 fd:2b 1234 /system/lib64/libc.so
7a0000030000-7a0000031000 ---p 00000000 00:00 0
7a0000040000-7a0000041000 r--p 00000000 00:01 99 /memfd:jit-cache (deleted)
";

    #[test]
    fn maps_give_exact_protection_to_restore() {
        let m = Maps::parse(MAPS);
        assert_eq!(m.prot_at(0x7a0000000100), libc::PROT_READ);
        assert_eq!(m.prot_at(0x7a0000010100), libc::PROT_READ | libc::PROT_EXEC);
        assert_eq!(m.prot_at(0x7a0000020008), libc::PROT_READ | libc::PROT_WRITE);
        // No access or unmapped: fall back to read-only (RELRO), never leave it writable.
        assert_eq!(m.prot_at(0x7a0000030000), libc::PROT_READ);
        assert_eq!(m.prot_at(0x10), libc::PROT_READ);
    }

    #[test]
    fn maps_identify_objects_without_stat() {
        let m = Maps::parse(MAPS);
        let want = (libc::makedev(0xfd, 0x2b) as u64, 1234);
        assert_eq!(m.dev_ino(0x7a0000000000, "/system/lib64/libc.so"), Some(want));
        // Bias that is not a mapping start still resolves through the path.
        assert_eq!(m.dev_ino(0x1000, "/system/lib64/libc.so"), Some(want));
        assert_eq!(m.dev_ino(0x7a0000040000, "/memfd:jit-cache (deleted)"), Some((libc::makedev(0, 1) as u64, 99)));
        assert_eq!(m.dev_ino(0x7a0000030000, ""), None);
    }

    #[test]
    fn sleb128_sign_extends_negative_deltas() {
        let enc = |val: i64| -> Vec<u8> {
            let mut out = Vec::new();
            let mut v = val;
            loop {
                let mut byte = (v & 0x7f) as u8;
                v >>= 7;
                let done = (v == 0 && (byte & 0x40) == 0) || (v == -1 && (byte & 0x40) != 0);
                if !done {
                    byte |= 0x80;
                }
                out.push(byte);
                if done {
                    break;
                }
            }
            out
        };
        for sample in [0i64, 1, 63, 64, 127, 128, -1, -8, -64, -65, -128, -4096, i64::MAX, i64::MIN] {
            let bytes = enc(sample);
            let mut p = 0;
            let got = pop_sleb(&bytes, &mut p).expect("valid sleb128");
            assert_eq!(p, bytes.len());
            assert_eq!(got as i64, sample, "mismatch for {sample}");
        }
        // Negative delta wrapping_add moves relocation offset backward accurately (BUG-Z2).
        let base_off: u64 = 0x2000;
        let neg8 = enc(-8);
        let mut p = 0;
        let delta = pop_sleb(&neg8, &mut p).unwrap();
        assert_eq!(base_off.wrapping_add(delta), 0x1ff8);

        // Truncated stream returns None instead of panicking.
        let mut p = 0;
        assert_eq!(pop_sleb(&[0x80], &mut p), None);
    }

    #[test]
    fn maps_skips_path_alloc_for_anonymous_entries() {
        let anon_maps = "7a0000000000-7a0000001000 rw-p 00000000 00:00 0 [anon:dalvik-main space]\n";
        let m = Maps::parse(anon_maps);
        assert_eq!(m.entries.len(), 1);
        assert_eq!(m.entries[0].ino, 0);
        assert!(m.path_bytes(&m.entries[0]).is_empty());
        assert_eq!(m.prot_at(0x7a0000000008), libc::PROT_READ | libc::PROT_WRITE);
    }

    #[test]
    fn regexes_compile_once_and_match() {
        let r = Regexes::compile(["libc\\.so$", "libc\\.so$", "^/vendor/"].into_iter());
        assert_eq!(r.0.len(), 2, "duplicates compiled once");
        assert!(r.is_match("libc\\.so$", "/system/lib64/libc.so"));
        assert!(!r.is_match("^/vendor/", "/system/lib64/libc.so"));
        assert!(!r.is_match("not-compiled", "x"));
        let bad = Regexes::compile(["("].into_iter());
        assert!(!bad.is_match("(", "("), "invalid pattern never matches");
    }

    #[test]
    fn find_byte_cstr_bytes_and_sym_hash_match() {
        let buf = b"0123456789abcdef\nsecond_line_with_more_than_16_bytes\n";
        assert_eq!(find_byte(buf, b'\n'), Some(16));
        assert_eq!(find_byte(&buf[17..], b'\n'), Some(35));
        assert_eq!(find_byte(buf, b'Z'), None);

        let sym = b"android_dlopen_ext_long_symbol_name\0";
        for offset in 0..sym.len() {
            let got = unsafe { cstr_bytes(sym.as_ptr().add(offset)) };
            assert_eq!(got, &sym[offset..sym.len() - 1]);
        }
        assert_eq!(sym_hash(b"openat"), sym_hash(b"openat"));
        assert_ne!(sym_hash(b"openat"), sym_hash(b"openat64"));
        assert!(bytes_eq(b"0123456789abcdef_tail", b"0123456789abcdef_tail"));
        assert!(!bytes_eq(b"0123456789abcdef_tail", b"0123456789abcdef_taiX"));
    }

    #[test]
    fn patch_restores_original_protection_and_keeps_first_original() {
        unsafe {
            let ps = page_size();
            let pages = libc::mmap(
                std::ptr::null_mut(),
                ps * 2,
                libc::PROT_READ,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            ) as usize;
            assert_ne!(pages as *mut c_void, libc::MAP_FAILED);
            let page0 = pages;
            let page1 = pages + ps;
            let maps = Maps::read_self();
            let regexes = Regexes::compile(std::iter::empty());
            let mut ctx = CommitCtx {
                hooks: &[],
                excludes: &[],
                maps: &maps,
                regexes: &regexes,
                applied: 0,
                backups_written: Vec::new(),
                pending_writes: Vec::new(),
            };
            // Stack garbage in the module's backup must not stop the original being stored.
            let mut old0: usize = 0xdead_beef;
            let mut old1: usize = 0xdead_beef;
            let out0 = &mut old0 as *mut usize as usize;
            let out1 = &mut old1 as *mut usize as usize;
            let req = |f, out| PltHookReq {
                sel: HookSel::DevIno { dev: 0, ino: 0 },
                symbol: String::new(),
                sym_hash: 0,
                new_func: f,
                old_func_out: out,
            };
            // Interleave slots across two pages to verify page-batched stable ordering.
            ctx.hook_slot(page0 + 8, &req(0x1111, out0));
            ctx.hook_slot(page1 + 16, &req(0x3333, out1));
            ctx.hook_slot(page0 + 8, &req(0x2222, out0));
            ctx.hook_slot(page0 + 24, &req(0x4444, 0));
            ctx.flush_slots();
            assert_eq!(*((page0 + 8) as *const usize), 0x2222);
            assert_eq!(*((page0 + 24) as *const usize), 0x4444);
            assert_eq!(*((page1 + 16) as *const usize), 0x3333);
            assert_eq!(old0, 0, "backup holds the true original, not garbage or the first hook");
            assert_eq!(old1, 0);
            assert_eq!(ctx.applied, 4);
            let after = Maps::read_self();
            assert_eq!(after.prot_at(page0), libc::PROT_READ, "page0 back to read-only");
            assert_eq!(after.prot_at(page1), libc::PROT_READ, "page1 back to read-only");
            libc::munmap(pages as *mut c_void, ps * 2);
        }
    }
}
