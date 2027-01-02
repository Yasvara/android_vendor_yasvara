// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Reverse-RPC listener engine (`adsp_listener`, `apps_remotectl`, `apps_std`,
//! `apps_mem`, and `adspmsgd_apps`) servicing Hexagon DSP requests into HLOS.

use alloc::vec;
use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use crate::error::*;
use crate::ioctl::{ADSP_MMAP_ADD_PAGES, FASTRPC_MAP_FD};
use crate::rpcmem::{
    self, RPCMEM_DEFAULT_FLAGS, RPCMEM_HEAP_ID_DEFAULT, RPCMEM_HEAP_ID_SYSTEM,
};
use crate::sandbox::{
    domain_subdir_name, join_and_validate, validate_sandbox_path, DEFAULT_ADSP_AVS_CFG_PATH,
    DEFAULT_ADSP_LIBRARY_PATH,
};
use crate::sbuf::{
    pack_out_bufs, sbuf_align_up, unpack_in_bufs, unpack_out_lens, Sbuf,
};
use crate::scalars::{
    remote_scalars_inbufs, remote_scalars_inhandles, remote_scalars_length, remote_scalars_make,
    remote_scalars_makex, remote_scalars_method, remote_scalars_outbufs, remote_scalars_outhandles,
    RemoteArg, RemoteBuf, RemoteHandle, RemoteHandle64, ADSP_LISTENER_HANDLE, NUM_DOMAINS_EXTEND,
};
use crate::simd::{fast_copy, fast_zero, EnvPathSplitter};
use crate::sys::{
    self, Mutex, PthreadT, RawDir, RawStat, EFD_CLOEXEC, LOG_ERROR, LOG_INFO, O_APPEND, O_CLOEXEC,
    O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, RTLD_NOW, SEEK_CUR, SEEK_END, SEEK_SET, S_IFDIR,
    S_IFMT,
};
use crate::transport;

/// `apps_std_STAT` wire struct (`96` bytes = `12 * u64`, verified in `apps_std.h` & `apps_std_skel.c`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct AppsStdStat {
    pub tsz: u64,
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub rdev: u64,
    pub size: u64,
    pub atime: i64,
    pub atimensec: i64,
    pub mtime: i64,
    pub mtimensec: i64,
    pub ctime: i64,
    pub ctimensec: i64,
}

const _: [(); 96] = [(); core::mem::size_of::<AppsStdStat>()];

/// `apps_std_DIRENT` wire struct (`260` bytes with 1-byte trailing pad).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct AppsStdDirent {
    pub ino: i32,
    pub name: [u8; 255],
    pub _pad: u8,
}

const _: [(); 260] = [(); core::mem::size_of::<AppsStdDirent>()];

// ============================================================================
// Wire argument reading/writing helpers
// ============================================================================

#[inline]
unsafe fn arg_in_slice<'a>(pra: *const RemoteArg, idx: usize) -> Option<&'a [u8]> {
    let b = (*pra.add(idx)).buf;
    if b.len == 0 {
        Some(&[])
    } else if b.pv.is_null() {
        None
    } else {
        Some(core::slice::from_raw_parts(b.pv as *const u8, b.len))
    }
}

#[inline]
unsafe fn arg_out_slice<'a>(pra: *mut RemoteArg, idx: usize) -> Option<&'a mut [u8]> {
    let b = (*pra.add(idx)).buf;
    if b.len == 0 {
        Some(&mut [])
    } else if b.pv.is_null() {
        None
    } else {
        Some(core::slice::from_raw_parts_mut(b.pv as *mut u8, b.len))
    }
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    if end > buf.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

#[inline]
fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    read_u32_le(buf, off).map(|v| v as i32)
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    if end > buf.len() {
        return None;
    }
    Some(u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ]))
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) -> bool {
    match off.checked_add(4) {
        Some(end) if end <= buf.len() => {
            buf[off..end].copy_from_slice(&val.to_le_bytes());
            true
        }
        _ => false,
    }
}

#[inline]
fn write_u16_le(buf: &mut [u8], off: usize, val: u16) -> bool {
    match off.checked_add(2) {
        Some(end) if end <= buf.len() => {
            buf[off..end].copy_from_slice(&val.to_le_bytes());
            true
        }
        _ => false,
    }
}

#[inline]
fn write_u64_le(buf: &mut [u8], off: usize, val: u64) -> bool {
    match off.checked_add(8) {
        Some(end) if end <= buf.len() => {
            buf[off..end].copy_from_slice(&val.to_le_bytes());
            true
        }
        _ => false,
    }
}

/// Extract a NUL-terminated string slice (excluding trailing NUL) verified against `declared_len`.
#[inline]
unsafe fn read_wire_cstr<'a>(
    pra: *const RemoteArg,
    arg_idx: usize,
    declared_len: usize,
) -> Option<&'a [u8]> {
    if declared_len == 0 {
        return None;
    }
    let raw = arg_in_slice(pra, arg_idx)?;
    if raw.len() < declared_len || raw[declared_len - 1] != 0 {
        return None;
    }
    let s = &raw[..declared_len - 1];
    if s.contains(&0) {
        // Trim at first NUL if DSP padded the buffer.
        let pos = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        Some(&s[..pos])
    } else {
        Some(s)
    }
}

// ============================================================================
// Module table (`apps_remotectl` handle 0 + static & dynamic `dlopen` skels)
// ============================================================================

pub const HANDLE_APPS_REMOTECTL: RemoteHandle = 0;
pub const HANDLE_APPS_STD: RemoteHandle = 1;
pub const HANDLE_APPS_MEM: RemoteHandle = 2;
pub const HANDLE_ADSPMSGD_APPS: RemoteHandle = 3;

type DynInvokeFn = unsafe extern "C" fn(u32, *mut RemoteArg) -> i32;
type DynHandleInvokeFn = unsafe extern "C" fn(RemoteHandle64, u32, *mut RemoteArg) -> i32;

/// Parsed FastRPC reverse-module URI (`file:///libfoo_skel.so?sym&_modver=1.0` or plain `"foo"`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedModUri {
    pub lib_name: Vec<u8>,
    pub sym_name: Vec<u8>,
    pub is_modver_1_0: bool,
}

/// Parse a reverse-RPC module URI into NUL-terminated library filename, symbol name, and
/// `_modver=1.0` flag (matches `external/fastrpc/src/mod_table.c::parse_uri`).
pub fn parse_mod_uri(uri: &[u8]) -> Option<ParsedModUri> {
    if uri.is_empty() || uri.contains(&0) {
        return None;
    }
    if let Some(after_scheme) = uri.strip_prefix(b"file://") {
        let rest = after_scheme.strip_prefix(b"/").unwrap_or(after_scheme);
        let qpos = rest.iter().position(|&b| b == b'?')?;
        let file = &rest[..qpos];
        if file.is_empty() {
            return None;
        }
        let query = &rest[qpos + 1..];
        let (sym, tail) = match query.iter().position(|&b| b == b'&') {
            Some(amp) => (&query[..amp], &query[amp + 1..]),
            None => (query, &[][..]),
        };
        if sym.is_empty() {
            return None;
        }
        let mut is_v1 = false;
        for part in tail.split(|&b| b == b'&') {
            if part == b"_modver=1.0" {
                is_v1 = true;
            }
        }
        let mut lib_name = Vec::with_capacity(file.len() + 1);
        lib_name.extend_from_slice(file);
        lib_name.push(0);
        let mut sym_name = Vec::with_capacity(sym.len() + 1);
        sym_name.extend_from_slice(sym);
        sym_name.push(0);
        Some(ParsedModUri {
            lib_name,
            sym_name,
            is_modver_1_0: is_v1,
        })
    } else {
        // Plain module name (e.g., `"sns_registry"` -> `"libsns_registry_skel.so"`,
        // `"sns_registry_skel_invoke"`).
        let mut lib_name = Vec::with_capacity(uri.len() + 12);
        lib_name.extend_from_slice(b"lib");
        lib_name.extend_from_slice(uri);
        lib_name.extend_from_slice(b"_skel.so\0");
        let mut sym_name = Vec::with_capacity(uri.len() + 13);
        sym_name.extend_from_slice(uri);
        sym_name.extend_from_slice(b"_skel_invoke\0");
        Some(ParsedModUri {
            lib_name,
            sym_name,
            is_modver_1_0: false,
        })
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum StaticMod {
    AppsRemotectl,
    AppsStd,
    AppsMem,
    AdspmsgdApps,
}

#[derive(Copy, Clone)]
enum ModTarget {
    Static(StaticMod),
    Dynamic {
        dlhandle: *mut c_void,
        invoke: Option<DynInvokeFn>,
        handle_invoke: Option<DynHandleInvokeFn>,
        h64: RemoteHandle64,
    },
}

// SAFETY: `dlhandle` and function pointers are process-global dynamic loader handles
// synchronized by `MOD_TABLE` mutex and reference counting.
unsafe impl Send for ModTarget {}

struct ModSlot {
    handle: RemoteHandle,
    target: ModTarget,
    refs: u32,
}

struct ModTable {
    next_handle: RemoteHandle,
    slots: Vec<ModSlot>,
}

impl ModTable {
    const fn new() -> Self {
        Self {
            next_handle: 0x100,
            slots: Vec::new(),
        }
    }

    fn alloc_handle(&mut self) -> RemoteHandle {
        let h = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(0x100);
        h
    }

    fn resolve_static_name(raw_name: &[u8]) -> Option<StaticMod> {
        // Strip `file:///`, `lib`, `_skel.so?...`, etc. so both `"apps_std"` and
        // `"file:///libapps_std_skel.so?apps_std_skel_handle_invoke&_modver=1.0"` match.
        let mut s = raw_name;
        if let Some(q) = s.iter().position(|&b| b == b'?') {
            s = &s[..q];
        }
        if let Some(slash) = s.iter().rposition(|&b| b == b'/') {
            s = &s[slash + 1..];
        }
        if s.starts_with(b"lib") {
            s = &s[3..];
        }
        if let Some(pos) = crate::scalars::find_subslice(s, b"_skel") {
            s = &s[..pos];
        }
        if let Some(pos) = crate::scalars::find_subslice(s, b".so") {
            s = &s[..pos];
        }

        if s == b"apps_remotectl" {
            Some(StaticMod::AppsRemotectl)
        } else if s == b"apps_std" {
            Some(StaticMod::AppsStd)
        } else if s == b"apps_mem" {
            Some(StaticMod::AppsMem)
        } else if s == b"adspmsgd_apps" {
            Some(StaticMod::AdspmsgdApps)
        } else {
            None
        }
    }

    fn open_static(&mut self, kind: StaticMod) -> RemoteHandle {
        for slot in &mut self.slots {
            if let ModTarget::Static(k) = slot.target {
                if k == kind {
                    slot.refs = slot.refs.saturating_add(1);
                    return slot.handle;
                }
            }
        }
        let handle = if kind == StaticMod::AppsRemotectl {
            HANDLE_APPS_REMOTECTL
        } else {
            self.alloc_handle()
        };
        self.slots.push(ModSlot {
            handle,
            target: ModTarget::Static(kind),
            refs: 1,
        });
        handle
    }

    fn insert_dynamic(
        &mut self,
        dlhandle: *mut c_void,
        invoke: Option<DynInvokeFn>,
        handle_invoke: Option<DynHandleInvokeFn>,
        h64: RemoteHandle64,
    ) -> RemoteHandle {
        let handle = self.alloc_handle();
        self.slots.push(ModSlot {
            handle,
            target: ModTarget::Dynamic {
                dlhandle,
                invoke,
                handle_invoke,
                h64,
            },
            refs: 1,
        });
        handle
    }

    fn acquire_target(&mut self, handle: RemoteHandle) -> Option<(ModTarget, bool)> {
        match handle {
            HANDLE_APPS_REMOTECTL => Some((ModTarget::Static(StaticMod::AppsRemotectl), false)),
            HANDLE_APPS_STD => Some((ModTarget::Static(StaticMod::AppsStd), false)),
            HANDLE_APPS_MEM => Some((ModTarget::Static(StaticMod::AppsMem), false)),
            HANDLE_ADSPMSGD_APPS => Some((ModTarget::Static(StaticMod::AdspmsgdApps), false)),
            _ => {
                let slot = self.slots.iter_mut().find(|s| s.handle == handle)?;
                let is_dyn = matches!(slot.target, ModTarget::Dynamic { .. });
                if is_dyn {
                    slot.refs = slot.refs.saturating_add(1);
                }
                Some((slot.target, is_dyn))
            }
        }
    }

    fn release_handle(&mut self, handle: RemoteHandle) -> Result<Option<ModTarget>, i32> {
        if handle == HANDLE_APPS_REMOTECTL {
            return Ok(None);
        }
        if let Some(pos) = self.slots.iter().position(|s| s.handle == handle) {
            if self.slots[pos].refs <= 1 {
                let removed = self.slots.swap_remove(pos);
                Ok(Some(removed.target))
            } else {
                self.slots[pos].refs -= 1;
                Ok(None)
            }
        } else {
            Err(AEE_ENOSUCHHANDLE)
        }
    }
}

static MOD_TABLE: Mutex<ModTable> = Mutex::new(ModTable::new());

unsafe fn close_dynamic_target(target: ModTarget) -> i32 {
    if let ModTarget::Dynamic {
        dlhandle,
        handle_invoke,
        h64,
        ..
    } = target
    {
        if let Some(hfn) = handle_invoke {
            if h64 != 0 {
                let mut arg = RemoteArg { h64 };
                let _ = hfn(0, remote_scalars_makex(0, 1, 0, 0, 1, 0), &mut arg);
            }
        }
        if !dlhandle.is_null() {
            return sys::dlclose(dlhandle);
        }
    }
    AEE_SUCCESS
}

unsafe fn open_mod_entry(uri: &[u8]) -> Result<RemoteHandle, (i32, Vec<u8>)> {
    if let Some(kind) = ModTable::resolve_static_name(uri) {
        return Ok(MOD_TABLE.lock().open_static(kind));
    }

    let parsed = parse_mod_uri(uri).ok_or_else(|| (AEE_ENOSUCHMOD, b"invalid module uri\0".to_vec()))?;
    let dlhandle = sys::dlopen(parsed.lib_name.as_ptr().cast(), RTLD_NOW);
    if dlhandle.is_null() {
        let mut msg = Vec::new();
        let err_ptr = sys::dlerror();
        if let Some(s) = sys::cstr_slice(err_ptr, 240) {
            msg.extend_from_slice(s);
        } else {
            msg.extend_from_slice(b"dlopen failed");
        }
        msg.push(0);
        log_error_with_path("mod_table dlopen failed: ", &parsed.lib_name);
        return Err((-5, msg));
    }

    let sym_ptr = sys::dlsym(dlhandle, parsed.sym_name.as_ptr().cast());
    if sym_ptr.is_null() {
        let mut msg = Vec::new();
        let err_ptr = sys::dlerror();
        if let Some(s) = sys::cstr_slice(err_ptr, 240) {
            msg.extend_from_slice(s);
        } else {
            msg.extend_from_slice(b"dlsym failed");
        }
        msg.push(0);
        let _ = sys::dlclose(dlhandle);
        log_error_with_path("mod_table dlsym failed: ", &parsed.sym_name);
        return Err((AEE_ENOSUCHSYMBOL, msg));
    }

    if parsed.is_modver_1_0 {
        let hfn: DynHandleInvokeFn = core::mem::transmute(sym_ptr);
        let mut uri_nul = Vec::with_capacity(uri.len() + 1);
        uri_nul.extend_from_slice(uri);
        uri_nul.push(0);
        let mut len_u32 = uri_nul.len() as u32;
        let mut args = [
            RemoteArg {
                buf: RemoteBuf {
                    pv: (&mut len_u32 as *mut u32).cast(),
                    len: 4,
                },
            },
            RemoteArg {
                buf: RemoteBuf {
                    pv: uri_nul.as_mut_ptr().cast(),
                    len: uri_nul.len(),
                },
            },
            RemoteArg { h64: 0 },
        ];
        let rc = hfn(0, remote_scalars_makex(0, 0, 2, 0, 0, 1), args.as_mut_ptr());
        if rc != AEE_SUCCESS {
            let _ = sys::dlclose(dlhandle);
            return Err((rc, b"handle_open failed\0".to_vec()));
        }
        let h64 = args[2].h64;
        let handle = MOD_TABLE
            .lock()
            .insert_dynamic(dlhandle, None, Some(hfn), h64);
        Ok(handle)
    } else {
        let ifn: DynInvokeFn = core::mem::transmute(sym_ptr);
        let handle = MOD_TABLE.lock().insert_dynamic(dlhandle, Some(ifn), None, 0);
        Ok(handle)
    }
}

/// Dispatch a reverse-RPC invocation for `handle` (`mod_table_invoke`).
///
/// # Safety
/// `pra` must point to at least `remote_scalars_length(sc)` initialized `RemoteArg` items
/// (or be null when `remote_scalars_length(sc) == 0`).
pub unsafe fn mod_table_invoke(handle: RemoteHandle, sc: u32, pra: *mut RemoteArg) -> i32 {
    let acquired = {
        let mut tbl = MOD_TABLE.lock();
        tbl.acquire_target(handle)
    };
    let (target, is_dyn) = match acquired {
        Some(pair) => pair,
        None => return AEE_ENOSUCHHANDLE,
    };

    let rc = match target {
        ModTarget::Static(StaticMod::AppsRemotectl) => apps_remotectl_skel_invoke(sc, pra),
        ModTarget::Static(StaticMod::AppsStd) => apps_std_skel_invoke(sc, pra),
        ModTarget::Static(StaticMod::AppsMem) => apps_mem_skel_invoke(sc, pra),
        ModTarget::Static(StaticMod::AdspmsgdApps) => adspmsgd_apps_skel_invoke(sc, pra),
        ModTarget::Dynamic {
            invoke: Some(ifn), ..
        } => ifn(sc, pra),
        ModTarget::Dynamic {
            handle_invoke: Some(hfn),
            h64,
            ..
        } => hfn(h64, sc, pra),
        ModTarget::Dynamic { .. } => AEE_ENOSUCHSYMBOL,
    };

    if is_dyn {
        let dropped = MOD_TABLE.lock().release_handle(handle).ok().flatten();
        if let Some(t) = dropped {
            let _ = close_dynamic_target(t);
        }
    }
    rc
}

fn log_error_with_path(prefix: &str, path: &[u8]) {
    let trimmed = match path.iter().position(|&b| b == 0) {
        Some(p) => &path[..p],
        None => path,
    };
    let mut buf = [0u8; 255];
    let p_len = prefix.len().min(buf.len());
    buf[..p_len].copy_from_slice(&prefix.as_bytes()[..p_len]);
    let rem = buf.len().saturating_sub(p_len);
    let t_len = trimmed.len().min(rem);
    buf[p_len..p_len + t_len].copy_from_slice(&trimmed[..t_len]);
    if let Ok(s) = core::str::from_utf8(&buf[..p_len + t_len]) {
        sys::log_line(LOG_ERROR, s);
    }
}

// ============================================================================
// `apps_remotectl_skel_invoke` (handle 0, mid 0=open, 1=close)
// ============================================================================

/// Reverse-RPC `apps_remotectl` skeleton (`0=open`, `1=close`).
///
/// # Safety
/// `pra` must match the buffers described by `sc`.
pub unsafe fn apps_remotectl_skel_invoke(sc: u32, pra: *mut RemoteArg) -> i32 {
    let in_bufs = remote_scalars_inbufs(sc);
    let out_bufs = remote_scalars_outbufs(sc);
    let total = remote_scalars_length(sc);
    if total > 0 && pra.is_null() {
        return AEE_EBADPARM;
    }

    match remote_scalars_method(sc) {
        0 => {
            // open(name, *handle, dlStr, dlStrLen, *dlErr)
            if in_bufs < 2 || out_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let name_len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let dl_str_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let name = match read_wire_cstr(pra, 1, name_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let dl_out = match arg_out_slice(pra, in_bufs + 1) {
                Some(s) if s.len() >= dl_str_len => s,
                _ => return AEE_EBADPARM,
            };

            match open_mod_entry(name) {
                Ok(h) => {
                    write_u32_le(prim_out, 0, h);
                    write_u32_le(prim_out, 4, AEE_SUCCESS as u32);
                    if !dl_out.is_empty() {
                        dl_out[0] = 0;
                    }
                    AEE_SUCCESS
                }
                Err((err, msg)) => {
                    write_u32_le(prim_out, 0, 0);
                    write_u32_le(prim_out, 4, err as u32);
                    let n = msg.len().min(dl_out.len());
                    if n > 0 {
                        fast_copy(&mut dl_out[..n], &msg[..n]);
                        dl_out[n - 1] = 0;
                    }
                    AEE_SUCCESS
                }
            }
        }
        1 => {
            // close(handle, errStr, errStrLen, *dlErr)
            if in_bufs < 1 || out_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let handle = read_u32_le(prim_in, 0).unwrap_or(0);
            let err_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let err_out = match arg_out_slice(pra, in_bufs + 1) {
                Some(s) if s.len() >= err_len => s,
                _ => return AEE_EBADPARM,
            };

            let rc = match MOD_TABLE.lock().release_handle(handle) {
                Ok(Some(target)) => close_dynamic_target(target),
                Ok(None) => AEE_SUCCESS,
                Err(e) => e,
            };
            write_u32_le(prim_out, 0, rc as u32);
            if !err_out.is_empty() {
                err_out[0] = 0;
            }
            AEE_SUCCESS
        }
        _ => AEE_EUNSUPPORTED,
    }
}

// ============================================================================
// `apps_std_skel_invoke` (mids 0..=30 + extended 31..=36)
// ============================================================================

struct FileSlot {
    id: i32,
    fd: c_int,
    eof: bool,
    err: i32,
}

struct DirSlot {
    id: u64,
    dir: *mut RawDir,
}

// SAFETY: `DirSlot` is only ever accessed while holding `APPS_STD` mutex.
unsafe impl Send for DirSlot {}

struct MappedFileFd {
    dma_fd: i32,
    buf: *mut c_void,
    size: usize,
    #[cfg(test)]
    _backing: Vec<u8>,
}

// SAFETY: `MappedFileFd` is only accessed while holding `APPS_STD` mutex.
unsafe impl Send for MappedFileFd {}

struct AppsStdState {
    next_file_id: i32,
    next_dir_id: u64,
    #[cfg(test)]
    next_mock_dma_fd: i32,
    files: Vec<FileSlot>,
    dirs: Vec<DirSlot>,
    mapped_fds: Vec<MappedFileFd>,
}

impl AppsStdState {
    const fn new() -> Self {
        Self {
            next_file_id: 100,
            next_dir_id: 1,
            #[cfg(test)]
            next_mock_dma_fd: 1000,
            files: Vec::new(),
            dirs: Vec::new(),
            mapped_fds: Vec::new(),
        }
    }

    fn alloc_file(&mut self, fd: c_int) -> i32 {
        let id = self.next_file_id;
        self.next_file_id = self.next_file_id.wrapping_add(1).max(100);
        self.files.push(FileSlot {
            id,
            fd,
            eof: false,
            err: 0,
        });
        id
    }

    fn get_file_mut(&mut self, id: i32) -> Option<&mut FileSlot> {
        self.files.iter_mut().find(|f| f.id == id)
    }

    fn remove_file(&mut self, id: i32) -> Option<FileSlot> {
        self.files
            .iter()
            .position(|f| f.id == id)
            .map(|p| self.files.swap_remove(p))
    }

    fn insert_mapped_fd(&mut self, entry: MappedFileFd) {
        self.mapped_fds.push(entry);
    }

    fn remove_mapped_fd(&mut self, dma_fd: i32) -> Option<MappedFileFd> {
        self.mapped_fds
            .iter()
            .position(|m| m.dma_fd == dma_fd)
            .map(|p| self.mapped_fds.swap_remove(p))
    }

    fn alloc_dir(&mut self, dir: *mut RawDir) -> u64 {
        let id = self.next_dir_id;
        self.next_dir_id = self.next_dir_id.wrapping_add(1).max(1);
        self.dirs.push(DirSlot { id, dir });
        id
    }

    fn get_dir(&self, id: u64) -> Option<*mut RawDir> {
        self.dirs.iter().find(|d| d.id == id).map(|d| d.dir)
    }

    fn remove_dir(&mut self, id: u64) -> Option<*mut RawDir> {
        self.dirs
            .iter()
            .position(|d| d.id == id)
            .map(|p| self.dirs.swap_remove(p).dir)
    }
}

static APPS_STD: Mutex<AppsStdState> = Mutex::new(AppsStdState::new());

/// Parse stdio `fopen` mode (`"r"`, `"rb"`, `"r+"`, `"w"`, `"wb"`, `"w+"`, `"a"`, `"a+"`) into POSIX flags.
pub fn parse_fopen_mode(mode: &[u8]) -> Result<c_int, i32> {
    if mode.is_empty() {
        return Err(AEE_EBADPARM);
    }
    let plus = mode.contains(&b'+');
    let base = match mode[0] {
        b'r' => {
            if plus {
                O_RDWR
            } else {
                O_RDONLY
            }
        }
        b'w' => {
            if plus {
                O_RDWR | O_CREAT | O_TRUNC
            } else {
                O_WRONLY | O_CREAT | O_TRUNC
            }
        }
        b'a' => {
            if plus {
                O_RDWR | O_CREAT | O_APPEND
            } else {
                O_WRONLY | O_CREAT | O_APPEND
            }
        }
        _ => return Err(AEE_EBADPARM),
    };
    Ok(base | O_CLOEXEC)
}

fn validate_sandbox_logged(path: &[u8]) -> Result<Vec<u8>, i32> {
    match validate_sandbox_path(path) {
        Ok(p) => Ok(p),
        Err(e) => {
            if e == AEE_EPRIVLEVEL {
                log_error_with_path("sandbox denied path: ", path);
            }
            Err(e)
        }
    }
}

fn open_sandboxed_file(path: &[u8], mode: &[u8]) -> Result<(i32, c_int), i32> {
    let flags = parse_fopen_mode(mode)?;
    let canonical = validate_sandbox_logged(path)?;
    let fd = sys::open_nul(&canonical, flags, 0o660).map_err(aee_from_errno)?;
    let id = APPS_STD.lock().alloc_file(fd);
    Ok((id, fd))
}

fn lookup_env_value(name: &[u8]) -> Option<Vec<u8>> {
    if name.is_empty() || name.contains(&0) {
        return None;
    }
    let mut name_nul = Vec::with_capacity(name.len() + 1);
    name_nul.extend_from_slice(name);
    name_nul.push(0);
    let ptr = unsafe { sys::getenv(name_nul.as_ptr().cast()) };
    if !ptr.is_null() {
        if let Some(val) = unsafe { sys::cstr_slice(ptr, 8192) } {
            let mut out = Vec::with_capacity(val.len());
            out.extend_from_slice(val);
            return Some(out);
        }
    }
    // Stock SM8735 defaults when env var is unset in the daemon/app environment.
    if name == b"ADSP_LIBRARY_PATH" || name == b"DSP_LIBRARY_PATH" {
        let mut out = Vec::with_capacity(DEFAULT_ADSP_LIBRARY_PATH.len());
        out.extend_from_slice(DEFAULT_ADSP_LIBRARY_PATH);
        return Some(out);
    }
    if name == b"ADSP_AVS_CFG_PATH" {
        let mut out = Vec::with_capacity(DEFAULT_ADSP_AVS_CFG_PATH.len());
        out.extend_from_slice(DEFAULT_ADSP_AVS_CFG_PATH);
        return Some(out);
    }
    None
}

/// Build the full search-path list for `env_var`, appending `DEFAULT_ADSP_LIBRARY_PATH`
/// as fallback when `env_var` is `ADSP_LIBRARY_PATH` / `DSP_LIBRARY_PATH` (matching
/// stock SM8735 `apps_std_imp.c::get_dirlist_from_env`).
fn build_search_env_list(env_var: &[u8]) -> Option<Vec<u8>> {
    let mut out = lookup_env_value(env_var)?;
    if env_var == b"ADSP_LIBRARY_PATH" || env_var == b"DSP_LIBRARY_PATH" {
        if !out.ends_with(b";") {
            out.push(b';');
        }
        out.extend_from_slice(DEFAULT_ADSP_LIBRARY_PATH);
    }
    Some(out)
}

/// Join `dir`, `dom_subdir`, and `name` (`<dir>/<dom_subdir>/<name>`), then validate.
fn join_dom_and_validate(dir: &[u8], dom_subdir: &[u8], name: &[u8]) -> Result<Vec<u8>, i32> {
    let mut sub = Vec::with_capacity(dom_subdir.len() + 1 + name.len());
    sub.extend_from_slice(dom_subdir);
    sub.push(b'/');
    sub.extend_from_slice(name);
    join_and_validate(dir, &sub)
}

/// Iterate over candidate canonical paths for `apps_std_*_with_env*`:
/// for each `dir` in `env_var`, probes `<dir>/<dom_subdir>/<name>` first, then `<dir>/<name>`.
fn try_search_paths<T, F>(
    env_var: &[u8],
    delim: &[u8],
    name: &[u8],
    mut op: F,
) -> Result<T, i32>
where
    F: FnMut(&[u8]) -> Result<T, i32>,
{
    if name.starts_with(b"/") {
        let canonical = validate_sandbox_logged(name)?;
        return op(&canonical);
    }
    let d1 = delim.first().copied().unwrap_or(b';');
    let d2 = delim.get(1).copied().unwrap_or(b':');
    let dom_sub = domain_subdir_name(transport::current_thread_domain());

    if let Some(env_val) = build_search_env_list(env_var) {
        let mut last_err = AEE_ENOSUCHFILE;
        for dir in EnvPathSplitter::new(&env_val, d1, d2) {
            if let Ok(cand) = join_dom_and_validate(dir, dom_sub, name) {
                match op(&cand) {
                    Ok(v) => return Ok(v),
                    Err(e) => last_err = e,
                }
            }
            if let Ok(cand) = join_and_validate(dir, name) {
                match op(&cand) {
                    Ok(v) => return Ok(v),
                    Err(e) => last_err = e,
                }
            }
        }
        Err(last_err)
    } else {
        let canonical = validate_sandbox_logged(name)?;
        op(&canonical)
    }
}

fn open_with_env_impl(
    env_var: &[u8],
    delim: &[u8],
    name: &[u8],
    mode: &[u8],
) -> Result<(i32, c_int), i32> {
    let flags = parse_fopen_mode(mode)?;
    try_search_paths(env_var, delim, name, |canonical| {
        let fd = sys::open_nul(canonical, flags, 0o660).map_err(aee_from_errno)?;
        let id = APPS_STD.lock().alloc_file(fd);
        Ok((id, fd))
    })
}

/// Exact stock `apps_std_fopen_fd` implementation (verified in `libadsprpc.so` `0x597a0..0x59ee0`):
/// 1. Open the sandboxed file and `fstat` its size.
/// 2. Allocate a DMA-BUF via `rpcmem_alloc2(SYSTEM, DEFAULT_FLAGS, size)`.
/// 3. Read all file bytes into the DMA-BUF and close the POSIX file fd.
/// 4. Map the DMA-BUF into the DSP via `fastrpc_mmap(domain, dma_fd, buf, 0, size, FASTRPC_MAP_FD)`.
/// 5. Track `(dma_fd, buf, size)` for `apps_std_fclose_fd` and return `(dma_fd, file_size)`.
fn fopen_fd_canonical(canonical: &[u8], mode: &[u8]) -> Result<(i32, u32), i32> {
    let flags = parse_fopen_mode(mode)?;
    let file_fd = sys::open_nul(canonical, flags, 0o660).map_err(aee_from_errno)?;
    let mut st = RawStat::default();
    if unsafe { sys::fstat(file_fd, &mut st) } != 0 {
        let e = sys::last_errno();
        unsafe {
            let _ = sys::close(file_fd);
        }
        return Err(aee_from_errno(e));
    }
    if st.st_size <= 0 || st.st_size > (i32::MAX as i64) {
        unsafe {
            let _ = sys::close(file_fd);
        }
        return Err(AEE_EBADSIZE);
    }
    let size = st.st_size as usize;

    #[cfg(not(test))]
    {
        let buf = rpcmem::rpcmem_alloc2(RPCMEM_HEAP_ID_SYSTEM, RPCMEM_DEFAULT_FLAGS, size);
        if buf.is_null() {
            unsafe {
                let _ = sys::close(file_fd);
            }
            log_error_with_path("apps_std_fopen_fd rpcmem_alloc failed: ", canonical);
            return Err(AEE_ENORPCMEMORY);
        }
        let mut off = 0usize;
        while off < size {
            let n = unsafe { sys::read(file_fd, (buf as *mut u8).add(off).cast(), size - off) };
            if n > 0 {
                off += n as usize;
            } else if n == 0 {
                break;
            } else {
                let e = sys::last_errno();
                if e == EINTR {
                    continue;
                }
                unsafe {
                    let _ = sys::close(file_fd);
                }
                rpcmem::rpcmem_free(buf);
                return Err(AEE_EFREAD);
            }
        }
        unsafe {
            let _ = sys::close(file_fd);
        }

        let dma_fd = rpcmem::rpcmem_to_fd(buf);
        if dma_fd < 0 {
            rpcmem::rpcmem_free(buf);
            return Err(AEE_EBADFD);
        }
        let dom = transport::current_thread_domain();
        let map_rc = transport::fastrpc_mmap(dom, dma_fd, buf, 0, size, FASTRPC_MAP_FD);
        if map_rc != AEE_SUCCESS {
            log_error_with_path("apps_std_fopen_fd fastrpc_mmap failed: ", canonical);
            rpcmem::rpcmem_free(buf);
            return Err(map_rc);
        }
        APPS_STD.lock().insert_mapped_fd(MappedFileFd { dma_fd, buf, size });
        Ok((dma_fd, size as u32))
    }

    #[cfg(test)]
    {
        let mut backing = vec![0u8; size];
        let mut off = 0usize;
        while off < size {
            let n = unsafe { sys::read(file_fd, backing.as_mut_ptr().add(off).cast(), size - off) };
            if n > 0 {
                off += n as usize;
            } else if n == 0 {
                break;
            } else if sys::last_errno() == EINTR {
                continue;
            } else {
                unsafe {
                    let _ = sys::close(file_fd);
                }
                return Err(AEE_EFREAD);
            }
        }
        unsafe {
            let _ = sys::close(file_fd);
        }
        let mut st_guard = APPS_STD.lock();
        let dma_fd = st_guard.next_mock_dma_fd;
        st_guard.next_mock_dma_fd = st_guard.next_mock_dma_fd.wrapping_add(1).max(1000);
        let buf = backing.as_mut_ptr().cast();
        st_guard.insert_mapped_fd(MappedFileFd {
            dma_fd,
            buf,
            size,
            _backing: backing,
        });
        Ok((dma_fd, size as u32))
    }
}

fn fopen_fd_impl(path: &[u8], mode: &[u8]) -> Result<(i32, u32), i32> {
    let canonical = validate_sandbox_logged(path)?;
    fopen_fd_canonical(&canonical, mode)
}

fn fopen_with_env_fd_impl(
    env_var: &[u8],
    delim: &[u8],
    name: &[u8],
    mode: &[u8],
) -> Result<(i32, u32), i32> {
    try_search_paths(env_var, delim, name, |canonical| {
        fopen_fd_canonical(canonical, mode)
    })
}

fn fclose_fd_impl(dma_fd: i32) -> i32 {
    if dma_fd < 0 {
        return AEE_EBADFD;
    }
    let entry = match APPS_STD.lock().remove_mapped_fd(dma_fd) {
        Some(m) => m,
        None => return AEE_ENOSUCHSTREAM,
    };
    #[cfg(not(test))]
    {
        let dom = transport::current_thread_domain();
        let rc = transport::fastrpc_munmap(dom, entry.dma_fd, entry.buf, entry.size);
        rpcmem::rpcmem_free(entry.buf);
        rc
    }
    #[cfg(test)]
    {
        let _ = (entry.buf, entry.size, entry._backing);
        AEE_SUCCESS
    }
}

fn raw_stat_to_apps_std(st: &RawStat) -> AppsStdStat {
    AppsStdStat {
        tsz: 0,
        dev: st.st_dev,
        ino: st.st_ino,
        mode: st.st_mode,
        nlink: st.st_nlink as u32,
        rdev: st.st_rdev,
        size: st.st_size.max(0) as u64,
        atime: st.st_atime,
        atimensec: st.st_atime_nsec,
        mtime: st.st_mtime,
        mtimensec: st.st_mtime_nsec,
        ctime: st.st_ctime,
        ctimensec: st.st_ctime_nsec,
    }
}

/// Complete reverse-RPC `apps_std` skeleton (`0..=30` and extended `31..=36`).
///
/// # Safety
/// `pra` must point to at least `remote_scalars_length(sc)` valid `RemoteArg` items.
pub unsafe fn apps_std_skel_invoke(sc: u32, pra: *mut RemoteArg) -> i32 {
    let in_bufs = remote_scalars_inbufs(sc);
    let out_bufs = remote_scalars_outbufs(sc);
    let total = remote_scalars_length(sc);
    if total > 0 && pra.is_null() {
        return AEE_EBADPARM;
    }

    let method = remote_scalars_method(sc);
    if method == 31 {
        if in_bufs < 1 {
            return AEE_EBADPARM;
        }
        let prim_in = match arg_in_slice(pra, 0) {
            Some(s) if s.len() >= 4 => s,
            _ => return AEE_EBADPARM,
        };
        let ext_mid = read_u32_le(prim_in, 0).unwrap_or(0);
        return apps_std_extended_invoke(ext_mid, in_bufs, out_bufs, pra);
    }

    match method {
        0 => {
            // fopen(name, mode) -> psout
            if in_bufs < 3 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let name_len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let mode_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let name = match read_wire_cstr(pra, 1, name_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let mode = match read_wire_cstr(pra, 2, mode_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            match open_sandboxed_file(name, mode) {
                Ok((id, _)) => {
                    write_u32_le(prim_out, 0, id as u32);
                    AEE_SUCCESS
                }
                Err(e) => e,
            }
        }
        1 => {
            // freopen(sin, name, mode) -> psout
            if in_bufs < 3 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 12 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let name_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let mode_len = read_u32_le(prim_in, 8).unwrap_or(0) as usize;
            let name = match read_wire_cstr(pra, 1, name_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let mode = match read_wire_cstr(pra, 2, mode_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            if let Some(old) = APPS_STD.lock().remove_file(sin) {
                let _ = sys::close(old.fd);
            }
            match open_sandboxed_file(name, mode) {
                Ok((id, _)) => {
                    write_u32_le(prim_out, 0, id as u32);
                    AEE_SUCCESS
                }
                Err(e) => e,
            }
        }
        2 => {
            // fflush(sin) — unbuffered POSIX fd, validate handle exists.
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            if APPS_STD.lock().get_file_mut(sin).is_some() {
                AEE_SUCCESS
            } else {
                AEE_ENOSUCHSTREAM
            }
        }
        3 => {
            // fclose(sin)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            match APPS_STD.lock().remove_file(sin) {
                Some(slot) => {
                    if sys::close(slot.fd) == 0 {
                        AEE_SUCCESS
                    } else {
                        aee_from_errno(sys::last_errno())
                    }
                }
                None => AEE_ENOSUCHSTREAM,
            }
        }
        4 => {
            // fread(sin, buf, bufLen) -> (bytesRead, bEOF)
            if in_bufs < 1 || out_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let req_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let out_buf = match arg_out_slice(pra, in_bufs + 1) {
                Some(s) if s.len() >= req_len => s,
                _ => return AEE_EBADPARM,
            };
            let fd = {
                let mut st = APPS_STD.lock();
                match st.get_file_mut(sin) {
                    Some(f) => f.fd,
                    None => return AEE_ENOSUCHSTREAM,
                }
            };
            let mut total_read = 0usize;
            let mut hit_eof = false;
            while total_read < req_len {
                let n = sys::read(
                    fd,
                    out_buf.as_mut_ptr().add(total_read).cast(),
                    req_len - total_read,
                );
                if n > 0 {
                    total_read += n as usize;
                } else if n == 0 {
                    hit_eof = true;
                    break;
                } else {
                    let e = sys::last_errno();
                    if e == EINTR {
                        continue;
                    }
                    let mut st = APPS_STD.lock();
                    if let Some(f) = st.get_file_mut(sin) {
                        f.err = e;
                    }
                    if total_read == 0 {
                        return aee_from_errno(e);
                    }
                    break;
                }
            }
            {
                let mut st = APPS_STD.lock();
                if let Some(f) = st.get_file_mut(sin) {
                    f.eof = hit_eof;
                }
            }
            write_u32_le(prim_out, 0, total_read as u32);
            write_u32_le(prim_out, 4, if hit_eof { 1 } else { 0 });
            AEE_SUCCESS
        }
        5 => {
            // fwrite(sin, buf, bufLen) -> (bytesWritten, bEOF)
            if in_bufs < 2 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let req_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let in_buf = match arg_in_slice(pra, 1) {
                Some(s) if s.len() >= req_len => &s[..req_len],
                _ => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let fd = {
                let mut st = APPS_STD.lock();
                match st.get_file_mut(sin) {
                    Some(f) => f.fd,
                    None => return AEE_ENOSUCHSTREAM,
                }
            };
            let mut total_written = 0usize;
            while total_written < req_len {
                let n = sys::write(
                    fd,
                    in_buf.as_ptr().add(total_written).cast(),
                    req_len - total_written,
                );
                if n > 0 {
                    total_written += n as usize;
                } else if n < 0 {
                    let e = sys::last_errno();
                    if e == EINTR {
                        continue;
                    }
                    let mut st = APPS_STD.lock();
                    if let Some(f) = st.get_file_mut(sin) {
                        f.err = e;
                    }
                    if total_written == 0 {
                        return aee_from_errno(e);
                    }
                    break;
                } else {
                    break;
                }
            }
            write_u32_le(prim_out, 0, total_written as u32);
            write_u32_le(prim_out, 4, 0);
            AEE_SUCCESS
        }
        6 => {
            // fgetpos(sin, pos, posLen) -> posLenReq
            if in_bufs < 1 || out_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let pos_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let pos_buf = match arg_out_slice(pra, in_bufs + 1) {
                Some(s) if s.len() >= pos_len => s,
                _ => return AEE_EBADPARM,
            };
            let fd = match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => f.fd,
                None => return AEE_ENOSUCHSTREAM,
            };
            let off = sys::lseek(fd, 0, SEEK_CUR);
            if off < 0 {
                return aee_from_errno(sys::last_errno());
            }
            let bytes = off.to_le_bytes();
            let copy_len = pos_len.min(bytes.len());
            if copy_len > 0 {
                fast_copy(&mut pos_buf[..copy_len], &bytes[..copy_len]);
            }
            write_u32_le(prim_out, 0, bytes.len() as u32);
            AEE_SUCCESS
        }
        7 => {
            // fsetpos(sin, pos, posLen)
            if in_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let pos_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            if pos_len != 8 {
                return AEE_EBADSIZE;
            }
            let pos_buf = match arg_in_slice(pra, 1) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let off = read_u64_le(pos_buf, 0).unwrap_or(0) as i64;
            let fd = match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => {
                    f.eof = false;
                    f.fd
                }
                None => return AEE_ENOSUCHSTREAM,
            };
            if sys::lseek(fd, off, SEEK_SET) < 0 {
                aee_from_errno(sys::last_errno())
            } else {
                AEE_SUCCESS
            }
        }
        8 => {
            // ftell(sin) -> pos: i32
            if in_bufs < 1 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let fd = match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => f.fd,
                None => return AEE_ENOSUCHSTREAM,
            };
            let off = sys::lseek(fd, 0, SEEK_CUR);
            if off < 0 {
                return aee_from_errno(sys::last_errno());
            }
            write_u32_le(prim_out, 0, off as u32);
            AEE_SUCCESS
        }
        9 => {
            // fseek(sin, offset, whence)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 12 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let offset = read_i32_le(prim_in, 4).unwrap_or(0) as i64;
            let whence = match read_u32_le(prim_in, 8).unwrap_or(u32::MAX) {
                0 => SEEK_SET,
                1 => SEEK_CUR,
                2 => SEEK_END,
                _ => return AEE_EBADPARM,
            };
            let fd = match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => {
                    f.eof = false;
                    f.fd
                }
                None => return AEE_ENOSUCHSTREAM,
            };
            if sys::lseek(fd, offset, whence) < 0 {
                aee_from_errno(sys::last_errno())
            } else {
                AEE_SUCCESS
            }
        }
        10 => {
            // flen(sin) -> len: u64
            if in_bufs < 1 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let fd = match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => f.fd,
                None => return AEE_ENOSUCHSTREAM,
            };
            let mut st = RawStat::default();
            if sys::fstat(fd, &mut st) != 0 {
                return aee_from_errno(sys::last_errno());
            }
            write_u64_le(prim_out, 0, st.st_size.max(0) as u64);
            AEE_SUCCESS
        }
        11 => {
            // rewind(sin)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let fd = match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => {
                    f.eof = false;
                    f.err = 0;
                    f.fd
                }
                None => return AEE_ENOSUCHSTREAM,
            };
            let _ = sys::lseek(fd, 0, SEEK_SET);
            AEE_SUCCESS
        }
        12 => {
            // feof(sin) -> bEOF
            if in_bufs < 1 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => {
                    write_u32_le(prim_out, 0, if f.eof { 1 } else { 0 });
                    AEE_SUCCESS
                }
                None => AEE_ENOSUCHSTREAM,
            }
        }
        13 => {
            // ferror(sin) -> err
            if in_bufs < 1 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => {
                    write_u32_le(prim_out, 0, f.err as u32);
                    AEE_SUCCESS
                }
                None => AEE_ENOSUCHSTREAM,
            }
        }
        14 => {
            // clearerr(sin)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => {
                    f.eof = false;
                    f.err = 0;
                    AEE_SUCCESS
                }
                None => AEE_ENOSUCHSTREAM,
            }
        }
        15 => {
            // print_string(str)
            if in_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let text = match read_wire_cstr(pra, 1, len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            if let Ok(s) = core::str::from_utf8(text) {
                sys::log_line(LOG_INFO, s);
            }
            AEE_SUCCESS
        }
        16 => {
            // getenv(name, val, valLen) -> valLenReq
            if in_bufs < 2 || out_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let name_len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let val_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let name = match read_wire_cstr(pra, 1, name_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let val_out = match arg_out_slice(pra, in_bufs + 1) {
                Some(s) if s.len() >= val_len => s,
                _ => return AEE_EBADPARM,
            };
            match lookup_env_value(name) {
                Some(val) => {
                    let req = val.len() + 1;
                    write_u32_le(prim_out, 0, req as u32);
                    if val_len > 0 {
                        let copy_n = val.len().min(val_len - 1);
                        fast_copy(&mut val_out[..copy_n], &val[..copy_n]);
                        val_out[copy_n] = 0;
                    }
                    AEE_SUCCESS
                }
                None => AEE_EGETENV,
            }
        }
        17 => {
            // setenv(name, val, override)
            if in_bufs < 3 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 12 => s,
                _ => return AEE_EBADPARM,
            };
            let name_len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let val_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let over = read_i32_le(prim_in, 8).unwrap_or(0);
            let name = match read_wire_cstr(pra, 1, name_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let val = match read_wire_cstr(pra, 2, val_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let mut n_nul = Vec::with_capacity(name.len() + 1);
            n_nul.extend_from_slice(name);
            n_nul.push(0);
            let mut v_nul = Vec::with_capacity(val.len() + 1);
            v_nul.extend_from_slice(val);
            v_nul.push(0);
            if sys::setenv(n_nul.as_ptr().cast(), v_nul.as_ptr().cast(), over) == 0 {
                AEE_SUCCESS
            } else {
                AEE_ESETENV
            }
        }
        18 => {
            // unsetenv(name)
            if in_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let name_len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let name = match read_wire_cstr(pra, 1, name_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let mut n_nul = Vec::with_capacity(name.len() + 1);
            n_nul.extend_from_slice(name);
            n_nul.push(0);
            if sys::unsetenv(n_nul.as_ptr().cast()) == 0 {
                AEE_SUCCESS
            } else {
                aee_from_errno(sys::last_errno())
            }
        }
        19 => {
            // fopen_with_env(env, delim, name, mode) -> psout
            if in_bufs < 5 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 16 => s,
                _ => return AEE_EBADPARM,
            };
            let env_len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let delim_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let name_len = read_u32_le(prim_in, 8).unwrap_or(0) as usize;
            let mode_len = read_u32_le(prim_in, 12).unwrap_or(0) as usize;
            let env_var = match read_wire_cstr(pra, 1, env_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let delim = match read_wire_cstr(pra, 2, delim_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let name = match read_wire_cstr(pra, 3, name_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let mode = match read_wire_cstr(pra, 4, mode_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            match open_with_env_impl(env_var, delim, name, mode) {
                Ok((id, _)) => {
                    write_u32_le(prim_out, 0, id as u32);
                    AEE_SUCCESS
                }
                Err(e) => e,
            }
        }
        20 => {
            // fgets(sin, buf, bufLen) -> bEOF
            if in_bufs < 1 || out_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let buf_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let out_buf = match arg_out_slice(pra, in_bufs + 1) {
                Some(s) if s.len() >= buf_len => s,
                _ => return AEE_EBADPARM,
            };
            let fd = match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => f.fd,
                None => return AEE_ENOSUCHSTREAM,
            };
            if buf_len == 0 {
                write_u32_le(prim_out, 0, 0);
                return AEE_SUCCESS;
            }
            let mut pos = 0usize;
            let mut hit_eof = false;
            while pos + 1 < buf_len {
                let mut byte = 0u8;
                let n = sys::read(fd, (&mut byte as *mut u8).cast(), 1);
                if n == 1 {
                    out_buf[pos] = byte;
                    pos += 1;
                    if byte == b'\n' {
                        break;
                    }
                } else if n == 0 {
                    hit_eof = true;
                    break;
                } else {
                    let e = sys::last_errno();
                    if e == EINTR {
                        continue;
                    }
                    return aee_from_errno(e);
                }
            }
            out_buf[pos] = 0;
            if let Some(f) = APPS_STD.lock().get_file_mut(sin) {
                f.eof = hit_eof;
            }
            write_u32_le(prim_out, 0, if hit_eof && pos == 0 { 1 } else { 0 });
            AEE_SUCCESS
        }
        21 => {
            // get_search_paths_with_env(env, delim, paths, pathsLen) -> (numPaths: u32, maxPathLen: u16)
            if in_bufs < 4 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 12 => s,
                _ => return AEE_EBADPARM,
            };
            let env_len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let delim_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let paths_len = read_u32_le(prim_in, 8).unwrap_or(0) as usize;
            let env_var = match read_wire_cstr(pra, 1, env_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let delim = match read_wire_cstr(pra, 2, delim_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let path_lens_raw = match arg_in_slice(pra, 3) {
                Some(s) if s.len() >= paths_len.saturating_mul(4) => s,
                _ => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 6 => s,
                _ => return AEE_EBADPARM,
            };
            if out_bufs < 1 + paths_len {
                return AEE_EBADPARM;
            }

            let d1 = delim.first().copied().unwrap_or(b';');
            let d2 = delim.get(1).copied().unwrap_or(b':');
            let env_val = build_search_env_list(env_var).unwrap_or_default();

            let mut num_paths = 0u32;
            let mut max_len = 0u16;
            for seg in EnvPathSplitter::new(&env_val, d1, d2) {
                let mut seg_nul = Vec::with_capacity(seg.len() + 1);
                seg_nul.extend_from_slice(seg);
                seg_nul.push(0);
                let mut st = RawStat::default();
                if sys::stat(seg_nul.as_ptr().cast(), &mut st) != 0
                    || (st.st_mode & S_IFMT) != S_IFDIR
                {
                    continue;
                }
                let seg_with_nul = seg.len().saturating_add(1);
                if seg_with_nul > max_len as usize {
                    max_len = seg_with_nul.min(u16::MAX as usize) as u16;
                }
                let idx = num_paths as usize;
                if idx < paths_len {
                    let cap = read_u32_le(path_lens_raw, idx * 4).unwrap_or(0) as usize;
                    if let Some(dst) = arg_out_slice(pra, in_bufs + 1 + idx) {
                        let avail = dst.len().min(cap);
                        if avail > 0 {
                            let n = seg.len().min(avail - 1);
                            fast_copy(&mut dst[..n], &seg[..n]);
                            dst[n] = 0;
                        }
                    }
                }
                num_paths = num_paths.saturating_add(1);
            }
            write_u32_le(prim_out, 0, num_paths);
            write_u16_le(prim_out, 4, max_len);
            AEE_SUCCESS
        }
        22 => {
            // fileExists(path) -> exists: u8
            if in_bufs < 2 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let path_len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let path = match read_wire_cstr(pra, 1, path_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if !s.is_empty() => s,
                _ => return AEE_EBADPARM,
            };
            let exists = match validate_sandbox_path(path) {
                Ok(canonical) => sys::path_exists_nul(&canonical),
                Err(_) => false,
            };
            prim_out[0] = if exists { 1 } else { 0 };
            AEE_SUCCESS
        }
        23 => {
            // fsync(sin)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 0).unwrap_or(0);
            let fd = match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => f.fd,
                None => return AEE_ENOSUCHSTREAM,
            };
            if sys::fsync(fd) == 0 {
                AEE_SUCCESS
            } else {
                aee_from_errno(sys::last_errno())
            }
        }
        24 => {
            // fremove(name)
            if in_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let name = match read_wire_cstr(pra, 1, len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let canonical = match validate_sandbox_path(name) {
                Ok(p) => p,
                Err(e) => return e,
            };
            if sys::unlink(canonical.as_ptr().cast()) == 0 {
                AEE_SUCCESS
            } else {
                aee_from_errno(sys::last_errno())
            }
        }
        25 => {
            // fdopen_decrypt(sin) -> psout (DRM/license decryptor not integrated)
            AEE_EUNSUPPORTED
        }
        26 => {
            // opendir(name) -> handle: u64
            if in_bufs < 2 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let name = match read_wire_cstr(pra, 1, len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let canonical = match validate_sandbox_path(name) {
                Ok(p) => p,
                Err(e) => return e,
            };
            let dir = sys::opendir(canonical.as_ptr().cast());
            if dir.is_null() {
                return aee_from_errno(sys::last_errno());
            }
            let handle = APPS_STD.lock().alloc_dir(dir);
            write_u64_le(prim_out, 0, handle);
            AEE_SUCCESS
        }
        27 => {
            // closedir(handle: u64)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let handle = read_u64_le(prim_in, 0).unwrap_or(0);
            match APPS_STD.lock().remove_dir(handle) {
                Some(dir) => {
                    if sys::closedir(dir) == 0 {
                        AEE_SUCCESS
                    } else {
                        aee_from_errno(sys::last_errno())
                    }
                }
                None => AEE_EBADHANDLE,
            }
        }
        28 => {
            // readdir(handle: u64) -> (AppsStdDirent 260B, bEOF: i32) = 264B
            if in_bufs < 1 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let handle = read_u64_le(prim_in, 0).unwrap_or(0);
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 264 => s,
                _ => return AEE_EBADPARM,
            };
            let dir = match APPS_STD.lock().get_dir(handle) {
                Some(d) => d,
                None => return AEE_EBADHANDLE,
            };
            fast_zero(&mut prim_out[..264]);
            let ent = sys::readdir(dir);
            if ent.is_null() {
                write_u32_le(prim_out, 260, 1); // bEOF = 1
                return AEE_SUCCESS;
            }
            let ino = (*ent).d_ino as i32;
            write_u32_le(prim_out, 0, ino as u32);
            let name_ptr = (*ent).d_name.as_ptr() as *const c_char;
            if let Some(dname) = sys::cstr_slice(name_ptr, 254) {
                let n = dname.len().min(254);
                fast_copy(&mut prim_out[4..4 + n], &dname[..n]);
                prim_out[4 + n] = 0;
            }
            write_u32_le(prim_out, 260, 0); // bEOF = 0
            AEE_SUCCESS
        }
        29 => {
            // mkdir(name, mode)
            if in_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let mode = read_u32_le(prim_in, 4).unwrap_or(0o750);
            let name = match read_wire_cstr(pra, 1, len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let canonical = match validate_sandbox_path(name) {
                Ok(p) => p,
                Err(e) => return e,
            };
            if sys::mkdir(canonical.as_ptr().cast(), mode) == 0 {
                AEE_SUCCESS
            } else {
                aee_from_errno(sys::last_errno())
            }
        }
        30 => {
            // rmdir(name)
            if in_bufs < 2 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 4 => s,
                _ => return AEE_EBADPARM,
            };
            let len = read_u32_le(prim_in, 0).unwrap_or(0) as usize;
            let name = match read_wire_cstr(pra, 1, len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let canonical = match validate_sandbox_path(name) {
                Ok(p) => p,
                Err(e) => return e,
            };
            if sys::rmdir(canonical.as_ptr().cast()) == 0 {
                AEE_SUCCESS
            } else {
                aee_from_errno(sys::last_errno())
            }
        }
        _ => AEE_EUNSUPPORTED,
    }
}

/// Extended `apps_std` methods (`mid == 31`, sub-method in `primIn[0]`: `31..=36`).
unsafe fn apps_std_extended_invoke(
    ext_mid: u32,
    in_bufs: usize,
    out_bufs: usize,
    pra: *mut RemoteArg,
) -> i32 {
    match ext_mid {
        31 => {
            // stat(name) -> AppsStdStat (96B); relative names search ADSP_LIBRARY_PATH like stock.
            if in_bufs < 2 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let name = match read_wire_cstr(pra, 1, len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 96 => s,
                _ => return AEE_EBADPARM,
            };
            let raw = match try_search_paths(b"ADSP_LIBRARY_PATH", b";", name, |canonical| {
                let mut st = RawStat::default();
                if sys::stat(canonical.as_ptr().cast(), &mut st) == 0 {
                    Ok(st)
                } else {
                    Err(aee_from_errno(sys::last_errno()))
                }
            }) {
                Ok(st) => st,
                Err(e) => return e,
            };
            let out_st = raw_stat_to_apps_std(&raw);
            let src = core::slice::from_raw_parts(
                (&out_st as *const AppsStdStat).cast::<u8>(),
                core::mem::size_of::<AppsStdStat>(),
            );
            fast_copy(&mut prim_out[..96], src);
            AEE_SUCCESS
        }
        32 => {
            // ftrunc(sin, offset)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 12 => s,
                _ => return AEE_EBADPARM,
            };
            let sin = read_i32_le(prim_in, 4).unwrap_or(0);
            let offset = read_i32_le(prim_in, 8).unwrap_or(0);
            if offset < 0 {
                return AEE_EBADOFFSET;
            }
            let fd = match APPS_STD.lock().get_file_mut(sin) {
                Some(f) => f.fd,
                None => return AEE_ENOSUCHSTREAM,
            };
            if sys::ftruncate(fd, offset as i64) == 0 {
                AEE_SUCCESS
            } else {
                aee_from_errno(sys::last_errno())
            }
        }
        33 => {
            // frename(oldname, newname)
            if in_bufs < 3 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 12 => s,
                _ => return AEE_EBADPARM,
            };
            let old_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let new_len = read_u32_le(prim_in, 8).unwrap_or(0) as usize;
            let old_name = match read_wire_cstr(pra, 1, old_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let new_name = match read_wire_cstr(pra, 2, new_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let old_c = match validate_sandbox_path(old_name) {
                Ok(p) => p,
                Err(e) => return e,
            };
            let new_c = match validate_sandbox_path(new_name) {
                Ok(p) => p,
                Err(e) => return e,
            };
            if sys::rename(old_c.as_ptr().cast(), new_c.as_ptr().cast()) == 0 {
                AEE_SUCCESS
            } else {
                aee_from_errno(sys::last_errno())
            }
        }
        34 => {
            // fopen_fd(name, mode) -> (dma_fd: i32, file_len: u32)
            if in_bufs < 3 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 12 => s,
                _ => return AEE_EBADPARM,
            };
            let name_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let mode_len = read_u32_le(prim_in, 8).unwrap_or(0) as usize;
            let name = match read_wire_cstr(pra, 1, name_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let mode = match read_wire_cstr(pra, 2, mode_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            match fopen_fd_impl(name, mode) {
                Ok((dma_fd, len)) => {
                    write_u32_le(prim_out, 0, dma_fd as u32);
                    write_u32_le(prim_out, 4, len);
                    AEE_SUCCESS
                }
                Err(e) => e,
            }
        }
        35 => {
            // fclose_fd(dma_fd: i32)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let fd = read_i32_le(prim_in, 4).unwrap_or(-1);
            fclose_fd_impl(fd)
        }
        36 => {
            // fopen_with_env_fd(env, delim, name, mode) -> (dma_fd: i32, file_len: u32)
            if in_bufs < 5 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 20 => s,
                _ => return AEE_EBADPARM,
            };
            let env_len = read_u32_le(prim_in, 4).unwrap_or(0) as usize;
            let delim_len = read_u32_le(prim_in, 8).unwrap_or(0) as usize;
            let name_len = read_u32_le(prim_in, 12).unwrap_or(0) as usize;
            let mode_len = read_u32_le(prim_in, 16).unwrap_or(0) as usize;
            let env_var = match read_wire_cstr(pra, 1, env_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let delim = match read_wire_cstr(pra, 2, delim_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let name = match read_wire_cstr(pra, 3, name_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let mode = match read_wire_cstr(pra, 4, mode_len) {
                Some(s) => s,
                None => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            match fopen_with_env_fd_impl(env_var, delim, name, mode) {
                Ok((dma_fd, len)) => {
                    write_u32_le(prim_out, 0, dma_fd as u32);
                    write_u32_le(prim_out, 4, len);
                    AEE_SUCCESS
                }
                Err(e) => e,
            }
        }
        _ => AEE_EUNSUPPORTED,
    }
}

// ============================================================================
// `apps_mem_skel_invoke` (mids 0..=7)
// ============================================================================

struct AppsMemRegion {
    vapps: u64,
    vadsp: u64,
    owned_rpcmem: bool,
}

static APPS_MEM_REGIONS: Mutex<Vec<AppsMemRegion>> = Mutex::new(Vec::new());

fn apps_mem_request_map64_impl(
    heap_id: i32,
    ion_flags: u32,
    rflags: u32,
    vin: u64,
    len: u64,
) -> Result<(u64, u64), i32> {
    if len == 0 || len > (isize::MAX as u64) {
        return Err(AEE_EBADSIZE);
    }
    let eff_heap = if heap_id == 0 {
        RPCMEM_HEAP_ID_SYSTEM
    } else {
        heap_id
    };
    let buf = rpcmem::rpcmem_alloc2(eff_heap, ion_flags, len as usize);
    if buf.is_null() {
        return Err(AEE_ENORPCMEMORY);
    }
    let fd = rpcmem::rpcmem_to_fd(buf);
    if fd < 0 {
        rpcmem::rpcmem_free(buf);
        return Err(AEE_EBADFD);
    }

    let mut vadsp: u64 = 0;
    let map_vaddrin = if (rflags & ADSP_MMAP_ADD_PAGES) != 0 {
        buf as u64
    } else {
        vin
    };
    let rc = transport::remote_mmap64_current(fd, rflags, map_vaddrin, len as i64, &mut vadsp);
    if rc != AEE_SUCCESS {
        rpcmem::rpcmem_free(buf);
        return Err(rc);
    }

    let vapps = buf as u64;
    APPS_MEM_REGIONS.lock().push(AppsMemRegion {
        vapps,
        vadsp,
        owned_rpcmem: true,
    });
    Ok((vapps, vadsp))
}

fn apps_mem_request_unmap64_impl(vadsp: u64, len: u64) -> i32 {
    if len == 0 {
        return AEE_EBADSIZE;
    }
    let rc = transport::remote_munmap64_current(vadsp, len as i64);
    let region = {
        let mut list = APPS_MEM_REGIONS.lock();
        list.iter()
            .position(|r| r.vadsp == vadsp)
            .map(|p| list.swap_remove(p))
    };
    if let Some(r) = region {
        if r.owned_rpcmem && r.vapps != 0 {
            rpcmem::rpcmem_free(r.vapps as *mut c_void);
        }
    }
    rc
}

/// Complete reverse-RPC `apps_mem` skeleton (`0..=7`).
///
/// # Safety
/// `pra` must point to at least `remote_scalars_length(sc)` valid `RemoteArg` items.
pub unsafe fn apps_mem_skel_invoke(sc: u32, pra: *mut RemoteArg) -> i32 {
    let in_bufs = remote_scalars_inbufs(sc);
    let out_bufs = remote_scalars_outbufs(sc);
    let total = remote_scalars_length(sc);
    if total > 0 && pra.is_null() {
        return AEE_EBADPARM;
    }

    match remote_scalars_method(sc) {
        0 => {
            // request_map(heapid, ion_flags, rflags, vin: u32, len: u32) -> (vapps: u32, vadsp: u32)
            if in_bufs < 1 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 20 => s,
                _ => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let heap_id = read_i32_le(prim_in, 0).unwrap_or(0);
            let ion_flags = read_u32_le(prim_in, 4).unwrap_or(0);
            let rflags = read_u32_le(prim_in, 8).unwrap_or(0);
            let vin = read_u32_le(prim_in, 12).unwrap_or(0) as u64;
            let len = read_u32_le(prim_in, 16).unwrap_or(0) as u64;
            match apps_mem_request_map64_impl(heap_id, ion_flags, rflags, vin, len) {
                Ok((vapps, vadsp)) => {
                    write_u32_le(prim_out, 0, vapps as u32);
                    write_u32_le(prim_out, 4, vadsp as u32);
                    AEE_SUCCESS
                }
                Err(e) => e,
            }
        }
        1 => {
            // request_unmap(vadsp: u32, len: u32)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let vadsp = read_u32_le(prim_in, 0).unwrap_or(0) as u64;
            let len = read_u32_le(prim_in, 4).unwrap_or(0) as u64;
            apps_mem_request_unmap64_impl(vadsp, len)
        }
        2 => {
            // request_map64(heapid, ion_flags, rflags, [4B pad], vin: u64, len: u64) -> (vapps: u64, vadsp: u64)
            if in_bufs < 1 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 32 => s,
                _ => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 16 => s,
                _ => return AEE_EBADPARM,
            };
            let heap_id = read_i32_le(prim_in, 0).unwrap_or(0);
            let ion_flags = read_u32_le(prim_in, 4).unwrap_or(0);
            let rflags = read_u32_le(prim_in, 8).unwrap_or(0);
            let vin = read_u64_le(prim_in, 16).unwrap_or(0);
            let len = read_u64_le(prim_in, 24).unwrap_or(0);
            match apps_mem_request_map64_impl(heap_id, ion_flags, rflags, vin, len) {
                Ok((vapps, vadsp)) => {
                    write_u64_le(prim_out, 0, vapps);
                    write_u64_le(prim_out, 8, vadsp);
                    AEE_SUCCESS
                }
                Err(e) => e,
            }
        }
        3 => {
            // request_unmap64(vadsp: u64, len: u64)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 16 => s,
                _ => return AEE_EBADPARM,
            };
            let vadsp = read_u64_le(prim_in, 0).unwrap_or(0);
            let len = read_u64_le(prim_in, 8).unwrap_or(0);
            apps_mem_request_unmap64_impl(vadsp, len)
        }
        4 => {
            // share_map(fd: i32, size: u32) -> (vapps: u64, vadsp: u64)
            if in_bufs < 1 || out_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let prim_out = match arg_out_slice(pra, in_bufs) {
                Some(s) if s.len() >= 16 => s,
                _ => return AEE_EBADPARM,
            };
            let fd = read_i32_le(prim_in, 0).unwrap_or(-1);
            let size = read_u32_le(prim_in, 4).unwrap_or(0) as u64;
            if fd < 0 || size == 0 {
                return AEE_EBADPARM;
            }
            let mut vadsp: u64 = 0;
            let rc = transport::remote_mmap64_current(fd, 0, 0, size as i64, &mut vadsp);
            if rc != AEE_SUCCESS {
                return rc;
            }
            APPS_MEM_REGIONS.lock().push(AppsMemRegion {
                vapps: 0,
                vadsp,
                owned_rpcmem: false,
            });
            write_u64_le(prim_out, 0, 0);
            write_u64_le(prim_out, 8, vadsp);
            AEE_SUCCESS
        }
        5 => {
            // share_unmap(vapps: u64, size: u32)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 12 => s,
                _ => return AEE_EBADPARM,
            };
            let vapps = read_u64_le(prim_in, 0).unwrap_or(0);
            let size = read_u32_le(prim_in, 8).unwrap_or(0) as u64;
            if size == 0 {
                return AEE_EBADSIZE;
            }
            transport::remote_munmap64_current(vapps, size as i64)
        }
        6 => {
            // dma_handle_map(fd: i32, offset: u32, len: u32)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 12 => s,
                _ => return AEE_EBADPARM,
            };
            let fd = read_i32_le(prim_in, 0).unwrap_or(-1);
            let offset = read_u32_le(prim_in, 4).unwrap_or(0);
            let len = read_u32_le(prim_in, 8).unwrap_or(0);
            if fd <= 0 || len == 0 {
                return AEE_EBADPARM;
            }
            let dom = transport::current_thread_domain();
            transport::fastrpc_mmap(dom, fd, ptr::null_mut(), offset as i32, len as usize, FASTRPC_MAP_FD)
        }
        7 => {
            // dma_handle_unmap(fd: i32, len: u32)
            if in_bufs < 1 {
                return AEE_EBADPARM;
            }
            let prim_in = match arg_in_slice(pra, 0) {
                Some(s) if s.len() >= 8 => s,
                _ => return AEE_EBADPARM,
            };
            let fd = read_i32_le(prim_in, 0).unwrap_or(-1);
            let len = read_u32_le(prim_in, 4).unwrap_or(0);
            if fd <= 0 || len == 0 {
                return AEE_EBADPARM;
            }
            let dom = transport::current_thread_domain();
            transport::fastrpc_munmap(dom, fd, ptr::null_mut(), len as usize)
        }
        _ => AEE_EUNSUPPORTED,
    }
}

/// Minimal `adspmsgd_apps` DSP log sink skeleton so DSP log flushes never stall the listener.
///
/// # Safety
/// `pra` must match the buffers described by `sc`.
pub unsafe fn adspmsgd_apps_skel_invoke(sc: u32, pra: *mut RemoteArg) -> i32 {
    let in_bufs = remote_scalars_inbufs(sc);
    if in_bufs >= 2 && !pra.is_null() {
        if let Some(msg) = arg_in_slice(pra, 1) {
            let trimmed = match msg.iter().position(|&b| b == 0) {
                Some(p) => &msg[..p],
                None => msg,
            };
            if let Ok(s) = core::str::from_utf8(trimmed) {
                if !s.is_empty() {
                    sys::log_line(LOG_INFO, s);
                }
            }
        }
    }
    AEE_SUCCESS
}

// ============================================================================
// Per-domain `adsp_listener` reverse-RPC dispatch thread (`listener2`)
// ============================================================================

const LISTENER_MIN_BUF: usize = 0x1000;
const LISTENER_MAX_ARGS: usize = 512;

struct ListenerSlot {
    thread: PthreadT,
    eventfd: c_int,
    active: bool,
}

impl ListenerSlot {
    const fn empty() -> Self {
        Self {
            thread: 0,
            eventfd: -1,
            active: false,
        }
    }
}

static LISTENERS: Mutex<[ListenerSlot; NUM_DOMAINS_EXTEND]> = Mutex::new([
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
    ListenerSlot::empty(),
]);

/// `adsp_listener_init2` (`handle=3, mid=3, sc=0x0300_0000`).
fn adsp_listener_init2(domain: i32) -> i32 {
    transport::invoke_domain_raw(
        domain,
        ADSP_LISTENER_HANDLE,
        remote_scalars_make(3, 0, 0),
        ptr::null_mut(),
    )
}

/// `adsp_listener_next2` (`handle=3, mid=4, sc=REMOTE_SCALARS_MAKE(4, 2, 2)`).
#[allow(clippy::too_many_arguments)]
fn adsp_listener_next2(
    domain: i32,
    prev_ctx: u32,
    prev_result: i32,
    out_buf: *const u8,
    out_len: usize,
    ctx_out: &mut u32,
    handle_out: &mut RemoteHandle,
    sc_out: &mut u32,
    in_buf: *mut u8,
    in_len: usize,
    in_len_req: &mut usize,
) -> i32 {
    let mut prim_in = [
        prev_ctx,
        prev_result as u32,
        out_len as u32,
        in_len as u32,
    ];
    let mut prim_out = [0u32; 4];
    let mut pra = [
        RemoteArg {
            buf: RemoteBuf {
                pv: prim_in.as_mut_ptr().cast(),
                len: core::mem::size_of_val(&prim_in),
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: out_buf as *mut c_void,
                len: out_len,
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: prim_out.as_mut_ptr().cast(),
                len: core::mem::size_of_val(&prim_out),
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: in_buf.cast(),
                len: in_len,
            },
        },
    ];
    let sc = remote_scalars_make(4, 2, 2);
    let rc = transport::invoke_domain_raw(domain, ADSP_LISTENER_HANDLE, sc, pra.as_mut_ptr());
    if rc == AEE_SUCCESS {
        *ctx_out = prim_out[0];
        *handle_out = prim_out[1];
        *sc_out = prim_out[2];
        *in_len_req = prim_out[3] as usize;
    }
    rc
}

/// `adsp_listener_get_in_bufs2` (`handle=3, mid=5, sc=REMOTE_SCALARS_MAKE(5, 1, 2)`).
fn adsp_listener_get_in_bufs2(
    domain: i32,
    ctx: u32,
    offset: usize,
    buf: *mut u8,
    buf_len: usize,
    req_out: &mut usize,
) -> i32 {
    let mut prim_in = [ctx, offset as u32, buf_len as u32];
    let mut prim_out = [0u32; 1];
    let mut pra = [
        RemoteArg {
            buf: RemoteBuf {
                pv: prim_in.as_mut_ptr().cast(),
                len: core::mem::size_of_val(&prim_in),
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: prim_out.as_mut_ptr().cast(),
                len: core::mem::size_of_val(&prim_out),
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: buf.cast(),
                len: buf_len,
            },
        },
    ];
    let sc = remote_scalars_make(5, 1, 2);
    let rc = transport::invoke_domain_raw(domain, ADSP_LISTENER_HANDLE, sc, pra.as_mut_ptr());
    if rc == AEE_SUCCESS {
        *req_out = prim_out[0] as usize;
    }
    rc
}

struct ListenerBuf {
    ptr: *mut u8,
    cap: usize,
    use_rpcmem: bool,
    heap_id: i32,
    flags: u32,
    heap_vec: Vec<u8>,
}

impl ListenerBuf {
    fn new(use_rpcmem: bool, heap_id: i32, flags: u32) -> Self {
        Self {
            ptr: ptr::null_mut(),
            cap: 0,
            use_rpcmem,
            heap_id,
            flags,
            heap_vec: Vec::new(),
        }
    }

    fn resize(&mut self, new_cap: usize, preserve_bytes: usize) -> bool {
        let aligned = sbuf_align_up(new_cap.max(LISTENER_MIN_BUF), LISTENER_MIN_BUF);
        if self.use_rpcmem {
            let new_ptr = rpcmem::rpcmem_alloc2(self.heap_id, self.flags, aligned) as *mut u8;
            if new_ptr.is_null() {
                return false;
            }
            if !self.ptr.is_null() && preserve_bytes > 0 {
                let copy_n = preserve_bytes.min(self.cap).min(aligned);
                unsafe {
                    let dst = core::slice::from_raw_parts_mut(new_ptr, copy_n);
                    let src = core::slice::from_raw_parts(self.ptr, copy_n);
                    fast_copy(dst, src);
                }
            }
            if !self.ptr.is_null() {
                rpcmem::rpcmem_free(self.ptr.cast());
            }
            self.ptr = new_ptr;
            self.cap = aligned;
            true
        } else {
            self.heap_vec.resize(aligned, 0);
            self.ptr = self.heap_vec.as_mut_ptr();
            self.cap = self.heap_vec.len();
            true
        }
    }
}

impl Drop for ListenerBuf {
    fn drop(&mut self) {
        if self.use_rpcmem && !self.ptr.is_null() {
            rpcmem::rpcmem_free(self.ptr.cast());
            self.ptr = ptr::null_mut();
            self.cap = 0;
        }
    }
}

fn parse_env_i32(name: &[u8]) -> Option<i32> {
    let val = lookup_env_value(name)?;
    let s = core::str::from_utf8(&val).ok()?;
    s.trim().parse::<i32>().ok()
}

extern "C" fn listener2_thread(arg: *mut c_void) -> *mut c_void {
    let domain = arg as usize as i32;
    transport::set_thread_domain(domain);

    let heap_id = parse_env_i32(b"ADSP_LISTENER_HEAP_ID").unwrap_or(-1);
    let flags = parse_env_i32(b"ADSP_LISTENER_HEAP_FLAGS")
        .map(|v| v as u32)
        .unwrap_or(RPCMEM_DEFAULT_FLAGS);
    let cache_size = parse_env_i32(b"ADSP_LISTENER_MEM_CACHE_SIZE")
        .unwrap_or(0)
        .max(0) as usize;
    let use_rpcmem = heap_id >= 0;
    let eff_heap = if heap_id == 0 {
        RPCMEM_HEAP_ID_DEFAULT
    } else {
        heap_id
    };

    let mut in_buf = ListenerBuf::new(use_rpcmem, eff_heap, flags);
    let mut out_buf = ListenerBuf::new(use_rpcmem, eff_heap, flags);
    let mut args = vec![
        RemoteArg {
            buf: RemoteBuf {
                pv: ptr::null_mut(),
                len: 0,
            },
        };
        LISTENER_MAX_ARGS
    ];

    let mut ctx: u32 = 0;
    let mut result: i32 = -1;
    let mut out_len: usize = 0;

    let exit_err = loop {
        let mut handle: RemoteHandle = 0;
        let mut sc: u32 = u32::MAX;
        let mut in_len_req: usize = 0;
        if result != AEE_SUCCESS {
            out_len = 0;
        }

        let mut err = adsp_listener_next2(
            domain,
            ctx,
            result,
            out_buf.ptr,
            out_len,
            &mut ctx,
            &mut handle,
            &mut sc,
            in_buf.ptr,
            in_buf.cap,
            &mut in_len_req,
        );
        if err != AEE_SUCCESS {
            if err == AEE_EINTERRUPTED {
                continue;
            }
            err = adsp_listener_next2(
                domain,
                ctx,
                err,
                ptr::null(),
                0,
                &mut ctx,
                &mut handle,
                &mut sc,
                in_buf.ptr,
                in_buf.cap,
                &mut in_len_req,
            );
            if err != AEE_SUCCESS {
                break err;
            }
        }

        // Shrink oversized input cache if requested.
        let shrink_target = sbuf_align_up(in_len_req.saturating_mul(2).max(LISTENER_MIN_BUF), LISTENER_MIN_BUF);
        if shrink_target < in_buf.cap && in_buf.cap > cache_size {
            if !in_buf.resize(shrink_target, in_len_req) {
                result = AEE_ENORPCMEMORY;
                continue;
            }
        }

        // Grow input buffer & fetch remaining bytes from DSP if needed.
        if in_len_req > in_buf.cap {
            let old_len = in_buf.cap;
            if !in_buf.resize(in_len_req, old_len) {
                result = AEE_ENORPCMEMORY;
                continue;
            }
            let mut got_req = 0usize;
            let get_rc = adsp_listener_get_in_bufs2(
                domain,
                ctx,
                old_len,
                unsafe { in_buf.ptr.add(old_len) },
                in_buf.cap - old_len,
                &mut got_req,
            );
            if get_rc != AEE_SUCCESS {
                result = get_rc;
                continue;
            }
            if got_req > in_buf.cap {
                result = AEE_EBADSIZE;
                continue;
            }
        }

        if remote_scalars_inhandles(sc) + remote_scalars_outhandles(sc) > 0 {
            result = AEE_EINVARGS;
            continue;
        }
        let n_in = remote_scalars_inbufs(sc);
        let n_out = remote_scalars_outbufs(sc);
        if n_in + n_out > LISTENER_MAX_ARGS {
            result = AEE_EMAXBUFS;
            continue;
        }

        let mut sb_in = Sbuf::new(0, in_buf.ptr, in_buf.cap);
        unpack_in_bufs(&mut sb_in, &mut args[..n_in]);
        unpack_out_lens(&mut sb_in, &mut args[n_in..n_in + n_out]);

        let mut sb_measure = Sbuf::measuring();
        pack_out_bufs(&mut sb_measure, &mut args[n_in..n_in + n_out]);
        out_len = sb_measure.needed();

        let out_shrink = sbuf_align_up(out_len.saturating_mul(2).max(LISTENER_MIN_BUF), LISTENER_MIN_BUF);
        if out_shrink < out_buf.cap && out_buf.cap > cache_size {
            if !out_buf.resize(out_shrink, 0) {
                result = AEE_ENORPCMEMORY;
                continue;
            }
        }
        if out_len > out_buf.cap && !out_buf.resize(out_len, 0) {
            result = AEE_ENORPCMEMORY;
            continue;
        }

        let mut sb_out = Sbuf::new(0, out_buf.ptr, out_buf.cap);
        pack_out_bufs(&mut sb_out, &mut args[n_in..n_in + n_out]);

        result = unsafe { mod_table_invoke(handle, sc, args.as_mut_ptr()) };
    };

    // Signal daemon's `poll(eventfd)` that listener exited (SSR / PD crash / shutdown).
    let efd = {
        let tbl = LISTENERS.lock();
        if (domain as usize) < NUM_DOMAINS_EXTEND {
            tbl[domain as usize].eventfd
        } else {
            -1
        }
    };
    if efd >= 0 {
        let _ = sys::eventfd_write_u64(efd, 0xFF);
    }
    exit_err as isize as usize as *mut c_void
}

/// Start the reverse-RPC listener thread and `eventfd` for `domain`.
pub fn listener_domain_init(domain: i32) -> i32 {
    if domain < 0 || (domain as usize) >= NUM_DOMAINS_EXTEND {
        return AEE_EBADDOMAIN;
    }
    {
        let tbl = LISTENERS.lock();
        if tbl[domain as usize].active {
            return AEE_SUCCESS;
        }
    }

    let efd = unsafe { sys::eventfd(0, EFD_CLOEXEC) };
    if efd < 0 {
        return AEE_EINVALIDFD;
    }

    let init_rc = adsp_listener_init2(domain);
    if init_rc != AEE_SUCCESS {
        unsafe {
            let _ = sys::close(efd);
        }
        return init_rc;
    }

    let mut tid: PthreadT = 0;
    let create_rc = unsafe {
        sys::pthread_create(
            &mut tid,
            ptr::null(),
            listener2_thread,
            domain as usize as *mut c_void,
        )
    };
    if create_rc != 0 {
        unsafe {
            let _ = sys::close(efd);
        }
        return aee_from_errno(create_rc);
    }

    let mut tbl = LISTENERS.lock();
    tbl[domain as usize] = ListenerSlot {
        thread: tid,
        eventfd: efd,
        active: true,
    };
    AEE_SUCCESS
}

/// Join and release the reverse-RPC listener thread and `eventfd` for `domain`.
pub fn listener_domain_deinit(domain: i32) {
    if domain < 0 || (domain as usize) >= NUM_DOMAINS_EXTEND {
        return;
    }
    let (tid, efd) = {
        let mut tbl = LISTENERS.lock();
        let slot = &mut tbl[domain as usize];
        let pair = (slot.thread, slot.eventfd);
        slot.thread = 0;
        slot.eventfd = -1;
        slot.active = false;
        pair
    };
    if tid != 0 {
        unsafe {
            let _ = sys::pthread_join(tid, ptr::null_mut());
        }
    }
    if efd >= 0 {
        unsafe {
            let _ = sys::close(efd);
        }
    }
}

/// Retrieve the `eventfd` for `domain` (used by `ITRANSPORT_PREFIX "geteventfd&_dom=..."`).
pub fn listener_get_eventfd(domain: i32) -> Result<c_int, i32> {
    if domain < 0 || (domain as usize) >= NUM_DOMAINS_EXTEND {
        return Err(AEE_EBADDOMAIN);
    }
    let tbl = LISTENERS.lock();
    let fd = tbl[domain as usize].eventfd;
    if fd < 0 {
        Err(AEE_EINVALIDFD)
    } else {
        Ok(fd)
    }
}
