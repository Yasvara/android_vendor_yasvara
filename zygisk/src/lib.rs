// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

//! `libyasvara_zygisk.so` — ROM-Native Zygisk runtime (API v4 & v5).
//!
//! Zero-overhead, zero-detection architecture:
//!   - NEVER loaded inside the Zygote parent process (Zygote stays 100% stock!).
//!   - Loaded via `dlopen("libyasvara_zygisk.so")` ONLY inside forked children that match
//!     at least one active Zygisk module scope in `zygisk.set` and are NOT on the DenyList.
//!   - Phase 1 (`yasvara_zygisk_pre`): runs before `setresuid` / SELinux drop so `getModuleDir()`
//!     and `connectCompanion()` work cleanly without granting apps search on `/data/misc/yasvara_root`.
//!   - Phase 2 (`yasvara_zygisk_post`): runs after `gCallPostForkChildHooks`; honors
//!     `DLCLOSE_MODULE_LIBRARY` (with Bionic's zero-hole `atexit` recompaction).

pub mod abi;
pub mod plt;

use std::ffi::{c_char, c_int, c_void, CString};
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::Mutex;

use yasvara_root_proto::mounts::{
    SCOPE_ALL_NON_DENYLIST, SET_VERSION, ZGF_ENABLED, ZGF_SAFE_BYPASS, ZYGISK_MAGIC,
};

use crate::abi::{
    ApiTable, AppSpecializeArgs, AppSpecializeArgsV1, JniEnvPtr, JniNativeMethod, ModuleAbi,
    ServerSpecializeArgs, ZygiskModuleEntryFn, OPTION_DLCLOSE_MODULE_LIBRARY,
    OPTION_FORCE_DENYLIST_UNMOUNT, STATE_FLAG_PROCESS_GRANTED_ROOT, STATE_FLAG_PROCESS_ON_DENYLIST,
    ZYGISK_OUT_FORCE_UNMOUNT,
};

pub const COMPANION_MAGIC: [u8; 4] = *b"AKZC";
const COMPANION_SOCK_PRIMARY: &str = "/data/misc/yasvara_root/run/zygisk.sock";
const COMPANION_SOCK_PROJECTED: &str = "/system/xbin/.s/zygisk.sock";

/// Minimal JNIEnv / JavaVM function table offsets needed for `hookJniNativeMethods`:
/// `FindClass` = 6, `ExceptionClear` = 17, `RegisterNatives` = 215, `GetJavaVM` = 219;
/// `JavaVM::GetEnv` = 6.
const JNI_FIND_CLASS_IDX: usize = 6;
const JNI_EXCEPTION_CLEAR_IDX: usize = 17;
const JNI_REGISTER_NATIVES_IDX: usize = 215;
const JNI_GET_JAVA_VM_IDX: usize = 219;
const JAVA_VM_GET_ENV_IDX: usize = 6;
/// One-shot UID-0-only magic recognized by ART `JavaVMExt::HandleGetEnv` (`'YZJH'`).
/// Replaces any exported `yasvara_zygisk_hook_jni` symbol on `libart.so`.
const ZYGISK_HOOK_JNI_MAGIC: c_int = 0x595A_4A48;

static ART_HOOK_JNI: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// Claims the hidden ART JNI-hook function pointer once during `yasvara_zygisk_pre`
/// (while the forked Zygote child still has UID 0). Never reachable by app code.
unsafe fn claim_art_hook_jni(env: JniEnvPtr) {
    if !ART_HOOK_JNI.load(Ordering::Acquire).is_null() || env.is_null() {
        return;
    }
    let vtable = *(env as *const *const *const c_void);
    if vtable.is_null() {
        return;
    }
    type GetJavaVmFn = unsafe extern "C" fn(JniEnvPtr, *mut *mut c_void) -> c_int;
    type GetEnvFn = unsafe extern "C" fn(*mut c_void, *mut *mut c_void, c_int) -> c_int;
    let get_java_vm: GetJavaVmFn = std::mem::transmute(*vtable.add(JNI_GET_JAVA_VM_IDX));
    let mut vm: *mut c_void = std::ptr::null_mut();
    if get_java_vm(env, &mut vm) != 0 || vm.is_null() {
        return;
    }
    let vm_vtable = *(vm as *const *const *const c_void);
    if vm_vtable.is_null() {
        return;
    }
    let get_env: GetEnvFn = std::mem::transmute(*vm_vtable.add(JAVA_VM_GET_ENV_IDX));
    let mut raw: *mut c_void = std::ptr::null_mut();
    if get_env(vm, &mut raw, ZYGISK_HOOK_JNI_MAGIC) == 0 && !raw.is_null() {
        ART_HOOK_JNI.store(raw, Ordering::Release);
    }
}

struct LoadedModule {
    id: String,
    dl_handle: usize,
    mod_dir_fd: RawFd,
    state_flags: u32,
    dlclose_requested: bool,
    force_unmount: bool,
    abi: Option<ModuleAbi>,
    api_table: Box<ApiTable>,
}

// SAFETY: LoadedModule holds raw C ABI handles exclusively accessed under `LOADED_MODULES`
// on the single-threaded Zygote child during specialization.
unsafe impl Send for LoadedModule {}

static LOADED_MODULES: Mutex<Vec<Box<LoadedModule>>> = Mutex::new(Vec::new());

unsafe extern "C" fn api_register_module(table: *mut ApiTable, module: *mut ModuleAbi) -> bool {
    if table.is_null() || module.is_null() {
        return false;
    }
    let ver = (*module).api_version;
    if !(1..=5).contains(&ver) {
        return false;
    }
    let mod_ctx = &mut *((*table).impl_ptr as *mut LoadedModule);
    mod_ctx.abi = Some(std::ptr::read(module));
    if ver < 4 {
        // v1–v3: slot 3 is (regex, symbol), slot 4 is pltHookExclude. Commit and the rest match v4.
        (*table).plt_hook_register = std::mem::transmute(api_plt_hook_register_v1 as unsafe extern "C" fn(
            *const c_char,
            *const c_char,
            *mut c_void,
            *mut *mut c_void,
        ));
        (*table).exempt_fd = std::mem::transmute(api_plt_hook_exclude_v1 as unsafe extern "C" fn(
            *const c_char,
            *const c_char,
        ));
    }
    true
}

unsafe extern "C" fn api_plt_hook_register_v1(
    regex: *const c_char,
    symbol: *const c_char,
    new_func: *mut c_void,
    old_func: *mut *mut c_void,
) {
    plt::register_regex(regex, symbol, new_func, old_func);
}

unsafe extern "C" fn api_plt_hook_exclude_v1(regex: *const c_char, symbol: *const c_char) {
    plt::exclude(regex, symbol);
}

unsafe extern "C" fn api_hook_jni_native_methods(
    env: JniEnvPtr,
    class_name: *const c_char,
    methods: *mut JniNativeMethod,
    num_methods: c_int,
) {
    if env.is_null() || class_name.is_null() || methods.is_null() || num_methods <= 0 {
        return;
    }
    let vtable = *(env as *const *const *const c_void);
    if vtable.is_null() {
        return;
    }
    type FindClassFn = unsafe extern "C" fn(JniEnvPtr, *const c_char) -> *mut c_void;
    type ExceptionClearFn = unsafe extern "C" fn(JniEnvPtr);
    type RegisterNativesFn =
        unsafe extern "C" fn(JniEnvPtr, *mut c_void, *const JniNativeMethod, c_int) -> c_int;

    let find_class: FindClassFn = std::mem::transmute(*vtable.add(JNI_FIND_CLASS_IDX));
    let exc_clear: ExceptionClearFn = std::mem::transmute(*vtable.add(JNI_EXCEPTION_CLEAR_IDX));
    let reg_natives: RegisterNativesFn =
        std::mem::transmute(*vtable.add(JNI_REGISTER_NATIVES_IDX));

    let cls = find_class(env, class_name);
    if cls.is_null() {
        exc_clear(env);
        for i in 0..num_methods {
            (*methods.add(i as usize)).fn_ptr = std::ptr::null_mut();
        }
        return;
    }
    // Private ART JNI-hook function claimed once during yasvara_zygisk_pre (UID 0).
    // Zero exported symbols on libart.so.
    type ArtHook = unsafe extern "C" fn(
        JniEnvPtr,
        *mut c_void,
        *const c_char,
        *const c_char,
        *mut c_void,
    ) -> *mut c_void;
    let art_hook = ART_HOOK_JNI.load(Ordering::Acquire);
    if !art_hook.is_null() {
        let hook: ArtHook = std::mem::transmute(art_hook);
        for i in 0..num_methods {
            let m = &mut *methods.add(i as usize);
            let new_fn = m.fn_ptr;
            let old = hook(env, cls, m.name, m.signature, new_fn);
            m.fn_ptr = old;
        }
        return;
    }
    if reg_natives(env, cls, methods, num_methods) != 0 {
        exc_clear(env);
        for i in 0..num_methods {
            (*methods.add(i as usize)).fn_ptr = std::ptr::null_mut();
        }
    }
}

unsafe extern "C" fn api_plt_hook_register(
    dev: libc::dev_t,
    ino: libc::ino_t,
    symbol: *const c_char,
    new_func: *mut c_void,
    old_func: *mut *mut c_void,
) {
    plt::register(dev, ino, symbol, new_func, old_func);
}

unsafe extern "C" fn api_exempt_fd(_fd: c_int) -> bool {
    // Because Native Zygisk runs inside the forked child (not Zygote parent),
    // Zygote's FileDescriptorTable check has already completed; every fd opened by
    // the module is inherently exempt!
    true
}

unsafe extern "C" fn api_plt_hook_commit() -> bool {
    plt::commit()
}

fn connect_unix(path: &str) -> RawFd {
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return -1;
    }
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as _;
    let bytes = path.as_bytes();
    if bytes.len() >= addr.sun_path.len() {
        unsafe { libc::close(fd) };
        return -1;
    }
    for (i, &b) in bytes.iter().enumerate() {
        addr.sun_path[i] = b as libc::c_char;
    }
    let rc = unsafe {
        libc::connect(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as _,
        )
    };
    if rc != 0 {
        unsafe { libc::close(fd) };
        return -1;
    }
    fd
}

unsafe extern "C" fn api_connect_companion(impl_ptr: *mut c_void) -> c_int {
    if impl_ptr.is_null() {
        return -1;
    }
    let mod_ctx = &*(impl_ptr as *const LoadedModule);
    let mut fd = connect_unix(COMPANION_SOCK_PRIMARY);
    if fd < 0 {
        fd = connect_unix(COMPANION_SOCK_PROJECTED);
    }
    if fd < 0 {
        return -1;
    }
    let id_bytes = mod_ctx.id.as_bytes();
    let mut hdr = Vec::with_capacity(8 + id_bytes.len());
    hdr.extend_from_slice(&COMPANION_MAGIC);
    hdr.extend_from_slice(&(id_bytes.len() as u32).to_le_bytes());
    hdr.extend_from_slice(id_bytes);
    let mut off = 0;
    while off < hdr.len() {
        let n = libc::send(
            fd,
            hdr[off..].as_ptr() as *const c_void,
            hdr.len() - off,
            libc::MSG_NOSIGNAL,
        );
        if n <= 0 {
            libc::close(fd);
            return -1;
        }
        off += n as usize;
    }
    fd
}

unsafe extern "C" fn api_set_option(impl_ptr: *mut c_void, opt: c_int) {
    if impl_ptr.is_null() {
        return;
    }
    let mod_ctx = &mut *(impl_ptr as *mut LoadedModule);
    match opt {
        OPTION_FORCE_DENYLIST_UNMOUNT => mod_ctx.force_unmount = true,
        OPTION_DLCLOSE_MODULE_LIBRARY => mod_ctx.dlclose_requested = true,
        _ => {}
    }
}

unsafe extern "C" fn api_get_module_dir(impl_ptr: *mut c_void) -> c_int {
    if impl_ptr.is_null() {
        return -1;
    }
    let mod_ctx = &*(impl_ptr as *const LoadedModule);
    if mod_ctx.mod_dir_fd < 0 {
        return -1;
    }
    libc::fcntl(mod_ctx.mod_dir_fd, libc::F_DUPFD_CLOEXEC, 0)
}

unsafe extern "C" fn api_get_flags(impl_ptr: *mut c_void) -> u32 {
    if impl_ptr.is_null() {
        return 0;
    }
    let mod_ctx = &*(impl_ptr as *const LoadedModule);
    mod_ctx.state_flags
}

fn make_api_table(impl_ptr: *mut c_void) -> Box<ApiTable> {
    Box::new(ApiTable {
        impl_ptr,
        register_module: api_register_module,
        hook_jni_native_methods: api_hook_jni_native_methods,
        plt_hook_register: api_plt_hook_register,
        exempt_fd: api_exempt_fd,
        plt_hook_commit: api_plt_hook_commit,
        connect_companion: api_connect_companion,
        set_option: api_set_option,
        get_module_dir: api_get_module_dir,
        get_flags: api_get_flags,
    })
}

#[cfg(target_os = "android")]
#[repr(C)]
struct AndroidDlextInfo {
    flags: u64,
    reserved_addr: *mut c_void,
    reserved_size: libc::size_t,
    relro_fd: c_int,
    library_fd: c_int,
    library_fd_offset: i64,
    library_namespace: *mut c_void,
}

#[cfg(target_os = "android")]
const ANDROID_DLEXT_USE_LIBRARY_FD: u64 = 0x10;

#[cfg(target_os = "android")]
extern "C" {
    fn android_dlopen_ext(
        filename: *const c_char,
        flags: c_int,
        extinfo: *const AndroidDlextInfo,
    ) -> *mut c_void;
}

/// Fallback when Zygote has no shared copy: a private memfd copy of the module, mapped by fd.
/// Zygote may read module files but not execute them, and no module path reaches the maps.
unsafe fn dlopen_private_copy(lib_path: &str) -> *mut c_void {
    use std::os::fd::{FromRawFd, OwnedFd};
    let Ok(mut src) = std::fs::File::open(lib_path) else { return std::ptr::null_mut() };
    let mfd = libc::syscall(libc::SYS_memfd_create, c"jit-cache".as_ptr(), libc::MFD_CLOEXEC) as RawFd;
    if mfd < 0 {
        return std::ptr::null_mut();
    }
    let mut dst = std::fs::File::from(OwnedFd::from_raw_fd(mfd));
    // Kernel-side copy (copy_file_range / sendfile), no heap buffer of the whole module.
    if std::io::copy(&mut src, &mut dst).is_err() {
        return std::ptr::null_mut();
    }
    dlopen_fd(mfd)
}

unsafe fn dlopen_fd(fd: i32) -> *mut c_void {
    #[cfg(target_os = "android")]
    {
        let ext = AndroidDlextInfo {
            flags: ANDROID_DLEXT_USE_LIBRARY_FD,
            reserved_addr: std::ptr::null_mut(),
            reserved_size: 0,
            relro_fd: -1,
            library_fd: fd,
            library_fd_offset: 0,
            library_namespace: std::ptr::null_mut(),
        };
        return android_dlopen_ext(c"jit-cache".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL, &ext);
    }
    #[cfg(not(target_os = "android"))]
    {
        let fd_path = CString::new(format!("/proc/self/fd/{fd}")).unwrap();
        libc::dlopen(fd_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL)
    }
}

unsafe fn dispatch_pre(abi: &ModuleAbi, is_system_server: bool, args_ptr: *mut c_void) {
    if is_system_server {
        if let Some(pre) = abi.pre_server_specialize {
            pre(abi.impl_ptr, args_ptr as *mut ServerSpecializeArgs);
        }
        return;
    }
    let Some(pre) = abi.pre_app_specialize else { return };
    if abi.api_version <= 2 {
        let v5 = &*(args_ptr as *const AppSpecializeArgs);
        let v1 = AppSpecializeArgsV1::from_v5(v5);
        pre(abi.impl_ptr, &v1 as *const AppSpecializeArgsV1 as *mut AppSpecializeArgs);
    } else {
        pre(abi.impl_ptr, args_ptr as *mut AppSpecializeArgs);
    }
}

unsafe fn dispatch_post(abi: &ModuleAbi, is_system_server: bool, args_ptr: *const c_void) {
    if is_system_server {
        if let Some(post) = abi.post_server_specialize {
            post(abi.impl_ptr, args_ptr as *const ServerSpecializeArgs);
        }
        return;
    }
    let Some(post) = abi.post_app_specialize else { return };
    if abi.api_version <= 2 {
        let v5 = &*(args_ptr as *const AppSpecializeArgs);
        let v1 = AppSpecializeArgsV1::from_v5(v5);
        post(abi.impl_ptr, &v1 as *const AppSpecializeArgsV1 as *const AppSpecializeArgs);
    } else {
        post(abi.impl_ptr, args_ptr as *const AppSpecializeArgs);
    }
}

struct ZygiskModuleView<'a> {
    id: &'a str,
    mod_dir: &'a str,
    lib64_path: &'a str,
    scope_mode: u8,
    scope_uids_le: &'a [u8],
}

impl<'a> ZygiskModuleView<'a> {
    #[inline]
    fn scope_contains(&self, target: u32) -> bool {
        let count = self.scope_uids_le.len() / 4;
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = mid * 4;
            let val = u32::from_le_bytes([
                self.scope_uids_le[off],
                self.scope_uids_le[off + 1],
                self.scope_uids_le[off + 2],
                self.scope_uids_le[off + 3],
            ]);
            match val.cmp(&target) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }
}

struct ZygiskSetView<'a> {
    enabled: bool,
    safe_bypass: bool,
    modules: Vec<ZygiskModuleView<'a>>,
}

impl<'a> ZygiskSetView<'a> {
    #[inline]
    fn read_u32(buf: &[u8], at: &mut usize) -> Option<u32> {
        let end = at.checked_add(4)?;
        if end > buf.len() {
            return None;
        }
        let v = u32::from_le_bytes([buf[*at], buf[*at + 1], buf[*at + 2], buf[*at + 3]]);
        *at = end;
        Some(v)
    }

    #[inline]
    fn read_str<'b>(buf: &'b [u8], at: &mut usize, max_len: usize) -> Option<&'b str> {
        let len = Self::read_u32(buf, at)? as usize;
        if len > max_len {
            return None;
        }
        let end = at.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        let s = std::str::from_utf8(&buf[*at..end]).ok()?;
        *at = end;
        Some(s)
    }

    /// Zero-copy parser for `zygisk.set` binary blobs: borrows all strings and sorted
    /// UID arrays directly from `buf` and skips `denylist_uids` without allocation.
    fn parse(buf: &'a [u8]) -> Option<Self> {
        if buf.len() < 20 || buf[0..4] != ZYGISK_MAGIC {
            return None;
        }
        let mut at = 4usize;
        if Self::read_u32(buf, &mut at)? != SET_VERSION {
            return None;
        }
        let flags = Self::read_u32(buf, &mut at)?;
        let dc = Self::read_u32(buf, &mut at)? as usize;
        if dc > 65536 {
            return None;
        }
        let deny_end = at.checked_add(dc.checked_mul(4)?)?;
        if deny_end > buf.len() {
            return None;
        }
        at = deny_end;

        let mc = Self::read_u32(buf, &mut at)? as usize;
        if mc > 256 {
            return None;
        }
        let mut modules = Vec::with_capacity(mc);
        for _ in 0..mc {
            let id = Self::read_str(buf, &mut at, 128)?;
            let mod_dir = Self::read_str(buf, &mut at, 1024)?;
            let lib64_path = Self::read_str(buf, &mut at, 1024)?;
            let _lib32_path = Self::read_str(buf, &mut at, 1024)?;
            if at >= buf.len() {
                return None;
            }
            let scope_mode = buf[at];
            at += 1;
            let sc = Self::read_u32(buf, &mut at)? as usize;
            if sc > 65536 {
                return None;
            }
            let scope_end = at.checked_add(sc.checked_mul(4)?)?;
            if scope_end > buf.len() {
                return None;
            }
            let scope_uids_le = &buf[at..scope_end];
            at = scope_end;
            modules.push(ZygiskModuleView { id, mod_dir, lib64_path, scope_mode, scope_uids_le });
        }
        Some(Self {
            enabled: (flags & ZGF_ENABLED) != 0,
            safe_bypass: (flags & ZGF_SAFE_BYPASS) != 0,
            modules,
        })
    }
}

/// Phase 1 entrypoint called by `Zygote.cpp` `SpecializeCommon` before UID/SELinux drop.
/// Returns `ZYGISK_OUT_*` flags (e.g., `ZYGISK_OUT_FORCE_UNMOUNT`).
#[no_mangle]
pub unsafe extern "C" fn yasvara_zygisk_pre(
    env: JniEnvPtr,
    uid: u32,
    is_system_server: bool,
    is_enrolled_root: bool,
    is_on_denylist: bool,
    args_ptr: *mut c_void,
    zygisk_set_bytes: *const u8,
    zygisk_set_len: usize,
    shared_fds: *const i32,
    shared_fd_count: usize,
) -> u32 {
    if env.is_null() || args_ptr.is_null() || zygisk_set_bytes.is_null() || zygisk_set_len == 0 {
        return 0;
    }
    let slice = std::slice::from_raw_parts(zygisk_set_bytes, zygisk_set_len);
    let Some(set) = ZygiskSetView::parse(slice) else { return 0 };
    if !set.enabled || set.safe_bypass {
        return 0;
    }

    // Claim the one-shot hidden ART JNI-hook helper while still UID 0 so both
    // preAppSpecialize and postAppSpecialize can call hookJniNativeMethods cleanly.
    if !set.modules.is_empty() {
        claim_art_hook_jni(env);
    }

    let app_id = uid % 100_000;
    let mut state_flags = 0u32;
    if is_enrolled_root {
        state_flags |= STATE_FLAG_PROCESS_GRANTED_ROOT;
    }
    if is_on_denylist {
        state_flags |= STATE_FLAG_PROCESS_ON_DENYLIST;
    }

    let mut out_flags = 0u32;
    let Ok(mut loaded) = LOADED_MODULES.lock() else { return 0 };
    loaded.clear();

    for (mod_index, entry) in set.modules.iter().enumerate() {
        let lib_path = entry.lib64_path; // arm64-only
        if lib_path.is_empty() {
            continue;
        }
        // Scope check: skip modules not targeting this process.
        if !is_system_server && entry.scope_mode != SCOPE_ALL_NON_DENYLIST {
            if !entry.scope_contains(uid) && !entry.scope_contains(app_id) {
                continue;
            }
        }
        if is_system_server
            && entry.scope_mode != SCOPE_ALL_NON_DENYLIST
            && !entry.scope_contains(1000)
        {
            continue;
        }

        let Ok(c_dir) = CString::new(entry.mod_dir) else { continue };
        let mod_dir_fd = libc::open(c_dir.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC);
        let shared = if !shared_fds.is_null() && mod_index < shared_fd_count {
            *shared_fds.add(mod_index)
        } else {
            -1
        };
        // One memfd per module, created in the zygote parent and inherited. Every child maps
        // that same inode, so the text pages stay shared. A negative fd falls back to a private copy.
        let handle = if shared >= 0 {
            dlopen_fd(shared)
        } else {
            dlopen_private_copy(lib_path)
        };
        if handle.is_null() {
            if mod_dir_fd >= 0 {
                libc::close(mod_dir_fd);
            }
            continue;
        }
        let raw_entry = libc::dlsym(handle, c"zygisk_module_entry".as_ptr());
        if raw_entry.is_null() {
            libc::dlclose(handle);
            if mod_dir_fd >= 0 {
                libc::close(mod_dir_fd);
            }
            continue;
        }

        let mut boxed = Box::new(LoadedModule {
            id: entry.id.to_owned(),
            dl_handle: handle as usize,
            mod_dir_fd,
            state_flags,
            dlclose_requested: false,
            force_unmount: false,
            abi: None,
            api_table: make_api_table(std::ptr::null_mut()),
        });
        let self_ptr = boxed.as_mut() as *mut LoadedModule as *mut c_void;
        boxed.api_table.impl_ptr = self_ptr;

        let entry_fn: ZygiskModuleEntryFn = std::mem::transmute(raw_entry);
        let table_ptr = boxed.api_table.as_mut() as *mut ApiTable;
        entry_fn(table_ptr, env);

        if let Some(ref abi) = boxed.abi {
            dispatch_pre(abi, is_system_server, args_ptr);
        }
        if boxed.force_unmount {
            out_flags |= ZYGISK_OUT_FORCE_UNMOUNT;
        }
        loaded.push(boxed);
    }
    out_flags
}

/// Phase 2 entrypoint called by `Zygote.cpp` `SpecializeCommon` after `gCallPostForkChildHooks`.
/// Runs `postAppSpecialize` / `postServerSpecialize` and unloads any module requesting
/// `DLCLOSE_MODULE_LIBRARY`. Returns whether a module stays loaded; when none does, Zygote
/// unloads this runtime as well.
#[no_mangle]
pub unsafe extern "C" fn yasvara_zygisk_post(
    _env: JniEnvPtr,
    is_system_server: bool,
    args_ptr: *const c_void,
) -> bool {
    let Ok(mut loaded) = LOADED_MODULES.lock() else { return true };
    for m in loaded.iter_mut() {
        if let Some(ref abi) = m.abi {
            dispatch_post(abi, is_system_server, args_ptr);
        }
        if m.mod_dir_fd >= 0 {
            libc::close(m.mod_dir_fd);
            m.mod_dir_fd = -1;
        }
    }
    // Unload modules that requested DLCLOSE_MODULE_LIBRARY (Bionic's atexit.cpp automatically
    // recompacts extracted slots so zero hole runs remain in "atexit handlers").
    loaded.retain(|m| {
        if m.dlclose_requested && m.dl_handle != 0 {
            libc::dlclose(m.dl_handle as *mut c_void);
            false
        } else {
            true
        }
    });
    !loaded.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI32, AtomicUsize};

    static SEEN_MAGIC: AtomicI32 = AtomicI32::new(0);
    static HOOK_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn fake_art_hook(
        _env: JniEnvPtr,
        _cls: *mut c_void,
        _name: *const c_char,
        _sig: *const c_char,
        _new_fn: *mut c_void,
    ) -> *mut c_void {
        HOOK_CALLS.fetch_add(1, Ordering::SeqCst);
        0x1234_5678usize as *mut c_void
    }

    unsafe extern "C" fn fake_get_env(_vm: *mut c_void, out: *mut *mut c_void, ver: c_int) -> c_int {
        SEEN_MAGIC.store(ver, Ordering::SeqCst);
        if ver == ZYGISK_HOOK_JNI_MAGIC {
            *out = fake_art_hook as *mut c_void;
            0
        } else {
            -3
        }
    }

    static mut FAKE_VM_VTABLE: [*const c_void; 8] = [std::ptr::null(); 8];
    static mut FAKE_VM_PTR: *const *const c_void = std::ptr::null();

    unsafe extern "C" fn fake_get_java_vm(_env: JniEnvPtr, out: *mut *mut c_void) -> c_int {
        *out = (&raw mut FAKE_VM_PTR) as *mut c_void;
        0
    }

    unsafe extern "C" fn fake_find_class(_env: JniEnvPtr, _name: *const c_char) -> *mut c_void {
        0xbeefusize as *mut c_void
    }

    unsafe extern "C" fn fake_exc_clear(_env: JniEnvPtr) {}

    unsafe extern "C" fn fake_reg_natives(
        _env: JniEnvPtr,
        _cls: *mut c_void,
        _methods: *const JniNativeMethod,
        _n: c_int,
    ) -> c_int {
        panic!("RegisterNatives fallback must not run when hidden ART hook was claimed");
    }

    #[test]
    fn claims_hidden_art_jni_hook_via_getenv_magic_without_dlsym() {
        unsafe {
            ART_HOOK_JNI.store(std::ptr::null_mut(), Ordering::SeqCst);
            SEEN_MAGIC.store(0, Ordering::SeqCst);
            HOOK_CALLS.store(0, Ordering::SeqCst);

            FAKE_VM_VTABLE[JAVA_VM_GET_ENV_IDX] = fake_get_env as *const c_void;
            FAKE_VM_PTR = (&raw const FAKE_VM_VTABLE) as *const *const c_void;

            let mut env_vtable = [std::ptr::null::<c_void>(); 224];
            env_vtable[JNI_FIND_CLASS_IDX] = fake_find_class as *const c_void;
            env_vtable[JNI_EXCEPTION_CLEAR_IDX] = fake_exc_clear as *const c_void;
            env_vtable[JNI_REGISTER_NATIVES_IDX] = fake_reg_natives as *const c_void;
            env_vtable[JNI_GET_JAVA_VM_IDX] = fake_get_java_vm as *const c_void;
            let mut env_ptr: *const *const c_void = env_vtable.as_ptr();
            let env = (&mut env_ptr as *mut *const *const c_void) as JniEnvPtr;

            claim_art_hook_jni(env);
            assert_eq!(SEEN_MAGIC.load(Ordering::SeqCst), ZYGISK_HOOK_JNI_MAGIC);
            assert_eq!(ART_HOOK_JNI.load(Ordering::SeqCst), fake_art_hook as *mut c_void);

            let mut m = JniNativeMethod {
                name: c"nativeCheck".as_ptr(),
                signature: c"()Z".as_ptr(),
                fn_ptr: 0xdead_beefusize as *mut c_void,
            };
            api_hook_jni_native_methods(env, c"com/shopee/id/Risk".as_ptr(), &mut m, 1);
            assert_eq!(HOOK_CALLS.load(Ordering::SeqCst), 1);
            assert_eq!(m.fn_ptr as usize, 0x1234_5678);
        }
    }

    #[test]
    fn zero_copy_zygisk_set_view_matches_proto_encode() {
        use yasvara_root_proto::mounts::{ZygiskModuleEntry, ZygiskSet, SCOPE_EXPLICIT_ONLY};
        let set = ZygiskSet {
            enabled: true,
            safe_bypass: false,
            has_system_server_modules: true,
            denylist_uids: vec![10500, 10200],
            modules: vec![
                ZygiskModuleEntry {
                    id: "all_apps".into(),
                    mod_dir: "/data/misc/yasvara_root/modules/all_apps".into(),
                    lib64_path: "/data/misc/yasvara_root/modules/all_apps/zygisk/arm64-v8a.so".into(),
                    lib32_path: String::new(),
                    scope_mode: SCOPE_ALL_NON_DENYLIST,
                    scope_uids: vec![],
                },
                ZygiskModuleEntry {
                    id: "scoped".into(),
                    mod_dir: "/data/misc/yasvara_root/modules/scoped".into(),
                    lib64_path: "/data/misc/yasvara_root/modules/scoped/zygisk/arm64-v8a.so".into(),
                    lib32_path: String::new(),
                    scope_mode: SCOPE_EXPLICIT_ONLY,
                    scope_uids: vec![10300, 1000, 10222],
                },
            ],
        };
        let encoded = set.encode();
        let view = ZygiskSetView::parse(&encoded).expect("valid encoded zygisk.set");
        assert!(view.enabled);
        assert!(!view.safe_bypass);
        assert_eq!(view.modules.len(), 2);
        assert_eq!(view.modules[0].id, "all_apps");
        assert_eq!(view.modules[0].scope_mode, SCOPE_ALL_NON_DENYLIST);
        assert_eq!(view.modules[1].id, "scoped");
        assert_eq!(view.modules[1].mod_dir, "/data/misc/yasvara_root/modules/scoped");
        assert!(view.modules[1].scope_contains(1000));
        assert!(view.modules[1].scope_contains(10222));
        assert!(view.modules[1].scope_contains(10300));
        assert!(!view.modules[1].scope_contains(10999));

        // Truncated or bad magic must fail cleanly.
        assert!(ZygiskSetView::parse(&encoded[..encoded.len() - 1]).is_none());
        assert!(ZygiskSetView::parse(b"NOPE0000000000000000").is_none());
    }
}
