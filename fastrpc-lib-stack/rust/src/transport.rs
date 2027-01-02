// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Multi-domain FastRPC userspace transport (`frpc-adsprpc.ko` ioctl driver).
//!
//! Handles domain open & PD initialization (`GUEST_OS`, `SENSORS_PD`,
//! `STATIC_USER_PD`, `USER_PD`), `remote_handle*` / `remote_handle64*`,
//! `remote_mmap*` / `fastrpc_mmap` / `remote_mem_map`, buffer/fd/DMA-handle
//! registration, `remote_handle_control`, `remote_session_control`, async jobs,
//! and `dspqueue_*` APIs.

use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use crate::error::*;
use crate::ioctl::*;
use crate::listener;
use crate::rpcmem::{self, RPCMEM_DEFAULT_FLAGS, RPCMEM_HEAP_ID_SYSTEM};
use crate::scalars::*;
use crate::simd::{crc32_fastrpc_msb, fast_copy};
use crate::sys::{
    self, is_valid_mmap, open_nul, Mutex, PthreadKeyT, RawStat, MAP_ANONYMOUS, MAP_PRIVATE,
    O_CLOEXEC, O_NONBLOCK, O_RDONLY, PROT_NONE,
};

// ============================================================================
// Control & Session Control Request IDs and C ABI Structs (verified from ELF)
// ============================================================================

/// `remote_handle_control` / `remote_handle64_control` request IDs (`0x4b318`).
pub const DSPRPC_CONTROL_LATENCY: u32 = 1;
pub const DSPRPC_GET_DSP_INFO: u32 = 2;
pub const DSPRPC_CONTROL_WAKELOCK: u32 = 3;
pub const DSPRPC_GET_DOMAIN: u32 = 4;

/// `remote_session_control` request IDs (`0x438dc`, jump table `1..=16`).
pub const FASTRPC_THREAD_PARAMS: u32 = 1;
pub const DSPRPC_CONTROL_UNSIGNED_MODULE: u32 = 2;
pub const FASTRPC_RELATIVE_THREAD_PRIORITY: u32 = 4;
pub const FASTRPC_REMOTE_PROCESS_KILL: u32 = 6;
pub const FASTRPC_SESSION_CLOSE: u32 = 7;
pub const FASTRPC_CONTROL_PD_DUMP: u32 = 8;
pub const FASTRPC_REMOTE_PROCESS_EXCEPTION: u32 = 9;
pub const FASTRPC_REMOTE_PROCESS_TYPE: u32 = 10;
pub const FASTRPC_REGISTER_STATUS_NOTIFICATIONS: u32 = 11;
pub const FASTRPC_PD_INITMEM_SIZE: u32 = 12;
pub const FASTRPC_RESERVE_NEW_SESSION: u32 = 13;
pub const FASTRPC_GET_EFFECTIVE_DOMAIN_ID: u32 = 14;
pub const FASTRPC_GET_URI: u32 = 15;
pub const FASTRPC_SET_MAX_THREAD: u32 = 16;

/// `remote_set_mode` modes.
pub const REMOTE_MODE_PARALLEL: u32 = 0;
pub const REMOTE_MODE_SERIAL: u32 = 1;

/// `remote_rpc_control_latency` (`8` bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RemoteRpcControlLatency {
    pub enable: u32,
    pub latency: u32,
}

/// `remote_dsp_capability` (`12` bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RemoteDspCapability {
    pub domain: u32,
    pub attribute_id: u32,
    pub capability: u32,
}

/// `remote_rpc_control_wakelock` (`4` bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RemoteRpcControlWakelock {
    pub enable: u32,
}

/// `remote_rpc_get_domain` (`4` bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RemoteRpcGetDomain {
    pub domain: i32,
}

/// `remote_rpc_thread_params` (`12` bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RemoteRpcThreadParams {
    pub domain: i32,
    pub prio: i32,
    pub stack_size: i32,
}

/// `remote_rpc_control_unsigned_module` (`8` bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RemoteRpcControlUnsignedModule {
    pub domain: i32,
    pub enable: i32,
}

/// `remote_rpc_relative_thread_priority` (`8` bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RemoteRpcRelativeThreadPriority {
    pub domain: i32,
    pub relative_thread_priority: i32,
}

/// `remote_rpc_pd_initmem_size` (`8` bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RemoteRpcPdInitmemSize {
    pub domain: i32,
    pub size: u32,
}

/// `remote_rpc_effective_domain_id` (`24` bytes, verified from `0x438dc`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RemoteRpcEffectiveDomainId {
    pub domain_id: i32,
    pub session_id: i32,
    pub effective_domain_id: i32,
    pub reserved: [u32; 3],
}

/// `fastrpc_async_descriptor_t` (`32` bytes on LP64).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct FastrpcAsyncDescriptor {
    pub async_type: u32,
    pub _pad0: u32,
    pub jobid: u64,
    pub cb_fn: Option<unsafe extern "C" fn(u64, *mut c_void, i32)>,
    pub cb_ctx: *mut c_void,
}

pub const FASTRPC_ASYNC_NO_SYNC: u32 = 0;
pub const FASTRPC_ASYNC_CALLBACK: u32 = 1;
pub const FASTRPC_ASYNC_POLL: u32 = 2;

const _: [(); 8] = [(); core::mem::size_of::<RemoteRpcControlLatency>()];
const _: [(); 12] = [(); core::mem::size_of::<RemoteDspCapability>()];
const _: [(); 4] = [(); core::mem::size_of::<RemoteRpcControlWakelock>()];
const _: [(); 4] = [(); core::mem::size_of::<RemoteRpcGetDomain>()];
const _: [(); 12] = [(); core::mem::size_of::<RemoteRpcThreadParams>()];
const _: [(); 8] = [(); core::mem::size_of::<RemoteRpcControlUnsignedModule>()];
const _: [(); 24] = [(); core::mem::size_of::<RemoteRpcEffectiveDomainId>()];
const _: [(); 32] = [(); core::mem::size_of::<FastrpcAsyncDescriptor>()];

// ============================================================================
// Thread-local domain context (used by listener threads & legacy APIs)
// ============================================================================

static DEFAULT_DOMAIN: AtomicI32 = AtomicI32::new(ADSP_DOMAIN_ID);
static TLS_KEY_STATE: AtomicU32 = AtomicU32::new(0); // 0=uninit, 1=ready
static mut TLS_DOMAIN_KEY: PthreadKeyT = 0;

/// Configure the process default domain (`0=ADSP` for `libadsprpc`, `3=CDSP` for `libcdsprpc`).
#[inline]
pub fn set_default_domain(domain: i32) {
    if is_valid_effective_domain(domain) {
        DEFAULT_DOMAIN.store(domain, Ordering::Relaxed);
    }
}

#[inline]
pub fn default_domain() -> i32 {
    DEFAULT_DOMAIN.load(Ordering::Relaxed)
}

fn ensure_tls_key() -> Option<PthreadKeyT> {
    if TLS_KEY_STATE.load(Ordering::Acquire) == 1 {
        return Some(unsafe { TLS_DOMAIN_KEY });
    }
    static KEY_INIT_LOCK: Mutex<()> = Mutex::new(());
    let _g = KEY_INIT_LOCK.lock();
    if TLS_KEY_STATE.load(Ordering::Relaxed) == 1 {
        return Some(unsafe { TLS_DOMAIN_KEY });
    }
    let mut key: PthreadKeyT = 0;
    if unsafe { sys::pthread_key_create(&mut key, None) } == 0 {
        unsafe {
            TLS_DOMAIN_KEY = key;
        }
        TLS_KEY_STATE.store(1, Ordering::Release);
        Some(key)
    } else {
        None
    }
}

/// Bind the calling thread to `domain` (mirrors `set_thread_context(domain)`).
pub fn set_thread_domain(domain: i32) {
    if let Some(key) = ensure_tls_key() {
        let encoded = if is_valid_effective_domain(domain) {
            (domain as usize) + 1
        } else {
            0
        };
        unsafe {
            let _ = sys::pthread_setspecific(key, encoded as *const c_void);
        }
    }
}

/// Return the calling thread's domain if bound, else the library default domain.
pub fn current_thread_domain() -> i32 {
    if let Some(key) = ensure_tls_key() {
        let raw = unsafe { sys::pthread_getspecific(key) as usize };
        if raw > 0 && raw - 1 < NUM_DOMAINS_EXTEND {
            return (raw - 1) as i32;
        }
    }
    default_domain()
}

// ============================================================================
// Per-domain state, Handle64 table, and Registered buffer/FD table
// ============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PdType {
    UserPd,
    GuestOs,
    SensorsPd,
    StaticPd,
}

#[derive(Copy, Clone)]
struct DomainState {
    fd: c_int,
    pd_type: PdType,
    static_pd_name: [u8; 32],
    static_pd_name_len: usize,
    unsigned_pd: bool,
    pd_dump: bool,
    pd_initmem_size: u32,
    thread_prio: i32,
    stack_size: i32,
    rel_thread_prio: i32,
    max_threads: u32,
    proc_attrs: u32,
    remote_mode: u32,
    listener_started: bool,
    session_reserved: bool,
    pending_wakelock: Option<u32>,
    pending_latency: Option<(u32, u32, u32)>,
}

impl DomainState {
    const fn new() -> Self {
        Self {
            fd: -1,
            pd_type: PdType::UserPd,
            static_pd_name: [0; 32],
            static_pd_name_len: 0,
            unsigned_pd: false,
            pd_dump: false,
            pd_initmem_size: 0,
            thread_prio: -1,
            stack_size: -1,
            rel_thread_prio: 0,
            max_threads: 0,
            proc_attrs: 0,
            remote_mode: REMOTE_MODE_PARALLEL,
            listener_started: false,
            session_reserved: false,
            pending_wakelock: None,
            pending_latency: None,
        }
    }
}

struct HandleEntry {
    h64: RemoteHandle64,
    domain: i32,
    h32: RemoteHandle,
    is_const: bool,
}

struct RegBufEntry {
    addr: usize,
    size: usize,
    fd: i32,
    attr: u32,
    is_prot_none: bool,
}

struct RegDmaEntry {
    fd: i32,
    len: u32,
    attr: u32,
}

#[derive(Copy, Clone)]
struct MemMapEntry {
    domain: i32,
    fd: i32,
    vaddrin: u64,
    vaddrout: u64,
    length: u64,
    refs: u32,
}

struct AsyncJobEntry {
    jobid: u64,
    status: i32,
    completed: bool,
}

struct TransportState {
    domains: [DomainState; NUM_DOMAINS_EXTEND],
    handles: Vec<HandleEntry>,
    next_h64: RemoteHandle64,
    reg_bufs: Vec<RegBufEntry>,
    reg_dmas: Vec<RegDmaEntry>,
    mem_maps: Vec<MemMapEntry>,
    async_jobs: Vec<AsyncJobEntry>,
    next_jobid: u64,
}

impl TransportState {
    const fn new() -> Self {
        Self {
            domains: [DomainState::new(); NUM_DOMAINS_EXTEND],
            handles: Vec::new(),
            next_h64: 0x1000_0000,
            reg_bufs: Vec::new(),
            reg_dmas: Vec::new(),
            mem_maps: Vec::new(),
            async_jobs: Vec::new(),
            next_jobid: 1,
        }
    }

    fn insert_mem_map(
        &mut self,
        domain: i32,
        fd: i32,
        vaddrin: u64,
        vaddrout: u64,
        length: u64,
    ) {
        if let Some(existing) = self
            .mem_maps
            .iter_mut()
            .find(|m| m.domain == domain && m.fd == fd && m.vaddrout == vaddrout)
        {
            existing.refs = existing.refs.saturating_add(1);
            if vaddrin != 0 {
                existing.vaddrin = vaddrin;
            }
            if length != 0 {
                existing.length = length;
            }
            return;
        }
        self.mem_maps.push(MemMapEntry {
            domain,
            fd,
            vaddrin,
            vaddrout,
            length,
            refs: 1,
        });
    }

    /// Resolve a `fastrpc_munmap(domain, fd, addr, length)` call to its kernel/DSP `raddr`.
    fn take_mem_map_for_unmap(
        &mut self,
        domain: i32,
        fd: i32,
        addr: u64,
    ) -> Result<Option<MemMapEntry>, ()> {
        let pos = self
            .mem_maps
            .iter()
            .position(|m| m.domain == domain && m.fd == fd && m.vaddrin == addr)
            .or_else(|| {
                self.mem_maps
                    .iter()
                    .position(|m| m.domain == domain && m.fd == fd && m.vaddrout == addr)
            })
            .or_else(|| {
                self.mem_maps
                    .iter()
                    .position(|m| m.domain == domain && m.fd == fd)
            });
        let Some(idx) = pos else {
            return Err(());
        };
        if self.mem_maps[idx].refs > 1 {
            self.mem_maps[idx].refs -= 1;
            return Ok(None);
        }
        Ok(Some(self.mem_maps.swap_remove(idx)))
    }

    fn restore_mem_map(&mut self, entry: MemMapEntry) {
        self.mem_maps.push(entry);
    }

    fn clear_domain_mem_maps(&mut self, domain: i32) {
        self.mem_maps.retain(|m| m.domain != domain);
    }

    fn alloc_h64(&mut self, domain: i32, h32: RemoteHandle, is_const: bool) -> RemoteHandle64 {
        let h64 = self.next_h64;
        self.next_h64 = self.next_h64.wrapping_add(1).max(0x1000_0000);
        self.handles.push(HandleEntry {
            h64,
            domain,
            h32,
            is_const,
        });
        h64
    }

    fn lookup_h64(&self, h64: RemoteHandle64) -> Option<(i32, RemoteHandle, bool)> {
        self.handles
            .iter()
            .find(|e| e.h64 == h64)
            .map(|e| (e.domain, e.h32, e.is_const))
    }

    fn remove_h64(&mut self, h64: RemoteHandle64) -> Option<(i32, RemoteHandle, bool)> {
        self.handles
            .iter()
            .position(|e| e.h64 == h64)
            .map(|p| {
                let e = self.handles.swap_remove(p);
                (e.domain, e.h32, e.is_const)
            })
    }

    fn resolve_buf_fd_attr(&self, addr: usize, len: usize) -> (i32, u32) {
        if addr == 0 {
            return (-1, 0);
        }
        let end = match addr.checked_add(len) {
            Some(e) => e,
            None => return (-1, 0),
        };
        for b in &self.reg_bufs {
            let b_end = b.addr.saturating_add(b.size);
            if addr >= b.addr && end <= b_end {
                return (b.fd, b.attr);
            }
        }
        if let Some(entry) = rpcmem::rpcmem_find_containing(addr, len) {
            return (entry.fd, 0);
        }
        (-1, 0)
    }

    fn resolve_dma_attr(&self, fd: i32) -> u32 {
        self.reg_dmas
            .iter()
            .find(|d| d.fd == fd)
            .map(|d| d.attr)
            .unwrap_or(0)
    }
}

static STATE: Mutex<TransportState> = Mutex::new(TransportState::new());

// ============================================================================
// Device open + Protection Domain initialization (`INIT_ATTACH*` / `INIT_CREATE*`)
// ============================================================================

fn open_domain_dev_fd(domain: i32) -> Result<c_int, i32> {
    let candidates = device_node_candidates(domain);
    let mut last_err = ENODEV;
    for path in candidates {
        // SELinux on SM8735 grants only { open read ioctl map } (no write) on
        // vendor_xdsp_device / vendor_qdsp_device; fastrpc uses ioctl exclusively.
        match open_nul(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0) {
            Ok(fd) => return Ok(fd),
            Err(e) => last_err = e,
        }
    }
    Err(aee_from_errno(last_err))
}

/// Load `fastrpc_shell[_unsigned]_{0,3}` into an `rpcmem` DMA-BUF and invoke
/// `FASTRPC_IOCTL_INIT_CREATE`.
fn init_user_pd(dev_fd: c_int, domain: i32, unsigned_pd: bool, attrs: u32) -> i32 {
    let base_dom = domain & DOMAIN_ID_MASK;
    let subdir = domain_dsp_subdir(base_dom);
    let dom_char = (b'0' + (base_dom as u8)) as u8;

    let mut path = Vec::with_capacity(64);
    path.extend_from_slice(subdir);
    if unsigned_pd {
        path.extend_from_slice(b"fastrpc_shell_unsigned_");
    } else {
        path.extend_from_slice(b"fastrpc_shell_");
    }
    path.push(dom_char);
    path.push(0);

    let shell_fd = match open_nul(&path, O_RDONLY | O_CLOEXEC, 0) {
        Ok(fd) => fd,
        Err(_) => {
            // Fallback to signed shell if unsigned shell is absent.
            let mut fallback = Vec::with_capacity(64);
            fallback.extend_from_slice(subdir);
            fallback.extend_from_slice(b"fastrpc_shell_");
            fallback.push(dom_char);
            fallback.push(0);
            match open_nul(&fallback, O_RDONLY | O_CLOEXEC, 0) {
                Ok(fd) => fd,
                Err(e) => return aee_from_errno(e),
            }
        }
    };

    let mut st = RawStat::default();
    if unsafe { sys::fstat(shell_fd, &mut st) } != 0 || st.st_size <= 0 {
        let e = sys::last_errno();
        unsafe {
            let _ = sys::close(shell_fd);
        }
        return aee_from_errno(e);
    }
    let file_len = st.st_size as usize;

    let shell_buf = rpcmem::rpcmem_alloc2(RPCMEM_HEAP_ID_SYSTEM, RPCMEM_DEFAULT_FLAGS, file_len);
    if shell_buf.is_null() {
        unsafe {
            let _ = sys::close(shell_fd);
        }
        return AEE_ENORPCMEMORY;
    }
    let dma_fd = rpcmem::rpcmem_to_fd(shell_buf);

    let mut offset = 0usize;
    while offset < file_len {
        let n = unsafe {
            sys::read(
                shell_fd,
                (shell_buf as *mut u8).add(offset).cast(),
                file_len - offset,
            )
        };
        if n > 0 {
            offset += n as usize;
        } else if n < 0 && sys::last_errno() == EINTR {
            continue;
        } else {
            unsafe {
                let _ = sys::close(shell_fd);
            }
            rpcmem::rpcmem_free(shell_buf);
            return AEE_EFREAD;
        }
    }
    unsafe {
        let _ = sys::close(shell_fd);
    }

    let mut init = FastrpcInitCreate {
        filelen: file_len as u32,
        filefd: dma_fd,
        attrs: if unsigned_pd {
            attrs | FASTRPC_MODE_UNSIGNED_MODULE
        } else {
            attrs
        },
        siglen: 0,
        file: shell_buf as u64,
    };
    let rc = match unsafe { sys::ioctl_ptr(dev_fd, FASTRPC_IOCTL_INIT_CREATE, &mut init) } {
        Ok(_) => AEE_SUCCESS,
        Err(e) => aee_from_errno(e),
    };
    rpcmem::rpcmem_free(shell_buf);
    rc
}

fn ensure_domain_open(domain: i32) -> Result<c_int, i32> {
    if !is_valid_effective_domain(domain) {
        return Err(AEE_EBADDOMAIN);
    }
    let (existing_fd, pd_type, pd_name, pd_name_len, unsigned_pd, attrs) = {
        let st = STATE.lock();
        let d = &st.domains[domain as usize];
        (
            d.fd,
            d.pd_type,
            d.static_pd_name,
            d.static_pd_name_len,
            d.unsigned_pd,
            d.proc_attrs,
        )
    };
    if existing_fd >= 0 {
        return Ok(existing_fd);
    }

    let fd = open_domain_dev_fd(domain)?;

    // Configure multisession index (`session_id = domain >> 2`) if using secondary session.
    let session_id = (domain >> 2) as u32;
    if session_id > 0 {
        let mut sess = session_id;
        let mut mm = FastrpcIoctlMultimodeInvoke {
            req: FASTRPC_INVOKE2_MULTISESSION,
            _pad0: 0,
            invparam: (&mut sess as *mut u32) as u64,
            size: core::mem::size_of::<u32>() as u64,
            reserved: [0; 8],
        };
        let _ = unsafe { sys::ioctl_ptr(fd, FASTRPC_IOCTL_MULTIMODE_INVOKE, &mut mm) };
    }

    let init_rc = match pd_type {
        PdType::GuestOs => match unsafe { sys::ioctl_none(fd, FASTRPC_IOCTL_INIT_ATTACH) } {
            Ok(_) => AEE_SUCCESS,
            Err(e) => aee_from_errno(e),
        },
        PdType::SensorsPd => match unsafe { sys::ioctl_none(fd, FASTRPC_IOCTL_INIT_ATTACH_SNS) } {
            Ok(_) => AEE_SUCCESS,
            Err(e) => aee_from_errno(e),
        },
        PdType::StaticPd => {
            let name_slice = &pd_name[..pd_name_len];
            let memlen = if name_slice.starts_with(b"audiopd") {
                AUDIOPD_STATIC_MEM_LEN
            } else {
                0
            };
            let mut req = FastrpcInitCreateStatic {
                namelen: (pd_name_len + 1) as u32,
                memlen,
                name: pd_name.as_ptr() as u64,
            };
            match unsafe { sys::ioctl_ptr(fd, FASTRPC_IOCTL_INIT_CREATE_STATIC, &mut req) } {
                Ok(_) => AEE_SUCCESS,
                Err(e) => aee_from_errno(e),
            }
        }
        PdType::UserPd => init_user_pd(fd, domain, unsigned_pd, attrs),
    };

    if init_rc != AEE_SUCCESS {
        unsafe {
            let _ = sys::close(fd);
        }
        return Err(init_rc);
    }

    let (pending_wl, pending_lat) = {
        let mut st = STATE.lock();
        let d = &mut st.domains[domain as usize];
        if d.fd >= 0 {
            unsafe {
                let _ = sys::close(fd);
            }
            return Ok(d.fd);
        }
        d.fd = fd;
        (d.pending_wakelock.take(), d.pending_latency.take())
    };

    if let Some(enable) = pending_wl {
        let _ = send_kernel_control_fd(
            fd,
            FastrpcInternalControl {
                req: KERNEL_CONTROL_WAKELOCK,
                param0: enable,
                param1: 0,
            },
        );
    }
    if let Some((kreq, enable, latency)) = pending_lat {
        let _ = send_kernel_control_fd(
            fd,
            FastrpcInternalControl {
                req: kreq,
                param0: enable,
                param1: latency,
            },
        );
    }

    // Start the reverse-RPC listener thread once the domain PD is live.
    if pd_type == PdType::UserPd || pd_type == PdType::GuestOs || pd_type == PdType::SensorsPd || pd_type == PdType::StaticPd {
        let should_start = {
            let mut st = STATE.lock();
            let d = &mut st.domains[domain as usize];
            if !d.listener_started {
                d.listener_started = true;
                true
            } else {
                false
            }
        };
        if should_start {
            let _ = listener::listener_domain_init(domain);
        }
    }

    Ok(fd)
}

fn close_domain_session(domain: i32) {
    if !is_valid_effective_domain(domain) {
        return;
    }
    listener::listener_domain_deinit(domain);
    let fd = {
        let mut st = STATE.lock();
        let d = &mut st.domains[domain as usize];
        let old = d.fd;
        d.fd = -1;
        d.listener_started = false;
        st.clear_domain_mem_maps(domain);
        old
    };
    if fd >= 0 {
        unsafe {
            let _ = sys::close(fd);
        }
    }
}

// ============================================================================
// Core kernel invoke (`FASTRPC_IOCTL_INVOKE` / `FASTRPC_IOCTL_MULTIMODE_INVOKE`)
// ============================================================================

/// Issue a FastRPC kernel invoke on `domain` for `handle` (`32-bit` DSP handle).
pub fn invoke_domain_raw(
    domain: i32,
    handle: RemoteHandle,
    sc: u32,
    pra: *mut RemoteArg,
) -> i32 {
    let total = remote_scalars_length(sc);
    if total > 0 && pra.is_null() {
        return AEE_EBADPARM;
    }

    let dev_fd = match ensure_domain_open(domain) {
        Ok(fd) => fd,
        Err(e) => return e,
    };

    let n_in = remote_scalars_inbufs(sc);
    let n_out = remote_scalars_outbufs(sc);
    let n_in_h = remote_scalars_inhandles(sc);

    let mut stack_args = [FastrpcInvokeArgs::default(); 32];
    let mut heap_args: Vec<FastrpcInvokeArgs> = Vec::new();
    let kargs: &mut [FastrpcInvokeArgs] = if total <= stack_args.len() {
        &mut stack_args[..total]
    } else {
        heap_args.resize(total, FastrpcInvokeArgs::default());
        &mut heap_args[..total]
    };

    let crc_enabled = {
        let st = STATE.lock();
        let use_crc = (st.domains[domain as usize].proc_attrs & FASTRPC_MODE_CRC) != 0;
        for (i, ka) in kargs.iter_mut().enumerate() {
            // SAFETY: `pra` has at least `total` elements verified above.
            let arg = unsafe { *pra.add(i) };
            if i < n_in + n_out {
                let buf = unsafe { arg.buf };
                let (fd, attr) = st.resolve_buf_fd_attr(buf.pv as usize, buf.len);
                *ka = FastrpcInvokeArgs {
                    ptr: buf.pv as u64,
                    length: buf.len as u64,
                    fd,
                    attr,
                };
            } else if i < n_in + n_out + n_in_h {
                let dma = unsafe { arg.dma };
                let attr = st.resolve_dma_attr(dma.fd);
                *ka = FastrpcInvokeArgs {
                    ptr: dma.offset as u64,
                    length: 0,
                    fd: dma.fd,
                    attr,
                };
            } else {
                let buf = unsafe { arg.buf };
                *ka = FastrpcInvokeArgs {
                    ptr: buf.pv as u64,
                    length: buf.len as u64,
                    fd: -1,
                    attr: 0,
                };
            }
        }
        use_crc
    };

    let args_ptr = if total == 0 {
        0u64
    } else {
        kargs.as_ptr() as u64
    };

    if crc_enabled {
        let mut crc_vals = [0u32; 32];
        let crc_count = n_in.min(crc_vals.len());
        for (i, dst) in crc_vals.iter_mut().take(crc_count).enumerate() {
            let ka = kargs[i];
            if ka.ptr != 0 && ka.length > 0 {
                let slice = unsafe {
                    core::slice::from_raw_parts(ka.ptr as *const u8, ka.length as usize)
                };
                *dst = crc32_fastrpc_msb(slice);
            }
        }
        let mut enh = FastrpcEnhancedInvoke {
            inv: FastrpcInvoke {
                handle,
                sc,
                args: args_ptr,
            },
            crc: crc_vals.as_mut_ptr() as u64,
            perf_kernel: 0,
            perf_dsp: 0,
            reserved: [0; 10],
        };
        let mut mm = FastrpcIoctlMultimodeInvoke {
            req: FASTRPC_INVOKE2_ENHANCED_V1,
            _pad0: 0,
            invparam: (&mut enh as *mut FastrpcEnhancedInvoke) as u64,
            size: 56,
            reserved: [0; 8],
        };
        loop {
            match unsafe { sys::ioctl_ptr(dev_fd, FASTRPC_IOCTL_MULTIMODE_INVOKE, &mut mm) } {
                Ok(_) => return AEE_SUCCESS,
                Err(EINTR) => continue,
                Err(e) => return aee_from_errno(e),
            }
        }
    }

    let mut inv = FastrpcInvoke {
        handle,
        sc,
        args: args_ptr,
    };
    loop {
        match unsafe { sys::ioctl_ptr(dev_fd, FASTRPC_IOCTL_INVOKE, &mut inv) } {
            Ok(_) => return AEE_SUCCESS,
            Err(EINTR) => continue,
            Err(e) => return aee_from_errno(e),
        }
    }
}

// ============================================================================
// `remotectl` stub helpers (`open` mid=0, `close` mid=1)
// ============================================================================

fn remotectl_open_on_domain(domain: i32, uri_bytes: &[u8]) -> Result<RemoteHandle, i32> {
    let mut uri_nul = Vec::with_capacity(uri_bytes.len() + 1);
    uri_nul.extend_from_slice(uri_bytes);
    uri_nul.push(0);

    let mut dlerr_buf = [0u8; 256];
    let mut prim_in = [uri_nul.len() as u32, dlerr_buf.len() as u32];
    let mut prim_out = [0u32; 2];

    let mut pra = [
        RemoteArg {
            buf: RemoteBuf {
                pv: prim_in.as_mut_ptr().cast(),
                len: core::mem::size_of_val(&prim_in),
            },
        },
        RemoteArg {
            buf: RemoteBuf {
                pv: uri_nul.as_mut_ptr().cast(),
                len: uri_nul.len(),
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
                pv: dlerr_buf.as_mut_ptr().cast(),
                len: dlerr_buf.len(),
            },
        },
    ];
    let sc = remote_scalars_make(0, 2, 2);
    let rc = invoke_domain_raw(domain, REMOTECTL_HANDLE, sc, pra.as_mut_ptr());
    if rc != AEE_SUCCESS {
        return Err(rc);
    }
    let dl_err = prim_out[1] as i32;
    if dl_err != AEE_SUCCESS {
        return Err(dl_err);
    }
    Ok(prim_out[0])
}

fn remotectl_close_on_domain(domain: i32, h32: RemoteHandle) -> i32 {
    let mut dlerr_buf = [0u8; 256];
    let mut prim_in = [h32, dlerr_buf.len() as u32];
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
                pv: dlerr_buf.as_mut_ptr().cast(),
                len: dlerr_buf.len(),
            },
        },
    ];
    let sc = remote_scalars_make(1, 1, 2);
    let rc = invoke_domain_raw(domain, REMOTECTL_HANDLE, sc, pra.as_mut_ptr());
    if rc != AEE_SUCCESS {
        return rc;
    }
    prim_out[0] as i32
}

// ============================================================================
// Public handle lifecycle APIs (`remote_handle*` and `remote_handle64*`)
// ============================================================================

/// Strip `ITRANSPORT_PREFIX` and parse special transport control URIs.
fn handle_transport_prefix_open(domain: i32, rest: &[u8]) -> Option<Result<RemoteHandle, i32>> {
    // Trim any `&_dom=...` suffix to match the command token cleanly.
    let cmd = match rest.iter().position(|&b| b == b'&') {
        Some(pos) => &rest[..pos],
        None => rest,
    };

    if cmd == b"attachguestos" {
        {
            let mut st = STATE.lock();
            st.domains[domain as usize].pd_type = PdType::GuestOs;
        }
        return Some(ensure_domain_open(domain).map(|_| ADSP_DEFAULT_LISTENER_HANDLE));
    }
    if cmd == b"attachsensorspd" {
        {
            let mut st = STATE.lock();
            st.domains[domain as usize].pd_type = PdType::SensorsPd;
        }
        return Some(ensure_domain_open(domain).map(|_| ADSP_DEFAULT_LISTENER_HANDLE));
    }
    if cmd == b"attachuserpd" {
        {
            let mut st = STATE.lock();
            st.domains[domain as usize].pd_type = PdType::UserPd;
        }
        return Some(ensure_domain_open(domain).map(|_| ADSP_DEFAULT_LISTENER_HANDLE));
    }
    if let Some(pd_name) = cmd.strip_prefix(b"createstaticpd:") {
        let len = pd_name.len().min(31);
        if len == 0 {
            return Some(Err(AEE_EINVALIDPROCNAME));
        }
        if pd_name == b"sensorspd" {
            let mut st = STATE.lock();
            st.domains[domain as usize].pd_type = PdType::SensorsPd;
        } else {
            let mut st = STATE.lock();
            let d = &mut st.domains[domain as usize];
            d.pd_type = PdType::StaticPd;
            d.static_pd_name.fill(0);
            fast_copy(&mut d.static_pd_name[..len], &pd_name[..len]);
            d.static_pd_name_len = len;
        }
        return Some(ensure_domain_open(domain).map(|_| ADSP_DEFAULT_LISTENER_HANDLE));
    }
    if cmd == b"geteventfd" {
        return Some(listener::listener_get_eventfd(domain).map(|fd| fd as RemoteHandle));
    }
    None
}

fn open_handle_internal(name: &[u8], fallback_domain: i32) -> Result<(i32, RemoteHandle, bool), i32> {
    if name.is_empty() {
        return Err(AEE_EBADPARM);
    }
    let domain = parse_domain_from_uri(name).unwrap_or(fallback_domain);
    if !is_valid_effective_domain(domain) {
        return Err(AEE_EBADDOMAIN);
    }

    if let Some(rest) = name.strip_prefix(ITRANSPORT_PREFIX) {
        if let Some(res) = handle_transport_prefix_open(domain, rest) {
            let h32 = res?;
            return Ok((domain, h32, true));
        }
    }

    // Const built-in DSP handles (`0=remotectl`, `1=adsp_current_process1`,
    // `3=adsp_listener`, `4=adsp_default_listener`).
    let stripped = match name.iter().position(|&b| b == b'&') {
        Some(pos) => &name[..pos],
        None => name,
    };
    if stripped == b"remotectl" {
        ensure_domain_open(domain)?;
        return Ok((domain, REMOTECTL_HANDLE, true));
    }
    if stripped == b"adsp_current_process1" {
        ensure_domain_open(domain)?;
        return Ok((domain, ADSP_CURRENT_PROCESS_HANDLE, true));
    }
    if stripped == b"adsp_listener" {
        ensure_domain_open(domain)?;
        return Ok((domain, ADSP_LISTENER_HANDLE, true));
    }
    if stripped == b"adsp_default_listener" {
        ensure_domain_open(domain)?;
        return Ok((domain, ADSP_DEFAULT_LISTENER_HANDLE, true));
    }

    let h32 = remotectl_open_on_domain(domain, name)?;
    Ok((domain, h32, false))
}

pub fn remote_handle_open_domain(name: &[u8], domain: i32) -> Result<RemoteHandle, i32> {
    let (_dom, h32, _is_const) = open_handle_internal(name, domain)?;
    Ok(h32)
}

pub fn remote_handle64_open_domain(name: &[u8], domain: i32) -> Result<RemoteHandle64, i32> {
    let (dom, h32, is_const) = open_handle_internal(name, domain)?;
    let mut st = STATE.lock();
    let h64 = st.alloc_h64(dom, h32, is_const);
    Ok(h64)
}

pub fn remote_handle_invoke(domain: i32, h: RemoteHandle, sc: u32, pra: *mut RemoteArg) -> i32 {
    if h == INVALID_HANDLE32 {
        return AEE_EBADHANDLE;
    }
    invoke_domain_raw(domain, h, sc, pra)
}

pub fn remote_handle64_invoke(h64: RemoteHandle64, sc: u32, pra: *mut RemoteArg) -> i32 {
    if h64 == INVALID_HANDLE64 {
        return AEE_EBADHANDLE;
    }
    let (dom, h32) = {
        let st = STATE.lock();
        match st.lookup_h64(h64) {
            Some((d, h, _)) => (d, h),
            None => return AEE_EBADHANDLE,
        }
    };
    invoke_domain_raw(dom, h32, sc, pra)
}

pub fn remote_handle_close(domain: i32, h: RemoteHandle) -> i32 {
    if h == INVALID_HANDLE32 {
        return AEE_EBADHANDLE;
    }
    if (h as u64) <= CONST_HANDLE_THRESHOLD {
        return AEE_SUCCESS;
    }
    remotectl_close_on_domain(domain, h)
}

pub fn remote_handle64_close(h64: RemoteHandle64) -> i32 {
    if h64 == INVALID_HANDLE64 {
        return AEE_EBADHANDLE;
    }
    let removed = STATE.lock().remove_h64(h64);
    match removed {
        Some((dom, h32, is_const)) => {
            if is_const || (h32 as u64) <= CONST_HANDLE_THRESHOLD {
                AEE_SUCCESS
            } else {
                remotectl_close_on_domain(dom, h32)
            }
        }
        None => AEE_EBADHANDLE,
    }
}

// ============================================================================
// Memory mapping (`remote_mmap*`, `fastrpc_mmap`, `remote_mem_map`)
// ============================================================================

pub fn remote_mmap64_domain(
    domain: i32,
    fd: i32,
    flags: u32,
    vaddrin: u64,
    size: i64,
    vaddrout: &mut u64,
) -> i32 {
    if size <= 0 {
        return AEE_EBADSIZE;
    }
    let dev_fd = match ensure_domain_open(domain) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let mut req = FastrpcReqMmap {
        fd,
        flags,
        vaddrin,
        size: size as u64,
        vaddrout: 0,
    };
    match unsafe { sys::ioctl_ptr(dev_fd, FASTRPC_IOCTL_MMAP, &mut req) } {
        Ok(_) => {
            *vaddrout = req.vaddrout;
            AEE_SUCCESS
        }
        Err(e) => aee_from_errno(e),
    }
}

pub fn remote_munmap64_domain(domain: i32, vaddrout: u64, size: i64) -> i32 {
    if size <= 0 {
        return AEE_EBADSIZE;
    }
    let dev_fd = match ensure_domain_open(domain) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let mut req = FastrpcReqMunmap {
        vaddrout,
        size: size as u64,
    };
    match unsafe { sys::ioctl_ptr(dev_fd, FASTRPC_IOCTL_MUNMAP, &mut req) } {
        Ok(_) => AEE_SUCCESS,
        Err(e) => aee_from_errno(e),
    }
}

#[inline]
pub fn remote_mmap64_current(
    fd: i32,
    flags: u32,
    vaddrin: u64,
    size: i64,
    vaddrout: &mut u64,
) -> i32 {
    remote_mmap64_domain(current_thread_domain(), fd, flags, vaddrin, size, vaddrout)
}

#[inline]
pub fn remote_munmap64_current(vaddrout: u64, size: i64) -> i32 {
    remote_munmap64_domain(current_thread_domain(), vaddrout, size)
}

/// `fastrpc_mmap(domain, fd, addr, offset, length, flags)` — verified against `0x4e220`.
pub fn fastrpc_mmap(
    domain: i32,
    fd: i32,
    addr: *mut c_void,
    offset: i32,
    length: usize,
    flags: u32,
) -> i32 {
    if fd < 0 || offset != 0 || (flags & 0xFFFF_0000) != 0 {
        return AEE_EBADPARM;
    }
    let low_flags = flags & 0xFFFF;
    if low_flags > FASTRPC_MAP_FD_NOMAP || low_flags == FASTRPC_MAP_RESERVED {
        return AEE_EBADPARM;
    }
    let eff_dom = if domain == INVALID_DOMAIN_ID {
        current_thread_domain()
    } else {
        domain
    };
    if !is_valid_effective_domain(eff_dom) {
        return AEE_EBADDOMAIN;
    }
    let dev_fd = match ensure_domain_open(eff_dom) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let mut req = FastrpcMemMap {
        version: 0,
        fd,
        offset,
        flags: low_flags,
        vaddrin: addr as u64,
        length: length as u64,
        vaddrout: 0,
        attrs: 0,
        reserved: [0; 5],
    };
    match unsafe { sys::ioctl_ptr(dev_fd, FASTRPC_IOCTL_MEM_MAP, &mut req) } {
        Ok(_) => {
            STATE
                .lock()
                .insert_mem_map(eff_dom, fd, addr as u64, req.vaddrout, length as u64);
            AEE_SUCCESS
        }
        Err(e) => aee_from_errno(e),
    }
}

/// `fastrpc_munmap(domain, fd, addr, length)` — verified against `0x4e8f4`.
pub fn fastrpc_munmap(domain: i32, fd: i32, addr: *mut c_void, length: usize) -> i32 {
    if fd < 0 {
        return AEE_EBADPARM;
    }
    let eff_dom = if domain == INVALID_DOMAIN_ID {
        current_thread_domain()
    } else {
        domain
    };
    if !is_valid_effective_domain(eff_dom) {
        return AEE_EBADDOMAIN;
    }
    let dev_fd = match ensure_domain_open(eff_dom) {
        Ok(f) => f,
        Err(e) => return e,
    };
    // Kernel `fastrpc_req_mem_unmap_impl` matches `iter->raddr == req->vaddr` (the DSP
    // `vaddrout` returned by `FASTRPC_IOCTL_MEM_MAP`), NOT the HLOS userspace pointer `addr`.
    let tracked = STATE
        .lock()
        .take_mem_map_for_unmap(eff_dom, fd, addr as u64);
    let (dsp_vaddr, map_len, removed_entry) = match tracked {
        Ok(None) => return AEE_SUCCESS,
        Ok(Some(entry)) => {
            let len = if length != 0 {
                length as u64
            } else {
                entry.length
            };
            (entry.vaddrout, len, Some(entry))
        }
        Err(()) => (addr as u64, length as u64, None),
    };
    let mut req = FastrpcMemUnmap {
        version: 0,
        fd,
        vaddr: dsp_vaddr,
        length: map_len,
        reserved: [0; 6],
    };
    match unsafe { sys::ioctl_ptr(dev_fd, FASTRPC_IOCTL_MEM_UNMAP, &mut req) } {
        Ok(_) => AEE_SUCCESS,
        Err(e) => {
            if let Some(entry) = removed_entry {
                STATE.lock().restore_mem_map(entry);
            }
            aee_from_errno(e)
        }
    }
}

/// `remote_mem_map(domain, fd, flags, vaddrin, size, vaddrout)` — verified against `0x4f30c`.
pub fn remote_mem_map(
    domain: i32,
    fd: i32,
    flags: i32,
    vaddrin: u64,
    size: usize,
    vaddrout: &mut u64,
) -> i32 {
    if fd < 0 || flags != 0 || size == 0 {
        return AEE_EBADPARM;
    }
    let eff_dom = if domain == INVALID_DOMAIN_ID {
        current_thread_domain()
    } else {
        domain
    };
    if !is_valid_effective_domain(eff_dom) {
        return AEE_EBADDOMAIN;
    }
    remote_mmap64_domain(eff_dom, fd, FASTRPC_MAP_FD, vaddrin, size as i64, vaddrout)
}

/// `remote_mem_unmap(domain, vaddrout, size)` — verified against `0x4f898`.
pub fn remote_mem_unmap(domain: i32, vaddrout: u64, size: usize) -> i32 {
    if vaddrout == 0 || size == 0 {
        return AEE_EBADPARM;
    }
    let eff_dom = if domain == INVALID_DOMAIN_ID {
        current_thread_domain()
    } else {
        domain
    };
    if !is_valid_effective_domain(eff_dom) {
        return AEE_EBADDOMAIN;
    }
    remote_munmap64_domain(eff_dom, vaddrout, size as i64)
}

// ============================================================================
// Buffer, FD, and DMA-handle registration APIs
// ============================================================================

pub fn register_buf_attr2(buf: *mut c_void, size: usize, fd: i32, attr: i32) {
    if buf.is_null() {
        return;
    }
    let addr = buf as usize;
    let mut unmap_len: Option<usize> = None;
    {
        let mut st = STATE.lock();
        if fd < 0 {
            if let Some(pos) = st.reg_bufs.iter().position(|b| b.addr == addr) {
                let removed = st.reg_bufs.swap_remove(pos);
                if removed.is_prot_none {
                    unmap_len = Some(removed.size);
                }
            }
        } else if let Some(existing) = st.reg_bufs.iter_mut().find(|b| b.addr == addr) {
            existing.size = size;
            existing.fd = fd;
            existing.attr = attr as u32;
        } else {
            st.reg_bufs.push(RegBufEntry {
                addr,
                size,
                fd,
                attr: attr as u32,
                is_prot_none: false,
            });
        }
    }
    if let Some(len) = unmap_len {
        unsafe {
            let _ = sys::munmap(addr as *mut c_void, len);
        }
    }
}

pub fn register_fd2(fd: i32, size: usize) -> *mut c_void {
    if fd < 0 || size == 0 {
        return !0usize as *mut c_void; // `(void*)-1` matching Qualcomm `remote_register_fd`
    }
    let mapped = unsafe {
        sys::mmap(
            ptr::null_mut(),
            size,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if !is_valid_mmap(mapped) {
        return !0usize as *mut c_void;
    }
    let mut st = STATE.lock();
    st.reg_bufs.push(RegBufEntry {
        addr: mapped as usize,
        size,
        fd,
        attr: 0,
        is_prot_none: true,
    });
    mapped
}

pub fn register_dma_handle_attr(fd: i32, len: u32, attr: u32) -> i32 {
    if (attr | FASTRPC_ATTR_NOMAP) != FASTRPC_ATTR_NOMAP && attr != 0 && attr != FASTRPC_ATTR_COHERENT && attr != FASTRPC_ATTR_NON_COHERENT {
        return AEE_EBADPARM;
    }
    let mut st = STATE.lock();
    if fd < 0 {
        return AEE_EBADFD;
    }
    if len == 0 {
        if let Some(pos) = st.reg_dmas.iter().position(|d| d.fd == fd) {
            st.reg_dmas.swap_remove(pos);
        }
        return AEE_SUCCESS;
    }
    if let Some(existing) = st.reg_dmas.iter_mut().find(|d| d.fd == fd) {
        existing.len = len;
        existing.attr = attr;
    } else {
        st.reg_dmas.push(RegDmaEntry { fd, len, attr });
    }
    AEE_SUCCESS
}

/// Inspect registered buffer fd/attr (used by unit tests).
#[cfg(test)]
pub fn lookup_registered_buf(addr: usize, len: usize) -> (i32, u32) {
    STATE.lock().resolve_buf_fd_attr(addr, len)
}

// ============================================================================
// `remote_handle_control` / `remote_handle64_control` / `remote_session_control`
// ============================================================================

fn send_kernel_control_fd(dev_fd: c_int, mut ctrl: FastrpcInternalControl) -> i32 {
    let mut mm = FastrpcIoctlMultimodeInvoke {
        req: FASTRPC_INVOKE2_CONTROL,
        _pad0: 0,
        invparam: (&mut ctrl as *mut FastrpcInternalControl) as u64,
        size: core::mem::size_of::<FastrpcInternalControl>() as u64,
        reserved: [0; 8],
    };
    match unsafe { sys::ioctl_ptr(dev_fd, FASTRPC_IOCTL_MULTIMODE_INVOKE, &mut mm) } {
        Ok(_) => AEE_SUCCESS,
        Err(e) => aee_from_errno(e),
    }
}

/// Handle `remote_handle_control` and `remote_handle64_control` (reqs `1..=4`).
///
/// # Safety
/// When `datalen > 0`, `data` must be valid for reads/writes of `datalen` bytes.
pub unsafe fn handle_control(
    domain: i32,
    req: u32,
    data: *mut c_void,
    datalen: u32,
) -> i32 {
    if data.is_null() {
        return AEE_EBADPARM;
    }
    match req {
        DSPRPC_CONTROL_LATENCY => {
            if datalen as usize != core::mem::size_of::<RemoteRpcControlLatency>() {
                return AEE_EBADPARM;
            }
            if !is_valid_effective_domain(domain) {
                return AEE_EBADDOMAIN;
            }
            let p = ptr::read_unaligned(data as *const RemoteRpcControlLatency);
            // `enable == 1` -> PM QoS latency (`cp.req=1`); `enable == 2` -> adaptive/poll (`cp.req=7`).
            let kreq = if p.enable == 2 {
                KERNEL_CONTROL_POLL_MODE
            } else {
                KERNEL_CONTROL_LATENCY
            };
            let existing_fd = {
                let mut st = STATE.lock();
                let d = &mut st.domains[domain as usize];
                if d.fd >= 0 {
                    d.fd
                } else {
                    // Defer until the caller opens the domain with its chosen PD type
                    // (e.g., `attachsensorspd` / `attachguestos` / `createstaticpd`).
                    d.pending_latency = Some((kreq, p.enable, p.latency));
                    -1
                }
            };
            if existing_fd < 0 {
                return AEE_SUCCESS;
            }
            send_kernel_control_fd(
                existing_fd,
                FastrpcInternalControl {
                    req: kreq,
                    param0: p.enable,
                    param1: p.latency,
                },
            )
        }
        DSPRPC_GET_DSP_INFO => {
            if datalen as usize != core::mem::size_of::<RemoteDspCapability>() {
                return AEE_EBADPARM;
            }
            let mut cap = ptr::read_unaligned(data as *const RemoteDspCapability);
            let target_dom = cap.domain as i32;
            if !is_valid_effective_domain(target_dom) {
                return AEE_EBADDOMAIN;
            }
            let existing_fd = STATE.lock().domains[target_dom as usize].fd;
            if existing_fd >= 0 {
                let mut kcap = FastrpcIoctlCapability {
                    domain: cap.domain,
                    attribute_id: cap.attribute_id,
                    capability: 0,
                    reserved: [0; 4],
                };
                return match sys::ioctl_ptr(existing_fd, FASTRPC_IOCTL_GET_DSP_INFO, &mut kcap) {
                    Ok(_) => {
                        cap.capability = kcap.capability;
                        ptr::write_unaligned(data as *mut RemoteDspCapability, cap);
                        AEE_SUCCESS
                    }
                    Err(e) => aee_from_errno(e),
                };
            }
            // Query capability on a temporary device fd without prematurely spawning a UserPD.
            let temp_fd = match open_domain_dev_fd(target_dom) {
                Ok(f) => f,
                Err(e) => return e,
            };
            let mut kcap = FastrpcIoctlCapability {
                domain: cap.domain,
                attribute_id: cap.attribute_id,
                capability: 0,
                reserved: [0; 4],
            };
            let rc = match sys::ioctl_ptr(temp_fd, FASTRPC_IOCTL_GET_DSP_INFO, &mut kcap) {
                Ok(_) => {
                    cap.capability = kcap.capability;
                    ptr::write_unaligned(data as *mut RemoteDspCapability, cap);
                    AEE_SUCCESS
                }
                Err(e) => aee_from_errno(e),
            };
            let _ = sys::close(temp_fd);
            rc
        }
        DSPRPC_CONTROL_WAKELOCK => {
            if datalen as usize != core::mem::size_of::<RemoteRpcControlWakelock>() {
                return AEE_EBADPARM;
            }
            if !is_valid_effective_domain(domain) {
                return AEE_EBADDOMAIN;
            }
            let p = ptr::read_unaligned(data as *const RemoteRpcControlWakelock);
            // Critical verified mapping: userspace req=3 -> kernel `cp.req=4` (`KERNEL_CONTROL_WAKELOCK`).
            // Do NOT prematurely open a UserPD if called before `adsp_default_listener_start`
            // (e.g., `sscrpcd` / `adsprpcd` call `remote_handle_control(WAKELOCK)` before attaching
            // to `sensorspd` / `rootpd`).
            let existing_fd = {
                let mut st = STATE.lock();
                let d = &mut st.domains[domain as usize];
                if d.fd >= 0 {
                    d.fd
                } else {
                    d.pending_wakelock = Some(p.enable);
                    -1
                }
            };
            if existing_fd < 0 {
                return AEE_SUCCESS;
            }
            send_kernel_control_fd(
                existing_fd,
                FastrpcInternalControl {
                    req: KERNEL_CONTROL_WAKELOCK,
                    param0: p.enable,
                    param1: 0,
                },
            )
        }
        DSPRPC_GET_DOMAIN => {
            if datalen as usize != core::mem::size_of::<RemoteRpcGetDomain>() {
                return AEE_EBADPARM;
            }
            let out = RemoteRpcGetDomain { domain };
            ptr::write_unaligned(data as *mut RemoteRpcGetDomain, out);
            AEE_SUCCESS
        }
        _ => AEE_EUNSUPPORTEDAPI,
    }
}

/// Handle `remote_handle64_control(h64, req, data, datalen)`.
///
/// # Safety
/// When `datalen > 0`, `data` must be valid for reads/writes of `datalen` bytes.
pub unsafe fn handle64_control(
    h64: RemoteHandle64,
    req: u32,
    data: *mut c_void,
    datalen: u32,
) -> i32 {
    let dom = match STATE.lock().lookup_h64(h64) {
        Some((d, _, _)) => d,
        None => return AEE_EBADHANDLE,
    };
    handle_control(dom, req, data, datalen)
}

/// Handle `remote_session_control(req, data, datalen)` (jump table `1..=16`).
///
/// # Safety
/// When `datalen > 0`, `data` must be valid for reads/writes of `datalen` bytes.
pub unsafe fn session_control(req: u32, data: *mut c_void, datalen: u32) -> i32 {
    if data.is_null() {
        return AEE_EBADPARM;
    }
    match req {
        FASTRPC_THREAD_PARAMS => {
            if datalen as usize != core::mem::size_of::<RemoteRpcThreadParams>() {
                return AEE_EBADPARM;
            }
            let p = ptr::read_unaligned(data as *const RemoteRpcThreadParams);
            let mut st = STATE.lock();
            if p.domain == INVALID_DOMAIN_ID {
                for d in &mut st.domains {
                    d.thread_prio = p.prio;
                    d.stack_size = p.stack_size;
                }
                AEE_SUCCESS
            } else if is_valid_effective_domain(p.domain) {
                let d = &mut st.domains[p.domain as usize];
                d.thread_prio = p.prio;
                d.stack_size = p.stack_size;
                AEE_SUCCESS
            } else {
                AEE_EBADDOMAIN
            }
        }
        DSPRPC_CONTROL_UNSIGNED_MODULE => {
            if datalen as usize != core::mem::size_of::<RemoteRpcControlUnsignedModule>() {
                return AEE_EBADPARM;
            }
            let p = ptr::read_unaligned(data as *const RemoteRpcControlUnsignedModule);
            let enable = p.enable != 0;
            let mut st = STATE.lock();
            if p.domain == INVALID_DOMAIN_ID {
                for d in &mut st.domains {
                    d.unsigned_pd = enable;
                }
                AEE_SUCCESS
            } else if is_valid_effective_domain(p.domain) {
                st.domains[p.domain as usize].unsigned_pd = enable;
                AEE_SUCCESS
            } else {
                AEE_EBADDOMAIN
            }
        }
        FASTRPC_RELATIVE_THREAD_PRIORITY => {
            if datalen as usize != core::mem::size_of::<RemoteRpcRelativeThreadPriority>() {
                return AEE_EBADPARM;
            }
            let p = ptr::read_unaligned(data as *const RemoteRpcRelativeThreadPriority);
            let mut st = STATE.lock();
            if p.domain == INVALID_DOMAIN_ID {
                for d in &mut st.domains {
                    d.rel_thread_prio = p.relative_thread_priority;
                }
                AEE_SUCCESS
            } else if is_valid_effective_domain(p.domain) {
                st.domains[p.domain as usize].rel_thread_prio = p.relative_thread_priority;
                AEE_SUCCESS
            } else {
                AEE_EBADDOMAIN
            }
        }
        FASTRPC_REMOTE_PROCESS_KILL => {
            if datalen < 4 {
                return AEE_EBADPARM;
            }
            let dom = ptr::read_unaligned(data as *const i32);
            if !is_valid_effective_domain(dom) {
                return AEE_EBADDOMAIN;
            }
            let rc = invoke_domain_raw(
                dom,
                ADSP_CURRENT_PROCESS_HANDLE,
                remote_scalars_make(2, 0, 0),
                ptr::null_mut(),
            );
            close_domain_session(dom);
            rc
        }
        FASTRPC_SESSION_CLOSE => {
            if datalen < 4 {
                return AEE_EBADPARM;
            }
            let dom = ptr::read_unaligned(data as *const i32);
            if dom == INVALID_DOMAIN_ID {
                for d in 0..NUM_DOMAINS_EXTEND as i32 {
                    close_domain_session(d);
                }
                AEE_SUCCESS
            } else if is_valid_effective_domain(dom) {
                close_domain_session(dom);
                AEE_SUCCESS
            } else {
                AEE_EBADDOMAIN
            }
        }
        FASTRPC_CONTROL_PD_DUMP => {
            if datalen < 8 {
                return AEE_EBADPARM;
            }
            let dom = ptr::read_unaligned(data as *const i32);
            let enable = ptr::read_unaligned((data as *const i32).add(1)) != 0;
            let mut st = STATE.lock();
            if dom == INVALID_DOMAIN_ID {
                for d in &mut st.domains {
                    d.pd_dump = enable;
                }
                AEE_SUCCESS
            } else if is_valid_effective_domain(dom) {
                st.domains[dom as usize].pd_dump = enable;
                AEE_SUCCESS
            } else {
                AEE_EBADDOMAIN
            }
        }
        FASTRPC_REMOTE_PROCESS_EXCEPTION => {
            if datalen < 4 {
                return AEE_EBADPARM;
            }
            let dom = ptr::read_unaligned(data as *const i32);
            if !is_valid_effective_domain(dom) {
                return AEE_EBADDOMAIN;
            }
            let existing_fd = STATE.lock().domains[dom as usize].fd;
            if existing_fd < 0 {
                return AEE_SUCCESS;
            }
            send_kernel_control_fd(
                existing_fd,
                FastrpcInternalControl {
                    req: KERNEL_CONTROL_PD_RELEASE,
                    param0: 0,
                    param1: 0,
                },
            )
        }
        FASTRPC_REMOTE_PROCESS_TYPE => {
            if datalen < 8 {
                return AEE_EBADPARM;
            }
            let dom = ptr::read_unaligned(data as *const i32);
            if !is_valid_effective_domain(dom) {
                return AEE_EBADDOMAIN;
            }
            let ptype = {
                let st = STATE.lock();
                if st.domains[dom as usize].unsigned_pd {
                    1i32 // PROCESS_TYPE_UNSIGNED
                } else {
                    0i32 // PROCESS_TYPE_SIGNED
                }
            };
            ptr::write_unaligned((data as *mut i32).add(1), ptype);
            AEE_SUCCESS
        }
        FASTRPC_REGISTER_STATUS_NOTIFICATIONS => {
            if datalen < 24 {
                return AEE_EBADPARM;
            }
            AEE_SUCCESS
        }
        FASTRPC_PD_INITMEM_SIZE => {
            if datalen as usize != core::mem::size_of::<RemoteRpcPdInitmemSize>() {
                return AEE_EBADPARM;
            }
            let p = ptr::read_unaligned(data as *const RemoteRpcPdInitmemSize);
            if !is_valid_effective_domain(p.domain) {
                return AEE_EBADDOMAIN;
            }
            STATE.lock().domains[p.domain as usize].pd_initmem_size = p.size;
            AEE_SUCCESS
        }
        FASTRPC_RESERVE_NEW_SESSION => {
            if datalen < 40 {
                return AEE_EBADPARM;
            }
            // Input: domain_id @ 0; Output: session_id @ 4, effective_domain_id @ 8.
            let base_dom = ptr::read_unaligned(data as *const i32);
            if base_dom < 0 || base_dom >= NUM_DOMAINS as i32 {
                return AEE_EBADDOMAIN;
            }
            let mut st = STATE.lock();
            for s in 1..NUM_SESSIONS as i32 {
                let eff = base_dom + (s << 2);
                if (eff as usize) < NUM_DOMAINS_EXTEND && !st.domains[eff as usize].session_reserved
                {
                    st.domains[eff as usize].session_reserved = true;
                    ptr::write_unaligned((data as *mut i32).add(1), s);
                    ptr::write_unaligned((data as *mut i32).add(2), eff);
                    return AEE_SUCCESS;
                }
            }
            AEE_EOUTOFHANDLES
        }
        FASTRPC_GET_EFFECTIVE_DOMAIN_ID => {
            if datalen as usize != core::mem::size_of::<RemoteRpcEffectiveDomainId>() {
                return AEE_EBADPARM;
            }
            let mut p = ptr::read_unaligned(data as *const RemoteRpcEffectiveDomainId);
            if p.domain_id < 0
                || p.domain_id >= NUM_DOMAINS as i32
                || p.session_id < 0
                || p.session_id >= NUM_SESSIONS as i32
            {
                return AEE_EBADPARM;
            }
            p.effective_domain_id = p.domain_id + (p.session_id << 2);
            ptr::write_unaligned(data as *mut RemoteRpcEffectiveDomainId, p);
            AEE_SUCCESS
        }
        FASTRPC_GET_URI => {
            if datalen < 48 {
                return AEE_EBADPARM;
            }
            // Layout: domain_id(i32 @ 0), session_id(i32 @ 4), module_uri(*const c_char @ 8),
            // uri(*mut c_char @ 16), uri_len(u32 @ 24).
            let dom_id = ptr::read_unaligned(data as *const i32);
            let sess_id = ptr::read_unaligned((data as *const i32).add(1));
            let mod_ptr = ptr::read_unaligned((data as *const usize).add(1)) as *const c_char;
            let out_ptr = ptr::read_unaligned((data as *const usize).add(2)) as *mut u8;
            let out_len = ptr::read_unaligned((data as *const u32).add(6)) as usize;
            if out_ptr.is_null() || out_len == 0 {
                return AEE_EBADPARM;
            }
            let suffix = match domain_uri_suffix(dom_id) {
                Some(s) => s,
                None => return AEE_EBADDOMAIN,
            };
            let prefix = sys::cstr_slice(mod_ptr, 1024).unwrap_or(b"");
            let mut built = Vec::with_capacity(prefix.len() + suffix.len() + 16);
            built.extend_from_slice(prefix);
            built.extend_from_slice(suffix);
            if sess_id > 0 && sess_id < NUM_SESSIONS as i32 {
                built.extend_from_slice(b"&_session=");
                built.push(b'0' + (sess_id as u8));
            }
            built.push(0);
            if built.len() > out_len {
                return AEE_EBUFFERTOOSMALL;
            }
            let dst = core::slice::from_raw_parts_mut(out_ptr, built.len());
            fast_copy(dst, &built);
            AEE_SUCCESS
        }
        FASTRPC_SET_MAX_THREAD => {
            if datalen < 8 {
                return AEE_EBADPARM;
            }
            let dom = ptr::read_unaligned(data as *const i32);
            let max_th = ptr::read_unaligned((data as *const u32).add(1));
            if !is_valid_effective_domain(dom) {
                return AEE_EBADDOMAIN;
            }
            STATE.lock().domains[dom as usize].max_threads = max_th;
            AEE_SUCCESS
        }
        _ => AEE_EUNSUPPORTEDAPI,
    }
}

pub fn set_remote_mode(domain: i32, mode: u32) -> i32 {
    if !is_valid_effective_domain(domain) {
        return AEE_EBADDOMAIN;
    }
    if mode != REMOTE_MODE_PARALLEL && mode != REMOTE_MODE_SERIAL {
        return AEE_EINVALIDMODE;
    }
    STATE.lock().domains[domain as usize].remote_mode = mode;
    AEE_SUCCESS
}

// ============================================================================
// Async Invoke Tracking (`remote_handle*_invoke_async`, `fastrpc_async_*`)
// ============================================================================

/// Execute an async invoke (completes synchronously over the kernel transport,
/// records the tracked `jobid` for `fastrpc_async_get_status` / callback).
///
/// # Safety
/// `desc` must be non-null and writable; `pra` must match `sc`.
pub unsafe fn invoke_async_common(
    domain: i32,
    h32: RemoteHandle,
    desc: *mut FastrpcAsyncDescriptor,
    sc: u32,
    pra: *mut RemoteArg,
) -> i32 {
    if desc.is_null() {
        return AEE_EBADPARM;
    }
    let d = ptr::read_unaligned(desc);
    if d.async_type > FASTRPC_ASYNC_POLL {
        return AEE_EBADPARM;
    }
    let jobid = {
        let mut st = STATE.lock();
        let id = st.next_jobid;
        st.next_jobid = st.next_jobid.wrapping_add(1).max(1);
        id
    };
    let rc = invoke_domain_raw(domain, h32, sc, pra);
    let mut updated = d;
    updated.jobid = jobid;
    ptr::write_unaligned(desc, updated);

    match d.async_type {
        FASTRPC_ASYNC_CALLBACK => {
            if let Some(cb) = d.cb_fn {
                cb(jobid, d.cb_ctx, rc);
            }
            AEE_SUCCESS
        }
        FASTRPC_ASYNC_POLL => {
            STATE.lock().async_jobs.push(AsyncJobEntry {
                jobid,
                status: rc,
                completed: true,
            });
            AEE_SUCCESS
        }
        _ => rc,
    }
}

pub fn invoke_async64(
    h64: RemoteHandle64,
    desc: *mut FastrpcAsyncDescriptor,
    sc: u32,
    pra: *mut RemoteArg,
) -> i32 {
    let (dom, h32) = match STATE.lock().lookup_h64(h64) {
        Some((d, h, _)) => (d, h),
        None => return AEE_EBADHANDLE,
    };
    unsafe { invoke_async_common(dom, h32, desc, sc, pra) }
}

pub fn async_get_status(jobid: u64, _timeout_us: i32, result_out: *mut i32) -> i32 {
    if result_out.is_null() || jobid == 0 {
        return AEE_EBADPARM;
    }
    let mut st = STATE.lock();
    if let Some(pos) = st.async_jobs.iter().position(|j| j.jobid == jobid) {
        let job = st.async_jobs.swap_remove(pos);
        if job.completed {
            unsafe {
                ptr::write_unaligned(result_out, job.status);
            }
            AEE_SUCCESS
        } else {
            AEE_EITEMBUSY
        }
    } else {
        AEE_ENOSUCH
    }
}

pub fn release_async_job(jobid: u64) -> i32 {
    if jobid == 0 {
        return AEE_EBADPARM;
    }
    let mut st = STATE.lock();
    if let Some(pos) = st.async_jobs.iter().position(|j| j.jobid == jobid) {
        st.async_jobs.swap_remove(pos);
        AEE_SUCCESS
    } else {
        AEE_ENOSUCH
    }
}

/// Reset per-domain config state (test helper).
#[cfg(test)]
pub fn get_domain_config_snapshot(domain: i32) -> (bool, i32, i32, u32, u32) {
    let st = STATE.lock();
    let d = &st.domains[domain as usize];
    (
        d.unsigned_pd,
        d.thread_prio,
        d.stack_size,
        d.pd_initmem_size,
        d.remote_mode,
    )
}
