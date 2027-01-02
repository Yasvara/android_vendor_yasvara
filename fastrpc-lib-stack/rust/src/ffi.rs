// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Spec 0 C ABI entry points (`yasvara_fastrpc_*`) forwarded by `cpp/fastrpc_shim.c`
//! to export the exact 48 symbols of `libadsprpc.so` and `libcdsprpc.so`.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

use crate::error::*;
use crate::ioctl::*;
use crate::rpcmem;
use crate::scalars::{
    RemoteArg, RemoteBuf, RemoteDmaHandle, RemoteHandle, RemoteHandle64, INVALID_HANDLE32,
    INVALID_HANDLE64,
};
use crate::sys;
use crate::transport::{
    self, FastrpcAsyncDescriptor, RemoteDspCapability, RemoteRpcControlLatency,
    RemoteRpcControlUnsignedModule, RemoteRpcControlWakelock, RemoteRpcEffectiveDomainId,
    RemoteRpcGetDomain, RemoteRpcPdInitmemSize, RemoteRpcThreadParams,
};

/// `dspqueue` opaque handle (`uintptr_t` on LP64).
pub type DspQueueT = *mut c_void;

/// `struct dspqueue_buffer` (`24` bytes on LP64, matches Qualcomm `dspqueue.h`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct DspQueueBuffer {
    pub fd: i32,
    pub size: u32,
    pub offset: u32,
    pub flags: u32,
    pub ptr: *mut c_void,
}

const _: [(); 24] = [(); core::mem::size_of::<DspQueueBuffer>()];

/// Flat ABI size table for C/Rust parity verification.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct YasvaraFastrpcAbiSizes {
    pub remote_buf: u32,
    pub remote_dma_handle: u32,
    pub remote_arg: u32,
    pub fastrpc_invoke: u32,
    pub fastrpc_invoke_args: u32,
    pub fastrpc_enhanced_invoke: u32,
    pub fastrpc_init_create: u32,
    pub fastrpc_init_create_static: u32,
    pub fastrpc_req_mmap: u32,
    pub fastrpc_req_munmap: u32,
    pub fastrpc_mem_map: u32,
    pub fastrpc_mem_unmap: u32,
    pub fastrpc_multimode_invoke: u32,
    pub fastrpc_capability: u32,
    pub async_descriptor: u32,
    pub dspqueue_buffer: u32,
}

/// Return compile-time ABI struct sizes for C `_Static_assert` / runtime parity tests.
#[no_mangle]
pub extern "C" fn yasvara_fastrpc_abi_sizes() -> YasvaraFastrpcAbiSizes {
    YasvaraFastrpcAbiSizes {
        remote_buf: core::mem::size_of::<RemoteBuf>() as u32,
        remote_dma_handle: core::mem::size_of::<RemoteDmaHandle>() as u32,
        remote_arg: core::mem::size_of::<RemoteArg>() as u32,
        fastrpc_invoke: core::mem::size_of::<FastrpcInvoke>() as u32,
        fastrpc_invoke_args: core::mem::size_of::<FastrpcInvokeArgs>() as u32,
        fastrpc_enhanced_invoke: core::mem::size_of::<FastrpcEnhancedInvoke>() as u32,
        fastrpc_init_create: core::mem::size_of::<FastrpcInitCreate>() as u32,
        fastrpc_init_create_static: core::mem::size_of::<FastrpcInitCreateStatic>() as u32,
        fastrpc_req_mmap: core::mem::size_of::<FastrpcReqMmap>() as u32,
        fastrpc_req_munmap: core::mem::size_of::<FastrpcReqMunmap>() as u32,
        fastrpc_mem_map: core::mem::size_of::<FastrpcMemMap>() as u32,
        fastrpc_mem_unmap: core::mem::size_of::<FastrpcMemUnmap>() as u32,
        fastrpc_multimode_invoke: core::mem::size_of::<FastrpcIoctlMultimodeInvoke>() as u32,
        fastrpc_capability: core::mem::size_of::<FastrpcIoctlCapability>() as u32,
        async_descriptor: core::mem::size_of::<FastrpcAsyncDescriptor>() as u32,
        dspqueue_buffer: core::mem::size_of::<DspQueueBuffer>() as u32,
    }
}

/// Compile-time parity assert helper for control POD structs.
pub const fn control_struct_sizes() -> [usize; 8] {
    [
        core::mem::size_of::<RemoteRpcControlLatency>(),
        core::mem::size_of::<RemoteDspCapability>(),
        core::mem::size_of::<RemoteRpcControlWakelock>(),
        core::mem::size_of::<RemoteRpcGetDomain>(),
        core::mem::size_of::<RemoteRpcThreadParams>(),
        core::mem::size_of::<RemoteRpcControlUnsignedModule>(),
        core::mem::size_of::<RemoteRpcPdInitmemSize>(),
        core::mem::size_of::<RemoteRpcEffectiveDomainId>(),
    ]
}

/// Configure the default FastRPC domain (`0=ADSP` or `3=CDSP`) from C shim constructor.
#[no_mangle]
pub extern "C" fn yasvara_fastrpc_set_default_domain(domain: c_int) {
    transport::set_default_domain(domain);
}

// ============================================================================
// Handle lifecycle: `remote_handle_*` & `remote_handle64_*`
// ============================================================================

/// Open a 32-bit FastRPC handle on `default_domain` (or domain parsed from `name`).
///
/// # Safety
/// `name` must be a valid NUL-terminated C string; `ph` must be a non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_handle_open(
    default_domain: c_int,
    name: *const c_char,
    ph: *mut RemoteHandle,
) -> c_int {
    if name.is_null() || ph.is_null() {
        return AEE_EBADPARM;
    }
    // SAFETY: Caller guarantees `name` is NUL-terminated; bounded scan at 4096 bytes.
    let name_bytes = match sys::cstr_slice(name, 4096) {
        Some(s) if !s.is_empty() => s,
        _ => return AEE_EBADPARM,
    };
    match transport::remote_handle_open_domain(name_bytes, default_domain) {
        Ok(h) => {
            // SAFETY: `ph` is non-null and writable per caller contract.
            ptr::write_unaligned(ph, h);
            AEE_SUCCESS
        }
        Err(e) => {
            // SAFETY: `ph` is non-null and writable per caller contract.
            ptr::write_unaligned(ph, INVALID_HANDLE32);
            e
        }
    }
}

/// Open a 64-bit multi-domain FastRPC handle.
///
/// # Safety
/// `name` must be a valid NUL-terminated C string; `ph` must be a non-null writable pointer.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_handle64_open(
    default_domain: c_int,
    name: *const c_char,
    ph: *mut RemoteHandle64,
) -> c_int {
    if name.is_null() || ph.is_null() {
        return AEE_EBADPARM;
    }
    // SAFETY: Caller guarantees `name` is NUL-terminated; bounded scan at 4096 bytes.
    let name_bytes = match sys::cstr_slice(name, 4096) {
        Some(s) if !s.is_empty() => s,
        _ => return AEE_EBADPARM,
    };
    match transport::remote_handle64_open_domain(name_bytes, default_domain) {
        Ok(h) => {
            // SAFETY: `ph` is non-null and writable per caller contract.
            ptr::write_unaligned(ph, h);
            AEE_SUCCESS
        }
        Err(e) => {
            // SAFETY: `ph` is non-null and writable per caller contract.
            ptr::write_unaligned(ph, INVALID_HANDLE64);
            e
        }
    }
}

/// Invoke a 32-bit FastRPC handle.
///
/// # Safety
/// When `remote_scalars_length(sc) > 0`, `pra` must point to that many initialized `RemoteArg` items.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_handle_invoke(
    default_domain: c_int,
    h: RemoteHandle,
    sc: u32,
    pra: *mut RemoteArg,
) -> c_int {
    // SAFETY: `remote_handle_invoke` validates non-null `pra` when scalar length > 0.
    transport::remote_handle_invoke(default_domain, h, sc, pra)
}

/// Invoke a 64-bit multi-domain FastRPC handle.
///
/// # Safety
/// When `remote_scalars_length(sc) > 0`, `pra` must point to that many initialized `RemoteArg` items.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_handle64_invoke(
    h: RemoteHandle64,
    sc: u32,
    pra: *mut RemoteArg,
) -> c_int {
    // SAFETY: `remote_handle64_invoke` validates handle and `pra` pointer.
    transport::remote_handle64_invoke(h, sc, pra)
}

/// Close a 32-bit FastRPC handle.
///
/// # Safety
/// `h` should be a handle previously opened by `remote_handle_open`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_handle_close(
    default_domain: c_int,
    h: RemoteHandle,
) -> c_int {
    transport::remote_handle_close(default_domain, h)
}

/// Close a 64-bit FastRPC handle.
///
/// # Safety
/// `h` should be a handle previously opened by `remote_handle64_open`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_handle64_close(h: RemoteHandle64) -> c_int {
    transport::remote_handle64_close(h)
}

/// Perform a 32-bit handle control operation (`latency`, `dsp_info`, `wakelock`, `get_domain`).
///
/// # Safety
/// `data` must point to at least `datalen` readable/writable bytes.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_handle_control(
    default_domain: c_int,
    req: u32,
    data: *mut c_void,
    datalen: u32,
) -> c_int {
    // SAFETY: `handle_control` checks null `data` and exact `datalen` per `req`.
    transport::handle_control(default_domain, req, data, datalen)
}

/// Perform a 64-bit handle control operation.
///
/// # Safety
/// `data` must point to at least `datalen` readable/writable bytes.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_handle64_control(
    h: RemoteHandle64,
    req: u32,
    data: *mut c_void,
    datalen: u32,
) -> c_int {
    // SAFETY: `handle64_control` validates `h`, null `data`, and `datalen`.
    transport::handle64_control(h, req, data, datalen)
}

/// Configure FastRPC session parameters (`reqs 1..=16`).
///
/// # Safety
/// `data` must point to at least `datalen` readable/writable bytes.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_session_control(
    req: u32,
    data: *mut c_void,
    datalen: u32,
) -> c_int {
    // SAFETY: `session_control` checks null `data` and exact `datalen` per `req`.
    transport::session_control(req, data, datalen)
}

/// Set FastRPC transport mode (`REMOTE_MODE_PARALLEL` or `REMOTE_MODE_SERIAL`).
///
/// # Safety
/// Safe for all integer inputs; invalid domain/mode returns an AEE error code.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_set_mode(default_domain: c_int, mode: u32) -> c_int {
    transport::set_remote_mode(default_domain, mode)
}

// ============================================================================
// Memory mapping: `remote_mmap*`, `fastrpc_mmap`, `remote_mem_map`
// ============================================================================

/// Map a DMA-BUF fd into the remote DSP address space (`32-bit` addresses).
///
/// # Safety
/// `vaddrout` must be a non-null writable pointer to `u32`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_mmap(
    default_domain: c_int,
    fd: c_int,
    flags: u32,
    vaddrin: u32,
    size: c_int,
    vaddrout: *mut u32,
) -> c_int {
    if vaddrout.is_null() || size <= 0 {
        return AEE_EBADPARM;
    }
    let mut out64: u64 = 0;
    let rc = transport::remote_mmap64_domain(
        default_domain,
        fd,
        flags,
        vaddrin as u64,
        size as i64,
        &mut out64,
    );
    if rc == AEE_SUCCESS {
        // SAFETY: `vaddrout` verified non-null above.
        ptr::write_unaligned(vaddrout, out64 as u32);
    }
    rc
}

/// Unmap a `32-bit` remote DSP address range.
///
/// # Safety
/// Safe for all integer inputs; invalid sizes return `AEE_EBADSIZE`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_munmap(
    default_domain: c_int,
    vaddrout: u32,
    size: c_int,
) -> c_int {
    transport::remote_munmap64_domain(default_domain, vaddrout as u64, size as i64)
}

/// Map a DMA-BUF fd into the remote DSP address space (`64-bit` addresses).
///
/// # Safety
/// `vaddrout` must be a non-null writable pointer to `usize`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_mmap64(
    default_domain: c_int,
    fd: c_int,
    flags: u32,
    vaddrin: usize,
    size: i64,
    vaddrout: *mut usize,
) -> c_int {
    if vaddrout.is_null() || size <= 0 {
        return AEE_EBADPARM;
    }
    let mut out64: u64 = 0;
    let rc = transport::remote_mmap64_domain(
        default_domain,
        fd,
        flags,
        vaddrin as u64,
        size,
        &mut out64,
    );
    if rc == AEE_SUCCESS {
        // SAFETY: `vaddrout` verified non-null above.
        ptr::write_unaligned(vaddrout, out64 as usize);
    }
    rc
}

/// Unmap a `64-bit` remote DSP address range.
///
/// # Safety
/// Safe for all integer inputs; invalid sizes return `AEE_EBADSIZE`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_munmap64(
    default_domain: c_int,
    vaddrout: usize,
    size: i64,
) -> c_int {
    transport::remote_munmap64_domain(default_domain, vaddrout as u64, size)
}

/// Map a DMA-BUF fd on `domain` via `FASTRPC_IOCTL_MEM_MAP`.
///
/// # Safety
/// `addr` may be null for `FASTRPC_MAP_FD*`; otherwise must be a valid userspace pointer.
#[no_mangle]
pub unsafe extern "C" fn yasvara_fastrpc_mmap(
    domain: c_int,
    fd: c_int,
    addr: *mut c_void,
    offset: c_int,
    length: usize,
    flags: u32,
) -> c_int {
    transport::fastrpc_mmap(domain, fd, addr, offset, length, flags)
}

/// Unmap a DMA-BUF fd on `domain` via `FASTRPC_IOCTL_MEM_UNMAP`.
///
/// # Safety
/// `addr` must match the address previously passed to `fastrpc_mmap` (or null).
#[no_mangle]
pub unsafe extern "C" fn yasvara_fastrpc_munmap(
    domain: c_int,
    fd: c_int,
    addr: *mut c_void,
    length: usize,
) -> c_int {
    transport::fastrpc_munmap(domain, fd, addr, length)
}

/// Map memory on a specific domain (`remote_mem_map`).
///
/// # Safety
/// `vaddrout` must be a non-null writable pointer to `u64`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_mem_map(
    domain: c_int,
    fd: c_int,
    flags: c_int,
    vaddrin: u64,
    size: usize,
    vaddrout: *mut u64,
) -> c_int {
    if vaddrout.is_null() {
        return AEE_EBADPARM;
    }
    let mut out64: u64 = 0;
    let rc = transport::remote_mem_map(domain, fd, flags, vaddrin, size, &mut out64);
    if rc == AEE_SUCCESS {
        // SAFETY: `vaddrout` verified non-null above.
        ptr::write_unaligned(vaddrout, out64);
    }
    rc
}

/// Unmap memory on a specific domain (`remote_mem_unmap`).
///
/// # Safety
/// Safe for all integer inputs; zero address or size returns `AEE_EBADPARM`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_mem_unmap(
    domain: c_int,
    vaddrout: u64,
    size: usize,
) -> c_int {
    transport::remote_mem_unmap(domain, vaddrout, size)
}

// ============================================================================
// Buffer, FD, and DMA-handle registration
// ============================================================================

/// Register or deregister (`fd == -1`) a userspace buffer's backing DMA-BUF fd (`size_t`).
///
/// # Safety
/// `buf` must be a valid userspace buffer address (or null, which is ignored).
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_register_buf_attr2(
    buf: *mut c_void,
    size: usize,
    fd: c_int,
    attr: c_int,
) {
    transport::register_buf_attr2(buf, size, fd, attr);
}

/// Register a DMA-BUF fd without an existing userspace mapping (`PROT_NONE` reservation).
///
/// # Safety
/// Caller should release the returned pointer by passing it to `remote_register_buf(..., -1)`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_register_fd2(fd: c_int, size: usize) -> *mut c_void {
    transport::register_fd2(fd, size)
}

/// Register a DMA-BUF fd with attributes for `remote_dma_handle` arguments.
///
/// # Safety
/// Safe for all integer inputs; invalid fd or attr returns an AEE error code.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_register_dma_handle_attr(
    fd: c_int,
    len: u32,
    attr: u32,
) -> c_int {
    transport::register_dma_handle_attr(fd, len, attr)
}

// ============================================================================
// `rpcmem_*` DMA-BUF heap allocator
// ============================================================================

/// Initialize `rpcmem`.
#[no_mangle]
pub extern "C" fn yasvara_rpcmem_init() {
    rpcmem::rpcmem_init();
}

/// Deinitialize `rpcmem`.
#[no_mangle]
pub extern "C" fn yasvara_rpcmem_deinit() {
    rpcmem::rpcmem_deinit();
}

/// Allocate DMA-BUF memory (`int` size).
#[no_mangle]
pub extern "C" fn yasvara_rpcmem_alloc(heapid: c_int, flags: u32, size: c_int) -> *mut c_void {
    rpcmem::rpcmem_alloc(heapid, flags, size)
}

/// Allocate DMA-BUF memory (`size_t` size).
#[no_mangle]
pub extern "C" fn yasvara_rpcmem_alloc2(heapid: c_int, flags: u32, size: usize) -> *mut c_void {
    rpcmem::rpcmem_alloc2(heapid, flags, size)
}

/// Free DMA-BUF memory allocated via `rpcmem_alloc` / `rpcmem_alloc2`.
///
/// # Safety
/// `po` must be null or a pointer previously returned by `rpcmem_alloc*`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rpcmem_free(po: *mut c_void) {
    rpcmem::rpcmem_free(po);
}

/// Return the DMA-BUF fd for an `rpcmem` pointer, or `-1`.
///
/// # Safety
/// `po` may be any pointer or null; only address comparison is performed.
#[no_mangle]
pub unsafe extern "C" fn yasvara_rpcmem_to_fd(po: *mut c_void) -> c_int {
    rpcmem::rpcmem_to_fd(po)
}

// ============================================================================
// Async invoke APIs
// ============================================================================

/// Invoke a 32-bit FastRPC handle asynchronously.
///
/// # Safety
/// `desc` must be non-null and writable; `pra` must match `sc`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_handle_invoke_async(
    default_domain: c_int,
    h: RemoteHandle,
    desc: *mut FastrpcAsyncDescriptor,
    sc: u32,
    pra: *mut RemoteArg,
) -> c_int {
    if h == INVALID_HANDLE32 {
        return AEE_EBADHANDLE;
    }
    // SAFETY: `invoke_async_common` validates `desc` and `pra`.
    transport::invoke_async_common(default_domain, h, desc, sc, pra)
}

/// Invoke a 64-bit FastRPC handle asynchronously.
///
/// # Safety
/// `desc` must be non-null and writable; `pra` must match `sc`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_remote_handle64_invoke_async(
    h: RemoteHandle64,
    desc: *mut FastrpcAsyncDescriptor,
    sc: u32,
    pra: *mut RemoteArg,
) -> c_int {
    if h == INVALID_HANDLE64 {
        return AEE_EBADHANDLE;
    }
    transport::invoke_async64(h, desc, sc, pra)
}

/// Query status of an asynchronous FastRPC job (`FASTRPC_ASYNC_POLL`).
///
/// # Safety
/// `result` must be a non-null writable pointer to `c_int`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_fastrpc_async_get_status(
    jobid: u64,
    timeout_us: c_int,
    result: *mut c_int,
) -> c_int {
    transport::async_get_status(jobid, timeout_us, result)
}

/// Release a tracked asynchronous FastRPC job ID.
///
/// # Safety
/// Safe for all integer inputs.
#[no_mangle]
pub unsafe extern "C" fn yasvara_fastrpc_release_async_job(jobid: u64) -> c_int {
    transport::release_async_job(jobid)
}

// ============================================================================
// `dspqueue_*` APIs (validated ABI surface; shared-memory DSP ring pending)
// ============================================================================

/// Create a DSP shared-memory packet queue.
///
/// # Safety
/// `queue` must be non-null and writable.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn yasvara_dspqueue_create(
    domain: c_int,
    _flags: u32,
    _req_queue_size: u32,
    _resp_queue_size: u32,
    _packet_callback: *mut c_void,
    _error_callback: *mut c_void,
    _callback_context: *mut c_void,
    queue: *mut DspQueueT,
) -> c_int {
    if queue.is_null() {
        return AEE_EBADPARM;
    }
    // SAFETY: `queue` verified non-null above.
    ptr::write_unaligned(queue, ptr::null_mut());
    if !crate::scalars::is_valid_effective_domain(domain) {
        return AEE_EBADDOMAIN;
    }
    AEE_EUNSUPPORTEDAPI
}

/// Close a DSP queue handle.
///
/// # Safety
/// `queue` must be null or a valid `dspqueue_t`.
#[no_mangle]
pub unsafe extern "C" fn yasvara_dspqueue_close(queue: DspQueueT) -> c_int {
    if queue.is_null() {
        return AEE_EBADPARM;
    }
    AEE_EUNSUPPORTEDAPI
}

/// Export a DSP queue ID to pass into DSP skeletons.
///
/// # Safety
/// `queue` and `queue_id` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_dspqueue_export(
    queue: DspQueueT,
    queue_id: *mut u64,
) -> c_int {
    if queue.is_null() || queue_id.is_null() {
        return AEE_EBADPARM;
    }
    AEE_EUNSUPPORTEDAPI
}

/// Write a packet to a DSP queue (blocking up to `timeout_us`).
///
/// # Safety
/// `queue` must be valid; `buffers` and `message` must cover declared lengths.
#[no_mangle]
pub unsafe extern "C" fn yasvara_dspqueue_write(
    queue: DspQueueT,
    _flags: u32,
    num_buffers: u32,
    buffers: *const DspQueueBuffer,
    message_length: u32,
    message: *const u8,
    _timeout_us: u32,
) -> c_int {
    if queue.is_null()
        || (num_buffers > 0 && buffers.is_null())
        || (message_length > 0 && message.is_null())
    {
        return AEE_EBADPARM;
    }
    AEE_EUNSUPPORTEDAPI
}

/// Write a packet to a DSP queue (non-blocking).
///
/// # Safety
/// `queue` must be valid; `buffers` and `message` must cover declared lengths.
#[no_mangle]
pub unsafe extern "C" fn yasvara_dspqueue_write_noblock(
    queue: DspQueueT,
    flags: u32,
    num_buffers: u32,
    buffers: *const DspQueueBuffer,
    message_length: u32,
    message: *const u8,
) -> c_int {
    yasvara_dspqueue_write(queue, flags, num_buffers, buffers, message_length, message, 0)
}

/// Send an early-wakeup hint packet to a DSP queue (non-blocking).
///
/// # Safety
/// `queue` must be valid.
#[no_mangle]
pub unsafe extern "C" fn yasvara_dspqueue_write_early_wakeup_noblock(
    queue: DspQueueT,
    _wakeup_delay: u32,
    _packet_flags: u32,
) -> c_int {
    if queue.is_null() {
        return AEE_EBADPARM;
    }
    AEE_EUNSUPPORTEDAPI
}

/// Read a packet from a DSP queue (blocking up to `timeout_us`).
///
/// # Safety
/// Output pointers must be valid for their declared capacities.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn yasvara_dspqueue_read(
    queue: DspQueueT,
    flags: *mut u32,
    max_buffers: u32,
    num_buffers: *mut u32,
    buffers: *mut DspQueueBuffer,
    max_message_length: u32,
    message_length: *mut u32,
    message: *mut u8,
    _timeout_us: u32,
) -> c_int {
    if queue.is_null()
        || flags.is_null()
        || num_buffers.is_null()
        || message_length.is_null()
        || (max_buffers > 0 && buffers.is_null())
        || (max_message_length > 0 && message.is_null())
    {
        return AEE_EBADPARM;
    }
    AEE_EUNSUPPORTEDAPI
}

/// Read a packet from a DSP queue (non-blocking).
///
/// # Safety
/// Output pointers must be valid for their declared capacities.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn yasvara_dspqueue_read_noblock(
    queue: DspQueueT,
    flags: *mut u32,
    max_buffers: u32,
    num_buffers: *mut u32,
    buffers: *mut DspQueueBuffer,
    max_message_length: u32,
    message_length: *mut u32,
    message: *mut u8,
) -> c_int {
    yasvara_dspqueue_read(
        queue,
        flags,
        max_buffers,
        num_buffers,
        buffers,
        max_message_length,
        message_length,
        message,
        0,
    )
}

/// Peek at the next DSP queue packet header (blocking up to `timeout_us`).
///
/// # Safety
/// `flags`, `num_buffers`, and `message_length` must be non-null writable pointers.
#[no_mangle]
pub unsafe extern "C" fn yasvara_dspqueue_peek(
    queue: DspQueueT,
    flags: *mut u32,
    num_buffers: *mut u32,
    message_length: *mut u32,
    _timeout_us: u32,
) -> c_int {
    if queue.is_null() || flags.is_null() || num_buffers.is_null() || message_length.is_null() {
        return AEE_EBADPARM;
    }
    AEE_EUNSUPPORTEDAPI
}

/// Peek at the next DSP queue packet header (non-blocking).
///
/// # Safety
/// `flags`, `num_buffers`, and `message_length` must be non-null writable pointers.
#[no_mangle]
pub unsafe extern "C" fn yasvara_dspqueue_peek_noblock(
    queue: DspQueueT,
    flags: *mut u32,
    num_buffers: *mut u32,
    message_length: *mut u32,
) -> c_int {
    yasvara_dspqueue_peek(queue, flags, num_buffers, message_length, 0)
}

/// Query a DSP queue performance statistic.
///
/// # Safety
/// `queue` and `value` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn yasvara_dspqueue_get_stat(
    queue: DspQueueT,
    _stat: u32,
    value: *mut u64,
) -> c_int {
    if queue.is_null() || value.is_null() {
        return AEE_EBADPARM;
    }
    AEE_EUNSUPPORTEDAPI
}
