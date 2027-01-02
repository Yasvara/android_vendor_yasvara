// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! DMA-BUF heap allocator (`rpcmem_*`) with NEON-assisted pointer tag lookup
//! and `DMA_BUF_IOCTL_SYNC` cache maintenance.

use alloc::vec::Vec;
use core::ffi::{c_int, c_void};
use core::ptr;

use crate::error::*;
use crate::ioctl::{
    DmaBufSync, DmaHeapAllocationData, FastrpcAllocDmaBuf, DMA_BUF_IOCTL_SYNC, DMA_BUF_SYNC_END,
    DMA_BUF_SYNC_READ, DMA_BUF_SYNC_RW, DMA_BUF_SYNC_START, DMA_BUF_SYNC_WRITE,
    DMA_HEAP_IOCTL_ALLOC, FASTRPC_IOCTL_ALLOC_DMA_BUFF,
};
use crate::simd::find_tag16_neon;
use crate::sys::{
    self, is_valid_mmap, open_nul, Mutex, MAP_SHARED, O_CLOEXEC, O_NONBLOCK, O_RDONLY, O_RDWR,
    PROT_READ, PROT_WRITE,
};

/// Qualcomm `rpcmem.h` heap IDs and flags.
pub const RPCMEM_HEAP_ID_SECURE: i32 = 9;
pub const RPCMEM_HEAP_ID_CONTIG: i32 = 22;
pub const RPCMEM_HEAP_ID_SYSTEM: i32 = 25;
pub const RPCMEM_HEAP_ID_DEFAULT: i32 = RPCMEM_HEAP_ID_SYSTEM;

pub const RPCMEM_FLAG_UNCACHED: u32 = 0;
pub const RPCMEM_FLAG_CACHED: u32 = 1;
pub const RPCMEM_DEFAULT_FLAGS: u32 = RPCMEM_FLAG_CACHED;

/// Page alignment for DMA-BUF allocations (`4 KiB`).
const PAGE_SIZE: usize = 4096;

/// Empty tag sentinel for the 16-slot NEON fast-lookup cache.
const TAG_EMPTY: u8 = 0xFF;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RpcmemEntry {
    pub addr: usize,
    pub size: usize,
    pub mapped_len: usize,
    pub fd: i32,
    pub heap_id: i32,
    pub flags: u32,
    /// True when mapped via `mmap` (false for synthetic test entries).
    pub is_mmap: bool,
}

struct RpcmemTable {
    initialized: bool,
    entries: Vec<RpcmemEntry>,
    /// 16-entry hot-path tag ring accelerated by `simd::find_tag16_neon`.
    hot_tags: [u8; 16],
    hot_addrs: [usize; 16],
    hot_fds: [i32; 16],
    hot_cursor: usize,
}

impl RpcmemTable {
    const fn new() -> Self {
        Self {
            initialized: false,
            entries: Vec::new(),
            hot_tags: [TAG_EMPTY; 16],
            hot_addrs: [0; 16],
            hot_fds: [-1; 16],
            hot_cursor: 0,
        }
    }

    #[inline]
    fn addr_tag(addr: usize) -> u8 {
        let h = ((addr >> 12) ^ (addr >> 20) ^ (addr >> 28)) as u8;
        if h == TAG_EMPTY { 0xFE } else { h }
    }

    fn insert_hot(&mut self, addr: usize, fd: i32) {
        let slot = self.hot_cursor & 15;
        self.hot_tags[slot] = Self::addr_tag(addr);
        self.hot_addrs[slot] = addr;
        self.hot_fds[slot] = fd;
        self.hot_cursor = self.hot_cursor.wrapping_add(1);
    }

    fn remove_hot(&mut self, addr: usize) {
        let mut i = 0usize;
        while i < 16 {
            if self.hot_tags[i] != TAG_EMPTY && self.hot_addrs[i] == addr {
                self.hot_tags[i] = TAG_EMPTY;
                self.hot_addrs[i] = 0;
                self.hot_fds[i] = -1;
            }
            i += 1;
        }
    }

    #[inline]
    fn lookup_fd_fast(&self, addr: usize) -> Option<i32> {
        let tag = Self::addr_tag(addr);
        if let Some(first) = find_tag16_neon(&self.hot_tags, tag) {
            let mut i = first;
            while i < 16 {
                if self.hot_tags[i] == tag && self.hot_addrs[i] == addr {
                    return Some(self.hot_fds[i]);
                }
                i += 1;
            }
        }
        None
    }

    fn insert(&mut self, entry: RpcmemEntry) {
        self.insert_hot(entry.addr, entry.fd);
        self.entries.push(entry);
    }

    fn remove(&mut self, addr: usize) -> Option<RpcmemEntry> {
        self.remove_hot(addr);
        if let Some(pos) = self.entries.iter().position(|e| e.addr == addr) {
            Some(self.entries.swap_remove(pos))
        } else {
            None
        }
    }

    fn to_fd(&self, addr: usize) -> i32 {
        if addr == 0 {
            return -1;
        }
        if let Some(fd) = self.lookup_fd_fast(addr) {
            return fd;
        }
        for e in &self.entries {
            if e.addr == addr {
                return e.fd;
            }
        }
        -1
    }

    fn find_containing(&self, addr: usize, len: usize) -> Option<RpcmemEntry> {
        if addr == 0 {
            return None;
        }
        let end = addr.checked_add(len)?;
        for e in &self.entries {
            let e_end = e.addr.saturating_add(e.mapped_len);
            if addr >= e.addr && end <= e_end {
                return Some(*e);
            }
        }
        None
    }
}

static RPCMEM: Mutex<RpcmemTable> = Mutex::new(RpcmemTable::new());

/// Page-align an allocation size (returns `None` on overflow or zero).
#[inline]
pub const fn align_alloc_size(size: usize) -> Option<usize> {
    if size == 0 {
        return None;
    }
    match size.checked_add(PAGE_SIZE - 1) {
        Some(v) => Some(v & !(PAGE_SIZE - 1)),
        None => None,
    }
}

/// Ordered `/dev/dma_heap/*` candidate paths for a given Qualcomm `heapid`.
///
/// Verified against SM8735 Onyx `/dev/dma_heap/` inventory:
/// `qcom,system`, `system`, `qcom,qseecom`, `qcom,cma-secure-cdsp`,
/// `qcom,secure-non-pixel`.
pub const fn dma_heap_candidates(heap_id: i32) -> [&'static [u8]; 3] {
    match heap_id {
        RPCMEM_HEAP_ID_CONTIG => [
            b"/dev/dma_heap/qcom,cma-secure-cdsp\0",
            b"/dev/dma_heap/qcom,qseecom\0",
            b"/dev/dma_heap/qcom,system\0",
        ],
        RPCMEM_HEAP_ID_SECURE => [
            b"/dev/dma_heap/qcom,secure-non-pixel\0",
            b"/dev/dma_heap/qcom,cma-secure-cdsp\0",
            b"/dev/dma_heap/qcom,qseecom\0",
        ],
        _ => [
            b"/dev/dma_heap/system\0",
            b"/dev/dma_heap/qcom,system\0",
            b"/dev/dma_heap/qcom,qseecom\0",
        ],
    }
}

/// Allocate a DMA-BUF fd from `/dev/dma_heap/*`.
fn alloc_from_dma_heap(heap_id: i32, aligned_len: usize) -> Result<c_int, i32> {
    let candidates = dma_heap_candidates(heap_id);
    let mut last_err = ENOENT;
    for path in candidates {
        let heap_fd = match open_nul(path, O_RDONLY | O_CLOEXEC, 0) {
            Ok(fd) => fd,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let mut req = DmaHeapAllocationData {
            len: aligned_len as u64,
            fd: 0,
            fd_flags: (O_RDWR | O_CLOEXEC) as u32,
            heap_flags: 0,
        };
        let res = unsafe { sys::ioctl_ptr(heap_fd, DMA_HEAP_IOCTL_ALLOC, &mut req) };
        unsafe {
            let _ = sys::close(heap_fd);
        }
        match res {
            Ok(_) => return Ok(req.fd as c_int),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Fallback DMA-BUF allocation via `FASTRPC_IOCTL_ALLOC_DMA_BUFF` on an available
/// `/dev/fastrpc-*` node when `/dev/dma_heap/*` is restricted by SELinux.
fn alloc_from_fastrpc_driver(aligned_len: usize) -> Result<c_int, i32> {
    const NODES: [&[u8]; 3] = [
        b"/dev/fastrpc-cdsp\0",
        b"/dev/fastrpc-adsp-secure\0",
        b"/dev/fastrpc-cdsp-secure\0",
    ];
    let mut last_err = ENODEV;
    for path in NODES {
        let dev_fd = match open_nul(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0) {
            Ok(fd) => fd,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let mut req = FastrpcAllocDmaBuf {
            fd: -1,
            flags: 0,
            size: aligned_len as u64,
        };
        let res = unsafe { sys::ioctl_ptr(dev_fd, FASTRPC_IOCTL_ALLOC_DMA_BUFF, &mut req) };
        unsafe {
            let _ = sys::close(dev_fd);
        }
        match res {
            Ok(_) if req.fd >= 0 => return Ok(req.fd),
            Ok(_) => last_err = ENOMEM,
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Perform `DMA_BUF_IOCTL_SYNC` cache maintenance on a DMA-BUF fd.
pub fn dma_buf_sync(fd: c_int, is_start: bool, read: bool, write: bool) -> i32 {
    if fd < 0 {
        return AEE_EBADFD;
    }
    let mut flags = if is_start {
        DMA_BUF_SYNC_START
    } else {
        DMA_BUF_SYNC_END
    };
    if read && write {
        flags |= DMA_BUF_SYNC_RW;
    } else if read {
        flags |= DMA_BUF_SYNC_READ;
    } else if write {
        flags |= DMA_BUF_SYNC_WRITE;
    } else {
        return AEE_EBADPARM;
    }
    let mut sync = DmaBufSync { flags };
    match unsafe { sys::ioctl_ptr(fd, DMA_BUF_IOCTL_SYNC, &mut sync) } {
        Ok(_) => AEE_SUCCESS,
        Err(e) => aee_from_errno(e),
    }
}

/// Initialize the rpcmem allocator (idempotent).
pub fn rpcmem_init() {
    let mut tbl = RPCMEM.lock();
    tbl.initialized = true;
}

/// Deinitialize the rpcmem allocator (leaves live user allocations intact,
/// matching Qualcomm `rpcmem_android.c` reference-count behavior).
pub fn rpcmem_deinit() {
    let mut tbl = RPCMEM.lock();
    tbl.initialized = false;
}

/// Allocate a DMA-BUF backed RPC memory buffer (`size_t` variant `rpcmem_alloc2`).
pub fn rpcmem_alloc2(heap_id: i32, flags: u32, size: usize) -> *mut c_void {
    let aligned_len = match align_alloc_size(size) {
        Some(n) => n,
        None => return ptr::null_mut(),
    };

    let fd = match alloc_from_dma_heap(heap_id, aligned_len)
        .or_else(|_| alloc_from_fastrpc_driver(aligned_len))
    {
        Ok(fd) => fd,
        Err(_) => return ptr::null_mut(),
    };

    let mapped = unsafe {
        sys::mmap(
            ptr::null_mut(),
            aligned_len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            fd,
            0,
        )
    };
    if !is_valid_mmap(mapped) {
        unsafe {
            let _ = sys::close(fd);
        }
        return ptr::null_mut();
    }

    let entry = RpcmemEntry {
        addr: mapped as usize,
        size,
        mapped_len: aligned_len,
        fd,
        heap_id,
        flags,
        is_mmap: true,
    };
    let mut tbl = RPCMEM.lock();
    tbl.initialized = true;
    tbl.insert(entry);
    mapped
}

/// Allocate a DMA-BUF backed RPC memory buffer (`int size` variant `rpcmem_alloc`).
#[inline]
pub fn rpcmem_alloc(heap_id: i32, flags: u32, size: i32) -> *mut c_void {
    if size <= 0 {
        return ptr::null_mut();
    }
    rpcmem_alloc2(heap_id, flags, size as usize)
}

/// Free a previously allocated `rpcmem` buffer.
pub fn rpcmem_free(po: *mut c_void) {
    if po.is_null() {
        return;
    }
    let entry = {
        let mut tbl = RPCMEM.lock();
        tbl.remove(po as usize)
    };
    if let Some(e) = entry {
        if e.is_mmap {
            unsafe {
                let _ = sys::munmap(e.addr as *mut c_void, e.mapped_len);
                if e.fd >= 0 {
                    let _ = sys::close(e.fd);
                }
            }
        }
    }
}

/// Return the DMA-BUF file descriptor for an `rpcmem` pointer, or `-1` if unknown.
pub fn rpcmem_to_fd(po: *mut c_void) -> i32 {
    if po.is_null() {
        return -1;
    }
    let tbl = RPCMEM.lock();
    tbl.to_fd(po as usize)
}

/// Look up an `rpcmem` allocation covering `[addr, addr + len)` for zero-copy
/// `remote_handle_invoke` fd resolution.
pub fn rpcmem_find_containing(addr: usize, len: usize) -> Option<RpcmemEntry> {
    if addr == 0 {
        return None;
    }
    let tbl = RPCMEM.lock();
    tbl.find_containing(addr, len)
}

/// Number of currently tracked allocations (useful for diagnostics & tests).
pub fn rpcmem_active_count() -> usize {
    RPCMEM.lock().entries.len()
}

/// Register a synthetic (non-mmapped) entry for host unit testing.
#[cfg(test)]
pub fn rpcmem_register_test_entry(addr: usize, size: usize, fd: i32, flags: u32) {
    let mut tbl = RPCMEM.lock();
    tbl.insert(RpcmemEntry {
        addr,
        size,
        mapped_len: align_alloc_size(size).unwrap_or(PAGE_SIZE),
        fd,
        heap_id: RPCMEM_HEAP_ID_SYSTEM,
        flags,
        is_mmap: false,
    });
}
