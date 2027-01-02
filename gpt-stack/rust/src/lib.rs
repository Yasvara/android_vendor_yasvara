// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Clean-room `#![no_std]` + `alloc` Rust drop-in replacement for Qualcomm's
//! proprietary `/vendor/lib64/libgpt.so` (QTEE GPT listener library).

#![cfg_attr(all(not(test), feature = "standalone"), no_std)]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

pub mod gpt;
pub mod scsi;
pub mod smci;
pub mod sys;

#[cfg(test)]
mod tests;

use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_char;
use core::sync::atomic::{AtomicU8, Ordering};

use crate::gpt::{
    detect_boot_device, parse_gpt_entries, parse_gpt_header, DiskEntry, GptPartitionInfo, GptState,
    BOOT_DEV_EMMC, BOOT_DEV_UFS, BOOT_DEV_UNKNOWN, GPT_ENTRY_SIZE, GPT_HEADER_SIZE, MAX_DISKS,
    SECTOR_SIZE_UFS,
};
use crate::scsi::{bsg_read_by_name, bsg_read_path, bsg_write_by_name, bsg_write_path, find_bsg_dev};
use crate::smci::{dispatch_smci, GptBackend};
use crate::sys::{
    closedir, cstr_bytes, format_path, log_msg, opendir, pread_exact, pwrite_exact, read,
    readdir, readlink, OwnedFd, ANDROID_LOG_DEBUG, ANDROID_LOG_ERROR, EACCES, EINVAL, ENODEV,
    EPERM, O_CLOEXEC, O_RDONLY, O_RDWR, O_SYNC,
};

#[cfg(all(not(test), feature = "standalone"))]
mod bionic_runtime {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ffi::{c_char, c_int, c_void};
    use core::panic::PanicInfo;
    use core::ptr;

    const ANDROID_LOG_FATAL: c_int = 7;
    const BIONIC_MALLOC_ALIGN: usize = 16;

    extern "C" {
        fn malloc(size: usize) -> *mut c_void;
        fn free(ptr: *mut c_void);
        fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
        fn posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> c_int;
        fn abort() -> !;
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    pub struct BionicAllocator;

    unsafe impl GlobalAlloc for BionicAllocator {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let size = layout.size().max(1);
            if layout.align() <= BIONIC_MALLOC_ALIGN {
                malloc(size) as *mut u8
            } else {
                let mut ptr_out: *mut c_void = ptr::null_mut();
                let align = layout.align().max(core::mem::size_of::<*mut c_void>());
                if posix_memalign(&mut ptr_out, align, size) == 0 {
                    ptr_out as *mut u8
                } else {
                    ptr::null_mut()
                }
            }
        }

        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            free(ptr as *mut c_void);
        }

        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            if layout.align() <= BIONIC_MALLOC_ALIGN {
                realloc(ptr as *mut c_void, new_size.max(1)) as *mut u8
            } else {
                let new_layout = match Layout::from_size_align(new_size, layout.align()) {
                    Ok(l) => l,
                    Err(_) => return ptr::null_mut(),
                };
                let new_ptr = self.alloc(new_layout);
                if !new_ptr.is_null() {
                    ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
                    self.dealloc(ptr, layout);
                }
                new_ptr
            }
        }
    }

    #[global_allocator]
    static ALLOCATOR: BionicAllocator = BionicAllocator;

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        unsafe {
            __android_log_write(
                ANDROID_LOG_FATAL,
                b"DrmLibGPT\0".as_ptr() as *const c_char,
                b"libgpt_yasvara: fatal panic\0".as_ptr() as *const c_char,
            );
            abort();
        }
    }
}

const INIT_UNINIT: u8 = 0;
const INIT_IN_PROGRESS: u8 = 1;
const INIT_READY: u8 = 2;

struct GlobalGptCell {
    state: AtomicU8,
    inner: UnsafeCell<Option<GptState>>,
}

unsafe impl Sync for GlobalGptCell {}

static GLOBAL_GPT: GlobalGptCell = GlobalGptCell {
    state: AtomicU8::new(INIT_UNINIT),
    inner: UnsafeCell::new(None),
};

/// Returns a lock-free immutable reference to the initialized `GptState` (1 `ldarb` on hot path).
#[inline]
fn get_state() -> Option<&'static GptState> {
    if GLOBAL_GPT.state.load(Ordering::Acquire) == INIT_READY {
        unsafe { (*GLOBAL_GPT.inner.get()).as_ref() }
    } else {
        None
    }
}

/// Ensures one-time thread-safe initialization of `GLOBAL_GPT`.
fn ensure_initialized() -> Result<&'static GptState, i32> {
    if let Some(st) = get_state() {
        return Ok(st);
    }

    loop {
        match GLOBAL_GPT.state.compare_exchange(
            INIT_UNINIT,
            INIT_IN_PROGRESS,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                match discover_disks() {
                    Ok(st) => {
                        unsafe {
                            *GLOBAL_GPT.inner.get() = Some(st);
                        }
                        GLOBAL_GPT.state.store(INIT_READY, Ordering::Release);
                        return Ok(unsafe { (*GLOBAL_GPT.inner.get()).as_ref().unwrap_unchecked() });
                    }
                    Err(e) => {
                        GLOBAL_GPT.state.store(INIT_UNINIT, Ordering::Release);
                        return Err(e);
                    }
                }
            }
            Err(INIT_READY) => {
                return Ok(unsafe { (*GLOBAL_GPT.inner.get()).as_ref().unwrap_unchecked() });
            }
            Err(_) => core::hint::spin_loop(),
        }
    }
}

fn read_block_device(dev_path_nul: &[u8], lba: u64, sector_size: u32, buf: &mut [u8]) -> Result<(), i32> {
    let offset = lba.checked_mul(sector_size as u64).ok_or(EINVAL)?;
    let fd = OwnedFd::open(dev_path_nul, O_RDONLY | O_CLOEXEC)?;
    pread_exact(fd.raw(), buf, offset)
}

fn write_block_device(dev_path_nul: &[u8], lba: u64, sector_size: u32, buf: &[u8]) -> Result<(), i32> {
    let offset = lba.checked_mul(sector_size as u64).ok_or(EINVAL)?;
    let fd = OwnedFd::open(dev_path_nul, O_RDWR | O_SYNC | O_CLOEXEC)?;
    pwrite_exact(fd.raw(), buf, offset)
}

fn read_lba_disk(state: &GptState, disk: &DiskEntry, lba: u64, buf: &mut [u8]) -> i32 {
    if state.dev_type == BOOT_DEV_UFS {
        if let (Some(bsg_path), Ok(lba_u32)) = (disk.cached_bsg_path(), u32::try_from(lba)) {
            let rc = bsg_read_path(bsg_path, lba_u32, buf, state.sector_size as usize);
            if rc == 0 {
                return 0;
            }
            if rc == -EPERM || rc == -EACCES || rc == -ENODEV {
                disk.disable_bsg();
            }
        }
    }

    let mut path_buf = [0u8; 64];
    let Some(dev_path) = format_path(&mut path_buf, b"/dev/block/", disk.name_bytes(), b"") else {
        return -EINVAL;
    };
    match read_block_device(dev_path, lba, state.sector_size, buf) {
        Ok(()) => 0,
        Err(e) => -e,
    }
}

fn write_lba_disk(state: &GptState, disk: &DiskEntry, lba: u64, buf: &[u8]) -> i32 {
    if state.dev_type == BOOT_DEV_UFS {
        if let (Some(bsg_path), Ok(lba_u32)) = (disk.cached_bsg_path(), u32::try_from(lba)) {
            let rc = bsg_write_path(bsg_path, lba_u32, buf, state.sector_size as usize);
            if rc == 0 {
                return 0;
            }
            if rc == -EPERM || rc == -EACCES || rc == -ENODEV {
                disk.disable_bsg();
            }
        }
    }

    let mut path_buf = [0u8; 64];
    let Some(dev_path) = format_path(&mut path_buf, b"/dev/block/", disk.name_bytes(), b"") else {
        return -EINVAL;
    };
    match write_block_device(dev_path, lba, state.sector_size, buf) {
        Ok(()) => 0,
        Err(e) => -e,
    }
}

/// Discovers UFS/eMMC boot LUNs under `/sys/block` and parses their GPT tables.
fn discover_disks() -> Result<GptState, i32> {
    let mut link_buf = [0u8; 256];
    let n = unsafe {
        readlink(
            b"/dev/block/bootdevice\0".as_ptr() as *const c_char,
            link_buf.as_mut_ptr() as *mut c_char,
            link_buf.len() - 1,
        )
    };
    if n <= 0 {
        log_msg(ANDROID_LOG_ERROR, b"Failed to readlink /dev/block/bootdevice\0");
        return Err(-1);
    }

    let (dev_type, sector_size) = detect_boot_device(&link_buf[..n as usize]);
    if dev_type == BOOT_DEV_UNKNOWN {
        return Ok(GptState {
            dev_type,
            sector_size: 0,
            disks: Vec::new(),
        });
    }

    let dir = unsafe { opendir(b"/sys/block\0".as_ptr() as *const c_char) };
    if dir.is_null() {
        log_msg(ANDROID_LOG_ERROR, b"Failed to open /sys/block\0");
        return Err(-1);
    }

    let mut disks = Vec::with_capacity(8);
    let mut hdr_buf = [0u8; GPT_HEADER_SIZE];

    loop {
        if disks.len() >= MAX_DISKS {
            break;
        }
        let ent = unsafe { readdir(dir) };
        if ent.is_null() {
            break;
        }
        let d_name = unsafe { &(*ent).d_name };
        let mut name_len = 0;
        while name_len < d_name.len() && d_name[name_len] != 0 {
            name_len += 1;
        }
        let name = &d_name[..name_len];

        let matches = match dev_type {
            BOOT_DEV_UFS => name.starts_with(b"sd"),
            BOOT_DEV_EMMC => name.starts_with(b"mmcblk") && !is_sd_card(name),
            _ => false,
        };
        if !matches {
            continue;
        }

        let mut bsg_buf = [0u8; 32];
        let bsg_path = if dev_type == BOOT_DEV_UFS {
            find_bsg_dev(name, &mut bsg_buf)
        } else {
            None
        };

        // Read LBA 1 (GPT Header, 512 bytes) via BSG (if UFS) with block device fallback.
        let mut bsg_ok = false;
        let mut read_err = 0i32;
        if let Some(bsg) = bsg_path {
            let rc = bsg_read_path(bsg, 1, &mut hdr_buf, sector_size as usize);
            if rc == 0 {
                bsg_ok = true;
            } else {
                read_err = -rc;
            }
        }
        if !bsg_ok {
            let mut dev_path_buf = [0u8; 64];
            if let Some(dev_path) = format_path(&mut dev_path_buf, b"/dev/block/", name, b"") {
                match read_block_device(dev_path, 1, sector_size, &mut hdr_buf) {
                    Ok(()) => read_err = 0,
                    Err(e) => read_err = e,
                }
            } else {
                continue;
            }
        }

        if read_err == EPERM || read_err == EACCES {
            // Skip inaccessible LUNs silently (matches stock `libgpt.so` behavior).
            continue;
        }
        if read_err != 0 {
            unsafe { closedir(dir) };
            return Err(-1);
        }

        let Some((entries_lba, num_entries)) = parse_gpt_header(&hdr_buf) else {
            continue;
        };
        if num_entries == 0 {
            continue;
        }

        let entries_bytes = num_entries * GPT_ENTRY_SIZE;
        let mut raw_entries = vec![0u8; entries_bytes];
        let mut ent_ok = false;
        if bsg_ok {
            if let (Some(bsg), Ok(lba_u32)) = (bsg_path, u32::try_from(entries_lba)) {
                if bsg_read_path(bsg, lba_u32, &mut raw_entries, sector_size as usize) == 0 {
                    ent_ok = true;
                }
            }
        }
        if !ent_ok {
            let mut dev_path_buf = [0u8; 64];
            if let Some(dev_path) = format_path(&mut dev_path_buf, b"/dev/block/", name, b"") {
                if read_block_device(dev_path, entries_lba, sector_size, &mut raw_entries).is_err() {
                    continue;
                }
            } else {
                continue;
            }
        }

        let slots = parse_gpt_entries(&raw_entries, num_entries);
        disks.push(DiskEntry::new(name, if bsg_ok { bsg_path } else { None }, slots));
    }

    unsafe { closedir(dir) };
    log_msg(ANDROID_LOG_DEBUG, b"GPT discovery complete\0");

    Ok(GptState {
        dev_type,
        sector_size,
        disks,
    })
}

/// Checks `/sys/block/<name>/device/type` to exclude removable SD cards on eMMC platforms.
fn is_sd_card(name: &[u8]) -> bool {
    let mut path_buf = [0u8; 96];
    let Some(path) = format_path(&mut path_buf, b"/sys/block/", name, b"/device/type") else {
        return false;
    };
    let Ok(fd) = OwnedFd::open(path, O_RDONLY | O_CLOEXEC) else {
        return false;
    };
    let mut buf = [0u8; 4];
    let n = unsafe { read(fd.raw(), buf.as_mut_ptr() as *mut core::ffi::c_void, 2) };
    n >= 2 && buf[0] == b'S' && buf[1] == b'D'
}

struct LiveBackend;

impl GptBackend for LiveBackend {
    fn init_partition(&self, info: &mut GptPartitionInfo) -> i32 {
        unsafe { yasvara_gpt_init(info as *mut GptPartitionInfo) }
    }

    fn read(&self, ctx_id: u32, start_lba: u32, num_sectors: u32, out: &mut [u8]) -> (i32, u32) {
        let state = match get_state() {
            Some(s) => s,
            None => return (-EINVAL, 0),
        };
        let Some(bytes) = num_sectors.checked_mul(state.sector_size) else {
            return (-EINVAL, 0);
        };
        if (bytes as usize) > out.len() {
            return (-EINVAL, 0);
        }
        let mut out_bytes = 0u32;
        let rc = unsafe {
            yasvara_gpt_read(
                ctx_id,
                start_lba,
                num_sectors,
                out.as_mut_ptr(),
                &mut out_bytes as *mut u32,
            )
        };
        (rc, out_bytes)
    }

    fn write(&self, ctx_id: u32, start_lba: u32, num_sectors: u32, data: &[u8]) -> (i32, u32) {
        let state = match get_state() {
            Some(s) => s,
            None => return (-EINVAL, 0),
        };
        let Some(bytes) = num_sectors.checked_mul(state.sector_size) else {
            return (-EINVAL, 0);
        };
        if (bytes as usize) > data.len() {
            return (-EINVAL, 0);
        }
        let mut out_bytes = 0u32;
        let rc = unsafe {
            yasvara_gpt_write(
                ctx_id,
                start_lba,
                num_sectors,
                data.as_ptr(),
                &mut out_bytes as *mut u32,
            )
        };
        (rc, out_bytes)
    }
}

// ============================================================================
// Exported C ABI (exact 8 symbols bridged via `gpt_abi_check.c`)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn yasvara_gpt_init(info: *mut GptPartitionInfo) -> i32 {
    let state = match ensure_initialized() {
        Ok(s) => s,
        Err(e) => return e,
    };

    if info.is_null() {
        return 0;
    }

    let info_ref = &mut *info;
    info_ref.sector_size = state.sector_size;
    info_ref.ctx_id = -1;

    match state.find_partition(&info_ref.target_guid) {
        Ok((ctx_id, num_sectors)) => {
            info_ref.ctx_id = ctx_id;
            info_ref.num_sectors = num_sectors;
            0
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_gpt_init_service() -> i32 {
    yasvara_gpt_init(core::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_parti_access_sanity_check(
    ctx_id: u32,
    start_lba: u32,
    num_sectors: u32,
) -> i32 {
    match get_state() {
        Some(state) => state.sanity_check(ctx_id, start_lba, num_sectors),
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_gpt_read(
    ctx_id: u32,
    start_lba: u32,
    num_sectors: u32,
    buf: *mut u8,
    out_bytes: *mut u32,
) -> i32 {
    if !out_bytes.is_null() {
        *out_bytes = 0;
    }
    if buf.is_null() {
        return -EINVAL;
    }
    let state = match get_state() {
        Some(s) => s,
        None => return -EINVAL,
    };
    let Some(bytes) = num_sectors.checked_mul(state.sector_size) else {
        return -EINVAL;
    };
    if state.sanity_check(ctx_id, start_lba, num_sectors) != 0 {
        return -EINVAL;
    }
    let Some((disk, slot)) = state.resolve_slot(ctx_id) else {
        return -EINVAL;
    };
    let Some(abs_lba) = slot.first_lba.checked_add(start_lba as u64) else {
        return -EINVAL;
    };

    let slice = core::slice::from_raw_parts_mut(buf, bytes as usize);
    let rc = read_lba_disk(state, disk, abs_lba, slice);
    if rc == 0 && !out_bytes.is_null() {
        *out_bytes = bytes;
    }
    rc
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_gpt_write(
    ctx_id: u32,
    start_lba: u32,
    num_sectors: u32,
    buf: *const u8,
    out_bytes: *mut u32,
) -> i32 {
    if !out_bytes.is_null() {
        *out_bytes = 0;
    }
    if buf.is_null() {
        return -EINVAL;
    }
    let state = match get_state() {
        Some(s) => s,
        None => return -EINVAL,
    };
    let Some(bytes) = num_sectors.checked_mul(state.sector_size) else {
        return -EINVAL;
    };
    if state.sanity_check(ctx_id, start_lba, num_sectors) != 0 {
        return -EINVAL;
    }
    let Some((disk, slot)) = state.resolve_slot(ctx_id) else {
        return -EINVAL;
    };
    let Some(abs_lba) = slot.first_lba.checked_add(start_lba as u64) else {
        return -EINVAL;
    };

    let slice = core::slice::from_raw_parts(buf, bytes as usize);
    write_lba_disk(state, disk, abs_lba, slice)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_smci_dispatch(buf: *mut u8, len: usize) -> i32 {
    if buf.is_null() || len < 4 {
        return -1;
    }
    let slice = core::slice::from_raw_parts_mut(buf, len);
    dispatch_smci(&LiveBackend, slice)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ufs_bsg_read(
    bdev_name: *const c_char,
    lba: u32,
    len: usize,
    buf: *mut u8,
) -> i32 {
    if buf.is_null() || len == 0 {
        return -EINVAL;
    }
    let Some(name) = cstr_bytes(bdev_name, 64) else {
        return -EINVAL;
    };
    let sector_size = get_state()
        .map(|s| s.sector_size as usize)
        .filter(|&sz| sz > 0)
        .unwrap_or(SECTOR_SIZE_UFS as usize);
    let slice = core::slice::from_raw_parts_mut(buf, len);
    bsg_read_by_name(name, lba, slice, sector_size)
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_ufs_bsg_write(
    bdev_name: *const c_char,
    lba: u32,
    len: usize,
    buf: *const u8,
) -> i32 {
    if buf.is_null() || len == 0 {
        return -EINVAL;
    }
    let Some(name) = cstr_bytes(bdev_name, 64) else {
        return -EINVAL;
    };
    let sector_size = get_state()
        .map(|s| s.sector_size as usize)
        .filter(|&sz| sz > 0)
        .unwrap_or(SECTOR_SIZE_UFS as usize);
    let slice = core::slice::from_raw_parts(buf, len);
    bsg_write_by_name(name, lba, slice, sector_size)
}
