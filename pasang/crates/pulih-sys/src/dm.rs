//! Pure-Rust Linux Device-Mapper UAPI (`<linux/dm-ioctl.h>`) for read-only
//! `dm-linear` / `dm-zero` super-partition mapping.
//!
//! Zero external crates: all kernel UAPI structs, ioctl encodings, and libc
//! symbols are declared directly.

use std::ffi::{c_char, c_int, c_ulong, c_void, CString};
use std::fs::OpenOptions;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::io::AsRawFd;

// ---------------------------------------------------------------------------
// Linux <linux/dm-ioctl.h> UAPI constants & ioctl numbers
// ---------------------------------------------------------------------------

pub const DM_VERSION_MAJOR: u32 = 4;
pub const DM_VERSION_MINOR: u32 = 0;
pub const DM_VERSION_EXTRA: u32 = 0;

pub const DM_MAX_TYPE_NAME: usize = 16;
pub const DM_NAME_LEN: usize = 128;
pub const DM_UUID_LEN: usize = 129;

pub const DM_READONLY_FLAG: u32 = 1 << 0;
pub const DM_SUSPEND_FLAG: u32 = 1 << 1;

const DM_IOCTL: u32 = 0xfd;

const DM_DEV_CREATE_CMD: u32 = 3;
const DM_DEV_REMOVE_CMD: u32 = 4;
const DM_DEV_SUSPEND_CMD: u32 = 6;
const DM_DEV_STATUS_CMD: u32 = 7;
const DM_TABLE_LOAD_CMD: u32 = 9;

/// `_IOWR(type, nr, size)` per Linux `<asm-generic/ioctl.h>` (x86_64 & aarch64).
const fn iowr(ty: u32, nr: u32, size: usize) -> c_ulong {
    let dir_rw: u32 = 3; // _IOC_READ (2) | _IOC_WRITE (1)
    let raw: u32 = (dir_rw << 30) | ((size as u32) << 16) | (ty << 8) | nr;
    raw as c_ulong
}

pub const DM_DEV_CREATE: c_ulong = iowr(DM_IOCTL, DM_DEV_CREATE_CMD, size_of::<DmIoctl>());
pub const DM_DEV_REMOVE: c_ulong = iowr(DM_IOCTL, DM_DEV_REMOVE_CMD, size_of::<DmIoctl>());
pub const DM_DEV_SUSPEND: c_ulong = iowr(DM_IOCTL, DM_DEV_SUSPEND_CMD, size_of::<DmIoctl>());
pub const DM_DEV_STATUS: c_ulong = iowr(DM_IOCTL, DM_DEV_STATUS_CMD, size_of::<DmIoctl>());
pub const DM_TABLE_LOAD: c_ulong = iowr(DM_IOCTL, DM_TABLE_LOAD_CMD, size_of::<DmIoctl>());

const EBUSY: i32 = 16;
const S_IFBLK: u32 = 0o060000;
const DM_TABLE_BUF_SIZE: usize = 65536;

// ---------------------------------------------------------------------------
// Linux UAPI structs (64-bit x86_64 & aarch64)
// ---------------------------------------------------------------------------

/// Linux `struct dm_ioctl` (312 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DmIoctl {
    pub version: [u32; 3],
    pub data_size: u32,
    pub data_start: u32,
    pub target_count: u32,
    pub open_count: i32,
    pub flags: u32,
    pub event_nr: u32,
    pub padding: u32,
    pub dev: u64,
    pub name: [u8; DM_NAME_LEN],
    pub uuid: [u8; DM_UUID_LEN],
    pub data: [u8; 7],
}

/// Linux `struct dm_target_spec` (40 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DmTargetSpec {
    pub sector_start: u64,
    pub length: u64,
    pub status: i32,
    pub next: u32,
    pub target_type: [u8; DM_MAX_TYPE_NAME],
}

/// Logical-to-physical extent descriptor matching `PulihDmExtent`.
///
/// `target_type`: `0` = `"linear"`, non-zero (`1`) = `"zero"`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmExtent {
    pub logical_sector: u64,
    pub num_sectors: u64,
    pub physical_sector: u64,
    pub target_type: u32,
}

// Compile-time layout assertions for 64-bit Linux UAPI ABI.
const _: () = assert!(size_of::<DmIoctl>() == 312);
const _: () = assert!(size_of::<DmTargetSpec>() == 40);

// ---------------------------------------------------------------------------
// Direct libc FFI declarations (no external crates)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "android", target_env = "musl"))]
type IoctlReq = c_int;
#[cfg(not(any(target_os = "android", target_env = "musl")))]
type IoctlReq = c_ulong;

unsafe extern "C" {
    fn ioctl(fd: c_int, request: IoctlReq, ...) -> c_int;
    fn mknod(pathname: *const c_char, mode: u32, dev: u64) -> c_int;
}

// ---------------------------------------------------------------------------
// Device number helpers (<sys/sysmacros.h> Linux encoding)
// ---------------------------------------------------------------------------

#[inline]
const fn dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32
}

#[inline]
const fn dev_minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32
}

#[inline]
const fn makedev(maj: u32, min: u32) -> u64 {
    let maj = maj as u64;
    let min = min as u64;
    (min & 0xff)
        | ((maj & 0xfff) << 8)
        | ((min & !0xff) << 12)
        | ((maj & !0xfff) << 32)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn open_dm_control() -> Result<std::fs::File, String> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/device-mapper")
        .or_else(|_| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/mapper/control")
        })
        .map_err(|e| format!("failed to open device-mapper control node: {e}"))
}

fn init_dm_hdr(io_hdr: &mut DmIoctl, data_size: u32, name: &str) {
    *io_hdr = unsafe { zeroed() };
    io_hdr.version[0] = DM_VERSION_MAJOR;
    io_hdr.version[1] = DM_VERSION_MINOR;
    io_hdr.version[2] = DM_VERSION_EXTRA;
    io_hdr.data_size = data_size;
    io_hdr.data_start = size_of::<DmIoctl>() as u32;
    let bytes = name.as_bytes();
    let copy_len = bytes.len().min(DM_NAME_LEN - 1);
    io_hdr.name[..copy_len].copy_from_slice(&bytes[..copy_len]);
}

unsafe fn dm_ioctl_call(fd: c_int, request: c_ulong, arg: *mut c_void) -> io::Result<()> {
    let rc = unsafe { ioctl(fd, request as IoctlReq, arg) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn validate_dm_name(dm_name: &str) -> Result<(), String> {
    if dm_name.is_empty() {
        return Err("dm_name must not be empty".to_string());
    }
    if dm_name.len() >= DM_NAME_LEN {
        return Err(format!(
            "dm_name '{}' exceeds maximum length ({})",
            dm_name,
            DM_NAME_LEN - 1
        ));
    }
    if dm_name.as_bytes().contains(&0) {
        return Err("dm_name must not contain interior NUL bytes".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Creates a read-only device-mapper target (`dm-linear` / `dm-zero`) backed by
/// `super_path` and materializes its block node at `/dev/block/mapper/<dm_name>`.
pub fn dm_map_ro(dm_name: &str, super_path: &str, extents: &[DmExtent]) -> Result<(), String> {
    validate_dm_name(dm_name)?;
    if super_path.is_empty() {
        return Err("super_path must not be empty".to_string());
    }
    if extents.is_empty() {
        return Err("extents must not be empty".to_string());
    }

    let meta = std::fs::metadata(super_path)
        .map_err(|e| format!("stat('{}') failed: {e}", super_path))?;
    if !meta.file_type().is_block_device() {
        return Err(format!("'{}' is not a block device", super_path));
    }
    let super_maj = dev_major(meta.rdev());
    let super_min = dev_minor(meta.rdev());

    let dm_file = open_dm_control()?;
    let fd = dm_file.as_raw_fd();

    let mut io_hdr: DmIoctl = unsafe { zeroed() };
    init_dm_hdr(&mut io_hdr, size_of::<DmIoctl>() as u32, dm_name);
    io_hdr.flags = DM_READONLY_FLAG;

    let mut existed = false;
    if let Err(err) = unsafe { dm_ioctl_call(fd, DM_DEV_CREATE, &mut io_hdr as *mut _ as *mut c_void) } {
        if err.raw_os_error() == Some(EBUSY) {
            existed = true;
            init_dm_hdr(&mut io_hdr, size_of::<DmIoctl>() as u32, dm_name);
            unsafe { dm_ioctl_call(fd, DM_DEV_STATUS, &mut io_hdr as *mut _ as *mut c_void) }
                .map_err(|e| format!("DM_DEV_STATUS '{}' failed: {e}", dm_name))?;
        } else {
            return Err(format!("DM_DEV_CREATE '{}' failed: {err}", dm_name));
        }
    }

    let mut dm_dev = io_hdr.dev;

    if !existed {
        // 8-byte aligned table buffer for DmIoctl + DmTargetSpec records.
        let mut aligned_buf = vec![0u64; DM_TABLE_BUF_SIZE / size_of::<u64>()];
        let buf_ptr = aligned_buf.as_mut_ptr() as *mut u8;

        unsafe {
            let tbl = &mut *(buf_ptr as *mut DmIoctl);
            init_dm_hdr(tbl, DM_TABLE_BUF_SIZE as u32, dm_name);
            tbl.target_count = extents.len() as u32;
            tbl.flags = DM_READONLY_FLAG;
        }

        let mut pos = size_of::<DmIoctl>();
        for ext in extents {
            let params = if ext.target_type == 0 {
                format!("{super_maj}:{super_min} {}", ext.physical_sector)
            } else {
                String::new()
            };
            let plen = params.len() + 1; // include trailing NUL
            let rec_len = (size_of::<DmTargetSpec>() + plen + 7) & !7;
            if pos + rec_len > DM_TABLE_BUF_SIZE {
                init_dm_hdr(&mut io_hdr, size_of::<DmIoctl>() as u32, dm_name);
                let _ = unsafe {
                    dm_ioctl_call(fd, DM_DEV_REMOVE, &mut io_hdr as *mut _ as *mut c_void)
                };
                return Err(format!(
                    "DM_TABLE_LOAD '{}' exceeded {} byte buffer",
                    dm_name, DM_TABLE_BUF_SIZE
                ));
            }

            unsafe {
                let spec = &mut *(buf_ptr.add(pos) as *mut DmTargetSpec);
                spec.sector_start = ext.logical_sector;
                spec.length = ext.num_sectors;
                spec.status = 0;
                spec.next = rec_len as u32;
                let tname: &[u8] = if ext.target_type == 0 { b"linear" } else { b"zero" };
                spec.target_type[..tname.len()].copy_from_slice(tname);

                let param_dst = buf_ptr.add(pos + size_of::<DmTargetSpec>());
                if !params.is_empty() {
                    std::ptr::copy_nonoverlapping(params.as_ptr(), param_dst, params.len());
                }
                *param_dst.add(params.len()) = 0;
            }
            pos += rec_len;
        }

        if let Err(err) = unsafe { dm_ioctl_call(fd, DM_TABLE_LOAD, buf_ptr as *mut c_void) } {
            init_dm_hdr(&mut io_hdr, size_of::<DmIoctl>() as u32, dm_name);
            let _ = unsafe {
                dm_ioctl_call(fd, DM_DEV_REMOVE, &mut io_hdr as *mut _ as *mut c_void)
            };
            return Err(format!("DM_TABLE_LOAD '{}' failed: {err}", dm_name));
        }

        // Resume (DM_DEV_SUSPEND without DM_SUSPEND_FLAG) activates the inactive table.
        init_dm_hdr(&mut io_hdr, size_of::<DmIoctl>() as u32, dm_name);
        io_hdr.flags = DM_READONLY_FLAG;
        if let Err(err) =
            unsafe { dm_ioctl_call(fd, DM_DEV_SUSPEND, &mut io_hdr as *mut _ as *mut c_void) }
        {
            init_dm_hdr(&mut io_hdr, size_of::<DmIoctl>() as u32, dm_name);
            let _ = unsafe {
                dm_ioctl_call(fd, DM_DEV_REMOVE, &mut io_hdr as *mut _ as *mut c_void)
            };
            return Err(format!("DM_DEV_SUSPEND(resume) '{}' failed: {err}", dm_name));
        }
        dm_dev = io_hdr.dev;
    }

    drop(dm_file);

    let _ = std::fs::create_dir_all("/dev/block/mapper");
    let node_path = format!("/dev/block/mapper/{dm_name}");
    let _ = std::fs::remove_file(&node_path);

    let c_node = CString::new(node_path.as_str())
        .map_err(|_| format!("invalid node path '{}'", node_path))?;
    let rdev = makedev(dev_major(dm_dev), dev_minor(dm_dev));

    let rc = unsafe { mknod(c_node.as_ptr(), S_IFBLK | 0o600, rdev) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return Err(format!("mknod('{}') failed: {err}", node_path));
    }

    Ok(())
}

/// Removes a device-mapper device by name and unlinks `/dev/block/mapper/<dm_name>`.
pub fn dm_remove(dm_name: &str) -> Result<(), String> {
    validate_dm_name(dm_name)?;
    let dm_file = open_dm_control()?;
    let fd = dm_file.as_raw_fd();

    let mut io_hdr: DmIoctl = unsafe { zeroed() };
    init_dm_hdr(&mut io_hdr, size_of::<DmIoctl>() as u32, dm_name);

    let res = unsafe { dm_ioctl_call(fd, DM_DEV_REMOVE, &mut io_hdr as *mut _ as *mut c_void) }
        .map_err(|e| format!("DM_DEV_REMOVE '{}' failed: {e}", dm_name));

    drop(dm_file);
    let _ = std::fs::remove_file(format!("/dev/block/mapper/{dm_name}"));
    res
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of};

    #[test]
    fn dm_ioctl_struct_layout_matches_linux_uapi() {
        assert_eq!(size_of::<DmIoctl>(), 312);
        assert_eq!(align_of::<DmIoctl>(), 8);
        assert_eq!(offset_of!(DmIoctl, version), 0);
        assert_eq!(offset_of!(DmIoctl, data_size), 12);
        assert_eq!(offset_of!(DmIoctl, data_start), 16);
        assert_eq!(offset_of!(DmIoctl, target_count), 20);
        assert_eq!(offset_of!(DmIoctl, open_count), 24);
        assert_eq!(offset_of!(DmIoctl, flags), 28);
        assert_eq!(offset_of!(DmIoctl, event_nr), 32);
        assert_eq!(offset_of!(DmIoctl, padding), 36);
        assert_eq!(offset_of!(DmIoctl, dev), 40);
        assert_eq!(offset_of!(DmIoctl, name), 48);
        assert_eq!(offset_of!(DmIoctl, uuid), 176);
        assert_eq!(offset_of!(DmIoctl, data), 305);
    }

    #[test]
    fn dm_target_spec_struct_layout_matches_linux_uapi() {
        assert_eq!(size_of::<DmTargetSpec>(), 40);
        assert_eq!(align_of::<DmTargetSpec>(), 8);
        assert_eq!(offset_of!(DmTargetSpec, sector_start), 0);
        assert_eq!(offset_of!(DmTargetSpec, length), 8);
        assert_eq!(offset_of!(DmTargetSpec, status), 16);
        assert_eq!(offset_of!(DmTargetSpec, next), 20);
        assert_eq!(offset_of!(DmTargetSpec, target_type), 24);
    }

    #[test]
    fn dm_ioctl_numbers_match_linux_headers() {
        assert_eq!(DM_DEV_CREATE, 0xC138_FD03);
        assert_eq!(DM_DEV_REMOVE, 0xC138_FD04);
        assert_eq!(DM_DEV_SUSPEND, 0xC138_FD06);
        assert_eq!(DM_DEV_STATUS, 0xC138_FD07);
        assert_eq!(DM_TABLE_LOAD, 0xC138_FD09);
    }

    #[test]
    fn dm_extent_layout_and_dev_macros() {
        assert_eq!(size_of::<DmExtent>(), 32);
        let d = makedev(253, 7);
        assert_eq!(dev_major(d), 253);
        assert_eq!(dev_minor(d), 7);
        let big = makedev(4097, 300);
        assert_eq!(dev_major(big), 4097);
        assert_eq!(dev_minor(big), 300);
    }
}
