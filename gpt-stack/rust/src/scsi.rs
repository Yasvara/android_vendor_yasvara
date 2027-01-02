// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! UFS SCSI BSG (`SG_IO` v4) `READ_10` / `WRITE_10` transport with FUA bit.

use alloc::vec;
use core::ffi::{c_char, c_void};

use crate::sys::{
    closedir, format_path, ioctl_ptr, opendir, readdir, OwnedFd, EINVAL, EIO, ENODEV, O_CLOEXEC,
    O_RDWR, O_SYNC, SG_IO,
};

pub const SCSI_OP_READ_10: u8 = 0x28;
pub const SCSI_OP_WRITE_10: u8 = 0x2a;
pub const SCSI_FLAG_FUA: u8 = 0x08;
pub const SENSE_BUF_LEN: usize = 96;

/// Linux UAPI `struct sg_io_v4` (`<linux/bsg.h>`, exact 160 bytes on LP64).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxSgIoV4 {
    pub guard: i32,             // +0x00: 'Q' (0x51)
    pub protocol: u32,          // +0x04: 0
    pub subprotocol: u32,       // +0x08: 0
    pub request_len: u32,       // +0x0c: 10
    pub request: u64,           // +0x10: CDB ptr
    pub request_tag: u64,       // +0x18
    pub request_attr: u32,      // +0x20
    pub request_priority: u32,  // +0x24
    pub request_extra: u32,     // +0x28
    pub max_response_len: u32,  // +0x2c: 96
    pub response: u64,          // +0x30: sense ptr
    pub dout_iovec_count: u32,  // +0x38
    pub dout_xfer_len: u32,     // +0x3c (write len)
    pub din_iovec_count: u32,   // +0x40
    pub din_xfer_len: u32,      // +0x44 (read len)
    pub dout_xferp: u64,        // +0x48 (write ptr)
    pub din_xferp: u64,         // +0x50 (read ptr)
    pub timeout: u32,           // +0x58
    pub flags: u32,             // +0x5c
    pub usr_ptr: u64,           // +0x60
    pub spare_in: u32,          // +0x68
    pub driver_status: u32,     // +0x6c
    pub transport_status: u32,  // +0x70
    pub device_status: u32,     // +0x74
    pub retry_delay: u32,       // +0x78
    pub info: u32,              // +0x7c
    pub duration: u32,          // +0x80
    pub response_len: u32,      // +0x84
    pub din_resid: i32,         // +0x88
    pub dout_resid: i32,        // +0x8c
    pub generated_tag: u64,     // +0x90
    pub spare_out: u32,         // +0x98
    pub padding: u32,           // +0x9c
}

const _: () = assert!(core::mem::size_of::<LinuxSgIoV4>() == 160);

/// Builds a 10-byte SCSI `READ_10` CDB with the FUA (`0x08`) bit set.
#[inline]
pub fn build_cdb_read10(lba: u32, blocks: u16) -> [u8; 10] {
    let lba_be = lba.to_be_bytes();
    let blk_be = blocks.to_be_bytes();
    [
        SCSI_OP_READ_10,
        SCSI_FLAG_FUA,
        lba_be[0],
        lba_be[1],
        lba_be[2],
        lba_be[3],
        0,
        blk_be[0],
        blk_be[1],
        0,
    ]
}

/// Builds a 10-byte SCSI `WRITE_10` CDB with the FUA (`0x08`) bit set.
#[inline]
pub fn build_cdb_write10(lba: u32, blocks: u16) -> [u8; 10] {
    let lba_be = lba.to_be_bytes();
    let blk_be = blocks.to_be_bytes();
    [
        SCSI_OP_WRITE_10,
        SCSI_FLAG_FUA,
        lba_be[0],
        lba_be[1],
        lba_be[2],
        lba_be[3],
        0,
        blk_be[0],
        blk_be[1],
        0,
    ]
}

/// Builds a zero-initialized `LinuxSgIoV4` request for `SG_IO` (`0x2285`).
#[inline]
pub fn build_sg_io_v4(
    cdb: &[u8; 10],
    sense: &mut [u8; SENSE_BUF_LEN],
    buf_ptr: u64,
    byte_len: u32,
    is_write: bool,
) -> LinuxSgIoV4 {
    let mut hdr: LinuxSgIoV4 = unsafe { core::mem::zeroed() };
    hdr.guard = b'Q' as i32;
    hdr.protocol = 0;
    hdr.subprotocol = 0;
    hdr.request_len = 10;
    hdr.request = cdb.as_ptr() as u64;
    hdr.max_response_len = SENSE_BUF_LEN as u32;
    hdr.response = sense.as_mut_ptr() as u64;
    if is_write {
        hdr.dout_xfer_len = byte_len;
        hdr.dout_xferp = buf_ptr;
    } else {
        hdr.din_xfer_len = byte_len;
        hdr.din_xferp = buf_ptr;
    }
    hdr
}

/// Resolves `/sys/block/<bdev_name>/device/bsg/<entry>` to `/dev/<entry>\0`.
pub fn find_bsg_dev<'a>(bdev_name: &[u8], out: &'a mut [u8]) -> Option<&'a [u8]> {
    let mut sys_path = [0u8; 128];
    let dir_path = format_path(&mut sys_path, b"/sys/block/", bdev_name, b"/device/bsg")?;

    let dir = unsafe { opendir(dir_path.as_ptr() as *const c_char) };
    if dir.is_null() {
        return None;
    }

    let mut found_len = 0usize;
    let mut entry_name = [0u8; 32];
    loop {
        let ent = unsafe { readdir(dir) };
        if ent.is_null() {
            break;
        }
        let d_name = unsafe { &(*ent).d_name };
        if d_name[0] == 0 || d_name[0] == b'.' {
            continue;
        }
        let mut len = 0;
        while len < entry_name.len() && len < d_name.len() && d_name[len] != 0 {
            entry_name[len] = d_name[len];
            len += 1;
        }
        if len > 0 {
            found_len = len;
            break;
        }
    }
    unsafe { closedir(dir) };

    if found_len == 0 {
        return None;
    }
    format_path(out, b"/dev/", &entry_name[..found_len], b"")
}

/// Executes a SCSI BSG `READ_10` against a known `/dev/<bsg>\0` path.
pub fn bsg_read_path(bsg_path_nul: &[u8], lba: u32, buf: &mut [u8], sector_size: usize) -> i32 {
    if sector_size == 0 || buf.is_empty() {
        return -EINVAL;
    }
    let fd = match OwnedFd::open(bsg_path_nul, O_RDWR | O_SYNC | O_CLOEXEC) {
        Ok(f) => f,
        Err(e) => return -e,
    };

    let aligned = (buf.len() % sector_size) == 0;
    let blocks = if aligned {
        buf.len() / sector_size
    } else {
        (buf.len() / sector_size) + 1
    };
    let Ok(blocks_u16) = u16::try_from(blocks) else {
        return -EINVAL;
    };
    let Ok(xfer_len) = u32::try_from(blocks * sector_size) else {
        return -EINVAL;
    };

    let cdb = build_cdb_read10(lba, blocks_u16);
    let mut sense = [0u8; SENSE_BUF_LEN];

    if aligned {
        let mut hdr = build_sg_io_v4(&cdb, &mut sense, buf.as_mut_ptr() as u64, xfer_len, false);
        return run_sg_io(fd.raw(), &mut hdr);
    }

    // Fast stack path for single-sector unaligned reads (e.g., 512B GPT header on 4K UFS).
    if xfer_len as usize <= 4096 {
        let mut stack_tmp = [0u8; 4096];
        let mut hdr = build_sg_io_v4(
            &cdb,
            &mut sense,
            stack_tmp.as_mut_ptr() as u64,
            xfer_len,
            false,
        );
        let rc = run_sg_io(fd.raw(), &mut hdr);
        if rc == 0 {
            buf.copy_from_slice(&stack_tmp[..buf.len()]);
        }
        return rc;
    }

    let mut tmp = vec![0u8; xfer_len as usize];
    let mut hdr = build_sg_io_v4(&cdb, &mut sense, tmp.as_mut_ptr() as u64, xfer_len, false);
    let rc = run_sg_io(fd.raw(), &mut hdr);
    if rc == 0 {
        buf.copy_from_slice(&tmp[..buf.len()]);
    }
    rc
}

/// Executes a SCSI BSG `WRITE_10` against a known `/dev/<bsg>\0` path.
pub fn bsg_write_path(bsg_path_nul: &[u8], lba: u32, buf: &[u8], sector_size: usize) -> i32 {
    if sector_size == 0 || buf.is_empty() || (buf.len() % sector_size) != 0 {
        return -EINVAL;
    }
    let blocks = buf.len() / sector_size;
    let Ok(blocks_u16) = u16::try_from(blocks) else {
        return -EINVAL;
    };
    let Ok(xfer_len) = u32::try_from(buf.len()) else {
        return -EINVAL;
    };

    let fd = match OwnedFd::open(bsg_path_nul, O_RDWR | O_SYNC | O_CLOEXEC) {
        Ok(f) => f,
        Err(e) => return -e,
    };

    let cdb = build_cdb_write10(lba, blocks_u16);
    let mut sense = [0u8; SENSE_BUF_LEN];
    let mut hdr = build_sg_io_v4(&cdb, &mut sense, buf.as_ptr() as u64, xfer_len, true);
    run_sg_io(fd.raw(), &mut hdr)
}

/// Public C helper: resolves BSG device from `bdev_name` and runs `READ_10`.
pub fn bsg_read_by_name(bdev_name: &[u8], lba: u32, buf: &mut [u8], sector_size: usize) -> i32 {
    let mut bsg_buf = [0u8; 32];
    let Some(bsg_path) = find_bsg_dev(bdev_name, &mut bsg_buf) else {
        return -ENODEV;
    };
    bsg_read_path(bsg_path, lba, buf, sector_size)
}

/// Public C helper: resolves BSG device from `bdev_name` and runs `WRITE_10`.
pub fn bsg_write_by_name(bdev_name: &[u8], lba: u32, buf: &[u8], sector_size: usize) -> i32 {
    let mut bsg_buf = [0u8; 32];
    let Some(bsg_path) = find_bsg_dev(bdev_name, &mut bsg_buf) else {
        return -ENODEV;
    };
    bsg_write_path(bsg_path, lba, buf, sector_size)
}

#[inline]
fn run_sg_io(fd: core::ffi::c_int, hdr: &mut LinuxSgIoV4) -> i32 {
    match ioctl_ptr(fd, SG_IO, hdr as *mut LinuxSgIoV4 as *mut c_void) {
        Ok(()) => {
            if hdr.info != 0 {
                -EIO
            } else {
                0
            }
        }
        Err(e) => -e,
    }
}
