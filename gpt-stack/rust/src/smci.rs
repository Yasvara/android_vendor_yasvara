// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation QTEE SMCI listener wire protocol dispatcher for `libgpt.so`.

use crate::gpt::GptPartitionInfo;
use crate::sys::{EIO, EINVAL};

pub const CMD_GPT_INIT: u32 = 0x401;
pub const CMD_GPT_READ: u32 = 0x402;
pub const CMD_GPT_WRITE: u32 = 0x403;
pub const CMD_GPT_PARTITION_REQ: u32 = 0x404;

pub const MAX_SMCI_BUF_SIZE: u32 = 0x8_1000; // 528,384 bytes
pub const DATA_OFFSET_RW: u32 = 0x14; // 20 bytes
pub const DATA_OFFSET_PART_REQ: u32 = 0x10; // 16 bytes
pub const ERR_UNSUPPORTED_CMD: i32 = -7;

/// Backend abstraction allowing 100% host unit testing of the SMCI wire protocol.
pub trait GptBackend {
    fn init_partition(&self, info: &mut GptPartitionInfo) -> i32;
    fn read(&self, ctx_id: u32, start_lba: u32, num_sectors: u32, out: &mut [u8]) -> (i32, u32);
    fn write(&self, ctx_id: u32, start_lba: u32, num_sectors: u32, data: &[u8]) -> (i32, u32);
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn write_i32_le(buf: &mut [u8], off: usize, val: i32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

/// Dispatches an in-place QTEE SMCI GPT command buffer with **zero heap allocations**.
pub fn dispatch_smci<B: GptBackend>(backend: &B, buf: &mut [u8]) -> i32 {
    if buf.len() < 4 {
        return -1;
    }

    let cmd_id = read_u32_le(buf, 0);

    match cmd_id {
        CMD_GPT_INIT => {
            if buf.len() < 0x1c {
                // Stock checks `< 0x18`, but reads 16-byte GUID at `[0x0c..0x1c]`.
                return -1;
            }
            let version = read_u32_le(buf, 0x04);
            let mut info = GptPartitionInfo::default();
            info.target_guid.copy_from_slice(&buf[0x0c..0x1c]);

            let status = backend.init_partition(&mut info);

            match version {
                0 => {
                    // Exact match to stock `.rodata@0x1d00`: [1, -5, 0, 0x81000] + ctx_id=-1
                    write_u32_le(buf, 0x00, cmd_id);
                    write_u32_le(buf, 0x04, 1);
                    write_i32_le(buf, 0x08, -EIO);
                    write_u32_le(buf, 0x0c, 0);
                    write_u32_le(buf, 0x10, MAX_SMCI_BUF_SIZE);
                    write_i32_le(buf, 0x14, -1);
                }
                1 => {
                    write_u32_le(buf, 0x00, cmd_id);
                    write_u32_le(buf, 0x04, 1);
                    write_i32_le(buf, 0x08, status);
                    write_u32_le(buf, 0x0c, info.num_sectors);
                    write_u32_le(buf, 0x10, MAX_SMCI_BUF_SIZE);
                    write_i32_le(buf, 0x14, info.ctx_id);
                }
                _ => {
                    // Version >= 2: 44-byte response with sector_size + 16B zero reserved tail.
                    write_u32_le(buf, 0x00, cmd_id);
                    write_u32_le(buf, 0x04, 2);
                    write_i32_le(buf, 0x08, status);
                    write_u32_le(buf, 0x0c, info.num_sectors);
                    write_u32_le(buf, 0x10, MAX_SMCI_BUF_SIZE);
                    write_i32_le(buf, 0x14, info.ctx_id);
                    if buf.len() >= 0x1c {
                        write_u32_le(buf, 0x18, info.sector_size);
                    }
                    if buf.len() >= 0x2c {
                        buf[0x1c..0x2c].fill(0);
                    }
                }
            }
            0
        }

        CMD_GPT_READ => {
            if buf.len() < DATA_OFFSET_RW as usize {
                return -1;
            }
            let ctx_id = read_u32_le(buf, 0x04);
            let start_lba = read_u32_le(buf, 0x08);
            let num_sectors = read_u32_le(buf, 0x0c);

            // Header fields are already copied to stack locals; read directly into `buf[0x14..]`.
            let (status, out_bytes) =
                backend.read(ctx_id, start_lba, num_sectors, &mut buf[DATA_OFFSET_RW as usize..]);

            write_u32_le(buf, 0x00, cmd_id);
            write_u32_le(buf, 0x04, ctx_id);
            write_i32_le(buf, 0x08, status);
            write_u32_le(buf, 0x0c, out_bytes);
            write_u32_le(buf, 0x10, DATA_OFFSET_RW);
            0
        }

        CMD_GPT_WRITE => {
            if buf.len() < 0x18 {
                return -1;
            }
            let ctx_id = read_u32_le(buf, 0x04);
            let start_lba = read_u32_le(buf, 0x08);
            let num_sectors = read_u32_le(buf, 0x0c);
            let data_off = read_u32_le(buf, 0x14) as usize;

            // Read payload BEFORE writing the 20-byte response header to `buf[0..20]`,
            // eliminating the stock 528 KiB `malloc` + `memcpy` completely.
            let (status, out_bytes) = if data_off <= buf.len() {
                backend.write(ctx_id, start_lba, num_sectors, &buf[data_off..])
            } else {
                (-EINVAL, 0)
            };

            write_u32_le(buf, 0x00, cmd_id);
            write_u32_le(buf, 0x04, ctx_id);
            write_i32_le(buf, 0x08, status);
            write_u32_le(buf, 0x0c, out_bytes);
            write_u32_le(buf, 0x10, DATA_OFFSET_RW);
            0
        }

        CMD_GPT_PARTITION_REQ => {
            if buf.len() < DATA_OFFSET_PART_REQ as usize {
                return -1;
            }
            write_u32_le(buf, 0x00, cmd_id);
            write_i32_le(buf, 0x04, -1);
            write_u32_le(buf, 0x08, 0);
            write_u32_le(buf, 0x0c, DATA_OFFSET_PART_REQ);
            0
        }

        _ => {
            if buf.len() < DATA_OFFSET_RW as usize {
                return -1;
            }
            let arg1 = read_u32_le(buf, 0x04);
            write_u32_le(buf, 0x00, cmd_id);
            write_u32_le(buf, 0x04, arg1);
            write_i32_le(buf, 0x08, ERR_UNSUPPORTED_CMD);
            write_u32_le(buf, 0x0c, 0);
            write_u32_le(buf, 0x10, DATA_OFFSET_RW);
            0
        }
    }
}
