// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Host unit tests for `libgpt_yasvara` (GPT parser, sanity bounds, SCSI CDB/SG_IO, SMCI wire protocol).

use crate::gpt::{
    detect_boot_device, parse_gpt_entries, parse_gpt_header, DiskEntry, GptPartitionInfo, GptState,
    PartitionSlot, BOOT_DEV_EMMC, BOOT_DEV_UFS, BOOT_DEV_UNKNOWN, GPT_ENTRY_SIZE, GPT_HEADER_SIZE,
    GPT_SIGNATURE, SECTOR_SIZE_EMMC, SECTOR_SIZE_UFS,
};
use crate::scsi::{
    build_cdb_read10, build_cdb_write10, build_sg_io_v4, LinuxSgIoV4, SCSI_FLAG_FUA,
    SCSI_OP_READ_10, SCSI_OP_WRITE_10, SENSE_BUF_LEN,
};
use crate::smci::{
    dispatch_smci, GptBackend, CMD_GPT_INIT, CMD_GPT_PARTITION_REQ, CMD_GPT_READ, CMD_GPT_WRITE,
    DATA_OFFSET_PART_REQ, DATA_OFFSET_RW, ERR_UNSUPPORTED_CMD, MAX_SMCI_BUF_SIZE,
};
use crate::sys::{EIO, EINVAL};

fn rd32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn wr32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[test]
fn test_boot_device_detection() {
    assert_eq!(
        detect_boot_device(b"/dev/block/platform/soc/1d84000.ufshc"),
        (BOOT_DEV_UFS, SECTOR_SIZE_UFS)
    );
    assert_eq!(
        detect_boot_device(b"/dev/block/platform/soc/7824900.sdhci"),
        (BOOT_DEV_EMMC, SECTOR_SIZE_EMMC)
    );
    assert_eq!(
        detect_boot_device(b"/dev/block/nvme0n1"),
        (BOOT_DEV_UNKNOWN, 0)
    );
}

#[test]
fn test_gpt_header_and_entries_parsing() {
    let mut hdr = [0u8; GPT_HEADER_SIZE];
    hdr[0..8].copy_from_slice(&GPT_SIGNATURE.to_le_bytes());
    hdr[0x48..0x50].copy_from_slice(&2u64.to_le_bytes());
    hdr[0x50..0x54].copy_from_slice(&3u32.to_le_bytes());

    assert_eq!(parse_gpt_header(&hdr), Some((2, 3)));

    // Invalid signature rejected
    hdr[0] = b'X';
    assert_eq!(parse_gpt_header(&hdr), None);

    // Build 3 entries: entry 0 valid, entry 1 has zero unique_guid (skipped), entry 2 valid
    let mut raw = [0u8; GPT_ENTRY_SIZE * 3];
    let guid0 = [0x11u8; 16];
    let uniq0 = [0xAAu8; 16];
    raw[0..16].copy_from_slice(&guid0);
    raw[16..32].copy_from_slice(&uniq0);
    raw[32..40].copy_from_slice(&100u64.to_le_bytes());
    raw[40..48].copy_from_slice(&199u64.to_le_bytes());

    // Entry 1: non-zero type_guid but zero unique_guid -> must be zeroed out!
    let off1 = GPT_ENTRY_SIZE;
    raw[off1..off1 + 16].copy_from_slice(&[0x22u8; 16]);
    raw[off1 + 32..off1 + 40].copy_from_slice(&200u64.to_le_bytes());
    raw[off1 + 40..off1 + 48].copy_from_slice(&250u64.to_le_bytes());

    // Entry 2: valid
    let off2 = GPT_ENTRY_SIZE * 2;
    let guid2 = [0x33u8; 16];
    raw[off2..off2 + 16].copy_from_slice(&guid2);
    raw[off2 + 16..off2 + 32].copy_from_slice(&[0xBBu8; 16]);
    raw[off2 + 32..off2 + 40].copy_from_slice(&300u64.to_le_bytes());
    raw[off2 + 40..off2 + 48].copy_from_slice(&309u64.to_le_bytes());

    let slots = parse_gpt_entries(&raw, 3);
    assert_eq!(slots.len(), 3);
    assert_eq!(slots[0].type_guid, guid0);
    assert_eq!(slots[1].type_guid, [0u8; 16]);
    assert_eq!(slots[2].type_guid, guid2);
    assert_eq!(slots[2].first_lba, 300);
    assert_eq!(slots[2].last_lba, 309);
}

#[test]
fn test_reverse_disk_lookup_and_sanity_bounds() {
    let dup_guid = [0x55u8; 16];
    let state = GptState {
        dev_type: BOOT_DEV_UFS,
        sector_size: SECTOR_SIZE_UFS,
        disks: vec![
            DiskEntry::new(
                b"sda",
                None,
                vec![PartitionSlot {
                    type_guid: dup_guid,
                    first_lba: 10,
                    last_lba: 19,
                }],
            ),
            DiskEntry::new(
                b"sdb",
                None,
                vec![PartitionSlot {
                    type_guid: dup_guid,
                    first_lba: 100,
                    last_lba: 149,
                }],
            ),
        ],
    };

    // Null GUID rejected
    assert_eq!(state.find_partition(&[0u8; 16]), Err(-EINVAL));

    // Reverse scan finds disk 1 (`sdb`) first
    let (ctx_id, num_sectors) = state.find_partition(&dup_guid).unwrap();
    assert_eq!(ctx_id, (1 << 16) | 0);
    assert_eq!(num_sectors, 50);

    // Sanity bounds: 50 sectors (indices 0..49)
    assert_eq!(state.sanity_check(ctx_id as u32, 0, 50), 0);
    assert_eq!(state.sanity_check(ctx_id as u32, 49, 1), 0);
    assert_eq!(state.sanity_check(ctx_id as u32, 49, 2), -1);
    assert_eq!(state.sanity_check(ctx_id as u32, 50, 0), -1);
    assert_eq!(state.sanity_check(ctx_id as u32, u32::MAX, 1), -1);
    // Out-of-range bitmask in ctx_id rejected
    assert_eq!(state.sanity_check(0x0020_0000, 0, 1), -1);
}

#[test]
fn test_scsi_cdb_and_sg_io_v4_layout() {
    assert_eq!(core::mem::size_of::<LinuxSgIoV4>(), 160);
    assert_eq!(core::mem::size_of::<PartitionSlot>(), 32);
    assert_eq!(core::mem::align_of::<PartitionSlot>(), 16);

    let r_cdb = build_cdb_read10(0x0102_0304, 0x0506);
    assert_eq!(
        r_cdb,
        [SCSI_OP_READ_10, SCSI_FLAG_FUA, 0x01, 0x02, 0x03, 0x04, 0x00, 0x05, 0x06, 0x00]
    );

    let w_cdb = build_cdb_write10(0xAABB_CCDD, 0x0001);
    assert_eq!(
        w_cdb,
        [SCSI_OP_WRITE_10, SCSI_FLAG_FUA, 0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00, 0x01, 0x00]
    );

    let mut sense = [0u8; SENSE_BUF_LEN];
    let hdr_r = build_sg_io_v4(&r_cdb, &mut sense, 0x1234_5678, 4096, false);
    assert_eq!(hdr_r.guard, b'Q' as i32);
    assert_eq!(hdr_r.request_len, 10);
    assert_eq!(hdr_r.din_xfer_len, 4096);
    assert_eq!(hdr_r.din_xferp, 0x1234_5678);
    assert_eq!(hdr_r.dout_xfer_len, 0);

    let hdr_w = build_sg_io_v4(&w_cdb, &mut sense, 0x8765_4321, 8192, true);
    assert_eq!(hdr_w.dout_xfer_len, 8192);
    assert_eq!(hdr_w.dout_xferp, 0x8765_4321);
    assert_eq!(hdr_w.din_xfer_len, 0);
}

struct MockBackend;

impl GptBackend for MockBackend {
    fn init_partition(&self, info: &mut GptPartitionInfo) -> i32 {
        info.sector_size = 4096;
        if info.target_guid == [0x42u8; 16] {
            info.ctx_id = 0x0002_0005;
            info.num_sectors = 128;
            0
        } else {
            info.ctx_id = -1;
            -EINVAL
        }
    }

    fn read(&self, ctx_id: u32, start_lba: u32, num_sectors: u32, out: &mut [u8]) -> (i32, u32) {
        if ctx_id != 0x0002_0005 {
            return (-EINVAL, 0);
        }
        let n = (num_sectors as usize) * 8;
        for (i, b) in out[..n].iter_mut().enumerate() {
            *b = ((start_lba as usize + i) & 0xff) as u8;
        }
        (0, n as u32)
    }

    fn write(&self, ctx_id: u32, _start_lba: u32, _num_sectors: u32, data: &[u8]) -> (i32, u32) {
        if ctx_id != 0x0002_0005 || data.len() < 4 || &data[..4] != b"QTEE" {
            return (-EINVAL, 0);
        }
        (0, 0)
    }
}

#[test]
fn test_smci_dispatch_all_commands() {
    // 0x401 version 0 -> error -5, version=1, max_buf=0x81000, ctx_id=-1
    let mut buf = [0u8; 64];
    wr32(&mut buf, 0, CMD_GPT_INIT);
    wr32(&mut buf, 4, 0);
    buf[0x0c..0x1c].fill(0x42);
    assert_eq!(dispatch_smci(&MockBackend, &mut buf), 0);
    assert_eq!(rd32(&buf, 0), CMD_GPT_INIT);
    assert_eq!(rd32(&buf, 4), 1);
    assert_eq!(rd32(&buf, 8) as i32, -EIO);
    assert_eq!(rd32(&buf, 12), 0);
    assert_eq!(rd32(&buf, 16), MAX_SMCI_BUF_SIZE);
    assert_eq!(rd32(&buf, 20) as i32, -1);

    // 0x401 version 1 -> success
    buf.fill(0);
    wr32(&mut buf, 0, CMD_GPT_INIT);
    wr32(&mut buf, 4, 1);
    buf[0x0c..0x1c].fill(0x42);
    assert_eq!(dispatch_smci(&MockBackend, &mut buf), 0);
    assert_eq!(rd32(&buf, 4), 1);
    assert_eq!(rd32(&buf, 8), 0);
    assert_eq!(rd32(&buf, 12), 128);
    assert_eq!(rd32(&buf, 16), MAX_SMCI_BUF_SIZE);
    assert_eq!(rd32(&buf, 20), 0x0002_0005);

    // 0x401 version 2 -> includes sector_size at +0x18 and zeroed tail +0x1c..0x2c
    buf.fill(0xFF);
    wr32(&mut buf, 0, CMD_GPT_INIT);
    wr32(&mut buf, 4, 2);
    buf[0x0c..0x1c].fill(0x42);
    assert_eq!(dispatch_smci(&MockBackend, &mut buf), 0);
    assert_eq!(rd32(&buf, 4), 2);
    assert_eq!(rd32(&buf, 8), 0);
    assert_eq!(rd32(&buf, 12), 128);
    assert_eq!(rd32(&buf, 16), MAX_SMCI_BUF_SIZE);
    assert_eq!(rd32(&buf, 20), 0x0002_0005);
    assert_eq!(rd32(&buf, 24), 4096);
    assert_eq!(&buf[0x1c..0x2c], &[0u8; 16]);

    // 0x402 GPT_READ
    buf.fill(0);
    wr32(&mut buf, 0, CMD_GPT_READ);
    wr32(&mut buf, 4, 0x0002_0005);
    wr32(&mut buf, 8, 3);
    wr32(&mut buf, 12, 2);
    assert_eq!(dispatch_smci(&MockBackend, &mut buf), 0);
    assert_eq!(rd32(&buf, 0), CMD_GPT_READ);
    assert_eq!(rd32(&buf, 4), 0x0002_0005);
    assert_eq!(rd32(&buf, 8), 0);
    assert_eq!(rd32(&buf, 12), 16);
    assert_eq!(rd32(&buf, 16), DATA_OFFSET_RW);
    assert_eq!(&buf[20..24], &[3, 4, 5, 6]);

    // 0x403 GPT_WRITE (zero-copy in-place before response header write)
    buf.fill(0);
    wr32(&mut buf, 0, CMD_GPT_WRITE);
    wr32(&mut buf, 4, 0x0002_0005);
    wr32(&mut buf, 8, 0);
    wr32(&mut buf, 12, 1);
    wr32(&mut buf, 20, 24);
    buf[24..28].copy_from_slice(b"QTEE");
    assert_eq!(dispatch_smci(&MockBackend, &mut buf), 0);
    assert_eq!(rd32(&buf, 8), 0);
    assert_eq!(rd32(&buf, 16), DATA_OFFSET_RW);

    // 0x404 GPT_PARTITION_REQ
    buf.fill(0);
    wr32(&mut buf, 0, CMD_GPT_PARTITION_REQ);
    assert_eq!(dispatch_smci(&MockBackend, &mut buf), 0);
    assert_eq!(rd32(&buf, 4) as i32, -1);
    assert_eq!(rd32(&buf, 8), 0);
    assert_eq!(rd32(&buf, 12), DATA_OFFSET_PART_REQ);

    // Unknown command -> -7
    buf.fill(0);
    wr32(&mut buf, 0, 0x999);
    wr32(&mut buf, 4, 0x1234);
    assert_eq!(dispatch_smci(&MockBackend, &mut buf), 0);
    assert_eq!(rd32(&buf, 0), 0x999);
    assert_eq!(rd32(&buf, 4), 0x1234);
    assert_eq!(rd32(&buf, 8) as i32, ERR_UNSUPPORTED_CMD);
    assert_eq!(rd32(&buf, 12), 0);
    assert_eq!(rd32(&buf, 16), DATA_OFFSET_RW);
}
