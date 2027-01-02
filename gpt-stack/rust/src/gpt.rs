// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Compact GPT partition table state, parser, and lock-free lookup engine.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::sys::EINVAL;

pub const BOOT_DEV_EMMC: u32 = 8;
pub const BOOT_DEV_UFS: u32 = 10;
pub const BOOT_DEV_UNKNOWN: u32 = 0x7fff_ffff;

pub const SECTOR_SIZE_EMMC: u32 = 512;
pub const SECTOR_SIZE_UFS: u32 = 4096;

pub const MAX_DISKS: usize = 32;
pub const MAX_ENTRIES: usize = 256;
pub const GPT_HEADER_SIZE: usize = 512;
pub const GPT_ENTRY_SIZE: usize = 128;

/// `"EFI PART"` in little-endian.
pub const GPT_SIGNATURE: u64 = 0x5452_4150_2049_4645;

/// C ABI `gpt_partition_info_t` (28 bytes, LP64 verified).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GptPartitionInfo {
    pub sector_size: u32,
    pub ctx_id: i32,
    pub num_sectors: u32,
    pub target_guid: [u8; 16],
}

impl Default for GptPartitionInfo {
    fn default() -> Self {
        Self {
            sector_size: 0,
            ctx_id: -1,
            num_sectors: 0,
            target_guid: [0u8; 16],
        }
    }
}

/// Compact 32-byte cache-line-friendly partition entry (4x smaller than raw 128B GPT entry).
/// Two slots fit cleanly in a single 64-byte Cortex-A720 L1 cache line.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionSlot {
    pub type_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
}

/// Discovered block device with its compact parsed GPT partition slots and cached BSG path.
pub struct DiskEntry {
    pub name: [u8; 32],
    pub name_len: u8,
    pub bsg_path: [u8; 32],
    pub bsg_path_len: u8,
    /// Latches `true` if BSG open/ioctl returned permission/missing error so subsequent
    /// accesses go directly to `/dev/block/<name>` without redundant failing syscalls.
    pub bsg_disabled: AtomicBool,
    pub entries: Vec<PartitionSlot>,
}

impl DiskEntry {
    pub fn new(name: &[u8], bsg_path_nul: Option<&[u8]>, entries: Vec<PartitionSlot>) -> Self {
        let mut name_buf = [0u8; 32];
        let name_len = name.len().min(31);
        name_buf[..name_len].copy_from_slice(&name[..name_len]);

        let mut bsg_buf = [0u8; 32];
        let mut bsg_len = 0u8;
        let mut bsg_disabled = true;
        if let Some(p) = bsg_path_nul {
            if !p.is_empty() && p.len() <= 32 {
                bsg_buf[..p.len()].copy_from_slice(p);
                bsg_len = p.len() as u8;
                bsg_disabled = false;
            }
        }

        Self {
            name: name_buf,
            name_len: name_len as u8,
            bsg_path: bsg_buf,
            bsg_path_len: bsg_len,
            bsg_disabled: AtomicBool::new(bsg_disabled),
            entries,
        }
    }

    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }

    #[inline]
    pub fn cached_bsg_path(&self) -> Option<&[u8]> {
        if self.bsg_disabled.load(Ordering::Relaxed) || self.bsg_path_len == 0 {
            None
        } else {
            Some(&self.bsg_path[..self.bsg_path_len as usize])
        }
    }

    #[inline]
    pub fn disable_bsg(&self) {
        self.bsg_disabled.store(true, Ordering::Relaxed);
    }
}

/// Immutable (post-init) GPT discovery state.
pub struct GptState {
    pub dev_type: u32,
    pub sector_size: u32,
    pub disks: Vec<DiskEntry>,
}

impl GptState {
    /// Looks up a partition by its 16-byte GPT type GUID, scanning disks in reverse
    /// order (`num_disks - 1` down to `0`) to match stock `libgpt.so` semantics.
    #[inline]
    pub fn find_partition(&self, target_guid: &[u8; 16]) -> Result<(i32, u32), i32> {
        let target = u128::from_ne_bytes(*target_guid);
        if target == 0 {
            return Err(-EINVAL);
        }

        for disk_idx in (0..self.disks.len()).rev() {
            let entries = &self.disks[disk_idx].entries;
            for (entry_idx, slot) in entries.iter().enumerate() {
                if u128::from_ne_bytes(slot.type_guid) == target {
                    let ctx_id = ((disk_idx as u32) << 16) | (entry_idx as u32);
                    let num_sectors = slot
                        .last_lba
                        .saturating_sub(slot.first_lba)
                        .saturating_add(1) as u32;
                    return Ok((ctx_id as i32, num_sectors));
                }
            }
        }

        Err(-EINVAL)
    }

    /// Validates `(ctx_id, start_lba, num_sectors)` against the partition bounds
    /// without integer overflow. Returns `0` if valid, `-1` if out of bounds.
    #[inline]
    pub fn sanity_check(&self, ctx_id: u32, start_lba: u32, num_sectors: u32) -> i32 {
        if (ctx_id & 0xffe0_ff00) != 0 {
            return -1;
        }
        let disk_idx = (ctx_id >> 16) as usize;
        let entry_idx = (ctx_id & 0xffff) as usize;
        let Some(disk) = self.disks.get(disk_idx) else {
            return -1;
        };
        let Some(slot) = disk.entries.get(entry_idx) else {
            return -1;
        };
        if slot.last_lba < slot.first_lba {
            return -1;
        }
        let span = slot.last_lba - slot.first_lba;
        let start = start_lba as u64;
        let count = num_sectors as u64;
        if start > span {
            return -1;
        }
        match start.checked_add(count) {
            Some(end) if end <= span.saturating_add(1) => 0,
            _ => -1,
        }
    }

    /// Resolves `(disk, slot)` for a validated `ctx_id`.
    #[inline]
    pub fn resolve_slot(&self, ctx_id: u32) -> Option<(&DiskEntry, &PartitionSlot)> {
        if (ctx_id & 0xffe0_ff00) != 0 {
            return None;
        }
        let disk_idx = (ctx_id >> 16) as usize;
        let entry_idx = (ctx_id & 0xffff) as usize;
        let disk = self.disks.get(disk_idx)?;
        let slot = disk.entries.get(entry_idx)?;
        Some((disk, slot))
    }
}

/// Detects boot storage type from `/dev/block/bootdevice` symlink target.
#[inline]
pub fn detect_boot_device(link_target: &[u8]) -> (u32, u32) {
    if contains_subslice(link_target, b"ufshc") {
        (BOOT_DEV_UFS, SECTOR_SIZE_UFS)
    } else if contains_subslice(link_target, b"sdhci") {
        (BOOT_DEV_EMMC, SECTOR_SIZE_EMMC)
    } else {
        (BOOT_DEV_UNKNOWN, 0)
    }
}

/// Parses a 512-byte GPT header and returns `(partition_entries_lba, clamped_num_entries)`.
#[inline]
pub fn parse_gpt_header(hdr: &[u8]) -> Option<(u64, usize)> {
    if hdr.len() < 0x54 {
        return None;
    }
    let sig = u64::from_le_bytes(hdr[0..8].try_into().ok()?);
    if sig != GPT_SIGNATURE {
        return None;
    }
    let entries_lba = u64::from_le_bytes(hdr[0x48..0x50].try_into().ok()?);
    let num_entries = u32::from_le_bytes(hdr[0x50..0x54].try_into().ok()?) as usize;
    Some((entries_lba, num_entries.min(MAX_ENTRIES)))
}

/// Parses `num_entries` raw 128-byte GPT entries into compact 32-byte `PartitionSlot`s.
pub fn parse_gpt_entries(raw: &[u8], num_entries: usize) -> Vec<PartitionSlot> {
    let count = num_entries.min(MAX_ENTRIES).min(raw.len() / GPT_ENTRY_SIZE);
    let mut slots = Vec::with_capacity(count);
    for i in 0..count {
        let off = i * GPT_ENTRY_SIZE;
        let entry = &raw[off..off + GPT_ENTRY_SIZE];
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&entry[0..16]);

        let mut unique_guid = [0u8; 16];
        unique_guid.copy_from_slice(&entry[16..32]);

        // Stock `gpt_init` skips entries whose `unique_guid` is all zeros.
        // Zeroing `type_guid` here preserves exact index alignment (`entry_idx`)
        // while guaranteeing `find_partition` skips it in a single comparison.
        if u128::from_ne_bytes(unique_guid) == 0 {
            type_guid = [0u8; 16];
        }

        let first_lba = u64::from_le_bytes([
            entry[32], entry[33], entry[34], entry[35], entry[36], entry[37], entry[38], entry[39],
        ]);
        let last_lba = u64::from_le_bytes([
            entry[40], entry[41], entry[42], entry[43], entry[44], entry[45], entry[46], entry[47],
        ]);

        slots.push(PartitionSlot {
            type_guid,
            first_lba,
            last_lba,
        });
    }
    slots
}

#[inline]
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
