// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust USB FunctionFS MTP 1.1 responder for Pulih Recovery (`pulih --mtpd`).
//!
//! Writes byte-identical AOSP FunctionFS v2 descriptors (`MtpDescriptors.cpp`) to
//! `/dev/usb-ffs/mtp/ep0`, immediately signals `sys.usb.ffs.mtp.ready=1` so
//! `init.recovery.qcom.rc` can bind `mtp,adb` (VID `18D1`, PID `4EE2`) without ever
//! blocking ADB, and exposes both Internal Storage (`/data/media/0` or `/sdcard`)
//! and Recovery `/tmp` over MTP for instant Linux (`kio-mtp`/`gvfs-mtp`/`libmtp`)
//! and Windows Explorer file discovery.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const FFS_MTP_EP0: &str = "/dev/usb-ffs/mtp/ep0";
const FFS_MTP_EP_IN: &str = "/dev/usb-ffs/mtp/ep1";
const FFS_MTP_EP_OUT: &str = "/dev/usb-ffs/mtp/ep2";
const FFS_MTP_EP_INTR: &str = "/dev/usb-ffs/mtp/ep3";

// FunctionFS constants (linux/usb/functionfs.h)
const FUNCTIONFS_DESCRIPTORS_MAGIC_V2: u32 = 3;
const FUNCTIONFS_STRINGS_MAGIC: u32 = 2;
const FUNCTIONFS_HAS_FS_DESC: u32 = 1;
const FUNCTIONFS_HAS_HS_DESC: u32 = 2;
const FUNCTIONFS_HAS_SS_DESC: u32 = 4;
const FUNCTIONFS_HAS_MS_OS_DESC: u32 = 8;

const FUNCTIONFS_SETUP: u8 = 4;

// MTP container types
const MTP_CONTAINER_COMMAND: u16 = 1;
const MTP_CONTAINER_DATA: u16 = 2;
const MTP_CONTAINER_RESPONSE: u16 = 3;

// MTP operation codes
const OP_GET_DEVICE_INFO: u16 = 0x1001;
const OP_OPEN_SESSION: u16 = 0x1002;
const OP_CLOSE_SESSION: u16 = 0x1003;
const OP_GET_STORAGE_IDS: u16 = 0x1004;
const OP_GET_STORAGE_INFO: u16 = 0x1005;
const OP_GET_NUM_OBJECTS: u16 = 0x1006;
const OP_GET_OBJECT_HANDLES: u16 = 0x1007;
const OP_GET_OBJECT_INFO: u16 = 0x1008;
const OP_GET_OBJECT: u16 = 0x1009;
const OP_DELETE_OBJECT: u16 = 0x100B;
const OP_SEND_OBJECT_INFO: u16 = 0x100C;
const OP_SEND_OBJECT: u16 = 0x100D;
const OP_GET_DEVICE_PROP_DESC: u16 = 0x1014;
const OP_GET_DEVICE_PROP_VALUE: u16 = 0x1015;
const OP_GET_PARTIAL_OBJECT: u16 = 0x101B;
const OP_GET_OBJECT_PROPS_SUPPORTED: u16 = 0x9801;
const OP_GET_OBJECT_PROP_DESC: u16 = 0x9802;
const OP_GET_OBJECT_PROP_VALUE: u16 = 0x9803;
const OP_SET_OBJECT_PROP_VALUE: u16 = 0x9804;
const OP_GET_OBJECT_PROP_LIST: u16 = 0x9805;
const OP_SEND_OBJECT_PROP_LIST: u16 = 0x9808;

// MTP response codes
const RESP_OK: u16 = 0x2001;
const RESP_GENERAL_ERROR: u16 = 0x2002;
const RESP_SESSION_NOT_OPEN: u16 = 0x2003;
const RESP_OPERATION_NOT_SUPPORTED: u16 = 0x2005;
const RESP_PARAMETER_NOT_SUPPORTED: u16 = 0x2006;
const RESP_INVALID_STORAGE_ID: u16 = 0x2008;
const RESP_INVALID_OBJECT_HANDLE: u16 = 0x2009;
const RESP_DEVICE_PROP_NOT_SUPPORTED: u16 = 0x200A;
const RESP_ACCESS_DENIED: u16 = 0x200F;
const RESP_SESSION_ALREADY_OPEN: u16 = 0x201E;
const RESP_INVALID_OBJECT_PROP_CODE: u16 = 0xA801;
const RESP_OBJECT_PROP_NOT_SUPPORTED: u16 = 0xA80A;

// MTP object formats & properties
const FMT_UNDEFINED: u16 = 0x3000;
const FMT_ASSOCIATION: u16 = 0x3001;

const PROP_STORAGE_ID: u16 = 0xDC01;
const PROP_OBJECT_FORMAT: u16 = 0xDC02;
const PROP_PROTECTION_STATUS: u16 = 0xDC03;
const PROP_OBJECT_SIZE: u16 = 0xDC04;
const PROP_OBJECT_FILE_NAME: u16 = 0xDC07;
const PROP_DATE_MODIFIED: u16 = 0xDC09;
const PROP_PARENT_OBJECT: u16 = 0xDC0B;
const PROP_PERSISTENT_UID: u16 = 0xDC41;
const PROP_NAME: u16 = 0xDC44;
const DEV_PROP_FRIENDLY_NAME: u16 = 0xD402;

const TYPE_UINT16: u16 = 0x0004;
const TYPE_UINT32: u16 = 0x0006;
const TYPE_UINT64: u16 = 0x0008;
const TYPE_UINT128: u16 = 0x000A;
const TYPE_STR: u16 = 0xFFFF;

const STORAGE_INTERNAL: u32 = 0x0001_0001;
const STORAGE_TMP: u32 = 0x0002_0001;
const STORAGE_USB_OTG: u32 = 0x0003_0001;
const ROOT_PARENT: u32 = 0xFFFF_FFFF;

const SUPPORTED_OPS: &[u16] = &[
    OP_GET_DEVICE_INFO,
    OP_OPEN_SESSION,
    OP_CLOSE_SESSION,
    OP_GET_STORAGE_IDS,
    OP_GET_STORAGE_INFO,
    OP_GET_NUM_OBJECTS,
    OP_GET_OBJECT_HANDLES,
    OP_GET_OBJECT_INFO,
    OP_GET_OBJECT,
    OP_DELETE_OBJECT,
    OP_SEND_OBJECT_INFO,
    OP_SEND_OBJECT,
    OP_GET_DEVICE_PROP_DESC,
    OP_GET_DEVICE_PROP_VALUE,
    OP_GET_PARTIAL_OBJECT,
    OP_GET_OBJECT_PROPS_SUPPORTED,
    OP_GET_OBJECT_PROP_DESC,
    OP_GET_OBJECT_PROP_VALUE,
    OP_SET_OBJECT_PROP_VALUE,
    OP_GET_OBJECT_PROP_LIST,
    OP_SEND_OBJECT_PROP_LIST,
];

const SUPPORTED_OBJ_PROPS: &[u16] = &[
    PROP_STORAGE_ID,
    PROP_OBJECT_FORMAT,
    PROP_PROTECTION_STATUS,
    PROP_OBJECT_SIZE,
    PROP_OBJECT_FILE_NAME,
    PROP_DATE_MODIFIED,
    PROP_PARENT_OBJECT,
    PROP_PERSISTENT_UID,
    PROP_NAME,
];

// Build exact AOSP `mtp_desc_v2` FunctionFS descriptors (`MtpDescriptors.cpp`).
pub fn build_mtp_desc_v2() -> Vec<u8> {
    let mut d = Vec::with_capacity(160);
    // Header placeholder (magic, length, flags) + 4 counts (fs, hs, ss, os)
    d.extend_from_slice(&FUNCTIONFS_DESCRIPTORS_MAGIC_V2.to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes()); // patched at end
    let flags = FUNCTIONFS_HAS_FS_DESC
        | FUNCTIONFS_HAS_HS_DESC
        | FUNCTIONFS_HAS_SS_DESC
        | FUNCTIONFS_HAS_MS_OS_DESC;
    d.extend_from_slice(&flags.to_le_bytes());
    d.extend_from_slice(&4u32.to_le_bytes()); // fs_count
    d.extend_from_slice(&4u32.to_le_bytes()); // hs_count
    d.extend_from_slice(&7u32.to_le_bytes()); // ss_count
    d.extend_from_slice(&1u32.to_le_bytes()); // os_count

    let push_intf = |buf: &mut Vec<u8>| {
        // usb_interface_descriptor (9 bytes): Still Image (0x06), SubClass 1, Protocol 1, iInterface 1
        buf.extend_from_slice(&[9, 4, 0, 0, 3, 6, 1, 1, 1]);
    };
    let push_ep = |buf: &mut Vec<u8>, addr: u8, attr: u8, max_pkt: u16, interval: u8| {
        // usb_endpoint_descriptor_no_audio (7 bytes)
        buf.push(7);
        buf.push(5);
        buf.push(addr);
        buf.push(attr);
        buf.extend_from_slice(&max_pkt.to_le_bytes());
        buf.push(interval);
    };
    let push_ss_comp = |buf: &mut Vec<u8>, max_burst: u8| {
        // usb_ss_ep_comp_descriptor (6 bytes)
        buf.extend_from_slice(&[6, 0x30, max_burst, 0, 0, 0]);
    };

    // FS descriptors (4)
    push_intf(&mut d);
    push_ep(&mut d, 0x81, 2, 64, 0); // bulk IN
    push_ep(&mut d, 0x02, 2, 64, 0); // bulk OUT
    push_ep(&mut d, 0x83, 3, 28, 6); // intr IN

    // HS descriptors (4)
    push_intf(&mut d);
    push_ep(&mut d, 0x81, 2, 512, 0);
    push_ep(&mut d, 0x02, 2, 512, 0);
    push_ep(&mut d, 0x83, 3, 28, 6);

    // SS descriptors (7)
    push_intf(&mut d);
    push_ep(&mut d, 0x81, 2, 1024, 0);
    push_ss_comp(&mut d, 6);
    push_ep(&mut d, 0x02, 2, 1024, 0);
    push_ss_comp(&mut d, 6);
    push_ep(&mut d, 0x83, 3, 28, 6);
    push_ss_comp(&mut d, 0);

    // usb_os_desc_header (11 bytes packed, linux/usb/functionfs.h):
    // u8 interface=0 (matches bInterfaceNumber=0), le32 dwLength=11+24=35,
    // le16 bcdVersion=0x0001 (kernel f_fs.c requires le16_to_cpu(bcdVersion) == 1!),
    // le16 wIndex=4, u8 bCount=1, u8 Reserved=0
    d.push(0);
    d.extend_from_slice(&35u32.to_le_bytes());
    d.extend_from_slice(&0x0001u16.to_le_bytes());
    d.extend_from_slice(&4u16.to_le_bytes());
    d.push(1);
    d.push(0);

    // usb_ext_compat_desc (24 bytes): bFirstInterfaceNumber=0, Reserved1=1, CompatibleID="MTP\0\0\0\0\0", SubCompatibleID[8]=0, Reserved2[6]=0
    d.push(0); // bFirstInterfaceNumber
    d.push(1); // Reserved1 (1 byte in kernel usb_ext_compat_desc: u8 bFirstInterfaceNumber, u8 Reserved1, u8 CompatibleID[8], u8 SubCompatibleID[8], u8 Reserved2[6] -> 24 bytes)
    d.extend_from_slice(b"MTP\0\0\0\0\0");
    d.extend_from_slice(&[0u8; 8]);
    d.extend_from_slice(&[0u8; 6]);

    let total_len = d.len() as u32;
    d[4..8].copy_from_slice(&total_len.to_le_bytes());
    d
}

/// Fallback FunctionFS V2 descriptors (FS + HS + SS, without MS OS desc) in case
/// kernel `ffs_do_os_desc` rejects MS OS descriptors.
pub fn build_mtp_desc_v2_no_os() -> Vec<u8> {
    let full = build_mtp_desc_v2();
    // Strip os_count (4 bytes at offset 24..28) and trailing os_header+os_desc (35 bytes)
    let mut d = Vec::with_capacity(full.len() - 39);
    d.extend_from_slice(&FUNCTIONFS_DESCRIPTORS_MAGIC_V2.to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes()); // patched below
    let flags = FUNCTIONFS_HAS_FS_DESC | FUNCTIONFS_HAS_HS_DESC | FUNCTIONFS_HAS_SS_DESC;
    d.extend_from_slice(&flags.to_le_bytes());
    d.extend_from_slice(&4u32.to_le_bytes()); // fs_count
    d.extend_from_slice(&4u32.to_le_bytes()); // hs_count
    d.extend_from_slice(&7u32.to_le_bytes()); // ss_count
    // Copy FS (30) + HS (30) + SS (48) descriptors verbatim from full[28..136]
    d.extend_from_slice(&full[28..136]);
    let total_len = d.len() as u32;
    d[4..8].copy_from_slice(&total_len.to_le_bytes());
    d
}

/// Legacy FunctionFS V1 descriptors (FS + HS), matching AOSP `mtp_desc_v1` fallback.
pub fn build_mtp_desc_v1() -> Vec<u8> {
    const FUNCTIONFS_DESCRIPTORS_MAGIC: u32 = 1;
    let full = build_mtp_desc_v2();
    let mut d = Vec::with_capacity(16 + 60);
    d.extend_from_slice(&FUNCTIONFS_DESCRIPTORS_MAGIC.to_le_bytes());
    d.extend_from_slice(&0u32.to_le_bytes()); // patched below
    d.extend_from_slice(&4u32.to_le_bytes()); // fs_count
    d.extend_from_slice(&4u32.to_le_bytes()); // hs_count
    // Copy FS (30) + HS (30) from full[28..88]
    d.extend_from_slice(&full[28..88]);
    let total_len = d.len() as u32;
    d[4..8].copy_from_slice(&total_len.to_le_bytes());
    d
}

pub fn build_mtp_strings() -> Vec<u8> {
    let mut s = Vec::with_capacity(24);
    s.extend_from_slice(&FUNCTIONFS_STRINGS_MAGIC.to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes()); // patched below
    s.extend_from_slice(&1u32.to_le_bytes()); // str_count
    s.extend_from_slice(&1u32.to_le_bytes()); // lang_count
    s.extend_from_slice(&0x0409u16.to_le_bytes()); // en-US
    s.extend_from_slice(b"MTP\0");
    let total_len = s.len() as u32;
    s[4..8].copy_from_slice(&total_len.to_le_bytes());
    s
}

fn setprop(key: &str, val: &str) {
    let _ = Command::new("/system/bin/setprop").args([key, val]).status();
}

fn read_serial() -> String {
    if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
        for tok in cmdline.split_whitespace() {
            if let Some(s) = tok.strip_prefix("androidboot.serialno=") {
                if !s.is_empty() {
                    return s.to_string();
                }
            }
        }
    }
    "yasvara-pulih".to_string()
}

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut Vec<u8>, v: u64) {
    b.extend_from_slice(&v.to_le_bytes());
}
fn put_u16_array(b: &mut Vec<u8>, items: &[u16]) {
    put_u32(b, items.len() as u32);
    for &x in items {
        put_u16(b, x);
    }
}
fn put_u32_array(b: &mut Vec<u8>, items: &[u32]) {
    put_u32(b, items.len() as u32);
    for &x in items {
        put_u32(b, x);
    }
}
fn put_mtp_str(b: &mut Vec<u8>, s: &str) {
    if s.is_empty() {
        b.push(0);
        return;
    }
    let mut u16s: Vec<u16> = s.encode_utf16().collect();
    if u16s.len() > 254 {
        u16s.truncate(254);
    }
    b.push((u16s.len() + 1) as u8);
    for cu in u16s {
        put_u16(b, cu);
    }
    put_u16(b, 0);
}

fn parse_mtp_str(data: &[u8], off: &mut usize) -> String {
    if *off >= data.len() {
        return String::new();
    }
    let count = data[*off] as usize;
    *off += 1;
    if count == 0 {
        return String::new();
    }
    let bytes_needed = count * 2;
    if *off + bytes_needed > data.len() {
        *off = data.len();
        return String::new();
    }
    let mut u16s = Vec::with_capacity(count);
    for i in 0..count {
        let cu = u16::from_le_bytes([data[*off + i * 2], data[*off + i * 2 + 1]]);
        if cu != 0 {
            u16s.push(cu);
        }
    }
    *off += bytes_needed;
    String::from_utf16_lossy(&u16s)
}

#[derive(Clone)]
struct ObjEntry {
    storage_id: u32,
    parent: u32,
    path: PathBuf,
    is_dir: bool,
}

struct PendingSend {
    handle: u32,
    path: PathBuf,
    expected_size: u64,
}

struct MtpState {
    session_open: bool,
    serial: String,
    next_handle: u32,
    handles: HashMap<u32, ObjEntry>,
    path_to_handle: HashMap<PathBuf, u32>,
    pending_send: Option<PendingSend>,
}

impl MtpState {
    fn new() -> Self {
        Self {
            session_open: false,
            serial: read_serial(),
            next_handle: 1,
            handles: HashMap::new(),
            path_to_handle: HashMap::new(),
            pending_send: None,
        }
    }

    fn internal_root() -> Option<PathBuf> {
        for cand in ["/data/media/0", "/sdcard"] {
            let p = Path::new(cand);
            if p.is_dir() && fs::read_dir(p).is_ok() {
                return Some(p.to_path_buf());
            }
        }
        None
    }

    fn storage_root(&self, storage_id: u32) -> Option<PathBuf> {
        match storage_id {
            STORAGE_INTERNAL => Self::internal_root(),
            STORAGE_USB_OTG => {
                if crate::otg::is_otg_mounted() {
                    Some(PathBuf::from(crate::otg::OTG_MOUNT_POINT))
                } else {
                    None
                }
            }
            STORAGE_TMP => {
                let p = Path::new("/tmp");
                if p.is_dir() {
                    Some(p.to_path_buf())
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn active_storages(&self) -> Vec<u32> {
        let mut out = Vec::new();
        if Self::internal_root().is_some() {
            out.push(STORAGE_INTERNAL);
        }
        if crate::otg::is_otg_mounted() {
            out.push(STORAGE_USB_OTG);
        }
        if Path::new("/tmp").is_dir() {
            out.push(STORAGE_TMP);
        }
        out
    }

    fn intern(&mut self, storage_id: u32, parent: u32, path: PathBuf, is_dir: bool) -> u32 {
        if let Some(&h) = self.path_to_handle.get(&path) {
            return h;
        }
        let h = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        self.path_to_handle.insert(path.clone(), h);
        self.handles.insert(
            h,
            ObjEntry {
                storage_id,
                parent,
                path,
                is_dir,
            },
        );
        h
    }

    fn list_handles(&mut self, storage_id: u32, parent: u32) -> Vec<u32> {
        let targets: Vec<u32> = if storage_id == 0xFFFF_FFFF {
            self.active_storages()
        } else {
            vec![storage_id]
        };

        let mut result = Vec::new();
        for sid in targets {
            let dir_path = if parent == 0 || parent == ROOT_PARENT {
                match self.storage_root(sid) {
                    Some(r) => r,
                    None => continue,
                }
            } else {
                match self.handles.get(&parent) {
                    Some(e) if e.storage_id == sid && e.is_dir => e.path.clone(),
                    _ => continue,
                }
            };
            let parent_field = if parent == ROOT_PARENT { 0 } else { parent };
            if let Ok(rd) = fs::read_dir(&dir_path) {
                let mut entries: Vec<(PathBuf, bool)> = rd
                    .filter_map(|e| e.ok())
                    .filter_map(|e| {
                        let md = e.metadata().ok()?;
                        if md.is_file() || md.is_dir() {
                            Some((e.path(), md.is_dir()))
                        } else {
                            None
                        }
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (p, is_dir) in entries {
                    let h = self.intern(sid, parent_field, p, is_dir);
                    result.push(h);
                }
            }
        }
        result
    }

    fn encode_device_info(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(256);
        put_u16(&mut b, 100); // StandardVersion 1.00
        put_u32(&mut b, 6); // MTPVendorExtensionID = Microsoft
        put_u16(&mut b, 100); // MTPVersion 1.00
        put_mtp_str(&mut b, "microsoft.com: 1.0; android.com: 1.0;");
        put_u16(&mut b, 0); // FunctionalMode
        put_u16_array(&mut b, SUPPORTED_OPS);
        put_u16_array(&mut b, &[]); // EventsSupported
        put_u16_array(&mut b, &[DEV_PROP_FRIENDLY_NAME]);
        put_u16_array(&mut b, &[]); // CaptureFormats
        put_u16_array(&mut b, &[FMT_UNDEFINED, FMT_ASSOCIATION]);
        put_mtp_str(&mut b, "Xiaomi");
        put_mtp_str(&mut b, "POCO F7 (Pulih)");
        put_mtp_str(&mut b, "1.0");
        put_mtp_str(&mut b, &self.serial);
        b
    }

    fn encode_storage_info(&self, storage_id: u32) -> Option<Vec<u8>> {
        let root = self.storage_root(storage_id)?;
        let (max_cap, free_cap) = statvfs_bytes(&root);
        let desc = match storage_id {
            STORAGE_INTERNAL => "Internal Storage",
            STORAGE_USB_OTG => "USB OTG",
            STORAGE_TMP => "Recovery /tmp",
            _ => "Storage",
        };
        let mut b = Vec::with_capacity(128);
        put_u16(&mut b, 0x0003); // Fixed RAM
        put_u16(&mut b, 0x0002); // Generic Hierarchical
        put_u16(&mut b, 0x0000); // Read-Write
        put_u64(&mut b, max_cap);
        put_u64(&mut b, free_cap);
        put_u32(&mut b, 0xFFFF_FFFF); // FreeSpaceInImages
        put_mtp_str(&mut b, desc);
        put_mtp_str(&mut b, "");
        Some(b)
    }

    fn encode_object_info(&self, handle: u32) -> Option<Vec<u8>> {
        let entry = self.handles.get(&handle)?;
        let md = fs::metadata(&entry.path).ok()?;
        let size32 = if entry.is_dir {
            0u32
        } else {
            md.len().min(u32::MAX as u64) as u32
        };
        let name = entry
            .path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut b = Vec::with_capacity(128);
        put_u32(&mut b, entry.storage_id);
        put_u16(&mut b, if entry.is_dir { FMT_ASSOCIATION } else { FMT_UNDEFINED });
        put_u16(&mut b, 0); // ProtectionStatus
        put_u32(&mut b, size32);
        put_u16(&mut b, 0); // ThumbFormat
        put_u32(&mut b, 0); // ThumbCompressedSize
        put_u32(&mut b, 0); // ThumbPixWidth
        put_u32(&mut b, 0); // ThumbPixHeight
        put_u32(&mut b, 0); // ImagePixWidth
        put_u32(&mut b, 0); // ImagePixHeight
        put_u32(&mut b, 0); // ImageBitDepth
        put_u32(&mut b, entry.parent);
        put_u16(&mut b, if entry.is_dir { 0x0001 } else { 0 }); // AssociationType: GenericFolder
        put_u32(&mut b, 0); // AssociationDesc
        put_u32(&mut b, 0); // SequenceNumber
        put_mtp_str(&mut b, &name);
        put_mtp_str(&mut b, ""); // DateCreated
        put_mtp_str(&mut b, ""); // DateModified
        put_mtp_str(&mut b, ""); // Keywords
        Some(b)
    }

    fn encode_object_prop_value(&self, handle: u32, prop: u16) -> Option<Vec<u8>> {
        let entry = self.handles.get(&handle)?;
        let md = fs::metadata(&entry.path).ok()?;
        let name = entry
            .path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut b = Vec::new();
        match prop {
            PROP_STORAGE_ID => put_u32(&mut b, entry.storage_id),
            PROP_OBJECT_FORMAT => {
                put_u16(&mut b, if entry.is_dir { FMT_ASSOCIATION } else { FMT_UNDEFINED })
            }
            PROP_PROTECTION_STATUS => put_u16(&mut b, 0),
            PROP_OBJECT_SIZE => put_u64(&mut b, if entry.is_dir { 0 } else { md.len() }),
            PROP_OBJECT_FILE_NAME | PROP_NAME => put_mtp_str(&mut b, &name),
            PROP_DATE_MODIFIED => put_mtp_str(&mut b, ""),
            PROP_PARENT_OBJECT => put_u32(&mut b, entry.parent),
            PROP_PERSISTENT_UID => {
                put_u64(&mut b, handle as u64);
                put_u64(&mut b, md.ino());
            }
            _ => return None,
        }
        Some(b)
    }

    fn encode_object_prop_desc(prop: u16) -> Option<Vec<u8>> {
        let (dtype, get_set): (u16, u8) = match prop {
            PROP_STORAGE_ID => (TYPE_UINT32, 0),
            PROP_OBJECT_FORMAT => (TYPE_UINT16, 0),
            PROP_PROTECTION_STATUS => (TYPE_UINT16, 0),
            PROP_OBJECT_SIZE => (TYPE_UINT64, 0),
            PROP_OBJECT_FILE_NAME => (TYPE_STR, 1),
            PROP_DATE_MODIFIED => (TYPE_STR, 0),
            PROP_PARENT_OBJECT => (TYPE_UINT32, 0),
            PROP_PERSISTENT_UID => (TYPE_UINT128, 0),
            PROP_NAME => (TYPE_STR, 1),
            _ => return None,
        };
        let mut b = Vec::with_capacity(32);
        put_u16(&mut b, prop);
        put_u16(&mut b, dtype);
        b.push(get_set);
        match dtype {
            TYPE_UINT16 => put_u16(&mut b, 0),
            TYPE_UINT32 => put_u32(&mut b, 0),
            TYPE_UINT64 => put_u64(&mut b, 0),
            TYPE_UINT128 => {
                put_u64(&mut b, 0);
                put_u64(&mut b, 0);
            }
            TYPE_STR => b.push(0),
            _ => {}
        }
        put_u32(&mut b, 0); // GroupCode
        b.push(0); // FormFlag = None
        Some(b)
    }

    fn encode_object_prop_list(&self, handle: u32, prop_code: u32) -> Option<Vec<u8>> {
        let props: Vec<u16> = if prop_code == 0xFFFF_FFFF || prop_code == 0 {
            SUPPORTED_OBJ_PROPS.to_vec()
        } else {
            vec![prop_code as u16]
        };
        let mut tuples = Vec::new();
        let mut count = 0u32;
        for &p in &props {
            let Some(val) = self.encode_object_prop_value(handle, p) else {
                continue;
            };
            let dtype = match p {
                PROP_STORAGE_ID | PROP_PARENT_OBJECT => TYPE_UINT32,
                PROP_OBJECT_FORMAT | PROP_PROTECTION_STATUS => TYPE_UINT16,
                PROP_OBJECT_SIZE => TYPE_UINT64,
                PROP_PERSISTENT_UID => TYPE_UINT128,
                _ => TYPE_STR,
            };
            put_u32(&mut tuples, handle);
            put_u16(&mut tuples, p);
            put_u16(&mut tuples, dtype);
            tuples.extend_from_slice(&val);
            count += 1;
        }
        let mut b = Vec::with_capacity(4 + tuples.len());
        put_u32(&mut b, count);
        b.extend_from_slice(&tuples);
        Some(b)
    }
}

fn statvfs_bytes(path: &Path) -> (u64, u64) {
    use std::ffi::CString;
    let Ok(cpath) = CString::new(path.to_string_lossy().as_bytes()) else {
        return (0, 0);
    };
    #[repr(C)]
    struct Statvfs {
        f_bsize: usize,
        f_frsize: usize,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: usize,
        f_flag: usize,
        f_namemax: usize,
        __f_spare: [i32; 6],
    }
    extern "C" {
        fn statvfs(path: *const std::ffi::c_char, buf: *mut Statvfs) -> i32;
    }
    let mut st: Statvfs = unsafe { std::mem::zeroed() };
    if unsafe { statvfs(cpath.as_ptr(), &mut st) } == 0 {
        let unit = if st.f_frsize > 0 {
            st.f_frsize as u64
        } else {
            st.f_bsize as u64
        };
        (
            st.f_blocks.saturating_mul(unit),
            st.f_bavail.saturating_mul(unit),
        )
    } else {
        (0, 0)
    }
}

fn write_container(ep_in: &mut File, ctype: u16, code: u16, tx_id: u32, payload: &[u8]) -> std::io::Result<()> {
    let total = 12u32.saturating_add(payload.len().min(u32::MAX as usize - 12) as u32);
    let mut buf = Vec::with_capacity(12 + payload.len());
    put_u32(&mut buf, total);
    put_u16(&mut buf, ctype);
    put_u16(&mut buf, code);
    put_u32(&mut buf, tx_id);
    buf.extend_from_slice(payload);
    ep_in.write_all(&buf)
}

fn write_response(ep_in: &mut File, code: u16, tx_id: u32, params: &[u32]) -> std::io::Result<()> {
    let mut p = Vec::with_capacity(params.len() * 4);
    for &x in params {
        put_u32(&mut p, x);
    }
    write_container(ep_in, MTP_CONTAINER_RESPONSE, code, tx_id, &p)
}

fn send_file_data(ep_in: &mut File, code: u16, tx_id: u32, path: &Path, offset: u64, max_len: Option<u64>) -> std::io::Result<()> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let start = offset.min(file_len);
    let avail = file_len - start;
    let to_send = max_len.map(|m| m.min(avail)).unwrap_or(avail);
    if start > 0 {
        f.seek(SeekFrom::Start(start))?;
    }

    let hdr_len: u32 = if to_send + 12 >= u32::MAX as u64 {
        0xFFFF_FFFF
    } else {
        (to_send + 12) as u32
    };
    let mut chunk = vec![0u8; 64 * 1024];
    chunk[0..4].copy_from_slice(&hdr_len.to_le_bytes());
    chunk[4..6].copy_from_slice(&MTP_CONTAINER_DATA.to_le_bytes());
    chunk[6..8].copy_from_slice(&code.to_le_bytes());
    chunk[8..12].copy_from_slice(&tx_id.to_le_bytes());

    let mut remaining = to_send;
    let first_take = remaining.min((chunk.len() - 12) as u64) as usize;
    let mut n_first = 0usize;
    while n_first < first_take {
        let r = f.read(&mut chunk[12 + n_first..12 + first_take])?;
        if r == 0 {
            break;
        }
        n_first += r;
    }
    ep_in.write_all(&chunk[..12 + n_first])?;
    remaining = remaining.saturating_sub(n_first as u64);

    while remaining > 0 {
        let want = remaining.min(chunk.len() as u64) as usize;
        let r = f.read(&mut chunk[..want])?;
        if r == 0 {
            break;
        }
        ep_in.write_all(&chunk[..r])?;
        remaining -= r as u64;
    }
    // Send ZLP if total transfer length is an exact multiple of 512/1024 and header was 0xFFFFFFFF
    if hdr_len == 0xFFFF_FFFF && (to_send + 12) % 512 == 0 {
        let _ = ep_in.write(&[]);
    }
    Ok(())
}

fn read_data_packet(ep_out: &mut File) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 64 * 1024];
    let n = ep_out.read(&mut buf)?;
    if n < 12 {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short data pkt"));
    }
    let total_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut out = buf[12..n].to_vec();
    while total_len != 0xFFFF_FFFF && out.len() + 12 < total_len {
        let r = ep_out.read(&mut buf)?;
        if r == 0 {
            break;
        }
        out.extend_from_slice(&buf[..r]);
    }
    Ok(out)
}

/// Resolves the exact byte count to read for `OP_SEND_OBJECT`, safely handling
/// files >= 4 GiB where 32-bit `total_len` is `0xFFFF_FFFF` or wraps modulo 2^32.
fn resolve_send_target_bytes(total_len: u32, expected_size: u64) -> Option<u64> {
    if expected_size >= (u32::MAX as u64) {
        if expected_size == u32::MAX as u64 {
            // 0xFFFF_FFFF sentinel from 32-bit SendObjectInfo means unknown >= 4 GiB:
            // stream until USB short packet or ZLP.
            None
        } else {
            // Exact 64-bit size from OP_SEND_OBJECT_PROP_LIST (>= 4 GiB).
            Some(expected_size)
        }
    } else if total_len == 0xFFFF_FFFF {
        if expected_size > 0 {
            Some(expected_size)
        } else {
            None
        }
    } else {
        Some((total_len as u64).saturating_sub(12))
    }
}

/// Parses an MTP `ObjectPropList` payload sent with `OP_SEND_OBJECT_PROP_LIST` (0x9808)
/// and extracts `PROP_OBJECT_FILE_NAME` (0xDC07) or `PROP_NAME` (0xDC44).
fn parse_send_object_prop_list_name(data: &[u8]) -> Option<String> {
    if data.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let mut off = 4usize;
    let mut fallback_name: Option<String> = None;

    for _ in 0..count {
        if off + 8 > data.len() {
            break;
        }
        let prop = u16::from_le_bytes([data[off + 4], data[off + 5]]);
        let dtype = u16::from_le_bytes([data[off + 6], data[off + 7]]);
        off += 8;

        match dtype {
            TYPE_STR => {
                let val = parse_mtp_str(data, &mut off);
                if prop == PROP_OBJECT_FILE_NAME && !val.is_empty() {
                    return Some(val);
                } else if prop == PROP_NAME && !val.is_empty() && fallback_name.is_none() {
                    fallback_name = Some(val);
                }
            }
            0x0001 | 0x0002 => off = off.saturating_add(1),
            0x0003 | 0x0004 => off = off.saturating_add(2),
            0x0005 | 0x0006 => off = off.saturating_add(4),
            0x0007 | 0x0008 => off = off.saturating_add(8),
            0x0009 | 0x000A => off = off.saturating_add(16),
            0x4001..=0x400A => {
                if off + 4 > data.len() {
                    break;
                }
                let n = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
                    as usize;
                off += 4;
                let elem_sz = match dtype & 0x000F {
                    1 | 2 => 1,
                    3 | 4 => 2,
                    5 | 6 => 4,
                    7 | 8 => 8,
                    9 | 10 => 16,
                    _ => 1,
                };
                off = off.saturating_add(n.saturating_mul(elem_sz));
            }
            _ => break,
        }
    }
    fallback_name
}

fn recv_file_data(ep_out: &mut File, path: &Path, expected_size: u64) -> std::io::Result<()> {
    let raw = File::create(path)?;
    let mut f = BufWriter::with_capacity(1024 * 1024, raw);
    let mut buf = vec![0u8; 256 * 1024];
    let n = ep_out.read(&mut buf)?;
    if n < 12 {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short send_object"));
    }
    let total_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let target_bytes = resolve_send_target_bytes(total_len, expected_size);
    let mut written = (n - 12) as u64;
    f.write_all(&buf[12..n])?;

    loop {
        if let Some(t) = target_bytes {
            if written >= t {
                break;
            }
        }
        let r = ep_out.read(&mut buf)?;
        if r == 0 {
            break;
        }
        f.write_all(&buf[..r])?;
        written += r as u64;
        if target_bytes.is_none() && r < 512 {
            break;
        }
    }
    f.flush()?;
    f.get_ref().sync_data()?;
    Ok(())
}

fn spawn_ep0_control_thread(ep0: File, running: Arc<AtomicBool>) {
    thread::spawn(move || {
        let mut f = ep0;
        let mut ev = [0u8; 12]; // sizeof(struct usb_functionfs_event) == 12
        while running.load(Ordering::Relaxed) {
            match f.read(&mut ev) {
                Ok(n) if n == 12 => {
                    let ev_type = ev[8];
                    if ev_type == FUNCTIONFS_SETUP {
                        // struct usb_ctrlrequest is ev[0..8]
                        let b_request_type = ev[0];
                        let b_request = ev[1];
                        let w_length = u16::from_le_bytes([ev[6], ev[7]]);
                        if b_request == 0x67 && (b_request_type & 0x80) != 0 {
                            // MTP_REQ_GET_DEVICE_STATUS -> 4 bytes: len=4, code=0x2001 (OK)
                            let status = [4u8, 0, 0x01, 0x20];
                            let _ = f.write_all(&status);
                        } else if (b_request_type & 0x80) == 0 && w_length > 0 {
                            let mut sink = vec![0u8; w_length as usize];
                            let _ = f.read(&mut sink);
                        } else if (b_request_type & 0x80) != 0 {
                            let _ = f.write(&[]);
                        } else {
                            // ACK zero-length OUT control transfer
                            let _ = f.read(&mut []);
                        }
                    }
                }
                Ok(_) => thread::sleep(Duration::from_millis(20)),
                Err(_) => thread::sleep(Duration::from_millis(50)),
            }
        }
    });
}

fn handle_command(
    state: &mut MtpState,
    ep_in: &mut File,
    ep_out: &mut File,
    op: u16,
    tx_id: u32,
    params: &[u32],
) -> std::io::Result<()> {
    let p = |i: usize| -> u32 { params.get(i).copied().unwrap_or(0) };

    match op {
        OP_GET_DEVICE_INFO => {
            let info = state.encode_device_info();
            write_container(ep_in, MTP_CONTAINER_DATA, op, tx_id, &info)?;
            write_response(ep_in, RESP_OK, tx_id, &[])
        }
        OP_OPEN_SESSION => {
            if state.session_open {
                write_response(ep_in, RESP_SESSION_ALREADY_OPEN, tx_id, &[])
            } else {
                state.session_open = true;
                write_response(ep_in, RESP_OK, tx_id, &[])
            }
        }
        OP_CLOSE_SESSION => {
            state.session_open = false;
            state.pending_send = None;
            write_response(ep_in, RESP_OK, tx_id, &[])
        }
        OP_GET_STORAGE_IDS => {
            let mut b = Vec::new();
            put_u32_array(&mut b, &state.active_storages());
            write_container(ep_in, MTP_CONTAINER_DATA, op, tx_id, &b)?;
            write_response(ep_in, RESP_OK, tx_id, &[])
        }
        OP_GET_STORAGE_INFO => match state.encode_storage_info(p(0)) {
            Some(info) => {
                write_container(ep_in, MTP_CONTAINER_DATA, op, tx_id, &info)?;
                write_response(ep_in, RESP_OK, tx_id, &[])
            }
            None => write_response(ep_in, RESP_INVALID_STORAGE_ID, tx_id, &[]),
        },
        OP_GET_NUM_OBJECTS => {
            let list = state.list_handles(p(0), p(2));
            write_response(ep_in, RESP_OK, tx_id, &[list.len() as u32])
        }
        OP_GET_OBJECT_HANDLES => {
            let list = state.list_handles(p(0), p(2));
            let mut b = Vec::with_capacity(4 + list.len() * 4);
            put_u32_array(&mut b, &list);
            write_container(ep_in, MTP_CONTAINER_DATA, op, tx_id, &b)?;
            write_response(ep_in, RESP_OK, tx_id, &[])
        }
        OP_GET_OBJECT_INFO => match state.encode_object_info(p(0)) {
            Some(info) => {
                write_container(ep_in, MTP_CONTAINER_DATA, op, tx_id, &info)?;
                write_response(ep_in, RESP_OK, tx_id, &[])
            }
            None => write_response(ep_in, RESP_INVALID_OBJECT_HANDLE, tx_id, &[]),
        },
        OP_GET_OBJECT => {
            let Some(entry) = state.handles.get(&p(0)).cloned() else {
                return write_response(ep_in, RESP_INVALID_OBJECT_HANDLE, tx_id, &[]);
            };
            if entry.is_dir {
                return write_response(ep_in, RESP_GENERAL_ERROR, tx_id, &[]);
            }
            match send_file_data(ep_in, op, tx_id, &entry.path, 0, None) {
                Ok(()) => write_response(ep_in, RESP_OK, tx_id, &[]),
                Err(_) => write_response(ep_in, RESP_GENERAL_ERROR, tx_id, &[]),
            }
        }
        OP_GET_PARTIAL_OBJECT => {
            let Some(entry) = state.handles.get(&p(0)).cloned() else {
                return write_response(ep_in, RESP_INVALID_OBJECT_HANDLE, tx_id, &[]);
            };
            let off = p(1) as u64;
            let max_len = p(2) as u64;
            let file_len = fs::metadata(&entry.path).map(|m| m.len()).unwrap_or(0);
            let actual = file_len.saturating_sub(off).min(max_len);
            match send_file_data(ep_in, op, tx_id, &entry.path, off, Some(actual)) {
                Ok(()) => write_response(ep_in, RESP_OK, tx_id, &[actual as u32]),
                Err(_) => write_response(ep_in, RESP_GENERAL_ERROR, tx_id, &[]),
            }
        }
        OP_DELETE_OBJECT => {
            let handle = p(0);
            let Some(entry) = state.handles.get(&handle).cloned() else {
                return write_response(ep_in, RESP_INVALID_OBJECT_HANDLE, tx_id, &[]);
            };
            let res = if entry.is_dir {
                fs::remove_dir_all(&entry.path)
            } else {
                fs::remove_file(&entry.path)
            };
            match res {
                Ok(()) => {
                    state.handles.remove(&handle);
                    state.path_to_handle.remove(&entry.path);
                    write_response(ep_in, RESP_OK, tx_id, &[])
                }
                Err(_) => write_response(ep_in, RESP_ACCESS_DENIED, tx_id, &[]),
            }
        }
        OP_SEND_OBJECT_INFO => {
            let storage_id = if p(0) == 0 { STORAGE_INTERNAL } else { p(0) };
            let parent = p(1);
            let data = read_data_packet(ep_out)?;
            if data.len() < 52 {
                return write_response(ep_in, RESP_GENERAL_ERROR, tx_id, &[]);
            }
            let fmt = u16::from_le_bytes([data[4], data[5]]);
            let comp_size = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as u64;
            let mut off = 52;
            let raw_name = parse_mtp_str(&data, &mut off);
            let safe_name = Path::new(&raw_name)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if safe_name.is_empty() {
                return write_response(ep_in, RESP_GENERAL_ERROR, tx_id, &[]);
            }
            let parent_dir = if parent == 0 || parent == ROOT_PARENT {
                match state.storage_root(storage_id) {
                    Some(r) => r,
                    None => return write_response(ep_in, RESP_INVALID_STORAGE_ID, tx_id, &[]),
                }
            } else {
                match state.handles.get(&parent) {
                    Some(e) if e.is_dir => e.path.clone(),
                    _ => return write_response(ep_in, RESP_INVALID_OBJECT_HANDLE, tx_id, &[]),
                }
            };
            let target = parent_dir.join(&safe_name);
            let is_dir = fmt == FMT_ASSOCIATION;
            let parent_norm = if parent == ROOT_PARENT { 0 } else { parent };
            if is_dir {
                if fs::create_dir_all(&target).is_err() {
                    return write_response(ep_in, RESP_ACCESS_DENIED, tx_id, &[]);
                }
                let h = state.intern(storage_id, parent_norm, target, true);
                state.pending_send = None;
                write_response(ep_in, RESP_OK, tx_id, &[storage_id, parent_norm, h])
            } else {
                let h = state.intern(storage_id, parent_norm, target.clone(), false);
                state.pending_send = Some(PendingSend {
                    handle: h,
                    path: target,
                    expected_size: comp_size,
                });
                write_response(ep_in, RESP_OK, tx_id, &[storage_id, parent_norm, h])
            }
        }
        OP_SEND_OBJECT => {
            let Some(pending) = state.pending_send.take() else {
                return write_response(ep_in, RESP_GENERAL_ERROR, tx_id, &[]);
            };
            let _ = pending.handle;
            match recv_file_data(ep_out, &pending.path, pending.expected_size) {
                Ok(()) => write_response(ep_in, RESP_OK, tx_id, &[]),
                Err(_) => write_response(ep_in, RESP_ACCESS_DENIED, tx_id, &[]),
            }
        }
        OP_GET_DEVICE_PROP_DESC => {
            if p(0) as u16 != DEV_PROP_FRIENDLY_NAME {
                return write_response(ep_in, RESP_DEVICE_PROP_NOT_SUPPORTED, tx_id, &[]);
            }
            let mut b = Vec::new();
            put_u16(&mut b, DEV_PROP_FRIENDLY_NAME);
            put_u16(&mut b, TYPE_STR);
            b.push(0); // Get only
            put_mtp_str(&mut b, "POCO F7 (Pulih)");
            put_mtp_str(&mut b, "POCO F7 (Pulih)");
            b.push(0); // FormFlag = None
            write_container(ep_in, MTP_CONTAINER_DATA, op, tx_id, &b)?;
            write_response(ep_in, RESP_OK, tx_id, &[])
        }
        OP_GET_DEVICE_PROP_VALUE => {
            if p(0) as u16 != DEV_PROP_FRIENDLY_NAME {
                return write_response(ep_in, RESP_DEVICE_PROP_NOT_SUPPORTED, tx_id, &[]);
            }
            let mut b = Vec::new();
            put_mtp_str(&mut b, "POCO F7 (Pulih)");
            write_container(ep_in, MTP_CONTAINER_DATA, op, tx_id, &b)?;
            write_response(ep_in, RESP_OK, tx_id, &[])
        }
        OP_GET_OBJECT_PROPS_SUPPORTED => {
            let mut b = Vec::new();
            put_u16_array(&mut b, SUPPORTED_OBJ_PROPS);
            write_container(ep_in, MTP_CONTAINER_DATA, op, tx_id, &b)?;
            write_response(ep_in, RESP_OK, tx_id, &[])
        }
        OP_GET_OBJECT_PROP_DESC => match MtpState::encode_object_prop_desc(p(0) as u16) {
            Some(desc) => {
                write_container(ep_in, MTP_CONTAINER_DATA, op, tx_id, &desc)?;
                write_response(ep_in, RESP_OK, tx_id, &[])
            }
            None => write_response(ep_in, RESP_OBJECT_PROP_NOT_SUPPORTED, tx_id, &[]),
        },
        OP_GET_OBJECT_PROP_VALUE => match state.encode_object_prop_value(p(0), p(1) as u16) {
            Some(val) => {
                write_container(ep_in, MTP_CONTAINER_DATA, op, tx_id, &val)?;
                write_response(ep_in, RESP_OK, tx_id, &[])
            }
            None => write_response(ep_in, RESP_INVALID_OBJECT_PROP_CODE, tx_id, &[]),
        },
        OP_SET_OBJECT_PROP_VALUE => {
            let handle = p(0);
            let prop = p(1) as u16;
            let data = read_data_packet(ep_out)?;
            if prop != PROP_OBJECT_FILE_NAME && prop != PROP_NAME {
                return write_response(ep_in, RESP_OBJECT_PROP_NOT_SUPPORTED, tx_id, &[]);
            }
            let mut off = 0;
            let new_name = parse_mtp_str(&data, &mut off);
            let safe = Path::new(&new_name)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if safe.is_empty() {
                return write_response(ep_in, RESP_PARAMETER_NOT_SUPPORTED, tx_id, &[]);
            }
            let Some(entry) = state.handles.get(&handle).cloned() else {
                return write_response(ep_in, RESP_INVALID_OBJECT_HANDLE, tx_id, &[]);
            };
            let Some(parent_dir) = entry.path.parent() else {
                return write_response(ep_in, RESP_ACCESS_DENIED, tx_id, &[]);
            };
            let new_path = parent_dir.join(&safe);
            if fs::rename(&entry.path, &new_path).is_err() {
                return write_response(ep_in, RESP_ACCESS_DENIED, tx_id, &[]);
            }
            state.path_to_handle.remove(&entry.path);
            state.path_to_handle.insert(new_path.clone(), handle);
            if let Some(e) = state.handles.get_mut(&handle) {
                e.path = new_path;
            }
            write_response(ep_in, RESP_OK, tx_id, &[])
        }
        OP_GET_OBJECT_PROP_LIST => {
            let handle = p(0);
            let prop_code = p(2);
            match state.encode_object_prop_list(handle, prop_code) {
                Some(list) => {
                    write_container(ep_in, MTP_CONTAINER_DATA, op, tx_id, &list)?;
                    write_response(ep_in, RESP_OK, tx_id, &[])
                }
                None => write_response(ep_in, RESP_INVALID_OBJECT_HANDLE, tx_id, &[]),
            }
        }
        OP_SEND_OBJECT_PROP_LIST => {
            let storage_id = if p(0) == 0 { STORAGE_INTERNAL } else { p(0) };
            let parent = p(1);
            let fmt = p(2) as u16;
            let size64 = ((p(4) as u64) << 32) | (p(3) as u64);
            let data = read_data_packet(ep_out)?;
            let raw_name = parse_send_object_prop_list_name(&data).unwrap_or_default();
            let safe_name = Path::new(&raw_name)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if safe_name.is_empty() {
                return write_response(ep_in, RESP_GENERAL_ERROR, tx_id, &[]);
            }
            let parent_dir = if parent == 0 || parent == ROOT_PARENT {
                match state.storage_root(storage_id) {
                    Some(r) => r,
                    None => return write_response(ep_in, RESP_INVALID_STORAGE_ID, tx_id, &[]),
                }
            } else {
                match state.handles.get(&parent) {
                    Some(e) if e.is_dir => e.path.clone(),
                    _ => return write_response(ep_in, RESP_INVALID_OBJECT_HANDLE, tx_id, &[]),
                }
            };
            let target = parent_dir.join(&safe_name);
            let is_dir = fmt == FMT_ASSOCIATION;
            let parent_norm = if parent == ROOT_PARENT { 0 } else { parent };
            if is_dir {
                if fs::create_dir_all(&target).is_err() {
                    return write_response(ep_in, RESP_ACCESS_DENIED, tx_id, &[]);
                }
                let h = state.intern(storage_id, parent_norm, target, true);
                state.pending_send = None;
                write_response(ep_in, RESP_OK, tx_id, &[storage_id, parent_norm, h])
            } else {
                let h = state.intern(storage_id, parent_norm, target.clone(), false);
                state.pending_send = Some(PendingSend {
                    handle: h,
                    path: target,
                    expected_size: size64,
                });
                write_response(ep_in, RESP_OK, tx_id, &[storage_id, parent_norm, h])
            }
        }
        _ => {
            if !state.session_open {
                write_response(ep_in, RESP_SESSION_NOT_OPEN, tx_id, &[])
            } else {
                write_response(ep_in, RESP_OPERATION_NOT_SUPPORTED, tx_id, &[])
            }
        }
    }
}

/// Entry point for `pulih --mtpd` (FunctionFS MTP responder service in recovery).
pub fn run_mtpd() -> std::io::Result<()> {
    // Wait briefly for FunctionFS mount `/dev/usb-ffs/mtp/ep0`
    let mut ep0 = None;
    for _ in 0..50 {
        if let Ok(f) = OpenOptions::new().read(true).write(true).open(FFS_MTP_EP0) {
            ep0 = Some(f);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let mut ep0 = ep0.ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "cannot open /dev/usb-ffs/mtp/ep0")
    })?;

    let desc = build_mtp_desc_v2();
    if let Err(e_v2) = ep0.write_all(&desc) {
        let _ = fs::write(
            "/dev/kmsg",
            format!("<4>pulih-mtpd: v2 desc failed ({e_v2}), trying v2-no-os\n"),
        );
        let desc_no_os = build_mtp_desc_v2_no_os();
        if let Err(e_no_os) = ep0.write_all(&desc_no_os) {
            let _ = fs::write(
                "/dev/kmsg",
                format!("<4>pulih-mtpd: v2-no-os failed ({e_no_os}), trying v1\n"),
            );
            let desc_v1 = build_mtp_desc_v1();
            ep0.write_all(&desc_v1)?;
        }
    }
    let strings = build_mtp_strings();
    ep0.write_all(&strings)?;

    let mut ep_in = OpenOptions::new().write(true).open(FFS_MTP_EP_IN)?;
    let mut ep_out = OpenOptions::new().read(true).open(FFS_MTP_EP_OUT)?;
    let _ep_intr = OpenOptions::new().write(true).open(FFS_MTP_EP_INTR)?;
    let _ = ep0.as_raw_fd();

    // Signal init.recovery.qcom.rc immediately so USB gadget binds `mtp,adb`!
    setprop("sys.usb.ffs.mtp.ready", "1");

    let running = Arc::new(AtomicBool::new(true));
    spawn_ep0_control_thread(ep0, Arc::clone(&running));

    let mut state = MtpState::new();
    let mut cmd_buf = [0u8; 512];
    loop {
        match ep_out.read(&mut cmd_buf) {
            Ok(n) if n >= 12 => {
                let ctype = u16::from_le_bytes([cmd_buf[4], cmd_buf[5]]);
                let op = u16::from_le_bytes([cmd_buf[6], cmd_buf[7]]);
                let tx_id = u32::from_le_bytes([cmd_buf[8], cmd_buf[9], cmd_buf[10], cmd_buf[11]]);
                if ctype != MTP_CONTAINER_COMMAND {
                    continue;
                }
                let param_count = (n - 12) / 4;
                let mut params = Vec::with_capacity(param_count);
                for i in 0..param_count {
                    let o = 12 + i * 4;
                    params.push(u32::from_le_bytes([
                        cmd_buf[o],
                        cmd_buf[o + 1],
                        cmd_buf[o + 2],
                        cmd_buf[o + 3],
                    ]));
                }
                if handle_command(&mut state, &mut ep_in, &mut ep_out, op, tx_id, &params).is_err() {
                    state.session_open = false;
                    state.pending_send = None;
                    thread::sleep(Duration::from_millis(50));
                }
            }
            Ok(_) => {
                state.session_open = false;
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                state.session_open = false;
                state.pending_send = None;
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffs_descriptors_match_aosp_layout() {
        let desc = build_mtp_desc_v2();
        // 12 (head_v2) + 16 (4 counts) + 30 (fs) + 30 (hs) + 48 (ss) + 11 (os_hdr) + 24 (os_compat) = 171
        assert_eq!(desc.len(), 171);
        let len_field = u32::from_le_bytes([desc[4], desc[5], desc[6], desc[7]]) as usize;
        assert_eq!(len_field, desc.len());
        // Verify usb_os_desc_header: interface=0, bcdVersion=0x0001 (required by kernel f_fs.c)
        assert_eq!(desc[136], 0);
        assert_eq!(u16::from_le_bytes([desc[141], desc[142]]), 0x0001);

        let desc_no_os = build_mtp_desc_v2_no_os();
        assert_eq!(desc_no_os.len(), 132);
        let desc_v1 = build_mtp_desc_v1();
        assert_eq!(desc_v1.len(), 76);

        let strs = build_mtp_strings();
        // 16 (head) + 2 (lang) + 4 ("MTP\0") = 22
        assert_eq!(strs.len(), 22);
        let slen = u32::from_le_bytes([strs[4], strs[5], strs[6], strs[7]]) as usize;
        assert_eq!(slen, strs.len());
    }

    #[test]
    fn send_object_supports_files_over_4gib() {
        let ota_size: u64 = 4_627_468_838; // 4.31 GiB > u32::MAX
        assert_eq!(resolve_send_target_bytes(0xFFFF_FFFF, ota_size), Some(ota_size));
        let wrapped = ota_size.wrapping_add(12) as u32;
        assert_eq!(resolve_send_target_bytes(wrapped, ota_size), Some(ota_size));
        assert_eq!(resolve_send_target_bytes(0xFFFF_FFFF, u32::MAX as u64), None);
        assert_eq!(resolve_send_target_bytes(1024 + 12, 1024), Some(1024));

        let mut pl = Vec::new();
        put_u32(&mut pl, 2);
        put_u32(&mut pl, 0);
        put_u16(&mut pl, PROP_OBJECT_SIZE);
        put_u16(&mut pl, TYPE_UINT64);
        put_u64(&mut pl, ota_size);
        put_u32(&mut pl, 0);
        put_u16(&mut pl, PROP_OBJECT_FILE_NAME);
        put_u16(&mut pl, TYPE_STR);
        put_mtp_str(&mut pl, "Yasvara-1.0-20261216-OFFICIAL-GMS-onyx.zip");
        assert_eq!(
            parse_send_object_prop_list_name(&pl).as_deref(),
            Some("Yasvara-1.0-20261216-OFFICIAL-GMS-onyx.zip")
        );
    }
}
