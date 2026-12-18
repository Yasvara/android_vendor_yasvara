// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Self-describing, schema-evolving TLV (Tag-Length-Value) state checkpoint.
//!
//! Binary wire format (little-endian):
//! - Magic: `b"PLHS"` (4 bytes)
//! - Version: `1u8` (1 byte)
//! - Entry count: `u32` (4 bytes)
//! - Entries (`entry_count` repetitions):
//!   - `key_len: u16` (2 bytes)
//!   - `key_utf8: [u8; key_len]`
//!   - `val_tag: u8` (1 byte)
//!   - `val_payload`:
//!     - `1` (`Bool`): `u8` (`0` = false, `1` = true)
//!     - `2` (`I64`): `i64` (8 bytes LE)
//!     - `3` (`U64`): `u64` (8 bytes LE)
//!     - `4` (`F32`): `u32` IEEE-754 bits (4 bytes LE)
//!     - `5` (`Str`): `len: u32` (4 bytes LE) + `[u8; len]` UTF-8
//!     - `6` (`Bytes`): `len: u32` (4 bytes LE) + `[u8; len]`
//!     - `7` (`StrList`): `count: u32` (4 bytes LE) + `count` items of `(len: u32 LE, UTF-8 bytes)`

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::mem::ManuallyDrop;
use std::os::unix::io::{FromRawFd, RawFd};

pub const STATE_MAGIC: &[u8; 4] = b"PLHS";
pub const STATE_VERSION: u8 = 1;

const TAG_BOOL: u8 = 1;
const TAG_I64: u8 = 2;
const TAG_U64: u8 = 3;
const TAG_F32: u8 = 4;
const TAG_STR: u8 = 5;
const TAG_BYTES: u8 = 6;
const TAG_STR_LIST: u8 = 7;

/// Maximum checkpoint size accepted by `read_from_fd` (64 MiB) to guard against
/// unbounded allocation on corrupt descriptors.
const MAX_CHECKPOINT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub enum StateVal {
    Bool(bool),
    I64(i64),
    U64(u64),
    F32(f32),
    Str(String),
    Bytes(Vec<u8>),
    StrList(Vec<String>),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct StateBag {
    entries: BTreeMap<String, StateVal>,
}

impl StateBag {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }

    pub fn remove(&mut self, key: &str) -> Option<StateVal> {
        self.entries.remove(key)
    }

    pub fn get(&self, key: &str) -> Option<&StateVal> {
        self.entries.get(key)
    }

    pub fn set(&mut self, key: impl Into<String>, val: StateVal) {
        self.entries.insert(key.into(), val);
    }

    pub fn set_bool(&mut self, key: impl Into<String>, val: bool) {
        self.entries.insert(key.into(), StateVal::Bool(val));
    }

    pub fn set_i64(&mut self, key: impl Into<String>, val: i64) {
        self.entries.insert(key.into(), StateVal::I64(val));
    }

    pub fn set_u64(&mut self, key: impl Into<String>, val: u64) {
        self.entries.insert(key.into(), StateVal::U64(val));
    }

    pub fn set_f32(&mut self, key: impl Into<String>, val: f32) {
        self.entries.insert(key.into(), StateVal::F32(val));
    }

    pub fn set_str(&mut self, key: impl Into<String>, val: impl Into<String>) {
        self.entries.insert(key.into(), StateVal::Str(val.into()));
    }

    pub fn set_bytes(&mut self, key: impl Into<String>, val: impl Into<Vec<u8>>) {
        self.entries.insert(key.into(), StateVal::Bytes(val.into()));
    }

    pub fn set_str_list(&mut self, key: impl Into<String>, val: Vec<String>) {
        self.entries.insert(key.into(), StateVal::StrList(val));
    }

    pub fn get_bool_or(&self, key: &str, default: bool) -> bool {
        match self.entries.get(key) {
            Some(StateVal::Bool(v)) => *v,
            _ => default,
        }
    }

    pub fn get_i64_or(&self, key: &str, default: i64) -> i64 {
        match self.entries.get(key) {
            Some(StateVal::I64(v)) => *v,
            _ => default,
        }
    }

    pub fn get_u64_or(&self, key: &str, default: u64) -> u64 {
        match self.entries.get(key) {
            Some(StateVal::U64(v)) => *v,
            _ => default,
        }
    }

    pub fn get_f32_or(&self, key: &str, default: f32) -> f32 {
        match self.entries.get(key) {
            Some(StateVal::F32(v)) => *v,
            _ => default,
        }
    }

    pub fn get_str_or(&self, key: &str, default: &str) -> String {
        match self.entries.get(key) {
            Some(StateVal::Str(v)) => v.clone(),
            _ => default.to_string(),
        }
    }

    pub fn get_bytes(&self, key: &str) -> Option<&[u8]> {
        match self.entries.get(key) {
            Some(StateVal::Bytes(v)) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn get_str_list_or(&self, key: &str, default: Vec<String>) -> Vec<String> {
        match self.entries.get(key) {
            Some(StateVal::StrList(v)) => v.clone(),
            _ => default,
        }
    }

    /// Serialize this `StateBag` into the deterministic `PLHS` v1 TLV format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.entries.len() * 24);
        out.extend_from_slice(STATE_MAGIC);
        out.push(STATE_VERSION);

        let count = u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&count.to_le_bytes());

        for (key, val) in self.entries.iter().take(count as usize) {
            let key_slice = truncate_utf8(key, u16::MAX as usize);
            let key_len = key_slice.len() as u16;
            out.extend_from_slice(&key_len.to_le_bytes());
            out.extend_from_slice(key_slice.as_bytes());

            match val {
                StateVal::Bool(b) => {
                    out.push(TAG_BOOL);
                    out.push(if *b { 1 } else { 0 });
                }
                StateVal::I64(n) => {
                    out.push(TAG_I64);
                    out.extend_from_slice(&n.to_le_bytes());
                }
                StateVal::U64(n) => {
                    out.push(TAG_U64);
                    out.extend_from_slice(&n.to_le_bytes());
                }
                StateVal::F32(f) => {
                    out.push(TAG_F32);
                    out.extend_from_slice(&f.to_bits().to_le_bytes());
                }
                StateVal::Str(s) => {
                    out.push(TAG_STR);
                    let s_slice = truncate_utf8(s, u32::MAX as usize);
                    let len = s_slice.len() as u32;
                    out.extend_from_slice(&len.to_le_bytes());
                    out.extend_from_slice(s_slice.as_bytes());
                }
                StateVal::Bytes(b) => {
                    out.push(TAG_BYTES);
                    let len = b.len().min(u32::MAX as usize);
                    out.extend_from_slice(&(len as u32).to_le_bytes());
                    out.extend_from_slice(&b[..len]);
                }
                StateVal::StrList(list) => {
                    out.push(TAG_STR_LIST);
                    let list_len = list.len().min(u32::MAX as usize);
                    out.extend_from_slice(&(list_len as u32).to_le_bytes());
                    for item in list.iter().take(list_len) {
                        let item_slice = truncate_utf8(item, u32::MAX as usize);
                        let item_len = item_slice.len() as u32;
                        out.extend_from_slice(&item_len.to_le_bytes());
                        out.extend_from_slice(item_slice.as_bytes());
                    }
                }
            }
        }

        out
    }

    /// Deserialize a `StateBag` from `PLHS` v1 TLV bytes without panicking on
    /// corrupt or truncated input.
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        let mut reader = SliceReader::new(data);

        let magic = reader.read_exact(4, "header magic")?;
        if magic != STATE_MAGIC {
            return Err(format!("invalid state magic: {magic:?}"));
        }

        let version = reader.read_u8("version")?;
        if version != STATE_VERSION {
            return Err(format!("unsupported state version: {version}"));
        }

        let entry_count = reader.read_u32("entry_count")? as usize;
        // Minimum entry size: key_len(2) + val_tag(1) + smallest payload(1) = 4 bytes.
        if entry_count > reader.remaining() / 4 {
            return Err(format!(
                "corrupt entry_count {entry_count} exceeds remaining {} bytes",
                reader.remaining()
            ));
        }

        let mut entries = BTreeMap::new();
        for idx in 0..entry_count {
            let key_len = reader.read_u16("key_len")? as usize;
            let key_bytes = reader.read_exact(key_len, "key_utf8")?;
            let key = std::str::from_utf8(key_bytes)
                .map_err(|e| format!("entry {idx}: invalid UTF-8 key: {e}"))?
                .to_string();

            let tag = reader.read_u8("val_tag")?;
            let val = match tag {
                TAG_BOOL => {
                    let b = reader.read_u8("bool payload")?;
                    match b {
                        0 => StateVal::Bool(false),
                        1 => StateVal::Bool(true),
                        other => {
                            return Err(format!("entry {idx}: invalid bool byte {other}"));
                        }
                    }
                }
                TAG_I64 => {
                    let raw = reader.read_exact(8, "i64 payload")?;
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(raw);
                    StateVal::I64(i64::from_le_bytes(arr))
                }
                TAG_U64 => {
                    let raw = reader.read_exact(8, "u64 payload")?;
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(raw);
                    StateVal::U64(u64::from_le_bytes(arr))
                }
                TAG_F32 => {
                    let raw = reader.read_exact(4, "f32 payload")?;
                    let mut arr = [0u8; 4];
                    arr.copy_from_slice(raw);
                    StateVal::F32(f32::from_bits(u32::from_le_bytes(arr)))
                }
                TAG_STR => {
                    let len = reader.read_u32("str len")? as usize;
                    let raw = reader.read_exact(len, "str payload")?;
                    let s = std::str::from_utf8(raw)
                        .map_err(|e| format!("entry {idx}: invalid UTF-8 string value: {e}"))?
                        .to_string();
                    StateVal::Str(s)
                }
                TAG_BYTES => {
                    let len = reader.read_u32("bytes len")? as usize;
                    let raw = reader.read_exact(len, "bytes payload")?;
                    StateVal::Bytes(raw.to_vec())
                }
                TAG_STR_LIST => {
                    let list_len = reader.read_u32("str_list count")? as usize;
                    // Each list item requires at least a 4-byte length prefix.
                    if list_len > reader.remaining() / 4 {
                        return Err(format!(
                            "entry {idx}: corrupt str_list count {list_len} exceeds remaining {} bytes",
                            reader.remaining()
                        ));
                    }
                    let mut items = Vec::with_capacity(list_len);
                    for item_idx in 0..list_len {
                        let item_len = reader.read_u32("str_list item len")? as usize;
                        let raw = reader.read_exact(item_len, "str_list item payload")?;
                        let s = std::str::from_utf8(raw).map_err(|e| {
                            format!(
                                "entry {idx}: invalid UTF-8 in str_list item {item_idx}: {e}"
                            )
                        })?;
                        items.push(s.to_string());
                    }
                    StateVal::StrList(items)
                }
                other => {
                    return Err(format!("entry {idx}: unknown value tag {other}"));
                }
            };

            entries.insert(key, val);
        }

        if reader.remaining() != 0 {
            return Err(format!(
                "unexpected {} trailing bytes after state checkpoint",
                reader.remaining()
            ));
        }

        Ok(Self { entries })
    }

    /// Write this checkpoint to a seekable file descriptor (such as a `memfd`)
    /// without taking ownership of or closing `fd`.
    ///
    /// Truncates the backing file to 0 before writing and rewinds the offset
    /// back to 0 so the next reader starts at the beginning.
    pub fn write_to_fd(&self, fd: RawFd) -> Result<(), String> {
        if fd < 0 {
            return Err(format!("invalid file descriptor: {fd}"));
        }
        let bytes = self.to_bytes();
        // SAFETY: `fd` is borrowed; `ManuallyDrop` ensures we never close it.
        let mut file = ManuallyDrop::new(unsafe { File::from_raw_fd(fd) });
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek(0) before write on fd {fd} failed: {e}"))?;
        file.set_len(0)
            .map_err(|e| format!("ftruncate(0) on fd {fd} failed: {e}"))?;
        file.write_all(&bytes)
            .map_err(|e| format!("write_all on fd {fd} failed: {e}"))?;
        file.flush()
            .map_err(|e| format!("flush on fd {fd} failed: {e}"))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek(0) after write on fd {fd} failed: {e}"))?;
        Ok(())
    }

    /// Read and decode a checkpoint from a seekable file descriptor (such as a
    /// `memfd`) without taking ownership of or closing `fd`.
    pub fn read_from_fd(fd: RawFd) -> Result<Self, String> {
        if fd < 0 {
            return Err(format!("invalid file descriptor: {fd}"));
        }
        // SAFETY: `fd` is borrowed; `ManuallyDrop` ensures we never close it.
        let mut file = ManuallyDrop::new(unsafe { File::from_raw_fd(fd) });
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek(0) before read on fd {fd} failed: {e}"))?;
        let mut buf = Vec::new();
        (&mut *file)
            .take((MAX_CHECKPOINT_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("read_to_end on fd {fd} failed: {e}"))?;
        if buf.len() > MAX_CHECKPOINT_BYTES {
            return Err(format!(
                "checkpoint on fd {fd} exceeds maximum allowed size ({MAX_CHECKPOINT_BYTES} bytes)"
            ));
        }
        Self::from_bytes(&buf)
    }
}

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, len: usize, field: &str) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| format!("length overflow while reading {field}"))?;
        if end > self.data.len() {
            return Err(format!(
                "truncated payload while reading {field}: need {len} bytes, have {}",
                self.remaining()
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self, field: &str) -> Result<u8, String> {
        Ok(self.read_exact(1, field)?[0])
    }

    fn read_u16(&mut self, field: &str) -> Result<u16, String> {
        let raw = self.read_exact(2, field)?;
        Ok(u16::from_le_bytes([raw[0], raw[1]]))
    }

    fn read_u32(&mut self, field: &str) -> Result<u32, String> {
        let raw = self.read_exact(4, field)?;
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;

    #[test]
    fn roundtrip_all_value_types() {
        let mut bag = StateBag::new();
        bag.set_bool("flag_true", true);
        bag.set_bool("flag_false", false);
        bag.set_i64("signed_neg", -9_000_000_000_001);
        bag.set_i64("signed_max", i64::MAX);
        bag.set_u64("unsigned", u64::MAX);
        bag.set_f32("scroll_y", 142.75_f32);
        bag.set_str("active_tab", "Flasher — Yasvara ✨");
        bag.set_str("empty_str", "");
        bag.set_bytes("raw_blob", vec![0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0xFF]);
        bag.set_bytes("empty_blob", Vec::new());
        bag.set_str_list(
            "recent_files",
            vec![
                "/sdcard/rom.zip".to_string(),
                "".to_string(),
                "/data/local/tmp/boot.img".to_string(),
            ],
        );
        bag.set_str_list("empty_list", Vec::new());

        let encoded = bag.to_bytes();
        assert_eq!(&encoded[..4], b"PLHS");
        assert_eq!(encoded[4], 1u8);

        let decoded = StateBag::from_bytes(&encoded).expect("roundtrip decode must succeed");
        assert_eq!(decoded, bag);

        assert!(decoded.get_bool_or("flag_true", false));
        assert!(!decoded.get_bool_or("flag_false", true));
        assert_eq!(decoded.get_i64_or("signed_neg", 0), -9_000_000_000_001);
        assert_eq!(decoded.get_i64_or("signed_max", 0), i64::MAX);
        assert_eq!(decoded.get_u64_or("unsigned", 0), u64::MAX);
        assert_eq!(decoded.get_f32_or("scroll_y", 0.0), 142.75_f32);
        assert_eq!(decoded.get_str_or("active_tab", ""), "Flasher — Yasvara ✨");
        assert_eq!(decoded.get_str_or("empty_str", "fallback"), "");
        assert_eq!(
            decoded.get_bytes("raw_blob"),
            Some(&[0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0xFF][..])
        );
        assert_eq!(decoded.get_bytes("empty_blob"), Some(&[][..]));
        assert_eq!(
            decoded.get_str_list_or("recent_files", vec![]),
            vec![
                "/sdcard/rom.zip".to_string(),
                "".to_string(),
                "/data/local/tmp/boot.img".to_string(),
            ]
        );
        assert_eq!(
            decoded.get_str_list_or("empty_list", vec!["x".into()]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn roundtrip_empty_bag() {
        let bag = StateBag::new();
        let bytes = bag.to_bytes();
        assert_eq!(bytes.len(), 9);
        let decoded = StateBag::from_bytes(&bytes).expect("empty bag must decode");
        assert!(decoded.is_empty());
        assert_eq!(decoded, bag);
    }

    #[test]
    fn schema_evolution_ignores_removed_and_defaults_new_keys() {
        // v1 worker writes its checkpoint (keys in arbitrary insertion order).
        let mut old_v1 = StateBag::new();
        old_v1.set_str("legacy_theme_name", "monet-old");
        old_v1.set_i64("selected_index", 7);
        old_v1.set_f32("scroll_offset", 320.5);
        old_v1.set_bool("deprecated_debug_grid", true);
        // Simulate a field whose type changed in v2 (was Str, now U64).
        old_v1.set_str("brightness_level", "high");
        let checkpoint = old_v1.to_bytes();

        // v2 worker reloads the old checkpoint:
        // - `legacy_theme_name` & `deprecated_debug_grid` were removed in v2 (ignored)
        // - `selected_index` & `scroll_offset` still exist (preserved regardless of order)
        // - `new_panel_open` & `pinned_dirs` are new in v2 (defaulted)
        // - `brightness_level` changed type from Str -> U64 (falls back to default safely)
        let loaded = StateBag::from_bytes(&checkpoint).expect("old checkpoint must load in v2");

        assert_eq!(loaded.get_i64_or("selected_index", 0), 7);
        assert_eq!(loaded.get_f32_or("scroll_offset", 0.0), 320.5);
        assert!(!loaded.get_bool_or("new_panel_open", false));
        assert_eq!(
            loaded.get_str_or("new_search_query", "default_query"),
            "default_query"
        );
        assert_eq!(
            loaded.get_str_list_or("pinned_dirs", vec!["/sdcard".into()]),
            vec!["/sdcard".to_string()]
        );
        assert_eq!(loaded.get_bytes("new_thumbnail"), None);
        assert_eq!(loaded.get_u64_or("brightness_level", 80), 80);
    }

    #[test]
    fn reject_corrupt_and_truncated_payloads_without_panicking() {
        // Empty and short headers.
        assert!(StateBag::from_bytes(&[]).is_err());
        assert!(StateBag::from_bytes(b"PLH").is_err());
        assert!(StateBag::from_bytes(b"PLHS").is_err());
        assert!(StateBag::from_bytes(b"PLHS\x01\x00\x00").is_err());

        // Wrong magic & unsupported version.
        assert!(StateBag::from_bytes(b"NOPE\x01\x00\x00\x00\x00").is_err());
        assert!(StateBag::from_bytes(b"PLHS\x02\x00\x00\x00\x00").is_err());
        assert!(StateBag::from_bytes(b"PLHS\x00\x00\x00\x00\x00").is_err());

        // Trailing garbage.
        assert!(StateBag::from_bytes(b"PLHS\x01\x00\x00\x00\x00\xFF").is_err());

        // Huge entry_count trying to trigger OOM.
        let mut huge_count = Vec::new();
        huge_count.extend_from_slice(b"PLHS");
        huge_count.push(1);
        huge_count.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(StateBag::from_bytes(&huge_count).is_err());

        // Unknown value tag.
        let mut bad_tag = Vec::new();
        bad_tag.extend_from_slice(b"PLHS");
        bad_tag.push(1);
        bad_tag.extend_from_slice(&1u32.to_le_bytes());
        bad_tag.extend_from_slice(&1u16.to_le_bytes());
        bad_tag.push(b'k');
        bad_tag.push(99);
        bad_tag.push(0);
        assert!(StateBag::from_bytes(&bad_tag).is_err());

        // Invalid bool payload (byte = 2).
        let mut bad_bool = Vec::new();
        bad_bool.extend_from_slice(b"PLHS");
        bad_bool.push(1);
        bad_bool.extend_from_slice(&1u32.to_le_bytes());
        bad_bool.extend_from_slice(&1u16.to_le_bytes());
        bad_bool.push(b'b');
        bad_bool.push(TAG_BOOL);
        bad_bool.push(2);
        assert!(StateBag::from_bytes(&bad_bool).is_err());

        // Invalid UTF-8 in key.
        let mut bad_utf8_key = Vec::new();
        bad_utf8_key.extend_from_slice(b"PLHS");
        bad_utf8_key.push(1);
        bad_utf8_key.extend_from_slice(&1u32.to_le_bytes());
        bad_utf8_key.extend_from_slice(&2u16.to_le_bytes());
        bad_utf8_key.extend_from_slice(&[0xFF, 0xFE]);
        bad_utf8_key.push(TAG_BOOL);
        bad_utf8_key.push(1);
        assert!(StateBag::from_bytes(&bad_utf8_key).is_err());

        // Invalid UTF-8 in Str value.
        let mut bad_utf8_str = Vec::new();
        bad_utf8_str.extend_from_slice(b"PLHS");
        bad_utf8_str.push(1);
        bad_utf8_str.extend_from_slice(&1u32.to_le_bytes());
        bad_utf8_str.extend_from_slice(&1u16.to_le_bytes());
        bad_utf8_str.push(b's');
        bad_utf8_str.push(TAG_STR);
        bad_utf8_str.extend_from_slice(&2u32.to_le_bytes());
        bad_utf8_str.extend_from_slice(&[0x80, 0x81]);
        assert!(StateBag::from_bytes(&bad_utf8_str).is_err());

        // Huge StrList count trying to trigger OOM.
        let mut bad_list_count = Vec::new();
        bad_list_count.extend_from_slice(b"PLHS");
        bad_list_count.push(1);
        bad_list_count.extend_from_slice(&1u32.to_le_bytes());
        bad_list_count.extend_from_slice(&1u16.to_le_bytes());
        bad_list_count.push(b'l');
        bad_list_count.push(TAG_STR_LIST);
        bad_list_count.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(StateBag::from_bytes(&bad_list_count).is_err());

        // Every possible prefix truncation of a valid multi-type checkpoint must return Err.
        let mut full = StateBag::new();
        full.set_bool("a", true);
        full.set_i64("b", -42);
        full.set_u64("c", 99);
        full.set_f32("d", 3.5);
        full.set_str("e", "hello");
        full.set_bytes("f", vec![1, 2, 3, 4]);
        full.set_str_list("g", vec!["one".into(), "two".into()]);
        let valid = full.to_bytes();

        for cut in 0..valid.len() {
            assert!(
                StateBag::from_bytes(&valid[..cut]).is_err(),
                "prefix of length {cut}/{} should fail cleanly",
                valid.len()
            );
        }
    }

    #[test]
    fn write_and_read_fd_roundtrip_and_truncation() {
        let tmp_path = std::env::temp_dir().join(format!(
            "pulih_hot_state_test_{}.bin",
            std::process::id()
        ));
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .expect("open temp file");
        let fd = file.as_raw_fd();

        // Write a larger checkpoint first.
        let mut large = StateBag::new();
        large.set_str("payload", "x".repeat(512));
        large.set_u64("generation", 1);
        large.write_to_fd(fd).expect("write large checkpoint");
        let loaded_large = StateBag::read_from_fd(fd).expect("read large checkpoint");
        assert_eq!(loaded_large, large);

        // Overwrite the same fd with a smaller checkpoint — must truncate cleanly.
        let mut small = StateBag::new();
        small.set_u64("generation", 2);
        small.write_to_fd(fd).expect("write small checkpoint");
        let loaded_small = StateBag::read_from_fd(fd).expect("read small checkpoint");
        assert_eq!(loaded_small, small);

        // Negative fd must fail cleanly.
        assert!(small.write_to_fd(-1).is_err());
        assert!(StateBag::read_from_fd(-1).is_err());

        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
    }
}
