//! Zero-libxml2 streaming XML attribute parser for Xiaomi ECC tables.
//! Reads files strictly via POSIX `openat`/`read`/`close` (seccomp-safe).

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_void};

pub const PATH_XIAOMI_ECC_LIST: &str = "/vendor/etc/xiaomi_ecc_list.xml";
pub const PATH_XIAOMI_ECC_PREF: &str = "/vendor/etc/xiaomi_ecc_list_preference.xml";
pub const PATH_XIAOMI_ECC_OVERRIDE: &str = "/data/vendor/radio/xiaomi_ecc_update_rule";

pub const CAT_NONE: u8 = 0;
pub const CAT_POLICE: u8 = 1 << 0;
pub const CAT_AMBULANCE: u8 = 1 << 1;
pub const CAT_FIRE: u8 = 1 << 2;
pub const CAT_MARINE: u8 = 1 << 3;
pub const CAT_MOUNTAIN: u8 = 1 << 4;
pub const CAT_MAN_ECALL: u8 = 1 << 5;
pub const CAT_AUTO_ECALL: u8 = 1 << 6;

pub const COND_NO_SIM_ONLY: i32 = 0;
pub const COND_ALWAYS_REAL: i32 = 1;
pub const COND_FAKE_WITH_SIM_REAL_NO_SIM: i32 = 2;
pub const COND_SIM_ONLY: i32 = 3;
pub const COND_FAKE_WITH_SIM: i32 = 5;

const AT_FDCWD: c_int = -100;
const O_RDONLY: c_int = 0;
const O_CLOEXEC: c_int = 0o200_0000;
const EINTR: c_int = 4;
const MAX_ECC_FILE_BYTES: usize = 512 * 1024;
const READ_CHUNK_BYTES: usize = 8192;

extern "C" {
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;

    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;

    #[cfg(all(not(target_os = "android"), target_os = "linux"))]
    fn __errno_location() -> *mut c_int;
}

#[inline]
fn last_errno() -> c_int {
    #[cfg(target_os = "android")]
    {
        unsafe { *__errno() }
    }
    #[cfg(all(not(target_os = "android"), target_os = "linux"))]
    {
        unsafe { *__errno_location() }
    }
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    {
        0
    }
}

struct FdGuard(c_int);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            let _ = unsafe { close(self.0) };
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PosixIoError {
    InvalidPath,
    OpenFailed(c_int),
    ReadFailed(c_int),
    FileTooLarge,
}

pub fn read_file_posix(path: &str) -> Result<Vec<u8>, PosixIoError> {
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(PosixIoError::InvalidPath);
    }

    let mut c_path = Vec::with_capacity(path.len() + 1);
    c_path.extend_from_slice(path.as_bytes());
    c_path.push(0);

    let fd = loop {
        let res = unsafe {
            openat(
                AT_FDCWD,
                c_path.as_ptr() as *const c_char,
                O_RDONLY | O_CLOEXEC,
            )
        };
        if res >= 0 {
            break res;
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(PosixIoError::OpenFailed(err));
    };

    let guard = FdGuard(fd);
    let mut data = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];

    loop {
        let n = unsafe { read(guard.0, chunk.as_mut_ptr() as *mut c_void, chunk.len()) };
        if n == 0 {
            break;
        }
        if n < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(PosixIoError::ReadFailed(err));
        }

        let count = n as usize;
        if data.len().saturating_add(count) > MAX_ECC_FILE_BYTES {
            return Err(PosixIoError::FileTooLarge);
        }
        data.extend_from_slice(&chunk[..count]);
    }

    Ok(data)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EccEntry {
    pub number: String,
    pub category: u8,
    pub condition: i32,
    pub plmns: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EccPrefKind {
    GsmOnly,
    GsmPref,
    CdmaPref,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EccPrefEntry {
    pub kind: EccPrefKind,
    pub operator: String,
    pub ecc_list: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct LoadedEccConfig {
    pub entries: Vec<EccEntry>,
    pub preferences: Vec<EccPrefEntry>,
    pub override_applied: bool,
}

pub fn load_all_ecc_configs() -> LoadedEccConfig {
    let mut cfg = LoadedEccConfig::default();

    if let Ok(bytes) = read_file_posix(PATH_XIAOMI_ECC_LIST) {
        cfg.entries = parse_ecc_list_xml(&bytes);
    }
    if let Ok(bytes) = read_file_posix(PATH_XIAOMI_ECC_PREF) {
        cfg.preferences = parse_ecc_pref_xml(&bytes);
    }
    if let Ok(bytes) = read_file_posix(PATH_XIAOMI_ECC_OVERRIDE) {
        let overrides = parse_ecc_update_rule(&bytes);
        if !overrides.is_empty() {
            merge_override_entries(&mut cfg.entries, overrides);
            cfg.override_applied = true;
        }
    }

    cfg
}

pub fn merge_override_entries(base: &mut Vec<EccEntry>, overrides: Vec<EccEntry>) {
    for ov in overrides {
        if let Some(existing) = base
            .iter_mut()
            .find(|e| e.number == ov.number && e.plmns == ov.plmns)
        {
            existing.category = ov.category;
            existing.condition = ov.condition;
        } else {
            base.push(ov);
        }
    }
}

pub fn parse_ecc_list_xml(xml: &[u8]) -> Vec<EccEntry> {
    let mut entries = Vec::new();

    for_each_xml_element(xml, |tag_name, attrs| {
        if !tag_name.eq_ignore_ascii_case("EccEntry") {
            return;
        }

        let mut number: Option<String> = None;
        let mut category: u8 = CAT_NONE;
        let mut condition: i32 = COND_ALWAYS_REAL;
        let mut plmns: Vec<String> = Vec::new();

        for &(k, v) in attrs {
            if k.eq_ignore_ascii_case("Ecc") || k.eq_ignore_ascii_case("EccNumber") {
                let decoded = decode_xml_entities(v);
                let trimmed = decoded.trim();
                if !trimmed.is_empty() {
                    number = Some(String::from(trimmed));
                }
            } else if k.eq_ignore_ascii_case("Category") {
                if let Some(cat) = parse_u8_radix(v.trim()) {
                    category = cat;
                }
            } else if k.eq_ignore_ascii_case("Condition") {
                if let Some(cond) = parse_i32_ascii(v.trim()) {
                    condition = cond;
                }
            } else if k.eq_ignore_ascii_case("Plmn") {
                let decoded = decode_xml_entities(v);
                split_token_list(&decoded, &mut plmns);
            }
        }

        if let Some(num) = number {
            entries.push(EccEntry {
                number: num,
                category,
                condition,
                plmns,
            });
        }
    });

    entries
}

pub fn parse_ecc_pref_xml(xml: &[u8]) -> Vec<EccPrefEntry> {
    let mut prefs = Vec::new();

    for_each_xml_element(xml, |tag_name, attrs| {
        let kind = if tag_name.eq_ignore_ascii_case("GsmOnly") {
            EccPrefKind::GsmOnly
        } else if tag_name.eq_ignore_ascii_case("GsmPref") {
            EccPrefKind::GsmPref
        } else if tag_name.eq_ignore_ascii_case("CdmaPref") {
            EccPrefKind::CdmaPref
        } else {
            return;
        };

        let mut operator = String::new();
        let mut ecc_list = Vec::new();

        for &(k, v) in attrs {
            if k.eq_ignore_ascii_case("Operator") || k.eq_ignore_ascii_case("Plmn") {
                let decoded = decode_xml_entities(v);
                let trimmed = decoded.trim();
                if !trimmed.is_empty() {
                    operator = String::from(trimmed);
                }
            } else if k.eq_ignore_ascii_case("EccList") || k.eq_ignore_ascii_case("Ecc") {
                let decoded = decode_xml_entities(v);
                split_token_list(&decoded, &mut ecc_list);
            }
        }

        if !operator.is_empty() && !ecc_list.is_empty() {
            prefs.push(EccPrefEntry {
                kind,
                operator,
                ecc_list,
            });
        }
    });

    prefs
}

pub fn parse_ecc_update_rule(data: &[u8]) -> Vec<EccEntry> {
    if data.contains(&b'<') {
        return parse_ecc_list_xml(data);
    }

    let Ok(text) = core::str::from_utf8(strip_utf8_bom(data)) else {
        return Vec::new();
    };

    let mut entries = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let mut parts = line.split(',');
        let number = match parts.next().map(str::trim) {
            Some(n) if !n.is_empty() => String::from(n),
            _ => continue,
        };
        let category = parts
            .next()
            .and_then(|s| parse_u8_radix(s.trim()))
            .unwrap_or(CAT_NONE);
        let condition = parts
            .next()
            .and_then(|s| parse_i32_ascii(s.trim()))
            .unwrap_or(COND_ALWAYS_REAL);

        let mut plmns = Vec::new();
        for p in parts {
            split_token_list(p, &mut plmns);
        }

        entries.push(EccEntry {
            number,
            category,
            condition,
            plmns,
        });
    }

    entries
}

pub fn for_each_xml_element<F>(raw: &[u8], mut on_element: F)
where
    F: FnMut(&str, &[(&str, &str)]),
{
    let data = strip_utf8_bom(raw);
    let len = data.len();
    let mut i = 0usize;
    let mut attrs: Vec<(&str, &str)> = Vec::with_capacity(8);

    while i < len {
        match find_byte(data, i, b'<') {
            Some(lt) => i = lt + 1,
            None => break,
        }
        if i >= len {
            break;
        }

        if data[i] == b'!' {
            if data[i..].starts_with(b"!--") {
                i = match find_subslice(data, i + 3, b"-->") {
                    Some(end) => end + 3,
                    None => break,
                };
            } else if data[i..].starts_with(b"![CDATA[") {
                i = match find_subslice(data, i + 8, b"]]>") {
                    Some(end) => end + 3,
                    None => break,
                };
            } else {
                i = match find_byte(data, i + 1, b'>') {
                    Some(end) => end + 1,
                    None => break,
                };
            }
            continue;
        }

        if data[i] == b'?' {
            i = match find_subslice(data, i + 1, b"?>") {
                Some(end) => end + 2,
                None => break,
            };
            continue;
        }

        if data[i] == b'/' {
            i = match find_byte(data, i + 1, b'>') {
                Some(end) => end + 1,
                None => break,
            };
            continue;
        }

        let name_start = i;
        while i < len && !is_xml_ws(data[i]) && data[i] != b'>' && data[i] != b'/' {
            i += 1;
        }
        let tag_name = match core::str::from_utf8(&data[name_start..i]) {
            Ok(s) if !s.is_empty() => s,
            _ => continue,
        };

        attrs.clear();

        while i < len {
            while i < len && is_xml_ws(data[i]) {
                i += 1;
            }
            if i >= len {
                break;
            }
            if data[i] == b'>' {
                i += 1;
                break;
            }
            if data[i] == b'/' {
                i += 1;
                if i < len && data[i] == b'>' {
                    i += 1;
                }
                break;
            }

            let key_start = i;
            while i < len
                && !is_xml_ws(data[i])
                && data[i] != b'='
                && data[i] != b'>'
                && data[i] != b'/'
            {
                i += 1;
            }
            let key = core::str::from_utf8(&data[key_start..i]).unwrap_or("");

            while i < len && is_xml_ws(data[i]) {
                i += 1;
            }
            if i >= len || data[i] != b'=' {
                continue;
            }
            i += 1;

            while i < len && is_xml_ws(data[i]) {
                i += 1;
            }
            if i >= len {
                break;
            }

            let val_slice = if data[i] == b'"' || data[i] == b'\'' {
                let quote = data[i];
                i += 1;
                let val_start = i;
                while i < len && data[i] != quote {
                    i += 1;
                }
                let slice = &data[val_start..i];
                if i < len && data[i] == quote {
                    i += 1;
                }
                slice
            } else {
                let val_start = i;
                while i < len && !is_xml_ws(data[i]) && data[i] != b'>' && data[i] != b'/' {
                    i += 1;
                }
                &data[val_start..i]
            };

            if !key.is_empty() {
                if let Ok(val) = core::str::from_utf8(val_slice) {
                    attrs.push((key, val));
                }
            }
        }

        on_element(tag_name, &attrs);
    }
}

#[inline]
fn strip_utf8_bom(data: &[u8]) -> &[u8] {
    if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &data[3..]
    } else {
        data
    }
}

#[inline]
fn is_xml_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
fn find_byte(haystack: &[u8], start: usize, needle: u8) -> Option<usize> {
    haystack[start..]
        .iter()
        .position(|&b| b == needle)
        .map(|pos| start + pos)
}

#[inline]
fn find_subslice(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || start + needle.len() > haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|pos| start + pos)
}

fn split_token_list(raw: &str, out: &mut Vec<String>) {
    for tok in raw.split(|c: char| c == ',' || c == ';' || c.is_ascii_whitespace()) {
        let t = tok.trim();
        if !t.is_empty() && !out.iter().any(|existing| existing == t) {
            out.push(String::from(t));
        }
    }
}

fn parse_u8_radix(s: &str) -> Option<u8> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u8::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u8>().ok()
    }
}

fn parse_i32_ascii(s: &str) -> Option<i32> {
    s.parse::<i32>().ok()
}

fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return String::from(input);
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(semi) = find_byte(bytes, i + 1, b';') {
                let entity = &input[i + 1..semi];
                let replacement = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => None,
                };
                if let Some(ch) = replacement {
                    out.push(ch);
                    i = semi + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_xiaomi_ecc_list_multi_plmn_and_comments() {
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
        <!-- Xiaomi ECC Table -->
        <EccTable>
            <EccEntry Ecc="110" Category="1" Condition="1" Plmn="510,502, 525" />
            <EccEntry Ecc="118" Category="0x02" Condition="2" Plmn='460;440' />
            <EccEntry Ecc="113" Category="4" Condition="1" Plmn="51010" />
            <EccEntry Ecc="999" Category="0" Condition="0" Plmn="" />
        </EccTable>"#;

        let entries = parse_ecc_list_xml(xml);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].number, "110");
        assert_eq!(entries[0].category, CAT_POLICE);
        assert_eq!(entries[0].condition, COND_ALWAYS_REAL);
        assert_eq!(entries[0].plmns, alloc::vec!["510", "502", "525"]);
        assert_eq!(entries[1].category, CAT_AMBULANCE);
        assert_eq!(entries[1].condition, COND_FAKE_WITH_SIM_REAL_NO_SIM);
        assert_eq!(entries[2].category, CAT_FIRE);
        assert_eq!(entries[3].condition, COND_NO_SIM_ONLY);
    }

    #[test]
    fn test_parse_xiaomi_ecc_pref_xml() {
        let xml = br#"<EccPrefTable>
            <GsmOnly Operator="460" EccList="112,000,08,118" />
            <GsmPref Operator="510" EccList="112,110,113,118,119" />
            <CdmaPref Operator="310" EccList="911,*911" />
        </EccPrefTable>"#;

        let prefs = parse_ecc_pref_xml(xml);
        assert_eq!(prefs.len(), 3);
        assert_eq!(prefs[0].kind, EccPrefKind::GsmOnly);
        assert_eq!(prefs[1].kind, EccPrefKind::GsmPref);
        assert_eq!(prefs[2].kind, EccPrefKind::CdmaPref);
    }

    #[test]
    fn test_override_merge() {
        let mut base = parse_ecc_list_xml(
            br#"<EccTable><EccEntry Ecc="110" Category="1" Condition="2" Plmn="460" /></EccTable>"#,
        );
        let ov_flat = parse_ecc_update_rule(b"# comment\n110,1,1,460\n122,1,5,460\n");
        merge_override_entries(&mut base, ov_flat);
        assert_eq!(base.len(), 2);
        assert_eq!(base[0].condition, COND_ALWAYS_REAL);
        assert_eq!(base[1].condition, COND_FAKE_WITH_SIM);
    }
}
