// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency parser for `/vendor/etc/aidl/hfp/hfp_default_codec_capabilities.xml`.
//!
//! Eliminates `libxml2.so` from the Bluetooth audio HAL while faithfully matching AOSP's
//! `BluetoothHfpCodecsProvider` behavior and providing a built-in CVSD/mSBC/LC3 fallback.

use std::collections::BTreeMap;

/// Default device path for HFP hardware offload codec capability XML.
pub const DEFAULT_HFP_XML_PATH: &str = "/vendor/etc/aidl/hfp/hfp_default_codec_capabilities.xml";

/// Core HFP codec identifiers matching `CodecId::Core` (`CVSD=2, MSBC=5, LC3=6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HfpCoreCodec {
    Cvsd = 2,
    Msbc = 5,
    Lc3 = 6,
}

impl HfpCoreCodec {
    pub fn from_xml_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "CVSD" => Some(Self::Cvsd),
            "MSBC" => Some(Self::Msbc),
            "LC3" => Some(Self::Lc3),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Cvsd => "CVSD",
            Self::Msbc => "MSBC",
            Self::Lc3 => "LC3",
        }
    }
}

/// Parsed HFP offload codec descriptor ready to convert into AIDL `CodecInfo` (HFP transport).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HfpCodecEntry {
    pub codec: HfpCoreCodec,
    pub name: String,
    pub input_data_path: i32,
    pub output_data_path: i32,
    pub use_controller_codec: bool,
}

#[derive(Clone, Copy, Debug)]
struct PathConfig {
    data_path: i32,
}

/// Built-in fallback matching `onyx`'s `/vendor/etc/aidl/hfp/hfp_default_codec_capabilities.xml`.
pub fn builtin_hfp_codecs() -> Vec<HfpCodecEntry> {
    vec![
        HfpCodecEntry {
            codec: HfpCoreCodec::Cvsd,
            name: "CVSD".to_string(),
            input_data_path: 1,
            output_data_path: 1,
            use_controller_codec: true,
        },
        HfpCodecEntry {
            codec: HfpCoreCodec::Msbc,
            name: "MSBC".to_string(),
            input_data_path: 1,
            output_data_path: 1,
            use_controller_codec: true,
        },
        HfpCodecEntry {
            codec: HfpCoreCodec::Lc3,
            name: "LC3".to_string(),
            input_data_path: 1,
            output_data_path: 1,
            use_controller_codec: true,
        },
    ]
}

/// Parse HFP codec capabilities XML into deduplicated per-codec entries (preserving CVSD/MSBC/LC3).
pub fn parse_hfp_capabilities_xml(xml: &str) -> Vec<HfpCodecEntry> {
    let mut paths: BTreeMap<String, PathConfig> = BTreeMap::new();
    let mut codecs: BTreeMap<HfpCoreCodec, HfpCodecEntry> = BTreeMap::new();

    let mut pos = 0;
    let bytes = xml.as_bytes();
    while pos < bytes.len() {
        let Some(lt_rel) = xml[pos..].find('<') else { break };
        let start = pos + lt_rel;
        if xml[start..].starts_with("<!--") {
            if let Some(end_rel) = xml[start + 4..].find("-->") {
                pos = start + 4 + end_rel + 3;
                continue;
            }
            break;
        }
        let Some(gt_rel) = xml[start..].find('>') else { break };
        let tag_body = xml[start + 1..start + gt_rel].trim();
        pos = start + gt_rel + 1;

        if tag_body.starts_with('?') || tag_body.starts_with('/') || tag_body.starts_with('!') {
            continue;
        }
        let tag_body = tag_body.strip_suffix('/').unwrap_or(tag_body).trim();
        let tag_name = tag_body.split_whitespace().next().unwrap_or("");
        if tag_name == "pathConfiguration" {
            let name = extract_attr(tag_body, "name");
            let data_path = extract_attr(tag_body, "dataPath")
                .and_then(|v| v.parse::<i32>().ok())
                .unwrap_or(1);
            if let Some(name) = name {
                paths.insert(name.to_string(), PathConfig { data_path });
            }
        } else if tag_name == "configuration" {
            let Some(codec_str) = extract_attr(tag_body, "codec") else { continue };
            let Some(codec) = HfpCoreCodec::from_xml_name(codec_str) else { continue };
            let use_ctrl = extract_attr(tag_body, "useControllerCodec")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(true);
            let in_dp = extract_attr(tag_body, "inputPathConfiguration")
                .and_then(|k| paths.get(k))
                .map(|p| p.data_path)
                .unwrap_or(1);
            let out_dp = extract_attr(tag_body, "outputPathConfiguration")
                .and_then(|k| paths.get(k))
                .map(|p| p.data_path)
                .unwrap_or(1);
            codecs.entry(codec).or_insert_with(|| HfpCodecEntry {
                codec,
                name: codec.name().to_string(),
                input_data_path: in_dp,
                output_data_path: out_dp,
                use_controller_codec: use_ctrl,
            });
        }
    }

    if codecs.is_empty() {
        builtin_hfp_codecs()
    } else {
        codecs.into_values().collect()
    }
}

/// Load HFP codec capabilities from `path`, falling back to built-in defaults if unreadable.
pub fn load_hfp_capabilities(path: &str) -> Vec<HfpCodecEntry> {
    match std::fs::read_to_string(path) {
        Ok(xml) => parse_hfp_capabilities_xml(&xml),
        Err(_) => builtin_hfp_codecs(),
    }
}

fn extract_attr<'a>(tag: &'a str, key: &str) -> Option<&'a str> {
    let mut search = tag;
    while let Some(idx) = search.find(key) {
        let before_ok = idx == 0
            || search.as_bytes()[idx - 1].is_ascii_whitespace();
        let after = &search[idx + key.len()..];
        let after_trim = after.trim_start();
        if before_ok {
            if let Some(eq_rest) = after_trim.strip_prefix('=') {
                let val_part = eq_rest.trim_start();
                if let Some(rest) = val_part.strip_prefix('"') {
                    if let Some(end) = rest.find('"') {
                        return Some(&rest[..end]);
                    }
                } else if let Some(rest) = val_part.strip_prefix('\'') {
                    if let Some(end) = rest.find('\'') {
                        return Some(&rest[..end]);
                    }
                }
            }
        }
        search = &search[idx + key.len()..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- comment with <configuration codec="FAKE"/> -->
<hfpOffloadSetting>
  <pathConfiguration name="CVSD_IO" dataPath="1" />
  <pathConfiguration name="MSBC_IO" dataPath="1" />
  <pathConfiguration name="LC3_IO" dataPath="2" />
  <configuration name="CVSD_D1" codec="CVSD" useControllerCodec="true" inputPathConfiguration="CVSD_IO" outputPathConfiguration="CVSD_IO" />
  <configuration name="MSBC_T2" codec="MSBC" useControllerCodec="true" inputPathConfiguration="MSBC_IO" outputPathConfiguration="MSBC_IO" />
  <configuration name="LC3_T2" codec="LC3" useControllerCodec="false" inputPathConfiguration="LC3_IO" outputPathConfiguration="LC3_IO" />
</hfpOffloadSetting>"#;

    #[test]
    fn test_parse_hfp_xml() {
        let entries = parse_hfp_capabilities_xml(SAMPLE_XML);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].codec, HfpCoreCodec::Cvsd);
        assert_eq!(entries[0].input_data_path, 1);
        assert!(entries[0].use_controller_codec);
        assert_eq!(entries[1].codec, HfpCoreCodec::Msbc);
        assert_eq!(entries[2].codec, HfpCoreCodec::Lc3);
        assert_eq!(entries[2].input_data_path, 2);
        assert!(!entries[2].use_controller_codec);
    }

    #[test]
    fn test_fallback_on_empty_xml() {
        let entries = parse_hfp_capabilities_xml("");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].codec, HfpCoreCodec::Cvsd);
        assert_eq!(entries[1].codec, HfpCoreCodec::Msbc);
        assert_eq!(entries[2].codec, HfpCoreCodec::Lc3);
    }
}
