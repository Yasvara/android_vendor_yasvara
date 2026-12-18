// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! OSS replacement for `libqcrilNrQtiBus.so` IPC CSV codecs.
//!
//! Encodes and decodes inter-RIL QtiBus payloads for DDS (Default Data
//! Subscription) switch coordination and Initial Attach (IA) state sync.

use alloc::format;
use alloc::string::String;

/// Parses a QtiBus CSV boolean field (`"1"`/`"0"`, or `"true"`/`"false"`).
fn parse_csv_bool(token: &str) -> Option<bool> {
    match token.trim() {
        "1" => Some(true),
        "0" => Some(false),
        s if s.eq_ignore_ascii_case("true") => Some(true),
        s if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

/// Parses a QtiBus CSV signed 32-bit integer field.
fn parse_csv_i32(token: &str) -> Option<i32> {
    token.trim().parse::<i32>().ok()
}

/// Inter-RIL DDS switch IPC message (`libqcrilNrQtiBus.so`).
///
/// Wire CSV format:
/// `<state>,<subId>,<switchType>,<isTemp>,<permSub>,<dataAllowed>`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DdsSwitchIpc {
    pub state: i32,
    pub sub_id: i32,
    pub switch_type: i32,
    pub is_temp: bool,
    pub perm_sub: i32,
    pub data_allowed: bool,
}

impl DdsSwitchIpc {
    /// Encodes this message into the exact QtiBus CSV format
    /// `<state>,<subId>,<switchType>,<isTemp>,<permSub>,<dataAllowed>`.
    pub fn encode_csv(&self) -> String {
        format!(
            "{},{},{},{},{},{}",
            self.state,
            self.sub_id,
            self.switch_type,
            if self.is_temp { 1 } else { 0 },
            self.perm_sub,
            if self.data_allowed { 1 } else { 0 }
        )
    }

    /// Decodes a QtiBus CSV payload of the form
    /// `<state>,<subId>,<switchType>,<isTemp>,<permSub>,<dataAllowed>`.
    pub fn decode_csv(s: &str) -> Option<Self> {
        let mut parts = s.trim_end_matches('\0').trim().split(',');
        let state = parse_csv_i32(parts.next()?)?;
        let sub_id = parse_csv_i32(parts.next()?)?;
        let switch_type = parse_csv_i32(parts.next()?)?;
        let is_temp = parse_csv_bool(parts.next()?)?;
        let perm_sub = parse_csv_i32(parts.next()?)?;
        let data_allowed = parse_csv_bool(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            state,
            sub_id,
            switch_type,
            is_temp,
            perm_sub,
            data_allowed,
        })
    }
}

/// Inter-RIL Initial Attach info IPC message (`libqcrilNrQtiBus.so`).
///
/// Wire CSV format:
/// `<state>,<prefDataState>`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IaInfoIpc {
    pub state: i32,
    pub pref_data_state: i32,
}

impl IaInfoIpc {
    /// Encodes this message into the exact QtiBus CSV format
    /// `<state>,<prefDataState>`.
    pub fn encode_csv(&self) -> String {
        format!("{},{}", self.state, self.pref_data_state)
    }

    /// Decodes a QtiBus CSV payload of the form `<state>,<prefDataState>`.
    pub fn decode_csv(s: &str) -> Option<Self> {
        let mut parts = s.trim_end_matches('\0').trim().split(',');
        let state = parse_csv_i32(parts.next()?)?;
        let pref_data_state = parse_csv_i32(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            state,
            pref_data_state,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dds_switch_ipc_roundtrip() {
        let msg = DdsSwitchIpc {
            state: 2,
            sub_id: 1,
            switch_type: 1,
            is_temp: true,
            perm_sub: 0,
            data_allowed: false,
        };
        let encoded = msg.encode_csv();
        assert_eq!(encoded, "2,1,1,1,0,0");
        assert_eq!(DdsSwitchIpc::decode_csv(&encoded), Some(msg));
    }

    #[test]
    fn dds_switch_ipc_accepts_bool_words_and_rejects_malformed() {
        let decoded = DdsSwitchIpc::decode_csv("0,0,0,false,0,true\n").expect("valid");
        assert!(!decoded.is_temp);
        assert!(decoded.data_allowed);

        assert_eq!(DdsSwitchIpc::decode_csv("1,2,3,1,0"), None);
        assert_eq!(DdsSwitchIpc::decode_csv("1,2,3,1,0,1,9"), None);
        assert_eq!(DdsSwitchIpc::decode_csv("1,2,3,maybe,0,1"), None);
        assert_eq!(DdsSwitchIpc::decode_csv(""), None);
    }

    #[test]
    fn ia_info_ipc_roundtrip_and_errors() {
        let msg = IaInfoIpc {
            state: 1,
            pref_data_state: -1,
        };
        let encoded = msg.encode_csv();
        assert_eq!(encoded, "1,-1");
        assert_eq!(IaInfoIpc::decode_csv(&encoded), Some(msg));

        assert_eq!(IaInfoIpc::decode_csv("1"), None);
        assert_eq!(IaInfoIpc::decode_csv("1,2,3"), None);
        assert_eq!(IaInfoIpc::decode_csv("abc,1"), None);
    }
}
