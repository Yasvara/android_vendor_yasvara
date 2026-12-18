// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! OSS replacement for `libqdpr.so` and `ProfileHandler`.
//!
//! Manages modem APN data profiles (`ApnProfile`) in a `#![no_std]` + `alloc`
//! in-memory store (`ProfileStore`), supporting upsert, lookup by APN name or
//! Android APN type bitmask, initial-attach (IA) profile selection, and reset.

use alloc::string::String;
use alloc::vec::Vec;

/// Android `ApnSetting.TYPE_*` bitmask constants.
pub mod apn_types {
    pub const NONE: u32 = 0;
    pub const DEFAULT: u32 = 1 << 0;
    pub const MMS: u32 = 1 << 1;
    pub const SUPL: u32 = 1 << 2;
    pub const DUN: u32 = 1 << 3;
    pub const HIPRI: u32 = 1 << 4;
    pub const FOTA: u32 = 1 << 5;
    pub const IMS: u32 = 1 << 6;
    pub const CBS: u32 = 1 << 7;
    pub const IA: u32 = 1 << 8;
    pub const EMERGENCY: u32 = 1 << 9;
    pub const MCX: u32 = 1 << 10;
    pub const XCAP: u32 = 1 << 11;
    pub const VSIM: u32 = 1 << 12;
    pub const BIP: u32 = 1 << 13;
    pub const ENTERPRISE: u32 = 1 << 14;
}

/// PDP / IP protocol family for an APN profile.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IpProtocol {
    Ip = 0,
    Ipv6 = 1,
    #[default]
    Ipv4v6 = 2,
    Ppp = 3,
}

impl IpProtocol {
    /// Parses a protocol string (`"IP"`, `"IPV6"`, `"IPV4V6"`, `"PPP"`),
    /// matching case-insensitively.
    pub fn from_str_lossy(s: &str) -> Self {
        if s.eq_ignore_ascii_case("IP") || s.eq_ignore_ascii_case("IPV4") {
            Self::Ip
        } else if s.eq_ignore_ascii_case("IPV6") {
            Self::Ipv6
        } else if s.eq_ignore_ascii_case("PPP") {
            Self::Ppp
        } else {
            Self::Ipv4v6
        }
    }

    /// Returns the canonical Android RIL protocol string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ip => "IP",
            Self::Ipv6 => "IPV6",
            Self::Ipv4v6 => "IPV4V6",
            Self::Ppp => "PPP",
        }
    }
}

/// PDP authentication protocol.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthType {
    #[default]
    None = 0,
    Pap = 1,
    Chap = 2,
    PapChap = 3,
}

impl AuthType {
    /// Converts a raw Android/QMI auth type integer into `AuthType`.
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::None),
            1 => Some(Self::Pap),
            2 => Some(Self::Chap),
            3 => Some(Self::PapChap),
            _ => None,
        }
    }
}

/// Modem APN data profile record (OSS equivalent of QCRIL/QDPR profile entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnProfile {
    pub profile_id: i32,
    pub apn: String,
    pub protocol: IpProtocol,
    pub roaming_protocol: IpProtocol,
    pub auth_type: AuthType,
    pub apn_type_bitmask: u32,
    pub max_conns: u32,
    pub mtu_v4: u32,
    pub mtu_v6: u32,
    pub persistent: bool,
}

impl Default for ApnProfile {
    fn default() -> Self {
        Self {
            profile_id: -1,
            apn: String::new(),
            protocol: IpProtocol::Ipv4v6,
            roaming_protocol: IpProtocol::Ipv4v6,
            auth_type: AuthType::None,
            apn_type_bitmask: apn_types::NONE,
            max_conns: 0,
            mtu_v4: 0,
            mtu_v6: 0,
            persistent: false,
        }
    }
}

impl ApnProfile {
    /// Returns `true` if this profile supports all bits in `mask` (non-zero).
    #[inline]
    pub const fn supports_apn_type(&self, mask: u32) -> bool {
        mask != 0 && (self.apn_type_bitmask & mask) == mask
    }

    /// Case-insensitive ASCII APN comparison per 3GPP TS 23.003.
    #[inline]
    pub fn matches_apn(&self, apn: &str) -> bool {
        self.apn.eq_ignore_ascii_case(apn)
    }
}

/// In-memory APN profile store replacing `libqdpr.so` + `ProfileHandler`.
#[derive(Debug, Clone, Default)]
pub struct ProfileStore {
    profiles: Vec<ApnProfile>,
    initial_attach_profile_id: Option<i32>,
}

impl ProfileStore {
    /// Creates an empty `ProfileStore`.
    pub const fn new() -> Self {
        Self {
            profiles: Vec::new(),
            initial_attach_profile_id: None,
        }
    }

    /// Number of stored profiles.
    #[inline]
    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    /// Returns `true` if no profiles are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    /// Returns a slice of all stored profiles.
    #[inline]
    pub fn profiles(&self) -> &[ApnProfile] {
        &self.profiles
    }

    /// Inserts or updates a profile.
    ///
    /// Matching rules:
    /// - If `profile.profile_id >= 0`, matches an existing entry with the same `profile_id`.
    /// - Otherwise matches an existing entry with the same case-insensitive APN and
    ///   `apn_type_bitmask`.
    ///
    /// Returns `true` if an existing profile was updated, `false` if a new one was inserted.
    pub fn upsert(&mut self, profile: ApnProfile) -> bool {
        let existing_idx = if profile.profile_id >= 0 {
            self.profiles
                .iter()
                .position(|p| p.profile_id == profile.profile_id)
        } else {
            self.profiles.iter().position(|p| {
                p.profile_id < 0
                    && p.matches_apn(&profile.apn)
                    && p.apn_type_bitmask == profile.apn_type_bitmask
            })
        };

        if let Some(idx) = existing_idx {
            self.profiles[idx] = profile;
            true
        } else {
            self.profiles.push(profile);
            false
        }
    }

    /// Removes a profile by `profile_id`, returning it if present.
    pub fn remove_by_id(&mut self, profile_id: i32) -> Option<ApnProfile> {
        let idx = self.profiles.iter().position(|p| p.profile_id == profile_id)?;
        if self.initial_attach_profile_id == Some(profile_id) {
            self.initial_attach_profile_id = None;
        }
        Some(self.profiles.remove(idx))
    }

    /// Looks up a profile by `profile_id`.
    pub fn get_by_id(&self, profile_id: i32) -> Option<&ApnProfile> {
        self.profiles.iter().find(|p| p.profile_id == profile_id)
    }

    /// Looks up the first profile matching `apn` (case-insensitive ASCII).
    pub fn lookup_by_apn(&self, apn: &str) -> Option<&ApnProfile> {
        self.profiles.iter().find(|p| p.matches_apn(apn))
    }

    /// Returns all profiles whose `apn_type_bitmask` satisfies `apn_type_mask`.
    pub fn lookup_by_type(&self, apn_type_mask: u32) -> Vec<&ApnProfile> {
        if apn_type_mask == 0 {
            return Vec::new();
        }
        self.profiles
            .iter()
            .filter(|p| p.supports_apn_type(apn_type_mask))
            .collect()
    }

    /// Returns the first profile whose `apn_type_bitmask` satisfies `apn_type_mask`.
    pub fn lookup_first_by_type(&self, apn_type_mask: u32) -> Option<&ApnProfile> {
        if apn_type_mask == 0 {
            return None;
        }
        self.profiles
            .iter()
            .find(|p| p.supports_apn_type(apn_type_mask))
    }

    /// Looks up a profile matching both `apn` (case-insensitive) and `apn_type_mask`.
    pub fn lookup_by_apn_and_type(&self, apn: &str, apn_type_mask: u32) -> Option<&ApnProfile> {
        if apn_type_mask == 0 {
            return None;
        }
        self.profiles
            .iter()
            .find(|p| p.matches_apn(apn) && p.supports_apn_type(apn_type_mask))
    }

    /// Explicitly registers and selects the initial-attach (IA) profile.
    pub fn set_initial_attach_profile(&mut self, profile: ApnProfile) {
        let id = profile.profile_id;
        self.upsert(profile);
        if id >= 0 {
            self.initial_attach_profile_id = Some(id);
        } else {
            self.initial_attach_profile_id = None;
        }
    }

    /// Selects the best initial-attach profile according to QCRIL/Android precedence:
    /// 1. Explicitly pinned initial-attach `profile_id`, if present.
    /// 2. Persistent profile with `APN_TYPE_IA`.
    /// 3. Any profile with `APN_TYPE_IA`.
    /// 4. Persistent profile with `APN_TYPE_DEFAULT`.
    /// 5. Any profile with `APN_TYPE_DEFAULT`.
    pub fn select_initial_attach(&self) -> Option<&ApnProfile> {
        if let Some(id) = self.initial_attach_profile_id {
            if let Some(p) = self.get_by_id(id) {
                return Some(p);
            }
        }

        self.profiles
            .iter()
            .find(|p| p.persistent && p.supports_apn_type(apn_types::IA))
            .or_else(|| self.profiles.iter().find(|p| p.supports_apn_type(apn_types::IA)))
            .or_else(|| {
                self.profiles
                    .iter()
                    .find(|p| p.persistent && p.supports_apn_type(apn_types::DEFAULT))
            })
            .or_else(|| {
                self.profiles
                    .iter()
                    .find(|p| p.supports_apn_type(apn_types::DEFAULT))
            })
    }

    /// Removes all stored profiles and resets the initial-attach selection.
    pub fn clear(&mut self) {
        self.profiles.clear();
        self.initial_attach_profile_id = None;
    }

    /// Removes all non-persistent profiles, preserving `persistent == true` entries.
    pub fn clear_non_persistent(&mut self) {
        self.profiles.retain(|p| p.persistent);
        if let Some(id) = self.initial_attach_profile_id {
            if self.get_by_id(id).is_none() {
                self.initial_attach_profile_id = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn make_profile(id: i32, apn: &str, mask: u32, persistent: bool) -> ApnProfile {
        ApnProfile {
            profile_id: id,
            apn: apn.to_string(),
            protocol: IpProtocol::Ipv4v6,
            roaming_protocol: IpProtocol::Ip,
            auth_type: AuthType::None,
            apn_type_bitmask: mask,
            max_conns: 4,
            mtu_v4: 1500,
            mtu_v6: 1500,
            persistent,
        }
    }

    #[test]
    fn upsert_and_lookup_by_apn_and_type() {
        let mut store = ProfileStore::new();
        assert!(store.is_empty());

        let p1 = make_profile(1, "internet", apn_types::DEFAULT | apn_types::SUPL, true);
        let p2 = make_profile(2, "ims", apn_types::IMS, true);
        assert!(!store.upsert(p1));
        assert!(!store.upsert(p2));
        assert_eq!(store.len(), 2);

        // Case-insensitive APN lookup
        let found = store.lookup_by_apn("INTERNET").expect("apn found");
        assert_eq!(found.profile_id, 1);

        // Update existing profile_id
        let mut p1_updated = make_profile(1, "internet.v2", apn_types::DEFAULT, true);
        p1_updated.mtu_v4 = 1420;
        assert!(store.upsert(p1_updated));
        assert_eq!(store.len(), 2);
        assert_eq!(store.get_by_id(1).unwrap().mtu_v4, 1420);
        assert_eq!(store.lookup_by_apn("internet.v2").unwrap().profile_id, 1);

        // Lookup by type
        let ims = store.lookup_by_type(apn_types::IMS);
        assert_eq!(ims.len(), 1);
        assert_eq!(ims[0].profile_id, 2);
        assert!(store
            .lookup_by_apn_and_type("IMS", apn_types::IMS)
            .is_some());
        assert!(store.lookup_by_type(apn_types::NONE).is_empty());
    }

    #[test]
    fn initial_attach_selection_precedence() {
        let mut store = ProfileStore::new();
        assert!(store.select_initial_attach().is_none());

        store.upsert(make_profile(10, "default.apn", apn_types::DEFAULT, false));
        assert_eq!(store.select_initial_attach().unwrap().profile_id, 10);

        store.upsert(make_profile(11, "default.persist", apn_types::DEFAULT, true));
        assert_eq!(store.select_initial_attach().unwrap().profile_id, 11);

        store.upsert(make_profile(12, "ia.temp", apn_types::IA, false));
        assert_eq!(store.select_initial_attach().unwrap().profile_id, 12);

        store.upsert(make_profile(13, "ia.persist", apn_types::IA, true));
        assert_eq!(store.select_initial_attach().unwrap().profile_id, 13);

        // Explicit pin overrides precedence
        store.set_initial_attach_profile(make_profile(20, "explicit.ia", apn_types::DEFAULT, false));
        assert_eq!(store.select_initial_attach().unwrap().profile_id, 20);
    }

    #[test]
    fn clear_and_clear_non_persistent() {
        let mut store = ProfileStore::new();
        store.upsert(make_profile(1, "persist", apn_types::DEFAULT, true));
        store.upsert(make_profile(2, "temp", apn_types::MMS, false));

        store.clear_non_persistent();
        assert_eq!(store.len(), 1);
        assert!(store.get_by_id(1).is_some());
        assert!(store.get_by_id(2).is_none());

        store.clear();
        assert!(store.is_empty());
        assert!(store.select_initial_attach().is_none());
    }
}
