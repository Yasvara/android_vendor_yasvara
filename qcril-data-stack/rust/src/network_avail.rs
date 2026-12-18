// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! OSS replacement for `NetworkAvailabilityHandler`.
//!
//! Tracks per-APN preferred and available radio access technologies (RATs)
//! reported by modem DSD system-status indications and answers handover /
//! IWLAN preference queries for Android Qualified Networks Service (QNS).

use alloc::vec::Vec;

/// Radio access network type matching Android `AccessNetworkType` / QMI DSD RATs.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessNetwork {
    #[default]
    Unknown = 0,
    Geran = 1,
    Utran = 2,
    Eutran = 3,
    Iwlan = 4,
    Ngran = 5,
}

impl AccessNetwork {
    /// Returns the single-bit availability mask for this RAT (`0` for `Unknown`).
    #[inline]
    pub const fn to_bitmask(self) -> u32 {
        match self {
            Self::Unknown => 0,
            Self::Geran => 1 << 0,
            Self::Utran => 1 << 1,
            Self::Eutran => 1 << 2,
            Self::Iwlan => 1 << 3,
            Self::Ngran => 1 << 4,
        }
    }

    /// Maps an Android `AccessNetworkType` integer (0=Unknown, 1=GERAN, 2=UTRAN,
    /// 3=EUTRAN, 5=IWLAN, 6=NGRAN) into `AccessNetwork`.
    pub const fn from_android_ran(ran: i32) -> Self {
        match ran {
            1 => Self::Geran,
            2 => Self::Utran,
            3 => Self::Eutran,
            5 => Self::Iwlan,
            6 => Self::Ngran,
            _ => Self::Unknown,
        }
    }
}

/// Preferred and available RATs for an APN type bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApnPreferredSystem {
    pub apn_type_mask: u32,
    pub preferred_rat: AccessNetwork,
    pub available_rats_mask: u32,
}

impl ApnPreferredSystem {
    /// Returns `true` if `rat` is present in `available_rats_mask`.
    #[inline]
    pub const fn is_rat_available(&self, rat: AccessNetwork) -> bool {
        let bit = rat.to_bitmask();
        bit != 0 && (self.available_rats_mask & bit) != 0
    }
}

/// Tracks modem DSD system status per APN type (`NetworkAvailabilityHandler`).
#[derive(Debug, Clone, Default)]
pub struct NetworkAvailabilityTracker {
    entries: Vec<ApnPreferredSystem>,
}

impl NetworkAvailabilityTracker {
    /// Creates an empty `NetworkAvailabilityTracker`.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Replaces the tracked APN preferred-system table from a fresh DSD
    /// system-status snapshot.
    pub fn update_system_status(&mut self, entries: Vec<ApnPreferredSystem>) {
        self.entries = entries;
    }

    /// Inserts or updates a single APN preferred-system entry by `apn_type_mask`.
    pub fn upsert_apn_system(&mut self, entry: ApnPreferredSystem) {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.apn_type_mask == entry.apn_type_mask)
        {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
    }

    /// Resolves the `ApnPreferredSystem` entry matching `apn_type`:
    /// exact `apn_type_mask` match first, then first entry containing all bits
    /// of `apn_type`.
    fn find_entry(&self, apn_type: u32) -> Option<&ApnPreferredSystem> {
        if apn_type == 0 {
            return None;
        }
        self.entries
            .iter()
            .find(|e| e.apn_type_mask == apn_type)
            .or_else(|| {
                self.entries
                    .iter()
                    .find(|e| (e.apn_type_mask & apn_type) == apn_type)
            })
    }

    /// Returns the preferred `AccessNetwork` for `apn_type`, or
    /// `AccessNetwork::Unknown` if no entry matches.
    pub fn get_preferred_rat(&self, apn_type: u32) -> AccessNetwork {
        self.find_entry(apn_type)
            .map(|e| e.preferred_rat)
            .unwrap_or(AccessNetwork::Unknown)
    }

    /// Returns `true` if `AccessNetwork::Iwlan` is the preferred RAT for `apn_type`.
    pub fn is_iwlan_preferred(&self, apn_type: u32) -> bool {
        self.get_preferred_rat(apn_type) == AccessNetwork::Iwlan
    }

    /// Returns the `available_rats_mask` for `apn_type`, or `0` if unknown.
    pub fn get_available_rats_mask(&self, apn_type: u32) -> u32 {
        self.find_entry(apn_type)
            .map(|e| e.available_rats_mask)
            .unwrap_or(0)
    }

    /// Returns `true` if `rat` is currently available for `apn_type`.
    pub fn is_rat_available(&self, apn_type: u32, rat: AccessNetwork) -> bool {
        self.find_entry(apn_type)
            .map(|e| e.is_rat_available(rat))
            .unwrap_or(false)
    }

    /// Returns the current slice of tracked APN preferred-system entries.
    #[inline]
    pub fn entries(&self) -> &[ApnPreferredSystem] {
        &self.entries
    }

    /// Clears all tracked system-status entries.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const APN_DEFAULT: u32 = 1 << 0;
    const APN_MMS: u32 = 1 << 1;
    const APN_IMS: u32 = 1 << 6;

    #[test]
    fn system_status_and_iwlan_preference() {
        let mut tracker = NetworkAvailabilityTracker::new();
        assert_eq!(tracker.get_preferred_rat(APN_IMS), AccessNetwork::Unknown);
        assert!(!tracker.is_iwlan_preferred(APN_IMS));

        tracker.update_system_status(vec![
            ApnPreferredSystem {
                apn_type_mask: APN_DEFAULT | APN_MMS,
                preferred_rat: AccessNetwork::Ngran,
                available_rats_mask: AccessNetwork::Ngran.to_bitmask()
                    | AccessNetwork::Eutran.to_bitmask(),
            },
            ApnPreferredSystem {
                apn_type_mask: APN_IMS,
                preferred_rat: AccessNetwork::Iwlan,
                available_rats_mask: AccessNetwork::Iwlan.to_bitmask()
                    | AccessNetwork::Ngran.to_bitmask(),
            },
        ]);

        assert_eq!(tracker.get_preferred_rat(APN_DEFAULT), AccessNetwork::Ngran);
        assert_eq!(tracker.get_preferred_rat(APN_MMS), AccessNetwork::Ngran);
        assert!(!tracker.is_iwlan_preferred(APN_DEFAULT));

        assert_eq!(tracker.get_preferred_rat(APN_IMS), AccessNetwork::Iwlan);
        assert!(tracker.is_iwlan_preferred(APN_IMS));
        assert!(tracker.is_rat_available(APN_IMS, AccessNetwork::Ngran));
        assert!(!tracker.is_rat_available(APN_IMS, AccessNetwork::Geran));

        // Exact-mask entry takes precedence over combined mask
        tracker.upsert_apn_system(ApnPreferredSystem {
            apn_type_mask: APN_MMS,
            preferred_rat: AccessNetwork::Eutran,
            available_rats_mask: AccessNetwork::Eutran.to_bitmask(),
        });
        assert_eq!(tracker.get_preferred_rat(APN_MMS), AccessNetwork::Eutran);
        assert_eq!(tracker.get_preferred_rat(APN_DEFAULT), AccessNetwork::Ngran);
    }

    #[test]
    fn android_ran_mapping_and_clear() {
        assert_eq!(AccessNetwork::from_android_ran(1), AccessNetwork::Geran);
        assert_eq!(AccessNetwork::from_android_ran(2), AccessNetwork::Utran);
        assert_eq!(AccessNetwork::from_android_ran(3), AccessNetwork::Eutran);
        assert_eq!(AccessNetwork::from_android_ran(5), AccessNetwork::Iwlan);
        assert_eq!(AccessNetwork::from_android_ran(6), AccessNetwork::Ngran);
        assert_eq!(AccessNetwork::from_android_ran(99), AccessNetwork::Unknown);

        let mut tracker = NetworkAvailabilityTracker::new();
        tracker.upsert_apn_system(ApnPreferredSystem {
            apn_type_mask: APN_IMS,
            preferred_rat: AccessNetwork::Iwlan,
            available_rats_mask: AccessNetwork::Iwlan.to_bitmask(),
        });
        tracker.clear();
        assert!(tracker.entries().is_empty());
        assert_eq!(tracker.get_preferred_rat(APN_IMS), AccessNetwork::Unknown);
    }
}
