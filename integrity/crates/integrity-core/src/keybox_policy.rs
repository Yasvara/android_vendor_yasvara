// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

//! Renewal policy for the RKP keybox, shared by Laras' scheduler and any native caller.
//!
//! RKP certificate chains are short-lived. These helpers answer only "is it time?" from
//! timestamps supplied by the caller: they never read the clock, the file, or the network,
//! so they stay deterministic and testable on both host and device.

use crate::contract::{KEYBOX_MIN_PROVISION_INTERVAL_HOURS, KEYBOX_RENEW_MARGIN_DAYS};

pub const DAY_MS: i64 = 86_400_000;
pub const HOUR_MS: i64 = 3_600_000;

/// True when the installed keybox expires within [`KEYBOX_RENEW_MARGIN_DAYS`].
///
/// An unknown expiry (`0` or negative) is never due: replacing a working keybox because
/// its metadata failed to parse would be worse than keeping it.
pub fn renewal_due(not_after_ms: i64, now_ms: i64) -> bool {
    if not_after_ms <= 0 {
        return false;
    }
    not_after_ms.saturating_sub(now_ms) <= KEYBOX_RENEW_MARGIN_DAYS as i64 * DAY_MS
}

/// True when the previous attempt is old enough to retry (or none was recorded yet).
pub fn provision_allowed(last_attempt_ms: i64, now_ms: i64) -> bool {
    last_attempt_ms <= 0
        || now_ms.saturating_sub(last_attempt_ms)
            >= KEYBOX_MIN_PROVISION_INTERVAL_HOURS as i64 * HOUR_MS
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    #[test]
    fn unknown_expiry_never_renews() {
        assert!(!renewal_due(0, NOW));
        assert!(!renewal_due(-1, NOW));
    }

    #[test]
    fn renewal_starts_exactly_at_the_margin() {
        let margin = KEYBOX_RENEW_MARGIN_DAYS as i64 * DAY_MS;
        assert!(!renewal_due(NOW + margin + 1, NOW));
        assert!(renewal_due(NOW + margin, NOW));
        assert!(renewal_due(NOW + DAY_MS, NOW));
    }

    #[test]
    fn expired_is_due() {
        assert!(renewal_due(NOW - 1, NOW));
        // Negative/zero means "unknown", not "expired": never rotate blindly.
        assert!(!renewal_due(i64::MIN, NOW));
    }

    #[test]
    fn attempts_are_rate_limited() {
        assert!(provision_allowed(0, NOW));
        assert!(!provision_allowed(NOW - HOUR_MS, NOW));
        assert!(provision_allowed(
            NOW - KEYBOX_MIN_PROVISION_INTERVAL_HOURS as i64 * HOUR_MS,
            NOW
        ));
    }
}
