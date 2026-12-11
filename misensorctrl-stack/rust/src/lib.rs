// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Spec 0 `libmiSensorCtrl` core (`#![no_std]`, zero-alloc).
//!
//! Encodes the exact Ghidra-verified sensor slot table, callback type filter
//! bitmask, and multi-user reference counter from Onyx `libmiSensorCtrl.so`.

#![cfg_attr(feature = "standalone", no_std)]

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

pub const MAX_SLOTS: usize = 5;
pub const MAX_DISPLAYS: usize = 2;
pub const MAX_USERS: usize = 6;

pub const SENSOR_LIGHT: i32 = 5;
pub const SENSOR_SLOT3: i32 = 0x1FA_266F;
pub const SENSOR_SLOT4: i32 = 0x1FA_2672;
pub const SENSOR_SEC_LIGHT_DEFAULT: i32 = 0x1FA_2689;
pub const SENSOR_FOLD: i32 = 0x1FA_268F;
pub const SENSOR_CCT_FALLBACK: i32 = 0x1FA_2690;
pub const SENSOR_CCT_PRIMARY: i32 = 0x1FA_26A4;

// Exact Ghidra bitmask from `SensorRecordCallbackFunction`:
// base = 0x1FA266F, bits {0, 3, 26, 32, 33, 53}.
const ACCEPTED_CUSTOM_MASK: u64 = 0x0020_0003_0400_0009;

pub const TRANS_NONE: i32 = 0;
pub const TRANS_START: i32 = 1;
pub const TRANS_STOP: i32 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasMscSensorSpec {
    pub primary_type: i32,
    pub fallback_type: i32,
    pub wakeup: u8,
    pub valid: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct YasMscTracker {
    pub running: [[u8; MAX_DISPLAYS]; MAX_SLOTS],
    pub refcount: [[i32; MAX_DISPLAYS]; MAX_SLOTS],
    pub active_users: [[u8; MAX_USERS]; MAX_SLOTS],
}

#[inline]
pub fn is_accepted_event_type(sensor_type: i32) -> bool {
    if sensor_type == SENSOR_LIGHT {
        return true;
    }
    let offset = sensor_type.wrapping_sub(SENSOR_SLOT3) as u32;
    offset < 0x36 && ((1u64 << offset) & ACCEPTED_CUSTOM_MASK) != 0
}

#[inline]
pub fn resolve_slot(slot: i32, display_id: i32, sec_light_type: i32) -> YasMscSensorSpec {
    if display_id < 0 || (display_id as usize) >= MAX_DISPLAYS {
        return YasMscSensorSpec::default();
    }
    match slot {
        0 => YasMscSensorSpec {
            primary_type: if display_id == 1 { sec_light_type } else { SENSOR_LIGHT },
            fallback_type: 0,
            wakeup: 0,
            valid: 1,
        },
        1 => YasMscSensorSpec {
            primary_type: SENSOR_FOLD,
            fallback_type: 0,
            wakeup: 1,
            valid: 1,
        },
        2 => YasMscSensorSpec {
            primary_type: SENSOR_CCT_PRIMARY,
            fallback_type: SENSOR_CCT_FALLBACK,
            wakeup: 0,
            valid: 1,
        },
        3 => YasMscSensorSpec {
            primary_type: SENSOR_SLOT3,
            fallback_type: 0,
            wakeup: 0,
            valid: 1,
        },
        4 => YasMscSensorSpec {
            primary_type: SENSOR_SLOT4,
            fallback_type: 0,
            wakeup: 0,
            valid: 1,
        },
        _ => YasMscSensorSpec::default(),
    }
}

impl YasMscTracker {
    #[inline]
    fn valid_slot_disp(slot: i32, display_id: i32) -> Option<(usize, usize)> {
        if slot < 0 || display_id < 0 {
            return None;
        }
        let s = slot as usize;
        let d = display_id as usize;
        if s < MAX_SLOTS && d < MAX_DISPLAYS {
            Some((s, d))
        } else {
            None
        }
    }

    #[inline]
    pub fn update_user(&mut self, op: i32, slot: i32, display_id: i32, user: u32) -> i32 {
        let Some((s, d)) = Self::valid_slot_disp(slot, display_id) else {
            return -1;
        };
        let u = user as usize;
        if u >= MAX_USERS {
            return -1;
        }
        if op == 0 {
            if self.refcount[s][d] > 0 && self.active_users[s][u] != 0 {
                self.refcount[s][d] -= 1;
                self.active_users[s][u] = 0;
            }
        } else if op == 1 && self.active_users[s][u] == 0 {
            self.refcount[s][d] += 1;
            self.active_users[s][u] = 1;
        }
        0
    }

    #[inline]
    pub fn plan_transition(&self, op: i32, slot: i32, display_id: i32) -> i32 {
        let Some((s, d)) = Self::valid_slot_disp(slot, display_id) else {
            return TRANS_NONE;
        };
        if op == 0 {
            if self.running[s][d] != 0 && self.refcount[s][d] == 0 {
                return TRANS_STOP;
            }
        } else if op == 1 && self.running[s][d] == 0 {
            return TRANS_START;
        }
        TRANS_NONE
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_msc_tracker_init(tracker: *mut YasMscTracker) {
    if !tracker.is_null() {
        *tracker = YasMscTracker::default();
    }
}

#[no_mangle]
pub extern "C" fn yas_msc_is_accepted_event_type(sensor_type: i32) -> bool {
    is_accepted_event_type(sensor_type)
}

#[no_mangle]
pub extern "C" fn yas_msc_resolve_slot(
    slot: i32,
    display_id: i32,
    sec_light_type: i32,
) -> YasMscSensorSpec {
    resolve_slot(slot, display_id, sec_light_type)
}

#[no_mangle]
pub unsafe extern "C" fn yas_msc_update_user(
    tracker: *mut YasMscTracker,
    op: i32,
    slot: i32,
    display_id: i32,
    user: u32,
) -> i32 {
    if tracker.is_null() {
        return -1;
    }
    (*tracker).update_user(op, slot, display_id, user)
}

#[no_mangle]
pub unsafe extern "C" fn yas_msc_plan_transition(
    tracker: *const YasMscTracker,
    op: i32,
    slot: i32,
    display_id: i32,
) -> i32 {
    if tracker.is_null() {
        return TRANS_NONE;
    }
    (*tracker).plan_transition(op, slot, display_id)
}

#[no_mangle]
pub unsafe extern "C" fn yas_msc_set_running(
    tracker: *mut YasMscTracker,
    slot: i32,
    display_id: i32,
    running: u8,
) {
    if tracker.is_null() {
        return;
    }
    if let Some((s, d)) = YasMscTracker::valid_slot_disp(slot, display_id) {
        (*tracker).running[s][d] = if running != 0 { 1 } else { 0 };
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_msc_is_running(
    tracker: *const YasMscTracker,
    slot: u32,
    display_id: i32,
) -> i32 {
    if tracker.is_null() || display_id < 0 {
        return 0;
    }
    let s = slot as usize;
    let d = display_id as usize;
    if s < MAX_SLOTS && d < MAX_DISPLAYS {
        (*tracker).running[s][d] as i32
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_msc_check_user(
    tracker: *const YasMscTracker,
    slot: i32,
    user: u32,
) -> i32 {
    if tracker.is_null() || slot < 0 {
        return 0;
    }
    let s = slot as usize;
    let u = user as usize;
    if s < MAX_SLOTS && u < MAX_USERS {
        (*tracker).active_users[s][u] as i32
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_msc_set_user(
    tracker: *mut YasMscTracker,
    slot: i32,
    user: u32,
    active: u8,
) {
    if tracker.is_null() || slot < 0 {
        return;
    }
    let s = slot as usize;
    let u = user as usize;
    if s < MAX_SLOTS && u < MAX_USERS {
        (*tracker).active_users[s][u] = if active != 0 { 1 } else { 0 };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_filter_matches_ghidra_bitmask() {
        for t in [
            SENSOR_LIGHT,
            SENSOR_SLOT3,
            SENSOR_SLOT4,
            SENSOR_SEC_LIGHT_DEFAULT,
            SENSOR_FOLD,
            SENSOR_CCT_FALLBACK,
            SENSOR_CCT_PRIMARY,
        ] {
            assert!(is_accepted_event_type(t), "expected type 0x{t:x} accepted");
        }
        for t in [0, 1, 8, 0x1FA_266E, 0x1FA_2670, 0x1FA_26A5] {
            assert!(!is_accepted_event_type(t), "expected type 0x{t:x} rejected");
        }
    }

    #[test]
    fn slot_resolution_matches_stock() {
        assert_eq!(resolve_slot(0, 0, SENSOR_SEC_LIGHT_DEFAULT).primary_type, SENSOR_LIGHT);
        assert_eq!(resolve_slot(0, 1, 0x1234).primary_type, 0x1234);
        let fold = resolve_slot(1, 0, SENSOR_SEC_LIGHT_DEFAULT);
        assert_eq!(fold.primary_type, SENSOR_FOLD);
        assert_eq!(fold.wakeup, 1);
        let cct = resolve_slot(2, 0, SENSOR_SEC_LIGHT_DEFAULT);
        assert_eq!(cct.primary_type, SENSOR_CCT_PRIMARY);
        assert_eq!(cct.fallback_type, SENSOR_CCT_FALLBACK);
        assert_eq!(resolve_slot(5, 0, SENSOR_SEC_LIGHT_DEFAULT).valid, 0);
    }

    #[test]
    fn multi_user_refcount_controls_start_stop() {
        let mut tr = YasMscTracker::default();
        assert_eq!(tr.update_user(1, 0, 0, 1), 0);
        assert_eq!(tr.plan_transition(1, 0, 0), TRANS_START);
        tr.running[0][0] = 1;

        // Second user joins -> already running, no duplicate start.
        assert_eq!(tr.update_user(1, 0, 0, 2), 0);
        assert_eq!(tr.plan_transition(1, 0, 0), TRANS_NONE);

        // First user leaves -> still 1 active user, do not stop.
        assert_eq!(tr.update_user(0, 0, 0, 1), 0);
        assert_eq!(tr.plan_transition(0, 0, 0), TRANS_NONE);

        // Last user leaves -> stop sensor.
        assert_eq!(tr.update_user(0, 0, 0, 2), 0);
        assert_eq!(tr.plan_transition(0, 0, 0), TRANS_STOP);
    }
}
