//! Xiaomi QCRIL Emergency Call Code (ECC) engine with immutable 3GPP TS 22.101
//! and Indonesia (MCC 510) safety floors.

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::{c_char, c_void, CStr};
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};

use crate::ecc_xml::{
    load_all_ecc_configs, EccEntry, EccPrefEntry, CAT_AMBULANCE, CAT_FIRE, CAT_NONE, CAT_POLICE,
    COND_ALWAYS_REAL, COND_FAKE_WITH_SIM, COND_FAKE_WITH_SIM_REAL_NO_SIM, COND_NO_SIM_ONLY,
    COND_SIM_ONLY,
};
use crate::props::{set_prop, PROP_VALUE_MAX};
use crate::state::PthreadMutex;

const MAX_DIAL_TRACK_HISTORY: usize = 16;
const MAX_SLOTS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorEcc {
    pub number: &'static str,
    pub category: u8,
    pub condition: i32,
}

/// Universal 3GPP TS 22.101 always-real ECC floor.
pub const UNIVERSAL_ALWAYS_FLOOR: &[FloorEcc] = &[
    FloorEcc {
        number: "112",
        category: CAT_NONE,
        condition: COND_ALWAYS_REAL,
    },
    FloorEcc {
        number: "911",
        category: CAT_NONE,
        condition: COND_ALWAYS_REAL,
    },
];

/// Universal 3GPP TS 22.101 no-SIM ECC floor (`condition = 0`).
pub const UNIVERSAL_NO_SIM_FLOOR: &[FloorEcc] = &[
    FloorEcc {
        number: "000",
        category: CAT_NONE,
        condition: COND_NO_SIM_ONLY,
    },
    FloorEcc {
        number: "08",
        category: CAT_NONE,
        condition: COND_NO_SIM_ONLY,
    },
    FloorEcc {
        number: "110",
        category: CAT_NONE,
        condition: COND_NO_SIM_ONLY,
    },
    FloorEcc {
        number: "118",
        category: CAT_NONE,
        condition: COND_NO_SIM_ONLY,
    },
    FloorEcc {
        number: "119",
        category: CAT_NONE,
        condition: COND_NO_SIM_ONLY,
    },
    FloorEcc {
        number: "999",
        category: CAT_NONE,
        condition: COND_NO_SIM_ONLY,
    },
];

/// Indonesia (MCC 510) immutable safety floor.
pub const INDONESIA_510_FLOOR: &[FloorEcc] = &[
    FloorEcc {
        number: "112",
        category: CAT_NONE,
        condition: COND_ALWAYS_REAL,
    },
    FloorEcc {
        number: "110",
        category: CAT_POLICE,
        condition: COND_ALWAYS_REAL,
    },
    FloorEcc {
        number: "113",
        category: CAT_FIRE,
        condition: COND_ALWAYS_REAL,
    },
    FloorEcc {
        number: "118",
        category: CAT_AMBULANCE,
        condition: COND_ALWAYS_REAL,
    },
    FloorEcc {
        number: "119",
        category: CAT_AMBULANCE,
        condition: COND_ALWAYS_REAL,
    },
];

pub type GetCardStatusFn = unsafe extern "C" fn(slot: *mut u32) -> i32;

static CARD_STATUS_CB: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static ACTIVE_SLOT: AtomicU8 = AtomicU8::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialCallTrackRecord {
    pub call_id: u16,
    pub slot: u8,
    pub req_non_null: bool,
    pub sim_present: bool,
}

struct EccEngineState {
    initialized: bool,
    entries: Vec<EccEntry>,
    preferences: Vec<EccPrefEntry>,
    slot_plmn: [String; MAX_SLOTS],
    slot_sim_present: [bool; MAX_SLOTS],
    dial_history: [Option<DialCallTrackRecord>; MAX_DIAL_TRACK_HISTORY],
    dial_cursor: usize,
}

impl EccEngineState {
    const fn new() -> Self {
        Self {
            initialized: false,
            entries: Vec::new(),
            preferences: Vec::new(),
            slot_plmn: [String::new(), String::new()],
            slot_sim_present: [false; MAX_SLOTS],
            dial_history: [None; MAX_DIAL_TRACK_HISTORY],
            dial_cursor: 0,
        }
    }

    fn ensure_loaded(&mut self) {
        if !self.initialized {
            let loaded = load_all_ecc_configs();
            self.entries = loaded.entries;
            self.preferences = loaded.preferences;
            self.initialized = true;
        }
    }
}

static ECC_STATE: PthreadMutex<EccEngineState> = PthreadMutex::new(EccEngineState::new());

pub fn set_card_status_cb_rs(cb: *const c_void) {
    CARD_STATUS_CB.store(cb as *mut c_void, Ordering::Release);
}

pub fn set_slot_context(slot: u8, plmn: &str, sim_present: bool) {
    let idx = usize::from(slot % (MAX_SLOTS as u8));
    ACTIVE_SLOT.store(idx as u8, Ordering::Release);
    let mut state = ECC_STATE.lock();
    state.slot_plmn[idx].clear();
    state.slot_plmn[idx].push_str(plmn.trim());
    state.slot_sim_present[idx] = sim_present;
}

pub fn load_entries_for_test(entries: Vec<EccEntry>) {
    let mut state = ECC_STATE.lock();
    state.entries = entries;
    state.initialized = true;
}

fn plmn_matches(entry_plmns: &[String], active_plmn: &str) -> bool {
    if entry_plmns.is_empty() {
        return true;
    }
    if active_plmn.is_empty() {
        return false;
    }
    entry_plmns.iter().any(|p| {
        p == active_plmn || (p.len() == 3 && active_plmn.starts_with(p.as_str()))
    })
}

fn is_indonesia_plmn(plmn: &str) -> bool {
    plmn.starts_with("510")
}

fn query_sim_present(slot: u8, cached: bool) -> bool {
    let cb_ptr = CARD_STATUS_CB.load(Ordering::Acquire);
    if !cb_ptr.is_null() {
        let mut s = u32::from(slot);
        let rc = unsafe {
            let f: GetCardStatusFn = core::mem::transmute(cb_ptr);
            f(&mut s)
        };
        // QCRIL_UIM_CARD_STATUS_PRESENT == 1
        if rc == 1 {
            return true;
        }
        if rc == 0 {
            return false;
        }
    }
    cached
}

fn match_number_in_state(state: &EccEngineState, number: &str, active_plmn: &str) -> Option<i32> {
    let trimmed = number.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Universal always-real floor (112, 911)
    if let Some(f) = UNIVERSAL_ALWAYS_FLOOR.iter().find(|e| e.number == trimmed) {
        return Some(f.condition);
    }

    // 2. Indonesia (MCC 510) safety floor
    if is_indonesia_plmn(active_plmn) {
        if let Some(f) = INDONESIA_510_FLOOR.iter().find(|e| e.number == trimmed) {
            return Some(f.condition);
        }
    }

    // 3. PLMN-matched XML entries
    if let Some(e) = state
        .entries
        .iter()
        .find(|e| e.number == trimmed && plmn_matches(&e.plmns, active_plmn))
    {
        return Some(e.condition);
    }

    // 4. Universal no-SIM floor
    if let Some(f) = UNIVERSAL_NO_SIM_FLOOR.iter().find(|e| e.number == trimmed) {
        return Some(f.condition);
    }

    None
}

/// Evaluates Xiaomi ECC condition (0..5) against SIM present/absent state.
pub fn evaluate_ecc_condition(condition: i32, sim_present: bool) -> (i32, i32) {
    match condition {
        COND_NO_SIM_ONLY => {
            if !sim_present {
                (1, 0)
            } else {
                (0, 0)
            }
        }
        COND_ALWAYS_REAL => (1, 0),
        COND_FAKE_WITH_SIM_REAL_NO_SIM => {
            if sim_present {
                (0, 1)
            } else {
                (1, 0)
            }
        }
        COND_SIM_ONLY => {
            if sim_present {
                (1, 0)
            } else {
                (0, 0)
            }
        }
        COND_FAKE_WITH_SIM => {
            if sim_present {
                (0, 1)
            } else {
                (0, 0)
            }
        }
        _ => (0, 0),
    }
}

pub unsafe fn calling_number_in_ecc_list_rs(
    out_condition: *mut i32,
    number: *const c_char,
) -> i32 {
    if number.is_null() {
        return 0;
    }
    let Ok(num_str) = CStr::from_ptr(number).to_str() else {
        return 0;
    };

    let slot = usize::from(ACTIVE_SLOT.load(Ordering::Acquire) % (MAX_SLOTS as u8));
    let mut state = ECC_STATE.lock();
    state.ensure_loaded();
    let plmn = state.slot_plmn[slot].clone();

    if let Some(cond) = match_number_in_state(&state, num_str, &plmn) {
        if !out_condition.is_null() {
            *out_condition = cond;
        }
        1
    } else {
        0
    }
}

pub unsafe fn get_emergency_flags_rs(
    condition: i32,
    out_is_real_ecc: *mut i32,
    out_is_fake_ecc: *mut i32,
) {
    let slot = ACTIVE_SLOT.load(Ordering::Acquire) % (MAX_SLOTS as u8);
    let cached_sim = {
        let state = ECC_STATE.lock();
        state.slot_sim_present[usize::from(slot)]
    };
    let sim_present = query_sim_present(slot, cached_sim);
    let (is_real, is_fake) = evaluate_ecc_condition(condition, sim_present);
    if !out_is_real_ecc.is_null() {
        *out_is_real_ecc = is_real;
    }
    if !out_is_fake_ecc.is_null() {
        *out_is_fake_ecc = is_fake;
    }
}

pub fn add_dial_call_req_more_info_rs(call_id: u16, req_ptr: *mut c_void) {
    let slot = ACTIVE_SLOT.load(Ordering::Acquire) % (MAX_SLOTS as u8);
    let mut state = ECC_STATE.lock();
    let sim_present = state.slot_sim_present[usize::from(slot)];
    let cursor = state.dial_cursor % MAX_DIAL_TRACK_HISTORY;
    state.dial_history[cursor] = Some(DialCallTrackRecord {
        call_id,
        slot,
        req_non_null: !req_ptr.is_null(),
        sim_present,
    });
    state.dial_cursor = state.dial_cursor.wrapping_add(1);
}

pub fn set_property_value_for_ecc_rs(slot: u8) {
    let idx = usize::from(slot % (MAX_SLOTS as u8));
    let (plmn, ecc_csv) = {
        let mut state = ECC_STATE.lock();
        state.ensure_loaded();
        let plmn = state.slot_plmn[idx].clone();
        let mut nums: Vec<&str> = Vec::new();
        for f in UNIVERSAL_ALWAYS_FLOOR {
            if !nums.contains(&f.number) {
                nums.push(f.number);
            }
        }
        if is_indonesia_plmn(&plmn) {
            for f in INDONESIA_510_FLOOR {
                if !nums.contains(&f.number) {
                    nums.push(f.number);
                }
            }
        }
        for e in &state.entries {
            if plmn_matches(&e.plmns, &plmn) && !nums.contains(&e.number.as_str()) {
                nums.push(e.number.as_str());
            }
        }

        let mut csv = String::new();
        for n in nums {
            let add_len = if csv.is_empty() { n.len() } else { n.len() + 1 };
            if csv.len() + add_len >= PROP_VALUE_MAX {
                break;
            }
            if !csv.is_empty() {
                csv.push(',');
            }
            csv.push_str(n);
        }
        (plmn, csv)
    };

    let plmn_key = if idx == 0 { "ril.mcc.mnc0" } else { "ril.mcc.mnc1" };
    let ecc_key = if idx == 0 { "ril.ecclist" } else { "ril.ecclist1" };

    if !plmn.is_empty() {
        let _ = set_prop(plmn_key, &plmn);
    }
    if !ecc_csv.is_empty() {
        let _ = set_prop(ecc_key, &ecc_csv);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_universal_and_indonesia_510_floors() {
        set_slot_context(0, "51010", true);
        load_entries_for_test(Vec::new());

        for num in [b"112\0".as_slice(), b"911\0", b"110\0", b"113\0", b"118\0", b"119\0"] {
            let mut cond = -1;
            let found = unsafe { calling_number_in_ecc_list_rs(&mut cond, num.as_ptr().cast()) };
            assert_eq!(found, 1);
            assert_eq!(cond, COND_ALWAYS_REAL);
        }

        let mut cond = -1;
        let not_ecc = unsafe { calling_number_in_ecc_list_rs(&mut cond, b"12345\0".as_ptr().cast()) };
        assert_eq!(not_ecc, 0);
    }

    #[test]
    fn test_condition_matrix_sim_present_vs_absent() {
        assert_eq!(evaluate_ecc_condition(COND_NO_SIM_ONLY, false), (1, 0));
        assert_eq!(evaluate_ecc_condition(COND_NO_SIM_ONLY, true), (0, 0));

        assert_eq!(evaluate_ecc_condition(COND_ALWAYS_REAL, false), (1, 0));
        assert_eq!(evaluate_ecc_condition(COND_ALWAYS_REAL, true), (1, 0));

        assert_eq!(evaluate_ecc_condition(COND_FAKE_WITH_SIM_REAL_NO_SIM, false), (1, 0));
        assert_eq!(evaluate_ecc_condition(COND_FAKE_WITH_SIM_REAL_NO_SIM, true), (0, 1));

        assert_eq!(evaluate_ecc_condition(COND_SIM_ONLY, false), (0, 0));
        assert_eq!(evaluate_ecc_condition(COND_SIM_ONLY, true), (1, 0));

        assert_eq!(evaluate_ecc_condition(COND_FAKE_WITH_SIM, false), (0, 0));
        assert_eq!(evaluate_ecc_condition(COND_FAKE_WITH_SIM, true), (0, 1));
    }
}
