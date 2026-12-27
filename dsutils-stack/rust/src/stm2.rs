// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Subsystem G: Hierarchical State Machine (`stm2_*`, 24 exports).
//!
//! Bit-exact 48-byte `stm_state_machine_t` stride (`0x30`), hierarchical child SM
//! activation/deactivation/propagation, debug hook events (`0..=5`), and error callbacks.

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::ptr;

use crate::abi::{
    StmConstData, StmPerInstConstData, StmStateMachine, STM_DEACTIVATED_STATE, STM_EBUSY,
    STM_EINACTIVE, STM_EINVALID_STATE, STM_ENOINSTANCE, STM_ENOTPROCESSED, STM_SAME_STATE,
    STM_SUCCESS,
};
use crate::sys;

const DBG_EVENT_SM_ENTRY: u32 = 0;
const DBG_EVENT_STATE_ENTRY: u32 = 1;
const DBG_EVENT_SM_EXIT: u32 = 2;
const DBG_EVENT_STATE_EXIT: u32 = 3;
const DBG_EVENT_PRE_TRANSITION: u32 = 4;
const DBG_EVENT_POST_TRANSITION: u32 = 5;

const ERR_FILE: &[u8] = b"stm2.rs\0";

const ERR_STR_SUCCESS: &[u8] = b"General Success/Input Processed\0";
const ERR_STR_EBUSY: &[u8] = b"State Machine Busy\0";
const ERR_STR_ENOINSTANCE: &[u8] = b"Nonexistent Instance\0";
const ERR_STR_ENOTPROCESSED: &[u8] = b"Input Not Processed\0";
const ERR_STR_EINACTIVE: &[u8] = b"State Machine Inactive\0";
const ERR_STR_EINVALID_STATE: &[u8] = b"Invalid State Returned from Transition Function\0";
const ERR_STR_UNKNOWN: &[u8] = b"Unknown Error\0";

const STR_DEACTIVATED: &[u8] = b"DEACTIVATED\0";
const STR_INVALID_STATE: &[u8] = b"Invalid State\0";
const STR_NO_INPUT: &[u8] = b"No Input Received\0";

#[inline]
unsafe fn get_const_data(
    sm: *const StmStateMachine,
) -> Option<(*const StmPerInstConstData, *const StmConstData)> {
    if sm.is_null() {
        return None;
    }
    let pi = (*sm).pi_const_data;
    if pi.is_null() {
        return None;
    }
    let cd = (*pi).const_data;
    if cd.is_null() {
        return None;
    }
    Some((pi, cd))
}

#[inline]
unsafe fn notify_error(cd: *const StmConstData, err: c_int, line: u32, sm: *mut StmStateMachine) {
    if let Some(err_fn) = (*cd).error_fn {
        err_fn(err, ERR_FILE.as_ptr() as *const c_char, line, sm);
    } else {
        sys::log_err(b"stm2: NULL error function pointer\0");
    }
}

#[inline]
unsafe fn call_sm_entry(cd: *const StmConstData, sm: *mut StmStateMachine, payload: *mut c_void) {
    if let Some(entry) = (*cd).entry_fn {
        entry(sm, payload);
        if let Some(dbg) = (*cd).debug_hook_fn {
            dbg(DBG_EVENT_SM_ENTRY, sm, (*sm).current_state, payload);
        }
    }
}

#[inline]
unsafe fn call_sm_exit(cd: *const StmConstData, sm: *mut StmStateMachine, payload: *mut c_void) {
    if let Some(exit) = (*cd).exit_fn {
        exit(sm, payload);
        if let Some(dbg) = (*cd).debug_hook_fn {
            dbg(DBG_EVENT_SM_EXIT, sm, (*sm).current_state, payload);
        }
    }
}

#[inline]
unsafe fn call_state_entry(
    cd: *const StmConstData,
    sm: *mut StmStateMachine,
    prev_state: c_int,
    payload: *mut c_void,
) {
    let cur = (*sm).current_state;
    if cur >= 0 && (cur as u32) < (*cd).num_states && !(*cd).state_map_array.is_null() {
        let map = (*cd).state_map_array.add(cur as usize);
        if let Some(entry) = (*map).entry_fn {
            entry(sm, prev_state, payload);
            if let Some(dbg) = (*cd).debug_hook_fn {
                dbg(DBG_EVENT_STATE_ENTRY, sm, cur, payload);
            }
        }
    }
}

#[inline]
unsafe fn call_state_exit(
    cd: *const StmConstData,
    sm: *mut StmStateMachine,
    next_state: c_int,
    payload: *mut c_void,
) {
    let cur = (*sm).current_state;
    if cur >= 0 && (cur as u32) < (*cd).num_states && !(*cd).state_map_array.is_null() {
        let map = (*cd).state_map_array.add(cur as usize);
        if let Some(exit) = (*map).exit_fn {
            exit(sm, next_state, payload);
            if let Some(dbg) = (*cd).debug_hook_fn {
                dbg(DBG_EVENT_STATE_EXIT, sm, cur, payload);
            }
        }
    }
}

#[inline]
unsafe fn child_for_state(
    pi: *const StmPerInstConstData,
    cd: *const StmConstData,
    state: c_int,
) -> *mut StmStateMachine {
    if state < 0 || (state as u32) >= (*cd).num_states || (*cd).state_map_array.is_null() {
        return ptr::null_mut();
    }
    let child_base = (*(*cd).state_map_array.add(state as usize)).child_sm;
    if child_base.is_null() {
        ptr::null_mut()
    } else {
        child_base.add((*pi).this_instance as usize)
    }
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_instance(
    sm: *mut StmStateMachine,
    instance: c_uint,
) -> *mut StmStateMachine {
    let Some((pi, cd)) = get_const_data(sm) else {
        return ptr::null_mut();
    };
    if instance >= (*cd).num_instances {
        return ptr::null_mut();
    }
    let this_inst = (*pi).this_instance;
    if instance < this_inst {
        return ptr::null_mut();
    }
    sm.add((instance - this_inst) as usize)
}

#[no_mangle]
pub unsafe extern "C" fn stm2_activate(sm: *mut StmStateMachine, payload: *mut c_void) -> c_int {
    let Some((pi, cd)) = get_const_data(sm) else {
        return STM_EBUSY;
    };
    if (*sm).is_locked != 0 {
        notify_error(cd, STM_EBUSY, line!(), sm);
        return STM_EBUSY;
    }

    (*sm).is_locked = 1;
    let rc = if (*sm).current_state == STM_DEACTIVATED_STATE {
        (*sm).last_calling_sm = ptr::null_mut();
        (*sm).last_input_index = -1;
        call_sm_entry(cd, sm, payload);
        (*sm).current_state = (*cd).initial_state;
        call_state_entry(cd, sm, STM_DEACTIVATED_STATE, payload);

        let child = child_for_state(pi, cd, (*sm).current_state);
        if !child.is_null() && stm2_activate(child, payload) != STM_SUCCESS {
            call_state_exit(cd, sm, STM_DEACTIVATED_STATE, payload);
            (*sm).current_state = STM_DEACTIVATED_STATE;
            call_sm_exit(cd, sm, payload);
            notify_error(cd, STM_EBUSY, line!(), sm);
            STM_EBUSY
        } else {
            STM_SUCCESS
        }
    } else {
        STM_SUCCESS
    };

    (*sm).is_locked = 0;
    rc
}

#[no_mangle]
pub unsafe extern "C" fn stm2_instance_activate(
    sm: *mut StmStateMachine,
    instance: c_uint,
    payload: *mut c_void,
) -> c_int {
    let Some((_, cd)) = get_const_data(sm) else {
        return STM_ENOINSTANCE;
    };
    let inst = stm2_get_instance(sm, instance);
    if inst.is_null() {
        notify_error(cd, STM_ENOINSTANCE, line!(), sm);
        return STM_ENOINSTANCE;
    }
    stm2_activate(inst, payload)
}

#[no_mangle]
pub unsafe extern "C" fn stm2_deactivate(sm: *mut StmStateMachine, payload: *mut c_void) -> c_int {
    let Some((pi, cd)) = get_const_data(sm) else {
        return STM_EBUSY;
    };
    if (*sm).is_locked != 0 {
        notify_error(cd, STM_EBUSY, line!(), sm);
        return STM_EBUSY;
    }

    (*sm).is_locked = 1;
    let rc = if (*sm).current_state == STM_DEACTIVATED_STATE {
        STM_SUCCESS
    } else {
        let child = child_for_state(pi, cd, (*sm).current_state);
        if !child.is_null() && stm2_deactivate(child, payload) != STM_SUCCESS {
            notify_error(cd, STM_EBUSY, line!(), sm);
            STM_EBUSY
        } else {
            call_state_exit(cd, sm, STM_DEACTIVATED_STATE, payload);
            (*sm).current_state = STM_DEACTIVATED_STATE;
            call_sm_exit(cd, sm, payload);
            STM_SUCCESS
        }
    };

    (*sm).is_locked = 0;
    rc
}

#[no_mangle]
pub unsafe extern "C" fn stm2_instance_deactivate(
    sm: *mut StmStateMachine,
    instance: c_uint,
    payload: *mut c_void,
) -> c_int {
    let Some((_, cd)) = get_const_data(sm) else {
        return STM_ENOINSTANCE;
    };
    let inst = stm2_get_instance(sm, instance);
    if inst.is_null() {
        notify_error(cd, STM_ENOINSTANCE, line!(), sm);
        return STM_ENOINSTANCE;
    }
    stm2_deactivate(inst, payload)
}

#[no_mangle]
pub unsafe extern "C" fn stm2_process_input(
    calling_sm: *mut StmStateMachine,
    sm: *mut StmStateMachine,
    input: c_int,
    payload: *mut c_void,
) -> c_int {
    let Some((pi, cd)) = get_const_data(sm) else {
        return STM_EBUSY;
    };
    if (*sm).is_locked != 0 {
        notify_error(cd, STM_EBUSY, line!(), sm);
        return STM_EBUSY;
    }

    (*sm).is_locked = 1;
    if (*sm).current_state == STM_DEACTIVATED_STATE {
        (*sm).is_locked = 0;
        notify_error(cd, STM_EINACTIVE, line!(), sm);
        return STM_EINACTIVE;
    }

    (*sm).propagate_input = 0;

    // 1. Give active child state machine first crack at the input.
    let mut should_handle_here = true;
    let mut rc = STM_ENOTPROCESSED;

    let child = child_for_state(pi, cd, (*sm).current_state);
    if !child.is_null() {
        rc = stm2_process_input(calling_sm, child, input, payload);
        if rc == STM_EINACTIVE || rc == STM_ENOTPROCESSED {
            should_handle_here = true;
        } else if rc == STM_SUCCESS {
            should_handle_here = (*child).propagate_input != 0;
        } else {
            notify_error(cd, rc, line!(), sm);
            should_handle_here = false;
        }
    }

    // 2. Process input in this state machine if child did not consume it (or propagated).
    if should_handle_here {
        let num_inputs = (*cd).num_inputs as usize;
        if num_inputs > 0 && !(*cd).input_map_array.is_null() && !(*cd).transition_fn_array.is_null()
        {
            for idx in 0..num_inputs {
                let entry = (*cd).input_map_array.add(idx);
                if (*entry).input == input {
                    let cur_state = (*sm).current_state;
                    if cur_state >= 0 && (cur_state as u32) < (*cd).num_states {
                        let fn_idx = (cur_state as usize) * num_inputs + idx;
                        if let Some(trans_fn) = *(*cd).transition_fn_array.add(fn_idx) {
                            (*sm).last_input_index = idx as i32;
                            (*sm).last_calling_sm = calling_sm;

                            if let Some(dbg) = (*cd).debug_hook_fn {
                                dbg(DBG_EVENT_PRE_TRANSITION, sm, cur_state, payload);
                            }
                            let next_state = trans_fn(sm, payload);
                            if let Some(dbg) = (*cd).debug_hook_fn {
                                dbg(DBG_EVENT_POST_TRANSITION, sm, next_state, payload);
                            }

                            if next_state == STM_SAME_STATE || next_state == cur_state {
                                rc = STM_SUCCESS;
                            } else if (next_state < 0 && next_state != STM_DEACTIVATED_STATE)
                                || next_state >= ((*cd).num_states as c_int)
                            {
                                notify_error(cd, STM_EINVALID_STATE, line!(), sm);
                                rc = STM_EINVALID_STATE;
                            } else {
                                let old_child = child_for_state(pi, cd, cur_state);
                                if !old_child.is_null()
                                    && stm2_deactivate(old_child, payload) != STM_SUCCESS
                                {
                                    notify_error(cd, STM_EBUSY, line!(), sm);
                                    rc = STM_EBUSY;
                                } else {
                                    call_state_exit(cd, sm, next_state, payload);
                                    (*sm).current_state = next_state;
                                    if next_state == STM_DEACTIVATED_STATE {
                                        call_sm_exit(cd, sm, payload);
                                        rc = STM_SUCCESS;
                                    } else {
                                        call_state_entry(cd, sm, cur_state, payload);
                                        let new_child = child_for_state(pi, cd, next_state);
                                        if !new_child.is_null()
                                            && stm2_activate(new_child, payload) != STM_SUCCESS
                                        {
                                            notify_error(cd, STM_EBUSY, line!(), sm);
                                            rc = STM_EBUSY;
                                        } else {
                                            rc = STM_SUCCESS;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    (*sm).is_locked = 0;
    rc
}

#[no_mangle]
pub unsafe extern "C" fn stm2_instance_process_input(
    calling_sm: *mut StmStateMachine,
    sm: *mut StmStateMachine,
    instance: c_uint,
    input: c_int,
    payload: *mut c_void,
) -> c_int {
    let Some((_, cd)) = get_const_data(sm) else {
        return STM_ENOINSTANCE;
    };
    let inst = stm2_get_instance(sm, instance);
    if inst.is_null() {
        notify_error(cd, STM_ENOINSTANCE, line!(), sm);
        return STM_ENOINSTANCE;
    }
    stm2_process_input(calling_sm, inst, input, payload)
}

#[no_mangle]
pub unsafe extern "C" fn stm2_propagate_input(sm: *mut StmStateMachine, propagate: u8) {
    if !sm.is_null() {
        (*sm).propagate_input = propagate;
    }
}

#[no_mangle]
pub extern "C" fn stm2_get_error_string(err: c_int) -> *const c_char {
    let s = match err {
        STM_SUCCESS => ERR_STR_SUCCESS,
        STM_EBUSY => ERR_STR_EBUSY,
        STM_ENOINSTANCE => ERR_STR_ENOINSTANCE,
        STM_ENOTPROCESSED => ERR_STR_ENOTPROCESSED,
        STM_EINACTIVE => ERR_STR_EINACTIVE,
        STM_EINVALID_STATE => ERR_STR_EINVALID_STATE,
        _ => ERR_STR_UNKNOWN,
    };
    s.as_ptr() as *const c_char
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_name(sm: *const StmStateMachine) -> *const c_char {
    if sm.is_null() || (*sm).pi_const_data.is_null() {
        return ptr::null();
    }
    (*(*sm).pi_const_data).name
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_uid(sm: *const StmStateMachine) -> u32 {
    if sm.is_null() || (*sm).pi_const_data.is_null() {
        return 0;
    }
    (*(*sm).pi_const_data).uid
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_num_instances(sm: *const StmStateMachine) -> u32 {
    let Some((_, cd)) = get_const_data(sm) else {
        return 0;
    };
    (*cd).num_instances
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_instance_num(sm: *const StmStateMachine) -> u32 {
    if sm.is_null() || (*sm).pi_const_data.is_null() {
        return 0;
    }
    (*(*sm).pi_const_data).this_instance
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_state(sm: *const StmStateMachine) -> c_int {
    if sm.is_null() {
        return STM_DEACTIVATED_STATE;
    }
    (*sm).current_state
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_num_states(sm: *const StmStateMachine) -> u32 {
    let Some((_, cd)) = get_const_data(sm) else {
        return 0;
    };
    (*cd).num_states
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_state_name(
    sm: *const StmStateMachine,
    mut state: c_int,
) -> *const c_char {
    let Some((_, cd)) = get_const_data(sm) else {
        return STR_INVALID_STATE.as_ptr() as *const c_char;
    };
    if state == STM_SAME_STATE {
        state = (*sm).current_state;
    }
    if state == STM_DEACTIVATED_STATE {
        return STR_DEACTIVATED.as_ptr() as *const c_char;
    }
    if state >= 0 && (state as u32) < (*cd).num_states && !(*cd).state_map_array.is_null() {
        (*(*cd).state_map_array.add(state as usize)).name
    } else {
        STR_INVALID_STATE.as_ptr() as *const c_char
    }
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_child(
    sm: *const StmStateMachine,
    state: c_int,
) -> *mut StmStateMachine {
    let Some((pi, cd)) = get_const_data(sm) else {
        return ptr::null_mut();
    };
    child_for_state(pi, cd, state)
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_last_input(sm: *const StmStateMachine) -> c_int {
    let Some((_, cd)) = get_const_data(sm) else {
        return -1;
    };
    let idx = (*sm).last_input_index;
    if idx < 0 || (idx as u32) >= (*cd).num_inputs || (*cd).input_map_array.is_null() {
        -1
    } else {
        (*(*cd).input_map_array.add(idx as usize)).input
    }
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_last_input_name(sm: *const StmStateMachine) -> *const c_char {
    let Some((_, cd)) = get_const_data(sm) else {
        return STR_NO_INPUT.as_ptr() as *const c_char;
    };
    let idx = (*sm).last_input_index;
    if idx < 0 || (idx as u32) >= (*cd).num_inputs || (*cd).input_map_array.is_null() {
        STR_NO_INPUT.as_ptr() as *const c_char
    } else {
        (*(*cd).input_map_array.add(idx as usize)).name
    }
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_last_calling_sm(
    sm: *const StmStateMachine,
) -> *mut StmStateMachine {
    if sm.is_null() {
        ptr::null_mut()
    } else {
        (*sm).last_calling_sm
    }
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_debug_mask(sm: *const StmStateMachine) -> u32 {
    if sm.is_null() {
        0
    } else {
        (*sm).debug_mask
    }
}

#[no_mangle]
pub unsafe extern "C" fn stm2_set_debug_mask(sm: *mut StmStateMachine, mask: u32) {
    if !sm.is_null() {
        (*sm).debug_mask = mask;
    }
}

#[no_mangle]
pub unsafe extern "C" fn stm2_get_user_data(sm: *const StmStateMachine) -> *mut c_void {
    if sm.is_null() {
        ptr::null_mut()
    } else {
        (*sm).user_data
    }
}

#[no_mangle]
pub unsafe extern "C" fn stm2_set_user_data(sm: *mut StmStateMachine, user_data: *mut c_void) {
    if !sm.is_null() {
        (*sm).user_data = user_data;
    }
}
