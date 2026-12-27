//! End-to-end integration audit suite for `yasvara-rild` Rust FFI + indications.

use core::ffi::c_char;
use core::mem::size_of;
use core::ptr;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use yasvara_rild_rs::ffi::{
    yasvara_rild_active_data_calls, yasvara_rild_cleanup_slot_data_calls,
    yasvara_rild_deactivate_data_call, yasvara_rild_get_abi_sizes, yasvara_rild_get_data_calls,
    yasvara_rild_get_num_slots, yasvara_rild_get_radio_state, yasvara_rild_get_reg_state,
    yasvara_rild_get_signal, yasvara_rild_get_sim_card_state, yasvara_rild_get_voice_calls,
    yasvara_rild_indication_dropped_count, yasvara_rild_init, yasvara_rild_is_emergency_number,
    yasvara_rild_poll_once, yasvara_rild_pop_indication, yasvara_rild_set_indication_filter,
    yasvara_rild_set_radio_power, yasvara_rild_set_user_data_enabled,
    yasvara_rild_set_user_data_roaming_enabled, yasvara_rild_setup_data_call,
    yasvara_rild_shutdown_notify, yasvara_rild_sms_send, yasvara_rild_voice_answer,
    yasvara_rild_voice_dial, yasvara_rild_voice_get_mute, yasvara_rild_voice_hangup,
    yasvara_rild_voice_set_mute, RildAbiSizes, RildDataCall, RildVoiceCall,
};
use yasvara_rild_rs::indications::{IndicationKind, RildIndication};
use yasvara_rild_rs::modem_sim::RadioState;
use yasvara_rild_rs::network_data::yasvara_rild_get_last_data_call_fail_cause;

static ITEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn integration_radio_power_pushes_indication_and_drains_cleanly() {
    let _guard = ITEST_LOCK.lock().unwrap();
    assert_eq!(yasvara_rild_init(), 0);
    assert_eq!(yasvara_rild_get_num_slots(), 2);

    let mut ind = RildIndication::EMPTY;
    while unsafe { yasvara_rild_pop_indication(&mut ind) } != 0 {}

    assert_eq!(yasvara_rild_set_radio_power(0, 1), RadioState::On as i32);
    assert_eq!(yasvara_rild_get_radio_state(0), RadioState::On as i32);

    let popped = unsafe { yasvara_rild_pop_indication(&mut ind) };
    assert_eq!(popped, 1);
    assert_eq!(ind.kind, IndicationKind::RadioStateChanged as i32);
    assert_eq!(ind.slot, 0);
    assert_eq!(ind.arg0, RadioState::On as i32);

    assert_eq!(unsafe { yasvara_rild_pop_indication(&mut ind) }, 0);
    assert_eq!(unsafe { yasvara_rild_pop_indication(ptr::null_mut()) }, 0);
    assert_eq!(yasvara_rild_indication_dropped_count(), 0);

    assert_eq!(yasvara_rild_set_radio_power(0, 0), RadioState::Off as i32);
    assert_eq!(unsafe { yasvara_rild_pop_indication(&mut ind) }, 1);
    assert_eq!(ind.arg0, RadioState::Off as i32);
}

#[test]
fn integration_data_and_voice_call_list_snapshots_and_indications() {
    let _guard = ITEST_LOCK.lock().unwrap();
    assert_eq!(size_of::<RildDataCall>(), 52);
    assert_eq!(size_of::<RildVoiceCall>(), 80);

    assert_eq!(yasvara_rild_init(), 0);
    let poll_rc = yasvara_rild_poll_once(0);
    assert!(poll_rc == 0 || poll_rc == 1);

    let mut ind = RildIndication::EMPTY;
    while unsafe { yasvara_rild_pop_indication(&mut ind) } != 0 {}

    // Data call snapshot mirroring + DSDS slot isolation
    // Without a live QRTR/WDS socket on host, setup_data_call returns -1.
    let apn = b"internet\0";
    let cid0 =
        unsafe { yasvara_rild_setup_data_call(0, apn.as_ptr() as *const c_char, 1500, 1280) };
    let cid1 =
        unsafe { yasvara_rild_setup_data_call(1, apn.as_ptr() as *const c_char, 1420, 1400) };

    let mut slot0_calls = [RildDataCall::default(); 4];
    let mut slot1_calls = [RildDataCall::default(); 4];
    if cid0 >= 0 && cid1 >= 0 {
        assert_ne!(cid0, cid1);
        assert_eq!(yasvara_rild_active_data_calls(), 2);

        let n0 = unsafe { yasvara_rild_get_data_calls(0, slot0_calls.as_mut_ptr(), 4) };
        assert_eq!(n0, 1);
        assert_eq!(slot0_calls[0].cid, cid0);
        assert_eq!(slot0_calls[0].slot, 0);
        assert_eq!(slot0_calls[0].mtu_v4, 1500);
        assert_eq!(slot0_calls[0].mtu_v6, 1280);
        assert!(slot0_calls[0].ifname.starts_with(b"rmnet_data"));

        let n1 = unsafe { yasvara_rild_get_data_calls(1, slot1_calls.as_mut_ptr(), 4) };
        assert_eq!(n1, 1);
        assert_eq!(slot1_calls[0].cid, cid1);
        assert_eq!(slot1_calls[0].slot, 1);

        // Deactivate slot 1 call -> must push DataCallListChanged on slot 1
        while unsafe { yasvara_rild_pop_indication(&mut ind) } != 0 {}
        assert_eq!(yasvara_rild_deactivate_data_call(cid1), 0);
        assert_eq!(unsafe { yasvara_rild_pop_indication(&mut ind) }, 1);
        assert_eq!(ind.kind, IndicationKind::DataCallListChanged as i32);
        assert_eq!(ind.slot, 1);
        assert_eq!(unsafe { yasvara_rild_get_data_calls(1, slot1_calls.as_mut_ptr(), 4) }, 0);
        assert_eq!(yasvara_rild_deactivate_data_call(cid0), 0);
        assert_eq!(yasvara_rild_active_data_calls(), 0);
    } else {
        assert_eq!(cid0, -1);
        assert_eq!(cid1, -1);
        assert_eq!(yasvara_rild_active_data_calls(), 0);
        assert_eq!(unsafe { yasvara_rild_get_data_calls(0, slot0_calls.as_mut_ptr(), 4) }, 0);
        assert_eq!(unsafe { yasvara_rild_get_data_calls(1, slot1_calls.as_mut_ptr(), 4) }, 0);
    }

    // Null / out-of-range guards
    assert_eq!(unsafe { yasvara_rild_get_data_calls(-1, slot0_calls.as_mut_ptr(), 4) }, -1);
    assert_eq!(unsafe { yasvara_rild_get_data_calls(0, ptr::null_mut(), 4) }, -1);

    // Voice call snapshot mirroring + mute getter + CallStateChanged indications
    while unsafe { yasvara_rild_pop_indication(&mut ind) } != 0 {}
    let num = b"+628123456789\0";
    let call_idx = unsafe { yasvara_rild_voice_dial(0, num.as_ptr() as *const c_char) };
    assert_eq!(call_idx, 1);

    let mut vcalls = [RildVoiceCall::default(); 7];
    let vn = unsafe { yasvara_rild_get_voice_calls(0, vcalls.as_mut_ptr(), 7) };
    assert_eq!(vn, 1);
    assert_eq!(vcalls[0].index, 1);
    assert_eq!(vcalls[0].state, 2); // Dialing
    assert_eq!(vcalls[0].is_mt, 0);
    assert!(vcalls[0].number.starts_with(b"+628123456789\0"));

    assert_eq!(yasvara_rild_voice_answer(0, call_idx), 0);
    let vn2 = unsafe { yasvara_rild_get_voice_calls(0, vcalls.as_mut_ptr(), 7) };
    assert_eq!(vn2, 1);
    assert_eq!(vcalls[0].state, 0); // Active

    assert_eq!(yasvara_rild_voice_get_mute(0), 0);
    assert_eq!(yasvara_rild_voice_set_mute(0, 1), 0);
    assert_eq!(yasvara_rild_voice_get_mute(0), 1);
    assert_eq!(yasvara_rild_voice_get_mute(9), -1);

    assert_eq!(yasvara_rild_voice_hangup(0, call_idx), 0);
    assert_eq!(unsafe { yasvara_rild_get_voice_calls(0, vcalls.as_mut_ptr(), 7) }, 0);

    // Verify CallStateChanged indications were queued
    let mut call_inds = 0;
    while unsafe { yasvara_rild_pop_indication(&mut ind) } != 0 {
        if ind.kind == IndicationKind::CallStateChanged as i32 {
            call_inds += 1;
        }
    }
    assert_eq!(call_inds, 3); // dial + answer + hangup

    // SMS + emergency sanity
    assert_eq!(
        unsafe { yasvara_rild_is_emergency_number(b"112\0".as_ptr() as *const c_char) },
        1
    );
    // Without a live QRTR/WMS modem on host, yasvara_rild_sms_send returns -1.
    let msg_ref = unsafe {
        yasvara_rild_sms_send(
            0,
            b"\0".as_ptr() as *const c_char,
            b"0011000A8121436587090000AA04F4F29C0E\0".as_ptr() as *const c_char,
        )
    };
    assert!(msg_ref > 0 || msg_ref == -1);
    assert_eq!(yasvara_rild_get_sim_card_state(99), 0);
    assert_eq!(
        unsafe { yasvara_rild_get_reg_state(-1, ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) },
        -1
    );
    assert_eq!(unsafe { yasvara_rild_get_signal(5, ptr::null_mut(), ptr::null_mut()) }, -1);
}

#[test]
fn integration_multithreaded_ffi_stress_and_abi_parity() {
    let _guard = ITEST_LOCK.lock().unwrap();
    assert_eq!(yasvara_rild_init(), 0);

    // Verify all 11 FFI struct ABI sizes.
    let mut abi = RildAbiSizes {
        indication: 0,
        data_call: 0,
        data_call_net_info: 0,
        voice_call: 0,
        sim_app: 0,
        card_status: 0,
        signal: 0,
        network_operator: 0,
        phonebook_capacity: 0,
        call_forward_info: 0,
        ca_scell: 0,
    };
    unsafe { yasvara_rild_get_abi_sizes(&mut abi) };
    assert_eq!(abi.indication, 16);
    assert_eq!(abi.data_call, 52);
    assert_eq!(abi.data_call_net_info, 1168);
    assert_eq!(abi.voice_call, 80);
    assert_eq!(abi.sim_app, 144);
    assert_eq!(abi.card_status, 1400);
    assert_eq!(abi.signal, 40);
    assert_eq!(abi.network_operator, 120);
    assert_eq!(abi.phonebook_capacity, 40);
    assert_eq!(abi.call_forward_info, 84);
    assert_eq!(abi.ca_scell, 16);

    // Hammer the global FFI runtime concurrently from 8 threads (mirroring the 8 Binder workers).
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8usize {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let slot = (tid % 2) as i32;
            let mut calls = [RildDataCall::default(); 8];
            let mut ind = RildIndication::EMPTY;
            for i in 0..200i32 {
                assert_eq!(yasvara_rild_set_indication_filter(slot, if i % 2 == 0 { 0x1F } else { 0x01 }), 0);
                assert!(yasvara_rild_cleanup_slot_data_calls(slot) >= 0);
                let _ = yasvara_rild_get_last_data_call_fail_cause(slot);
                let n = unsafe { yasvara_rild_get_data_calls(slot, calls.as_mut_ptr(), 8) };
                assert!(n >= 0);
                let _ = yasvara_rild_set_user_data_enabled(slot, i % 2 == 0);
                let _ = yasvara_rild_set_user_data_roaming_enabled(slot, i % 3 == 0);
                let _ = unsafe { yasvara_rild_pop_indication(&mut ind) };
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    yasvara_rild_shutdown_notify();
    assert_eq!(yasvara_rild_active_data_calls(), 0);
}
