// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Exported C ABI functions for `vendor/lib64/libtime_genoff.so`.

use core::ffi::c_int;

use crate::abi::TimeGenoffInfo;
use crate::ops;
use crate::timetick;

#[no_mangle]
pub unsafe extern "C" fn time_genoff_operation(pargs: *mut TimeGenoffInfo) -> c_int {
    ops::time_genoff_operation_impl(pargs)
}

#[no_mangle]
pub unsafe extern "C" fn time_control_operations(pargs: *mut TimeGenoffInfo) -> c_int {
    ops::time_control_operations_impl(pargs)
}

#[no_mangle]
pub extern "C" fn time_get_from_timetick() -> u64 {
    timetick::get_from_timetick()
}
