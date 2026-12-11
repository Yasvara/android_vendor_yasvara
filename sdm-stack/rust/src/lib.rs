// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#![cfg_attr(feature = "standalone", no_std)]

pub mod composer_cache;
pub mod dpps_gate;
pub mod draw_policy;
pub mod fb_cache;
pub mod layer_scan;
pub mod layer_table;
pub mod refresh_rate;
pub mod snap_meta_cache;
pub mod stc_guard;

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
