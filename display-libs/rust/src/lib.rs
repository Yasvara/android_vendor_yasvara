// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#![cfg_attr(feature = "standalone", no_std)]

pub mod drm_fb;
pub mod formats;
pub mod histogram;
pub mod hwc_timer;
pub mod props;
pub mod rect;

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
