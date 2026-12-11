// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-allocation Rust core for `libsdedrm_yasvara`.
//!
//! Replaces `libsdedrm.so`'s hot `std::unordered_map<uint32_t, uint64_t>` property
//! caches (`46.5%` of `libsdedrm.so` CPU + `libc.so` malloc/free churn), `std::regex`
//! format parsing, and sequential `std::string` property-name lookup.

#![cfg_attr(feature = "standalone", no_std)]

pub mod atomic_batch;
pub mod format_parser;
pub mod prop_cache;
pub mod prop_name;

#[cfg(all(feature = "standalone", not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
