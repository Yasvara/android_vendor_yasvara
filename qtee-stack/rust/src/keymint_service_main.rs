// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Rust + ARM64 NEON rewrite of android.hardware.security.keymint-service-qti.
// Registers all 4 VINTF AIDL KeyMint 3.0 TEE services over libqtikeymint.so:
//   - android.hardware.security.keymint.IKeyMintDevice/default (V3)
//   - android.hardware.security.secureclock.ISecureClock/default (V1)
//   - android.hardware.security.sharedsecret.ISharedSecret/default (V1)
//   - android.hardware.security.keymint.IRemotelyProvisionedComponent/default (V3)

use std::ffi::{c_char, c_int};
use yasvara_qtee_neon::crc32c;

const LOG_TAG: &[u8] = b"keymint_yasvara\0";
const ANDROID_LOG_INFO: i32 = 4;
const ANDROID_LOG_ERROR: i32 = 6;

extern "C" {
    fn __android_log_print(prio: c_int, tag: *const c_char, fmt: *const c_char, ...) -> c_int;
    fn ABinderProcess_setThreadPoolMaxThreadCount(num_threads: u32) -> bool;
    fn ABinderProcess_joinThreadPool();
    fn yasvara_keymint_register_all() -> c_int;
}

fn log_msg(prio: i32, msg: &str) {
    let mut buf = [0u8; 256];
    let n = msg.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&msg.as_bytes()[..n]);
    unsafe {
        __android_log_print(
            prio,
            LOG_TAG.as_ptr() as *const c_char,
            buf.as_ptr() as *const c_char,
        );
    }
}

fn main() {
    let manifest_fp = crc32c(
        0x4B4D_3330,
        b"IKeyMintDevice:V3|ISecureClock:V1|ISharedSecret:V1|IRKP:V3",
    );
    log_msg(
        ANDROID_LOG_INFO,
        &format!(
            "Starting Yasvara Rust keymint-service-qti (fp=0x{:08x})",
            manifest_fp
        ),
    );

    unsafe {
        ABinderProcess_setThreadPoolMaxThreadCount(0);
        let ret = yasvara_keymint_register_all();
        if ret != 0 {
            log_msg(
                ANDROID_LOG_ERROR,
                &format!("yasvara_keymint_register_all failed: {}", ret),
            );
            std::process::exit(1);
        }
        log_msg(
            ANDROID_LOG_INFO,
            "All 4 KeyMint VINTF services registered; joining threadpool",
        );
        ABinderProcess_joinThreadPool();
    }
}
