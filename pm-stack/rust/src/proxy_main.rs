// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust `pm-proxy` daemon for Yasvara OS (SM8735 ARMv9.2-A).
//!
//! Discovers modems via `libmdmdetect`, registers and votes each modem UP via
//! `libperipheral_client`, acknowledges state events, and blocks cleanly on
//! `sigwait` (`SIGTERM`/`SIGINT`) with minimal RSS.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;

const MAX_SUPPORTED_MDM: usize = 4;
const MAX_NAME_LEN: usize = 32;
const MAX_PATH_LEN: usize = 255;

#[repr(C)]
struct MdmInfo {
    mdm_type: i32,
    mdm_name: [u8; MAX_NAME_LEN],
    mdm_link: [u8; MAX_NAME_LEN],
    powerup_node: [u8; MAX_PATH_LEN],
    drv_port: [u8; MAX_PATH_LEN],
    ram_dump_path: [u8; MAX_PATH_LEN],
    esoc_node: [u8; MAX_NAME_LEN],
    mdm_link_extra_data: [u8; MAX_NAME_LEN],
}

#[repr(C)]
struct DevInfo {
    num_modems: c_int,
    num_additional_subsystems: c_int,
    mdm_list: [MdmInfo; MAX_SUPPORTED_MDM],
}

type PmClientNotifier = extern "C" fn(client_data: *mut c_void, event: c_int);

extern "C" {
    fn get_system_info(dev: *mut DevInfo) -> c_int;
    fn pm_client_register(
        notifier: PmClientNotifier,
        client_data: *mut c_void,
        dev_name: *const c_char,
        client_name: *const c_char,
        event: *mut c_int,
        handle: *mut *mut c_void,
    ) -> c_int;
    fn pm_client_unregister(handle: *mut c_void) -> c_int;
    fn pm_client_connect(handle: *mut c_void) -> c_int;
    fn pm_client_event_acknowledge(handle: *mut c_void, event: c_int) -> c_int;
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

const LOG_TAG: &[u8] = b"yasvara_pm_proxy\0";
const CLIENT_NAME: &[u8] = b"pm-proxy\0";

#[inline]
fn log_info(msg: &[u8]) {
    unsafe {
        __android_log_write(4, LOG_TAG.as_ptr().cast(), msg.as_ptr().cast());
    }
}

#[inline]
fn log_err(msg: &[u8]) {
    unsafe {
        __android_log_write(6, LOG_TAG.as_ptr().cast(), msg.as_ptr().cast());
    }
}

static mut HANDLES: [*mut c_void; MAX_SUPPORTED_MDM] = [ptr::null_mut(); MAX_SUPPORTED_MDM];

extern "C" fn pm_event_cb(client_data: *mut c_void, event: c_int) {
    let idx = client_data as usize;
    if idx < MAX_SUPPORTED_MDM {
        let h = unsafe { HANDLES[idx] };
        if !h.is_null() {
            unsafe {
                let _ = pm_client_event_acknowledge(h, event);
            }
        }
    }
}

fn main() {
    // Block SIGTERM / SIGINT so we can wait cleanly in sigwait() with 0% CPU.
    let mut sigset: libc::sigset_t = unsafe { core::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut sigset);
        libc::sigaddset(&mut sigset, libc::SIGTERM);
        libc::sigaddset(&mut sigset, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &sigset, ptr::null_mut());
    }

    let mut dev: DevInfo = unsafe { core::mem::zeroed() };
    let rc = unsafe { get_system_info(&mut dev) };
    if rc != 0 || dev.num_modems <= 0 {
        log_err(b"No modem is available\0");
        return;
    }

    let count = (dev.num_modems as usize).min(MAX_SUPPORTED_MDM);
    let mut registered = 0usize;

    for i in 0..count {
        let mut event: c_int = 0;
        let mut handle: *mut c_void = ptr::null_mut();
        let reg_rc = unsafe {
            pm_client_register(
                pm_event_cb,
                i as *mut c_void,
                dev.mdm_list[i].mdm_name.as_ptr().cast(),
                CLIENT_NAME.as_ptr().cast(),
                &mut event,
                &mut handle,
            )
        };
        if reg_rc != 0 || handle.is_null() {
            log_err(b"pm_client_register failed\0");
            continue;
        }
        unsafe {
            HANDLES[i] = handle;
            let _ = pm_client_connect(handle);
        }
        registered += 1;
    }

    if registered == 0 {
        log_err(b"pm-proxy: no peripherals registered\0");
        return;
    }

    log_info(b"Yasvara Rust pm-proxy active; holding modem vote\0");

    let mut sig: c_int = 0;
    unsafe {
        libc::sigwait(&sigset, &mut sig);
    }

    for i in 0..count {
        let h = unsafe { HANDLES[i] };
        if !h.is_null() {
            unsafe {
                let _ = pm_client_unregister(h);
                HANDLES[i] = ptr::null_mut();
            }
        }
    }
}
