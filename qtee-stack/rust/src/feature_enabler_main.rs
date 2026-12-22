// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Pure-Rust + ARM64 NEON rewrite of feature_enabler_client.
//
// Preserves 1:1 ABI with QSEECom "featenabler" TA, Mink PFM object (classId = 119 / 0x77),
// msm_drm DRM_IOCTL_MSM_POWER_CTRL (0x40086484), /mnt/vendor/persist/data/pfm/licenses/
// inotify monitoring, and /dev/vndbinder featenab_client.service (android.IFECService).

use std::ffi::{c_char, c_int, c_void};
use std::fs;
use std::ptr;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use yasvara_qtee_neon::{crc32c, neon_find_byte};

const LOG_TAG: &[u8] = b"FEATURE_ENABLER_CLIENT\0";
const ANDROID_LOG_INFO: i32 = 4;
const ANDROID_LOG_WARN: i32 = 5;
const ANDROID_LOG_ERROR: i32 = 6;

const FW_PATH_PRIMARY: &[u8] = b"/vendor/firmware_mnt/image\0";
const FW_PATH_FALLBACK: &[u8] = b"/vendor/firmware\0";
const TA_NAME: &[u8] = b"featenabler\0";
const TA_SBUF_SIZE: u32 = 0x1040;

const PFM_CLASS_ID: u32 = 119; // 0x77
const MINK_OP_OPEN: u32 = 0;
const MINK_OP_RELEASE: u32 = 0xFFFF;
const MINK_COUNTS_BI1_OO1: u32 = 0x1001; // 1 BI + 1 OO

const DRM_DRIVER_MSM: &[u8] = b"msm_drm\0";
const DRM_IOCTL_MSM_POWER_CTRL: u64 = 0x4008_6484; // _IOW('d', 0x84, u64)

const PFM_LICENSES_DIR: &str = "/mnt/vendor/persist/data/pfm/licenses/";
const PFM_LICENSES_DIR_C: &[u8] = b"/mnt/vendor/persist/data/pfm/licenses/\0";
const CONFIG_FILE: &str = "/mnt/vendor/persist/feature_enabler_client/config.txt";
const CONFIG_FILE_C: &[u8] = b"/mnt/vendor/persist/feature_enabler_client/config.txt\0";

// inotify masks verified from proprietary disassembly (0xb960 / 0xb980)
const IN_CLOSE_WRITE: u32 = 0x0000_0008;
const IN_MOVED_TO: u32 = 0x0000_0080;
const IN_DELETE: u32 = 0x0000_0200;
const WATCH_MASK_LICENSES: u32 = IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE; // 0x288
const WATCH_MASK_CONFIG: u32 = IN_CLOSE_WRITE | IN_DELETE; // 0x208

// Mink Object ABI
type MinkInvokeFn = unsafe extern "C" fn(*mut c_void, u32, *mut MinkArg, u32) -> i32;

#[repr(C)]
#[derive(Copy, Clone)]
struct MinkObject {
    invoke: Option<MinkInvokeFn>,
    context: *mut c_void,
}

impl Default for MinkObject {
    fn default() -> Self {
        Self {
            invoke: None,
            context: ptr::null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MinkBuf {
    ptr: *mut c_void,
    size: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
union MinkArg {
    b: MinkBuf,
    o: MinkObject,
}

#[repr(C)]
struct QSEEComHandle {
    ion_sbuffer: *mut u8,
    _reserved: u32,
    ion_fd: i32,
}

extern "C" {
    fn __android_log_write(prio: i32, tag: *const c_char, text: *const c_char) -> i32;

    fn QSEECom_start_app(
        handle: *mut *mut QSEEComHandle,
        path: *const c_char,
        fname: *const c_char,
        sb_size: u32,
    ) -> c_int;
    fn QSEECom_shutdown_app(handle: *mut *mut QSEEComHandle) -> c_int;
    fn QSEECom_send_cmd(
        handle: *mut QSEEComHandle,
        send_buf: *mut c_void,
        sbuf_len: u32,
        rcv_buf: *mut c_void,
        rbuf_len: u32,
    ) -> c_int;

    fn TZCom_getClientEnvObject(client_env: *mut MinkObject) -> c_int;

    fn drmOpen(name: *const c_char, busid: *const c_char) -> c_int;
    fn drmIoctl(fd: c_int, request: u64, arg: *mut c_void) -> c_int;
    fn drmClose(fd: c_int) -> c_int;

    fn yasvara_fec_register_vndbinder() -> i32;
}

fn log_msg(prio: i32, msg: &str) {
    let mut buf = Vec::with_capacity(msg.len() + 1);
    buf.extend_from_slice(msg.as_bytes());
    buf.push(0);
    unsafe {
        __android_log_write(
            prio,
            LOG_TAG.as_ptr() as *const c_char,
            buf.as_ptr() as *const c_char,
        );
    }
}

struct FecState {
    ta_handle: *mut QSEEComHandle,
    client_env: MinkObject,
    pfm_obj: MinkObject,
}

unsafe impl Send for FecState {}

#[repr(C)]
struct DrmMsmPowerCtrl {
    enable: u32,
    flags: u32,
}

impl FecState {
    fn new() -> Self {
        Self {
            ta_handle: ptr::null_mut(),
            client_env: MinkObject::default(),
            pfm_obj: MinkObject::default(),
        }
    }

    fn start_ta(&mut self) -> bool {
        if !self.ta_handle.is_null() {
            return true;
        }
        let mut h: *mut QSEEComHandle = ptr::null_mut();
        let mut ret = unsafe {
            QSEECom_start_app(
                &mut h,
                FW_PATH_PRIMARY.as_ptr() as *const c_char,
                TA_NAME.as_ptr() as *const c_char,
                TA_SBUF_SIZE,
            )
        };
        if ret != 0 || h.is_null() {
            ret = unsafe {
                QSEECom_start_app(
                    &mut h,
                    FW_PATH_FALLBACK.as_ptr() as *const c_char,
                    TA_NAME.as_ptr() as *const c_char,
                    TA_SBUF_SIZE,
                )
            };
        }
        if ret == 0 && !h.is_null() {
            self.ta_handle = h;
            log_msg(ANDROID_LOG_INFO, "Start app: pass (featenabler)");
            true
        } else {
            log_msg(
                ANDROID_LOG_ERROR,
                &format!("Start app: fail ret={}", ret),
            );
            false
        }
    }

    fn open_pfm_object(&mut self) -> bool {
        if self.pfm_obj.invoke.is_some() {
            return true;
        }
        if self.client_env.invoke.is_none() {
            let ret = unsafe { TZCom_getClientEnvObject(&mut self.client_env) };
            if ret != 0 || self.client_env.invoke.is_none() {
                log_msg(
                    ANDROID_LOG_ERROR,
                    &format!("TZCom_getClientEnvObject failed ret {}", ret),
                );
                return false;
            }
        }
        let invoke = self.client_env.invoke.unwrap();
        let mut class_id: u32 = PFM_CLASS_ID;
        for attempt in 0..10 {
            let mut args = [
                MinkArg {
                    b: MinkBuf {
                        ptr: &mut class_id as *mut u32 as *mut c_void,
                        size: core::mem::size_of::<u32>(),
                    },
                },
                MinkArg {
                    o: MinkObject::default(),
                },
            ];
            let ret = unsafe {
                invoke(
                    self.client_env.context,
                    MINK_OP_OPEN,
                    args.as_mut_ptr(),
                    MINK_COUNTS_BI1_OO1,
                )
            };
            if ret == 0 {
                let obj = unsafe { args[1].o };
                if obj.invoke.is_some() {
                    self.pfm_obj = obj;
                    log_msg(ANDROID_LOG_INFO, "Open PFM object successfully");
                    return true;
                }
            }
            if attempt < 9 {
                thread::sleep(Duration::from_secs(1));
            }
        }
        log_msg(ANDROID_LOG_WARN, "Unable to open PFM object after retries");
        false
    }

    fn send_ta_cmd(&mut self, cmd_id: u32, payload_len: usize, with_drm_clk: bool) -> i32 {
        if self.ta_handle.is_null() && !self.start_ta() {
            return -1;
        }
        let drm_fd = if with_drm_clk {
            let fd = unsafe { drmOpen(DRM_DRIVER_MSM.as_ptr() as *const c_char, ptr::null()) };
            if fd >= 0 {
                let mut ctrl = DrmMsmPowerCtrl {
                    enable: 1,
                    flags: 0,
                };
                let r = unsafe {
                    drmIoctl(
                        fd,
                        DRM_IOCTL_MSM_POWER_CTRL,
                        &mut ctrl as *mut DrmMsmPowerCtrl as *mut c_void,
                    )
                };
                if r != 0 {
                    log_msg(
                        ANDROID_LOG_WARN,
                        &format!("DRM_IOCTL_MSM_POWER_CTRL enable_clk ret {}", r),
                    );
                }
            }
            fd
        } else {
            -1
        };

        let mut req = [0u8; 128];
        let mut rsp = [0u8; 128];
        req[0..4].copy_from_slice(&cmd_id.to_le_bytes());
        let len = payload_len.min(128) as u32;

        let ret = unsafe {
            QSEECom_send_cmd(
                self.ta_handle,
                req.as_mut_ptr() as *mut c_void,
                len,
                rsp.as_mut_ptr() as *mut c_void,
                len,
            )
        };

        if drm_fd >= 0 {
            let mut ctrl = DrmMsmPowerCtrl {
                enable: 0,
                flags: 0,
            };
            unsafe {
                let _ = drmIoctl(
                    drm_fd,
                    DRM_IOCTL_MSM_POWER_CTRL,
                    &mut ctrl as *mut DrmMsmPowerCtrl as *mut c_void,
                );
                drmClose(drm_fd);
            }
        }

        if ret != 0 {
            log_msg(
                ANDROID_LOG_WARN,
                &format!("send command {} failed with ret = {}", cmd_id, ret),
            );
        }
        ret
    }
}

impl Drop for FecState {
    fn drop(&mut self) {
        if let Some(inv) = self.pfm_obj.invoke {
            unsafe {
                let _ = inv(self.pfm_obj.context, MINK_OP_RELEASE, ptr::null_mut(), 0);
            }
        }
        if let Some(inv) = self.client_env.invoke {
            unsafe {
                let _ = inv(self.client_env.context, MINK_OP_RELEASE, ptr::null_mut(), 0);
            }
        }
        if !self.ta_handle.is_null() {
            unsafe {
                let _ = QSEECom_shutdown_app(&mut self.ta_handle);
            }
        }
    }
}

static FEC_STATE: OnceLock<Mutex<FecState>> = OnceLock::new();

fn state() -> &'static Mutex<FecState> {
    FEC_STATE.get_or_init(|| Mutex::new(FecState::new()))
}

/// Parse `/mnt/vendor/persist/feature_enabler_client/config.txt` for `TEST_ROOT=true`
/// using NEON-accelerated newline scanning.
fn is_test_root_enabled() -> bool {
    let Ok(bytes) = fs::read(CONFIG_FILE) else {
        return false;
    };
    let mut pos = 0usize;
    while pos < bytes.len() {
        let end = neon_find_byte(&bytes, pos, b'\n').unwrap_or(bytes.len());
        let line = &bytes[pos..end];
        if line.starts_with(b"TEST_ROOT=true") {
            return true;
        }
        pos = end + 1;
    }
    false
}

/// Scan `/mnt/vendor/persist/data/pfm/licenses/` and fingerprint installed `.pfm.inst` licenses
/// with ARMv9.2 HW CRC32C.
fn scan_pfm_licenses() -> (usize, u32) {
    let Ok(entries) = fs::read_dir(PFM_LICENSES_DIR) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut acc_crc = 0u32;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_bytes = name.as_encoded_bytes();
        if name_bytes.ends_with(b".pfm.inst") || name_bytes.ends_with(b".pfm") {
            count += 1;
            acc_crc = crc32c(acc_crc, name_bytes);
        }
    }
    (count, acc_crc)
}

/// Dynamically invoke `waitForComposerInit` in `libqdutils.so` if present.
fn wait_for_composer_init() {
    unsafe {
        let h = libc::dlopen(
            b"libqdutils.so\0".as_ptr() as *const c_char,
            libc::RTLD_NOW | libc::RTLD_GLOBAL,
        );
        if h.is_null() {
            return;
        }
        let sym = libc::dlsym(h, b"waitForComposerInit\0".as_ptr() as *const c_char);
        if !sym.is_null() {
            log_msg(ANDROID_LOG_INFO, "Waiting for composer service init");
            let wait_fn: extern "C" fn() -> c_int = core::mem::transmute(sym);
            let r = wait_fn();
            if r != 0 {
                log_msg(ANDROID_LOG_WARN, &format!("waitForComposerInit returned {}", r));
            }
        }
        libc::dlclose(h);
    }
}

#[no_mangle]
pub extern "C" fn yasvara_fec_on_command(code: u32, arg: i32, calling_uid: i32) -> i32 {
    // Allow root (0), system (1000), graphics (1003) — matches proprietary UID check
    if calling_uid != 0 && calling_uid != 1000 && calling_uid != 1003 {
        log_msg(
            ANDROID_LOG_WARN,
            &format!(
                "feature_enabler_client service access denied: command={} uid={}",
                code, calling_uid
            ),
        );
        return -libc::EACCES;
    }

    let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
    match code {
        2 => {
            if arg != 0 && arg != 1 {
                return -libc::EINVAL;
            }
            st.send_ta_cmd(2, 128, true)
        }
        3 => {
            let _test_root = is_test_root_enabled();
            if arg != 0 && arg != 1 {
                return -libc::EINVAL;
            }
            st.send_ta_cmd(3, 128, false)
        }
        4 => st.send_ta_cmd(4, 128, true),
        _ => {
            log_msg(
                ANDROID_LOG_WARN,
                &format!("QService command = {} is not supported.", code),
            );
            -libc::EINVAL
        }
    }
}

fn run_inotify_loop() {
    unsafe {
        let fd = libc::inotify_init();
        if fd < 0 {
            log_msg(ANDROID_LOG_ERROR, "Couldn't initialize inotify");
            loop {
                thread::sleep(Duration::from_secs(3600));
            }
        }
        let wd_lic = libc::inotify_add_watch(
            fd,
            PFM_LICENSES_DIR_C.as_ptr() as *const c_char,
            WATCH_MASK_LICENSES,
        );
        if wd_lic < 0 {
            log_msg(
                ANDROID_LOG_WARN,
                "Couldn't add watch to /mnt/vendor/persist/data/pfm/licenses/",
            );
        }
        let _wd_cfg = libc::inotify_add_watch(
            fd,
            CONFIG_FILE_C.as_ptr() as *const c_char,
            WATCH_MASK_CONFIG,
        );

        let mut buf = [0u8; 4096];
        loop {
            let n = libc::read(fd, buf.as_mut_ptr() as *mut c_void, buf.len());
            if n <= 0 {
                thread::sleep(Duration::from_secs(1));
                continue;
            }
            let (cnt, digest) = scan_pfm_licenses();
            log_msg(
                ANDROID_LOG_INFO,
                &format!(
                    "PFM directory event: {} licenses (crc32c=0x{:08x})",
                    cnt, digest
                ),
            );
            let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
            let _ = st.send_ta_cmd(1, 64, true);
        }
    }
}

fn main() {
    let (lic_count, lic_crc) = scan_pfm_licenses();
    log_msg(
        ANDROID_LOG_INFO,
        &format!(
            "Starting Yasvara Rust feature_enabler_client (licenses={}, crc32c=0x{:08x})",
            lic_count, lic_crc
        ),
    );

    wait_for_composer_init();

    {
        let mut st = state().lock().unwrap_or_else(|e| e.into_inner());
        let _ = st.start_ta();
        let _ = st.open_pfm_object();
        let _ = st.send_ta_cmd(1, 64, true);
    }

    let reg = unsafe { yasvara_fec_register_vndbinder() };
    if reg == 0 {
        log_msg(ANDROID_LOG_INFO, "adding featenab_client.service succeeded");
    } else {
        log_msg(
            ANDROID_LOG_ERROR,
            &format!("adding featenab_client.service failed ({})", reg),
        );
    }

    run_inotify_loop();
}
