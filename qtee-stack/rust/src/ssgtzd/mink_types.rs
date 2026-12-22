// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Core MinkIPC, QRTR, and Android logging FFI definitions for ssgtzd_yasvara.

#![allow(dead_code, non_camel_case_types, non_snake_case)]

use libc::{c_char, c_int, c_uint, c_void, size_t};
use std::ffi::CStr;

pub const ANDROID_LOG_DEBUG: c_int = 3;
pub const ANDROID_LOG_INFO: c_int = 4;
pub const ANDROID_LOG_WARN: c_int = 5;
pub const ANDROID_LOG_ERROR: c_int = 6;

pub const OBJECT_OK: i32 = 0;
pub const OBJECT_ERROR: i32 = 1;
pub const OBJECT_ERROR_INVALID: i32 = 2;
pub const OBJECT_ERROR_SIZE_IN: i32 = 3;
pub const OBJECT_ERROR_SIZE_OUT: i32 = 4;
pub const OBJECT_ERROR_USERBASE: i32 = 10;
pub const OBJECT_ERROR_DEFUNCT: i32 = -90;
pub const OBJECT_ERROR_ABORT: i32 = -91;
pub const OBJECT_ERROR_BADOBJ: i32 = -92;
pub const OBJECT_ERROR_NOSLOTS: i32 = -93;
pub const OBJECT_ERROR_MAXARGS: i32 = -94;
pub const OBJECT_ERROR_MAXDATA: i32 = -95;
pub const OBJECT_ERROR_UNAVAIL: i32 = -96;
pub const OBJECT_ERROR_KMEM: i32 = -97;
pub const OBJECT_ERROR_REMOTE: i32 = -98;
pub const OBJECT_ERROR_BUSY: i32 = -99;

pub const OBJECT_OP_METHOD_MASK: u32 = 0x0000_FFFF;
pub const OBJECT_OP_RELEASE: u32 = 0x0000_FFFF;
pub const OBJECT_OP_RETAIN: u32 = 0x0000_FFFE;

// Well-known QTEE / Mink Class IDs
pub const CAPP_LOADER_UID: u32 = 3;
pub const CQRKS_UID: u32 = 0x47; // 71
pub const CHAVEN_TOKEN_APP_UID: u32 = 0x4E; // 78
pub const CLICENSE_MANAGER_UID: u32 = 0x77; // 119
pub const CQWESTA_SERVICES_UID: u32 = 0x78; // 120
pub const CTIMGR_UID: u32 = 0x7C; // 124
pub const CAPP_CLIENT_UID: u32 = 0x97; // 151
pub const CREGISTER_MODULE_UID: u32 = 0x107; // 263

// QRTR Service IDs
pub const QRTR_SVC_AVM_OPENER: u32 = 0x1391; // 5009
pub const QRTR_SVC_MODEM_OPENER: u32 = 0x1395; // 5013

pub type ObjectOp = u32;
pub type ObjectCounts = u32;
pub type ObjectCxt = *mut c_void;

pub type ObjectInvoke =
    unsafe extern "C" fn(h: ObjectCxt, op: ObjectOp, args: *mut ObjectArg, counts: ObjectCounts) -> i32;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Object {
    pub invoke: Option<ObjectInvoke>,
    pub context: ObjectCxt,
}

unsafe impl Send for Object {}
unsafe impl Sync for Object {}

impl Object {
    pub const NULL: Object = Object {
        invoke: None,
        context: core::ptr::null_mut(),
    };

    #[inline]
    pub fn is_null(&self) -> bool {
        self.invoke.is_none()
    }

    #[inline]
    pub unsafe fn invoke(&self, op: ObjectOp, args: *mut ObjectArg, counts: ObjectCounts) -> i32 {
        match self.invoke {
            Some(f) => f(self.context, op, args, counts),
            None => OBJECT_ERROR_BADOBJ,
        }
    }

    #[inline]
    pub unsafe fn retain(&self) -> i32 {
        if self.is_null() {
            return OBJECT_OK;
        }
        self.invoke(OBJECT_OP_RETAIN, core::ptr::null_mut(), 0)
    }

    #[inline]
    pub unsafe fn release(&self) -> i32 {
        if self.is_null() {
            return OBJECT_OK;
        }
        self.invoke(OBJECT_OP_RELEASE, core::ptr::null_mut(), 0)
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ObjectBuf {
    pub ptr: *mut c_void,
    pub size: size_t,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ObjectBufIn {
    pub ptr: *const c_void,
    pub size: size_t,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union ObjectArg {
    pub b: ObjectBuf,
    pub bi: ObjectBufIn,
    pub o: Object,
}

impl ObjectArg {
    #[inline]
    pub fn from_bi(slice: &[u8]) -> Self {
        ObjectArg {
            bi: ObjectBufIn {
                ptr: slice.as_ptr() as *const c_void,
                size: slice.len(),
            },
        }
    }

    #[inline]
    pub fn from_b(slice: &mut [u8]) -> Self {
        ObjectArg {
            b: ObjectBuf {
                ptr: slice.as_mut_ptr() as *mut c_void,
                size: slice.len(),
            },
        }
    }

    #[inline]
    pub fn from_o(o: Object) -> Self {
        ObjectArg { o }
    }

    #[inline]
    pub fn null_o() -> Self {
        ObjectArg { o: Object::NULL }
    }
}

#[inline]
pub const fn object_counts_pack(n_bi: u32, n_bo: u32, n_oi: u32, n_oo: u32) -> ObjectCounts {
    (n_bi & 0xF) | ((n_bo & 0xF) << 4) | ((n_oi & 0xF) << 8) | ((n_oo & 0xF) << 12)
}

#[inline]
pub const fn object_counts_num_bi(k: ObjectCounts) -> usize {
    (k & 0xF) as usize
}

#[inline]
pub const fn object_counts_num_bo(k: ObjectCounts) -> usize {
    ((k >> 4) & 0xF) as usize
}

#[inline]
pub const fn object_counts_num_oi(k: ObjectCounts) -> usize {
    ((k >> 8) & 0xF) as usize
}

#[inline]
pub const fn object_counts_num_oo(k: ObjectCounts) -> usize {
    ((k >> 12) & 0xF) as usize
}

#[inline]
pub const fn object_counts_index_bo(k: ObjectCounts) -> usize {
    object_counts_num_bi(k)
}

#[inline]
pub const fn object_counts_index_oi(k: ObjectCounts) -> usize {
    object_counts_num_bi(k) + object_counts_num_bo(k)
}

#[inline]
pub const fn object_counts_index_oo(k: ObjectCounts) -> usize {
    object_counts_num_bi(k) + object_counts_num_bo(k) + object_counts_num_oi(k)
}

#[inline]
pub const fn object_counts_total(k: ObjectCounts) -> usize {
    object_counts_index_oo(k) + object_counts_num_oo(k)
}

extern "C" {
    pub fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;

    // libcutils
    pub fn android_get_control_socket(name: *const c_char) -> c_int;

    // libminkdescriptor
    pub fn TZCom_getClientEnvObject(client_env: *mut Object) -> i32;
    pub fn TZCom_getRootEnvObject(root_env: *mut Object) -> i32;

    // libminksocket_vendor
    pub fn MinkIPC_startServiceOnSocket(sock_fd: c_int, endpoint: Object) -> *mut c_void;
    pub fn MinkIPC_startServiceOnSocket_QRTR(sock_fd: c_int, endpoint: Object) -> *mut c_void;
    pub fn MinkIPC_join(me: *mut c_void);
    pub fn MinkIPC_release(me: *mut c_void);

    // libqrtr
    pub fn qrtr_open(rport: c_uint) -> c_int;
    pub fn qrtr_publish(sock: c_int, service: u32, version: u32, instance: u32) -> c_int;
}

pub fn log_msg(prio: c_int, tag: &CStr, msg: &str) {
    let mut buf = [0u8; 512];
    let bytes = msg.as_bytes();
    let n = bytes.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&bytes[..n]);
    buf[n] = 0;
    unsafe {
        __android_log_write(prio, tag.as_ptr(), buf.as_ptr() as *const c_char);
    }
}

#[macro_export]
macro_rules! logi {
    ($tag:expr, $($arg:tt)*) => {{
        $crate::ssgtzd::mink_types::log_msg(
            $crate::ssgtzd::mink_types::ANDROID_LOG_INFO,
            $tag,
            &format!($($arg)*),
        );
    }};
}

#[macro_export]
macro_rules! logw {
    ($tag:expr, $($arg:tt)*) => {{
        $crate::ssgtzd::mink_types::log_msg(
            $crate::ssgtzd::mink_types::ANDROID_LOG_WARN,
            $tag,
            &format!($($arg)*),
        );
    }};
}

#[macro_export]
macro_rules! loge {
    ($tag:expr, $($arg:tt)*) => {{
        $crate::ssgtzd::mink_types::log_msg(
            $crate::ssgtzd::mink_types::ANDROID_LOG_ERROR,
            $tag,
            &format!($($arg)*),
        );
    }};
}

/// Helper: invoke IOpener::open(uid) on a client/root env Object.
pub unsafe fn opener_open(env: Object, uid: u32) -> Result<Object, i32> {
    if env.is_null() {
        return Err(OBJECT_ERROR_BADOBJ);
    }
    let id_bytes = uid.to_ne_bytes();
    let mut args = [ObjectArg::from_bi(&id_bytes), ObjectArg::null_o()];
    let err = env.invoke(0, args.as_mut_ptr(), object_counts_pack(1, 0, 0, 1));
    if err == OBJECT_OK {
        Ok(args[1].o)
    } else {
        Err(err)
    }
}

/// Helper: get a fresh QTEE ClientEnv via TZCom_getClientEnvObject.
pub fn get_client_env() -> Result<Object, i32> {
    let mut env = Object::NULL;
    let err = unsafe { TZCom_getClientEnvObject(&mut env) };
    if err == OBJECT_OK && !env.is_null() {
        Ok(env)
    } else {
        Err(if err == OBJECT_OK { OBJECT_ERROR } else { err })
    }
}

/// Helper: get a fresh QTEE RootEnv via TZCom_getRootEnvObject.
pub fn get_root_env() -> Result<Object, i32> {
    let mut env = Object::NULL;
    let err = unsafe { TZCom_getRootEnvObject(&mut env) };
    if err == OBJECT_OK && !env.is_null() {
        Ok(env)
    } else {
        Err(if err == OBJECT_OK { OBJECT_ERROR } else { err })
    }
}
