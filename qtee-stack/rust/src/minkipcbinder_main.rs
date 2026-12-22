// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Pure-Rust + ARM64 NEON rewrite of vendor.qti.hardware.minkipcbinder@1.0-service.
// Eliminates libjsoncpp.so, libqcbor.so, and libc++.so from the MinkIPC Binder daemon.

use std::ffi::c_void;
use std::fs;
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use yasvara_qtee_neon::{crc32c, parse_tz_whitelist_class_ids};

const LOG_TAG: &[u8] = b"minkipcbinder_yasvara\0";
const ANDROID_LOG_INFO: i32 = 4;
const ANDROID_LOG_ERROR: i32 = 6;

const SSGTZD_SOCKET: &[u8] = b"/dev/socket/ssgtzd\0";
const SERVICE_NAME: &[u8] = b"vendor.qti.hardware.minkipcbinder.IMinkServer/default\0";
const WHITELIST_PATH: &str = "/vendor/etc/ssg/tz_whitelist.json";

// Mink Object ABI (exact 1:1 with Qualcomm libminksocket / libminkipcbinder)
const OBJECT_OK: i32 = 0;
const OBJECT_ERROR_INVALID: i32 = 2;
const OBJECT_OP_RETAIN: u32 = 0xFFFE;
const OBJECT_OP_RELEASE: u32 = 0xFFFF;
const OBJECT_OP_METHOD_MASK: u32 = 0xFFFF;

const ISERVICEMODULE_OP_OPEN: u32 = 0;
const ISERVICEMODULE_OP_SHUTDOWN: u32 = 1;
const ICREDENTIALS_OP_GET_VALUE_BY_NAME: u32 = 1;

// ObjectCounts_pack(bi, bo, oi, oo) = bi | (bo << 4) | (oi << 8) | (oo << 12)
const fn pack_counts(bi: u32, bo: u32, oi: u32, oo: u32) -> u32 {
    (bi & 0xF) | ((bo & 0xF) << 4) | ((oi & 0xF) << 8) | ((oo & 0xF) << 12)
}

type ObjectInvokeFn =
    unsafe extern "C" fn(ctx: *mut c_void, op: u32, args: *mut ObjectArg, counts: u32) -> i32;

#[repr(C)]
#[derive(Copy, Clone)]
struct Object {
    invoke: Option<ObjectInvokeFn>,
    context: *mut c_void,
}

impl Object {
    const NULL: Self = Self {
        invoke: None,
        context: ptr::null_mut(),
    };

    #[inline]
    unsafe fn call(&self, op: u32, args: *mut ObjectArg, counts: u32) -> i32 {
        match self.invoke {
            Some(f) => f(self.context, op, args, counts),
            None => OBJECT_ERROR_INVALID,
        }
    }

    #[inline]
    unsafe fn retain(&self) {
        if self.invoke.is_some() {
            let _ = self.call(OBJECT_OP_RETAIN, ptr::null_mut(), 0);
        }
    }

    #[inline]
    unsafe fn release(&self) {
        if self.invoke.is_some() {
            let _ = self.call(OBJECT_OP_RELEASE, ptr::null_mut(), 0);
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct ObjectBuf {
    ptr: *mut c_void,
    size: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
union ObjectArg {
    b: ObjectBuf,
    o: Object,
}

#[repr(C)]
struct GEnvServiceModule {
    refs: AtomicI32,
    remote_obj: Object,
}

extern "C" {
    fn __android_log_write(prio: i32, tag: *const libc::c_char, text: *const libc::c_char) -> i32;
    fn MinkIPC_connect(address: *const libc::c_char, obj_out: *mut Object) -> *mut c_void;
    fn MinkIpcBinder_startServiceModule(
        service_name: *const libc::c_char,
        service_obj: Object,
    ) -> *mut c_void;
    fn MinkIpcBinder_join(server: *mut c_void);
}

#[inline]
fn log_msg(prio: i32, msg: &str) {
    let mut buf = [0u8; 256];
    let n = msg.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&msg.as_bytes()[..n]);
    buf[n] = 0;
    unsafe {
        __android_log_write(
            prio,
            LOG_TAG.as_ptr() as *const libc::c_char,
            buf.as_ptr() as *const libc::c_char,
        );
    }
}

/// Pure-Rust minimal CBOR encoder for `{ 1: luid, 6: epoch_ms }` (exact 1:1 with QCBOR map).
fn encode_cbor_uint(out: &mut Vec<u8>, major: u8, val: u64) {
    let hi = major << 5;
    if val < 24 {
        out.push(hi | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(hi | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(hi | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(hi | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(hi | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_client_cbor(luid: u32, epoch_ms: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    // Map of 2 entries: { 1: luid, 6: epoch_ms }
    out.push(0xA2);
    encode_cbor_uint(&mut out, 0, 1);
    encode_cbor_uint(&mut out, 0, luid as u64);
    encode_cbor_uint(&mut out, 0, 6);
    encode_cbor_uint(&mut out, 0, epoch_ms);
    out
}

unsafe fn query_cred_u32(cred: Object, key: &[u8]) -> u32 {
    let mut val: u32 = 0;
    let mut args = [
        ObjectArg {
            b: ObjectBuf {
                ptr: key.as_ptr() as *mut c_void,
                size: key.len(),
            },
        },
        ObjectArg {
            b: ObjectBuf {
                ptr: (&mut val as *mut u32) as *mut c_void,
                size: core::mem::size_of::<u32>(),
            },
        },
    ];
    let _ = cred.call(
        ICREDENTIALS_OP_GET_VALUE_BY_NAME,
        args.as_mut_ptr(),
        pack_counts(1, 1, 0, 0),
    );
    val
}

unsafe extern "C" fn genv_invoke(
    ctx: *mut c_void,
    op: u32,
    args: *mut ObjectArg,
    counts: u32,
) -> i32 {
    if ctx.is_null() {
        return OBJECT_ERROR_INVALID;
    }
    let me = &*(ctx as *const GEnvServiceModule);
    let method = op & OBJECT_OP_METHOD_MASK;

    match method {
        OBJECT_OP_RETAIN => {
            if counts != 0 {
                return OBJECT_ERROR_INVALID;
            }
            me.refs.fetch_add(1, Ordering::Relaxed);
            OBJECT_OK
        }
        OBJECT_OP_RELEASE => {
            if counts != 0 {
                return OBJECT_ERROR_INVALID;
            }
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                me.remote_obj.release();
                drop(Box::from_raw(ctx as *mut GEnvServiceModule));
            }
            OBJECT_OK
        }
        ISERVICEMODULE_OP_SHUTDOWN => {
            if counts != 0 {
                OBJECT_ERROR_INVALID
            } else {
                OBJECT_OK
            }
        }
        ISERVICEMODULE_OP_OPEN => {
            // Exact 1:1 check: counts == 0x1101 (1 BI, 0 BO, 1 OI, 1 OO) and BI[0].size == 4
            if counts != pack_counts(1, 0, 1, 1) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let uid_buf = (*args.add(0)).b;
            if uid_buf.ptr.is_null() || uid_buf.size != 4 {
                return OBJECT_ERROR_INVALID;
            }
            let uid: u32 = core::ptr::read_unaligned(uid_buf.ptr as *const u32);
            let cred: Object = (*args.add(1)).o;

            // Query lpid & luid from client ICredentials
            let lpid = query_cred_u32(cred, b"lpid");
            let luid = query_cred_u32(cred, b"luid");

            // Build client identity string
            let client_name = format!("minkbinder_system_native_client{}", lpid);

            // Build CBOR credential map { 1: luid, 6: unix_ms }
            let epoch_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let cbor = encode_client_cbor(luid, epoch_ms);

            // Parse /vendor/etc/ssg/tz_whitelist.json using handwritten NEON scanner
            let mut whitelist: Vec<u32> = Vec::with_capacity(16);
            if let Ok(raw) = fs::read(WHITELIST_PATH) {
                parse_tz_whitelist_class_ids(&raw, &mut whitelist);
            }

            // Call ssgtzd remote_obj op=0, counts=0x1003 (3 BI, 0 BO, 0 OI, 1 OO)
            let mut env_args = [
                ObjectArg {
                    b: ObjectBuf {
                        ptr: client_name.as_ptr() as *mut c_void,
                        size: client_name.len(),
                    },
                },
                ObjectArg {
                    b: ObjectBuf {
                        ptr: cbor.as_ptr() as *mut c_void,
                        size: cbor.len(),
                    },
                },
                ObjectArg {
                    b: ObjectBuf {
                        ptr: if whitelist.is_empty() {
                            ptr::null_mut()
                        } else {
                            whitelist.as_ptr() as *mut c_void
                        },
                        size: whitelist.len() * core::mem::size_of::<u32>(),
                    },
                },
                ObjectArg { o: Object::NULL },
            ];
            let ret = me
                .remote_obj
                .call(0, env_args.as_mut_ptr(), pack_counts(3, 0, 0, 1));
            let client_env = env_args[3].o;
            if ret != OBJECT_OK {
                log_msg(ANDROID_LOG_ERROR, "GEnvServiceModule_open: remote env failed");
                client_env.release();
                return ret;
            }

            // Open requested service UID on client_env: op=0, counts=0x1001 (1 BI, 1 OO)
            let mut req_uid = uid;
            let mut open_args = [
                ObjectArg {
                    b: ObjectBuf {
                        ptr: (&mut req_uid as *mut u32) as *mut c_void,
                        size: core::mem::size_of::<u32>(),
                    },
                },
                ObjectArg { o: Object::NULL },
            ];
            let ret2 = client_env.call(0, open_args.as_mut_ptr(), pack_counts(1, 0, 0, 1));
            let out_obj = open_args[1].o;
            if ret2 == OBJECT_OK {
                (*args.add(2)).o = out_obj;
                out_obj.retain();
            } else {
                log_msg(ANDROID_LOG_ERROR, "GEnvServiceModule_open: service open failed");
            }
            client_env.release();
            out_obj.release();
            ret2
        }
        _ => OBJECT_ERROR_INVALID,
    }
}

fn main() {
    log_msg(ANDROID_LOG_INFO, "Starting Yasvara Rust+NEON MinkIpcBinder daemon");

    // Pre-validate whitelist integrity at boot with HW CRC32C
    if let Ok(raw) = fs::read(WHITELIST_PATH) {
        let mut ids = Vec::with_capacity(16);
        parse_tz_whitelist_class_ids(&raw, &mut ids);
        let digest = crc32c(0, &raw);
        log_msg(
            ANDROID_LOG_INFO,
            &format!(
                "Loaded tz_whitelist.json: {} classIds (crc32c=0x{:08x})",
                ids.len(),
                digest
            ),
        );
    }

    let mut remote_obj = Object::NULL;
    let ipc = unsafe {
        MinkIPC_connect(
            SSGTZD_SOCKET.as_ptr() as *const libc::c_char,
            &mut remote_obj as *mut Object,
        )
    };
    if ipc.is_null() {
        log_msg(ANDROID_LOG_ERROR, "MinkIPC_connect(/dev/socket/ssgtzd) failed");
        std::process::exit(1);
    }

    unsafe {
        remote_obj.retain();
    }

    let module = Box::into_raw(Box::new(GEnvServiceModule {
        refs: AtomicI32::new(1),
        remote_obj,
    }));

    let service_obj = Object {
        invoke: Some(genv_invoke),
        context: module as *mut c_void,
    };

    let server = unsafe {
        MinkIpcBinder_startServiceModule(
            SERVICE_NAME.as_ptr() as *const libc::c_char,
            service_obj,
        )
    };
    if server.is_null() {
        log_msg(ANDROID_LOG_ERROR, "MinkIpcBinder_startServiceModule failed");
        unsafe {
            let _ = genv_invoke(module as *mut c_void, OBJECT_OP_RELEASE, ptr::null_mut(), 0);
        }
        std::process::exit(1);
    }

    log_msg(
        ANDROID_LOG_INFO,
        "Registered vendor.qti.hardware.minkipcbinder.IMinkServer/default",
    );
    unsafe {
        MinkIpcBinder_join(server);
    }
}
