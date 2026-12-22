// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Subsystem 1: Core ssgtzd MinkIPC Services & Native Rust+NEON JSONC Config Parser.
//
// Implements 1:1 ABI parity for:
// - CIO / IIO (in-memory read-only credential/buffer stream)
// - VMCredentials (VM identity credentials for AVMOpener)
// - ServiceManager + IRegisterModule + ServiceOpener (/dev/socket/ssgtzd_opener)
// - AVMOpener (QRTR 0x1391 / 5009)
// - MinkModemOpener (QRTR 0x1395 / 5013) + ObjectTableMT
// - ITzdRegister (/dev/socket/ssgtzd) + sysObjQuota + EnvObjWrapper (0xf0f0f0f0)
// - /vendor/etc/ssg/ta_config.json parser (NEON-accelerated JSONC, zero libjsoncpp)

#![allow(dead_code, non_snake_case)]

use crate::ssgtzd::mink_types::*;
use crate::{loge, logi, logw};
use libc::c_void;
use std::collections::HashMap;
use std::ffi::CStr;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use yasvara_qtee_neon::{crc32c, neon_ct_eq, neon_find_byte, neon_find_either, neon_zeroize};

pub const TAG_CORE: &CStr = c"ssgtzd";

// Limits matching Qualcomm ssgtzd ta_config.json validation
pub const DEFAULT_MAX_SYSTEM_CLIENTS: u32 = 12;
pub const MAX_ALLOWED_SYSTEM_CLIENTS: u32 = 19;
pub const DEFAULT_MAX_OBJECTS_PER_CLIENT: u32 = 20;
pub const MAX_ALLOWED_OBJECTS_PER_CLIENT: u32 = 29;
pub const DEFAULT_MAX_OBJECT_CAP: u32 = 100;
pub const MAX_ALLOWED_OBJECT_CAP: u32 = 169;

const ENV_WRAPPER_MAGIC: u32 = 0xF0F0_F0F0;

// ============================================================================
// 1. Native Rust + ARM64 NEON JSONC Parser for /vendor/etc/ssg/ta_config.json
// ============================================================================

#[derive(Debug, Clone)]
pub struct TaConfig {
    pub max_system_clients: u32,
    pub max_objects_per_client: u32,
    pub max_object_cap: u32,
    pub embedded_ta_images: Vec<String>,
    pub ta_images: Vec<String>,
    pub ta_paths: Vec<String>,
}

impl Default for TaConfig {
    fn default() -> Self {
        Self {
            max_system_clients: DEFAULT_MAX_SYSTEM_CLIENTS,
            max_objects_per_client: DEFAULT_MAX_OBJECTS_PER_CLIENT,
            max_object_cap: DEFAULT_MAX_OBJECT_CAP,
            embedded_ta_images: Vec::new(),
            ta_images: Vec::new(),
            ta_paths: vec![
                "/vendor/firmware_mnt/image".to_string(),
                "/vendor/firmware/image".to_string(),
            ],
        }
    }
}

/// Strip `/* ... */` and `// ...` comments from JSONC using NEON vector scanning.
fn strip_jsonc_comments_neon(raw: &[u8]) -> Vec<u8> {
    let mut clean = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    let len = raw.len();
    while i < len {
        let Some(pos) = neon_find_either(raw, i, b'/', b'"') else {
            clean.extend_from_slice(&raw[i..]);
            break;
        };
        clean.extend_from_slice(&raw[i..pos]);
        if raw[pos] == b'"' {
            clean.push(b'"');
            let mut j = pos + 1;
            while j < len {
                let ch = raw[j];
                clean.push(ch);
                j += 1;
                if ch == b'\\' && j < len {
                    clean.push(raw[j]);
                    j += 1;
                } else if ch == b'"' {
                    break;
                }
            }
            i = j;
        } else if pos + 1 < len && raw[pos + 1] == b'*' {
            let mut j = pos + 2;
            while j + 1 < len {
                if let Some(star) = neon_find_byte(raw, j, b'*') {
                    if star + 1 < len && raw[star + 1] == b'/' {
                        j = star + 2;
                        break;
                    }
                    j = star + 1;
                } else {
                    j = len;
                    break;
                }
            }
            i = j;
        } else if pos + 1 < len && raw[pos + 1] == b'/' {
            i = neon_find_byte(raw, pos + 2, b'\n').map_or(len, |nl| nl + 1);
        } else {
            clean.push(b'/');
            i = pos + 1;
        }
    }
    clean
}

fn find_json_key_value_start(buf: &[u8], key: &str) -> Option<usize> {
    let quoted = format!("\"{}\"", key);
    let kb = quoted.as_bytes();
    let mut pos = 0usize;
    while pos + kb.len() < buf.len() {
        let q = neon_find_byte(buf, pos, b'"')?;
        if q + kb.len() <= buf.len() && &buf[q..q + kb.len()] == kb {
            let mut k = q + kb.len();
            while k < buf.len() && matches!(buf[k], b' ' | b'\t' | b'\r' | b'\n') {
                k += 1;
            }
            if k < buf.len() && buf[k] == b':' {
                k += 1;
                while k < buf.len() && matches!(buf[k], b' ' | b'\t' | b'\r' | b'\n') {
                    k += 1;
                }
                return Some(k);
            }
        }
        pos = q + 1;
    }
    None
}

fn parse_json_u32(buf: &[u8], key: &str) -> Option<u32> {
    let mut k = find_json_key_value_start(buf, key)?;
    if k < buf.len() && buf[k] == b'"' {
        k += 1;
    }
    let mut val: u64 = 0;
    let mut digits = 0usize;
    while k < buf.len() && buf[k].is_ascii_digit() {
        val = val.saturating_mul(10).saturating_add((buf[k] - b'0') as u64);
        digits += 1;
        k += 1;
    }
    if digits > 0 && val <= u32::MAX as u64 {
        Some(val as u32)
    } else {
        None
    }
}

fn parse_json_string_array(buf: &[u8], key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(mut k) = find_json_key_value_start(buf, key) else {
        return out;
    };
    if k >= buf.len() || buf[k] != b'[' {
        return out;
    }
    k += 1;
    while k < buf.len() {
        let Some(pos) = neon_find_either(buf, k, b'"', b']') else {
            break;
        };
        if buf[pos] == b']' {
            break;
        }
        let start = pos + 1;
        let mut end = start;
        while end < buf.len() {
            if buf[end] == b'\\' && end + 1 < buf.len() {
                end += 2;
            } else if buf[end] == b'"' {
                break;
            } else {
                end += 1;
            }
        }
        let mut after = (end + 1).min(buf.len());
        while after < buf.len() && buf[after].is_ascii_whitespace() {
            after += 1;
        }
        // Skip JSON object property keys (e.g. {"name": "tzsc"} -> only keep "tzsc")
        if after >= buf.len() || buf[after] != b':' {
            if let Ok(s) = std::str::from_utf8(&buf[start..end]) {
                if !s.is_empty() {
                    out.push(s.to_string());
                }
            }
        }
        k = (end + 1).min(buf.len());
    }
    out
}

pub fn load_ta_config(path: &str) -> TaConfig {
    let mut cfg = TaConfig::default();
    let Ok(raw) = std::fs::read(path) else {
        logw!(TAG_CORE, "ta_config not found at {}, using defaults", path);
        return cfg;
    };
    let digest = crc32c(0, &raw);
    let clean = strip_jsonc_comments_neon(&raw);

    if let Some(v) = parse_json_u32(&clean, "MaxSystemClients") {
        if v > 0 && v <= MAX_ALLOWED_SYSTEM_CLIENTS {
            cfg.max_system_clients = v;
        }
    }
    if let Some(v) = parse_json_u32(&clean, "MaxObjectsPerClient") {
        if v > 0 && v <= MAX_ALLOWED_OBJECTS_PER_CLIENT {
            cfg.max_objects_per_client = v;
        }
    }
    if let Some(v) = parse_json_u32(&clean, "MaxObjectCap") {
        if v > 0 && v <= MAX_ALLOWED_OBJECT_CAP {
            cfg.max_object_cap = v;
        }
    }

    let emb = parse_json_string_array(&clean, "embedded_ta_images");
    if !emb.is_empty() {
        cfg.embedded_ta_images = emb;
    }
    let imgs = parse_json_string_array(&clean, "ta_images");
    if !imgs.is_empty() {
        cfg.ta_images = imgs;
    }
    let paths = parse_json_string_array(&clean, "ta_paths");
    if !paths.is_empty() {
        cfg.ta_paths = paths;
    }

    logi!(
        TAG_CORE,
        "Loaded {} (crc32c=0x{:08x}): clients={} objs_per_client={} cap={} embedded={} ta_images={}",
        path,
        digest,
        cfg.max_system_clients,
        cfg.max_objects_per_client,
        cfg.max_object_cap,
        cfg.embedded_ta_images.len(),
        cfg.ta_images.len()
    );
    cfg
}

// ============================================================================
// 2. CIO / IIO (Read-only Mink IIO over a Vec<u8> buffer)
// ============================================================================

struct CioInner {
    refs: AtomicI32,
    data: Vec<u8>,
}

unsafe extern "C" fn cio_invoke(
    h: ObjectCxt,
    op: ObjectOp,
    args: *mut ObjectArg,
    counts: ObjectCounts,
) -> i32 {
    if h.is_null() {
        return OBJECT_ERROR_BADOBJ;
    }
    let me = &mut *(h as *mut CioInner);
    let method = op & OBJECT_OP_METHOD_MASK;
    match method {
        OBJECT_OP_RETAIN => {
            me.refs.fetch_add(1, Ordering::AcqRel);
            OBJECT_OK
        }
        OBJECT_OP_RELEASE => {
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                let mut boxed = Box::from_raw(h as *mut CioInner);
                neon_zeroize(&mut boxed.data);
                drop(boxed);
            }
            OBJECT_OK
        }
        // op=0: getLength (counts=0x10, BO[0]=8B u64)
        0 => {
            if counts != object_counts_pack(0, 1, 0, 0) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bo = &mut (*args).b;
            if bo.ptr.is_null() || bo.size < 8 {
                return OBJECT_ERROR_SIZE_OUT;
            }
            let len = me.data.len() as u64;
            core::ptr::copy_nonoverlapping(len.to_ne_bytes().as_ptr(), bo.ptr as *mut u8, 8);
            bo.size = 8;
            OBJECT_OK
        }
        // op=1: readAtOffset (counts=0x11, BI[0]=8B u64 offset, BO[0]=data)
        1 => {
            if counts != object_counts_pack(1, 1, 0, 0) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bi = &(*args.add(0)).bi;
            let bo = &mut (*args.add(1)).b;
            if bi.ptr.is_null() || bi.size != 8 {
                return OBJECT_ERROR_SIZE_IN;
            }
            let mut off_bytes = [0u8; 8];
            core::ptr::copy_nonoverlapping(bi.ptr as *const u8, off_bytes.as_mut_ptr(), 8);
            let offset = u64::from_ne_bytes(off_bytes) as usize;
            if offset > me.data.len() {
                return OBJECT_ERROR_USERBASE; // 10 = IIO_ERROR_OFFSET_OUT_OF_BOUNDS
            }
            let avail = me.data.len() - offset;
            let to_copy = avail.min(bo.size);
            if to_copy > 0 && !bo.ptr.is_null() {
                core::ptr::copy_nonoverlapping(
                    me.data.as_ptr().add(offset),
                    bo.ptr as *mut u8,
                    to_copy,
                );
            }
            bo.size = to_copy;
            OBJECT_OK
        }
        // op=2: writeAtOffset (read-only CIO rejects with 10)
        2 => OBJECT_ERROR_USERBASE,
        _ => OBJECT_ERROR_INVALID,
    }
}

pub fn cio_open(data: &[u8]) -> Object {
    let inner = Box::new(CioInner {
        refs: AtomicI32::new(1),
        data: data.to_vec(),
    });
    Object {
        invoke: Some(cio_invoke),
        context: Box::into_raw(inner) as ObjectCxt,
    }
}

// ============================================================================
// 3. VMCredentials (ICredentials for AVMOpener)
// ============================================================================

struct VmCredsInner {
    refs: AtomicI32,
    vm_name: Vec<u8>,
}

unsafe extern "C" fn vm_creds_invoke(
    h: ObjectCxt,
    op: ObjectOp,
    args: *mut ObjectArg,
    counts: ObjectCounts,
) -> i32 {
    if h.is_null() {
        return OBJECT_ERROR_BADOBJ;
    }
    let me = &*(h as *const VmCredsInner);
    let method = op & OBJECT_OP_METHOD_MASK;
    match method {
        OBJECT_OP_RETAIN => {
            me.refs.fetch_add(1, Ordering::AcqRel);
            OBJECT_OK
        }
        OBJECT_OP_RELEASE => {
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                drop(Box::from_raw(h as *mut VmCredsInner));
            }
            OBJECT_OK
        }
        // op=0: getPropertyByIndex (counts=0x21: BI[0]=u32 idx, BO[0]=name, BO[1]=val)
        0 => {
            if counts != object_counts_pack(1, 2, 0, 0) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bi = &(*args.add(0)).bi;
            if bi.ptr.is_null() || bi.size != 4 {
                return OBJECT_ERROR_SIZE_IN;
            }
            let mut idx_b = [0u8; 4];
            core::ptr::copy_nonoverlapping(bi.ptr as *const u8, idx_b.as_mut_ptr(), 4);
            let idx = u32::from_ne_bytes(idx_b);
            if idx != 0 {
                return OBJECT_ERROR_USERBASE; // 10 = NOT_FOUND
            }
            let name = b"vm";
            let bo_name = &mut (*args.add(1)).b;
            let bo_val = &mut (*args.add(2)).b;
            if bo_name.size < name.len() || bo_val.size < me.vm_name.len() {
                return 12; // ICredentials_ERROR_VALUE_TOO_LARGE
            }
            if !bo_name.ptr.is_null() {
                core::ptr::copy_nonoverlapping(name.as_ptr(), bo_name.ptr as *mut u8, name.len());
            }
            bo_name.size = name.len();
            if !bo_val.ptr.is_null() && !me.vm_name.is_empty() {
                core::ptr::copy_nonoverlapping(
                    me.vm_name.as_ptr(),
                    bo_val.ptr as *mut u8,
                    me.vm_name.len(),
                );
            }
            bo_val.size = me.vm_name.len();
            OBJECT_OK
        }
        // op=1: getPropertyByName (counts=0x11: BI[0]=name, BO[0]=val)
        1 => {
            if counts != object_counts_pack(1, 1, 0, 0) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bi = &(*args.add(0)).bi;
            let bo = &mut (*args.add(1)).b;
            if bi.ptr.is_null() {
                return OBJECT_ERROR_SIZE_IN;
            }
            let req = core::slice::from_raw_parts(bi.ptr as *const u8, bi.size);
            // Accept "vm" or "vm\0"
            let trimmed = if req.last() == Some(&0) {
                &req[..req.len() - 1]
            } else {
                req
            };
            if !neon_ct_eq(trimmed, b"vm") {
                return OBJECT_ERROR_USERBASE; // 10 = NOT_FOUND
            }
            if bo.size < me.vm_name.len() {
                return 12;
            }
            if !bo.ptr.is_null() && !me.vm_name.is_empty() {
                core::ptr::copy_nonoverlapping(
                    me.vm_name.as_ptr(),
                    bo.ptr as *mut u8,
                    me.vm_name.len(),
                );
            }
            bo.size = me.vm_name.len();
            OBJECT_OK
        }
        _ => OBJECT_ERROR_INVALID,
    }
}

fn vm_creds_new(vm_name: &[u8]) -> Object {
    let inner = Box::new(VmCredsInner {
        refs: AtomicI32::new(1),
        vm_name: vm_name.to_vec(),
    });
    Object {
        invoke: Some(vm_creds_invoke),
        context: Box::into_raw(inner) as ObjectCxt,
    }
}

// ============================================================================
// 4. ServiceManager + IRegisterModule + ServiceOpener + AVMOpener
// ============================================================================

pub struct ServiceManager {
    services: Mutex<HashMap<u32, Object>>,
}

impl ServiceManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            services: Mutex::new(HashMap::new()),
        })
    }

    pub fn register(&self, uid: u32, module: Object) -> i32 {
        if module.is_null() {
            return OBJECT_ERROR_INVALID;
        }
        let mut map = self.services.lock().unwrap();
        if map.contains_key(&uid) {
            return OBJECT_ERROR; // duplicate
        }
        unsafe {
            module.retain();
        }
        map.insert(uid, module);
        OBJECT_OK
    }

    pub fn deregister(&self, uid: u32) -> i32 {
        let mut map = self.services.lock().unwrap();
        if let Some(obj) = map.remove(&uid) {
            unsafe {
                obj.release();
            }
            OBJECT_OK
        } else {
            OBJECT_ERROR
        }
    }

    /// Calls `module.invoke(op=0, counts=0x1101, [BI(uid,4), OI(cred), OO(out)])`.
    pub unsafe fn get_service(&self, uid: u32, cred: Object) -> Result<Object, i32> {
        let module = {
            let map = self.services.lock().unwrap();
            match map.get(&uid) {
                Some(m) => {
                    m.retain();
                    *m
                }
                None => return Err(OBJECT_ERROR),
            }
        };
        let id_bytes = uid.to_ne_bytes();
        let mut args = [
            ObjectArg::from_bi(&id_bytes),
            ObjectArg::from_o(cred),
            ObjectArg::null_o(),
        ];
        let err = module.invoke(0, args.as_mut_ptr(), object_counts_pack(1, 0, 1, 1));
        module.release();
        if err == OBJECT_OK {
            Ok(args[2].o)
        } else {
            Err(err)
        }
    }
}

struct RegisterModuleInner {
    refs: AtomicI32,
    mgr: Arc<ServiceManager>,
}

unsafe extern "C" fn register_module_invoke(
    h: ObjectCxt,
    op: ObjectOp,
    args: *mut ObjectArg,
    counts: ObjectCounts,
) -> i32 {
    if h.is_null() {
        return OBJECT_ERROR_BADOBJ;
    }
    let me = &*(h as *const RegisterModuleInner);
    let method = op & OBJECT_OP_METHOD_MASK;
    match method {
        OBJECT_OP_RETAIN => {
            me.refs.fetch_add(1, Ordering::AcqRel);
            OBJECT_OK
        }
        OBJECT_OP_RELEASE => {
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                drop(Box::from_raw(h as *mut RegisterModuleInner));
            }
            OBJECT_OK
        }
        // op=0: register (counts=0x0102 or 0x0101: BI[0]=4B uid, OI[0]=module)
        0 => {
            if args.is_null() || object_counts_num_bi(counts) < 1 || object_counts_num_oi(counts) < 1
            {
                return OBJECT_ERROR_INVALID;
            }
            let bi = &(*args.add(0)).bi;
            if bi.ptr.is_null() || bi.size != 4 {
                return OBJECT_ERROR_SIZE_IN;
            }
            let mut id_b = [0u8; 4];
            core::ptr::copy_nonoverlapping(bi.ptr as *const u8, id_b.as_mut_ptr(), 4);
            let uid = u32::from_ne_bytes(id_b);
            let oi_idx = object_counts_index_oi(counts);
            let module = (*args.add(oi_idx)).o;
            me.mgr.register(uid, module)
        }
        // op=1: deregister (counts=0x0002 or 0x0001: BI[0]=4B uid)
        1 => {
            if args.is_null() || object_counts_num_bi(counts) < 1 {
                return OBJECT_ERROR_INVALID;
            }
            let bi = &(*args.add(0)).bi;
            if bi.ptr.is_null() || bi.size != 4 {
                return OBJECT_ERROR_SIZE_IN;
            }
            let mut id_b = [0u8; 4];
            core::ptr::copy_nonoverlapping(bi.ptr as *const u8, id_b.as_mut_ptr(), 4);
            let uid = u32::from_ne_bytes(id_b);
            me.mgr.deregister(uid)
        }
        _ => OBJECT_ERROR_INVALID,
    }
}

fn register_module_new(mgr: Arc<ServiceManager>) -> Object {
    let inner = Box::new(RegisterModuleInner {
        refs: AtomicI32::new(1),
        mgr,
    });
    Object {
        invoke: Some(register_module_invoke),
        context: Box::into_raw(inner) as ObjectCxt,
    }
}

struct ServiceOpenerInner {
    refs: AtomicI32,
    mgr: Arc<ServiceManager>,
    root_env: Object,
}

unsafe extern "C" fn service_opener_invoke(
    h: ObjectCxt,
    op: ObjectOp,
    args: *mut ObjectArg,
    counts: ObjectCounts,
) -> i32 {
    if h.is_null() {
        return OBJECT_ERROR_BADOBJ;
    }
    let me = &*(h as *const ServiceOpenerInner);
    let method = op & OBJECT_OP_METHOD_MASK;
    match method {
        OBJECT_OP_RETAIN => {
            me.refs.fetch_add(1, Ordering::AcqRel);
            OBJECT_OK
        }
        OBJECT_OP_RELEASE => {
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                let boxed = Box::from_raw(h as *mut ServiceOpenerInner);
                boxed.root_env.release();
                drop(boxed);
            }
            OBJECT_OK
        }
        // op=0: open (counts=0x1001: BI[0]=4B uid, OO[0]=out)
        0 => {
            if counts != object_counts_pack(1, 0, 0, 1) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bi = &(*args.add(0)).bi;
            if bi.ptr.is_null() || bi.size != 4 {
                return OBJECT_ERROR_SIZE_IN;
            }
            let mut id_b = [0u8; 4];
            core::ptr::copy_nonoverlapping(bi.ptr as *const u8, id_b.as_mut_ptr(), 4);
            let uid = u32::from_ne_bytes(id_b);

            if uid == CREGISTER_MODULE_UID {
                (*args.add(1)).o = register_module_new(Arc::clone(&me.mgr));
                return OBJECT_OK;
            }

            if let Ok(svc) = me.mgr.get_service(uid, Object::NULL) {
                (*args.add(1)).o = svc;
                return OBJECT_OK;
            }

            match opener_open(me.root_env, uid) {
                Ok(obj) => {
                    (*args.add(1)).o = obj;
                    OBJECT_OK
                }
                Err(e) => e,
            }
        }
        _ => OBJECT_ERROR_INVALID,
    }
}

pub fn service_opener_new(mgr: Arc<ServiceManager>, root_env: Object) -> Object {
    unsafe {
        root_env.retain();
    }
    let inner = Box::new(ServiceOpenerInner {
        refs: AtomicI32::new(1),
        mgr,
        root_env,
    });
    Object {
        invoke: Some(service_opener_invoke),
        context: Box::into_raw(inner) as ObjectCxt,
    }
}

struct AvmOpenerInner {
    refs: AtomicI32,
    mgr: Arc<ServiceManager>,
}

unsafe extern "C" fn avm_opener_invoke(
    h: ObjectCxt,
    op: ObjectOp,
    args: *mut ObjectArg,
    counts: ObjectCounts,
) -> i32 {
    if h.is_null() {
        return OBJECT_ERROR_BADOBJ;
    }
    let me = &*(h as *const AvmOpenerInner);
    let method = op & OBJECT_OP_METHOD_MASK;
    match method {
        OBJECT_OP_RETAIN => {
            me.refs.fetch_add(1, Ordering::AcqRel);
            OBJECT_OK
        }
        OBJECT_OP_RELEASE => {
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                drop(Box::from_raw(h as *mut AvmOpenerInner));
            }
            OBJECT_OK
        }
        // op=0: open (counts=0x1001: BI[0]=4B uid, OO[0]=out)
        0 => {
            if counts != object_counts_pack(1, 0, 0, 1) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bi = &(*args.add(0)).bi;
            if bi.ptr.is_null() || bi.size != 4 {
                return OBJECT_ERROR_SIZE_IN;
            }
            let mut id_b = [0u8; 4];
            core::ptr::copy_nonoverlapping(bi.ptr as *const u8, id_b.as_mut_ptr(), 4);
            let uid = u32::from_ne_bytes(id_b);

            let cred = vm_creds_new(b"oemvm");
            let res = me.mgr.get_service(uid, cred);
            cred.release();
            match res {
                Ok(svc) => {
                    (*args.add(1)).o = svc;
                    OBJECT_OK
                }
                Err(e) => e,
            }
        }
        _ => OBJECT_ERROR_INVALID,
    }
}

pub fn avm_opener_new(mgr: Arc<ServiceManager>) -> Object {
    let inner = Box::new(AvmOpenerInner {
        refs: AtomicI32::new(1),
        mgr,
    });
    Object {
        invoke: Some(avm_opener_invoke),
        context: Box::into_raw(inner) as ObjectCxt,
    }
}

// ============================================================================
// 5. MinkModemOpener (QRTR 0x1395 / 5013) + ObjectTableMT
// ============================================================================

struct ModemOpenerInner {
    refs: AtomicI32,
    next_handle: AtomicU32,
    table: Mutex<HashMap<u32, Object>>,
}

unsafe extern "C" fn modem_opener_invoke(
    h: ObjectCxt,
    op: ObjectOp,
    args: *mut ObjectArg,
    counts: ObjectCounts,
) -> i32 {
    if h.is_null() {
        return OBJECT_ERROR_BADOBJ;
    }
    let me = &*(h as *const ModemOpenerInner);
    let method = op & OBJECT_OP_METHOD_MASK;
    match method {
        OBJECT_OP_RETAIN => {
            me.refs.fetch_add(1, Ordering::AcqRel);
            OBJECT_OK
        }
        OBJECT_OP_RELEASE => {
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                let boxed = Box::from_raw(h as *mut ModemOpenerInner);
                let mut tbl = boxed.table.lock().unwrap();
                for (_, obj) in tbl.drain() {
                    obj.release();
                }
                drop(tbl);
                drop(boxed);
            }
            OBJECT_OK
        }
        // op=0: open (counts=0x1001: BI[0]=4B uid, OO[0]=out)
        0 => {
            if counts != object_counts_pack(1, 0, 0, 1) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bi = &(*args.add(0)).bi;
            if bi.ptr.is_null() || bi.size != 4 {
                return OBJECT_ERROR_SIZE_IN;
            }
            let mut id_b = [0u8; 4];
            core::ptr::copy_nonoverlapping(bi.ptr as *const u8, id_b.as_mut_ptr(), 4);
            let uid = u32::from_ne_bytes(id_b);

            if uid == CTIMGR_UID {
                match get_client_env() {
                    Ok(env) => {
                        let res = opener_open(env, uid);
                        env.release();
                        return match res {
                            Ok(obj) => {
                                (*args.add(1)).o = obj;
                                OBJECT_OK
                            }
                            Err(e) => e,
                        };
                    }
                    Err(e) => return e,
                }
            }

            // Otherwise look up in registered modem object table
            let tbl = me.table.lock().unwrap();
            if let Some(obj) = tbl.get(&uid) {
                obj.retain();
                (*args.add(1)).o = *obj;
                OBJECT_OK
            } else {
                OBJECT_ERROR_INVALID
            }
        }
        // op=1: register (counts=0x0110: OI[0]=obj, BO[0]=4B handle)
        1 => {
            if counts != object_counts_pack(0, 1, 1, 0) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bo = &mut (*args.add(0)).b;
            let obj = (*args.add(1)).o;
            if bo.ptr.is_null() || bo.size < 4 || obj.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let id = me.next_handle.fetch_add(1, Ordering::Relaxed);
            obj.retain();
            me.table.lock().unwrap().insert(id, obj);
            core::ptr::copy_nonoverlapping(id.to_ne_bytes().as_ptr(), bo.ptr as *mut u8, 4);
            bo.size = 4;
            OBJECT_OK
        }
        // op=2: unregister (counts=0x0001: BI[0]=4B handle)
        2 => {
            if counts != object_counts_pack(1, 0, 0, 0) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bi = &(*args.add(0)).bi;
            if bi.ptr.is_null() || bi.size != 4 {
                return OBJECT_ERROR_SIZE_IN;
            }
            let mut id_b = [0u8; 4];
            core::ptr::copy_nonoverlapping(bi.ptr as *const u8, id_b.as_mut_ptr(), 4);
            let id = u32::from_ne_bytes(id_b);
            if let Some(obj) = me.table.lock().unwrap().remove(&id) {
                obj.release();
                OBJECT_OK
            } else {
                OBJECT_ERROR_INVALID
            }
        }
        _ => OBJECT_ERROR_INVALID,
    }
}

pub fn modem_opener_new() -> Object {
    let inner = Box::new(ModemOpenerInner {
        refs: AtomicI32::new(1),
        next_handle: AtomicU32::new(1),
        table: Mutex::new(HashMap::new()),
    });
    Object {
        invoke: Some(modem_opener_invoke),
        context: Box::into_raw(inner) as ObjectCxt,
    }
}

// ============================================================================
// 6. ITzdRegister (/dev/socket/ssgtzd) + sysObjQuota + EnvObjWrapper
// ============================================================================

struct GlobalQuota {
    max_clients: u32,
    max_objs_per_client: u32,
    max_obj_cap: u32,
    active_clients: AtomicU32,
    total_objs: AtomicU32,
}

static GLOBAL_QUOTA: OnceLock<GlobalQuota> = OnceLock::new();

pub fn init_global_quota(cfg: &TaConfig) {
    let _ = GLOBAL_QUOTA.set(GlobalQuota {
        max_clients: cfg.max_system_clients,
        max_objs_per_client: cfg.max_objects_per_client,
        max_obj_cap: cfg.max_object_cap,
        active_clients: AtomicU32::new(0),
        total_objs: AtomicU32::new(0),
    });
}

fn quota() -> &'static GlobalQuota {
    GLOBAL_QUOTA.get_or_init(|| GlobalQuota {
        max_clients: DEFAULT_MAX_SYSTEM_CLIENTS,
        max_objs_per_client: DEFAULT_MAX_OBJECTS_PER_CLIENT,
        max_obj_cap: DEFAULT_MAX_OBJECT_CAP,
        active_clients: AtomicU32::new(0),
        total_objs: AtomicU32::new(0),
    })
}

struct ClientQuota {
    objs: AtomicU32,
}

impl ClientQuota {
    fn try_acquire_obj(&self) -> bool {
        let q = quota();
        // Enforce both per-client limit and global object cap atomically
        let cur_client = self.objs.fetch_add(1, Ordering::AcqRel);
        if cur_client >= q.max_objs_per_client {
            self.objs.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        let cur_total = q.total_objs.fetch_add(1, Ordering::AcqRel);
        if cur_total >= q.max_obj_cap {
            q.total_objs.fetch_sub(1, Ordering::AcqRel);
            self.objs.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        true
    }

    fn release_obj(&self) {
        self.objs.fetch_sub(1, Ordering::AcqRel);
        quota().total_objs.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for ClientQuota {
    fn drop(&mut self) {
        quota().active_clients.fetch_sub(1, Ordering::AcqRel);
    }
}

struct EnvObjWrapper {
    magic: u32,
    refs: AtomicI32,
    inner: Object,
    client_quota: Arc<ClientQuota>,
}

unsafe extern "C" fn env_obj_wrapper_invoke(
    h: ObjectCxt,
    op: ObjectOp,
    args: *mut ObjectArg,
    counts: ObjectCounts,
) -> i32 {
    if h.is_null() {
        return OBJECT_ERROR_BADOBJ;
    }
    let me = &*(h as *const EnvObjWrapper);
    if me.magic != ENV_WRAPPER_MAGIC {
        return OBJECT_ERROR_BADOBJ;
    }
    let method = op & OBJECT_OP_METHOD_MASK;
    match method {
        OBJECT_OP_RETAIN => {
            me.refs.fetch_add(1, Ordering::AcqRel);
            OBJECT_OK
        }
        OBJECT_OP_RELEASE => {
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                let boxed = Box::from_raw(h as *mut EnvObjWrapper);
                boxed.inner.release();
                boxed.client_quota.release_obj();
                drop(boxed);
            }
            OBJECT_OK
        }
        _ => {
            // Check if output objects fit in quota before forwarding
            let n_oo = object_counts_num_oo(counts);
            let err = me.inner.invoke(op, args, counts);
            if err != OBJECT_OK || n_oo == 0 || args.is_null() {
                return err;
            }
            // Wrap returned output objects so their lifetimes are tracked against client_quota
            let oo_start = object_counts_index_oo(counts);
            for i in 0..n_oo {
                let slot = &mut (*args.add(oo_start + i)).o;
                if !slot.is_null() {
                    if !me.client_quota.try_acquire_obj() {
                        // Roll back already-wrapped and remaining returned objects
                        slot.release();
                        *slot = Object::NULL;
                        for j in 0..i {
                            let prev = &mut (*args.add(oo_start + j)).o;
                            prev.release();
                            *prev = Object::NULL;
                        }
                        for j in (i + 1)..n_oo {
                            let rem = &mut (*args.add(oo_start + j)).o;
                            rem.release();
                            *rem = Object::NULL;
                        }
                        logw!(TAG_CORE, "Client object quota exceeded -> OBJECT_ERROR_NOSLOTS");
                        return OBJECT_ERROR_NOSLOTS; // -93
                    }
                    let wrapped = Box::new(EnvObjWrapper {
                        magic: ENV_WRAPPER_MAGIC,
                        refs: AtomicI32::new(1),
                        inner: *slot,
                        client_quota: Arc::clone(&me.client_quota),
                    });
                    *slot = Object {
                        invoke: Some(env_obj_wrapper_invoke),
                        context: Box::into_raw(wrapped) as ObjectCxt,
                    };
                }
            }
            OBJECT_OK
        }
    }
}

struct TzdRegisterInner {
    refs: AtomicI32,
    root_env: Object,
}

unsafe extern "C" fn tzd_register_invoke(
    h: ObjectCxt,
    op: ObjectOp,
    args: *mut ObjectArg,
    counts: ObjectCounts,
) -> i32 {
    if h.is_null() {
        return OBJECT_ERROR_BADOBJ;
    }
    let me = &*(h as *const TzdRegisterInner);
    let method = op & OBJECT_OP_METHOD_MASK;
    match method {
        OBJECT_OP_RETAIN => {
            me.refs.fetch_add(1, Ordering::AcqRel);
            OBJECT_OK
        }
        OBJECT_OP_RELEASE => {
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                let boxed = Box::from_raw(h as *mut TzdRegisterInner);
                boxed.root_env.release();
                drop(boxed);
            }
            OBJECT_OK
        }
        // op=0: getClientEnv (counts=0x1003: BI[0]=appName, BI[1]=creds, BI[2]=whitelist, OO[0]=clientEnv)
        0 => {
            if counts != object_counts_pack(3, 0, 0, 1) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let q = quota();
            let prev = q.active_clients.fetch_add(1, Ordering::AcqRel);
            if prev >= q.max_clients {
                q.active_clients.fetch_sub(1, Ordering::AcqRel);
                logw!(TAG_CORE, "MaxSystemClients ({}) reached", q.max_clients);
                return OBJECT_ERROR_NOSLOTS;
            }
            let client_quota = Arc::new(ClientQuota {
                objs: AtomicU32::new(0),
            });
            if !client_quota.try_acquire_obj() {
                return OBJECT_ERROR_NOSLOTS;
            }

            // Forward to root_env: try registerWithCredentials (op=2, counts=0x1100) using creds BI[1],
            // falling back to TZCom_getClientEnvObject if needed.
            let bi_creds = &(*args.add(1)).bi;
            let raw_env = if !bi_creds.ptr.is_null() && bi_creds.size > 0 {
                let cred_slice =
                    core::slice::from_raw_parts(bi_creds.ptr as *const u8, bi_creds.size);
                let cio = cio_open(cred_slice);
                let mut reg_args = [ObjectArg::from_o(cio), ObjectArg::null_o()];
                let err = me.root_env.invoke(
                    2,
                    reg_args.as_mut_ptr(),
                    object_counts_pack(0, 0, 1, 1),
                );
                cio.release();
                if err == OBJECT_OK && !reg_args[1].o.is_null() {
                    Ok(reg_args[1].o)
                } else {
                    // Legacy fallback: op=1 (register), counts=0x1001
                    let mut leg_args = [ObjectArg::from_bi(cred_slice), ObjectArg::null_o()];
                    let err2 = me.root_env.invoke(
                        1,
                        leg_args.as_mut_ptr(),
                        object_counts_pack(1, 0, 0, 1),
                    );
                    if err2 == OBJECT_OK && !leg_args[1].o.is_null() {
                        Ok(leg_args[1].o)
                    } else {
                        get_client_env()
                    }
                }
            } else {
                get_client_env()
            };

            match raw_env {
                Ok(env_obj) => {
                    let wrapped = Box::new(EnvObjWrapper {
                        magic: ENV_WRAPPER_MAGIC,
                        refs: AtomicI32::new(1),
                        inner: env_obj,
                        client_quota,
                    });
                    (*args.add(3)).o = Object {
                        invoke: Some(env_obj_wrapper_invoke),
                        context: Box::into_raw(wrapped) as ObjectCxt,
                    };
                    OBJECT_OK
                }
                Err(e) => {
                    client_quota.release_obj();
                    e
                }
            }
        }
        // op=1: getTrustedClientEnv (counts=0x1002: BI[0]=appName, BI[1]=creds, OO[0]=clientEnv)
        1 => {
            if counts != object_counts_pack(2, 0, 0, 1) || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bi_creds = &(*args.add(1)).bi;
            if bi_creds.ptr.is_null() || bi_creds.size == 0 {
                return OBJECT_ERROR_SIZE_IN;
            }
            let cred_slice = core::slice::from_raw_parts(bi_creds.ptr as *const u8, bi_creds.size);
            let cio = cio_open(cred_slice);
            let mut reg_args = [ObjectArg::from_o(cio), ObjectArg::null_o()];
            let err =
                me.root_env
                    .invoke(2, reg_args.as_mut_ptr(), object_counts_pack(0, 0, 1, 1));
            cio.release();
            if err == OBJECT_OK && !reg_args[1].o.is_null() {
                (*args.add(2)).o = reg_args[1].o;
                return OBJECT_OK;
            }
            // Legacy fallback: op=1, counts=0x1001
            let mut leg_args = [ObjectArg::from_bi(cred_slice), ObjectArg::null_o()];
            let err2 =
                me.root_env
                    .invoke(1, leg_args.as_mut_ptr(), object_counts_pack(1, 0, 0, 1));
            if err2 == OBJECT_OK && !leg_args[1].o.is_null() {
                (*args.add(2)).o = leg_args[1].o;
                OBJECT_OK
            } else {
                err2
            }
        }
        _ => OBJECT_ERROR_INVALID,
    }
}

pub fn tzd_register_new(root_env: Object) -> Object {
    unsafe {
        root_env.retain();
    }
    let inner = Box::new(TzdRegisterInner {
        refs: AtomicI32::new(1),
        root_env,
    });
    Object {
        invoke: Some(tzd_register_invoke),
        context: Box::into_raw(inner) as ObjectCxt,
    }
}

// ============================================================================
// 7. CAppLoader TA Preloading + libtaautoload.so Registration
// ============================================================================

pub fn preload_tas(cfg: &TaConfig, root_env: Object) -> Vec<Object> {
    let mut loaded_apps = Vec::new();
    let app_loader = match unsafe { opener_open(root_env, CAPP_LOADER_UID) } {
        Ok(obj) => obj,
        Err(e) => {
            logw!(TAG_CORE, "CAppLoader open(3) failed: {}", e);
            return loaded_apps;
        }
    };

    // 1. Embedded TAs (loadEmbedded: op=2, counts=0x1001, BI[0]=name, OO[0]=app)
    for name in &cfg.embedded_ta_images {
        let mut args = [ObjectArg::from_bi(name.as_bytes()), ObjectArg::null_o()];
        let err = unsafe { app_loader.invoke(2, args.as_mut_ptr(), object_counts_pack(1, 0, 0, 1)) };
        if err == OBJECT_OK && !unsafe { args[1].o }.is_null() {
            logi!(TAG_CORE, "Loaded embedded TA: {}", name);
            loaded_apps.push(unsafe { args[1].o });
        } else {
            logw!(TAG_CORE, "Embedded TA '{}' load returned {}", name, err);
        }
    }

    // 2. Filesystem .mbn TAs (loadFromBuffer: op=0, counts=0x1001, BI[0]=buf, OO[0]=app)
    for img in &cfg.ta_images {
        let mut candidates: Vec<String> = Vec::new();
        if img.starts_with('/') {
            candidates.push(img.clone());
        } else {
            for dir in &cfg.ta_paths {
                candidates.push(format!("{}/{}", dir.trim_end_matches('/'), img));
            }
        }
        let mut found = false;
        for full in &candidates {
            if let Ok(mut buf) = std::fs::read(full) {
                let mut args = [ObjectArg::from_bi(&buf), ObjectArg::null_o()];
                let err = unsafe {
                    app_loader.invoke(0, args.as_mut_ptr(), object_counts_pack(1, 0, 0, 1))
                };
                neon_zeroize(&mut buf);
                if err == OBJECT_OK && !unsafe { args[1].o }.is_null() {
                    logi!(TAG_CORE, "Loaded TA image: {}", full);
                    loaded_apps.push(unsafe { args[1].o });
                } else {
                    logw!(TAG_CORE, "TA image '{}' load returned {}", full, err);
                }
                found = true;
                break;
            }
        }
        if !found {
            logw!(TAG_CORE, "TA image '{}' not found in ta_paths", img);
        }
    }

    unsafe {
        app_loader.release();
    }
    loaded_apps
}

/// Optional dynamic hook: `libtaautoload.so` -> `register_service(Object rootEnv)`
pub fn init_ta_autoload(root_env: Object) {
    unsafe {
        let handle = libc::dlopen(c"libtaautoload.so".as_ptr(), libc::RTLD_NOW);
        if handle.is_null() {
            logw!(TAG_CORE, "libtaautoload.so not available, skipping");
            return;
        }
        let sym = libc::dlsym(handle, c"register_service".as_ptr());
        if !sym.is_null() {
            let func: unsafe extern "C" fn(Object) -> i32 = core::mem::transmute(sym);
            let rc = func(root_env);
            logi!(TAG_CORE, "libtaautoload register_service(rootEnv) -> {}", rc);
        }
        // Keep handle loaded for daemon lifetime so registered callbacks remain mapped
    }
}

/// Helper: configure a QRTR socket with `SO_RCVTIMEO = {0, 0}` and publish service.
pub fn start_qrtr_service(svc_id: u32, endpoint: Object, label: &str) -> *mut c_void {
    unsafe {
        let fd = qrtr_open(0);
        if fd < 0 {
            loge!(TAG_CORE, "{}: qrtr_open(0) failed", label);
            return core::ptr::null_mut();
        }
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const c_void,
            core::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        let rc = qrtr_publish(fd, svc_id, 1, 1);
        if rc != 0 {
            loge!(TAG_CORE, "{}: qrtr_publish(0x{:x}) failed: {}", label, svc_id, rc);
            libc::close(fd);
            return core::ptr::null_mut();
        }
        let ipc = MinkIPC_startServiceOnSocket_QRTR(fd, endpoint);
        if ipc.is_null() {
            loge!(TAG_CORE, "{}: MinkIPC_startServiceOnSocket_QRTR failed", label);
            libc::close(fd);
        } else {
            logi!(TAG_CORE, "{}: QRTR service 0x{:x} ({}) online", label, svc_id, svc_id);
        }
        ipc
    }
}
