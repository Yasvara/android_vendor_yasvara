// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Pure-Rust + ARM64 NEON rewrite of android.hardware.gatekeeper-service-qti
// (replaces BOTH android.hardware.gatekeeper-service-qti AND libqtigatekeeper.so).
//
// Implements AIDL android.hardware.gatekeeper.IGatekeeper/default
// (Version 1, Hash d877e8a1608a00fd9068bcd7e69ea480a7ea17f0)
// directly over libbinder_ndk.so + libkeymasterdeviceutils.so with zero-copy CBOR
// serialization and handwritten NEON secret zeroization.

use std::ffi::{c_char, c_int, c_void};
use std::ptr;
use std::sync::{Mutex, OnceLock};

use yasvara_qtee_neon::{crc32c, neon_zeroize};

const LOG_TAG: &[u8] = b"gatekeeper_yasvara\0";
const ANDROID_LOG_INFO: i32 = 4;
const ANDROID_LOG_WARN: i32 = 5;
const ANDROID_LOG_ERROR: i32 = 6;

const DESCRIPTOR: &[u8] = b"android.hardware.gatekeeper.IGatekeeper\0";
const INSTANCE: &[u8] = b"android.hardware.gatekeeper.IGatekeeper/default\0";
const INTERFACE_VERSION: i32 = 1;
const INTERFACE_HASH: &[u8] = b"d877e8a1608a00fd9068bcd7e69ea480a7ea17f0\0";

// Exact AIDL transaction codes from IGatekeeper.aidl (V1)
const TX_DELETE_ALL_USERS: u32 = 1;
const TX_DELETE_USER: u32 = 2;
const TX_ENROLL: u32 = 3;
const TX_VERIFY: u32 = 4;
const TX_GET_INTERFACE_VERSION: u32 = 16777215;
const TX_GET_INTERFACE_HASH: u32 = 16777214;

// Exact IGatekeeper status codes
const GK_STATUS_OK: i32 = 0;
const GK_ERROR_GENERAL_FAILURE: i32 = -1;
const GK_ERROR_RETRY_TIMEOUT: i32 = -2;

// Binder NDK status / exception codes
const STATUS_OK: i32 = 0;
const STATUS_UNKNOWN_TRANSACTION: i32 = -74; // -EBADMSG on Android ARM64
const STATUS_BAD_VALUE: i32 = -22;
const MAX_BINDER_BYTES: usize = 16 * 1024;
const MAX_CBOR_DEPTH: usize = 16;
const EX_NONE: i32 = 0;
const EX_SERVICE_SPECIFIC: i32 = -8;

// Verified QTEE KeymasterUtils Gatekeeper command IDs (from libqtigatekeeper.so)
const KM_SECURITY_LEVEL_TRUSTED_ENVIRONMENT: i32 = 1;
const GK_CMD_ENROLL: u32 = 0x0002_1001;
const GK_CMD_VERIFY: u32 = 0x0002_1002;
const GK_CMD_DELETE_USER: u32 = 0x0002_1003;
const GK_CMD_DELETE_ALL_USERS: u32 = 0x0002_1004;

// Opaque Binder NDK types
#[repr(C)]
struct AIBinder {
    _private: [u8; 0],
}
#[repr(C)]
struct AIBinderClass {
    _private: [u8; 0],
}
#[repr(C)]
struct AParcel {
    _private: [u8; 0],
}

// Verified keymaster_blob_t layout: { const uint8_t* data; size_t data_length; }
#[repr(C)]
#[derive(Copy, Clone)]
struct KeymasterBlob {
    data: *mut u8,
    data_length: usize,
}

impl Default for KeymasterBlob {
    fn default() -> Self {
        Self {
            data: ptr::null_mut(),
            data_length: 0,
        }
    }
}

// Verified keymasterutils::KeymasterUtils C++ object layout (sizeof == 16 bytes: vptr + impl*)
#[repr(C)]
struct KeymasterUtilsObj {
    vptr: *mut c_void,
    impl_ptr: *mut c_void,
}

type OnCreateFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type OnDestroyFn = unsafe extern "C" fn(*mut c_void);
type OnTransactFn = unsafe extern "C" fn(*mut AIBinder, u32, *const AParcel, *mut AParcel) -> i32;
type ByteArrayAllocatorFn = unsafe extern "C" fn(*mut c_void, i32, *mut *mut i8) -> bool;

extern "C" {
    fn __android_log_write(prio: i32, tag: *const c_char, text: *const c_char) -> i32;

    // libbinder_ndk
    fn ABinderProcess_setThreadPoolMaxThreadCount(num_threads: u32) -> bool;
    fn ABinderProcess_startThreadPool();
    fn ABinderProcess_joinThreadPool();
    fn AIBinder_Class_define(
        interface_descriptor: *const c_char,
        on_create: OnCreateFn,
        on_destroy: OnDestroyFn,
        on_transact: OnTransactFn,
    ) -> *mut AIBinderClass;
    fn AIBinder_new(clazz: *const AIBinderClass, args: *mut c_void) -> *mut AIBinder;
    fn AIBinder_markVintfStability(binder: *mut AIBinder);
    fn AIBinder_decStrong(binder: *mut AIBinder);
    fn AServiceManager_addService(binder: *mut AIBinder, instance: *const c_char) -> i32;

    fn AParcel_readInt32(parcel: *const AParcel, value: *mut i32) -> i32;
    fn AParcel_readInt64(parcel: *const AParcel, value: *mut i64) -> i32;
    fn AParcel_readByteArray(
        parcel: *const AParcel,
        array_data: *mut c_void,
        allocator: ByteArrayAllocatorFn,
    ) -> i32;

    fn AParcel_writeInt32(parcel: *mut AParcel, value: i32) -> i32;
    fn AParcel_writeInt64(parcel: *mut AParcel, value: i64) -> i32;
    fn AParcel_writeString(parcel: *mut AParcel, string: *const c_char, length: i32) -> i32;
    fn AParcel_writeByteArray(parcel: *mut AParcel, array_data: *const i8, length: i32) -> i32;
    fn AParcel_getDataPosition(parcel: *const AParcel) -> i32;
    fn AParcel_setDataPosition(parcel: *const AParcel, position: i32) -> i32;

    // libkeymasterdeviceutils.so (verified symbols via llvm-nm -D)
    #[link_name = "_ZN14keymasterutils14KeymasterUtilsC1E26keymaster_security_level_t"]
    fn kmu_ctor(this: *mut KeymasterUtilsObj, sec_level: c_int);
    #[link_name = "_ZN14keymasterutils14KeymasterUtilsD1Ev"]
    fn kmu_dtor(this: *mut KeymasterUtilsObj);
    #[link_name = "_ZN14keymasterutils14KeymasterUtils8spu_initEv"]
    fn kmu_spu_init(this: *mut KeymasterUtilsObj) -> c_int;
    #[link_name = "_ZN14keymasterutils14KeymasterUtils8isLegacyEv"]
    fn kmu_is_legacy(this: *mut KeymasterUtilsObj) -> bool;
    #[link_name = "_ZN14keymasterutils14KeymasterUtils12isOldKeyblobEv"]
    fn kmu_is_old_keyblob(this: *mut KeymasterUtilsObj) -> bool;
    #[link_name = "_ZN14keymasterutils14KeymasterUtils4initEjP16keymaster_blob_t"]
    fn kmu_init(this: *mut KeymasterUtilsObj, cmd_id: u32, req: *mut KeymasterBlob);
    #[link_name = "_ZN14keymasterutils14KeymasterUtils7sendCmdERK16keymaster_blob_tPS1_"]
    fn kmu_send_cmd(
        this: *mut KeymasterUtilsObj,
        req: *const KeymasterBlob,
        rsp: *mut KeymasterBlob,
    ) -> c_int;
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

/// Zeroizing byte vector for sensitive credential buffers (passwords, handles).
struct SecretVec(Vec<u8>);

impl SecretVec {
    fn new() -> Self {
        Self(Vec::new())
    }
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            neon_zeroize(&mut self.0);
        }
    }
}

unsafe extern "C" fn vec_byte_allocator(
    array_data: *mut c_void,
    length: i32,
    out_buffer: *mut *mut i8,
) -> bool {
    if array_data.is_null() || out_buffer.is_null() {
        return false;
    }
    let vec = &mut *(array_data as *mut Vec<u8>);
    vec.clear();
    if length <= 0 {
        // AIDL nullable/empty byte[] passes length == -1 or 0
        *out_buffer = ptr::null_mut();
        return true;
    }
    let len = length as usize;
    if len > MAX_BINDER_BYTES {
        *out_buffer = ptr::null_mut();
        return false;
    }
    vec.resize(len, 0);
    *out_buffer = vec.as_mut_ptr() as *mut i8;
    true
}

unsafe fn read_secret_bytes(parcel: *const AParcel) -> Result<SecretVec, i32> {
    let mut s = SecretVec::new();
    let st = AParcel_readByteArray(
        parcel,
        &mut s.0 as *mut Vec<u8> as *mut c_void,
        vec_byte_allocator,
    );
    if st != STATUS_OK {
        return Err(st);
    }
    Ok(s)
}

unsafe fn write_service_specific_error(reply: *mut AParcel, err_code: i32) -> i32 {
    let mut st = AParcel_writeInt32(reply, EX_SERVICE_SPECIFIC);
    if st == STATUS_OK {
        st = AParcel_writeString(reply, b"\0".as_ptr() as *const c_char, 0);
    }
    if st == STATUS_OK {
        // Empty remote stack trace header required by Status::readFromParcel
        st = AParcel_writeInt32(reply, 0);
    }
    if st == STATUS_OK {
        st = AParcel_writeInt32(reply, err_code);
    }
    st
}

// ============================================================================
// Minimal, exact RFC 8949 CBOR encoder/decoder for QTEE Gatekeeper protocol
// ============================================================================

struct CborWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> CborWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn write_type_arg(&mut self, major: u8, val: u64) -> Result<(), ()> {
        let mt = major << 5;
        if val < 24 {
            if self.pos + 1 > self.buf.len() {
                return Err(());
            }
            self.buf[self.pos] = mt | (val as u8);
            self.pos += 1;
        } else if val <= u8::MAX as u64 {
            if self.pos + 2 > self.buf.len() {
                return Err(());
            }
            self.buf[self.pos] = mt | 24;
            self.buf[self.pos + 1] = val as u8;
            self.pos += 2;
        } else if val <= u16::MAX as u64 {
            if self.pos + 3 > self.buf.len() {
                return Err(());
            }
            self.buf[self.pos] = mt | 25;
            self.buf[self.pos + 1..self.pos + 3].copy_from_slice(&(val as u16).to_be_bytes());
            self.pos += 3;
        } else if val <= u32::MAX as u64 {
            if self.pos + 5 > self.buf.len() {
                return Err(());
            }
            self.buf[self.pos] = mt | 26;
            self.buf[self.pos + 1..self.pos + 5].copy_from_slice(&(val as u32).to_be_bytes());
            self.pos += 5;
        } else {
            if self.pos + 9 > self.buf.len() {
                return Err(());
            }
            self.buf[self.pos] = mt | 27;
            self.buf[self.pos + 1..self.pos + 9].copy_from_slice(&val.to_be_bytes());
            self.pos += 9;
        }
        Ok(())
    }

    fn open_map(&mut self, pairs: u64) -> Result<(), ()> {
        self.write_type_arg(5, pairs)
    }

    fn add_uint(&mut self, key: u64, val: u64) -> Result<(), ()> {
        self.write_type_arg(0, key)?;
        self.write_type_arg(0, val)
    }

    fn add_bytes(&mut self, key: u64, data: &[u8]) -> Result<(), ()> {
        self.write_type_arg(0, key)?;
        self.write_type_arg(2, data.len() as u64)?;
        if self.buf.len().saturating_sub(self.pos) < data.len() {
            return Err(());
        }
        self.buf[self.pos..self.pos + data.len()].copy_from_slice(data);
        self.pos += data.len();
        Ok(())
    }
}

struct CborReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CborReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_head(&mut self) -> Result<(u8, u64), ()> {
        if self.pos >= self.buf.len() {
            return Err(());
        }
        let ib = self.buf[self.pos];
        self.pos += 1;
        let major = ib >> 5;
        let ai = ib & 0x1f;
        let val = match ai {
            0..=23 => ai as u64,
            24 => {
                if self.pos + 1 > self.buf.len() {
                    return Err(());
                }
                let v = self.buf[self.pos] as u64;
                self.pos += 1;
                v
            }
            25 => {
                if self.pos + 2 > self.buf.len() {
                    return Err(());
                }
                let v = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]) as u64;
                self.pos += 2;
                v
            }
            26 => {
                if self.pos + 4 > self.buf.len() {
                    return Err(());
                }
                let v = u32::from_be_bytes([
                    self.buf[self.pos],
                    self.buf[self.pos + 1],
                    self.buf[self.pos + 2],
                    self.buf[self.pos + 3],
                ]) as u64;
                self.pos += 4;
                v
            }
            27 => {
                if self.pos + 8 > self.buf.len() {
                    return Err(());
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
                self.pos += 8;
                u64::from_be_bytes(arr)
            }
            31 => u64::MAX, // indefinite length
            _ => return Err(()),
        };
        Ok((major, val))
    }

    fn read_map_len(&mut self) -> Result<Option<usize>, ()> {
        let (major, val) = self.read_head()?;
        if major != 5 {
            return Err(());
        }
        if val == u64::MAX {
            Ok(None)
        } else {
            Ok(Some(val as usize))
        }
    }

    fn peek_break(&mut self) -> bool {
        if self.pos < self.buf.len() && self.buf[self.pos] == 0xff {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn read_uint_or_int(&mut self) -> Result<u64, ()> {
        let (major, val) = self.read_head()?;
        match major {
            0 => Ok(val),
            1 => Ok((!val) as u64),
            _ => Err(()),
        }
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], ()> {
        let (major, len) = self.read_head()?;
        if major != 2 || len == u64::MAX {
            return Err(());
        }
        let n = usize::try_from(len).map_err(|_| ())?;
        if self.buf.len().saturating_sub(self.pos) < n {
            return Err(());
        }
        let end = self.pos.checked_add(n).ok_or(())?;
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn skip_value(&mut self) -> Result<(), ()> {
        self.skip_value_depth(0)
    }

    fn skip_value_depth(&mut self, depth: usize) -> Result<(), ()> {
        if depth >= MAX_CBOR_DEPTH {
            return Err(());
        }
        let (major, val) = self.read_head()?;
        match major {
            0 | 1 | 7 => Ok(()),
            2 | 3 => {
                if val == u64::MAX {
                    while !self.peek_break() {
                        self.skip_value_depth(depth + 1)?;
                    }
                    Ok(())
                } else {
                    let n = usize::try_from(val).map_err(|_| ())?;
                    if self.buf.len().saturating_sub(self.pos) < n {
                        return Err(());
                    }
                    self.pos = self.pos.checked_add(n).ok_or(())?;
                    Ok(())
                }
            }
            4 => {
                if val == u64::MAX {
                    while !self.peek_break() {
                        self.skip_value_depth(depth + 1)?;
                    }
                } else {
                    for _ in 0..val {
                        self.skip_value_depth(depth + 1)?;
                    }
                }
                Ok(())
            }
            5 => {
                if val == u64::MAX {
                    while !self.peek_break() {
                        self.skip_value_depth(depth + 1)?;
                        self.skip_value_depth(depth + 1)?;
                    }
                } else {
                    for _ in 0..val {
                        self.skip_value_depth(depth + 1)?;
                        self.skip_value_depth(depth + 1)?;
                    }
                }
                Ok(())
            }
            6 => self.skip_value_depth(depth + 1),
            _ => Err(()),
        }
    }
}

#[derive(Default)]
struct ParsedAuthToken {
    challenge: i64,
    user_id: i64,
    authenticator_id: i64,
    authenticator_type: i32,
    timestamp_ms: i64,
    mac: Vec<u8>,
}

fn decode_enroll_response(rsp: &[u8]) -> Result<Vec<u8>, ()> {
    let mut r = CborReader::new(rsp);
    let count = r.read_map_len()?;
    let mut handle: Option<Vec<u8>> = None;
    let mut i = 0usize;
    loop {
        match count {
            Some(n) if i >= n => break,
            None if r.peek_break() => break,
            _ => {}
        }
        let key = r.read_uint_or_int()?;
        if key == 6 {
            let b = r.read_bytes()?;
            handle = Some(b.to_vec());
        } else {
            r.skip_value()?;
        }
        i += 1;
    }
    handle.ok_or(())
}

fn decode_verify_response(rsp: &[u8], old_keyblob: bool) -> Result<ParsedAuthToken, ()> {
    let mut r = CborReader::new(rsp);
    let mut count = r.read_map_len()?;
    if old_keyblob {
        // Older keyblob wraps the token inside a single nested map entry
        if let Some(1) = count {
            let _outer_key = r.read_uint_or_int()?;
            count = r.read_map_len()?;
        }
    }
    let mut tok = ParsedAuthToken::default();
    let mut seen_mac = false;
    let mut i = 0usize;
    loop {
        match count {
            Some(n) if i >= n => break,
            None if r.peek_break() => break,
            _ => {}
        }
        let key = r.read_uint_or_int()?;
        match key {
            11 => {
                let _version = r.read_uint_or_int()?;
            }
            4 => {
                tok.challenge = r.read_uint_or_int()? as i64;
            }
            12 => {
                tok.user_id = r.read_uint_or_int()? as i64;
            }
            13 => {
                tok.authenticator_id = r.read_uint_or_int()? as i64;
            }
            14 => {
                // QTEE returns authenticator_type in big-endian u32; Buffer2AidlHWToken swaps it
                let raw = r.read_uint_or_int()? as u32;
                tok.authenticator_type = raw.swap_bytes() as i32;
            }
            15 => {
                // QTEE returns timestamp in big-endian u64; Buffer2AidlHWToken swaps it
                let raw = r.read_uint_or_int()?;
                tok.timestamp_ms = raw.swap_bytes() as i64;
            }
            16 => {
                let mac = r.read_bytes()?;
                if mac.len() != 32 {
                    return Err(());
                }
                tok.mac = mac.to_vec();
                seen_mac = true;
            }
            _ => r.skip_value()?,
        }
        i += 1;
    }
    if !seen_mac {
        return Err(());
    }
    Ok(tok)
}

// ============================================================================
// Thread-safe KeymasterUtils TEE Bridge
// ============================================================================

struct TeeGatekeeper {
    kmu: Box<KeymasterUtilsObj>,
}

// KeymasterUtils is guarded exclusively by Mutex<TeeGatekeeper>
unsafe impl Send for TeeGatekeeper {}

impl TeeGatekeeper {
    fn new() -> Self {
        let mut kmu = Box::new(KeymasterUtilsObj {
            vptr: ptr::null_mut(),
            impl_ptr: ptr::null_mut(),
        });
        unsafe {
            kmu_ctor(kmu.as_mut(), KM_SECURITY_LEVEL_TRUSTED_ENVIRONMENT);
        }
        Self { kmu }
    }

    fn ensure_spu_init(&mut self) -> Result<(), i32> {
        let ret = unsafe { kmu_spu_init(self.kmu.as_mut()) };
        if ret != 0 {
            log_msg(
                ANDROID_LOG_ERROR,
                &format!("KeymasterUtils::spu_init failed: {}", ret),
            );
            Err(ret)
        } else {
            Ok(())
        }
    }

    fn enroll(
        &mut self,
        uid: u32,
        cur_handle: &[u8],
        cur_pw: &[u8],
        desired_pw: &[u8],
    ) -> Result<(i64, Vec<u8>), i32> {
        if desired_pw.is_empty() {
            return Err(GK_ERROR_GENERAL_FAILURE);
        }
        self.ensure_spu_init()?;

        let has_current = !cur_handle.is_empty() && !cur_pw.is_empty();
        let is_legacy = unsafe { kmu_is_legacy(self.kmu.as_mut()) };

        let mut req = KeymasterBlob::default();
        unsafe { kmu_init(self.kmu.as_mut(), GK_CMD_ENROLL, &mut req) };
        if req.data.is_null() || req.data_length == 0 {
            return Err(GK_ERROR_GENERAL_FAILURE);
        }

        let req_len = {
            let slice = unsafe { std::slice::from_raw_parts_mut(req.data, req.data_length) };
            let mut w = CborWriter::new(slice);
            let enc = if has_current {
                w.open_map(4)
                    .and_then(|_| w.add_uint(3, uid as u64))
                    .and_then(|_| w.add_bytes(5, cur_handle))
                    .and_then(|_| w.add_bytes(7, cur_pw))
                    .and_then(|_| w.add_bytes(8, desired_pw))
            } else {
                w.open_map(2)
                    .and_then(|_| w.add_uint(3, uid as u64))
                    .and_then(|_| w.add_bytes(8, desired_pw))
            };
            if enc.is_err() {
                neon_zeroize(slice);
                return Err(GK_ERROR_GENERAL_FAILURE);
            }
            w.pos
        };
        req.data_length = req_len;

        let mut rsp = KeymasterBlob::default();
        let ret = unsafe { kmu_send_cmd(self.kmu.as_mut(), &req, &mut rsp) };

        // Zeroize request ION buffer immediately after TEE call (contains desired_pw/cur_pw)
        unsafe {
            let slice = std::slice::from_raw_parts_mut(req.data, req_len);
            neon_zeroize(slice);
        }

        log_msg(
            ANDROID_LOG_INFO,
            &format!(
                "enroll(uid={}, has_cur={}, req_len={}, legacy={}) -> ret={}, rsp_len={}",
                uid, has_current, req_len, is_legacy, ret, rsp.data_length
            ),
        );

        if ret != 0 {
            return Err(ret);
        }
        if rsp.data.is_null() || rsp.data_length == 0 {
            return Ok((0, Vec::new()));
        }
        let rsp_slice = unsafe { std::slice::from_raw_parts(rsp.data, rsp.data_length) };
        let handle = decode_enroll_response(rsp_slice).map_err(|_| GK_ERROR_GENERAL_FAILURE)?;
        let sid = if handle.len() >= 9 {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&handle[1..9]);
            i64::from_le_bytes(arr)
        } else {
            0
        };
        Ok((sid, handle))
    }

    fn verify(
        &mut self,
        uid: u32,
        challenge: u64,
        enrolled_handle: &[u8],
        provided_pw: &[u8],
    ) -> Result<ParsedAuthToken, i32> {
        if enrolled_handle.is_empty() || provided_pw.is_empty() {
            return Err(GK_ERROR_GENERAL_FAILURE);
        }
        self.ensure_spu_init()?;

        let mut req = KeymasterBlob::default();
        unsafe { kmu_init(self.kmu.as_mut(), GK_CMD_VERIFY, &mut req) };
        if req.data.is_null() || req.data_length == 0 {
            return Err(GK_ERROR_GENERAL_FAILURE);
        }

        let req_len = {
            let slice = unsafe { std::slice::from_raw_parts_mut(req.data, req.data_length) };
            let mut w = CborWriter::new(slice);
            let enc = w
                .open_map(4)
                .and_then(|_| w.add_uint(3, uid as u64))
                .and_then(|_| w.add_uint(4, challenge))
                .and_then(|_| w.add_bytes(6, enrolled_handle))
                .and_then(|_| w.add_bytes(9, provided_pw));
            if enc.is_err() {
                neon_zeroize(slice);
                return Err(GK_ERROR_GENERAL_FAILURE);
            }
            w.pos
        };
        req.data_length = req_len;

        let is_legacy = unsafe { kmu_is_legacy(self.kmu.as_mut()) };
        let mut rsp = KeymasterBlob::default();
        let ret = unsafe { kmu_send_cmd(self.kmu.as_mut(), &req, &mut rsp) };

        // Zeroize request ION buffer immediately after TEE call (contains provided_pw)
        unsafe {
            let slice = std::slice::from_raw_parts_mut(req.data, req_len);
            neon_zeroize(slice);
        }

        log_msg(
            ANDROID_LOG_INFO,
            &format!(
                "verify(uid={}, hlen={}, plen={}, req_len={}, legacy={}) -> ret={}, rsp_len={}",
                uid,
                enrolled_handle.len(),
                provided_pw.len(),
                req_len,
                is_legacy,
                ret,
                rsp.data_length
            ),
        );

        if ret != 0 {
            return Err(ret);
        }
        if rsp.data.is_null() || rsp.data_length == 0 {
            return Ok(ParsedAuthToken::default());
        }
        let old_kb = unsafe { kmu_is_old_keyblob(self.kmu.as_mut()) };
        let rsp_slice = unsafe { std::slice::from_raw_parts(rsp.data, rsp.data_length) };
        decode_verify_response(rsp_slice, old_kb).map_err(|_| GK_ERROR_GENERAL_FAILURE)
    }

    fn delete_user(&mut self, uid: u32) -> Result<(), i32> {
        self.ensure_spu_init()?;
        let mut req = KeymasterBlob::default();
        unsafe { kmu_init(self.kmu.as_mut(), GK_CMD_DELETE_USER, &mut req) };
        if req.data.is_null() || req.data_length == 0 {
            return Err(GK_ERROR_GENERAL_FAILURE);
        }
        let req_len = {
            let slice = unsafe { std::slice::from_raw_parts_mut(req.data, req.data_length) };
            let mut w = CborWriter::new(slice);
            let enc = w.open_map(1).and_then(|_| w.add_uint(3, uid as u64));
            if enc.is_err() {
                return Err(GK_ERROR_GENERAL_FAILURE);
            }
            w.pos
        };
        req.data_length = req_len;
        let mut rsp = KeymasterBlob::default();
        let ret = unsafe { kmu_send_cmd(self.kmu.as_mut(), &req, &mut rsp) };
        if ret == 0 {
            Ok(())
        } else {
            Err(ret)
        }
    }

    fn delete_all_users(&mut self) -> Result<(), i32> {
        self.ensure_spu_init()?;
        let mut req = KeymasterBlob::default();
        unsafe { kmu_init(self.kmu.as_mut(), GK_CMD_DELETE_ALL_USERS, &mut req) };
        let empty = KeymasterBlob::default();
        let mut rsp = KeymasterBlob::default();
        let ret = unsafe { kmu_send_cmd(self.kmu.as_mut(), &empty, &mut rsp) };
        if ret == 0 {
            Ok(())
        } else {
            Err(ret)
        }
    }
}

impl Drop for TeeGatekeeper {
    fn drop(&mut self) {
        unsafe {
            kmu_dtor(self.kmu.as_mut());
        }
    }
}

static GK_STATE: OnceLock<Mutex<TeeGatekeeper>> = OnceLock::new();

fn state() -> &'static Mutex<TeeGatekeeper> {
    GK_STATE.get_or_init(|| Mutex::new(TeeGatekeeper::new()))
}

// ============================================================================
// AIDL Parcelable Writers (Exact NDK wire layout)
// ============================================================================

unsafe fn write_parcelable<F>(parcel: *mut AParcel, write_fields: F) -> i32
where
    F: FnOnce(*mut AParcel) -> i32,
{
    let mut st = AParcel_writeInt32(parcel, 1); // non-null parcelable header
    if st != STATUS_OK {
        return st;
    }
    let start_pos = AParcel_getDataPosition(parcel);
    if start_pos < 0 {
        return STATUS_BAD_VALUE;
    }
    st = AParcel_writeInt32(parcel, 0); // size placeholder
    if st != STATUS_OK {
        return st;
    }
    st = write_fields(parcel);
    if st != STATUS_OK {
        return st;
    }
    let end_pos = AParcel_getDataPosition(parcel);
    if end_pos < start_pos {
        return STATUS_BAD_VALUE;
    }
    st = AParcel_setDataPosition(parcel, start_pos);
    if st != STATUS_OK {
        return st;
    }
    st = AParcel_writeInt32(parcel, end_pos - start_pos);
    if st != STATUS_OK {
        return st;
    }
    AParcel_setDataPosition(parcel, end_pos)
}

unsafe fn write_enroll_response(
    reply: *mut AParcel,
    status_code: i32,
    timeout_ms: i32,
    secure_user_id: i64,
    data: &[u8],
) -> i32 {
    let mut st = AParcel_writeInt32(reply, EX_NONE);
    if st != STATUS_OK {
        return st;
    }
    write_parcelable(reply, |p| {
        st = AParcel_writeInt32(p, status_code);
        if st != STATUS_OK {
            return st;
        }
        st = AParcel_writeInt32(p, timeout_ms);
        if st != STATUS_OK {
            return st;
        }
        st = AParcel_writeInt64(p, secure_user_id);
        if st != STATUS_OK {
            return st;
        }
        AParcel_writeByteArray(p, data.as_ptr() as *const i8, data.len() as i32)
    })
}

unsafe fn write_verify_response(
    reply: *mut AParcel,
    status_code: i32,
    timeout_ms: i32,
    tok: &ParsedAuthToken,
) -> i32 {
    let mut st = AParcel_writeInt32(reply, EX_NONE);
    if st != STATUS_OK {
        return st;
    }
    write_parcelable(reply, |p| {
        st = AParcel_writeInt32(p, status_code);
        if st != STATUS_OK {
            return st;
        }
        st = AParcel_writeInt32(p, timeout_ms);
        if st != STATUS_OK {
            return st;
        }
        // HardwareAuthToken (non-null nested parcelable)
        write_parcelable(p, |tp| {
            st = AParcel_writeInt64(tp, tok.challenge);
            if st != STATUS_OK {
                return st;
            }
            st = AParcel_writeInt64(tp, tok.user_id);
            if st != STATUS_OK {
                return st;
            }
            st = AParcel_writeInt64(tp, tok.authenticator_id);
            if st != STATUS_OK {
                return st;
            }
            st = AParcel_writeInt32(tp, tok.authenticator_type);
            if st != STATUS_OK {
                return st;
            }
            // Timestamp (non-null nested parcelable)
            st = write_parcelable(tp, |tsp| AParcel_writeInt64(tsp, tok.timestamp_ms));
            if st != STATUS_OK {
                return st;
            }
            AParcel_writeByteArray(tp, tok.mac.as_ptr() as *const i8, tok.mac.len() as i32)
        })
    })
}

// ============================================================================
// Binder NDK Callbacks
// ============================================================================

unsafe extern "C" fn on_create(args: *mut c_void) -> *mut c_void {
    args
}

unsafe extern "C" fn on_destroy(_user_data: *mut c_void) {}

unsafe extern "C" fn on_transact(
    _binder: *mut AIBinder,
    code: u32,
    data: *const AParcel,
    reply: *mut AParcel,
) -> i32 {
    match code {
        TX_GET_INTERFACE_VERSION => {
            let mut st = AParcel_writeInt32(reply, EX_NONE);
            if st == STATUS_OK {
                st = AParcel_writeInt32(reply, INTERFACE_VERSION);
            }
            st
        }
        TX_GET_INTERFACE_HASH => {
            let mut st = AParcel_writeInt32(reply, EX_NONE);
            if st == STATUS_OK {
                st = AParcel_writeString(
                    reply,
                    INTERFACE_HASH.as_ptr() as *const c_char,
                    (INTERFACE_HASH.len() - 1) as i32,
                );
            }
            st
        }
        TX_DELETE_ALL_USERS => {
            let res = state().lock().unwrap_or_else(|e| e.into_inner()).delete_all_users();
            match res {
                Ok(()) => AParcel_writeInt32(reply, EX_NONE),
                Err(_) => write_service_specific_error(reply, GK_ERROR_GENERAL_FAILURE),
            }
        }
        TX_DELETE_USER => {
            let mut uid: i32 = 0;
            if AParcel_readInt32(data, &mut uid) != STATUS_OK {
                return STATUS_BAD_VALUE;
            }
            let res = state().lock().unwrap_or_else(|e| e.into_inner()).delete_user(uid as u32);
            match res {
                Ok(()) => AParcel_writeInt32(reply, EX_NONE),
                Err(_) => write_service_specific_error(reply, GK_ERROR_GENERAL_FAILURE),
            }
        }
        TX_ENROLL => {
            let mut uid: i32 = 0;
            if AParcel_readInt32(data, &mut uid) != STATUS_OK {
                return STATUS_BAD_VALUE;
            }
            let Ok(cur_handle) = read_secret_bytes(data) else {
                return STATUS_BAD_VALUE;
            };
            let Ok(cur_pw) = read_secret_bytes(data) else {
                return STATUS_BAD_VALUE;
            };
            let Ok(desired_pw) = read_secret_bytes(data) else {
                return STATUS_BAD_VALUE;
            };

            let res = state().lock().unwrap_or_else(|e| e.into_inner()).enroll(
                uid as u32,
                cur_handle.as_slice(),
                cur_pw.as_slice(),
                desired_pw.as_slice(),
            );
            match res {
                Ok((sid, mut handle)) => {
                    let st = write_enroll_response(reply, GK_STATUS_OK, 0, sid, &handle);
                    neon_zeroize(&mut handle);
                    st
                }
                Err(timeout) if timeout > 0 => {
                    write_enroll_response(reply, GK_ERROR_RETRY_TIMEOUT, timeout, 0, &[])
                }
                Err(_) => write_service_specific_error(reply, GK_ERROR_GENERAL_FAILURE),
            }
        }
        TX_VERIFY => {
            let mut uid: i32 = 0;
            let mut challenge: i64 = 0;
            if AParcel_readInt32(data, &mut uid) != STATUS_OK {
                return STATUS_BAD_VALUE;
            }
            if AParcel_readInt64(data, &mut challenge) != STATUS_OK {
                return STATUS_BAD_VALUE;
            }
            let Ok(enrolled_handle) = read_secret_bytes(data) else {
                return STATUS_BAD_VALUE;
            };
            let Ok(provided_pw) = read_secret_bytes(data) else {
                return STATUS_BAD_VALUE;
            };

            let res = state().lock().unwrap_or_else(|e| e.into_inner()).verify(
                uid as u32,
                challenge as u64,
                enrolled_handle.as_slice(),
                provided_pw.as_slice(),
            );
            match res {
                Ok(mut tok) => {
                    let st = write_verify_response(reply, GK_STATUS_OK, 0, &tok);
                    neon_zeroize(&mut tok.mac);
                    st
                }
                Err(timeout) if timeout > 0 => {
                    let empty = ParsedAuthToken::default();
                    write_verify_response(reply, GK_ERROR_RETRY_TIMEOUT, timeout, &empty)
                }
                Err(_) => write_service_specific_error(reply, GK_ERROR_GENERAL_FAILURE),
            }
        }
        _ => {
            log_msg(ANDROID_LOG_WARN, &format!("Unknown transaction {}", code));
            STATUS_UNKNOWN_TRANSACTION
        }
    }
}

fn main() {
    let tag_crc = crc32c(0, DESCRIPTOR);
    log_msg(
        ANDROID_LOG_INFO,
        &format!(
            "Starting Yasvara Rust Gatekeeper HAL (crc32c=0x{:08x})",
            tag_crc
        ),
    );

    // Eagerly initialize KeymasterUtils TEE bridge before registering service
    let _ = state();

    unsafe {
        ABinderProcess_setThreadPoolMaxThreadCount(4);
        ABinderProcess_startThreadPool();

        let clazz = AIBinder_Class_define(
            DESCRIPTOR.as_ptr() as *const c_char,
            on_create,
            on_destroy,
            on_transact,
        );
        if clazz.is_null() {
            log_msg(ANDROID_LOG_ERROR, "AIBinder_Class_define failed");
            std::process::exit(1);
        }

        let binder = AIBinder_new(clazz, ptr::null_mut());
        if binder.is_null() {
            log_msg(ANDROID_LOG_ERROR, "AIBinder_new failed");
            std::process::exit(1);
        }
        AIBinder_markVintfStability(binder);

        let st = AServiceManager_addService(binder, INSTANCE.as_ptr() as *const c_char);
        AIBinder_decStrong(binder);
        if st != STATUS_OK {
            log_msg(
                ANDROID_LOG_ERROR,
                &format!("AServiceManager_addService failed: {}", st),
            );
            std::process::exit(1);
        }

        log_msg(
            ANDROID_LOG_INFO,
            "Registered android.hardware.gatekeeper.IGatekeeper/default",
        );
        ABinderProcess_joinThreadPool();
    }
}
