//! C FFI bridge for `libqcrilNr.so` called by `cpp/qcril_nr_abi.cpp`.
//!
//! Exports `yasvara_nr_*` symbols and delegates to the modular Rust core
//! (`boot`, `reqlist`, `qmi_clients`, `uim_mbn`, `oemhook`).

use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::ptr;
use core::slice;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::boot::{map_process_instance_id, BootState, RadioState};
use crate::oemhook::{
    construct_oem_hook_raw, decode_generic_request, encode_generic_response_payload,
};
use crate::qmi_clients::QmiClientRegistry;
use crate::reqlist::{QcrilReqlistPublic, ReqlistTable};
use crate::uim_mbn::MbnEngine;

/// Minimal `no_std`-compatible spinlock for global QCRIL-NR runtime state.
struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_loop();
        }
        // SAFETY: Exclusive access guaranteed by the atomic spinlock above.
        let res = f(unsafe { &mut *self.data.get() });
        self.locked.store(false, Ordering::Release);
        res
    }
}

struct NrRuntimeState {
    boot: BootState,
    qmi_clients: QmiClientRegistry,
    reqlist: ReqlistTable,
    mbn: MbnEngine,
}

impl NrRuntimeState {
    const fn new() -> Self {
        Self {
            boot: BootState::new(1),
            qmi_clients: QmiClientRegistry::new(),
            reqlist: ReqlistTable::new(),
            mbn: MbnEngine::new(0),
        }
    }
}

static STATE: SpinLock<NrRuntimeState> = SpinLock::new(NrRuntimeState::new());

#[inline]
const fn radio_state_from_i32(state: i32) -> RadioState {
    match state {
        0 => RadioState::Off,
        10 => RadioState::On,
        _ => RadioState::Unavailable,
    }
}

/// Maps and stores the process instance ID (`1->0, 2->1, 3->2, _->0`),
/// re-anchoring `MbnEngine` to the mapped instance.
#[no_mangle]
pub extern "C" fn yasvara_nr_set_instance_id(raw_id: i32) -> i32 {
    let mapped = map_process_instance_id(raw_id);
    STATE.with(|s| {
        s.boot.instance_id = mapped;
        s.mbn = MbnEngine::new(mapped);
    });
    mapped
}

/// Initializes the QCRIL-NR configuration database state. Returns `0` on success.
#[no_mangle]
pub extern "C" fn yasvara_nr_db_init() -> i32 {
    STATE.with(|s| {
        s.boot.mark_db_initialized();
    });
    0
}

/// Returns the current `RIL_RadioState` integer (`0` = Off, `1` = Unavailable, `10` = On).
#[no_mangle]
pub extern "C" fn yasvara_nr_get_radio_state() -> i32 {
    STATE.with(|s| s.boot.radio_state as i32)
}

/// Updates the current `RIL_RadioState`.
#[no_mangle]
pub extern "C" fn yasvara_nr_set_radio_state(state: i32) {
    let parsed = radio_state_from_i32(state);
    STATE.with(|s| {
        s.boot.set_radio_state(parsed);
    });
}

/// Returns the registered QMI user handle for `client_id` (`0..17`), or `0` if uninitialized/invalid.
#[no_mangle]
pub extern "C" fn yasvara_nr_qmi_get_handle(client_id: i32) -> usize {
    STATE.with(|s| s.qmi_clients.get_user_handle(client_id))
}

/// Returns `1` if `client_id` (`0..17`) is initialized, otherwise `0`.
#[no_mangle]
pub extern "C" fn yasvara_nr_qmi_is_initialized(client_id: i32) -> i32 {
    STATE.with(|s| i32::from(s.qmi_clients.is_client_initialized(client_id)))
}

/// Queries the active request list by `req_id`.
///
/// Writes the matched `QcrilReqlistPublic` to `out_entry` (when non-null) and returns `0`,
/// or returns `-1` if not found.
#[no_mangle]
pub unsafe extern "C" fn yasvara_nr_reqlist_query(
    req_id: u16,
    out_entry: *mut QcrilReqlistPublic,
) -> i32 {
    let found = STATE.with(|s| s.reqlist.query_by_req_id(req_id));
    match found {
        Some(entry) => {
            if !out_entry.is_null() {
                ptr::write(out_entry, entry);
            }
            0
        }
        None => -1,
    }
}

/// Constructs a byte-exact unsolicited OEM hook raw frame into `out_buf`.
///
/// Returns the number of bytes written, or `0` on invalid buffer / insufficient capacity.
#[no_mangle]
pub unsafe extern "C" fn yasvara_nr_oemhook_construct_raw(
    msg_id: u32,
    payload: *const u8,
    payload_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if out_buf.is_null() {
        return 0;
    }
    let payload_slice: &[u8] = if payload.is_null() || payload_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(payload, payload_len)
    };
    let frame = construct_oem_hook_raw(msg_id, payload_slice);
    if frame.len() > out_cap {
        return 0;
    }
    ptr::copy_nonoverlapping(frame.as_ptr(), out_buf, frame.len());
    frame.len()
}

/// Decodes a generic OEM hook request buffer, writing `service_id` and `msg_id`.
///
/// Returns `0` on success, or `-1` if `buf` is null or shorter than the 12-byte header.
#[no_mangle]
pub unsafe extern "C" fn yasvara_nr_oemhook_decode_generic(
    buf: *const u8,
    len: usize,
    out_svc: *mut u16,
    out_msg: *mut u16,
) -> i32 {
    if buf.is_null() {
        return -1;
    }
    let slice = slice::from_raw_parts(buf, len);
    match decode_generic_request(slice) {
        Some(req) => {
            if !out_svc.is_null() {
                ptr::write(out_svc, req.service_id);
            }
            if !out_msg.is_null() {
                ptr::write(out_msg, req.msg_id);
            }
            0
        }
        None => -1,
    }
}

/// Encodes a byte-exact generic OEM hook response payload into `out_buf`.
///
/// Returns the number of bytes written, or `0` on invalid buffer / insufficient capacity.
#[no_mangle]
pub unsafe extern "C" fn yasvara_nr_oemhook_encode_generic_resp(
    svc_id: u16,
    msg_id: u16,
    err: i16,
    payload: *const u8,
    payload_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if out_buf.is_null() {
        return 0;
    }
    let payload_slice: &[u8] = if payload.is_null() || payload_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(payload, payload_len)
    };
    let encoded = encode_generic_response_payload(svc_id, msg_id, err, payload_slice);
    if encoded.len() > out_cap {
        return 0;
    }
    ptr::copy_nonoverlapping(encoded.as_ptr(), out_buf, encoded.len());
    encoded.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_boot_radio_and_qmi_lifecycle() {
        assert_eq!(yasvara_nr_set_instance_id(2), 1);
        assert_eq!(yasvara_nr_set_instance_id(1), 0);
        assert_eq!(yasvara_nr_db_init(), 0);

        yasvara_nr_set_radio_state(10);
        assert_eq!(yasvara_nr_get_radio_state(), 10);
        yasvara_nr_set_radio_state(0);
        assert_eq!(yasvara_nr_get_radio_state(), 0);

        assert_eq!(yasvara_nr_qmi_is_initialized(4), 0);
        assert_eq!(yasvara_nr_qmi_get_handle(4), 0);
        assert_eq!(yasvara_nr_qmi_is_initialized(99), 0);
    }

    #[test]
    fn ffi_reqlist_and_oemhook_roundtrip() {
        let mut entry = QcrilReqlistPublic::default();
        let rc = unsafe { yasvara_nr_reqlist_query(42, &mut entry) };
        assert_eq!(rc, -1);

        let payload = [0xAAu8, 0xBB, 0xCC];
        let mut raw_buf = [0u8; 64];
        let raw_len = unsafe {
            yasvara_nr_oemhook_construct_raw(
                0x0008_0001,
                payload.as_ptr(),
                payload.len(),
                raw_buf.as_mut_ptr(),
                raw_buf.len(),
            )
        };
        assert_eq!(raw_len, 23);
        assert_eq!(&raw_buf[4..12], b"QOEMHOOK");

        let mut req_buf = [0u8; 16];
        req_buf[8..10].copy_from_slice(&0x0003u16.to_le_bytes());
        req_buf[10..12].copy_from_slice(&0x0045u16.to_le_bytes());
        let mut svc = 0u16;
        let mut msg = 0u16;
        let dec_rc = unsafe {
            yasvara_nr_oemhook_decode_generic(req_buf.as_ptr(), req_buf.len(), &mut svc, &mut msg)
        };
        assert_eq!(dec_rc, 0);
        assert_eq!(svc, 0x0003);
        assert_eq!(msg, 0x0045);

        let mut resp_buf = [0u8; 64];
        let resp_len = unsafe {
            yasvara_nr_oemhook_encode_generic_resp(
                0x0003,
                0x0045,
                0,
                payload.as_ptr(),
                payload.len(),
                resp_buf.as_mut_ptr(),
                resp_buf.len(),
            )
        };
        assert_eq!(resp_len, 17);
    }
}
