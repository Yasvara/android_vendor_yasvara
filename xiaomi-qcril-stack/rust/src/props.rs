//! Safe Android system property wrappers and Xiaomi QCRIL property helpers.

use alloc::string::String;
use core::ffi::{c_char, c_int, c_uint, CStr};

pub const PROP_VALUE_MAX: usize = 92;
const PROP_KEY_BUF_LEN: usize = 128;

#[cfg(not(test))]
extern "C" {
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
    fn property_set(key: *const c_char, value: *const c_char) -> c_int;
}

#[cfg(test)]
mod mock {
    use alloc::collections::BTreeMap;
    use alloc::string::{String, ToString};
    use core::ffi::{c_char, c_int, CStr};

    use crate::state::PthreadMutex;

    static STORE: PthreadMutex<Option<BTreeMap<String, String>>> = PthreadMutex::new(None);

    pub fn clear() {
        let mut guard = STORE.lock();
        *guard = Some(BTreeMap::new());
    }

    pub fn set(key: &str, value: &str) {
        let mut guard = STORE.lock();
        let map = guard.get_or_insert_with(BTreeMap::new);
        map.insert(key.to_string(), value.to_string());
    }

    pub fn get(key: &str) -> Option<String> {
        let guard = STORE.lock();
        guard.as_ref().and_then(|m| m.get(key).cloned())
    }

    pub unsafe fn sys_prop_get(name: *const c_char, value: *mut c_char) -> c_int {
        if name.is_null() || value.is_null() {
            return 0;
        }
        let Ok(key) = CStr::from_ptr(name).to_str() else {
            *value = 0;
            return 0;
        };
        let guard = STORE.lock();
        if let Some(val) = guard.as_ref().and_then(|m| m.get(key)) {
            let bytes = val.as_bytes();
            let copy_len = bytes.len().min(super::PROP_VALUE_MAX - 1);
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), value.cast::<u8>(), copy_len);
            *value.add(copy_len) = 0;
            copy_len as c_int
        } else {
            *value = 0;
            0
        }
    }

    pub unsafe fn prop_set(key: *const c_char, value: *const c_char) -> c_int {
        if key.is_null() || value.is_null() {
            return -1;
        }
        let Ok(k) = CStr::from_ptr(key).to_str() else {
            return -1;
        };
        let Ok(v) = CStr::from_ptr(value).to_str() else {
            return -1;
        };
        if v.len() >= super::PROP_VALUE_MAX {
            return -1;
        }
        set(k, v);
        0
    }
}

#[cfg(test)]
pub use mock::{clear as test_mock_clear, get as test_mock_get, set as test_mock_set};

fn copy_to_c_buf<const N: usize>(s: &str, buf: &mut [u8; N]) -> Option<*const c_char> {
    let bytes = s.as_bytes();
    if bytes.len() >= N || bytes.contains(&0) {
        return None;
    }
    buf[..bytes.len()].copy_from_slice(bytes);
    buf[bytes.len()] = 0;
    Some(buf.as_ptr().cast::<c_char>())
}

pub(crate) fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr).to_str().ok() }
}

pub fn get_prop_buf(key: &str, out: &mut [u8; PROP_VALUE_MAX]) -> usize {
    let mut key_buf = [0u8; PROP_KEY_BUF_LEN];
    let Some(key_ptr) = copy_to_c_buf(key, &mut key_buf) else {
        out[0] = 0;
        return 0;
    };

    #[cfg(not(test))]
    let rc = unsafe { __system_property_get(key_ptr, out.as_mut_ptr().cast::<c_char>()) };

    #[cfg(test)]
    let rc = unsafe { mock::sys_prop_get(key_ptr, out.as_mut_ptr().cast::<c_char>()) };

    if rc <= 0 {
        out[0] = 0;
        return 0;
    }
    let len = (rc as usize).min(PROP_VALUE_MAX - 1);
    out[len] = 0;
    len
}

pub fn get_prop(key: &str) -> Option<String> {
    let mut val_buf = [0u8; PROP_VALUE_MAX];
    let len = get_prop_buf(key, &mut val_buf);
    if len == 0 {
        return None;
    }
    core::str::from_utf8(&val_buf[..len]).ok().map(String::from)
}

pub fn set_prop(key: &str, value: &str) -> Result<(), c_int> {
    let mut key_buf = [0u8; PROP_KEY_BUF_LEN];
    let mut val_buf = [0u8; PROP_VALUE_MAX];

    let key_ptr = copy_to_c_buf(key, &mut key_buf).ok_or(-1)?;
    let val_ptr = copy_to_c_buf(value, &mut val_buf).ok_or(-1)?;

    #[cfg(not(test))]
    let rc = unsafe { property_set(key_ptr, val_ptr) };

    #[cfg(test)]
    let rc = unsafe { mock::prop_set(key_ptr, val_ptr) };

    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

pub fn is_factory_build_rs() -> bool {
    let mut buf = [0u8; PROP_VALUE_MAX];
    let len = get_prop_buf("ro.boot.factorybuild", &mut buf);
    len == 1 && buf[0] == b'1'
}

pub fn force_offline_with_test_sim_rs() -> c_int {
    let mut buf = [0u8; PROP_VALUE_MAX];
    let _len = get_prop_buf("ro.cit.nonrootbuild", &mut buf);
    2
}

pub fn save_imei_rs(slot: c_uint, imei: *const c_char) -> c_int {
    let Some(imei_str) = cstr_to_str(imei) else {
        return -1;
    };
    if imei_str.is_empty() || imei_str.len() >= PROP_VALUE_MAX {
        return -1;
    }

    let keys: &[&str] = match slot {
        0 => &[
            "ro.vendor.oem.imei",
            "ro.vendor.oem.imei1",
            "persist.vendor.radio.imei",
            "persist.vendor.radio.imei1",
        ],
        1 => &["ro.vendor.oem.imei2", "persist.vendor.radio.imei2"],
        _ => return -1,
    };

    let mut status = 0;
    for &key in keys {
        if set_prop(key, imei_str).is_err() {
            status = -1;
        }
    }
    status
}

pub fn save_meid_rs(meid: *const c_char) -> c_int {
    let Some(meid_str) = cstr_to_str(meid) else {
        return -1;
    };
    if meid_str.is_empty() || meid_str.len() >= PROP_VALUE_MAX {
        return -1;
    }

    let mut status = 0;
    if set_prop("ro.vendor.oem.meid", meid_str).is_err() {
        status = -1;
    }
    if set_prop("persist.vendor.radio.meid", meid_str).is_err() {
        status = -1;
    }
    status
}

pub fn update_meid_rs(meid: *const c_char) -> c_int {
    let Some(meid_str) = cstr_to_str(meid) else {
        return -1;
    };
    if meid_str.is_empty() {
        return -1;
    }

    let mut cur_oem = [0u8; PROP_VALUE_MAX];
    let mut cur_persist = [0u8; PROP_VALUE_MAX];
    let oem_len = get_prop_buf("ro.vendor.oem.meid", &mut cur_oem);
    let persist_len = get_prop_buf("persist.vendor.radio.meid", &mut cur_persist);

    if &cur_oem[..oem_len] == meid_str.as_bytes()
        && &cur_persist[..persist_len] == meid_str.as_bytes()
    {
        return 0;
    }
    save_meid_rs(meid)
}

pub fn update_imei_and_meid_rs(
    slot: c_uint,
    imei: *const c_char,
    meid: *const c_char,
) -> c_int {
    let mut status = 0;

    if let Some(imei_str) = cstr_to_str(imei) {
        if !imei_str.is_empty() {
            let check_key = match slot {
                0 => Some("persist.vendor.radio.imei1"),
                1 => Some("persist.vendor.radio.imei2"),
                _ => None,
            };
            match check_key {
                Some(key) => {
                    let mut cur = [0u8; PROP_VALUE_MAX];
                    let len = get_prop_buf(key, &mut cur);
                    if &cur[..len] != imei_str.as_bytes() && save_imei_rs(slot, imei) != 0 {
                        status = -1;
                    }
                }
                None => status = -1,
            }
        }
    }

    if let Some(meid_str) = cstr_to_str(meid) {
        if !meid_str.is_empty() && update_meid_rs(meid) != 0 {
            status = -1;
        }
    }

    status
}

pub fn get_pin_lock_status_rs(sub_id: c_uint) -> c_int {
    if !crate::state::check_sub_id_rs(sub_id) {
        return -1;
    }

    let slot_prop = if sub_id == 0 {
        "vendor.ril.pin_lock_status.0"
    } else {
        "vendor.ril.pin_lock_status.1"
    };

    let mut buf = [0u8; PROP_VALUE_MAX];
    let len = get_prop_buf(slot_prop, &mut buf);
    if len > 0 {
        return i32::from(&buf[..len] == b"1");
    }

    let sim_state_len = get_prop_buf("gsm.sim.state", &mut buf);
    if sim_state_len > 0 {
        if let Ok(states) = core::str::from_utf8(&buf[..sim_state_len]) {
            if let Some(slot_state) = states.split(',').nth(sub_id as usize) {
                let trimmed = slot_state.trim();
                if trimmed == "PIN_REQUIRED" || trimmed == "PUK_REQUIRED" {
                    return 1;
                }
            }
        }
    }

    0
}
