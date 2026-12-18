//! Thread-safe global RIL state, POSIX mutex, PLMN/CMCC helpers, and log flags.

use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_void};
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU8, Ordering};

use crate::props::{cstr_to_str, get_prop_buf, PROP_VALUE_MAX};

pub const MAX_SUB_ID: usize = 2;
pub const DEFAULT_RIL_INSTANCE_ID: u32 = 0;

#[repr(C, align(8))]
struct RawPthreadMutex([u64; 8]);

extern "C" {
    fn pthread_mutex_lock(mutex: *mut c_void) -> c_int;
    fn pthread_mutex_unlock(mutex: *mut c_void) -> c_int;
    fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
}

const AT_FDCWD: c_int = -100;
const O_RDONLY: c_int = 0;
const O_CLOEXEC: c_int = 0o200_0000;

pub struct PthreadMutex<T> {
    raw: UnsafeCell<RawPthreadMutex>,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for PthreadMutex<T> {}
unsafe impl<T: Send> Send for PthreadMutex<T> {}

pub struct PthreadMutexGuard<'a, T> {
    mutex: &'a PthreadMutex<T>,
}

impl<T> PthreadMutex<T> {
    pub const fn new(value: T) -> Self {
        Self {
            raw: UnsafeCell::new(RawPthreadMutex([0u64; 8])),
            data: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> PthreadMutexGuard<'_, T> {
        unsafe {
            let _ = pthread_mutex_lock(self.raw.get().cast::<c_void>());
        }
        PthreadMutexGuard { mutex: self }
    }
}

impl<T> Deref for PthreadMutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for PthreadMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for PthreadMutexGuard<'_, T> {
    fn drop(&mut self) {
        unsafe {
            let _ = pthread_mutex_unlock(self.mutex.raw.get().cast::<c_void>());
        }
    }
}

#[derive(Clone, Copy)]
pub struct PlmnSlot {
    pub mcc: [u8; 8],
    pub mnc: [u8; 8],
    pub valid: bool,
}

impl PlmnSlot {
    pub const fn empty() -> Self {
        Self {
            mcc: [0u8; 8],
            mnc: [0u8; 8],
            valid: false,
        }
    }

    pub fn mcc_str(&self) -> &str {
        let len = self.mcc.iter().position(|&b| b == 0).unwrap_or(self.mcc.len());
        core::str::from_utf8(&self.mcc[..len]).unwrap_or("")
    }

    pub fn mnc_str(&self) -> &str {
        let len = self.mnc.iter().position(|&b| b == 0).unwrap_or(self.mnc.len());
        core::str::from_utf8(&self.mnc[..len]).unwrap_or("")
    }
}

pub static RIL_PROCESS_INSTANCE_ID: AtomicU32 = AtomicU32::new(DEFAULT_RIL_INSTANCE_ID);
pub static MODEM_HAL_CHIP_ID: AtomicU32 = AtomicU32::new(0);
pub static XIAOMI_MANUFACTURER_ID: AtomicU32 = AtomicU32::new(0);
pub static ROAMING_STATUS: [AtomicI32; MAX_SUB_ID] = [AtomicI32::new(0), AtomicI32::new(0)];
pub static CURRENT_PLMN: PthreadMutex<[PlmnSlot; MAX_SUB_ID]> =
    PthreadMutex::new([PlmnSlot::empty(), PlmnSlot::empty()]);
static SO_MASK_UPDATE_NEEDED: AtomicBool = AtomicBool::new(false);

struct PidNameBuf(UnsafeCell<[u8; 64]>);
unsafe impl Sync for PidNameBuf {}

static PID_NAME_BUF: PidNameBuf = PidNameBuf(UnsafeCell::new([0u8; 64]));
static PID_NAME_STATE: AtomicU8 = AtomicU8::new(0);

pub fn set_ril_process_instance_id(instance_id: u32) {
    RIL_PROCESS_INSTANCE_ID.store(instance_id, Ordering::Release);
}

pub fn get_ril_process_instance_id() -> u32 {
    RIL_PROCESS_INSTANCE_ID.load(Ordering::Acquire)
}

pub fn active_slot_index() -> usize {
    let id = get_ril_process_instance_id() as usize;
    if id < MAX_SUB_ID {
        id
    } else {
        0
    }
}

pub fn set_modem_hal_chip_id(chip_id: u32) {
    MODEM_HAL_CHIP_ID.store(chip_id, Ordering::Release);
}

pub fn set_xiaomi_manufacturer_id(id: u32) {
    XIAOMI_MANUFACTURER_ID.store(id, Ordering::Release);
}

pub fn set_roaming_status(sub_id: i32, status: i32) {
    if (0..MAX_SUB_ID as i32).contains(&sub_id) {
        ROAMING_STATUS[sub_id as usize].store(status, Ordering::Release);
    }
}

pub fn get_roaming_status(sub_id: i32) -> i32 {
    if (0..MAX_SUB_ID as i32).contains(&sub_id) {
        ROAMING_STATUS[sub_id as usize].load(Ordering::Acquire)
    } else {
        0
    }
}

pub fn set_current_mcc_mnc(sub_id: u32, mcc: &str, mnc: &str) {
    if !check_sub_id_rs(sub_id) {
        return;
    }
    let mut guard = CURRENT_PLMN.lock();
    let slot = &mut guard[sub_id as usize];
    slot.mcc = [0u8; 8];
    slot.mnc = [0u8; 8];

    let mcc_b = mcc.as_bytes();
    let mnc_b = mnc.as_bytes();
    let mcc_len = mcc_b.len().min(7);
    let mnc_len = mnc_b.len().min(7);
    slot.mcc[..mcc_len].copy_from_slice(&mcc_b[..mcc_len]);
    slot.mnc[..mnc_len].copy_from_slice(&mnc_b[..mnc_len]);
    slot.valid = mcc_len >= 3 && mnc_len >= 2;
}

pub fn check_sub_id_rs(sub_id: u32) -> bool {
    (sub_id as usize) < MAX_SUB_ID
}

pub fn get_current_pid_name_rs() -> *const c_char {
    loop {
        match PID_NAME_STATE.load(Ordering::Acquire) {
            2 => return PID_NAME_BUF.0.get().cast::<c_char>(),
            0 => {
                if PID_NAME_STATE
                    .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    let mut tmp = [0u8; 64];
                    let path = b"/proc/self/comm\0";
                    let mut filled = false;

                    unsafe {
                        let fd = openat(
                            AT_FDCWD,
                            path.as_ptr().cast::<c_char>(),
                            O_RDONLY | O_CLOEXEC,
                        );
                        if fd >= 0 {
                            let n = read(fd, tmp.as_mut_ptr().cast::<c_void>(), 63);
                            let _ = close(fd);
                            if n > 0 {
                                let mut len = (n as usize).min(63);
                                while len > 0
                                    && (tmp[len - 1] == b'\n'
                                        || tmp[len - 1] == b'\r'
                                        || tmp[len - 1] == 0)
                                {
                                    len -= 1;
                                }
                                tmp[len] = 0;
                                filled = len > 0;
                            }
                        }
                    }

                    if !filled {
                        let fallback = b"qcrild\0";
                        tmp[..fallback.len()].copy_from_slice(fallback);
                    }

                    unsafe {
                        *PID_NAME_BUF.0.get() = tmp;
                    }
                    PID_NAME_STATE.store(2, Ordering::Release);
                    return PID_NAME_BUF.0.get().cast::<c_char>();
                }
            }
            _ => core::hint::spin_loop(),
        }
    }
}

fn parse_u32_mask(bytes: &[u8]) -> u32 {
    let Ok(s) = core::str::from_utf8(bytes) else {
        return 0;
    };
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        s.parse::<u32>().unwrap_or(0)
    }
}

pub fn get_logcat_print_flag_rs(mask: u32) -> bool {
    if mask == 0 {
        return false;
    }
    let mut buf = [0u8; PROP_VALUE_MAX];
    let len = get_prop_buf("persist.vendor.radio.xiaomi_log_mask", &mut buf);
    if len == 0 {
        return false;
    }
    (parse_u32_mask(&buf[..len]) & mask) != 0
}

pub fn get_shell_print_flag_rs(mask: u32) -> bool {
    get_logcat_print_flag_rs(mask)
}

pub fn is_cmcc_mcc_mnc(mcc: &str, mnc: &str) -> bool {
    mcc == "460" && matches!(mnc, "00" | "02" | "04" | "07" | "08")
}

pub fn is_cmcc_network_rs(mcc: *const c_char, mnc: *const c_char) -> c_int {
    let Some(mcc_s) = cstr_to_str(mcc) else {
        return 0;
    };
    let Some(mnc_s) = cstr_to_str(mnc) else {
        return 0;
    };
    i32::from(is_cmcc_mcc_mnc(mcc_s, mnc_s))
}

fn read_plmn_from_prop(
    prop: &str,
    slot: usize,
    mcc_buf: &mut [u8; 8],
    mnc_buf: &mut [u8; 8],
) -> bool {
    let mut raw = [0u8; PROP_VALUE_MAX];
    let len = get_prop_buf(prop, &mut raw);
    if len == 0 {
        return false;
    }
    let Ok(text) = core::str::from_utf8(&raw[..len]) else {
        return false;
    };
    let Some(entry) = text.split(',').nth(slot) else {
        return false;
    };
    let plmn = entry.trim().as_bytes();
    if plmn.len() < 5 || plmn.len() > 6 || !plmn.iter().all(u8::is_ascii_digit) {
        return false;
    }

    *mcc_buf = [0u8; 8];
    *mnc_buf = [0u8; 8];
    mcc_buf[..3].copy_from_slice(&plmn[..3]);
    let mnc_len = plmn.len() - 3;
    mnc_buf[..mnc_len].copy_from_slice(&plmn[3..]);
    true
}

pub fn is_cmcc_card_rs() -> c_int {
    let slot = active_slot_index();
    let mut mcc_buf = [0u8; 8];
    let mut mnc_buf = [0u8; 8];
    if read_plmn_from_prop("gsm.sim.operator.numeric", slot, &mut mcc_buf, &mut mnc_buf) {
        let mcc = core::str::from_utf8(&mcc_buf[..3]).unwrap_or("");
        let mnc_len = mnc_buf.iter().position(|&b| b == 0).unwrap_or(0);
        let mnc = core::str::from_utf8(&mnc_buf[..mnc_len]).unwrap_or("");
        return i32::from(is_cmcc_mcc_mnc(mcc, mnc));
    }

    let guard = CURRENT_PLMN.lock();
    let cached = &guard[slot];
    i32::from(cached.valid && is_cmcc_mcc_mnc(cached.mcc_str(), cached.mnc_str()))
}

pub unsafe fn find_current_mcc_mnc_rs(mcc_out: *mut c_char, mnc_out: *mut c_char) -> c_int {
    if mcc_out.is_null() || mnc_out.is_null() {
        return -1;
    }

    let slot = active_slot_index();
    let mut mcc_buf = [0u8; 8];
    let mut mnc_buf = [0u8; 8];
    let mut found = false;

    {
        let guard = CURRENT_PLMN.lock();
        let cached = &guard[slot];
        if cached.valid {
            mcc_buf = cached.mcc;
            mnc_buf = cached.mnc;
            found = true;
        }
    }

    if !found {
        found = read_plmn_from_prop("gsm.operator.numeric", slot, &mut mcc_buf, &mut mnc_buf);
    }
    if !found {
        return -1;
    }

    let mcc_len = mcc_buf.iter().position(|&b| b == 0).unwrap_or(7);
    let mnc_len = mnc_buf.iter().position(|&b| b == 0).unwrap_or(7);
    ptr::copy_nonoverlapping(mcc_buf.as_ptr(), mcc_out.cast::<u8>(), mcc_len);
    *mcc_out.add(mcc_len) = 0;
    ptr::copy_nonoverlapping(mnc_buf.as_ptr(), mnc_out.cast::<u8>(), mnc_len);
    *mnc_out.add(mnc_len) = 0;
    0
}

pub fn is_international_roaming_rs(sub_id: i32) -> c_int {
    i32::from(get_roaming_status(sub_id) == 2)
}

pub fn update_so_mask_needed_rs() -> bool {
    SO_MASK_UPDATE_NEEDED.load(Ordering::Acquire)
}
