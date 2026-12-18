//! Ghidra-verified POSIX `qmi_cci_os_signal_*` implementation (112-byte Bionic/Linux layout).

use core::ffi::c_void;
use core::ptr;

use crate::abi::{
    QmiCciOsSignal, QMI_CLIENT_INVALID_SIG, QMI_INTERNAL_ERR, QMI_NO_ERR, QMI_TIMEOUT_ERR,
};

pub const CLOCK_MONOTONIC: i32 = 1;
pub const ETIMEDOUT: i32 = 110;

const NSEC_PER_SEC: i64 = 1_000_000_000;
const NSEC_PER_MSEC: i64 = 1_000_000;
const NSEC_PER_USEC: i64 = 1_000;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Timeval {
    tv_sec: i64,
    tv_usec: i64,
}

#[repr(C, align(8))]
struct PthreadCondAttr {
    _storage: [u8; 16],
}

extern "C" {
    fn pthread_mutex_init(mutex: *mut c_void, attr: *const c_void) -> i32;
    fn pthread_mutex_destroy(mutex: *mut c_void) -> i32;
    fn pthread_mutex_lock(mutex: *mut c_void) -> i32;
    fn pthread_mutex_unlock(mutex: *mut c_void) -> i32;

    fn pthread_condattr_init(attr: *mut c_void) -> i32;
    fn pthread_condattr_destroy(attr: *mut c_void) -> i32;
    fn pthread_condattr_setclock(attr: *mut c_void, clock_id: i32) -> i32;

    fn pthread_cond_init(cond: *mut c_void, attr: *const c_void) -> i32;
    fn pthread_cond_destroy(cond: *mut c_void) -> i32;
    fn pthread_cond_wait(cond: *mut c_void, mutex: *mut c_void) -> i32;
    fn pthread_cond_timedwait(
        cond: *mut c_void,
        mutex: *mut c_void,
        abstime: *const Timespec,
    ) -> i32;
    fn pthread_cond_signal(cond: *mut c_void) -> i32;

    fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    fn gettimeofday(tv: *mut Timeval, tz: *mut c_void) -> i32;
}

#[inline]
unsafe fn cond_ptr(sig: *mut QmiCciOsSignal) -> *mut c_void {
    ptr::addr_of_mut!((*sig).cond_storage).cast::<c_void>()
}

#[inline]
unsafe fn mutex_ptr(sig: *mut QmiCciOsSignal) -> *mut c_void {
    ptr::addr_of_mut!((*sig).mutex_storage).cast::<c_void>()
}

#[inline]
unsafe fn compute_deadline(clock: i32, timeout_ms: u32) -> Result<Timespec, i32> {
    let add_sec = (timeout_ms / 1000) as i64;
    let add_nsec = ((timeout_ms % 1000) as i64) * NSEC_PER_MSEC;

    if clock == CLOCK_MONOTONIC {
        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if clock_gettime(CLOCK_MONOTONIC, &mut ts) != 0 {
            return Err(QMI_INTERNAL_ERR);
        }
        ts.tv_sec = ts.tv_sec.saturating_add(add_sec);
        ts.tv_nsec += add_nsec;
        if ts.tv_nsec >= NSEC_PER_SEC {
            ts.tv_sec = ts.tv_sec.saturating_add(1);
            ts.tv_nsec -= NSEC_PER_SEC;
        }
        Ok(ts)
    } else {
        let mut tv = Timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        if gettimeofday(&mut tv, ptr::null_mut()) != 0 {
            return Err(QMI_INTERNAL_ERR);
        }
        let mut sec = tv.tv_sec.saturating_add(add_sec);
        let mut nsec = tv.tv_usec.saturating_mul(NSEC_PER_USEC) + add_nsec;
        if nsec >= NSEC_PER_SEC {
            sec = sec.saturating_add(nsec / NSEC_PER_SEC);
            nsec %= NSEC_PER_SEC;
        }
        Ok(Timespec {
            tv_sec: sec,
            tv_nsec: nsec,
        })
    }
}

pub unsafe fn signal_init(sig: *mut QmiCciOsSignal) -> i32 {
    if sig.is_null() {
        return QMI_CLIENT_INVALID_SIG;
    }

    *sig = QmiCciOsSignal::zeroed();

    if pthread_mutex_init(mutex_ptr(sig), ptr::null()) != 0 {
        return QMI_INTERNAL_ERR;
    }

    let mut attr = PthreadCondAttr { _storage: [0u8; 16] };
    let attr_ptr = (&mut attr as *mut PthreadCondAttr).cast::<c_void>();
    let cond_rc = if pthread_condattr_init(attr_ptr) == 0 {
        if pthread_condattr_setclock(attr_ptr, CLOCK_MONOTONIC) == 0 {
            (*sig).clock = CLOCK_MONOTONIC;
        }
        let rc = pthread_cond_init(cond_ptr(sig), attr_ptr as *const c_void);
        let _ = pthread_condattr_destroy(attr_ptr);
        rc
    } else {
        pthread_cond_init(cond_ptr(sig), ptr::null())
    };

    if cond_rc != 0 {
        let _ = pthread_mutex_destroy(mutex_ptr(sig));
        (*sig).clock = 0;
        return QMI_INTERNAL_ERR;
    }

    QMI_NO_ERR
}

pub unsafe fn signal_deinit(sig: *mut QmiCciOsSignal) {
    if sig.is_null() {
        return;
    }
    let _ = pthread_cond_destroy(cond_ptr(sig));
    let _ = pthread_mutex_destroy(mutex_ptr(sig));
    (*sig).sig_set = 0;
    (*sig).timed_out = 0;
    (*sig).clock = 0;
}

pub unsafe fn signal_set(sig: *mut QmiCciOsSignal) {
    if sig.is_null() {
        return;
    }
    if pthread_mutex_lock(mutex_ptr(sig)) != 0 {
        return;
    }
    (*sig).sig_set = 1;
    let _ = pthread_cond_signal(cond_ptr(sig));
    let _ = pthread_mutex_unlock(mutex_ptr(sig));
}

pub unsafe fn signal_clear(sig: *mut QmiCciOsSignal) {
    if sig.is_null() {
        return;
    }
    if pthread_mutex_lock(mutex_ptr(sig)) != 0 {
        return;
    }
    (*sig).sig_set = 0;
    (*sig).timed_out = 0;
    let _ = pthread_mutex_unlock(mutex_ptr(sig));
}

/// Ghidra-verified `qmi_cci_os_signal_wait.cfi`.
pub unsafe fn signal_wait(sig: *mut QmiCciOsSignal, timeout_ms: u32) -> i32 {
    if sig.is_null() {
        return QMI_CLIENT_INVALID_SIG;
    }

    if pthread_mutex_lock(mutex_ptr(sig)) != 0 {
        return QMI_INTERNAL_ERR;
    }

    (*sig).timed_out = 0;

    let result = if timeout_ms == 0 {
        while (*sig).sig_set == 0 {
            let rc = pthread_cond_wait(cond_ptr(sig), mutex_ptr(sig));
            if rc != 0 {
                break;
            }
        }
        if (*sig).sig_set != 0 {
            QMI_NO_ERR
        } else {
            QMI_INTERNAL_ERR
        }
    } else {
        match compute_deadline((*sig).clock, timeout_ms) {
            Ok(ts) => {
                let mut rc = 0;
                while (*sig).sig_set == 0 && rc != ETIMEDOUT {
                    rc = pthread_cond_timedwait(cond_ptr(sig), mutex_ptr(sig), &ts);
                    if rc != 0 && rc != ETIMEDOUT {
                        break;
                    }
                }
                if (*sig).sig_set != 0 {
                    QMI_NO_ERR
                } else if rc == ETIMEDOUT {
                    (*sig).timed_out = 1;
                    QMI_TIMEOUT_ERR
                } else {
                    QMI_INTERNAL_ERR
                }
            }
            Err(err) => err,
        }
    };

    let _ = pthread_mutex_unlock(mutex_ptr(sig));
    result
}
