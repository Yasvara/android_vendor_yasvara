//! QMI CCI Transaction Management & POSIX Synchronization Primitives.
//!
//! Strict ascending lock hierarchy:
//! `L0 (GlobalTable) < L1 (ClientState) < L2 (TxnList) < L3 (SyncTxnCond) < L4 (OsSignal)`
//! NEVER hold any lock while invoking user callbacks.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicU16, AtomicU8, AtomicUsize, Ordering};

use crate::abi::{
    QmiCciOsSignal, QmiClientErrorType, QmiClientRecvMsgAsyncCb, QmiClientRecvRawMsgAsyncCb,
    QmiTxnHandle, QMI_INTERNAL_ERR, QMI_INVALID_TXN, QMI_TIMEOUT_ERR,
};
use crate::os_signal::{self, Timespec};

const CLOCK_MONOTONIC: i32 = 1;
const ETIMEDOUT: i32 = 110;
const NSEC_PER_SEC: i64 = 1_000_000_000;
const NSEC_PER_MSEC: i64 = 1_000_000;

#[repr(C, align(8))]
struct RawPthreadMutex([u8; 64]);

#[repr(C, align(8))]
struct RawPthreadCond([u8; 64]);

#[repr(C, align(8))]
struct RawPthreadCondAttr([u8; 16]);

extern "C" {
    fn pthread_mutex_init(mutex: *mut c_void, attr: *const c_void) -> i32;
    fn pthread_mutex_destroy(mutex: *mut c_void) -> i32;
    fn pthread_mutex_lock(mutex: *mut c_void) -> i32;
    fn pthread_mutex_unlock(mutex: *mut c_void) -> i32;

    fn pthread_condattr_init(attr: *mut c_void) -> i32;
    fn pthread_condattr_setclock(attr: *mut c_void, clock_id: i32) -> i32;
    fn pthread_condattr_destroy(attr: *mut c_void) -> i32;

    fn pthread_cond_init(cond: *mut c_void, attr: *const c_void) -> i32;
    fn pthread_cond_destroy(cond: *mut c_void) -> i32;
    fn pthread_cond_wait(cond: *mut c_void, mutex: *mut c_void) -> i32;
    fn pthread_cond_timedwait(
        cond: *mut c_void,
        mutex: *mut c_void,
        abstime: *const Timespec,
    ) -> i32;
    fn pthread_cond_broadcast(cond: *mut c_void) -> i32;

    fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
}

pub fn monotonic_now() -> Timespec {
    let mut ts = Timespec::default();
    unsafe {
        let _ = clock_gettime(CLOCK_MONOTONIC, &mut ts);
    }
    ts
}

pub fn monotonic_deadline_ms(timeout_ms: u32) -> Timespec {
    let now = monotonic_now();
    let add_sec = (timeout_ms as i64) / 1000;
    let add_nsec = ((timeout_ms as i64) % 1000) * NSEC_PER_MSEC;
    let mut tv_sec = now.tv_sec.saturating_add(add_sec);
    let mut tv_nsec = now.tv_nsec + add_nsec;
    if tv_nsec >= NSEC_PER_SEC {
        tv_sec = tv_sec.saturating_add(1);
        tv_nsec -= NSEC_PER_SEC;
    }
    Timespec { tv_sec, tv_nsec }
}

pub fn remaining_ms_until(deadline: Timespec) -> u32 {
    let now = monotonic_now();
    let diff_sec = deadline.tv_sec - now.tv_sec;
    let diff_nsec = deadline.tv_nsec - now.tv_nsec;
    let total_nsec = diff_sec
        .saturating_mul(NSEC_PER_SEC)
        .saturating_add(diff_nsec);
    if total_nsec <= 0 {
        0
    } else {
        let ms = (total_nsec + NSEC_PER_MSEC - 1) / NSEC_PER_MSEC;
        if ms > u32::MAX as i64 {
            u32::MAX
        } else {
            ms as u32
        }
    }
}

pub struct PthreadMutex<T> {
    raw: Box<UnsafeCell<RawPthreadMutex>>,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Send for PthreadMutex<T> {}
unsafe impl<T: Send> Sync for PthreadMutex<T> {}

impl<T> PthreadMutex<T> {
    pub fn new(value: T) -> Self {
        let raw = Box::new(UnsafeCell::new(RawPthreadMutex([0u8; 64])));
        unsafe {
            let _ = pthread_mutex_init(raw.get().cast::<c_void>(), ptr::null());
        }
        Self {
            raw,
            data: UnsafeCell::new(value),
        }
    }

    #[inline]
    pub fn lock(&self) -> PthreadMutexGuard<'_, T> {
        unsafe {
            let _ = pthread_mutex_lock(self.raw.get().cast::<c_void>());
        }
        PthreadMutexGuard { lock: self }
    }

    #[inline]
    fn raw_ptr(&self) -> *mut c_void {
        self.raw.get().cast::<c_void>()
    }
}

impl<T> Drop for PthreadMutex<T> {
    fn drop(&mut self) {
        unsafe {
            let _ = pthread_mutex_destroy(self.raw.get().cast::<c_void>());
        }
    }
}

pub struct PthreadMutexGuard<'a, T> {
    lock: &'a PthreadMutex<T>,
}

impl<T> Deref for PthreadMutexGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for PthreadMutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for PthreadMutexGuard<'_, T> {
    fn drop(&mut self) {
        unsafe {
            let _ = pthread_mutex_unlock(self.lock.raw.get().cast::<c_void>());
        }
    }
}

pub struct PthreadCond {
    raw: Box<UnsafeCell<RawPthreadCond>>,
}

unsafe impl Send for PthreadCond {}
unsafe impl Sync for PthreadCond {}

impl PthreadCond {
    pub fn new() -> Self {
        let raw = Box::new(UnsafeCell::new(RawPthreadCond([0u8; 64])));
        unsafe {
            let mut attr = RawPthreadCondAttr([0u8; 16]);
            let attr_ptr = (&mut attr as *mut RawPthreadCondAttr).cast::<c_void>();
            let _ = pthread_condattr_init(attr_ptr);
            let _ = pthread_condattr_setclock(attr_ptr, CLOCK_MONOTONIC);
            let _ = pthread_cond_init(raw.get().cast::<c_void>(), attr_ptr as *const c_void);
            let _ = pthread_condattr_destroy(attr_ptr);
        }
        Self { raw }
    }

    #[inline]
    pub fn wait<T>(&self, guard: &mut PthreadMutexGuard<'_, T>) {
        unsafe {
            let _ = pthread_cond_wait(self.raw.get().cast::<c_void>(), guard.lock.raw_ptr());
        }
    }

    #[inline]
    pub fn wait_until<T>(&self, guard: &mut PthreadMutexGuard<'_, T>, deadline: &Timespec) -> bool {
        let rc = unsafe {
            pthread_cond_timedwait(
                self.raw.get().cast::<c_void>(),
                guard.lock.raw_ptr(),
                deadline,
            )
        };
        rc == ETIMEDOUT
    }

    #[inline]
    pub fn broadcast(&self) {
        unsafe {
            let _ = pthread_cond_broadcast(self.raw.get().cast::<c_void>());
        }
    }
}

impl Default for PthreadCond {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PthreadCond {
    fn drop(&mut self) {
        unsafe {
            let _ = pthread_cond_destroy(self.raw.get().cast::<c_void>());
        }
    }
}

/// Lock-free 16-bit QMI transaction ID allocator wrapping `1..=65535` (never returns `0`).
pub struct TxnIdAlloc {
    next: AtomicU16,
}

impl TxnIdAlloc {
    pub const fn new() -> Self {
        Self {
            next: AtomicU16::new(1),
        }
    }

    pub const fn with_start(start: u16) -> Self {
        Self {
            next: AtomicU16::new(if start == 0 { 1 } else { start }),
        }
    }

    #[inline]
    pub fn alloc(&self) -> u16 {
        loop {
            let cur = self.next.load(Ordering::Relaxed);
            let id = if cur == 0 { 1 } else { cur };
            let next = if id == u16::MAX { 1 } else { id + 1 };
            if self
                .next
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return id;
            }
        }
    }
}

impl Default for TxnIdAlloc {
    fn default() -> Self {
        Self::new()
    }
}

pub const SYNC_STATE_PENDING: u8 = 0;
pub const SYNC_STATE_CLAIMED_BY_RX: u8 = 1;
pub const SYNC_STATE_COMPLETED: u8 = 2;
pub const SYNC_STATE_TIMED_OUT: u8 = 3;
pub const SYNC_STATE_ABORTED: u8 = 4;

struct SyncTxnResult {
    err: QmiClientErrorType,
    actual_resp_len: u32,
}

/// Race-free synchronous QMI transaction (`L3` condvar + optional `L4` OS signal).
pub struct SyncTxn {
    txn_id: u16,
    msg_id: u32,
    resp_buf: *mut c_void,
    resp_buf_len: u32,
    is_raw: bool,
    os_signal: *mut QmiCciOsSignal,
    state: AtomicU8,
    result: PthreadMutex<SyncTxnResult>,
    cond: PthreadCond,
}

unsafe impl Send for SyncTxn {}
unsafe impl Sync for SyncTxn {}

impl SyncTxn {
    pub unsafe fn new(
        txn_id: u16,
        msg_id: u32,
        resp_buf: *mut c_void,
        resp_buf_len: u32,
        is_raw: bool,
        os_signal: *mut QmiCciOsSignal,
    ) -> Arc<Self> {
        Arc::new(Self {
            txn_id,
            msg_id,
            resp_buf,
            resp_buf_len,
            is_raw,
            os_signal,
            state: AtomicU8::new(SYNC_STATE_PENDING),
            result: PthreadMutex::new(SyncTxnResult {
                err: QMI_INTERNAL_ERR,
                actual_resp_len: 0,
            }),
            cond: PthreadCond::new(),
        })
    }

    #[inline]
    pub fn txn_id(&self) -> u16 {
        self.txn_id
    }

    #[inline]
    pub fn msg_id(&self) -> u32 {
        self.msg_id
    }

    #[inline]
    pub fn resp_buf(&self) -> *mut c_void {
        self.resp_buf
    }

    #[inline]
    pub fn resp_buf_len(&self) -> u32 {
        self.resp_buf_len
    }

    #[inline]
    pub fn is_raw(&self) -> bool {
        self.is_raw
    }

    #[inline]
    pub fn state(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    #[inline]
    pub fn try_claim_rx(&self) -> bool {
        self.state
            .compare_exchange(
                SYNC_STATE_PENDING,
                SYNC_STATE_CLAIMED_BY_RX,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    #[inline]
    pub fn try_mark_timed_out(&self) -> bool {
        self.state
            .compare_exchange(
                SYNC_STATE_PENDING,
                SYNC_STATE_TIMED_OUT,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub fn complete_rx(&self, err: QmiClientErrorType, actual_resp_len: u32) {
        let mut res = self.result.lock();
        res.err = err;
        res.actual_resp_len = actual_resp_len;
        self.state.store(SYNC_STATE_COMPLETED, Ordering::Release);
        if !self.os_signal.is_null() {
            unsafe {
                os_signal::signal_set(self.os_signal);
            }
        }
        self.cond.broadcast();
    }

    pub fn abort(&self, err: QmiClientErrorType) -> bool {
        if self
            .state
            .compare_exchange(
                SYNC_STATE_PENDING,
                SYNC_STATE_ABORTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        let mut res = self.result.lock();
        res.err = err;
        res.actual_resp_len = 0;
        if !self.os_signal.is_null() {
            unsafe {
                os_signal::signal_set(self.os_signal);
            }
        }
        self.cond.broadcast();
        true
    }

    pub fn wait_and_finalize(&self, timeout_ms: u32) -> (QmiClientErrorType, u32) {
        if !self.os_signal.is_null() {
            let deadline = if timeout_ms > 0 {
                Some(monotonic_deadline_ms(timeout_ms))
            } else {
                None
            };
            while self.state.load(Ordering::Acquire) == SYNC_STATE_PENDING {
                let wait_ms = match deadline {
                    Some(dl) => {
                        let rem = remaining_ms_until(dl);
                        if rem == 0 {
                            break;
                        }
                        rem
                    }
                    None => 0,
                };
                unsafe {
                    let _ = os_signal::signal_wait(self.os_signal, wait_ms);
                    if (*self.os_signal).timed_out != 0 {
                        break;
                    }
                }
            }
        } else {
            let mut res = self.result.lock();
            if timeout_ms == 0 {
                while self.state.load(Ordering::Acquire) == SYNC_STATE_PENDING {
                    self.cond.wait(&mut res);
                }
            } else {
                let deadline = monotonic_deadline_ms(timeout_ms);
                while self.state.load(Ordering::Acquire) == SYNC_STATE_PENDING {
                    if self.cond.wait_until(&mut res, &deadline) {
                        break;
                    }
                }
            }
        }

        match self.state.compare_exchange(
            SYNC_STATE_PENDING,
            SYNC_STATE_TIMED_OUT,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => (QMI_TIMEOUT_ERR, 0),
            Err(SYNC_STATE_CLAIMED_BY_RX) => {
                let mut res = self.result.lock();
                while self.state.load(Ordering::Acquire) == SYNC_STATE_CLAIMED_BY_RX {
                    self.cond.wait(&mut res);
                }
                (res.err, res.actual_resp_len)
            }
            Err(_) => {
                let res = self.result.lock();
                (res.err, res.actual_resp_len)
            }
        }
    }
}

static NEXT_ASYNC_HANDLE: AtomicUsize = AtomicUsize::new(1);

#[inline]
fn alloc_async_handle() -> QmiTxnHandle {
    loop {
        let cur = NEXT_ASYNC_HANDLE.fetch_add(1, Ordering::Relaxed);
        if cur != 0 {
            return cur as QmiTxnHandle;
        }
    }
}

pub enum AsyncRespCb {
    Decoded(QmiClientRecvMsgAsyncCb),
    Raw(QmiClientRecvRawMsgAsyncCb),
}

pub struct AsyncTxn {
    pub txn_id: u16,
    pub msg_id: u32,
    pub resp_buf: *mut c_void,
    pub resp_buf_len: u32,
    pub resp_cb: AsyncRespCb,
    pub resp_cb_data: *mut c_void,
    pub txn_handle: QmiTxnHandle,
}

unsafe impl Send for AsyncTxn {}
unsafe impl Sync for AsyncTxn {}

impl AsyncTxn {
    pub fn new(
        txn_id: u16,
        msg_id: u32,
        resp_buf: *mut c_void,
        resp_buf_len: u32,
        resp_cb: AsyncRespCb,
        resp_cb_data: *mut c_void,
    ) -> Self {
        Self {
            txn_id,
            msg_id,
            resp_buf,
            resp_buf_len,
            resp_cb,
            resp_cb_data,
            txn_handle: alloc_async_handle(),
        }
    }
}

pub enum MatchedTxn {
    Sync(Arc<SyncTxn>),
    Async(AsyncTxn),
}

pub struct DrainedTxns {
    pub sync_txns: VecDeque<Arc<SyncTxn>>,
    pub async_txns: VecDeque<AsyncTxn>,
}

pub struct TxnList {
    sync_txns: VecDeque<Arc<SyncTxn>>,
    async_txns: VecDeque<AsyncTxn>,
}

impl TxnList {
    pub const fn new() -> Self {
        Self {
            sync_txns: VecDeque::new(),
            async_txns: VecDeque::new(),
        }
    }

    pub fn insert_sync(&mut self, txn: Arc<SyncTxn>) {
        self.sync_txns.push_back(txn);
    }

    pub fn remove_sync_by_id(&mut self, txn_id: u16) -> Option<Arc<SyncTxn>> {
        let pos = self.sync_txns.iter().position(|t| t.txn_id() == txn_id)?;
        self.sync_txns.remove(pos)
    }

    pub fn insert_async(&mut self, txn: AsyncTxn) -> QmiTxnHandle {
        let handle = txn.txn_handle;
        self.async_txns.push_back(txn);
        handle
    }

    pub fn take_by_txn_id(&mut self, txn_id: u16) -> Option<MatchedTxn> {
        if let Some(pos) = self.sync_txns.iter().position(|t| t.txn_id() == txn_id) {
            return self.sync_txns.remove(pos).map(MatchedTxn::Sync);
        }
        if let Some(pos) = self.async_txns.iter().position(|t| t.txn_id == txn_id) {
            return self.async_txns.remove(pos).map(MatchedTxn::Async);
        }
        None
    }

    pub fn delete_async_txn(&mut self, txn_handle: QmiTxnHandle) -> Result<AsyncTxn, i32> {
        if txn_handle.is_null() {
            return Err(QMI_INVALID_TXN);
        }
        let pos = self
            .async_txns
            .iter()
            .position(|t| t.txn_handle == txn_handle)
            .ok_or(QMI_INVALID_TXN)?;
        Ok(self.async_txns.remove(pos).unwrap())
    }

    pub fn get_async_txn_id(&self, txn_handle: QmiTxnHandle) -> Result<u32, i32> {
        if txn_handle.is_null() {
            return Err(QMI_INVALID_TXN);
        }
        self.async_txns
            .iter()
            .find(|t| t.txn_handle == txn_handle)
            .map(|t| t.txn_id as u32)
            .ok_or(QMI_INVALID_TXN)
    }

    pub fn drain_all(&mut self) -> DrainedTxns {
        DrainedTxns {
            sync_txns: core::mem::take(&mut self.sync_txns),
            async_txns: core::mem::take(&mut self.async_txns),
        }
    }
}

impl Default for TxnList {
    fn default() -> Self {
        Self::new()
    }
}
