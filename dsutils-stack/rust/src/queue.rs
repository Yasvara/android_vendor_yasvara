// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Subsystem F: Circular Doubly-Linked Queue (`q_*`, 17 exports).
//!
//! ABI-exact `q_type` layout (`mutex` at `+0x14`, 4-byte aligned on Bionic LP64)
//! and fixes stock `libdsutils.so`'s `q_linear_delete` / `q_linear_delete_new`
//! double-lock self-deadlock AND missing `prev_ptr` backlink repair.

use core::ffi::{c_int, c_void};
use core::ptr;

use crate::abi::{QActionFunc, QCompareFunc, QLinkType, QType};
use crate::sys;

#[inline]
unsafe fn mutex_ptr(q: *mut QType) -> *mut c_void {
    ptr::addr_of_mut!((*q).mutex).cast::<c_void>()
}

#[inline]
unsafe fn sentinel(q: *mut QType) -> *mut QLinkType {
    ptr::addr_of_mut!((*q).link)
}

#[no_mangle]
pub unsafe extern "C" fn q_init(q: *mut QType) -> *mut QType {
    if q.is_null() {
        return ptr::null_mut();
    }
    let head = sentinel(q);
    (*q).link.next_ptr = head;
    (*q).link.prev_ptr = head;
    (*q).cnt = 0;
    let _ = sys::pthread_mutex_init(mutex_ptr(q), ptr::null());
    q
}

#[no_mangle]
pub unsafe extern "C" fn q_destroy(q: *mut QType) -> c_int {
    if q.is_null() {
        return -1;
    }
    let _ = sys::pthread_mutex_lock(mutex_ptr(q));
    (*q).link.next_ptr = ptr::null_mut();
    (*q).link.prev_ptr = ptr::null_mut();
    (*q).cnt = 0;
    let _ = sys::pthread_mutex_unlock(mutex_ptr(q));
    sys::pthread_mutex_destroy(mutex_ptr(q))
}

#[no_mangle]
pub unsafe extern "C" fn q_link(_item: *mut c_void, link: *mut QLinkType) -> *mut QLinkType {
    if !link.is_null() {
        (*link).next_ptr = ptr::null_mut();
        (*link).prev_ptr = ptr::null_mut();
    }
    link
}

#[no_mangle]
pub unsafe extern "C" fn q_put(q: *mut QType, link: *mut QLinkType) -> c_int {
    if q.is_null() || link.is_null() {
        return -1;
    }
    let _ = sys::pthread_mutex_lock(mutex_ptr(q));
    let head = sentinel(q);
    let tail = (*q).link.prev_ptr;
    (*link).next_ptr = head;
    (*link).prev_ptr = tail;
    (*tail).next_ptr = link;
    (*q).link.prev_ptr = link;
    (*q).cnt += 1;
    sys::pthread_mutex_unlock(mutex_ptr(q))
}

#[no_mangle]
pub unsafe extern "C" fn q_m_put(dest: *mut QType, src: *mut QType) -> c_int {
    if dest.is_null() || src.is_null() || dest == src {
        return -1;
    }
    let _ = sys::pthread_mutex_lock(mutex_ptr(dest));
    let _ = sys::pthread_mutex_lock(mutex_ptr(src));
    if (*src).cnt > 0 {
        let dest_head = sentinel(dest);
        let dest_tail = (*dest).link.prev_ptr;
        let src_first = (*src).link.next_ptr;
        let src_last = (*src).link.prev_ptr;

        (*dest_tail).next_ptr = src_first;
        (*src_first).prev_ptr = dest_tail;
        (*src_last).next_ptr = dest_head;
        (*dest).link.prev_ptr = src_last;
        (*dest).cnt += (*src).cnt;

        let src_head = sentinel(src);
        (*src).link.next_ptr = src_head;
        (*src).link.prev_ptr = src_head;
        (*src).cnt = 0;
    }
    let _ = sys::pthread_mutex_unlock(mutex_ptr(src));
    sys::pthread_mutex_unlock(mutex_ptr(dest))
}

#[no_mangle]
pub unsafe extern "C" fn q_cnt(q: *mut QType) -> c_int {
    if q.is_null() {
        return 0;
    }
    (*q).cnt
}

#[no_mangle]
pub unsafe extern "C" fn q_get(q: *mut QType) -> *mut c_void {
    if q.is_null() {
        return ptr::null_mut();
    }
    let _ = sys::pthread_mutex_lock(mutex_ptr(q));
    let ret = if (*q).cnt < 1 {
        ptr::null_mut()
    } else {
        let head = sentinel(q);
        let node = (*q).link.next_ptr;
        let next = (*node).next_ptr;
        (*q).link.next_ptr = next;
        (*next).prev_ptr = head;
        (*q).cnt -= 1;
        (*node).next_ptr = ptr::null_mut();
        node.cast::<c_void>()
    };
    let _ = sys::pthread_mutex_unlock(mutex_ptr(q));
    ret
}

#[no_mangle]
pub unsafe extern "C" fn q_last_get(q: *mut QType) -> *mut c_void {
    if q.is_null() {
        return ptr::null_mut();
    }
    let _ = sys::pthread_mutex_lock(mutex_ptr(q));
    let ret = if (*q).cnt < 1 {
        ptr::null_mut()
    } else {
        let head = sentinel(q);
        let node = (*q).link.prev_ptr;
        let prev = (*node).prev_ptr;
        (*q).link.prev_ptr = prev;
        (*prev).next_ptr = head;
        (*q).cnt -= 1;
        (*node).next_ptr = ptr::null_mut();
        node.cast::<c_void>()
    };
    let _ = sys::pthread_mutex_unlock(mutex_ptr(q));
    ret
}

#[no_mangle]
pub unsafe extern "C" fn q_check(q: *mut QType) -> *mut c_void {
    if q.is_null() {
        return ptr::null_mut();
    }
    let _ = sys::pthread_mutex_lock(mutex_ptr(q));
    let ret = if (*q).cnt > 0 {
        (*q).link.next_ptr.cast::<c_void>()
    } else {
        ptr::null_mut()
    };
    let _ = sys::pthread_mutex_unlock(mutex_ptr(q));
    ret
}

#[no_mangle]
pub unsafe extern "C" fn q_last_check(q: *mut QType) -> *mut c_void {
    if q.is_null() {
        return ptr::null_mut();
    }
    let _ = sys::pthread_mutex_lock(mutex_ptr(q));
    let ret = if (*q).cnt > 0 {
        (*q).link.prev_ptr.cast::<c_void>()
    } else {
        ptr::null_mut()
    };
    let _ = sys::pthread_mutex_unlock(mutex_ptr(q));
    ret
}

#[no_mangle]
pub unsafe extern "C" fn q_next(q: *mut QType, link: *mut QLinkType) -> *mut c_void {
    if q.is_null() || link.is_null() {
        return ptr::null_mut();
    }
    let _ = sys::pthread_mutex_lock(mutex_ptr(q));
    let next = (*link).next_ptr;
    let ret = if next == sentinel(q) {
        ptr::null_mut()
    } else {
        next.cast::<c_void>()
    };
    let _ = sys::pthread_mutex_unlock(mutex_ptr(q));
    ret
}

#[no_mangle]
pub unsafe extern "C" fn q_insert(
    q: *mut QType,
    push_link: *mut QLinkType,
    before_link: *mut QLinkType,
) -> c_int {
    if q.is_null() || push_link.is_null() || before_link.is_null() {
        return -1;
    }
    let _ = sys::pthread_mutex_lock(mutex_ptr(q));
    let prev = (*before_link).prev_ptr;
    (*push_link).next_ptr = before_link;
    (*push_link).prev_ptr = prev;
    (*prev).next_ptr = push_link;
    (*before_link).prev_ptr = push_link;
    (*q).cnt += 1;
    sys::pthread_mutex_unlock(mutex_ptr(q))
}

#[no_mangle]
pub unsafe extern "C" fn q_delete(q: *mut QType, link: *mut QLinkType) -> c_int {
    if q.is_null() || link.is_null() {
        return -1;
    }
    let _ = sys::pthread_mutex_lock(mutex_ptr(q));
    let prev = (*link).prev_ptr;
    let next = (*link).next_ptr;
    if !prev.is_null() {
        (*prev).next_ptr = next;
    }
    if !next.is_null() {
        (*next).prev_ptr = prev;
    }
    (*link).next_ptr = ptr::null_mut();
    (*q).cnt -= 1;
    sys::pthread_mutex_unlock(mutex_ptr(q))
}

#[no_mangle]
pub unsafe extern "C" fn q_delete_ext(q: *mut QType, link: *mut QLinkType) -> c_int {
    if q.is_null() || link.is_null() {
        return 0;
    }
    let _ = q_delete(q, link);
    1
}

#[no_mangle]
pub unsafe extern "C" fn q_linear_search(
    q: *mut QType,
    cmp: QCompareFunc,
    val: *mut c_void,
) -> *mut c_void {
    let Some(cmp_fn) = cmp else {
        return ptr::null_mut();
    };
    if q.is_null() {
        return ptr::null_mut();
    }
    let head = sentinel(q);
    let _ = sys::pthread_mutex_lock(mutex_ptr(q));
    let mut cur = (*q).link.next_ptr;
    let cnt = (*q).cnt;
    let _ = sys::pthread_mutex_unlock(mutex_ptr(q));

    if cnt <= 0 || cur.is_null() || cur == head {
        return ptr::null_mut();
    }

    loop {
        if cmp_fn(cur.cast::<c_void>(), val) != 0 {
            return cur.cast::<c_void>();
        }
        let _ = sys::pthread_mutex_lock(mutex_ptr(q));
        cur = (*cur).next_ptr;
        let _ = sys::pthread_mutex_unlock(mutex_ptr(q));
        if cur.is_null() || cur == head {
            return ptr::null_mut();
        }
    }
}

/// Searches for the first node matching `cmp(node, cmp_val) != 0`, unlinks it under a
/// single lock (fixing stock's double-lock self-deadlock and broken `prev_ptr` unlink),
/// invokes optional `action_fn(node, action_param)` after unlocking, and returns `node`.
#[no_mangle]
pub unsafe extern "C" fn q_linear_delete_new(
    q: *mut QType,
    cmp: QCompareFunc,
    cmp_val: *mut c_void,
    action_fn: QActionFunc,
    action_param: *mut c_void,
) -> *mut c_void {
    let Some(cmp_fn) = cmp else {
        return ptr::null_mut();
    };
    if q.is_null() {
        return ptr::null_mut();
    }

    let head = sentinel(q);
    let _ = sys::pthread_mutex_lock(mutex_ptr(q));
    let mut found: *mut QLinkType = ptr::null_mut();

    if (*q).cnt > 0 {
        let mut cur = (*q).link.next_ptr;
        while !cur.is_null() && cur != head {
            let next = (*cur).next_ptr;
            if cmp_fn(cur.cast::<c_void>(), cmp_val) != 0 {
                let prev = (*cur).prev_ptr;
                if !prev.is_null() {
                    (*prev).next_ptr = next;
                }
                if !next.is_null() {
                    (*next).prev_ptr = prev;
                }
                (*cur).next_ptr = ptr::null_mut();
                (*q).cnt -= 1;
                found = cur;
                break;
            }
            cur = next;
        }
    }

    let _ = sys::pthread_mutex_unlock(mutex_ptr(q));

    if !found.is_null() {
        if let Some(act) = action_fn {
            act(found.cast::<c_void>(), action_param);
        }
    }
    found.cast::<c_void>()
}

/// Legacy `q_linear_delete(q, cmp, action_param, action_fn)`: calls `cmp(node, NULL)` and
/// `action_fn(node, action_param)` without self-deadlocking.
#[no_mangle]
pub unsafe extern "C" fn q_linear_delete(
    q: *mut QType,
    cmp: QCompareFunc,
    action_param: *mut c_void,
    action_fn: QActionFunc,
) -> *mut c_void {
    q_linear_delete_new(q, cmp, ptr::null_mut(), action_fn, action_param)
}
