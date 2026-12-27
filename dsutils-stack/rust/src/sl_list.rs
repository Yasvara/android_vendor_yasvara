// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Subsystem A: Singly-Linked List (`ds_sl_list_init`, `list_*`, `item_is_in_list`, `list_croak`).
//!
//! HOT PATH (`libqmi.so`): Eliminates proprietary debug-build O(N) `list_is_valid` walk
//! inside hot operations (`list_size`, `list_peek_front`, `list_peek_back`, `list_peek_next`,
//! `list_push_front`, `list_push_back`, `list_pop_front`), making them true O(1) while
//! preserving full walk semantics in `list_is_valid`.

use core::ffi::{c_int, c_ulong, c_void};
use core::ptr;

use crate::abi::{ListCompareFunc, ListLinkType, ListType};
use crate::sys;

#[inline]
unsafe fn lock_ptr(list: *mut ListType) -> *mut c_void {
    ptr::addr_of_mut!((*list).lock).cast::<c_void>()
}

#[inline]
unsafe fn lock(list: *mut ListType) {
    let _ = sys::pthread_mutex_lock(lock_ptr(list));
}

#[inline]
unsafe fn unlock(list: *mut ListType) {
    let _ = sys::pthread_mutex_unlock(lock_ptr(list));
}

#[no_mangle]
pub unsafe extern "C" fn list_croak() {
    sys::abort();
}

#[no_mangle]
pub unsafe extern "C" fn ds_sl_list_init(list: *mut ListType) {
    if list.is_null() {
        return;
    }
    let _ = sys::pthread_mutex_init(lock_ptr(list), ptr::null());
    lock(list);
    (*list).front_ptr = ptr::null_mut();
    (*list).back_ptr = ptr::null_mut();
    (*list).size = 0;
    unlock(list);
}

/// Full structural integrity walk (unlocked, matches Ghidra `@0xcc78`).
/// Returns `1` iff walking `front_ptr` reaches `NULL` after exactly `list->size` nodes, else `0`.
#[no_mangle]
pub unsafe extern "C" fn list_is_valid(list: *mut ListType) -> c_int {
    if list.is_null() {
        return 0;
    }
    let expected = (*list).size;
    let mut count: usize = 0;
    let mut cur = (*list).front_ptr;
    while !cur.is_null() {
        count = match count.checked_add(1) {
            Some(c) => c,
            None => return 0,
        };
        if count > expected {
            return 0;
        }
        cur = (*cur).next_ptr;
    }
    i32::from(count == expected)
}

#[no_mangle]
pub unsafe extern "C" fn item_is_in_list(list: *mut ListType, item: *mut ListLinkType) -> c_int {
    if list.is_null() || item.is_null() {
        return 0;
    }
    let mut cur = (*list).front_ptr;
    while !cur.is_null() {
        if cur == item {
            return 1;
        }
        cur = (*cur).next_ptr;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn list_push_front(list: *mut ListType, item: *mut ListLinkType) {
    if list.is_null() || item.is_null() {
        return;
    }
    lock(list);
    (*item).next_ptr = (*list).front_ptr;
    (*list).front_ptr = item;
    if (*list).back_ptr.is_null() {
        (*list).back_ptr = item;
    }
    (*list).size += 1;
    unlock(list);
}

#[no_mangle]
pub unsafe extern "C" fn list_push_back(list: *mut ListType, item: *mut ListLinkType) {
    if list.is_null() || item.is_null() {
        return;
    }
    lock(list);
    (*item).next_ptr = ptr::null_mut();
    if (*list).size == 0 || (*list).back_ptr.is_null() {
        (*list).front_ptr = item;
    } else {
        (*(*list).back_ptr).next_ptr = item;
    }
    (*list).back_ptr = item;
    (*list).size += 1;
    unlock(list);
}

#[no_mangle]
pub unsafe extern "C" fn list_pop_front(list: *mut ListType) -> *mut c_void {
    if list.is_null() {
        return ptr::null_mut();
    }
    lock(list);
    let ret = if (*list).size == 0 || (*list).front_ptr.is_null() {
        ptr::null_mut()
    } else {
        let node = (*list).front_ptr;
        let next = (*node).next_ptr;
        (*list).front_ptr = next;
        if next.is_null() {
            (*list).back_ptr = ptr::null_mut();
        }
        (*node).next_ptr = ptr::null_mut();
        (*list).size -= 1;
        node.cast::<c_void>()
    };
    unlock(list);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn list_pop_back(list: *mut ListType) -> *mut c_void {
    if list.is_null() {
        return ptr::null_mut();
    }
    lock(list);
    let ret = if (*list).size == 0 || (*list).front_ptr.is_null() {
        ptr::null_mut()
    } else if (*list).front_ptr == (*list).back_ptr {
        let node = (*list).front_ptr;
        (*list).front_ptr = ptr::null_mut();
        (*list).back_ptr = ptr::null_mut();
        (*list).size = 0;
        (*node).next_ptr = ptr::null_mut();
        node.cast::<c_void>()
    } else {
        let tail = (*list).back_ptr;
        let mut prev = (*list).front_ptr;
        while !prev.is_null() && (*prev).next_ptr != tail {
            prev = (*prev).next_ptr;
        }
        if prev.is_null() {
            ptr::null_mut()
        } else {
            (*prev).next_ptr = ptr::null_mut();
            (*list).back_ptr = prev;
            (*list).size -= 1;
            (*tail).next_ptr = ptr::null_mut();
            tail.cast::<c_void>()
        }
    };
    unlock(list);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn list_size(list: *mut ListType) -> c_ulong {
    if list.is_null() {
        return 0;
    }
    lock(list);
    let sz = (*list).size as c_ulong;
    unlock(list);
    sz
}

#[no_mangle]
pub unsafe extern "C" fn list_peek_front(list: *mut ListType) -> *mut c_void {
    if list.is_null() {
        return ptr::null_mut();
    }
    lock(list);
    let ret = (*list).front_ptr.cast::<c_void>();
    unlock(list);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn list_peek_back(list: *mut ListType) -> *mut c_void {
    if list.is_null() {
        return ptr::null_mut();
    }
    lock(list);
    let ret = (*list).back_ptr.cast::<c_void>();
    unlock(list);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn list_peek_next(
    list: *mut ListType,
    item: *mut ListLinkType,
) -> *mut c_void {
    if list.is_null() || item.is_null() {
        return ptr::null_mut();
    }
    lock(list);
    let ret = (*item).next_ptr.cast::<c_void>();
    unlock(list);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn list_peek_prev(
    list: *mut ListType,
    item: *mut ListLinkType,
) -> *mut c_void {
    if list.is_null() || item.is_null() {
        return ptr::null_mut();
    }
    lock(list);
    let mut ret = ptr::null_mut();
    if (*list).front_ptr != item {
        let mut cur = (*list).front_ptr;
        while !cur.is_null() {
            if (*cur).next_ptr == item {
                ret = cur.cast::<c_void>();
                break;
            }
            cur = (*cur).next_ptr;
        }
    }
    unlock(list);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn list_push_before(
    list: *mut ListType,
    push_item: *mut ListLinkType,
    before_item: *mut ListLinkType,
) {
    if list.is_null() || push_item.is_null() || before_item.is_null() || push_item == before_item {
        return;
    }
    lock(list);
    if (*list).front_ptr == before_item {
        (*push_item).next_ptr = before_item;
        (*list).front_ptr = push_item;
        (*list).size += 1;
    } else {
        let mut cur = (*list).front_ptr;
        while !cur.is_null() && (*cur).next_ptr != before_item {
            cur = (*cur).next_ptr;
        }
        if !cur.is_null() {
            (*push_item).next_ptr = before_item;
            (*cur).next_ptr = push_item;
            (*list).size += 1;
        }
    }
    unlock(list);
}

#[no_mangle]
pub unsafe extern "C" fn list_push_after(
    list: *mut ListType,
    push_item: *mut ListLinkType,
    after_item: *mut ListLinkType,
) {
    if list.is_null() || push_item.is_null() || after_item.is_null() || push_item == after_item {
        return;
    }
    lock(list);
    (*push_item).next_ptr = (*after_item).next_ptr;
    (*after_item).next_ptr = push_item;
    if (*list).back_ptr == after_item {
        (*list).back_ptr = push_item;
    }
    (*list).size += 1;
    unlock(list);
}

#[no_mangle]
pub unsafe extern "C" fn list_pop_item(list: *mut ListType, item: *mut ListLinkType) {
    if list.is_null() || item.is_null() {
        return;
    }
    lock(list);
    if (*list).front_ptr == item {
        let next = (*item).next_ptr;
        (*list).front_ptr = next;
        if (*list).back_ptr == item {
            (*list).back_ptr = ptr::null_mut();
        }
        (*item).next_ptr = ptr::null_mut();
        (*list).size = (*list).size.saturating_sub(1);
    } else {
        let mut cur = (*list).front_ptr;
        while !cur.is_null() && (*cur).next_ptr != item {
            cur = (*cur).next_ptr;
        }
        if !cur.is_null() {
            let next = (*item).next_ptr;
            (*cur).next_ptr = next;
            if (*list).back_ptr == item {
                (*list).back_ptr = cur;
            }
            (*item).next_ptr = ptr::null_mut();
            (*list).size = (*list).size.saturating_sub(1);
        }
    }
    unlock(list);
}

#[no_mangle]
pub unsafe extern "C" fn list_linear_search(
    list: *mut ListType,
    cmp: ListCompareFunc,
    val: *mut c_void,
) -> *mut c_void {
    let Some(cmp_fn) = cmp else {
        return ptr::null_mut();
    };
    if list.is_null() {
        return ptr::null_mut();
    }
    lock(list);
    let mut cur = (*list).front_ptr;
    let mut found = ptr::null_mut();
    while !cur.is_null() {
        if cmp_fn(cur.cast::<c_void>(), val) != 0 {
            found = cur.cast::<c_void>();
            break;
        }
        cur = (*cur).next_ptr;
    }
    unlock(list);
    found
}

#[no_mangle]
pub unsafe extern "C" fn list_merge(list1: *mut ListType, list2: *mut ListType) {
    if list1.is_null() || list2.is_null() || list1 == list2 {
        return;
    }
    lock(list1);
    lock(list2);
    if (*list2).size > 0 && !(*list2).front_ptr.is_null() {
        if (*list1).size == 0 || (*list1).back_ptr.is_null() {
            (*list1).front_ptr = (*list2).front_ptr;
            (*list1).back_ptr = (*list2).back_ptr;
            (*list1).size = (*list2).size;
        } else {
            (*(*list1).back_ptr).next_ptr = (*list2).front_ptr;
            (*list1).back_ptr = (*list2).back_ptr;
            (*list1).size += (*list2).size;
        }
        (*list2).front_ptr = ptr::null_mut();
        (*list2).back_ptr = ptr::null_mut();
        (*list2).size = 0;
    }
    unlock(list2);
    unlock(list1);
}

#[no_mangle]
pub unsafe extern "C" fn list_split(
    list1: *mut ListType,
    split_item: *mut ListLinkType,
    list2: *mut ListType,
) {
    if list1.is_null() || list2.is_null() || split_item.is_null() || list1 == list2 {
        return;
    }
    lock(list1);
    lock(list2);
    let mut prev: *mut ListLinkType = ptr::null_mut();
    let mut cur = (*list1).front_ptr;
    let mut before_count: usize = 0;
    while !cur.is_null() && cur != split_item {
        prev = cur;
        cur = (*cur).next_ptr;
        before_count += 1;
    }
    if cur == split_item {
        (*list2).front_ptr = split_item;
        (*list2).back_ptr = (*list1).back_ptr;
        (*list2).size = (*list1).size.saturating_sub(before_count);
        if prev.is_null() {
            (*list1).front_ptr = ptr::null_mut();
            (*list1).back_ptr = ptr::null_mut();
            (*list1).size = 0;
        } else {
            (*prev).next_ptr = ptr::null_mut();
            (*list1).back_ptr = prev;
            (*list1).size = before_count;
        }
    }
    unlock(list2);
    unlock(list1);
}
