// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Subsystem E: Ordered Doubly-Linked List (`ordered_list_*`, 16 exports).

use core::ffi::{c_int, c_uint, c_ulong, c_void};
use core::ptr;

use crate::abi::{
    ListCompareFunc, OrderedListLinkType, OrderedListType, ORDERED_LIST_ASC_BST,
    ORDERED_LIST_ASC_SLT, ORDERED_LIST_DESC_BST, ORDERED_LIST_DESC_SLT,
};
use crate::sys;

#[inline]
unsafe fn lock_ptr(list: *mut OrderedListType) -> *mut c_void {
    ptr::addr_of_mut!((*list).lock).cast::<c_void>()
}

#[inline]
unsafe fn lock(list: *mut OrderedListType) {
    let _ = sys::pthread_mutex_lock(lock_ptr(list));
}

#[inline]
unsafe fn unlock(list: *mut OrderedListType) {
    let _ = sys::pthread_mutex_unlock(lock_ptr(list));
}

/// Insert `item` (with `item.weight` already set) into non-empty `list` (caller holds lock).
#[inline]
unsafe fn insert_ordered_unlocked(list: *mut OrderedListType, item: *mut OrderedListLinkType) -> bool {
    let weight = (*item).weight;
    if (*list).size == 0 || (*list).front_ptr.is_null() {
        (*item).next_ptr = ptr::null_mut();
        (*item).prev_ptr = ptr::null_mut();
        (*list).front_ptr = item;
        (*list).back_ptr = item;
        (*list).size = 1;
        return true;
    }

    let back = (*list).back_ptr;
    let front = (*list).front_ptr;
    let back_w = (*back).weight;

    // Exact Ghidra tie-breaking semantics verified in `ordered_list_push.cfi` (@0xe794):
    let append_at_back = match (*list).list_type {
        ORDERED_LIST_ASC_SLT => weight > back_w,
        ORDERED_LIST_DESC_SLT => weight < back_w,
        ORDERED_LIST_ASC_BST => weight >= back_w,
        ORDERED_LIST_DESC_BST => weight <= back_w,
        _ => return false,
    };

    if append_at_back {
        (*item).next_ptr = ptr::null_mut();
        (*item).prev_ptr = back;
        (*back).next_ptr = item;
        (*list).back_ptr = item;
        (*list).size += 1;
        return true;
    }

    let mut cur = front;
    match (*list).list_type {
        ORDERED_LIST_ASC_SLT => {
            while !cur.is_null() && (*cur).weight < weight {
                cur = (*cur).next_ptr;
            }
        }
        ORDERED_LIST_DESC_SLT => {
            while !cur.is_null() && weight < (*cur).weight {
                cur = (*cur).next_ptr;
            }
        }
        ORDERED_LIST_ASC_BST => {
            while !cur.is_null() && (*cur).weight <= weight {
                cur = (*cur).next_ptr;
            }
        }
        ORDERED_LIST_DESC_BST => {
            while !cur.is_null() && weight <= (*cur).weight {
                cur = (*cur).next_ptr;
            }
        }
        _ => return false,
    }

    if cur.is_null() {
        (*item).next_ptr = ptr::null_mut();
        (*item).prev_ptr = back;
        (*back).next_ptr = item;
        (*list).back_ptr = item;
    } else {
        let prev = (*cur).prev_ptr;
        (*item).next_ptr = cur;
        (*item).prev_ptr = prev;
        (*cur).prev_ptr = item;
        if prev.is_null() {
            (*list).front_ptr = item;
        } else {
            (*prev).next_ptr = item;
        }
    }
    (*list).size += 1;
    true
}

#[no_mangle]
pub unsafe extern "C" fn ordered_list_init(
    list: *mut OrderedListType,
    order: c_uint,
    push_type: c_uint,
) {
    if list.is_null() {
        return;
    }
    let _ = sys::pthread_mutex_init(lock_ptr(list), ptr::null());
    lock(list);
    (*list).front_ptr = ptr::null_mut();
    (*list).back_ptr = ptr::null_mut();
    (*list).size = 0;
    (*list).list_type = (order | push_type) as u64;
    unlock(list);
}

#[no_mangle]
pub unsafe extern "C" fn ordered_list_push(
    list: *mut OrderedListType,
    item: *mut OrderedListLinkType,
    weight: u64,
) {
    if list.is_null() || item.is_null() {
        return;
    }
    lock(list);
    (*item).weight = weight;
    let _ = insert_ordered_unlocked(list, item);
    unlock(list);
}

#[no_mangle]
pub unsafe extern "C" fn ordered_list_is_valid(list: *mut OrderedListType) -> c_int {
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
pub unsafe extern "C" fn item_is_in_ordered_list(
    list: *mut OrderedListType,
    item: *mut OrderedListLinkType,
) -> c_int {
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
pub unsafe extern "C" fn ordered_list_pop_front(list: *mut OrderedListType) -> *mut c_void {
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
        } else {
            (*next).prev_ptr = ptr::null_mut();
        }
        (*node).next_ptr = ptr::null_mut();
        (*node).prev_ptr = ptr::null_mut();
        (*list).size -= 1;
        node.cast::<c_void>()
    };
    unlock(list);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn ordered_list_pop_back(list: *mut OrderedListType) -> *mut c_void {
    if list.is_null() {
        return ptr::null_mut();
    }
    lock(list);
    let ret = if (*list).size == 0 || (*list).back_ptr.is_null() {
        ptr::null_mut()
    } else {
        let node = (*list).back_ptr;
        let prev = (*node).prev_ptr;
        (*list).back_ptr = prev;
        if prev.is_null() {
            (*list).front_ptr = ptr::null_mut();
        } else {
            (*prev).next_ptr = ptr::null_mut();
        }
        (*node).next_ptr = ptr::null_mut();
        (*node).prev_ptr = ptr::null_mut();
        (*list).size -= 1;
        node.cast::<c_void>()
    };
    unlock(list);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn ordered_list_size(list: *mut OrderedListType) -> c_ulong {
    if list.is_null() {
        return 0;
    }
    lock(list);
    let sz = (*list).size as c_ulong;
    unlock(list);
    sz
}

#[no_mangle]
pub unsafe extern "C" fn ordered_list_peek_front(list: *mut OrderedListType) -> *mut c_void {
    if list.is_null() {
        return ptr::null_mut();
    }
    lock(list);
    let ret = (*list).front_ptr.cast::<c_void>();
    unlock(list);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn ordered_list_peek_back(list: *mut OrderedListType) -> *mut c_void {
    if list.is_null() {
        return ptr::null_mut();
    }
    lock(list);
    let ret = (*list).back_ptr.cast::<c_void>();
    unlock(list);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn ordered_list_pop_item(
    list: *mut OrderedListType,
    item: *mut OrderedListLinkType,
) {
    if list.is_null() || item.is_null() {
        return;
    }
    lock(list);
    let prev = (*item).prev_ptr;
    let next = (*item).next_ptr;
    if prev.is_null() {
        if (*list).front_ptr == item {
            (*list).front_ptr = next;
        }
    } else {
        (*prev).next_ptr = next;
    }
    if next.is_null() {
        if (*list).back_ptr == item {
            (*list).back_ptr = prev;
        }
    } else {
        (*next).prev_ptr = prev;
    }
    (*item).next_ptr = ptr::null_mut();
    (*item).prev_ptr = ptr::null_mut();
    (*list).size = (*list).size.saturating_sub(1);
    unlock(list);
}

#[no_mangle]
pub unsafe extern "C" fn ordered_list_peek_next(
    list: *mut OrderedListType,
    item: *mut OrderedListLinkType,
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
pub unsafe extern "C" fn ordered_list_peek_prev(
    list: *mut OrderedListType,
    item: *mut OrderedListLinkType,
) -> *mut c_void {
    if list.is_null() || item.is_null() {
        return ptr::null_mut();
    }
    lock(list);
    let ret = (*item).prev_ptr.cast::<c_void>();
    unlock(list);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn ordered_list_linear_search(
    list: *mut OrderedListType,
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
pub unsafe extern "C" fn ordered_list_append(
    list1: *mut OrderedListType,
    list2: *mut OrderedListType,
) {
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
            let l1_back = (*list1).back_ptr;
            let l2_front = (*list2).front_ptr;
            (*l1_back).next_ptr = l2_front;
            (*l2_front).prev_ptr = l1_back;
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
pub unsafe extern "C" fn ordered_list_merge(
    list1: *mut OrderedListType,
    list2: *mut OrderedListType,
) {
    if list1.is_null() || list2.is_null() || list1 == list2 {
        return;
    }
    lock(list1);
    lock(list2);
    if (*list2).size == 0 || (*list2).front_ptr.is_null() {
        unlock(list2);
        unlock(list1);
        return;
    }
    if (*list1).size == 0 || (*list1).front_ptr.is_null() {
        (*list1).front_ptr = (*list2).front_ptr;
        (*list1).back_ptr = (*list2).back_ptr;
        (*list1).size = (*list2).size;
        (*list2).front_ptr = ptr::null_mut();
        (*list2).back_ptr = ptr::null_mut();
        (*list2).size = 0;
        unlock(list2);
        unlock(list1);
        return;
    }
    if (*list1).list_type != (*list2).list_type {
        unlock(list2);
        unlock(list1);
        return;
    }

    let mut cur = (*list2).front_ptr;
    (*list2).front_ptr = ptr::null_mut();
    (*list2).back_ptr = ptr::null_mut();
    (*list2).size = 0;

    while !cur.is_null() {
        let next = (*cur).next_ptr;
        (*cur).next_ptr = ptr::null_mut();
        (*cur).prev_ptr = ptr::null_mut();
        let _ = insert_ordered_unlocked(list1, cur);
        cur = next;
    }

    unlock(list2);
    unlock(list1);
}

#[no_mangle]
pub unsafe extern "C" fn ordered_list_split(
    list1: *mut OrderedListType,
    split_item: *mut OrderedListLinkType,
    list2: *mut OrderedListType,
) {
    if list1.is_null() || list2.is_null() || split_item.is_null() || list1 == list2 {
        return;
    }
    lock(list1);
    lock(list2);
    let mut cur = (*list1).front_ptr;
    let mut before_count: usize = 0;
    while !cur.is_null() && cur != split_item {
        cur = (*cur).next_ptr;
        before_count += 1;
    }
    if cur == split_item {
        let prev = (*split_item).prev_ptr;
        (*split_item).prev_ptr = ptr::null_mut();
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
