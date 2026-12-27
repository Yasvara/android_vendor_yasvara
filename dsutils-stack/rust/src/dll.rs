// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Subsystem C: Sentinel Doubly-Linked List (`ds_dll_*`, 12 exports).

use core::ffi::{c_int, c_void};
use core::ptr;

use crate::abi::{DsDllCompFunc, DsDllEl};
use crate::sys;

#[inline]
unsafe fn alloc_node() -> *mut DsDllEl {
    let p = sys::malloc(core::mem::size_of::<DsDllEl>()) as *mut DsDllEl;
    if !p.is_null() {
        (*p).next = ptr::null_mut();
        (*p).prev = ptr::null_mut();
        (*p).data = ptr::null();
    }
    p
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_init(node: *mut DsDllEl) -> *mut DsDllEl {
    let n = if node.is_null() { alloc_node() } else { node };
    if !n.is_null() {
        (*n).next = ptr::null_mut();
        (*n).prev = ptr::null_mut();
        (*n).data = ptr::null();
    }
    n
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_enq(
    tail: *mut DsDllEl,
    node: *mut DsDllEl,
    data: *const c_void,
) -> *mut DsDllEl {
    if tail.is_null() {
        return ptr::null_mut();
    }
    let n = if node.is_null() { alloc_node() } else { node };
    if n.is_null() {
        return ptr::null_mut();
    }
    (*n).data = data;
    (*n).next = ptr::null_mut();

    let mut cur = tail;
    while !(*cur).next.is_null() {
        cur = (*cur).next;
    }
    (*cur).next = n;
    (*n).prev = cur;
    n
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_insert(
    head: *mut DsDllEl,
    node: *mut DsDllEl,
    data: *const c_void,
    index: c_int,
) -> *mut DsDllEl {
    if head.is_null() || index < 0 {
        return ptr::null_mut();
    }
    let n = if node.is_null() { alloc_node() } else { node };
    if n.is_null() {
        return ptr::null_mut();
    }
    (*n).data = data;

    let mut cur = head;
    let mut i = 0;
    while i < index && !(*cur).next.is_null() {
        cur = (*cur).next;
        i += 1;
    }
    let after = (*cur).next;
    (*n).next = after;
    (*n).prev = cur;
    (*cur).next = n;
    if !after.is_null() {
        (*after).prev = n;
    }
    n
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_deq(
    head: *mut DsDllEl,
    tail: *mut *mut DsDllEl,
    data: *mut *const c_void,
) -> *mut DsDllEl {
    if head.is_null() {
        return ptr::null_mut();
    }
    let mut true_head = head;
    while !(*true_head).prev.is_null() {
        true_head = (*true_head).prev;
    }
    let pop = (*true_head).next;
    if pop.is_null() {
        return ptr::null_mut();
    }
    let next = (*pop).next;
    (*true_head).next = next;
    if !next.is_null() {
        (*next).prev = true_head;
    } else if !tail.is_null() {
        *tail = true_head;
    }
    if !data.is_null() {
        *data = (*pop).data;
    }
    (*pop).next = ptr::null_mut();
    (*pop).prev = ptr::null_mut();
    (*pop).data = ptr::null();
    pop
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_delete(
    head: *mut DsDllEl,
    tail: *mut *mut DsDllEl,
    data: *const c_void,
    comp: DsDllCompFunc,
) -> *mut DsDllEl {
    let Some(comp_fn) = comp else {
        return ptr::null_mut();
    };
    if head.is_null() || tail.is_null() || (*tail).is_null() || !(*(*tail)).next.is_null() {
        return ptr::null_mut();
    }
    let mut cur = (*head).next;
    while !cur.is_null() {
        if comp_fn(data, (*cur).data) == 0 {
            let prev = (*cur).prev;
            let next = (*cur).next;
            if !prev.is_null() {
                (*prev).next = next;
            }
            if !next.is_null() {
                (*next).prev = prev;
            }
            if cur == *tail {
                *tail = prev;
            }
            (*cur).next = ptr::null_mut();
            (*cur).prev = ptr::null_mut();
            // Ghidra-verified: keeps cur->data intact on ds_dll_delete!
            return cur;
        }
        cur = (*cur).next;
    }
    ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_delete_node(
    head: *mut DsDllEl,
    tail: *mut *mut DsDllEl,
    node: *mut DsDllEl,
) {
    if head.is_null() || tail.is_null() || node.is_null() {
        return;
    }
    let prev = (*node).prev;
    let next = (*node).next;
    if !prev.is_null() {
        (*prev).next = next;
    }
    if !next.is_null() {
        (*next).prev = prev;
    }
    if node == *tail {
        *tail = prev;
    }
    (*node).next = ptr::null_mut();
    (*node).prev = ptr::null_mut();
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_next(
    node: *const DsDllEl,
    data: *mut *const c_void,
) -> *mut DsDllEl {
    if node.is_null() {
        return ptr::null_mut();
    }
    let next = (*node).next;
    if !next.is_null() && !data.is_null() {
        *data = (*next).data;
    }
    next
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_search(
    head: *const DsDllEl,
    data: *const c_void,
    comp: DsDllCompFunc,
) -> *mut DsDllEl {
    let Some(comp_fn) = comp else {
        return ptr::null_mut();
    };
    if head.is_null() {
        return ptr::null_mut();
    }
    let mut cur = (*head).next;
    while !cur.is_null() {
        if comp_fn(data, (*cur).data) == 0 {
            return cur;
        }
        cur = (*cur).next;
    }
    ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_data(node: *const DsDllEl) -> *const c_void {
    if node.is_null() {
        ptr::null()
    } else {
        (*node).data
    }
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_free(node: *mut DsDllEl) {
    if !node.is_null() {
        sys::free(node.cast::<c_void>());
    }
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_destroy(head: *mut DsDllEl) {
    if !head.is_null() {
        sys::free(head.cast::<c_void>());
    }
}

#[no_mangle]
pub unsafe extern "C" fn ds_dll_delete_all(head: *mut DsDllEl) {
    let mut cur = head;
    while !cur.is_null() {
        let next = (*cur).next;
        if !(*cur).data.is_null() {
            sys::free((*cur).data as *mut c_void);
        }
        sys::free(cur.cast::<c_void>());
        cur = next;
    }
}
