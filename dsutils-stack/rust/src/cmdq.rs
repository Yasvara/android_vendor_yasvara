// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Subsystem D: Asynchronous Command Queue (`ds_cmdq_*`, 8 exports).
//!
//! ABI-exact 128-byte `ds_cmdq_info_t`, NEON128 zeroing, race-free startup/shutdown,
//! and clean sentinel/cond/mutex teardown in `ds_cmdq_deinit`.

use core::ffi::{c_int, c_uint, c_void};
use core::ptr;

use crate::abi::{DsCmd, DsCmdqInfo, DsDllEl};
use crate::dll;
use crate::neon;
use crate::sys;

#[inline]
unsafe fn mutx_ptr(cmdq: *mut DsCmdqInfo) -> *mut c_void {
    ptr::addr_of_mut!((*cmdq).mutx).cast::<c_void>()
}

#[inline]
unsafe fn cond_ptr(cmdq: *mut DsCmdqInfo) -> *mut c_void {
    ptr::addr_of_mut!((*cmdq).cond).cast::<c_void>()
}

unsafe extern "C" fn ds_cmdthrd_main(arg: *mut c_void) -> *mut c_void {
    let cmdq = arg as *mut DsCmdqInfo;
    if cmdq.is_null() {
        return (-1isize) as *mut c_void;
    }

    loop {
        if sys::pthread_mutex_lock(mutx_ptr(cmdq)) != 0 {
            return (-1isize) as *mut c_void;
        }

        while (*cmdq).running != 0 && (*cmdq).cur_depth <= 0 {
            let _ = sys::pthread_cond_wait(cond_ptr(cmdq), mutx_ptr(cmdq));
        }

        if (*cmdq).running == 0 {
            let _ = sys::pthread_mutex_unlock(mutx_ptr(cmdq));
            break;
        }

        let cmd = ds_cmdq_deq(cmdq);
        let _ = sys::pthread_mutex_unlock(mutx_ptr(cmdq));

        if !cmd.is_null() {
            if let Some(exec_fn) = (*cmd).execute_f {
                exec_fn(cmd, (*cmd).data);
            }
            if let Some(free_fn) = (*cmd).free_f {
                free_fn(cmd, (*cmd).data);
            }
        }
    }

    ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn ds_cmdq_alloc_cmd() -> *mut DsCmd {
    sys::malloc(core::mem::size_of::<DsCmd>()) as *mut DsCmd
}

#[no_mangle]
pub unsafe extern "C" fn ds_cmdq_release_cmd(cmd: *mut DsCmd) {
    if !cmd.is_null() {
        sys::free(cmd.cast::<c_void>());
    }
}

#[no_mangle]
pub unsafe extern "C" fn ds_cmdq_init(cmdq: *mut DsCmdqInfo, max_cmds: c_uint) -> c_int {
    if cmdq.is_null() {
        return -1;
    }
    // 128-byte NEON128 zero initialization (2×64B stores on ARM64).
    neon::ds_memset(cmdq.cast::<u8>(), 0, core::mem::size_of::<DsCmdqInfo>());

    let sentinel = sys::calloc(1, core::mem::size_of::<DsDllEl>()) as *mut DsDllEl;
    if sentinel.is_null() {
        return -1;
    }
    (*cmdq).head = sentinel;
    (*cmdq).tail = sentinel;
    (*cmdq).cur_depth = 0;
    (*cmdq).max_depth = max_cmds as i32;

    if sys::pthread_mutex_init(mutx_ptr(cmdq), ptr::null()) != 0 {
        sys::free(sentinel.cast::<c_void>());
        (*cmdq).head = ptr::null_mut();
        (*cmdq).tail = ptr::null_mut();
        return -1;
    }
    if sys::pthread_cond_init(cond_ptr(cmdq), ptr::null()) != 0 {
        let _ = sys::pthread_mutex_destroy(mutx_ptr(cmdq));
        sys::free(sentinel.cast::<c_void>());
        (*cmdq).head = ptr::null_mut();
        (*cmdq).tail = ptr::null_mut();
        return -1;
    }

    // Set running = 1 BEFORE pthread_create to eliminate stock's init/deinit race.
    (*cmdq).running = 1;
    let mut tid: usize = 0;
    let rc = sys::pthread_create(&mut tid, ptr::null(), ds_cmdthrd_main, cmdq.cast::<c_void>());
    if rc == 0 {
        (*cmdq).thrd = tid;
    } else {
        (*cmdq).running = 0;
        sys::log_err(b"ds_cmdq_init: pthread_create failed\0");
    }
    // Matches stock: returns 0 even if pthread_create failed after logging.
    0
}

#[no_mangle]
pub unsafe extern "C" fn ds_cmdq_enq(cmdq: *mut DsCmdqInfo, cmd: *const DsCmd) -> c_int {
    if cmdq.is_null() || cmd.is_null() || (*cmd).execute_f.is_none() {
        return -1;
    }
    if sys::pthread_mutex_lock(mutx_ptr(cmdq)) != 0 {
        return -1;
    }
    if (*cmdq).head.is_null() || (*cmdq).tail.is_null() {
        let _ = sys::pthread_mutex_unlock(mutx_ptr(cmdq));
        return -1;
    }
    let new_tail = dll::ds_dll_enq((*cmdq).tail, ptr::null_mut(), cmd.cast::<c_void>());
    if new_tail.is_null() {
        let _ = sys::pthread_mutex_unlock(mutx_ptr(cmdq));
        return -1;
    }
    (*cmdq).tail = new_tail;
    (*cmdq).cur_depth += 1;
    if (*cmdq).cur_depth == 1 {
        let _ = sys::pthread_cond_signal(cond_ptr(cmdq));
    }
    let _ = sys::pthread_mutex_unlock(mutx_ptr(cmdq));
    0
}

/// Dequeue next command (caller must hold `cmdq->mutx`, matching Ghidra `@0x9008`).
#[no_mangle]
pub unsafe extern "C" fn ds_cmdq_deq(cmdq: *mut DsCmdqInfo) -> *mut DsCmd {
    if cmdq.is_null() || (*cmdq).head.is_null() {
        return ptr::null_mut();
    }
    let mut data: *const c_void = ptr::null();
    let node = dll::ds_dll_deq((*cmdq).head, ptr::addr_of_mut!((*cmdq).tail), &mut data);
    if node.is_null() {
        return ptr::null_mut();
    }
    (*cmdq).cur_depth = (*cmdq).cur_depth.saturating_sub(1);
    dll::ds_dll_free(node);
    data as *mut DsCmd
}

#[no_mangle]
pub unsafe extern "C" fn ds_cmdq_flush(cmdq: *mut DsCmdqInfo) -> c_int {
    if cmdq.is_null() {
        return -1;
    }
    if sys::pthread_mutex_lock(mutx_ptr(cmdq)) != 0 {
        return -1;
    }
    loop {
        let cmd = ds_cmdq_deq(cmdq);
        if cmd.is_null() {
            break;
        }
        if let Some(free_fn) = (*cmd).free_f {
            free_fn(cmd, (*cmd).data);
        }
    }
    let _ = sys::pthread_mutex_unlock(mutx_ptr(cmdq));
    0
}

#[no_mangle]
pub unsafe extern "C" fn ds_cmdq_join_thread(cmdq: *mut DsCmdqInfo) -> c_int {
    if cmdq.is_null() || (*cmdq).thrd == 0 {
        return -1;
    }
    let rc = sys::pthread_join((*cmdq).thrd, ptr::null_mut());
    if rc == 0 {
        (*cmdq).thrd = 0;
        0
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn ds_cmdq_deinit(cmdq: *mut DsCmdqInfo) -> c_int {
    if cmdq.is_null() {
        return -1;
    }

    if sys::pthread_mutex_lock(mutx_ptr(cmdq)) == 0 {
        (*cmdq).running = 0;
        let _ = sys::pthread_cond_broadcast(cond_ptr(cmdq));
        let _ = sys::pthread_mutex_unlock(mutx_ptr(cmdq));
    } else {
        (*cmdq).running = 0;
    }

    let _ = ds_cmdq_join_thread(cmdq);

    // Drain any remaining queued commands invoking free_f (not execute_f).
    loop {
        let cmd = ds_cmdq_deq(cmdq);
        if cmd.is_null() {
            break;
        }
        if let Some(free_fn) = (*cmd).free_f {
            free_fn(cmd, (*cmd).data);
        }
    }

    if !(*cmdq).head.is_null() {
        sys::free((*cmdq).head.cast::<c_void>());
        (*cmdq).head = ptr::null_mut();
        (*cmdq).tail = ptr::null_mut();
    }
    let _ = sys::pthread_cond_destroy(cond_ptr(cmdq));
    let _ = sys::pthread_mutex_destroy(mutx_ptr(cmdq));

    neon::ds_memset(cmdq.cast::<u8>(), 0, core::mem::size_of::<DsCmdqInfo>());
    0
}
