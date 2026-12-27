// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Ghidra-verified C ABI layouts for `vendor/lib64/libdsutils.so` (Bionic LP64).

use core::ffi::{c_char, c_int, c_long, c_void};

/// Bionic LP64 `pthread_mutex_t` (`struct { int32_t __private[10]; }`, 40 bytes, align 4).
/// Critical for `q_type::mutex` at exact offset `+0x14`!
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BionicPthreadMutex {
    pub __private: [i32; 10],
}

impl Default for BionicPthreadMutex {
    #[inline]
    fn default() -> Self {
        Self { __private: [0; 10] }
    }
}

const _: () = assert!(core::mem::size_of::<BionicPthreadMutex>() == 40);
const _: () = assert!(core::mem::align_of::<BionicPthreadMutex>() == 4);

/// Bionic LP64 `pthread_cond_t` (`struct { int32_t __private[12]; }`, 48 bytes, align 4).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BionicPthreadCond {
    pub __private: [i32; 12],
}

impl Default for BionicPthreadCond {
    #[inline]
    fn default() -> Self {
        Self { __private: [0; 12] }
    }
}

const _: () = assert!(core::mem::size_of::<BionicPthreadCond>() == 48);
const _: () = assert!(core::mem::align_of::<BionicPthreadCond>() == 4);

// ============================================================================
// Subsystem A: Singly-Linked List (`list_type`, 64 bytes)
// ============================================================================

#[repr(C)]
pub struct ListLinkType {
    pub next_ptr: *mut ListLinkType,
}

const _: () = assert!(core::mem::size_of::<ListLinkType>() == 8);

#[repr(C)]
pub struct ListType {
    pub front_ptr: *mut ListLinkType,
    pub back_ptr: *mut ListLinkType,
    pub size: usize,
    pub lock: BionicPthreadMutex,
}

const _: () = assert!(core::mem::size_of::<ListType>() == 64);
const _: () = assert!(core::mem::offset_of!(ListType, front_ptr) == 0x00);
const _: () = assert!(core::mem::offset_of!(ListType, back_ptr) == 0x08);
const _: () = assert!(core::mem::offset_of!(ListType, size) == 0x10);
const _: () = assert!(core::mem::offset_of!(ListType, lock) == 0x18);

pub type ListCompareFunc = Option<unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int>;

// ============================================================================
// Subsystem E: Ordered Doubly-Linked List (`ordered_list_type`, 72 bytes)
// ============================================================================

pub const ORDERED_LIST_ASCENDING: u32 = 0x0001;
pub const ORDERED_LIST_DESCENDING: u32 = 0x0002;
pub const ORDERED_LIST_PUSH_SLT: u32 = 0x1000;
pub const ORDERED_LIST_PUSH_BST: u32 = 0x2000;

pub const ORDERED_LIST_ASC_SLT: u64 = (ORDERED_LIST_ASCENDING | ORDERED_LIST_PUSH_SLT) as u64;
pub const ORDERED_LIST_DESC_SLT: u64 = (ORDERED_LIST_DESCENDING | ORDERED_LIST_PUSH_SLT) as u64;
pub const ORDERED_LIST_ASC_BST: u64 = (ORDERED_LIST_ASCENDING | ORDERED_LIST_PUSH_BST) as u64;
pub const ORDERED_LIST_DESC_BST: u64 = (ORDERED_LIST_DESCENDING | ORDERED_LIST_PUSH_BST) as u64;

#[repr(C)]
pub struct OrderedListLinkType {
    pub next_ptr: *mut OrderedListLinkType,
    pub prev_ptr: *mut OrderedListLinkType,
    pub weight: u64,
}

const _: () = assert!(core::mem::size_of::<OrderedListLinkType>() == 24);
const _: () = assert!(core::mem::offset_of!(OrderedListLinkType, weight) == 0x10);

#[repr(C)]
pub struct OrderedListType {
    pub front_ptr: *mut OrderedListLinkType,
    pub back_ptr: *mut OrderedListLinkType,
    pub size: usize,
    pub list_type: u64,
    pub lock: BionicPthreadMutex,
}

const _: () = assert!(core::mem::size_of::<OrderedListType>() == 72);
const _: () = assert!(core::mem::offset_of!(OrderedListType, list_type) == 0x18);
const _: () = assert!(core::mem::offset_of!(OrderedListType, lock) == 0x20);

// ============================================================================
// Subsystem F: Circular Doubly-Linked Queue (`q_type`, 64 bytes, mutex @ +0x14!)
// ============================================================================

#[repr(C)]
pub struct QLinkType {
    pub next_ptr: *mut QLinkType,
    pub prev_ptr: *mut QLinkType,
}

const _: () = assert!(core::mem::size_of::<QLinkType>() == 16);

#[repr(C)]
pub struct QType {
    pub link: QLinkType,
    pub cnt: i32,
    pub mutex: BionicPthreadMutex,
    pub _pad: u32,
}

const _: () = assert!(core::mem::size_of::<QType>() == 64);
const _: () = assert!(core::mem::offset_of!(QType, link) == 0x00);
const _: () = assert!(core::mem::offset_of!(QType, cnt) == 0x10);
const _: () = assert!(core::mem::offset_of!(QType, mutex) == 0x14);

pub type QCompareFunc = Option<unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int>;
pub type QActionFunc = Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>;

// ============================================================================
// Subsystem C: Doubly-Linked List (`ds_dll_el_t`, 24 bytes)
// ============================================================================

#[repr(C)]
pub struct DsDllEl {
    pub next: *mut DsDllEl,
    pub prev: *mut DsDllEl,
    pub data: *const c_void,
}

const _: () = assert!(core::mem::size_of::<DsDllEl>() == 24);
const _: () = assert!(core::mem::offset_of!(DsDllEl, prev) == 0x08);
const _: () = assert!(core::mem::offset_of!(DsDllEl, data) == 0x10);

pub type DsDllCompFunc = Option<unsafe extern "C" fn(*const c_void, *const c_void) -> c_long>;

// ============================================================================
// Subsystem D: Command Queue (`ds_cmd_t` 24B, `ds_cmdq_info_t` 128B)
// ============================================================================

#[repr(C)]
pub struct DsCmd {
    pub execute_f: Option<unsafe extern "C" fn(*mut DsCmd, *mut c_void)>,
    pub free_f: Option<unsafe extern "C" fn(*mut DsCmd, *mut c_void)>,
    pub data: *mut c_void,
}

const _: () = assert!(core::mem::size_of::<DsCmd>() == 24);

#[repr(C)]
pub struct DsCmdqInfo {
    pub head: *mut DsDllEl,
    pub tail: *mut DsDllEl,
    pub cur_depth: i32,
    pub max_depth: i32,
    pub thrd: usize,
    pub cond: BionicPthreadCond,
    pub mutx: BionicPthreadMutex,
    pub running: u8,
    pub _pad: [u8; 7],
}

const _: () = assert!(core::mem::size_of::<DsCmdqInfo>() == 128);
const _: () = assert!(core::mem::offset_of!(DsCmdqInfo, head) == 0x00);
const _: () = assert!(core::mem::offset_of!(DsCmdqInfo, tail) == 0x08);
const _: () = assert!(core::mem::offset_of!(DsCmdqInfo, cur_depth) == 0x10);
const _: () = assert!(core::mem::offset_of!(DsCmdqInfo, max_depth) == 0x14);
const _: () = assert!(core::mem::offset_of!(DsCmdqInfo, thrd) == 0x18);
const _: () = assert!(core::mem::offset_of!(DsCmdqInfo, cond) == 0x20);
const _: () = assert!(core::mem::offset_of!(DsCmdqInfo, mutx) == 0x50);
const _: () = assert!(core::mem::offset_of!(DsCmdqInfo, running) == 0x78);

// ============================================================================
// Subsystem G: Hierarchical State Machine (`stm2_*`, stride 0x30)
// ============================================================================

pub const STM_SAME_STATE: i32 = -1;
pub const STM_DEACTIVATED_STATE: i32 = -2;

pub const STM_SUCCESS: i32 = 0;
pub const STM_EBUSY: i32 = -1;
pub const STM_ENOINSTANCE: i32 = -2;
pub const STM_ENOTPROCESSED: i32 = -3;
pub const STM_EINACTIVE: i32 = -4;
pub const STM_EINVALID_STATE: i32 = -5;

#[repr(C)]
pub struct StmStateMap {
    pub name: *const c_char,
    pub entry_fn: Option<unsafe extern "C" fn(*mut StmStateMachine, c_int, *mut c_void)>,
    pub exit_fn: Option<unsafe extern "C" fn(*mut StmStateMachine, c_int, *mut c_void)>,
    pub child_sm: *mut StmStateMachine,
}

const _: () = assert!(core::mem::size_of::<StmStateMap>() == 32);

#[repr(C)]
pub struct StmInputMap {
    pub name: *const c_char,
    pub input: i32,
    pub _pad: u32,
}

const _: () = assert!(core::mem::size_of::<StmInputMap>() == 16);

pub type StmTransitionFn = Option<unsafe extern "C" fn(*mut StmStateMachine, *mut c_void) -> c_int>;

#[repr(C)]
pub struct StmConstData {
    pub num_instances: u32,
    pub num_states: u32,
    pub state_map_array: *const StmStateMap,
    pub num_inputs: u32,
    pub _pad0: u32,
    pub input_map_array: *const StmInputMap,
    pub transition_fn_array: *const StmTransitionFn,
    pub entry_fn: Option<unsafe extern "C" fn(*mut StmStateMachine, *mut c_void)>,
    pub exit_fn: Option<unsafe extern "C" fn(*mut StmStateMachine, *mut c_void)>,
    pub error_fn: Option<unsafe extern "C" fn(c_int, *const c_char, u32, *mut StmStateMachine)>,
    pub debug_hook_fn: Option<unsafe extern "C" fn(u32, *mut StmStateMachine, c_int, *mut c_void)>,
    pub initial_state: i32,
    pub _pad1: u32,
}

const _: () = assert!(core::mem::size_of::<StmConstData>() == 80);

#[repr(C)]
pub struct StmPerInstConstData {
    pub const_data: *const StmConstData,
    pub name: *const c_char,
    pub uid: u32,
    pub this_instance: u32,
}

const _: () = assert!(core::mem::size_of::<StmPerInstConstData>() == 24);

#[repr(C)]
pub struct StmStateMachine {
    pub pi_const_data: *const StmPerInstConstData,
    pub current_state: i32,
    pub last_input_index: i32,
    pub last_calling_sm: *mut StmStateMachine,
    pub propagate_input: u8,
    pub is_locked: u8,
    pub _pad0: [u8; 6],
    pub user_data: *mut c_void,
    pub debug_mask: u32,
    pub _pad1: u32,
}

const _: () = assert!(core::mem::size_of::<StmStateMachine>() == 48);
const _: () = assert!(core::mem::offset_of!(StmStateMachine, current_state) == 0x08);
const _: () = assert!(core::mem::offset_of!(StmStateMachine, last_input_index) == 0x0c);
const _: () = assert!(core::mem::offset_of!(StmStateMachine, last_calling_sm) == 0x10);
const _: () = assert!(core::mem::offset_of!(StmStateMachine, propagate_input) == 0x18);
const _: () = assert!(core::mem::offset_of!(StmStateMachine, is_locked) == 0x19);
const _: () = assert!(core::mem::offset_of!(StmStateMachine, user_data) == 0x20);
const _: () = assert!(core::mem::offset_of!(StmStateMachine, debug_mask) == 0x28);

// ============================================================================
// Subsystem H: Timer & Exec Options (`struct timespec`, `ds_exec_opts_t` 88B)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timespec {
    pub tv_sec: c_long,
    pub tv_nsec: c_long,
}

const _: () = assert!(core::mem::size_of::<Timespec>() == 16);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timeval {
    pub tv_sec: c_long,
    pub tv_usec: c_long,
}

const _: () = assert!(core::mem::size_of::<Timeval>() == 16);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DsExecOpts {
    pub rc: *mut c_int,
    pub stdout_buf: *mut c_char,
    pub stdout_len: u32,
    pub _pad0: u32,
    pub stderr_buf: *mut c_char,
    pub stderr_len: u32,
    pub stdout_to_stderr: i32,
    pub stderr_to_stdout: i32,
    pub _pad1: u32,
    pub outfile: *const c_char,
    pub timeout: Timeval,
    pub cmd_debug: u32,
    pub timeout_action: i32,
    pub cmd_wrapper: i32,
    pub _pad2: u32,
}

const _: () = assert!(core::mem::size_of::<DsExecOpts>() == 88);
const _: () = assert!(core::mem::offset_of!(DsExecOpts, rc) == 0x00);
const _: () = assert!(core::mem::offset_of!(DsExecOpts, stdout_buf) == 0x08);
const _: () = assert!(core::mem::offset_of!(DsExecOpts, stderr_buf) == 0x18);
const _: () = assert!(core::mem::offset_of!(DsExecOpts, stderr_to_stdout) == 0x28);
const _: () = assert!(core::mem::offset_of!(DsExecOpts, outfile) == 0x30);
const _: () = assert!(core::mem::offset_of!(DsExecOpts, timeout) == 0x38);
const _: () = assert!(core::mem::offset_of!(DsExecOpts, cmd_debug) == 0x48);
const _: () = assert!(core::mem::offset_of!(DsExecOpts, timeout_action) == 0x4c);
const _: () = assert!(core::mem::offset_of!(DsExecOpts, cmd_wrapper) == 0x50);

impl Default for DsExecOpts {
    #[inline]
    fn default() -> Self {
        Self {
            rc: core::ptr::null_mut(),
            stdout_buf: core::ptr::null_mut(),
            stdout_len: 0,
            _pad0: 0,
            stderr_buf: core::ptr::null_mut(),
            stderr_len: 0,
            stdout_to_stderr: 0,
            stderr_to_stdout: 0,
            _pad1: 0,
            outfile: core::ptr::null(),
            timeout: Timeval {
                tv_sec: 2,
                tv_usec: 0,
            },
            cmd_debug: 0,
            timeout_action: 0,
            cmd_wrapper: 0,
            _pad2: 0,
        }
    }
}
