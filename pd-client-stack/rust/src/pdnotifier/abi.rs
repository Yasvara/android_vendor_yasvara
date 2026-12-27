// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bit-exact Ghidra-verified C ABI structs, constants, enums, and callback types
//! for `libpdnotifier.so`.

use core::ffi::c_void;
use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32};

use crate::common::sys::{PthreadMutex, PthreadT};
use crate::pdnotifier::worker::WorkerSession;

pub const SERVREG_NOTIF_SERVICE_ID: u32 = 0x0042;
pub const SERVREG_NOTIF_IDL_VERSION: u32 = 1;

pub const QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ_V01: u16 = 0x0020;
pub const QMI_SERVREG_NOTIF_QUERY_STATE_REQ_V01: u16 = 0x0021;
pub const QMI_SERVREG_NOTIF_STATE_UPDATED_IND_V01: u16 = 0x0022;
pub const QMI_SERVREG_NOTIF_SET_ACK_REQ_V01: u16 = 0x0023;
pub const QMI_SERVREG_NOTIF_RESTART_PD_REQ_V01: u16 = 0x0024;

pub const QMI_SERVREG_NOTIF_NAME_LENGTH_V01: usize = 64;

/// `libpdnotifier` QMI RPC & lookup timeout in milliseconds (exact stock 5000 ms).
pub const PD_RPC_TIMEOUT_MS: u32 = 5000;

/// Exact `pd_rcode` return codes verified from `libpdnotifier.so`.
pub const PD_NOTIFIER_SUCCESS: i32 = 0;
pub const PD_NOTIFIER_ERR_GENERIC: i32 = 1;
pub const PD_NOTIFIER_ERR_ARG_INVALID: i32 = 2;
pub const PD_NOTIFIER_ERR_ALLOC_FAILED: i32 = 3;
pub const PD_NOTIFIER_ERR_QMI_FAILURE: i32 = 4;

/// Exact `pd_state` / `qmi_servreg_notif_service_state_enum_type_v01` constants.
pub const EVENT_PD_DOWN: i32 = 0x0FFF_FFFF;
pub const EVENT_PD_UP: i32 = 0x1FFF_FFFF;
pub const EVENT_PD_UNINITIALIZED: i32 = 0x7FFF_FFFF;

/// Exact user callback signature (`x0 = user_data`, `w1 = state`).
pub type PdNotifierCb = unsafe extern "C" fn(user_data: *mut c_void, state: i32);

/// Opaque `PD_Notifier_Handle`.
///
/// The first 160 bytes (`0x00..0xa0`) preserve the exact Ghidra-verified field
/// layout of Qualcomm's `PD_Notifier_Handle`; clean-room synchronization and
/// `epoll` worker state follow immediately after `+0xa0`.
#[repr(C)]
pub struct PdNotifierHandle {
    pub valid: u32,
    pub qmi_initialized: u32,
    pub registered: u32,
    pub service_name: [u8; 64],
    pub instance: u32,
    pub cb: Option<PdNotifierCb>,
    pub user_data: *mut c_void,
    pub debug_enabled: u32,
    pub client_name: [u8; 32],
    pub _pad0: [u8; 4],
    pub qmi_clnt_handle: *mut c_void,
    pub curr_state: i32,
    pub _pad1: [u8; 4],
    pub crash_thread: PthreadT,

    // Clean-room internal state (opaque to callers, >= 0xa0)
    pub op_mutex: PthreadMutex,
    pub worker: *mut WorkerSession,
    pub peer_node: AtomicU32,
    pub peer_port: AtomicU32,
    pub peer_alive: AtomicBool,
    pub curr_state_atomic: AtomicI32,
}

const _: () = assert!(offset_of!(PdNotifierHandle, valid) == 0x00);
const _: () = assert!(offset_of!(PdNotifierHandle, qmi_initialized) == 0x04);
const _: () = assert!(offset_of!(PdNotifierHandle, registered) == 0x08);
const _: () = assert!(offset_of!(PdNotifierHandle, service_name) == 0x0c);
const _: () = assert!(offset_of!(PdNotifierHandle, instance) == 0x4c);
const _: () = assert!(offset_of!(PdNotifierHandle, cb) == 0x50);
const _: () = assert!(offset_of!(PdNotifierHandle, user_data) == 0x58);
const _: () = assert!(offset_of!(PdNotifierHandle, debug_enabled) == 0x60);
const _: () = assert!(offset_of!(PdNotifierHandle, client_name) == 0x64);
const _: () = assert!(offset_of!(PdNotifierHandle, qmi_clnt_handle) == 0x88);
const _: () = assert!(offset_of!(PdNotifierHandle, curr_state) == 0x90);
const _: () = assert!(offset_of!(PdNotifierHandle, crash_thread) == 0x98);
const _: () = assert!(offset_of!(PdNotifierHandle, op_mutex) == 0xa0);
