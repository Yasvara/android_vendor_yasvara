// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Internal C FFI bridge consumed by `cpp/qrtr_client_shim.cpp`.

use alloc::boxed::Box;
use core::ffi::{c_int, c_void};

use crate::abi::{QrtrCallbackOps, QrtrConfig, EINVAL};
use crate::service::{create_client, destroy_client, ClientHandle};

#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtrclient_create(
    config: *const QrtrConfig,
    cb_ctx: *mut c_void,
    cb_ops: *const QrtrCallbackOps,
    out_handle: *mut *mut c_void,
) -> c_int {
    if config.is_null() || cb_ctx.is_null() || cb_ops.is_null() || out_handle.is_null() {
        return -EINVAL;
    }

    match create_client(*config, cb_ctx, *cb_ops) {
        Ok(handle) => {
            *out_handle = Box::into_raw(handle).cast::<c_void>();
            0
        }
        Err(err) => err,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtrclient_destroy(handle: *mut c_void) -> c_int {
    if handle.is_null() {
        return -EINVAL;
    }
    let boxed = Box::from_raw(handle.cast::<ClientHandle>());
    destroy_client(boxed);
    0
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_qrtrclient_send(
    handle: *mut c_void,
    cmd: *mut c_void,
    cmd_size: usize,
) -> c_int {
    if handle.is_null() {
        return -EINVAL;
    }
    let client = &*(handle.cast::<ClientHandle>());
    client.send_command(cmd.cast::<u8>(), cmd_size)
}
