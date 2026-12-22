// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Callback trampoline invoked by Rust core when a peripheral changes state.
// `cb_cookie` is the opaque pointer registered by the C++ Binder shim.
typedef void (*yasvara_pm_notify_fn)(uintptr_t cb_cookie, int32_t event);

// Initialize peripheral table from /sys/class/remoteproc, set initial
// vendor.peripheral.* properties, and start the uevent + QMI SSREQ threads.
int32_t yasvara_pm_init(yasvara_pm_notify_fn notify_fn);

// Register a client for `dev_name` (e.g. "modem").
// Returns 0 on success, negative errno/status on failure.
int32_t yasvara_pm_register(const char* dev_name,
                            const char* client_name,
                            uintptr_t cb_cookie,
                            int64_t* out_id,
                            int64_t* out_state);

// Unregister a client (automatically drops any held vote).
int32_t yasvara_pm_unregister(int64_t id);

// Cast a power-on vote for the client's peripheral.
int32_t yasvara_pm_connect(int64_t id);

// Drop the client's power-on vote.
int32_t yasvara_pm_disconnect(int64_t id);

// Acknowledge a state-change event.
int32_t yasvara_pm_acknowledge(int64_t id, int32_t event);

// Initiate graceful shutdown of all managed peripherals.
int32_t yasvara_pm_shutdown(void);

// Called by IBinder::DeathRecipient when a registered client process dies.
void yasvara_pm_client_died(int64_t id);

#ifdef __cplusplus
}  // extern "C"
#endif
