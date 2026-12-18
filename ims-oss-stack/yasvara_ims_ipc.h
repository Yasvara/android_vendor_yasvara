// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// AF_UNIX IPC server thread ("yasvara_ims_ipc") bridging YasvaraImsService
// (NativeImsBridge.java) to the Rust OSS IMS engine (libyasvara_ims_ffi).

#pragma once

namespace yasvara::ims {

// Starts the detached background AF_UNIX IPC server thread if not already running.
void startImsIpcServer();

// Requests a clean shutdown of the background IPC server thread.
void stopImsIpcServer();

}  // namespace yasvara::ims
