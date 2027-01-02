// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Spec 0 Pure-Rust + NEON-128 QSH Sensors Stack (`libyasvara_qsh_rs`).
//!
//! Clean-room replacement backing BOTH:
//! - `/vendor/lib64/sensors.qsh.so` (Android Sensors Multi-HAL 2.1 SubHAL `"QTI-SubHAL"`)
//! - `/vendor/lib64/libqsh.so` (binary-compatible C++ client library for `yasvara-alsd` & vendor tools)
//!
//! Zero external crates (`std`/`core` only), zero `libsnsapi.so`, zero `libprotobuf-cpp-lite`,
//! zero `libqmi_cci.so`, zero `libadsprpc.so`, and zero SVE instructions (pure 128-bit NEON on
//! SM8735 `cortex-a720`).

pub mod catalog;
pub mod ffi;
pub mod pb;
pub mod qmi_sns;
pub mod qsh_client;
pub mod simd;
pub mod sys;
pub mod time_sync;
