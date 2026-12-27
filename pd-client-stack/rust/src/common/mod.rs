// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Shared `#![no_std]` + `alloc` runtime, ARM64 NEON128 primitives,
//! QMI wire framing, and direct `AF_QIPCRTR` transport.

pub mod neon;
pub mod qmi;
pub mod qrtr;
pub mod runtime;
pub mod sys;
