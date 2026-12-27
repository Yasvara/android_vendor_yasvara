// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Soong crate root for `libyasvara_pdnotifier_rs` -> `libpdnotifier.so`.

#![cfg_attr(all(not(test), feature = "standalone"), no_std)]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

pub mod common;
pub mod pdnotifier;
