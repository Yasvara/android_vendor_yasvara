// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Combined Cargo library entry point exposing both `pdmapper` and `pdnotifier`
//! clean-room implementations and their shared `#![no_std]` + `alloc` core.

#![cfg_attr(all(not(test), feature = "standalone"), no_std)]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

pub mod common;
pub mod pdmapper;
pub mod pdnotifier;
