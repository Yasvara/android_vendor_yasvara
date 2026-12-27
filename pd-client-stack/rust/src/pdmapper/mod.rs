// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Clean-room `libpdmapper.so` (`SERVREG_LOC` v01) client library.

pub mod abi;
pub mod client;
pub mod ffi;

#[cfg(test)]
mod tests;
