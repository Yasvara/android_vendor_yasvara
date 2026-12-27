// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Clean-room `libpdnotifier.so` (`SERVREG_NOTIF` v01) client library with
//! event-driven `epoll` + `eventfd` worker thread and synchronous shutdown join.

pub mod abi;
pub mod client;
pub mod ffi;
pub mod worker;

#[cfg(test)]
mod tests;
