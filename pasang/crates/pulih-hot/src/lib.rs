// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

pub mod app_registry;
pub mod protocol;
pub mod shm;
pub mod state;
pub mod tokens;

pub const HOT_CONTROL_SOCK: &str = "/tmp/pulih-hot.sock";
pub const DEFAULT_TOKENS_PATH: &str = "/tmp/pulih.tokens";
