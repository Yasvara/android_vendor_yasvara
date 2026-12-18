// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full-Rust `qrtr-cfg`: configures the local Linux QRTR node ID via RTNETLINK.

use std::process::ExitCode;
use yasvara_qrtr::qrtr::{configure_node_id, QrtrSocket};
use yasvara_qrtr::ylog_e;

fn parse_u32_auto(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: {} <node-id>", args[0]);
        return ExitCode::FAILURE;
    }
    let Some(node_id) = parse_u32_auto(&args[1]) else {
        eprintln!("{}: invalid node id '{}'", args[0], args[1]);
        return ExitCode::FAILURE;
    };

    if let Err(err) = QrtrSocket::open(false) {
        ylog_e!("qrtr-cfg", "failed to create AF_QIPCRTR socket: errno={err}");
        eprintln!("{}: failed to create AF_QIPCRTR socket: errno={err}", args[0]);
        return ExitCode::FAILURE;
    }

    if let Err(err) = configure_node_id(node_id) {
        ylog_e!("qrtr-cfg", "failed to configure node id {node_id}: errno={err}");
        eprintln!("{}: failed to configure node id: errno={err}", args[0]);
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
