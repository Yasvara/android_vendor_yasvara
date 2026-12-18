// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full-Rust `qrtr-lookup`: queries active services from `qrtr-ns`.

use std::process::ExitCode;
use yasvara_qrtr::qrtr::{QrtrCtrlPkt, QrtrSocket, QRTR_CTRL_PKT_SIZE, QRTR_TYPE_NEW_SERVER};
use yasvara_qrtr::sys::{EAGAIN, EINTR};
use yasvara_qrtr::ylog_e;

fn service_name(service: u32) -> &'static str {
    match service {
        0 => "Control service",
        1 => "Wireless Data Service",
        2 => "Device Management Service",
        3 => "Network Access Service",
        4 => "Quality Of Service service",
        5 => "Wireless Messaging Service",
        6 => "Position Determination Service",
        7 => "Authentication service",
        8 => "AT service",
        9 => "Voice service",
        10 => "Card Application Toolkit service (v2)",
        11 => "User Identity Module service",
        12 => "Phonebook Management service",
        13 => "QCHAT service",
        14 => "Remote file system access service",
        15 => "Test service",
        16 => "Location service (~ PDS v2)",
        17 => "Specific absorption rate service",
        18 => "IMS settings service",
        19 => "Analog to digital converter driver service",
        20 => "Core sound driver service",
        21 => "Modem embedded file system service",
        22 => "Time service",
        23 => "Thermal sensors service",
        24 => "Thermal mitigation device service",
        25 => "Service access proxy service",
        26 => "Wireless data administrative service",
        29 => "Data system determination service",
        30 => "IMS presence service",
        31 => "QTI mobile access point service",
        32 => "IMS videotelephony service",
        33 => "Subsystem control service",
        34 => "Coexistence service",
        36 => "Persistent device configuration service",
        38 => "Simultaneous transmit service",
        41 => "RF radiated performance enhancement service",
        42 => "Data filter service",
        47 => "Data Port Mapper",
        49 => "IPA control service",
        64 => "Service registry locator service",
        66 => "Service registry notification service",
        69 => "ATH10k WLAN firmware service",
        75 => "Subsystem Request",
        76 => "DIAG service",
        224 => "Card Application Toolkit service (v1)",
        225 => "Remote Management Service",
        226 => "Open Mobile Alliance device management service",
        4096 => "TFTP",
        4097 => "DIAG service",
        _ => "<unk>",
    }
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut filter_service = 0u32;
    let mut filter_instance = 0u32;

    if args.len() >= 2 {
        let Some(v) = parse_u32_auto(&args[1]) else {
            eprintln!("Usage: {} [service [instance]]", args[0]);
            return ExitCode::FAILURE;
        };
        filter_service = v;
    }
    if args.len() >= 3 {
        let Some(v) = parse_u32_auto(&args[2]) else {
            eprintln!("Usage: {} [service [instance]]", args[0]);
            return ExitCode::FAILURE;
        };
        filter_instance = v;
    }

    let sock = match QrtrSocket::open(false) {
        Ok(s) => s,
        Err(e) => {
            ylog_e!("qrtr-lookup", "socket(AF_QIPCRTR) failed: errno={e}");
            return ExitCode::FAILURE;
        }
    };
    sock.set_rcvtimeo_ms(5000);

    if let Err(e) = sock.new_lookup(filter_service, filter_instance) {
        ylog_e!("qrtr-lookup", "new_lookup failed: errno={e}");
        return ExitCode::FAILURE;
    }

    println!("  Service Version Instance Node  Port");
    let mut buf = [0u8; QRTR_CTRL_PKT_SIZE];
    loop {
        match sock.recv_from(&mut buf, false) {
            Err(EINTR) => continue,
            Err(EAGAIN) => break,
            Err(e) => {
                ylog_e!("qrtr-lookup", "recv failed: errno={e}");
                return ExitCode::FAILURE;
            }
            Ok((len, _)) => {
                if len < QRTR_CTRL_PKT_SIZE {
                    continue;
                }
                let Some(pkt) = QrtrCtrlPkt::from_le_bytes(&buf[..len]) else {
                    continue;
                };
                if pkt.cmd != QRTR_TYPE_NEW_SERVER {
                    continue;
                }
                let (service, instance, node, port) = (pkt.arg0, pkt.arg1, pkt.arg2, pkt.arg3);
                if service == 0 && instance == 0 && node == 0 && port == 0 {
                    break;
                }
                let version = instance & 0xFF;
                let inst = instance >> 8;
                println!(
                    "{service:9} {version:7} {inst:8} {node:4} {port:5} {}",
                    service_name(service)
                );
            }
        }
    }
    ExitCode::SUCCESS
}
