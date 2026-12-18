// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Smoke binary verifying `libyasvara_hw` (`rust_library_rlib`) links cleanly on Android ARM64.

use yasvara_hw::backends::qcom::QcomNetOffload;
use yasvara_hw::backends::NetOffloadBackend;
use yasvara_hw::caps::CpuCaps;
use yasvara_hw::mem::zero_cache_aligned;
use yasvara_hw::sched::CpuTopology;
use yasvara_hw::simd;

fn main() {
    let caps = CpuCaps::detect();
    let topo = CpuTopology::discover();
    let crc = simd::crc32c_hw(0, b"123456789");
    let net = QcomNetOffload::new();
    let mut buf = [0x5Au8; 128];
    zero_cache_aligned(&mut buf);
    let _ = (caps, topo, crc, net.qmap_flags(true), buf[0]);
}
