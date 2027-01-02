// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust binary entry point for `/vendor/bin/vendor_modprobe.sh` and
//! `/vendor/bin/system_dlkm_modprobe.sh`.

use std::env;
use std::process;

use yasvara_modprobe::loader::{
    run_system_dlkm_modprobe, run_vendor_modprobe, BionicProps, KernelBackend, KmsgLogger,
    RuntimeEnv, MAX_WORKERS,
};
use yasvara_modprobe::{resolve_mode, ModprobeMode};

#[cfg(feature = "default_gki")]
const DEFAULT_MODE: ModprobeMode = ModprobeMode::SystemDlkm;
#[cfg(not(feature = "default_gki"))]
const DEFAULT_MODE: ModprobeMode = ModprobeMode::Vendor;

fn main() {
    let mut args_iter = env::args();
    let argv0 = args_iter.next();
    let args: Vec<String> = args_iter.collect();

    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "yasvara_modprobe (neon={}): pure-Rust parallel kernel module loader\n\
             Usage: vendor_modprobe.sh | system_dlkm_modprobe.sh [--vendor | --gki] [--workers N]",
            yasvara_modprobe::simd::neon_active()
        );
        process::exit(0);
    }

    let mode = resolve_mode(argv0.as_deref(), &args, DEFAULT_MODE);
    let tag = match mode {
        ModprobeMode::Vendor => "vendor_modprobe",
        ModprobeMode::SystemDlkm => "system_dlkm_modprobe",
    };

    let backend = KernelBackend;
    let props = BionicProps;
    let logger = KmsgLogger::new(tag);
    let mut runtime = RuntimeEnv::android_default(&backend, &props, &logger);

    // Optional `--workers N` diagnostic override (clamped to 1..=MAX_WORKERS).
    let mut i = 0usize;
    while i + 1 < args.len() {
        if args[i] == "--workers" {
            if let Ok(n) = args[i + 1].parse::<usize>() {
                runtime.loader_cfg.num_workers = n.clamp(1, MAX_WORKERS);
            }
        }
        i += 1;
    }

    let code = match mode {
        ModprobeMode::Vendor => run_vendor_modprobe(&runtime),
        ModprobeMode::SystemDlkm => run_system_dlkm_modprobe(&runtime),
    };
    process::exit(code);
}
