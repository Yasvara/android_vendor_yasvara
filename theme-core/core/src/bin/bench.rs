// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Host & on-device latency gate for `yasvara_theme_core` and `yasvara_kaca` (SPEC-0000 §6.1).

use std::hint::black_box;
use std::time::Instant;
use yasvara_kaca::{
    plan_pyramid, solve_region, YasKacaConfig, ARCH_FROSTED_HAZE, ARCH_LIQUID_GLASS_REGULAR,
};

fn main() {
    let mut budget_ns: u128 = 500;
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--budget-ns" {
        if let Ok(v) = args[2].parse::<u128>() {
            budget_ns = v;
        }
    }

    let cfg = YasKacaConfig {
        backdrop_archetype: ARCH_FROSTED_HAZE,
        surface_archetype: ARCH_LIQUID_GLASS_REGULAR,
        ..YasKacaConfig::stock_default()
    };

    const ITERS: u32 = 200_000;
    let t0 = Instant::now();
    let mut acc = 0.0f32;
    for i in 0..ITERS {
        let r = 12 + (i % 64);
        let p = plan_pyramid(black_box(1280), black_box(2772), black_box(r), black_box(&cfg));
        let u = solve_region(
            black_box(420.0),
            black_box(220.0),
            black_box(64.0),
            black_box(r),
            black_box(10.0),
            true,
            black_box(&cfg),
        );
        acc += p.offset_low + u.inv_bevel_k;
    }
    black_box(acc);
    let elapsed_ns = t0.elapsed().as_nanos();
    let per_iter_ns = elapsed_ns / (ITERS as u128);
    println!("kaca plan+solve: {per_iter_ns} ns/iter (budget {budget_ns} ns)");
    if per_iter_ns > budget_ns {
        eprintln!("OVER BUDGET: {per_iter_ns} ns > {budget_ns} ns");
        std::process::exit(1);
    }
}
