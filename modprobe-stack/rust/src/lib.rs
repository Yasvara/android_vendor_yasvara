// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust ARMv9-a / NEON 128-bit parallel kernel module loader (`yasvara_modprobe`).
//!
//! Drop-in replacement for Qualcomm's `vendor_modprobe.sh` and `system_dlkm_modprobe.sh`:
//! - [`simd`]: AArch64 NEON 128-bit (`vceqq_u8` / `vbslq_u8`, no SVE) byte scanning and
//!   `-` → `_` normalization with parity-tested scalar fallbacks.
//! - [`parser`]: Single-pass, zero-panic parsers for `modules.dep`, `modules.load`,
//!   `modules.blocklist`, `modules.softdep`, `modules.options`, `/proc/cmdline`, and lazy
//!   `modules.alias`.
//! - [`graph`]: Compact integer-indexed dependency DAG with Boot-Critical Priority Wave 0
//!   propagation, blocklist enforcement, and 3-color DFS cycle breaking.
//! - [`loader`]: Bounded concurrent worker pool invoking `finit_module(2)` directly,
//!   `/dev/kmsg` atomic logging, Bionic property access, and exact parity runners.

pub mod graph;
pub mod loader;
pub mod parser;
pub mod simd;

/// Invocation mode resolved from CLI flags, `argv[0]`, or compile-time feature default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModprobeMode {
    Vendor,
    SystemDlkm,
}

/// Resolves execution mode from `argv[0]` and explicit CLI flags (`--vendor`, `--gki`,
/// `--system-dlkm`), falling back to `default_mode`.
pub fn resolve_mode(argv0: Option<&str>, args: &[String], default_mode: ModprobeMode) -> ModprobeMode {
    for arg in args {
        match arg.as_str() {
            "--gki" | "--system-dlkm" => return ModprobeMode::SystemDlkm,
            "--vendor" => return ModprobeMode::Vendor,
            _ => {}
        }
    }
    if let Some(a0) = argv0 {
        let base = a0.rsplit('/').next().unwrap_or(a0);
        if base.contains("system_dlkm") || base.contains("gki") {
            return ModprobeMode::SystemDlkm;
        }
        if base.contains("vendor_modprobe") {
            return ModprobeMode::Vendor;
        }
    }
    default_mode
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use crate::graph::{EdgeKind, ModuleGraph, NodeState, WavePriority, CRITICAL_BOOT_MODULES};
    use crate::loader::{
        load_directory, run_system_dlkm_modprobe, run_vendor_modprobe, DirLoadResult, KmsgLogger,
        LoadOutcome, LoaderConfig, ModuleBackend, PropertyStore, RuntimeEnv, EEXIST,
        PROP_BOOT_AUDIO, PROP_VENDOR_MODULES_READY,
    };
    use crate::parser::{
        glob_match, parse_blocklist, parse_kernel_cmdline_options, parse_modules_alias,
        parse_modules_dep, parse_modules_load, parse_modules_options, parse_modules_softdep,
        ModuleConfig, ModuleOptions,
    };
    use crate::simd::{
        canonicalize_module_name, find_byte, find_byte_scalar, find_colon_or_ws,
        find_colon_or_ws_scalar, find_newline, find_newline_scalar, find_ws, find_ws_scalar,
        normalize_dashes, normalize_dashes_in_place, normalize_dashes_in_place_scalar,
        normalize_dashes_scalar, skip_horizontal_ws, skip_horizontal_ws_scalar,
    };
    use crate::{resolve_mode, ModprobeMode};

    // -----------------------------------------------------------------------
    // 1. SIMD vs Scalar bit-for-bit parity tests across all boundary lengths
    // -----------------------------------------------------------------------

    #[test]
    fn simd_vs_scalar_parity_all_lengths_and_offsets() {
        // Test every length 0..=96 (covering 0, <16, exact 16, 17, 31, 32, 33, 64, 96)
        for len in 0..=96usize {
            let mut buf = vec![b'a'; len];
            for (i, b) in buf.iter_mut().enumerate() {
                *b = match i % 13 {
                    0 => b'-',
                    3 => b' ',
                    5 => b'\t',
                    7 => b':',
                    9 => b'\r',
                    11 => b'\n',
                    _ => b'a' + ((i % 26) as u8),
                };
            }

            // normalize_dashes parity
            let mut out_simd = vec![0u8; len];
            let mut out_scalar = vec![0u8; len];
            normalize_dashes(&buf, &mut out_simd);
            normalize_dashes_scalar(&buf, &mut out_scalar);
            assert_eq!(out_simd, out_scalar, "normalize_dashes mismatch len={len}");

            let mut ip_simd = buf.clone();
            let mut ip_scalar = buf.clone();
            normalize_dashes_in_place(&mut ip_simd);
            normalize_dashes_in_place_scalar(&mut ip_scalar);
            assert_eq!(
                ip_simd, ip_scalar,
                "normalize_dashes_in_place mismatch len={len}"
            );

            // Byte/newline/ws/colon scanning parity from every start offset
            for start in 0..=len {
                assert_eq!(
                    find_newline(&buf, start),
                    find_newline_scalar(&buf, start),
                    "find_newline mismatch len={len} start={start}"
                );
                assert_eq!(
                    find_byte(&buf, start, b':'),
                    find_byte_scalar(&buf, start, b':'),
                    "find_byte mismatch len={len} start={start}"
                );
                assert_eq!(
                    find_ws(&buf, start),
                    find_ws_scalar(&buf, start),
                    "find_ws mismatch len={len} start={start}"
                );
                assert_eq!(
                    skip_horizontal_ws(&buf, start),
                    skip_horizontal_ws_scalar(&buf, start),
                    "skip_horizontal_ws mismatch len={len} start={start}"
                );
                assert_eq!(
                    find_colon_or_ws(&buf, start),
                    find_colon_or_ws_scalar(&buf, start),
                    "find_colon_or_ws mismatch len={len} start={start}"
                );
            }
        }
    }

    #[test]
    fn simd_skip_ws_all_ws_and_boundary_positions() {
        let ws = b"   \t\t\r   \t  \r   \t\t  hello";
        assert_eq!(skip_horizontal_ws(ws, 0), skip_horizontal_ws_scalar(ws, 0));
        assert_eq!(skip_horizontal_ws(ws, 0), 20);

        let all_ws = b"                                   ";
        assert_eq!(skip_horizontal_ws(all_ws, 0), all_ws.len());
    }

    #[test]
    fn canonicalize_module_name_edge_cases() {
        assert_eq!(
            canonicalize_module_name(b"/vendor_dlkm/lib/modules/frpc-adsprpc.ko").as_deref(),
            Some("frpc_adsprpc")
        );
        assert_eq!(
            canonicalize_module_name(b"qrtr-smd.ko").as_deref(),
            Some("qrtr_smd")
        );
        assert_eq!(
            canonicalize_module_name(b"pinctrl-spmi-gpio").as_deref(),
            Some("pinctrl_spmi_gpio")
        );
        // Long module name > 32 bytes to exercise NEON vector + tail
        assert_eq!(
            canonicalize_module_name(b"very-long-qualcomm-subsystem-driver-module-name.ko")
                .as_deref(),
            Some("very_long_qualcomm_subsystem_driver_module_name")
        );
        // Invalid / malformed inputs
        assert_eq!(canonicalize_module_name(b""), None);
        assert_eq!(canonicalize_module_name(b".ko"), None);
        assert_eq!(canonicalize_module_name(b"/path/to/.ko"), None);
        assert_eq!(canonicalize_module_name(b"."), None);
        assert_eq!(canonicalize_module_name(b".."), None);
        assert_eq!(canonicalize_module_name(b"bad\0name.ko"), None);
        assert_eq!(canonicalize_module_name(&[0xFF, 0xFE]), None);
    }

    // -----------------------------------------------------------------------
    // 2. Parser unit tests (real onyx formats + malformed / fuzz inputs)
    // -----------------------------------------------------------------------

    #[test]
    fn parse_modules_load_deduplicates_preserving_order() {
        let data = b"\
# comment
msm_sysstats
frpc-adsprpc
qrtr-smd
frpc_adsprpc.ko
  pinctrl-spmi-gpio  \r
msm_sysstats
/vendor_dlkm/lib/modules/qrtr-smd.ko
msm_drm
";
        let list = parse_modules_load(data);
        assert_eq!(
            list,
            vec![
                "msm_sysstats",
                "frpc_adsprpc",
                "qrtr_smd",
                "pinctrl_spmi_gpio",
                "msm_drm"
            ]
        );
    }

    #[test]
    fn parse_modules_dep_absolute_and_relative_paths() {
        let data = b"\
/vendor_dlkm/lib/modules/ucsi_qti_glink.ko: /vendor_dlkm/lib/modules/qti_pmic_glink.ko /vendor_dlkm/lib/modules/qcom-scm.ko
/vendor_dlkm/lib/modules/spmi-pmic-arb.ko:
rel/foo-bar.ko: rel/dep-one.ko /abs/dep-two.ko
malformed line without colon
: missing_name
";
        let deps = parse_modules_dep(data, "/vendor_dlkm/lib/modules");
        assert_eq!(deps.len(), 3);
        assert_eq!(deps[0].name, "ucsi_qti_glink");
        assert_eq!(deps[0].dep_names, vec!["qti_pmic_glink", "qcom_scm"]);
        assert_eq!(deps[1].name, "spmi_pmic_arb");
        assert!(deps[1].dep_names.is_empty());
        assert_eq!(deps[2].name, "foo_bar");
        assert_eq!(deps[2].path, "/vendor_dlkm/lib/modules/rel/foo-bar.ko");
        assert_eq!(
            deps[2].dep_paths,
            vec!["/vendor_dlkm/lib/modules/rel/dep-one.ko", "/abs/dep-two.ko"]
        );
    }

    #[test]
    fn parse_softdep_and_options_and_cmdline_onyx_real_format() {
        let softdep_data = b"\
# Soft dependencies extracted from modules themselves.
softdep msm_eva pre: msm-mmrm
softdep msm_eva pre: synx-driver
softdep msm_eva pre: frpc-adsprpc
softdep dwc3_msm pre: phy-generic phy-msm-snps-hs eud post: ucsi_qti_glink
softdep broken_no_dir foo
";
        let mut softdeps = parse_modules_softdep(softdep_data);
        assert_eq!(softdeps.len(), 4);
        assert_eq!(softdeps[3].module, "dwc3_msm");
        assert_eq!(
            softdeps[3].pre,
            vec!["phy_generic", "phy_msm_snps_hs", "eud"]
        );
        assert_eq!(softdeps[3].post, vec!["ucsi_qti_glink"]);

        let options_data = b"\
options msm-drm load_sequential debug=1
options frpc-adsprpc softdep pre: qcom_q6v5_pas
options qcom-scm disable_irq=0
";
        let mut opts: HashMap<String, ModuleOptions> = HashMap::new();
        parse_modules_options(options_data, &mut opts, &mut softdeps);
        assert_eq!(softdeps.len(), 5);
        assert!(opts["msm_drm"].load_sequential);
        assert_eq!(opts["msm_drm"].params, "debug=1");
        assert!(!opts["qcom_scm"].load_sequential);
        assert_eq!(opts["qcom_scm"].params, "disable_irq=0");

        // Real POCO F7 (`onyx`) /proc/cmdline snippet
        let cmdline = b"\
pci-msm-drv.pcie_sm_regs=0x1D07000,0x1040,0x1048,0x3000,0x1 \
msm_drm.dsi_display0=qcom,mdss_dsi_o10u_36_02_0b_dsc_vid: \
msm_drm.debugpolicy=0x20 msm_drm.panel_cell_id=W52AP8028B0510 \
msm_drm.oled_wp=7e807f mca_log.charge_boot_mode=1 \
quoted_mod.msg=\"hello world\" \n";
        parse_kernel_cmdline_options(cmdline, &mut opts);

        assert_eq!(
            opts["pci_msm_drv"].params,
            "pcie_sm_regs=0x1D07000,0x1040,0x1048,0x3000,0x1"
        );
        assert_eq!(
            opts["msm_drm"].params,
            "debug=1 dsi_display0=qcom,mdss_dsi_o10u_36_02_0b_dsc_vid: debugpolicy=0x20 panel_cell_id=W52AP8028B0510 oled_wp=7e807f"
        );
        assert_eq!(opts["mca_log"].params, "charge_boot_mode=1");
        assert_eq!(opts["quoted_mod"].params, "msg=\"hello world\"");
    }

    #[test]
    fn parse_blocklist_and_alias_glob_matching() {
        let bl_data = b"\
# comment
blocklist adc-tm
blocklist dummy-cpufreq
blocklist llcc_perfmon # inline comment
not_a_blocklist ignored_mod
blocklist
";
        let mut bl = HashSet::new();
        parse_blocklist(bl_data, &mut bl);
        assert!(bl.contains("adc_tm"));
        assert!(bl.contains("dummy_cpufreq"));
        assert!(bl.contains("llcc_perfmon"));
        assert!(!bl.contains("ignored_mod"));

        let alias_data = b"\
alias ppp-compress-26 ppp_deflate
alias usb:v0403p*d* ftdi-sio
";
        let aliases = parse_modules_alias(alias_data);
        assert_eq!(aliases.len(), 2);
        assert_eq!(aliases[1], ("usb:v0403p*d*".to_owned(), "ftdi_sio".to_owned()));

        assert!(glob_match("usb:v0403p*d*", "usb:v0403pF7C0d0100"));
        assert!(!glob_match("usb:v0403p*d*", "usb:v1234pF7C0d0100"));
        assert!(glob_match("foo-[0-9]?", "foo-7x"));
        assert!(glob_match("foo-[!0-9]?", "foo-ax"));
        assert!(!glob_match("foo-[!0-9]?", "foo-7x"));
        // Adversarial backtracking resistance test (must finish instantaneously)
        assert!(!glob_match(
            "a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
    }

    #[test]
    fn malformed_and_fuzz_inputs_never_panic() {
        // Deterministic pseudo-random byte streams covering binary garbage, NULs, invalid UTF-8,
        // unclosed quotes, huge colons, truncated lines.
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_byte = || -> u8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed & 0xFF) as u8
        };

        for case in 0..64 {
            let len = (case * 37) % 513;
            let bytes: Vec<u8> = (0..len).map(|_| next_byte()).collect();
            let _ = parse_modules_dep(&bytes, "/vendor_dlkm/lib/modules");
            let _ = parse_modules_load(&bytes);
            let mut bl = HashSet::new();
            parse_blocklist(&bytes, &mut bl);
            let mut sd = parse_modules_softdep(&bytes);
            let mut opts = HashMap::new();
            parse_modules_options(&bytes, &mut opts, &mut sd);
            parse_kernel_cmdline_options(&bytes, &mut opts);
            let _ = parse_modules_alias(&bytes);
        }

        // Truncated edge strings
        let weird_inputs: &[&[u8]] = &[
            b"",
            b":",
            b":::",
            b"   ",
            b"\0\0\0\n:\0",
            b"softdep a pre:",
            b"options a softdep pre: b post:",
            b"mod.opt=\"unterminated quote",
            b"blocklist \xFF\xFE\n",
            b"a.ko: b.ko c.ko", // no trailing newline
        ];
        for &inp in weird_inputs {
            let _ = parse_modules_dep(inp, "");
            let _ = parse_modules_load(inp);
            let mut bl = HashSet::new();
            parse_blocklist(inp, &mut bl);
            let mut sd = parse_modules_softdep(inp);
            let mut opts = HashMap::new();
            parse_modules_options(inp, &mut opts, &mut sd);
            parse_kernel_cmdline_options(inp, &mut opts);
            let _ = parse_modules_alias(inp);
        }
    }

    // -----------------------------------------------------------------------
    // 3. DAG tests: Critical Wave, Blocklist, Softdeps, Cycles, Failures
    // -----------------------------------------------------------------------

    #[test]
    fn graph_critical_wave_propagates_to_transitive_deps() {
        let dep_bytes = b"\
/m/normal_base.ko:
/m/normal_leaf.ko: /m/normal_base.ko
/m/qcom-scm.ko:
/m/smem.ko: /m/qcom-scm.ko
/m/smcinvoke_dlkm.ko: /m/smem.ko /m/qcom-scm.ko
/m/frpc-adsprpc.ko: /m/smem.ko
";
        let load_bytes = b"normal_base\nnormal_leaf\nsmcinvoke_dlkm\nfrpc-adsprpc\n";

        let mut cfg = ModuleConfig {
            deps: parse_modules_dep(dep_bytes, "/m"),
            load_list: parse_modules_load(load_bytes),
            ..ModuleConfig::default()
        };
        let mut graph = ModuleGraph::build(&mut cfg, CRITICAL_BOOT_MODULES);

        // Critical targets AND their transitive deps (`qcom_scm`, `smem`) must be Wave 0.
        assert_eq!(graph.node_by_name("qcom_scm").unwrap().priority, WavePriority::Critical);
        assert_eq!(graph.node_by_name("smem").unwrap().priority, WavePriority::Critical);
        assert_eq!(
            graph.node_by_name("smcinvoke_dlkm").unwrap().priority,
            WavePriority::Critical
        );
        assert_eq!(
            graph.node_by_name("frpc_adsprpc").unwrap().priority,
            WavePriority::Critical
        );
        // Unrelated modules stay Wave 1.
        assert_eq!(
            graph.node_by_name("normal_base").unwrap().priority,
            WavePriority::Normal
        );
        assert_eq!(
            graph.node_by_name("normal_leaf").unwrap().priority,
            WavePriority::Normal
        );

        // Simulate popping ready modules sequentially: Wave 0 MUST drain before Wave 1!
        graph.seed_ready_queue();
        let mut popped_order = Vec::new();
        while let Some(id) = graph.pop_next_ready() {
            popped_order.push(graph.node(id).name.clone());
            graph.mark_loaded(id);
        }

        // First 4 popped must be the critical chain before `normal_base` / `normal_leaf`!
        assert_eq!(popped_order[0], "qcom_scm");
        assert_eq!(popped_order[1], "smem");
        let critical_done: HashSet<&str> = popped_order[..4].iter().map(String::as_str).collect();
        assert!(critical_done.contains("smcinvoke_dlkm"));
        assert!(critical_done.contains("frpc_adsprpc"));
        assert_eq!(popped_order[4], "normal_base");
        assert_eq!(popped_order[5], "normal_leaf");
    }

    #[test]
    fn graph_respects_blocklist_on_softdeps_and_hard_deps() {
        let dep_bytes = b"\
/m/blocked_dep.ko:
/m/victim_hard.ko: /m/blocked_dep.ko
/m/parent_soft.ko:
/m/blocked_soft.ko:
/m/allowed_soft.ko:
";
        let softdep_bytes = b"\
softdep parent_soft pre: blocked_soft allowed_soft builtin_not_in_dep
";
        let load_bytes = b"victim_hard\nparent_soft\n";
        let bl_bytes = b"blocklist blocked_dep\nblocklist blocked_soft\n";

        let mut cfg = ModuleConfig {
            deps: parse_modules_dep(dep_bytes, "/m"),
            load_list: parse_modules_load(load_bytes),
            softdeps: parse_modules_softdep(softdep_bytes),
            ..ModuleConfig::default()
        };
        parse_blocklist(bl_bytes, &mut cfg.blocklist);

        let graph = ModuleGraph::build(&mut cfg, CRITICAL_BOOT_MODULES);

        // `victim_hard` is blocklisted because its hard dep `blocked_dep` is blocklisted.
        assert_eq!(
            graph.node_by_name("victim_hard").unwrap().state,
            NodeState::Blocklisted
        );
        // `blocked_soft` MUST remain blocklisted and NOT pulled into Pending!
        assert_eq!(
            graph.node_by_name("blocked_soft").unwrap().state,
            NodeState::Blocklisted
        );
        // `parent_soft` and `allowed_soft` ARE pending; missing `builtin_not_in_dep` didn't fail it!
        assert_eq!(
            graph.node_by_name("parent_soft").unwrap().state,
            NodeState::Pending
        );
        assert_eq!(
            graph.node_by_name("allowed_soft").unwrap().state,
            NodeState::Pending
        );
        assert_eq!(graph.node_by_name("parent_soft").unwrap().unmet_deps, 1);
    }

    #[test]
    fn graph_detects_and_breaks_cycles_without_deadlock() {
        let dep_bytes = b"\
/m/a.ko: /m/b.ko
/m/b.ko: /m/c.ko
/m/c.ko: /m/a.ko
/m/s1.ko:
/m/s2.ko:
";
        let softdep_bytes = b"\
softdep s1 pre: s2
softdep s2 pre: s1
";
        let load_bytes = b"a\ns1\n";

        let mut cfg = ModuleConfig {
            deps: parse_modules_dep(dep_bytes, "/m"),
            load_list: parse_modules_load(load_bytes),
            softdeps: parse_modules_softdep(softdep_bytes),
            ..ModuleConfig::default()
        };
        let mut graph = ModuleGraph::build(&mut cfg, &[]);
        assert_eq!(graph.cycles_broken().len(), 2);
        assert!(graph
            .cycles_broken()
            .iter()
            .any(|c| c.kind == EdgeKind::Hard));
        assert!(graph
            .cycles_broken()
            .iter()
            .any(|c| c.kind == EdgeKind::SoftPre));

        // Verify ALL 5 nodes drain cleanly with zero deadlock!
        graph.seed_ready_queue();
        let mut loaded = 0usize;
        while let Some(id) = graph.pop_next_ready() {
            loaded += 1;
            graph.mark_loaded(id);
        }
        assert_eq!(loaded, 5);
        assert!(graph.is_done());
    }

    #[test]
    fn graph_softdep_failure_unblocks_parent_but_hard_dep_failure_cascades() {
        let dep_bytes = b"\
/m/soft_pre.ko:
/m/parent.ko:
/m/hard_base.ko:
/m/hard_child.ko: /m/hard_base.ko
";
        let softdep_bytes = b"softdep parent pre: soft_pre\n";
        let load_bytes = b"parent\nhard_child\n";

        let mut cfg = ModuleConfig {
            deps: parse_modules_dep(dep_bytes, "/m"),
            load_list: parse_modules_load(load_bytes),
            softdeps: parse_modules_softdep(softdep_bytes),
            ..ModuleConfig::default()
        };
        let mut graph = ModuleGraph::build(&mut cfg, &[]);
        graph.seed_ready_queue();

        // Fail `soft_pre` -> `parent` MUST still become ready!
        let soft_pre_id = graph.node_by_name("soft_pre").unwrap().id;
        assert!(graph.start_node(soft_pre_id));
        let cascaded = graph.mark_failed(soft_pre_id);
        assert!(cascaded.is_empty());
        assert_eq!(graph.node_by_name("parent").unwrap().unmet_deps, 0);

        // Fail `hard_base` -> `hard_child` MUST cascade to Failed!
        let hard_base_id = graph.node_by_name("hard_base").unwrap().id;
        assert!(graph.start_node(hard_base_id));
        let cascaded2 = graph.mark_failed(hard_base_id);
        assert_eq!(cascaded2.len(), 1);
        assert_eq!(
            graph.node_by_name("hard_child").unwrap().state,
            NodeState::Failed
        );

        // Drain remaining (`parent`)
        let next = graph.pop_next_ready().expect("parent must be ready");
        assert_eq!(graph.node(next).name, "parent");
        graph.mark_loaded(next);
        assert!(graph.is_done());
    }

    // -----------------------------------------------------------------------
    // 4. End-to-end concurrent loader & script-parity integration tests
    // -----------------------------------------------------------------------

    struct MockBackend {
        outcomes: HashMap<String, LoadOutcome>,
        delay_ms: u64,
        recorded: Mutex<Vec<(String, String)>>,
        active_seq: AtomicUsize,
        max_seq_concurrency: AtomicUsize,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                outcomes: HashMap::new(),
                delay_ms: 0,
                recorded: Mutex::new(Vec::new()),
                active_seq: AtomicUsize::new(0),
                max_seq_concurrency: AtomicUsize::new(0),
            }
        }
    }

    impl ModuleBackend for MockBackend {
        fn load_module(&self, name: &str, _path: &str, options: &str) -> LoadOutcome {
            if name.starts_with("seq_") {
                let prev = self.active_seq.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_seq_concurrency.fetch_max(prev, Ordering::SeqCst);
            }
            if self.delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(self.delay_ms));
            }
            self.recorded
                .lock()
                .unwrap()
                .push((name.to_owned(), options.to_owned()));
            if name.starts_with("seq_") {
                self.active_seq.fetch_sub(1, Ordering::SeqCst);
            }
            self.outcomes
                .get(name)
                .copied()
                .unwrap_or(LoadOutcome::Loaded)
        }
    }

    struct MockProps {
        map: Mutex<HashMap<String, String>>,
    }

    impl MockProps {
        fn new(initial: &[(&str, &str)]) -> Self {
            let mut m = HashMap::new();
            for &(k, v) in initial {
                m.insert(k.to_owned(), v.to_owned());
            }
            Self { map: Mutex::new(m) }
        }
    }

    impl PropertyStore for MockProps {
        fn get(&self, key: &str) -> Option<String> {
            self.map.lock().unwrap().get(key).cloned()
        }
        fn set(&self, key: &str, value: &str) -> Result<(), i32> {
            self.map
                .lock()
                .unwrap()
                .insert(key.to_owned(), value.to_owned());
            Ok(())
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "yasvara_modprobe_{}_{}_{}_{}",
                prefix,
                std::process::id(),
                ts,
                n
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn vendor_modprobe_full_parity_audioreach_probe_fallback_and_ready_prop() {
        let root = TempDir::new("vendor_parity");
        let dir_bad = root.0.join("vendor_dlkm/lib/modules");
        let dir_good = root.0.join("vendor/lib/modules");
        fs::create_dir_all(&dir_bad).unwrap();
        fs::create_dir_all(&dir_good).unwrap();

        // First dir has incompatible first_module -> must fall through to second dir!
        fs::write(dir_bad.join("modules.load"), "bad_first\nother\n").unwrap();
        fs::write(
            dir_bad.join("modules.dep"),
            format!(
                "{}/bad_first.ko:\n{}/other.ko:\n",
                dir_bad.display(),
                dir_bad.display()
            ),
        )
        .unwrap();

        // Second dir has real onyx-like graph: critical wave, audio blocklist, EEXIST,
        // non-fatal failure, load_sequential, options + cmdline.
        fs::write(
            dir_good.join("modules.load"),
            "\
probe_ok
audio_ar_blocked
audio_legacy_only
common_blocked
nonfatal_broken
seq_a
seq_b
smcinvoke_dlkm
msm_drm
",
        )
        .unwrap();
        fs::write(
            dir_good.join("modules.dep"),
            format!(
                "\
{d}/probe_ok.ko:
{d}/audio_ar_blocked.ko:
{d}/audio_legacy_only.ko:
{d}/common_blocked.ko:
{d}/nonfatal_broken.ko:
{d}/seq_a.ko:
{d}/seq_b.ko:
{d}/qcom-scm.ko:
{d}/smcinvoke_dlkm.ko: {d}/qcom-scm.ko
{d}/msm_drm.ko: {d}/qcom-scm.ko
",
                d = dir_good.display()
            ),
        )
        .unwrap();
        fs::write(
            dir_good.join("modules.blocklist"),
            "blocklist common-blocked\n",
        )
        .unwrap();
        fs::write(
            dir_good.join("modules.audio.ar.blocklist"),
            "blocklist audio_ar_blocked\n",
        )
        .unwrap();
        fs::write(
            dir_good.join("modules.audio.legacy.blocklist"),
            "blocklist audio_legacy_only\n",
        )
        .unwrap();
        fs::write(
            dir_good.join("modules.options"),
            "options seq_a load_sequential foo=1\noptions seq_b load_sequential bar=2\n",
        )
        .unwrap();

        let cmdline = root.0.join("cmdline");
        fs::write(
            &cmdline,
            "msm_drm.dsi_display0=panel_o10u: msm_drm.oled_wp=7e807f\n",
        )
        .unwrap();

        let mut backend = MockBackend::new();
        backend.delay_ms = 2;
        backend
            .outcomes
            .insert("bad_first".to_owned(), LoadOutcome::Failed(8)); // ENOEXEC
        backend
            .outcomes
            .insert("probe_ok".to_owned(), LoadOutcome::AlreadyLoaded); // EEXIST is OK!
        backend
            .outcomes
            .insert("nonfatal_broken".to_owned(), LoadOutcome::Failed(19)); // ENODEV non-fatal

        let props = MockProps::new(&[(PROP_BOOT_AUDIO, "audioreach")]);
        let logger = KmsgLogger::stderr_only("test_vendor");

        let env = RuntimeEnv {
            vendor_dirs: vec![dir_bad, dir_good],
            system_dlkm_base_dir: root.0.join("unused"),
            system_dlkm_blocklist: root.0.join("unused_bl"),
            cmdline_path: Some(cmdline),
            loader_cfg: LoaderConfig {
                num_workers: 4,
                critical_modules: CRITICAL_BOOT_MODULES,
                deferred_modules: &[],
            },
            backend: &backend,
            props: &props,
            logger: &logger,
        };

        let rc = run_vendor_modprobe(&env);
        assert_eq!(rc, 0);
        assert_eq!(
            props.get(PROP_VENDOR_MODULES_READY).as_deref(),
            Some("1"),
            "vendor.all.modules.ready must be set to 1"
        );

        let rec = backend.recorded.lock().unwrap();
        let loaded_map: HashMap<String, String> = rec.iter().cloned().collect();

        // AudioReach blocklist applied; legacy blocklist NOT applied.
        assert!(!loaded_map.contains_key("audio_ar_blocked"));
        assert!(!loaded_map.contains_key("common_blocked"));
        assert!(loaded_map.contains_key("audio_legacy_only"));

        // Critical deps and cmdline/options forwarded accurately.
        assert!(loaded_map.contains_key("qcom_scm"));
        assert!(loaded_map.contains_key("smcinvoke_dlkm"));
        assert_eq!(
            loaded_map.get("msm_drm").map(String::as_str),
            Some("dsi_display0=panel_o10u: oled_wp=7e807f")
        );
        assert_eq!(loaded_map.get("seq_a").map(String::as_str), Some("foo=1"));
        assert_eq!(loaded_map.get("seq_b").map(String::as_str), Some("bar=2"));

        // Verify `load_sequential` serialized `seq_a` and `seq_b` (max concurrency == 1).
        assert_eq!(backend.max_seq_concurrency.load(Ordering::SeqCst), 1);

        // Verify `qcom_scm` loaded strictly before `smcinvoke_dlkm` and `msm_drm`.
        let pos = |name: &str| rec.iter().position(|(n, _)| n == name).unwrap();
        assert!(pos("qcom_scm") < pos("smcinvoke_dlkm"));
        assert!(pos("qcom_scm") < pos("msm_drm"));
    }

    #[test]
    fn system_dlkm_modprobe_scans_base_and_versioned_subdirs_with_blocklist() {
        let root = TempDir::new("sys_dlkm");
        let base = root.0.join("system_dlkm/lib/modules");
        let sub_kver = base.join("7.4.0-Drago");
        let bl_path = root.0.join("vendor_dlkm/lib/modules/system_dlkm.modules.blocklist");
        fs::create_dir_all(&sub_kver).unwrap();
        fs::create_dir_all(bl_path.parent().unwrap()).unwrap();

        fs::write(
            &bl_path,
            "blocklist kheaders\nblocklist virtio_blk\nblocklist can-dev\n",
        )
        .unwrap();

        // Base dir has zram (dep zsmalloc), kheaders (blocked), open-dice
        fs::write(
            base.join("modules.load"),
            "virtio_blk\nzram\nkheaders\nopen-dice\ncan-dev\n",
        )
        .unwrap();
        fs::write(
            base.join("modules.dep"),
            format!(
                "\
{b}/virtio_blk.ko:
{b}/zsmalloc.ko:
{b}/zram.ko: {b}/zsmalloc.ko
{b}/kheaders.ko:
{b}/open-dice.ko:
{b}/can-dev.ko:
",
                b = base.display()
            ),
        )
        .unwrap();

        // Versioned subdir has an extra module `rfkill`
        fs::write(sub_kver.join("modules.load"), "rfkill\n").unwrap();
        fs::write(
            sub_kver.join("modules.dep"),
            format!("{s}/rfkill.ko:\n", s = sub_kver.display()),
        )
        .unwrap();

        let backend = MockBackend::new();
        let props = MockProps::new(&[]);
        let logger = KmsgLogger::stderr_only("test_gki");

        let env = RuntimeEnv {
            vendor_dirs: vec![],
            system_dlkm_base_dir: base,
            system_dlkm_blocklist: bl_path,
            cmdline_path: None,
            loader_cfg: LoaderConfig {
                num_workers: 4,
                critical_modules: CRITICAL_BOOT_MODULES,
                deferred_modules: &[],
            },
            backend: &backend,
            props: &props,
            logger: &logger,
        };

        let rc = run_system_dlkm_modprobe(&env);
        assert_eq!(rc, 0);
        // system_dlkm_modprobe MUST NOT set vendor.all.modules.ready!
        assert_eq!(props.get(PROP_VENDOR_MODULES_READY), None);

        let rec = backend.recorded.lock().unwrap();
        let names: Vec<&str> = rec.iter().map(|(n, _)| n.as_str()).collect();
        // `zsmalloc` loaded before `zram` during first_module probe!
        assert_eq!(names[0], "zsmalloc");
        assert_eq!(names[1], "zram");
        assert!(names.contains(&"open_dice"));
        assert!(names.contains(&"rfkill"));
        assert!(!names.contains(&"kheaders"));
        assert!(!names.contains(&"virtio_blk"));
        assert!(!names.contains(&"can_dev"));
    }

    #[test]
    fn load_directory_handles_eexist_and_missing_dir() {
        let root = TempDir::new("eexist");
        let missing = root.0.join("does_not_exist");
        let backend = MockBackend::new();
        let logger = KmsgLogger::stderr_only("test_missing");

        assert_eq!(
            load_directory(
                &missing,
                &[],
                None,
                &LoaderConfig::default(),
                &backend,
                &logger
            ),
            DirLoadResult::NoModulesLoad
        );
        assert_eq!(EEXIST, 17);
    }

    #[test]
    fn mode_dispatch_argv0_and_cli_flags() {
        assert_eq!(
            resolve_mode(
                Some("/vendor/bin/system_dlkm_modprobe.sh"),
                &[],
                ModprobeMode::Vendor
            ),
            ModprobeMode::SystemDlkm
        );
        assert_eq!(
            resolve_mode(
                Some("/vendor/bin/vendor_modprobe.sh"),
                &[],
                ModprobeMode::SystemDlkm
            ),
            ModprobeMode::Vendor
        );
        assert_eq!(
            resolve_mode(
                Some("/vendor/bin/vendor_modprobe.sh"),
                &["--gki".to_owned()],
                ModprobeMode::Vendor
            ),
            ModprobeMode::SystemDlkm
        );
        assert_eq!(
            resolve_mode(Some("custom_bin"), &[], ModprobeMode::SystemDlkm),
            ModprobeMode::SystemDlkm
        );
    }

    #[test]
    fn lazy_alias_resolution_and_post_softdeps_and_blocklist() {
        let root = TempDir::new("alias_post");
        let dir = root.0.join("mods");
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join("modules.load"), "alias_entry\n").unwrap();
        fs::write(
            dir.join("modules.dep"),
            format!(
                "\
{d}/real_mod.ko:
{d}/post_ok.ko:
{d}/post_blocked.ko:
",
                d = dir.display()
            ),
        )
        .unwrap();
        fs::write(dir.join("modules.alias"), "alias alias_entry real-mod\n").unwrap();
        fs::write(
            dir.join("modules.softdep"),
            "softdep real_mod post: post_ok post_blocked\n",
        )
        .unwrap();
        fs::write(dir.join("modules.blocklist"), "blocklist post-blocked\n").unwrap();

        let backend = MockBackend::new();
        let logger = KmsgLogger::stderr_only("test_alias");
        let res = load_directory(
            &dir,
            &[],
            None,
            &LoaderConfig {
                num_workers: 4,
                critical_modules: &[],
                deferred_modules: &[],
            },
            &backend,
            &logger,
        );
        match res {
            DirLoadResult::Completed(stats) => {
                assert_eq!(stats.loaded, 2);
                assert_eq!(stats.failed, 0);
            }
            other => panic!("unexpected result: {:?}", other),
        }

        let rec = backend.recorded.lock().unwrap();
        let names: Vec<&str> = rec.iter().map(|(n, _)| n.as_str()).collect();
        // `real_mod` must load strictly before its `post:` softdep `post_ok`,
        // and `post_blocked` must never load.
        assert_eq!(names, vec!["real_mod", "post_ok"]);
    }

    #[test]
    fn vendor_modprobe_legacy_audio_blocklist_and_failure_exit_code() {
        let root = TempDir::new("legacy_fail");
        let dir = root.0.join("vendor_dlkm/lib/modules");
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join("modules.load"), "first_ok\naudio_legacy\naudio_ar\n").unwrap();
        fs::write(
            dir.join("modules.dep"),
            format!(
                "{d}/first_ok.ko:\n{d}/audio_legacy.ko:\n{d}/audio_ar.ko:\n",
                d = dir.display()
            ),
        )
        .unwrap();
        fs::write(
            dir.join("modules.audio.legacy.blocklist"),
            "blocklist audio-legacy\n",
        )
        .unwrap();
        fs::write(
            dir.join("modules.audio.ar.blocklist"),
            "blocklist audio-ar\n",
        )
        .unwrap();

        // Empty ro.boot.audio -> selects legacy blocklist!
        let backend = MockBackend::new();
        let props = MockProps::new(&[]);
        let logger = KmsgLogger::stderr_only("test_legacy");
        let env = RuntimeEnv {
            vendor_dirs: vec![dir.clone()],
            system_dlkm_base_dir: root.0.join("unused"),
            system_dlkm_blocklist: root.0.join("unused_bl"),
            cmdline_path: None,
            loader_cfg: LoaderConfig {
                num_workers: 2,
                critical_modules: &[],
                deferred_modules: &[],
            },
            backend: &backend,
            props: &props,
            logger: &logger,
        };
        assert_eq!(run_vendor_modprobe(&env), 0);
        assert_eq!(props.get(PROP_VENDOR_MODULES_READY).as_deref(), Some("1"));
        let names: HashSet<String> = backend
            .recorded
            .lock()
            .unwrap()
            .iter()
            .map(|(n, _)| n.clone())
            .collect();
        assert!(!names.contains("audio_legacy"));
        assert!(names.contains("audio_ar"));

        // When no dir has modules.load -> returns exit code 1 and does NOT set ready prop!
        let props_fail = MockProps::new(&[]);
        let env_fail = RuntimeEnv {
            vendor_dirs: vec![root.0.join("nonexistent")],
            system_dlkm_base_dir: root.0.join("unused"),
            system_dlkm_blocklist: root.0.join("unused_bl"),
            cmdline_path: None,
            loader_cfg: LoaderConfig::default(),
            backend: &backend,
            props: &props_fail,
            logger: &logger,
        };
        assert_eq!(run_vendor_modprobe(&env_fail), 1);
        assert_eq!(props_fail.get(PROP_VENDOR_MODULES_READY), None);
    }

    #[test]
    fn concurrent_stress_dag_8_workers_preserves_all_edges() {
        let root = TempDir::new("stress_dag");
        let dir = root.0.join("mods");
        fs::create_dir_all(&dir).unwrap();

        // Build a 64-node multi-layer DAG:
        // - Layer 0: base_0..base_7 (no deps)
        // - Layer 1: mid_0..mid_23 (each depends on 2 bases)
        // - Layer 2: top_0..top_23 (each depends on 2 mids)
        // - Critical chain at the very end of modules.load: crit_base -> crit_mid -> msm_drm
        let mut load_txt = String::new();
        let mut dep_txt = String::new();
        let mut edges: HashMap<String, Vec<String>> = HashMap::new();

        for i in 0..8 {
            let name = format!("base_{i}");
            dep_txt.push_str(&format!("{}/{name}.ko:\n", dir.display()));
            load_txt.push_str(&format!("{name}\n"));
            edges.insert(name, vec![]);
        }
        for i in 0..24 {
            let name = format!("mid_{i}");
            let d1 = format!("base_{}", i % 8);
            let d2 = format!("base_{}", (i + 3) % 8);
            dep_txt.push_str(&format!(
                "{d}/{name}.ko: {d}/{d1}.ko {d}/{d2}.ko\n",
                d = dir.display()
            ));
            load_txt.push_str(&format!("{name}\n"));
            edges.insert(name, vec![d1, d2]);
        }
        for i in 0..24 {
            let name = format!("top_{i}");
            let d1 = format!("mid_{}", i % 24);
            let d2 = format!("mid_{}", (i + 5) % 24);
            dep_txt.push_str(&format!(
                "{d}/{name}.ko: {d}/{d1}.ko {d}/{d2}.ko\n",
                d = dir.display()
            ));
            load_txt.push_str(&format!("{name}\n"));
            edges.insert(name, vec![d1, d2]);
        }
        dep_txt.push_str(&format!("{d}/crit_base.ko:\n", d = dir.display()));
        dep_txt.push_str(&format!(
            "{d}/crit_mid.ko: {d}/crit_base.ko\n",
            d = dir.display()
        ));
        dep_txt.push_str(&format!(
            "{d}/msm_drm.ko: {d}/crit_mid.ko {d}/crit_base.ko\n",
            d = dir.display()
        ));
        load_txt.push_str("msm_drm\n");
        edges.insert("crit_base".to_owned(), vec![]);
        edges.insert("crit_mid".to_owned(), vec!["crit_base".to_owned()]);
        edges.insert(
            "msm_drm".to_owned(),
            vec!["crit_mid".to_owned(), "crit_base".to_owned()],
        );

        fs::write(dir.join("modules.load"), &load_txt).unwrap();
        fs::write(dir.join("modules.dep"), &dep_txt).unwrap();

        let backend = MockBackend::new();
        let logger = KmsgLogger::stderr_only("test_stress");
        let res = load_directory(
            &dir,
            &[],
            None,
            &LoaderConfig {
                num_workers: 8,
                critical_modules: CRITICAL_BOOT_MODULES,
                deferred_modules: &[],
            },
            &backend,
            &logger,
        );
        match res {
            DirLoadResult::Completed(stats) => {
                assert_eq!(stats.loaded, 59);
                assert_eq!(stats.failed, 0);
                assert_eq!(stats.critical_loaded, 3);
            }
            other => panic!("unexpected result: {:?}", other),
        }

        // Verify every single node loaded strictly after ALL of its hard dependencies!
        let rec = backend.recorded.lock().unwrap();
        assert_eq!(rec.len(), 59);
        let mut pos_map = HashMap::new();
        for (idx, (name, _)) in rec.iter().enumerate() {
            assert!(pos_map.insert(name.clone(), idx).is_none(), "duplicate load of {name}");
        }
        for (node, deps) in &edges {
            let node_pos = pos_map[node];
            for dep in deps {
                assert!(
                    pos_map[dep] < node_pos,
                    "dependency violation: {dep} (pos {}) must load before {node} (pos {node_pos})",
                    pos_map[dep]
                );
            }
        }
    }
}
