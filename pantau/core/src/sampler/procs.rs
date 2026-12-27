// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full `/proc` process scanner for `cmd pantau procs` and `cmd pantau proc <pid>`.
//!
//! Runs strictly on demand (never on the 1 Hz HUD hot path), scanning `/proc/<pid>` to expose
//! Scene-complete per-PID telemetry (`pid`, `ppid`, `uid`, `state`, `cpu_x10`, `res_kb`, `shr_kb`,
//! `swap_kb`, `threads`, `comm`, `cmdline`, plus on-demand `cpuset`, `cgroup`, `oom_*`,
//! `cpus_allowed`, and context switches) with real per-PID CPU% deltas across consecutive queries.

use std::collections::HashMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;

use crate::json::JsonBuf;
use crate::parse::parse_u64;
use crate::sys::{close_fd, open_ro, pread_zero};

pub struct ProcScanner {
    prev_total_ticks: u64,
    prev_pid_ticks: HashMap<u32, u64>,
    page_size_kb: u64,
}

impl Default for ProcScanner {
    fn default() -> Self {
        Self::new()
    }
}

struct ProcRow {
    pid: u32,
    ppid: u32,
    uid: u32,
    state: u8,
    cpu_x10: u32,
    res_kb: u64,
    shr_kb: u64,
    swap_kb: u64,
    threads: u32,
    comm: String,
    cmdline: String,
}

impl ProcScanner {
    pub fn new() -> Self {
        extern "C" {
            fn getpagesize() -> i32;
        }
        let page_size = unsafe { getpagesize() };
        let page_size_kb = if page_size > 0 {
            (page_size as u64 / 1024).max(4)
        } else {
            4
        };
        Self {
            prev_total_ticks: 0,
            prev_pid_ticks: HashMap::with_capacity(512),
            page_size_kb,
        }
    }

    /// Scans all readable `/proc/<pid>` entries and writes compact JSON into `dst`.
    pub fn emit_all_json(
        &mut self,
        num_cores: usize,
        io_buf: &mut [u8],
        dst: &mut [u8],
    ) -> usize {
        let cur_total = read_total_cpu_ticks(io_buf);
        let delta_total = if self.prev_total_ticks > 0 && cur_total > self.prev_total_ticks {
            cur_total - self.prev_total_ticks
        } else {
            0
        };
        self.prev_total_ticks = cur_total;

        let cores_scale = (num_cores.max(1) as u64) * 1000;
        let mut next_pid_ticks: HashMap<u32, u64> = HashMap::with_capacity(512);
        let mut rows: Vec<ProcRow> = Vec::with_capacity(384);

        let Ok(entries) = fs::read_dir("/proc") else {
            let mut j = JsonBuf::new(dst);
            j.raw(b"{\"v\":1,\"total\":0,\"procs\":[]}\n");
            return j.len();
        };

        let mut path_buf = [0u8; 64];
        for ent in entries.flatten() {
            let fname = ent.file_name();
            let Some(pid_u64) = parse_u64(fname.as_bytes()) else {
                continue;
            };
            let pid = pid_u64 as u32;
            if pid == 0 {
                continue;
            }

            // 1. /proc/<pid>/stat
            let plen = fmt_proc_file(pid, b"stat", &mut path_buf);
            let Some(stat_raw) = read_file_into(&path_buf[..plen], io_buf) else {
                continue;
            };
            let Some(parsed_stat) = parse_pid_stat(stat_raw) else {
                continue;
            };

            let proc_ticks = parsed_stat.utime.saturating_add(parsed_stat.stime);
            next_pid_ticks.insert(pid, proc_ticks);

            let cpu_x10 = if delta_total > 0 {
                if let Some(&prev) = self.prev_pid_ticks.get(&pid) {
                    let dp = proc_ticks.saturating_sub(prev);
                    // Tenths of a percent where 1000 = 100.0% of 1 core (matches `top` & Scene).
                    ((dp.saturating_mul(cores_scale)) / delta_total).min(99999) as u32
                } else {
                    0
                }
            } else {
                0
            };

            let mut res_kb = parsed_stat.rss_pages.saturating_mul(self.page_size_kb);
            let mut shr_kb = 0u64;

            // 2. /proc/<pid>/statm (resident, shared)
            let plen_m = fmt_proc_file(pid, b"statm", &mut path_buf);
            if let Some(statm_raw) = read_file_into(&path_buf[..plen_m], io_buf) {
                if let Some((rss_p, shr_p)) = parse_statm(statm_raw) {
                    res_kb = rss_p.saturating_mul(self.page_size_kb);
                    shr_kb = shr_p.saturating_mul(self.page_size_kb);
                }
            }

            // 3. /proc/<pid>/status (Uid, VmSwap)
            let mut uid = 0u32;
            let mut swap_kb = 0u64;
            let plen_s = fmt_proc_file(pid, b"status", &mut path_buf);
            if let Some(status_raw) = read_file_into(&path_buf[..plen_s], io_buf) {
                let (u, sw) = parse_status_uid_swap(status_raw);
                uid = u;
                swap_kb = sw;
            }

            // 4. /proc/<pid>/cmdline (first NUL-terminated arg is Android process name)
            let mut cmdline = String::new();
            let plen_c = fmt_proc_file(pid, b"cmdline", &mut path_buf);
            if let Some(cmd_raw) = read_file_into(&path_buf[..plen_c], io_buf) {
                cmdline = extract_cmdline_name(cmd_raw);
            }

            // Skip pure kernel threads with 0 RSS and empty cmdline unless actively using CPU
            if res_kb == 0 && cmdline.is_empty() && cpu_x10 == 0 {
                continue;
            }

            rows.push(ProcRow {
                pid,
                ppid: parsed_stat.ppid,
                uid,
                state: parsed_stat.state,
                cpu_x10,
                res_kb,
                shr_kb,
                swap_kb,
                threads: parsed_stat.threads,
                comm: parsed_stat.comm,
                cmdline,
            });
        }

        self.prev_pid_ticks = next_pid_ticks;

        // Sort descending by CPU then RES so if buffer ever fills, top processes are guaranteed first.
        rows.sort_unstable_by(|a, b| {
            b.cpu_x10
                .cmp(&a.cpu_x10)
                .then_with(|| b.res_kb.cmp(&a.res_kb))
                .then_with(|| a.pid.cmp(&b.pid))
        });

        let mut j = JsonBuf::new(dst);
        j.raw(b"{\"v\":1");
        j.kv_u64(true, b"total", rows.len() as u64);
        j.raw(b",\"procs\":[");
        let mut written = 0usize;
        for row in &rows {
            // Keep safe headroom for closing `]}\n`
            if j.len() + 320 >= 131072 {
                break;
            }
            if written > 0 {
                j.byte(b',');
            }
            j.byte(b'{');
            j.kv_u64(false, b"p", row.pid as u64);
            j.kv_u64(true, b"pp", row.ppid as u64);
            j.kv_u64(true, b"u", row.uid as u64);
            let st_bytes = [row.state];
            j.kv_str(true, b"s", &st_bytes);
            j.kv_u64(true, b"c", row.cpu_x10 as u64);
            j.kv_u64(true, b"r", row.res_kb);
            j.kv_u64(true, b"sh", row.shr_kb);
            j.kv_u64(true, b"sw", row.swap_kb);
            j.kv_u64(true, b"t", row.threads as u64);
            j.kv_str(true, b"cm", row.comm.as_bytes());
            let name_bytes = if row.cmdline.is_empty() {
                row.comm.as_bytes()
            } else {
                row.cmdline.as_bytes()
            };
            j.kv_str(true, b"n", name_bytes);
            j.byte(b'}');
            written += 1;
        }
        j.raw(b"]}\n");
        j.len()
    }

    /// Reads full Scene-grade detail for a single PID into `dst`.
    pub fn emit_detail_json(&self, pid: u32, io_buf: &mut [u8], dst: &mut [u8]) -> usize {
        let mut path_buf = [0u8; 64];
        let plen = fmt_proc_file(pid, b"stat", &mut path_buf);
        let Some(stat_raw) = read_file_into(&path_buf[..plen], io_buf) else {
            let mut j = JsonBuf::new(dst);
            j.raw(b"{\"v\":1,\"error\":\"not_found\"}\n");
            return j.len();
        };
        let Some(parsed_stat) = parse_pid_stat(stat_raw) else {
            let mut j = JsonBuf::new(dst);
            j.raw(b"{\"v\":1,\"error\":\"parse_failed\"}\n");
            return j.len();
        };

        let mut res_kb = parsed_stat.rss_pages.saturating_mul(self.page_size_kb);
        let mut shr_kb = 0u64;
        let plen_m = fmt_proc_file(pid, b"statm", &mut path_buf);
        if let Some(statm_raw) = read_file_into(&path_buf[..plen_m], io_buf) {
            if let Some((rss_p, shr_p)) = parse_statm(statm_raw) {
                res_kb = rss_p.saturating_mul(self.page_size_kb);
                shr_kb = shr_p.saturating_mul(self.page_size_kb);
            }
        }

        let mut uid = 0u32;
        let mut swap_kb = 0u64;
        let mut cpus_allowed = String::new();
        let mut vol_ctxt = 0u64;
        let mut nonvol_ctxt = 0u64;
        let plen_s = fmt_proc_file(pid, b"status", &mut path_buf);
        if let Some(status_raw) = read_file_into(&path_buf[..plen_s], io_buf) {
            let d = parse_status_detail(status_raw);
            uid = d.uid;
            swap_kb = d.swap_kb;
            cpus_allowed = d.cpus_allowed;
            vol_ctxt = d.vol_ctxt;
            nonvol_ctxt = d.nonvol_ctxt;
        }

        let cmdline_full = {
            let plen_c = fmt_proc_file(pid, b"cmdline", &mut path_buf);
            read_file_into(&path_buf[..plen_c], io_buf)
                .map(extract_cmdline_full)
                .unwrap_or_default()
        };
        let cpuset = read_trimmed_string(pid, b"cpuset", &mut path_buf, io_buf);
        let cgroup = read_trimmed_string(pid, b"cgroup", &mut path_buf, io_buf);
        let oom_adj = read_trimmed_string(pid, b"oom_adj", &mut path_buf, io_buf);
        let oom_score = read_trimmed_string(pid, b"oom_score", &mut path_buf, io_buf);
        let oom_score_adj = read_trimmed_string(pid, b"oom_score_adj", &mut path_buf, io_buf);

        let mut j = JsonBuf::new(dst);
        j.raw(b"{\"v\":1");
        j.kv_u64(true, b"pid", pid as u64);
        j.kv_u64(true, b"ppid", parsed_stat.ppid as u64);
        j.kv_u64(true, b"uid", uid as u64);
        let st_bytes = [parsed_stat.state];
        j.kv_str(true, b"state", &st_bytes);
        j.kv_u64(true, b"res_kb", res_kb);
        j.kv_u64(true, b"shr_kb", shr_kb);
        j.kv_u64(true, b"swap_kb", swap_kb);
        j.kv_u64(true, b"threads", parsed_stat.threads as u64);
        j.kv_str(true, b"comm", parsed_stat.comm.as_bytes());
        j.kv_str(true, b"cmdline", cmdline_full.as_bytes());
        j.kv_str(true, b"cpuset", cpuset.as_bytes());
        j.kv_str(true, b"cgroup", cgroup.as_bytes());
        j.kv_str(true, b"oom_adj", oom_adj.as_bytes());
        j.kv_str(true, b"oom_score", oom_score.as_bytes());
        j.kv_str(true, b"oom_score_adj", oom_score_adj.as_bytes());
        j.kv_str(true, b"cpus_allowed", cpus_allowed.as_bytes());
        j.kv_u64(true, b"vol_ctxt", vol_ctxt);
        j.kv_u64(true, b"nonvol_ctxt", nonvol_ctxt);
        j.raw(b"}\n");
        j.len()
    }
}

struct ParsedStat {
    comm: String,
    state: u8,
    ppid: u32,
    utime: u64,
    stime: u64,
    threads: u32,
    rss_pages: u64,
}

fn parse_pid_stat(raw: &[u8]) -> Option<ParsedStat> {
    let open = raw.iter().position(|&b| b == b'(')?;
    let close = raw.iter().rposition(|&b| b == b')')?;
    if close <= open || close + 2 >= raw.len() {
        return None;
    }
    let comm = String::from_utf8_lossy(&raw[open + 1..close]).into_owned();
    let rest = &raw[close + 2..];
    let mut it = rest.split(|&b| b == b' ').filter(|s| !s.is_empty());
    let state = it.next()?.first().copied().unwrap_or(b'?');
    let ppid = parse_u64(it.next()?).unwrap_or(0) as u32;
    // Skip fields 5..13 (pgrp, session, tty_nr, tpgid, flags, minflt, cminflt, majflt, cmajflt)
    for _ in 0..9 {
        it.next()?;
    }
    let utime = parse_u64(it.next()?).unwrap_or(0);
    let stime = parse_u64(it.next()?).unwrap_or(0);
    // Skip fields 16..19 (cutime, cstime, priority, nice)
    for _ in 0..4 {
        it.next()?;
    }
    let threads = parse_u64(it.next()?).unwrap_or(1) as u32;
    // Skip fields 21..23 (itrealvalue, starttime, vsize)
    for _ in 0..3 {
        it.next()?;
    }
    let rss_pages = parse_u64(it.next().unwrap_or(b"0")).unwrap_or(0);

    Some(ParsedStat {
        comm,
        state,
        ppid,
        utime,
        stime,
        threads,
        rss_pages,
    })
}

fn parse_statm(raw: &[u8]) -> Option<(u64, u64)> {
    let mut it = raw.split(|&b| b == b' ' || b == b'\n').filter(|s| !s.is_empty());
    let _size = it.next()?;
    let rss = parse_u64(it.next()?)?;
    let shr = parse_u64(it.next()?)?;
    Some((rss, shr))
}

fn parse_status_uid_swap(raw: &[u8]) -> (u32, u64) {
    let mut uid = 0u32;
    let mut swap_kb = 0u64;
    for line in raw.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"Uid:") {
            if let Some(tok) = rest.split(|&b| b == b' ' || b == b'\t').find(|s| !s.is_empty()) {
                uid = parse_u64(tok).unwrap_or(0) as u32;
            }
        } else if let Some(rest) = line.strip_prefix(b"VmSwap:") {
            if let Some(tok) = rest.split(|&b| b == b' ' || b == b'\t').find(|s| !s.is_empty()) {
                swap_kb = parse_u64(tok).unwrap_or(0);
            }
        }
    }
    (uid, swap_kb)
}

struct StatusDetail {
    uid: u32,
    swap_kb: u64,
    cpus_allowed: String,
    vol_ctxt: u64,
    nonvol_ctxt: u64,
}

fn parse_status_detail(raw: &[u8]) -> StatusDetail {
    let mut d = StatusDetail {
        uid: 0,
        swap_kb: 0,
        cpus_allowed: String::new(),
        vol_ctxt: 0,
        nonvol_ctxt: 0,
    };
    for line in raw.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"Uid:") {
            if let Some(tok) = rest.split(|&b| b == b' ' || b == b'\t').find(|s| !s.is_empty()) {
                d.uid = parse_u64(tok).unwrap_or(0) as u32;
            }
        } else if let Some(rest) = line.strip_prefix(b"VmSwap:") {
            if let Some(tok) = rest.split(|&b| b == b' ' || b == b'\t').find(|s| !s.is_empty()) {
                d.swap_kb = parse_u64(tok).unwrap_or(0);
            }
        } else if let Some(rest) = line.strip_prefix(b"Cpus_allowed_list:") {
            d.cpus_allowed = String::from_utf8_lossy(rest).trim().to_owned();
        } else if d.cpus_allowed.is_empty() {
            if let Some(rest) = line.strip_prefix(b"Cpus_allowed:") {
                d.cpus_allowed = String::from_utf8_lossy(rest).trim().to_owned();
            }
        } else if let Some(rest) = line.strip_prefix(b"voluntary_ctxt_switches:") {
            if let Some(tok) = rest.split(|&b| b == b' ' || b == b'\t').find(|s| !s.is_empty()) {
                d.vol_ctxt = parse_u64(tok).unwrap_or(0);
            }
        } else if let Some(rest) = line.strip_prefix(b"nonvoluntary_ctxt_switches:") {
            if let Some(tok) = rest.split(|&b| b == b' ' || b == b'\t').find(|s| !s.is_empty()) {
                d.nonvol_ctxt = parse_u64(tok).unwrap_or(0);
            }
        }
    }
    d
}

fn extract_cmdline_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let slice = &raw[..end];
    if slice.is_empty() {
        return String::new();
    }
    let trimmed = String::from_utf8_lossy(slice).trim().to_owned();
    if trimmed.len() > 96 {
        trimmed[..96].to_owned()
    } else {
        trimmed
    }
}

fn extract_cmdline_full(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len().min(256));
    for &b in raw.iter().take(256) {
        if b == 0 {
            if !out.is_empty() && *out.last().unwrap() != b' ' {
                out.push(b' ');
            }
        } else {
            out.push(b);
        }
    }
    String::from_utf8_lossy(&out).trim().to_owned()
}

fn read_total_cpu_ticks(io_buf: &mut [u8]) -> u64 {
    let fd = open_ro(b"/proc/stat\0");
    if fd < 0 {
        return 0;
    }
    let sum = pread_zero(fd, io_buf).map_or(0, |raw| {
        let first_line = raw.split(|&b| b == b'\n').next().unwrap_or(b"");
        let mut total = 0u64;
        for tok in first_line.split(|&b| b == b' ').filter(|s| !s.is_empty()).skip(1) {
            total = total.saturating_add(parse_u64(tok).unwrap_or(0));
        }
        total
    });
    close_fd(fd);
    sum
}

fn read_file_into<'a>(path_nul: &[u8], io_buf: &'a mut [u8]) -> Option<&'a [u8]> {
    let fd = open_ro(path_nul);
    if fd < 0 {
        return None;
    }
    let len = pread_zero(fd, io_buf).map(|s| s.len());
    close_fd(fd);
    len.map(|n| &io_buf[..n])
}

fn read_trimmed_string(pid: u32, leaf: &[u8], path_buf: &mut [u8; 64], io_buf: &mut [u8]) -> String {
    let plen = fmt_proc_file(pid, leaf, path_buf);
    read_file_into(&path_buf[..plen], io_buf)
        .map(|b| String::from_utf8_lossy(b).trim().to_owned())
        .unwrap_or_default()
}

fn fmt_proc_file(pid: u32, leaf: &[u8], out: &mut [u8; 64]) -> usize {
    let mut pos = 0usize;
    let prefix = b"/proc/";
    out[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();

    let mut tmp = [0u8; 12];
    let mut n = 0usize;
    let mut v = pid;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
    }
    while n > 0 {
        n -= 1;
        out[pos] = tmp[n];
        pos += 1;
    }
    out[pos] = b'/';
    pos += 1;
    out[pos..pos + leaf.len()].copy_from_slice(leaf);
    pos += leaf.len();
    out[pos] = 0;
    pos + 1
}
