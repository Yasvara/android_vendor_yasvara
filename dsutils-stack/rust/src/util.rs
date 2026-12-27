// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Subsystem H: Memory, Strings, MAC, Bitops, Timers, Logging, Process, Capabilities & Exec
//! (23 exports; the remaining 3 variadic logging exports live in `cpp/dsutils_shim.c`).

use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_long, c_uint, c_void};
use core::ptr;

use crate::abi::{DsExecOpts, Timespec};
use crate::neon;
use crate::sys::{
    self, CapUserData, CapUserHeader, PollFd, CLOCK_MONOTONIC, EAGAIN, EINTR,
    LINUX_CAPABILITY_VERSION_3, O_APPEND, O_CLOEXEC, O_CREAT, O_NONBLOCK, O_RDONLY, O_WRONLY,
    POLLERR, POLLHUP, POLLIN, POLLNVAL, PR_CAPBSET_DROP, PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER,
    PR_SET_KEEPCAPS, SIGKILL, SYS_CAPGET, SYS_CAPSET, WNOHANG,
};

const NSEC_PER_SEC: c_long = 1_000_000_000;

// ============================================================================
// Memory, Strings, Conversion & Bitops
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn ds_malloc(size: usize) -> *mut c_void {
    sys::malloc(size)
}

#[no_mangle]
pub unsafe extern "C" fn ds_free(ptr_val: *mut c_void) {
    if !ptr_val.is_null() {
        sys::free(ptr_val);
    }
}

#[no_mangle]
pub unsafe extern "C" fn ds_strdup(s: *const c_char) -> *mut c_char {
    if s.is_null() {
        return ptr::null_mut();
    }
    let n = sys::strlen(s);
    let p = sys::malloc(n + 1) as *mut c_char;
    if !p.is_null() {
        let _ = sys::memcpy(p.cast(), s.cast(), n + 1);
    }
    p
}

#[no_mangle]
pub unsafe extern "C" fn ds_strndup(s: *const c_char, max: usize) -> *mut c_char {
    if s.is_null() {
        return ptr::null_mut();
    }
    let n = sys::strnlen(s, max);
    let p = sys::malloc(n + 1) as *mut c_char;
    if !p.is_null() {
        if n > 0 {
            let _ = sys::memcpy(p.cast(), s.cast(), n);
        }
        *p.add(n) = 0;
    }
    p
}

#[no_mangle]
pub unsafe extern "C" fn ds_memscpy(
    dst: *mut c_void,
    dst_size: usize,
    src: *const c_void,
    src_size: usize,
) -> usize {
    if dst.is_null() || src.is_null() {
        return 0;
    }
    let n = src_size.min(dst_size);
    if n > 0 {
        let _ = sys::memcpy(dst, src, n);
    }
    n
}

/// Ghidra-verified `ds_atoi` (`libqmi_client_qmux.so` HOT PATH):
/// Returns `-1` on `NULL` or when `atoi(s) == 0` and `s` contains no ASCII digit `'0'..='9'`.
#[no_mangle]
pub unsafe extern "C" fn ds_atoi(s: *const c_char) -> c_int {
    if s.is_null() {
        return -1;
    }
    let v = sys::atoi(s);
    if v != 0 {
        return v;
    }
    let mut p = s as *const u8;
    loop {
        let b = *p;
        if b == 0 {
            return -1;
        }
        if b.wrapping_sub(b'0') < 10 {
            return 0;
        }
        p = p.add(1);
    }
}

/// Single-instruction ARM64 `cnt` popcount (`u32::count_ones`).
#[no_mangle]
pub extern "C" fn ds_get_num_bits_set_count(val: c_uint) -> c_int {
    neon::popcount_u32(val)
}

#[no_mangle]
pub extern "C" fn ds_hex_to_dec(c: c_char) -> c_int {
    neon::hex_to_dec_scalar(c as u8)
}

/// NEON128-accelerated MAC address parser (rejects all-zero MAC, returns `1` on success, `0` on error).
#[no_mangle]
pub unsafe extern "C" fn ds_mac_addr_pton(str_ptr: *const c_char, mac: *mut u8) -> c_int {
    if !mac.is_null() {
        ptr::write_bytes(mac, 0, 6);
    }
    if str_ptr.is_null() || mac.is_null() {
        return 0;
    }
    if sys::strnlen(str_ptr, 17) < 17 {
        return 0;
    }
    let bytes = &*(str_ptr as *const [u8; 17]);
    match neon::mac_addr_pton(bytes) {
        Some(parsed) => {
            ptr::copy_nonoverlapping(parsed.as_ptr(), mac, 6);
            1
        }
        None => 0,
    }
}

/// NEON128-accelerated MAC address formatter (`"%02x:%02x:%02x:%02x:%02x:%02x"`, 18 bytes).
#[no_mangle]
pub unsafe extern "C" fn ds_mac_addr_ntop(mac: *const u8, out_str: *mut c_char) {
    if out_str.is_null() {
        return;
    }
    let out = &mut *(out_str as *mut [u8; 18]);
    if mac.is_null() {
        *out = [0u8; 18];
        return;
    }
    let m = &*(mac as *const [u8; 6]);
    neon::mac_addr_ntop(m, out);
}

// ============================================================================
// Tracing & Logging Controls (non-variadic exports)
// ============================================================================

#[no_mangle]
pub extern "C" fn ds_trace_marker_write() {}

#[no_mangle]
pub unsafe extern "C" fn ds_log_init(fp: *mut c_void) {
    if !fp.is_null() {
        ptr::write_volatile(&raw mut sys::ds_logFp, fp);
    }
}

#[no_mangle]
pub unsafe extern "C" fn ds_log_init2() {
    let err_fp = ptr::read_volatile(&raw const sys::stderr);
    if !err_fp.is_null() {
        ptr::write_volatile(&raw mut sys::ds_logFp, err_fp);
    }
}

#[inline]
fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

#[no_mangle]
pub unsafe extern "C" fn ds_log_set_mask(token: *const c_char) {
    if token.is_null() {
        return;
    }
    let len = sys::strnlen(token, 32);
    let slice = core::slice::from_raw_parts(token as *const u8, len);
    let bit = if eq_ignore_ascii_case(slice, b"qxdm") {
        1u32
    } else if eq_ignore_ascii_case(slice, b"adb") {
        2u32
    } else if eq_ignore_ascii_case(slice, b"stdout") {
        4u32
    } else {
        0u32
    };
    if bit != 0 {
        let cur = ptr::read_volatile(&raw const sys::ds_log_mask);
        ptr::write_volatile(&raw mut sys::ds_log_mask, cur | bit);
    }
}

#[no_mangle]
pub unsafe extern "C" fn ds_log_multicast_init() {
    let mut prop = [0u8; 92];
    let len = sys::get_system_property(b"persist.vendor.net.logmask\0", &mut prop);
    let src: &[u8] = if len > 0 { &prop[..len] } else { b"QXDM" };

    let mut count = 0usize;
    for part in src.split(|&b| b == b':') {
        if count >= 3 {
            break;
        }
        if !part.is_empty() && part.len() < 32 {
            let mut tok = [0u8; 32];
            tok[..part.len()].copy_from_slice(part);
            tok[part.len()] = 0;
            ds_log_set_mask(tok.as_ptr() as *const c_char);
        }
        count += 1;
    }
}

// ============================================================================
// Timer, Process & Capabilities
// ============================================================================

/// By-value `struct timespec` subtraction (`end - start`) matching AArch64 `(x0, x1)` ABI.
#[no_mangle]
pub extern "C" fn ds_time_diff(end: Timespec, start: Timespec) -> Timespec {
    if end.tv_nsec < start.tv_nsec {
        Timespec {
            tv_sec: end.tv_sec.wrapping_sub(start.tv_sec).wrapping_sub(1),
            tv_nsec: end.tv_nsec.wrapping_add(NSEC_PER_SEC).wrapping_sub(start.tv_nsec),
        }
    } else {
        Timespec {
            tv_sec: end.tv_sec.wrapping_sub(start.tv_sec),
            tv_nsec: end.tv_nsec.wrapping_sub(start.tv_nsec),
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn ds_get_proc_name(pid: c_int, name: *mut c_char, name_len: c_int) -> c_int {
    if pid <= 0 || name.is_null() || name_len <= 0 {
        return 1;
    }

    // Format `/proc/<pid>/cmdline` without std formatting.
    let mut path = [0u8; 40];
    let prefix = b"/proc/";
    let suffix = b"/cmdline\0";
    let mut pos = 0usize;
    path[..prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();

    let mut digits = [0u8; 12];
    let mut dlen = 0usize;
    let mut v = pid as u32;
    while v > 0 {
        digits[dlen] = b'0' + (v % 10) as u8;
        v /= 10;
        dlen += 1;
    }
    for i in (0..dlen).rev() {
        path[pos] = digits[i];
        pos += 1;
    }
    path[pos..pos + suffix.len()].copy_from_slice(suffix);

    let fd = sys::open(path.as_ptr() as *const c_char, O_RDONLY | O_CLOEXEC);
    if fd < 0 {
        return 1;
    }
    let mut buf = [0u8; 50];
    let n = sys::read(fd, buf.as_mut_ptr().cast(), 49);
    let _ = sys::close(fd);
    if n <= 0 {
        return 1;
    }
    buf[n as usize] = 0;

    // Stop at first NUL (argv[0]).
    let arg0_len = buf[..n as usize]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(n as usize);
    let arg0 = &buf[..arg0_len];

    let base = match arg0.iter().rposition(|&b| b == b'/') {
        Some(idx) => &arg0[idx + 1..],
        None => arg0,
    };

    let copy_len = base.len().min((name_len as usize) - 1);
    if copy_len > 0 {
        ptr::copy_nonoverlapping(base.as_ptr(), name as *mut u8, copy_len);
    }
    *name.add(copy_len) = 0;
    0
}

#[no_mangle]
pub unsafe extern "C" fn ds_daemonize() -> c_int {
    let pid = sys::fork();
    if pid < 0 {
        return -1;
    }
    if pid > 0 {
        sys::exit(0);
    }
    if sys::setsid() < 0 {
        return -1;
    }
    let _ = sys::umask(0);
    if sys::chdir(b"/\0".as_ptr() as *const c_char) < 0 {
        return -1;
    }
    let devnull = b"/dev/null\0".as_ptr() as *const c_char;
    let r_mode = b"r\0".as_ptr() as *const c_char;
    let w_mode = b"w\0".as_ptr() as *const c_char;
    let in_fp = ptr::read_volatile(&raw const sys::stdin);
    let out_fp = ptr::read_volatile(&raw const sys::stdout);
    let err_fp = ptr::read_volatile(&raw const sys::stderr);
    if !in_fp.is_null() {
        let _ = sys::freopen(devnull, r_mode, in_fp);
    }
    if !out_fp.is_null() {
        let _ = sys::freopen(devnull, w_mode, out_fp);
    }
    if !err_fp.is_null() {
        let _ = sys::freopen(devnull, w_mode, err_fp);
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn ds_change_user_cap(uid: c_uint, gid: c_uint, cap_mask: u64) -> c_int {
    if (uid as c_int) <= 0 || cap_mask == 0 {
        return -1;
    }

    if sys::prctl(PR_SET_KEEPCAPS, 1usize, 0usize, 0usize, 0usize) < 0 {
        return -1;
    }

    // Preserve requested caps plus CAP_SETGID(6) & CAP_SETUID(7) (0xc0) until setuid completes.
    let keep_mask = cap_mask | 0xC0u64;
    for cap in 0u32..=40u32 {
        if ((keep_mask >> cap) & 1) == 0 {
            let _ = sys::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, cap as usize, 0usize, 0usize);
            let _ = sys::prctl(PR_CAPBSET_DROP, cap as usize, 0usize, 0usize, 0usize);
        }
    }

    if gid != u32::MAX && sys::setgid(gid) < 0 {
        return -1;
    }

    let old_uid = sys::getuid();
    if sys::setuid(uid) < 0 {
        let _ = sys::setuid(old_uid);
        return -1;
    }

    let mut hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    if sys::syscall(SYS_CAPGET, &mut hdr as *mut CapUserHeader, data.as_mut_ptr()) < 0 {
        return -1;
    }

    let masked = cap_mask & ((1u64 << 41) - 1);
    data[0].effective = masked as u32;
    data[0].permitted = masked as u32;
    data[0].inheritable = 0;
    data[1].effective = (masked >> 32) as u32;
    data[1].permitted = (masked >> 32) as u32;
    data[1].inheritable = 0;

    if sys::syscall(SYS_CAPSET, &hdr as *const CapUserHeader, data.as_ptr()) < 0 {
        return -1;
    }
    0
}

// ============================================================================
// Command Execution (`ds_system_call*`, `ds_exec`)
// ============================================================================

/// Ghidra-verified `ds_system_call` (PROP-ONLY `qti`): validates `strlen(cmd) == cmd_len`,
/// runs `popen(cmd, "we")` + `pclose()`.
#[no_mangle]
pub unsafe extern "C" fn ds_system_call(cmd: *const c_char, cmd_len: c_uint) -> c_int {
    if cmd.is_null() {
        return -1;
    }
    if sys::strlen(cmd) != cmd_len as usize {
        return -1;
    }
    let stream = sys::popen(cmd, b"we\0".as_ptr() as *const c_char);
    if stream.is_null() {
        return -1;
    }
    let _ = sys::pclose(stream);
    0
}

/// Resolve command allowlist / wrapper rewrite matching Ghidra `@0x14a18`.
pub fn resolve_allowed_command(first_token: &[u8]) -> Option<&'static [u8]> {
    match first_token {
        b"iptables" => Some(b"/system/bin/iptables-wrapper-1.0\0"),
        b"ip6tables" => Some(b"/system/bin/ip6tables-wrapper-1.0\0"),
        b"ip" => Some(b"/system/bin/ip-wrapper-1.0\0"),
        b"ndc" => Some(b"/system/bin/ndc-wrapper-1.0\0"),
        b"tc" => Some(b"/system/bin/tc-wrapper-1.0\0"),
        b"echo" => Some(b"/system/bin/echo\0"),
        b"sleep" => Some(b"/system/bin/sleep\0"),
        _ => None,
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn monotonic_ms() -> i64 {
    let mut ts = Timespec::default();
    if unsafe { sys::clock_gettime(CLOCK_MONOTONIC, &mut ts) } == 0 {
        (ts.tv_sec as i64)
            .saturating_mul(1000)
            .saturating_add((ts.tv_nsec as i64) / 1_000_000)
    } else {
        0
    }
}

/// Ghidra-verified `ds_exec`:
/// Return codes: `0`=OK, `1`=bad args, `2`=internal error, `3`=timeout,
/// `4`=non-zero child exit, `5`=waitpid mismatch, `6`=unknown command.
#[no_mangle]
pub unsafe extern "C" fn ds_exec(
    cmd: *const c_char,
    opts_ptr: *mut DsExecOpts,
    cmd_len: c_int,
) -> c_int {
    if cmd.is_null() || cmd_len <= 0 {
        return 1;
    }

    let opts = if opts_ptr.is_null() {
        DsExecOpts::default()
    } else {
        ptr::read(opts_ptr)
    };

    let actual_len = sys::strnlen(cmd, cmd_len as usize);
    if actual_len == 0 {
        return 1;
    }
    let raw = core::slice::from_raw_parts(cmd as *const u8, actual_len);

    // Tokenize whitespace-delimited command into up to 63 arguments.
    let mut owned_buf: Vec<u8> = Vec::with_capacity(actual_len + 1);
    owned_buf.extend_from_slice(raw);
    owned_buf.push(0);

    let mut token_ranges: Vec<(usize, usize)> = Vec::with_capacity(16);
    let mut i = 0usize;
    while i < actual_len && token_ranges.len() < 63 {
        while i < actual_len && matches!(owned_buf[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= actual_len {
            break;
        }
        let start = i;
        while i < actual_len && !matches!(owned_buf[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        owned_buf[i] = 0;
        token_ranges.push((start, i));
        i += 1;
    }

    if token_ranges.is_empty() {
        return 1;
    }

    let (t0_start, t0_end) = token_ranges[0];
    let first_tok = &owned_buf[t0_start..t0_end];

    let exec_path_ptr: *const c_char = if let Some(rewritten) = resolve_allowed_command(first_tok) {
        rewritten.as_ptr() as *const c_char
    } else if contains_subslice(first_tok, b"/system/bin") {
        owned_buf[t0_start..].as_ptr() as *const c_char
    } else {
        return 6; // DS_EXEC_UNKNOWN_CMD
    };

    let mut argv: [*const c_char; 64] = [ptr::null(); 64];
    argv[0] = exec_path_ptr;
    for (idx, &(s, _)) in token_ranges.iter().enumerate().skip(1) {
        argv[idx] = owned_buf[s..].as_ptr() as *const c_char;
    }
    argv[token_ranges.len()] = ptr::null();

    let mut out_pipe = [-1i32; 2];
    let mut err_pipe = [-1i32; 2];
    if sys::pipe2(out_pipe.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) != 0 {
        return 2;
    }
    if sys::pipe2(err_pipe.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) != 0 {
        let _ = sys::close(out_pipe[0]);
        let _ = sys::close(out_pipe[1]);
        return 2;
    }

    let pid = sys::fork();
    if pid < 0 {
        let _ = sys::close(out_pipe[0]);
        let _ = sys::close(out_pipe[1]);
        let _ = sys::close(err_pipe[0]);
        let _ = sys::close(err_pipe[1]);
        return 2;
    }

    if pid == 0 {
        // Child process: wire stdout/stderr pipes according to opts.
        let _ = sys::close(out_pipe[0]);
        let _ = sys::close(err_pipe[0]);
        if opts.stderr_to_stdout != 0 {
            let _ = sys::dup2(out_pipe[1], 1);
            let _ = sys::dup2(out_pipe[1], 2);
        } else if opts.stdout_to_stderr != 0 {
            let _ = sys::dup2(err_pipe[1], 1);
            let _ = sys::dup2(err_pipe[1], 2);
        } else {
            let _ = sys::dup2(out_pipe[1], 1);
            let _ = sys::dup2(err_pipe[1], 2);
        }
        let _ = sys::close(out_pipe[1]);
        let _ = sys::close(err_pipe[1]);
        let _ = sys::execv(exec_path_ptr, argv.as_ptr());
        sys::_exit(127);
    }

    // Parent process: close write ends, poll read ends until EOF or timeout.
    let _ = sys::close(out_pipe[1]);
    let _ = sys::close(err_pipe[1]);

    let timeout_ms: i64 = (opts.timeout.tv_sec as i64)
        .saturating_mul(1000)
        .saturating_add((opts.timeout.tv_usec as i64) / 1000);
    let has_timeout = timeout_ms > 0;
    let deadline_ms = monotonic_ms().saturating_add(timeout_ms);

    let mut out_written = 0usize;
    let mut err_written = 0usize;
    let out_cap = if opts.stdout_buf.is_null() || opts.stdout_len == 0 {
        0
    } else {
        (opts.stdout_len as usize) - 1
    };
    let err_cap = if opts.stderr_buf.is_null() || opts.stderr_len == 0 {
        0
    } else {
        (opts.stderr_len as usize) - 1
    };

    let mut fds = [
        PollFd {
            fd: out_pipe[0],
            events: POLLIN,
            revents: 0,
        },
        PollFd {
            fd: err_pipe[0],
            events: POLLIN,
            revents: 0,
        },
    ];
    let mut open_fds = 2usize;
    let mut timed_out = false;
    let mut scratch = [0u8; 256];

    while open_fds > 0 {
        let wait_ms = if has_timeout {
            let rem = deadline_ms.saturating_sub(monotonic_ms());
            if rem <= 0 {
                if opts.timeout_action == 2 {
                    -1
                } else {
                    timed_out = true;
                    break;
                }
            } else {
                rem.min(c_int::MAX as i64) as c_int
            }
        } else {
            -1
        };

        let prc = sys::poll(fds.as_mut_ptr(), fds.len(), wait_ms);
        if prc < 0 {
            if sys::last_errno() == EINTR {
                continue;
            }
            break;
        }
        if prc == 0 {
            if opts.timeout_action == 2 {
                continue;
            }
            timed_out = true;
            break;
        }

        for idx in 0..2 {
            if fds[idx].fd < 0 {
                continue;
            }
            if (fds[idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
                loop {
                    let n = sys::read(fds[idx].fd, scratch.as_mut_ptr().cast(), scratch.len());
                    if n > 0 {
                        let got = n as usize;
                        if idx == 0 && out_written < out_cap {
                            let take = got.min(out_cap - out_written);
                            ptr::copy_nonoverlapping(
                                scratch.as_ptr(),
                                (opts.stdout_buf as *mut u8).add(out_written),
                                take,
                            );
                            out_written += take;
                        } else if idx == 1 && err_written < err_cap {
                            let take = got.min(err_cap - err_written);
                            ptr::copy_nonoverlapping(
                                scratch.as_ptr(),
                                (opts.stderr_buf as *mut u8).add(err_written),
                                take,
                            );
                            err_written += take;
                        }
                    } else if n == 0 {
                        let _ = sys::close(fds[idx].fd);
                        fds[idx].fd = -1;
                        open_fds -= 1;
                        break;
                    } else {
                        let e = sys::last_errno();
                        if e == EINTR {
                            continue;
                        }
                        if e == EAGAIN {
                            break;
                        }
                        let _ = sys::close(fds[idx].fd);
                        fds[idx].fd = -1;
                        open_fds -= 1;
                        break;
                    }
                }
            }
        }
    }

    for f in &mut fds {
        if f.fd >= 0 {
            let _ = sys::close(f.fd);
            f.fd = -1;
        }
    }

    if !opts.stdout_buf.is_null() && opts.stdout_len > 0 {
        *opts.stdout_buf.add(out_written) = 0;
    }
    if !opts.stderr_buf.is_null() && opts.stderr_len > 0 {
        *opts.stderr_buf.add(err_written) = 0;
    }

    if !opts.outfile.is_null() && out_written > 0 {
        let ofd = sys::open(
            opts.outfile,
            O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC,
            0o644u32,
        );
        if ofd >= 0 {
            let _ = sys::write(ofd, opts.stdout_buf.cast(), out_written);
            let _ = sys::close(ofd);
        }
    }

    if timed_out {
        if opts.timeout_action == 0 {
            let _ = sys::kill(pid, SIGKILL);
            let mut st = 0;
            let _ = sys::waitpid(pid, &mut st, 0);
        } else {
            let mut st = 0;
            let _ = sys::waitpid(pid, &mut st, WNOHANG);
        }
        return 3;
    }

    let mut status: c_int = 0;
    let wpid = loop {
        let r = sys::waitpid(pid, &mut status, 0);
        if r < 0 && sys::last_errno() == EINTR {
            continue;
        }
        break r;
    };
    if wpid != pid {
        return 5;
    }

    // POSIX WIFEXITED(s) == ((s & 0x7f) == 0), WEXITSTATUS(s) == ((s >> 8) & 0xff).
    let exit_code = if (status & 0x7f) == 0 {
        (status >> 8) & 0xff
    } else {
        -1
    };
    if !opts.rc.is_null() {
        *opts.rc = exit_code;
    }
    if exit_code == 0 {
        0
    } else {
        4
    }
}

#[no_mangle]
pub unsafe extern "C" fn ds_system_call2(
    cmd: *const c_char,
    cmd_len: c_uint,
    log_cmd: bool,
) -> c_int {
    if cmd.is_null() || cmd_len == 0 {
        return -1;
    }
    let mut opts = DsExecOpts {
        cmd_debug: if log_cmd { 6 } else { 0 },
        ..DsExecOpts::default()
    };
    if ds_exec(cmd, &mut opts, cmd_len as c_int) == 0 {
        0
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn ds_system_call3(
    cmd: *const c_char,
    cmd_len: c_uint,
    out_buf: *mut c_char,
    out_len: c_uint,
    log_cmd: bool,
) -> c_int {
    if cmd.is_null() || cmd_len == 0 {
        return -1;
    }
    let mut buf = [0u8; 512];
    let copy_len = sys::strnlen(cmd, (cmd_len as usize).min(buf.len() - 1));
    ptr::copy_nonoverlapping(cmd as *const u8, buf.as_mut_ptr(), copy_len);
    buf[copy_len] = 0;

    let mut opts = DsExecOpts {
        stdout_buf: out_buf,
        stdout_len: out_len,
        stderr_to_stdout: 1,
        cmd_debug: if log_cmd { 6 } else { 0 },
        ..DsExecOpts::default()
    };
    if ds_exec(buf.as_ptr() as *const c_char, &mut opts, buf.len() as c_int) == 0 {
        0
    } else {
        -1
    }
}
