// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Full-Rust OSS replacement for Qualcomm xtra-daemon.

mod hal_ipc;
mod net_fetch;
mod qmi_loc;
mod state;

use std::ffi::{c_int, c_long};
use std::os::unix::io::RawFd;
use std::ptr;

use yasvara_qrtr::log::Logger;
use yasvara_qrtr::sys::{
    self, EpollEvent, OwnedFd, Timespec, CLOCK_MONOTONIC, EINTR, EPOLLIN, EPOLL_CLOEXEC,
    EPOLL_CTL_ADD, SIGPIPE,
};

use hal_ipc::{HalIpc, SOCKET_HAL_PATH, SOCKET_XTRA_PATH};
use net_fetch::{fetch_sntp_time, fetch_xtra3_payload};
use qmi_loc::QmiLocClient;
use state::{
    load_gps_conf, Config, StateStore, DEFAULT_VALID_HOURS, GPS_CONF_PATH, STATE_FILE_PATH,
    STATE_TMP_PATH,
};

static LOG: Logger = Logger::new("yasvara-xtra");

const TICK_INTERVAL_SEC: c_long = 15;
const QRTR_RETRY_INTERVAL_MS: u64 = 30_000;
const TFD_NONBLOCK: c_int = 0o0004000;
const TFD_CLOEXEC: c_int = 0o2000000;

const TAG_SIGNAL: u64 = 1;
const TAG_TIMER: u64 = 2;
const TAG_QMI: u64 = 3;
const TAG_HAL: u64 = 4;

#[repr(C)]
struct ITimerSpec {
    it_interval: Timespec,
    it_value: Timespec,
}

extern "C" {
    fn timerfd_create(clockid: c_int, flags: c_int) -> c_int;
    fn timerfd_settime(
        fd: c_int,
        flags: c_int,
        new_value: *const ITimerSpec,
        old_value: *mut ITimerSpec,
    ) -> c_int;
    fn signal(sig: c_int, handler: usize) -> usize;
}

fn add_epoll(epfd: RawFd, fd: RawFd, tag: u64) {
    let mut ev = EpollEvent {
        events: EPOLLIN,
        data: tag,
    };
    unsafe {
        let _ = sys::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev);
    }
}

fn publish_hal_status(hal: &HalIpc, store: &StateStore, cfg: &Config, last_url: &str) {
    let now_sec = sys::realtime_ms() / 1000;
    let st = store.current_status(now_sec);
    let rem = store.remaining_valid_hours(now_sec);
    let enabled = hal.status().gps_enabled();
    let srv = if !last_url.is_empty() {
        Some(last_url)
    } else {
        cfg.xtra_servers.first().map(|s| s.as_str())
    };
    let _ = hal.send_xtra_status_update(enabled, st, rem, srv);
}

fn main() {
    // SIG_IGN = 1 on Linux
    unsafe {
        let _ = signal(SIGPIPE, 1);
    }

    let cfg = load_gps_conf(GPS_CONF_PATH);
    let mut store = StateStore::new();
    let _ = store.load(STATE_FILE_PATH);

    LOG.info(&format!(
        "Yasvara xtra-daemon (Rust) starting (ntp={} xtra={} ca={})",
        cfg.ntp_servers.len(),
        cfg.xtra_servers.len(),
        cfg.ca_path
    ));

    let mut hal = HalIpc::new();
    let _ = hal.init(SOCKET_XTRA_PATH, SOCKET_HAL_PATH);

    let Some(mut qmi) = QmiLocClient::init() else {
        LOG.error("QmiLocClient init failed; exiting");
        std::process::exit(1);
    };

    let tfd_raw = unsafe { timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC) };
    let Some(tfd) = OwnedFd::from_raw(tfd_raw) else {
        LOG.error("timerfd_create failed");
        std::process::exit(1);
    };
    let its = ITimerSpec {
        it_value: Timespec {
            tv_sec: 2,
            tv_nsec: 0,
        },
        it_interval: Timespec {
            tv_sec: TICK_INTERVAL_SEC,
            tv_nsec: 0,
        },
    };
    unsafe {
        let _ = timerfd_settime(tfd.as_raw(), 0, &its, ptr::null_mut());
    }

    let ep_raw = unsafe { sys::epoll_create1(EPOLL_CLOEXEC) };
    let Some(epfd) = OwnedFd::from_raw(ep_raw) else {
        LOG.error("epoll_create1 failed");
        std::process::exit(1);
    };

    let sig_raw = sys::create_shutdown_signalfd();
    let _sigfd = sig_raw.and_then(OwnedFd::from_raw);
    if let Some(sfd) = sig_raw {
        add_epoll(epfd.as_raw(), sfd, TAG_SIGNAL);
    }
    add_epoll(epfd.as_raw(), tfd.as_raw(), TAG_TIMER);
    add_epoll(epfd.as_raw(), qmi.fd(), TAG_QMI);
    if let Some(hfd) = hal.fd() {
        add_epoll(epfd.as_raw(), hfd, TAG_HAL);
        let _ = hal.send_request_status(false);
    }

    let mut pending_time_req = false;
    let mut pending_orbits_req = false;
    let mut inflight_di_sec = cfg.download_interval_sec;
    let mut last_server_url = String::new();
    let mut last_lookup_mono = sys::monotonic_ms();

    let mut events = [EpollEvent::default(); 8];
    loop {
        let n = unsafe { sys::epoll_wait(epfd.as_raw(), events.as_mut_ptr(), 8, -1) };
        if n < 0 {
            if sys::last_errno() == EINTR {
                continue;
            }
            break;
        }

        let mut shutdown = false;
        let mut should_service = false;

        for ev in &events[..n as usize] {
            match ev.data {
                TAG_SIGNAL => {
                    shutdown = true;
                    break;
                }
                TAG_HAL => {
                    let hev = hal.handle_readable();
                    if hev.hal_restarted || hev.xtra_status_requested {
                        publish_hal_status(&hal, &store, &cfg, &last_server_url);
                    }
                    if hev.status_updated {
                        should_service = true;
                    }
                }
                TAG_QMI => {
                    let qev = qmi.handle_readable();
                    let now_sec = sys::realtime_ms() / 1000;
                    if qev.service_online {
                        if store.is_xtra_stale(now_sec) {
                            pending_orbits_req = true;
                        }
                        if cfg.system_time_inject && store.can_fetch_ntp(now_sec) {
                            pending_time_req = true;
                        }
                    }
                    if qev.inject_time_requested {
                        pending_time_req = true;
                    }
                    if qev.inject_orbits_requested {
                        pending_orbits_req = true;
                    }
                    if qev.orbits_inject_done {
                        if qev.orbits_inject_ok {
                            store.record_xtra_success(
                                now_sec,
                                inflight_di_sec,
                                DEFAULT_VALID_HOURS,
                            );
                        } else {
                            store.record_xtra_failure(now_sec);
                        }
                        let _ = store.save(STATE_FILE_PATH, STATE_TMP_PATH);
                        publish_hal_status(&hal, &store, &cfg, &last_server_url);
                    }
                    should_service = true;
                }
                TAG_TIMER => {
                    let mut exp = 0u64;
                    while unsafe { sys::read(tfd.as_raw(), (&mut exp as *mut u64).cast(), 8) } > 0 {
                    }
                    let mono = sys::monotonic_ms();
                    if !qmi.is_connected()
                        && mono.saturating_sub(last_lookup_mono) >= QRTR_RETRY_INTERVAL_MS
                    {
                        last_lookup_mono = mono;
                        let _ = qmi.send_service_lookup();
                    }
                    if qmi.check_injection_timeout(mono) {
                        store.record_xtra_failure(sys::realtime_ms() / 1000);
                        let _ = store.save(STATE_FILE_PATH, STATE_TMP_PATH);
                        publish_hal_status(&hal, &store, &cfg, &last_server_url);
                    }
                    should_service = true;
                }
                _ => {}
            }
        }

        if shutdown {
            break;
        }

        if should_service
            && qmi.is_connected()
            && hal.status().gps_enabled()
            && hal.status().has_connectivity()
        {
            let now_sec = sys::realtime_ms() / 1000;
            let net_handle = hal.status().preferred_net_handle;

            if pending_time_req || (cfg.system_time_inject && store.can_fetch_ntp(now_sec)) {
                let ntp = fetch_sntp_time(&cfg, net_handle);
                if ntp.ok && qmi.inject_utc_time(ntp.utc_ms, ntp.uncertainty_ms) {
                    store.record_ntp_success(sys::realtime_ms() / 1000);
                    let _ = store.save(STATE_FILE_PATH, STATE_TMP_PATH);
                }
                pending_time_req = false;
            }

            if !qmi.is_injecting_orbits() && (pending_orbits_req || store.is_xtra_stale(now_sec)) {
                let eff_throttle = cfg.throttle_enabled || hal.status().xtra_throttle;
                if store.can_download_xtra(now_sec, eff_throttle) {
                    let fetched = fetch_xtra3_payload(&cfg, net_handle);
                    if fetched.ok {
                        inflight_di_sec = if fetched.download_interval_sec > 0 {
                            fetched.download_interval_sec
                        } else {
                            cfg.download_interval_sec
                        };
                        last_server_url = fetched.server_url;
                        if !qmi.start_orbits_injection(fetched.payload) {
                            store.record_xtra_failure(sys::realtime_ms() / 1000);
                            let _ = store.save(STATE_FILE_PATH, STATE_TMP_PATH);
                        }
                    } else {
                        store.record_xtra_failure(sys::realtime_ms() / 1000);
                        let _ = store.save(STATE_FILE_PATH, STATE_TMP_PATH);
                    }
                }
                pending_orbits_req = false;
            }
        }
    }

    let _ = store.save(STATE_FILE_PATH, STATE_TMP_PATH);
    LOG.info("Yasvara xtra-daemon exited cleanly");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hal_ipc::HalIpcEvents;
    use crate::net_fetch::{
        decode_chunked_body, ntp_timestamp_to_utc_ms, parse_url, utc_ms_to_ntp_timestamp,
    };
    use crate::state::XtraDataStatus;

    #[test]
    fn test_state_store_persistence_and_backoff() {
        let dir = std::env::temp_dir().join(format!("yasvara_xtra_test_{}", unsafe { sys::getpid() }));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("state.bin");
        let tmp = dir.join("state.bin.tmp");

        let mut store = StateStore::new();
        assert!(store.is_xtra_stale(1_700_000_000));
        store.record_xtra_success(1_700_000_000, 86400, 72);
        assert_eq!(store.current_status(1_700_000_000), XtraDataStatus::Valid);
        assert_eq!(store.remaining_valid_hours(1_700_000_000), 72);
        assert!(!store.can_download_xtra(1_700_001_000, true));
        assert!(store.save(p.to_str().unwrap(), tmp.to_str().unwrap()));

        let mut loaded = StateStore::new();
        assert!(loaded.load(p.to_str().unwrap()));
        assert_eq!(loaded.remaining_valid_hours(1_700_000_000), 72);

        loaded.record_xtra_failure(1_700_100_000);
        assert!(!loaded.can_download_xtra(1_700_100_010, false));
        assert!(loaded.can_download_xtra(1_700_100_100, false));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_url_parser_and_chunked_decoder() {
        let u = parse_url("https://xtrapath1.izatcloud.net/xtra3grc.bin").unwrap();
        assert!(u.use_tls);
        assert_eq!(u.host, "xtrapath1.izatcloud.net");
        assert_eq!(u.port, "443");
        assert_eq!(u.path, "/xtra3grc.bin");
        assert_eq!(parse_url("ftp://bad.host/x"), None);

        let chunked = b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(chunked), Some(b"hello world".to_vec()));
        assert_eq!(decode_chunked_body(b"FFFFFFFF\r\nshort"), None);
    }

    #[test]
    fn test_sntp_timestamp_roundtrip() {
        let ms = 1_765_000_000_500i64;
        let mut raw = [0u8; 8];
        utc_ms_to_ntp_timestamp(ms, &mut raw);
        let back = ntp_timestamp_to_utc_ms(&raw);
        assert!((back - ms).abs() <= 2);
    }

    #[test]
    fn test_hal_ipc_respond_status_parser() {
        let mut hal = HalIpc::new();
        let mut ev = HalIpcEvents::default();
        let msg = "respondStatus\n0\n0x4\n12345 200\n67890 100\n0 0\n0 0\n0 0\n0 0\n0 0\n0 0\n0 0\n0 0\ntac\nmcc\n1\n";
        hal.parse_message(msg, &mut ev);
        assert!(ev.status_updated);
        assert!(hal.status().gps_enabled());
        assert_eq!(hal.status().preferred_net_handle, 67890); // prefers Wi-Fi type 100
    }
}
