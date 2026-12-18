// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

use std::ffi::{c_char, CString};
use std::fs;
use std::mem;
use std::os::unix::io::RawFd;

use yasvara_qrtr::log::Logger;
use yasvara_qrtr::sys::{
    self, OwnedFd, AF_UNIX, EAGAIN, EINTR, EWOULDBLOCK, MSG_DONTWAIT, SOCK_CLOEXEC, SOCK_DGRAM,
    SOCK_NONBLOCK,
};

use crate::state::XtraDataStatus;

static LOG: Logger = Logger::new("yasvara-xtra");

pub const SOCKET_XTRA_PATH: &str = "/dev/socket/location/xtra/socket_xtra";
pub const SOCKET_HAL_PATH: &str = "/dev/socket/location/socket_hal";
pub const NETWORK_UNSPECIFIED: u64 = 0;

extern "C" {
    fn chmod(path: *const c_char, mode: u32) -> std::ffi::c_int;
}

#[repr(C)]
struct SockAddrUn {
    sun_family: u16,
    sun_path: [u8; 108],
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HalNetworkHandle {
    pub handle: u64,
    pub net_type: u32,
}

#[derive(Clone, Debug, Default)]
pub struct SystemStatus {
    pub gps_lock: i32,
    pub connections: u64,
    pub connectivity_known: bool,
    pub xtra_throttle: bool,
    pub net_handles: [HalNetworkHandle; 10],
    pub preferred_net_handle: u64,
}

impl SystemStatus {
    pub fn gps_enabled(&self) -> bool {
        (self.gps_lock & 0x1) == 0
    }

    pub fn has_connectivity(&self) -> bool {
        !self.connectivity_known
            || self.connections != 0
            || self.preferred_net_handle != NETWORK_UNSPECIFIED
    }
}

#[derive(Default)]
pub struct HalIpcEvents {
    pub hal_restarted: bool,
    pub status_updated: bool,
    pub xtra_status_requested: bool,
}

pub struct HalIpc {
    fd: Option<OwnedFd>,
    local_path: String,
    hal_path: String,
    status: SystemStatus,
}

impl HalIpc {
    pub fn new() -> Self {
        Self {
            fd: None,
            local_path: String::new(),
            hal_path: String::new(),
            status: SystemStatus::default(),
        }
    }

    pub fn init(&mut self, local_path: &str, hal_path: &str) -> bool {
        self.close();
        if local_path.len() >= 108 || hal_path.len() >= 108 {
            return false;
        }
        let raw = unsafe { sys::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        let Some(fd) = OwnedFd::from_raw(raw) else {
            return false;
        };

        let mut addr = SockAddrUn {
            sun_family: AF_UNIX as u16,
            sun_path: [0; 108],
        };
        addr.sun_path[..local_path.len()].copy_from_slice(local_path.as_bytes());
        let _ = fs::remove_file(local_path);

        let rc = unsafe {
            sys::bind(
                fd.as_raw(),
                (&addr as *const SockAddrUn).cast(),
                mem::size_of::<SockAddrUn>() as u32,
            )
        };
        if rc != 0 {
            LOG.warn(&format!(
                "HalIpc bind({}) failed errno={}",
                local_path,
                sys::last_errno()
            ));
            return false;
        }

        if let Ok(cpath) = CString::new(local_path) {
            unsafe {
                let _ = chmod(cpath.as_ptr(), 0o660);
            }
        }

        self.fd = Some(fd);
        self.local_path = local_path.to_owned();
        self.hal_path = hal_path.to_owned();
        LOG.info(&format!("HalIpc bound {} -> {}", local_path, hal_path));
        true
    }

    pub fn close(&mut self) {
        self.fd = None;
        if !self.local_path.is_empty() {
            let _ = fs::remove_file(&self.local_path);
            self.local_path.clear();
        }
    }

    pub fn fd(&self) -> Option<RawFd> {
        self.fd.as_ref().map(|f| f.as_raw())
    }

    pub fn status(&self) -> &SystemStatus {
        &self.status
    }

    fn send_datagram(&self, msg: &str) -> bool {
        let Some(ref fd) = self.fd else { return false };
        if self.hal_path.is_empty() || self.hal_path.len() >= 108 {
            return false;
        }
        let mut peer = SockAddrUn {
            sun_family: AF_UNIX as u16,
            sun_path: [0; 108],
        };
        peer.sun_path[..self.hal_path.len()].copy_from_slice(self.hal_path.as_bytes());
        let rc = unsafe {
            sys::sendto(
                fd.as_raw(),
                msg.as_ptr().cast(),
                msg.len(),
                MSG_DONTWAIT,
                (&peer as *const SockAddrUn).cast(),
                mem::size_of::<SockAddrUn>() as u32,
            )
        };
        rc >= 0
    }

    pub fn send_request_status(&self, updated: bool) -> bool {
        let msg = format!("requestStatus {}", if updated { 1 } else { 0 });
        self.send_datagram(&msg)
    }

    pub fn send_xtra_status_update(
        &self,
        enabled: bool,
        data_status: XtraDataStatus,
        valid_hours: u32,
        server_url: Option<&str>,
    ) -> bool {
        let msg = match server_url {
            Some(url) if !url.is_empty() => format!(
                "xtraStatusUpdate {} {} {} {}",
                if enabled { 1 } else { 0 },
                data_status as u8,
                valid_hours,
                url
            ),
            _ => format!(
                "xtraStatusUpdate {} {} {}",
                if enabled { 1 } else { 0 },
                data_status as u8,
                valid_hours
            ),
        };
        self.send_datagram(&msg)
    }

    pub fn handle_readable(&mut self) -> HalIpcEvents {
        let mut events = HalIpcEvents::default();
        let Some(fd) = self.fd() else { return events };
        let mut buf = [0u8; 2048];
        loop {
            let n = unsafe { sys::recv(fd, buf.as_mut_ptr().cast(), buf.len(), MSG_DONTWAIT) };
            if n < 0 {
                let e = sys::last_errno();
                if e == EAGAIN || e == EWOULDBLOCK {
                    break;
                }
                if e == EINTR {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            let slice = &buf[..n as usize];
            let trimmed = slice
                .iter()
                .rposition(|&b| b != 0)
                .map(|i| &slice[..=i])
                .unwrap_or(&[]);
            if let Ok(text) = std::str::from_utf8(trimmed) {
                self.parse_message(text, &mut events);
            }
        }
        events
    }

    pub fn parse_message(&mut self, text: &str, events: &mut HalIpcEvents) {
        if text.starts_with("halinit") {
            events.hal_restarted = true;
            let _ = self.send_request_status(false);
        } else if text.starts_with("getXtraStatus") {
            events.xtra_status_requested = true;
        } else if text.starts_with("gpslock") {
            if let Some(v) = text.split_whitespace().nth(1).and_then(|s| s.parse::<i32>().ok()) {
                self.status.gps_lock = v;
                events.status_updated = true;
            }
        } else if text.starts_with("xtrathrottle") {
            if let Some(v) = text.split_whitespace().nth(1).and_then(|s| s.parse::<i32>().ok()) {
                self.status.xtra_throttle = v != 0;
                events.status_updated = true;
            }
        } else if text.starts_with("connection") {
            let mut lines = text.lines();
            let _ = lines.next();
            self.parse_connections_lines(&mut lines, false);
            events.status_updated = true;
        } else if text.starts_with("respondStatus") {
            let mut lines = text.lines();
            let _ = lines.next();
            if let Some(lock_line) = lines.next() {
                if let Ok(v) = lock_line.trim().parse::<i32>() {
                    self.status.gps_lock = v;
                }
            }
            self.parse_connections_lines(&mut lines, true);
            events.status_updated = true;
        }
    }

    fn parse_connections_lines<'a>(
        &mut self,
        lines: &mut impl Iterator<Item = &'a str>,
        from_respond_status: bool,
    ) {
        if let Some(conn_line) = lines.next() {
            if let Some(v) = parse_u64_radix(conn_line.trim()) {
                self.status.connections = v;
                if !from_respond_status {
                    self.status.connectivity_known = true;
                }
            }
        }
        for i in 0..10 {
            self.status.net_handles[i] = match lines.next() {
                Some(line) => parse_network_handle_line(line),
                None => HalNetworkHandle::default(),
            };
        }
        if from_respond_status {
            let _ = lines.next(); // tac (discarded)
            let _ = lines.next(); // mccmnc (discarded)
            if let Some(known_line) = lines.next() {
                if let Ok(v) = known_line.trim().parse::<i32>() {
                    self.status.connectivity_known = v != 0;
                }
            }
        }
        self.update_preferred_net_handle();
    }

    fn update_preferred_net_handle(&mut self) {
        let mut fallback = NETWORK_UNSPECIFIED;
        let mut wifi = NETWORK_UNSPECIFIED;
        for nh in &self.status.net_handles {
            if nh.handle == NETWORK_UNSPECIFIED {
                continue;
            }
            if fallback == NETWORK_UNSPECIFIED {
                fallback = nh.handle;
            }
            if nh.net_type == 100 {
                wifi = nh.handle;
                break;
            }
        }
        self.status.preferred_net_handle = if wifi != NETWORK_UNSPECIFIED {
            wifi
        } else {
            fallback
        };
    }
}

impl Drop for HalIpc {
    fn drop(&mut self) {
        self.close();
    }
}

fn parse_u64_radix(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn parse_network_handle_line(line: &str) -> HalNetworkHandle {
    let mut parts = line
        .split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ':')
        .filter(|s| !s.is_empty());
    let handle = parts
        .next()
        .and_then(parse_u64_radix)
        .unwrap_or(NETWORK_UNSPECIFIED);
    let net_type = parts
        .next()
        .and_then(parse_u64_radix)
        .map(|v| v as u32)
        .unwrap_or(0);
    HalNetworkHandle { handle, net_type }
}
