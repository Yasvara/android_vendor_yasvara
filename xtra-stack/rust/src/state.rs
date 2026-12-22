// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::mem;
use std::os::unix::fs::OpenOptionsExt;

use yasvara_qrtr::sys;

pub const GPS_CONF_PATH: &str = "/vendor/etc/gps.conf";
pub const STATE_FILE_PATH: &str = "/data/vendor/location/xtra/state.bin";
pub const STATE_TMP_PATH: &str = "/data/vendor/location/xtra/state.bin.tmp";

pub const DEFAULT_DOWNLOAD_INTERVAL_SEC: u32 = 24 * 3600;
pub const MIN_DOWNLOAD_INTERVAL_SEC: u32 = 3600;
pub const MAX_DOWNLOAD_INTERVAL_SEC: u32 = 168 * 3600;
pub const DEFAULT_VALID_HOURS: u32 = 72;
pub const MIN_NTP_INTERVAL_SEC: u64 = 1800;
pub const MIN_RETRY_BACKOFF_SEC: u32 = 60;
pub const MAX_RETRY_BACKOFF_SEC: u32 = 3600;

const STATE_MAGIC: u32 = 0x5958_5452; // "YXTR"
const STATE_VERSION: u16 = 1;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XtraDataStatus {
    Unknown = 0,
    NotAvail = 1,
    NotValid = 2,
    Valid = 3,
}

impl XtraDataStatus {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::NotAvail,
            2 => Self::NotValid,
            3 => Self::Valid,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub ntp_servers: Vec<String>,
    pub xtra_servers: Vec<String>,
    pub ca_path: String,
    pub system_time_inject: bool,
    pub throttle_enabled: bool,
    pub download_interval_sec: u32,
    pub debug_level: i32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            ntp_servers: Vec::new(),
            xtra_servers: Vec::new(),
            ca_path: "/apex/com.android.conscrypt/cacerts".to_owned(),
            system_time_inject: true,
            throttle_enabled: true,
            download_interval_sec: DEFAULT_DOWNLOAD_INTERVAL_SEC,
            debug_level: 3,
        }
    }
}

pub fn load_gps_conf(path: &str) -> Config {
    let mut cfg = Config::default();
    let mut ntp = [String::new(), String::new(), String::new()];
    let mut xtra = [String::new(), String::new(), String::new()];

    if let Ok(content) = fs::read_to_string(path) {
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("");
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if key.is_empty() || val.is_empty() {
                continue;
            }
            match key {
                "NTP_SERVER" => ntp[0] = val.to_owned(),
                "NTP_SERVER_2" => ntp[1] = val.to_owned(),
                "NTP_SERVER_3" => ntp[2] = val.to_owned(),
                "XTRA_SERVER_1" => xtra[0] = val.to_owned(),
                "XTRA_SERVER_2" => xtra[1] = val.to_owned(),
                "XTRA_SERVER_3" => xtra[2] = val.to_owned(),
                "XTRA_CA_PATH" => cfg.ca_path = val.to_owned(),
                "XTRA_SYSTEM_TIME_INJECT" => {
                    cfg.system_time_inject = val.parse::<i64>().unwrap_or(1) != 0;
                }
                "XTRA_THROTTLE_ENABLED" => {
                    cfg.throttle_enabled = val.parse::<i64>().unwrap_or(1) != 0;
                }
                "XTRA_DOWNLOAD_INTERVAL" => {
                    if let Ok(hours) = val.parse::<u32>() {
                        if (1..=168).contains(&hours) {
                            cfg.download_interval_sec = hours * 3600;
                        }
                    }
                }
                "DEBUG_LEVEL" => {
                    if let Ok(lvl) = val.parse::<i32>() {
                        if (0..=6).contains(&lvl) {
                            cfg.debug_level = lvl;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for s in ntp {
        if !s.is_empty() && !cfg.ntp_servers.contains(&s) {
            cfg.ntp_servers.push(s);
        }
    }
    if cfg.ntp_servers.is_empty() {
        cfg.ntp_servers = vec![
            "id.pool.ntp.org".to_owned(),
            "asia.pool.ntp.org".to_owned(),
            "time.xtracloud.net".to_owned(),
        ];
    }

    for s in xtra {
        if !s.is_empty() && !cfg.xtra_servers.contains(&s) {
            cfg.xtra_servers.push(s);
        }
    }
    if cfg.xtra_servers.is_empty() {
        cfg.xtra_servers = vec![
            "https://path1.xtracloud.net/xtra3Mgrbeji.bin".to_owned(),
            "https://path2.xtracloud.net/xtra3Mgrbeji.bin".to_owned(),
            "https://path3.xtracloud.net/xtra3Mgrbeji.bin".to_owned(),
        ];
    }

    cfg
}

/// 56-byte binary-compatible persistent state matching C++ `PersistentState`.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct PersistentState {
    pub magic: u32,
    pub version: u16,
    pub xtra_data_status: u8,
    pub reserved0: u8,
    pub last_xtra_download_utc_sec: i64,
    pub last_xtra_inject_utc_sec: i64,
    pub last_ntp_inject_utc_sec: i64,
    pub next_retry_utc_sec: i64,
    pub download_interval_sec: u32,
    pub valid_duration_hours: u32,
    pub consecutive_failures: u32,
    pub crc32c: u32,
}

const _: () = assert!(mem::size_of::<PersistentState>() == 56);

impl PersistentState {
    fn to_bytes(&self) -> [u8; 56] {
        let mut out = [0u8; 56];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (self as *const Self).cast::<u8>(),
                out.as_mut_ptr(),
                56,
            );
        }
        out
    }

    fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != 56 {
            return None;
        }
        let mut st = mem::MaybeUninit::<Self>::uninit();
        unsafe {
            std::ptr::copy_nonoverlapping(b.as_ptr(), st.as_mut_ptr().cast::<u8>(), 56);
            Some(st.assume_init())
        }
    }

    fn compute_crc(&self) -> u32 {
        let bytes = self.to_bytes();
        sys::crc32c(0, &bytes[..52])
    }
}

pub struct StateStore {
    state: PersistentState,
}

impl StateStore {
    pub fn new() -> Self {
        let mut s = Self {
            state: Self::default_state(),
        };
        s.state.crc32c = s.state.compute_crc();
        s
    }

    fn default_state() -> PersistentState {
        PersistentState {
            magic: STATE_MAGIC,
            version: STATE_VERSION,
            xtra_data_status: XtraDataStatus::Unknown as u8,
            reserved0: 0,
            last_xtra_download_utc_sec: 0,
            last_xtra_inject_utc_sec: 0,
            last_ntp_inject_utc_sec: 0,
            next_retry_utc_sec: 0,
            download_interval_sec: DEFAULT_DOWNLOAD_INTERVAL_SEC,
            valid_duration_hours: DEFAULT_VALID_HOURS,
            consecutive_failures: 0,
            crc32c: 0,
        }
    }

    pub fn load(&mut self, path: &str) -> bool {
        let Ok(raw) = fs::read(path) else {
            self.state = Self::default_state();
            self.state.crc32c = self.state.compute_crc();
            return false;
        };
        let Some(mut disk) = PersistentState::from_bytes(&raw) else {
            self.state = Self::default_state();
            self.state.crc32c = self.state.compute_crc();
            return false;
        };
        let magic = { disk.magic };
        let ver = { disk.version };
        let crc = { disk.crc32c };
        if magic != STATE_MAGIC || ver != STATE_VERSION || crc != disk.compute_crc() {
            self.state = Self::default_state();
            self.state.crc32c = self.state.compute_crc();
            return false;
        }
        let di = { disk.download_interval_sec };
        if !(MIN_DOWNLOAD_INTERVAL_SEC..=MAX_DOWNLOAD_INTERVAL_SEC).contains(&di) {
            disk.download_interval_sec = DEFAULT_DOWNLOAD_INTERVAL_SEC;
        }
        let vh = { disk.valid_duration_hours };
        if vh == 0 || vh > 168 {
            disk.valid_duration_hours = DEFAULT_VALID_HOURS;
        }
        self.state = disk;
        true
    }

    pub fn save(&self, path: &str, tmp_path: &str) -> bool {
        let mut out = self.state;
        out.magic = STATE_MAGIC;
        out.version = STATE_VERSION;
        out.crc32c = out.compute_crc();
        let bytes = out.to_bytes();

        let Ok(mut f) = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(tmp_path)
        else {
            return false;
        };
        if f.write_all(&bytes).is_err() || f.sync_data().is_err() {
            let _ = fs::remove_file(tmp_path);
            return false;
        }
        drop(f);
        if fs::rename(tmp_path, path).is_err() {
            let _ = fs::remove_file(tmp_path);
            return false;
        }
        true
    }

    pub fn can_download_xtra(&self, now_sec: i64, throttle_enabled: bool) -> bool {
        let next_retry = { self.state.next_retry_utc_sec };
        if now_sec < next_retry {
            return false;
        }
        if !throttle_enabled {
            return true;
        }
        let last_dl = { self.state.last_xtra_download_utc_sec };
        if last_dl <= 0 {
            return true;
        }
        let elapsed = now_sec - last_dl;
        if elapsed < 0 {
            return true;
        }
        let di = { self.state.download_interval_sec };
        let interval = if di >= MIN_DOWNLOAD_INTERVAL_SEC {
            di
        } else {
            DEFAULT_DOWNLOAD_INTERVAL_SEC
        };
        (elapsed as u64) >= (interval as u64)
    }

    pub fn is_xtra_stale(&self, now_sec: i64) -> bool {
        let last_inj = { self.state.last_xtra_inject_utc_sec };
        if last_inj <= 0 {
            return true;
        }
        let elapsed = now_sec - last_inj;
        if elapsed < 0 {
            return true;
        }
        let di = { self.state.download_interval_sec };
        let interval = if di >= MIN_DOWNLOAD_INTERVAL_SEC {
            di
        } else {
            DEFAULT_DOWNLOAD_INTERVAL_SEC
        };
        (elapsed as u64) >= (interval as u64)
    }

    pub fn can_fetch_ntp(&self, now_sec: i64) -> bool {
        let last_ntp = { self.state.last_ntp_inject_utc_sec };
        if last_ntp <= 0 {
            return true;
        }
        let elapsed = now_sec - last_ntp;
        elapsed < 0 || (elapsed as u64) >= MIN_NTP_INTERVAL_SEC
    }

    pub fn remaining_valid_hours(&self, now_sec: i64) -> u32 {
        let last_inj = { self.state.last_xtra_inject_utc_sec };
        let status = { self.state.xtra_data_status };
        if last_inj <= 0 || status != XtraDataStatus::Valid as u8 {
            return 0;
        }
        let vh = { self.state.valid_duration_hours } as i64;
        let expire = last_inj.saturating_add(vh * 3600);
        if now_sec >= expire {
            return 0;
        }
        ((expire - now_sec + 3599) / 3600) as u32
    }

    pub fn current_status(&self, now_sec: i64) -> XtraDataStatus {
        let last_inj = { self.state.last_xtra_inject_utc_sec };
        if last_inj <= 0 {
            return XtraDataStatus::from_u8(self.state.xtra_data_status);
        }
        if self.remaining_valid_hours(now_sec) > 0 {
            XtraDataStatus::Valid
        } else {
            XtraDataStatus::NotValid
        }
    }

    pub fn record_xtra_success(&mut self, now_sec: i64, interval_sec: u32, valid_hours: u32) {
        self.state.last_xtra_download_utc_sec = now_sec;
        self.state.last_xtra_inject_utc_sec = now_sec;
        self.state.consecutive_failures = 0;
        self.state.next_retry_utc_sec = 0;
        if (MIN_DOWNLOAD_INTERVAL_SEC..=MAX_DOWNLOAD_INTERVAL_SEC).contains(&interval_sec) {
            self.state.download_interval_sec = interval_sec;
        }
        if (1..=168).contains(&valid_hours) {
            self.state.valid_duration_hours = valid_hours;
        }
        self.state.xtra_data_status = XtraDataStatus::Valid as u8;
    }

    pub fn record_xtra_failure(&mut self, now_sec: i64) {
        let fails = { self.state.consecutive_failures };
        let next_fails = if fails < 16 { fails + 1 } else { 16 };
        self.state.consecutive_failures = next_fails;
        let shift = if next_fails > 6 { 6 } else { next_fails - 1 };
        let backoff = (MIN_RETRY_BACKOFF_SEC << shift).min(MAX_RETRY_BACKOFF_SEC);
        self.state.next_retry_utc_sec = now_sec.saturating_add(backoff as i64);
        if { self.state.last_xtra_inject_utc_sec } <= 0 {
            self.state.xtra_data_status = XtraDataStatus::NotAvail as u8;
        }
    }

    pub fn record_ntp_success(&mut self, now_sec: i64) {
        self.state.last_ntp_inject_utc_sec = now_sec;
    }
}
