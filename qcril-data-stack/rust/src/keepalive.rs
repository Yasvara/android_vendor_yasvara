// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! OSS replacement for `KeepAliveHandler`.
//!
//! Tracks modem-assisted NAT-T (IPv4/IPv6) and TCP keepalive sessions and
//! reconciles state transitions driven by QMI WDS indication `0x00d7`
//! (`QMI_WDS_MODEM_ASSISTED_KA_STATUS_IND_V01`).

use alloc::vec::Vec;

/// QMI WDS message ID for modem-assisted keepalive status indications.
pub const QMI_WDS_KA_STATUS_IND_MSG_ID: u16 = 0x00d7;

/// Default maximum number of concurrent keepalive sessions tracked.
pub const DEFAULT_MAX_KEEPALIVE_SESSIONS: usize = 16;

/// Transport type of a modem-assisted keepalive session.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepAliveType {
    NattIpv4 = 0,
    NattIpv6 = 1,
    Tcp = 2,
}

/// Lifecycle state of a keepalive session (matches Android `KeepaliveStatus` / QMI).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepAliveStatus {
    Active = 0,
    Inactive = 1,
    Pending = 2,
}

impl KeepAliveStatus {
    /// Parses a raw QMI/RIL status byte into `KeepAliveStatus`.
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Active),
            1 => Some(Self::Inactive),
            2 => Some(Self::Pending),
            _ => None,
        }
    }
}

/// Errors returned by `KeepAliveManager` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepAliveError {
    /// Keepalive interval must be non-zero.
    InvalidInterval,
    /// Session handle was not found.
    SessionNotFound,
    /// Maximum concurrent keepalive session limit reached.
    MaxSessionsReached,
    /// Indication message ID did not match `QMI_WDS_KA_STATUS_IND_MSG_ID` (`0x00d7`).
    UnexpectedMsgId(u16),
    /// Indication contained an unrecognized status code.
    UnknownStatus(u8),
}

/// Active or pending modem-assisted keepalive session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepAliveSession {
    pub handle: u32,
    pub cid: i32,
    pub ka_type: KeepAliveType,
    pub interval_ms: u32,
    pub status: KeepAliveStatus,
    pub xiaomi_auto_tcp: bool,
}

/// Manager for modem-assisted keepalive sessions (`KeepAliveHandler`).
#[derive(Debug, Clone)]
pub struct KeepAliveManager {
    sessions: Vec<KeepAliveSession>,
    next_handle: u32,
    max_sessions: usize,
}

impl Default for KeepAliveManager {
    fn default() -> Self {
        Self::new()
    }
}

impl KeepAliveManager {
    /// Creates a `KeepAliveManager` with the default session capacity.
    pub const fn new() -> Self {
        Self::with_max_sessions(DEFAULT_MAX_KEEPALIVE_SESSIONS)
    }

    /// Creates a `KeepAliveManager` with a custom session capacity.
    pub const fn with_max_sessions(max_sessions: usize) -> Self {
        Self {
            sessions: Vec::new(),
            next_handle: 1,
            max_sessions,
        }
    }

    /// Allocates a new non-zero handle that does not collide with active sessions.
    fn alloc_handle(&mut self) -> u32 {
        loop {
            let candidate = self.next_handle;
            self.next_handle = self.next_handle.wrapping_add(1);
            if self.next_handle == 0 {
                self.next_handle = 1;
            }
            if candidate != 0 && !self.sessions.iter().any(|s| s.handle == candidate) {
                return candidate;
            }
        }
    }

    /// Starts a new keepalive session in `KeepAliveStatus::Pending`.
    pub fn start(
        &mut self,
        cid: i32,
        ka_type: KeepAliveType,
        interval_ms: u32,
        xiaomi_auto_tcp: bool,
    ) -> Result<KeepAliveSession, KeepAliveError> {
        if interval_ms == 0 {
            return Err(KeepAliveError::InvalidInterval);
        }
        if self.sessions.len() >= self.max_sessions {
            return Err(KeepAliveError::MaxSessionsReached);
        }

        let handle = self.alloc_handle();
        let session = KeepAliveSession {
            handle,
            cid,
            ka_type,
            interval_ms,
            status: KeepAliveStatus::Pending,
            xiaomi_auto_tcp,
        };
        self.sessions.push(session);
        Ok(session)
    }

    /// Stops and removes a keepalive session by `handle`.
    ///
    /// Returns the removed session with `status` set to `KeepAliveStatus::Inactive`.
    pub fn stop(&mut self, handle: u32) -> Result<KeepAliveSession, KeepAliveError> {
        let idx = self
            .sessions
            .iter()
            .position(|s| s.handle == handle)
            .ok_or(KeepAliveError::SessionNotFound)?;
        let mut session = self.sessions.remove(idx);
        session.status = KeepAliveStatus::Inactive;
        Ok(session)
    }

    /// Stops and removes all keepalive sessions associated with a data call `cid`.
    pub fn stop_for_cid(&mut self, cid: i32) -> Vec<KeepAliveSession> {
        let mut removed = Vec::new();
        let mut i = 0;
        while i < self.sessions.len() {
            if self.sessions[i].cid == cid {
                let mut session = self.sessions.remove(i);
                session.status = KeepAliveStatus::Inactive;
                removed.push(session);
            } else {
                i += 1;
            }
        }
        removed
    }

    /// Handles a QMI WDS keepalive status indication (`msg_id == 0x00d7`).
    ///
    /// Updates the matching session's status. When the modem reports
    /// `KeepAliveStatus::Inactive`, the session is removed from the active table
    /// and returned with `Inactive` status.
    pub fn handle_wds_indication(
        &mut self,
        msg_id: u16,
        handle: u32,
        raw_status: u8,
    ) -> Result<KeepAliveSession, KeepAliveError> {
        if msg_id != QMI_WDS_KA_STATUS_IND_MSG_ID {
            return Err(KeepAliveError::UnexpectedMsgId(msg_id));
        }

        let new_status =
            KeepAliveStatus::from_u8(raw_status).ok_or(KeepAliveError::UnknownStatus(raw_status))?;

        let idx = self
            .sessions
            .iter()
            .position(|s| s.handle == handle)
            .ok_or(KeepAliveError::SessionNotFound)?;

        self.sessions[idx].status = new_status;
        if new_status == KeepAliveStatus::Inactive {
            Ok(self.sessions.remove(idx))
        } else {
            Ok(self.sessions[idx])
        }
    }

    /// Looks up a session by `handle`.
    pub fn get(&self, handle: u32) -> Option<&KeepAliveSession> {
        self.sessions.iter().find(|s| s.handle == handle)
    }

    /// Returns all currently tracked sessions.
    #[inline]
    pub fn sessions(&self) -> &[KeepAliveSession] {
        &self.sessions
    }

    /// Returns all sessions bound to `cid`.
    pub fn sessions_for_cid(&self, cid: i32) -> Vec<&KeepAliveSession> {
        self.sessions.iter().filter(|s| s.cid == cid).collect()
    }

    /// Clears all tracked sessions.
    pub fn clear(&mut self) {
        self.sessions.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_wds_indication_and_stop_lifecycle() {
        let mut mgr = KeepAliveManager::new();

        let s = mgr
            .start(1, KeepAliveType::NattIpv4, 20_000, false)
            .expect("start ka");
        assert_eq!(s.handle, 1);
        assert_eq!(s.status, KeepAliveStatus::Pending);
        assert!(!s.xiaomi_auto_tcp);

        // Reject wrong WDS message ID
        assert_eq!(
            mgr.handle_wds_indication(0x0022, s.handle, 0),
            Err(KeepAliveError::UnexpectedMsgId(0x0022))
        );

        // Transition Pending -> Active via WDS 0x00d7
        let active = mgr
            .handle_wds_indication(QMI_WDS_KA_STATUS_IND_MSG_ID, s.handle, 0)
            .expect("active ind");
        assert_eq!(active.status, KeepAliveStatus::Active);
        assert_eq!(mgr.get(s.handle).unwrap().status, KeepAliveStatus::Active);

        // Stop removes session
        let stopped = mgr.stop(s.handle).expect("stop ka");
        assert_eq!(stopped.status, KeepAliveStatus::Inactive);
        assert!(mgr.get(s.handle).is_none());
        assert_eq!(mgr.stop(s.handle), Err(KeepAliveError::SessionNotFound));
    }

    #[test]
    fn wds_inactive_indication_removes_session() {
        let mut mgr = KeepAliveManager::new();
        let s = mgr
            .start(3, KeepAliveType::Tcp, 45_000, true)
            .expect("start tcp ka");
        assert!(s.xiaomi_auto_tcp);

        let closed = mgr
            .handle_wds_indication(0x00d7, s.handle, KeepAliveStatus::Inactive as u8)
            .expect("inactive ind");
        assert_eq!(closed.status, KeepAliveStatus::Inactive);
        assert!(mgr.sessions().is_empty());
    }

    #[test]
    fn validation_and_cid_cleanup() {
        let mut mgr = KeepAliveManager::with_max_sessions(2);
        assert_eq!(
            mgr.start(1, KeepAliveType::NattIpv6, 0, false),
            Err(KeepAliveError::InvalidInterval)
        );

        let s1 = mgr.start(5, KeepAliveType::NattIpv4, 15_000, false).unwrap();
        let _s2 = mgr.start(5, KeepAliveType::Tcp, 30_000, true).unwrap();
        assert_eq!(
            mgr.start(6, KeepAliveType::NattIpv6, 15_000, false),
            Err(KeepAliveError::MaxSessionsReached)
        );

        assert_eq!(
            mgr.handle_wds_indication(0x00d7, s1.handle, 9),
            Err(KeepAliveError::UnknownStatus(9))
        );

        let removed = mgr.stop_for_cid(5);
        assert_eq!(removed.len(), 2);
        assert!(mgr.sessions().is_empty());
    }
}
