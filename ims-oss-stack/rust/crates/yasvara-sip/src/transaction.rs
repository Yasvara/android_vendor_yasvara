// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

//! Sans-IO RFC 3261 Section 17 SIP Transaction Layer (INVITE and non-INVITE
//! client/server state machines with RFC 3261 timer scheduling).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::sip_parser::{CSeq, Method, SipMessage, SipRequest, SipResponse};

/// RFC 3261 magic cookie prefix required on every `Via` branch parameter.
pub const BRANCH_MAGIC_COOKIE: &str = "z9hG4bK";

/// RFC 3261 Section 17 default timer base constants (in milliseconds).
pub const T1_MS: u64 = 500;
pub const T2_MS: u64 = 4_000;
pub const T4_MS: u64 = 5_000;
pub const TIMER_B_MS: u64 = 64 * T1_MS;
pub const TIMER_D_UDP_MS: u64 = 32_000;
pub const TIMER_F_MS: u64 = 64 * T1_MS;
pub const TIMER_H_MS: u64 = 64 * T1_MS;

/// Transport reliability class (UDP uses retransmit timers; TCP/TLS/IPsec-TCP does not).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
}

impl Transport {
    pub fn is_reliable(self) -> bool {
        matches!(self, Self::Tcp | Self::Tls)
    }

    pub fn as_via_token(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
            Self::Tls => "TLS",
        }
    }
}

/// Generate a deterministic RFC 3261 compliant branch parameter (`z9hG4bK...`).
pub fn make_branch(seed: u64) -> String {
    format!("{BRANCH_MAGIC_COOKIE}yasvara{seed:016x}")
}

/// Verify that a `Via` branch starts with the RFC 3261 magic cookie.
pub fn is_rfc3261_branch(branch: &str) -> bool {
    branch.starts_with(BRANCH_MAGIC_COOKIE)
}

/// RFC 3261 Section 17.1.3 / 17.2.3 transaction matching key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TransactionKey {
    pub branch: String,
    pub sent_by: String,
    pub method: Method,
}

impl TransactionKey {
    pub fn from_request(req: &SipRequest) -> Option<Self> {
        let via = req.headers.top_via().ok()?;
        let branch = via.branch?;
        // Per RFC 3261 Section 17.2.3, ACK matches the INVITE server transaction.
        let method = if req.method == Method::Ack {
            Method::Invite
        } else {
            req.method.clone()
        };
        Some(Self {
            branch,
            sent_by: via.sent_by,
            method,
        })
    }

    pub fn from_response(resp: &SipResponse) -> Option<Self> {
        let via = resp.headers.top_via().ok()?;
        let branch = via.branch?;
        let cseq = resp.headers.cseq().ok()?;
        Some(Self {
            branch,
            sent_by: via.sent_by,
            method: cseq.method,
        })
    }
}

/// RFC 3261 transaction timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerKind {
    /// ICT INVITE retransmit (UDP).
    TimerA,
    /// ICT transaction timeout.
    TimerB,
    /// ICT wait for response retransmits (UDP).
    TimerD,
    /// NICT request retransmit (UDP).
    TimerE,
    /// NICT transaction timeout.
    TimerF,
    /// NICT wait for response retransmits (UDP).
    TimerK,
    /// IST final response retransmit (UDP).
    TimerG,
    /// IST wait for ACK receipt.
    TimerH,
    /// IST wait for ACK retransmits (UDP).
    TimerI,
    /// NIST wait for request retransmits (UDP).
    TimerJ,
}

/// Actions emitted by a sans-IO transaction state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactionAction {
    SendMessage(SipMessage),
    DeliverToTu(SipMessage),
    StartTimer(TimerKind, u64),
    CancelTimer(TimerKind),
    TimedOut,
    Terminated,
}

// ============================================================================
// INVITE Client Transaction (ICT) — RFC 3261 Section 17.1.1
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteClientState {
    Calling,
    Proceeding,
    Completed,
    Terminated,
}

#[derive(Debug, Clone)]
pub struct InviteClientTransaction {
    pub key: TransactionKey,
    pub state: InviteClientState,
    pub transport: Transport,
    pub request: SipRequest,
    timer_a_ms: u64,
}

impl InviteClientTransaction {
    pub fn start(
        request: SipRequest,
        transport: Transport,
    ) -> Option<(Self, Vec<TransactionAction>)> {
        let key = TransactionKey::from_request(&request)?;
        let mut actions = Vec::new();
        actions.push(TransactionAction::SendMessage(SipMessage::Request(
            request.clone(),
        )));
        if !transport.is_reliable() {
            actions.push(TransactionAction::StartTimer(TimerKind::TimerA, T1_MS));
        }
        actions.push(TransactionAction::StartTimer(TimerKind::TimerB, TIMER_B_MS));
        let tx = Self {
            key,
            state: InviteClientState::Calling,
            transport,
            request,
            timer_a_ms: T1_MS,
        };
        Some((tx, actions))
    }

    pub fn on_response(&mut self, resp: SipResponse) -> Vec<TransactionAction> {
        let mut actions = Vec::new();
        match self.state {
            InviteClientState::Calling | InviteClientState::Proceeding => {
                if resp.is_provisional() {
                    if self.state == InviteClientState::Calling {
                        actions.push(TransactionAction::CancelTimer(TimerKind::TimerA));
                    }
                    self.state = InviteClientState::Proceeding;
                    actions.push(TransactionAction::DeliverToTu(SipMessage::Response(resp)));
                } else if resp.is_success() {
                    actions.push(TransactionAction::CancelTimer(TimerKind::TimerA));
                    actions.push(TransactionAction::CancelTimer(TimerKind::TimerB));
                    self.state = InviteClientState::Terminated;
                    actions.push(TransactionAction::DeliverToTu(SipMessage::Response(resp)));
                    actions.push(TransactionAction::Terminated);
                } else {
                    // 300-699 final failure response: send transaction-level ACK.
                    actions.push(TransactionAction::CancelTimer(TimerKind::TimerA));
                    actions.push(TransactionAction::CancelTimer(TimerKind::TimerB));
                    let ack = build_non2xx_ack(&self.request, &resp);
                    actions.push(TransactionAction::SendMessage(SipMessage::Request(ack)));
                    actions.push(TransactionAction::DeliverToTu(SipMessage::Response(resp)));
                    if self.transport.is_reliable() {
                        self.state = InviteClientState::Terminated;
                        actions.push(TransactionAction::Terminated);
                    } else {
                        self.state = InviteClientState::Completed;
                        actions.push(TransactionAction::StartTimer(
                            TimerKind::TimerD,
                            TIMER_D_UDP_MS,
                        ));
                    }
                }
            }
            InviteClientState::Completed => {
                if resp.status_code >= 300 {
                    let ack = build_non2xx_ack(&self.request, &resp);
                    actions.push(TransactionAction::SendMessage(SipMessage::Request(ack)));
                }
            }
            InviteClientState::Terminated => {}
        }
        actions
    }

    pub fn on_timer(&mut self, timer: TimerKind) -> Vec<TransactionAction> {
        let mut actions = Vec::new();
        match (self.state, timer) {
            (InviteClientState::Calling, TimerKind::TimerA) => {
                self.timer_a_ms = self.timer_a_ms.saturating_mul(2);
                actions.push(TransactionAction::SendMessage(SipMessage::Request(
                    self.request.clone(),
                )));
                actions.push(TransactionAction::StartTimer(
                    TimerKind::TimerA,
                    self.timer_a_ms,
                ));
            }
            (InviteClientState::Calling, TimerKind::TimerB) => {
                actions.push(TransactionAction::CancelTimer(TimerKind::TimerA));
                self.state = InviteClientState::Terminated;
                actions.push(TransactionAction::TimedOut);
                actions.push(TransactionAction::Terminated);
            }
            (InviteClientState::Completed, TimerKind::TimerD) => {
                self.state = InviteClientState::Terminated;
                actions.push(TransactionAction::Terminated);
            }
            _ => {}
        }
        actions
    }
}

/// Build an RFC 3261 Section 17.1.1.3 ACK for a 3xx-6xx response to an INVITE.
fn build_non2xx_ack(invite: &SipRequest, resp: &SipResponse) -> SipRequest {
    let mut ack = SipRequest::new(Method::Ack, invite.uri.clone());
    if let Some(via) = invite.headers.get("Via") {
        ack.headers.push("Via", via);
    }
    ack.headers.push("Max-Forwards", "70");
    if let Some(from) = invite.headers.get("From") {
        ack.headers.push("From", from);
    }
    // Use To header from the response (includes remote tag).
    if let Some(to) = resp.headers.get("To").or_else(|| invite.headers.get("To")) {
        ack.headers.push("To", to);
    }
    if let Some(cid) = invite.headers.call_id() {
        ack.headers.push("Call-ID", cid);
    }
    let seq = invite.headers.cseq().map(|c| c.seq).unwrap_or(1);
    ack.headers.push("CSeq", CSeq::new(seq, Method::Ack).to_string());
    for route in invite.headers.get_all("Route") {
        ack.headers.push("Route", route);
    }
    ack
}

// ============================================================================
// Non-INVITE Client Transaction (NICT) — RFC 3261 Section 17.1.2
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonInviteClientState {
    Trying,
    Proceeding,
    Completed,
    Terminated,
}

#[derive(Debug, Clone)]
pub struct NonInviteClientTransaction {
    pub key: TransactionKey,
    pub state: NonInviteClientState,
    pub transport: Transport,
    pub request: SipRequest,
    timer_e_ms: u64,
}

impl NonInviteClientTransaction {
    pub fn start(
        request: SipRequest,
        transport: Transport,
    ) -> Option<(Self, Vec<TransactionAction>)> {
        let key = TransactionKey::from_request(&request)?;
        let mut actions = Vec::new();
        actions.push(TransactionAction::SendMessage(SipMessage::Request(
            request.clone(),
        )));
        if !transport.is_reliable() {
            actions.push(TransactionAction::StartTimer(TimerKind::TimerE, T1_MS));
        }
        actions.push(TransactionAction::StartTimer(TimerKind::TimerF, TIMER_F_MS));
        let tx = Self {
            key,
            state: NonInviteClientState::Trying,
            transport,
            request,
            timer_e_ms: T1_MS,
        };
        Some((tx, actions))
    }

    pub fn on_response(&mut self, resp: SipResponse) -> Vec<TransactionAction> {
        let mut actions = Vec::new();
        match self.state {
            NonInviteClientState::Trying | NonInviteClientState::Proceeding => {
                if resp.is_provisional() {
                    self.state = NonInviteClientState::Proceeding;
                    actions.push(TransactionAction::DeliverToTu(SipMessage::Response(resp)));
                } else {
                    actions.push(TransactionAction::CancelTimer(TimerKind::TimerE));
                    actions.push(TransactionAction::CancelTimer(TimerKind::TimerF));
                    actions.push(TransactionAction::DeliverToTu(SipMessage::Response(resp)));
                    if self.transport.is_reliable() {
                        self.state = NonInviteClientState::Terminated;
                        actions.push(TransactionAction::Terminated);
                    } else {
                        self.state = NonInviteClientState::Completed;
                        actions.push(TransactionAction::StartTimer(TimerKind::TimerK, T4_MS));
                    }
                }
            }
            NonInviteClientState::Completed | NonInviteClientState::Terminated => {}
        }
        actions
    }

    pub fn on_timer(&mut self, timer: TimerKind) -> Vec<TransactionAction> {
        let mut actions = Vec::new();
        match (self.state, timer) {
            (NonInviteClientState::Trying, TimerKind::TimerE) => {
                self.timer_e_ms = core::cmp::min(self.timer_e_ms.saturating_mul(2), T2_MS);
                actions.push(TransactionAction::SendMessage(SipMessage::Request(
                    self.request.clone(),
                )));
                actions.push(TransactionAction::StartTimer(
                    TimerKind::TimerE,
                    self.timer_e_ms,
                ));
            }
            (NonInviteClientState::Proceeding, TimerKind::TimerE) => {
                self.timer_e_ms = T2_MS;
                actions.push(TransactionAction::SendMessage(SipMessage::Request(
                    self.request.clone(),
                )));
                actions.push(TransactionAction::StartTimer(TimerKind::TimerE, T2_MS));
            }
            (
                NonInviteClientState::Trying | NonInviteClientState::Proceeding,
                TimerKind::TimerF,
            ) => {
                actions.push(TransactionAction::CancelTimer(TimerKind::TimerE));
                self.state = NonInviteClientState::Terminated;
                actions.push(TransactionAction::TimedOut);
                actions.push(TransactionAction::Terminated);
            }
            (NonInviteClientState::Completed, TimerKind::TimerK) => {
                self.state = NonInviteClientState::Terminated;
                actions.push(TransactionAction::Terminated);
            }
            _ => {}
        }
        actions
    }
}

// ============================================================================
// INVITE Server Transaction (IST) — RFC 3261 Section 17.2.1
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteServerState {
    Proceeding,
    Completed,
    Confirmed,
    Terminated,
}

#[derive(Debug, Clone)]
pub struct InviteServerTransaction {
    pub key: TransactionKey,
    pub state: InviteServerState,
    pub transport: Transport,
    last_response: Option<SipResponse>,
    timer_g_ms: u64,
}

impl InviteServerTransaction {
    pub fn new(request: &SipRequest, transport: Transport) -> Option<Self> {
        let key = TransactionKey::from_request(request)?;
        Some(Self {
            key,
            state: InviteServerState::Proceeding,
            transport,
            last_response: None,
            timer_g_ms: T1_MS,
        })
    }

    pub fn send_response(&mut self, resp: SipResponse) -> Vec<TransactionAction> {
        let mut actions = Vec::new();
        if self.state != InviteServerState::Proceeding {
            return actions;
        }
        self.last_response = Some(resp.clone());
        actions.push(TransactionAction::SendMessage(SipMessage::Response(
            resp.clone(),
        )));

        if resp.is_success() {
            self.state = InviteServerState::Terminated;
            actions.push(TransactionAction::Terminated);
        } else if resp.status_code >= 300 {
            self.state = InviteServerState::Completed;
            if !self.transport.is_reliable() {
                actions.push(TransactionAction::StartTimer(TimerKind::TimerG, T1_MS));
            }
            actions.push(TransactionAction::StartTimer(TimerKind::TimerH, TIMER_H_MS));
        }
        actions
    }

    pub fn on_request(&mut self, req: &SipRequest) -> Vec<TransactionAction> {
        let mut actions = Vec::new();
        match (self.state, &req.method) {
            (InviteServerState::Proceeding | InviteServerState::Completed, Method::Invite) => {
                if let Some(ref resp) = self.last_response {
                    actions.push(TransactionAction::SendMessage(SipMessage::Response(
                        resp.clone(),
                    )));
                }
            }
            (InviteServerState::Completed, Method::Ack) => {
                actions.push(TransactionAction::CancelTimer(TimerKind::TimerG));
                actions.push(TransactionAction::CancelTimer(TimerKind::TimerH));
                if self.transport.is_reliable() {
                    self.state = InviteServerState::Terminated;
                    actions.push(TransactionAction::Terminated);
                } else {
                    self.state = InviteServerState::Confirmed;
                    actions.push(TransactionAction::StartTimer(TimerKind::TimerI, T4_MS));
                }
            }
            _ => {}
        }
        actions
    }

    pub fn on_timer(&mut self, timer: TimerKind) -> Vec<TransactionAction> {
        let mut actions = Vec::new();
        match (self.state, timer) {
            (InviteServerState::Completed, TimerKind::TimerG) => {
                self.timer_g_ms = core::cmp::min(self.timer_g_ms.saturating_mul(2), T2_MS);
                if let Some(ref resp) = self.last_response {
                    actions.push(TransactionAction::SendMessage(SipMessage::Response(
                        resp.clone(),
                    )));
                }
                actions.push(TransactionAction::StartTimer(
                    TimerKind::TimerG,
                    self.timer_g_ms,
                ));
            }
            (InviteServerState::Completed, TimerKind::TimerH) => {
                actions.push(TransactionAction::CancelTimer(TimerKind::TimerG));
                self.state = InviteServerState::Terminated;
                actions.push(TransactionAction::TimedOut);
                actions.push(TransactionAction::Terminated);
            }
            (InviteServerState::Confirmed, TimerKind::TimerI) => {
                self.state = InviteServerState::Terminated;
                actions.push(TransactionAction::Terminated);
            }
            _ => {}
        }
        actions
    }
}

// ============================================================================
// Non-INVITE Server Transaction (NIST) — RFC 3261 Section 17.2.2
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonInviteServerState {
    Trying,
    Proceeding,
    Completed,
    Terminated,
}

#[derive(Debug, Clone)]
pub struct NonInviteServerTransaction {
    pub key: TransactionKey,
    pub state: NonInviteServerState,
    pub transport: Transport,
    last_response: Option<SipResponse>,
}

impl NonInviteServerTransaction {
    pub fn new(request: &SipRequest, transport: Transport) -> Option<Self> {
        let key = TransactionKey::from_request(request)?;
        Some(Self {
            key,
            state: NonInviteServerState::Trying,
            transport,
            last_response: None,
        })
    }

    pub fn send_response(&mut self, resp: SipResponse) -> Vec<TransactionAction> {
        let mut actions = Vec::new();
        if matches!(
            self.state,
            NonInviteServerState::Completed | NonInviteServerState::Terminated
        ) {
            return actions;
        }
        self.last_response = Some(resp.clone());
        actions.push(TransactionAction::SendMessage(SipMessage::Response(
            resp.clone(),
        )));
        if resp.is_provisional() {
            self.state = NonInviteServerState::Proceeding;
        } else if self.transport.is_reliable() {
            self.state = NonInviteServerState::Terminated;
            actions.push(TransactionAction::Terminated);
        } else {
            self.state = NonInviteServerState::Completed;
            actions.push(TransactionAction::StartTimer(TimerKind::TimerJ, 64 * T1_MS));
        }
        actions
    }

    pub fn on_retransmit(&self) -> Vec<TransactionAction> {
        match self.state {
            NonInviteServerState::Proceeding | NonInviteServerState::Completed => self
                .last_response
                .clone()
                .map(|r| alloc::vec![TransactionAction::SendMessage(SipMessage::Response(r))])
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    pub fn on_timer(&mut self, timer: TimerKind) -> Vec<TransactionAction> {
        if self.state == NonInviteServerState::Completed && timer == TimerKind::TimerJ {
            self.state = NonInviteServerState::Terminated;
            alloc::vec![TransactionAction::Terminated]
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip_parser::{status, NameAddr, Via};

    fn sample_invite() -> SipRequest {
        let mut req = SipRequest::new(Method::Invite, "sip:bob@ims.example");
        req.headers.push(
            "Via",
            Via::new("UDP", "10.0.0.1:5060", make_branch(1)).to_string(),
        );
        req.headers
            .push("From", NameAddr::with_tag("sip:alice@ims.example", "a1").to_string());
        req.headers
            .push("To", NameAddr::new("sip:bob@ims.example").to_string());
        req.headers.push("Call-ID", "cid-1");
        req.headers
            .push("CSeq", CSeq::new(1, Method::Invite).to_string());
        req
    }

    #[test]
    fn ict_udp_retransmit_and_200_ok() {
        let req = sample_invite();
        let (mut ict, start_actions) =
            InviteClientTransaction::start(req, Transport::Udp).unwrap();
        assert_eq!(ict.state, InviteClientState::Calling);
        assert!(start_actions.contains(&TransactionAction::StartTimer(TimerKind::TimerA, T1_MS)));

        let re_actions = ict.on_timer(TimerKind::TimerA);
        assert!(re_actions.contains(&TransactionAction::StartTimer(TimerKind::TimerA, T1_MS * 2)));

        let mut trying = SipResponse::with_default_reason(status::TRYING);
        trying.headers.push("CSeq", "1 INVITE");
        let p_actions = ict.on_response(trying);
        assert_eq!(ict.state, InviteClientState::Proceeding);
        assert!(p_actions.contains(&TransactionAction::CancelTimer(TimerKind::TimerA)));

        let mut ok = SipResponse::with_default_reason(status::OK);
        ok.headers.push("CSeq", "1 INVITE");
        let f_actions = ict.on_response(ok);
        assert_eq!(ict.state, InviteClientState::Terminated);
        assert!(f_actions.contains(&TransactionAction::Terminated));
    }

    #[test]
    fn ict_486_busy_sends_ack_and_starts_timer_d() {
        let req = sample_invite();
        let (mut ict, _) = InviteClientTransaction::start(req, Transport::Udp).unwrap();
        let mut busy = SipResponse::with_default_reason(status::BUSY_HERE);
        busy.headers.push("To", "<sip:bob@ims.example>;tag=b2");
        busy.headers.push("CSeq", "1 INVITE");
        let actions = ict.on_response(busy);
        assert_eq!(ict.state, InviteClientState::Completed);
        assert!(actions.iter().any(|a| matches!(
            a,
            TransactionAction::SendMessage(SipMessage::Request(r)) if r.method == Method::Ack
        )));
        let end = ict.on_timer(TimerKind::TimerD);
        assert_eq!(ict.state, InviteClientState::Terminated);
        assert!(end.contains(&TransactionAction::Terminated));
    }

    #[test]
    fn nict_register_timeout_and_complete() {
        let mut reg = SipRequest::new(Method::Register, "sip:ims.example");
        reg.headers.push(
            "Via",
            Via::new("UDP", "10.0.0.1:5060", make_branch(2)).to_string(),
        );
        reg.headers
            .push("CSeq", CSeq::new(1, Method::Register).to_string());
        let (mut nict, _) = NonInviteClientTransaction::start(reg, Transport::Udp).unwrap();
        assert_eq!(nict.state, NonInviteClientState::Trying);
        let ok = SipResponse::with_default_reason(status::OK);
        nict.on_response(ok);
        assert_eq!(nict.state, NonInviteClientState::Completed);
        nict.on_timer(TimerKind::TimerK);
        assert_eq!(nict.state, NonInviteClientState::Terminated);
    }
}
