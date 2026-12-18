// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

//! RFC 3261 Section 12 + 3GPP TS 24.229 VoLTE & ViLTE Call Dialog State Machine
//! supporting `INVITE`, `100 Trying`, `183 Session Progress`, `PRACK` (RFC 3262),
//! `UPDATE` (RFC 3311), `180 Ringing`, `200 OK`, `ACK`, `CANCEL`, and `BYE`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::sdp::SdpSession;
use crate::sip_parser::{
    status, CSeq, Method, NameAddr, PAccessNetworkInfo, RAck, SipRequest, SipResponse, Via,
};
use crate::transaction::{make_branch, Transport};

/// RFC 3261 Section 12 dialog identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DialogId {
    pub call_id: String,
    pub local_tag: String,
    pub remote_tag: Option<String>,
}

/// VoLTE / ViLTE call dialog lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallState {
    Idle,
    /// Outgoing INVITE sent; awaiting provisional/final response.
    Calling,
    /// Incoming INVITE received; awaiting local alerting/answer.
    Incoming,
    /// 183 Session Progress received/sent; QoS preconditions & PRACK/UPDATE in progress.
    EarlyMedia,
    /// 180 Ringing received/sent.
    Ringing,
    /// 200 OK + ACK completed; RTP audio (and optional ViLTE video) active.
    Established,
    /// Mid-dialog UPDATE or re-INVITE in progress (e.g., hold or VoLTE<->ViLTE upgrade).
    ReNegotiating,
    /// BYE or CANCEL sent; awaiting final confirmation.
    Terminating,
    /// Dialog cleanly ended.
    Terminated,
}

/// Output produced when a dialog processes an incoming SIP response or request.
#[derive(Debug, Clone, Default)]
pub struct DialogOutput {
    /// Outgoing SIP request(s) to transmit (e.g., `PRACK`, `UPDATE`, `ACK`).
    pub outgoing_requests: Vec<SipRequest>,
    /// Outgoing SIP response(s) to transmit (e.g., `200 OK` to `PRACK`/`UPDATE`/`BYE`).
    pub outgoing_responses: Vec<SipResponse>,
    /// Updated remote SDP if present in the processed message.
    pub remote_sdp: Option<SdpSession>,
    /// New dialog state after processing.
    pub state: Option<CallState>,
}

/// Parameters for creating an outgoing (MO) VoLTE or ViLTE call dialog.
#[derive(Debug, Clone)]
pub struct OutgoingCallParams {
    pub call_id: String,
    pub local_tag: String,
    pub local_uri: String,
    pub remote_uri: String,
    pub local_contact: String,
    pub local_via_host: String,
    pub transport: Transport,
    pub route_set: Vec<String>,
    pub access_network_info: Option<PAccessNetworkInfo>,
    pub sdp_offer: SdpSession,
    pub is_video: bool,
}

/// Stateful VoLTE / ViLTE SIP Call Dialog (MO & MT).
#[derive(Debug, Clone)]
pub struct CallDialog {
    pub id: DialogId,
    pub state: CallState,
    pub local_uri: String,
    pub remote_uri: String,
    pub local_contact: String,
    pub remote_target: String,
    pub local_via_host: String,
    pub transport: Transport,
    pub route_set: Vec<String>,
    pub access_network_info: Option<PAccessNetworkInfo>,
    pub local_cseq: u32,
    pub remote_cseq: Option<u32>,
    pub local_rseq: u32,
    pub last_invite_cseq: u32,
    pub last_invite_branch: String,
    pub local_sdp: Option<SdpSession>,
    pub remote_sdp: Option<SdpSession>,
    pub is_video: bool,
    pub preconditions_met: bool,
    branch_counter: u64,
}

impl CallDialog {
    /// Create an outgoing (MO) call dialog and build the initial IMS `INVITE` request.
    pub fn start_outgoing(params: OutgoingCallParams) -> (Self, SipRequest) {
        let branch = make_branch(1);
        let mut dialog = Self {
            id: DialogId {
                call_id: params.call_id,
                local_tag: params.local_tag,
                remote_tag: None,
            },
            state: CallState::Calling,
            local_uri: params.local_uri.clone(),
            remote_uri: params.remote_uri.clone(),
            local_contact: params.local_contact,
            remote_target: params.remote_uri,
            local_via_host: params.local_via_host,
            transport: params.transport,
            route_set: params.route_set,
            access_network_info: params.access_network_info,
            local_cseq: 1,
            remote_cseq: None,
            local_rseq: 1,
            last_invite_cseq: 1,
            last_invite_branch: branch.clone(),
            local_sdp: Some(params.sdp_offer.clone()),
            remote_sdp: None,
            is_video: params.is_video,
            preconditions_met: params.sdp_offer.are_preconditions_met(),
            branch_counter: 2,
        };

        let mut req = SipRequest::new(Method::Invite, dialog.remote_target.clone());
        req.headers.push(
            "Via",
            Via::new(
                dialog.transport.as_via_token(),
                &dialog.local_via_host,
                branch,
            )
            .to_string(),
        );
        req.headers.push("Max-Forwards", "70");
        for route in &dialog.route_set {
            req.headers.push("Route", format!("<{route}>"));
        }
        req.headers.push(
            "From",
            NameAddr::with_tag(&dialog.local_uri, &dialog.id.local_tag).to_string(),
        );
        req.headers
            .push("To", NameAddr::new(&dialog.remote_uri).to_string());
        req.headers.push("Call-ID", dialog.id.call_id.clone());
        req.headers
            .push("CSeq", CSeq::new(dialog.local_cseq, Method::Invite).to_string());
        req.headers.push("Contact", dialog.formatted_contact());
        req.headers.push("Supported", "precondition, 100rel, timer");
        req.headers
            .push("P-Preferred-Identity", format!("<{}>", dialog.local_uri));
        if let Some(ref pani) = dialog.access_network_info {
            req.headers.push("P-Access-Network-Info", pani.to_string());
        }
        req.headers.push(
            "Allow",
            "INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, MESSAGE, NOTIFY",
        );

        let sdp_bytes = params.sdp_offer.serialize().into_bytes();
        req = req.with_body("application/sdp", sdp_bytes);
        dialog.local_cseq += 1;

        (dialog, req)
    }

    /// Initialize an incoming (MT) call dialog from a received `INVITE` request.
    pub fn from_incoming_invite(
        req: &SipRequest,
        local_tag: impl Into<String>,
        local_contact: impl Into<String>,
        local_via_host: impl Into<String>,
        transport: Transport,
    ) -> Option<Self> {
        let call_id = req.headers.call_id()?.to_string();
        let from = req.headers.from().ok()?;
        let to = req.headers.to().ok()?;
        let cseq = req.headers.cseq().ok()?;
        let remote_target = req
            .headers
            .get("Contact")
            .and_then(|c| NameAddr::parse(c).ok())
            .map(|na| na.uri)
            .unwrap_or_else(|| from.uri.clone());
        let route_set = req
            .headers
            .record_routes()
            .into_iter()
            .map(|na| na.uri)
            .collect();
        let remote_sdp = core::str::from_utf8(&req.body)
            .ok()
            .and_then(|s| SdpSession::parse(s).ok());
        let is_video = remote_sdp
            .as_ref()
            .map(|s| s.media.iter().any(|m| m.is_video() && m.port > 0))
            .unwrap_or(false);

        Some(Self {
            id: DialogId {
                call_id,
                local_tag: local_tag.into(),
                remote_tag: from.tag().map(|s| s.to_string()),
            },
            state: CallState::Incoming,
            local_uri: to.uri,
            remote_uri: from.uri,
            local_contact: local_contact.into(),
            remote_target,
            local_via_host: local_via_host.into(),
            transport,
            route_set,
            access_network_info: None,
            local_cseq: 1,
            remote_cseq: Some(cseq.seq),
            local_rseq: 1,
            last_invite_cseq: cseq.seq,
            last_invite_branch: req
                .headers
                .top_via()
                .ok()
                .and_then(|v| v.branch)
                .unwrap_or_default(),
            local_sdp: None,
            remote_sdp,
            is_video,
            preconditions_met: false,
            branch_counter: 100,
        })
    }

    fn next_branch(&mut self) -> String {
        let b = make_branch(self.branch_counter);
        self.branch_counter += 1;
        b
    }

    fn formatted_contact(&self) -> String {
        if self.is_video {
            format!(
                "<{}>;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\";video",
                self.local_contact
            )
        } else {
            format!(
                "<{}>;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"",
                self.local_contact
            )
        }
    }

    /// Process an incoming SIP response on this dialog (MO flow).
    pub fn handle_response(&mut self, resp: &SipResponse) -> DialogOutput {
        let mut out = DialogOutput::default();

        // Capture remote tag & Contact target & Record-Route on early/established responses.
        if self.id.remote_tag.is_none() {
            if let Ok(to) = resp.headers.to() {
                if let Some(tag) = to.tag() {
                    self.id.remote_tag = Some(tag.to_string());
                }
            }
        }
        if let Some(contact_raw) = resp.headers.get("Contact") {
            if let Ok(na) = NameAddr::parse(contact_raw) {
                self.remote_target = na.uri;
            }
        }
        let rr = resp.headers.record_routes();
        if !rr.is_empty() && matches!(self.state, CallState::Calling | CallState::EarlyMedia) {
            // RFC 3261 Section 12.1.2: UAC reverses Record-Route order for route set.
            self.route_set = rr.into_iter().rev().map(|na| na.uri).collect();
        }

        // Parse remote SDP if present.
        if !resp.body.is_empty() {
            if let Ok(s) = core::str::from_utf8(&resp.body) {
                if let Ok(sdp) = SdpSession::parse(s) {
                    self.preconditions_met = sdp.are_preconditions_met();
                    self.remote_sdp = Some(sdp.clone());
                    out.remote_sdp = Some(sdp);
                }
            }
        }

        let cseq = resp.headers.cseq().ok();
        let resp_method = cseq.as_ref().map(|c| c.method.clone());

        match resp.status_code {
            status::TRYING => {
                // 100 Trying keeps Calling state.
            }
            status::SESSION_PROGRESS => {
                self.state = CallState::EarlyMedia;
                if resp.headers.requires("100rel") {
                    if let (Some(rseq), Some(ref cs)) = (resp.headers.rseq(), &cseq) {
                        let prack = self.create_prack(RAck::new(rseq, cs.seq, cs.method.clone()));
                        out.outgoing_requests.push(prack);
                    }
                }
            }
            status::RINGING => {
                self.state = CallState::Ringing;
                if resp.headers.requires("100rel") {
                    if let (Some(rseq), Some(ref cs)) = (resp.headers.rseq(), &cseq) {
                        let prack = self.create_prack(RAck::new(rseq, cs.seq, cs.method.clone()));
                        out.outgoing_requests.push(prack);
                    }
                }
            }
            status::OK => match resp_method {
                Some(Method::Invite) => {
                    self.state = CallState::Established;
                    let inv_seq = cseq.map(|c| c.seq).unwrap_or(self.last_invite_cseq);
                    out.outgoing_requests.push(self.create_ack(inv_seq));
                }
                Some(Method::Bye) => {
                    self.state = CallState::Terminated;
                }
                Some(Method::Update) => {
                    if self.state == CallState::ReNegotiating {
                        self.state = CallState::Established;
                    }
                }
                _ => {}
            },
            code if code >= 300 => match resp_method {
                Some(Method::Invite) => {
                    self.state = CallState::Terminated;
                }
                Some(Method::Bye) => {
                    self.state = CallState::Terminated;
                }
                _ => {}
            },
            _ => {}
        }

        out.state = Some(self.state);
        out
    }

    /// Process an incoming mid-dialog or MT SIP request (`PRACK`, `UPDATE`, `ACK`, `BYE`, `CANCEL`).
    pub fn handle_request(&mut self, req: &SipRequest) -> DialogOutput {
        let mut out = DialogOutput::default();
        if let Ok(cs) = req.headers.cseq() {
            self.remote_cseq = Some(cs.seq);
        }
        if !req.body.is_empty() {
            if let Ok(s) = core::str::from_utf8(&req.body) {
                if let Ok(sdp) = SdpSession::parse(s) {
                    self.preconditions_met = sdp.are_preconditions_met();
                    self.remote_sdp = Some(sdp.clone());
                    out.remote_sdp = Some(sdp);
                }
            }
        }

        match req.method {
            Method::Prack => {
                out.outgoing_responses
                    .push(self.build_response_for(req, status::OK, None));
            }
            Method::Update => {
                let sdp_ans = self.local_sdp.clone();
                out.outgoing_responses
                    .push(self.build_response_for(req, status::OK, sdp_ans.as_ref()));
            }
            Method::Ack => {
                if matches!(self.state, CallState::Incoming | CallState::Ringing | CallState::EarlyMedia) {
                    self.state = CallState::Established;
                }
            }
            Method::Bye => {
                self.state = CallState::Terminated;
                out.outgoing_responses
                    .push(self.build_response_for(req, status::OK, None));
            }
            Method::Cancel => {
                self.state = CallState::Terminated;
                out.outgoing_responses
                    .push(self.build_response_for(req, status::OK, None));
            }
            _ => {}
        }

        out.state = Some(self.state);
        out
    }

    /// Build a `PRACK` request (RFC 3262) acknowledging a reliable provisional response.
    pub fn create_prack(&mut self, rack: RAck) -> SipRequest {
        let mut req = self.build_in_dialog_request(Method::Prack);
        req.headers.push("RAck", rack.to_string());
        req
    }

    /// Build an `UPDATE` request (RFC 3311) carrying an updated SDP offer (e.g., local QoS met).
    pub fn create_update(&mut self, updated_sdp: SdpSession) -> SipRequest {
        self.local_sdp = Some(updated_sdp.clone());
        self.preconditions_met = updated_sdp.are_preconditions_met();
        if self.state == CallState::Established {
            self.state = CallState::ReNegotiating;
        }
        let req = self.build_in_dialog_request(Method::Update);
        req.with_body("application/sdp", updated_sdp.serialize().into_bytes())
    }

    /// Build a `200 OK`-acknowledging `ACK` request (new branch per RFC 3261 Section 13.2.2.4).
    pub fn create_ack(&mut self, invite_cseq: u32) -> SipRequest {
        let branch = self.next_branch();
        let mut req = SipRequest::new(Method::Ack, self.remote_target.clone());
        req.headers.push(
            "Via",
            Via::new(
                self.transport.as_via_token(),
                &self.local_via_host,
                branch,
            )
            .to_string(),
        );
        req.headers.push("Max-Forwards", "70");
        for route in &self.route_set {
            req.headers.push("Route", format!("<{route}>"));
        }
        req.headers.push(
            "From",
            NameAddr::with_tag(&self.local_uri, &self.id.local_tag).to_string(),
        );
        let to = match self.id.remote_tag {
            Some(ref rt) => NameAddr::with_tag(&self.remote_uri, rt),
            None => NameAddr::new(&self.remote_uri),
        };
        req.headers.push("To", to.to_string());
        req.headers.push("Call-ID", self.id.call_id.clone());
        req.headers
            .push("CSeq", CSeq::new(invite_cseq, Method::Ack).to_string());
        req
    }

    /// Build a `CANCEL` request matching the original `INVITE` branch and CSeq number.
    pub fn create_cancel(&mut self) -> SipRequest {
        self.state = CallState::Terminating;
        let mut req = SipRequest::new(Method::Cancel, self.remote_target.clone());
        req.headers.push(
            "Via",
            Via::new(
                self.transport.as_via_token(),
                &self.local_via_host,
                self.last_invite_branch.clone(),
            )
            .to_string(),
        );
        req.headers.push("Max-Forwards", "70");
        for route in &self.route_set {
            req.headers.push("Route", format!("<{route}>"));
        }
        req.headers.push(
            "From",
            NameAddr::with_tag(&self.local_uri, &self.id.local_tag).to_string(),
        );
        req.headers
            .push("To", NameAddr::new(&self.remote_uri).to_string());
        req.headers.push("Call-ID", self.id.call_id.clone());
        req.headers.push(
            "CSeq",
            CSeq::new(self.last_invite_cseq, Method::Cancel).to_string(),
        );
        req
    }

    /// Build a `BYE` request to terminate an established dialog.
    pub fn create_bye(&mut self) -> SipRequest {
        self.state = CallState::Terminating;
        self.build_in_dialog_request(Method::Bye)
    }

    /// Build a `183 Session Progress` response (MT VoLTE/ViLTE with optional 100rel).
    pub fn create_183_session_progress(
        &mut self,
        invite: &SipRequest,
        sdp_answer: SdpSession,
        reliable_100rel: bool,
    ) -> SipResponse {
        self.state = CallState::EarlyMedia;
        self.local_sdp = Some(sdp_answer.clone());
        let mut resp = self.build_response_for(invite, status::SESSION_PROGRESS, Some(&sdp_answer));
        if reliable_100rel {
            resp.headers.push("Require", "100rel");
            resp.headers.push("RSeq", format!("{}", self.local_rseq));
            self.local_rseq += 1;
        }
        resp
    }

    /// Build a `180 Ringing` response (MT).
    pub fn create_180_ringing(&mut self, invite: &SipRequest, reliable_100rel: bool) -> SipResponse {
        self.state = CallState::Ringing;
        let mut resp = self.build_response_for(invite, status::RINGING, None);
        if reliable_100rel {
            resp.headers.push("Require", "100rel");
            resp.headers.push("RSeq", format!("{}", self.local_rseq));
            self.local_rseq += 1;
        }
        resp
    }

    /// Build a `200 OK` response answering an incoming `INVITE` (MT).
    pub fn create_200_ok(&mut self, invite: &SipRequest, sdp_answer: Option<SdpSession>) -> SipResponse {
        if let Some(ref sdp) = sdp_answer {
            self.local_sdp = Some(sdp.clone());
        }
        self.state = CallState::Established;
        self.build_response_for(invite, status::OK, sdp_answer.as_ref())
    }

    fn build_in_dialog_request(&mut self, method: Method) -> SipRequest {
        let branch = self.next_branch();
        let seq = self.local_cseq;
        self.local_cseq += 1;

        let mut req = SipRequest::new(method.clone(), self.remote_target.clone());
        req.headers.push(
            "Via",
            Via::new(
                self.transport.as_via_token(),
                &self.local_via_host,
                branch,
            )
            .to_string(),
        );
        req.headers.push("Max-Forwards", "70");
        for route in &self.route_set {
            req.headers.push("Route", format!("<{route}>"));
        }
        req.headers.push(
            "From",
            NameAddr::with_tag(&self.local_uri, &self.id.local_tag).to_string(),
        );
        let to = match self.id.remote_tag {
            Some(ref rt) => NameAddr::with_tag(&self.remote_uri, rt),
            None => NameAddr::new(&self.remote_uri),
        };
        req.headers.push("To", to.to_string());
        req.headers.push("Call-ID", self.id.call_id.clone());
        req.headers.push("CSeq", CSeq::new(seq, method).to_string());
        req.headers.push("Contact", self.formatted_contact());
        if let Some(ref pani) = self.access_network_info {
            req.headers.push("P-Access-Network-Info", pani.to_string());
        }
        req
    }

    fn build_response_for(
        &self,
        req: &SipRequest,
        code: u16,
        sdp: Option<&SdpSession>,
    ) -> SipResponse {
        let mut resp = SipResponse::with_default_reason(code);
        for via in req.headers.get_all("Via") {
            resp.headers.push("Via", via);
        }
        if let Some(from) = req.headers.get("From") {
            resp.headers.push("From", from);
        }
        let mut to = req
            .headers
            .to()
            .unwrap_or_else(|_| NameAddr::new(&self.local_uri));
        if to.tag().is_none() {
            to.set_param("tag", Some(self.id.local_tag.clone()));
        }
        resp.headers.push("To", to.to_string());
        if let Some(cid) = req.headers.call_id() {
            resp.headers.push("Call-ID", cid);
        }
        if let Some(cseq) = req.headers.get("CSeq") {
            resp.headers.push("CSeq", cseq);
        }
        resp.headers.push("Contact", self.formatted_contact());
        if let Some(sdp_body) = sdp {
            resp = resp.with_body("application/sdp", sdp_body.serialize().into_bytes());
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdp::{negotiate_answer, LocalMediaCaps};

    #[test]
    fn volte_mo_mt_full_call_flow_with_183_prack_update_180_200_ack_bye() {
        // MO starts VoLTE INVITE with QoS preconditions.
        let mo_offer = SdpSession::build_volte_offer("2001:db8::1", 49170, 1001);
        let (mut mo, invite) = CallDialog::start_outgoing(OutgoingCallParams {
            call_id: "volte-call-1@ue".into(),
            local_tag: "mo-tag".into(),
            local_uri: "sip:+62811111111@ims.mnc010.mcc510.3gppnetwork.org".into(),
            remote_uri: "sip:+62822222222@ims.mnc010.mcc510.3gppnetwork.org;user=phone".into(),
            local_contact: "sip:+62811111111@[2001:db8::1]:5062".into(),
            local_via_host: "[2001:db8::1]:5062".into(),
            transport: Transport::Tcp,
            route_set: alloc::vec!["sip:orig@scscf.ims.mnc010.mcc510.3gppnetwork.org:6060;lr".into()],
            access_network_info: Some(PAccessNetworkInfo::e_utran_fdd("5101000010001234")),
            sdp_offer: mo_offer.clone(),
            is_video: false,
        });
        assert_eq!(mo.state, CallState::Calling);
        assert!(invite.headers.supports("precondition"));
        assert!(invite.headers.supports("100rel"));
        assert!(invite.headers.supports("timer"));

        // MT receives INVITE and negotiates SDP answer for 183 Session Progress (100rel).
        let mut mt = CallDialog::from_incoming_invite(
            &invite,
            "mt-tag",
            "sip:+62822222222@[2001:db8::2]:5062",
            "[2001:db8::2]:5062",
            Transport::Tcp,
        )
        .unwrap();
        let neg = negotiate_answer(
            mt.remote_sdp.as_ref().unwrap(),
            &LocalMediaCaps {
                local_ip: "2001:db8::2".into(),
                audio_port: 50000,
                video_port: None,
                local_qos_met: false,
                session_id: 2002,
            },
        );
        let resp_183 = mt.create_183_session_progress(&invite, neg.answer, true);
        assert_eq!(resp_183.status_code, status::SESSION_PROGRESS);
        assert_eq!(resp_183.headers.rseq(), Some(1));

        // MO processes 183 -> automatically generates PRACK.
        let mo_183_out = mo.handle_response(&resp_183);
        assert_eq!(mo.state, CallState::EarlyMedia);
        assert_eq!(mo_183_out.outgoing_requests.len(), 1);
        let prack = &mo_183_out.outgoing_requests[0];
        assert_eq!(prack.method, Method::Prack);
        assert_eq!(prack.headers.rack(), Some(RAck::new(1, 1, Method::Invite)));

        // MT handles PRACK -> 200 OK.
        let mt_prack_out = mt.handle_request(prack);
        assert_eq!(mt_prack_out.outgoing_responses[0].status_code, status::OK);

        // Local dedicated EPS bearer ready -> MO sends UPDATE with curr:qos local sendrecv.
        let mut updated_sdp = mo_offer;
        updated_sdp.mark_local_qos_met();
        let update_req = mo.create_update(updated_sdp);
        assert_eq!(update_req.method, Method::Update);
        let mt_upd_out = mt.handle_request(&update_req);
        assert_eq!(mt_upd_out.outgoing_responses[0].status_code, status::OK);

        // MT alerts -> 180 Ringing, then answers -> 200 OK.
        let resp_180 = mt.create_180_ringing(&invite, false);
        mo.handle_response(&resp_180);
        assert_eq!(mo.state, CallState::Ringing);

        let resp_200 = mt.create_200_ok(&invite, None);
        let mo_200_out = mo.handle_response(&resp_200);
        assert_eq!(mo.state, CallState::Established);
        let ack = &mo_200_out.outgoing_requests[0];
        assert_eq!(ack.method, Method::Ack);
        mt.handle_request(ack);
        assert_eq!(mt.state, CallState::Established);

        // MO hangs up -> BYE -> MT 200 OK -> Terminated.
        let bye = mo.create_bye();
        assert_eq!(mo.state, CallState::Terminating);
        let mt_bye_out = mt.handle_request(&bye);
        assert_eq!(mt.state, CallState::Terminated);
        mo.handle_response(&mt_bye_out.outgoing_responses[0]);
        assert_eq!(mo.state, CallState::Terminated);
    }
}
