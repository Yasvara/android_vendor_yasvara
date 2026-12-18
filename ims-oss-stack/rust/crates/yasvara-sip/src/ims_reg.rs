// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

//! 3GPP TS 24.229 IMS Registration State Machine (Initial REGISTER -> 401 AKA
//! Challenge -> Authenticated REGISTER with RFC 3329 Security-Verify -> 200 OK
//! P-Associated-URI / Service-Route), `SUBSCRIBE`/`NOTIFY` (`Event: reg`), and
//! SMSoIP `MESSAGE` (3GPP TS 24.341).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::aka_auth::{AkaError, DigestAuthorization, UsimAkaAuthenticator, WwwAuthenticate};
use crate::sip_parser::{
    status, CSeq, Method, NameAddr, PAccessNetworkInfo, SecurityMechanism, SipRequest, SipResponse,
    Via,
};
use crate::transaction::{make_branch, Transport};

/// Default 3GPP TS 24.229 IMS registration lifetime (600,000 seconds).
pub const DEFAULT_IMS_EXPIRES: u32 = 600_000;

/// Errors returned by the IMS Registration state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImsRegError {
    UnexpectedStatus(u16),
    MissingWwwAuthenticate,
    AuthError(AkaError),
    NotRegistered,
}

impl fmt::Display for ImsRegError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedStatus(c) => write!(f, "unexpected SIP status code: {c}"),
            Self::MissingWwwAuthenticate => {
                write!(f, "401 Unauthorized missing WWW-Authenticate header")
            }
            Self::AuthError(e) => write!(f, "AKA authentication error: {e}"),
            Self::NotRegistered => write!(f, "IMS UE is not registered"),
        }
    }
}

impl From<AkaError> for ImsRegError {
    fn from(e: AkaError) -> Self {
        Self::AuthError(e)
    }
}

/// IMS Registration lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegState {
    Unregistered,
    RegisteringInitial,
    Challenged401,
    RegisteringAuth,
    Registered,
    ReRegistering,
    Deregistering,
    Failed,
}

/// Configuration for an IMS UE registration session.
#[derive(Debug, Clone)]
pub struct ImsRegConfig {
    /// Private User Identity (IMPI), e.g., `510101234567890@ims.mnc010.mcc510.3gppnetwork.org`.
    pub impi: String,
    /// Public User Identity (IMPU), e.g., `sip:510101234567890@ims.mnc010.mcc510.3gppnetwork.org`.
    pub impu: String,
    /// Home IMS domain, e.g., `ims.mnc010.mcc510.3gppnetwork.org`.
    pub home_domain: String,
    /// Local UE IP address (IPv6 or IPv4) on the IMS PDN.
    pub local_ip: String,
    /// Local SIP signaling port (unprotected or IPsec client port).
    pub local_port: u16,
    /// Transport protocol (`TCP` or `UDP`).
    pub transport: Transport,
    /// 3GPP `P-Access-Network-Info` header value.
    pub access_network_info: PAccessNetworkInfo,
    /// RFC 3329 `Security-Client` IPsec-3GPP mechanism(s) offered by UE.
    pub security_client: Vec<SecurityMechanism>,
    /// Requested registration duration in seconds.
    pub expires: u32,
    /// Optional `+sip.instance` URN (e.g., `<urn:gsma:imei:...>`).
    pub instance_id: Option<String>,
    /// Advertise ViLTE (`video`) capability on `Contact`.
    pub enable_vilte: bool,
    /// Advertise SMSoIP (`+g.3gpp.smsip`) capability on `Contact`.
    pub enable_smsoip: bool,
}

impl ImsRegConfig {
    pub fn local_via_host(&self) -> String {
        if self.local_ip.contains(':') {
            format!("[{}]:{}", self.local_ip, self.local_port)
        } else {
            format!("{}:{}", self.local_ip, self.local_port)
        }
    }

    pub fn local_contact_uri(&self) -> String {
        let user = self
            .impu
            .strip_prefix("sip:")
            .and_then(|s| s.split('@').next())
            .unwrap_or("ue");
        format!("sip:{user}@{}", self.local_via_host())
    }
}

/// Output of solving a `401 Unauthorized` AKA challenge.
#[derive(Debug, Clone)]
pub struct AuthRegisterResult {
    /// Authenticated `REGISTER` request (or sync-failure retry with `auts`) ready to send.
    pub request: SipRequest,
    /// Derived `(CK, IK)` IPsec keys to program into kernel XFRM SAs when auth succeeded.
    pub aka_keys: Option<([u8; 16], [u8; 16])>,
    /// Parsed `Security-Server` entries from the 401 response (mirrored in `Security-Verify`).
    pub security_server: Vec<SecurityMechanism>,
    /// `true` if USIM reported SQN sync failure (`0xDC`) and this REGISTER carries `auts`.
    pub is_sync_retry: bool,
}

/// 3GPP TS 24.229 IMS Registration state machine.
#[derive(Debug, Clone)]
pub struct ImsRegistration {
    pub config: ImsRegConfig,
    pub state: RegState,
    pub call_id: String,
    pub from_tag: String,
    pub cseq: u32,
    pub nc: u32,
    pub negotiated_expires: u32,
    pub associated_uris: Vec<NameAddr>,
    pub service_routes: Vec<NameAddr>,
    pub security_server: Vec<SecurityMechanism>,
    pub aka_keys: Option<([u8; 16], [u8; 16])>,
    last_challenge: Option<WwwAuthenticate>,
    branch_counter: u64,
}

impl ImsRegistration {
    pub fn new(config: ImsRegConfig, call_id: impl Into<String>, from_tag: impl Into<String>) -> Self {
        let expires = config.expires;
        Self {
            config,
            state: RegState::Unregistered,
            call_id: call_id.into(),
            from_tag: from_tag.into(),
            cseq: 1,
            nc: 0,
            negotiated_expires: expires,
            associated_uris: Vec::new(),
            service_routes: Vec::new(),
            security_server: Vec::new(),
            aka_keys: None,
            last_challenge: None,
            branch_counter: 1,
        }
    }

    fn next_branch(&mut self) -> String {
        let b = make_branch(self.branch_counter);
        self.branch_counter += 1;
        b
    }

    fn registrar_uri(&self) -> String {
        format!("sip:{}", self.config.home_domain)
    }

    /// Preferred public identity (first `sip:` entry in `P-Associated-URI`, or configured IMPU).
    pub fn preferred_identity(&self) -> &str {
        self.associated_uris
            .iter()
            .find(|u| u.uri.starts_with("sip:"))
            .map(|u| u.uri.as_str())
            .unwrap_or(&self.config.impu)
    }

    /// Service-Route URIs as plain strings for populating `Route` on outgoing INVITE/MESSAGE/SUBSCRIBE.
    pub fn service_route_uris(&self) -> Vec<String> {
        self.service_routes.iter().map(|r| r.uri.clone()).collect()
    }

    /// Recommended re-registration refresh interval in seconds (per 3GPP TS 24.229).
    pub fn refresh_interval_secs(&self) -> u32 {
        if self.negotiated_expires > 1200 {
            self.negotiated_expires.saturating_sub(600)
        } else {
            core::cmp::max(self.negotiated_expires / 2, 30)
        }
    }

    fn format_contact(&self, expires: u32) -> String {
        let mut s = format!("<{}>", self.config.local_contact_uri());
        if let Some(ref inst) = self.config.instance_id {
            s.push_str(&format!(";+sip.instance=\"{inst}\""));
        }
        s.push_str(";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"");
        if self.config.enable_vilte {
            s.push_str(";video");
        }
        if self.config.enable_smsoip {
            s.push_str(";+g.3gpp.smsip");
        }
        s.push_str(&format!(";expires={expires}"));
        s
    }

    /// Step 1: Build the initial unprotected IMS `REGISTER` request.
    pub fn build_initial_register(&mut self) -> SipRequest {
        self.state = RegState::RegisteringInitial;
        let auth_hdr = DigestAuthorization::initial_empty(
            &self.config.impi,
            &self.config.home_domain,
            &self.registrar_uri(),
        );
        self.build_register_internal(self.config.expires, &auth_hdr, false)
    }

    /// Step 2: Handle `401 Unauthorized` from P-CSCF/S-CSCF, delegate Milenage AKA
    /// authentication to `usim` (`yasvara_rild`), and build the authenticated `REGISTER`.
    pub fn handle_401_challenge(
        &mut self,
        resp: &SipResponse,
        cnonce: &str,
        usim: &mut dyn UsimAkaAuthenticator,
    ) -> Result<AuthRegisterResult, ImsRegError> {
        if resp.status_code != status::UNAUTHORIZED {
            return Err(ImsRegError::UnexpectedStatus(resp.status_code));
        }
        let www_raw = resp
            .headers
            .get("WWW-Authenticate")
            .ok_or(ImsRegError::MissingWwwAuthenticate)?;
        let challenge = WwwAuthenticate::parse(www_raw)?;
        self.state = RegState::Challenged401;

        let sec_server = resp.headers.security_server();
        if !sec_server.is_empty() {
            self.security_server = sec_server.clone();
        }

        self.nc += 1;
        let reg_uri = self.registrar_uri();
        let digest = DigestAuthorization::solve_aka(
            &challenge,
            &self.config.impi,
            "REGISTER",
            &reg_uri,
            cnonce,
            self.nc,
            usim,
        )?;

        let is_sync_retry = digest.auts.is_some();
        let aka_keys = digest.aka_keys;
        if aka_keys.is_some() {
            self.aka_keys = aka_keys;
        }
        self.last_challenge = Some(challenge);
        self.state = RegState::RegisteringAuth;

        let req = self.build_register_internal(
            self.config.expires,
            &digest.to_header_value(),
            !self.security_server.is_empty(),
        );

        Ok(AuthRegisterResult {
            request: req,
            aka_keys,
            security_server: self.security_server.clone(),
            is_sync_retry,
        })
    }

    /// Step 3: Process `200 OK` to `REGISTER` (extracting `P-Associated-URI`, `Service-Route`, `Expires`).
    pub fn handle_200_ok(&mut self, resp: &SipResponse) -> Result<(), ImsRegError> {
        if resp.status_code != status::OK {
            return Err(ImsRegError::UnexpectedStatus(resp.status_code));
        }
        if self.state == RegState::Deregistering {
            self.state = RegState::Unregistered;
            self.associated_uris.clear();
            self.service_routes.clear();
            return Ok(());
        }

        let assoc = resp.headers.p_associated_uris();
        if !assoc.is_empty() {
            self.associated_uris = assoc;
        }
        let routes = resp.headers.service_routes();
        if !routes.is_empty() {
            self.service_routes = routes;
        }
        if let Some(exp) = resp.headers.expires() {
            self.negotiated_expires = exp;
        } else if let Some(contact_raw) = resp.headers.get("Contact") {
            if let Ok(na) = NameAddr::parse(contact_raw) {
                if let Some(exp_s) = na.param("expires") {
                    if let Ok(exp) = exp_s.parse::<u32>() {
                        self.negotiated_expires = exp;
                    }
                }
            }
        }
        self.state = RegState::Registered;
        Ok(())
    }

    /// Handle a non-401 error response (e.g., `423 Interval Too Brief` or `403 Forbidden`).
    pub fn handle_error_response(&mut self, resp: &SipResponse) {
        if resp.status_code == status::INTERVAL_TOO_BRIEF {
            if let Some(min_exp) = resp
                .headers
                .get("Min-Expires")
                .and_then(|v| v.trim().parse::<u32>().ok())
            {
                self.config.expires = min_exp;
                self.negotiated_expires = min_exp;
            }
        }
        self.state = RegState::Failed;
    }

    /// Build a periodic re-`REGISTER` request.
    pub fn build_reregister(&mut self) -> SipRequest {
        self.state = RegState::ReRegistering;
        let auth_hdr = DigestAuthorization::initial_empty(
            &self.config.impi,
            &self.config.home_domain,
            &self.registrar_uri(),
        );
        self.build_register_internal(
            self.config.expires,
            &auth_hdr,
            !self.security_server.is_empty(),
        )
    }

    /// Build a de-`REGISTER` request (`Expires: 0`).
    pub fn build_deregister(&mut self) -> SipRequest {
        self.state = RegState::Deregistering;
        let auth_hdr = DigestAuthorization::initial_empty(
            &self.config.impi,
            &self.config.home_domain,
            &self.registrar_uri(),
        );
        self.build_register_internal(0, &auth_hdr, !self.security_server.is_empty())
    }

    /// Build a `SUBSCRIBE` request for the `reg` event package (3GPP TS 24.229 Section 5.1.1.3).
    pub fn build_reg_event_subscribe(
        &mut self,
        call_id: &str,
        from_tag: &str,
        expires: u32,
    ) -> Result<SipRequest, ImsRegError> {
        if self.state != RegState::Registered {
            return Err(ImsRegError::NotRegistered);
        }
        let branch = self.next_branch();
        let impu = self.preferred_identity().to_string();
        let mut req = SipRequest::new(Method::Subscribe, impu.clone());
        req.headers.push(
            "Via",
            Via::new(
                self.config.transport.as_via_token(),
                self.config.local_via_host(),
                branch,
            )
            .to_string(),
        );
        req.headers.push("Max-Forwards", "70");
        for route in &self.service_routes {
            req.headers.push("Route", route.to_string());
        }
        req.headers
            .push("From", NameAddr::with_tag(&impu, from_tag).to_string());
        req.headers.push("To", NameAddr::new(&impu).to_string());
        req.headers.push("Call-ID", call_id);
        req.headers
            .push("CSeq", CSeq::new(1, Method::Subscribe).to_string());
        req.headers
            .push("Contact", format!("<{}>", self.config.local_contact_uri()));
        req.headers.push("Event", "reg");
        req.headers.push("Accept", "application/reginfo+xml");
        req.headers.push("Expires", format!("{expires}"));
        req.headers.push("P-Preferred-Identity", format!("<{impu}>"));
        req.headers.push(
            "P-Access-Network-Info",
            self.config.access_network_info.to_string(),
        );
        Ok(req)
    }

    /// Build a `200 OK` response for an incoming `NOTIFY` request.
    pub fn build_notify_200_ok(&self, notify: &SipRequest) -> SipResponse {
        let mut resp = SipResponse::with_default_reason(status::OK);
        for via in notify.headers.get_all("Via") {
            resp.headers.push("Via", via);
        }
        if let Some(from) = notify.headers.get("From") {
            resp.headers.push("From", from);
        }
        if let Some(to) = notify.headers.get("To") {
            resp.headers.push("To", to);
        }
        if let Some(cid) = notify.headers.call_id() {
            resp.headers.push("Call-ID", cid);
        }
        if let Some(cseq) = notify.headers.get("CSeq") {
            resp.headers.push("CSeq", cseq);
        }
        resp
    }

    /// Build an SMSoIP `MESSAGE` request carrying a 3GPP RP-DATA payload (3GPP TS 24.341).
    pub fn build_smsoip_message(
        &mut self,
        smsc_uri: &str,
        call_id: &str,
        from_tag: &str,
        rp_data: Vec<u8>,
    ) -> Result<SipRequest, ImsRegError> {
        if self.state != RegState::Registered {
            return Err(ImsRegError::NotRegistered);
        }
        let branch = self.next_branch();
        let impu = self.preferred_identity().to_string();
        let mut req = SipRequest::new(Method::Message, smsc_uri);
        req.headers.push(
            "Via",
            Via::new(
                self.config.transport.as_via_token(),
                self.config.local_via_host(),
                branch,
            )
            .to_string(),
        );
        req.headers.push("Max-Forwards", "70");
        for route in &self.service_routes {
            req.headers.push("Route", route.to_string());
        }
        req.headers
            .push("From", NameAddr::with_tag(&impu, from_tag).to_string());
        req.headers.push("To", NameAddr::new(smsc_uri).to_string());
        req.headers.push("Call-ID", call_id);
        req.headers
            .push("CSeq", CSeq::new(1, Method::Message).to_string());
        req.headers.push("P-Preferred-Identity", format!("<{impu}>"));
        req.headers.push(
            "P-Access-Network-Info",
            self.config.access_network_info.to_string(),
        );
        req.headers.push("Request-Disposition", "no-fork");
        Ok(req.with_body("application/vnd.3gpp.sms", rp_data))
    }

    fn build_register_internal(
        &mut self,
        expires: u32,
        authorization_header: &str,
        include_security_verify: bool,
    ) -> SipRequest {
        let branch = self.next_branch();
        let seq = self.cseq;
        self.cseq += 1;

        let mut req = SipRequest::new(Method::Register, self.registrar_uri());
        req.headers.push(
            "Via",
            Via::new(
                self.config.transport.as_via_token(),
                self.config.local_via_host(),
                branch,
            )
            .to_string(),
        );
        req.headers.push("Max-Forwards", "70");
        req.headers.push(
            "From",
            NameAddr::with_tag(&self.config.impu, &self.from_tag).to_string(),
        );
        req.headers
            .push("To", NameAddr::new(&self.config.impu).to_string());
        req.headers.push("Call-ID", self.call_id.clone());
        req.headers
            .push("CSeq", CSeq::new(seq, Method::Register).to_string());
        req.headers.push("Contact", self.format_contact(expires));
        req.headers.push("Expires", format!("{expires}"));
        req.headers.push("Authorization", authorization_header);
        req.headers.push("Supported", "path, sec-agree, gruu");
        req.headers.push("Require", "sec-agree");
        req.headers.push("Proxy-Require", "sec-agree");
        for sec in &self.config.security_client {
            req.headers.push("Security-Client", sec.to_string());
        }
        if include_security_verify {
            for sec in &self.security_server {
                req.headers.push("Security-Verify", sec.to_string());
            }
        }
        req.headers.push(
            "P-Access-Network-Info",
            self.config.access_network_info.to_string(),
        );
        req
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aka_auth::{AkaNonce, UsimAuthResult};

    struct FakeRildUsim;

    impl UsimAkaAuthenticator for FakeRildUsim {
        fn authenticate(
            &mut self,
            _rand: &[u8; 16],
            _autn: &[u8; 16],
        ) -> Result<UsimAuthResult, AkaError> {
            Ok(UsimAuthResult::Success {
                res: alloc::vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04],
                ck: [0x11; 16],
                ik: [0x22; 16],
            })
        }
    }

    #[test]
    fn full_ims_registration_subscribe_and_smsoip_flow() {
        let cfg = ImsRegConfig {
            impi: "510101234567890@ims.mnc010.mcc510.3gppnetwork.org".into(),
            impu: "sip:510101234567890@ims.mnc010.mcc510.3gppnetwork.org".into(),
            home_domain: "ims.mnc010.mcc510.3gppnetwork.org".into(),
            local_ip: "2001:db8::50".into(),
            local_port: 5062,
            transport: Transport::Tcp,
            access_network_info: PAccessNetworkInfo::e_utran_fdd("5101000010001234"),
            security_client: alloc::vec![SecurityMechanism::ipsec_3gpp(
                "hmac-sha-1-96",
                "aes-cbc",
                10001,
                10002,
                5062,
                5064
            )],
            expires: DEFAULT_IMS_EXPIRES,
            instance_id: Some("<urn:gsma:imei:35123456-789012-0>".into()),
            enable_vilte: true,
            enable_smsoip: true,
        };

        let mut reg = ImsRegistration::new(cfg, "reg-cid-1@ue", "reg-tag-1");
        let init_req = reg.build_initial_register();
        assert_eq!(reg.state, RegState::RegisteringInitial);
        assert_eq!(init_req.method, Method::Register);
        assert!(!init_req.headers.security_client().is_empty());

        // Simulate 401 Unauthorized from S-CSCF with AKAv1-MD5 + Security-Server.
        let nonce_b64 = (AkaNonce {
            rand: [0xA1; 16],
            autn: [0xB2; 16],
            server_data: Vec::new(),
        })
        .encode_base64();
        let mut resp_401 = SipResponse::with_default_reason(status::UNAUTHORIZED);
        resp_401.headers.push(
            "WWW-Authenticate",
            format!(
                "Digest realm=\"ims.mnc010.mcc510.3gppnetwork.org\", nonce=\"{nonce_b64}\", algorithm=AKAv1-MD5, qop=\"auth\""
            ),
        );
        resp_401.headers.push(
            "Security-Server",
            SecurityMechanism::ipsec_3gpp("hmac-sha-1-96", "aes-cbc", 20001, 20002, 5066, 5068)
                .to_string(),
        );

        let mut usim = FakeRildUsim;
        let auth_res = reg
            .handle_401_challenge(&resp_401, "cnonce-abc", &mut usim)
            .unwrap();
        assert_eq!(reg.state, RegState::RegisteringAuth);
        assert!(!auth_res.is_sync_retry);
        assert_eq!(auth_res.aka_keys, Some(([0x11; 16], [0x22; 16])));
        assert_eq!(auth_res.request.headers.security_verify().len(), 1);
        assert_eq!(
            auth_res.request.headers.security_verify()[0].spi_c(),
            Some(20001)
        );

        // Simulate 200 OK with P-Associated-URI and Service-Route.
        let mut resp_200 = SipResponse::with_default_reason(status::OK);
        resp_200.headers.push(
            "P-Associated-URI",
            "<sip:+628111222333@ims.mnc010.mcc510.3gppnetwork.org>, <tel:+628111222333>",
        );
        resp_200.headers.push(
            "Service-Route",
            "<sip:orig@scscf.ims.mnc010.mcc510.3gppnetwork.org:6060;lr>",
        );
        resp_200.headers.push("Expires", "3600");

        reg.handle_200_ok(&resp_200).unwrap();
        assert_eq!(reg.state, RegState::Registered);
        assert_eq!(
            reg.preferred_identity(),
            "sip:+628111222333@ims.mnc010.mcc510.3gppnetwork.org"
        );
        assert_eq!(reg.service_route_uris().len(), 1);
        assert_eq!(reg.negotiated_expires, 3600);
        assert_eq!(reg.refresh_interval_secs(), 3000);

        // SUBSCRIBE (Event: reg)
        let sub = reg
            .build_reg_event_subscribe("sub-cid-1", "sub-tag-1", 3600)
            .unwrap();
        assert_eq!(sub.method, Method::Subscribe);
        assert_eq!(sub.headers.get("Event"), Some("reg"));

        // SMSoIP MESSAGE
        let sms = reg
            .build_smsoip_message(
                "sip:+62811000000@ims.mnc010.mcc510.3gppnetwork.org",
                "sms-cid-1",
                "sms-tag-1",
                alloc::vec![0x00, 0x01, 0x00, 0x07, 0x91],
            )
            .unwrap();
        assert_eq!(sms.method, Method::Message);
        assert_eq!(sms.headers.get("Content-Type"), Some("application/vnd.3gpp.sms"));
    }
}
