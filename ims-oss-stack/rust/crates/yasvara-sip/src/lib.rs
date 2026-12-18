// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

//! `yasvara-sip`: Zero-dependency, `no_std` + `alloc` Rust SIP/SDP signaling crate
//! for Yasvara OSS VoLTE & ViLTE (3GPP IMS).
//!
//! Modules:
//! - [`sip_parser`]: RFC 3261 SIP request/response parser & serializer + 3GPP IMS headers
//!   (`P-Associated-URI`, `P-Access-Network-Info`, `P-Preferred-Identity`, `Service-Route`,
//!   `Security-Client`/`Security-Server`/`Security-Verify`, `Supported`, `RAck`/`RSeq`).
//! - [`sdp`]: RFC 4566 SDP offer/answer builder & parser for VoLTE audio (EVS, AMR-WB,
//!   AMR-NB, `telephone-event`, RFC 3312 QoS preconditions) and ViLTE video (H.265/HEVC, H.264).
//! - [`transaction`]: Sans-IO RFC 3261 Section 17 client/server transaction state machines.
//! - [`dialog`]: VoLTE/ViLTE call dialog state machine (`INVITE`, `100`, `183`, `PRACK`,
//!   `UPDATE`, `180`, `200`, `ACK`, `CANCEL`, `BYE`).
//! - [`ims_reg`]: 3GPP TS 24.229 IMS registration, `SUBSCRIBE`/`NOTIFY`, and SMSoIP `MESSAGE`.
//! - [`aka_auth`]: Pure-Rust MD5/SHA-256/HMAC/Base64 + Digest-AKAv1-MD5 & AKAv2-SHA-256
//!   challenge solver delegating Milenage USIM `AUTHENTICATE` to `yasvara_rild`.

#![no_std]

extern crate alloc;

pub mod aka_auth;
pub mod dialog;
pub mod ims_reg;
pub mod sdp;
pub mod sip_parser;
pub mod transaction;

pub use aka_auth::{
    AkaError, AkaNonce, DigestAlgorithm, DigestAuthorization, UsimAkaAuthenticator, UsimAuthResult,
    WwwAuthenticate,
};
pub use dialog::{CallDialog, CallState, DialogId, DialogOutput, OutgoingCallParams};
pub use ims_reg::{
    AuthRegisterResult, ImsRegConfig, ImsRegError, ImsRegistration, RegState, DEFAULT_IMS_EXPIRES,
};
pub use sdp::{
    negotiate_answer, Connection, LocalMediaCaps, MediaDescription, MediaDirection,
    NegotiationResult, Origin, QosDirection, QosPreconditions, QosStrength, RtpCodec, SdpError,
    SdpSession,
};
pub use sip_parser::{
    status, CSeq, Header, Headers, Method, NameAddr, PAccessNetworkInfo, RAck, SecurityMechanism,
    SipError, SipMessage, SipRequest, SipResponse, Via, SIP_VERSION,
};
pub use transaction::{
    InviteClientState, InviteClientTransaction, InviteServerState, InviteServerTransaction,
    NonInviteClientState, NonInviteClientTransaction, NonInviteServerState,
    NonInviteServerTransaction, TimerKind, TransactionAction, TransactionKey, Transport,
};
