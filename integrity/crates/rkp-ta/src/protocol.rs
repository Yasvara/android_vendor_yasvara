// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

//! Pure host-testable Qualcomm KeyMint RKP CSR v2 wire protocol.

use crate::{cbor, Failure};

/// RKP CSR v2 command id, little-endian on the wire.
pub const CSR_COMMAND: u32 = 0x3122;
/// The TA writes its response into one fixed shared buffer.
pub const BUFFER_SIZE: usize = 0xa000;
/// A request that cannot fit that buffer is refused before anything reaches vendor code.
pub const MAX_REQUEST_SIZE: usize = 0x9000;

/// `{4: challenge, 57: bstr([COSE_Key])}` prefixed with the little-endian command id.
pub fn build_request(challenge: &[u8], x: &[u8], y: &[u8]) -> Result<Vec<u8>, Failure> {
    let mut cose_key = Vec::with_capacity(80);
    cbor::map_header(5, &mut cose_key);
    cbor::key(1, &mut cose_key);
    cbor::unsigned(2, &mut cose_key); // kty: EC2
    cbor::key(3, &mut cose_key);
    cbor::key(-7, &mut cose_key); // alg: ES256
    cbor::key(-1, &mut cose_key);
    cbor::unsigned(1, &mut cose_key); // crv: P-256
    cbor::key(-2, &mut cose_key);
    cbor::bytes(x, &mut cose_key);
    cbor::key(-3, &mut cose_key);
    cbor::bytes(y, &mut cose_key);

    let mut keys = Vec::with_capacity(1 + cose_key.len());
    cbor::array_header(1, &mut keys);
    keys.extend_from_slice(&cose_key);

    let mut request = Vec::with_capacity(16 + challenge.len() + keys.len());
    request.extend_from_slice(&CSR_COMMAND.to_le_bytes());
    cbor::map_header(2, &mut request);
    cbor::key(4, &mut request);
    cbor::bytes(challenge, &mut request);
    cbor::key(57, &mut request);
    cbor::bytes(&keys, &mut request);

    if request.len() - 4 > MAX_REQUEST_SIZE {
        return Err(Failure::Usage("CSR request is too large".into()));
    }
    Ok(request)
}

/// The TA reply is `[i32 status][u32 length][payload]`, little-endian.
pub fn response_payload(response: &[u8]) -> Result<Vec<u8>, Failure> {
    if response.len() < 8 {
        return Err(Failure::InvalidResponse("truncated header".into()));
    }
    let status = i32::from_le_bytes(response[..4].try_into().unwrap());
    if status != 0 {
        return Err(Failure::Rejected(status));
    }
    let length = u32::from_le_bytes(response[4..8].try_into().unwrap()) as usize;
    if length == 0 || length > BUFFER_SIZE - 8 || length > response.len() - 8 {
        return Err(Failure::InvalidResponse("invalid payload length".into()));
    }
    Ok(response[8..8 + length].to_vec())
}

/// Accepts a bare `AuthenticatedRequest` array or firmware wrapping it in field 61.
pub fn unwrap_payload(payload: &[u8]) -> Result<Vec<u8>, Failure> {
    let mut reader = cbor::Reader::new(payload);
    match reader.peek_major() {
        Some(4) => Ok(payload.to_vec()),
        Some(5) => {
            let entries = reader
                .map_header()
                .map_err(|e| Failure::InvalidResponse(e.to_string()))?;
            for _ in 0..entries {
                let key = reader
                    .int_key()
                    .map_err(|e| Failure::InvalidResponse(e.to_string()))?;
                if key == 61 {
                    let bytes = reader
                        .byte_string()
                        .map_err(|e| Failure::InvalidResponse(e.to_string()))?;
                    if bytes.is_empty() {
                        return Err(Failure::InvalidResponse(
                            "empty AuthenticatedRequest".into(),
                        ));
                    }
                    return Ok(bytes.to_vec());
                }
                reader
                    .skip(0)
                    .map_err(|e| Failure::InvalidResponse(e.to_string()))?;
            }
            Err(Failure::InvalidResponse(
                "KeyMint response missing field 61".into(),
            ))
        }
        _ => Err(Failure::InvalidResponse(
            "unexpected KeyMint response".into(),
        )),
    }
}
