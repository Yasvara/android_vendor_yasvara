// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

//! `rkp_ta` - thin Qualcomm KeyMint TA exchange for RKP CSR v2.
//!
//! This is a deliberately small port of the V2 path documented in Duck-ToolBox's
//! `duck-rkp-device` (MIT, (c) the Duck-ToolBox authors): build `{4: challenge,
//! 57: bstr([COSE_Key])}`, prefix the little-endian command id `0x3122`, hand it to
//! `keymasterutils::KeymasterUtils::send_cmd` in the TEE, and unwrap the signed
//! `AuthenticatedRequest` from the reply. No network, no key material, no files: the
//! caller owns the private key and talks to Google RKP itself.
//!
//! It must run as root in a context that can reach `/dev/smcinvoke`; callers set
//! `LD_LIBRARY_PATH` so the vendor KeymasterUtils library and its dependencies resolve
//! in the default linker namespace.

use std::process::ExitCode;

mod cbor;

/// RKP CSR v2 command id, little-endian on the wire.
const CSR_COMMAND: u32 = 0x3122;
/// The TA writes its response into one fixed shared buffer.
const BUFFER_SIZE: usize = 0xa000;
/// A request that cannot fit that buffer is refused before anything reaches vendor code.
const MAX_REQUEST_SIZE: usize = 0x9000;
const DEFAULT_LIBRARY: &str = "/vendor/lib64/libkeymasterdeviceutils.so";
#[cfg(target_os = "android")]
const CONSTRUCTOR: &[u8] = b"_ZN14keymasterutils14KeymasterUtilsC1E26keymaster_security_level_t\0";
#[cfg(target_os = "android")]
const DESTRUCTOR: &[u8] = b"_ZN14keymasterutils14KeymasterUtilsD1Ev\0";
#[cfg(target_os = "android")]
const SEND_COMMAND: &[u8] = b"_ZN14keymasterutils14KeymasterUtils8send_cmdEPvjS1_j\0";

fn main() -> ExitCode {
    match run() {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("{}", error.to_json());
            ExitCode::from(1)
        }
    }
}

struct Options {
    challenge: Vec<u8>,
    x: Vec<u8>,
    y: Vec<u8>,
    library: String,
}

#[derive(Debug)]
enum Failure {
    Usage(String),
    Transport(String),
    Rejected(i32),
    InvalidResponse(String),
}

impl Failure {
    fn code(&self) -> &'static str {
        match self {
            Self::Usage(_) => "invalid_request",
            Self::Transport(_) => "ta_transport_error",
            Self::Rejected(_) => "ta_rejected",
            Self::InvalidResponse(_) => "invalid_ta_response",
        }
    }

    fn status(&self) -> Option<i32> {
        match self {
            Self::Rejected(status) => Some(*status),
            _ => None,
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::Usage(m) | Self::Transport(m) | Self::InvalidResponse(m) => m,
            Self::Rejected(_) => "KeyMint rejected the CSR request",
        }
    }

    fn to_json(&self) -> String {
        let status = self
            .status()
            .map(|s| format!(",\"status\":{s}"))
            .unwrap_or_default();
        format!(
            "{{\"ok\":false,\"code\":\"{}\"{status},\"message\":\"{}\"}}",
            self.code(),
            json_escape(self.message())
        )
    }
}

fn run() -> Result<String, Failure> {
    let options = parse_args(std::env::args().skip(1))?;
    let request = build_request(&options.challenge, &options.x, &options.y)?;
    let payload = exchange(&options.library, &request)?;
    let unwrapped = unwrap_payload(&payload)?;
    Ok(format!(
        "{{\"ok\":true,\"payload_hex\":\"{}\"}}",
        hex_encode(&unwrapped)
    ))
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Options, Failure> {
    let mut challenge = None;
    let mut x = None;
    let mut y = None;
    let mut library = DEFAULT_LIBRARY.to_string();
    let mut args = args;
    while let Some(arg) = args.next() {
        let mut value = |name: &str| -> Result<String, Failure> {
            args.next()
                .ok_or_else(|| Failure::Usage(format!("{name} needs a value")))
        };
        match arg.as_str() {
            "--challenge" => challenge = Some(hex_decode(&value("--challenge")?)?),
            "--x" => x = Some(hex_decode(&value("--x")?)?),
            "--y" => y = Some(hex_decode(&value("--y")?)?),
            "--library" => library = value("--library")?,
            "--help" | "-h" => return Err(Failure::Usage(USAGE.to_string())),
            other => return Err(Failure::Usage(format!("unknown argument: {other}"))),
        }
    }
    let challenge = challenge.ok_or_else(|| Failure::Usage("--challenge is required".into()))?;
    if challenge.is_empty() || challenge.len() > 64 {
        return Err(Failure::Usage("challenge must be 1..64 bytes".into()));
    }
    let x = x.ok_or_else(|| Failure::Usage("--x is required".into()))?;
    let y = y.ok_or_else(|| Failure::Usage("--y is required".into()))?;
    if x.len() != 32 || y.len() != 32 {
        return Err(Failure::Usage("--x and --y must each be 32 bytes".into()));
    }
    Ok(Options {
        challenge,
        x,
        y,
        library,
    })
}

const USAGE: &str = "usage: rkp_ta --challenge HEX --x HEX --y HEX [--library PATH]";

/// `{4: challenge, 57: bstr([COSE_Key])}` prefixed with the little-endian command id.
fn build_request(challenge: &[u8], x: &[u8], y: &[u8]) -> Result<Vec<u8>, Failure> {
    let mut cose_key = Vec::new();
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

    let mut keys = Vec::new();
    cbor::array_header(1, &mut keys);
    keys.extend_from_slice(&cose_key);

    let mut payload = Vec::new();
    cbor::map_header(2, &mut payload);
    cbor::key(4, &mut payload);
    cbor::bytes(challenge, &mut payload);
    cbor::key(57, &mut payload);
    cbor::bytes(&keys, &mut payload);

    if payload.len() > MAX_REQUEST_SIZE {
        return Err(Failure::Usage("CSR request is too large".into()));
    }
    let mut request = CSR_COMMAND.to_le_bytes().to_vec();
    request.extend_from_slice(&payload);
    Ok(request)
}

#[cfg(target_os = "android")]
fn exchange(library: &str, request: &[u8]) -> Result<Vec<u8>, Failure> {
    native::exchange(library, request)
}

#[cfg(not(target_os = "android"))]
fn exchange(_library: &str, _request: &[u8]) -> Result<Vec<u8>, Failure> {
    Err(Failure::Transport("Android arm64 required".into()))
}

/// The TA reply is `[i32 status][u32 length][payload]`, little-endian.
fn response_payload(response: &[u8]) -> Result<Vec<u8>, Failure> {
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
fn unwrap_payload(payload: &[u8]) -> Result<Vec<u8>, Failure> {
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

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn hex_decode(input: &str) -> Result<Vec<u8>, Failure> {
    let input = input.trim();
    let input = input.strip_prefix("0x").unwrap_or(input);
    if input.len() % 2 != 0 {
        return Err(Failure::Usage("hex value has an odd length".into()));
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    let bytes = input.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push(hi << 4 | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, Failure> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(Failure::Usage("invalid hex value".into())),
    }
}

fn hex_encode(input: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(input.len() * 2);
    for &byte in input {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}

/// Vendor ABI adapter. The object layout and symbols were observed in the arm64 client and
/// vary with firmware; only this file touches them, and failures stay contained in this
/// short-lived process.
#[cfg(target_os = "android")]
mod native {
    use std::{
        ffi::{c_char, c_int, c_void, CString},
        mem::MaybeUninit,
    };

    use crate::{response_payload, Failure, BUFFER_SIZE, CONSTRUCTOR, DESTRUCTOR, SEND_COMMAND};

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 0;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    type Constructor = unsafe extern "C" fn(*mut c_void, i32);
    type Destructor = unsafe extern "C" fn(*mut c_void);
    type SendCommand = unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut c_void, u32) -> i32;

    // The reference client allocates 0x40 bytes for this vendor class. Never inspect it.
    #[repr(C, align(16))]
    struct VendorObject([MaybeUninit<u8>; 0x40]);

    struct Library(*mut c_void);

    impl Drop for Library {
        fn drop(&mut self) {
            unsafe { dlclose(self.0) };
        }
    }

    struct Session {
        object: Box<VendorObject>,
        destructor: Destructor,
        send: SendCommand,
        _library: Library,
    }

    impl Drop for Session {
        fn drop(&mut self) {
            unsafe { (self.destructor)(self.object.as_mut() as *mut VendorObject as *mut c_void) };
        }
    }

    fn symbol(handle: *mut c_void, name: &[u8]) -> Result<*mut c_void, Failure> {
        let pointer = unsafe { dlsym(handle, name.as_ptr().cast()) };
        if pointer.is_null() {
            return Err(Failure::Transport(format!(
                "missing vendor symbol {}",
                String::from_utf8_lossy(&name[..name.len().saturating_sub(1)])
            )));
        }
        Ok(pointer)
    }

    pub(super) fn exchange(library_path: &str, request: &[u8]) -> Result<Vec<u8>, Failure> {
        let path = CString::new(library_path)
            .map_err(|_| Failure::Transport("library path contains NUL".into()))?;
        // SAFETY: the path is a live NUL-terminated string and the handle is owned by `Library`.
        let handle = unsafe { dlopen(path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        if handle.is_null() {
            return Err(Failure::Transport(format!(
                "cannot load {library_path}; check LD_LIBRARY_PATH and the vendor ABI"
            )));
        }
        let library = Library(handle);
        let constructor: Constructor = unsafe { std::mem::transmute(symbol(handle, CONSTRUCTOR)?) };
        let destructor: Destructor = unsafe { std::mem::transmute(symbol(handle, DESTRUCTOR)?) };
        let send: SendCommand = unsafe { std::mem::transmute(symbol(handle, SEND_COMMAND)?) };

        let mut object = Box::new(VendorObject([MaybeUninit::new(0); 0x40]));
        // SAFETY: aligned writable storage stays at a stable address until Drop; security
        // level 1 is TRUSTED_ENVIRONMENT in the observed vendor interface.
        unsafe { constructor(object.as_mut() as *mut VendorObject as *mut c_void, 1) };
        let mut session = Session {
            object,
            destructor,
            send,
            _library: library,
        };

        let mut request = request.to_vec();
        let mut response = vec![0u8; BUFFER_SIZE];
        // A nonzero sentinel keeps untouched response storage from looking valid.
        response[..4].copy_from_slice(&i32::MIN.to_le_bytes());
        // SAFETY: the live class instance and disjoint writable buffers remain valid for the
        // synchronous call; both sizes fit u32 and match their allocations.
        let status = unsafe {
            (session.send)(
                session.object.as_mut() as *mut VendorObject as *mut c_void,
                request.as_mut_ptr().cast(),
                request.len() as u32,
                response.as_mut_ptr().cast(),
                response.len() as u32,
            )
        };
        if status != 0 {
            return Err(Failure::Transport(format!("send_cmd returned {status}")));
        }
        response_payload(&response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_is_a_two_field_map_with_the_command_header() {
        let challenge = [0xaa; 32];
        let x = [1u8; 32];
        let y = [2u8; 32];
        let request = build_request(&challenge, &x, &y).unwrap();
        assert_eq!(&request[..4], &CSR_COMMAND.to_le_bytes());
        let payload = &request[4..];
        assert_eq!(payload[0], 0xa2);
        let mut reader = cbor::Reader::new(payload);
        assert_eq!(reader.map_header().unwrap(), 2);
        assert_eq!(reader.int_key().unwrap(), 4);
        assert_eq!(reader.byte_string().unwrap(), &challenge);
        assert_eq!(reader.int_key().unwrap(), 57);
        let keys = reader.byte_string().unwrap();
        let mut keys = cbor::Reader::new(keys);
        assert_eq!(keys.peek_major(), Some(4));
        keys.skip(0).unwrap();
    }

    #[test]
    fn response_header_is_bounds_checked() {
        let mut ok = vec![0u8; 8 + 3];
        ok[4..8].copy_from_slice(&3u32.to_le_bytes());
        ok[8..].copy_from_slice(&[1, 2, 3]);
        assert_eq!(response_payload(&ok).unwrap(), [1, 2, 3]);

        let mut rejected = vec![0u8; 8];
        rejected[..4].copy_from_slice(&(-100i32).to_le_bytes());
        assert!(matches!(
            response_payload(&rejected),
            Err(Failure::Rejected(-100))
        ));

        let mut truncated = vec![0u8; 8];
        truncated[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert!(matches!(
            response_payload(&truncated),
            Err(Failure::InvalidResponse(_))
        ));
    }

    #[test]
    fn bare_arrays_pass_through_and_field_61_is_unwrapped() {
        let bare = [0x84, 0x01, 0xa0, 0x40, 0x40];
        assert_eq!(unwrap_payload(&bare).unwrap(), bare);

        // {61: h'0102'}
        let wrapped = [0xa1, 0x18, 0x3d, 0x42, 0x01, 0x02];
        assert_eq!(unwrap_payload(&wrapped).unwrap(), [0x01, 0x02]);

        // {61: h''} is rejected.
        let empty = [0xa1, 0x18, 0x3d, 0x40];
        assert!(matches!(
            unwrap_payload(&empty),
            Err(Failure::InvalidResponse(_))
        ));
    }

    #[test]
    fn hex_round_trips_and_rejects_garbage() {
        assert_eq!(hex_encode(&hex_decode("00AaFf").unwrap()), "00aaff");
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }
}
