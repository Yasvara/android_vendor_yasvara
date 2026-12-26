// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

//! `rkp_ta` - thin Qualcomm KeyMint TA exchange for RKP CSR v2.

use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        io::{AsRawFd, FromRawFd, RawFd},
        net::UnixListener,
    },
    process::ExitCode,
    time::Duration,
};

mod cbor;
mod protocol;
mod ta;

const DEFAULT_LIBRARY: &str = "/vendor/lib64/libkeymasterdeviceutils.so";
const ALLOWED_LIB_PREFIX: &str = "/vendor/lib64/";
const ANDROID_SOCKET_ENV: &str = "ANDROID_SOCKET_yasvara_rkp_ta";
const SERVE_ACCEPT_TIMEOUT_MS: i32 = 15_000;
const MAX_SOCKET_LINE_BYTES: usize = 512;
#[cfg(target_os = "android")]
const AID_SYSTEM: u32 = 1000;
#[cfg(target_os = "android")]
const SOL_SOCKET: i32 = 1;
#[cfg(target_os = "android")]
const SO_PEERCRED: i32 = 17;
const USAGE: &str =
    "usage: rkp_ta --serve-once | rkp_ta --challenge HEX --x HEX --y HEX [--library /vendor/lib64/...]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--serve-once" {
        return match serve_once_from_init() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", error.to_json());
                ExitCode::from(1)
            }
        };
    }
    match run_cli(args.into_iter()) {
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
pub enum Failure {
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

fn run_cli(args: impl Iterator<Item = String>) -> Result<String, Failure> {
    let options = parse_args(args)?;
    execute_exchange(&options)
}

fn execute_exchange(options: &Options) -> Result<String, Failure> {
    let mut request = protocol::build_request(&options.challenge, &options.x, &options.y)?;
    let payload = ta::exchange(&options.library, &mut request)?;
    let unwrapped = protocol::unwrap_payload(&payload)?;
    Ok(format!(
        "{{\"ok\":true,\"payload_hex\":\"{}\"}}",
        hex_encode(&unwrapped)
    ))
}

fn parse_socket_line(line: &str) -> Result<Options, Failure> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() != 3 {
        return Err(Failure::Usage(
            "expected '<challenge_hex> <x_hex> <y_hex>'".into(),
        ));
    }
    let challenge = hex_decode(parts[0])?;
    if challenge.is_empty() || challenge.len() > 64 {
        return Err(Failure::Usage("challenge must be 1..64 bytes".into()));
    }
    let x = hex_decode(parts[1])?;
    let y = hex_decode(parts[2])?;
    if x.len() != 32 || y.len() != 32 {
        return Err(Failure::Usage("--x and --y must each be 32 bytes".into()));
    }
    Ok(Options {
        challenge,
        x,
        y,
        library: DEFAULT_LIBRARY.to_string(),
    })
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x0001;

#[cfg(target_os = "android")]
#[repr(C)]
struct UCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

extern "C" {
    fn listen(sockfd: i32, backlog: i32) -> i32;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    #[cfg(target_os = "android")]
    fn getsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *mut core::ffi::c_void,
        optlen: *mut u32,
    ) -> i32;
}

#[cfg(target_os = "android")]
fn verify_peer_uid(fd: RawFd) -> Result<(), Failure> {
    let mut cred = UCred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = core::mem::size_of::<UCred>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            &mut cred as *mut UCred as *mut core::ffi::c_void,
            &mut len,
        )
    };
    if rc != 0 || len as usize != core::mem::size_of::<UCred>() {
        return Err(Failure::Transport("failed to query SO_PEERCRED".into()));
    }
    if cred.uid != AID_SYSTEM {
        return Err(Failure::Usage(format!(
            "unauthorized peer uid {}",
            cred.uid
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn verify_peer_uid(_fd: RawFd) -> Result<(), Failure> {
    Ok(())
}

fn wait_for_client(fd: RawFd, timeout_ms: i32) -> Result<(), Failure> {
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, timeout_ms) };
    if rc > 0 {
        Ok(())
    } else if rc == 0 {
        Err(Failure::Transport("timed out waiting for client".into()))
    } else {
        Err(Failure::Transport(format!(
            "poll failed: {}",
            std::io::Error::last_os_error()
        )))
    }
}

fn serve_once_from_init() -> Result<(), Failure> {
    let raw = std::env::var(ANDROID_SOCKET_ENV)
        .map_err(|_| Failure::Transport(format!("missing {ANDROID_SOCKET_ENV}")))?;
    let fd: RawFd = raw
        .parse()
        .map_err(|_| Failure::Transport(format!("invalid {ANDROID_SOCKET_ENV}: {raw}")))?;
    // Android init's CreateSocket() only calls socket() + bind(); the service must call listen().
    if unsafe { listen(fd, 4) } != 0 {
        return Err(Failure::Transport(format!(
            "listen failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let listener = unsafe { UnixListener::from_raw_fd(fd) };
    serve_once_listener(&listener, SERVE_ACCEPT_TIMEOUT_MS, execute_exchange)
}

fn serve_once_listener<F>(
    listener: &UnixListener,
    timeout_ms: i32,
    handler: F,
) -> Result<(), Failure>
where
    F: FnOnce(&Options) -> Result<String, Failure>,
{
    wait_for_client(listener.as_raw_fd(), timeout_ms)?;
    let (mut stream, _) = listener
        .accept()
        .map_err(|e| Failure::Transport(format!("accept failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let response = match verify_peer_uid(stream.as_raw_fd()) {
        Err(err) => err.to_json(),
        Ok(()) => {
            let mut line = String::new();
            let read_res = BufReader::new((&stream).take((MAX_SOCKET_LINE_BYTES + 1) as u64))
                .read_line(&mut line);
            match read_res {
                Ok(0) => Failure::Usage("empty request".into()).to_json(),
                Ok(n) if n > MAX_SOCKET_LINE_BYTES => {
                    Failure::Usage("request line exceeds 512-byte limit".into()).to_json()
                }
                Ok(_) => match parse_socket_line(&line).and_then(|opts| handler(&opts)) {
                    Ok(json) => json,
                    Err(err) => err.to_json(),
                },
                Err(e) => Failure::Transport(format!("read failed: {e}")).to_json(),
            }
        }
    };
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.write_all(b"\n");
    let _ = stream.flush();
    Ok(())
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
            "--library" => {
                let candidate = value("--library")?;
                if !candidate.starts_with(ALLOWED_LIB_PREFIX) || candidate.contains("..") {
                    return Err(Failure::Usage(
                        "--library must reside under /vendor/lib64/".into(),
                    ));
                }
                library = candidate;
            }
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
    for pair in input.as_bytes().chunks(2) {
        out.push(hex_nibble(pair[0])? << 4 | hex_nibble(pair[1])?);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{build_request, response_payload, unwrap_payload, CSR_COMMAND};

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

        let wrapped = [0xa1, 0x18, 0x3d, 0x42, 0x01, 0x02];
        assert_eq!(unwrap_payload(&wrapped).unwrap(), [0x01, 0x02]);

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

    #[test]
    fn serve_once_round_trips_request_and_exits() {
        use std::os::unix::net::UnixStream;
        let path = std::env::temp_dir().join(format!(
            "rkp_ta_test_{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let client_path = path.clone();

        let client = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(&client_path).unwrap();
            let req = format!("{} {} {}\n", "aa".repeat(16), "11".repeat(32), "22".repeat(32));
            stream.write_all(req.as_bytes()).unwrap();
            stream.flush().unwrap();
            let mut resp = String::new();
            BufReader::new(stream).read_line(&mut resp).unwrap();
            resp
        });

        serve_once_listener(&listener, 5_000, |opts| {
            assert_eq!(opts.challenge.len(), 16);
            assert_eq!(opts.x.len(), 32);
            assert_eq!(opts.y.len(), 32);
            Ok("{\"ok\":true,\"payload_hex\":\"deadbeef\"}".into())
        })
        .unwrap();

        let resp = client.join().unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(resp.trim(), "{\"ok\":true,\"payload_hex\":\"deadbeef\"}");
    }

    #[test]
    fn serve_once_rejects_oversized_socket_line() {
        use std::os::unix::net::UnixStream;
        let path = std::env::temp_dir().join(format!(
            "rkp_ta_oversized_{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let client_path = path.clone();

        let client = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(&client_path).unwrap();
            let req = format!("{}\n", "a".repeat(MAX_SOCKET_LINE_BYTES + 64));
            let _ = stream.write_all(req.as_bytes());
            let _ = stream.flush();
            let mut resp = String::new();
            BufReader::new(stream).read_line(&mut resp).unwrap();
            resp
        });

        serve_once_listener(&listener, 5_000, |_| {
            panic!("handler must not run for oversized socket line");
        })
        .unwrap();

        let resp = client.join().unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(resp.contains("\"ok\":false"));
        assert!(resp.contains("512-byte limit"));
    }
}
