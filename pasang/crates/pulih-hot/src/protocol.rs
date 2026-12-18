// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Binary framing wire protocol between `pulih-host` (micro-supervisor) and
//! `pulih-worker` (hot-swappable UI/logic process) over Unix domain sockets,
//! plus the line-based UTF-8 control protocol used by `pulih-dev`.
//!
//! Frame layout (little-endian):
//! ```text
//! +-----------+---------+---------+---------------+------------------+
//! | magic (4) | ver (1) | tag (1) | len (4, u32)  | payload (len B)  |
//! | b"PLHP"   | 1u8     | u8      | LE u32        | ...              |
//! +-----------+---------+---------+---------------+------------------+
//! ```

use std::io::{self, Read, Write};

/// 4-byte wire magic identifying a Pulih Hot-Reload Protocol frame.
pub const FRAME_MAGIC: [u8; 4] = *b"PLHP";

/// Current binary wire protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

/// Fixed byte length of the frame header (`magic[4] + ver[1] + tag[1] + len[4]`).
pub const FRAME_HEADER_LEN: usize = 10;

/// Maximum permitted payload length (16 MiB) to guard against malformed frames.
pub const MAX_PAYLOAD_LEN: u32 = 16 * 1024 * 1024;

/// Default Unix domain socket path for external `pulih-dev` control commands.
pub const DEFAULT_CONTROL_SOCKET_PATH: &str = "/tmp/pulih-hot.sock";

// Host -> Worker message tags (0x01..=0x0A)
const TAG_H2W_HELLO: u8 = 0x01;
const TAG_H2W_TOUCH_DOWN: u8 = 0x02;
const TAG_H2W_TOUCH_MOVE: u8 = 0x03;
const TAG_H2W_TOUCH_UP: u8 = 0x04;
const TAG_H2W_KEY: u8 = 0x05;
const TAG_H2W_RELOAD_TOKENS: u8 = 0x06;
const TAG_H2W_PREPARE_CHECKPOINT: u8 = 0x07;
const TAG_H2W_SCREENCAP_REQ: u8 = 0x08;
const TAG_H2W_DUMP_UI_REQ: u8 = 0x09;
const TAG_H2W_SHUTDOWN: u8 = 0x0A;

// Worker -> Host message tags (0x81..=0x88)
const TAG_W2H_READY: u8 = 0x81;
const TAG_W2H_FRAME_READY: u8 = 0x82;
const TAG_W2H_SET_REFRESH_HZ: u8 = 0x83;
const TAG_W2H_SET_BLANK: u8 = 0x84;
const TAG_W2H_HAPTIC_CLICK: u8 = 0x85;
const TAG_W2H_CHECKPOINT_DONE: u8 = 0x86;
const TAG_W2H_SCREENCAP_DONE: u8 = 0x87;
const TAG_W2H_DUMP_UI_RESP: u8 = 0x88;

/// Messages sent from `pulih-host` to `pulih-worker`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostToWorker {
    Hello {
        width: u32,
        height: u32,
        stride_px: u32,
        refresh_hz: u32,
        has_checkpoint: bool,
    },
    TouchDown {
        x: i32,
        y: i32,
    },
    TouchMove {
        x: i32,
        y: i32,
    },
    TouchUp {
        x: i32,
        y: i32,
    },
    Key {
        code: u16,
        pressed: bool,
    },
    ReloadTokens {
        path: String,
    },
    PrepareCheckpoint,
    ScreencapReq {
        path: String,
    },
    DumpUiReq,
    Shutdown,
}

/// Messages sent from `pulih-worker` to `pulih-host`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerToHost {
    Ready,
    FrameReady {
        dirty_x: u32,
        dirty_y: u32,
        dirty_w: u32,
        dirty_h: u32,
        frame_seq: u64,
    },
    SetRefreshHz(u32),
    SetBlank(bool),
    HapticClick(u32),
    CheckpointDone {
        byte_len: u32,
    },
    ScreencapDone {
        ok: bool,
        msg: String,
    },
    DumpUiResp {
        json: String,
    },
}

/// Line-based UTF-8 control commands sent by external CLI (`pulih-dev`) over
/// `/tmp/pulih-hot.sock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlCommand {
    /// `SWAP <worker_bin_path>`
    Swap(String),
    /// `RELOAD_TOKENS <tokens_path>`
    ReloadTokens(String),
    /// `STATUS`
    Status,
    /// `SHUTDOWN`
    Shutdown,
}

// ---------------------------------------------------------------------------
// Low-level binary codec helpers
// ---------------------------------------------------------------------------

fn finish_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    assert!(
        payload.len() <= MAX_PAYLOAD_LEN as usize,
        "PLHP payload length {} exceeds MAX_PAYLOAD_LEN ({})",
        payload.len(),
        MAX_PAYLOAD_LEN
    );
    let len = payload.len() as u32;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&FRAME_MAGIC);
    out.push(PROTOCOL_VERSION);
    out.push(tag);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn parse_header(header: &[u8; FRAME_HEADER_LEN]) -> Result<(u8, usize), String> {
    if header[0..4] != FRAME_MAGIC {
        return Err(format!(
            "invalid PLHP magic: {:02X?}",
            &header[0..4]
        ));
    }
    let version = header[4];
    if version != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported PLHP protocol version: {version} (expected {PROTOCOL_VERSION})"
        ));
    }
    let tag = header[5];
    let len = u32::from_le_bytes([header[6], header[7], header[8], header[9]]);
    if len > MAX_PAYLOAD_LEN {
        return Err(format!(
            "PLHP payload length {len} exceeds maximum {MAX_PAYLOAD_LEN}"
        ));
    }
    Ok((tag, len as usize))
}

fn split_frame(frame: &[u8]) -> Result<(u8, &[u8]), String> {
    if frame.len() < FRAME_HEADER_LEN {
        return Err(format!(
            "truncated PLHP frame: {} bytes (need at least {FRAME_HEADER_LEN})",
            frame.len()
        ));
    }
    let header: [u8; FRAME_HEADER_LEN] = frame[..FRAME_HEADER_LEN]
        .try_into()
        .expect("slice length checked");
    let (tag, payload_len) = parse_header(&header)?;
    let expected_total = FRAME_HEADER_LEN + payload_len;
    if frame.len() != expected_total {
        return Err(format!(
            "PLHP frame length mismatch: got {} bytes, header declares {expected_total}",
            frame.len()
        ));
    }
    Ok((tag, &frame[FRAME_HEADER_LEN..]))
}

fn read_raw_frame<R: Read>(reader: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header)?;
    let (tag, payload_len) = parse_header(&header)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload)?;
    }
    Ok((tag, payload))
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "cursor overflow".to_string())?;
        if end > self.buf.len() {
            return Err(format!(
                "unexpected end of payload: needed {n} bytes at offset {}, total {}",
                self.pos,
                self.buf.len()
            ));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool, String> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(format!("invalid boolean byte: {v:#04x}")),
        }
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let b: [u8; 2] = self.read_bytes(2)?.try_into().unwrap();
        Ok(u16::from_le_bytes(b))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let b: [u8; 4] = self.read_bytes(4)?.try_into().unwrap();
        Ok(u32::from_le_bytes(b))
    }

    fn read_i32(&mut self) -> Result<i32, String> {
        let b: [u8; 4] = self.read_bytes(4)?.try_into().unwrap();
        Ok(i32::from_le_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let b: [u8; 8] = self.read_bytes(8)?.try_into().unwrap();
        Ok(u64::from_le_bytes(b))
    }

    fn read_string(&mut self) -> Result<String, String> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes)
            .map(|s| s.to_string())
            .map_err(|e| format!("invalid UTF-8 string in payload: {e}"))
    }

    fn ensure_exhausted(&self) -> Result<(), String> {
        if self.pos != self.buf.len() {
            return Err(format!(
                "trailing payload bytes: consumed {}, total {}",
                self.pos,
                self.buf.len()
            ));
        }
        Ok(())
    }
}

fn push_string(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    assert!(
        bytes.len() <= u32::MAX as usize,
        "string length exceeds u32::MAX"
    );
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

// ---------------------------------------------------------------------------
// HostToWorker implementation
// ---------------------------------------------------------------------------

impl HostToWorker {
    /// Encode this message into a complete framed `PLHP` packet.
    pub fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        let tag = match self {
            Self::Hello {
                width,
                height,
                stride_px,
                refresh_hz,
                has_checkpoint,
            } => {
                payload.reserve(17);
                payload.extend_from_slice(&width.to_le_bytes());
                payload.extend_from_slice(&height.to_le_bytes());
                payload.extend_from_slice(&stride_px.to_le_bytes());
                payload.extend_from_slice(&refresh_hz.to_le_bytes());
                payload.push(u8::from(*has_checkpoint));
                TAG_H2W_HELLO
            }
            Self::TouchDown { x, y } => {
                payload.reserve(8);
                payload.extend_from_slice(&x.to_le_bytes());
                payload.extend_from_slice(&y.to_le_bytes());
                TAG_H2W_TOUCH_DOWN
            }
            Self::TouchMove { x, y } => {
                payload.reserve(8);
                payload.extend_from_slice(&x.to_le_bytes());
                payload.extend_from_slice(&y.to_le_bytes());
                TAG_H2W_TOUCH_MOVE
            }
            Self::TouchUp { x, y } => {
                payload.reserve(8);
                payload.extend_from_slice(&x.to_le_bytes());
                payload.extend_from_slice(&y.to_le_bytes());
                TAG_H2W_TOUCH_UP
            }
            Self::Key { code, pressed } => {
                payload.reserve(3);
                payload.extend_from_slice(&code.to_le_bytes());
                payload.push(u8::from(*pressed));
                TAG_H2W_KEY
            }
            Self::ReloadTokens { path } => {
                payload.reserve(4 + path.len());
                push_string(&mut payload, path);
                TAG_H2W_RELOAD_TOKENS
            }
            Self::PrepareCheckpoint => TAG_H2W_PREPARE_CHECKPOINT,
            Self::ScreencapReq { path } => {
                payload.reserve(4 + path.len());
                push_string(&mut payload, path);
                TAG_H2W_SCREENCAP_REQ
            }
            Self::DumpUiReq => TAG_H2W_DUMP_UI_REQ,
            Self::Shutdown => TAG_H2W_SHUTDOWN,
        };
        finish_frame(tag, &payload)
    }

    /// Decode a complete framed `PLHP` packet into a [`HostToWorker`] message.
    pub fn decode(frame: &[u8]) -> Result<Self, String> {
        let (tag, payload) = split_frame(frame)?;
        Self::decode_payload(tag, payload)
    }

    fn decode_payload(tag: u8, payload: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(payload);
        let msg = match tag {
            TAG_H2W_HELLO => Self::Hello {
                width: cur.read_u32()?,
                height: cur.read_u32()?,
                stride_px: cur.read_u32()?,
                refresh_hz: cur.read_u32()?,
                has_checkpoint: cur.read_bool()?,
            },
            TAG_H2W_TOUCH_DOWN => Self::TouchDown {
                x: cur.read_i32()?,
                y: cur.read_i32()?,
            },
            TAG_H2W_TOUCH_MOVE => Self::TouchMove {
                x: cur.read_i32()?,
                y: cur.read_i32()?,
            },
            TAG_H2W_TOUCH_UP => Self::TouchUp {
                x: cur.read_i32()?,
                y: cur.read_i32()?,
            },
            TAG_H2W_KEY => Self::Key {
                code: cur.read_u16()?,
                pressed: cur.read_bool()?,
            },
            TAG_H2W_RELOAD_TOKENS => Self::ReloadTokens {
                path: cur.read_string()?,
            },
            TAG_H2W_PREPARE_CHECKPOINT => Self::PrepareCheckpoint,
            TAG_H2W_SCREENCAP_REQ => Self::ScreencapReq {
                path: cur.read_string()?,
            },
            TAG_H2W_DUMP_UI_REQ => Self::DumpUiReq,
            TAG_H2W_SHUTDOWN => Self::Shutdown,
            other => return Err(format!("unknown HostToWorker message tag: {other:#04x}")),
        };
        cur.ensure_exhausted()?;
        Ok(msg)
    }

    /// Write this message as a framed packet to `writer`.
    pub fn write_frame<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        let frame = self.encode();
        writer.write_all(&frame)?;
        writer.flush()
    }

    /// Read and decode a single framed [`HostToWorker`] message from `reader`.
    pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Self> {
        let (tag, payload) = read_raw_frame(reader)?;
        Self::decode_payload(tag, &payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

// ---------------------------------------------------------------------------
// WorkerToHost implementation
// ---------------------------------------------------------------------------

impl WorkerToHost {
    /// Encode this message into a complete framed `PLHP` packet.
    pub fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        let tag = match self {
            Self::Ready => TAG_W2H_READY,
            Self::FrameReady {
                dirty_x,
                dirty_y,
                dirty_w,
                dirty_h,
                frame_seq,
            } => {
                payload.reserve(24);
                payload.extend_from_slice(&dirty_x.to_le_bytes());
                payload.extend_from_slice(&dirty_y.to_le_bytes());
                payload.extend_from_slice(&dirty_w.to_le_bytes());
                payload.extend_from_slice(&dirty_h.to_le_bytes());
                payload.extend_from_slice(&frame_seq.to_le_bytes());
                TAG_W2H_FRAME_READY
            }
            Self::SetRefreshHz(hz) => {
                payload.reserve(4);
                payload.extend_from_slice(&hz.to_le_bytes());
                TAG_W2H_SET_REFRESH_HZ
            }
            Self::SetBlank(blank) => {
                payload.push(u8::from(*blank));
                TAG_W2H_SET_BLANK
            }
            Self::HapticClick(duration_ms) => {
                payload.reserve(4);
                payload.extend_from_slice(&duration_ms.to_le_bytes());
                TAG_W2H_HAPTIC_CLICK
            }
            Self::CheckpointDone { byte_len } => {
                payload.reserve(4);
                payload.extend_from_slice(&byte_len.to_le_bytes());
                TAG_W2H_CHECKPOINT_DONE
            }
            Self::ScreencapDone { ok, msg } => {
                payload.reserve(5 + msg.len());
                payload.push(u8::from(*ok));
                push_string(&mut payload, msg);
                TAG_W2H_SCREENCAP_DONE
            }
            Self::DumpUiResp { json } => {
                payload.reserve(4 + json.len());
                push_string(&mut payload, json);
                TAG_W2H_DUMP_UI_RESP
            }
        };
        finish_frame(tag, &payload)
    }

    /// Decode a complete framed `PLHP` packet into a [`WorkerToHost`] message.
    pub fn decode(frame: &[u8]) -> Result<Self, String> {
        let (tag, payload) = split_frame(frame)?;
        Self::decode_payload(tag, payload)
    }

    fn decode_payload(tag: u8, payload: &[u8]) -> Result<Self, String> {
        let mut cur = Cursor::new(payload);
        let msg = match tag {
            TAG_W2H_READY => Self::Ready,
            TAG_W2H_FRAME_READY => Self::FrameReady {
                dirty_x: cur.read_u32()?,
                dirty_y: cur.read_u32()?,
                dirty_w: cur.read_u32()?,
                dirty_h: cur.read_u32()?,
                frame_seq: cur.read_u64()?,
            },
            TAG_W2H_SET_REFRESH_HZ => Self::SetRefreshHz(cur.read_u32()?),
            TAG_W2H_SET_BLANK => Self::SetBlank(cur.read_bool()?),
            TAG_W2H_HAPTIC_CLICK => Self::HapticClick(cur.read_u32()?),
            TAG_W2H_CHECKPOINT_DONE => Self::CheckpointDone {
                byte_len: cur.read_u32()?,
            },
            TAG_W2H_SCREENCAP_DONE => Self::ScreencapDone {
                ok: cur.read_bool()?,
                msg: cur.read_string()?,
            },
            TAG_W2H_DUMP_UI_RESP => Self::DumpUiResp {
                json: cur.read_string()?,
            },
            other => return Err(format!("unknown WorkerToHost message tag: {other:#04x}")),
        };
        cur.ensure_exhausted()?;
        Ok(msg)
    }

    /// Write this message as a framed packet to `writer`.
    pub fn write_frame<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        let frame = self.encode();
        writer.write_all(&frame)?;
        writer.flush()
    }

    /// Read and decode a single framed [`WorkerToHost`] message from `reader`.
    pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Self> {
        let (tag, payload) = read_raw_frame(reader)?;
        Self::decode_payload(tag, &payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

// ---------------------------------------------------------------------------
// ControlCommand implementation (line-based UTF-8 CLI protocol)
// ---------------------------------------------------------------------------

impl ControlCommand {
    /// Parse a single UTF-8 command line received on `/tmp/pulih-hot.sock`.
    pub fn parse_line(line: &str) -> Result<Self, String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err("empty control command".to_string());
        }
        if trimmed.contains('\n') || trimmed.contains('\r') {
            return Err("control command must be a single line".to_string());
        }

        let (verb, rest) = match trimmed.find(char::is_whitespace) {
            Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
            None => (trimmed, ""),
        };

        match verb {
            "SWAP" => {
                if rest.is_empty() {
                    return Err("SWAP requires <worker_bin_path>".to_string());
                }
                Ok(Self::Swap(rest.to_string()))
            }
            "RELOAD_TOKENS" => {
                if rest.is_empty() {
                    return Err("RELOAD_TOKENS requires <tokens_path>".to_string());
                }
                Ok(Self::ReloadTokens(rest.to_string()))
            }
            "STATUS" => {
                if !rest.is_empty() {
                    return Err(format!("STATUS takes no arguments, got: {rest}"));
                }
                Ok(Self::Status)
            }
            "SHUTDOWN" => {
                if !rest.is_empty() {
                    return Err(format!("SHUTDOWN takes no arguments, got: {rest}"));
                }
                Ok(Self::Shutdown)
            }
            other => Err(format!("unknown control command: {other}")),
        }
    }

    /// Format this control command as a newline-terminated UTF-8 protocol line.
    pub fn to_line(&self) -> String {
        match self {
            Self::Swap(path) => format!("SWAP {path}\n"),
            Self::ReloadTokens(path) => format!("RELOAD_TOKENS {path}\n"),
            Self::Status => "STATUS\n".to_string(),
            Self::Shutdown => "SHUTDOWN\n".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor as IoCursor;

    #[test]
    fn host_to_worker_roundtrip_all_variants() {
        let cases = vec![
            HostToWorker::Hello {
                width: 1280,
                height: 2772,
                stride_px: 1280,
                refresh_hz: 120,
                has_checkpoint: true,
            },
            HostToWorker::Hello {
                width: 1080,
                height: 2400,
                stride_px: 1152,
                refresh_hz: 60,
                has_checkpoint: false,
            },
            HostToWorker::TouchDown { x: -42, y: 1337 },
            HostToWorker::TouchMove { x: 640, y: 1200 },
            HostToWorker::TouchUp { x: 0, y: -1 },
            HostToWorker::Key {
                code: 116,
                pressed: true,
            },
            HostToWorker::Key {
                code: 115,
                pressed: false,
            },
            HostToWorker::ReloadTokens {
                path: "/tmp/pulih-tokens.toml".to_string(),
            },
            HostToWorker::PrepareCheckpoint,
            HostToWorker::ScreencapReq {
                path: "/tmp/pulih_shot_01.png".to_string(),
            },
            HostToWorker::DumpUiReq,
            HostToWorker::Shutdown,
        ];

        // Direct encode/decode
        for msg in &cases {
            let encoded = msg.encode();
            assert_eq!(&encoded[0..4], &FRAME_MAGIC);
            assert_eq!(encoded[4], PROTOCOL_VERSION);
            let decoded = HostToWorker::decode(&encoded).expect("decode failed");
            assert_eq!(&decoded, msg);
        }

        // Streaming write_frame / read_frame back-to-back
        let mut wire = Vec::new();
        for msg in &cases {
            msg.write_frame(&mut wire).expect("write_frame failed");
        }
        let mut reader = IoCursor::new(wire);
        for expected in &cases {
            let actual = HostToWorker::read_frame(&mut reader).expect("read_frame failed");
            assert_eq!(&actual, expected);
        }
        let eof = HostToWorker::read_frame(&mut reader).unwrap_err();
        assert_eq!(eof.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn worker_to_host_roundtrip_all_variants() {
        let cases = vec![
            WorkerToHost::Ready,
            WorkerToHost::FrameReady {
                dirty_x: 16,
                dirty_y: 32,
                dirty_w: 640,
                dirty_h: 480,
                frame_seq: 0x0123_4567_89AB_CDEF,
            },
            WorkerToHost::SetRefreshHz(120),
            WorkerToHost::SetBlank(true),
            WorkerToHost::SetBlank(false),
            WorkerToHost::HapticClick(18),
            WorkerToHost::CheckpointDone { byte_len: 4096 },
            WorkerToHost::ScreencapDone {
                ok: true,
                msg: "saved 1280x2772".to_string(),
            },
            WorkerToHost::ScreencapDone {
                ok: false,
                msg: String::new(),
            },
            WorkerToHost::DumpUiResp {
                json: r#"{"screen":"home","focused":0,"items":["Install","Wipe"]}"#.to_string(),
            },
        ];

        for msg in &cases {
            let encoded = msg.encode();
            assert_eq!(&encoded[0..4], &FRAME_MAGIC);
            assert_eq!(encoded[4], PROTOCOL_VERSION);
            let decoded = WorkerToHost::decode(&encoded).expect("decode failed");
            assert_eq!(&decoded, msg);
        }

        let mut wire = Vec::new();
        for msg in &cases {
            msg.write_frame(&mut wire).expect("write_frame failed");
        }
        let mut reader = IoCursor::new(wire);
        for expected in &cases {
            let actual = WorkerToHost::read_frame(&mut reader).expect("read_frame failed");
            assert_eq!(&actual, expected);
        }
        let eof = WorkerToHost::read_frame(&mut reader).unwrap_err();
        assert_eq!(eof.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn rejects_malformed_frames() {
        // Too short
        assert!(HostToWorker::decode(&[0u8; 9]).is_err());

        // Bad magic
        let mut bad_magic = HostToWorker::Shutdown.encode();
        bad_magic[0] = b'X';
        assert!(HostToWorker::decode(&bad_magic).is_err());

        // Bad version
        let mut bad_ver = HostToWorker::Shutdown.encode();
        bad_ver[4] = 99;
        assert!(HostToWorker::decode(&bad_ver).is_err());

        // Cross-direction tag rejected
        let w2h_bytes = WorkerToHost::Ready.encode();
        assert!(HostToWorker::decode(&w2h_bytes).is_err());
        let h2w_bytes = HostToWorker::Shutdown.encode();
        assert!(WorkerToHost::decode(&h2w_bytes).is_err());

        // Trailing bytes rejected
        let mut trailing = HostToWorker::DumpUiReq.encode();
        trailing[6..10].copy_from_slice(&1u32.to_le_bytes());
        trailing.push(0xAA);
        assert!(HostToWorker::decode(&trailing).is_err());

        // Invalid boolean byte rejected
        let mut bad_bool = WorkerToHost::SetBlank(true).encode();
        *bad_bool.last_mut().unwrap() = 2;
        assert!(WorkerToHost::decode(&bad_bool).is_err());

        // Invalid UTF-8 rejected
        let mut bad_utf8 = HostToWorker::ReloadTokens {
            path: "ab".to_string(),
        }
        .encode();
        let n = bad_utf8.len();
        bad_utf8[n - 2] = 0xFF;
        bad_utf8[n - 1] = 0xFE;
        assert!(HostToWorker::decode(&bad_utf8).is_err());

        // Oversized payload rejected on stream read without OOM
        let mut huge = Vec::new();
        huge.extend_from_slice(&FRAME_MAGIC);
        huge.push(PROTOCOL_VERSION);
        huge.push(TAG_W2H_DUMP_UI_RESP);
        huge.extend_from_slice(&(MAX_PAYLOAD_LEN + 1).to_le_bytes());
        let mut cursor = IoCursor::new(huge);
        let err = WorkerToHost::read_frame(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn control_command_parse_and_format() {
        let cases = [
            (
                ControlCommand::Swap("/tmp/pulih-worker.bin".to_string()),
                "SWAP /tmp/pulih-worker.bin\n",
            ),
            (
                ControlCommand::ReloadTokens("/data/local/tmp/tokens.toml".to_string()),
                "RELOAD_TOKENS /data/local/tmp/tokens.toml\n",
            ),
            (ControlCommand::Status, "STATUS\n"),
            (ControlCommand::Shutdown, "SHUTDOWN\n"),
        ];

        for (cmd, expected_line) in &cases {
            let line = cmd.to_line();
            assert_eq!(&line, expected_line);
            assert_eq!(ControlCommand::parse_line(&line).unwrap(), *cmd);
            // Also accept CRLF and surrounding spaces
            let crlf = format!("  {}\r\n", line.trim());
            assert_eq!(ControlCommand::parse_line(&crlf).unwrap(), *cmd);
        }

        // Paths with spaces are preserved
        assert_eq!(
            ControlCommand::parse_line("SWAP /tmp/my worker/bin").unwrap(),
            ControlCommand::Swap("/tmp/my worker/bin".to_string())
        );

        // Error cases
        assert!(ControlCommand::parse_line("").is_err());
        assert!(ControlCommand::parse_line("   \r\n").is_err());
        assert!(ControlCommand::parse_line("SWAP").is_err());
        assert!(ControlCommand::parse_line("RELOAD_TOKENS   ").is_err());
        assert!(ControlCommand::parse_line("STATUS extra").is_err());
        assert!(ControlCommand::parse_line("SHUTDOWN now").is_err());
        assert!(ControlCommand::parse_line("PING").is_err());
        assert!(ControlCommand::parse_line("SWAP /a\nSHUTDOWN").is_err());
    }
}
