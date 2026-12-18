// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure no-allocation wire framing for the Yasvara diagnostic socket daemon.

pub const MSG_MASKS_TYPE: u32 = 1;
pub const LOG_MASKS_TYPE: u32 = 2;
pub const EVENT_MASKS_TYPE: u32 = 4;
pub const TIMESTAMP_SWITCH_TYPE: u32 = 0x0032_0000;

pub const REPLY_OPCODE_07_TYPE: u32 = 0x0016_0000;
pub const REPLY_OPCODE_08_TYPE: u32 = 0x0000_4000;
pub const REPLY_OPCODE_09_TYPE: u32 = 0x0000_0010;

pub const MAX_REPLY_LEN: usize = 8;

const HANDSHAKE_MSG_MASKS: [u8; 4] = MSG_MASKS_TYPE.to_le_bytes();
const HANDSHAKE_LOG_MASKS: [u8; 4] = LOG_MASKS_TYPE.to_le_bytes();
const HANDSHAKE_EVENT_MASKS: [u8; 4] = EVENT_MASKS_TYPE.to_le_bytes();
const HANDSHAKE_TIMESTAMP_SWITCH: [u8; 8] = {
    let t = TIMESTAMP_SWITCH_TYPE.to_le_bytes();
    let v = 0u32.to_le_bytes();
    [t[0], t[1], t[2], t[3], v[0], v[1], v[2], v[3]]
};

/// Initial handshake frames sent sequentially to every newly connected client.
pub const HANDSHAKE_FRAMES: [&[u8]; 4] = [
    &HANDSHAKE_MSG_MASKS,
    &HANDSHAKE_LOG_MASKS,
    &HANDSHAKE_EVENT_MASKS,
    &HANDSHAKE_TIMESTAMP_SWITCH,
];

/// Stack-allocated response frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    buf: [u8; MAX_REPLY_LEN],
    len: usize,
}

impl Reply {
    const fn from_u32(a: u32) -> Self {
        let b = a.to_le_bytes();
        Self {
            buf: [b[0], b[1], b[2], b[3], 0, 0, 0, 0],
            len: 4,
        }
    }

    const fn from_u32_u16(a: u32, b: u16) -> Self {
        let ab = a.to_le_bytes();
        let bb = b.to_le_bytes();
        Self {
            buf: [ab[0], ab[1], ab[2], ab[3], bb[0], bb[1], 0, 0],
            len: 6,
        }
    }

    const fn from_u32_pair(a: u32, b: u32) -> Self {
        let ab = a.to_le_bytes();
        let bb = b.to_le_bytes();
        Self {
            buf: [ab[0], ab[1], ab[2], ab[3], bb[0], bb[1], bb[2], bb[3]],
            len: 8,
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Protocol state for handling incoming diagnostic client opcodes.
#[derive(Debug, Default)]
pub struct ProtoState {
    last_id: u16,
}

impl ProtoState {
    pub const fn new() -> Self {
        Self { last_id: 0 }
    }

    /// Allocates the next non-zero `u16` identifier, wrapping `u16::MAX` to `1`.
    pub fn next_id(&mut self) -> u16 {
        let next = self.last_id.wrapping_add(1);
        self.last_id = if next == 0 { 1 } else { next };
        self.last_id
    }

    /// Processes a single incoming packet and returns an optional reply frame.
    pub fn handle_packet(&mut self, packet: &[u8]) -> Option<Reply> {
        if packet.len() < 4 {
            return None;
        }
        let opcode = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]);
        match opcode {
            0x00..=0x06 => None,
            0x07 => Some(Reply::from_u32_pair(REPLY_OPCODE_07_TYPE, 0)),
            0x08 => Some(Reply::from_u32_u16(REPLY_OPCODE_08_TYPE, self.next_id())),
            0x09 => Some(Reply::from_u32(REPLY_OPCODE_09_TYPE)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_frames_layout() {
        assert_eq!(HANDSHAKE_FRAMES.len(), 4);
        assert_eq!(HANDSHAKE_FRAMES[0], &1u32.to_le_bytes());
        assert_eq!(HANDSHAKE_FRAMES[1], &2u32.to_le_bytes());
        assert_eq!(HANDSHAKE_FRAMES[2], &4u32.to_le_bytes());
        assert_eq!(
            HANDSHAKE_FRAMES[3],
            &[0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn short_packets_are_dropped() {
        let mut state = ProtoState::new();
        assert_eq!(state.handle_packet(&[]), None);
        assert_eq!(state.handle_packet(&[0x07]), None);
        assert_eq!(state.handle_packet(&[0x07, 0x00, 0x00]), None);
    }

    #[test]
    fn opcodes_00_through_06_are_dropped() {
        let mut state = ProtoState::new();
        for op in 0x00u32..=0x06u32 {
            let mut pkt = [0u8; 16];
            pkt[..4].copy_from_slice(&op.to_le_bytes());
            assert_eq!(state.handle_packet(&pkt), None);
            assert_eq!(state.handle_packet(&op.to_le_bytes()), None);
        }
    }

    #[test]
    fn opcode_07_reply() {
        let mut state = ProtoState::new();
        let reply = state
            .handle_packet(&0x07u32.to_le_bytes())
            .expect("opcode 0x07 should reply");
        assert_eq!(
            reply.as_slice(),
            &[0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn opcode_08_reply_increments_and_skips_zero() {
        let mut state = ProtoState::new();

        let r1 = state
            .handle_packet(&0x08u32.to_le_bytes())
            .expect("opcode 0x08 should reply");
        assert_eq!(r1.as_slice(), &[0x00, 0x40, 0x00, 0x00, 0x01, 0x00]);

        let r2 = state
            .handle_packet(&0x08u32.to_le_bytes())
            .expect("opcode 0x08 should reply");
        assert_eq!(r2.as_slice(), &[0x00, 0x40, 0x00, 0x00, 0x02, 0x00]);

        // Advance to u16::MAX - 1 and verify wrap-around skips 0.
        state.last_id = u16::MAX - 1;

        let r_max = state
            .handle_packet(&0x08u32.to_le_bytes())
            .expect("opcode 0x08 should reply at u16::MAX");
        assert_eq!(r_max.as_slice(), &[0x00, 0x40, 0x00, 0x00, 0xFF, 0xFF]);

        let r_wrap = state
            .handle_packet(&0x08u32.to_le_bytes())
            .expect("opcode 0x08 should reply after wrap");
        assert_eq!(r_wrap.as_slice(), &[0x00, 0x40, 0x00, 0x00, 0x01, 0x00]);
    }

    #[test]
    fn opcode_09_reply() {
        let mut state = ProtoState::new();
        let reply = state
            .handle_packet(&0x09u32.to_le_bytes())
            .expect("opcode 0x09 should reply");
        assert_eq!(reply.as_slice(), &[0x10, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn unknown_opcodes_are_dropped() {
        let mut state = ProtoState::new();
        assert_eq!(state.handle_packet(&0x0Au32.to_le_bytes()), None);
        assert_eq!(state.handle_packet(&u32::MAX.to_le_bytes()), None);
    }
}
