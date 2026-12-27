// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Bounds-checked 7-byte QMI wire header and TLV encoder/decoder (`#![no_std]`).
//! Wire-compatible with Qualcomm `libqmi_encdec` and Yasvara `pd-mapper-stack`.

use crate::common::neon;

pub const QMI_HDR_LEN: usize = 7;

pub const QMI_CTL_REQ: u8 = 0x00;
pub const QMI_CTL_RESP: u8 = 0x02;
pub const QMI_CTL_IND: u8 = 0x04;

pub const QMI_TLV_RESULT: u8 = 0x02;

pub const QMI_RESULT_SUCCESS: u16 = 0;
pub const QMI_RESULT_FAILURE: u16 = 1;

pub const QMI_ERR_NONE: u16 = 0;
pub const QMI_ERR_INVALID_HANDLE: u16 = 9;
pub const QMI_ERR_INVALID_INDEX: u16 = 41;
pub const QMI_ERR_INVALID_ARG: u16 = 48;
pub const QMI_ERR_DISABLED: u16 = 69; // 0x45
pub const QMI_ERR_NOT_SUPPORTED: u16 = 71;

/// 7-byte QMI wire header (`[ctl_flag: u8, txn_id: u16 LE, msg_id: u16 LE, msg_len: u16 LE]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmiHeader {
    pub ctl_flag: u8,
    pub txn_id: u16,
    pub msg_id: u16,
    pub msg_len: u16,
}

impl QmiHeader {
    #[inline]
    pub const fn new(ctl_flag: u8, txn_id: u16, msg_id: u16, msg_len: u16) -> Self {
        Self {
            ctl_flag,
            txn_id,
            msg_id,
            msg_len,
        }
    }

    #[inline]
    pub fn decode(buf: &[u8]) -> Option<(Self, &[u8])> {
        if buf.len() < QMI_HDR_LEN {
            return None;
        }
        let msg_len = u16::from_le_bytes([buf[5], buf[6]]);
        let end = QMI_HDR_LEN.checked_add(msg_len as usize)?;
        if buf.len() < end {
            return None;
        }
        let hdr = Self {
            ctl_flag: buf[0],
            txn_id: u16::from_le_bytes([buf[1], buf[2]]),
            msg_id: u16::from_le_bytes([buf[3], buf[4]]),
            msg_len,
        };
        Some((hdr, &buf[QMI_HDR_LEN..end]))
    }
}

/// Zero-allocation iterator over QMI TLVs (`tag: u8`, `len: u16 LE`, `val[len]`).
pub struct QmiTlvIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> QmiTlvIter<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
}

impl<'a> Iterator for QmiTlvIter<'a> {
    type Item = (u8, &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.pos + 3 > self.buf.len() {
            return None;
        }
        let tag = self.buf[self.pos];
        let len = u16::from_le_bytes([self.buf[self.pos + 1], self.buf[self.pos + 2]]) as usize;
        let val_start = self.pos + 3;
        let val_end = val_start.checked_add(len)?;
        if val_end > self.buf.len() {
            self.pos = self.buf.len();
            return None;
        }
        self.pos = val_end;
        Some((tag, &self.buf[val_start..val_end]))
    }
}

/// Stack-buffer QMI message builder (zero heap allocations).
pub struct QmiWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl<'a> QmiWriter<'a> {
    #[inline]
    pub fn new(buf: &'a mut [u8], ctl_flag: u8, txn_id: u16, msg_id: u16) -> Option<Self> {
        if buf.len() < QMI_HDR_LEN {
            return None;
        }
        buf[0] = ctl_flag;
        buf[1..3].copy_from_slice(&txn_id.to_le_bytes());
        buf[3..5].copy_from_slice(&msg_id.to_le_bytes());
        buf[5..7].copy_from_slice(&0u16.to_le_bytes());
        Some(Self {
            buf,
            pos: QMI_HDR_LEN,
            overflow: false,
        })
    }

    #[inline]
    pub fn put_tlv(&mut self, tag: u8, val: &[u8]) -> bool {
        if self.overflow || val.len() > u16::MAX as usize {
            self.overflow = true;
            return false;
        }
        let Some(end) = self.pos.checked_add(3).and_then(|p| p.checked_add(val.len())) else {
            self.overflow = true;
            return false;
        };
        if end > self.buf.len() {
            self.overflow = true;
            return false;
        }
        self.buf[self.pos] = tag;
        self.buf[self.pos + 1..self.pos + 3].copy_from_slice(&(val.len() as u16).to_le_bytes());
        // SAFETY: `self.pos + 3 + val.len() == end <= self.buf.len()` and non-overlapping.
        unsafe {
            neon::copy_bytes_fast(self.buf.as_mut_ptr().add(self.pos + 3), val.as_ptr(), val.len());
        }
        self.pos = end;
        true
    }

    #[inline]
    pub fn put_u8(&mut self, tag: u8, v: u8) -> bool {
        self.put_tlv(tag, &[v])
    }

    #[inline]
    pub fn put_u16(&mut self, tag: u8, v: u16) -> bool {
        self.put_tlv(tag, &v.to_le_bytes())
    }

    #[inline]
    pub fn put_u32(&mut self, tag: u8, v: u32) -> bool {
        self.put_tlv(tag, &v.to_le_bytes())
    }

    #[inline]
    pub fn put_i32(&mut self, tag: u8, v: i32) -> bool {
        self.put_tlv(tag, &v.to_le_bytes())
    }

    #[inline]
    pub fn put_result(&mut self, result: u16, error: u16) -> bool {
        let r = result.to_le_bytes();
        let e = error.to_le_bytes();
        self.put_tlv(QMI_TLV_RESULT, &[r[0], r[1], e[0], e[1]])
    }

    #[inline]
    pub fn finish(self) -> Option<usize> {
        if self.overflow {
            return None;
        }
        let payload_len = self.pos - QMI_HDR_LEN;
        if payload_len > u16::MAX as usize {
            return None;
        }
        self.buf[5..7].copy_from_slice(&(payload_len as u16).to_le_bytes());
        Some(self.pos)
    }
}

/// Parses standard QMI Result TLV (`0x02`) -> `Some((result, error))`.
#[inline]
pub fn read_result_tlv(payload: &[u8]) -> Option<(u16, u16)> {
    for (tag, val) in QmiTlvIter::new(payload) {
        if tag == QMI_TLV_RESULT && val.len() >= 4 {
            let result = u16::from_le_bytes([val[0], val[1]]);
            let error = u16::from_le_bytes([val[2], val[3]]);
            return Some((result, error));
        }
    }
    None
}
