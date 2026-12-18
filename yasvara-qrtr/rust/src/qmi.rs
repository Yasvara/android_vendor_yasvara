// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-copy, strictly bounds-checked QMI 7-byte header and TLV codec.

pub const QMI_CTL_REQ: u8 = 0x00;
pub const QMI_CTL_RESP: u8 = 0x02;
pub const QMI_CTL_IND: u8 = 0x04;

pub const QMI_HDR_LEN: usize = 7;
pub const QMI_TLV_HDR_LEN: usize = 3;

pub const QMI_TLV_RESULT_CODE: u8 = 0x02;
pub const QMI_RESULT_SUCCESS: u16 = 0x0000;
pub const QMI_RESULT_FAILURE: u16 = 0x0001;

pub const QMI_ERR_NONE: u16 = 0x0000;
pub const QMI_ERR_MALFORMED_MSG: u16 = 0x0001;
pub const QMI_ERR_INTERNAL: u16 = 0x0003;
pub const QMI_ERR_INVALID_INDEX: u16 = 0x0029;
pub const QMI_ERR_INVALID_ARG: u16 = 0x0030;
pub const QMI_ERR_NOT_SUPPORTED: u16 = 0x0047;

/// Decoded 7-byte QMI message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QmiHeader {
    pub ctl_flag: u8,
    pub txn_id: u16,
    pub msg_id: u16,
    pub msg_len: u16,
}

impl QmiHeader {
    /// Decodes a QMI header and returns `(header, tlv_payload_slice)` with strict length validation.
    #[inline]
    pub fn decode(pkt: &[u8]) -> Option<(Self, &[u8])> {
        if pkt.len() < QMI_HDR_LEN {
            return None;
        }
        let ctl_flag = pkt[0];
        let txn_id = u16::from_le_bytes([pkt[1], pkt[2]]);
        let msg_id = u16::from_le_bytes([pkt[3], pkt[4]]);
        let msg_len = u16::from_le_bytes([pkt[5], pkt[6]]);
        let end = QMI_HDR_LEN.checked_add(msg_len as usize)?;
        if end > pkt.len() {
            return None;
        }
        Some((
            Self {
                ctl_flag,
                txn_id,
                msg_id,
                msg_len,
            },
            &pkt[QMI_HDR_LEN..end],
        ))
    }
}

/// Zero-copy iterator over QMI TLVs (`type: u8, len: u16 LE, val: [u8; len]`).
pub struct QmiTlvIter<'a> {
    rem: &'a [u8],
}

impl<'a> QmiTlvIter<'a> {
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self { rem: payload }
    }
}

impl<'a> Iterator for QmiTlvIter<'a> {
    type Item = (u8, &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rem.len() < QMI_TLV_HDR_LEN {
            self.rem = &[];
            return None;
        }
        let ty = self.rem[0];
        let len = u16::from_le_bytes([self.rem[1], self.rem[2]]) as usize;
        let end = QMI_TLV_HDR_LEN.checked_add(len)?;
        if end > self.rem.len() {
            self.rem = &[];
            return None;
        }
        let val = &self.rem[QMI_TLV_HDR_LEN..end];
        self.rem = &self.rem[end..];
        Some((ty, val))
    }
}

/// Finds a specific TLV by `tlv_type` in a QMI payload.
#[inline]
pub fn find_tlv(payload: &[u8], tlv_type: u8) -> Option<&[u8]> {
    QmiTlvIter::new(payload)
        .find(|&(t, _)| t == tlv_type)
        .map(|(_, v)| v)
}

/// Reads a standard QMI `QMI_TLV_RESULT_CODE` (`0x02`) -> `(result, error)`.
#[inline]
pub fn read_result_tlv(payload: &[u8]) -> Option<(u16, u16)> {
    let v = find_tlv(payload, QMI_TLV_RESULT_CODE)?;
    if v.len() < 4 {
        return None;
    }
    Some((
        u16::from_le_bytes([v[0], v[1]]),
        u16::from_le_bytes([v[2], v[3]]),
    ))
}

/// Zero-allocation stack-buffer QMI message builder with strict overflow checks.
pub struct QmiWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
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
        })
    }

    #[inline]
    pub fn put_tlv(&mut self, ty: u8, val: &[u8]) -> bool {
        if val.len() > u16::MAX as usize {
            return false;
        }
        let Some(end) = self
            .pos
            .checked_add(QMI_TLV_HDR_LEN)
            .and_then(|p| p.checked_add(val.len()))
        else {
            return false;
        };
        if end > self.buf.len() {
            return false;
        }
        self.buf[self.pos] = ty;
        self.buf[self.pos + 1..self.pos + 3].copy_from_slice(&(val.len() as u16).to_le_bytes());
        self.buf[self.pos + 3..end].copy_from_slice(val);
        self.pos = end;
        true
    }

    #[inline]
    pub fn put_u8(&mut self, ty: u8, v: u8) -> bool {
        self.put_tlv(ty, &[v])
    }

    #[inline]
    pub fn put_u16(&mut self, ty: u8, v: u16) -> bool {
        self.put_tlv(ty, &v.to_le_bytes())
    }

    #[inline]
    pub fn put_u32(&mut self, ty: u8, v: u32) -> bool {
        self.put_tlv(ty, &v.to_le_bytes())
    }

    #[inline]
    pub fn put_u64(&mut self, ty: u8, v: u64) -> bool {
        self.put_tlv(ty, &v.to_le_bytes())
    }

    #[inline]
    pub fn put_result(&mut self, result: u16, error: u16) -> bool {
        let mut v = [0u8; 4];
        v[0..2].copy_from_slice(&result.to_le_bytes());
        v[2..4].copy_from_slice(&error.to_le_bytes());
        self.put_tlv(QMI_TLV_RESULT_CODE, &v)
    }

    #[inline]
    pub fn put_ok(&mut self) -> bool {
        self.put_result(QMI_RESULT_SUCCESS, QMI_ERR_NONE)
    }

    #[inline]
    pub fn put_err(&mut self, err: u16) -> bool {
        self.put_result(QMI_RESULT_FAILURE, err)
    }

    /// Finalizes `msg_len` in the 7-byte header and returns the total packet length.
    #[inline]
    pub fn finish(self) -> usize {
        let payload_len = (self.pos - QMI_HDR_LEN) as u16;
        self.buf[5..7].copy_from_slice(&payload_len.to_le_bytes());
        self.pos
    }
}
