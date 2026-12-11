// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

//! Minimal CBOR for the RKP v2 exchange: just the handful of major types the CSR request
//! and KeyMint reply use, with the same structural bounds as the TOCTOU-safe parsers.

/// CBOR nesting accepted from vendor output; the real reply is a 4-item array.
const MAX_DEPTH: usize = 32;

pub fn unsigned(value: u64, out: &mut Vec<u8>) {
    header(0, value, out);
}

/// Encodes an integer key/field label, negative labels included (COSE uses -1, -2, -3).
pub fn key(value: i128, out: &mut Vec<u8>) {
    if value >= 0 {
        header(0, value as u64, out);
    } else {
        header(1, (-1 - value) as u64, out);
    }
}

pub fn bytes(value: &[u8], out: &mut Vec<u8>) {
    header(2, value.len() as u64, out);
    out.extend_from_slice(value);
}

pub fn array_header(length: usize, out: &mut Vec<u8>) {
    header(4, length as u64, out);
}

pub fn map_header(length: usize, out: &mut Vec<u8>) {
    header(5, length as u64, out);
}

fn header(major: u8, value: u64, out: &mut Vec<u8>) {
    let major = major << 5;
    if value < 24 {
        out.push(major | value as u8);
    } else if value <= u8::MAX as u64 {
        out.push(major | 24);
        out.push(value as u8);
    } else if value <= u16::MAX as u64 {
        out.push(major | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u32::MAX as u64 {
        out.push(major | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Error(&'static str);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

pub struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub fn peek_major(&self) -> Option<u8> {
        self.bytes.get(self.position).map(|byte| byte >> 5)
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let end = self
            .position
            .checked_add(count)
            .ok_or(Error("length overflow"))?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(Error("truncated CBOR"))?;
        self.position = end;
        Ok(slice)
    }

    fn argument(&mut self, info: u8) -> Result<u64, Error> {
        match info {
            0..=23 => Ok(info as u64),
            24 => Ok(self.take(1)?[0] as u64),
            25 => Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64),
            26 => Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64),
            27 => Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap())),
            _ => Err(Error("indefinite or reserved CBOR length")),
        }
    }

    fn item_header(&mut self) -> Result<(u8, u64), Error> {
        let byte = self.take(1)?[0];
        Ok((byte >> 5, self.argument(byte & 0x1f)?))
    }

    pub fn map_header(&mut self) -> Result<usize, Error> {
        match self.item_header()? {
            (5, length) => usize::try_from(length).map_err(|_| Error("map too large")),
            _ => Err(Error("expected a CBOR map")),
        }
    }

    /// Only integer keys are used by the KeyMint wrapper (`{61: bstr(...)}`).
    pub fn int_key(&mut self) -> Result<i128, Error> {
        match self.item_header()? {
            (0, value) => Ok(value as i128),
            (1, value) => Ok(-1 - value as i128),
            _ => Err(Error("expected an integer map key")),
        }
    }

    pub fn byte_string(&mut self) -> Result<&'a [u8], Error> {
        match self.item_header()? {
            (2, length) => {
                let length = usize::try_from(length).map_err(|_| Error("string too large"))?;
                self.take(length)
            }
            _ => Err(Error("expected a byte string")),
        }
    }

    /// Skips one complete item, recursing only within the depth bound.
    pub fn skip(&mut self, depth: usize) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(Error("CBOR nesting exceeds the limit"));
        }
        let (major, length) = self.item_header()?;
        match major {
            0 | 1 => Ok(()),
            2 | 3 => {
                let length = usize::try_from(length).map_err(|_| Error("string too large"))?;
                self.take(length).map(|_| ())
            }
            4 => {
                for _ in 0..length {
                    self.skip(depth + 1)?;
                }
                Ok(())
            }
            5 => {
                for _ in 0..length {
                    self.skip(depth + 1)?;
                    self.skip(depth + 1)?;
                }
                Ok(())
            }
            6 => self.skip(depth + 1),
            7 => Ok(()),
            _ => Err(Error("unknown CBOR major type")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_cover_every_additional_info_width() {
        for value in [
            0u64,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u32::MAX as u64,
            u32::MAX as u64 + 1,
        ] {
            let mut out = Vec::new();
            unsigned(value, &mut out);
            let mut reader = Reader::new(&out);
            assert_eq!(reader.int_key().unwrap(), value as i128);
        }
        let mut out = Vec::new();
        key(-7, &mut out);
        assert_eq!(Reader::new(&out).int_key().unwrap(), -7);
    }

    #[test]
    fn skip_walks_nested_containers() {
        // [1, {2: h'00', 3: [true]}, "x"]
        let data = [
            0x83, 0x01, 0xa2, 0x02, 0x41, 0x00, 0x03, 0x81, 0xf5, 0x61, 0x78,
        ];
        let mut reader = Reader::new(&data);
        reader.skip(0).unwrap();
        assert_eq!(reader.position, data.len());
        assert!(reader.skip(0).is_err());
    }

    #[test]
    fn truncation_and_reserved_widths_are_errors() {
        assert!(Reader::new(&[0x19, 0x01]).int_key().is_err());
        // Indefinite length (info 31) is not accepted.
        assert!(Reader::new(&[0x5f]).map_header().is_err());
    }
}
