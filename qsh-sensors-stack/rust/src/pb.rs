// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation single-pass Protobuf wire encoder & decoder for Qualcomm QSH (`sns_*`).
//!
//! Covers all verified wire tags from `qsh_spec.md` §3:
//! - Accepts BOTH packed (`wire=2`) and unpacked (`wire=5` / `wire=0`) repeated fields.
//! - Uses `fixed32` for `msg_id`, `sfixed64` (`wire=1`) for `sns_std_attr_value.sint`.
//! - Strips trailing `\0` bytes appended by Qualcomm ADSP `nanopb` strings via NEON.
//! - Never panics on truncated, corrupted, or fuzz-generated input.

use crate::simd;

pub const WIRE_VARINT: u8 = 0;
pub const WIRE_FIXED64: u8 = 1;
pub const WIRE_LEN: u8 = 2;
pub const WIRE_FIXED32: u8 = 5;

/// Hardcoded SUID Lookup Sensor SUID (`0xabab_abab_abab_abab` × 2).
pub const SUID_LOOKUP_SUID: SensorUid = SensorUid {
    low: 0xabab_abab_abab_abab,
    high: 0xabab_abab_abab_abab,
};

// Standard & OEM QSH `msg_id` constants
pub const MSGID_STD_ATTR_REQ: u32 = 1;
pub const MSGID_STD_FLUSH_REQ: u32 = 2;
pub const MSGID_STD_DEBUG_REQ: u32 = 3;
pub const MSGID_CLIENT_DISABLE_REQ: u32 = 10;
pub const MSGID_STD_ATTR_EVENT: u32 = 128;
pub const MSGID_STD_FLUSH_EVENT: u32 = 129;
pub const MSGID_STD_ERROR_EVENT: u32 = 130;
pub const MSGID_STD_DEBUG_RESP: u32 = 131;
pub const MSGID_STD_RESAMPLER_CONFIG_EVENT: u32 = 133;
pub const MSGID_SUID_REQ: u32 = 512;
pub const MSGID_CAL_RESET_REQ: u32 = 512;
pub const MSGID_STD_SENSOR_CONFIG: u32 = 513;
pub const MSGID_STD_ON_CHANGE_CONFIG: u32 = 514;
pub const MSGID_SUID_EVENT: u32 = 768;
pub const MSGID_STD_SENSOR_PHYSICAL_CONFIG_EVENT: u32 = 768;
pub const MSGID_PROXIMITY_EVENT: u32 = 769;
pub const MSGID_PERSIST_MOTION_EVENT: u32 = 769;
pub const MSGID_PERSIST_STATIONARY_EVENT: u32 = 770;
pub const MSGID_SIG_MOTION_EVENT: u32 = 772;
pub const MSGID_TILT_EVENT: u32 = 774;
pub const MSGID_STEP_EVENT_CONFIG: u32 = 775;
pub const MSGID_DEVICE_ORIENT_EVENT: u32 = 776;
pub const MSGID_AR_EVENT: u32 = 800;
pub const MSGID_DBTAP_DATA_EVENT: u32 = 883;
pub const MSGID_DBTAP_CONFIG_REQ: u32 = 884;
pub const MSGID_OEM_FOD_EVENT: u32 = 885;
pub const MSGID_OEM_POCKET_EVENT: u32 = 886;
pub const MSGID_CAL_EVENT: u32 = 1022;
pub const MSGID_OEM1_DATA: u32 = 1024;
pub const MSGID_OEM2_DATA: u32 = 1024;
pub const MSGID_OIS_MANAGER_EVENT: u32 = 1024;
pub const MSGID_STD_SENSOR_EVENT: u32 = 1025;
pub const MSGID_STEP_EVENT: u32 = 1028;
pub const MSGID_STEP_DETECT_EVENT: u32 = 1029;
pub const MSGID_PROXIMITY_RECURRENT_EVENT: u32 = 1031;
pub const MSGID_EQM_HAR_EVENT: u32 = 1058; // 0x422
pub const MSGID_PHYSICAL_SENSOR_OEM_CONFIG: u32 = 2048; // 0x800

// `sns_std_client_processor`
pub const PROC_SSC: u32 = 0;
pub const PROC_APSS: u32 = 1;
pub const PROC_ADSP: u32 = 2;

// `sns_client_delivery`
pub const DELIVERY_WAKEUP: u32 = 0;
pub const DELIVERY_NO_WAKEUP: u32 = 1;

// `sns_resampler_rate`
pub const RESAMPLER_RATE_FIXED: u32 = 0;
pub const RESAMPLER_RATE_MINIMUM: u32 = 1;

// `sns_std_sensor_stream_type`
pub const STREAM_TYPE_STREAMING: i64 = 0;
pub const STREAM_TYPE_ON_CHANGE: i64 = 1;
pub const STREAM_TYPE_SINGLE_OUTPUT: i64 = 2;

// `sns_std_sensor_sample_status`
pub const STATUS_UNRELIABLE: u8 = 0;
pub const STATUS_ACCURACY_LOW: u8 = 1;
pub const STATUS_ACCURACY_MEDIUM: u8 = 2;
pub const STATUS_ACCURACY_HIGH: u8 = 3;

// `sns_std_sensor_attr_id`
pub const ATTRID_NAME: i32 = 0;
pub const ATTRID_VENDOR: i32 = 1;
pub const ATTRID_TYPE: i32 = 2;
pub const ATTRID_AVAILABLE: i32 = 3;
pub const ATTRID_VERSION: i32 = 4;
pub const ATTRID_API: i32 = 5;
pub const ATTRID_RATES: i32 = 6;
pub const ATTRID_RESOLUTIONS: i32 = 7;
pub const ATTRID_FIFO_SIZE: i32 = 8;
pub const ATTRID_ACTIVE_CURRENT: i32 = 9;
pub const ATTRID_SLEEP_CURRENT: i32 = 10;
pub const ATTRID_RANGES: i32 = 11;
pub const ATTRID_OP_MODES: i32 = 12;
pub const ATTRID_DRI: i32 = 13;
pub const ATTRID_STREAM_SYNC: i32 = 14;
pub const ATTRID_EVENT_SIZE: i32 = 15;
pub const ATTRID_STREAM_TYPE: i32 = 16;
pub const ATTRID_DYNAMIC: i32 = 17;
pub const ATTRID_HW_ID: i32 = 18;
pub const ATTRID_RIGID_BODY: i32 = 19;
pub const ATTRID_PHYSICAL_SENSOR: i32 = 21;
pub const ATTRID_PHYSICAL_SENSOR_TESTS: i32 = 22;
pub const ATTRID_SELECTED_RESOLUTION: i32 = 23;
pub const ATTRID_SELECTED_RANGE: i32 = 24;
pub const ATTRID_ADDITIONAL_LOW_LATENCY_RATES: i32 = 25;
pub const ATTRID_PASSIVE_REQUEST: i32 = 26;
pub const ATTRID_TRANSPORT_MTU_SIZE: i32 = 29;
pub const ATTRID_HLOS_INCOMPATIBLE: i32 = 30;
pub const ATTRID_SERIAL_NUM: i32 = 31;
pub const ATTRID_TECH_USED: i32 = 32;

/// Protobuf wire codec errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PbError {
    Truncated,
    BufferTooSmall,
    MalformedVarint,
    InvalidWireType,
    InvalidFieldNumber,
    InvalidPackedLength,
    InvalidUtf8,
}

/// 16-byte Sensor Unique Identifier (`sns_std_suid`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SensorUid {
    pub low: u64,
    pub high: u64,
}

impl SensorUid {
    pub const fn new(low: u64, high: u64) -> Self {
        Self { low, high }
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.low == 0 && self.high == 0
    }
}

// ============================================================================
// Zero-alloc Protobuf Writer
// ============================================================================

/// Zero-allocation stack-buffer protobuf wire encoder.
pub struct PbWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> PbWriter<'a> {
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.pos
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pos == 0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    #[inline]
    pub fn write_varint_raw(&mut self, mut v: u64) -> Result<(), PbError> {
        loop {
            if self.pos >= self.buf.len() {
                return Err(PbError::BufferTooSmall);
            }
            let byte = (v & 0x7F) as u8;
            v >>= 7;
            if v == 0 {
                self.buf[self.pos] = byte;
                self.pos += 1;
                return Ok(());
            }
            self.buf[self.pos] = byte | 0x80;
            self.pos += 1;
        }
    }

    #[inline]
    pub fn write_tag(&mut self, field_num: u32, wire_type: u8) -> Result<(), PbError> {
        let key = ((field_num as u64) << 3) | (wire_type as u64 & 0x07);
        self.write_varint_raw(key)
    }

    #[inline]
    pub fn write_varint(&mut self, field_num: u32, v: u64) -> Result<(), PbError> {
        self.write_tag(field_num, WIRE_VARINT)?;
        self.write_varint_raw(v)
    }

    #[inline]
    pub fn write_bool(&mut self, field_num: u32, v: bool) -> Result<(), PbError> {
        self.write_varint(field_num, v as u64)
    }

    #[inline]
    pub fn write_fixed32(&mut self, field_num: u32, v: u32) -> Result<(), PbError> {
        self.write_tag(field_num, WIRE_FIXED32)?;
        self.write_raw(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_f32(&mut self, field_num: u32, v: f32) -> Result<(), PbError> {
        self.write_fixed32(field_num, v.to_bits())
    }

    #[inline]
    pub fn write_fixed64(&mut self, field_num: u32, v: u64) -> Result<(), PbError> {
        self.write_tag(field_num, WIRE_FIXED64)?;
        self.write_raw(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_sfixed64(&mut self, field_num: u32, v: i64) -> Result<(), PbError> {
        self.write_fixed64(field_num, v as u64)
    }

    #[inline]
    pub fn write_bytes(&mut self, field_num: u32, data: &[u8]) -> Result<(), PbError> {
        self.write_tag(field_num, WIRE_LEN)?;
        self.write_varint_raw(data.len() as u64)?;
        self.write_raw(data)
    }

    #[inline]
    pub fn write_str(&mut self, field_num: u32, s: &str) -> Result<(), PbError> {
        self.write_bytes(field_num, s.as_bytes())
    }

    #[inline]
    pub fn write_suid(&mut self, field_num: u32, suid: SensorUid) -> Result<(), PbError> {
        // Exact size of sns_std_suid: (1+8) + (1+8) = 18 bytes.
        self.write_tag(field_num, WIRE_LEN)?;
        self.write_varint_raw(18)?;
        self.write_fixed64(1, suid.low)?;
        self.write_fixed64(2, suid.high)
    }

    /// Writes a length-delimited submessage using a fixed stack scratch buffer (zero heap alloc).
    #[inline]
    pub fn write_submsg<const SCRATCH: usize, F>(
        &mut self,
        field_num: u32,
        f: F,
    ) -> Result<(), PbError>
    where
        F: FnOnce(&mut PbWriter<'_>) -> Result<(), PbError>,
    {
        let mut tmp = [0u8; SCRATCH];
        let mut sub = PbWriter::new(&mut tmp);
        f(&mut sub)?;
        let n = sub.len();
        self.write_bytes(field_num, &tmp[..n])
    }

    #[inline]
    fn write_raw(&mut self, data: &[u8]) -> Result<(), PbError> {
        let end = self
            .pos
            .checked_add(data.len())
            .ok_or(PbError::BufferTooSmall)?;
        if end > self.buf.len() {
            return Err(PbError::BufferTooSmall);
        }
        self.buf[self.pos..end].copy_from_slice(data);
        self.pos = end;
        Ok(())
    }
}

// ============================================================================
// Zero-alloc Single-Pass Protobuf Reader
// ============================================================================

/// Zero-allocation single-pass protobuf wire decoder.
#[derive(Clone, Copy)]
pub struct PbReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PbReader<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[inline]
    pub const fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// Reads the next `(field_number, wire_type)` tag, or `Ok(None)` at EOF.
    #[inline]
    pub fn next_field(&mut self) -> Result<Option<(u32, u8)>, PbError> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let key = self.read_varint()?;
        let field_num = (key >> 3) as u32;
        let wire_type = (key & 0x07) as u8;
        if field_num == 0 {
            return Err(PbError::InvalidFieldNumber);
        }
        Ok(Some((field_num, wire_type)))
    }

    /// Decodes an unsigned LEB128 varint (up to 64 bits / 10 bytes).
    #[inline]
    pub fn read_varint(&mut self) -> Result<u64, PbError> {
        let rem = &self.buf[self.pos..];
        let vlen = simd::scan_varint_len(rem).ok_or(if rem.len() < 10 {
            PbError::Truncated
        } else {
            PbError::MalformedVarint
        })?;
        // Fast path for 1-byte varints (most tags, booleans, enums, short lengths).
        if vlen == 1 {
            let b = rem[0];
            self.pos += 1;
            return Ok(b as u64);
        }
        let mut val = 0u64;
        let mut shift = 0u32;
        for &b in &rem[..vlen] {
            if shift == 63 && b > 1 {
                return Err(PbError::MalformedVarint);
            }
            val |= ((b & 0x7F) as u64) << shift;
            shift += 7;
        }
        self.pos += vlen;
        Ok(val)
    }

    #[inline]
    pub fn read_bool(&mut self) -> Result<bool, PbError> {
        Ok(self.read_varint()? != 0)
    }

    #[inline]
    pub fn read_fixed32(&mut self) -> Result<u32, PbError> {
        let end = self.pos.checked_add(4).ok_or(PbError::Truncated)?;
        if end > self.buf.len() {
            return Err(PbError::Truncated);
        }
        let v = u32::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos = end;
        Ok(v)
    }

    #[inline]
    pub fn read_f32(&mut self) -> Result<f32, PbError> {
        Ok(f32::from_bits(self.read_fixed32()?))
    }

    #[inline]
    pub fn read_fixed64(&mut self) -> Result<u64, PbError> {
        let end = self.pos.checked_add(8).ok_or(PbError::Truncated)?;
        if end > self.buf.len() {
            return Err(PbError::Truncated);
        }
        let v = u64::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
            self.buf[self.pos + 4],
            self.buf[self.pos + 5],
            self.buf[self.pos + 6],
            self.buf[self.pos + 7],
        ]);
        self.pos = end;
        Ok(v)
    }

    #[inline]
    pub fn read_sfixed64(&mut self) -> Result<i64, PbError> {
        Ok(self.read_fixed64()? as i64)
    }

    #[inline]
    pub fn read_bytes(&mut self) -> Result<&'a [u8], PbError> {
        let len = self.read_varint()? as usize;
        let end = self.pos.checked_add(len).ok_or(PbError::Truncated)?;
        if end > self.buf.len() {
            return Err(PbError::Truncated);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Reads a UTF-8 string and strips any trailing `\0` bytes appended by ADSP `nanopb`.
    #[inline]
    pub fn read_str_trimmed(&mut self) -> Result<&'a str, PbError> {
        let raw = self.read_bytes()?;
        let trimmed = &raw[..simd::trim_trailing_nul_len(raw)];
        core::str::from_utf8(trimmed).map_err(|_| PbError::InvalidUtf8)
    }

    /// Reads a repeated `float` field supporting BOTH unpacked (`wire=5`) and packed (`wire=2`).
    pub fn read_repeated_f32(
        &mut self,
        wire_type: u8,
        out: &mut [f32],
        count: &mut usize,
    ) -> Result<(), PbError> {
        match wire_type {
            WIRE_FIXED32 => {
                let v = self.read_f32()?;
                if *count < out.len() {
                    out[*count] = v;
                    *count += 1;
                }
                Ok(())
            }
            WIRE_LEN => {
                let bytes = self.read_bytes()?;
                if (bytes.len() & 3) != 0 {
                    return Err(PbError::InvalidPackedLength);
                }
                let mut i = 0;
                while i < bytes.len() {
                    let v = f32::from_le_bytes([
                        bytes[i],
                        bytes[i + 1],
                        bytes[i + 2],
                        bytes[i + 3],
                    ]);
                    if *count < out.len() {
                        out[*count] = v;
                        *count += 1;
                    }
                    i += 4;
                }
                Ok(())
            }
            _ => Err(PbError::InvalidWireType),
        }
    }

    /// Reads a repeated `float` field into a `Vec<f32>` (for larger buffers such as `dbtap`).
    pub fn read_repeated_f32_vec(
        &mut self,
        wire_type: u8,
        out: &mut Vec<f32>,
        max_count: usize,
    ) -> Result<(), PbError> {
        match wire_type {
            WIRE_FIXED32 => {
                let v = self.read_f32()?;
                if out.len() < max_count {
                    out.push(v);
                }
                Ok(())
            }
            WIRE_LEN => {
                let bytes = self.read_bytes()?;
                if (bytes.len() & 3) != 0 {
                    return Err(PbError::InvalidPackedLength);
                }
                let mut i = 0;
                while i < bytes.len() {
                    let v = f32::from_le_bytes([
                        bytes[i],
                        bytes[i + 1],
                        bytes[i + 2],
                        bytes[i + 3],
                    ]);
                    if out.len() < max_count {
                        out.push(v);
                    }
                    i += 4;
                }
                Ok(())
            }
            _ => Err(PbError::InvalidWireType),
        }
    }

    /// Reads a repeated varint (`enum` / `int32`) supporting BOTH unpacked (`wire=0`) and packed (`wire=2`).
    pub fn read_repeated_i32(
        &mut self,
        wire_type: u8,
        out: &mut [i32],
        count: &mut usize,
    ) -> Result<(), PbError> {
        match wire_type {
            WIRE_VARINT => {
                let v = self.read_varint()? as i32;
                if *count < out.len() {
                    out[*count] = v;
                    *count += 1;
                }
                Ok(())
            }
            WIRE_LEN => {
                let bytes = self.read_bytes()?;
                let mut sub = PbReader::new(bytes);
                while !sub.is_eof() {
                    let v = sub.read_varint()? as i32;
                    if *count < out.len() {
                        out[*count] = v;
                        *count += 1;
                    }
                }
                Ok(())
            }
            _ => Err(PbError::InvalidWireType),
        }
    }

    /// Reads a repeated `bool` supporting BOTH unpacked (`wire=0`) and packed (`wire=2`).
    pub fn read_repeated_bool(
        &mut self,
        wire_type: u8,
        out: &mut [bool],
        count: &mut usize,
    ) -> Result<(), PbError> {
        match wire_type {
            WIRE_VARINT => {
                let v = self.read_bool()?;
                if *count < out.len() {
                    out[*count] = v;
                    *count += 1;
                }
                Ok(())
            }
            WIRE_LEN => {
                let bytes = self.read_bytes()?;
                let mut sub = PbReader::new(bytes);
                while !sub.is_eof() {
                    let v = sub.read_bool()?;
                    if *count < out.len() {
                        out[*count] = v;
                        *count += 1;
                    }
                }
                Ok(())
            }
            _ => Err(PbError::InvalidWireType),
        }
    }

    /// Skips an unknown field safely according to its wire type.
    #[inline]
    pub fn skip_field(&mut self, wire_type: u8) -> Result<(), PbError> {
        match wire_type {
            WIRE_VARINT => {
                let _ = self.read_varint()?;
                Ok(())
            }
            WIRE_FIXED64 => {
                let _ = self.read_fixed64()?;
                Ok(())
            }
            WIRE_LEN => {
                let _ = self.read_bytes()?;
                Ok(())
            }
            WIRE_FIXED32 => {
                let _ = self.read_fixed32()?;
                Ok(())
            }
            _ => Err(PbError::InvalidWireType),
        }
    }
}

// ============================================================================
// Core Envelope & Request Encoders
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuspendConfig<'a> {
    pub client_proc_type: u32,
    pub delivery_type: u32,
    pub nowakeup_msg_ids: &'a [u32],
}

impl<'a> SuspendConfig<'a> {
    pub const fn apss(wakeup: bool) -> Self {
        Self {
            client_proc_type: PROC_APSS,
            delivery_type: if wakeup {
                DELIVERY_WAKEUP
            } else {
                DELIVERY_NO_WAKEUP
            },
            nowakeup_msg_ids: &[],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchSpec {
    pub batch_period: u32,
    pub flush_period: Option<u32>,
    pub flush_only: bool,
    pub max_batch: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResamplerConfig {
    pub rate_type: u32,
    pub filter: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ThresholdConfig<'a> {
    pub threshold_type: u32,
    pub threshold_val: &'a [f32],
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StdRequest<'a> {
    pub batching: Option<BatchSpec>,
    pub payload: &'a [u8],
    pub is_passive: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClientRequestMsg<'a> {
    pub suid: SensorUid,
    pub msg_id: u32,
    pub susp_config: SuspendConfig<'a>,
    pub request: StdRequest<'a>,
    pub resampler_config: Option<ResamplerConfig>,
    pub threshold_config: Option<ThresholdConfig<'a>>,
}

/// Encodes `sns_client_request_msg` directly into `out` (zero heap allocation).
pub fn encode_client_request(msg: &ClientRequestMsg<'_>, out: &mut [u8]) -> Result<usize, PbError> {
    let mut w = PbWriter::new(out);
    // 1: required sns_std_suid suid
    w.write_suid(1, msg.suid)?;
    // 2: required fixed32 msg_id (tag 0x15 — NOT varint!)
    w.write_fixed32(2, msg.msg_id)?;
    // 3: required suspend_config susp_config
    w.write_submsg::<64, _>(3, |sw| {
        sw.write_varint(1, msg.susp_config.client_proc_type as u64)?;
        sw.write_varint(2, msg.susp_config.delivery_type as u64)?;
        for &mid in msg.susp_config.nowakeup_msg_ids {
            sw.write_fixed32(3, mid)?;
        }
        Ok(())
    })?;
    // 4: required sns_std_request request
    w.write_submsg::<512, _>(4, |rw| {
        if let Some(b) = msg.request.batching {
            rw.write_submsg::<48, _>(1, |bw| {
                bw.write_varint(1, b.batch_period as u64)?;
                if let Some(fp) = b.flush_period {
                    bw.write_varint(2, fp as u64)?;
                }
                if b.flush_only {
                    bw.write_bool(3, true)?;
                }
                if b.max_batch {
                    bw.write_bool(4, true)?;
                }
                Ok(())
            })?;
        }
        if !msg.request.payload.is_empty() {
            rw.write_bytes(2, msg.request.payload)?;
        }
        if msg.request.is_passive {
            rw.write_bool(3, true)?;
        }
        Ok(())
    })?;
    // 5: optional sns_resampler_client_config resampler_config
    if let Some(rc) = msg.resampler_config {
        w.write_submsg::<24, _>(5, |rw| {
            rw.write_varint(1, rc.rate_type as u64)?;
            rw.write_bool(2, rc.filter)
        })?;
    }
    // 6: optional sns_threshold_client_config threshold_config
    if let Some(tc) = msg.threshold_config {
        w.write_submsg::<96, _>(6, |tw| {
            tw.write_varint(1, tc.threshold_type as u64)?;
            for &val in tc.threshold_val {
                tw.write_f32(2, val)?;
            }
            Ok(())
        })?;
    }
    Ok(w.len())
}

/// Encodes `sns_suid_req` wrapped in `sns_client_request_msg`.
pub fn encode_suid_request_msg(
    data_type: &str,
    register_updates: bool,
    default_only: bool,
    out: &mut [u8],
) -> Result<usize, PbError> {
    let mut inner = [0u8; 160];
    let mut iw = PbWriter::new(&mut inner);
    iw.write_str(1, data_type)?;
    if register_updates {
        iw.write_bool(2, true)?;
    }
    iw.write_bool(3, default_only)?;
    let inner_len = iw.len();

    let req = ClientRequestMsg {
        suid: SUID_LOOKUP_SUID,
        msg_id: MSGID_SUID_REQ,
        susp_config: SuspendConfig::apss(true),
        request: StdRequest {
            batching: None,
            payload: &inner[..inner_len],
            is_passive: false,
        },
        resampler_config: None,
        threshold_config: None,
    };
    encode_client_request(&req, out)
}

/// Encodes `SNS_STD_ATTR_REQ` (`msg_id = 1`) for `suid`.
pub fn encode_attr_request_msg(suid: SensorUid, out: &mut [u8]) -> Result<usize, PbError> {
    let req = ClientRequestMsg {
        suid,
        msg_id: MSGID_STD_ATTR_REQ,
        susp_config: SuspendConfig::apss(true),
        request: StdRequest {
            batching: None,
            payload: &[],
            is_passive: false,
        },
        resampler_config: None,
        threshold_config: None,
    };
    encode_client_request(&req, out)
}

/// Encodes `SNS_STD_FLUSH_REQ` (`msg_id = 2`) for `suid`.
pub fn encode_flush_request_msg(suid: SensorUid, wakeup: bool, out: &mut [u8]) -> Result<usize, PbError> {
    let req = ClientRequestMsg {
        suid,
        msg_id: MSGID_STD_FLUSH_REQ,
        susp_config: SuspendConfig::apss(wakeup),
        request: StdRequest {
            batching: None,
            payload: &[],
            is_passive: false,
        },
        resampler_config: None,
        threshold_config: None,
    };
    encode_client_request(&req, out)
}

/// Encodes `SNS_CLIENT_DISABLE_REQ` (`msg_id = 10`) for `suid`.
pub fn encode_disable_request_msg(suid: SensorUid, out: &mut [u8]) -> Result<usize, PbError> {
    let req = ClientRequestMsg {
        suid,
        msg_id: MSGID_CLIENT_DISABLE_REQ,
        susp_config: SuspendConfig::apss(true),
        request: StdRequest {
            batching: Some(BatchSpec {
                batch_period: 0,
                flush_period: Some(u32::MAX),
                flush_only: false,
                max_batch: false,
            }),
            payload: &[],
            is_passive: false,
        },
        resampler_config: None,
        threshold_config: None,
    };
    encode_client_request(&req, out)
}

/// Encodes `sns_std_sensor_config` (`1: required float sample_rate`).
pub fn encode_std_sensor_config(sample_rate_hz: f32, out: &mut [u8]) -> Result<usize, PbError> {
    let mut w = PbWriter::new(out);
    w.write_f32(1, sample_rate_hz)?;
    Ok(w.len())
}

/// Encodes `sns_dbtap_config_event` (`msg_id = 884`, `1: required bool dbtap_flag`).
pub fn encode_dbtap_config_event(dbtap_flag: bool, out: &mut [u8]) -> Result<usize, PbError> {
    let mut w = PbWriter::new(out);
    w.write_bool(1, dbtap_flag)?;
    Ok(w.len())
}

/// Encodes `sns_physical_sensor_oem_config` (`msg_id = 0x800`) set_lux / set_backlight.
pub fn encode_physical_sensor_oem_config(
    config_type: u32,
    backlight: Option<i32>,
    lux: Option<f32>,
    out: &mut [u8],
) -> Result<usize, PbError> {
    let mut w = PbWriter::new(out);
    w.write_varint(1, config_type as u64)?;
    if let Some(bl) = backlight {
        w.write_varint(9, bl as u64)?;
    }
    if let Some(lx) = lux {
        w.write_f32(11, lx)?;
    }
    Ok(w.len())
}

// ============================================================================
// Core Envelope & Event Decoders
// ============================================================================

/// Decodes `sns_std_suid`.
pub fn decode_suid(bytes: &[u8]) -> Result<SensorUid, PbError> {
    let mut r = PbReader::new(bytes);
    let mut suid = SensorUid::default();
    while let Some((field, wire)) = r.next_field()? {
        match (field, wire) {
            (1, WIRE_FIXED64) => suid.low = r.read_fixed64()?,
            (2, WIRE_FIXED64) => suid.high = r.read_fixed64()?,
            _ => r.skip_field(wire)?,
        }
    }
    Ok(suid)
}

/// Single event entry decoded from `sns_client_event_msg.events`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientEvent<'a> {
    pub msg_id: u32,
    pub timestamp: u64,
    pub payload: &'a [u8],
}

/// Decodes `sns_client_event` submessage.
pub fn decode_client_event(bytes: &[u8]) -> Result<ClientEvent<'_>, PbError> {
    let mut r = PbReader::new(bytes);
    let mut ev = ClientEvent {
        msg_id: 0,
        timestamp: 0,
        payload: &[],
    };
    while let Some((field, wire)) = r.next_field()? {
        match (field, wire) {
            (1, WIRE_FIXED32) => ev.msg_id = r.read_fixed32()?,
            (2, WIRE_FIXED64) => ev.timestamp = r.read_fixed64()?,
            (3, WIRE_LEN) => ev.payload = r.read_bytes()?,
            _ => r.skip_field(wire)?,
        }
    }
    Ok(ev)
}

/// Extracts only the outer `suid` from `sns_client_event_msg` in a single scan.
pub fn peek_client_event_msg_suid(bytes: &[u8]) -> Result<SensorUid, PbError> {
    let mut r = PbReader::new(bytes);
    while let Some((field, wire)) = r.next_field()? {
        if field == 1 && wire == WIRE_LEN {
            return decode_suid(r.read_bytes()?);
        }
        r.skip_field(wire)?;
    }
    Ok(SensorUid::default())
}

/// Zero-allocation single-pass visitor over `sns_client_event_msg`.
/// Returns the outer `SensorUid` and invokes `on_event` for each `sns_client_event`.
pub fn visit_client_event_msg<'a, F>(bytes: &'a [u8], mut on_event: F) -> Result<SensorUid, PbError>
where
    F: FnMut(SensorUid, ClientEvent<'a>),
{
    // First pass quickly checks if suid appears first (standard ADSP wire order).
    let mut suid = SensorUid::default();
    let mut seen_suid = false;
    let mut r = PbReader::new(bytes);
    let mut deferred_before_suid = false;

    while let Some((field, wire)) = r.next_field()? {
        match (field, wire) {
            (1, WIRE_LEN) => {
                suid = decode_suid(r.read_bytes()?)?;
                seen_suid = true;
            }
            (2, WIRE_LEN) => {
                let raw_ev = r.read_bytes()?;
                if !seen_suid {
                    deferred_before_suid = true;
                } else {
                    let ev = decode_client_event(raw_ev)?;
                    on_event(suid, ev);
                }
            }
            _ => r.skip_field(wire)?,
        }
    }

    // Rare fallback: deliver only events that appeared before field 1 (`suid`) on the wire.
    if deferred_before_suid {
        let mut r2 = PbReader::new(bytes);
        while let Some((field, wire)) = r2.next_field()? {
            if field == 1 && wire == WIRE_LEN {
                break;
            } else if field == 2 && wire == WIRE_LEN {
                let ev = decode_client_event(r2.read_bytes()?)?;
                on_event(suid, ev);
            } else {
                r2.skip_field(wire)?;
            }
        }
    }

    Ok(suid)
}

/// Decoded `sns_suid_event` (`msg_id = 768 / 0x300`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuidEvent {
    pub data_type: String,
    pub suids: Vec<SensorUid>,
}

pub fn decode_suid_event(bytes: &[u8]) -> Result<SuidEvent, PbError> {
    let mut r = PbReader::new(bytes);
    let mut out = SuidEvent::default();
    while let Some((field, wire)) = r.next_field()? {
        match (field, wire) {
            (1, WIRE_LEN) => {
                out.data_type.clear();
                out.data_type.push_str(r.read_str_trimmed()?);
            }
            (2, WIRE_LEN) => {
                out.suids.push(decode_suid(r.read_bytes()?)?);
            }
            _ => r.skip_field(wire)?,
        }
    }
    Ok(out)
}

// ============================================================================
// Attribute Event Decoder (`sns_std_attr_event`, `msg_id = 128`)
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParsedAttributes {
    pub name: String,
    pub vendor: String,
    pub data_type: String,
    pub available: bool,
    pub version: i32,
    pub rates: Vec<f32>,
    pub resolutions: Vec<f32>,
    pub fifo_size: i64,
    pub active_current_ua: Vec<i64>,
    pub sleep_current_ua: i64,
    pub ranges: Vec<(f32, f32)>,
    pub stream_type: i64,
    pub dynamic: bool,
    pub hw_id: i32,
    pub rigid_body: i32,
    pub physical_sensor: bool,
    pub selected_resolution: Option<f32>,
    pub selected_range: Option<(f32, f32)>,
    pub low_latency_rates: Vec<f32>,
    pub passive_request: bool,
    pub hlos_incompatible: bool,
    pub dri: bool,
    pub stream_sync: bool,
    pub event_size: i64,
    pub transport_mtu_size: i64,
}

#[derive(Clone, Debug, Default)]
struct AttrDatum {
    str_val: Option<String>,
    flt_val: Option<f32>,
    sint_val: Option<i64>,
    bool_val: Option<bool>,
    sub_floats: Vec<f32>,
}

fn decode_attr_value_data(bytes: &[u8]) -> Result<AttrDatum, PbError> {
    let mut r = PbReader::new(bytes);
    let mut d = AttrDatum::default();
    while let Some((field, wire)) = r.next_field()? {
        match (field, wire) {
            (1, WIRE_LEN) => {
                // Nested `sns_std_attr_value` (used for ranges `[min: flt, max: flt]`).
                let sub = r.read_bytes()?;
                let mut sr = PbReader::new(sub);
                while let Some((sf, sw)) = sr.next_field()? {
                    if sf == 1 && sw == WIRE_LEN {
                        let inner = decode_attr_value_data(sr.read_bytes()?)?;
                        if let Some(f) = inner.flt_val {
                            d.sub_floats.push(f);
                        }
                    } else {
                        sr.skip_field(sw)?;
                    }
                }
            }
            (2, WIRE_LEN) => {
                d.str_val = Some(r.read_str_trimmed()?.to_owned());
            }
            (3, WIRE_FIXED32) => {
                d.flt_val = Some(r.read_f32()?);
            }
            (4, WIRE_FIXED64) => {
                // `sfixed64 sint` (wire=1, 8-byte LE — NOT varint!)
                d.sint_val = Some(r.read_sfixed64()?);
            }
            (5, WIRE_VARINT) => {
                d.bool_val = Some(r.read_bool()?);
            }
            _ => r.skip_field(wire)?,
        }
    }
    Ok(d)
}

/// Decodes `sns_std_attr_event` (`msg_id = 128`) into a typed `ParsedAttributes` struct.
pub fn decode_std_attr_event(bytes: &[u8]) -> Result<ParsedAttributes, PbError> {
    let mut r = PbReader::new(bytes);
    let mut attrs = ParsedAttributes {
        version: 1,
        ..Default::default()
    };

    while let Some((field, wire)) = r.next_field()? {
        if field == 1 && wire == WIRE_LEN {
            let attr_bytes = r.read_bytes()?;
            let mut ar = PbReader::new(attr_bytes);
            let mut attr_id: i32 = -1;
            let mut val_bytes: &[u8] = &[];
            while let Some((af, aw)) = ar.next_field()? {
                match (af, aw) {
                    (1, WIRE_VARINT) => attr_id = ar.read_varint()? as i32,
                    (2, WIRE_LEN) => val_bytes = ar.read_bytes()?,
                    _ => ar.skip_field(aw)?,
                }
            }
            if attr_id < 0 || val_bytes.is_empty() {
                continue;
            }
            let mut vr = PbReader::new(val_bytes);
            while let Some((vf, vw)) = vr.next_field()? {
                if vf != 1 || vw != WIRE_LEN {
                    vr.skip_field(vw)?;
                    continue;
                }
                let datum = decode_attr_value_data(vr.read_bytes()?)?;
                match attr_id {
                    ATTRID_NAME => {
                        if let Some(s) = datum.str_val {
                            attrs.name = s;
                        }
                    }
                    ATTRID_VENDOR => {
                        if let Some(s) = datum.str_val {
                            attrs.vendor = s;
                        }
                    }
                    ATTRID_TYPE => {
                        if let Some(s) = datum.str_val {
                            attrs.data_type = s;
                        }
                    }
                    ATTRID_AVAILABLE => {
                        if let Some(b) = datum.bool_val {
                            attrs.available = b;
                        }
                    }
                    ATTRID_VERSION => {
                        if let Some(v) = datum.sint_val {
                            attrs.version = if v < 1 { 1 } else { v as i32 };
                        }
                    }
                    ATTRID_RATES => {
                        if let Some(f) = datum.flt_val {
                            attrs.rates.push(f);
                        }
                    }
                    ATTRID_RESOLUTIONS => {
                        if let Some(f) = datum.flt_val {
                            attrs.resolutions.push(f);
                        }
                    }
                    ATTRID_FIFO_SIZE => {
                        if let Some(v) = datum.sint_val {
                            attrs.fifo_size = v;
                        }
                    }
                    ATTRID_ACTIVE_CURRENT => {
                        if let Some(v) = datum.sint_val {
                            attrs.active_current_ua.push(v);
                        }
                    }
                    ATTRID_SLEEP_CURRENT => {
                        if let Some(v) = datum.sint_val {
                            attrs.sleep_current_ua = v;
                        }
                    }
                    ATTRID_RANGES if datum.sub_floats.len() >= 2 => {
                        attrs.ranges.push((datum.sub_floats[0], datum.sub_floats[1]));
                    }
                    ATTRID_DRI => {
                        if let Some(b) = datum.bool_val {
                            attrs.dri = b;
                        }
                    }
                    ATTRID_STREAM_SYNC => {
                        if let Some(b) = datum.bool_val {
                            attrs.stream_sync = b;
                        }
                    }
                    ATTRID_EVENT_SIZE => {
                        if let Some(v) = datum.sint_val {
                            attrs.event_size = v;
                        }
                    }
                    ATTRID_STREAM_TYPE => {
                        if let Some(v) = datum.sint_val {
                            attrs.stream_type = v;
                        }
                    }
                    ATTRID_DYNAMIC => {
                        if let Some(b) = datum.bool_val {
                            attrs.dynamic = b;
                        }
                    }
                    ATTRID_HW_ID => {
                        if let Some(v) = datum.sint_val {
                            attrs.hw_id = v as i32;
                        }
                    }
                    ATTRID_RIGID_BODY => {
                        if let Some(v) = datum.sint_val {
                            attrs.rigid_body = v as i32;
                        }
                    }
                    ATTRID_PHYSICAL_SENSOR => {
                        if let Some(b) = datum.bool_val {
                            attrs.physical_sensor = b;
                        }
                    }
                    ATTRID_SELECTED_RESOLUTION => {
                        if let Some(f) = datum.flt_val {
                            attrs.selected_resolution = Some(f);
                        }
                    }
                    ATTRID_SELECTED_RANGE if datum.sub_floats.len() >= 2 => {
                        attrs.selected_range = Some((datum.sub_floats[0], datum.sub_floats[1]));
                    }
                    ATTRID_ADDITIONAL_LOW_LATENCY_RATES => {
                        if let Some(f) = datum.flt_val {
                            attrs.low_latency_rates.push(f);
                        }
                    }
                    ATTRID_PASSIVE_REQUEST => {
                        if let Some(b) = datum.bool_val {
                            attrs.passive_request = b;
                        }
                    }
                    ATTRID_TRANSPORT_MTU_SIZE => {
                        if let Some(v) = datum.sint_val {
                            attrs.transport_mtu_size = v;
                        }
                    }
                    ATTRID_HLOS_INCOMPATIBLE => {
                        if let Some(b) = datum.bool_val {
                            attrs.hlos_incompatible = b;
                        }
                    }
                    _ => {}
                }
            }
        } else {
            r.skip_field(wire)?;
        }
    }
    Ok(attrs)
}

// ============================================================================
// Standard & OEM Sensor Event Decoders (Zero Heap Allocation on Hot Path)
// ============================================================================

/// `sns_std_sensor_event` (`msg_id = 1025 / 0x401`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct StdSensorEvent {
    pub data: [f32; 16],
    pub data_len: usize,
    pub status: u8,
}

pub fn decode_std_sensor_event(bytes: &[u8]) -> Result<StdSensorEvent, PbError> {
    let mut r = PbReader::new(bytes);
    let mut ev = StdSensorEvent::default();
    while let Some((field, wire)) = r.next_field()? {
        match field {
            1 => r.read_repeated_f32(wire, &mut ev.data, &mut ev.data_len)?,
            2 if wire == WIRE_VARINT => ev.status = r.read_varint()? as u8,
            _ => r.skip_field(wire)?,
        }
    }
    Ok(ev)
}

/// `sns_std_error_event` (`msg_id = 130 / 0x82`).
pub fn decode_std_error_event(bytes: &[u8]) -> Result<u32, PbError> {
    let mut r = PbReader::new(bytes);
    let mut err = 0u32;
    while let Some((field, wire)) = r.next_field()? {
        if field == 1 && wire == WIRE_VARINT {
            err = r.read_varint()? as u32;
        } else {
            r.skip_field(wire)?;
        }
    }
    Ok(err)
}

/// `sns_cal_event` (`msg_id = 1022 / 0x3FE`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CalEvent {
    pub bias: [f32; 3],
    pub bias_len: usize,
    pub scale_factor: [f32; 3],
    pub scale_len: usize,
    pub status: u8,
    pub cal_id: u32,
}

pub fn decode_cal_event(bytes: &[u8]) -> Result<CalEvent, PbError> {
    let mut r = PbReader::new(bytes);
    let mut ev = CalEvent::default();
    while let Some((field, wire)) = r.next_field()? {
        match field {
            1 => r.read_repeated_f32(wire, &mut ev.bias, &mut ev.bias_len)?,
            2 => r.read_repeated_f32(wire, &mut ev.scale_factor, &mut ev.scale_len)?,
            4 if wire == WIRE_VARINT => ev.status = r.read_varint()? as u8,
            5 if wire == WIRE_FIXED32 => ev.cal_id = r.read_fixed32()?,
            _ => r.skip_field(wire)?,
        }
    }
    Ok(ev)
}

/// `sns_proximity_event` / `sns_proximity_event_recurrent` (`769` / `1031`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProximityEvent {
    pub near: bool,
    pub raw_adc: u32,
    pub status: u8,
}

pub fn decode_proximity_event(bytes: &[u8]) -> Result<ProximityEvent, PbError> {
    let mut r = PbReader::new(bytes);
    let mut ev = ProximityEvent::default();
    while let Some((field, wire)) = r.next_field()? {
        match (field, wire) {
            (1, WIRE_VARINT) => ev.near = r.read_varint()? == 1,
            (2, WIRE_VARINT) => ev.raw_adc = r.read_varint()? as u32,
            (3, WIRE_VARINT) => ev.status = r.read_varint()? as u8,
            _ => r.skip_field(wire)?,
        }
    }
    Ok(ev)
}

/// `sns_device_orient_event` (`msg_id = 776 / 0x308`).
pub fn decode_device_orient_event(bytes: &[u8]) -> Result<i32, PbError> {
    let mut r = PbReader::new(bytes);
    let mut state = -1i32;
    while let Some((field, wire)) = r.next_field()? {
        if field == 1 && wire == WIRE_VARINT {
            state = r.read_varint()? as i32;
        } else {
            r.skip_field(wire)?;
        }
    }
    Ok(state)
}

/// `sns_step_event` / `sns_step_event_config` (`1028` / `775`).
pub fn decode_step_event(bytes: &[u8]) -> Result<u32, PbError> {
    let mut r = PbReader::new(bytes);
    let mut steps = 0u32;
    while let Some((field, wire)) = r.next_field()? {
        if field == 1 && wire == WIRE_VARINT {
            steps = r.read_varint()? as u32;
        } else {
            r.skip_field(wire)?;
        }
    }
    Ok(steps)
}

/// `sns_ar_event` (`msg_id = 800 / 0x320`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArEvent {
    pub states: [i32; 4],
    pub states_len: usize,
}

pub fn decode_ar_event(bytes: &[u8]) -> Result<ArEvent, PbError> {
    let mut r = PbReader::new(bytes);
    let mut ev = ArEvent::default();
    while let Some((field, wire)) = r.next_field()? {
        if field == 1 {
            r.read_repeated_i32(wire, &mut ev.states, &mut ev.states_len)?;
        } else {
            r.skip_field(wire)?;
        }
    }
    Ok(ev)
}

/// `sns_oem1_data` (`msg_id = 1024 / 0x400`, up to 3 floats).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Oem1Data {
    pub data: [f32; 3],
    pub data_len: usize,
    pub status: u8,
}

pub fn decode_oem1_data(bytes: &[u8]) -> Result<Oem1Data, PbError> {
    let mut r = PbReader::new(bytes);
    let mut ev = Oem1Data::default();
    while let Some((field, wire)) = r.next_field()? {
        match field {
            1 => r.read_repeated_f32(wire, &mut ev.data, &mut ev.data_len)?,
            2 if wire == WIRE_VARINT => ev.status = r.read_varint()? as u8,
            _ => r.skip_field(wire)?,
        }
    }
    Ok(ev)
}

/// `sns_oem2_data` (`msg_id = 1024 / 886 / 885`, up to 8 floats).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Oem2Data {
    pub data: [f32; 8],
    pub data_len: usize,
    pub status: u8,
}

pub fn decode_oem2_data(bytes: &[u8]) -> Result<Oem2Data, PbError> {
    let mut r = PbReader::new(bytes);
    let mut ev = Oem2Data::default();
    while let Some((field, wire)) = r.next_field()? {
        match field {
            1 => r.read_repeated_f32(wire, &mut ev.data, &mut ev.data_len)?,
            2 if wire == WIRE_VARINT => ev.status = r.read_varint()? as u8,
            _ => r.skip_field(wire)?,
        }
    }
    Ok(ev)
}

/// `sns_ois_manager_event` (`msg_id = 1024 / 0x400`, up to 14 floats).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct OisManagerEvent {
    pub data: [f32; 14],
    pub data_len: usize,
}

pub fn decode_ois_manager_event(bytes: &[u8]) -> Result<OisManagerEvent, PbError> {
    let mut r = PbReader::new(bytes);
    let mut ev = OisManagerEvent::default();
    while let Some((field, wire)) = r.next_field()? {
        if field == 1 {
            r.read_repeated_f32(wire, &mut ev.data, &mut ev.data_len)?;
        } else {
            r.skip_field(wire)?;
        }
    }
    Ok(ev)
}

/// `sns_eqm` / `sns_har` (`msg_id = 1058 / 0x422`).
///
/// Handles the verified Xiaomi wire quirk: `sensors.qsh.so` decodes `0x422` as
/// `sns_std_sensor_event` (`1: repeated float data`, `2: status`), AND as fallback
/// if individual fields `2..=16` arrive with `WIRE_FIXED32`, maps them to `data[field - 1]`.
pub fn decode_eqm_har_event(bytes: &[u8]) -> Result<StdSensorEvent, PbError> {
    let mut r = PbReader::new(bytes);
    let mut ev = StdSensorEvent::default();
    while let Some((field, wire)) = r.next_field()? {
        match (field, wire) {
            (1, WIRE_FIXED32 | WIRE_LEN) => {
                r.read_repeated_f32(wire, &mut ev.data, &mut ev.data_len)?;
            }
            (2, WIRE_VARINT) => {
                ev.status = r.read_varint()? as u8;
            }
            (f, WIRE_FIXED32) if (2..=16).contains(&f) => {
                let idx = (f - 1) as usize;
                ev.data[idx] = r.read_f32()?;
                if idx + 1 > ev.data_len {
                    ev.data_len = idx + 1;
                }
            }
            _ => r.skip_field(wire)?,
        }
    }
    Ok(ev)
}

/// `sns_dbtap_data_event` (`msg_id = 883 / 0x373`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DbtapDataEvent {
    pub acc_x: Vec<f32>,
    pub acc_y: Vec<f32>,
    pub acc_z: Vec<f32>,
    pub gyro_x: Vec<f32>,
    pub gyro_y: Vec<f32>,
    pub gyro_z: Vec<f32>,
    pub acc_flash: [f32; 3],
    pub acc_flash_len: usize,
    pub gyro_flash: [f32; 3],
    pub gyro_flash_len: usize,
    pub ccd_flag: bool,
}

pub fn decode_dbtap_data_event(bytes: &[u8]) -> Result<DbtapDataEvent, PbError> {
    let mut r = PbReader::new(bytes);
    let mut ev = DbtapDataEvent::default();
    let mut ccd = [false; 1];
    let mut ccd_len = 0usize;
    while let Some((field, wire)) = r.next_field()? {
        match field {
            1 => r.read_repeated_f32_vec(wire, &mut ev.acc_x, 200)?,
            2 => r.read_repeated_f32_vec(wire, &mut ev.acc_y, 200)?,
            3 => r.read_repeated_f32_vec(wire, &mut ev.acc_z, 200)?,
            4 => r.read_repeated_f32_vec(wire, &mut ev.gyro_x, 200)?,
            5 => r.read_repeated_f32_vec(wire, &mut ev.gyro_y, 200)?,
            6 => r.read_repeated_f32_vec(wire, &mut ev.gyro_z, 200)?,
            7 => r.read_repeated_f32(wire, &mut ev.acc_flash, &mut ev.acc_flash_len)?,
            8 => r.read_repeated_f32(wire, &mut ev.gyro_flash, &mut ev.gyro_flash_len)?,
            9 => r.read_repeated_bool(wire, &mut ccd, &mut ccd_len)?,
            _ => r.skip_field(wire)?,
        }
    }
    if ccd_len > 0 {
        ev.ccd_flag = ccd[0];
    }
    Ok(ev)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_golden_set_lux_matches_als_stack_bytes() {
        // Must match `yasvara-als-stack` golden wire bytes byte-for-byte!
        let mut inner = [0u8; 32];
        let in_len = encode_physical_sensor_oem_config(15, None, Some(29.5), &mut inner).unwrap();
        let req = ClientRequestMsg {
            suid: SensorUid::new(0x0102_0304_0506_0708, 0x1112_1314_1516_1718),
            msg_id: MSGID_PHYSICAL_SENSOR_OEM_CONFIG,
            susp_config: SuspendConfig::apss(false),
            request: StdRequest {
                batching: None,
                payload: &inner[..in_len],
                is_passive: false,
            },
            resampler_config: None,
            threshold_config: None,
        };
        let mut buf = [0u8; 64];
        let n = encode_client_request(&req, &mut buf).unwrap();
        assert_eq!(n, 42);
        assert_eq!(&buf[0..3], &[0x0a, 18, 0x09]);
        assert_eq!(&buf[20..25], &[0x15, 0x00, 0x08, 0x00, 0x00]); // fixed32 0x800
        assert_eq!(&buf[25..31], &[0x1a, 4, 0x08, 0x01, 0x10, 0x01]);
        assert_eq!(&buf[31..38], &[0x22, 9, 0x12, 7, 0x08, 15, 0x5d]);
        assert_eq!(&buf[38..42], &29.5f32.to_le_bytes());
    }

    #[test]
    fn test_std_sensor_event_packed_and_unpacked() {
        // Unpacked repeated float (tag 0x0D) + status 3 (tag 0x10)
        let mut unpacked = [0u8; 32];
        let mut w = PbWriter::new(&mut unpacked);
        w.write_f32(1, 1.25).unwrap();
        w.write_f32(1, -2.5).unwrap();
        w.write_f32(1, 9.81).unwrap();
        w.write_varint(2, 3).unwrap();
        let u_len = w.len();

        let ev_u = decode_std_sensor_event(&unpacked[..u_len]).unwrap();
        assert_eq!(ev_u.data_len, 3);
        assert_eq!(ev_u.status, 3);
        assert_eq!(&ev_u.data[..3], &[1.25, -2.5, 9.81]);

        // Packed repeated float (tag 0x0A, len=12) + status 3
        let mut packed_floats = [0u8; 12];
        packed_floats[0..4].copy_from_slice(&1.25f32.to_le_bytes());
        packed_floats[4..8].copy_from_slice(&(-2.5f32).to_le_bytes());
        packed_floats[8..12].copy_from_slice(&9.81f32.to_le_bytes());
        let mut packed = [0u8; 32];
        let mut pw = PbWriter::new(&mut packed);
        pw.write_bytes(1, &packed_floats).unwrap();
        pw.write_varint(2, 3).unwrap();
        let p_len = pw.len();

        let ev_p = decode_std_sensor_event(&packed[..p_len]).unwrap();
        assert_eq!(ev_p, ev_u);
    }

    #[test]
    fn test_attr_event_sfixed64_and_nul_trimmed_strings_and_range() {
        let mut buf = [0u8; 512];
        let mut w = PbWriter::new(&mut buf);

        // ATTRID_NAME = "lsm6dsv16x\0\0"
        w.write_submsg::<64, _>(1, |a| {
            a.write_varint(1, ATTRID_NAME as u64)?;
            a.write_submsg::<48, _>(2, |v| {
                v.write_submsg::<32, _>(1, |d| d.write_bytes(2, b"lsm6dsv16x\0\0"))
            })
        })
        .unwrap();

        // ATTRID_STREAM_TYPE = 0 (sfixed64 tag 0x21)
        w.write_submsg::<64, _>(1, |a| {
            a.write_varint(1, ATTRID_STREAM_TYPE as u64)?;
            a.write_submsg::<48, _>(2, |v| {
                v.write_submsg::<32, _>(1, |d| d.write_sfixed64(4, STREAM_TYPE_ON_CHANGE))
            })
        })
        .unwrap();

        // ATTRID_SELECTED_RANGE = [-156.9, 156.9] (nested subtype)
        w.write_submsg::<96, _>(1, |a| {
            a.write_varint(1, ATTRID_SELECTED_RANGE as u64)?;
            a.write_submsg::<80, _>(2, |v| {
                v.write_submsg::<64, _>(1, |d| {
                    d.write_submsg::<48, _>(1, |sub| {
                        sub.write_submsg::<16, _>(1, |lo| lo.write_f32(3, -156.9))?;
                        sub.write_submsg::<16, _>(1, |hi| hi.write_f32(3, 156.9))
                    })
                })
            })
        })
        .unwrap();

        // ATTRID_AVAILABLE = true
        w.write_submsg::<64, _>(1, |a| {
            a.write_varint(1, ATTRID_AVAILABLE as u64)?;
            a.write_submsg::<32, _>(2, |v| v.write_submsg::<16, _>(1, |d| d.write_bool(5, true)))
        })
        .unwrap();

        let n = w.len();
        let attrs = decode_std_attr_event(&buf[..n]).unwrap();
        assert_eq!(attrs.name, "lsm6dsv16x");
        assert!(attrs.available);
        assert_eq!(attrs.stream_type, STREAM_TYPE_ON_CHANGE);
        assert_eq!(attrs.selected_range, Some((-156.9, 156.9)));
    }

    #[test]
    fn test_eqm_har_both_repeated_and_individual_fields() {
        // Case A: Xiaomi sensors.qsh wire format (sns_std_sensor_event repeated float field 1)
        let mut b1 = [0u8; 64];
        let mut w1 = PbWriter::new(&mut b1);
        w1.write_f32(1, 1.0).unwrap();
        w1.write_f32(1, 2.0).unwrap();
        w1.write_f32(1, 3.0).unwrap();
        w1.write_varint(2, 3).unwrap();
        let n1 = w1.len();
        let e1 = decode_eqm_har_event(&b1[..n1]).unwrap();
        assert_eq!(e1.data_len, 3);
        assert_eq!(&e1.data[..3], &[1.0, 2.0, 3.0]);
        assert_eq!(e1.status, 3);

        // Case B: sns_eqm_data individual float fields 1..=4
        let mut b2 = [0u8; 64];
        let mut w2 = PbWriter::new(&mut b2);
        w2.write_f32(1, 10.0).unwrap();
        w2.write_f32(2, 20.0).unwrap();
        w2.write_f32(3, 30.0).unwrap();
        w2.write_f32(4, 40.0).unwrap();
        let n2 = w2.len();
        let e2 = decode_eqm_har_event(&b2[..n2]).unwrap();
        assert_eq!(e2.data_len, 4);
        assert_eq!(&e2.data[..4], &[10.0, 20.0, 30.0, 40.0]);
    }

    #[test]
    fn test_ar_packed_and_unpacked_and_cal_event() {
        // Packed AR states [1, 5, 7, 9]
        let mut buf = [0u8; 32];
        let mut w = PbWriter::new(&mut buf);
        w.write_bytes(1, &[1, 5, 7, 9]).unwrap();
        let n = w.len();
        let ar = decode_ar_event(&buf[..n]).unwrap();
        assert_eq!(ar.states_len, 4);
        assert_eq!(ar.states, [1, 5, 7, 9]);

        // Unpacked cal event
        let mut cb = [0u8; 64];
        let mut cw = PbWriter::new(&mut cb);
        cw.write_f32(1, 0.01).unwrap();
        cw.write_f32(1, -0.02).unwrap();
        cw.write_f32(1, 0.03).unwrap();
        cw.write_varint(4, 3).unwrap();
        cw.write_fixed32(5, 77).unwrap();
        let cn = cw.len();
        let cal = decode_cal_event(&cb[..cn]).unwrap();
        assert_eq!(cal.bias_len, 3);
        assert_eq!(cal.bias, [0.01, -0.02, 0.03]);
        assert_eq!(cal.status, 3);
        assert_eq!(cal.cal_id, 77);
    }

    #[test]
    fn test_malformed_and_truncated_inputs_never_panic() {
        let bad_cases: &[&[u8]] = &[
            &[0x00],                              // field 0 invalid
            &[0x0B],                              // wire type 3 invalid
            &[0x0C],                              // wire type 4 invalid
            &[0x0E],                              // wire type 6 invalid
            &[0x0F],                              // wire type 7 invalid
            &[0x0D, 0x01, 0x02],                  // truncated fixed32
            &[0x09, 0x01, 0x02, 0x03],            // truncated fixed64
            &[0x0A, 0xFF, 0xFF, 0x01],            // oversized length
            &[0x0A, 0x03, 0x00, 0x00, 0x00],      // packed float len % 4 != 0
            &[0x80; 12],                          // overlong varint
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02], // >64-bit varint
        ];
        for &case in bad_cases {
            let _ = decode_std_sensor_event(case);
            let _ = decode_std_attr_event(case);
            let _ = decode_suid_event(case);
            let _ = decode_cal_event(case);
            let _ = decode_eqm_har_event(case);
            let _ = decode_dbtap_data_event(case);
            let _ = visit_client_event_msg(case, |_, _| {});
        }

        // Deterministic pseudo-random fuzzing (500 arbitrary payloads, zero panics).
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut fuzz = [0u8; 96];
        for iter in 0..500usize {
            let len = (iter * 17) % fuzz.len();
            for b in &mut fuzz[..len] {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *b = (seed >> 56) as u8;
            }
            let slice = &fuzz[..len];
            let _ = decode_std_sensor_event(slice);
            let _ = decode_std_attr_event(slice);
            let _ = decode_suid_event(slice);
            let _ = decode_cal_event(slice);
            let _ = decode_proximity_event(slice);
            let _ = decode_device_orient_event(slice);
            let _ = decode_step_event(slice);
            let _ = decode_ar_event(slice);
            let _ = decode_oem1_data(slice);
            let _ = decode_oem2_data(slice);
            let _ = decode_ois_manager_event(slice);
            let _ = decode_eqm_har_event(slice);
            let _ = decode_dbtap_data_event(slice);
            let _ = visit_client_event_msg(slice, |_, _| {});
        }
    }

    #[test]
    fn test_suid_event_and_proximity_and_ois_and_dbtap() {
        // SUID event with trailing NUL in datatype string
        let mut ev_buf = [0u8; 128];
        let mut w = PbWriter::new(&mut ev_buf);
        w.write_bytes(1, b"ambient_light_raw\0").unwrap();
        w.write_suid(2, SensorUid::new(0x1111, 0x2222)).unwrap();
        w.write_suid(2, SensorUid::new(0x3333, 0x4444)).unwrap();
        let n = w.len();
        let se = decode_suid_event(&ev_buf[..n]).unwrap();
        assert_eq!(se.data_type, "ambient_light_raw");
        assert_eq!(se.suids.len(), 2);
        assert_eq!(se.suids[0], SensorUid::new(0x1111, 0x2222));
        assert_eq!(se.suids[1], SensorUid::new(0x3333, 0x4444));

        // Proximity event
        let mut pb = [0u8; 32];
        let mut wp = PbWriter::new(&mut pb);
        wp.write_varint(1, 1).unwrap();
        wp.write_varint(2, 4095).unwrap();
        wp.write_varint(3, 3).unwrap();
        let pn = wp.len();
        let prox = decode_proximity_event(&pb[..pn]).unwrap();
        assert!(prox.near);
        assert_eq!(prox.raw_adc, 4095);
        assert_eq!(prox.status, 3);

        // OIS 14-float event (packed)
        let mut packed = [0u8; 56];
        for i in 0..14 {
            packed[i * 4..(i + 1) * 4].copy_from_slice(&(i as f32 * 0.5).to_le_bytes());
        }
        let mut ois_buf = [0u8; 80];
        let mut wo = PbWriter::new(&mut ois_buf);
        wo.write_bytes(1, &packed).unwrap();
        let on = wo.len();
        let ois = decode_ois_manager_event(&ois_buf[..on]).unwrap();
        assert_eq!(ois.data_len, 14);
        assert_eq!(ois.data[13], 6.5);

        // dbtap data + config event
        let mut db_buf = [0u8; 64];
        let mut wd = PbWriter::new(&mut db_buf);
        wd.write_f32(1, 0.25).unwrap();
        wd.write_f32(7, 9.8).unwrap();
        wd.write_bool(9, true).unwrap();
        let dn = wd.len();
        let db = decode_dbtap_data_event(&db_buf[..dn]).unwrap();
        assert_eq!(db.acc_x, vec![0.25]);
        assert_eq!(db.acc_flash[0], 9.8);
        assert!(db.ccd_flag);

        let mut cfg_buf = [0u8; 8];
        let cn = encode_dbtap_config_event(true, &mut cfg_buf).unwrap();
        assert_eq!(&cfg_buf[..cn], &[0x08, 0x01]);
    }
}
