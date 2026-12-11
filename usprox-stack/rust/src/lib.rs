// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Spec 0 Ultrasound Proximity core (`#![no_std]`, zero-alloc).
//!
//! Wire protocol on `audio_us_socket_1` (Ghidra-verified on Onyx):
//!   - 72-byte (`0x48`) message from Audio HAL
//!   - bytes `[0..4]`: little-endian `u32` command code == `0xA2` (162)
//!   - byte  `[8]`:    distance code (`0` => `0.0f` NEAR, `1` => `5.0f` FAR)
//!   - server replies with 2-byte little-endian ACK `0x0001` (`[0x01, 0x00]`)

#![cfg_attr(feature = "standalone", no_std)]

#[cfg(feature = "standalone")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

pub const PACKET_SIZE: usize = 72;
pub const MIN_PACKET_SIZE: usize = 9;
pub const CMD_EVENT: u32 = 0xA2;
pub const DISTANCE_OFFSET: usize = 8;

pub const DIST_NEAR_CM: f32 = 0.0;
pub const DIST_FAR_CM: f32 = 5.0;

pub const MIN_PERIOD_NS: i64 = 200_000 * 1_000;
pub const MAX_PERIOD_NS: i64 = 1_000_000 * 1_000;

pub const RC_EMIT: i32 = 1;
pub const RC_DUPLICATE: i32 = 0;
pub const RC_ERR_SHORT: i32 = -1;
pub const RC_ERR_CMD: i32 = -2;
pub const RC_ERR_DIST: i32 = -3;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YasUsProxState {
    pub has_last: u8,
    pub last_code: u8,
}

impl YasUsProxState {
    #[inline]
    pub fn reset(&mut self) {
        self.has_last = 0;
        self.last_code = 0;
    }

    #[inline]
    pub fn parse(&mut self, buf: &[u8]) -> Result<Option<f32>, i32> {
        if buf.len() < MIN_PACKET_SIZE {
            return Err(RC_ERR_SHORT);
        }
        let cmd = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if cmd != CMD_EVENT {
            return Err(RC_ERR_CMD);
        }
        let code = buf[DISTANCE_OFFSET];
        let dist = match code {
            0 => DIST_NEAR_CM,
            1 => DIST_FAR_CM,
            _ => return Err(RC_ERR_DIST),
        };
        if self.has_last != 0 && self.last_code == code {
            return Ok(None);
        }
        self.has_last = 1;
        self.last_code = code;
        Ok(Some(dist))
    }
}

#[inline]
pub fn clamp_period_ns(period_ns: i64) -> i64 {
    if period_ns < MIN_PERIOD_NS {
        MIN_PERIOD_NS
    } else if period_ns > MAX_PERIOD_NS {
        MAX_PERIOD_NS
    } else {
        period_ns
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_usprox_reset(state: *mut YasUsProxState) {
    if !state.is_null() {
        (*state).reset();
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_usprox_parse_packet(
    state: *mut YasUsProxState,
    buf: *const u8,
    len: usize,
    out_distance: *mut f32,
) -> i32 {
    if state.is_null() || buf.is_null() || out_distance.is_null() {
        return RC_ERR_SHORT;
    }
    let slice = core::slice::from_raw_parts(buf, len);
    match (*state).parse(slice) {
        Ok(Some(dist)) => {
            *out_distance = dist;
            RC_EMIT
        }
        Ok(None) => RC_DUPLICATE,
        Err(code) => code,
    }
}

#[no_mangle]
pub extern "C" fn yas_usprox_clamp_period_ns(period_ns: i64) -> i64 {
    clamp_period_ns(period_ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_packet(cmd: u32, dist_code: u8) -> [u8; PACKET_SIZE] {
        let mut buf = [0u8; PACKET_SIZE];
        buf[0..4].copy_from_slice(&cmd.to_le_bytes());
        buf[DISTANCE_OFFSET] = dist_code;
        buf
    }

    #[test]
    fn parses_near_and_far_transitions() {
        let mut st = YasUsProxState::default();
        let near = make_packet(CMD_EVENT, 0);
        let far = make_packet(CMD_EVENT, 1);

        assert_eq!(st.parse(&near), Ok(Some(0.0)));
        assert_eq!(st.parse(&near), Ok(None));
        assert_eq!(st.parse(&far), Ok(Some(5.0)));
        assert_eq!(st.parse(&far), Ok(None));
        assert_eq!(st.parse(&near), Ok(Some(0.0)));
    }

    #[test]
    fn reset_forces_reemit_after_reactivate() {
        let mut st = YasUsProxState::default();
        let far = make_packet(CMD_EVENT, 1);

        assert_eq!(st.parse(&far), Ok(Some(5.0)));
        assert_eq!(st.parse(&far), Ok(None));
        st.reset();
        assert_eq!(st.parse(&far), Ok(Some(5.0)));
    }

    #[test]
    fn rejects_invalid_packets() {
        let mut st = YasUsProxState::default();

        assert_eq!(st.parse(&[0xA2, 0, 0, 0, 0, 0, 0, 0]), Err(RC_ERR_SHORT));
        assert_eq!(st.parse(&make_packet(0xA1, 0)), Err(RC_ERR_CMD));
        assert_eq!(st.parse(&make_packet(CMD_EVENT, 2)), Err(RC_ERR_DIST));
        assert_eq!(st.parse(&make_packet(CMD_EVENT, 255)), Err(RC_ERR_DIST));
    }

    #[test]
    fn ffi_entry_points_match_contract() {
        let mut st = YasUsProxState::default();
        let mut dist = -1.0f32;
        let far = make_packet(CMD_EVENT, 1);

        unsafe {
            assert_eq!(
                yas_usprox_parse_packet(&mut st, far.as_ptr(), far.len(), &mut dist),
                RC_EMIT
            );
            assert_eq!(dist, 5.0);
            assert_eq!(
                yas_usprox_parse_packet(&mut st, far.as_ptr(), far.len(), &mut dist),
                RC_DUPLICATE
            );
            yas_usprox_reset(&mut st);
            assert_eq!(
                yas_usprox_parse_packet(&mut st, far.as_ptr(), far.len(), &mut dist),
                RC_EMIT
            );
            assert_eq!(
                yas_usprox_parse_packet(core::ptr::null_mut(), far.as_ptr(), far.len(), &mut dist),
                RC_ERR_SHORT
            );
        }
    }

    #[test]
    fn clamps_batch_sampling_period() {
        assert_eq!(yas_usprox_clamp_period_ns(1_000), MIN_PERIOD_NS);
        assert_eq!(yas_usprox_clamp_period_ns(500_000_000), 500_000_000);
        assert_eq!(yas_usprox_clamp_period_ns(5_000_000_000), MAX_PERIOD_NS);
    }
}
