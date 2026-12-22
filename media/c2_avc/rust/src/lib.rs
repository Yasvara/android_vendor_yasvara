// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara Architecture B Rust + NEON V4L2 H.264/AVC Decoder FFI crate.
//! Strictly baseline ARMv8-A NEON (0 SVE/SVE2 instructions).

pub mod nal_neon;
pub mod sps_pps;
pub mod v4l2_m2m;
pub mod v4l2_sys;

use std::ffi::CStr;
use std::os::raw::{c_char, c_int};

use nal_neon::{normalize_to_annexb, scan_annexb_nals};
use sps_pps::parse_sps_nal;
use v4l2_m2m::{PollOutcome, StreamInfo, V4l2AvcDecoder};

#[repr(C)]
pub struct YasvaraAvcConfig {
    pub device_path: *const c_char,
    pub initial_width: u32,
    pub initial_height: u32,
    pub operating_rate_fps: u32,
    pub low_latency: bool,
    pub prefer_ubwc: bool,
}

#[repr(C)]
pub struct YasvaraAvcStreamInfo {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub slice_height: u32,
    pub crop_left: u32,
    pub crop_top: u32,
    pub crop_width: u32,
    pub crop_height: u32,
    pub min_capture_buffers: u32,
    pub capture_plane_size: u32,
    pub pixel_format: u32,
    pub color_primaries: u8,
    pub transfer_characteristics: u8,
    pub matrix_coeffs: u8,
    pub full_range: u8,
    pub profile_idc: u8,
    pub level_idc: u8,
    pub bit_depth_luma: u8,
    pub has_vui: u8,
}

impl From<StreamInfo> for YasvaraAvcStreamInfo {
    fn from(s: StreamInfo) -> Self {
        Self {
            width: s.width,
            height: s.height,
            stride: s.stride,
            slice_height: s.slice_height,
            crop_left: s.crop_left,
            crop_top: s.crop_top,
            crop_width: s.crop_width,
            crop_height: s.crop_height,
            min_capture_buffers: s.min_capture_buffers,
            capture_plane_size: s.capture_plane_size,
            pixel_format: s.pixel_format,
            color_primaries: s.color_primaries,
            transfer_characteristics: s.transfer_characteristics,
            matrix_coeffs: s.matrix_coeffs,
            full_range: s.full_range,
            profile_idc: s.profile_idc,
            level_idc: s.level_idc,
            bit_depth_luma: s.bit_depth_luma,
            has_vui: s.has_vui,
        }
    }
}

#[repr(C)]
pub struct YasvaraAvcDecodedFrame {
    pub slot_index: u32,
    pub timestamp_us: i64,
    pub bytes_used: u32,
    pub flags: u32,
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_create(cfg: *const YasvaraAvcConfig) -> *mut V4l2AvcDecoder {
    let (path, w, h, op_rate, low_lat, ubwc) = if cfg.is_null() {
        ("/dev/video32", 1920, 1080, 0, false, true)
    } else {
        let c = &*cfg;
        let path = if c.device_path.is_null() {
            "/dev/video32"
        } else {
            CStr::from_ptr(c.device_path).to_str().unwrap_or("/dev/video32")
        };
        (path, c.initial_width, c.initial_height, c.operating_rate_fps, c.low_latency, c.prefer_ubwc)
    };
    match V4l2AvcDecoder::open(path, w, h, op_rate, low_lat, ubwc) {
        Ok(dec) => Box::into_raw(Box::new(dec)),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_destroy(dec: *mut V4l2AvcDecoder) {
    if !dec.is_null() {
        drop(Box::from_raw(dec));
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_probe_bitstream(
    data: *const u8,
    len: usize,
    out_info: *mut YasvaraAvcStreamInfo,
) -> i32 {
    if data.is_null() || len == 0 || out_info.is_null() {
        return -22;
    }
    let slice = std::slice::from_raw_parts(data, len);
    let mut annexb = Vec::new();
    normalize_to_annexb(slice, &mut annexb);
    for span in scan_annexb_nals(&annexb) {
        if span.nal_type == 7 {
            if let Some(sps) = parse_sps_nal(&annexb[span.start..span.end]) {
                let mut info = StreamInfo {
                    width: sps.coded_width,
                    height: sps.coded_height,
                    stride: sps.coded_width,
                    slice_height: sps.coded_height,
                    crop_left: sps.crop_left,
                    crop_top: sps.crop_top,
                    crop_width: sps.display_width,
                    crop_height: sps.display_height,
                    profile_idc: sps.profile_idc,
                    level_idc: sps.level_idc,
                    bit_depth_luma: sps.bit_depth_luma,
                    ..Default::default()
                };
                if let Some(ref vui) = sps.vui {
                    info.has_vui = 1;
                    info.full_range = u8::from(vui.video_full_range_flag);
                    if vui.colour_description_present {
                        info.color_primaries = vui.colour_primaries;
                        info.transfer_characteristics = vui.transfer_characteristics;
                        info.matrix_coeffs = vui.matrix_coefficients;
                    }
                }
                *out_info = YasvaraAvcStreamInfo::from(info);
                return 0;
            }
        }
    }
    -2
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_queue_input(
    dec: *mut V4l2AvcDecoder,
    data: *const u8,
    len: usize,
    timestamp_us: i64,
    is_csd: bool,
    is_eos: bool,
) -> i32 {
    if dec.is_null() {
        return -22;
    }
    let slice = if data.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(data, len)
    };
    match (*dec).queue_input(slice, timestamp_us, is_csd, is_eos) {
        Ok(()) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_set_prefer_ubwc(
    dec: *mut V4l2AvcDecoder,
    prefer_ubwc: bool,
) -> i32 {
    if dec.is_null() {
        return -22;
    }
    match (*dec).set_prefer_ubwc(prefer_ubwc) {
        Ok(()) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_configure_capture_buffers(
    dec: *mut V4l2AvcDecoder,
    count: u32,
) -> i32 {
    if dec.is_null() {
        return -22;
    }
    match (*dec).configure_capture_buffers(count) {
        Ok(actual) => actual as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_queue_capture_dmabuf(
    dec: *mut V4l2AvcDecoder,
    slot_index: u32,
    dmabuf_fd: c_int,
    buffer_size: u32,
) -> i32 {
    if dec.is_null() {
        return -22;
    }
    match (*dec).queue_capture_dmabuf(slot_index, dmabuf_fd, buffer_size) {
        Ok(()) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_start_capture(dec: *mut V4l2AvcDecoder) -> i32 {
    if dec.is_null() {
        return -22;
    }
    match (*dec).start_capture_stream() {
        Ok(()) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_poll_output(
    dec: *mut V4l2AvcDecoder,
    timeout_ms: i32,
    out_frame: *mut YasvaraAvcDecodedFrame,
) -> i32 {
    if dec.is_null() {
        return -1;
    }
    match (*dec).poll_output(timeout_ms) {
        PollOutcome::Timeout => 0,
        PollOutcome::Frame(f) => {
            if !out_frame.is_null() {
                *out_frame = YasvaraAvcDecodedFrame {
                    slot_index: f.slot_index,
                    timestamp_us: f.timestamp_us,
                    bytes_used: f.bytes_used,
                    flags: f.flags,
                };
            }
            1
        }
        PollOutcome::ResolutionChanged => 2,
        PollOutcome::Eos => 3,
        PollOutcome::EmptyBuffer(slot_idx) => {
            if !out_frame.is_null() {
                *out_frame = YasvaraAvcDecodedFrame {
                    slot_index: slot_idx,
                    timestamp_us: 0,
                    bytes_used: 0,
                    flags: 0,
                };
            }
            4
        }
        PollOutcome::Error(_) => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_get_fd(dec: *const V4l2AvcDecoder) -> i32 {
    if dec.is_null() {
        return -1;
    }
    (*dec).fd()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_reclaim_output(dec: *mut V4l2AvcDecoder) -> u32 {
    if dec.is_null() {
        return 0;
    }
    (*dec).reclaim_output_buffers()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_has_inflight_input(dec: *const V4l2AvcDecoder) -> bool {
    if dec.is_null() {
        return false;
    }
    (*dec).has_inflight_input()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_get_stream_info(
    dec: *const V4l2AvcDecoder,
    out_info: *mut YasvaraAvcStreamInfo,
) -> i32 {
    if dec.is_null() || out_info.is_null() {
        return -22;
    }
    *out_info = YasvaraAvcStreamInfo::from((*dec).stream_info());
    0
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_au_changes_sps(
    dec: *const V4l2AvcDecoder,
    data: *const u8,
    len: usize,
    out_width: *mut u32,
    out_height: *mut u32,
) -> bool {
    if dec.is_null() || data.is_null() || len == 0 {
        return false;
    }
    let slice = std::slice::from_raw_parts(data, len);
    if let Some((w, h)) = (*dec).au_changes_sps(slice) {
        if !out_width.is_null() {
            *out_width = w;
        }
        if !out_height.is_null() {
            *out_height = h;
        }
        return true;
    }
    false
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_reopen(
    dec: *mut V4l2AvcDecoder,
    new_width: u32,
    new_height: u32,
) -> i32 {
    if dec.is_null() {
        return -22;
    }
    match (*dec).reopen(new_width, new_height) {
        Ok(()) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_has_pending_sps_change(dec: *const V4l2AvcDecoder) -> bool {
    if dec.is_null() {
        return false;
    }
    (*dec).has_pending_sps_change()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_is_drc_pending(dec: *const V4l2AvcDecoder) -> bool {
    if dec.is_null() {
        return false;
    }
    (*dec).is_drc_pending()
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_flush(dec: *mut V4l2AvcDecoder) -> i32 {
    if dec.is_null() {
        return -22;
    }
    match (*dec).flush() {
        Ok(()) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "C" fn yasvara_avc_drain(dec: *mut V4l2AvcDecoder) -> i32 {
    if dec.is_null() {
        return -22;
    }
    match (*dec).drain() {
        Ok(()) => 0,
        Err(e) => -e,
    }
}

#[cfg(test)]
mod tests {
    use super::nal_neon::*;
    use super::sps_pps::*;

    #[test]
    fn start_code_and_epb_parity() {
        let mut buf = vec![0xAAu8; 64];
        buf[5] = 0;
        buf[6] = 0;
        buf[7] = 1;
        buf[8] = 0x67;
        buf[25] = 0;
        buf[26] = 0;
        buf[27] = 0;
        buf[28] = 1;
        buf[29] = 0x68;
        assert_eq!(find_start_code(&buf, 0), find_start_code_scalar(&buf, 0));
        assert_eq!(find_start_code(&buf, 0), Some((5, 3)));
        assert_eq!(find_start_code(&buf, 8), Some((25, 4)));

        let nals = scan_annexb_nals(&buf);
        assert_eq!(nals.len(), 2);
        assert_eq!(nals[0].nal_type, 7);
        assert_eq!(nals[1].nal_type, 8);

        let ebsp = [
            0x67, 0x64, 0x00, 0x29, 0x00, 0x00, 0x03, 0x01, 0xFF, 0x00, 0x00, 0x03, 0x00, 0x00,
            0x03, 0x02, 0x11, 0x22, 0x00, 0x00, 0x03, 0x03,
        ];
        let mut a = Vec::new();
        let mut b = Vec::new();
        strip_epb(&ebsp, &mut a);
        strip_epb_scalar(&ebsp, &mut b);
        assert_eq!(a, b);
        assert_eq!(
            a,
            vec![0x67, 0x64, 0x00, 0x29, 0x00, 0x00, 0x01, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x02, 0x11, 0x22, 0x00, 0x00, 0x03]
        );
    }

    #[test]
    fn parses_real_1080p_high_profile_sps_with_vui() {
        // Real 1920x1080 High Profile Level 4.0 SPS with crop (1088 -> 1080) & BT.709 VUI
        let sps_annexb: &[u8] = &[
            0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, 0xAC, 0xD9, 0x40, 0x78, 0x02, 0x27,
            0xE5, 0xC0, 0x44, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0xF0, 0x3C,
            0x60, 0xC6, 0x58,
        ];
        let nals = scan_annexb_nals(sps_annexb);
        assert_eq!(nals.len(), 1);
        assert_eq!(nals[0].nal_type, 7);
        let sps = parse_sps_nal(&sps_annexb[nals[0].start..nals[0].end]).expect("SPS parse failed");
        assert_eq!(sps.profile_idc, 100);
        assert_eq!(sps.level_idc, 40);
        assert_eq!(sps.coded_width, 1920);
        assert_eq!(sps.coded_height, 1088);
        assert_eq!(sps.display_width, 1920);
        assert_eq!(sps.display_height, 1080);
        assert_eq!(sps.bit_depth_luma, 8);
    }

    #[test]
    fn normalizes_avcc_sample_to_annexb() {
        let avcc = [0, 0, 0, 3, 0x67, 0x42, 0x00, 0, 0, 0, 2, 0x68, 0xCE];
        let mut out = Vec::new();
        normalize_to_annexb(&avcc, &mut out);
        assert_eq!(out, vec![0, 0, 0, 1, 0x67, 0x42, 0x00, 0, 0, 0, 1, 0x68, 0xCE]);
    }
}
