// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Stateful V4L2 M2M H.264 decoder engine for Qualcomm SM8735 `/dev/video32`
//! (`msm_vidc_decoder`, zero-copy `QC08C` UBWC / `NV12` DMA-BUF capture).

use std::ffi::CString;
use std::os::raw::c_int;
use std::ptr;

use crate::nal_neon::{normalize_to_annexb, scan_annexb_nals};
use crate::sps_pps::{parse_sps_nal, SpsInfo};
use crate::v4l2_sys::*;

const OUTPUT_BUF_COUNT: u32 = 16;
const DEFAULT_OUTPUT_BUF_SIZE: u32 = 2 * 1024 * 1024; // 2 MiB per compressed AU

struct OutputSlot {
    fd: c_int,
    ptr: *mut u8,
    len: usize,
    in_flight: bool,
}

unsafe impl Send for OutputSlot {}

#[derive(Clone, Copy, Debug)]
pub struct StreamInfo {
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
    pub pixel_format: u32, // 0 = QC08C UBWC, 1 = NV12
    pub color_primaries: u8,
    pub transfer_characteristics: u8,
    pub matrix_coeffs: u8,
    pub full_range: u8,
    pub profile_idc: u8,
    pub level_idc: u8,
    pub bit_depth_luma: u8,
    pub has_vui: u8,
}

impl Default for StreamInfo {
    fn default() -> Self {
        Self {
            width: 1920,
            height: 1080,
            stride: 1920,
            slice_height: 1088,
            crop_left: 0,
            crop_top: 0,
            crop_width: 1920,
            crop_height: 1080,
            min_capture_buffers: 8,
            capture_plane_size: 1920 * 1088 * 3 / 2,
            pixel_format: 0,
            color_primaries: 2,
            transfer_characteristics: 2,
            matrix_coeffs: 2,
            full_range: 0,
            profile_idc: 100,
            level_idc: 41,
            bit_depth_luma: 8,
            has_vui: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DecodedFrame {
    pub slot_index: u32,
    pub timestamp_us: i64,
    pub bytes_used: u32,
    pub flags: u32,
}

pub enum PollOutcome {
    Timeout,
    Frame(DecodedFrame),
    ResolutionChanged,
    Eos,
    EmptyBuffer(u32),
    Error(i32),
}

pub struct V4l2AvcDecoder {
    device_path: String,
    operating_rate_fps: u32,
    low_latency: bool,
    fd: c_int,
    output_slots: Vec<OutputSlot>,
    output_buf_size: usize,
    output_streaming: bool,
    capture_streaming: bool,
    capture_count: u32,
    capture_queued: u32,
    draining: bool,
    drc_pending: bool,
    drc_ready: bool,
    sps_resolution_changed: bool,
    configured_sps_geom: Option<(u32, u32, u8, u32)>,
    prefer_ubwc: bool,
    info: StreamInfo,
    annexb_scratch: Vec<u8>,
    last_sps: Option<SpsInfo>,
    cached_sps: Vec<u8>,
    cached_pps: Vec<u8>,
    needs_csd_inject: bool,
}

impl V4l2AvcDecoder {
    pub fn open(
        device_path: &str,
        initial_width: u32,
        initial_height: u32,
        operating_rate_fps: u32,
        low_latency: bool,
        prefer_ubwc: bool,
    ) -> Result<Self, i32> {
        let c_path = CString::new(device_path).map_err(|_| 22)?;
        let fd = unsafe { open(c_path.as_ptr(), O_RDWR | O_NONBLOCK) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(5));
        }

        let mut cap = V4l2Capability {
            driver: [0; 16],
            card: [0; 32],
            bus_info: [0; 32],
            version: 0,
            capabilities: 0,
            device_caps: 0,
            reserved: [0; 3],
        };
        if let Err(e) = xioctl(fd, VIDIOC_QUERYCAP, &mut cap) {
            unsafe { close(fd) };
            return Err(e);
        }

        let mut dec = Self {
            device_path: device_path.to_string(),
            operating_rate_fps,
            low_latency,
            fd,
            output_slots: Vec::new(),
            output_buf_size: DEFAULT_OUTPUT_BUF_SIZE as usize,
            output_streaming: false,
            capture_streaming: false,
            capture_count: 0,
            capture_queued: 0,
            draining: false,
            drc_pending: false,
            drc_ready: false,
            sps_resolution_changed: false,
            configured_sps_geom: None,
            prefer_ubwc,
            info: StreamInfo {
                width: initial_width.max(96),
                height: initial_height.max(96),
                crop_width: initial_width.max(96),
                crop_height: initial_height.max(96),
                ..Default::default()
            },
            annexb_scratch: Vec::with_capacity(256 * 1024),
            last_sps: None,
            cached_sps: Vec::new(),
            cached_pps: Vec::new(),
            needs_csd_inject: false,
        };

        // Subscribe to SOURCE_CHANGE and EOS events
        for ev in [V4L2_EVENT_SOURCE_CHANGE, V4L2_EVENT_EOS] {
            let mut sub = V4l2EventSubscription { r#type: ev, ..Default::default() };
            let _ = xioctl(dec.fd, VIDIOC_SUBSCRIBE_EVENT, &mut sub);
        }

        // Configure OUTPUT (compressed H.264) using QCOM G_FMT -> patch -> S_FMT pattern
        let mut out_fmt = V4l2Format::default();
        out_fmt.r#type = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
        let _ = xioctl(dec.fd, VIDIOC_G_FMT, &mut out_fmt);
        let out_mp = unsafe { &mut out_fmt.fmt.pix_mp };
        out_mp.width = dec.info.width;
        out_mp.height = dec.info.height;
        out_mp.pixelformat = V4L2_PIX_FMT_H264;
        out_mp.field = V4L2_FIELD_NONE;
        out_mp.num_planes = 1;
        out_mp.plane_fmt[0].sizeimage = DEFAULT_OUTPUT_BUF_SIZE;
        if let Err(e) = xioctl(dec.fd, VIDIOC_S_FMT, &mut out_fmt) {
            return Err(e);
        }
        let negotiated_out_size = unsafe { out_fmt.fmt.pix_mp.plane_fmt[0].sizeimage };
        if negotiated_out_size > 0 {
            dec.output_buf_size = ((negotiated_out_size as usize) + 4095) & !4095;
        }

        // Configure initial CAPTURE format (QC08C UBWC preferred on SM8735, fallback NV12)
        dec.negotiate_capture_format(dec.info.width, dec.info.height)?;

        // Optional Qualcomm msm_vidc low-latency & operating rate hints (best-effort)
        if low_latency {
            let mut ctrl =
                V4l2Control { id: V4L2_CID_MPEG_VIDC_LOWLATENCY_REQUEST, value: 1 };
            let _ = xioctl(dec.fd, VIDIOC_S_CTRL, &mut ctrl);
        }
        if operating_rate_fps > 0 {
            let q16 = (operating_rate_fps.min(480) << 16) as i32;
            let mut ctrl = V4l2Control { id: V4L2_CID_MPEG_VIDC_OPERATING_RATE, value: q16 };
            let _ = xioctl(dec.fd, VIDIOC_S_CTRL, &mut ctrl);
        }

        // Allocate MMAP OUTPUT buffers
        dec.alloc_output_buffers()?;

        Ok(dec)
    }

    fn negotiate_capture_format(&mut self, w: u32, h: u32) -> Result<(), i32> {
        let candidates = if self.prefer_ubwc {
            [V4L2_PIX_FMT_QC08C, V4L2_PIX_FMT_NV12]
        } else {
            [V4L2_PIX_FMT_NV12, V4L2_PIX_FMT_QC08C]
        };

        let mut last_err = 22;
        for &fourcc in &candidates {
            let mut cap_fmt = V4l2Format::default();
            cap_fmt.r#type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
            let _ = xioctl(self.fd, VIDIOC_G_FMT, &mut cap_fmt);
            let mp = unsafe { &mut cap_fmt.fmt.pix_mp };
            mp.width = w;
            mp.height = h;
            mp.pixelformat = fourcc;
            mp.field = V4L2_FIELD_NONE;
            mp.num_planes = 1;
            if xioctl(self.fd, VIDIOC_S_FMT, &mut cap_fmt).is_ok() {
                self.refresh_capture_format()?;
                return Ok(());
            } else {
                last_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(22);
            }
        }
        Err(last_err)
    }

    pub fn refresh_capture_format(&mut self) -> Result<(), i32> {
        let mut cap_fmt = V4l2Format::default();
        cap_fmt.r#type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
        xioctl(self.fd, VIDIOC_G_FMT, &mut cap_fmt)?;
        let mp = unsafe { cap_fmt.fmt.pix_mp };
        let w = mp.width;
        let h = mp.height;
        let pix = mp.pixelformat;
        let plane0 = mp.plane_fmt[0];
        let stride = if plane0.bytesperline > 0 { plane0.bytesperline } else { w };
        let sizeimage = plane0.sizeimage;

        self.info.width = w;
        self.info.height = h;
        self.info.stride = stride;
        self.info.slice_height = h;
        self.info.capture_plane_size = sizeimage;
        self.info.pixel_format = if pix == V4L2_PIX_FMT_QC08C { 0 } else { 1 };

        // Query G_SELECTION (COMPOSE) for visible crop rect
        let mut sel = V4l2Selection {
            r#type: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
            target: V4L2_SEL_TGT_COMPOSE,
            ..Default::default()
        };
        if xioctl(self.fd, VIDIOC_G_SELECTION, &mut sel).is_ok() && sel.r.width > 0 && sel.r.height > 0
        {
            self.info.crop_left = sel.r.left.max(0) as u32;
            self.info.crop_top = sel.r.top.max(0) as u32;
            self.info.crop_width = sel.r.width;
            self.info.crop_height = sel.r.height;
        } else if let Some(ref sps) = self.last_sps {
            self.info.crop_left = sps.crop_left;
            self.info.crop_top = sps.crop_top;
            self.info.crop_width = sps.display_width;
            self.info.crop_height = sps.display_height;
        } else {
            self.info.crop_left = 0;
            self.info.crop_top = 0;
            self.info.crop_width = w;
            self.info.crop_height = h;
        }

        // Query V4L2_CID_MIN_BUFFERS_FOR_CAPTURE
        let mut ctrl = V4l2Control { id: V4L2_CID_MIN_BUFFERS_FOR_CAPTURE, value: 0 };
        if xioctl(self.fd, VIDIOC_G_CTRL, &mut ctrl).is_ok() && ctrl.value > 0 {
            self.info.min_capture_buffers = (ctrl.value as u32).clamp(4, 24);
        } else {
            self.info.min_capture_buffers = 8;
        }
        self.sps_resolution_changed = false;
        if let Some(ref sps) = self.last_sps {
            self.configured_sps_geom = Some((
                sps.coded_width,
                sps.coded_height,
                sps.bit_depth_luma,
                sps.max_num_ref_frames,
            ));
        }
        Ok(())
    }

    fn open_dma_heap() -> Result<c_int, i32> {
        for path in ["/dev/dma_heap/system", "/dev/dma_heap/qcom,system"] {
            if let Ok(c_path) = CString::new(path) {
                let hfd = unsafe { open(c_path.as_ptr(), O_RDONLY | O_CLOEXEC) };
                if hfd >= 0 {
                    return Ok(hfd);
                }
            }
        }
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(19))
    }

    fn alloc_output_buffers(&mut self) -> Result<(), i32> {
        let mut req = V4l2RequestBuffers {
            count: OUTPUT_BUF_COUNT,
            r#type: V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE,
            memory: V4L2_MEMORY_DMABUF,
            ..Default::default()
        };
        xioctl(self.fd, VIDIOC_REQBUFS, &mut req)?;

        let heap_fd = Self::open_dma_heap()?;
        let alloc_len = self.output_buf_size.max(DEFAULT_OUTPUT_BUF_SIZE as usize);
        self.output_slots.clear();
        for _ in 0..req.count {
            let mut alloc = DmaHeapAllocationData {
                len: alloc_len as u64,
                fd: 0,
                fd_flags: (O_RDWR | O_CLOEXEC) as u32,
                heap_flags: 0,
            };
            if let Err(e) = xioctl(heap_fd, DMA_HEAP_IOCTL_ALLOC, &mut alloc) {
                unsafe { close(heap_fd) };
                return Err(e);
            }
            let dmabuf_fd = alloc.fd as c_int;
            let ptr = unsafe {
                mmap(ptr::null_mut(), alloc_len, PROT_READ | PROT_WRITE, MAP_SHARED, dmabuf_fd, 0)
            };
            if ptr == MAP_FAILED {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(12);
                unsafe {
                    close(dmabuf_fd);
                    close(heap_fd);
                }
                return Err(err);
            }
            self.output_slots.push(OutputSlot {
                fd: dmabuf_fd,
                ptr: ptr as *mut u8,
                len: alloc_len,
                in_flight: false,
            });
        }
        unsafe { close(heap_fd) };
        Ok(())
    }

    pub fn reclaim_output_buffers(&mut self) -> u32 {
        let mut reclaimed = 0u32;
        loop {
            let mut plane = V4l2Plane::default();
            let mut buf = V4l2Buffer {
                r#type: V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE,
                memory: V4L2_MEMORY_DMABUF,
                length: 1,
                m: V4l2BufferM { planes: &mut plane as *mut V4l2Plane },
                ..Default::default()
            };
            if xioctl(self.fd, VIDIOC_DQBUF, &mut buf).is_err() {
                break;
            }
            if let Some(slot) = self.output_slots.get_mut(buf.index as usize) {
                slot.in_flight = false;
                reclaimed = reclaimed.saturating_add(1);
            }
        }
        reclaimed
    }

    pub fn has_inflight_input(&self) -> bool {
        self.output_slots.iter().any(|s| s.in_flight)
    }

    fn inspect_and_apply_sps(&mut self, annexb: &[u8]) -> bool {
        let mut has_sps = false;
        for span in scan_annexb_nals(annexb) {
            if span.nal_type == 7 {
                has_sps = true;
                self.cached_sps.clear();
                self.cached_sps.extend_from_slice(&[0, 0, 0, 1]);
                self.cached_sps.extend_from_slice(&annexb[span.start..span.end]);
                if let Some(sps) = parse_sps_nal(&annexb[span.start..span.end]) {
                    self.info.profile_idc = sps.profile_idc;
                    self.info.level_idc = sps.level_idc;
                    self.info.bit_depth_luma = sps.bit_depth_luma;
                    if let Some(ref vui) = sps.vui {
                        self.info.has_vui = 1;
                        self.info.full_range = u8::from(vui.video_full_range_flag);
                        if vui.colour_description_present {
                            self.info.color_primaries = vui.colour_primaries;
                            self.info.transfer_characteristics = vui.transfer_characteristics;
                            self.info.matrix_coeffs = vui.matrix_coefficients;
                        }
                    }
                    let new_geom = (
                        sps.coded_width,
                        sps.coded_height,
                        sps.bit_depth_luma,
                        sps.max_num_ref_frames,
                    );
                    if let Some(prev) = self.configured_sps_geom {
                        if prev != new_geom {
                            self.sps_resolution_changed = true;
                        }
                    }
                    self.last_sps = Some(sps);
                }
            } else if span.nal_type == 8 {
                self.cached_pps.clear();
                self.cached_pps.extend_from_slice(&[0, 0, 0, 1]);
                self.cached_pps.extend_from_slice(&annexb[span.start..span.end]);
            }
        }
        has_sps
    }

    pub fn queue_input(
        &mut self,
        data: &[u8],
        timestamp_us: i64,
        is_csd: bool,
        is_eos: bool,
    ) -> Result<(), i32> {
        self.reclaim_output_buffers();

        if data.is_empty() && is_eos {
            return self.drain();
        }
        if self.draining {
            self.draining = false;
            let mut cmd = V4l2DecoderCmd { cmd: V4L2_DEC_CMD_START, ..Default::default() };
            let _ = xioctl(self.fd, VIDIOC_DECODER_CMD, &mut cmd);
        }

        normalize_to_annexb(data, &mut self.annexb_scratch);
        let mut copy_buf = self.annexb_scratch.clone();
        let has_sps = self.inspect_and_apply_sps(&copy_buf);
        if self.needs_csd_inject {
            if has_sps {
                self.needs_csd_inject = false;
            } else if !is_csd && !self.cached_sps.is_empty() {
                let mut prefixed = Vec::with_capacity(
                    self.cached_sps.len() + self.cached_pps.len() + copy_buf.len(),
                );
                prefixed.extend_from_slice(&self.cached_sps);
                prefixed.extend_from_slice(&self.cached_pps);
                prefixed.extend_from_slice(&copy_buf);
                copy_buf = prefixed;
                self.needs_csd_inject = false;
            }
        }
        let payload_len = copy_buf.len();

        // Find free OUTPUT slot without blocking under caller mutex (caller drains
        // CAPTURE + refills DMA-BUFs on EAGAIN so msm_vidc never deadlocks).
        let slot_idx = self
            .output_slots
            .iter()
            .position(|s| !s.in_flight)
            .ok_or(11)?; // EAGAIN

        let slot = &mut self.output_slots[slot_idx];
        if payload_len > slot.len {
            return Err(22); // EINVAL: AU exceeds 2 MiB output buffer
        }
        unsafe {
            ptr::copy_nonoverlapping(copy_buf.as_ptr(), slot.ptr, payload_len);
        }

        let mut plane = V4l2Plane {
            bytesused: payload_len as u32,
            length: slot.len as u32,
            m: V4l2PlaneM { fd: slot.fd },
            data_offset: 0,
            reserved: [0; 11],
        };
        let mut tv_sec = timestamp_us / 1_000_000;
        let mut tv_usec = timestamp_us % 1_000_000;
        if tv_usec < 0 {
            tv_usec += 1_000_000;
            tv_sec -= 1;
        }
        let mut buf = V4l2Buffer {
            index: slot_idx as u32,
            r#type: V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE,
            memory: V4L2_MEMORY_DMABUF,
            length: 1,
            flags: 0,
            timestamp: V4l2Timeval { tv_sec, tv_usec },
            m: V4l2BufferM { planes: &mut plane as *mut V4l2Plane },
            ..Default::default()
        };
        xioctl(self.fd, VIDIOC_QBUF, &mut buf)?;
        slot.in_flight = true;

        if !self.output_streaming {
            let mut ty = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
            xioctl(self.fd, VIDIOC_STREAMON, &mut ty)?;
            self.output_streaming = true;
        }

        if is_eos {
            let _ = self.drain();
        }
        Ok(())
    }

    pub fn set_prefer_ubwc(&mut self, prefer_ubwc: bool) -> Result<(), i32> {
        self.prefer_ubwc = prefer_ubwc;
        let currently_ubwc = self.info.pixel_format == 0;
        if currently_ubwc == prefer_ubwc {
            return Ok(());
        }
        if self.capture_streaming {
            let mut ty = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
            let _ = xioctl(self.fd, VIDIOC_STREAMOFF, &mut ty);
            self.capture_streaming = false;
        }
        if self.capture_count > 0 {
            let mut zero_req = V4l2RequestBuffers {
                count: 0,
                r#type: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
                memory: V4L2_MEMORY_DMABUF,
                ..Default::default()
            };
            let _ = xioctl(self.fd, VIDIOC_REQBUFS, &mut zero_req);
            self.capture_count = 0;
        }
        self.negotiate_capture_format(self.info.width, self.info.height)
    }

    pub fn configure_capture_buffers(&mut self, count: u32) -> Result<u32, i32> {
        self.drc_pending = false;
        self.drc_ready = false;
        self.capture_queued = 0;
        if self.capture_streaming {
            let mut ty = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
            let _ = xioctl(self.fd, VIDIOC_STREAMOFF, &mut ty);
            self.capture_streaming = false;
        }
        // Release existing capture request first
        if self.capture_count > 0 {
            let mut zero_req = V4l2RequestBuffers {
                count: 0,
                r#type: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
                memory: V4L2_MEMORY_DMABUF,
                ..Default::default()
            };
            let _ = xioctl(self.fd, VIDIOC_REQBUFS, &mut zero_req);
            self.capture_count = 0;
        }
        if count == 0 {
            return Ok(0);
        }
        self.refresh_capture_format()?;
        let mut req = V4l2RequestBuffers {
            count,
            r#type: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
            memory: V4L2_MEMORY_DMABUF,
            ..Default::default()
        };
        xioctl(self.fd, VIDIOC_REQBUFS, &mut req)?;
        self.capture_count = req.count;
        Ok(req.count)
    }

    pub fn queue_capture_dmabuf(
        &mut self,
        slot_index: u32,
        dmabuf_fd: c_int,
        buffer_size: u32,
    ) -> Result<(), i32> {
        if slot_index >= self.capture_count || dmabuf_fd < 0 {
            return Err(22);
        }
        let mut plane = V4l2Plane {
            bytesused: 0,
            length: buffer_size.max(self.info.capture_plane_size),
            m: V4l2PlaneM { fd: dmabuf_fd },
            data_offset: 0,
            reserved: [0; 11],
        };
        let mut buf = V4l2Buffer {
            index: slot_index,
            r#type: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
            memory: V4L2_MEMORY_DMABUF,
            length: 1,
            m: V4l2BufferM { planes: &mut plane as *mut V4l2Plane },
            ..Default::default()
        };
        xioctl(self.fd, VIDIOC_QBUF, &mut buf)?;
        self.capture_queued = self.capture_queued.saturating_add(1);
        Ok(())
    }

    pub fn start_capture_stream(&mut self) -> Result<(), i32> {
        if !self.capture_streaming && self.capture_queued > 0 {
            let mut ty = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
            xioctl(self.fd, VIDIOC_STREAMON, &mut ty)?;
            self.capture_streaming = true;
        }
        Ok(())
    }

    pub fn poll_output(&mut self, timeout_ms: i32) -> PollOutcome {
        if self.drc_ready {
            self.drc_ready = false;
            let _ = self.refresh_capture_format();
            return PollOutcome::ResolutionChanged;
        }

        let mut events = POLLIN | POLLPRI | POLLRDNORM;
        if self.has_inflight_input() {
            events |= POLLOUT | POLLWRNORM;
        }
        let mut pfd = PollFd { fd: self.fd, events, revents: 0 };
        let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, timeout_ms) };
        if rc == 0 {
            return PollOutcome::Timeout;
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(5);
            if err == 4 {
                return PollOutcome::Timeout;
            }
            return PollOutcome::Error(err);
        }

        // Reclaim completed OUTPUT_MPLANE (compressed input) buffers asynchronously (QCOM POLLOUT)
        if (pfd.revents & (POLLOUT | POLLWRNORM)) != 0 {
            let _ = self.reclaim_output_buffers();
        }

        // Priority events first (SOURCE_CHANGE / EOS)
        if (pfd.revents & POLLPRI) != 0 {
            let mut ev = V4l2Event::default();
            if xioctl(self.fd, VIDIOC_DQEVENT, &mut ev).is_ok() {
                if ev.r#type == V4L2_EVENT_SOURCE_CHANGE {
                    let changes = u32::from_ne_bytes([ev.u[0], ev.u[1], ev.u[2], ev.u[3]]);
                    if (changes & V4L2_EVENT_SRC_CH_RESOLUTION) != 0 {
                        if !self.capture_streaming {
                            let _ = self.refresh_capture_format();
                            return PollOutcome::ResolutionChanged;
                        }
                        // Mid-stream DRC while CAPTURE is streaming: per V4L2 stateful decoder
                        // spec & Qualcomm msm_vidc PSC contract, drain CAPTURE until
                        // V4L2_BUF_FLAG_LAST (HFI_BUF_FW_FLAG_PSC_LAST) or EPIPE before STREAMOFF.
                        self.drc_pending = true;
                    }
                } else if ev.r#type == V4L2_EVENT_EOS {
                    let _ = self.reclaim_output_buffers();
                    return PollOutcome::Eos;
                }
            }
        }

        if (pfd.revents & (POLLIN | POLLRDNORM)) != 0 && self.capture_streaming {
            let mut plane = V4l2Plane::default();
            let mut buf = V4l2Buffer {
                r#type: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
                memory: V4L2_MEMORY_DMABUF,
                length: 1,
                m: V4l2BufferM { planes: &mut plane as *mut V4l2Plane },
                ..Default::default()
            };
            match xioctl(self.fd, VIDIOC_DQBUF, &mut buf) {
                Ok(()) => {
                    self.capture_queued = self.capture_queued.saturating_sub(1);
                    let ts_us = buf.timestamp.tv_sec.saturating_mul(1_000_000)
                        .saturating_add(buf.timestamp.tv_usec);
                    let is_last = (buf.flags & V4L2_BUF_FLAG_LAST) != 0;
                    let mut flags = 0u32;
                    if is_last && !self.drc_pending {
                        flags |= 1 << 0;
                    }
                    if (buf.flags & V4L2_BUF_FLAG_ERROR) != 0 {
                        flags |= 1 << 1;
                    }
                    if (buf.flags & V4L2_BUF_FLAG_KEYFRAME) != 0 {
                        flags |= 1 << 2;
                    }
                    if plane.bytesused == 0 {
                        if is_last && self.drc_pending {
                            self.drc_pending = false;
                            let _ = self.refresh_capture_format();
                            return PollOutcome::ResolutionChanged;
                        }
                        if is_last && !self.draining {
                            // Handle concurrent PSC_LAST arriving before POLLPRI was dequeued.
                            let mut ev = V4l2Event::default();
                            if xioctl(self.fd, VIDIOC_DQEVENT, &mut ev).is_ok()
                                && ev.r#type == V4L2_EVENT_SOURCE_CHANGE
                            {
                                let changes =
                                    u32::from_ne_bytes([ev.u[0], ev.u[1], ev.u[2], ev.u[3]]);
                                if (changes & V4L2_EVENT_SRC_CH_RESOLUTION) != 0 {
                                    let _ = self.refresh_capture_format();
                                    return PollOutcome::ResolutionChanged;
                                }
                            }
                        }
                        if is_last && self.draining {
                            return PollOutcome::Eos;
                        }
                        // Empty capture buffer (e.g. pre-SOURCE_CHANGE flush or DRC dummy LAST):
                        // never surface zero-byte YUV frames (which render bright green),
                        // but ALWAYS report the slot index so caller marks queued=false & requeues.
                        return PollOutcome::EmptyBuffer(buf.index);
                    }
                    if is_last && self.drc_pending {
                        self.drc_pending = false;
                        self.drc_ready = true;
                    }
                    return PollOutcome::Frame(DecodedFrame {
                        slot_index: buf.index,
                        timestamp_us: ts_us,
                        bytes_used: plane.bytesused,
                        flags,
                    });
                }
                Err(11) => return PollOutcome::Timeout, // EAGAIN
                Err(32) => {
                    if self.drc_pending {
                        self.drc_pending = false;
                        let _ = self.refresh_capture_format();
                        return PollOutcome::ResolutionChanged;
                    }
                    if self.draining {
                        return PollOutcome::Eos;
                    }
                    return PollOutcome::Timeout;
                }
                Err(e) => return PollOutcome::Error(e),
            }
        }

        if (pfd.revents & POLLERR) != 0 {
            return PollOutcome::Error(5);
        }
        PollOutcome::Timeout
    }

    pub fn drain(&mut self) -> Result<(), i32> {
        self.draining = true;
        let mut cmd = V4l2DecoderCmd { cmd: V4L2_DEC_CMD_STOP, ..Default::default() };
        xioctl(self.fd, VIDIOC_DECODER_CMD, &mut cmd)
    }

    pub fn flush(&mut self) -> Result<(), i32> {
        self.draining = false;
        self.drc_pending = false;
        self.drc_ready = false;
        self.capture_queued = 0;
        if self.output_streaming {
            let mut ty = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
            let _ = xioctl(self.fd, VIDIOC_STREAMOFF, &mut ty);
            self.output_streaming = false;
        }
        if self.capture_streaming {
            let mut ty = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
            let _ = xioctl(self.fd, VIDIOC_STREAMOFF, &mut ty);
            self.capture_streaming = false;
        }
        if self.capture_count > 0 {
            let mut zero_req = V4l2RequestBuffers {
                count: 0,
                r#type: V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
                memory: V4L2_MEMORY_DMABUF,
                ..Default::default()
            };
            let _ = xioctl(self.fd, VIDIOC_REQBUFS, &mut zero_req);
            self.capture_count = 0;
        }
        for slot in &mut self.output_slots {
            slot.in_flight = false;
        }
        // Drain stale SOURCE_CHANGE / EOS events left in the kernel v4l2_fh ring before flush.
        loop {
            let mut ev = V4l2Event::default();
            if xioctl(self.fd, VIDIOC_DQEVENT, &mut ev).is_err() {
                break;
            }
        }
        Ok(())
    }

    pub fn au_changes_sps(&self, data: &[u8]) -> Option<(u32, u32)> {
        let prev = self.configured_sps_geom?;
        let mut annexb = Vec::with_capacity(data.len().min(4096) + 16);
        normalize_to_annexb(data, &mut annexb);
        for span in scan_annexb_nals(&annexb) {
            if span.nal_type == 7 {
                if let Some(sps) = parse_sps_nal(&annexb[span.start..span.end]) {
                    let new_geom = (
                        sps.coded_width,
                        sps.coded_height,
                        sps.bit_depth_luma,
                        sps.max_num_ref_frames,
                    );
                    if new_geom != prev {
                        return Some((sps.coded_width, sps.coded_height));
                    }
                }
            }
        }
        None
    }

    pub fn reopen(&mut self, new_width: u32, new_height: u32) -> Result<(), i32> {
        let mut fresh = Self::open(
            &self.device_path,
            new_width.max(96),
            new_height.max(96),
            self.operating_rate_fps,
            self.low_latency,
            self.prefer_ubwc,
        )?;
        fresh.cached_sps = std::mem::take(&mut self.cached_sps);
        fresh.cached_pps = std::mem::take(&mut self.cached_pps);
        fresh.needs_csd_inject = !fresh.cached_sps.is_empty();
        // Replacing *self drops the previous V4l2AvcDecoder (flushing, unmapping, and closing old fd).
        *self = fresh;
        Ok(())
    }

    pub fn has_pending_sps_change(&self) -> bool {
        self.sps_resolution_changed
    }

    pub fn is_drc_pending(&self) -> bool {
        self.drc_pending || self.drc_ready
    }

    pub fn fd(&self) -> c_int {
        self.fd
    }

    pub fn stream_info(&self) -> StreamInfo {
        self.info
    }
}

impl Drop for V4l2AvcDecoder {
    fn drop(&mut self) {
        let _ = self.flush();
        for slot in &self.output_slots {
            if !slot.ptr.is_null() && slot.len > 0 {
                unsafe {
                    munmap(slot.ptr as *mut _, slot.len);
                }
            }
            if slot.fd >= 0 {
                unsafe {
                    close(slot.fd);
                }
            }
        }
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
        }
    }
}
