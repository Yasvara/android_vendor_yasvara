// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Linux V4L2 LP64 UAPI bindings + Qualcomm `msm_vidc` (SM8735/tuna) controls.
//! Verified against `bionic/libc/kernel/uapi/linux/videodev2.h`.

#![allow(dead_code)]

use std::os::raw::{c_int, c_ulong, c_void};

pub const fn fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

pub const V4L2_PIX_FMT_H264: u32 = fourcc(b'H', b'2', b'6', b'4');
pub const V4L2_PIX_FMT_NV12: u32 = fourcc(b'N', b'V', b'1', b'2');
pub const V4L2_PIX_FMT_QC08C: u32 = fourcc(b'Q', b'0', b'8', b'C');

pub const V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE: u32 = 9;
pub const V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE: u32 = 10;

pub const V4L2_MEMORY_MMAP: u32 = 1;
pub const V4L2_MEMORY_DMABUF: u32 = 4;

pub const V4L2_FIELD_NONE: u32 = 1;

pub const V4L2_BUF_FLAG_KEYFRAME: u32 = 0x0000_0008;
pub const V4L2_BUF_FLAG_ERROR: u32 = 0x0000_0040;
pub const V4L2_BUF_FLAG_LAST: u32 = 0x0010_0000;

pub const V4L2_EVENT_EOS: u32 = 2;
pub const V4L2_EVENT_SOURCE_CHANGE: u32 = 5;
pub const V4L2_EVENT_SRC_CH_RESOLUTION: u32 = 1 << 0;

pub const V4L2_SEL_TGT_COMPOSE: u32 = 0x0100;

pub const V4L2_DEC_CMD_START: u32 = 0;
pub const V4L2_DEC_CMD_STOP: u32 = 1;

// Standard + Qualcomm msm_vidc controls
pub const V4L2_CID_MIN_BUFFERS_FOR_CAPTURE: u32 = 0x0098_0927;
pub const V4L2_CID_MPEG_VIDC_LOWLATENCY_REQUEST: u32 = 0x0099_2003;
pub const V4L2_CID_MPEG_VIDC_FRAME_RATE: u32 = 0x0099_2005;
pub const V4L2_CID_MPEG_VIDC_OPERATING_RATE: u32 = 0x0099_2006;

// Linux ioctl encoding helpers (asm-generic/ioctl.h)
const IOC_NONE: c_ulong = 0;
const IOC_WRITE: c_ulong = 1;
const IOC_READ: c_ulong = 2;

const fn ioc(dir: c_ulong, ty: u8, nr: u8, size: usize) -> c_ulong {
    (dir << 30) | ((size as c_ulong) << 16) | ((ty as c_ulong) << 8) | (nr as c_ulong)
}

pub const VIDIOC_QUERYCAP: c_ulong = ioc(IOC_READ, b'V', 0, std::mem::size_of::<V4l2Capability>());
pub const VIDIOC_G_FMT: c_ulong = ioc(IOC_READ | IOC_WRITE, b'V', 4, std::mem::size_of::<V4l2Format>());
pub const VIDIOC_S_FMT: c_ulong = ioc(IOC_READ | IOC_WRITE, b'V', 5, std::mem::size_of::<V4l2Format>());
pub const VIDIOC_REQBUFS: c_ulong = ioc(IOC_READ | IOC_WRITE, b'V', 8, std::mem::size_of::<V4l2RequestBuffers>());
pub const VIDIOC_QUERYBUF: c_ulong = ioc(IOC_READ | IOC_WRITE, b'V', 9, std::mem::size_of::<V4l2Buffer>());
pub const VIDIOC_QBUF: c_ulong = ioc(IOC_READ | IOC_WRITE, b'V', 15, std::mem::size_of::<V4l2Buffer>());
pub const VIDIOC_DQBUF: c_ulong = ioc(IOC_READ | IOC_WRITE, b'V', 17, std::mem::size_of::<V4l2Buffer>());
pub const VIDIOC_STREAMON: c_ulong = ioc(IOC_WRITE, b'V', 18, std::mem::size_of::<u32>());
pub const VIDIOC_STREAMOFF: c_ulong = ioc(IOC_WRITE, b'V', 19, std::mem::size_of::<u32>());
pub const VIDIOC_G_CTRL: c_ulong = ioc(IOC_READ | IOC_WRITE, b'V', 27, std::mem::size_of::<V4l2Control>());
pub const VIDIOC_S_CTRL: c_ulong = ioc(IOC_READ | IOC_WRITE, b'V', 28, std::mem::size_of::<V4l2Control>());
pub const VIDIOC_DQEVENT: c_ulong = ioc(IOC_READ, b'V', 89, std::mem::size_of::<V4l2Event>());
pub const VIDIOC_SUBSCRIBE_EVENT: c_ulong = ioc(IOC_WRITE, b'V', 90, std::mem::size_of::<V4l2EventSubscription>());
pub const VIDIOC_G_SELECTION: c_ulong = ioc(IOC_READ | IOC_WRITE, b'V', 94, std::mem::size_of::<V4l2Selection>());
pub const VIDIOC_DECODER_CMD: c_ulong = ioc(IOC_READ | IOC_WRITE, b'V', 96, std::mem::size_of::<V4l2DecoderCmd>());

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2Capability {
    pub driver: [u8; 16],
    pub card: [u8; 32],
    pub bus_info: [u8; 32],
    pub version: u32,
    pub capabilities: u32,
    pub device_caps: u32,
    pub reserved: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct V4l2Rect {
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct V4l2Timeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct V4l2Timecode {
    pub r#type: u32,
    pub flags: u32,
    pub frames: u8,
    pub seconds: u8,
    pub minutes: u8,
    pub hours: u8,
    pub userbits: [u8; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct V4l2RequestBuffers {
    pub count: u32,
    pub r#type: u32,
    pub memory: u32,
    pub capabilities: u32,
    pub flags: u8,
    pub reserved: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union V4l2PlaneM {
    pub mem_offset: u32,
    pub userptr: usize,
    pub fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2Plane {
    pub bytesused: u32,
    pub length: u32,
    pub m: V4l2PlaneM,
    pub data_offset: u32,
    pub reserved: [u32; 11],
}

impl Default for V4l2Plane {
    fn default() -> Self {
        Self {
            bytesused: 0,
            length: 0,
            m: V4l2PlaneM { mem_offset: 0 },
            data_offset: 0,
            reserved: [0; 11],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union V4l2BufferM {
    pub offset: u32,
    pub userptr: usize,
    pub planes: *mut V4l2Plane,
    pub fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2Buffer {
    pub index: u32,
    pub r#type: u32,
    pub bytesused: u32,
    pub flags: u32,
    pub field: u32,
    pub timestamp: V4l2Timeval,
    pub timecode: V4l2Timecode,
    pub sequence: u32,
    pub memory: u32,
    pub m: V4l2BufferM,
    pub length: u32,
    pub reserved2: u32,
    pub request_fd: i32,
}

impl Default for V4l2Buffer {
    fn default() -> Self {
        Self {
            index: 0,
            r#type: 0,
            bytesused: 0,
            flags: 0,
            field: 0,
            timestamp: V4l2Timeval::default(),
            timecode: V4l2Timecode::default(),
            sequence: 0,
            memory: 0,
            m: V4l2BufferM { offset: 0 },
            length: 0,
            reserved2: 0,
            request_fd: -1,
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct V4l2PlanePixFormat {
    pub sizeimage: u32,
    pub bytesperline: u32,
    pub reserved: [u16; 6],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct V4l2PixFormatMplane {
    pub width: u32,
    pub height: u32,
    pub pixelformat: u32,
    pub field: u32,
    pub colorspace: u32,
    pub plane_fmt: [V4l2PlanePixFormat; 8],
    pub num_planes: u8,
    pub flags: u8,
    pub ycbcr_enc: u8,
    pub quantization: u8,
    pub xfer_func: u8,
    pub reserved: [u8; 7],
}

impl Default for V4l2PixFormatMplane {
    fn default() -> Self {
        Self {
            width: 0,
            height: 0,
            pixelformat: 0,
            field: 0,
            colorspace: 0,
            plane_fmt: [V4l2PlanePixFormat::default(); 8],
            num_planes: 0,
            flags: 0,
            ycbcr_enc: 0,
            quantization: 0,
            xfer_func: 0,
            reserved: [0; 7],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union V4l2FormatFmt {
    pub pix_mp: V4l2PixFormatMplane,
    pub raw_data: [u8; 200],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2Format {
    pub r#type: u32,
    pub _pad: u32,
    pub fmt: V4l2FormatFmt,
}

impl Default for V4l2Format {
    fn default() -> Self {
        Self { r#type: 0, _pad: 0, fmt: V4l2FormatFmt { raw_data: [0; 200] } }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct V4l2Selection {
    pub r#type: u32,
    pub target: u32,
    pub flags: u32,
    pub r: V4l2Rect,
    pub reserved: [u32; 9],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct V4l2Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2Event {
    pub r#type: u32,
    pub _pad: u32,
    pub u: [u8; 64],
    pub pending: u32,
    pub sequence: u32,
    pub timestamp: V4l2Timespec,
    pub id: u32,
    pub reserved: [u32; 8],
}

impl Default for V4l2Event {
    fn default() -> Self {
        Self {
            r#type: 0,
            _pad: 0,
            u: [0; 64],
            pending: 0,
            sequence: 0,
            timestamp: V4l2Timespec::default(),
            id: 0,
            reserved: [0; 8],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct V4l2EventSubscription {
    pub r#type: u32,
    pub id: u32,
    pub flags: u32,
    pub reserved: [u32; 5],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct V4l2Control {
    pub id: u32,
    pub value: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct V4l2DecoderCmd {
    pub cmd: u32,
    pub flags: u32,
    pub raw: [u32; 16],
}

impl Default for V4l2DecoderCmd {
    fn default() -> Self {
        Self { cmd: 0, flags: 0, raw: [0; 16] }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

pub const POLLIN: i16 = 0x0001;
pub const POLLPRI: i16 = 0x0002;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLRDNORM: i16 = 0x0040;
pub const POLLRDBAND: i16 = 0x0080;
pub const POLLWRNORM: i16 = 0x0100;

pub const O_RDONLY: c_int = 0;
pub const O_RDWR: c_int = 2;
pub const O_NONBLOCK: c_int = 0o4000;
pub const O_CLOEXEC: c_int = 0o2000000;
pub const PROT_READ: c_int = 1;
pub const PROT_WRITE: c_int = 2;
pub const MAP_SHARED: c_int = 1;
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DmaHeapAllocationData {
    pub len: u64,
    pub fd: u32,
    pub fd_flags: u32,
    pub heap_flags: u64,
}

pub const DMA_HEAP_IOCTL_ALLOC: c_ulong =
    ioc(IOC_READ | IOC_WRITE, b'H', 0, std::mem::size_of::<DmaHeapAllocationData>());

// Compile-time ABI assertions for 64-bit Linux (aarch64 / x86_64)
const _: () = {
    assert!(std::mem::size_of::<V4l2Capability>() == 104);
    assert!(std::mem::size_of::<V4l2RequestBuffers>() == 20);
    assert!(std::mem::size_of::<V4l2Plane>() == 64);
    assert!(std::mem::size_of::<V4l2Buffer>() == 88);
    assert!(std::mem::size_of::<V4l2PlanePixFormat>() == 20);
    assert!(std::mem::size_of::<V4l2PixFormatMplane>() == 192);
    assert!(std::mem::size_of::<V4l2Format>() == 208);
    assert!(std::mem::size_of::<V4l2Selection>() == 64);
    assert!(std::mem::size_of::<V4l2Event>() == 136);
    assert!(std::mem::size_of::<V4l2EventSubscription>() == 32);
    assert!(std::mem::size_of::<V4l2Control>() == 8);
    assert!(std::mem::size_of::<V4l2DecoderCmd>() == 72);
    assert!(std::mem::size_of::<DmaHeapAllocationData>() == 24);
};

extern "C" {
    pub fn open(path: *const std::os::raw::c_char, oflag: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    pub fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    pub fn munmap(addr: *mut c_void, length: usize) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
}

#[inline]
pub fn xioctl<T>(fd: c_int, req: c_ulong, arg: &mut T) -> Result<(), i32> {
    loop {
        let rc = unsafe { ioctl(fd, req, arg as *mut T) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        if err == 4 {
            // EINTR
            continue;
        }
        return Err(err);
    }
}
