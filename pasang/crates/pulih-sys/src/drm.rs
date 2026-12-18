// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust QTI SDE & Generic KMS Triple-Buffered Non-Blocking Atomic DRM backend.
//!
//! Zero external crate dependencies: directly invokes Linux DRM UAPI ioctls via
//! raw `extern "C"` libc symbols (`open`, `close`, `ioctl`, `mmap`, `munmap`, `strerror`).
//!
//! Preserves verified QTI SDE (`msm_drm`) behavior for early-boot recovery:
//! - Polls `/dev/dri/card0` and `/dev/dri/card1` for up to 4 seconds (40 × 100ms)
//! - Prioritizes `DSI` → `eDP` → `LVDS` connected displays before falling back
//! - Resolves CRTC via `conn.encoder_id` → `conn.encoders` `possible_crtcs` → `crtcs[0]`
//! - Sets `DRM_CLIENT_CAP_UNIVERSAL_PLANES` then `DRM_CLIENT_CAP_ATOMIC` in QTI SDE order
//! - Detects QTI SDE Layer Mixers (`topology=sde_dualpipe` / `sde_quadpipe`) from the
//!   connector's `mode_properties` blob and splits horizontal plane slices across LMs
//! - Allocates 3× `DRM_FORMAT_XBGR8888` dumb buffers (`CREATE_DUMB` + `ADDFB2` + `MAP_DUMB`)
//! - Issues `DRM_MODE_ATOMIC_ALLOW_MODESET` once on initial modeset/refresh/unblank,
//!   then `DRM_MODE_ATOMIC_NONBLOCK` on steady-state flips (`EBUSY` 4×350µs retry → sync fallback)
//! - Caches all DRM connector, CRTC, and plane property IDs during `init()` for zero-ioctl-storm flips
//! - Full QTI SDE `TeardownPipeline` on blank (`CRTC_ID=0`, `MODE_ID=0`, `ACTIVE=0`, planes `0`)
//!   and arms `SetupPipeline` on unblank or `set_master`

#![allow(dead_code)]

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs::OpenOptions;
use std::io::Write;
use std::mem::size_of;
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Minimal libc FFI declarations (no external `libc` crate)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "android", target_env = "musl"))]
type IoctlReq = c_int;
#[cfg(not(any(target_os = "android", target_env = "musl")))]
type IoctlReq = std::ffi::c_ulong;

#[cfg(target_os = "android")]
type NfdsT = std::ffi::c_uint;
#[cfg(not(target_os = "android"))]
type NfdsT = std::ffi::c_ulong;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

extern "C" {
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: c_int) -> c_int;
    fn ioctl(fd: c_int, request: IoctlReq, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
    fn strerror(errnum: c_int) -> *const c_char;
}

const O_RDWR: c_int = 0x2;
const O_CLOEXEC: c_int = 0x80000;
const PROT_READ: c_int = 0x1;
const PROT_WRITE: c_int = 0x2;
const MAP_SHARED: c_int = 0x1;
const MAP_FAILED: *mut c_void = !0usize as *mut c_void;
const POLLIN: i16 = 0x0001;

const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;

// ---------------------------------------------------------------------------
// Linux ioctl encoding macros (asm-generic/ioctl.h for aarch64 & x86_64)
// ---------------------------------------------------------------------------

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;

const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    (dir << IOC_DIRSHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | ((nr as u32) << IOC_NRSHIFT)
        | ((size as u32) << IOC_SIZESHIFT)
}

pub const fn _io(ty: u8, nr: u8) -> u32 {
    ioc(IOC_NONE, ty, nr, 0)
}

pub const fn _ior<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_READ, ty, nr, size_of::<T>())
}

pub const fn _iow<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_WRITE, ty, nr, size_of::<T>())
}

pub const fn _iowr<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, size_of::<T>())
}

// ---------------------------------------------------------------------------
// Linux DRM UAPI constants & FourCC
// ---------------------------------------------------------------------------

pub const DRM_IOCTL_BASE: u8 = b'd';

pub const DRM_DISPLAY_MODE_LEN: usize = 32;
pub const DRM_PROP_NAME_LEN: usize = 32;

pub const DRM_CAP_DUMB_BUFFER: u64 = 0x1;
pub const DRM_CLIENT_CAP_UNIVERSAL_PLANES: u64 = 2;
pub const DRM_CLIENT_CAP_ATOMIC: u64 = 3;

pub const DRM_MODE_OBJECT_CRTC: u32 = 0xcccc_cccc;
pub const DRM_MODE_OBJECT_CONNECTOR: u32 = 0xc0c0_c0c0;
pub const DRM_MODE_OBJECT_PLANE: u32 = 0xeeee_eeee;

pub const DRM_MODE_PROP_BLOB: u32 = 1 << 4;

pub const DRM_MODE_CONNECTED: u32 = 1;

pub const DRM_MODE_CONNECTOR_LVDS: u32 = 7;
pub const DRM_MODE_CONNECTOR_EDP: u32 = 14;
pub const DRM_MODE_CONNECTOR_DSI: u32 = 16;

pub const DRM_MODE_PAGE_FLIP_EVENT: u32 = 0x01;
pub const DRM_MODE_ATOMIC_NONBLOCK: u32 = 0x0200;
pub const DRM_MODE_ATOMIC_ALLOW_MODESET: u32 = 0x0400;

pub const DRM_EVENT_VBLANK: u32 = 0x01;
pub const DRM_EVENT_FLIP_COMPLETE: u32 = 0x02;

const fn fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

/// 32-bit little-endian XBGR8888 (`[R, G, B, X]` in memory on little-endian).
pub const DRM_FORMAT_XBGR8888: u32 = fourcc(b'X', b'B', b'2', b'4');

// ---------------------------------------------------------------------------
// Linux DRM UAPI #[repr(C)] structs (64-bit Linux/Android aarch64 & x86_64)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmGetCap {
    pub capability: u64,
    pub value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmSetClientCap {
    pub capability: u64,
    pub value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeCardRes {
    pub fb_id_ptr: u64,
    pub crtc_id_ptr: u64,
    pub connector_id_ptr: u64,
    pub encoder_id_ptr: u64,
    pub count_fbs: u32,
    pub count_crtcs: u32,
    pub count_connectors: u32,
    pub count_encoders: u32,
    pub min_width: u32,
    pub max_width: u32,
    pub min_height: u32,
    pub max_height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DrmModeModeInfo {
    pub clock: u32,
    pub hdisplay: u16,
    pub hsync_start: u16,
    pub hsync_end: u16,
    pub htotal: u16,
    pub hskew: u16,
    pub vdisplay: u16,
    pub vsync_start: u16,
    pub vsync_end: u16,
    pub vtotal: u16,
    pub vscan: u16,
    pub vrefresh: u32,
    pub flags: u32,
    pub type_: u32,
    pub name: [u8; DRM_DISPLAY_MODE_LEN],
}

impl Default for DrmModeModeInfo {
    fn default() -> Self {
        Self {
            clock: 0,
            hdisplay: 0,
            hsync_start: 0,
            hsync_end: 0,
            htotal: 0,
            hskew: 0,
            vdisplay: 0,
            vsync_start: 0,
            vsync_end: 0,
            vtotal: 0,
            vscan: 0,
            vrefresh: 0,
            flags: 0,
            type_: 0,
            name: [0u8; DRM_DISPLAY_MODE_LEN],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeGetConnector {
    pub encoders_ptr: u64,
    pub modes_ptr: u64,
    pub props_ptr: u64,
    pub prop_values_ptr: u64,
    pub count_modes: u32,
    pub count_props: u32,
    pub count_encoders: u32,
    pub encoder_id: u32,
    pub connector_id: u32,
    pub connector_type: u32,
    pub connector_type_id: u32,
    pub connection: u32,
    pub mm_width: u32,
    pub mm_height: u32,
    pub subpixel: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeGetEncoder {
    pub encoder_id: u32,
    pub encoder_type: u32,
    pub crtc_id: u32,
    pub possible_crtcs: u32,
    pub possible_clones: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeGetPlaneRes {
    pub plane_id_ptr: u64,
    pub count_planes: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeGetPlane {
    pub plane_id: u32,
    pub crtc_id: u32,
    pub fb_id: u32,
    pub possible_crtcs: u32,
    pub gamma_size: u32,
    pub count_format_types: u32,
    pub format_type_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DrmModeGetProperty {
    pub values_ptr: u64,
    pub enum_blob_ptr: u64,
    pub prop_id: u32,
    pub flags: u32,
    pub name: [u8; DRM_PROP_NAME_LEN],
    pub count_values: u32,
    pub count_enum_blobs: u32,
}

impl Default for DrmModeGetProperty {
    fn default() -> Self {
        Self {
            values_ptr: 0,
            enum_blob_ptr: 0,
            prop_id: 0,
            flags: 0,
            name: [0u8; DRM_PROP_NAME_LEN],
            count_values: 0,
            count_enum_blobs: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeGetBlob {
    pub blob_id: u32,
    pub length: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeObjGetProperties {
    pub props_ptr: u64,
    pub prop_values_ptr: u64,
    pub count_props: u32,
    pub obj_id: u32,
    pub obj_type: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeCreateBlob {
    pub data: u64,
    pub length: u32,
    pub blob_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeDestroyBlob {
    pub blob_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeCreateDumb {
    pub height: u32,
    pub width: u32,
    pub bpp: u32,
    pub flags: u32,
    pub handle: u32,
    pub pitch: u32,
    pub size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeMapDumb {
    pub handle: u32,
    pub pad: u32,
    pub offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeDestroyDumb {
    pub handle: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeFbCmd2 {
    pub fb_id: u32,
    pub width: u32,
    pub height: u32,
    pub pixel_format: u32,
    pub flags: u32,
    pub handles: [u32; 4],
    pub pitches: [u32; 4],
    pub offsets: [u32; 4],
    pub modifier: [u64; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeAtomic {
    pub flags: u32,
    pub count_objs: u32,
    pub objs_ptr: u64,
    pub count_props_ptr: u64,
    pub props_ptr: u64,
    pub prop_values_ptr: u64,
    pub reserved: u64,
    pub user_data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmEventVblank {
    pub type_: u32,
    pub length: u32,
    pub user_data: u64,
    pub tv_sec: u32,
    pub tv_usec: u32,
    pub sequence: u32,
    pub crtc_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmModeRect {
    pub x1: i32,
    pub y1: i32,
    pub x2: i32,
    pub y2: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmPrimeHandle {
    pub handle: u32,
    pub flags: u32,
    pub fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmGemClose {
    pub handle: u32,
    pub pad: u32,
}

// ---------------------------------------------------------------------------
// Linux DRM ioctl command numbers
// ---------------------------------------------------------------------------

pub const DRM_IOCTL_GEM_CLOSE: u32 = _iow::<DrmGemClose>(DRM_IOCTL_BASE, 0x09);
pub const DRM_IOCTL_GET_CAP: u32 = _iowr::<DrmGetCap>(DRM_IOCTL_BASE, 0x0c);
pub const DRM_IOCTL_SET_CLIENT_CAP: u32 = _iow::<DrmSetClientCap>(DRM_IOCTL_BASE, 0x0d);
pub const DRM_IOCTL_SET_MASTER: u32 = _io(DRM_IOCTL_BASE, 0x1e);
pub const DRM_IOCTL_DROP_MASTER: u32 = _io(DRM_IOCTL_BASE, 0x1f);
pub const DRM_IOCTL_PRIME_FD_TO_HANDLE: u32 = _iowr::<DrmPrimeHandle>(DRM_IOCTL_BASE, 0x2e);

pub const DRM_IOCTL_MODE_GETRESOURCES: u32 = _iowr::<DrmModeCardRes>(DRM_IOCTL_BASE, 0xa0);
pub const DRM_IOCTL_MODE_GETENCODER: u32 = _iowr::<DrmModeGetEncoder>(DRM_IOCTL_BASE, 0xa6);
pub const DRM_IOCTL_MODE_GETCONNECTOR: u32 = _iowr::<DrmModeGetConnector>(DRM_IOCTL_BASE, 0xa7);
pub const DRM_IOCTL_MODE_GETPROPERTY: u32 = _iowr::<DrmModeGetProperty>(DRM_IOCTL_BASE, 0xaa);
pub const DRM_IOCTL_MODE_GETPROPBLOB: u32 = _iowr::<DrmModeGetBlob>(DRM_IOCTL_BASE, 0xac);
pub const DRM_IOCTL_MODE_RMFB: u32 = _iowr::<u32>(DRM_IOCTL_BASE, 0xaf);
pub const DRM_IOCTL_MODE_CREATE_DUMB: u32 = _iowr::<DrmModeCreateDumb>(DRM_IOCTL_BASE, 0xb2);
pub const DRM_IOCTL_MODE_MAP_DUMB: u32 = _iowr::<DrmModeMapDumb>(DRM_IOCTL_BASE, 0xb3);
pub const DRM_IOCTL_MODE_DESTROY_DUMB: u32 = _iowr::<DrmModeDestroyDumb>(DRM_IOCTL_BASE, 0xb4);
pub const DRM_IOCTL_MODE_GETPLANERESOURCES: u32 =
    _iowr::<DrmModeGetPlaneRes>(DRM_IOCTL_BASE, 0xb5);
pub const DRM_IOCTL_MODE_GETPLANE: u32 = _iowr::<DrmModeGetPlane>(DRM_IOCTL_BASE, 0xb6);
pub const DRM_IOCTL_MODE_ADDFB2: u32 = _iowr::<DrmModeFbCmd2>(DRM_IOCTL_BASE, 0xb8);
pub const DRM_IOCTL_MODE_OBJ_GETPROPERTIES: u32 =
    _iowr::<DrmModeObjGetProperties>(DRM_IOCTL_BASE, 0xb9);
pub const DRM_IOCTL_MODE_ATOMIC: u32 = _iowr::<DrmModeAtomic>(DRM_IOCTL_BASE, 0xbc);
pub const DRM_IOCTL_MODE_CREATEPROPBLOB: u32 = _iowr::<DrmModeCreateBlob>(DRM_IOCTL_BASE, 0xbd);
pub const DRM_IOCTL_MODE_DESTROYPROPBLOB: u32 = _iowr::<DrmModeDestroyBlob>(DRM_IOCTL_BASE, 0xbe);

// ---------------------------------------------------------------------------
// Public display info & constants
// ---------------------------------------------------------------------------

const K_SWAPCHAIN_COUNT: usize = 3;
const K_MAX_PLANES: usize = 4;
const K_MAX_ATOMIC_PROPS: usize = 64;
const K_MAX_ATOMIC_OBJS: usize = 16;
const K_NONBLOCK_EBUSY_RETRIES: u32 = 4;
const K_NONBLOCK_EBUSY_SLEEP_US: u64 = 350;
const K_VSYNC_POLL_TIMEOUT_MS: c_int = 25;

/// Static geometry and refresh metadata of an initialized DRM display.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmInfo {
    pub width: u32,
    pub height: u32,
    pub stride_px: u32,
    pub refresh_hz: u32,
    pub num_lms: u32,
}

// ---------------------------------------------------------------------------
// Logging & low-level ioctl helpers
// ---------------------------------------------------------------------------

fn drm_log(msg: &str) {
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open("/tmp/pulih_drm.log")
    {
        let _ = f.write_all(msg.as_bytes());
    }
    if let Ok(mut f) = OpenOptions::new().write(true).open("/dev/kmsg") {
        let _ = f.write_all(msg.as_bytes());
    }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn errno_to_string(err: i32) -> String {
    unsafe {
        let ptr = strerror(err as c_int);
        if ptr.is_null() {
            format!("errno {err}")
        } else {
            let s = CStr::from_ptr(ptr).to_string_lossy();
            format!("{s} (errno={err})")
        }
    }
}

fn drm_ioctl_ptr(fd: c_int, req: u32, arg: *mut c_void) -> Result<(), i32> {
    loop {
        let ret = unsafe { ioctl(fd, req as IoctlReq, arg) };
        if ret == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err == EINTR || err == EAGAIN {
            continue;
        }
        return Err(err);
    }
}

fn drm_ioctl<T>(fd: c_int, req: u32, arg: &mut T) -> Result<(), i32> {
    drm_ioctl_ptr(fd, req, (arg as *mut T).cast::<c_void>())
}

fn drm_ioctl_noarg(fd: c_int, req: u32) -> Result<(), i32> {
    drm_ioctl_ptr(fd, req, ptr::null_mut())
}

fn cstr_from_bytes(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).unwrap_or("")
}

// ---------------------------------------------------------------------------
// Kernel DRM resource query helpers (pure-Rust replacements for libdrmMode)
// ---------------------------------------------------------------------------

struct CardResources {
    crtcs: Vec<u32>,
    connectors: Vec<u32>,
}

fn get_card_resources(fd: c_int) -> Result<CardResources, i32> {
    for _ in 0..4 {
        let mut res = DrmModeCardRes::default();
        drm_ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)?;

        let mut fbs = vec![0u32; res.count_fbs as usize];
        let mut crtcs = vec![0u32; res.count_crtcs as usize];
        let mut connectors = vec![0u32; res.count_connectors as usize];
        let mut encoders = vec![0u32; res.count_encoders as usize];

        let prev_fbs = res.count_fbs;
        let prev_crtcs = res.count_crtcs;
        let prev_conns = res.count_connectors;
        let prev_encs = res.count_encoders;

        if !fbs.is_empty() {
            res.fb_id_ptr = fbs.as_mut_ptr() as u64;
        }
        if !crtcs.is_empty() {
            res.crtc_id_ptr = crtcs.as_mut_ptr() as u64;
        }
        if !connectors.is_empty() {
            res.connector_id_ptr = connectors.as_mut_ptr() as u64;
        }
        if !encoders.is_empty() {
            res.encoder_id_ptr = encoders.as_mut_ptr() as u64;
        }

        drm_ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)?;

        if res.count_fbs <= prev_fbs
            && res.count_crtcs <= prev_crtcs
            && res.count_connectors <= prev_conns
            && res.count_encoders <= prev_encs
        {
            crtcs.truncate(res.count_crtcs as usize);
            connectors.truncate(res.count_connectors as usize);
            return Ok(CardResources { crtcs, connectors });
        }
    }
    Err(EAGAIN)
}

struct ConnectorInfo {
    connector_id: u32,
    connector_type: u32,
    connection: u32,
    encoder_id: u32,
    modes: Vec<DrmModeModeInfo>,
    encoders: Vec<u32>,
}

fn get_connector(fd: c_int, conn_id: u32) -> Result<ConnectorInfo, i32> {
    for _ in 0..4 {
        let mut conn = DrmModeGetConnector {
            connector_id: conn_id,
            ..Default::default()
        };
        drm_ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn)?;

        let mut modes = vec![DrmModeModeInfo::default(); conn.count_modes as usize];
        let mut props = vec![0u32; conn.count_props as usize];
        let mut prop_values = vec![0u64; conn.count_props as usize];
        let mut encoders = vec![0u32; conn.count_encoders as usize];

        let prev_modes = conn.count_modes;
        let prev_props = conn.count_props;
        let prev_encs = conn.count_encoders;

        if !modes.is_empty() {
            conn.modes_ptr = modes.as_mut_ptr() as u64;
        }
        if !props.is_empty() {
            conn.props_ptr = props.as_mut_ptr() as u64;
            conn.prop_values_ptr = prop_values.as_mut_ptr() as u64;
        }
        if !encoders.is_empty() {
            conn.encoders_ptr = encoders.as_mut_ptr() as u64;
        }

        drm_ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn)?;

        if conn.count_modes <= prev_modes
            && conn.count_props <= prev_props
            && conn.count_encoders <= prev_encs
        {
            modes.truncate(conn.count_modes as usize);
            encoders.truncate(conn.count_encoders as usize);
            return Ok(ConnectorInfo {
                connector_id: conn.connector_id,
                connector_type: conn.connector_type,
                connection: conn.connection,
                encoder_id: conn.encoder_id,
                modes,
                encoders,
            });
        }
    }
    Err(EAGAIN)
}

fn get_encoder(fd: c_int, encoder_id: u32) -> Result<DrmModeGetEncoder, i32> {
    let mut enc = DrmModeGetEncoder {
        encoder_id,
        ..Default::default()
    };
    drm_ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc)?;
    Ok(enc)
}

fn get_plane_resources(fd: c_int) -> Result<Vec<u32>, i32> {
    for _ in 0..4 {
        let mut pres = DrmModeGetPlaneRes::default();
        drm_ioctl(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &mut pres)?;
        if pres.count_planes == 0 {
            return Ok(Vec::new());
        }
        let prev = pres.count_planes;
        let mut planes = vec![0u32; prev as usize];
        pres.plane_id_ptr = planes.as_mut_ptr() as u64;
        drm_ioctl(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &mut pres)?;
        if pres.count_planes <= prev {
            planes.truncate(pres.count_planes as usize);
            return Ok(planes);
        }
    }
    Err(EAGAIN)
}

fn get_object_properties(
    fd: c_int,
    obj_id: u32,
    obj_type: u32,
) -> Result<(Vec<u32>, Vec<u64>), i32> {
    for _ in 0..4 {
        let mut req = DrmModeObjGetProperties {
            obj_id,
            obj_type,
            ..Default::default()
        };
        drm_ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &mut req)?;
        if req.count_props == 0 {
            return Ok((Vec::new(), Vec::new()));
        }
        let prev = req.count_props;
        let mut props = vec![0u32; prev as usize];
        let mut vals = vec![0u64; prev as usize];
        req.props_ptr = props.as_mut_ptr() as u64;
        req.prop_values_ptr = vals.as_mut_ptr() as u64;
        drm_ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &mut req)?;
        if req.count_props <= prev {
            let n = req.count_props as usize;
            props.truncate(n);
            vals.truncate(n);
            return Ok((props, vals));
        }
    }
    Err(EAGAIN)
}

fn get_property(fd: c_int, prop_id: u32) -> Result<DrmModeGetProperty, i32> {
    let mut prop = DrmModeGetProperty {
        prop_id,
        ..Default::default()
    };
    drm_ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, &mut prop)?;
    Ok(prop)
}

fn get_property_blob(fd: c_int, blob_id: u32) -> Result<Vec<u8>, i32> {
    let mut req = DrmModeGetBlob {
        blob_id,
        length: 0,
        data: 0,
    };
    drm_ioctl(fd, DRM_IOCTL_MODE_GETPROPBLOB, &mut req)?;
    if req.length == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; req.length as usize];
    req.data = buf.as_mut_ptr() as u64;
    drm_ioctl(fd, DRM_IOCTL_MODE_GETPROPBLOB, &mut req)?;
    buf.truncate(req.length as usize);
    Ok(buf)
}

fn create_mode_blob(fd: c_int, mode: &DrmModeModeInfo) -> Result<u32, i32> {
    let mut req = DrmModeCreateBlob {
        data: (mode as *const DrmModeModeInfo) as u64,
        length: size_of::<DrmModeModeInfo>() as u32,
        blob_id: 0,
    };
    drm_ioctl(fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &mut req)?;
    Ok(req.blob_id)
}

fn create_damage_blob(fd: c_int, rect: &DrmModeRect) -> Result<u32, i32> {
    let mut req = DrmModeCreateBlob {
        data: (rect as *const DrmModeRect) as u64,
        length: size_of::<DrmModeRect>() as u32,
        blob_id: 0,
    };
    drm_ioctl(fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &mut req)?;
    Ok(req.blob_id)
}

fn destroy_property_blob(fd: c_int, blob_id: u32) {
    if blob_id == 0 {
        return;
    }
    let mut req = DrmModeDestroyBlob { blob_id };
    let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROYPROPBLOB, &mut req);
}

fn parse_vblank_event_ns(buf: &[u8]) -> Option<u64> {
    let mut offset = 0usize;
    let mut latest_ns: Option<u64> = None;
    while offset + 8 <= buf.len() {
        let ev_type = u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        let ev_len = u32::from_ne_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]) as usize;
        if ev_len < 8 || offset + ev_len > buf.len() {
            break;
        }
        if (ev_type == DRM_EVENT_FLIP_COMPLETE || ev_type == DRM_EVENT_VBLANK)
            && ev_len >= size_of::<DrmEventVblank>()
        {
            let ev = unsafe {
                ptr::read_unaligned(buf.as_ptr().add(offset).cast::<DrmEventVblank>())
            };
            let ns = (ev.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add((ev.tv_usec as u64).saturating_mul(1_000));
            latest_ns = Some(ns);
        }
        offset += ev_len;
    }
    latest_ns
}

fn find_obj_prop(fd: c_int, obj_id: u32, obj_type: u32, name: &str) -> u32 {
    let Ok((props, _)) = get_object_properties(fd, obj_id, obj_type) else {
        return 0;
    };
    for pid in props {
        if let Ok(p) = get_property(fd, pid) {
            if cstr_from_bytes(&p.name) == name {
                return p.prop_id;
            }
        }
    }
    0
}

// ---------------------------------------------------------------------------
// QTI SDE topology, connector, CRTC, and mode selection helpers
// ---------------------------------------------------------------------------

fn parse_sde_topology(blob_text: &str) -> u32 {
    if blob_text.contains("topology=sde_dualpipe") {
        2
    } else if blob_text.contains("topology=sde_quadpipe") {
        4
    } else {
        1
    }
}

fn detect_sde_lms(fd: c_int, conn_id: u32) -> u32 {
    let Ok((props, vals)) = get_object_properties(fd, conn_id, DRM_MODE_OBJECT_CONNECTOR) else {
        return 1;
    };
    for (pid, val) in props.into_iter().zip(vals.into_iter()) {
        let Ok(p) = get_property(fd, pid) else {
            continue;
        };
        if cstr_from_bytes(&p.name) == "mode_properties" && (p.flags & DRM_MODE_PROP_BLOB) != 0 {
            if let Ok(blob) = get_property_blob(fd, val as u32) {
                if !blob.is_empty() {
                    let txt = String::from_utf8_lossy(&blob);
                    return parse_sde_topology(&txt);
                }
            }
            break;
        }
    }
    1
}

fn find_preferred_connector(fd: c_int, res: &CardResources) -> Option<ConnectorInfo> {
    const PRIORITY: [u32; 3] = [
        DRM_MODE_CONNECTOR_DSI,
        DRM_MODE_CONNECTOR_EDP,
        DRM_MODE_CONNECTOR_LVDS,
    ];
    for want in PRIORITY {
        for &cid in &res.connectors {
            if let Ok(c) = get_connector(fd, cid) {
                if c.connector_type == want
                    && c.connection == DRM_MODE_CONNECTED
                    && !c.modes.is_empty()
                {
                    return Some(c);
                }
            }
        }
    }
    for &cid in &res.connectors {
        if let Ok(c) = get_connector(fd, cid) {
            if c.connection == DRM_MODE_CONNECTED && !c.modes.is_empty() {
                return Some(c);
            }
        }
    }
    None
}

fn find_crtc(fd: c_int, res: &CardResources, conn: &ConnectorInfo) -> Option<(u32, u32)> {
    if conn.encoder_id != 0 {
        if let Ok(enc) = get_encoder(fd, conn.encoder_id) {
            if enc.crtc_id != 0 {
                for (j, &crtc) in res.crtcs.iter().enumerate() {
                    if crtc == enc.crtc_id {
                        return Some((crtc, j as u32));
                    }
                }
            }
        }
    }
    for &enc_id in &conn.encoders {
        if let Ok(enc) = get_encoder(fd, enc_id) {
            for (j, &crtc) in res.crtcs.iter().enumerate() {
                if (enc.possible_crtcs & (1u32 << j)) != 0 {
                    return Some((crtc, j as u32));
                }
            }
        }
    }
    res.crtcs.first().map(|&crtc| (crtc, 0))
}

fn pick_mode_index(modes: &[DrmModeModeInfo], target_hz: u32) -> usize {
    let mut best = 0usize;
    let mut best_diff = i64::MAX;
    for (i, m) in modes.iter().enumerate() {
        let diff = (m.vrefresh as i64 - target_hz as i64).abs();
        if diff < best_diff {
            best_diff = diff;
            best = i;
        }
    }
    best
}

// ---------------------------------------------------------------------------
// Atomic request builder (mirrors libdrm's drmModeAtomicCommit packing)
// ---------------------------------------------------------------------------

struct AtomicReq {
    /// `(obj_id, prop_id, insertion_order, value)`
    entries: [(u32, u32, usize, u64); K_MAX_ATOMIC_PROPS],
    len: usize,
}

impl Default for AtomicReq {
    fn default() -> Self {
        Self::new()
    }
}

struct StackPackedAtomic {
    objs: [u32; K_MAX_ATOMIC_OBJS],
    count_props: [u32; K_MAX_ATOMIC_OBJS],
    num_objs: usize,
    props: [u32; K_MAX_ATOMIC_PROPS],
    prop_values: [u64; K_MAX_ATOMIC_PROPS],
    num_props: usize,
}

struct PackedAtomic {
    objs: Vec<u32>,
    count_props: Vec<u32>,
    props: Vec<u32>,
    prop_values: Vec<u64>,
}

impl AtomicReq {
    fn new() -> Self {
        Self {
            entries: [(0, 0, 0, 0); K_MAX_ATOMIC_PROPS],
            len: 0,
        }
    }

    /// Appends a pre-resolved `(obj_id, prop_id, value)` entry with zero ioctls
    /// and zero heap allocations. Entries with `prop_id == 0` are ignored.
    fn add_prop_id(&mut self, obj_id: u32, prop_id: u32, value: u64) {
        if prop_id != 0 && self.len < K_MAX_ATOMIC_PROPS {
            let seq = self.len;
            self.entries[seq] = (obj_id, prop_id, seq, value);
            self.len += 1;
        }
    }

    fn add_raw(&mut self, obj_id: u32, prop_id: u32, val: u64) {
        self.add_prop_id(obj_id, prop_id, val);
    }

    fn add_prop(&mut self, fd: c_int, obj_id: u32, obj_type: u32, name: &str, val: u64) {
        let pid = find_obj_prop(fd, obj_id, obj_type, name);
        self.add_prop_id(obj_id, pid, val);
    }

    fn pack_stack(&self) -> StackPackedAtomic {
        let n = self.len;
        let mut sorted = self.entries;
        // Sort in-place on stack by (obj_id, prop_id, seq) so duplicates for the same
        // (obj_id, prop_id) are adjacent and the last-inserted value wins.
        sorted[..n].sort_unstable_by_key(|&(obj, prop, seq, _)| (obj, prop, seq));

        let mut objs = [0u32; K_MAX_ATOMIC_OBJS];
        let mut count_props = [0u32; K_MAX_ATOMIC_OBJS];
        let mut num_objs = 0usize;
        let mut props = [0u32; K_MAX_ATOMIC_PROPS];
        let mut prop_values = [0u64; K_MAX_ATOMIC_PROPS];
        let mut num_props = 0usize;

        for &(obj, prop, _, val) in &sorted[..n] {
            if num_props > 0
                && num_objs > 0
                && objs[num_objs - 1] == obj
                && props[num_props - 1] == prop
            {
                prop_values[num_props - 1] = val;
                continue;
            }
            if num_objs == 0 || objs[num_objs - 1] != obj {
                if num_objs >= K_MAX_ATOMIC_OBJS {
                    break;
                }
                objs[num_objs] = obj;
                count_props[num_objs] = 0;
                num_objs += 1;
            }
            count_props[num_objs - 1] += 1;
            props[num_props] = prop;
            prop_values[num_props] = val;
            num_props += 1;
        }

        StackPackedAtomic {
            objs,
            count_props,
            num_objs,
            props,
            prop_values,
            num_props,
        }
    }

    fn pack(&self) -> PackedAtomic {
        let s = self.pack_stack();
        PackedAtomic {
            objs: s.objs[..s.num_objs].to_vec(),
            count_props: s.count_props[..s.num_objs].to_vec(),
            props: s.props[..s.num_props].to_vec(),
            prop_values: s.prop_values[..s.num_props].to_vec(),
        }
    }

    fn commit(&self, fd: c_int, flags: u32) -> Result<(), i32> {
        let mut packed = self.pack_stack();
        let mut req = DrmModeAtomic {
            flags,
            count_objs: packed.num_objs as u32,
            objs_ptr: packed.objs.as_mut_ptr() as u64,
            count_props_ptr: packed.count_props.as_mut_ptr() as u64,
            props_ptr: packed.props.as_mut_ptr() as u64,
            prop_values_ptr: packed.prop_values.as_mut_ptr() as u64,
            reserved: 0,
            user_data: 0,
        };
        drm_ioctl(fd, DRM_IOCTL_MODE_ATOMIC, &mut req)
    }
}

/// Executes an atomic commit with short `EBUSY` backoff retries (`4 × 350µs`, ~1.4ms total)
/// on `DRM_MODE_ATOMIC_NONBLOCK` before falling back to a blocking commit, preserving
/// `DRM_MODE_PAGE_FLIP_EVENT` if requested.
fn commit_with_nonblock_retry<F>(flags: u32, mut commit_fn: F) -> Result<(), i32>
where
    F: FnMut(u32) -> Result<(), i32>,
{
    let mut res = commit_fn(flags);
    if let Err(err) = res {
        if (flags & DRM_MODE_ATOMIC_NONBLOCK) != 0 {
            let event_flag = flags & DRM_MODE_PAGE_FLIP_EVENT;
            let retry_flags = DRM_MODE_ATOMIC_NONBLOCK | event_flag;
            // On EBUSY (previous VSYNC flip still pending), retry with short 350us
            // sleeps up to 4 times (~1.4ms total) before falling back to a blocking
            // commit — NEVER force ALLOW_MODESET during normal 120Hz frame flips!
            if err == EBUSY {
                for _ in 0..K_NONBLOCK_EBUSY_RETRIES {
                    thread::sleep(Duration::from_micros(K_NONBLOCK_EBUSY_SLEEP_US));
                    res = commit_fn(retry_flags);
                    match res {
                        Ok(()) => break,
                        Err(EBUSY) => continue,
                        Err(_) => break,
                    }
                }
            }
            if res.is_err() {
                res = commit_fn(event_flag);
            }
        }
    }
    res
}

// ---------------------------------------------------------------------------
// Dumb buffer swapchain entry
// ---------------------------------------------------------------------------

struct DumbBuf {
    handle: u32,
    fb_id: u32,
    pitch: u32,
    size: u64,
    map: *mut u32,
}

impl Default for DumbBuf {
    fn default() -> Self {
        Self {
            handle: 0,
            fb_id: 0,
            pitch: 0,
            size: 0,
            map: ptr::null_mut(),
        }
    }
}

impl DumbBuf {
    fn create(fd: c_int, width: u32, height: u32) -> Result<Self, i32> {
        let mut creq = DrmModeCreateDumb {
            height,
            width,
            bpp: 32,
            ..Default::default()
        };
        drm_ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &mut creq)?;

        let mut fb_cmd = DrmModeFbCmd2 {
            width,
            height,
            pixel_format: DRM_FORMAT_XBGR8888,
            flags: 0,
            handles: [creq.handle, 0, 0, 0],
            pitches: [creq.pitch, 0, 0, 0],
            offsets: [0; 4],
            modifier: [0; 4],
            fb_id: 0,
        };
        if let Err(e) = drm_ioctl(fd, DRM_IOCTL_MODE_ADDFB2, &mut fb_cmd) {
            let mut dreq = DrmModeDestroyDumb {
                handle: creq.handle,
            };
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dreq);
            return Err(e);
        }

        let mut mreq = DrmModeMapDumb {
            handle: creq.handle,
            pad: 0,
            offset: 0,
        };
        if let Err(e) = drm_ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &mut mreq) {
            let mut fb_id = fb_cmd.fb_id;
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_RMFB, &mut fb_id);
            let mut dreq = DrmModeDestroyDumb {
                handle: creq.handle,
            };
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dreq);
            return Err(e);
        }

        let map_ptr = unsafe {
            mmap(
                ptr::null_mut(),
                creq.size as usize,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd,
                mreq.offset as i64,
            )
        };
        if map_ptr == MAP_FAILED || map_ptr.is_null() {
            let err = last_errno();
            let mut fb_id = fb_cmd.fb_id;
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_RMFB, &mut fb_id);
            let mut dreq = DrmModeDestroyDumb {
                handle: creq.handle,
            };
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dreq);
            return Err(err);
        }

        unsafe {
            ptr::write_bytes(map_ptr.cast::<u8>(), 0, creq.size as usize);
        }

        Ok(Self {
            handle: creq.handle,
            fb_id: fb_cmd.fb_id,
            pitch: creq.pitch,
            size: creq.size,
            map: map_ptr.cast::<u32>(),
        })
    }

    fn destroy(&mut self, fd: c_int) {
        if !self.map.is_null() {
            unsafe {
                let _ = munmap(self.map.cast::<c_void>(), self.size as usize);
            }
            self.map = ptr::null_mut();
        }
        if self.fb_id != 0 {
            let mut fb_id = self.fb_id;
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_RMFB, &mut fb_id);
            self.fb_id = 0;
        }
        if self.handle != 0 {
            let mut dreq = DrmModeDestroyDumb {
                handle: self.handle,
            };
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dreq);
            self.handle = 0;
        }
    }
}

// ---------------------------------------------------------------------------
// Cached DRM plane & CRTC property IDs (resolved once at init)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
struct PlaneInfo {
    plane_id: u32,
    fb_id_prop: u32,
    crtc_id_prop: u32,
    src_x_prop: u32,
    src_y_prop: u32,
    src_w_prop: u32,
    src_h_prop: u32,
    crtc_x_prop: u32,
    crtc_y_prop: u32,
    crtc_w_prop: u32,
    crtc_h_prop: u32,
    zpos_prop: u32,
    fb_damage_clips_prop: u32,
}

impl PlaneInfo {
    fn resolve(fd: c_int, plane_id: u32) -> Self {
        let mut info = Self {
            plane_id,
            ..Default::default()
        };
        let Ok((props, _)) = get_object_properties(fd, plane_id, DRM_MODE_OBJECT_PLANE) else {
            return info;
        };
        for pid in props {
            let Ok(p) = get_property(fd, pid) else {
                continue;
            };
            match cstr_from_bytes(&p.name) {
                "FB_ID" => info.fb_id_prop = p.prop_id,
                "CRTC_ID" => info.crtc_id_prop = p.prop_id,
                "SRC_X" => info.src_x_prop = p.prop_id,
                "SRC_Y" => info.src_y_prop = p.prop_id,
                "SRC_W" => info.src_w_prop = p.prop_id,
                "SRC_H" => info.src_h_prop = p.prop_id,
                "CRTC_X" => info.crtc_x_prop = p.prop_id,
                "CRTC_Y" => info.crtc_y_prop = p.prop_id,
                "CRTC_W" => info.crtc_w_prop = p.prop_id,
                "CRTC_H" => info.crtc_h_prop = p.prop_id,
                "zpos" => info.zpos_prop = p.prop_id,
                "FB_DAMAGE_CLIPS" => info.fb_damage_clips_prop = p.prop_id,
                _ => {}
            }
        }
        info
    }
}

fn resolve_crtc_props(fd: c_int, crtc_id: u32) -> (u32, u32) {
    let mut active_prop = 0u32;
    let mut mode_id_prop = 0u32;
    let Ok((props, _)) = get_object_properties(fd, crtc_id, DRM_MODE_OBJECT_CRTC) else {
        return (0, 0);
    };
    for pid in props {
        let Ok(p) = get_property(fd, pid) else {
            continue;
        };
        match cstr_from_bytes(&p.name) {
            "ACTIVE" => active_prop = p.prop_id,
            "MODE_ID" => mode_id_prop = p.prop_id,
            _ => {}
        }
    }
    (active_prop, mode_id_prop)
}

// ---------------------------------------------------------------------------
// DrmDevice public safe wrapper
// ---------------------------------------------------------------------------

/// Safe, triple-buffered atomic KMS/DRM device targeting QTI SDE and generic Linux KMS.
pub struct DrmDevice {
    fd: c_int,
    conn_id: u32,
    conn_crtc_id_prop: u32,
    crtc_id: u32,
    crtc_index: u32,
    crtc_active_prop: u32,
    crtc_mode_id_prop: u32,
    mode_blob_id: u32,
    modes: Vec<DrmModeModeInfo>,
    mode: DrmModeModeInfo,
    planes: [PlaneInfo; K_MAX_PLANES],
    num_lms: u32,
    bufs: [DumbBuf; K_SWAPCHAIN_COUNT],
    back_idx: usize,
    modeset_done: AtomicBool,
    blanked: bool,
    flip_pending: bool,
    primary_src_y_16_16: u32,
}

// SAFETY: `DrmDevice` uniquely owns its DRM fd and mapped dumb buffer regions;
// `&mut self` is required for buffer access and flips.
unsafe impl Send for DrmDevice {}

impl DrmDevice {
    /// Initializes the DRM device, polling `/dev/dri/card0` and `/dev/dri/card1`
    /// for up to 4 seconds (40 attempts × 100ms) for early-boot DSI probe completion.
    pub fn init(target_hz: u32) -> Result<Self, String> {
        let mut last_err = String::from("no DRM connector found");
        for _attempt in 0..40 {
            match Self::try_init_once(target_hz) {
                Ok(dev) => return Ok(dev),
                Err(e) => last_err = e,
            }
            thread::sleep(Duration::from_millis(100));
        }
        drm_log("pulih_drm: gave up after 4s waiting for DRM connector\n");
        Err(format!(
            "DRM init timed out after 4s: {last_err}"
        ))
    }

    fn try_init_once(target_hz: u32) -> Result<Self, String> {
        const NODES: [&str; 2] = ["/dev/dri/card0", "/dev/dri/card1"];
        let mut last_err = String::from("no /dev/dri/card* node available");

        for node in NODES {
            let c_node = CString::new(node).map_err(|e| e.to_string())?;
            let fd = unsafe { open(c_node.as_ptr(), O_RDWR | O_CLOEXEC) };
            if fd < 0 {
                last_err = format!("open({node}): {}", errno_to_string(last_errno()));
                continue;
            }

            let mut dumb_cap = DrmGetCap {
                capability: DRM_CAP_DUMB_BUFFER,
                value: 0,
            };
            if drm_ioctl(fd, DRM_IOCTL_GET_CAP, &mut dumb_cap).is_err() || dumb_cap.value == 0 {
                last_err = format!("{node}: DRM_CAP_DUMB_BUFFER unsupported");
                unsafe {
                    close(fd);
                }
                continue;
            }

            let res = match get_card_resources(fd) {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("{node}: GETRESOURCES failed: {}", errno_to_string(e));
                    unsafe {
                        close(fd);
                    }
                    continue;
                }
            };

            let conn = match find_preferred_connector(fd, &res) {
                Some(c) if !res.crtcs.is_empty() => c,
                _ => {
                    last_err = format!("{node}: no connected display with modes");
                    unsafe {
                        close(fd);
                    }
                    continue;
                }
            };

            let Some((crtc_id, crtc_index)) = find_crtc(fd, &res, &conn) else {
                last_err = format!("{node}: no CRTC available");
                unsafe {
                    close(fd);
                }
                continue;
            };

            // Exact QTI SDE client capability order (matches graphics_drm_qti.cpp:816-870)
            let mut cap_planes = DrmSetClientCap {
                capability: DRM_CLIENT_CAP_UNIVERSAL_PLANES,
                value: 1,
            };
            let _ = drm_ioctl(fd, DRM_IOCTL_SET_CLIENT_CAP, &mut cap_planes);

            let mut cap_atomic = DrmSetClientCap {
                capability: DRM_CLIENT_CAP_ATOMIC,
                value: 1,
            };
            let _ = drm_ioctl(fd, DRM_IOCTL_SET_CLIENT_CAP, &mut cap_atomic);

            let want_hz = if target_hz != 0 { target_hz } else { 120 };
            let mode_idx = pick_mode_index(&conn.modes, want_hz);
            let mode = conn.modes[mode_idx];

            let mut num_lms = detect_sde_lms(fd, conn.connector_id);
            if num_lms < 1 || (num_lms as usize) > K_MAX_PLANES {
                num_lms = 1;
            }

            let planes = match get_plane_resources(fd) {
                Ok(p) if p.len() >= num_lms as usize => p,
                Ok(p) => {
                    drm_log(&format!(
                        "pulih_drm: no planes on {node} (count={}, need={num_lms})\n",
                        p.len()
                    ));
                    last_err = format!("{node}: insufficient planes ({} < {num_lms})", p.len());
                    unsafe {
                        close(fd);
                    }
                    continue;
                }
                Err(e) => {
                    drm_log(&format!(
                        "pulih_drm: no planes on {node} (count=0, need={num_lms})\n"
                    ));
                    last_err = format!("{node}: GETPLANERESOURCES failed: {}", errno_to_string(e));
                    unsafe {
                        close(fd);
                    }
                    continue;
                }
            };

            let conn_crtc_id_prop =
                find_obj_prop(fd, conn.connector_id, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID");
            let (crtc_active_prop, crtc_mode_id_prop) = resolve_crtc_props(fd, crtc_id);

            let mut plane_infos = [PlaneInfo::default(); K_MAX_PLANES];
            for i in 0..(num_lms as usize) {
                plane_infos[i] = PlaneInfo::resolve(fd, planes[i]);
            }

            let mut bufs: [DumbBuf; K_SWAPCHAIN_COUNT] = [
                DumbBuf::default(),
                DumbBuf::default(),
                DumbBuf::default(),
            ];
            let mut alloc_ok = true;
            for (i, slot) in bufs.iter_mut().enumerate() {
                match DumbBuf::create(fd, mode.hdisplay as u32, mode.vdisplay as u32) {
                    Ok(b) => *slot = b,
                    Err(e) => {
                        drm_log(&format!(
                            "pulih_drm: create_dumb_buf {i} failed ({}x{}): {}\n",
                            mode.hdisplay,
                            mode.vdisplay,
                            errno_to_string(e)
                        ));
                        last_err = format!(
                            "{node}: create_dumb_buf {i} failed: {}",
                            errno_to_string(e)
                        );
                        alloc_ok = false;
                        break;
                    }
                }
            }
            if !alloc_ok {
                for b in &mut bufs {
                    b.destroy(fd);
                }
                unsafe {
                    close(fd);
                }
                continue;
            }

            let mode_blob_id = create_mode_blob(fd, &mode).unwrap_or(0);
            let refresh_hz = if mode.vrefresh != 0 {
                mode.vrefresh
            } else {
                60
            };

            drm_log(&format!(
                "pulih_drm: READY {node} conn={}(type={}) crtc={crtc_id} {}x{}@{refresh_hz}Hz lms={num_lms} plane0={}\n",
                conn.connector_id,
                conn.connector_type,
                mode.hdisplay,
                mode.vdisplay,
                plane_infos[0].plane_id
            ));

            return Ok(Self {
                fd,
                conn_id: conn.connector_id,
                conn_crtc_id_prop,
                crtc_id,
                crtc_index,
                crtc_active_prop,
                crtc_mode_id_prop,
                mode_blob_id,
                modes: conn.modes,
                mode,
                planes: plane_infos,
                num_lms,
                bufs,
                back_idx: 0,
                modeset_done: AtomicBool::new(false),
                blanked: false,
                flip_pending: false,
                primary_src_y_16_16: 0,
            });
        }

        Err(last_err)
    }

    /// Returns static display geometry, stride in pixels, refresh rate, and LM count.
    pub fn info(&self) -> DrmInfo {
        DrmInfo {
            width: self.mode.hdisplay as u32,
            height: self.mode.vdisplay as u32,
            stride_px: self.bufs[0].pitch / 4,
            refresh_hz: if self.mode.vrefresh != 0 {
                self.mode.vrefresh
            } else {
                60
            },
            num_lms: self.num_lms,
        }
    }

    /// Returns the number of active hardware KMS planes driving this display.
    pub fn plane_count(&self) -> usize {
        self.num_lms as usize
    }

    /// Sets the primary plane `SRC_Y` offset in 16.16 fixed-point coordinates
    /// (default `0`) for zero-CPU-cost hardware sub-pixel vertical panning.
    pub fn set_primary_src_y_16_16(&mut self, src_y_fp16: u32) {
        self.primary_src_y_16_16 = src_y_fp16;
    }

    /// Returns a mutable slice over the current backbuffer (`XBGR8888`, `u32` per pixel).
    pub fn backbuffer_mut(&mut self) -> &mut [u32] {
        let buf = &self.bufs[self.back_idx];
        let len_u32 = (buf.size as usize) / size_of::<u32>();
        unsafe { slice::from_raw_parts_mut(buf.map, len_u32) }
    }

    /// Polls `self.fd` for a pending DRM VBlank / page-flip completion event and
    /// returns the hardware timestamp in nanoseconds (`tv_sec * 1e9 + tv_usec * 1e3`).
    fn drain_vblank_event(&mut self, timeout_ms: c_int) -> Result<Option<u64>, String> {
        let mut pfd = PollFd {
            fd: self.fd,
            events: POLLIN,
            revents: 0,
        };
        let poll_ret = loop {
            let r = unsafe { poll(&mut pfd as *mut PollFd, 1 as NfdsT, timeout_ms) };
            if r < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                self.flip_pending = false;
                return Err(format!("poll(drm) failed: {}", errno_to_string(err)));
            }
            break r;
        };

        if poll_ret == 0 || (pfd.revents & POLLIN) == 0 {
            return Ok(None);
        }

        let mut buf = [0u8; 1024];
        let n = loop {
            let r = unsafe { read(self.fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
            if r < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                if err == EAGAIN {
                    return Ok(None);
                }
                self.flip_pending = false;
                return Err(format!("read(drm event) failed: {}", errno_to_string(err)));
            }
            break r as usize;
        };

        self.flip_pending = false;
        Ok(parse_vblank_event_ns(&buf[..n]))
    }

    fn commit_atomic_fb(
        &mut self,
        fb_id: u32,
        damage: Option<(u32, u32, u32, u32)>,
        want_vsync_event: bool,
        advance_swapchain: bool,
    ) -> Result<u64, String> {
        if self.blanked {
            return Ok(0);
        }

        if self.flip_pending {
            let _ = self.drain_vblank_event(K_VSYNC_POLL_TIMEOUT_MS);
            self.flip_pending = false;
        }

        let modeset_done = self.modeset_done.load(Ordering::Relaxed);
        let mut req = AtomicReq::new();

        let event_flag = if want_vsync_event {
            DRM_MODE_PAGE_FLIP_EVENT
        } else {
            0
        };

        let flags = if !modeset_done {
            req.add_prop_id(self.conn_id, self.conn_crtc_id_prop, self.crtc_id as u64);
            req.add_prop_id(
                self.crtc_id,
                self.crtc_mode_id_prop,
                self.mode_blob_id as u64,
            );
            req.add_prop_id(self.crtc_id, self.crtc_active_prop, 1);
            DRM_MODE_ATOMIC_ALLOW_MODESET | event_flag
        } else {
            req.add_prop_id(self.conn_id, self.conn_crtc_id_prop, self.crtc_id as u64);
            DRM_MODE_ATOMIC_NONBLOCK | event_flag
        };

        let damage_blob_id = match damage {
            Some((dx, dy, dw, dh))
                if dw > 0
                    && dh > 0
                    && (0..self.num_lms)
                        .any(|i| self.planes[i as usize].fb_damage_clips_prop != 0) =>
            {
                let rect = DrmModeRect {
                    x1: dx as i32,
                    y1: dy as i32,
                    x2: dx.saturating_add(dw) as i32,
                    y2: dy.saturating_add(dh) as i32,
                };
                create_damage_blob(self.fd, &rect).unwrap_or(0)
            }
            _ => 0,
        };

        let w = self.mode.hdisplay as u32;
        let h = self.mode.vdisplay as u32;
        let slice_w = w / self.num_lms;
        let src_y = self.primary_src_y_16_16 as u64;

        for i in 0..self.num_lms {
            let plane = &self.planes[i as usize];
            let pid = plane.plane_id;
            let x = slice_w * i;
            req.add_prop_id(pid, plane.fb_id_prop, fb_id as u64);
            req.add_prop_id(pid, plane.src_y_prop, src_y);
            if damage_blob_id != 0 && plane.fb_damage_clips_prop != 0 {
                req.add_prop_id(pid, plane.fb_damage_clips_prop, damage_blob_id as u64);
            }
            if !modeset_done {
                req.add_prop_id(pid, plane.crtc_id_prop, self.crtc_id as u64);
                req.add_prop_id(pid, plane.src_x_prop, (x as u64) << 16);
                req.add_prop_id(pid, plane.src_w_prop, (slice_w as u64) << 16);
                req.add_prop_id(pid, plane.src_h_prop, (h as u64) << 16);
                req.add_prop_id(pid, plane.crtc_x_prop, x as u64);
                req.add_prop_id(pid, plane.crtc_y_prop, 0);
                req.add_prop_id(pid, plane.crtc_w_prop, slice_w as u64);
                req.add_prop_id(pid, plane.crtc_h_prop, h as u64);
                req.add_prop_id(pid, plane.zpos_prop, 0);
            }
        }

        let mut event_armed = want_vsync_event;
        let mut res = commit_with_nonblock_retry(flags, |f| req.commit(self.fd, f));
        if !modeset_done && want_vsync_event && res == Err(EINVAL) {
            event_armed = false;
            res = req.commit(self.fd, DRM_MODE_ATOMIC_ALLOW_MODESET);
        }

        if damage_blob_id != 0 {
            destroy_property_blob(self.fd, damage_blob_id);
        }

        match res {
            Ok(()) => {
                if !modeset_done {
                    drm_log(&format!(
                        "pulih_drm: first atomic modeset commit SUCCEEDED (fb={fb_id})\n"
                    ));
                }
                self.modeset_done.store(true, Ordering::Relaxed);
                if advance_swapchain {
                    self.back_idx = (self.back_idx + 1) % K_SWAPCHAIN_COUNT;
                }
                if event_armed {
                    self.flip_pending = true;
                    match self.drain_vblank_event(K_VSYNC_POLL_TIMEOUT_MS)? {
                        Some(vblank_ns) => Ok(vblank_ns),
                        None => Ok(0),
                    }
                } else {
                    Ok(0)
                }
            }
            Err(err) => {
                let msg = format!(
                    "pulih_drm: atomic commit FAILED: {}",
                    errno_to_string(err)
                );
                drm_log(&format!("{msg}\n"));
                Err(msg)
            }
        }
    }

    /// Presents the current backbuffer via an atomic KMS commit.
    ///
    /// Uses `DRM_MODE_ATOMIC_ALLOW_MODESET` only when a full modeset is required
    /// (initial frame, refresh rate change, unblank, or `set_master`), and uses
    /// `DRM_MODE_ATOMIC_NONBLOCK` on steady-state frames with cached property IDs
    /// (zero property-lookup ioctls), `4 × 350µs` (~1.4ms) `EBUSY` retry, and
    /// synchronous fallback.
    pub fn flip(&mut self) -> Result<(), String> {
        let fb_id = self.bufs[self.back_idx].fb_id;
        self.commit_atomic_fb(fb_id, None, false, true).map(|_| ())
    }

    /// Presents the current backbuffer via a hardware VSync-paced atomic commit
    /// (`DRM_MODE_ATOMIC_NONBLOCK | DRM_MODE_PAGE_FLIP_EVENT`) with optional
    /// `FB_DAMAGE_CLIPS`, returning the exact hardware `vblank_ns` timestamp
    /// (`tv_sec * 1_000_000_000 + tv_usec * 1_000`).
    pub fn flip_vsync(&mut self, damage: Option<(u32, u32, u32, u32)>) -> Result<u64, String> {
        let fb_id = self.bufs[self.back_idx].fb_id;
        self.commit_atomic_fb(fb_id, damage, true, true)
    }

    /// Imports an external DMA-BUF file descriptor via `DRM_IOCTL_PRIME_FD_TO_HANDLE`
    /// and registers a KMS framebuffer via `DRM_IOCTL_MODE_ADDFB2` for zero-copy
    /// hardware scanout, returning `(gem_handle, fb_id)`.
    pub fn import_dmabuf_fb(
        &self,
        dmabuf_fd: i32,
        width: u32,
        height: u32,
        pitch: u32,
        fourcc: u32,
    ) -> Result<(u32, u32), String> {
        let mut prime = DrmPrimeHandle {
            handle: 0,
            flags: 0,
            fd: dmabuf_fd,
        };
        drm_ioctl(self.fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut prime).map_err(|e| {
            format!(
                "DRM_IOCTL_PRIME_FD_TO_HANDLE(fd={dmabuf_fd}) failed: {}",
                errno_to_string(e)
            )
        })?;

        let gem_handle = prime.handle;
        let mut fb_cmd = DrmModeFbCmd2 {
            fb_id: 0,
            width,
            height,
            pixel_format: fourcc,
            flags: 0,
            handles: [gem_handle, 0, 0, 0],
            pitches: [pitch, 0, 0, 0],
            offsets: [0; 4],
            modifier: [0; 4],
        };
        if let Err(e) = drm_ioctl(self.fd, DRM_IOCTL_MODE_ADDFB2, &mut fb_cmd) {
            let mut close_req = DrmGemClose {
                handle: gem_handle,
                pad: 0,
            };
            let _ = drm_ioctl(self.fd, DRM_IOCTL_GEM_CLOSE, &mut close_req);
            return Err(format!(
                "DRM_IOCTL_MODE_ADDFB2(dmabuf handle={gem_handle}) failed: {}",
                errno_to_string(e)
            ));
        }

        Ok((gem_handle, fb_cmd.fb_id))
    }

    /// Scans out an externally registered framebuffer ID (e.g., from
    /// [`Self::import_dmabuf_fb`]) via a hardware VSync-paced atomic commit,
    /// returning the hardware `vblank_ns` timestamp.
    pub fn flip_fb_vsync(&mut self, fb_id: u32) -> Result<u64, String> {
        self.commit_atomic_fb(fb_id, None, true, false)
    }

    /// Switches to the connector mode closest to `target_hz` (preserving resolution)
    /// and arms an `ALLOW_MODESET` commit on the next `flip()`.
    pub fn set_refresh(&mut self, target_hz: u32) -> Result<u32, String> {
        if self.modes.is_empty() {
            return Err("connector has no modes".to_string());
        }
        let idx = pick_mode_index(&self.modes, target_hz);
        let next = self.modes[idx];
        if next.hdisplay != self.mode.hdisplay || next.vdisplay != self.mode.vdisplay {
            return Err(format!(
                "mode {}x{}@{}Hz does not match active resolution {}x{}",
                next.hdisplay, next.vdisplay, next.vrefresh, self.mode.hdisplay, self.mode.vdisplay
            ));
        }
        destroy_property_blob(self.fd, self.mode_blob_id);
        self.mode_blob_id = 0;

        self.mode = next;
        self.mode_blob_id = create_mode_blob(self.fd, &self.mode)
            .map_err(|e| format!("CREATEPROPBLOB failed: {}", errno_to_string(e)))?;
        self.modeset_done.store(false, Ordering::Relaxed);

        Ok(if self.mode.vrefresh != 0 {
            self.mode.vrefresh
        } else {
            60
        })
    }

    /// Blanks (`blank = true`) via full QTI SDE `TeardownPipeline`, or unblanks
    /// (`blank = false`) by arming full `SetupPipeline` on the next `flip()`.
    pub fn set_blank(&mut self, blank: bool) -> Result<(), String> {
        if self.blanked == blank {
            return Ok(());
        }

        if !blank {
            self.blanked = false;
            self.modeset_done.store(false, Ordering::Relaxed);
            drm_log("pulih_drm: unblank requested -> full SetupPipeline armed on next flip\n");
            return Ok(());
        }

        if self.flip_pending {
            let _ = self.drain_vblank_event(K_VSYNC_POLL_TIMEOUT_MS);
            self.flip_pending = false;
        }

        // Full QTI SDE TeardownPipeline (matches graphics_drm_qti.cpp:342-370)
        let mut req = AtomicReq::new();
        req.add_prop_id(self.conn_id, self.conn_crtc_id_prop, 0);
        req.add_prop_id(self.crtc_id, self.crtc_mode_id_prop, 0);
        req.add_prop_id(self.crtc_id, self.crtc_active_prop, 0);
        for i in 0..self.num_lms {
            let plane = &self.planes[i as usize];
            req.add_prop_id(plane.plane_id, plane.crtc_id_prop, 0);
            req.add_prop_id(plane.plane_id, plane.fb_id_prop, 0);
        }

        let res = req.commit(self.fd, DRM_MODE_ATOMIC_ALLOW_MODESET);
        self.blanked = true;
        self.modeset_done.store(false, Ordering::Relaxed);

        match res {
            Ok(()) => {
                drm_log("pulih_drm: blank TeardownPipeline ret=0\n");
                Ok(())
            }
            Err(err) => {
                drm_log(&format!("pulih_drm: blank TeardownPipeline err={err}\n"));
                Err(format!(
                    "blank TeardownPipeline failed: {}",
                    errno_to_string(err)
                ))
            }
        }
    }

    /// Releases DRM master ownership (e.g., for `fastbootd` handoff).
    pub fn drop_master(&self) -> Result<(), String> {
        drm_ioctl_noarg(self.fd, DRM_IOCTL_DROP_MASTER)
            .map_err(|e| format!("DRM_IOCTL_DROP_MASTER failed: {}", errno_to_string(e)))
    }

    /// Re-acquires DRM master ownership and arms a full atomic modeset on the next `flip()`.
    pub fn set_master(&self) -> Result<(), String> {
        self.modeset_done.store(false, Ordering::Relaxed);
        drm_ioctl_noarg(self.fd, DRM_IOCTL_SET_MASTER)
            .map_err(|e| format!("DRM_IOCTL_SET_MASTER failed: {}", errno_to_string(e)))
    }
}

impl Drop for DrmDevice {
    fn drop(&mut self) {
        if self.fd >= 0 {
            for b in &mut self.bufs {
                b.destroy(self.fd);
            }
            if self.mode_blob_id != 0 {
                destroy_property_blob(self.fd, self.mode_blob_id);
                self.mode_blob_id = 0;
            }
            let _ = drm_ioctl_noarg(self.fd, DRM_IOCTL_DROP_MASTER);
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests: Linux DRM UAPI ioctl numbers, struct layouts, and helpers
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn test_drm_ioctl_numbers_match_linux_uapi() {
        assert_eq!(DRM_IOCTL_GET_CAP, 0xc010_640c);
        assert_eq!(DRM_IOCTL_SET_CLIENT_CAP, 0x4010_640d);
        assert_eq!(DRM_IOCTL_SET_MASTER, 0x0000_641e);
        assert_eq!(DRM_IOCTL_DROP_MASTER, 0x0000_641f);
        assert_eq!(DRM_IOCTL_MODE_GETRESOURCES, 0xc040_64a0);
        assert_eq!(DRM_IOCTL_MODE_GETENCODER, 0xc014_64a6);
        assert_eq!(DRM_IOCTL_MODE_GETCONNECTOR, 0xc050_64a7);
        assert_eq!(DRM_IOCTL_MODE_GETPROPERTY, 0xc040_64aa);
        assert_eq!(DRM_IOCTL_MODE_GETPROPBLOB, 0xc010_64ac);
        assert_eq!(DRM_IOCTL_MODE_RMFB, 0xc004_64af);
        assert_eq!(DRM_IOCTL_MODE_CREATE_DUMB, 0xc020_64b2);
        assert_eq!(DRM_IOCTL_MODE_MAP_DUMB, 0xc010_64b3);
        assert_eq!(DRM_IOCTL_MODE_DESTROY_DUMB, 0xc004_64b4);
        assert_eq!(DRM_IOCTL_MODE_GETPLANERESOURCES, 0xc010_64b5);
        assert_eq!(DRM_IOCTL_MODE_GETPLANE, 0xc020_64b6);
        assert_eq!(DRM_IOCTL_MODE_ADDFB2, 0xc068_64b8);
        assert_eq!(DRM_IOCTL_MODE_OBJ_GETPROPERTIES, 0xc020_64b9);
        assert_eq!(DRM_IOCTL_MODE_ATOMIC, 0xc038_64bc);
        assert_eq!(DRM_IOCTL_MODE_CREATEPROPBLOB, 0xc010_64bd);
        assert_eq!(DRM_IOCTL_MODE_DESTROYPROPBLOB, 0xc004_64be);
    }

    #[test]
    fn test_drm_uapi_struct_sizes_and_alignments() {
        assert_eq!((size_of::<DrmGetCap>(), align_of::<DrmGetCap>()), (16, 8));
        assert_eq!(
            (
                size_of::<DrmSetClientCap>(),
                align_of::<DrmSetClientCap>()
            ),
            (16, 8)
        );
        assert_eq!(
            (size_of::<DrmModeCardRes>(), align_of::<DrmModeCardRes>()),
            (64, 8)
        );
        assert_eq!(
            (
                size_of::<DrmModeModeInfo>(),
                align_of::<DrmModeModeInfo>()
            ),
            (68, 4)
        );
        assert_eq!(
            (
                size_of::<DrmModeGetConnector>(),
                align_of::<DrmModeGetConnector>()
            ),
            (80, 8)
        );
        assert_eq!(
            (
                size_of::<DrmModeGetEncoder>(),
                align_of::<DrmModeGetEncoder>()
            ),
            (20, 4)
        );
        assert_eq!(
            (
                size_of::<DrmModeGetPlaneRes>(),
                align_of::<DrmModeGetPlaneRes>()
            ),
            (16, 8)
        );
        assert_eq!(
            (size_of::<DrmModeGetPlane>(), align_of::<DrmModeGetPlane>()),
            (32, 8)
        );
        assert_eq!(
            (
                size_of::<DrmModeGetProperty>(),
                align_of::<DrmModeGetProperty>()
            ),
            (64, 8)
        );
        assert_eq!(
            (size_of::<DrmModeGetBlob>(), align_of::<DrmModeGetBlob>()),
            (16, 8)
        );
        assert_eq!(
            (
                size_of::<DrmModeObjGetProperties>(),
                align_of::<DrmModeObjGetProperties>()
            ),
            (32, 8)
        );
        assert_eq!(
            (
                size_of::<DrmModeCreateBlob>(),
                align_of::<DrmModeCreateBlob>()
            ),
            (16, 8)
        );
        assert_eq!(
            (
                size_of::<DrmModeDestroyBlob>(),
                align_of::<DrmModeDestroyBlob>()
            ),
            (4, 4)
        );
        assert_eq!(
            (
                size_of::<DrmModeCreateDumb>(),
                align_of::<DrmModeCreateDumb>()
            ),
            (32, 8)
        );
        assert_eq!(
            (size_of::<DrmModeMapDumb>(), align_of::<DrmModeMapDumb>()),
            (16, 8)
        );
        assert_eq!(
            (
                size_of::<DrmModeDestroyDumb>(),
                align_of::<DrmModeDestroyDumb>()
            ),
            (4, 4)
        );
        assert_eq!(
            (size_of::<DrmModeFbCmd2>(), align_of::<DrmModeFbCmd2>()),
            (104, 8)
        );
        assert_eq!(
            (size_of::<DrmModeAtomic>(), align_of::<DrmModeAtomic>()),
            (56, 8)
        );
    }

    #[test]
    fn test_drm_constants_and_fourcc() {
        assert_eq!(DRM_FORMAT_XBGR8888, 0x3432_4258);
        assert_eq!(DRM_CAP_DUMB_BUFFER, 1);
        assert_eq!(DRM_CLIENT_CAP_UNIVERSAL_PLANES, 2);
        assert_eq!(DRM_CLIENT_CAP_ATOMIC, 3);
        assert_eq!(DRM_MODE_OBJECT_CRTC, 0xcccc_cccc);
        assert_eq!(DRM_MODE_OBJECT_CONNECTOR, 0xc0c0_c0c0);
        assert_eq!(DRM_MODE_OBJECT_PLANE, 0xeeee_eeee);
        assert_eq!(DRM_MODE_PROP_BLOB, 0x10);
        assert_eq!(DRM_MODE_CONNECTOR_LVDS, 7);
        assert_eq!(DRM_MODE_CONNECTOR_EDP, 14);
        assert_eq!(DRM_MODE_CONNECTOR_DSI, 16);
        assert_eq!(DRM_MODE_ATOMIC_NONBLOCK, 0x0200);
        assert_eq!(DRM_MODE_ATOMIC_ALLOW_MODESET, 0x0400);
    }

    #[test]
    fn test_sde_topology_detection() {
        assert_eq!(parse_sde_topology("mode=0\ntopology=sde_dualpipe\n"), 2);
        assert_eq!(parse_sde_topology("topology=sde_quadpipe"), 4);
        assert_eq!(parse_sde_topology("topology=sde_singlepipe"), 1);
        assert_eq!(parse_sde_topology(""), 1);
    }

    #[test]
    fn test_pick_mode_index_selects_closest_hz() {
        let mut m60 = DrmModeModeInfo::default();
        m60.vrefresh = 60;
        let mut m90 = DrmModeModeInfo::default();
        m90.vrefresh = 90;
        let mut m120 = DrmModeModeInfo::default();
        m120.vrefresh = 120;
        let modes = [m60, m90, m120];

        assert_eq!(pick_mode_index(&modes, 120), 2);
        assert_eq!(pick_mode_index(&modes, 90), 1);
        assert_eq!(pick_mode_index(&modes, 60), 0);
        assert_eq!(pick_mode_index(&modes, 100), 1);
    }

    #[test]
    fn test_atomic_req_packing_sorts_and_deduplicates() {
        let mut req = AtomicReq::new();
        req.add_raw(30, 5, 100);
        req.add_raw(10, 2, 1);
        req.add_raw(30, 5, 200); // overwrites earlier (30, 5)
        req.add_raw(30, 1, 50);
        req.add_raw(10, 9, 2);

        let packed = req.pack();
        assert_eq!(packed.objs, vec![10, 30]);
        assert_eq!(packed.count_props, vec![2, 2]);
        assert_eq!(packed.props, vec![2, 9, 1, 5]);
        assert_eq!(packed.prop_values, vec![1, 2, 50, 200]);
    }

    #[test]
    fn test_atomic_req_add_prop_id_ignores_zero_prop_and_packs_cached_ids() {
        let mut req = AtomicReq::new();
        req.add_prop_id(42, 0, 999); // ignored
        req.add_prop_id(42, 17, 7);
        req.add_prop_id(100, 3, 55);
        req.add_prop_id(100, 3, 88);

        let packed = req.pack();
        assert_eq!(packed.objs, vec![42, 100]);
        assert_eq!(packed.count_props, vec![1, 1]);
        assert_eq!(packed.props, vec![17, 3]);
        assert_eq!(packed.prop_values, vec![7, 88]);
    }

    #[test]
    fn test_nonblock_ebusy_retry_succeeds_before_blocking_fallback() {
        let mut calls = Vec::new();
        let res = commit_with_nonblock_retry(DRM_MODE_ATOMIC_NONBLOCK, |flags| {
            calls.push(flags);
            if calls.len() <= 2 {
                Err(EBUSY)
            } else {
                Ok(())
            }
        });
        assert_eq!(res, Ok(()));
        assert_eq!(
            calls,
            vec![
                DRM_MODE_ATOMIC_NONBLOCK,
                DRM_MODE_ATOMIC_NONBLOCK,
                DRM_MODE_ATOMIC_NONBLOCK,
            ]
        );
    }

    #[test]
    fn test_nonblock_ebusy_exhausts_four_retries_then_falls_back_to_blocking() {
        let mut calls = Vec::new();
        let res = commit_with_nonblock_retry(DRM_MODE_ATOMIC_NONBLOCK, |flags| {
            calls.push(flags);
            if (flags & DRM_MODE_ATOMIC_NONBLOCK) != 0 {
                Err(EBUSY)
            } else {
                Ok(())
            }
        });
        assert_eq!(res, Ok(()));
        assert_eq!(
            calls,
            vec![
                DRM_MODE_ATOMIC_NONBLOCK,
                DRM_MODE_ATOMIC_NONBLOCK,
                DRM_MODE_ATOMIC_NONBLOCK,
                DRM_MODE_ATOMIC_NONBLOCK,
                DRM_MODE_ATOMIC_NONBLOCK,
                0,
            ]
        );
    }

    #[test]
    fn test_modeset_commit_does_not_retry_nonblock() {
        let mut calls = Vec::new();
        let res = commit_with_nonblock_retry(DRM_MODE_ATOMIC_ALLOW_MODESET, |flags| {
            calls.push(flags);
            Err(EBUSY)
        });
        assert_eq!(res, Err(EBUSY));
        assert_eq!(calls, vec![DRM_MODE_ATOMIC_ALLOW_MODESET]);
    }

    #[test]
    fn test_vsync_damage_and_prime_uapi_layouts_and_ioctls() {
        assert_eq!(DRM_MODE_PAGE_FLIP_EVENT, 0x01);
        assert_eq!(DRM_EVENT_VBLANK, 0x01);
        assert_eq!(DRM_EVENT_FLIP_COMPLETE, 0x02);

        assert_eq!(DRM_IOCTL_GEM_CLOSE, 0x4008_6409);
        assert_eq!(DRM_IOCTL_PRIME_FD_TO_HANDLE, 0xc00c_642e);

        assert_eq!(
            (size_of::<DrmEventVblank>(), align_of::<DrmEventVblank>()),
            (32, 8)
        );
        assert_eq!(
            (size_of::<DrmModeRect>(), align_of::<DrmModeRect>()),
            (16, 4)
        );
        assert_eq!(
            (size_of::<DrmPrimeHandle>(), align_of::<DrmPrimeHandle>()),
            (12, 4)
        );
        assert_eq!(
            (size_of::<DrmGemClose>(), align_of::<DrmGemClose>()),
            (8, 4)
        );
    }

    #[test]
    fn test_parse_vblank_event_ns_extracts_hardware_timestamp() {
        let ev = DrmEventVblank {
            type_: DRM_EVENT_FLIP_COMPLETE,
            length: size_of::<DrmEventVblank>() as u32,
            user_data: 0x1234,
            tv_sec: 42,
            tv_usec: 123_456,
            sequence: 7,
            crtc_id: 99,
        };
        let bytes = unsafe {
            slice::from_raw_parts(
                (&ev as *const DrmEventVblank).cast::<u8>(),
                size_of::<DrmEventVblank>(),
            )
        };
        assert_eq!(parse_vblank_event_ns(bytes), Some(42_123_456_000));
        assert_eq!(parse_vblank_event_ns(&bytes[..8]), None);
        assert_eq!(parse_vblank_event_ns(&[]), None);
    }

    #[test]
    fn test_nonblock_vsync_retry_preserves_page_flip_event_flag() {
        let mut calls = Vec::new();
        let flags = DRM_MODE_ATOMIC_NONBLOCK | DRM_MODE_PAGE_FLIP_EVENT;
        let res = commit_with_nonblock_retry(flags, |f| {
            calls.push(f);
            if (f & DRM_MODE_ATOMIC_NONBLOCK) != 0 {
                Err(EBUSY)
            } else {
                Ok(())
            }
        });
        assert_eq!(res, Ok(()));
        assert_eq!(
            calls,
            vec![
                flags,
                flags,
                flags,
                flags,
                flags,
                DRM_MODE_PAGE_FLIP_EVENT,
            ]
        );
    }
}
