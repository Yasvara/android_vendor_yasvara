//! Zero-dependency Rust `/dev/kgsl-3d0` UAPI backend for SM8735 (Adreno 825).
//!
//! All ioctl numbers and LP64 `#[repr(C)]` struct layouts are verified against
//! `src/kernel/xiaomi/sm8735-modules/qcom/opensource/graphics-kernel/include/uapi/linux/msm_kgsl.h`.

#![allow(dead_code, non_camel_case_types)]

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
use std::io;
use std::mem;
use std::ptr;
use std::slice;

const KGSL_DEVICE_PATH: &[u8] = b"/dev/kgsl-3d0\0";

const O_RDWR: c_int = 2;
const O_CLOEXEC: c_int = 0o2000000;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 1;
const MAP_FAILED: *mut c_void = (!0usize) as *mut c_void;

// Linux ioctl encoding (LP64)
const IOC_WRITE: c_ulong = 1;
const IOC_READ: c_ulong = 2;
const KGSL_IOC_TYPE: c_ulong = 0x09;

const fn ioc(dir: c_ulong, ty: c_ulong, nr: c_ulong, size: usize) -> c_ulong {
    (dir << 30) | ((size as c_ulong) << 16) | (ty << 8) | nr
}
const fn iow<T>(nr: c_ulong) -> c_ulong {
    ioc(IOC_WRITE, KGSL_IOC_TYPE, nr, mem::size_of::<T>())
}
const fn iowr<T>(nr: c_ulong) -> c_ulong {
    ioc(IOC_READ | IOC_WRITE, KGSL_IOC_TYPE, nr, mem::size_of::<T>())
}

// KGSL property IDs (verified live on SM8735 / POCO F7)
pub const KGSL_PROP_DEVICE_INFO: u32 = 0x01;
pub const KGSL_PROP_GPU_RESET_STAT: u32 = 0x09;
pub const KGSL_PROP_HIGHEST_BANK_BIT: u32 = 0x17;
pub const KGSL_PROP_MIN_ACCESS_LENGTH: u32 = 0x1A;
pub const KGSL_PROP_UBWC_MODE: u32 = 0x1B;
pub const KGSL_PROP_SPEED_BIN: u32 = 0x25;
pub const KGSL_PROP_GPU_MODEL: u32 = 0x29;
pub const KGSL_PROP_IS_LPAC_ENABLED: u32 = 0x2B;
pub const KGSL_PROP_GPU_VA64_SIZE: u32 = 0x2C;
pub const KGSL_PROP_IS_RAYTRACING_ENABLED: u32 = 0x2D;
pub const KGSL_PROP_UCHE_TRAP_BASE: u32 = 0x2F;
pub const KGSL_PROP_IS_AQE_ENABLED: u32 = 0x30;

// Context creation flags (verified bit-for-bit from SM8735 msm_kgsl.h)
pub const KGSL_CONTEXT_SAVE_GMEM: u32 = 0x0000_0001;
pub const KGSL_CONTEXT_NO_GMEM_ALLOC: u32 = 0x0000_0002;
pub const KGSL_CONTEXT_SUBMIT_IB_LIST: u32 = 0x0000_0004;
pub const KGSL_CONTEXT_CTX_SWITCH: u32 = 0x0000_0008;
pub const KGSL_CONTEXT_PREAMBLE: u32 = 0x0000_0010;
pub const KGSL_CONTEXT_TRASH_STATE: u32 = 0x0000_0020;
pub const KGSL_CONTEXT_PER_CONTEXT_TS: u32 = 0x0000_0040;
pub const KGSL_CONTEXT_USER_GENERATED_TS: u32 = 0x0000_0080;
pub const KGSL_CONTEXT_END_OF_FRAME: u32 = 0x0000_0100;
pub const KGSL_CONTEXT_NO_FAULT_TOLERANCE: u32 = 0x0000_0200;
pub const KGSL_CONTEXT_TYPE_VK: u32 = 5 << 20;
pub const KGSL_CONTEXT_LPAC: u32 = 0x2000_0000;

// Memory allocation flags
pub const KGSL_MEMFLAGS_USE_CPU_MAP: u64 = 0x1000_0000;
pub const KGSL_MEMFLAGS_IOCOHERENT: u64 = 0x8000_0000;
pub const KGSL_CACHEMODE_WRITEBACK: u64 = 3 << 26;
pub const KGSL_MEMTYPE_COMMAND: u64 = 16 << 8;
pub const KGSL_MEMTYPE_SHADER: u64 = 17 << 8;

// Command list flags
pub const KGSL_CMDLIST_IB: u32 = 0x0000_0001;
pub const KGSL_CMDLIST_CTXTSWITCH_PREAMBLE: u32 = 0x0000_0002;
pub const KGSL_CMDLIST_IB_PREAMBLE: u32 = 0x0000_0004;

// DMA-BUF import & SyncFile / Timeline fence constants (SM8735 msm_kgsl.h)
pub const KGSL_USER_MEM_TYPE_DMABUF: u32 = 3;
pub const KGSL_TIMESTAMP_EVENT_FENCE: c_int = 2;
pub const KGSL_CMD_SYNCPOINT_TYPE_TIMESTAMP: u32 = 0;
pub const KGSL_CMD_SYNCPOINT_TYPE_FENCE: u32 = 1;
pub const KGSL_CMD_SYNCPOINT_TYPE_TIMELINE: u32 = 2;
pub const KGSL_TIMELINE_WAIT_ALL: u32 = 0;
pub const KGSL_TIMELINE_WAIT_ANY: u32 = 1;

// Reset status
pub const KGSL_CTX_STAT_NO_ERROR: u32 = 0;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslDevinfo {
    pub device_id: u32,
    pub chip_id: u32,
    pub mmu_enabled: u32,
    pub gmem_gpubaseaddr: usize,
    pub gpu_id: u32,
    pub gmem_sizebytes: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct KgslDeviceGetProperty {
    ty: u32,
    value: *mut c_void,
    sizebytes: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KgslDrawctxtCreate {
    flags: u32,
    drawctxt_id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KgslDrawctxtDestroy {
    drawctxt_id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KgslGpuobjAlloc {
    size: u64,
    flags: u64,
    va_len: u64,
    mmapsize: u64,
    id: u32,
    metadata_len: u32,
    metadata: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KgslGpuobjFree {
    flags: u64,
    priv_ptr: u64,
    id: u32,
    ty: u32,
    len: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KgslGpuobjInfo {
    gpuaddr: u64,
    flags: u64,
    size: u64,
    va_len: u64,
    va_addr: u64,
    id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslCommandObject {
    pub offset: u64,
    pub gpuaddr: u64,
    pub size: u64,
    pub flags: u32,
    pub id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpuCommand {
    pub flags: u64,
    pub cmdlist: u64,
    pub cmdsize: u32,
    pub numcmds: u32,
    pub objlist: u64,
    pub objsize: u32,
    pub numobjs: u32,
    pub synclist: u64,
    pub syncsize: u32,
    pub numsyncs: u32,
    pub context_id: u32,
    pub timestamp: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KgslDeviceWaitTimestampCtxtId {
    context_id: u32,
    timestamp: u32,
    timeout: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KgslGpuobjImportDmaBuf {
    fd: c_int,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KgslGpuobjImport {
    priv_ptr: u64,
    priv_len: u64,
    flags: u64,
    ty: u32,
    id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct KgslTimestampEvent {
    ty: c_int,
    timestamp: u32,
    context_id: u32,
    priv_ptr: *mut c_void,
    len: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KgslCmdSyncpointFence {
    fd: c_int,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KgslCommandSyncpoint {
    priv_ptr: u64,
    size: u64,
    ty: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpuAuxCommand {
    pub flags: u64,
    pub cmdlist: u64,
    pub cmdsize: u32,
    pub numcmds: u32,
    pub synclist: u64,
    pub syncsize: u32,
    pub numsyncs: u32,
    pub context_id: u32,
    pub timestamp: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslTimelineCreate {
    pub seqno: u64,
    pub id: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslTimelineVal {
    pub seqno: u64,
    pub timeline: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslTimelineWait {
    pub tv_sec: i64,
    pub tv_nsec: i64,
    pub timelines: u64,
    pub count: u32,
    pub timelines_size: u32,
    pub flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslTimelineQuery {
    pub timelines: u64,
    pub count: u32,
    pub timelines_size: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslTimelineSignal {
    pub timelines: u64,
    pub count: u32,
    pub timelines_size: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslTimelineFenceGet {
    pub seqno: u64,
    pub timeline: u32,
    pub handle: c_int,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslTimelineDestroy {
    pub id: u32,
}

const IOCTL_KGSL_DEVICE_GETPROPERTY: c_ulong = iowr::<KgslDeviceGetProperty>(0x02);
const IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID: c_ulong = iow::<KgslDeviceWaitTimestampCtxtId>(0x07);
const IOCTL_KGSL_DRAWCTXT_CREATE: c_ulong = iowr::<KgslDrawctxtCreate>(0x13);
const IOCTL_KGSL_DRAWCTXT_DESTROY: c_ulong = iow::<KgslDrawctxtDestroy>(0x14);
const IOCTL_KGSL_TIMESTAMP_EVENT: c_ulong = iowr::<KgslTimestampEvent>(0x33);
const IOCTL_KGSL_GPUOBJ_ALLOC: c_ulong = iowr::<KgslGpuobjAlloc>(0x45);
const IOCTL_KGSL_GPUOBJ_FREE: c_ulong = iow::<KgslGpuobjFree>(0x46);
const IOCTL_KGSL_GPUOBJ_INFO: c_ulong = iowr::<KgslGpuobjInfo>(0x47);
const IOCTL_KGSL_GPUOBJ_IMPORT: c_ulong = iowr::<KgslGpuobjImport>(0x48);
const IOCTL_KGSL_GPU_COMMAND: c_ulong = iowr::<KgslGpuCommand>(0x4a);
pub const IOCTL_KGSL_GPU_AUX_COMMAND: c_ulong = iowr::<KgslGpuAuxCommand>(0x57);
pub const IOCTL_KGSL_TIMELINE_CREATE: c_ulong = iowr::<KgslTimelineCreate>(0x58);
pub const IOCTL_KGSL_TIMELINE_WAIT: c_ulong = iow::<KgslTimelineWait>(0x59);
pub const IOCTL_KGSL_TIMELINE_QUERY: c_ulong = iowr::<KgslTimelineQuery>(0x5a);
pub const IOCTL_KGSL_TIMELINE_SIGNAL: c_ulong = iow::<KgslTimelineSignal>(0x5b);
pub const IOCTL_KGSL_TIMELINE_FENCE_GET: c_ulong = iowr::<KgslTimelineFenceGet>(0x5c);
pub const IOCTL_KGSL_TIMELINE_DESTROY: c_ulong = iow::<KgslTimelineDestroy>(0x5d);

/// Lock-free wait on a KGSL context timestamp using a raw `/dev/kgsl-3d0` fd.
/// Allows `vkWaitForFences` to block without holding the queue submission mutex.
pub fn wait_timestamp_raw(
    fd: c_int,
    context_id: u32,
    timestamp: u32,
    timeout_ms: u32,
) -> io::Result<()> {
    let req = KgslDeviceWaitTimestampCtxtId {
        context_id,
        timestamp,
        timeout: timeout_ms,
    };
    let rc = unsafe { ioctl(fd, IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID, &req) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

extern "C" {
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: c_long,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
}

#[derive(Debug, Clone)]
pub struct ProbeInfo {
    pub devinfo: KgslDevinfo,
    pub gpu_model: String,
    pub ubwc_mode: u32,
    pub highest_bank_bit: u32,
    pub min_access_length: u32,
    pub gpu_va64_size: u64,
    pub uche_trap_base: u64,
    pub is_raytracing_enabled: bool,
    pub is_lpac_enabled: bool,
    pub is_aqe_enabled: bool,
    pub speed_bin: u32,
}

pub struct KgslDevice {
    fd: c_int,
}

impl KgslDevice {
    pub fn open() -> io::Result<Self> {
        let fd = unsafe { open(KGSL_DEVICE_PATH.as_ptr().cast::<c_char>(), O_RDWR | O_CLOEXEC) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self { fd })
        }
    }

    pub fn raw_fd(&self) -> c_int {
        self.fd
    }

    fn get_prop<T: Default>(&self, ty: u32) -> io::Result<T> {
        let mut val = T::default();
        let mut req = KgslDeviceGetProperty {
            ty,
            value: (&mut val as *mut T).cast::<c_void>(),
            sizebytes: mem::size_of::<T>(),
        };
        let rc = unsafe { ioctl(self.fd, IOCTL_KGSL_DEVICE_GETPROPERTY, &mut req) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(val)
        }
    }

    fn get_prop_str(&self, ty: u32) -> io::Result<String> {
        let mut buf = [0u8; 64];
        let mut req = KgslDeviceGetProperty {
            ty,
            value: buf.as_mut_ptr().cast::<c_void>(),
            sizebytes: buf.len(),
        };
        let rc = unsafe { ioctl(self.fd, IOCTL_KGSL_DEVICE_GETPROPERTY, &mut req) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        Ok(String::from_utf8_lossy(&buf[..end]).into_owned())
    }

    pub fn probe(&self) -> io::Result<ProbeInfo> {
        let devinfo: KgslDevinfo = self.get_prop(KGSL_PROP_DEVICE_INFO)?;
        let gpu_model = self.get_prop_str(KGSL_PROP_GPU_MODEL).unwrap_or_default();
        let ubwc_mode: u32 = self.get_prop(KGSL_PROP_UBWC_MODE).unwrap_or(0);
        let highest_bank_bit: u32 = self.get_prop(KGSL_PROP_HIGHEST_BANK_BIT).unwrap_or(0);
        let min_access_length: u32 = self.get_prop(KGSL_PROP_MIN_ACCESS_LENGTH).unwrap_or(0);
        let gpu_va64_size: u64 = self.get_prop(KGSL_PROP_GPU_VA64_SIZE).unwrap_or(0);
        let uche_trap_base: u64 = self.get_prop(KGSL_PROP_UCHE_TRAP_BASE).unwrap_or(0);
        let rt: u32 = self.get_prop(KGSL_PROP_IS_RAYTRACING_ENABLED).unwrap_or(0);
        let lpac: u32 = self.get_prop(KGSL_PROP_IS_LPAC_ENABLED).unwrap_or(0);
        let aqe: u32 = self.get_prop(KGSL_PROP_IS_AQE_ENABLED).unwrap_or(0);
        let speed_bin: u32 = self.get_prop(KGSL_PROP_SPEED_BIN).unwrap_or(0);
        Ok(ProbeInfo {
            devinfo,
            gpu_model,
            ubwc_mode,
            highest_bank_bit,
            min_access_length,
            gpu_va64_size,
            uche_trap_base,
            is_raytracing_enabled: rt != 0,
            is_lpac_enabled: lpac != 0,
            is_aqe_enabled: aqe != 0,
            speed_bin,
        })
    }

    pub fn create_context(&self, flags: u32) -> io::Result<KgslContext<'_>> {
        let mut req = KgslDrawctxtCreate {
            flags,
            drawctxt_id: 0,
        };
        let rc = unsafe { ioctl(self.fd, IOCTL_KGSL_DRAWCTXT_CREATE, &mut req) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(KgslContext {
                dev: self,
                id: req.drawctxt_id,
                next_ts: 1,
            })
        }
    }

    pub fn alloc_bo(&self, size: usize, extra_flags: u64) -> io::Result<KgslBo<'_>> {
        let aligned = (size + 4095) & !4095;
        let mut alloc = KgslGpuobjAlloc {
            size: aligned as u64,
            flags: KGSL_MEMFLAGS_IOCOHERENT | KGSL_CACHEMODE_WRITEBACK | extra_flags,
            va_len: 0,
            mmapsize: 0,
            id: 0,
            metadata_len: 0,
            metadata: 0,
        };
        let rc = unsafe { ioctl(self.fd, IOCTL_KGSL_GPUOBJ_ALLOC, &mut alloc) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut info = KgslGpuobjInfo {
            id: alloc.id,
            ..Default::default()
        };
        let rc_info = unsafe { ioctl(self.fd, IOCTL_KGSL_GPUOBJ_INFO, &mut info) };
        if rc_info < 0 {
            let err = io::Error::last_os_error();
            self.free_obj_id(alloc.id);
            return Err(err);
        }

        let map_len = (alloc.mmapsize as usize).max(aligned);
        let offset = ((alloc.id as u64) << 12) as c_long;
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                map_len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                self.fd,
                offset,
            )
        };
        if ptr == MAP_FAILED {
            let err = io::Error::last_os_error();
            self.free_obj_id(alloc.id);
            return Err(err);
        }

        // Zero-initialize cleanly
        unsafe { ptr::write_bytes(ptr.cast::<u8>(), 0, aligned) };

        Ok(KgslBo {
            dev: self,
            id: alloc.id,
            gpuaddr: info.gpuaddr,
            size: aligned,
            mmap_size: map_len,
            ptr: ptr.cast::<u8>(),
        })
    }

    /// Import an external DMA-BUF fd (e.g. from Android `native_handle_t` / Gralloc)
    /// into the KGSL GPU address space via `IOCTL_KGSL_GPUOBJ_IMPORT`.
    pub fn import_dmabuf(&self, dmabuf_fd: c_int) -> io::Result<KgslImportedBo<'_>> {
        if dmabuf_fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dmabuf_fd must be >= 0",
            ));
        }
        let mut dma = KgslGpuobjImportDmaBuf { fd: dmabuf_fd };
        let mut req = KgslGpuobjImport {
            priv_ptr: (&mut dma as *mut KgslGpuobjImportDmaBuf) as u64,
            priv_len: mem::size_of::<KgslGpuobjImportDmaBuf>() as u64,
            flags: 0,
            ty: KGSL_USER_MEM_TYPE_DMABUF,
            id: 0,
        };
        let rc = unsafe { ioctl(self.fd, IOCTL_KGSL_GPUOBJ_IMPORT, &mut req) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut info = KgslGpuobjInfo {
            id: req.id,
            ..Default::default()
        };
        let rc_info = unsafe { ioctl(self.fd, IOCTL_KGSL_GPUOBJ_INFO, &mut info) };
        if rc_info < 0 {
            let err = io::Error::last_os_error();
            self.free_obj_id(req.id);
            return Err(err);
        }
        Ok(KgslImportedBo {
            dev: self,
            id: req.id,
            gpuaddr: info.gpuaddr,
            size: info.size as usize,
        })
    }

    /// Allocate a persistent PM4 command ring (`size` bytes, default 4 MiB) for zero-alloc
    /// low-latency command buffer submissions.
    pub fn alloc_pm4_ring(&self, size: usize) -> io::Result<Pm4Ring<'_>> {
        let aligned = ((size.max(65536)) + 4095) & !4095;
        let bo = self.alloc_bo(aligned, KGSL_MEMTYPE_COMMAND)?;
        Ok(Pm4Ring {
            bo,
            cursor: 64, // reserve first 64 bytes for CP_MEM_WRITE fence slot
            last_submit_ts: 0,
            wrap_wait_ts: None,
        })
    }

    /// Free a KGSL GPU object handle by raw ID (e.g. transferred out via `into_raw_id`).
    pub fn free_obj_id(&self, id: u32) {
        if id == 0 {
            return;
        }
        let req = KgslGpuobjFree {
            id,
            ..Default::default()
        };
        unsafe {
            let _ = ioctl(self.fd, IOCTL_KGSL_GPUOBJ_FREE, &req);
        }
    }
}

impl Drop for KgslDevice {
    fn drop(&mut self) {
        unsafe {
            let _ = close(self.fd);
        }
    }
}

pub struct KgslContext<'a> {
    dev: &'a KgslDevice,
    id: u32,
    next_ts: u32,
}

impl<'a> KgslContext<'a> {
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Submit one or more indirect buffers (`(gpuaddr, size_bytes)`) and return the timestamp.
    pub fn submit_ibs(&mut self, ibs: &[(u64, u64)]) -> io::Result<u32> {
        self.submit_ibs_with_syncs(ibs, &[])
    }

    /// Submit indirect buffers with optional Linux `sync_file` wait fence fds.
    ///
    /// Returns `InvalidInput` if `ibs` is empty (never issues 0-IB `IOCTL_KGSL_GPU_COMMAND`).
    /// Kernel takes a fence reference via `sync_file_get_fence(fd)`; callers must close
    /// valid `wait_fds` after this call returns.
    pub fn submit_ibs_with_syncs(&mut self, ibs: &[(u64, u64)], wait_fds: &[c_int]) -> io::Result<u32> {
        if ibs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "submit_ibs_with_syncs requires at least one IB",
            ));
        }
        let mut cmds: Vec<KgslCommandObject> = ibs
            .iter()
            .map(|&(gpuaddr, size)| KgslCommandObject {
                offset: 0,
                gpuaddr,
                size,
                flags: KGSL_CMDLIST_IB,
                id: 0,
            })
            .collect();

        let mut fence_privs: Vec<KgslCmdSyncpointFence> = wait_fds
            .iter()
            .filter(|&&fd| fd >= 0)
            .map(|&fd| KgslCmdSyncpointFence { fd })
            .collect();
        let mut syncs: Vec<KgslCommandSyncpoint> = fence_privs
            .iter_mut()
            .map(|p| KgslCommandSyncpoint {
                priv_ptr: (p as *mut KgslCmdSyncpointFence) as u64,
                size: mem::size_of::<KgslCmdSyncpointFence>() as u64,
                ty: KGSL_CMD_SYNCPOINT_TYPE_FENCE,
            })
            .collect();

        let ts = self.next_ts;
        let mut req = KgslGpuCommand {
            flags: 0,
            cmdlist: cmds.as_mut_ptr() as u64,
            cmdsize: mem::size_of::<KgslCommandObject>() as u32,
            numcmds: cmds.len() as u32,
            objlist: 0,
            objsize: 0,
            numobjs: 0,
            synclist: if syncs.is_empty() { 0 } else { syncs.as_mut_ptr() as u64 },
            syncsize: if syncs.is_empty() { 0 } else { mem::size_of::<KgslCommandSyncpoint>() as u32 },
            numsyncs: syncs.len() as u32,
            context_id: self.id,
            timestamp: ts,
        };
        let rc = unsafe { ioctl(self.dev.fd, IOCTL_KGSL_GPU_COMMAND, &mut req) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            self.next_ts = req.timestamp.wrapping_add(1).max(1);
            Ok(req.timestamp)
        }
    }

    /// Export a KGSL timestamp as a Linux `sync_file` fd via `IOCTL_KGSL_TIMESTAMP_EVENT`.
    pub fn export_sync_fd(&self, timestamp: u32) -> io::Result<c_int> {
        let mut out_fd: c_int = -1;
        let mut ev = KgslTimestampEvent {
            ty: KGSL_TIMESTAMP_EVENT_FENCE,
            timestamp,
            context_id: self.id,
            priv_ptr: (&mut out_fd as *mut c_int).cast::<c_void>(),
            len: mem::size_of::<c_int>(),
        };
        let rc = unsafe { ioctl(self.dev.fd, IOCTL_KGSL_TIMESTAMP_EVENT, &mut ev) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(out_fd)
        }
    }

    pub fn wait_timestamp(&self, timestamp: u32, timeout_ms: u32) -> io::Result<()> {
        let req = KgslDeviceWaitTimestampCtxtId {
            context_id: self.id,
            timestamp,
            timeout: timeout_ms,
        };
        let rc = unsafe { ioctl(self.dev.fd, IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID, &req) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn reset_stat(&self) -> io::Result<u32> {
        let mut status: c_uint = self.id;
        let mut req = KgslDeviceGetProperty {
            ty: KGSL_PROP_GPU_RESET_STAT,
            value: (&mut status as *mut c_uint).cast::<c_void>(),
            sizebytes: mem::size_of::<c_uint>(),
        };
        let rc = unsafe { ioctl(self.dev.fd, IOCTL_KGSL_DEVICE_GETPROPERTY, &mut req) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(status)
        }
    }
}

impl Drop for KgslContext<'_> {
    fn drop(&mut self) {
        let req = KgslDrawctxtDestroy {
            drawctxt_id: self.id,
        };
        unsafe {
            let _ = ioctl(self.dev.fd, IOCTL_KGSL_DRAWCTXT_DESTROY, &req);
        }
    }
}

pub struct KgslBo<'a> {
    dev: &'a KgslDevice,
    id: u32,
    gpuaddr: u64,
    size: usize,
    mmap_size: usize,
    ptr: *mut u8,
}

impl<'a> KgslBo<'a> {
    pub fn id(&self) -> u32 {
        self.id
    }
    pub fn gpuaddr(&self) -> u64 {
        self.gpuaddr
    }
    pub fn size(&self) -> usize {
        self.size
    }
    pub fn cpu_ptr(&self) -> *mut u8 {
        self.ptr
    }
    pub fn as_bytes(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.ptr, self.size) }
    }
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self.ptr, self.size) }
    }
    pub fn write_u32_slice(&mut self, offset_dwords: usize, words: &[u32]) {
        let dst = self.as_bytes_mut();
        let byte_off = offset_dwords * 4;
        for (i, &w) in words.iter().enumerate() {
            let o = byte_off + i * 4;
            dst[o..o + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
    pub fn write_u64_slice(&mut self, offset_qwords: usize, words: &[u64]) {
        let dst = self.as_bytes_mut();
        let byte_off = offset_qwords * 8;
        for (i, &w) in words.iter().enumerate() {
            let o = byte_off + i * 8;
            dst[o..o + 8].copy_from_slice(&w.to_le_bytes());
        }
    }
    pub fn read_u32(&self, offset_dwords: usize) -> u32 {
        let src = self.as_bytes();
        let o = offset_dwords * 4;
        u32::from_le_bytes([src[o], src[o + 1], src[o + 2], src[o + 3]])
    }
}

impl Drop for KgslBo<'_> {
    fn drop(&mut self) {
        unsafe {
            let _ = munmap(self.ptr.cast::<c_void>(), self.mmap_size);
        }
        self.dev.free_obj_id(self.id);
    }
}

/// Imported external DMA-BUF GPU object (freed via `IOCTL_KGSL_GPUOBJ_FREE` on drop).
pub struct KgslImportedBo<'a> {
    dev: &'a KgslDevice,
    id: u32,
    gpuaddr: u64,
    size: usize,
}

impl<'a> KgslImportedBo<'a> {
    pub fn id(&self) -> u32 {
        self.id
    }
    pub fn gpuaddr(&self) -> u64 {
        self.gpuaddr
    }
    pub fn size(&self) -> usize {
        self.size
    }
    /// Transfer ownership of the underlying KGSL GPU object ID without freeing it on drop.
    /// Caller must later release it via `KgslDevice::free_obj_id(id)`.
    pub fn into_raw_id(self) -> u32 {
        let me = std::mem::ManuallyDrop::new(self);
        me.id
    }
}

impl Drop for KgslImportedBo<'_> {
    fn drop(&mut self) {
        self.dev.free_obj_id(self.id);
    }
}

/// Persistent pre-allocated PM4 command ring BO (`KGSL_MEMTYPE_COMMAND`).
/// Eliminates per-submit `IOCTL_KGSL_GPUOBJ_ALLOC` + `mmap` + `munmap` + `FREE` overhead!
pub struct Pm4Ring<'a> {
    bo: KgslBo<'a>,
    cursor: usize,
    last_submit_ts: u32,
    wrap_wait_ts: Option<u32>,
}

impl<'a> Pm4Ring<'a> {
    /// GPU virtual address of the 32-bit fence slot at offset 0 (for `CP_MEM_WRITE`).
    pub fn fence_gpuaddr(&self) -> u64 {
        self.bo.gpuaddr()
    }

    /// Read the current GPU-written fence value from offset 0.
    pub fn read_fence(&self) -> u32 {
        self.bo.read_u32(0)
    }

    /// Record the latest submitted KGSL timestamp so ring wrap-around can wait safely
    /// before overwriting any in-flight IB.
    pub fn note_submitted(&mut self, ts: u32) {
        self.last_submit_ts = ts;
    }

    /// Copy `dwords` into the persistent ring (64-byte aligned) and return `(gpuaddr, size_bytes)`.
    /// If the ring wraps and a previous lap's timestamp is still in-flight, blocks until it retires.
    pub fn write_ib_safe(&mut self, ctx_id: u32, dwords: &[u32]) -> io::Result<(u64, u64)> {
        let byte_len = dwords.len() * 4;
        let aligned_len = (byte_len + 63) & !63;
        if 64 + aligned_len > self.bo.size() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "command stream exceeds Pm4Ring capacity",
            ));
        }
        if self.cursor + aligned_len > self.bo.size() {
            if let Some(wait_ts) = self.wrap_wait_ts.take() {
                let _ = wait_timestamp_raw(self.bo.dev.raw_fd(), ctx_id, wait_ts, 5000);
            } else if self.last_submit_ts != 0 {
                let _ = wait_timestamp_raw(self.bo.dev.raw_fd(), ctx_id, self.last_submit_ts, 5000);
            }
            self.wrap_wait_ts = if self.last_submit_ts != 0 {
                Some(self.last_submit_ts)
            } else {
                None
            };
            self.cursor = 64;
        }
        let off = self.cursor;
        self.bo.write_u32_slice(off / 4, dwords);
        self.cursor += aligned_len;
        Ok((self.bo.gpuaddr() + off as u64, byte_len as u64))
    }

    /// Copy `dwords` into the persistent ring (64-byte aligned) and return `(gpuaddr, size_bytes)`.
    pub fn write_ib(&mut self, dwords: &[u32]) -> io::Result<(u64, u64)> {
        let byte_len = dwords.len() * 4;
        let aligned_len = (byte_len + 63) & !63;
        if 64 + aligned_len > self.bo.size() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "command stream exceeds Pm4Ring capacity",
            ));
        }
        if self.cursor + aligned_len > self.bo.size() {
            self.cursor = 64;
        }
        let off = self.cursor;
        self.bo.write_u32_slice(off / 4, dwords);
        self.cursor += aligned_len;
        Ok((self.bo.gpuaddr() + off as u64, byte_len as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lp64_kgsl_abi_sizes() {
        assert_eq!(mem::size_of::<KgslCommandObject>(), 32);
        assert_eq!(mem::size_of::<KgslGpuCommand>(), 64);
        assert_eq!(mem::size_of::<KgslDrawctxtCreate>(), 8);
        assert_eq!(mem::size_of::<KgslDrawctxtDestroy>(), 4);
        assert_eq!(mem::size_of::<KgslDeviceWaitTimestampCtxtId>(), 12);
        assert_eq!(mem::size_of::<KgslGpuobjImport>(), 32);
        assert_eq!(mem::size_of::<KgslTimestampEvent>(), 32);
        assert_eq!(mem::size_of::<KgslCommandSyncpoint>(), 24);
        assert_eq!(mem::size_of::<KgslGpuAuxCommand>(), 48);
        assert_eq!(mem::size_of::<KgslTimelineCreate>(), 16);
        assert_eq!(mem::size_of::<KgslTimelineVal>(), 16);
        assert_eq!(mem::size_of::<KgslTimelineWait>(), 40);
        assert_eq!(mem::size_of::<KgslTimelineQuery>(), 16);
        assert_eq!(mem::size_of::<KgslTimelineSignal>(), 16);
        assert_eq!(mem::size_of::<KgslTimelineFenceGet>(), 16);
        assert_eq!(mem::size_of::<KgslTimelineDestroy>(), 4);
        assert_eq!(IOCTL_KGSL_GPU_COMMAND, 0xC040_094A);
        assert_eq!(IOCTL_KGSL_GPUOBJ_ALLOC, 0xC030_0945);
        assert_eq!(IOCTL_KGSL_GPUOBJ_IMPORT, 0xC020_0948);
        assert_eq!(IOCTL_KGSL_TIMESTAMP_EVENT, 0xC020_0933);
        assert_eq!(IOCTL_KGSL_DRAWCTXT_CREATE, 0xC008_0913);
        assert_eq!(IOCTL_KGSL_DRAWCTXT_DESTROY, 0x4004_0914);
        assert_eq!(IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID, 0x400C_0907);
        assert_eq!(IOCTL_KGSL_GPU_AUX_COMMAND, 0xC030_0957);
        assert_eq!(IOCTL_KGSL_TIMELINE_CREATE, 0xC010_0958);
        assert_eq!(IOCTL_KGSL_TIMELINE_WAIT, 0x4028_0959);
        assert_eq!(IOCTL_KGSL_TIMELINE_QUERY, 0xC010_095A);
        assert_eq!(IOCTL_KGSL_TIMELINE_SIGNAL, 0x4010_095B);
        assert_eq!(IOCTL_KGSL_TIMELINE_FENCE_GET, 0xC010_095C);
        assert_eq!(IOCTL_KGSL_TIMELINE_DESTROY, 0x4004_095D);
    }
}
