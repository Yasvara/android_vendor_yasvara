//! Pure-Rust, zero-dependency `LD_PRELOAD` KGSL `.rd` live capturer for Adreno GPUs.
//!
//! Intercepts `ioctl`, `mmap`, and `munmap` on `/dev/kgsl-3d0`, tracks GPU buffer
//! allocations (`GPUOBJ_ALLOC/INFO/IMPORT/FREE`, `GPUMEM_ALLOC_ID/GET_INFO/FREE_ID`)
//! and CPU mappings (`off >> 12 == id`), and writes standard Freedreno `.rd` captures
//! directly readable by `yv-re rd` and `yv-re gpu-diff`.
//!
//! Environment variables:
//!   `YV_RD_OUT`  — output `.rd` file path (default: `/data/local/tmp/yv_cap.rd`)
//!   `YV_RD_MAX`  — max submissions to capture (default: `0` = unlimited)

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_int, c_long, c_ulong, c_void, CStr};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

const RTLD_NEXT: *mut c_void = (-1isize) as *mut c_void;
const MAP_FAILED: *mut c_void = (-1isize) as *mut c_void;

// KGSL ioctl magic = 0x09
const KGSL_IOC_TYPE: c_ulong = 0x09;
const NR_DEVICE_GETPROPERTY: c_ulong = 0x02;
const NR_DRAWCTXT_CREATE: c_ulong = 0x13;
const NR_GPUMEM_ALLOC_ID: c_ulong = 0x34;
const NR_GPUMEM_FREE_ID: c_ulong = 0x35;
const NR_GPUMEM_GET_INFO: c_ulong = 0x36;
const NR_GPUOBJ_ALLOC: c_ulong = 0x45;
const NR_GPUOBJ_FREE: c_ulong = 0x46;
const NR_GPUOBJ_INFO: c_ulong = 0x47;
const NR_GPUOBJ_IMPORT: c_ulong = 0x48;
const NR_GPU_COMMAND: c_ulong = 0x4a;

const KGSL_PROP_DEVICE_INFO: u32 = 0x01;

// Freedreno .rd section tags
const RD_CMD: u32 = 2;
const RD_GPUADDR: u32 = 3;
const RD_CMDSTREAM_ADDR: u32 = 6;
const RD_FLUSH: u32 = 8;
const RD_BUFFER_CONTENTS: u32 = 12;
const RD_GPU_ID: u32 = 13;
const RD_CHIP_ID: u32 = 14;

#[repr(C)]
struct KgslDeviceGetProperty {
    ty: u32,
    _pad: u32,
    value: *mut c_void,
    sizebytes: usize,
}

#[repr(C)]
struct KgslDevinfo {
    device_id: u32,
    chip_id: u32,
    mmu_enabled: u32,
    gmem_gpubaseaddr: u64,
    gpu_id: u32,
    gmem_sizebytes: usize,
}

#[repr(C)]
struct KgslGpumemAllocId {
    id: u32,
    flags: u32,
    size: usize,
    mmapsize: usize,
    gpuaddr: u64,
    _pad: [u64; 2],
}

#[repr(C)]
struct KgslGpumemFreeId {
    id: u32,
    _pad: u32,
}

#[repr(C)]
struct KgslGpumemGetInfo {
    gpuaddr: u64,
    id: u32,
    flags: u32,
    size: usize,
    mmapsize: usize,
    useraddr: u64,
    _pad: [u64; 4],
}

#[repr(C)]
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
struct KgslGpuobjFree {
    flags: u64,
    priv_ptr: u64,
    id: u32,
    ty: u32,
    len: u32,
    _pad: u32,
}

#[repr(C)]
struct KgslGpuobjInfo {
    gpuaddr: u64,
    flags: u64,
    size: u64,
    va_len: u64,
    va_addr: u64,
    id: u32,
    _pad: u32,
}

#[repr(C)]
struct KgslGpuobjImport {
    priv_ptr: u64,
    priv_len: u64,
    flags: u64,
    ty: u32,
    id: u32,
}

#[repr(C)]
struct KgslCommandObject {
    offset: u64,
    gpuaddr: u64,
    size: u64,
    flags: u32,
    id: u32,
}

#[repr(C)]
struct KgslGpuCommand {
    flags: u64,
    cmdlist: u64,
    cmdsize: u32,
    numcmds: u32,
    objlist: u64,
    objsize: u32,
    numobjs: u32,
    synclist: u64,
    syncsize: u32,
    numsyncs: u32,
    context_id: u32,
    timestamp: u32,
}

#[derive(Clone, Debug)]
struct BoEntry {
    id: u32,
    gpuaddr: u64,
    size: u64,
    cpu_ptr: usize,
    mmap_len: usize,
}

struct CapState {
    kgsl_fds: Vec<c_int>,
    bos: Vec<BoEntry>,
    file: Option<File>,
    header_written: bool,
    submit_count: u64,
    max_submits: u64,
}

impl CapState {
    fn new() -> Self {
        let max_submits = std::env::var("YV_RD_MAX")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Self {
            kgsl_fds: Vec::new(),
            bos: Vec::new(),
            file: None,
            header_written: false,
            submit_count: 0,
            max_submits,
        }
    }

    fn ensure_file(&mut self) -> Option<&mut File> {
        if self.file.is_none() {
            let path = std::env::var("YV_RD_OUT")
                .unwrap_or_else(|_| "/data/local/tmp/yv_cap.rd".to_string());
            self.file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&path)
                .ok();
        }
        self.file.as_mut()
    }

    fn write_section(&mut self, kind: u32, payload: &[u8]) {
        if let Some(f) = self.ensure_file() {
            let mut hdr = [0u8; 8];
            hdr[0..4].copy_from_slice(&kind.to_le_bytes());
            hdr[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            let _ = f.write_all(&hdr);
            if !payload.is_empty() {
                let _ = f.write_all(payload);
            }
        }
    }

    fn record_device_info(&mut self, chip_id: u32, gpu_id: u32) {
        if self.header_written {
            return;
        }
        self.header_written = true;
        let chip64 = chip_id as u64;
        self.write_section(RD_CHIP_ID, &chip64.to_le_bytes());
        self.write_section(RD_GPU_ID, &gpu_id.to_le_bytes());
    }

    fn upsert_bo(&mut self, id: u32, gpuaddr: u64, size: u64) {
        if let Some(b) = self.bos.iter_mut().find(|b| b.id == id) {
            if gpuaddr != 0 {
                b.gpuaddr = gpuaddr;
            }
            if size != 0 {
                b.size = size;
            }
        } else {
            self.bos.push(BoEntry {
                id,
                gpuaddr,
                size,
                cpu_ptr: 0,
                mmap_len: 0,
            });
        }
    }

    fn set_mmap(&mut self, id: u32, ptr: usize, len: usize) {
        if let Some(b) = self.bos.iter_mut().find(|b| b.id == id) {
            b.cpu_ptr = ptr;
            b.mmap_len = len;
        } else {
            self.bos.push(BoEntry {
                id,
                gpuaddr: 0,
                size: len as u64,
                cpu_ptr: ptr,
                mmap_len: len,
            });
        }
    }

    fn clear_munmap(&mut self, ptr: usize) {
        for b in &mut self.bos {
            if b.cpu_ptr == ptr {
                b.cpu_ptr = 0;
                b.mmap_len = 0;
            }
        }
    }

    fn remove_bo(&mut self, id: u32) {
        self.bos.retain(|b| b.id != id);
    }

    fn dump_bo_slice(&mut self, gpuaddr: u64, bytes: &[u8]) {
        if bytes.is_empty() || bytes.len() > (64 * 1024 * 1024) {
            return;
        }
        let mut meta = [0u8; 12];
        meta[0..4].copy_from_slice(&(gpuaddr as u32).to_le_bytes());
        meta[4..8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        meta[8..12].copy_from_slice(&((gpuaddr >> 32) as u32).to_le_bytes());
        self.write_section(RD_GPUADDR, &meta);
        self.write_section(RD_BUFFER_CONTENTS, bytes);
    }

    unsafe fn capture_gpu_command(&mut self, cmd: &KgslGpuCommand) {
        if self.max_submits > 0 && self.submit_count >= self.max_submits {
            return;
        }
        self.submit_count += 1;

        let label = format!("ctx={} ts={}\0", cmd.context_id, cmd.timestamp);
        self.write_section(RD_CMD, label.as_bytes());

        let dbg = std::env::var("YV_RD_DEBUG").is_ok();
        if dbg {
            eprintln!("[yv-kgsl-cap] submit #{} ctx={} ts={} bos={} numcmds={}",
                self.submit_count, cmd.context_id, cmd.timestamp, self.bos.len(), cmd.numcmds);
            for b in &self.bos {
                eprintln!("  bo id={} gpu=0x{:x} sz=0x{:x} cpu=0x{:x} mlen=0x{:x}",
                    b.id, b.gpuaddr, b.size, b.cpu_ptr, b.mmap_len);
            }
        }
        // Snapshot all mapped BOs (or temporarily mmap unmapped BOs <= 8 MiB) so IB2/shaders/descriptors resolve
        let kgsl_fd = self.kgsl_fds.first().copied().unwrap_or(-1);
        let mut to_dump: Vec<(u64, usize, usize, bool)> = Vec::new();
        for b in &self.bos {
            if b.gpuaddr == 0 || b.size == 0 || b.size > (32 * 1024 * 1024) {
                continue;
            }
            if b.cpu_ptr != 0 && b.mmap_len > 0 {
                let dump_len = (b.size as usize).min(b.mmap_len);
                if dump_len > 0 {
                    to_dump.push((b.gpuaddr, b.cpu_ptr, dump_len, false));
                }
            } else if kgsl_fd >= 0 && b.id != 0 && b.size <= (4 * 1024 * 1024) {
                let r_mmap = real_mmap();
                let ptr = r_mmap(
                    std::ptr::null_mut(),
                    b.size as usize,
                    1, // PROT_READ
                    1, // MAP_SHARED
                    kgsl_fd,
                    ((b.id as u64) << 12) as c_long,
                );
                if ptr != MAP_FAILED && !ptr.is_null() {
                    to_dump.push((b.gpuaddr, ptr as usize, b.size as usize, true));
                }
            }
        }
        for (gaddr, cptr, len, temp_mapped) in to_dump {
            let slice = std::slice::from_raw_parts(cptr as *const u8, len);
            self.dump_bo_slice(gaddr, slice);
            if temp_mapped {
                let _ = real_munmap()(cptr as *mut c_void, len);
            }
        }

        // Emit RD_CMDSTREAM_ADDR for each IB1 in cmdlist
        if cmd.cmdlist != 0 && cmd.numcmds > 0 && cmd.cmdsize as usize >= std::mem::size_of::<KgslCommandObject>() {
            let stride = cmd.cmdsize as usize;
            let base = cmd.cmdlist as *const u8;
            for idx in 0..cmd.numcmds as usize {
                let obj = &*(base.add(idx * stride) as *const KgslCommandObject);
                let ib_addr = if obj.gpuaddr != 0 {
                    obj.gpuaddr.wrapping_add(obj.offset)
                } else if let Some(b) = self.bos.iter().find(|b| b.id == obj.id) {
                    b.gpuaddr.wrapping_add(obj.offset)
                } else {
                    0
                };
                let sizedwords = (obj.size / 4) as u32;
                if ib_addr != 0 && sizedwords > 0 {
                    let mut meta = [0u8; 12];
                    meta[0..4].copy_from_slice(&(ib_addr as u32).to_le_bytes());
                    meta[4..8].copy_from_slice(&sizedwords.to_le_bytes());
                    meta[8..12].copy_from_slice(&((ib_addr >> 32) as u32).to_le_bytes());
                    self.write_section(RD_CMDSTREAM_ADDR, &meta);
                }
            }
        }

        self.write_section(RD_FLUSH, &[]);
        if let Some(f) = self.file.as_mut() {
            let _ = f.flush();
        }
    }
}

static STATE: OnceLock<Mutex<CapState>> = OnceLock::new();
static IN_HOOK: AtomicBool = AtomicBool::new(false);

fn state() -> &'static Mutex<CapState> {
    STATE.get_or_init(|| Mutex::new(CapState::new()))
}

extern "C" {
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

type IoctlFn = unsafe extern "C" fn(c_int, c_int, *mut c_void) -> c_int;
type MmapFn = unsafe extern "C" fn(*mut c_void, usize, c_int, c_int, c_int, c_long) -> *mut c_void;
type MunmapFn = unsafe extern "C" fn(*mut c_void, usize) -> c_int;

static REAL_IOCTL: OnceLock<IoctlFn> = OnceLock::new();
static REAL_MMAP: OnceLock<MmapFn> = OnceLock::new();
static REAL_MUNMAP: OnceLock<MunmapFn> = OnceLock::new();

unsafe fn real_ioctl() -> IoctlFn {
    *REAL_IOCTL.get_or_init(|| {
        let sym = dlsym(RTLD_NEXT, b"ioctl\0".as_ptr() as *const c_char);
        std::mem::transmute::<*mut c_void, IoctlFn>(sym)
    })
}

unsafe fn real_mmap() -> MmapFn {
    *REAL_MMAP.get_or_init(|| {
        let sym = dlsym(RTLD_NEXT, b"mmap\0".as_ptr() as *const c_char);
        std::mem::transmute::<*mut c_void, MmapFn>(sym)
    })
}

unsafe fn real_munmap() -> MunmapFn {
    *REAL_MUNMAP.get_or_init(|| {
        let sym = dlsym(RTLD_NEXT, b"munmap\0".as_ptr() as *const c_char);
        std::mem::transmute::<*mut c_void, MunmapFn>(sym)
    })
}

#[no_mangle]
pub unsafe extern "C" fn ioctl(fd: c_int, request: c_int, arg: *mut c_void) -> c_int {
    let r_ioctl = real_ioctl();
    let req_u = (request as u32) as c_ulong;
    let ioc_type = (req_u >> 8) & 0xff;
    let ioc_nr = req_u & 0xff;

    if ioc_type != KGSL_IOC_TYPE || arg.is_null() || IN_HOOK.swap(true, Ordering::AcqRel) {
        return r_ioctl(fd, request, arg);
    }

    // Track this fd as a KGSL fd
    if let Ok(mut st) = state().lock() {
        if !st.kgsl_fds.contains(&fd) {
            st.kgsl_fds.push(fd);
        }
        // Snapshot GPU command BEFORE submitting so buffers are intact
        if ioc_nr == NR_GPU_COMMAND {
            let cmd = &*(arg as *const KgslGpuCommand);
            st.capture_gpu_command(cmd);
        }
    }

    let ret = r_ioctl(fd, request, arg);

    if ret == 0 {
        if let Ok(mut st) = state().lock() {
            match ioc_nr {
                NR_DEVICE_GETPROPERTY => {
                    let prop = &*(arg as *const KgslDeviceGetProperty);
                    if prop.ty == KGSL_PROP_DEVICE_INFO
                        && !prop.value.is_null()
                        && prop.sizebytes >= std::mem::size_of::<KgslDevinfo>()
                    {
                        let info = &*(prop.value as *const KgslDevinfo);
                        st.record_device_info(info.chip_id, info.gpu_id);
                    }
                }
                NR_GPUMEM_ALLOC_ID => {
                    let a = &*(arg as *const KgslGpumemAllocId);
                    st.upsert_bo(a.id, a.gpuaddr, a.size as u64);
                }
                NR_GPUMEM_FREE_ID => {
                    let f = &*(arg as *const KgslGpumemFreeId);
                    st.remove_bo(f.id);
                }
                NR_GPUMEM_GET_INFO => {
                    let info = &*(arg as *const KgslGpumemGetInfo);
                    st.upsert_bo(info.id, info.gpuaddr, info.size as u64);
                }
                NR_GPUOBJ_ALLOC => {
                    let a = &*(arg as *const KgslGpuobjAlloc);
                    let mut info = KgslGpuobjInfo {
                        gpuaddr: 0, flags: 0, size: 0, va_len: 0, va_addr: 0, id: a.id, _pad: 0,
                    };
                    let ioctl_info = ((3u32 << 30) | ((std::mem::size_of::<KgslGpuobjInfo>() as u32) << 16) | (0x09u32 << 8) | 0x47u32) as c_int;
                    let gaddr = if r_ioctl(fd, ioctl_info, (&mut info as *mut KgslGpuobjInfo).cast()) == 0 {
                        info.gpuaddr
                    } else {
                        0
                    };
                    st.upsert_bo(a.id, gaddr, a.size);
                }
                NR_GPUOBJ_INFO => {
                    let info = &*(arg as *const KgslGpuobjInfo);
                    st.upsert_bo(info.id, info.gpuaddr, info.size);
                }
                NR_GPUOBJ_IMPORT => {
                    let imp = &*(arg as *const KgslGpuobjImport);
                    let mut info = KgslGpuobjInfo {
                        gpuaddr: 0, flags: 0, size: 0, va_len: 0, va_addr: 0, id: imp.id, _pad: 0,
                    };
                    let ioctl_info = ((3u32 << 30) | ((std::mem::size_of::<KgslGpuobjInfo>() as u32) << 16) | (0x09u32 << 8) | 0x47u32) as c_int;
                    let (gaddr, sz) = if r_ioctl(fd, ioctl_info, (&mut info as *mut KgslGpuobjInfo).cast()) == 0 {
                        (info.gpuaddr, info.size)
                    } else {
                        (0, 0)
                    };
                    st.upsert_bo(imp.id, gaddr, sz);
                }
                NR_GPUOBJ_FREE => {
                    let f = &*(arg as *const KgslGpuobjFree);
                    st.remove_bo(f.id);
                }
                NR_DRAWCTXT_CREATE => {}
                _ => {}
            }
        }
    }

    IN_HOOK.store(false, Ordering::Release);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn mmap(
    addr: *mut c_void,
    length: usize,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: c_long,
) -> *mut c_void {
    let r_mmap = real_mmap();
    let ptr = r_mmap(addr, length, prot, flags, fd, offset);
    if ptr != MAP_FAILED && fd >= 0 && !IN_HOOK.swap(true, Ordering::AcqRel) {
        if let Ok(mut st) = state().lock() {
            if st.kgsl_fds.contains(&fd) {
                let id = ((offset as u64) >> 12) as u32;
                if id != 0 {
                    st.set_mmap(id, ptr as usize, length);
                }
            }
        }
        IN_HOOK.store(false, Ordering::Release);
    }
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn munmap(addr: *mut c_void, length: usize) -> c_int {
    let r_munmap = real_munmap();
    if !addr.is_null() && !IN_HOOK.swap(true, Ordering::AcqRel) {
        if let Ok(mut st) = state().lock() {
            st.clear_munmap(addr as usize);
        }
        IN_HOOK.store(false, Ordering::Release);
    }
    r_munmap(addr, length)
}

#[allow(dead_code)]
fn _keep_cstr_used(_: &CStr) {}
