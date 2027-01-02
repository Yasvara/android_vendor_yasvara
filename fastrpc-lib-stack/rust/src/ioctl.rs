// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Verified SM8735 (`frpc-adsprpc.ko` / Linux 7.4) FastRPC & DMA-BUF ioctl ABI.
//!
//! Every struct size, field offset, and ioctl command number in this module was
//! cross-checked against BOTH:
//! 1. `kernel/xiaomi/sm8735-modules-rust/frpc-adsprpc/src/{types.rs,core_fastrpc.rs}`
//!    (Clang layout oracle)
//! 2. All 34 `ioctl@plt` callsites disassembled from stock `/vendor/lib64/libadsprpc.so`.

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

#[inline]
pub const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    (dir << IOC_DIRSHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | ((nr as u32) << IOC_NRSHIFT)
        | ((size as u32) << IOC_SIZESHIFT)
}

#[inline]
pub const fn io(ty: u8, nr: u8) -> u32 {
    ioc(IOC_NONE, ty, nr, 0)
}

#[inline]
pub const fn iow<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_WRITE, ty, nr, core::mem::size_of::<T>())
}

#[inline]
pub const fn iowr<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, core::mem::size_of::<T>())
}

// ============================================================================
// FastRPC Kernel Driver Ioctl Structs (Clang-verified layouts from frpc-adsprpc)
// ============================================================================

/// `struct fastrpc_alloc_dma_buf` (`16` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcAllocDmaBuf {
    pub fd: i32,
    pub flags: u32,
    pub size: u64,
}

/// `struct fastrpc_invoke_args` (`24` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcInvokeArgs {
    pub ptr: u64,
    pub length: u64,
    pub fd: i32,
    pub attr: u32,
}

/// `struct fastrpc_invoke` (`16` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcInvoke {
    pub handle: u32,
    pub sc: u32,
    pub args: u64,
}

/// `struct fastrpc_enhanced_invoke` (`120` bytes, align `8`).
///
/// Used via `FASTRPC_IOCTL_MULTIMODE_INVOKE` with `req = 1` (`size = 56`)
/// or `req = 2` (`size = 120`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcEnhancedInvoke {
    pub inv: FastrpcInvoke,
    pub crc: u64,
    pub perf_kernel: u64,
    pub perf_dsp: u64,
    pub reserved: [u64; 10],
}

/// `struct fastrpc_init_create` (`24` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcInitCreate {
    pub filelen: u32,
    pub filefd: i32,
    pub attrs: u32,
    pub siglen: u32,
    pub file: u64,
}

/// `struct fastrpc_init_create_static` (`16` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcInitCreateStatic {
    pub namelen: u32,
    pub memlen: u32,
    pub name: u64,
}

/// `struct fastrpc_req_mmap` (`32` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcReqMmap {
    pub fd: i32,
    pub flags: u32,
    pub vaddrin: u64,
    pub size: u64,
    pub vaddrout: u64,
}

/// `struct fastrpc_req_munmap` (`16` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcReqMunmap {
    pub vaddrout: u64,
    pub size: u64,
}

/// `struct fastrpc_mem_map` (`64` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcMemMap {
    pub version: i32,
    pub fd: i32,
    pub offset: i32,
    pub flags: u32,
    pub vaddrin: u64,
    pub length: u64,
    pub vaddrout: u64,
    pub attrs: i32,
    pub reserved: [i32; 5],
}

/// `struct fastrpc_mem_unmap` (`48` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcMemUnmap {
    pub version: i32,
    pub fd: i32,
    pub vaddr: u64,
    pub length: u64,
    pub reserved: [i32; 6],
}

/// `struct fastrpc_ioctl_multimode_invoke` (`56` bytes, align `8`).
///
/// Multiplexes enhanced invoke, control, dspsignal, notifications, multisession,
/// process config, and session info through ioctl nr `12` (`0xC038_520C`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcIoctlMultimodeInvoke {
    pub req: u32,
    pub _pad0: u32,
    pub invparam: u64,
    pub size: u64,
    pub reserved: [u32; 8],
}

/// `struct fastrpc_ioctl_capability` (`28` bytes, align `4`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcIoctlCapability {
    pub domain: u32,
    pub attribute_id: u32,
    pub capability: u32,
    pub reserved: [u32; 4],
}

/// `struct fastrpc_internal_control` (`12` bytes, align `4`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcInternalControl {
    pub req: u32,
    pub param0: u32,
    pub param1: u32,
}

/// `struct fastrpc_internal_dspsignal` (`12` bytes, align `4`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcInternalDspSignal {
    pub req: u32,
    pub signal_id: u32,
    pub timeout_usec: u32,
}

/// `struct fastrpc_internal_notif_rsp` (`12` bytes, align `4`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcInternalNotifRsp {
    pub domain: u32,
    pub session: u32,
    pub status: u32,
}

/// `struct fastrpc_internal_config` (`24` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcInternalConfig {
    pub user_fd: i32,
    pub user_size: i32,
    pub root_addr: u64,
    pub root_size: u32,
    pub _pad0: u32,
}

/// `struct fastrpc_internal_sessinfo` (`16` bytes, align `4`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct FastrpcInternalSessInfo {
    pub domain_id: u32,
    pub session_id: u32,
    pub pd: u32,
    pub sharedcb: u32,
}

// ============================================================================
// Linux DMA-BUF Heap & Sync UAPI Structs
// ============================================================================

/// `struct dma_heap_allocation_data` (`24` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DmaHeapAllocationData {
    pub len: u64,
    pub fd: u32,
    pub fd_flags: u32,
    pub heap_flags: u64,
}

/// `struct dma_buf_sync` (`8` bytes, align `8`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DmaBufSync {
    pub flags: u64,
}

// Compile-time layout oracle checks matching `frpc-adsprpc/src/types.rs`.
const _: [(); 16] = [(); core::mem::size_of::<FastrpcAllocDmaBuf>()];
const _: [(); 24] = [(); core::mem::size_of::<FastrpcInvokeArgs>()];
const _: [(); 16] = [(); core::mem::size_of::<FastrpcInvoke>()];
const _: [(); 120] = [(); core::mem::size_of::<FastrpcEnhancedInvoke>()];
const _: [(); 24] = [(); core::mem::size_of::<FastrpcInitCreate>()];
const _: [(); 16] = [(); core::mem::size_of::<FastrpcInitCreateStatic>()];
const _: [(); 32] = [(); core::mem::size_of::<FastrpcReqMmap>()];
const _: [(); 16] = [(); core::mem::size_of::<FastrpcReqMunmap>()];
const _: [(); 64] = [(); core::mem::size_of::<FastrpcMemMap>()];
const _: [(); 48] = [(); core::mem::size_of::<FastrpcMemUnmap>()];
const _: [(); 56] = [(); core::mem::size_of::<FastrpcIoctlMultimodeInvoke>()];
const _: [(); 28] = [(); core::mem::size_of::<FastrpcIoctlCapability>()];
const _: [(); 12] = [(); core::mem::size_of::<FastrpcInternalControl>()];
const _: [(); 12] = [(); core::mem::size_of::<FastrpcInternalDspSignal>()];
const _: [(); 12] = [(); core::mem::size_of::<FastrpcInternalNotifRsp>()];
const _: [(); 24] = [(); core::mem::size_of::<FastrpcInternalConfig>()];
const _: [(); 16] = [(); core::mem::size_of::<FastrpcInternalSessInfo>()];
const _: [(); 24] = [(); core::mem::size_of::<DmaHeapAllocationData>()];
const _: [(); 8] = [(); core::mem::size_of::<DmaBufSync>()];

// ============================================================================
// Exact Verified Ioctl Command Constants (SM8735 frpc-adsprpc.ko)
// ============================================================================

pub const FASTRPC_IOCTL_ALLOC_DMA_BUFF: u32 = iowr::<FastrpcAllocDmaBuf>(b'R', 1);
pub const FASTRPC_IOCTL_FREE_DMA_BUFF: u32 = iowr::<u32>(b'R', 2);
pub const FASTRPC_IOCTL_INVOKE: u32 = iowr::<FastrpcInvoke>(b'R', 3);
pub const FASTRPC_IOCTL_INIT_ATTACH: u32 = io(b'R', 4);
pub const FASTRPC_IOCTL_INIT_CREATE: u32 = iowr::<FastrpcInitCreate>(b'R', 5);
pub const FASTRPC_IOCTL_MMAP: u32 = iowr::<FastrpcReqMmap>(b'R', 6);
pub const FASTRPC_IOCTL_MUNMAP: u32 = iowr::<FastrpcReqMunmap>(b'R', 7);
pub const FASTRPC_IOCTL_INIT_ATTACH_SNS: u32 = io(b'R', 8);
pub const FASTRPC_IOCTL_INIT_CREATE_STATIC: u32 = iowr::<FastrpcInitCreateStatic>(b'R', 9);
pub const FASTRPC_IOCTL_MEM_MAP: u32 = iowr::<FastrpcMemMap>(b'R', 10);
pub const FASTRPC_IOCTL_MEM_UNMAP: u32 = iowr::<FastrpcMemUnmap>(b'R', 11);
pub const FASTRPC_IOCTL_MULTIMODE_INVOKE: u32 = iowr::<FastrpcIoctlMultimodeInvoke>(b'R', 12);
pub const FASTRPC_IOCTL_GET_DSP_INFO: u32 = iowr::<FastrpcIoctlCapability>(b'R', 13);

pub const DMA_HEAP_IOCTL_ALLOC: u32 = iowr::<DmaHeapAllocationData>(b'H', 0);
pub const DMA_BUF_IOCTL_SYNC: u32 = iow::<DmaBufSync>(b'b', 0);

// Exact hex assertions matching `core_fastrpc.rs::fastrpc_device_ioctl` & `libadsprpc.so`!
const _: () = assert!(FASTRPC_IOCTL_ALLOC_DMA_BUFF == 0xC010_5201);
const _: () = assert!(FASTRPC_IOCTL_INVOKE == 0xC010_5203);
const _: () = assert!(FASTRPC_IOCTL_INIT_ATTACH == 0x0000_5204);
const _: () = assert!(FASTRPC_IOCTL_INIT_CREATE == 0xC018_5205);
const _: () = assert!(FASTRPC_IOCTL_MMAP == 0xC020_5206);
const _: () = assert!(FASTRPC_IOCTL_MUNMAP == 0xC010_5207);
const _: () = assert!(FASTRPC_IOCTL_INIT_ATTACH_SNS == 0x0000_5208);
const _: () = assert!(FASTRPC_IOCTL_INIT_CREATE_STATIC == 0xC010_5209);
const _: () = assert!(FASTRPC_IOCTL_MEM_MAP == 0xC040_520A);
const _: () = assert!(FASTRPC_IOCTL_MEM_UNMAP == 0xC030_520B);
const _: () = assert!(FASTRPC_IOCTL_MULTIMODE_INVOKE == 0xC038_520C);
const _: () = assert!(FASTRPC_IOCTL_GET_DSP_INFO == 0xC01C_520D);
const _: () = assert!(DMA_HEAP_IOCTL_ALLOC == 0xC018_4800);
const _: () = assert!(DMA_BUF_IOCTL_SYNC == 0x4008_6200);

// ============================================================================
// Multimode Invoke Sub-Request IDs (`fastrpc_multimode_invoke`)
// ============================================================================

pub const FASTRPC_INVOKE2_ENHANCED_V1: u32 = 1; // copies 56B of FastrpcEnhancedInvoke
pub const FASTRPC_INVOKE2_ENHANCED_V2: u32 = 2; // copies 120B of FastrpcEnhancedInvoke
pub const FASTRPC_INVOKE2_CONTROL: u32 = 3;
pub const FASTRPC_INVOKE2_DSPSIGNAL: u32 = 4;
pub const FASTRPC_INVOKE2_STATUS_NOTIF: u32 = 5;
pub const FASTRPC_INVOKE2_MULTISESSION: u32 = 6;
pub const FASTRPC_INVOKE2_CONFIG: u32 = 7;
pub const FASTRPC_INVOKE2_SET_SESSION_INFO: u32 = 8;

/// Kernel `fastrpc_internal_control.req` codes (verified in `core_fastrpc.rs:4822`).
pub const KERNEL_CONTROL_LATENCY: u32 = 1;
pub const KERNEL_CONTROL_SMMU: u32 = 2;
pub const KERNEL_CONTROL_WAKELOCK: u32 = 4;
pub const KERNEL_CONTROL_PM: u32 = 5;
pub const KERNEL_CONTROL_PD_RELEASE: u32 = 6;
pub const KERNEL_CONTROL_POLL_MODE: u32 = 7;
pub const KERNEL_CONTROL_EXIT_NOTIF: u32 = 9;

/// Kernel `fastrpc_internal_dspsignal.req` codes (verified in `core_fastrpc.rs:5277`).
pub const KERNEL_DSPSIGNAL_SIGNAL: u32 = 1;
pub const KERNEL_DSPSIGNAL_WAIT: u32 = 2;
pub const KERNEL_DSPSIGNAL_CREATE: u32 = 3;
pub const KERNEL_DSPSIGNAL_DESTROY: u32 = 4;
pub const KERNEL_DSPSIGNAL_CANCEL_WAIT: u32 = 5;

/// `fastrpc_map_flags` (`bionic/libc/kernel/uapi/misc/fastrpc.h`).
pub const FASTRPC_MAP_STATIC: u32 = 0;
pub const FASTRPC_MAP_RESERVED: u32 = 1;
pub const FASTRPC_MAP_FD: u32 = 2;
pub const FASTRPC_MAP_FD_DELAYED: u32 = 3;
pub const FASTRPC_MAP_FD_NOMAP: u32 = 16;
pub const FASTRPC_MAP_MAX: u32 = 17;

/// Legacy `remote_mmap` / `apps_mem` flags.
pub const ADSP_MMAP_HEAP_ADDR: u32 = 4;
pub const ADSP_MMAP_REMOTE_HEAP_ADDR: u32 = 8;
pub const ADSP_MMAP_ADD_PAGES: u32 = 0x1000;

/// Process attributes (`enum fastrpc_proc_attr`).
pub const FASTRPC_MODE_DEBUG: u32 = 1 << 0;
pub const FASTRPC_MODE_PTRACE: u32 = 1 << 1;
pub const FASTRPC_MODE_CRC: u32 = 1 << 2;
pub const FASTRPC_MODE_UNSIGNED_MODULE: u32 = 1 << 3;
pub const FASTRPC_MODE_ADAPTIVE_QOS: u32 = 1 << 4;
pub const FASTRPC_MODE_SYSTEM_PROCESS: u32 = 1 << 5;
pub const FASTRPC_MODE_PRIVILEGED: u32 = 1 << 6;

/// Buffer map attributes (`remote.h`).
pub const FASTRPC_ATTR_SECUREMAP: u32 = 1;
pub const FASTRPC_ATTR_NON_COHERENT: u32 = 2;
pub const FASTRPC_ATTR_COHERENT: u32 = 4;
pub const FASTRPC_ATTR_KEEP_MAP: u32 = 8;
pub const FASTRPC_ATTR_NOMAP: u32 = 16;

/// `DMA_BUF_SYNC_*` flags (`linux/dma-buf.h`).
pub const DMA_BUF_SYNC_READ: u64 = 1 << 0;
pub const DMA_BUF_SYNC_WRITE: u64 = 2 << 0;
pub const DMA_BUF_SYNC_RW: u64 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;
pub const DMA_BUF_SYNC_START: u64 = 0 << 2;
pub const DMA_BUF_SYNC_END: u64 = 1 << 2;

/// Static PD memory length for `audiopd` (verified at `libadsprpc.so` `0x3c820`: `0x300000` = 3 MiB).
pub const AUDIOPD_STATIC_MEM_LEN: u32 = 0x0030_0000;
