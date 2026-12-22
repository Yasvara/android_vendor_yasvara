// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project
//
// Pure-Rust + ARM64 NEON rewrite of qseecomd (SMCI TrustZone listener host).
// Zero SVE/SVE2, zero C++ runtime dependency (drops libdmabufheap, libcutils,
// libutils, libQSEEComAPI, libc++). Links only libminkdescriptor, liblog, libc.

use std::ffi::{c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::Duration;

use yasvara_qtee_neon::crc32c;

const LOG_TAG: &[u8] = b"qseecomd_yasvara\0";
const ANDROID_LOG_INFO: i32 = 4;
const ANDROID_LOG_WARN: i32 = 5;
const ANDROID_LOG_ERROR: i32 = 6;

const SMCINVOKE_NODE: &[u8] = b"/dev/smcinvoke\0";
const DMA_HEAP_PATH: &[u8] = b"/dev/dma_heap/qcom,qseecom\0";
const PROP_LISTENERS_REGISTERED: &[u8] = b"vendor.sys.listeners.registered\0";
const PROP_TRUE: &[u8] = b"true\0";

// Linux kernel ioctls verified against bionic/libc/kernel/uapi/linux/{dma-heap,dma-buf}.h
const DMA_HEAP_IOCTL_ALLOC: c_int = 0xc018_4800_u32 as c_int;
const DMA_BUF_IOCTL_SYNC: c_int = 0x4008_6200_u32 as c_int;
const DMA_BUF_SYNC_RW: u64 = 3;
const DMA_BUF_SYNC_START: u64 = 0;
const DMA_BUF_SYNC_END: u64 = 4;

// Linux capabilities & UID/GID verified from qseecomd disassembly
const AID_SYSTEM: u32 = 1000;
const PR_SET_KEEPCAPS: c_int = 8;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const CAP_SYS_RAWIO_BIT: u32 = 0x20000; // bit 17
const CAP_BLOCK_SUSPEND_BIT: u32 = 0x10; // bit 36 (word 1)

// Mink object constants verified from qseecomd disassembly
const MINK_CLASS_REGISTER_LISTENER_CBO: u32 = 0x57; // 87
const MINK_OP_OPEN: u32 = 0;
const MINK_OP_REGISTER: u32 = 0;
const MINK_OP_RETAIN: u32 = 0xFFFE;
const MINK_OP_RELEASE: u32 = 0xFFFF;
const MINK_COUNTS_BI1_OO1: u32 = 0x1001;
const MINK_COUNTS_BI1_OI2: u32 = 0x0201;
const MINK_COUNTS_WAIT_REQUEST: u32 = 0x4020; // 2 BOs: args[0]=embedded buf, args[1]=4B status
const OBJECT_OK: i32 = 0;
const OBJECT_ERROR_INVALID: i32 = 2;

type InvokeFn =
    unsafe extern "C" fn(ctx: *mut c_void, op: u32, args: *mut MinkArg, counts: u32) -> i32;
type DispatchFn = unsafe extern "C" fn(buf: *mut u8, len: usize) -> c_int;
type InitFn = unsafe extern "C" fn() -> c_int;

#[repr(C)]
#[derive(Copy, Clone)]
struct MinkObject {
    invoke: Option<InvokeFn>,
    context: *mut c_void,
}

impl Default for MinkObject {
    fn default() -> Self {
        Self {
            invoke: None,
            context: ptr::null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MinkBuf {
    ptr: *mut c_void,
    size: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
union MinkArg {
    b: MinkBuf,
    o: MinkObject,
}

#[repr(C)]
struct DmaHeapAllocationData {
    len: u64,
    fd: u32,
    fd_flags: u32,
    heap_flags: u64,
}

#[repr(C)]
struct DmaBufSync {
    flags: u64,
}

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: c_int,
}

#[repr(C)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

struct ListenerSpec {
    name: &'static str,
    lid: u32,
    lib: &'static [u8],
    dispatch_sym: &'static [u8],
    init_sym: Option<&'static [u8]>,
    buf_size: usize,
}

// Exact 10-entry listener table extracted from proprietary qseecomd (.data.rel.ro @ 0x10018)
const LISTENERS: &[ListenerSpec] = &[
    ListenerSpec {
        name: "RPMB system services",
        lid: 0x2000,
        lib: b"librpmb.so\0",
        dispatch_sym: b"smci_dispatch\0",
        init_sym: Some(b"rpmb_init_service\0"),
        buf_size: 0x6400,
    },
    ListenerSpec {
        name: "SSD system services",
        lid: 0x3000,
        lib: b"libssd.so\0",
        dispatch_sym: b"smci_dispatch\0",
        init_sym: Some(b"ssd_init_service\0"),
        buf_size: 0x5000,
    },
    ListenerSpec {
        name: "GPT system services",
        lid: 0x2001,
        lib: b"libgpt.so\0",
        dispatch_sym: b"smci_dispatch\0",
        init_sym: Some(b"gpt_init_service\0"),
        buf_size: 0x40000,
    },
    ListenerSpec {
        name: "time services",
        lid: 0x000b,
        lib: b"libdrmtime.so\0",
        dispatch_sym: b"smci_dispatch\0",
        init_sym: None,
        buf_size: 0x5000,
    },
    ListenerSpec {
        name: "file system services",
        lid: 0x000a,
        lib: b"libdrmfs.so\0",
        dispatch_sym: b"smci_dispatch\0",
        init_sym: None,
        buf_size: 0x5000,
    },
    ListenerSpec {
        name: "gpfile system services",
        lid: 0x7000,
        lib: b"libdrmfs.so\0",
        dispatch_sym: b"smci_gpdispatch\0",
        init_sym: Some(b"config_path_init\0"),
        buf_size: 0x7e000,
    },
    ListenerSpec {
        name: "gp request cancellation services",
        lid: 0x1100,
        lib: b"libGPreqcancel.so\0",
        dispatch_sym: b"smci_dispatch\0",
        init_sym: Some(b"smci_listener_init\0"),
        buf_size: 0x5000,
    },
    ListenerSpec {
        name: "output protection service listener",
        lid: 0xc000,
        lib: b"libops.so\0",
        dispatch_sym: b"smci_dispatch\0",
        init_sym: Some(b"smci_listener_init\0"),
        buf_size: 0x6400,
    },
    ListenerSpec {
        name: "secure processor services",
        lid: 0xb000,
        lib: b"libspl.so\0",
        dispatch_sym: b"smci_dispatch\0",
        init_sym: Some(b"smci_listener_init\0"),
        buf_size: 0x400,
    },
    ListenerSpec {
        name: "interrupt services",
        lid: 0x9000,
        lib: b"libqisl.so\0",
        dispatch_sym: b"smci_dispatch\0",
        init_sym: Some(b"smci_listener_init\0"),
        buf_size: 0x6400,
    },
];

extern "C" {
    fn __android_log_print(prio: c_int, tag: *const c_char, fmt: *const c_char, ...) -> c_int;
    fn TZCom_getClientEnvObject(obj_out: *mut MinkObject) -> c_int;
    fn TZCom_getFdObject(fd: c_int, obj_out: *mut MinkObject) -> c_int;
    fn property_set(key: *const c_char, value: *const c_char) -> c_int;
    fn capset(hdrp: *mut CapUserHeader, datap: *const CapUserData) -> c_int;
}

static EXIT_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: c_int) {
    EXIT_FLAG.store(true, Ordering::Release);
}

fn log_msg(prio: i32, msg: &str) {
    let mut buf = [0u8; 256];
    let n = msg.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&msg.as_bytes()[..n]);
    unsafe {
        __android_log_print(
            prio,
            LOG_TAG.as_ptr() as *const c_char,
            buf.as_ptr() as *const c_char,
        );
    }
}

struct ListenerCboCtx {
    refs: AtomicI32,
    lid: u32,
    dmabuf_fd: c_int,
    buf_size: usize,
    dispatch: DispatchFn,
    mem_obj: MinkObject,
    _dl_handle: *mut c_void,
    in_flight: AtomicBool,
    first_logged: AtomicBool,
    wait_mu: Mutex<()>,
    wait_cv: Condvar,
}

unsafe extern "C" fn listener_cbo_invoke(
    ctx: *mut c_void,
    op: u32,
    args: *mut MinkArg,
    counts: u32,
) -> i32 {
    if ctx.is_null() {
        return OBJECT_ERROR_INVALID;
    }
    let me = &*(ctx as *const ListenerCboCtx);
    let method = op & 0xFFFF;
    match method {
        MINK_OP_RETAIN => {
            if counts != 0 {
                return OBJECT_ERROR_INVALID;
            }
            me.refs.fetch_add(1, Ordering::Relaxed);
            OBJECT_OK
        }
        MINK_OP_RELEASE => {
            if counts != 0 {
                return OBJECT_ERROR_INVALID;
            }
            if me.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
                if let Some(inv) = me.mem_obj.invoke {
                    let _ = inv(me.mem_obj.context, MINK_OP_RELEASE, ptr::null_mut(), 0);
                }
                if me.dmabuf_fd >= 0 {
                    libc::close(me.dmabuf_fd);
                }
                drop(Box::from_raw(ctx as *mut ListenerCboCtx));
            }
            OBJECT_OK
        }
        0 => {
            // IListenerCBO::request: counts == 0x4020 (2 BOs), args[1].b.size == 4
            if counts != MINK_COUNTS_WAIT_REQUEST || args.is_null() {
                return OBJECT_ERROR_INVALID;
            }
            let bo1 = (*args.add(1)).b;
            if bo1.size != 4 {
                return OBJECT_ERROR_INVALID;
            }
            let out0_aligned = (*args.add(0)).b.size & !3usize;

            me.in_flight.store(true, Ordering::Release);

            let mut sync_start = DmaBufSync {
                flags: DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW,
            };
            let sr = libc::ioctl(me.dmabuf_fd, DMA_BUF_IOCTL_SYNC, &mut sync_start);
            let status = if sr != 0 {
                log_msg(
                    ANDROID_LOG_ERROR,
                    &format!("DMA_BUF_SYNC_START failed lid=0x{:x} r={}", me.lid, sr),
                );
                sr
            } else {
                let mapped = libc::mmap(
                    ptr::null_mut(),
                    me.buf_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    me.dmabuf_fd,
                    0,
                );
                if mapped == libc::MAP_FAILED {
                    log_msg(
                        ANDROID_LOG_ERROR,
                        &format!("mmap failed lid=0x{:x}", me.lid),
                    );
                    -1
                } else {
                    let dret = (me.dispatch)(mapped as *mut u8, me.buf_size);
                    libc::munmap(mapped, me.buf_size);
                    if !me.first_logged.swap(true, Ordering::AcqRel) {
                        log_msg(
                            ANDROID_LOG_INFO,
                            &format!("First listener dispatch lid=0x{:x} ret={}", me.lid, dret),
                        );
                    }
                    let mut sync_end = DmaBufSync {
                        flags: DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW,
                    };
                    let er = libc::ioctl(me.dmabuf_fd, DMA_BUF_IOCTL_SYNC, &mut sync_end);
                    if er != 0 {
                        log_msg(
                            ANDROID_LOG_ERROR,
                            &format!("DMA_BUF_SYNC_END failed lid=0x{:x} r={}", me.lid, er),
                        );
                        er
                    } else {
                        OBJECT_OK
                    }
                }
            };

            me.in_flight.store(false, Ordering::Release);
            {
                let _guard = me.wait_mu.lock().unwrap_or_else(|e| e.into_inner());
                me.wait_cv.notify_all();
            }

            (*args.add(0)).b.size = out0_aligned;
            status
        }
        1 => {
            // IListenerCBO::wait (sync barrier): counts == 0, wait up to 4.5s if in_flight
            if counts != 0 {
                return OBJECT_ERROR_INVALID;
            }
            if !me.in_flight.load(Ordering::Acquire) {
                return OBJECT_OK;
            }
            let guard = me.wait_mu.lock().unwrap_or_else(|e| e.into_inner());
            if me.in_flight.load(Ordering::Acquire) {
                let _ = me.wait_cv.wait_timeout(guard, Duration::from_millis(4500));
            }
            OBJECT_OK
        }
        _ => OBJECT_ERROR_INVALID,
    }
}

fn alloc_dmabuf(heap_fd: c_int, size: usize) -> c_int {
    let aligned = ((size + 4095) & !4095) as u64;
    let mut data = DmaHeapAllocationData {
        len: aligned,
        fd: 0,
        fd_flags: (libc::O_RDWR | libc::O_CLOEXEC) as u32,
        heap_flags: 0,
    };
    let r = unsafe { libc::ioctl(heap_fd, DMA_HEAP_IOCTL_ALLOC, &mut data) };
    if r < 0 {
        return -1;
    }
    data.fd as c_int
}

fn drop_privileges() -> bool {
    unsafe {
        if libc::prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 {
            log_msg(ANDROID_LOG_ERROR, "prctl(PR_SET_KEEPCAPS) failed");
            return false;
        }
        if libc::setgid(AID_SYSTEM) != 0 {
            log_msg(ANDROID_LOG_ERROR, "setgid(system) failed");
            return false;
        }
        if libc::setuid(AID_SYSTEM) != 0 {
            log_msg(ANDROID_LOG_ERROR, "setuid(system) failed");
            return false;
        }
        let mut hdr = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [
            CapUserData {
                effective: CAP_SYS_RAWIO_BIT,
                permitted: CAP_SYS_RAWIO_BIT,
                inheritable: 0,
            },
            CapUserData {
                effective: CAP_BLOCK_SUSPEND_BIT,
                permitted: CAP_BLOCK_SUSPEND_BIT,
                inheritable: 0,
            },
        ];
        if capset(&mut hdr, data.as_ptr()) != 0 {
            log_msg(ANDROID_LOG_ERROR, "qseecomd capset failed");
            return false;
        }
    }
    true
}

fn main() {
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as usize);
        libc::signal(libc::SIGINT, on_signal as *const () as usize);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    // Fingerprint listener table with ARMv9.2 HW CRC32C
    let mut table_crc: u32 = 0x5153_4544;
    for l in LISTENERS {
        table_crc = crc32c(table_crc, &l.lid.to_le_bytes());
        table_crc = crc32c(table_crc, l.lib);
    }
    log_msg(
        ANDROID_LOG_INFO,
        &format!(
            "Starting Yasvara Rust qseecomd (listeners={}, crc32c=0x{:08x})",
            LISTENERS.len(),
            table_crc
        ),
    );

    // Wait for /dev/smcinvoke node
    let mut node_ok = false;
    for _ in 0..20 {
        if unsafe { libc::access(SMCINVOKE_NODE.as_ptr() as *const c_char, libc::R_OK | libc::W_OK) }
            == 0
        {
            node_ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !node_ok {
        log_msg(ANDROID_LOG_ERROR, "/dev/smcinvoke not accessible");
        std::process::exit(1);
    }

    // Phase 1 (must run as root before drop_privileges):
    // Pre-dlopen listener libraries with init_sym and run their init hooks so
    // root-only nodes (/dev/ufs-bsg0, /dev/block/bootdevice/by-name/ssd,
    // /sys/power/wake_lock, GPT block devices) are opened before dropping to AID_SYSTEM.
    let mut dl_handles: Vec<*mut c_void> = vec![ptr::null_mut(); LISTENERS.len()];
    for (idx, spec) in LISTENERS.iter().enumerate() {
        let Some(init_name) = spec.init_sym else {
            continue;
        };
        let dl = unsafe { libc::dlopen(spec.lib.as_ptr() as *const c_char, libc::RTLD_NOW) };
        if dl.is_null() {
            log_msg(
                ANDROID_LOG_WARN,
                &format!("pre-init dlopen failed for {} (lid=0x{:x})", spec.name, spec.lid),
            );
            continue;
        }
        dl_handles[idx] = dl;
        let init_sym = unsafe { libc::dlsym(dl, init_name.as_ptr() as *const c_char) };
        if init_sym.is_null() {
            log_msg(
                ANDROID_LOG_WARN,
                &format!("pre-init dlsym failed for {} (lid=0x{:x})", spec.name, spec.lid),
            );
            continue;
        }
        let init_fn: InitFn = unsafe { core::mem::transmute(init_sym) };
        let ir = unsafe { init_fn() };
        if ir != 0 {
            log_msg(
                ANDROID_LOG_WARN,
                &format!(
                    "pre-init failed for {} (lid=0x{:x}) ret={}",
                    spec.name, spec.lid, ir
                ),
            );
        }
    }

    if !drop_privileges() {
        log_msg(
            ANDROID_LOG_ERROR,
            "qseecomd permission reset failed, not starting services",
        );
        std::process::exit(1);
    }

    // Open TZ client env & IRegisterListenerCBO (classId = 0x57)
    let mut client_env = MinkObject::default();
    let r = unsafe { TZCom_getClientEnvObject(&mut client_env) };
    if r != 0 || client_env.invoke.is_none() {
        log_msg(
            ANDROID_LOG_ERROR,
            &format!("TZCom_getClientEnvObject failed: {}", r),
        );
        std::process::exit(1);
    }

    let mut reg_obj = MinkObject::default();
    let mut class_id: u32 = MINK_CLASS_REGISTER_LISTENER_CBO;
    let mut args = [
        MinkArg {
            b: MinkBuf {
                ptr: &mut class_id as *mut u32 as *mut c_void,
                size: 4,
            },
        },
        MinkArg {
            o: MinkObject::default(),
        },
    ];
    let open_ret = unsafe {
        client_env.invoke.unwrap()(
            client_env.context,
            MINK_OP_OPEN,
            args.as_mut_ptr(),
            MINK_COUNTS_BI1_OO1,
        )
    };
    if open_ret == 0 {
        reg_obj = unsafe { args[1].o };
    }
    // Always release client_env
    unsafe {
        let _ = client_env.invoke.unwrap()(client_env.context, MINK_OP_RELEASE, ptr::null_mut(), 0);
    }
    if open_ret != 0 || reg_obj.invoke.is_none() {
        log_msg(
            ANDROID_LOG_ERROR,
            &format!("Open IRegisterListenerCBO(0x57) failed: {}", open_ret),
        );
        std::process::exit(1);
    }

    let heap_fd = unsafe { libc::open(DMA_HEAP_PATH.as_ptr() as *const c_char, libc::O_RDONLY | libc::O_CLOEXEC) };
    if heap_fd < 0 {
        log_msg(ANDROID_LOG_ERROR, "Failed to open /dev/dma_heap/qcom,qseecom");
        std::process::exit(1);
    }

    let mut registered = 0usize;
    let mut kept_cbos: Vec<MinkObject> = Vec::with_capacity(LISTENERS.len());

    for (idx, spec) in LISTENERS.iter().enumerate() {
        let dl = if !dl_handles[idx].is_null() {
            dl_handles[idx]
        } else {
            unsafe { libc::dlopen(spec.lib.as_ptr() as *const c_char, libc::RTLD_NOW) }
        };
        if dl.is_null() {
            log_msg(
                ANDROID_LOG_WARN,
                &format!("dlopen failed for {} (lid=0x{:x})", spec.name, spec.lid),
            );
            continue;
        }
        let disp_sym = unsafe { libc::dlsym(dl, spec.dispatch_sym.as_ptr() as *const c_char) };
        if disp_sym.is_null() {
            log_msg(
                ANDROID_LOG_WARN,
                &format!("dlsym dispatch failed for {} (lid=0x{:x})", spec.name, spec.lid),
            );
            continue;
        }

        let buf_aligned = (spec.buf_size + 4095) & !4095;
        let dmabuf_fd = alloc_dmabuf(heap_fd, buf_aligned);
        if dmabuf_fd < 0 {
            log_msg(
                ANDROID_LOG_ERROR,
                &format!("dmabuf alloc failed for {} (size={})", spec.name, buf_aligned),
            );
            continue;
        }
        let dup_fd = unsafe { libc::dup(dmabuf_fd) };
        if dup_fd < 0 {
            unsafe {
                libc::close(dmabuf_fd);
            }
            log_msg(
                ANDROID_LOG_ERROR,
                &format!("dup(dmabuf_fd) failed for {}", spec.name),
            );
            continue;
        }
        let mut mem_obj = MinkObject::default();
        let fr = unsafe { TZCom_getFdObject(dup_fd, &mut mem_obj) };
        if fr != 0 || mem_obj.invoke.is_none() {
            unsafe {
                if dup_fd >= 0 {
                    libc::close(dup_fd);
                }
                libc::close(dmabuf_fd);
            }
            log_msg(
                ANDROID_LOG_ERROR,
                &format!("TZCom_getFdObject failed for {} ret={}", spec.name, fr),
            );
            continue;
        }

        let dispatch: DispatchFn = unsafe { core::mem::transmute(disp_sym) };
        let ctx = Box::into_raw(Box::new(ListenerCboCtx {
            refs: AtomicI32::new(1),
            lid: spec.lid,
            dmabuf_fd,
            buf_size: buf_aligned,
            dispatch,
            mem_obj,
            _dl_handle: dl,
            in_flight: AtomicBool::new(false),
            first_logged: AtomicBool::new(false),
            wait_mu: Mutex::new(()),
            wait_cv: Condvar::new(),
        }));
        let cbo = MinkObject {
            invoke: Some(listener_cbo_invoke),
            context: ctx as *mut c_void,
        };

        let mut lid = spec.lid;
        let mut reg_args = [
            MinkArg {
                b: MinkBuf {
                    ptr: &mut lid as *mut u32 as *mut c_void,
                    size: 4,
                },
            },
            MinkArg { o: cbo },
            MinkArg { o: mem_obj },
        ];
        let rr = unsafe {
            reg_obj.invoke.unwrap()(
                reg_obj.context,
                MINK_OP_REGISTER,
                reg_args.as_mut_ptr(),
                MINK_COUNTS_BI1_OI2,
            )
        };
        if rr == 0 {
            registered += 1;
            kept_cbos.push(cbo);
            log_msg(
                ANDROID_LOG_INFO,
                &format!("Registered listener {} (lid=0x{:x})", spec.name, spec.lid),
            );
        } else {
            log_msg(
                ANDROID_LOG_ERROR,
                &format!(
                    "IRegisterListenerCBO_register(0x{:x}) failed, ret = {}",
                    spec.lid, rr
                ),
            );
            unsafe {
                let _ = listener_cbo_invoke(ctx as *mut c_void, MINK_OP_RELEASE, ptr::null_mut(), 0);
            }
        }
    }

    unsafe {
        libc::close(heap_fd);
    }

    if registered == 0 {
        log_msg(ANDROID_LOG_ERROR, "ERROR: listeners registration failed");
        std::process::exit(1);
    }

    unsafe {
        let _ = property_set(
            PROP_LISTENERS_REGISTERED.as_ptr() as *const c_char,
            PROP_TRUE.as_ptr() as *const c_char,
        );
    }
    log_msg(
        ANDROID_LOG_INFO,
        &format!(
            "qseecomd listeners ready ({}/{} registered)",
            registered,
            LISTENERS.len()
        ),
    );

    while !EXIT_FLAG.load(Ordering::Acquire) {
        unsafe {
            libc::pause();
        }
    }

    // Clean teardown
    for cbo in kept_cbos {
        if let Some(inv) = cbo.invoke {
            unsafe {
                let _ = inv(cbo.context, MINK_OP_RELEASE, ptr::null_mut(), 0);
            }
        }
    }
    if let Some(inv) = reg_obj.invoke {
        unsafe {
            let _ = inv(reg_obj.context, MINK_OP_RELEASE, ptr::null_mut(), 0);
        }
    }
}
