//! Pure-Rust Linux Process Execution, `memfd` + `mmap`, `SCM_RIGHTS` FD
//! passing over Unix sockets, and non-blocking `inotify` filesystem watching.
//!
//! Zero external crates: all Linux UAPI structs, syscall numbers, and libc
//! symbols are declared directly.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CString};
use std::io;
use std::mem::size_of;
use std::os::unix::io::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::ptr;

// ---------------------------------------------------------------------------
// Syscall & Linux UAPI constants (x86_64 & aarch64)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
const SYS_MEMFD_CREATE: c_long = 319;
#[cfg(target_arch = "aarch64")]
const SYS_MEMFD_CREATE: c_long = 279;

const MFD_CLOEXEC: c_uint = 0x0001;

const PROT_READ: c_int = 0x1;
const PROT_WRITE: c_int = 0x2;
const MAP_SHARED: c_int = 0x01;
const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

const SOL_SOCKET: c_int = 1;
const SCM_RIGHTS: c_int = 1;
const MSG_NOSIGNAL: c_int = 0x4000;
const MSG_CMSG_CLOEXEC: c_int = 0x4000_0000;

const EAGAIN: i32 = 11;

pub const IN_MODIFY: u32 = 0x0000_0002;
pub const IN_ATTRIB: u32 = 0x0000_0004;
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
pub const IN_MOVED_TO: u32 = 0x0000_0080;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE: u32 = 0x0000_0200;

const IN_NONBLOCK: c_int = 0x0000_0800;
const IN_CLOEXEC: c_int = 0x0008_0000;

// ---------------------------------------------------------------------------
// Socket / Ancillary / Inotify UAPI structs (64-bit Linux)
// ---------------------------------------------------------------------------

#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CMsgHdr {
    cmsg_len: usize,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct InotifyEvent {
    wd: c_int,
    mask: u32,
    cookie: u32,
    len: u32,
}

const _: () = assert!(size_of::<IoVec>() == 16);
const _: () = assert!(size_of::<MsgHdr>() == 56);
const _: () = assert!(size_of::<CMsgHdr>() == 16);
const _: () = assert!(size_of::<InotifyEvent>() == 16);

#[inline]
const fn cmsg_align(len: usize) -> usize {
    let align = size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

#[inline]
const fn cmsg_space(len: usize) -> usize {
    cmsg_align(len) + cmsg_align(size_of::<CMsgHdr>())
}

#[inline]
const fn cmsg_len(len: usize) -> usize {
    cmsg_align(size_of::<CMsgHdr>()) + len
}

// ---------------------------------------------------------------------------
// Direct libc FFI declarations (no external crates)
// ---------------------------------------------------------------------------

unsafe extern "C" {
    fn syscall(num: c_long, ...) -> c_long;
    fn ftruncate(fd: c_int, length: i64) -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
    fn sendmsg(sockfd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    fn recvmsg(sockfd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    fn inotify_init1(flags: c_int) -> c_int;
    fn inotify_add_watch(fd: c_int, pathname: *const c_char, mask: u32) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn close(fd: c_int) -> c_int;
}

// ---------------------------------------------------------------------------
// Process execution
// ---------------------------------------------------------------------------

/// Replaces the current process image with `/system/bin/fastbootd`.
///
/// Only returns on error, yielding `-errno` (matching `pulih_exec_fastbootd`).
pub fn exec_fastbootd() -> i32 {
    let err = Command::new("/system/bin/fastbootd").exec();
    -err.raw_os_error().unwrap_or(1)
}

// ---------------------------------------------------------------------------
// Anonymous shared memory (`memfd_create` + `ftruncate` + `mmap`)
// ---------------------------------------------------------------------------

/// Creates an anonymous in-memory file via `SYS_memfd_create` with `MFD_CLOEXEC`
/// and sizes it to `size` bytes with `ftruncate`.
pub fn create_memfd(name: &str, size: usize) -> Result<OwnedFd, String> {
    let c_name =
        CString::new(name).map_err(|_| "memfd name must not contain interior NUL".to_string())?;
    if size > i64::MAX as usize {
        return Err(format!("memfd size {size} exceeds off_t::MAX"));
    }

    let raw_fd = unsafe { syscall(SYS_MEMFD_CREATE, c_name.as_ptr(), MFD_CLOEXEC) };
    if raw_fd < 0 {
        return Err(format!("memfd_create('{}') failed: {}", name, io::Error::last_os_error()));
    }

    // Wrap immediately so fd is closed on any subsequent error.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd as RawFd) };
    let rc = unsafe { ftruncate(raw_fd as c_int, size as i64) };
    if rc < 0 {
        return Err(format!(
            "ftruncate(memfd '{}', {}) failed: {}",
            name,
            size,
            io::Error::last_os_error()
        ));
    }

    Ok(owned)
}

/// Maps `len` bytes of `fd` at offset 0 as `PROT_READ | PROT_WRITE` (`MAP_SHARED`).
pub fn mmap_rw(fd: RawFd, len: usize) -> Result<*mut u8, String> {
    if len == 0 {
        return Err("mmap_rw length must be > 0".to_string());
    }
    let ptr = unsafe { mmap(ptr::null_mut(), len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) };
    if ptr == MAP_FAILED {
        return Err(format!("mmap_rw(fd={}, len={}) failed: {}", fd, len, io::Error::last_os_error()));
    }
    Ok(ptr as *mut u8)
}

/// Unmaps a memory region previously returned by [`mmap_rw`].
///
/// # Safety
/// `ptr` and `len` must match an active mapping owned by the caller, and no
/// references into the mapped range may remain alive.
pub unsafe fn munmap_raw(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = unsafe { munmap(ptr as *mut c_void, len) };
    }
}

// ---------------------------------------------------------------------------
// Unix socket SCM_RIGHTS file descriptor passing
// ---------------------------------------------------------------------------

/// Sends `payload` alongside zero or more file descriptors (`SCM_RIGHTS`) over
/// Unix domain socket `sock_fd`.
pub fn send_fds(sock_fd: RawFd, payload: &[u8], fds: &[RawFd]) -> Result<usize, String> {
    let mut iov = IoVec {
        iov_base: payload.as_ptr() as *mut c_void,
        iov_len: payload.len(),
    };

    let fd_bytes = fds.len() * size_of::<RawFd>();
    let cmsg_buf_len = if fds.is_empty() { 0 } else { cmsg_space(fd_bytes) };
    let words = (cmsg_buf_len + size_of::<usize>() - 1) / size_of::<usize>();
    let mut cmsg_buf = vec![0usize; words];

    let (ctrl_ptr, ctrl_len) = if fds.is_empty() {
        (ptr::null_mut(), 0)
    } else {
        let raw_ptr = cmsg_buf.as_mut_ptr() as *mut u8;
        unsafe {
            let hdr = raw_ptr as *mut CMsgHdr;
            (*hdr).cmsg_len = cmsg_len(fd_bytes);
            (*hdr).cmsg_level = SOL_SOCKET;
            (*hdr).cmsg_type = SCM_RIGHTS;
            let data_ptr = raw_ptr.add(cmsg_align(size_of::<CMsgHdr>()));
            ptr::copy_nonoverlapping(fds.as_ptr() as *const u8, data_ptr, fd_bytes);
        }
        (raw_ptr as *mut c_void, cmsg_buf_len)
    };

    let msg = MsgHdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: ctrl_ptr,
        msg_controllen: ctrl_len,
        msg_flags: 0,
    };

    let sent = unsafe { sendmsg(sock_fd, &msg, MSG_NOSIGNAL) };
    if sent < 0 {
        return Err(format!("sendmsg(SCM_RIGHTS) failed: {}", io::Error::last_os_error()));
    }
    Ok(sent as usize)
}

/// Receives payload bytes into `buf` and up to `max_fds` file descriptors via
/// `SCM_RIGHTS` (atomically marked `FD_CLOEXEC` via `MSG_CMSG_CLOEXEC`).
pub fn recv_fds(
    sock_fd: RawFd,
    buf: &mut [u8],
    max_fds: usize,
) -> Result<(usize, Vec<OwnedFd>), String> {
    let mut iov = IoVec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: buf.len(),
    };

    let cmsg_buf_len = if max_fds == 0 {
        0
    } else {
        cmsg_space(max_fds * size_of::<RawFd>())
    };
    let words = (cmsg_buf_len + size_of::<usize>() - 1) / size_of::<usize>();
    let mut cmsg_buf = vec![0usize; words];

    let mut msg = MsgHdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: if cmsg_buf_len == 0 {
            ptr::null_mut()
        } else {
            cmsg_buf.as_mut_ptr() as *mut c_void
        },
        msg_controllen: cmsg_buf_len,
        msg_flags: 0,
    };

    let n = unsafe { recvmsg(sock_fd, &mut msg, MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(format!("recvmsg(SCM_RIGHTS) failed: {}", io::Error::last_os_error()));
    }

    let mut received = Vec::new();
    let total_ctrl = msg.msg_controllen.min(cmsg_buf_len);
    let ctrl_base = cmsg_buf.as_ptr() as *const u8;
    let mut offset = 0usize;

    while offset + size_of::<CMsgHdr>() <= total_ctrl {
        let hdr = unsafe { ptr::read_unaligned(ctrl_base.add(offset) as *const CMsgHdr) };
        if hdr.cmsg_len < size_of::<CMsgHdr>() || offset + hdr.cmsg_len > total_ctrl {
            break;
        }
        if hdr.cmsg_level == SOL_SOCKET && hdr.cmsg_type == SCM_RIGHTS {
            let hdr_aligned = cmsg_align(size_of::<CMsgHdr>());
            let data_len = hdr.cmsg_len.saturating_sub(hdr_aligned);
            let count = data_len / size_of::<RawFd>();
            let data_ptr = unsafe { ctrl_base.add(offset + hdr_aligned) };
            for i in 0..count {
                let fd = unsafe {
                    ptr::read_unaligned(data_ptr.add(i * size_of::<RawFd>()) as *const RawFd)
                };
                if fd >= 0 {
                    received.push(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
        }
        let step = cmsg_align(hdr.cmsg_len);
        if step == 0 {
            break;
        }
        offset += step;
    }

    Ok((n as usize, received))
}

// ---------------------------------------------------------------------------
// Non-blocking Linux inotify watcher
// ---------------------------------------------------------------------------

/// Non-blocking `inotify` watcher (`IN_NONBLOCK | IN_CLOEXEC`).
pub struct InotifyWatcher {
    fd: RawFd,
    watches: HashMap<c_int, String>,
}

impl InotifyWatcher {
    /// Creates a new `InotifyWatcher` using `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)`.
    pub fn new() -> Result<Self, String> {
        let fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
        if fd < 0 {
            return Err(format!("inotify_init1 failed: {}", io::Error::last_os_error()));
        }
        Ok(Self {
            fd,
            watches: HashMap::new(),
        })
    }

    /// Registers a watch on `path` with the given `inotify` event `mask`.
    pub fn add_watch(&mut self, path: &str, mask: u32) -> Result<i32, String> {
        let c_path = CString::new(path)
            .map_err(|_| "inotify watch path must not contain interior NUL".to_string())?;
        let wd = unsafe { inotify_add_watch(self.fd, c_path.as_ptr(), mask) };
        if wd < 0 {
            return Err(format!(
                "inotify_add_watch('{}') failed: {}",
                path,
                io::Error::last_os_error()
            ));
        }
        self.watches.insert(wd, path.to_string());
        Ok(wd)
    }

    /// Returns the underlying `inotify` file descriptor.
    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    /// Drains all currently queued `inotify` events without blocking, returning
    /// the affected filenames (or the watched path when an event carries no name).
    pub fn poll_changed(&mut self) -> Vec<String> {
        let mut changed = Vec::new();
        let mut aligned_buf = [0u64; 512]; // 4096 bytes, 8-byte aligned
        let buf_ptr = aligned_buf.as_mut_ptr() as *mut u8;
        let buf_len = aligned_buf.len() * size_of::<u64>();

        loop {
            let n = unsafe { read(self.fd, buf_ptr as *mut c_void, buf_len) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EAGAIN) {
                    break;
                }
                break;
            }
            if n == 0 {
                break;
            }

            let total = n as usize;
            let mut offset = 0usize;
            while offset + size_of::<InotifyEvent>() <= total {
                let ev = unsafe { ptr::read_unaligned(buf_ptr.add(offset) as *const InotifyEvent) };
                let name_start = offset + size_of::<InotifyEvent>();
                let name_len = ev.len as usize;
                let record_end = name_start.saturating_add(name_len);
                if record_end > total {
                    break;
                }

                if name_len > 0 {
                    let slice = unsafe { std::slice::from_raw_parts(buf_ptr.add(name_start), name_len) };
                    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                    if end > 0 {
                        changed.push(String::from_utf8_lossy(&slice[..end]).into_owned());
                    }
                } else if let Some(watched) = self.watches.get(&ev.wd) {
                    changed.push(watched.clone());
                }

                offset = record_end;
            }
        }

        changed
    }
}

impl Drop for InotifyWatcher {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn memfd_mmap_and_scm_rights_roundtrip() {
        const SIZE: usize = 4096;
        let mfd = create_memfd("pulih_test_shm", SIZE).expect("create_memfd failed");

        // Map and write magic bytes into the memfd.
        let ptr_w = mmap_rw(mfd.as_raw_fd(), SIZE).expect("mmap_rw writer failed");
        let magic = b"PULIH_PURE_RUST_SHM_OK";
        unsafe {
            ptr::copy_nonoverlapping(magic.as_ptr(), ptr_w, magic.len());
            munmap_raw(ptr_w, SIZE);
        }

        // Pass the memfd over a UnixStream::pair() via SCM_RIGHTS.
        let (tx, rx) = UnixStream::pair().expect("UnixStream::pair failed");
        let payload = b"FRAME_READY";
        let sent = send_fds(tx.as_raw_fd(), payload, &[mfd.as_raw_fd()]).expect("send_fds failed");
        assert_eq!(sent, payload.len());

        let mut recv_buf = [0u8; 64];
        let (recvd, fds) = recv_fds(rx.as_raw_fd(), &mut recv_buf, 4).expect("recv_fds failed");
        assert_eq!(&recv_buf[..recvd], payload);
        assert_eq!(fds.len(), 1);

        // Map the received FD and verify the magic bytes are identical.
        let ptr_r = mmap_rw(fds[0].as_raw_fd(), SIZE).expect("mmap_rw reader failed");
        let read_back = unsafe { std::slice::from_raw_parts(ptr_r, magic.len()).to_vec() };
        unsafe {
            munmap_raw(ptr_r, SIZE);
        }
        assert_eq!(read_back.as_slice(), magic);
    }

    #[test]
    fn inotify_watcher_detects_file_creation() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "pulih_inotify_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).expect("create temp dir");

        let mut watcher = InotifyWatcher::new().expect("InotifyWatcher::new");
        watcher
            .add_watch(tmp_dir.to_str().unwrap(), IN_CREATE | IN_CLOSE_WRITE)
            .expect("add_watch");

        assert!(watcher.poll_changed().is_empty());

        let probe = tmp_dir.join("hello.bin");
        std::fs::write(&probe, b"abc").expect("write probe file");

        let events = watcher.poll_changed();
        assert!(
            events.iter().any(|name| name == "hello.bin"),
            "expected 'hello.bin' in inotify events, got: {:?}",
            events
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
