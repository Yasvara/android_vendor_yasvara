// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Non-blocking Qualcomm GENI UART (`/dev/ttyHS0`) transport driver.
//!
//! Implements bit-exact `termios2` arbitrary baudrate configuration
//! (`TCGETS2`/`TCSETSW2`/`BOTHER` up to 8,000,000 bps for Orne WCN7750 and
//! 3,200,000 bps for Hamilton WCN7850), hardware RTS/CTS flow control,
//! balanced GENI PM clock voting (`0x54ED`/`0x54EE`), and `SocRxDWakeup`.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

#[cfg(target_env = "gnu")]
type IoctlReq = libc::c_ulong;
#[cfg(not(target_env = "gnu"))]
type IoctlReq = libc::c_int;

pub const BT_UART_DEV_PATH: &CStr = c"/dev/ttyHS0";

/// Qualcomm GENI serial driver ioctls (`include/uapi/linux/msm_geni_serial.h`).
pub const MSM_GENI_SERIAL_TIOCFAULT: IoctlReq = 0x54ECu32 as IoctlReq;
pub const MSM_GENI_SERIAL_TIOCPMGET: IoctlReq = 0x54EDu32 as IoctlReq;
pub const MSM_GENI_SERIAL_TIOCPMPUT: IoctlReq = 0x54EEu32 as IoctlReq;
pub const MSM_GENI_SERIAL_TIOCPMACT: IoctlReq = 0x54EFu32 as IoctlReq;

/// Standard Linux serial & `termios2` ioctls (`asm-generic/ioctls.h`).
const IOCTL_TIOCMGET: IoctlReq = 0x5415u32 as IoctlReq;
const IOCTL_TIOCMSET: IoctlReq = 0x5418u32 as IoctlReq;
const IOCTL_TCGETS2: IoctlReq = 0x802C_542Au32 as IoctlReq;
const IOCTL_TCSETS2: IoctlReq = 0x402C_542Bu32 as IoctlReq;
const IOCTL_TCSETSW2: IoctlReq = 0x402C_542Cu32 as IoctlReq;

const TIOCM_RTS: u32 = 0x0004;
const BOTHER: u32 = 0x1000;
const CBAUD_MASK: u32 = 0x100F;
const CIBAUD_MASK: u32 = 0x100F << 16;
const CRTSCTS_BIT: u32 = 0x8000_0000;
const CS8_BIT: u32 = 0x0030;
const CSIZE_MASK: u32 = 0x0030;
const CSTOPB_BIT: u32 = 0x0040;
const CREAD_BIT: u32 = 0x0080;
const PARENB_BIT: u32 = 0x0100;
const CLOCAL_BIT: u32 = 0x0800;

/// Exact Linux kernel `struct termios2` layout (44 bytes on AArch64 & x86_64).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Termios2 {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 19],
    c_ispeed: u32,
    c_ospeed: u32,
}

const _: () = assert!(core::mem::size_of::<Termios2>() == 44);

/// Maps a Qualcomm vendor baudrate code (`0xFC48`) to bitrate in bps.
#[inline]
pub const fn baud_code_to_bps(code: u8) -> Option<u32> {
    match code {
        0x00 => Some(115_200),
        0x01 => Some(57_600),
        0x02 => Some(38_400),
        0x03 => Some(19_200),
        0x04 => Some(9_600),
        0x05 => Some(230_400),
        0x07 => Some(460_800),
        0x0A => Some(921_600),
        0x0B => Some(1_000_000),
        0x0D => Some(2_000_000),
        0x0E => Some(3_000_000),
        0x0F => Some(4_000_000),
        0x11 => Some(3_200_000),
        0x15 => Some(8_000_000),
        0x16 => Some(2_400),
        0x17 => Some(1_500_000),
        _ => None,
    }
}

/// Owned handle to `/dev/ttyHS0` with tracked GENI clock refcount & active baudrate.
pub struct UartPort {
    fd: OwnedFd,
    clock_voted_on: bool,
    current_bps: u32,
}

impl UartPort {
    /// Opens `/dev/ttyHS0` non-blocking, votes GENI UART clock ON, configures
    /// raw 8N1 115200 bps with hardware flow control (`CRTSCTS`), flushes buffers,
    /// and asserts RTS (`FLOW_ON`).
    pub fn open() -> io::Result<Self> {
        // SAFETY: `BT_UART_DEV_PATH` is a valid static NUL-terminated CStr.
        let raw = unsafe {
            libc::open(
                BT_UART_DEV_PATH.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly opened valid descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut port = Self { fd, clock_voted_on: false, current_bps: 115_200 };

        port.vote_clock_on()?;
        port.configure_raw(115_200, true)?;
        port.flush_both();
        port.set_flow_control(true)?;
        Ok(port)
    }

    #[inline(always)]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    #[inline(always)]
    pub fn current_bps(&self) -> u32 {
        self.current_bps
    }

    /// Votes Qualcomm GENI serial clock ON (`MSM_GENI_SERIAL_TIOCPMGET = 0x54ED`).
    /// Idempotent to preserve balanced kernel `pm_runtime` refcounts.
    pub fn vote_clock_on(&mut self) -> io::Result<()> {
        if self.clock_voted_on {
            return Ok(());
        }
        loop {
            // SAFETY: `TIOCPMGET` takes 0 arg.
            let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), MSM_GENI_SERIAL_TIOCPMGET, 0usize) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                // Some kernels return ENOTTY on non-GENI PTYs; only fail on real errors.
                if err.raw_os_error() != Some(libc::ENOTTY) {
                    return Err(err);
                }
            }
            break;
        }
        self.clock_voted_on = true;
        Ok(())
    }

    /// Votes Qualcomm GENI serial clock OFF (`MSM_GENI_SERIAL_TIOCPMPUT = 0x54EE`).
    /// Idempotent to prevent underflowing kernel `pm_runtime` refcounts.
    ///
    /// Keeps `clock_voted_on = true` on transient errors (`EAGAIN`/`EINTR`) so
    /// callers, shutdown cleanup, and `Drop` retry instead of leaking kernel
    /// `ioctl_count` / `runtime_usage`.
    pub fn vote_clock_off(&mut self) -> io::Result<()> {
        if !self.clock_voted_on {
            return Ok(());
        }
        // SAFETY: `TIOCPMPUT` takes 0 arg.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), MSM_GENI_SERIAL_TIOCPMPUT, 0usize) };
        if rc == 0 {
            self.clock_voted_on = false;
            return Ok(());
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOTTY) => {
                self.clock_voted_on = false;
                Ok(())
            }
            // Kernel returns -EPERM when RPM is already suspended/disabled or ioctl_count == 0.
            Some(libc::EPERM) => {
                self.clock_voted_on = false;
                Err(err)
            }
            _ => Err(err),
        }
    }

    /// Retries `vote_clock_off()` briefly on transient `EAGAIN`/`EINTR` (e.g., while
    /// GENI UART waits for an in-flight transfer to drain during teardown).
    pub fn vote_clock_off_with_retry(
        &mut self,
        max_attempts: usize,
        delay: Duration,
    ) -> io::Result<()> {
        let attempts = max_attempts.max(1);
        for attempt in 0..attempts {
            match self.vote_clock_off() {
                Ok(()) => return Ok(()),
                Err(e)
                    if (e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::Interrupted)
                        && attempt + 1 < attempts =>
                {
                    std::thread::sleep(delay);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Queries `MSM_GENI_SERIAL_TIOCFAULT` (`0x54EC`) for crash diagnostics.
    pub fn check_fault_code(&self) -> i32 {
        // SAFETY: `TIOCFAULT` takes 0 arg.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), MSM_GENI_SERIAL_TIOCFAULT, 0usize) };
        if rc < 0 { 0x51 } else { rc.saturating_add(0x51) }
    }

    /// Configures raw 8N1 UART parameters and arbitrary baudrate via `TCGETS2`/`TCSETS2`.
    pub fn configure_raw(&mut self, bps: u32, hw_flow: bool) -> io::Result<()> {
        let mut t2 = Termios2::default();
        // SAFETY: `t2` is a valid 44-byte `struct termios2`.
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), IOCTL_TCGETS2, &mut t2) } < 0 {
            return Err(io::Error::last_os_error());
        }
        t2.c_iflag = 0;
        t2.c_oflag = 0;
        t2.c_lflag = 0;
        t2.c_cflag &= !(CSIZE_MASK | PARENB_BIT | CSTOPB_BIT | CBAUD_MASK | CIBAUD_MASK | CRTSCTS_BIT);
        t2.c_cflag |= CS8_BIT | CLOCAL_BIT | CREAD_BIT | BOTHER;
        if hw_flow {
            t2.c_cflag |= CRTSCTS_BIT;
        }
        // VMIN = 1 (offset 6), VTIME = 0 (offset 5)
        t2.c_cc[5] = 0;
        t2.c_cc[6] = 1;
        t2.c_ispeed = bps;
        t2.c_ospeed = bps;

        // SAFETY: `t2` is a valid initialized `struct termios2`.
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), IOCTL_TCSETS2, &t2) } < 0 {
            return Err(io::Error::last_os_error());
        }
        self.current_bps = bps;
        Ok(())
    }

    /// Switches host UART baudrate with output drain (`TCSETSW2` + `BOTHER`),
    /// matching `HciUartTransport::SetBaudRate`, then verifies via `TCGETS2`.
    pub fn set_baudrate(&mut self, bps: u32) -> io::Result<()> {
        let mut t2 = Termios2::default();
        // SAFETY: `t2` is a valid 44-byte `struct termios2`.
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), IOCTL_TCGETS2, &mut t2) } < 0 {
            return Err(io::Error::last_os_error());
        }
        t2.c_cflag &= !(CBAUD_MASK | CIBAUD_MASK);
        t2.c_cflag |= BOTHER | CRTSCTS_BIT;
        t2.c_ispeed = bps;
        t2.c_ospeed = bps;

        // SAFETY: `TCSETSW2` drains TX shift register before switching clock divider.
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), IOCTL_TCSETSW2, &t2) } < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut verify = Termios2::default();
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), IOCTL_TCGETS2, &mut verify) } == 0 {
            if verify.c_ospeed != bps {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("UART baudrate mismatch: actual={} expected={}", verify.c_ospeed, bps),
                ));
            }
        }
        self.current_bps = bps;
        Ok(())
    }

    /// Asserts (`on = true`, `TIOCM_RTS`) or deasserts (`on = false`) hardware RTS flow control,
    /// matching `HciUartTransport::Ioctl(FLOW_ON/FLOW_OFF)`.
    pub fn set_flow_control(&self, on: bool) -> io::Result<()> {
        let mut mctl: u32 = 0;
        // SAFETY: `TIOCMGET` writes modem line bits into `mctl`.
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), IOCTL_TIOCMGET, &mut mctl) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if on {
            mctl |= TIOCM_RTS;
        } else {
            mctl &= !TIOCM_RTS;
        }
        // SAFETY: `TIOCMSET` updates RTS line state.
        if unsafe { libc::ioctl(self.fd.as_raw_fd(), IOCTL_TIOCMSET, &mctl) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Drains kernel UART TX buffer (`tcdrain`).
    pub fn drain_tx(&self) {
        // SAFETY: `self.fd` is an open tty descriptor.
        let _ = unsafe { libc::tcdrain(self.fd.as_raw_fd()) };
    }

    /// Flushes both RX and TX UART FIFOs (`TCIOFLUSH`).
    pub fn flush_both(&self) {
        // SAFETY: `self.fd` is an open tty descriptor.
        let _ = unsafe { libc::tcflush(self.fd.as_raw_fd(), libc::TCIOFLUSH) };
    }

    /// Executes `HciUartTransport::SocRxDWakeup`: flow off -> 38400 bps -> write `0x00`
    /// break pulse -> restore `target_bps` -> flow on.
    pub fn rxd_wakeup(&mut self, target_bps: u32) -> io::Result<()> {
        self.set_flow_control(false)?;
        self.set_baudrate(38_400)?;
        let zero = [0x00u8; 1];
        let _ = self.write_all_timeout(&zero, Duration::from_millis(50));
        self.drain_tx();
        self.set_baudrate(target_bps)?;
        self.set_flow_control(true)?;
        Ok(())
    }

    /// Resets host UART back to 115200 bps cleanly (`ResetHostBaudRate`) before SSR/close.
    pub fn reset_to_boot_baud(&mut self) {
        let _ = self.set_flow_control(true);
        self.flush_both();
        let _ = self.configure_raw(115_200, true);
    }

    /// Non-blocking single `read()` syscall into `buf`.
    #[inline]
    pub fn read_nonblock(&self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `buf` is valid writable memory of length `buf.len()`.
        let n = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    /// Non-blocking single `write()` syscall from `buf`.
    #[inline]
    pub fn write_nonblock(&self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: `buf` is valid readable memory of length `buf.len()`.
        let n = unsafe {
            libc::write(
                self.fd.as_raw_fd(),
                buf.as_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    /// Writes `buf` completely using `poll(POLLOUT)` with a bounded timeout (used during
    /// bringup/teardown and single-byte IBS writes — zero unbounded hangs).
    pub fn write_all_timeout(&self, mut buf: &[u8], timeout: Duration) -> io::Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        while !buf.is_empty() {
            match self.write_nonblock(buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "UART write returned 0 bytes",
                    ));
                }
                Ok(n) => buf = &buf[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let rem = deadline.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "UART TX write timed out",
                        ));
                    }
                    let mut pfd = libc::pollfd {
                        fd: self.fd.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let ms = rem.as_millis().min(i32::MAX as u128) as libc::c_int;
                    // SAFETY: valid single `pollfd`.
                    let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
                    if rc < 0 {
                        let pe = io::Error::last_os_error();
                        if pe.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(pe);
                    }
                    if rc == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "UART TX poll timed out",
                        ));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Reads exact `buf.len()` bytes using `poll(POLLIN)` with a bounded timeout (bringup only).
    pub fn read_exact_timeout(&self, mut buf: &mut [u8], timeout: Duration) -> io::Result<()> {
        let deadline = std::time::Instant::now() + timeout;
        while !buf.is_empty() {
            match self.read_nonblock(buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "UART EOF during bringup read",
                    ));
                }
                Ok(n) => buf = &mut buf[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let rem = deadline.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "UART RX read timed out",
                        ));
                    }
                    let mut pfd = libc::pollfd {
                        fd: self.fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let ms = rem.as_millis().min(i32::MAX as u128) as libc::c_int;
                    // SAFETY: valid single `pollfd`.
                    let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
                    if rc < 0 {
                        let pe = io::Error::last_os_error();
                        if pe.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(pe);
                    }
                    if rc == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "UART RX poll timed out",
                        ));
                    }
                    if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "UART hangup/error during bringup",
                        ));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl Drop for UartPort {
    fn drop(&mut self) {
        if self.clock_voted_on {
            let _ = self.vote_clock_off_with_retry(5, Duration::from_millis(10));
        }
    }
}
