// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Safe RAII wrapper over `/dev/btpower` kernel driver ioctls.
//!
//! Bit-exact ioctl numbers verified against:
//! `src/kernel/xiaomi/sm8735-modules/qcom/opensource/bt-kernel/include/btpower.h`
//! and `PowerManager` in `android.hardware.bluetooth@1.0-impl-qti.so`.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::patch::SocType;

#[cfg(target_env = "gnu")]
type IoctlReq = libc::c_ulong;
#[cfg(not(target_env = "gnu"))]
type IoctlReq = libc::c_int;

pub const BTPOWER_DEV_PATH: &CStr = c"/dev/btpower";
pub const BTFMCODEC_DEV_PATH: &CStr = c"/dev/btfmcodec_dev";

pub const BT_CMD_SLIM_TEST: IoctlReq = 0xBFACu32 as IoctlReq;
pub const BT_CMD_PWR_CTRL: IoctlReq = 0xBFADu32 as IoctlReq;
pub const BT_CMD_CHIPSET_VERS: IoctlReq = 0xBFAEu32 as IoctlReq;
pub const BT_CMD_GET_CHIPSET_ID: IoctlReq = 0xBFAFu32 as IoctlReq;
pub const BTM_CP_UPDATE: IoctlReq = 0xBFAFu32 as IoctlReq;
pub const BT_CMD_CHECK_SW_CTRL: IoctlReq = 0xBFB0u32 as IoctlReq;
pub const BT_CMD_GETVAL_POWER_SRCS: IoctlReq = 0xBFB1u32 as IoctlReq;
pub const BT_CMD_FMD_OPERATION: IoctlReq = 0xBFB2u32 as IoctlReq;
pub const BT_CMD_SET_IPA_TCS_INFO: IoctlReq = 0xBFC0u32 as IoctlReq;
pub const BT_CMD_KERNEL_PANIC: IoctlReq = 0xBFC1u32 as IoctlReq;

pub const POWER_DISABLE: libc::c_ulong = 0;
pub const POWER_ENABLE: libc::c_ulong = 1;
pub const POWER_RETENTION: libc::c_ulong = 2;

pub const FMD_OP_ENABLE: u8 = 0;
pub const FMD_OP_DISABLE: u8 = 1;
pub const FMD_OP_UPDATE_SOC_VER: u8 = 2;

/// Exact C ABI for `BT_CMD_FMD_OPERATION` (`0xBFB2`, 6 bytes, align 2).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FmdOperationStruct {
    pub fmd_operation: u8,
    pub soc_fw_ver: u8,
    pub reboot_status: i16,
    pub fmd_cycles: i16,
}

const _: () = assert!(core::mem::size_of::<FmdOperationStruct>() == 6);

/// Owned handle to `/dev/btpower` ensuring deterministic FD closure on drop.
pub struct BtPower {
    fd: OwnedFd,
    powered: bool,
}

impl BtPower {
    /// Opens `/dev/btpower` with `O_RDWR | O_NOCTTY | O_CLOEXEC`.
    pub fn open() -> io::Result<Self> {
        // SAFETY: `BTPOWER_DEV_PATH` is a valid static NUL-terminated CStr.
        let raw = unsafe {
            libc::open(
                BTPOWER_DEV_PATH.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly opened valid file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self { fd, powered: false })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Queries the kernel Device Tree chipset string (`BT_CMD_GET_CHIPSET_ID = 0xBFAF`),
    /// e.g. `"qcom,wcn7750-bt"` on Poco F7 (`onyx`).
    pub fn get_chipset_id(&self) -> io::Result<String> {
        let mut buf = [0u8; 32];
        // SAFETY: `buf` is a 32-byte writable buffer as expected by `btpower.c`.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), BT_CMD_GET_CHIPSET_ID, buf.as_mut_ptr()) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        Ok(String::from_utf8_lossy(&buf[..nul]).into_owned())
    }

    /// Detects the active Qualcomm Bluetooth SoC via `/dev/btpower` `0xBFAF`.
    pub fn detect_soc(&self) -> SocType {
        match self.get_chipset_id() {
            Ok(id) => SocType::from_chipset_id(&id),
            Err(_) => SocType::Orne,
        }
    }

    /// Controls BT controller power rails & reset GPIO (`BT_CMD_PWR_CTRL = 0xBFAD`).
    /// Returns kernel `power_states` bitmask (`0=IDLE, 1=BT_ON, 2=UWB_ON, 3=ALL`).
    pub fn set_power(&mut self, enable: bool, retention: bool) -> io::Result<i32> {
        let arg = if retention {
            POWER_RETENTION
        } else if enable {
            POWER_ENABLE
        } else {
            POWER_DISABLE
        };
        // SAFETY: `BT_CMD_PWR_CTRL` takes an integer power state value directly.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), BT_CMD_PWR_CTRL, arg) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        self.powered = enable || retention;
        Ok(rc)
    }

    /// Cleanly power-cycles the Bluetooth SoC (OFF -> settle 10 ms -> ON),
    /// matching `PowerManager::SetPower` rail discharge stability on rapid OFF->ON toggles.
    pub fn power_cycle_on(&mut self) -> io::Result<i32> {
        let _ = self.set_power(false, false);
        std::thread::sleep(std::time::Duration::from_millis(10));
        self.set_power(true, false)
    }

    /// Reports the 32-bit `soc_ver` queried from `PatchVerReq` to `btpower` (`0xBFAE`).
    pub fn send_soc_version(&self, soc_ver: u32) -> io::Result<()> {
        // SAFETY: `BT_CMD_CHIPSET_VERS` takes `(unsigned long)soc_ver` directly.
        let rc = unsafe {
            libc::ioctl(self.fd.as_raw_fd(), BT_CMD_CHIPSET_VERS, soc_ver as libc::c_ulong)
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Queries optional `sw_ctrl` GPIO status (`BT_CMD_CHECK_SW_CTRL = 0xBFB0`).
    pub fn check_sw_ctrl(&self) -> io::Result<i32> {
        let mut val: libc::c_int = 0;
        // SAFETY: `val` is a valid writable `int` pointer.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), BT_CMD_CHECK_SW_CTRL, &mut val) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(val)
    }

    /// Notifies `btpower` of Powered-Off Finder (FMD) operations (`BT_CMD_FMD_OPERATION = 0xBFB2`).
    pub fn notify_fmd(&self, op: u8, soc_fw_ver: u8) -> io::Result<()> {
        let mut req = FmdOperationStruct {
            fmd_operation: op,
            soc_fw_ver,
            reboot_status: 0,
            fmd_cycles: 0,
        };
        // SAFETY: `req` is `#[repr(C)]` 6 bytes matching kernel `struct fmdOperationStruct`.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), BT_CMD_FMD_OPERATION, &mut req) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Marks whether Drop should power off the chip (cleared when retaining power for FMD).
    pub fn set_retain_on_drop(&mut self, retain: bool) {
        if retain {
            self.powered = false;
        }
    }
}

impl Drop for BtPower {
    fn drop(&mut self) {
        if self.powered {
            let _ = self.set_power(false, false);
        }
    }
}

/// Synchronizes Connectivity Proxy (XPAN/BTADV) support flag with `/dev/btfmcodec_dev`
/// via `BTM_CP_UPDATE` (`0xBFAF`), matching `isCpsupported()` in stock
/// `android.hardware.bluetooth@aidl-service-qti`.
///
/// Without clearing `is_cp_supported` (which defaults to `true` in `btfm_codec.c`),
/// `btfmswr_slave` stalls every A2DP/SCO offload start for 5 seconds waiting for an
/// absent XPAN audio manager (`btfmcodec_hwep_prepare: -110`).
pub fn sync_btfmcodec_cp_support(cp_supported: bool) -> io::Result<()> {
    // SAFETY: `BTFMCODEC_DEV_PATH` is a valid static NUL-terminated CStr.
    let raw = unsafe {
        libc::open(
            BTFMCODEC_DEV_PATH.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let arg: libc::c_ulong = if cp_supported { 1 } else { 0 };
    // SAFETY: `BTM_CP_UPDATE` takes an integer flag `(unsigned long)(0 | 1)` directly.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), BTM_CP_UPDATE, arg) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
