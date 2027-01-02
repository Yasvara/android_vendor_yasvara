// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! FastRPC / AEE error codes and Linux `errno` translation.
//!
//! Matches Qualcomm's `AEEStdErr.h` ABI expected by `adsprpcd`, `cdsprpcd`,
//! `sscrpcd`, camera/QNN/SNPE stubs, and Hexagon DSP skeletons.

pub const AEE_SUCCESS: i32 = 0;
pub const AEE_EUNKNOWN: i32 = -1;
pub const AEE_EFAILED: i32 = 0x001;
pub const AEE_ENOMEMORY: i32 = 0x002;
pub const AEE_ECLASSNOTSUPPORT: i32 = 0x003;
pub const AEE_EVERSIONNOTSUPPORT: i32 = 0x004;
pub const AEE_EALREADYLOADED: i32 = 0x005;
pub const AEE_EUNABLETOLOAD: i32 = 0x006;
pub const AEE_EUNABLETOUNLOAD: i32 = 0x007;
pub const AEE_EBADSTATE: i32 = 0x00D;
pub const AEE_EBADPARM: i32 = 0x00E;
pub const AEE_ESCHEMENOTSUPPORTED: i32 = 0x00F;
pub const AEE_EBADITEM: i32 = 0x010;
pub const AEE_EINVALIDFORMAT: i32 = 0x011;
pub const AEE_EUNSUPPORTED: i32 = 0x014;
pub const AEE_EPRIVLEVEL: i32 = 0x015;
pub const AEE_ERESOURCENOTFOUND: i32 = 0x016;
pub const AEE_EALREADY: i32 = 0x01A;
pub const AEE_EMEMPTR: i32 = 0x01D;
pub const AEE_EITEMBUSY: i32 = 0x020;
pub const AEE_EBUFFERTOOSMALL: i32 = 0x026;
pub const AEE_ENOSUCH: i32 = 0x027;
pub const AEE_ENOTALLOWED: i32 = 0x02B;
pub const AEE_EBADHANDLE: i32 = 0x02C;
pub const AEE_EOUTOFHANDLES: i32 = 0x02D;
pub const AEE_EINTERRUPTED: i32 = 0x02E;
pub const AEE_ENOMORE: i32 = 0x02F;
pub const AEE_EREADONLY: i32 = 0x031;

pub const AEE_EINVALIDDOMAIN: i32 = 0x039;
pub const AEE_EINVALIDFD: i32 = 0x03A;
pub const AEE_EINVALIDDEVICE: i32 = 0x03B;
pub const AEE_EINVALIDMODE: i32 = 0x03C;
pub const AEE_EINVALIDPROCNAME: i32 = 0x03D;
pub const AEE_ENOSUCHMOD: i32 = 0x03E;
pub const AEE_ENOSUCHSYMBOL: i32 = 0x042;
pub const AEE_ENOSUCHFILE: i32 = 0x045;
pub const AEE_ENOSUCHHANDLE: i32 = 0x046;
pub const AEE_ENOSUCHSTREAM: i32 = 0x047;
pub const AEE_ENOSUCHMAP: i32 = 0x048;
pub const AEE_EBADDOMAIN: i32 = 0x04B;
pub const AEE_EBADOFFSET: i32 = 0x04C;
pub const AEE_EBADSIZE: i32 = 0x04D;
pub const AEE_EBADPERMS: i32 = 0x04E;
pub const AEE_EBADFD: i32 = 0x04F;
pub const AEE_EIOCTL: i32 = 0x056;
pub const AEE_EFOPEN: i32 = 0x057;
pub const AEE_EFGETS: i32 = 0x058;
pub const AEE_EFFLUSH: i32 = 0x059;
pub const AEE_EFCLOSE: i32 = 0x05A;
pub const AEE_EEOF: i32 = 0x05B;
pub const AEE_EFREAD: i32 = 0x05C;
pub const AEE_EFWRITE: i32 = 0x05D;
pub const AEE_EFGETPOS: i32 = 0x05E;
pub const AEE_EFSETPOS: i32 = 0x05F;
pub const AEE_EFTELL: i32 = 0x060;
pub const AEE_EFSEEK: i32 = 0x061;
pub const AEE_EFLEN: i32 = 0x062;
pub const AEE_EGETENV: i32 = 0x063;
pub const AEE_ESETENV: i32 = 0x064;
pub const AEE_EMMAP: i32 = 0x065;
pub const AEE_ENORPCMEMORY: i32 = 0x068;
pub const AEE_ENOTINITIALIZED: i32 = 0x06B;
pub const AEE_EUNSUPPORTEDAPI: i32 = 0x06C;
pub const AEE_EUNPACK: i32 = 0x06D;
pub const AEE_EPOLL: i32 = 0x06E;
pub const AEE_EEVENTREAD: i32 = 0x06F;
pub const AEE_EMAXBUFS: i32 = 0x070;
pub const AEE_EINVARGS: i32 = 0x071;
pub const AEE_EDEVICENOTFOUND: i32 = 0x072;

pub const AEE_ECONNRESET: i32 = 104;
pub const AEE_EWOULDBLOCK: i32 = 516;

/// High-bit AEE remote/transport error prefix (`0x8000_0400`).
pub const AEE_EOFFSET_HIGH: u32 = 0x8000_0400;
/// `AEE_ECONNREFUSED` (`0x8000040d`): signals daemon that FastRPC driver is disabled.
pub const AEE_ECONNREFUSED: i32 = (AEE_EOFFSET_HIGH | 0x00d) as i32;
pub const AEE_EUNSUPPORTED_HIGH: i32 = (AEE_EOFFSET_HIGH | 0x014) as i32;

/// Linux errno constants (consistent across aarch64 & x86_64 Linux).
pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const EBADF: i32 = 9;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EFAULT: i32 = 14;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const ENODEV: i32 = 19;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const ENOTTY: i32 = 25;
pub const EPIPE: i32 = 32;
pub const ENOSYS: i32 = 38;
pub const EOPNOTSUPP: i32 = 95;
pub const ECONNRESET_ERRNO: i32 = 104;
pub const ETIMEDOUT: i32 = 110;
pub const ECONNREFUSED_ERRNO: i32 = 111;
pub const EHOSTDOWN: i32 = 112;
pub const EALREADY_ERRNO: i32 = 114;

/// Translate a positive Linux `errno` into the closest FastRPC AEE error code.
#[inline]
pub const fn aee_from_errno(errno: i32) -> i32 {
    match errno {
        0 => AEE_SUCCESS,
        EPERM | EACCES => AEE_EPRIVLEVEL,
        ENOENT => AEE_ENOSUCHFILE,
        EINTR => AEE_EINTERRUPTED,
        EBADF => AEE_EBADFD,
        EAGAIN => AEE_EWOULDBLOCK,
        ENOMEM => AEE_ENOMEMORY,
        EFAULT => AEE_EMEMPTR,
        EBUSY => AEE_EITEMBUSY,
        ENODEV => AEE_EINVALIDDEVICE,
        EINVAL => AEE_EBADPARM,
        ENOTTY | ENOSYS | EOPNOTSUPP => AEE_EUNSUPPORTEDAPI,
        EPIPE | ECONNRESET_ERRNO | EHOSTDOWN => AEE_ECONNRESET,
        ECONNREFUSED_ERRNO => AEE_ECONNREFUSED,
        EALREADY_ERRNO => AEE_EALREADY,
        _ => AEE_EFAILED,
    }
}
