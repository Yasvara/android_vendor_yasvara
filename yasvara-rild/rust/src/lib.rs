#![cfg_attr(all(not(test), feature = "standalone"), no_std)]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

pub mod ffi;
pub mod indications;
pub mod modem_sim;
pub mod network_data;
pub mod pdc;
pub mod qmi_codecs;
pub mod qmi_ims;
pub mod qrtr;
pub mod rmnet;
pub mod sim_ext;
pub mod voice_sms;

/// Thin `alloc`-backed adapters delegating NEON SIMD hex, 3GPP BCD, and ASCII
/// sanitization primitives to `yasvara_hw::simd`.
pub(crate) mod hw_simd {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    /// Decode an even-length ASCII hex PDU string via `yasvara_hw::simd::hex_decode_neon`.
    #[inline]
    pub(crate) fn hex_decode_pdu(hex: &str) -> Option<Vec<u8>> {
        let bytes = hex.as_bytes();
        if (bytes.len() & 1) != 0 {
            return None;
        }
        if bytes.is_empty() {
            return Some(Vec::new());
        }
        let mut out = vec![0u8; bytes.len() / 2];
        let n = yasvara_hw::simd::hex_decode_neon(bytes, &mut out)?;
        out.truncate(n);
        Some(out)
    }

    /// Encode raw PDU bytes into uppercase ASCII hex via `yasvara_hw::simd::hex_encode_neon`.
    #[inline]
    pub(crate) fn hex_encode_pdu_upper(bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return String::new();
        }
        let mut out = vec![0u8; bytes.len() * 2];
        let n = yasvara_hw::simd::hex_encode_neon(bytes, &mut out).unwrap_or(0);
        out.truncate(n);
        out.make_ascii_uppercase();
        // SAFETY: `yasvara_hw::simd::hex_encode_neon` emits only ASCII hex digits (`0-9`, `a-f`),
        // and `make_ascii_uppercase` preserves valid UTF-8.
        unsafe { String::from_utf8_unchecked(out) }
    }

    /// Decode a 3GPP TS 31.102 `EF_IMSI` BCD buffer via `yasvara_hw::simd::bcd_decode_imsi_neon`.
    #[inline]
    pub(crate) fn bcd_decode_imsi(ef_imsi: &[u8]) -> Option<String> {
        // 3GPP TS 24.008 / TS 31.102: Type of Identity bits [2:0] must be 0b001 (IMSI).
        if ef_imsi.len() < 2 || (ef_imsi[1] & 0x07) != 0x01 {
            return None;
        }
        let mut buf = [0u8; 16];
        let n = yasvara_hw::simd::bcd_decode_imsi_neon(ef_imsi, &mut buf)?;
        // SAFETY: `yasvara_hw::simd::bcd_decode_imsi_neon` emits only ASCII digits `'0'..='9'`.
        let s = unsafe { core::str::from_utf8_unchecked(&buf[..n]) };
        Some(String::from(s))
    }

    /// Sanitize and trim a raw QMI IMEI/serial/PLMN buffer via `yasvara_hw::simd::trim_ascii_label`.
    ///
    /// Fast-paths clean ASCII buffers directly through `yasvara_hw::simd::trim_ascii_label`.
    /// If the modem NV/QMI TLV contains NUL (`0x00`), control bytes (`< 0x20`), DEL (`0x7F`),
    /// or `0xFF` padding, strips non-printable bytes first and trims via `trim_ascii_label`.
    #[inline]
    pub(crate) fn trim_ascii_modem_str(raw: &[u8]) -> String {
        if raw.is_empty() {
            return String::new();
        }
        if let Some(trimmed) = yasvara_hw::simd::trim_ascii_label(raw) {
            // SAFETY: `trim_ascii_label` guarantees bytes in `0x20..0x7F` (valid UTF-8).
            let s = unsafe { core::str::from_utf8_unchecked(trimmed) };
            return String::from(s);
        }
        let cleaned: Vec<u8> = raw
            .iter()
            .copied()
            .filter(|&b| (0x20..0x7F).contains(&b))
            .collect();
        let trimmed = yasvara_hw::simd::trim_ascii_label(&cleaned).unwrap_or(&[]);
        // SAFETY: `trimmed` contains only printable ASCII (`0x20..0x7F`).
        let s = unsafe { core::str::from_utf8_unchecked(trimmed) };
        String::from(s)
    }
}

#[cfg(all(not(test), feature = "standalone"))]
mod bionic_runtime {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ffi::{c_char, c_int, c_void};
    use core::panic::PanicInfo;
    use core::ptr;

    const ANDROID_LOG_FATAL: c_int = 7;
    const BIONIC_MALLOC_ALIGN: usize = 16;

    extern "C" {
        fn malloc(size: usize) -> *mut c_void;
        fn posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> c_int;
        fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
        fn free(ptr: *mut c_void);
        fn abort() -> !;
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    pub struct BionicAllocator;

    unsafe impl GlobalAlloc for BionicAllocator {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let size = layout.size().max(1);
            if layout.align() <= BIONIC_MALLOC_ALIGN {
                malloc(size) as *mut u8
            } else {
                let mut ptr_out: *mut c_void = ptr::null_mut();
                let align = layout.align().max(core::mem::size_of::<*mut c_void>());
                if posix_memalign(&mut ptr_out, align, size) == 0 {
                    ptr_out as *mut u8
                } else {
                    ptr::null_mut()
                }
            }
        }

        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            if !ptr.is_null() {
                free(ptr as *mut c_void);
            }
        }

        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let size = new_size.max(1);
            if layout.align() <= BIONIC_MALLOC_ALIGN {
                realloc(ptr as *mut c_void, size) as *mut u8
            } else {
                let Ok(new_layout) = Layout::from_size_align(size, layout.align()) else {
                    return ptr::null_mut();
                };
                let new_ptr = self.alloc(new_layout);
                if !new_ptr.is_null() {
                    ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(size));
                    self.dealloc(ptr, layout);
                }
                new_ptr
            }
        }
    }

    #[global_allocator]
    static GLOBAL_ALLOCATOR: BionicAllocator = BionicAllocator;

    #[cfg(feature = "rustup_eh")]
    #[no_mangle]
    pub extern "C" fn rust_eh_personality() {}

    #[panic_handler]
    fn panic_handler(_info: &PanicInfo) -> ! {
        const TAG: &[u8] = b"yasvara_rild\0";
        const MSG: &[u8] = b"fatal Rust panic inside yasvara_rild_rs\0";
        unsafe {
            __android_log_write(
                ANDROID_LOG_FATAL,
                TAG.as_ptr() as *const c_char,
                MSG.as_ptr() as *const c_char,
            );
            abort();
        }
    }
}
