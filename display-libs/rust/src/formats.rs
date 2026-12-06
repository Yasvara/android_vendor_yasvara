// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! O(1) `#![no_std]` LayerBufferFormat classification, BPP, layout, tile size, and names.
//! Matches `sdm::LayerBufferFormat` enum discriminants from CAF `sm8750/display`.

use core::ffi::c_char;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasFormatTileSize {
    pub tile_width: u32,
    pub tile_height: u32,
    pub uv_tile_width: u32,
    pub uv_tile_height: u32,
}

// RGB group: 0x00..=0x1f
const FMT_ARGB8888: u32 = 0;
const FMT_RGBA8888: u32 = 1;
const FMT_BGRA8888: u32 = 2;
const FMT_XRGB8888: u32 = 3;
const FMT_RGBX8888: u32 = 4;
const FMT_BGRX8888: u32 = 5;
const FMT_RGBA5551: u32 = 6;
const FMT_RGBA4444: u32 = 7;
const FMT_RGB888: u32 = 8;
const FMT_BGR888: u32 = 9;
const FMT_RGB565: u32 = 10;
const FMT_BGR565: u32 = 11;
const FMT_RGBA8888_UBWC: u32 = 12;
const FMT_RGBX8888_UBWC: u32 = 13;
const FMT_BGR565_UBWC: u32 = 14;
const FMT_RGBA1010102: u32 = 15;
const FMT_ARGB2101010: u32 = 16;
const FMT_RGBX1010102: u32 = 17;
const FMT_XRGB2101010: u32 = 18;
const FMT_BGRA1010102: u32 = 19;
const FMT_ABGR2101010: u32 = 20;
const FMT_BGRX1010102: u32 = 21;
const FMT_XBGR2101010: u32 = 22;
const FMT_RGBA1010102_UBWC: u32 = 23;
const FMT_RGBX1010102_UBWC: u32 = 24;
const _FMT_RGB101010: u32 = 25;
const FMT_BLOB: u32 = 26;
const FMT_RGBA16161616F: u32 = 27;
const FMT_RGBA16161616F_UBWC: u32 = 28;
const FMT_A8: u32 = 29;
const FMT_RGBA8888_UBWC_LOSSY_2TO1: u32 = 30;
const FMT_RGBA8888_UBWC_LOSSY_8TO5: u32 = 31;

// YUV Planar: 0x100..=0x102
const FMT_YCBCR420_PLANAR: u32 = 0x100;
const FMT_YCRCB420_PLANAR: u32 = 0x101;
const FMT_YCRCB420_PLANAR_STRIDE16: u32 = 0x102;

// YUV SemiPlanar: 0x200..=0x20f
const FMT_YCBCR420_SP: u32 = 0x200;
const FMT_YCRCB420_SP: u32 = 0x201;
const FMT_YCBCR420_SP_VENUS: u32 = 0x202;
const FMT_YCBCR422_H1V2_SP: u32 = 0x203;
const FMT_YCRCB422_H1V2_SP: u32 = 0x204;
const FMT_YCBCR422_H2V1_SP: u32 = 0x205;
const FMT_YCRCB422_H2V1_SP: u32 = 0x206;
const FMT_YCBCR420_SP_VENUS_UBWC: u32 = 0x207;
const FMT_YCRCB420_SP_VENUS: u32 = 0x208;
const FMT_YCBCR420_P010: u32 = 0x209;
const FMT_YCBCR420_TP10_UBWC: u32 = 0x20a;
const FMT_YCBCR420_P010_UBWC: u32 = 0x20b;
const FMT_YCBCR420_P010_VENUS: u32 = 0x20c;
const FMT_YCBCR420_SP_VENUS_TILE: u32 = 0x20d;
const FMT_YCBCR420_TP10_TILE: u32 = 0x20e;
const FMT_YCBCR420_P010_TILE: u32 = 0x20f;

// YUV Packed: 0x300..=0x301
const FMT_YCBCR422_H2V1_PACKED: u32 = 0x300;
const FMT_CBYCRY422_H2V1_PACKED: u32 = 0x301;

#[no_mangle]
pub extern "C" fn yas_fmt_is_ubwc(format: u32) -> bool {
    matches!(
        format,
        FMT_RGBA8888_UBWC
            | FMT_RGBX8888_UBWC
            | FMT_BGR565_UBWC
            | FMT_YCBCR420_SP_VENUS_UBWC
            | FMT_RGBA1010102_UBWC
            | FMT_RGBX1010102_UBWC
            | FMT_YCBCR420_TP10_UBWC
            | FMT_YCBCR420_P010_UBWC
            | FMT_RGBA16161616F_UBWC
            | FMT_RGBA8888_UBWC_LOSSY_2TO1
            | FMT_RGBA8888_UBWC_LOSSY_8TO5
    )
}

#[no_mangle]
pub extern "C" fn yas_fmt_is_10bit(format: u32) -> bool {
    matches!(
        format,
        FMT_RGBA1010102..=FMT_RGBX1010102_UBWC
            | FMT_YCBCR420_P010..=FMT_YCBCR420_P010_VENUS
    )
}

#[no_mangle]
pub extern "C" fn yas_fmt_is_16bit(format: u32) -> bool {
    format == FMT_RGBA16161616F || format == FMT_RGBA16161616F_UBWC
}

#[no_mangle]
pub extern "C" fn yas_fmt_is_rgb(format: u32) -> bool {
    format <= FMT_RGBA8888_UBWC_LOSSY_8TO5 && format != FMT_BLOB && format != FMT_A8
}

#[no_mangle]
pub extern "C" fn yas_fmt_has_alpha(format: u32) -> bool {
    matches!(
        format,
        FMT_ARGB8888
            | FMT_RGBA8888
            | FMT_BGRA8888
            | FMT_RGBA5551
            | FMT_RGBA4444
            | FMT_RGBA8888_UBWC
            | FMT_RGBA1010102
            | FMT_ARGB2101010
            | FMT_BGRA1010102
            | FMT_ABGR2101010
            | FMT_RGBA1010102_UBWC
            | FMT_RGBA16161616F
            | FMT_RGBA16161616F_UBWC
            | FMT_RGBA8888_UBWC_LOSSY_2TO1
            | FMT_RGBA8888_UBWC_LOSSY_8TO5
    )
}

#[no_mangle]
pub extern "C" fn yas_fmt_buffer_layout(format: u32) -> u32 {
    // 0 = kLinear, 1 = kUBWC, 2 = kTPTiled
    match format {
        FMT_YCBCR420_TP10_UBWC | FMT_YCBCR420_TP10_TILE => 2,
        FMT_YCBCR420_SP_VENUS_TILE | FMT_YCBCR420_P010_TILE => 1,
        _ => {
            if yas_fmt_is_ubwc(format) {
                1
            } else {
                0
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn yas_fmt_bpp(format: u32) -> f32 {
    match format {
        FMT_RGBA16161616F | FMT_RGBA16161616F_UBWC => 8.0,
        FMT_ARGB8888..=FMT_BGRX8888
        | FMT_RGBA8888_UBWC
        | FMT_RGBX8888_UBWC
        | FMT_RGBA1010102..=FMT_RGBX1010102_UBWC
        | FMT_RGBA8888_UBWC_LOSSY_2TO1
        | FMT_RGBA8888_UBWC_LOSSY_8TO5 => 4.0,
        FMT_RGB888
        | FMT_BGR888
        | FMT_YCBCR420_P010
        | FMT_YCBCR420_P010_UBWC
        | FMT_YCBCR420_P010_VENUS
        | FMT_YCBCR420_P010_TILE => 3.0,
        FMT_RGB565
        | FMT_BGR565
        | FMT_RGBA5551
        | FMT_RGBA4444
        | FMT_BGR565_UBWC
        | FMT_YCBCR422_H2V1_PACKED
        | FMT_CBYCRY422_H2V1_PACKED
        | FMT_YCRCB422_H2V1_SP
        | FMT_YCBCR422_H2V1_SP
        | FMT_YCBCR420_TP10_UBWC
        | FMT_YCBCR420_TP10_TILE
        | FMT_YCBCR422_H1V2_SP
        | FMT_YCRCB422_H1V2_SP => 2.0,
        FMT_YCBCR420_PLANAR..=FMT_YCRCB420_PLANAR_STRIDE16
        | FMT_YCBCR420_SP..=FMT_YCBCR420_SP_VENUS
        | FMT_YCBCR420_SP_VENUS_UBWC
        | FMT_YCRCB420_SP_VENUS
        | FMT_YCBCR420_SP_VENUS_TILE => 1.5,
        FMT_A8 => 1.0,
        _ => 0.0,
    }
}

#[no_mangle]
pub extern "C" fn yas_fmt_cwb_alignment(format: u32) -> i32 {
    let bpp = yas_fmt_bpp(format);
    if bpp == 0.0 {
        return 0;
    }
    if bpp == 1.5 {
        return 512;
    }
    if bpp == 3.0 {
        return 256;
    }
    let b = bpp as u32;
    if b != 0 && (b & 1) == 0 {
        (256 / b) as i32
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn yas_fmt_tile_size(format: u32, out_size: *mut YasFormatTileSize) -> i32 {
    if out_size.is_null() {
        return -95; // -ENOTSUP
    }
    let ts = match format {
        FMT_YCBCR420_SP_VENUS_UBWC | FMT_YCBCR420_SP_VENUS_TILE => YasFormatTileSize {
            tile_width: 32,
            tile_height: 8,
            uv_tile_width: 16,
            uv_tile_height: 8,
        },
        FMT_YCBCR420_TP10_UBWC | FMT_YCBCR420_TP10_TILE => YasFormatTileSize {
            tile_width: 48,
            tile_height: 4,
            uv_tile_width: 24,
            uv_tile_height: 4,
        },
        FMT_YCBCR420_P010_UBWC | FMT_YCBCR420_P010_TILE => YasFormatTileSize {
            tile_width: 32,
            tile_height: 4,
            uv_tile_width: 16,
            uv_tile_height: 4,
        },
        _ => return -95,
    };
    *out_size = ts;
    0
}

#[no_mangle]
pub extern "C" fn yas_fmt_name(format: u32) -> *const c_char {
    let s: &'static [u8] = match format {
        FMT_ARGB8888 => b"ARGB_8888\0",
        FMT_RGBA8888 => b"RGBA_8888\0",
        FMT_BGRA8888 => b"BGRA_8888\0",
        FMT_XRGB8888 => b"XRGB_8888\0",
        FMT_RGBX8888 => b"RGBX_8888\0",
        FMT_BGRX8888 => b"BGRX_8888\0",
        FMT_RGBA5551 => b"RGBA_5551\0",
        FMT_RGBA4444 => b"RGBA_4444\0",
        FMT_RGB888 => b"RGB_888\0",
        FMT_BGR888 => b"BGR_888\0",
        FMT_RGB565 => b"RGB_565\0",
        FMT_BGR565 => b"BGR_565\0",
        FMT_RGBA8888_UBWC => b"RGBA_8888_UBWC\0",
        FMT_RGBX8888_UBWC => b"RGBX_8888_UBWC\0",
        FMT_BGR565_UBWC => b"BGR_565_UBWC\0",
        FMT_YCBCR420_PLANAR => b"Y_CB_CR_420\0",
        FMT_YCRCB420_PLANAR => b"Y_CR_CB_420\0",
        FMT_YCRCB420_PLANAR_STRIDE16 => b"Y_CR_CB_420_STRIDE16\0",
        FMT_YCBCR420_SP => b"Y_CBCR_420\0",
        FMT_YCRCB420_SP => b"Y_CRCB_420\0",
        FMT_YCBCR420_SP_VENUS => b"Y_CBCR_420_VENUS\0",
        FMT_YCRCB420_SP_VENUS => b"Y_CRCB_420_VENUS\0",
        FMT_YCBCR422_H1V2_SP => b"Y_CBCR_422_H1V2\0",
        FMT_YCRCB422_H1V2_SP => b"Y_CRCB_422_H1V2\0",
        FMT_YCBCR422_H2V1_SP => b"Y_CBCR_422_H2V1\0",
        FMT_YCRCB422_H2V1_SP => b"Y_CRCB_422_H2V2\0",
        FMT_YCBCR420_SP_VENUS_UBWC => b"Y_CBCR_420_VENUS_UBWC\0",
        FMT_YCBCR420_SP_VENUS_TILE => b"Y_CBCR_420_VENUS_TILED\0",
        FMT_YCBCR422_H2V1_PACKED => b"YCBYCR_422_H2V1\0",
        FMT_CBYCRY422_H2V1_PACKED => b"CBYCRY_422_H2V1\0",
        FMT_RGBA1010102 => b"RGBA_1010102\0",
        FMT_ARGB2101010 => b"ARGB_2101010\0",
        FMT_RGBX1010102 => b"RGBX_1010102\0",
        FMT_XRGB2101010 => b"XRGB_2101010\0",
        FMT_BGRA1010102 => b"BGRA_1010102\0",
        FMT_ABGR2101010 => b"ABGR_2101010\0",
        FMT_BGRX1010102 => b"BGRX_1010102\0",
        FMT_XBGR2101010 => b"XBGR_2101010\0",
        FMT_RGBA1010102_UBWC => b"RGBA_1010102_UBWC\0",
        FMT_RGBX1010102_UBWC => b"RGBX_1010102_UBWC\0",
        FMT_YCBCR420_P010 => b"Y_CBCR_420_P010\0",
        FMT_YCBCR420_TP10_UBWC => b"Y_CBCR_420_TP10_UBWC\0",
        FMT_YCBCR420_P010_UBWC => b"Y_CBCR_420_P010_UBWC\0",
        FMT_YCBCR420_P010_VENUS => b"Y_CBCR_420_P010_VENUS\0",
        FMT_YCBCR420_TP10_TILE => b"Y_CBCR_420_TP10_TILED\0",
        FMT_YCBCR420_P010_TILE => b"Y_CBCR_420_P010_TILED\0",
        FMT_RGBA16161616F => b"RGBA16161616F\0",
        FMT_RGBA16161616F_UBWC => b"RGBA16161616F_UBWC\0",
        FMT_A8 => b"A8\0",
        FMT_RGBA8888_UBWC_LOSSY_2TO1 => b"RGBA_8888_UBWC_LOSSY_2_TO_1\0",
        FMT_RGBA8888_UBWC_LOSSY_8TO5 => b"RGBA_8888_UBWC_LOSSY_8_TO_5\0",
        _ => b"UNKNOWN\0",
    };
    s.as_ptr() as *const c_char
}

#[no_mangle]
pub extern "C" fn yas_composition_name(composition: u32) -> *const c_char {
    // Matches sdm::LayerComposition enum (0..=9) in core/layer_stack.h
    let s: &'static [u8] = match composition {
        0 => b"GPU\0",
        1 => b"STITCH\0",
        2 => b"DEMURA\0",
        3 => b"SDE\0",
        4 => b"CURSOR\0",
        5 => b"NONE\0",
        6 => b"GPU_TARGET\0",
        7 => b"STITCH_TARGET\0",
        8 => b"CWB_TARGET\0",
        9 => b"IWE\0",
        _ => b"UNKNOWN\0",
    };
    s.as_ptr() as *const c_char
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_formats_lut() {
        assert!(yas_fmt_is_ubwc(FMT_RGBA8888_UBWC));
        assert!(!yas_fmt_is_ubwc(FMT_RGBA8888));
        assert!(yas_fmt_is_10bit(FMT_RGBA1010102_UBWC));
        assert!(yas_fmt_is_16bit(FMT_RGBA16161616F_UBWC));
        assert!(yas_fmt_is_rgb(FMT_RGBA8888_UBWC));
        assert!(!yas_fmt_is_rgb(FMT_YCBCR420_SP_VENUS_UBWC));
        assert_eq!(yas_fmt_bpp(FMT_RGBA8888_UBWC), 4.0);
        assert_eq!(yas_fmt_bpp(FMT_YCBCR420_SP_VENUS_UBWC), 1.5);
        assert_eq!(yas_fmt_cwb_alignment(FMT_RGBA8888_UBWC), 64);
        assert_eq!(yas_fmt_cwb_alignment(FMT_YCBCR420_SP_VENUS_UBWC), 512);
        assert_eq!(yas_fmt_buffer_layout(FMT_YCBCR420_TP10_UBWC), 2);
        let mut ts = YasFormatTileSize::default();
        assert_eq!(unsafe { yas_fmt_tile_size(FMT_YCBCR420_TP10_UBWC, &mut ts) }, 0);
        assert_eq!(ts.tile_width, 48);
        assert_eq!(unsafe { yas_fmt_tile_size(FMT_RGBA8888, &mut ts) }, -95);
    }
}
