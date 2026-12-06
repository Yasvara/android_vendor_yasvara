// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Fast `#![no_std]` `drm_mode_fb_cmd2` packer for `libdrmutils`.

const DRM_MODE_FB_MODIFIERS: u32 = 1 << 1;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct YasDrmFbCmd2 {
    pub fb_id: u32,
    pub width: u32,
    pub height: u32,
    pub pixel_format: u32,
    pub flags: u32,
    pub handles: [u32; 4],
    pub pitches: [u32; 4],
    pub offsets: [u32; 4],
    pub modifier: [u64; 4],
}

#[no_mangle]
pub unsafe extern "C" fn yas_drm_pack_fb_cmd2(
    width: u32,
    height: u32,
    drm_format: u32,
    drm_format_modifier: u64,
    num_planes: u32,
    gem_handle: u32,
    stride: *const u32,
    offset: *const u32,
    out_cmd: *mut YasDrmFbCmd2,
) {
    if out_cmd.is_null() || stride.is_null() || offset.is_null() {
        return;
    }
    let planes = (num_planes as usize).min(4);
    let mut cmd = YasDrmFbCmd2 {
        fb_id: 0,
        width,
        height,
        pixel_format: drm_format,
        flags: DRM_MODE_FB_MODIFIERS,
        handles: [0; 4],
        pitches: [0; 4],
        offsets: [0; 4],
        modifier: [0; 4],
    };
    let s = core::slice::from_raw_parts(stride, 4);
    let o = core::slice::from_raw_parts(offset, 4);
    cmd.pitches.copy_from_slice(s);
    cmd.offsets.copy_from_slice(o);
    for i in 0..planes {
        cmd.handles[i] = gem_handle;
        cmd.modifier[i] = drm_format_modifier;
    }
    *out_cmd = cmd;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pack_fb_cmd2() {
        let mut cmd = YasDrmFbCmd2::default();
        let stride = [5120, 0, 0, 0];
        let offset = [0, 0, 0, 0];
        unsafe {
            yas_drm_pack_fb_cmd2(1280, 2772, 0x34324241, 0x0500000000000001, 1, 7, stride.as_ptr(), offset.as_ptr(), &mut cmd);
        }
        assert_eq!(cmd.flags, 2);
        assert_eq!(cmd.handles, [7, 0, 0, 0]);
        assert_eq!(cmd.modifier[0], 0x0500000000000001);
        assert_eq!(cmd.modifier[1], 0);
        assert_eq!(cmd.pitches[0], 5120);
    }
}
