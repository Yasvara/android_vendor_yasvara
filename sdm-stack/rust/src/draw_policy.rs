// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `#![no_std]` zero-overhead display draw-method & fence-offset policy for `libsdmcore`/`libsdmclient`.
//!
//! Cold-path only: evaluated once during display init / `TryDrawMethod` / `SetDrawMethod`
//! (0 ns per-frame overhead, zero allocations, zero syscalls).
//!
//! Root cause addressed:
//! On Qualcomm SDE video-mode panels, `HWDeviceDRM` keeps `CRTC_SET_OUTPUT_FENCE_OFFSET = 0`
//! (to avoid kgsl FIFO deadlock). Defaulting video-mode panels to `kDrawUnified (1)` causes
//! `SpecFence` to hand Commit `K-1`'s release fence (which signals at `V_K`, when Frame `K`
//! starts scanout) to SurfaceFlinger as Frame `K`'s release fence, releasing Frame `K` 1 VSync
//! early and causing horizontal screen tearing mid-scanout.
//! Defaulting built-in video-mode panels to `kDrawDefault (0)` (`retire_fence_offset = 0`)
//! uses exact DRM release fences with zero 1-VSync-early speculation and zero kgsl deadlock,
//! while keeping `kDrawUnified (1)` for built-in command-mode panels or explicit property
//! override (`vendor.display.enable_unified_draw=1|2`).

pub const YAS_DISP_TYPE_BUILTIN: u8 = 0;
pub const YAS_DISP_TYPE_PLUGGABLE: u8 = 1;
pub const YAS_DISP_TYPE_VIRTUAL: u8 = 2;

pub const YAS_DRAW_DEFAULT: u8 = 0;
pub const YAS_DRAW_UNIFIED: u8 = 1;
pub const YAS_DRAW_UNIFIED_GPU_TARGET: u8 = 2;

/// `vendor.display.enable_unified_draw` property values.
pub const YAS_PROP_UNSET: i32 = -1;

/// Flat POD input for `yas_draw_policy_eval`.
/// Layout: 12 bytes, 4-byte aligned.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct YasDrawPolicyIn {
    /// Property override: -1 = unset (use policy default), 0 = force kDrawDefault,
    /// 1 = force kDrawUnified, 2 = allow kDrawUnifiedWithGPUTarget.
    pub prop_override: i32,
    /// 1 if panel is video mode (`kModeVideo`), 0 if command mode.
    pub is_video_mode: u8,
    /// 0 = BuiltIn, 1 = Pluggable, 2 = Virtual.
    pub display_type: u8,
    /// Client requested draw method (0 = Default, 1 = Unified, 2 = UnifiedWithGPUTarget).
    pub client_req_method: u8,
    /// 1 if power/AOD transition is active (requests sync commit on transition frame).
    pub power_transition: u8,
    pub _pad: [u8; 4],
}

/// Flat POD output for `yas_draw_policy_eval`.
/// Layout: 4 bytes, 1-byte aligned.
#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct YasDrawPolicyOut {
    /// 1 if `unified_draw_supported_` should be enabled.
    pub unified_draw_supported: u8,
    /// Selected `DisplayDrawMethod` (0 = Default, 1 = Unified, 2 = UnifiedWithGPUTarget).
    pub draw_method: u8,
    /// `retire_fence_offset_` (1 for non-virtual unified draw, 0 otherwise).
    pub retire_fence_offset: u8,
    /// 1 if caller should force synchronous commit on this power/AOD transition frame.
    pub force_sync_commit: u8,
}

#[inline(always)]
pub fn eval_draw_policy(inp: &YasDrawPolicyIn) -> YasDrawPolicyOut {
    // Explicit disable override via property (debug/escape hatch only).
    if inp.prop_override == 0 {
        return YasDrawPolicyOut {
            unified_draw_supported: 0,
            draw_method: YAS_DRAW_DEFAULT,
            retire_fence_offset: 0,
            force_sync_commit: if inp.power_transition != 0 { 1 } else { 0 },
        };
    }

    // Virtual displays never use unified draw or non-zero retire fence offset.
    if inp.display_type == YAS_DISP_TYPE_VIRTUAL {
        return YasDrawPolicyOut {
            unified_draw_supported: 0,
            draw_method: YAS_DRAW_DEFAULT,
            retire_fence_offset: 0,
            force_sync_commit: 0,
        };
    }

    // Explicit opt-in to DrawMethod=2 (kDrawUnifiedWithGPUTarget).
    if inp.prop_override == 2 {
        let method = if inp.client_req_method == YAS_DRAW_UNIFIED
            || inp.client_req_method == YAS_DRAW_UNIFIED_GPU_TARGET
        {
            YAS_DRAW_UNIFIED_GPU_TARGET
        } else {
            YAS_DRAW_UNIFIED
        };
        return YasDrawPolicyOut {
            unified_draw_supported: 1,
            draw_method: method,
            retire_fence_offset: 1,
            force_sync_commit: if inp.power_transition != 0 { 1 } else { 0 },
        };
    }

    // Default (prop_override == -1 or 1):
    // Built-in video-mode panels default to kDrawDefault (0, retire_fence_offset=0)
    // because CRTC_SET_OUTPUT_FENCE_OFFSET stays 0 on video-mode panels; speculative
    // release fences in kDrawUnified would release Frame K at V_K (1 VSync early) and
    // cause horizontal tearing. Keep kDrawUnified (1) for built-in command-mode panels
    // or explicit property override (prop_override == 1) only.
    let enable_unified = inp.prop_override == 1
        || (inp.display_type == YAS_DISP_TYPE_BUILTIN && inp.is_video_mode == 0);

    if enable_unified {
        YasDrawPolicyOut {
            unified_draw_supported: 1,
            draw_method: YAS_DRAW_UNIFIED,
            retire_fence_offset: 1,
            force_sync_commit: if inp.power_transition != 0 { 1 } else { 0 },
        }
    } else {
        YasDrawPolicyOut {
            unified_draw_supported: 0,
            draw_method: YAS_DRAW_DEFAULT,
            retire_fence_offset: 0,
            force_sync_commit: if inp.power_transition != 0 { 1 } else { 0 },
        }
    }
}

/// Evaluates display draw-method & fence-offset policy.
/// Returns 1 on success, 0 on null pointer.
#[no_mangle]
pub unsafe extern "C" fn yas_draw_policy_eval(
    inp: *const YasDrawPolicyIn,
    out: *mut YasDrawPolicyOut,
) -> i32 {
    if inp.is_null() || out.is_null() {
        return 0;
    }
    // SAFETY: Non-null pointers validated above; caller guarantees valid POD memory.
    let res = eval_draw_policy(&*inp);
    // SAFETY: Non-null output pointer validated above.
    *out = res;
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_video_mode_defaults_to_default_0() {
        let inp = YasDrawPolicyIn {
            prop_override: YAS_PROP_UNSET,
            is_video_mode: 1,
            display_type: YAS_DISP_TYPE_BUILTIN,
            client_req_method: YAS_DRAW_UNIFIED,
            power_transition: 0,
            _pad: [0; 4],
        };
        let out = eval_draw_policy(&inp);
        assert_eq!(out.unified_draw_supported, 0);
        assert_eq!(out.draw_method, YAS_DRAW_DEFAULT);
        assert_eq!(out.retire_fence_offset, 0);
        assert_eq!(out.force_sync_commit, 0);
    }

    #[test]
    fn builtin_cmd_mode_defaults_to_unified_1() {
        let inp = YasDrawPolicyIn {
            prop_override: YAS_PROP_UNSET,
            is_video_mode: 0,
            display_type: YAS_DISP_TYPE_BUILTIN,
            client_req_method: YAS_DRAW_UNIFIED,
            power_transition: 0,
            _pad: [0; 4],
        };
        let out = eval_draw_policy(&inp);
        assert_eq!(out.unified_draw_supported, 1);
        assert_eq!(out.draw_method, YAS_DRAW_UNIFIED);
        assert_eq!(out.retire_fence_offset, 1);
        assert_eq!(out.force_sync_commit, 0);
    }

    #[test]
    fn explicit_prop_1_enables_unified_on_video_mode() {
        let inp = YasDrawPolicyIn {
            prop_override: 1,
            is_video_mode: 1,
            display_type: YAS_DISP_TYPE_BUILTIN,
            client_req_method: YAS_DRAW_UNIFIED,
            power_transition: 0,
            _pad: [0; 4],
        };
        let out = eval_draw_policy(&inp);
        assert_eq!(out.unified_draw_supported, 1);
        assert_eq!(out.draw_method, YAS_DRAW_UNIFIED);
        assert_eq!(out.retire_fence_offset, 1);
        assert_eq!(out.force_sync_commit, 0);
    }

    #[test]
    fn explicit_prop_2_allows_gpu_target_unified() {
        let inp = YasDrawPolicyIn {
            prop_override: 2,
            is_video_mode: 1,
            display_type: YAS_DISP_TYPE_BUILTIN,
            client_req_method: YAS_DRAW_UNIFIED,
            power_transition: 1,
            _pad: [0; 4],
        };
        let out = eval_draw_policy(&inp);
        assert_eq!(out.unified_draw_supported, 1);
        assert_eq!(out.draw_method, YAS_DRAW_UNIFIED_GPU_TARGET);
        assert_eq!(out.retire_fence_offset, 1);
        assert_eq!(out.force_sync_commit, 1);
    }

    #[test]
    fn explicit_prop_0_forces_default() {
        let inp = YasDrawPolicyIn {
            prop_override: 0,
            is_video_mode: 1,
            display_type: YAS_DISP_TYPE_BUILTIN,
            client_req_method: YAS_DRAW_UNIFIED,
            power_transition: 0,
            _pad: [0; 4],
        };
        let out = eval_draw_policy(&inp);
        assert_eq!(out.unified_draw_supported, 0);
        assert_eq!(out.draw_method, YAS_DRAW_DEFAULT);
        assert_eq!(out.retire_fence_offset, 0);
    }

    #[test]
    fn virtual_display_never_sets_retire_offset() {
        let inp = YasDrawPolicyIn {
            prop_override: 2,
            is_video_mode: 1,
            display_type: YAS_DISP_TYPE_VIRTUAL,
            client_req_method: YAS_DRAW_UNIFIED,
            power_transition: 0,
            _pad: [0; 4],
        };
        let out = eval_draw_policy(&inp);
        assert_eq!(out.unified_draw_supported, 0);
        assert_eq!(out.draw_method, YAS_DRAW_DEFAULT);
        assert_eq!(out.retire_fence_offset, 0);
    }

    #[test]
    fn abi_layout_and_null_guards() {
        assert_eq!(core::mem::size_of::<YasDrawPolicyIn>(), 12);
        assert_eq!(core::mem::size_of::<YasDrawPolicyOut>(), 4);
        unsafe {
            assert_eq!(yas_draw_policy_eval(core::ptr::null(), core::ptr::null_mut()), 0);
        }
    }
}
