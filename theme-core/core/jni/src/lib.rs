// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! JNI bridge (`libyasvara_theme_jni`) for off-main asset validation in Laras & `system_server`.

use jni::objects::{JByteArray, JClass};
use jni::sys::{jboolean, jbyteArray, jint, jlong, JNI_FALSE, JNI_TRUE};
use jni::{Env, EnvUnowned, Outcome};
use yasvara_theme_core::audio_pack::validate_audio_clip;
use yasvara_theme_core::bootanim_pack::validate_desc_txt;
use yasvara_theme_core::charger_pack::{validate_animation_txt, validate_multiframe_png};
use yasvara_theme_core::ios27_optics::{compute_region_luma_rgba8, solve_depth_clock_gap};
use yasvara_theme_core::sfnt::{restamp_font_revision, validate_sfnt, SfntError, SfntKind};
use yasvara_theme_core::svg_icon::{validate_icon_png, validate_svg_path_data};
use yasvara_theme_core::ytheme::{scan_zip_entries, MAX_YTHEME_BYTES, MAX_YTHEME_ENTRIES};

fn with_env_or<'l, T>(
    mut env: EnvUnowned<'l>,
    fallback: T,
    f: impl FnOnce(&mut Env<'l>) -> T,
) -> T {
    match env.with_env(|e| -> jni::errors::Result<T> { Ok(f(e)) }).into_outcome() {
        Outcome::Ok(v) => v,
        _ => fallback,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeValidateFont(
    env: EnvUnowned,
    _class: JClass,
    bytes: JByteArray,
    is_emoji: jboolean,
) -> jint {
    with_env_or(env, -1, |env| {
        let Ok(buf) = env.convert_byte_array(bytes) else { return -1 };
        let kind = if is_emoji != JNI_FALSE { SfntKind::ColorEmoji } else { SfntKind::TextFont };
        match validate_sfnt(&buf, kind) {
            Ok(rep) => {
                // Pack latin_pct (0..100) or emoji_count > 0 as non-negative success code.
                if kind == SfntKind::ColorEmoji {
                    rep.emoji_glyph_count.min(i32::MAX as u32) as jint
                } else {
                    rep.latin_coverage_pct as jint
                }
            }
            Err(e) => match e {
                SfntError::TooLarge => -10,
                SfntError::Truncated | SfntError::BadMagic | SfntError::TooManyTables
                | SfntError::TableOutOfBounds => -11,
                SfntError::MissingRequiredTable(_) => -12,
                SfntError::MissingColorEmojiTables => -13,
                SfntError::InsufficientLatinCoverage(_)
                | SfntError::InsufficientEmojiCoverage(_) => -14,
            },
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeRestampEmojiRevision<'a>(
    env: EnvUnowned<'a>,
    _class: JClass<'a>,
    bytes: JByteArray<'a>,
    new_revision_fixed: jlong,
) -> jbyteArray {
    with_env_or(env, std::ptr::null_mut(), |env| {
        let Ok(mut buf) = env.convert_byte_array(bytes) else {
            return std::ptr::null_mut();
        };
        if validate_sfnt(&buf, SfntKind::ColorEmoji).is_err() {
            return std::ptr::null_mut();
        }
        if restamp_font_revision(&mut buf, new_revision_fixed as u32).is_err() {
            return std::ptr::null_mut();
        }
        env.byte_array_from_slice(&buf)
            .map(|a| a.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeValidateBootAnimDesc(
    env: EnvUnowned,
    _class: JClass,
    bytes: JByteArray,
) -> jboolean {
    with_env_or(env, JNI_FALSE, |env| {
        let Ok(buf) = env.convert_byte_array(bytes) else { return JNI_FALSE };
        let Ok(text) = core::str::from_utf8(&buf) else { return JNI_FALSE };
        if validate_desc_txt(text).is_ok() { JNI_TRUE } else { JNI_FALSE }
    })
}

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeValidateChargerTxt(
    env: EnvUnowned,
    _class: JClass,
    bytes: JByteArray,
) -> jboolean {
    with_env_or(env, JNI_FALSE, |env| {
        let Ok(buf) = env.convert_byte_array(bytes) else { return JNI_FALSE };
        let Ok(text) = core::str::from_utf8(&buf) else { return JNI_FALSE };
        if validate_animation_txt(text).is_ok() { JNI_TRUE } else { JNI_FALSE }
    })
}

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeValidateChargerPng(
    env: EnvUnowned,
    _class: JClass,
    bytes: JByteArray,
) -> jint {
    with_env_or(env, -1, |env| {
        let Ok(buf) = env.convert_byte_array(bytes) else { return -1 };
        match validate_multiframe_png(&buf) {
            Ok((_, _, nframes)) => nframes as jint,
            Err(_) => -2,
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeScanYthemeZip(
    env: EnvUnowned,
    _class: JClass,
    bytes: JByteArray,
) -> jint {
    with_env_or(env, -1, |env| {
        let Ok(buf) = env.convert_byte_array(bytes) else { return -1 };
        match scan_zip_entries(&buf, MAX_YTHEME_BYTES, MAX_YTHEME_ENTRIES) {
            Ok(entries) => entries.len() as jint,
            Err(_) => -2,
        }
    })
}

/// Validates a custom WAV or Ogg Vorbis system UI sound clip (`<= 512 KiB`, `<= 3000 ms`).
/// Returns `duration_ms >= 0` on success, `< 0` on error.
#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeValidateAudio(
    env: EnvUnowned,
    _class: JClass,
    bytes: JByteArray,
) -> jint {
    with_env_or(env, -1, |env| {
        let Ok(buf) = env.convert_byte_array(bytes) else { return -1 };
        match validate_audio_clip(&buf) {
            Ok(rep) => rep.duration_ms.min(i32::MAX as u32) as jint,
            Err(_) => -2,
        }
    })
}

/// Validates an SVG / Android VectorDrawable `pathData` UTF-8 byte buffer (`<= 8 KiB`, `<= 512` cmds).
/// Returns command count `> 0` on success, `< 0` on error.
#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeValidateSvgPath(
    env: EnvUnowned,
    _class: JClass,
    bytes: JByteArray,
) -> jint {
    with_env_or(env, -1, |env| {
        let Ok(buf) = env.convert_byte_array(bytes) else { return -1 };
        let Ok(text) = core::str::from_utf8(&buf) else { return -2 };
        match validate_svg_path_data(text) {
            Ok(rep) => rep.command_count.min(i32::MAX as usize) as jint,
            Err(_) => -3,
        }
    })
}

/// Validates a custom PNG icon/logo (`<= 128 KiB`, `<= 256x256`).
/// Returns `(width << 16) | height` on success, `< 0` on error.
#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeValidateIconPng(
    env: EnvUnowned,
    _class: JClass,
    bytes: JByteArray,
) -> jint {
    with_env_or(env, -1, |env| {
        let Ok(buf) = env.convert_byte_array(bytes) else { return -1 };
        match validate_icon_png(&buf) {
            Ok(rep) => ((rep.width << 16) | (rep.height & 0xFFFF)) as jint,
            Err(_) => -2,
        }
    })
}

/// Off-main NEON128 regional wallpaper BT.709 luminance & iOS 27 glass contrast solver.
/// Packs: `bits 0..15 = mean_luma_u16`, `bit 16 = use_light_glass`,
/// `bits 17..32 = rim_gain_u16`, `bits 33..48 = shadow_alpha_u16`.
#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeSolveIos27WallpaperLuma(
    env: EnvUnowned,
    _class: JClass,
    rgba_bytes: JByteArray,
    width: jint,
    height: jint,
    rx: jint,
    ry: jint,
    rw: jint,
    rh: jint,
) -> jlong {
    with_env_or(env, -1, |env| {
        if width <= 0 || height <= 0 || rw <= 0 || rh <= 0 {
            return -1;
        }
        let Ok(buf) = env.convert_byte_array(rgba_bytes) else { return -1 };
        let rep = compute_region_luma_rgba8(
            &buf,
            width as u32,
            height as u32,
            rx.max(0) as u32,
            ry.max(0) as u32,
            rw as u32,
            rh as u32,
        );
        let luma16 = (rep.mean_luma.clamp(0.0, 1.0) * 65535.0) as u64;
        let light = u64::from(rep.use_light_glass) << 16;
        let rim16 = ((rep.specular_rim_gain.clamp(0.0, 1.0) * 65535.0) as u64) << 17;
        let sh16 = ((rep.legibility_shadow_alpha.clamp(0.0, 1.0) * 65535.0) as u64) << 33;
        (luma16 | light | rim16 | sh16) as jlong
    })
}

/// Off-main NEON128 depth matte gap solver for iOS 27 continuous SFUI clock stretch.
/// Packs: `bits 0..15 = subject_top_u16`, `bits 16..31 = sfui_wdth_x100`,
/// `bits 32..47 = scale_y_x1000`.
#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeSolveIos27DepthStretch(
    env: EnvUnowned,
    _class: JClass,
    alpha_bytes: JByteArray,
    width: jint,
    height: jint,
    clock_top_milli: jint,
    threshold: jint,
) -> jlong {
    with_env_or(env, -1, |env| {
        if width <= 0 || height <= 0 {
            return -1;
        }
        let Ok(buf) = env.convert_byte_array(alpha_bytes) else { return -1 };
        let rep = solve_depth_clock_gap(
            &buf,
            width as u32,
            height as u32,
            (clock_top_milli.clamp(0, 500) as f32) / 1000.0,
            threshold.clamp(1, 254) as u8,
        );
        let top16 = (rep.subject_top_frac.clamp(0.0, 1.0) * 65535.0) as u64;
        let wdth16 = ((rep.sfui_wdth.clamp(30.0, 100.0) * 100.0) as u64) << 16;
        let sy16 = ((rep.scale_y.clamp(1.0, 3.0) * 1000.0) as u64) << 32;
        (top16 | wdth16 | sy16) as jlong
    })
}

/// SystemUI JNI alias for off-main NEON128 regional wallpaper luma solver.
#[no_mangle]
pub extern "system" fn Java_com_android_systemui_yasvara_theme_YasIos27OpticsJni_nativeSolveWallpaperLuma(
    env: EnvUnowned,
    class: JClass,
    rgba_bytes: JByteArray,
    width: jint,
    height: jint,
    rx: jint,
    ry: jint,
    rw: jint,
    rh: jint,
) -> jlong {
    Java_org_yasvara_theme_YasThemeCoreJni_nativeSolveIos27WallpaperLuma(
        env, class, rgba_bytes, width, height, rx, ry, rw, rh,
    )
}

/// SystemUI JNI alias for off-main NEON128 depth-matte adaptive clock stretch solver.
#[no_mangle]
pub extern "system" fn Java_com_android_systemui_yasvara_theme_YasIos27OpticsJni_nativeSolveDepthStretch(
    env: EnvUnowned,
    class: JClass,
    alpha_bytes: JByteArray,
    width: jint,
    height: jint,
    clock_top_milli: jint,
    threshold: jint,
) -> jlong {
    Java_org_yasvara_theme_YasThemeCoreJni_nativeSolveIos27DepthStretch(
        env, class, alpha_bytes, width, height, clock_top_milli, threshold,
    )
}
