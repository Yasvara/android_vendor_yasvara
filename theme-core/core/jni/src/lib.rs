// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! JNI bridge (`libyasvara_theme_jni`) for off-main asset validation in Laras & `system_server`.
//! Never invoked on the UI/RenderThread hot path (SPEC-0000 §1).

use jni::objects::{JByteArray, JClass};
use jni::sys::{jboolean, jint, jlong, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use yasvara_theme_core::bootanim_pack::validate_desc_txt;
use yasvara_theme_core::charger_pack::{validate_animation_txt, validate_multiframe_png};
use yasvara_theme_core::sfnt::{restamp_font_revision, validate_sfnt, SfntKind};
use yasvara_theme_core::ytheme::{scan_zip_entries, MAX_YTHEME_BYTES, MAX_YTHEME_ENTRIES};

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeValidateFont(
    env: JNIEnv,
    _class: JClass,
    bytes: JByteArray,
    is_emoji: jboolean,
) -> jint {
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
        Err(_) => -2,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeRestampEmojiRevision<'a>(
    env: JNIEnv<'a>,
    _class: JClass<'a>,
    bytes: JByteArray<'a>,
    new_revision_fixed: jlong,
) -> JByteArray<'a> {
    let Ok(mut buf) = env.convert_byte_array(bytes) else {
        return JByteArray::default();
    };
    if validate_sfnt(&buf, SfntKind::ColorEmoji).is_err() {
        return JByteArray::default();
    }
    if restamp_font_revision(&mut buf, new_revision_fixed as u32).is_err() {
        return JByteArray::default();
    }
    env.byte_array_from_slice(&buf).unwrap_or_default()
}

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeValidateBootAnimDesc(
    env: JNIEnv,
    _class: JClass,
    bytes: JByteArray,
) -> jboolean {
    let Ok(buf) = env.convert_byte_array(bytes) else { return JNI_FALSE };
    let Ok(text) = core::str::from_utf8(&buf) else { return JNI_FALSE };
    if validate_desc_txt(text).is_ok() { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeValidateChargerTxt(
    env: JNIEnv,
    _class: JClass,
    bytes: JByteArray,
) -> jboolean {
    let Ok(buf) = env.convert_byte_array(bytes) else { return JNI_FALSE };
    let Ok(text) = core::str::from_utf8(&buf) else { return JNI_FALSE };
    if validate_animation_txt(text).is_ok() { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeValidateChargerPng(
    env: JNIEnv,
    _class: JClass,
    bytes: JByteArray,
) -> jint {
    let Ok(buf) = env.convert_byte_array(bytes) else { return -1 };
    match validate_multiframe_png(&buf) {
        Ok((_, _, nframes)) => nframes as jint,
        Err(_) => -2,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_yasvara_theme_YasThemeCoreJni_nativeScanYthemeZip(
    env: JNIEnv,
    _class: JClass,
    bytes: JByteArray,
) -> jint {
    let Ok(buf) = env.convert_byte_array(bytes) else { return -1 };
    match scan_zip_entries(&buf, MAX_YTHEME_BYTES, MAX_YTHEME_ENTRIES) {
        Ok(entries) => entries.len() as jint,
        Err(_) => -2,
    }
}
