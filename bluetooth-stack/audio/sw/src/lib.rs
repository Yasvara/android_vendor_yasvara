// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Yasvara OS 17 clean-room Rust Software Bluetooth Audio Core HAL
//! (`android.hardware.bluetooth.audio_sw.so`, AIDL `IModule/bluetooth` V2).
//!
//! Loaded by `audiohalservice.qti` via `/vendor/etc/vendor_audio_interfaces.xml`
//! (`method="registerIModuleBluetoothSWQti"`). Resolves `btaudio_offload_if.so` once via
//! `dlopen` (matching PAL / AudioCoreHAL) and bridges SW BT audio streams directly to
//! the shared process-wide `SessionRegistry` FMQ with ARMv9.2 NEON128 PCM DSP.

pub mod module;
pub mod stream;

use core::ffi::CStr;
use std::sync::{Once, OnceLock};

use android_hardware_audio_core::aidl::android::hardware::audio::core::IModule::BnModule;
use binder::BinderFeatures;
use log::{error, info};
use yasvara_bt_audio_core::state::{
    SwPcmConfig, SwPlaybackTrackMeta, SwPresentationPos, SwRecordTrackMeta,
};

/// Resolved zero-overhead function table into `btaudio_offload_if.so`.
pub struct SwBridge {
    pub ensure_factory: extern "C" fn() -> i32,
    pub is_session_ready: extern "C" fn(u32) -> i32,
    pub get_pcm_config: extern "C" fn(u32, *mut SwPcmConfig) -> i32,
    pub start: extern "C" fn(u32, bool) -> i32,
    pub suspend: extern "C" fn(u32) -> i32,
    pub stop: extern "C" fn(u32) -> i32,
    pub write_data: extern "C" fn(u32, *const u8, usize) -> usize,
    pub read_data: extern "C" fn(u32, *mut u8, usize) -> usize,
    pub get_presentation_pos: extern "C" fn(u32, *mut SwPresentationPos) -> i32,
    pub update_source_metadata: extern "C" fn(u32, *const SwPlaybackTrackMeta, usize) -> i32,
    pub update_sink_metadata: extern "C" fn(u32, *const SwRecordTrackMeta, usize) -> i32,
    pub get_latency_modes: extern "C" fn(u32, *mut u32, usize) -> usize,
    pub set_latency_mode: extern "C" fn(u32, u32) -> i32,
}

// SAFETY: All function pointers reside in `btaudio_offload_if.so` kept loaded for process lifetime.
unsafe impl Send for SwBridge {}
unsafe impl Sync for SwBridge {}

static BRIDGE: OnceLock<Option<SwBridge>> = OnceLock::new();
static SW_INIT_ONCE: Once = Once::new();

unsafe fn sym<T: Copy>(handle: *mut libc::c_void, name: &'static CStr) -> Option<T> {
    let ptr = libc::dlsym(handle, name.as_ptr());
    if ptr.is_null() {
        error!("dlsym({:?}) failed in btaudio_offload_if.so", name);
        None
    } else {
        Some(core::mem::transmute_copy(&ptr))
    }
}

fn load_bridge() -> Option<SwBridge> {
    const LIB_PATHS: &[&CStr] = &[
        c"/vendor/lib64/btaudio_offload_if.so",
        c"btaudio_offload_if.so",
    ];
    let mut handle = core::ptr::null_mut();
    for path in LIB_PATHS {
        // Prefer already-loaded instance; otherwise load globally for PAL/AudioCoreHAL sharing.
        handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
        if handle.is_null() {
            handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
        }
        if !handle.is_null() {
            break;
        }
    }
    if handle.is_null() {
        error!("Failed to dlopen btaudio_offload_if.so");
        return None;
    }

    unsafe {
        Some(SwBridge {
            ensure_factory: sym(handle, c"yasvara_bt_audio_ensure_factory")?,
            is_session_ready: sym(handle, c"yasvara_bt_sw_is_session_ready")?,
            get_pcm_config: sym(handle, c"yasvara_bt_sw_get_pcm_config")?,
            start: sym(handle, c"yasvara_bt_sw_start")?,
            suspend: sym(handle, c"yasvara_bt_sw_suspend")?,
            stop: sym(handle, c"yasvara_bt_sw_stop")?,
            write_data: sym(handle, c"yasvara_bt_sw_write_data")?,
            read_data: sym(handle, c"yasvara_bt_sw_read_data")?,
            get_presentation_pos: sym(handle, c"yasvara_bt_sw_get_presentation_pos")?,
            update_source_metadata: sym(handle, c"yasvara_bt_sw_update_source_metadata")?,
            update_sink_metadata: sym(handle, c"yasvara_bt_sw_update_sink_metadata")?,
            get_latency_modes: sym(handle, c"yasvara_bt_sw_get_latency_modes")?,
            set_latency_mode: sym(handle, c"yasvara_bt_sw_set_latency_mode")?,
        })
    }
}

#[inline]
pub fn bridge() -> Option<&'static SwBridge> {
    BRIDGE.get_or_init(load_bridge).as_ref()
}

/// Entry point invoked by `audiohalservice.qti` from `/vendor/etc/vendor_audio_interfaces.xml`.
#[no_mangle]
pub extern "C" fn registerIModuleBluetoothSWQti() -> i32 {
    let mut rc = 0;
    SW_INIT_ONCE.call_once(|| {
        android_logger::init_once(
            android_logger::Config::default()
                .with_tag("YasvaraBtAudioSw")
                .with_max_level(log::LevelFilter::Info),
        );

        if let Some(b) = bridge() {
            let factory_rc = (b.ensure_factory)();
            if factory_rc != 0 {
                error!("yasvara_bt_audio_ensure_factory() returned {factory_rc}");
            }
        } else {
            error!("SwBridge unavailable; continuing with standalone IModule/bluetooth");
        }

        let bt_module = module::ModuleBluetooth::new();
        let binder_service = BnModule::new_binder(bt_module, BinderFeatures::default());
        const SERVICE_NAME: &str = "android.hardware.audio.core.IModule/bluetooth";
        match binder::add_service(SERVICE_NAME, binder_service.as_binder()) {
            Ok(()) => {
                info!("Registered {SERVICE_NAME} (AIDL V2, pure Rust)");
            }
            Err(e) => {
                error!("Failed to register {SERVICE_NAME}: {e:?}");
                rc = -1;
            }
        }
    });
    rc
}
