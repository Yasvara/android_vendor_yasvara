// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust 3-Tier Dynamic GPU Render Backend Selector for `Pulih` Recovery.
//!
//! Zero external crate dependencies: directly invokes POSIX/Bionic `dlopen`,
//! `dlsym`, `dlclose`, and `dlerror` via raw `extern "C"` FFI.
//!
//! Fallback chain (default):
//! 1. **Vulkan** (Default) — Adreno ICD (`vulkan.adreno.so` / `libvulkan_adreno.so`)
//!    or system Vulkan loader (`libvulkan.so` / `libvulkan.so.1`), verified by
//!    resolving `vkGetInstanceProcAddr`.
//! 2. **OpenGL ES (EGL + GLESv2)** (Fallback 1) — Adreno EGL/GLESv2 drivers
//!    (`libEGL_adreno.so` + `libGLESv2_adreno.so`) or generic `libEGL.so` +
//!    `libGLESv2.so`, verified by resolving `eglGetDisplay`, `eglInitialize`,
//!    and `glGetString`.
//! 3. **CPU Software Rasterizer (`pulih-gfx`)** (Fallback 2) — Always available
//!    zero-dependency fallback when GPU libraries are absent or disabled.
//!
//! Runtime override:
//! Set `PULIH_RENDER_BACKEND=vulkan|gles|cpu` to force-test any tier live.

#![allow(dead_code)]

use std::env;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fmt;
use std::mem;
use std::ptr;

// ---------------------------------------------------------------------------
// Minimal dynamic linker FFI declarations (no external `libc` / `libloading`)
// ---------------------------------------------------------------------------

const RTLD_LAZY: c_int = 0x0001;
const RTLD_LOCAL: c_int = 0x0000;

extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn dlerror() -> *const c_char;
}

/// Environment variable name for overriding the render backend tier at runtime.
pub const ENV_RENDER_BACKEND: &str = "PULIH_RENDER_BACKEND";

/// Candidate Vulkan shared library paths probed in priority order.
/// Adreno vendor paths mounted lazily by `pulih::gpu` are checked first,
/// followed by standard Android and Linux loader sonames.
pub const VULKAN_LIB_CANDIDATES: &[&str] = &[
    "/mnt/vendor_ro/lib64/hw/vulkan.adreno.so",
    "/mnt/vendor_ro/lib64/libvulkan_adreno.so",
    "/vendor/lib64/hw/vulkan.adreno.so",
    "/system/lib64/libvulkan.so",
    "libvulkan.so.1",
];

/// Candidate EGL shared library paths probed in priority order.
pub const EGL_LIB_CANDIDATES: &[&str] = &[
    "/mnt/vendor_ro/lib64/egl/libEGL_adreno.so",
    "/vendor/lib64/egl/libEGL_adreno.so",
    "/mnt/vendor_ro/lib64/libEGL.so",
    "/system/lib64/libEGL.so",
    "libEGL.so",
    "libEGL.so.1",
];

/// Candidate OpenGL ES v2/v3 shared library paths probed in priority order.
pub const GLES_LIB_CANDIDATES: &[&str] = &[
    "/mnt/vendor_ro/lib64/egl/libGLESv2_adreno.so",
    "/vendor/lib64/egl/libGLESv2_adreno.so",
    "/mnt/vendor_ro/lib64/libGLESv2.so",
    "/system/lib64/libGLESv2.so",
    "libGLESv2.so",
    "libGLESv2.so.2",
];

// ---------------------------------------------------------------------------
// Minimal Vulkan 1.0 C-ABI types & function pointer definitions
// ---------------------------------------------------------------------------

pub type VkInstance = *mut c_void;
pub type VkPhysicalDevice = *mut c_void;
pub type VkResult = i32;
pub type VkStructureType = u32;
pub type VkFlags = u32;

pub const VK_SUCCESS: VkResult = 0;
pub const VK_NOT_READY: VkResult = 1;
pub const VK_TIMEOUT: VkResult = 2;
pub const VK_ERROR_OUT_OF_HOST_MEMORY: VkResult = -1;
pub const VK_ERROR_OUT_OF_DEVICE_MEMORY: VkResult = -2;
pub const VK_ERROR_INITIALIZATION_FAILED: VkResult = -3;
pub const VK_ERROR_INCOMPATIBLE_DRIVER: VkResult = -9;

pub const VK_STRUCTURE_TYPE_APPLICATION_INFO: VkStructureType = 0;
pub const VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO: VkStructureType = 1;

pub const fn vk_make_api_version(variant: u32, major: u32, minor: u32, patch: u32) -> u32 {
    (variant << 29) | (major << 22) | (minor << 12) | patch
}

pub type PfnVkVoidFunction = unsafe extern "C" fn();

pub type PfnVkGetInstanceProcAddr =
    unsafe extern "C" fn(instance: VkInstance, p_name: *const c_char) -> Option<PfnVkVoidFunction>;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VkApplicationInfo {
    pub s_type: VkStructureType,
    pub p_next: *const c_void,
    pub p_application_name: *const c_char,
    pub application_version: u32,
    pub p_engine_name: *const c_char,
    pub engine_version: u32,
    pub api_version: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VkInstanceCreateInfo {
    pub s_type: VkStructureType,
    pub p_next: *const c_void,
    pub flags: VkFlags,
    pub p_application_info: *const VkApplicationInfo,
    pub enabled_layer_count: u32,
    pub pp_enabled_layer_names: *const *const c_char,
    pub enabled_extension_count: u32,
    pub pp_enabled_extension_names: *const *const c_char,
}

// ---------------------------------------------------------------------------
// Minimal EGL + OpenGL ES 2.0 C-ABI types & function pointer definitions
// ---------------------------------------------------------------------------

pub type EglDisplay = *mut c_void;
pub type EglNativeDisplayType = *mut c_void;
pub type EglBoolean = u32;
pub type EglInt = i32;

pub const EGL_FALSE: EglBoolean = 0;
pub const EGL_TRUE: EglBoolean = 1;
pub const EGL_DEFAULT_DISPLAY: EglNativeDisplayType = ptr::null_mut();
pub const EGL_NO_DISPLAY: EglDisplay = ptr::null_mut();

pub type GLenum = u32;
pub type GLbitfield = u32;
pub type GLfloat = f32;
pub type GLubyte = u8;

pub const GL_COLOR_BUFFER_BIT: GLbitfield = 0x0000_4000;
pub const GL_VENDOR: GLenum = 0x1F00;
pub const GL_RENDERER: GLenum = 0x1F01;
pub const GL_VERSION: GLenum = 0x1F02;

pub type PfnEglGetDisplay =
    unsafe extern "C" fn(display_id: EglNativeDisplayType) -> EglDisplay;
pub type PfnEglInitialize = unsafe extern "C" fn(
    dpy: EglDisplay,
    major: *mut EglInt,
    minor: *mut EglInt,
) -> EglBoolean;
pub type PfnEglTerminate = unsafe extern "C" fn(dpy: EglDisplay) -> EglBoolean;

pub type PfnGlGetString = unsafe extern "C" fn(name: GLenum) -> *const GLubyte;
pub type PfnGlClearColor =
    unsafe extern "C" fn(red: GLfloat, green: GLfloat, blue: GLfloat, alpha: GLfloat);
pub type PfnGlClear = unsafe extern "C" fn(mask: GLbitfield);

// ---------------------------------------------------------------------------
// RAII dynamic library wrapper
// ---------------------------------------------------------------------------

struct DynLib {
    handle: *mut c_void,
    path: String,
}

// SAFETY: Dynamic library handles returned by `dlopen` are process-global opaque
// pointers; `dlsym` and `dlclose` are thread-safe on POSIX/Linux/Bionic.
unsafe impl Send for DynLib {}
unsafe impl Sync for DynLib {}

impl DynLib {
    fn open(path: &str) -> Result<Self, String> {
        let c_path = CString::new(path).map_err(|_| format!("interior NUL in library path: {path}"))?;
        // Clear any stale dlerror before calling dlopen.
        unsafe {
            let _ = dlerror();
            let handle = dlopen(c_path.as_ptr(), RTLD_LAZY | RTLD_LOCAL);
            if handle.is_null() {
                let err = dlerror();
                let msg = if err.is_null() {
                    "dlopen returned NULL".to_string()
                } else {
                    CStr::from_ptr(err).to_string_lossy().into_owned()
                };
                return Err(msg);
            }
            Ok(Self {
                handle,
                path: path.to_string(),
            })
        }
    }

    fn symbol_raw(&self, name: &str) -> Option<*mut c_void> {
        let c_name = CString::new(name).ok()?;
        unsafe {
            let _ = dlerror();
            let sym = dlsym(self.handle, c_name.as_ptr());
            if sym.is_null() {
                None
            } else {
                Some(sym)
            }
        }
    }

    fn path(&self) -> &str {
        &self.path
    }
}

impl Drop for DynLib {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                let _ = dlclose(self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}

impl fmt::Debug for DynLib {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynLib")
            .field("path", &self.path)
            .field("loaded", &(!self.handle.is_null()))
            .finish()
    }
}

// ---------------------------------------------------------------------------
// RenderBackendKind & GpuBackendProbe
// ---------------------------------------------------------------------------

/// 3-tier render backend selection order:
/// `Vulkan` (default) -> `OpenGlEs` (fallback 1) -> `CpuSoftware` (fallback 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderBackendKind {
    Vulkan,
    OpenGlEs,
    CpuSoftware,
}

impl RenderBackendKind {
    /// Canonical lowercase identifier for logs and `PULIH_RENDER_BACKEND`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vulkan => "vulkan",
            Self::OpenGlEs => "gles",
            Self::CpuSoftware => "cpu",
        }
    }

    /// Parses a user/env string into a `RenderBackendKind`.
    /// Accepts `vulkan`/`vk`, `gles`/`gles2`/`glesv2`/`egl`/`opengles`/`opengl_es`,
    /// and `cpu`/`software`/`sw`/`pulih-gfx` (case-insensitive, trimmed).
    pub fn parse_override(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "vulkan" | "vk" => Some(Self::Vulkan),
            "gles" | "gles2" | "glesv2" | "egl" | "opengles" | "opengl_es" | "opengl-es" => {
                Some(Self::OpenGlEs)
            }
            "cpu" | "software" | "sw" | "pulih-gfx" | "pulih_gfx" => Some(Self::CpuSoftware),
            _ => None,
        }
    }

    /// Reads `PULIH_RENDER_BACKEND` from the process environment.
    pub fn from_env() -> Option<Self> {
        env::var(ENV_RENDER_BACKEND)
            .ok()
            .and_then(|v| Self::parse_override(&v))
    }
}

impl fmt::Display for RenderBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pure decision function for 3-tier fallback selection.
///
/// Priority:
/// - `preferred` (explicit caller argument) takes precedence over `env_override`.
/// - Requested `Vulkan` (or `None` default): `Vulkan -> OpenGlEs -> CpuSoftware`.
/// - Requested `OpenGlEs`: `OpenGlEs -> CpuSoftware` (does not escalate to Vulkan).
/// - Requested `CpuSoftware`: `CpuSoftware`.
pub fn resolve_backend_tier(
    preferred: Option<RenderBackendKind>,
    env_override: Option<RenderBackendKind>,
    vulkan_available: bool,
    gles_available: bool,
) -> RenderBackendKind {
    let target = preferred.or(env_override).unwrap_or(RenderBackendKind::Vulkan);
    match target {
        RenderBackendKind::Vulkan => {
            if vulkan_available {
                RenderBackendKind::Vulkan
            } else if gles_available {
                RenderBackendKind::OpenGlEs
            } else {
                RenderBackendKind::CpuSoftware
            }
        }
        RenderBackendKind::OpenGlEs => {
            if gles_available {
                RenderBackendKind::OpenGlEs
            } else {
                RenderBackendKind::CpuSoftware
            }
        }
        RenderBackendKind::CpuSoftware => RenderBackendKind::CpuSoftware,
    }
}

/// Diagnostic snapshot returned by probing available GPU/CPU backends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuBackendProbe {
    pub active: RenderBackendKind,
    pub vulkan_available: bool,
    pub gles_available: bool,
    pub vulkan_lib_path: Option<String>,
    pub egl_lib_path: Option<String>,
    pub gles_lib_path: Option<String>,
    pub detail: String,
}

// ---------------------------------------------------------------------------
// Loaded C-ABI dispatch tables
// ---------------------------------------------------------------------------

/// Dynamically loaded Vulkan entry point dispatch table.
#[derive(Debug)]
pub struct VulkanDispatch {
    _lib: DynLib,
    pub vk_get_instance_proc_addr: PfnVkGetInstanceProcAddr,
}

impl VulkanDispatch {
    /// Resolves a Vulkan function pointer via `vkGetInstanceProcAddr`.
    pub fn get_instance_proc_addr(
        &self,
        instance: VkInstance,
        name: &str,
    ) -> Option<PfnVkVoidFunction> {
        let c_name = CString::new(name).ok()?;
        unsafe { (self.vk_get_instance_proc_addr)(instance, c_name.as_ptr()) }
    }

    /// Returns the filesystem path or soname of the loaded Vulkan library.
    pub fn lib_path(&self) -> &str {
        self._lib.path()
    }
}

/// Dynamically loaded EGL + OpenGL ES v2 dispatch table.
#[derive(Debug)]
pub struct GlesDispatch {
    _egl_lib: DynLib,
    _gles_lib: DynLib,
    pub egl_get_display: PfnEglGetDisplay,
    pub egl_initialize: PfnEglInitialize,
    pub egl_terminate: Option<PfnEglTerminate>,
    pub gl_get_string: PfnGlGetString,
    pub gl_clear_color: Option<PfnGlClearColor>,
    pub gl_clear: Option<PfnGlClear>,
}

impl GlesDispatch {
    /// Queries the default EGL display handle (`EGL_DEFAULT_DISPLAY`).
    pub fn get_default_display(&self) -> EglDisplay {
        unsafe { (self.egl_get_display)(EGL_DEFAULT_DISPLAY) }
    }

    /// Initializes an EGL display and returns its `(major, minor)` version on success.
    pub fn initialize(&self, dpy: EglDisplay) -> Option<(i32, i32)> {
        if dpy.is_null() {
            return None;
        }
        let mut major: EglInt = 0;
        let mut minor: EglInt = 0;
        let ok = unsafe { (self.egl_initialize)(dpy, &mut major, &mut minor) };
        if ok == EGL_TRUE {
            Some((major, minor))
        } else {
            None
        }
    }

    /// Terminates an initialized EGL display if `eglTerminate` was resolved.
    pub fn terminate(&self, dpy: EglDisplay) -> bool {
        if dpy.is_null() {
            return false;
        }
        match self.egl_terminate {
            Some(f) => unsafe { f(dpy) == EGL_TRUE },
            None => false,
        }
    }

    /// Sets the OpenGL ES clear color if `glClearColor` is available.
    /// Caller must have an active EGL/GLES context on the current thread.
    pub fn clear_color(&self, r: f32, g: f32, b: f32, a: f32) -> bool {
        match self.gl_clear_color {
            Some(f) => {
                unsafe { f(r, g, b, a) };
                true
            }
            None => false,
        }
    }

    /// Clears the active OpenGL ES color buffer if `glClear` is available.
    /// Caller must have an active EGL/GLES context on the current thread.
    pub fn clear(&self, mask: GLbitfield) -> bool {
        match self.gl_clear {
            Some(f) => {
                unsafe { f(mask) };
                true
            }
            None => false,
        }
    }

    pub fn egl_lib_path(&self) -> &str {
        self._egl_lib.path()
    }

    pub fn gles_lib_path(&self) -> &str {
        self._gles_lib.path()
    }
}

// ---------------------------------------------------------------------------
// Dynamic probes for Vulkan & OpenGL ES
// ---------------------------------------------------------------------------

fn try_load_vulkan(candidates: &[&str]) -> Option<VulkanDispatch> {
    for &path in candidates {
        let Ok(lib) = DynLib::open(path) else {
            continue;
        };
        let Some(sym) = lib.symbol_raw("vkGetInstanceProcAddr") else {
            continue;
        };
        // SAFETY: `dlsym` returned a non-null symbol for `vkGetInstanceProcAddr`,
        // whose C ABI signature matches `PfnVkGetInstanceProcAddr`.
        let vk_get_instance_proc_addr: PfnVkGetInstanceProcAddr = unsafe { mem::transmute(sym) };
        return Some(VulkanDispatch {
            _lib: lib,
            vk_get_instance_proc_addr,
        });
    }
    None
}

fn try_load_gles(egl_candidates: &[&str], gles_candidates: &[&str]) -> Option<GlesDispatch> {
    let mut loaded_egl: Option<(DynLib, PfnEglGetDisplay, PfnEglInitialize, Option<PfnEglTerminate>)> =
        None;

    for &path in egl_candidates {
        let Ok(lib) = DynLib::open(path) else {
            continue;
        };
        let (Some(get_disp_sym), Some(init_sym)) = (
            lib.symbol_raw("eglGetDisplay"),
            lib.symbol_raw("eglInitialize"),
        ) else {
            continue;
        };
        let term_sym = lib.symbol_raw("eglTerminate");
        unsafe {
            let egl_get_display: PfnEglGetDisplay = mem::transmute(get_disp_sym);
            let egl_initialize: PfnEglInitialize = mem::transmute(init_sym);
            let egl_terminate: Option<PfnEglTerminate> = term_sym.map(|s| mem::transmute(s));
            loaded_egl = Some((lib, egl_get_display, egl_initialize, egl_terminate));
        }
        break;
    }

    let (egl_lib, egl_get_display, egl_initialize, egl_terminate) = loaded_egl?;

    for &path in gles_candidates {
        let Ok(gles_lib) = DynLib::open(path) else {
            continue;
        };
        let Some(get_str_sym) = gles_lib.symbol_raw("glGetString") else {
            continue;
        };
        let clear_color_sym = gles_lib.symbol_raw("glClearColor");
        let clear_sym = gles_lib.symbol_raw("glClear");
        unsafe {
            let gl_get_string: PfnGlGetString = mem::transmute(get_str_sym);
            let gl_clear_color: Option<PfnGlClearColor> =
                clear_color_sym.map(|s| mem::transmute(s));
            let gl_clear: Option<PfnGlClear> = clear_sym.map(|s| mem::transmute(s));
            return Some(GlesDispatch {
                _egl_lib: egl_lib,
                _gles_lib: gles_lib,
                egl_get_display,
                egl_initialize,
                egl_terminate,
                gl_get_string,
                gl_clear_color,
                gl_clear,
            });
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Safe top-level GpuRenderEngine
// ---------------------------------------------------------------------------

/// Safe, non-panicking wrapper managing the active 3-tier render backend
/// (`Vulkan` -> `OpenGlEs` -> `CpuSoftware`) and its loaded C-ABI dispatch table.
#[derive(Debug)]
pub struct GpuRenderEngine {
    probe: GpuBackendProbe,
    vulkan: Option<VulkanDispatch>,
    gles: Option<GlesDispatch>,
}

impl GpuRenderEngine {
    /// Probes available GPU libraries and initializes the highest-priority
    /// backend permitted by `preferred` or `PULIH_RENDER_BACKEND`.
    ///
    /// Guarantees:
    /// - **Never panics** on missing libraries, broken symbols, or headless hosts.
    /// - Gracefully falls back `Vulkan -> OpenGlEs -> CpuSoftware`.
    /// - When `CpuSoftware` is explicitly requested (via `preferred` or
    ///   `PULIH_RENDER_BACKEND=cpu`), skips `dlopen` entirely for maximum safety.
    pub fn probe_and_init(preferred: Option<RenderBackendKind>) -> GpuRenderEngine {
        Self::probe_and_init_with_candidates(
            preferred,
            RenderBackendKind::from_env(),
            VULKAN_LIB_CANDIDATES,
            EGL_LIB_CANDIDATES,
            GLES_LIB_CANDIDATES,
        )
    }

    fn probe_and_init_with_candidates(
        preferred: Option<RenderBackendKind>,
        env_override: Option<RenderBackendKind>,
        vulkan_candidates: &[&str],
        egl_candidates: &[&str],
        gles_candidates: &[&str],
    ) -> GpuRenderEngine {
        let requested = preferred.or(env_override).unwrap_or(RenderBackendKind::Vulkan);

        // If CPU software rasterizer is explicitly forced, avoid touching vendor
        // GPU shared objects at all.
        if requested == RenderBackendKind::CpuSoftware {
            return GpuRenderEngine {
                probe: GpuBackendProbe {
                    active: RenderBackendKind::CpuSoftware,
                    vulkan_available: false,
                    gles_available: false,
                    vulkan_lib_path: None,
                    egl_lib_path: None,
                    gles_lib_path: None,
                    detail: "CPU software rasterizer (pulih-gfx) forced via override".to_string(),
                },
                vulkan: None,
                gles: None,
            };
        }

        let vulkan_dispatch = if requested == RenderBackendKind::Vulkan {
            try_load_vulkan(vulkan_candidates)
        } else {
            None
        };
        let vulkan_available = vulkan_dispatch.is_some();
        let vulkan_lib_path = vulkan_dispatch.as_ref().map(|v| v.lib_path().to_string());

        // Probe OpenGL ES if Vulkan is unavailable or OpenGL ES was explicitly requested.
        let gles_dispatch = if !vulkan_available || requested == RenderBackendKind::OpenGlEs {
            try_load_gles(egl_candidates, gles_candidates)
        } else {
            None
        };
        let gles_available = gles_dispatch.is_some();
        let egl_lib_path = gles_dispatch.as_ref().map(|g| g.egl_lib_path().to_string());
        let gles_lib_path = gles_dispatch
            .as_ref()
            .map(|g| g.gles_lib_path().to_string());

        let active = resolve_backend_tier(preferred, env_override, vulkan_available, gles_available);

        let detail = match active {
            RenderBackendKind::Vulkan => format!(
                "Vulkan active via {}",
                vulkan_lib_path.as_deref().unwrap_or("<unknown>")
            ),
            RenderBackendKind::OpenGlEs => {
                let prefix = if requested == RenderBackendKind::Vulkan {
                    "Vulkan unavailable; fell back to OpenGL ES"
                } else {
                    "OpenGL ES active"
                };
                format!(
                    "{prefix} (EGL={}, GLESv2={})",
                    egl_lib_path.as_deref().unwrap_or("<unknown>"),
                    gles_lib_path.as_deref().unwrap_or("<unknown>"),
                )
            }
            RenderBackendKind::CpuSoftware => {
                if requested == RenderBackendKind::OpenGlEs {
                    "OpenGL ES unavailable; fell back to CPU software rasterizer (pulih-gfx)"
                        .to_string()
                } else {
                    "Vulkan and OpenGL ES unavailable; fell back to CPU software rasterizer (pulih-gfx)"
                        .to_string()
                }
            }
        };

        GpuRenderEngine {
            probe: GpuBackendProbe {
                active,
                vulkan_available,
                gles_available,
                vulkan_lib_path,
                egl_lib_path,
                gles_lib_path,
                detail,
            },
            vulkan: if active == RenderBackendKind::Vulkan {
                vulkan_dispatch
            } else {
                None
            },
            gles: if active == RenderBackendKind::OpenGlEs {
                gles_dispatch
            } else {
                None
            },
        }
    }

    /// Returns the probe metadata and active backend summary.
    pub fn probe(&self) -> &GpuBackendProbe {
        &self.probe
    }

    /// Returns the currently active render backend tier.
    pub fn active_backend(&self) -> RenderBackendKind {
        self.probe.active
    }

    /// Returns `true` when hardware-accelerated rendering (`Vulkan` or `OpenGlEs`) is active.
    pub fn is_gpu_accelerated(&self) -> bool {
        matches!(
            self.probe.active,
            RenderBackendKind::Vulkan | RenderBackendKind::OpenGlEs
        )
    }

    /// Returns the active Vulkan dispatch table if `Vulkan` is selected.
    pub fn vulkan(&self) -> Option<&VulkanDispatch> {
        self.vulkan.as_ref()
    }

    /// Returns the active EGL/GLESv2 dispatch table if `OpenGlEs` is selected.
    pub fn gles(&self) -> Option<&GlesDispatch> {
        self.gles.as_ref()
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_priority_default_vulkan_to_gles_to_cpu() {
        // Default (no preference, no env): Vulkan > OpenGlEs > CpuSoftware
        assert_eq!(
            resolve_backend_tier(None, None, true, true),
            RenderBackendKind::Vulkan
        );
        assert_eq!(
            resolve_backend_tier(None, None, true, false),
            RenderBackendKind::Vulkan
        );
        assert_eq!(
            resolve_backend_tier(None, None, false, true),
            RenderBackendKind::OpenGlEs
        );
        assert_eq!(
            resolve_backend_tier(None, None, false, false),
            RenderBackendKind::CpuSoftware
        );
    }

    #[test]
    fn fallback_priority_explicit_and_env_overrides() {
        // Env override to GLES never escalates to Vulkan even if Vulkan is available.
        assert_eq!(
            resolve_backend_tier(None, Some(RenderBackendKind::OpenGlEs), true, true),
            RenderBackendKind::OpenGlEs
        );
        // Env override to GLES falls back to CPU if GLES is unavailable.
        assert_eq!(
            resolve_backend_tier(None, Some(RenderBackendKind::OpenGlEs), true, false),
            RenderBackendKind::CpuSoftware
        );
        // Env override to CPU always selects CPU.
        assert_eq!(
            resolve_backend_tier(None, Some(RenderBackendKind::CpuSoftware), true, true),
            RenderBackendKind::CpuSoftware
        );
        // Explicit `preferred` takes precedence over `env_override`.
        assert_eq!(
            resolve_backend_tier(
                Some(RenderBackendKind::CpuSoftware),
                Some(RenderBackendKind::Vulkan),
                true,
                true
            ),
            RenderBackendKind::CpuSoftware
        );
        assert_eq!(
            resolve_backend_tier(
                Some(RenderBackendKind::Vulkan),
                Some(RenderBackendKind::CpuSoftware),
                false,
                true
            ),
            RenderBackendKind::OpenGlEs
        );
    }

    #[test]
    fn env_override_parsing_variants() {
        assert_eq!(
            RenderBackendKind::parse_override("vulkan"),
            Some(RenderBackendKind::Vulkan)
        );
        assert_eq!(
            RenderBackendKind::parse_override("  VK "),
            Some(RenderBackendKind::Vulkan)
        );
        assert_eq!(
            RenderBackendKind::parse_override("gles"),
            Some(RenderBackendKind::OpenGlEs)
        );
        assert_eq!(
            RenderBackendKind::parse_override("GLESv2"),
            Some(RenderBackendKind::OpenGlEs)
        );
        assert_eq!(
            RenderBackendKind::parse_override("OpenGL_ES"),
            Some(RenderBackendKind::OpenGlEs)
        );
        assert_eq!(
            RenderBackendKind::parse_override("egl"),
            Some(RenderBackendKind::OpenGlEs)
        );
        assert_eq!(
            RenderBackendKind::parse_override("cpu"),
            Some(RenderBackendKind::CpuSoftware)
        );
        assert_eq!(
            RenderBackendKind::parse_override("pulih-gfx"),
            Some(RenderBackendKind::CpuSoftware)
        );
        assert_eq!(RenderBackendKind::parse_override(""), None);
        assert_eq!(RenderBackendKind::parse_override("metal"), None);
    }

    #[test]
    fn missing_libraries_gracefully_fall_back_to_cpu_without_panic() {
        let missing = &["/nonexistent/pulih/lib_missing_1.so", "/nonexistent/lib_missing_2.so"];
        let engine = GpuRenderEngine::probe_and_init_with_candidates(
            None,
            None,
            missing,
            missing,
            missing,
        );
        assert_eq!(engine.active_backend(), RenderBackendKind::CpuSoftware);
        assert!(!engine.is_gpu_accelerated());
        assert!(!engine.probe().vulkan_available);
        assert!(!engine.probe().gles_available);
        assert!(engine.probe().vulkan_lib_path.is_none());
        assert!(engine.probe().egl_lib_path.is_none());
        assert!(engine.probe().gles_lib_path.is_none());
        assert!(engine.vulkan().is_none());
        assert!(engine.gles().is_none());
        assert!(engine.probe().detail.contains("CPU software rasterizer"));
    }

    #[test]
    fn forced_cpu_override_skips_gpu_load() {
        let engine = GpuRenderEngine::probe_and_init(Some(RenderBackendKind::CpuSoftware));
        assert_eq!(engine.active_backend(), RenderBackendKind::CpuSoftware);
        assert!(!engine.is_gpu_accelerated());
        assert!(engine.vulkan().is_none());
        assert!(engine.gles().is_none());
    }

    #[test]
    fn safe_headless_probe_on_linux_host() {
        // Must never panic regardless of whether host has Vulkan, EGL/GLES, or neither.
        let engine = GpuRenderEngine::probe_and_init(None);
        let probe = engine.probe();
        assert!(!probe.detail.is_empty());
        match probe.active {
            RenderBackendKind::Vulkan => {
                assert!(probe.vulkan_available);
                assert!(probe.vulkan_lib_path.is_some());
                assert!(engine.vulkan().is_some());
                assert!(engine.is_gpu_accelerated());
            }
            RenderBackendKind::OpenGlEs => {
                assert!(probe.gles_available);
                assert!(probe.egl_lib_path.is_some());
                assert!(probe.gles_lib_path.is_some());
                assert!(engine.gles().is_some());
                assert!(engine.is_gpu_accelerated());
            }
            RenderBackendKind::CpuSoftware => {
                assert!(!engine.is_gpu_accelerated());
                assert!(engine.vulkan().is_none());
                assert!(engine.gles().is_none());
            }
        }
    }

    #[test]
    fn c_abi_constants_and_structs_sanity() {
        assert_eq!(VK_SUCCESS, 0);
        assert_eq!(vk_make_api_version(0, 1, 1, 0), (1 << 22) | (1 << 12));
        assert_eq!(GL_COLOR_BUFFER_BIT, 0x0000_4000);
        assert!(mem::size_of::<VkApplicationInfo>() >= 48);
        assert!(mem::size_of::<VkInstanceCreateInfo>() >= 64);
    }
}
