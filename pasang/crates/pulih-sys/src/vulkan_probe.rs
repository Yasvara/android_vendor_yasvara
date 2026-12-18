// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Vulkan Thin-FFI GPU Probe (`std`-only, zero external crates).
//!
//! Dynamically loads `libvulkan.so` (with Linux `libvulkan.so.1` and Android
//! Adreno ICD `/vendor/lib64/hw/vulkan.adreno.so` fallbacks) via raw
//! `extern "C"` `dlopen`/`dlsym`/`dlclose`, creates a minimal headless
//! `VkInstance` (zero extensions required), queries `VkPhysicalDeviceProperties`,
//! and destroys the instance cleanly without ever panicking if Vulkan is absent.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::mem;
use std::ptr;

// ---------------------------------------------------------------------------
// Minimal POSIX / Bionic dynamic linker FFI (zero external crates)
// ---------------------------------------------------------------------------

const RTLD_NOW: c_int = 0x0002;
const RTLD_LOCAL: c_int = 0x0000;

extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn dlerror() -> *const c_char;
}

/// Candidate Vulkan shared libraries probed in priority order.
/// Starts with `libvulkan.so`, then versioned Linux loader `libvulkan.so.1`,
/// then Android system loader and Adreno vendor ICD fallbacks.
pub const VULKAN_PROBE_CANDIDATES: &[&str] = &[
    "libvulkan.so",
    "libvulkan.so.1",
    "/system/lib64/libvulkan.so",
    "/vendor/lib64/hw/vulkan.adreno.so",
    "/mnt/vendor_ro/lib64/hw/vulkan.adreno.so",
];

// ---------------------------------------------------------------------------
// Minimal Vulkan 1.0 C-ABI types & function pointer definitions
// ---------------------------------------------------------------------------

type VkInstance = *mut c_void;
type VkPhysicalDevice = *mut c_void;
type VkResult = i32;
type VkStructureType = u32;
type VkFlags = u32;

const VK_SUCCESS: VkResult = 0;
const VK_INCOMPLETE: VkResult = 5;

const VK_STRUCTURE_TYPE_APPLICATION_INFO: VkStructureType = 0;
const VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO: VkStructureType = 1;

const VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU: u32 = 1;
const VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU: u32 = 2;

const VK_MAX_PHYSICAL_DEVICE_NAME_SIZE: usize = 256;
const VK_UUID_SIZE: usize = 16;

const fn vk_make_api_version(variant: u32, major: u32, minor: u32, patch: u32) -> u32 {
    (variant << 29) | (major << 22) | (minor << 12) | patch
}

type PfnVkVoidFunction = unsafe extern "C" fn();

type PfnVkGetInstanceProcAddr =
    unsafe extern "C" fn(instance: VkInstance, p_name: *const c_char) -> Option<PfnVkVoidFunction>;

type PfnVkCreateInstance = unsafe extern "C" fn(
    p_create_info: *const VkInstanceCreateInfo,
    p_allocator: *const c_void,
    p_instance: *mut VkInstance,
) -> VkResult;

type PfnVkDestroyInstance = unsafe extern "C" fn(instance: VkInstance, p_allocator: *const c_void);

type PfnVkEnumeratePhysicalDevices = unsafe extern "C" fn(
    instance: VkInstance,
    p_physical_device_count: *mut u32,
    p_physical_devices: *mut VkPhysicalDevice,
) -> VkResult;

type PfnVkGetPhysicalDeviceProperties = unsafe extern "C" fn(
    physical_device: VkPhysicalDevice,
    p_properties: *mut VkPhysicalDevicePropertiesBuf,
);

#[repr(C)]
struct VkApplicationInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    p_application_name: *const c_char,
    application_version: u32,
    p_engine_name: *const c_char,
    engine_version: u32,
    api_version: u32,
}

#[repr(C)]
struct VkInstanceCreateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    flags: VkFlags,
    p_application_info: *const VkApplicationInfo,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const c_char,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const c_char,
}

/// ABI-compatible layout for `VkPhysicalDeviceProperties`.
///
/// The leading fields match the Vulkan 1.0 C specification byte-for-byte
/// (offsets 0..292). The trailing 8-byte-aligned padding provides ample space
/// for `VkPhysicalDeviceLimits` (~504 bytes) and
/// `VkPhysicalDeviceSparseProperties` (20 bytes) so that
/// `vkGetPhysicalDeviceProperties` can write the full struct safely.
#[repr(C, align(8))]
struct VkPhysicalDevicePropertiesBuf {
    api_version: u32,
    driver_version: u32,
    vendor_id: u32,
    device_id: u32,
    device_type: u32,
    device_name: [c_char; VK_MAX_PHYSICAL_DEVICE_NAME_SIZE],
    pipeline_cache_uuid: [u8; VK_UUID_SIZE],
    _limits_and_sparse_padding: [u64; 256],
}

impl VkPhysicalDevicePropertiesBuf {
    fn zeroed() -> Self {
        Self {
            api_version: 0,
            driver_version: 0,
            vendor_id: 0,
            device_id: 0,
            device_type: 0,
            device_name: [0; VK_MAX_PHYSICAL_DEVICE_NAME_SIZE],
            pipeline_cache_uuid: [0; VK_UUID_SIZE],
            _limits_and_sparse_padding: [0; 256],
        }
    }
}

// ---------------------------------------------------------------------------
// Public Probe Result
// ---------------------------------------------------------------------------

/// Result of probing the system's Vulkan GPU via thin C-ABI FFI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulkanGpuInfo {
    pub available: bool,
    pub device_name: String,
    pub api_version: String,
    pub driver_version: u32,
    pub detail: String,
}

impl VulkanGpuInfo {
    fn unavailable(detail: String) -> Self {
        Self {
            available: false,
            device_name: String::new(),
            api_version: String::new(),
            driver_version: 0,
            detail,
        }
    }
}

// ---------------------------------------------------------------------------
// Android `hwvulkan` HAL (`HMI`) ABI types for direct `vulkan.adreno.so` ICD
// ---------------------------------------------------------------------------

#[repr(C)]
struct HwModuleMethods {
    open: Option<
        unsafe extern "C" fn(
            module: *const HwModule,
            id: *const c_char,
            device: *mut *mut HwDevice,
        ) -> c_int,
    >,
}

#[repr(C)]
struct HwModule {
    tag: u32,
    module_api_version: u16,
    hal_api_version: u16,
    id: *const c_char,
    name: *const c_char,
    author: *const c_char,
    methods: *const HwModuleMethods,
    dso: *mut c_void,
    reserved: [usize; 32 - 7],
}

#[repr(C)]
struct HwDevice {
    tag: u32,
    version: u32,
    module: *mut HwModule,
    reserved: [usize; 12],
    close: Option<unsafe extern "C" fn(device: *mut HwDevice) -> c_int>,
}

#[repr(C)]
struct HwVulkanDevice {
    common: HwDevice,
    _enumerate_instance_extension_properties: *const c_void,
    create_instance: Option<PfnVkCreateInstance>,
    get_instance_proc_addr: Option<PfnVkGetInstanceProcAddr>,
}

struct HwVulkanDeviceGuard {
    dev: *mut HwVulkanDevice,
}

impl Drop for HwVulkanDeviceGuard {
    fn drop(&mut self) {
        if !self.dev.is_null() {
            // SAFETY: `self.dev` was opened via `HMI.methods->open("vk0")` and is
            // closed once before `DlHandle::drop` unloads the DSO.
            unsafe {
                if let Some(close_fn) = (*self.dev).common.close {
                    let _ = close_fn(&mut (*self.dev).common);
                }
            }
            self.dev = ptr::null_mut();
        }
    }
}

// ---------------------------------------------------------------------------
// RAII Guards for Safe Resource Teardown
// ---------------------------------------------------------------------------

struct DlHandle {
    raw: *mut c_void,
}

impl DlHandle {
    fn open(path: &str) -> Result<Self, String> {
        let c_path = CString::new(path).map_err(|_| format!("invalid path: {path}"))?;
        // SAFETY: `c_path` is a valid NUL-terminated C string; `dlopen` with
        // `RTLD_NOW | RTLD_LOCAL` resolves all symbols immediately and returns
        // either a valid opaque handle or null on failure.
        let raw = unsafe { dlopen(c_path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        if raw.is_null() {
            Err(last_dlerror().unwrap_or_else(|| format!("dlopen({path}) returned null")))
        } else {
            Ok(Self { raw })
        }
    }

    fn symbol(&self, name: &[u8]) -> *mut c_void {
        debug_assert!(name.last() == Some(&0));
        // SAFETY: `self.raw` is a live `dlopen` handle and `name` is NUL-terminated.
        unsafe { dlsym(self.raw, name.as_ptr().cast::<c_char>()) }
    }
}

impl Drop for DlHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` was obtained from `dlopen` and is closed once.
            unsafe {
                let _ = dlclose(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

struct VkInstanceGuard {
    instance: VkInstance,
    destroy_fn: PfnVkDestroyInstance,
}

impl Drop for VkInstanceGuard {
    fn drop(&mut self) {
        if !self.instance.is_null() {
            // SAFETY: `self.instance` is a valid VkInstance created with null allocator
            // and `self.destroy_fn` is the corresponding `vkDestroyInstance` pointer.
            // Drop order in `probe_library` guarantees this runs before `DlHandle::drop`.
            unsafe {
                (self.destroy_fn)(self.instance, ptr::null());
            }
            self.instance = ptr::null_mut();
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn last_dlerror() -> Option<String> {
    // SAFETY: `dlerror` returns either null or a valid NUL-terminated C string.
    let ptr = unsafe { dlerror() };
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `ptr` is non-null and points to a NUL-terminated string from `dlerror`.
        let msg = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
        if msg.is_empty() {
            None
        } else {
            Some(msg)
        }
    }
}

/// Decodes a packed Vulkan `apiVersion` u32 into `"major.minor.patch"`.
pub fn format_vk_api_version(raw: u32) -> String {
    let major = (raw >> 22) & 0x7F;
    let minor = (raw >> 12) & 0x3FF;
    let patch = raw & 0xFFF;
    format!("{major}.{minor}.{patch}")
}

/// Extracts a trimmed UTF-8 string from a fixed-size C `deviceName` buffer.
fn extract_device_name(raw: &[c_char; VK_MAX_PHYSICAL_DEVICE_NAME_SIZE]) -> String {
    let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let bytes: Vec<u8> = raw[..len].iter().map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).trim().to_string()
}

/// Resolves a Vulkan symbol via `vkGetInstanceProcAddr` if available,
/// falling back to `dlsym` on the opened shared library.
unsafe fn resolve_vk_symbol(
    lib: &DlHandle,
    get_proc: Option<PfnVkGetInstanceProcAddr>,
    instance: VkInstance,
    name: &[u8],
) -> *mut c_void {
    debug_assert!(name.last() == Some(&0));
    if let Some(gipa) = get_proc {
        if let Some(fp) = gipa(instance, name.as_ptr().cast::<c_char>()) {
            return fp as *mut c_void;
        }
    }
    lib.symbol(name)
}

fn device_type_priority(device_type: u32) -> u8 {
    match device_type {
        VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU => 3,
        VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU => 2,
        _ => 1,
    }
}

/// Attempts to open an Android `hwvulkan_device_t` (`"vk0"`) via the HAL `HMI`
/// symbol exported by Android Vulkan ICDs such as `vulkan.adreno.so`.
unsafe fn open_hwvulkan_device(lib: &DlHandle) -> Option<HwVulkanDeviceGuard> {
    let hmi_ptr = lib.symbol(b"HMI\0").cast::<HwModule>();
    if hmi_ptr.is_null() {
        return None;
    }
    let methods = (*hmi_ptr).methods;
    if methods.is_null() {
        return None;
    }
    let open_fn = (*methods).open?;
    let mut raw_dev: *mut HwDevice = ptr::null_mut();
    let rc = open_fn(hmi_ptr, b"vk0\0".as_ptr().cast::<c_char>(), &mut raw_dev);
    if rc != 0 || raw_dev.is_null() {
        return None;
    }
    Some(HwVulkanDeviceGuard {
        dev: raw_dev.cast::<HwVulkanDevice>(),
    })
}

fn probe_library(lib_path: &str) -> Result<VulkanGpuInfo, String> {
    // Keep `lib` alive longer than `hw_dev_guard` and `instance_guard`
    // (Rust drops locals in reverse declaration order: `instance_guard` ->
    // `hw_dev_guard` -> `lib`).
    let lib = DlHandle::open(lib_path)?;

    let mut gipa_ptr = lib.symbol(b"vkGetInstanceProcAddr\0");
    if gipa_ptr.is_null() {
        gipa_ptr = lib.symbol(b"vk_icdGetInstanceProcAddr\0");
    }

    // Android Vulkan HAL ICDs (`vulkan.adreno.so`) expose `HMI` (`hwvulkan_module_t`)
    // rather than C-named `vkGetInstanceProcAddr`.
    let hw_dev_guard: Option<HwVulkanDeviceGuard> = if gipa_ptr.is_null() {
        // SAFETY: `lib` is a live `dlopen` handle; `open_hwvulkan_device` validates
        // every pointer before dereferencing.
        unsafe { open_hwvulkan_device(&lib) }
    } else {
        None
    };

    let (get_proc, hal_create_instance): (
        Option<PfnVkGetInstanceProcAddr>,
        Option<PfnVkCreateInstance>,
    ) = if !gipa_ptr.is_null() {
        // SAFETY: `gipa_ptr` was resolved for `vkGetInstanceProcAddr` / `vk_icdGetInstanceProcAddr`.
        (
            Some(unsafe { mem::transmute::<*mut c_void, PfnVkGetInstanceProcAddr>(gipa_ptr) }),
            None,
        )
    } else if let Some(ref hw) = hw_dev_guard {
        // SAFETY: `hw.dev` is a valid opened `hwvulkan_device_t`.
        unsafe { ((*hw.dev).get_instance_proc_addr, (*hw.dev).create_instance) }
    } else {
        // Fallback for Adreno QGL builds exposing mangled `qglinternal::vkGetInstanceProcAddr`.
        let qgl = lib.symbol(b"_ZN11qglinternal21vkGetInstanceProcAddrEP12VkInstance_TPKc\0");
        if qgl.is_null() {
            (None, None)
        } else {
            // SAFETY: `qgl` is Adreno's `vkGetInstanceProcAddr` entry point.
            (
                Some(unsafe { mem::transmute::<*mut c_void, PfnVkGetInstanceProcAddr>(qgl) }),
                None,
            )
        }
    };

    // SAFETY: Resolving standard Vulkan 1.0 global command `vkCreateInstance`.
    let vk_create_instance: PfnVkCreateInstance = if let Some(f) = hal_create_instance {
        f
    } else {
        let create_ptr = unsafe {
            let p = resolve_vk_symbol(&lib, get_proc, ptr::null_mut(), b"vkCreateInstance\0");
            if p.is_null() {
                lib.symbol(b"_ZN11qglinternal16vkCreateInstanceEPK20VkInstanceCreateInfoPK21VkAllocationCallbacksPP12VkInstance_T\0")
            } else {
                p
            }
        };
        if create_ptr.is_null() {
            return Err(format!("{lib_path}: missing vkCreateInstance"));
        }
        // SAFETY: `create_ptr` is the non-null `vkCreateInstance` entry point.
        unsafe { mem::transmute::<*mut c_void, PfnVkCreateInstance>(create_ptr) }
    };

    let app_name = b"pulih-probe\0";
    let engine_name = b"pulih-sys\0";
    let app_info = VkApplicationInfo {
        s_type: VK_STRUCTURE_TYPE_APPLICATION_INFO,
        p_next: ptr::null(),
        p_application_name: app_name.as_ptr().cast::<c_char>(),
        application_version: vk_make_api_version(0, 1, 0, 0),
        p_engine_name: engine_name.as_ptr().cast::<c_char>(),
        engine_version: vk_make_api_version(0, 1, 0, 0),
        api_version: vk_make_api_version(0, 1, 0, 0),
    };
    let create_info = VkInstanceCreateInfo {
        s_type: VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
        p_next: ptr::null(),
        flags: 0,
        p_application_info: &app_info,
        enabled_layer_count: 0,
        pp_enabled_layer_names: ptr::null(),
        enabled_extension_count: 0,
        pp_enabled_extension_names: ptr::null(),
    };

    let mut instance: VkInstance = ptr::null_mut();
    // SAFETY: `create_info` and `app_info` are valid for the duration of the call.
    let res = unsafe { vk_create_instance(&create_info, ptr::null(), &mut instance) };
    if res != VK_SUCCESS || instance.is_null() {
        return Err(format!(
            "{lib_path}: vkCreateInstance failed (VkResult={res})"
        ));
    }

    // Resolve `vkDestroyInstance` immediately so any subsequent error still cleans up.
    // SAFETY: `instance` is a valid live VkInstance.
    let destroy_ptr = unsafe {
        resolve_vk_symbol(&lib, get_proc, instance, b"vkDestroyInstance\0")
    };
    if destroy_ptr.is_null() {
        return Err(format!("{lib_path}: missing vkDestroyInstance"));
    }
    // SAFETY: `destroy_ptr` is the non-null `vkDestroyInstance` entry point.
    let vk_destroy_instance: PfnVkDestroyInstance =
        unsafe { mem::transmute::<*mut c_void, PfnVkDestroyInstance>(destroy_ptr) };

    let instance_guard = VkInstanceGuard {
        instance,
        destroy_fn: vk_destroy_instance,
    };

    // SAFETY: Resolving standard Vulkan 1.0 instance commands on `instance_guard.instance`.
    let enum_ptr = unsafe {
        resolve_vk_symbol(
            &lib,
            get_proc,
            instance_guard.instance,
            b"vkEnumeratePhysicalDevices\0",
        )
    };
    let props_ptr = unsafe {
        resolve_vk_symbol(
            &lib,
            get_proc,
            instance_guard.instance,
            b"vkGetPhysicalDeviceProperties\0",
        )
    };
    if enum_ptr.is_null() || props_ptr.is_null() {
        return Err(format!(
            "{lib_path}: missing vkEnumeratePhysicalDevices or vkGetPhysicalDeviceProperties"
        ));
    }

    // SAFETY: Non-null Vulkan 1.0 function pointers with matching C ABI signatures.
    let vk_enumerate_physical_devices: PfnVkEnumeratePhysicalDevices =
        unsafe { mem::transmute::<*mut c_void, PfnVkEnumeratePhysicalDevices>(enum_ptr) };
    let vk_get_physical_device_properties: PfnVkGetPhysicalDeviceProperties =
        unsafe { mem::transmute::<*mut c_void, PfnVkGetPhysicalDeviceProperties>(props_ptr) };

    let mut device_count: u32 = 0;
    // SAFETY: Querying physical device count with null output buffer per Vulkan spec.
    let count_res = unsafe {
        vk_enumerate_physical_devices(instance_guard.instance, &mut device_count, ptr::null_mut())
    };
    if count_res != VK_SUCCESS && count_res != VK_INCOMPLETE {
        return Err(format!(
            "{lib_path}: vkEnumeratePhysicalDevices(count) failed (VkResult={count_res})"
        ));
    }
    if device_count == 0 {
        return Err(format!("{lib_path}: 0 Vulkan physical devices enumerated"));
    }

    let mut devices: Vec<VkPhysicalDevice> = vec![ptr::null_mut(); device_count as usize];
    // SAFETY: `devices` has capacity for `device_count` handles.
    let list_res = unsafe {
        vk_enumerate_physical_devices(
            instance_guard.instance,
            &mut device_count,
            devices.as_mut_ptr(),
        )
    };
    if list_res != VK_SUCCESS && list_res != VK_INCOMPLETE {
        return Err(format!(
            "{lib_path}: vkEnumeratePhysicalDevices(list) failed (VkResult={list_res})"
        ));
    }
    devices.truncate(device_count as usize);

    let mut best: Option<(u8, VkPhysicalDevicePropertiesBuf)> = None;
    for dev in devices {
        if dev.is_null() {
            continue;
        }
        let mut props = VkPhysicalDevicePropertiesBuf::zeroed();
        // SAFETY: `dev` is a valid physical device handle and `props` is an
        // 8-byte-aligned buffer larger than `sizeof(VkPhysicalDeviceProperties)`.
        unsafe {
            vk_get_physical_device_properties(dev, &mut props);
        }
        let prio = device_type_priority(props.device_type);
        let replace = match &best {
            None => true,
            Some((best_prio, _)) => prio > *best_prio,
        };
        if replace {
            best = Some((prio, props));
        }
    }

    let (_, props) = match best {
        Some(chosen) => chosen,
        None => return Err(format!("{lib_path}: no non-null Vulkan physical device")),
    };

    let device_name = extract_device_name(&props.device_name);
    let api_version = format_vk_api_version(props.api_version);
    let driver_version = props.driver_version;
    let detail = format!(
        "via {lib_path} (vendor=0x{:04x}, device=0x{:04x}, type={}, devices={})",
        props.vendor_id, props.device_id, props.device_type, device_count
    );

    // Explicitly drop `instance_guard` -> `hw_dev_guard` -> `lib` (`DlHandle`).
    drop(instance_guard);
    drop(hw_dev_guard);
    drop(lib);

    Ok(VulkanGpuInfo {
        available: true,
        device_name,
        api_version,
        driver_version,
        detail,
    })
}

fn probe_vulkan_candidates(candidates: &[&str]) -> VulkanGpuInfo {
    let mut errors: Vec<String> = Vec::new();
    for &path in candidates {
        match probe_library(path) {
            Ok(info) => return info,
            Err(err) => errors.push(err),
        }
    }
    let detail = if errors.is_empty() {
        "no Vulkan library candidates configured".to_string()
    } else {
        format!("Vulkan unavailable: {}", errors.join("; "))
    };
    VulkanGpuInfo::unavailable(detail)
}

/// Probes the system for a working Vulkan GPU using thin C-ABI FFI.
///
/// Attempts `dlopen` on `libvulkan.so` (with Linux `libvulkan.so.1` and Android
/// `/vendor/lib64/hw/vulkan.adreno.so` fallbacks), creates a minimal headless
/// `VkInstance` (0 extensions), reads `VkPhysicalDeviceProperties`, destroys
/// the instance, and returns [`VulkanGpuInfo`] without ever panicking if Vulkan
/// is absent.
pub fn probe_vulkan_gpu() -> VulkanGpuInfo {
    probe_vulkan_candidates(VULKAN_PROBE_CANDIDATES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_vk_api_version() {
        assert_eq!(format_vk_api_version(vk_make_api_version(0, 1, 0, 0)), "1.0.0");
        assert_eq!(format_vk_api_version(vk_make_api_version(0, 1, 1, 130)), "1.1.130");
        assert_eq!(format_vk_api_version(vk_make_api_version(0, 1, 3, 275)), "1.3.275");
        assert_eq!(format_vk_api_version(vk_make_api_version(1, 1, 4, 303)), "1.4.303");
    }

    #[test]
    fn test_extract_device_name_handles_nul_and_full_buffer() {
        let mut buf = [0 as c_char; VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
        let sample = b"Adreno (TM) 830  ";
        for (dst, &src) in buf.iter_mut().zip(sample.iter()) {
            *dst = src as c_char;
        }
        assert_eq!(extract_device_name(&buf), "Adreno (TM) 830");

        // Non-NUL-terminated full buffer must not panic.
        let full = [b'A' as c_char; VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
        let extracted = extract_device_name(&full);
        assert_eq!(extracted.len(), VK_MAX_PHYSICAL_DEVICE_NAME_SIZE);

        // Empty buffer.
        let empty = [0 as c_char; VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
        assert_eq!(extract_device_name(&empty), "");
    }

    #[test]
    fn test_vk_physical_device_properties_abi_layout() {
        assert!(mem::size_of::<VkPhysicalDevicePropertiesBuf>() >= 824);
        assert!(mem::align_of::<VkPhysicalDevicePropertiesBuf>() >= 8);

        let props = VkPhysicalDevicePropertiesBuf::zeroed();
        let base = (&props as *const VkPhysicalDevicePropertiesBuf) as usize;
        assert_eq!((&props.api_version as *const u32) as usize - base, 0);
        assert_eq!((&props.driver_version as *const u32) as usize - base, 4);
        assert_eq!((&props.vendor_id as *const u32) as usize - base, 8);
        assert_eq!((&props.device_id as *const u32) as usize - base, 12);
        assert_eq!((&props.device_type as *const u32) as usize - base, 16);
        assert_eq!(
            (&props.device_name as *const [c_char; 256]) as usize - base,
            20
        );
        assert_eq!(
            (&props.pipeline_cache_uuid as *const [u8; 16]) as usize - base,
            276
        );
    }

    #[test]
    fn test_probe_missing_library_clean_fallback() {
        let info = probe_vulkan_candidates(&["/nonexistent/pulih_missing_vulkan.so"]);
        assert!(!info.available);
        assert!(info.device_name.is_empty());
        assert!(info.api_version.is_empty());
        assert_eq!(info.driver_version, 0);
        assert!(info.detail.contains("Vulkan unavailable"));
    }

    #[test]
    fn test_hwvulkan_hal_abi_layout_and_candidates() {
        assert_eq!(mem::size_of::<HwModule>(), 31 * mem::size_of::<usize>());
        assert_eq!(mem::size_of::<HwDevice>(), 15 * mem::size_of::<usize>());
        assert!(VULKAN_PROBE_CANDIDATES.contains(&"/vendor/lib64/hw/vulkan.adreno.so"));
        assert!(VULKAN_PROBE_CANDIDATES.contains(&"/mnt/vendor_ro/lib64/hw/vulkan.adreno.so"));
        assert_eq!(RTLD_NOW, 0x0002);
        assert_eq!(RTLD_LOCAL, 0x0000);
    }

    #[test]
    fn test_probe_vulkan_gpu_never_panics() {
        let info = probe_vulkan_gpu();
        assert!(!info.detail.is_empty());
        if info.available {
            assert!(!info.device_name.is_empty());
            assert!(info.api_version.contains('.'));
        } else {
            assert!(info.device_name.is_empty());
            assert!(info.api_version.is_empty());
            assert_eq!(info.driver_version, 0);
        }
    }
}
