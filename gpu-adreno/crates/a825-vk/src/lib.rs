//! Yasvara pure-Rust Vulkan 1.3 ICD & Android HAL (`HMI`) for Adreno 825 (SM8735 / `gen8_6_0`).
//!
//! Exports:
//! - `HMI` (`hwvulkan_module_t`) for Android `libvulkan.so` HAL loader (`hw_get_module("vulkan")`).
//! - `vk_icdGetInstanceProcAddr` & `vk_icdNegotiateLoaderICDInterfaceVersion` for direct ICD loading.
//! - Complete Vulkan Compute pipeline backed by `a825-kgsl`, `a825-pm4`, `a825-ir3`, and `a825-spirv`.

#![allow(clippy::missing_safety_doc)]

pub mod abi;
mod ext_api;

use abi::*;
use ext_api::*;
use a825_hw::gfx::{compute_ubwc5_layout_32bpp, vk_format_to_a8x, A8xxTexMemobj, A8xxTexSamp};
use a825_hw::{a825, fmt, regid, REGID_UNUSED};
use a825_kgsl::{
    wait_timestamp_raw, KgslBo, KgslContext, KgslDevice, Pm4Ring, ProbeInfo,
    KGSL_CONTEXT_NO_GMEM_ALLOC, KGSL_CONTEXT_PER_CONTEXT_TS, KGSL_CONTEXT_PREAMBLE,
    KGSL_CONTEXT_SAVE_GMEM, KGSL_CTX_STAT_NO_ERROR, KGSL_MEMTYPE_SHADER,
};
use a825_pm4::{
    CmdStream, ComputeDispatch, GfxA2dBlit, GfxBlendState, GfxDepthStencilState, GfxDepthTarget,
    GfxDrawCall, GfxDrawItem, GfxDrawKind, GfxIndexedDrawCall, GfxPipelineState, GfxRasterState,
    GfxRenderPassExtras, GfxRenderTarget, GfxScissor, GfxVertexAttr, GfxVertexBinding,
    GfxViewport, UbwcLayout,
};
use a825_spirv::{
    compile_spirv_compute, compile_spirv_graphics, CompiledComputeShader, CompiledGraphicsShader,
    GraphicsStage, CONST_PUSH_BASE_VEC4, CONST_TOTAL_VEC4, GPR_LOCAL_ID, GPR_WGID,
};
use a825_spirv::compiler::GFX_UBO_CONST_BASE_DWORD;
use std::collections::{BTreeSet, HashMap};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::mem;
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

extern "C" {
    fn close(fd: c_int) -> c_int;
    fn dup(fd: c_int) -> c_int;
    fn mmap(addr: *mut c_void, len: usize, prot: c_int, flags: c_int, fd: c_int, off: i64) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

type AndroidLogWriteFn = unsafe extern "C" fn(c_int, *const c_char, *const c_char) -> c_int;
const ANDROID_LOG_INFO: c_int = 4;
const ANDROID_LOG_WARN: c_int = 5;
const ANDROID_LOG_ERROR: c_int = 6;

fn vk_log(prio: c_int, msg: &str) {
    static LOG_FN: OnceLock<Option<AndroidLogWriteFn>> = OnceLock::new();
    let f = *LOG_FN.get_or_init(|| unsafe {
        let h = dlopen(b"liblog.so\0".as_ptr().cast(), 1 /* RTLD_LAZY */);
        if h.is_null() {
            return None;
        }
        let sym = dlsym(h, b"__android_log_write\0".as_ptr().cast());
        if sym.is_null() {
            None
        } else {
            Some(mem::transmute::<*mut c_void, AndroidLogWriteFn>(sym))
        }
    });
    if let Some(write_fn) = f {
        if let Ok(c_msg) = CString::new(msg) {
            unsafe {
                write_fn(prio, b"YasvaraVK\0".as_ptr().cast(), c_msg.as_ptr());
            }
        }
    }
}

fn log_missing_proc_once(name: &str) {
    static SEEN: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    let m = SEEN.get_or_init(|| Mutex::new(BTreeSet::new()));
    if let Ok(mut set) = m.lock() {
        if set.insert(name.to_string()) {
            vk_log(ANDROID_LOG_WARN, &format!("MISSING_PROC: {name}"));
        }
    }
}

// --- Internal Vulkan Object Types ---

#[repr(C)]
struct InstanceObj {
    dispatch: HwVulkanDispatch,
    phys: *mut PhysicalDeviceObj,
}

#[repr(C)]
struct PhysicalDeviceObj {
    dispatch: HwVulkanDispatch,
    probe: ProbeInfo,
}

#[repr(C)]
struct DeviceObj {
    dispatch: HwVulkanDispatch,
    // Heap-pinned KgslDevice so Bo/Context/Ring handles remain valid until vkDestroyDevice.
    kgsl: *mut KgslDevice,
    queue: *mut QueueObj,
    queue1: *mut QueueObj,
    // 512 KiB GPU-visible bindless texture/sampler descriptor ring (512 x 1 KiB slots: slot 0 = dummy template).
    desc_table_bo: KgslBo<'static>,
    desc_ring_idx: AtomicU32,
    // 64 KiB zero-filled dummy BO for safe unbound UBO/SSBO/texture reads (prevents GPU page faults).
    dummy_zero_bo: KgslBo<'static>,
    // Dedicated 3D textured-quad blit shader BOs + 16-slot ring descriptor table (16 KiB).
    blit_vs_bo: KgslBo<'static>,
    blit_fs_bo: KgslBo<'static>,
    blit_desc_bo: KgslBo<'static>,
    blit_ring_idx: AtomicU32,
    blit_vs_blocks: u32,
    blit_fs_blocks: u32,
    retired_bos: Mutex<Vec<KgslBo<'static>>>,
    retired_imported_ids: Mutex<Vec<u32>>,
}

struct QueueState {
    ctx: KgslContext<'static>,
    ring: Pm4Ring<'static>,
    last_ts: u32,
}

#[repr(C)]
struct QueueObj {
    dispatch: HwVulkanDispatch,
    device: *mut DeviceObj,
    state: Arc<Mutex<QueueState>>,
}

struct MemoryObj {
    bo: KgslBo<'static>,
}

pub(crate) struct BufferObj {
    size: u64,
    gpuaddr: u64,
    cpu_ptr: *mut u8,
}

pub(crate) struct ImageObj {
    device: *mut DeviceObj,
    width: u32,
    pub(crate) height: u32,
    _format: u32,
    pub(crate) pitch_bytes: u32,
    size_bytes: u64,
    gpuaddr: u64,
    cpu_ptr: *mut u8,
    imported_bo_id: u32,
    ubwc: Option<UbwcLayout>,
}

pub(crate) struct SemaphoreObj {
    sync_fd: Mutex<Option<c_int>>,
    pub(crate) timeline_value: AtomicU64,
}

impl Drop for SemaphoreObj {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.sync_fd.lock() {
            if let Some(fd) = guard.take() {
                if fd >= 0 {
                    unsafe {
                        let _ = close(fd);
                    }
                }
            }
        }
    }
}

struct ImageViewObj {
    image: *const ImageObj,
    format: u32,
    swiz: [u32; 4],
}

pub(crate) struct RenderPassObj {
    pub(crate) color_atts: Vec<(usize, u32, u32)>, // (att_idx, load_op, format)
    pub(crate) depth_att_idx: Option<usize>,
    pub(crate) depth_load_op: u32,
    pub(crate) depth_format: u32,
}

struct FramebufferObj {
    attachments: Vec<*const ImageObj>,
    width: u32,
    pub(crate) height: u32,
}

struct ShaderModuleObj {
    spirv: Vec<u32>,
}

enum PipelineObj {
    Compute {
        shader_bo: KgslBo<'static>,
        compiled: CompiledComputeShader,
    },
    Graphics {
        vs_bo: KgslBo<'static>,
        fs_bo: KgslBo<'static>,
        vs: CompiledGraphicsShader,
        fs: CompiledGraphicsShader,
        blend: GfxBlendState,
        depth_stencil: GfxDepthStencilState,
        raster: GfxRasterState,
        vertex_bindings: Vec<VkVertexInputBindingDescription>,
        vertex_attrs: Vec<VkVertexInputAttributeDescription>,
    },
}

#[allow(dead_code)]
struct SamplerObj {
    hw_samp: A8xxTexSamp,
}

struct PipelineCacheObj {
    blob: Mutex<Vec<u8>>,
}

struct DescriptorSetObj {
    /// `binding -> (gpuaddr, size)`
    bindings: HashMap<u32, (u64, u64)>,
    /// `binding -> cpu_ptr`
    binding_cpu: HashMap<u32, *mut u8>,
    /// `binding -> (image_view_handle, sampler_handle)`
    images: HashMap<u32, (u64, u64)>,
    /// Sorted list of dynamic UBO/SSBO bindings (`descriptorType == 8 || 9`).
    dynamic_bindings: Vec<u32>,
}

#[allow(dead_code)]
#[derive(Clone)]
enum RecordedCmd {
    BindPipeline {
        bind_point: u32,
        pipeline: u64,
    },
    BindDescriptorSet {
        set_idx: u32,
        ds: u64,
        dynamic_offsets: Vec<u32>,
    },
    PushConstants {
        stage_flags: VkFlags,
        offset: u32,
        data: Vec<u32>,
    },
    SetViewport(GfxViewport),
    SetScissor(GfxScissor),
    SetBlendConstants([f32; 4]),
    SetDepthBias {
        constant: f32,
        clamp: f32,
        slope: f32,
    },
    SetStencilReference(u8),
    SetCullMode {
        cull_front: bool,
        cull_back: bool,
    },
    SetFrontFace {
        ccw_is_front: bool,
    },
    SetDepthTestEnable(bool),
    SetDepthWriteEnable(bool),
    SetDepthCompareOp(u32),
    BindVertexBuffer {
        binding: u32,
        buffer: u64,
        offset: u64,
    },
    BindIndexBuffer {
        buffer: u64,
        offset: u64,
        is_32bit: bool,
    },
    PipelineBarrier,
    Dispatch {
        gx: u32,
        gy: u32,
        gz: u32,
    },
    BeginRenderPass {
        render_pass: u64,
        framebuffer: u64,
        clear_colors: Vec<Option<[u8; 4]>>,
        clear_depth: Option<f32>,
    },
    BeginRendering {
        color_image_view: u64,
        depth_image_view: u64,
        clear_rgba8: Option<[u8; 4]>,
        clear_depth: Option<f32>,
    },
    Draw {
        vertex_count: u32,
        instance_count: u32,
        first_vertex: u32,
        first_instance: u32,
    },
    DrawIndexed {
        index_count: u32,
        instance_count: u32,
        first_index: u32,
        vertex_offset: i32,
        first_instance: u32,
    },
    EndRenderPass,
    CopyBuffer {
        src_buffer: u64,
        dst_buffer: u64,
        src_offset: u64,
        dst_offset: u64,
        size: u64,
    },
    CopyBufferToImage {
        src_buffer: u64,
        dst_image: u64,
        buffer_offset: u64,
        buffer_row_length: u32,
        dst_x: u32,
        dst_y: u32,
        width: u32,
        height: u32,
    },
    CopyImage {
        src_image: u64,
        dst_image: u64,
        width: u32,
        height: u32,
    },
    BlitImage {
        src_image: u64,
        dst_image: u64,
        src_rect: [u32; 4],
        dst_rect: [u32; 4],
        linear: bool,
    },
    CopyImageToBuffer {
        src_image: u64,
        dst_buffer: u64,
        buffer_offset: u64,
        width: u32,
        height: u32,
    },
    ClearColorImage {
        image: u64,
        rgba8: [u8; 4],
    },
}

#[repr(C)]
struct CommandBufferObj {
    dispatch: HwVulkanDispatch,
    device: *mut DeviceObj,
    cmds: Vec<RecordedCmd>,
}

pub(crate) struct FenceObj {
    pub(crate) signaled: bool,
    last_ts: Option<u32>,
}

// --- Android HAL (`HMI`) Entry Point ---

const MODULE_ID: &[u8] = b"vulkan\0";
const MODULE_NAME: &[u8] = b"Yasvara Adreno 825 Vulkan HAL\0";
const MODULE_AUTHOR: &[u8] = b"Yasvara Project\0";

static HW_MODULE_METHODS: HwModuleMethods = HwModuleMethods {
    open: Some(hal_open),
};

#[no_mangle]
pub static mut HMI: HwVulkanModule = HwVulkanModule {
    common: HwModule {
        tag: HARDWARE_MODULE_TAG,
        module_api_version: HWVULKAN_MODULE_API_VERSION_0_1,
        hal_api_version: 0,
        id: MODULE_ID.as_ptr().cast::<c_char>(),
        name: MODULE_NAME.as_ptr().cast::<c_char>(),
        author: MODULE_AUTHOR.as_ptr().cast::<c_char>(),
        methods: &HW_MODULE_METHODS,
        dso: ptr::null_mut(),
        reserved: [0; 32 - 7],
    },
};

unsafe extern "C" fn hal_close(device: *mut HwDevice) -> c_int {
    if !device.is_null() {
        drop(Box::from_raw(device.cast::<HwVulkanDevice>()));
    }
    0
}

unsafe extern "C" fn hal_open(
    module: *const HwModule,
    id: *const c_char,
    device: *mut *mut HwDevice,
) -> c_int {
    if id.is_null() || device.is_null() {
        return -22; // -EINVAL
    }
    let name = CStr::from_ptr(id).to_bytes();
    if name != b"vk0" {
        return -2; // -ENOENT
    }
    let dev = Box::new(HwVulkanDevice {
        common: HwDevice {
            tag: HARDWARE_DEVICE_TAG,
            version: HWVULKAN_DEVICE_API_VERSION_0_1,
            module,
            reserved: [0; 12],
            close: Some(hal_close),
        },
        enumerate_instance_extension_properties: Some(vkEnumerateInstanceExtensionProperties),
        create_instance: Some(vkCreateInstance),
        get_instance_proc_addr: Some(vkGetInstanceProcAddr),
    });
    *device = Box::into_raw(dev).cast::<HwDevice>();
    0
}

// --- Standard Vulkan ICD Exports ---

#[no_mangle]
pub unsafe extern "C" fn vk_icdNegotiateLoaderICDInterfaceVersion(
    p_supported_version: *mut u32,
) -> VkResult {
    if p_supported_version.is_null() {
        return VK_ERROR_INCOMPATIBLE_DRIVER;
    }
    if *p_supported_version > 5 {
        *p_supported_version = 5;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vk_icdGetInstanceProcAddr(
    instance: VkInstance,
    p_name: *const c_char,
) -> PFN_vkVoidFunction {
    vkGetInstanceProcAddr(instance, p_name)
}

#[no_mangle]
pub unsafe extern "C" fn vkGetInstanceProcAddr(
    _instance: VkInstance,
    p_name: *const c_char,
) -> PFN_vkVoidFunction {
    if p_name.is_null() {
        return None;
    }
    let name = match CStr::from_ptr(p_name).to_str() {
        Ok(s) => s,
        Err(_) => return None,
    };
    lookup_proc(name)
}

#[no_mangle]
pub unsafe extern "C" fn vkGetDeviceProcAddr(
    _device: VkDevice,
    p_name: *const c_char,
) -> PFN_vkVoidFunction {
    if p_name.is_null() {
        return None;
    }
    let name = match CStr::from_ptr(p_name).to_str() {
        Ok(s) => s,
        Err(_) => return None,
    };
    lookup_proc(name)
}

macro_rules! pfn {
    ($f:ident) => {
        Some(mem::transmute::<*const (), unsafe extern "C" fn()>($f as *const ()))
    };
}

unsafe fn lookup_proc(name: &str) -> PFN_vkVoidFunction {
    match name {
        "vkGetInstanceProcAddr" => pfn!(vkGetInstanceProcAddr),
        "vkGetDeviceProcAddr" => pfn!(vkGetDeviceProcAddr),
        "vkEnumerateInstanceVersion" => pfn!(vkEnumerateInstanceVersion),
        "vkEnumerateInstanceExtensionProperties" => pfn!(vkEnumerateInstanceExtensionProperties),
        "vkCreateInstance" => pfn!(vkCreateInstance),
        "vkDestroyInstance" => pfn!(vkDestroyInstance),
        "vkEnumeratePhysicalDevices" => pfn!(vkEnumeratePhysicalDevices),
        "vkGetPhysicalDeviceProperties" => pfn!(vkGetPhysicalDeviceProperties),
        "vkGetPhysicalDeviceProperties2" => pfn!(vkGetPhysicalDeviceProperties2),
        "vkGetPhysicalDeviceProperties2KHR" => pfn!(vkGetPhysicalDeviceProperties2),
        "vkGetPhysicalDeviceFeatures" => pfn!(vkGetPhysicalDeviceFeatures),
        "vkGetPhysicalDeviceFeatures2" => pfn!(vkGetPhysicalDeviceFeatures2),
        "vkGetPhysicalDeviceFeatures2KHR" => pfn!(vkGetPhysicalDeviceFeatures2),
        "vkGetPhysicalDeviceFormatProperties" => pfn!(vkGetPhysicalDeviceFormatProperties),
        "vkGetPhysicalDeviceFormatProperties2" => pfn!(vkGetPhysicalDeviceFormatProperties2),
        "vkGetPhysicalDeviceFormatProperties2KHR" => pfn!(vkGetPhysicalDeviceFormatProperties2),
        "vkGetPhysicalDeviceImageFormatProperties" => {
            pfn!(vkGetPhysicalDeviceImageFormatProperties)
        }
        "vkGetPhysicalDeviceImageFormatProperties2" => {
            pfn!(vkGetPhysicalDeviceImageFormatProperties2)
        }
        "vkGetPhysicalDeviceImageFormatProperties2KHR" => {
            pfn!(vkGetPhysicalDeviceImageFormatProperties2)
        }
        "vkGetPhysicalDeviceQueueFamilyProperties" => {
            pfn!(vkGetPhysicalDeviceQueueFamilyProperties)
        }
        "vkGetPhysicalDeviceQueueFamilyProperties2" => {
            pfn!(vkGetPhysicalDeviceQueueFamilyProperties2)
        }
        "vkGetPhysicalDeviceQueueFamilyProperties2KHR" => {
            pfn!(vkGetPhysicalDeviceQueueFamilyProperties2)
        }
        "vkGetPhysicalDeviceMemoryProperties" => pfn!(vkGetPhysicalDeviceMemoryProperties),
        "vkGetPhysicalDeviceMemoryProperties2" => pfn!(vkGetPhysicalDeviceMemoryProperties2),
        "vkGetPhysicalDeviceMemoryProperties2KHR" => pfn!(vkGetPhysicalDeviceMemoryProperties2),
        "vkEnumerateDeviceExtensionProperties" => pfn!(vkEnumerateDeviceExtensionProperties),
        "vkCreateDevice" => pfn!(vkCreateDevice),
        "vkDestroyDevice" => pfn!(vkDestroyDevice),
        "vkGetDeviceQueue" => pfn!(vkGetDeviceQueue),
        "vkDeviceWaitIdle" => pfn!(vkDeviceWaitIdle),
        "vkQueueWaitIdle" => pfn!(vkQueueWaitIdle),
        "vkAllocateMemory" => pfn!(vkAllocateMemory),
        "vkFreeMemory" => pfn!(vkFreeMemory),
        "vkMapMemory" => pfn!(vkMapMemory),
        "vkUnmapMemory" => pfn!(vkUnmapMemory),
        "vkCreateBuffer" => pfn!(vkCreateBuffer),
        "vkDestroyBuffer" => pfn!(vkDestroyBuffer),
        "vkGetBufferMemoryRequirements" => pfn!(vkGetBufferMemoryRequirements),
        "vkBindBufferMemory" => pfn!(vkBindBufferMemory),
        "vkCreateShaderModule" => pfn!(vkCreateShaderModule),
        "vkDestroyShaderModule" => pfn!(vkDestroyShaderModule),
        "vkCreateDescriptorSetLayout" => pfn!(vkCreateDescriptorSetLayout),
        "vkDestroyDescriptorSetLayout" => pfn!(vkDestroyDescriptorSetLayout),
        "vkCreatePipelineLayout" => pfn!(vkCreatePipelineLayout),
        "vkDestroyPipelineLayout" => pfn!(vkDestroyPipelineLayout),
        "vkCreateComputePipelines" => pfn!(vkCreateComputePipelines),
        "vkDestroyPipeline" => pfn!(vkDestroyPipeline),
        "vkCreateDescriptorPool" => pfn!(vkCreateDescriptorPool),
        "vkDestroyDescriptorPool" => pfn!(vkDestroyDescriptorPool),
        "vkAllocateDescriptorSets" => pfn!(vkAllocateDescriptorSets),
        "vkUpdateDescriptorSets" => pfn!(vkUpdateDescriptorSets),
        "vkCreateCommandPool" => pfn!(vkCreateCommandPool),
        "vkDestroyCommandPool" => pfn!(vkDestroyCommandPool),
        "vkAllocateCommandBuffers" => pfn!(vkAllocateCommandBuffers),
        "vkFreeCommandBuffers" => pfn!(vkFreeCommandBuffers),
        "vkBeginCommandBuffer" => pfn!(vkBeginCommandBuffer),
        "vkEndCommandBuffer" => pfn!(vkEndCommandBuffer),
        "vkResetCommandBuffer" => pfn!(vkResetCommandBuffer),
        "vkCmdBindPipeline" => pfn!(vkCmdBindPipeline),
        "vkCmdBindDescriptorSets" => pfn!(vkCmdBindDescriptorSets),
        "vkCmdPushConstants" => pfn!(vkCmdPushConstants),
        "vkCmdDispatch" => pfn!(vkCmdDispatch),
        "vkCmdPipelineBarrier" => pfn!(vkCmdPipelineBarrier),
        "vkCreateFence" => pfn!(vkCreateFence),
        "vkDestroyFence" => pfn!(vkDestroyFence),
        "vkWaitForFences" => pfn!(vkWaitForFences),
        "vkResetFences" => pfn!(vkResetFences),
        "vkCreateSemaphore" => pfn!(vkCreateSemaphore),
        "vkDestroySemaphore" => pfn!(vkDestroySemaphore),
        "vkQueueSubmit" => pfn!(vkQueueSubmit),
        // Graphics Pipeline & Image API
        "vkCreateImage" => pfn!(vkCreateImage),
        "vkDestroyImage" => pfn!(vkDestroyImage),
        "vkGetImageMemoryRequirements" => pfn!(vkGetImageMemoryRequirements),
        "vkBindImageMemory" => pfn!(vkBindImageMemory),
        "vkCreateImageView" => pfn!(vkCreateImageView),
        "vkDestroyImageView" => pfn!(vkDestroyImageView),
        "vkCreateRenderPass" => pfn!(vkCreateRenderPass),
        "vkDestroyRenderPass" => pfn!(vkDestroyRenderPass),
        "vkCreateFramebuffer" => pfn!(vkCreateFramebuffer),
        "vkDestroyFramebuffer" => pfn!(vkDestroyFramebuffer),
        "vkCreateGraphicsPipelines" => pfn!(vkCreateGraphicsPipelines),
        "vkCmdBeginRenderPass" => pfn!(vkCmdBeginRenderPass),
        "vkCmdEndRenderPass" => pfn!(vkCmdEndRenderPass),
        "vkCmdSetViewport" => pfn!(vkCmdSetViewport),
        "vkCmdSetScissor" => pfn!(vkCmdSetScissor),
        "vkCmdBindVertexBuffers" => pfn!(vkCmdBindVertexBuffers),
        "vkCmdBindIndexBuffer" => pfn!(vkCmdBindIndexBuffer),
        "vkCmdDraw" => pfn!(vkCmdDraw),
        "vkCmdDrawIndexed" => pfn!(vkCmdDrawIndexed),
        "vkCmdCopyBuffer" => pfn!(vkCmdCopyBuffer),
        "vkCmdCopyBufferToImage" => pfn!(vkCmdCopyBufferToImage),
        "vkCmdCopyImage" => pfn!(vkCmdCopyImage),
        "vkCmdBlitImage" => pfn!(vkCmdBlitImage),
        "vkCmdCopyImageToBuffer" => pfn!(vkCmdCopyImageToBuffer),
        "vkCmdClearColorImage" => pfn!(vkCmdClearColorImage),
        "vkCmdPipelineBarrier2" => pfn!(vkCmdPipelineBarrier2),
        "vkCmdPipelineBarrier2KHR" => pfn!(vkCmdPipelineBarrier2),
        "vkCmdBeginRendering" => pfn!(vkCmdBeginRendering),
        "vkCmdBeginRenderingKHR" => pfn!(vkCmdBeginRendering),
        "vkCmdEndRendering" => pfn!(vkCmdEndRendering),
        "vkCmdEndRenderingKHR" => pfn!(vkCmdEndRendering),
        "vkCmdSetDepthBias" => pfn!(vkCmdSetDepthBias),
        "vkCmdSetBlendConstants" => pfn!(vkCmdSetBlendConstants),
        "vkCmdSetStencilReference" => pfn!(vkCmdSetStencilReference),
        "vkCmdSetCullMode" => pfn!(vkCmdSetCullMode),
        "vkCmdSetFrontFace" => pfn!(vkCmdSetFrontFace),
        "vkCmdSetDepthTestEnable" => pfn!(vkCmdSetDepthTestEnable),
        "vkCmdSetDepthWriteEnable" => pfn!(vkCmdSetDepthWriteEnable),
        "vkCmdSetDepthCompareOp" => pfn!(vkCmdSetDepthCompareOp),
        "vkCreateSampler" => pfn!(vkCreateSampler),
        "vkDestroySampler" => pfn!(vkDestroySampler),
        "vkCreatePipelineCache" => pfn!(vkCreatePipelineCache),
        "vkDestroyPipelineCache" => pfn!(vkDestroyPipelineCache),
        "vkGetPipelineCacheData" => pfn!(vkGetPipelineCacheData),
        "vkMergePipelineCaches" => pfn!(vkMergePipelineCaches),
        // Vulkan 1.1 / 1.2 / 1.3 UE & Unity entrypoints (+ KHR aliases)
        "vkGetBufferMemoryRequirements2" => pfn!(vkGetBufferMemoryRequirements2),
        "vkGetBufferMemoryRequirements2KHR" => pfn!(vkGetBufferMemoryRequirements2),
        "vkGetImageMemoryRequirements2" => pfn!(vkGetImageMemoryRequirements2),
        "vkGetImageMemoryRequirements2KHR" => pfn!(vkGetImageMemoryRequirements2),
        "vkBindBufferMemory2" => pfn!(vkBindBufferMemory2),
        "vkBindBufferMemory2KHR" => pfn!(vkBindBufferMemory2),
        "vkBindImageMemory2" => pfn!(vkBindImageMemory2),
        "vkBindImageMemory2KHR" => pfn!(vkBindImageMemory2),
        "vkCreateRenderPass2" => pfn!(vkCreateRenderPass2),
        "vkCreateRenderPass2KHR" => pfn!(vkCreateRenderPass2),
        "vkCmdBeginRenderPass2" => pfn!(vkCmdBeginRenderPass2),
        "vkCmdBeginRenderPass2KHR" => pfn!(vkCmdBeginRenderPass2),
        "vkCmdEndRenderPass2" => pfn!(vkCmdEndRenderPass2),
        "vkCmdEndRenderPass2KHR" => pfn!(vkCmdEndRenderPass2),
        "vkCmdNextSubpass" => pfn!(vkCmdNextSubpass),
        "vkCmdNextSubpass2" => pfn!(vkCmdNextSubpass2),
        "vkCmdNextSubpass2KHR" => pfn!(vkCmdNextSubpass2),
        "vkCreateDescriptorUpdateTemplate" => pfn!(vkCreateDescriptorUpdateTemplate),
        "vkCreateDescriptorUpdateTemplateKHR" => pfn!(vkCreateDescriptorUpdateTemplate),
        "vkDestroyDescriptorUpdateTemplate" => pfn!(vkDestroyDescriptorUpdateTemplate),
        "vkDestroyDescriptorUpdateTemplateKHR" => pfn!(vkDestroyDescriptorUpdateTemplate),
        "vkUpdateDescriptorSetWithTemplate" => pfn!(vkUpdateDescriptorSetWithTemplate),
        "vkUpdateDescriptorSetWithTemplateKHR" => pfn!(vkUpdateDescriptorSetWithTemplate),
        "vkQueueSubmit2" => pfn!(vkQueueSubmit2),
        "vkQueueSubmit2KHR" => pfn!(vkQueueSubmit2),
        "vkCmdClearDepthStencilImage" => pfn!(vkCmdClearDepthStencilImage),
        "vkCreateQueryPool" => pfn!(vkCreateQueryPool),
        "vkDestroyQueryPool" => pfn!(vkDestroyQueryPool),
        "vkResetQueryPool" => pfn!(vkResetQueryPool),
        "vkResetQueryPoolEXT" => pfn!(vkResetQueryPool),
        "vkCmdResetQueryPool" => pfn!(vkCmdResetQueryPool),
        "vkCmdWriteTimestamp" => pfn!(vkCmdWriteTimestamp),
        "vkCmdWriteTimestamp2" => pfn!(vkCmdWriteTimestamp2),
        "vkCmdWriteTimestamp2KHR" => pfn!(vkCmdWriteTimestamp2),
        "vkCmdBeginQuery" => pfn!(vkCmdBeginQuery),
        "vkCmdEndQuery" => pfn!(vkCmdEndQuery),
        "vkGetQueryPoolResults" => pfn!(vkGetQueryPoolResults),
        "vkCreateEvent" => pfn!(vkCreateEvent),
        "vkDestroyEvent" => pfn!(vkDestroyEvent),
        "vkGetEventStatus" => pfn!(vkGetEventStatus),
        "vkSetEvent" => pfn!(vkSetEvent),
        "vkResetEvent" => pfn!(vkResetEvent),
        "vkCmdSetEvent" => pfn!(vkCmdSetEvent),
        "vkCmdResetEvent" => pfn!(vkCmdResetEvent),
        "vkCmdWaitEvents" => pfn!(vkCmdWaitEvents),
        "vkCmdSetEvent2" => pfn!(vkCmdSetEvent2),
        "vkCmdSetEvent2KHR" => pfn!(vkCmdSetEvent2),
        "vkCmdResetEvent2" => pfn!(vkCmdResetEvent2),
        "vkCmdResetEvent2KHR" => pfn!(vkCmdResetEvent2),
        "vkCmdWaitEvents2" => pfn!(vkCmdWaitEvents2),
        "vkCmdWaitEvents2KHR" => pfn!(vkCmdWaitEvents2),
        "vkGetBufferDeviceAddress" => pfn!(vkGetBufferDeviceAddress),
        "vkGetBufferDeviceAddressKHR" => pfn!(vkGetBufferDeviceAddress),
        "vkGetBufferDeviceAddressEXT" => pfn!(vkGetBufferDeviceAddress),
        "vkWaitSemaphores" => pfn!(vkWaitSemaphores),
        "vkWaitSemaphoresKHR" => pfn!(vkWaitSemaphores),
        "vkSignalSemaphore" => pfn!(vkSignalSemaphore),
        "vkSignalSemaphoreKHR" => pfn!(vkSignalSemaphore),
        "vkGetSemaphoreCounterValue" => pfn!(vkGetSemaphoreCounterValue),
        "vkGetSemaphoreCounterValueKHR" => pfn!(vkGetSemaphoreCounterValue),
        // Android 17 WSI (`VK_ANDROID_native_buffer` v11)
        "vkGetSwapchainGrallocUsageANDROID" => pfn!(vkGetSwapchainGrallocUsageANDROID),
        "vkGetSwapchainGrallocUsage2ANDROID" => pfn!(vkGetSwapchainGrallocUsage2ANDROID),
        "vkGetSwapchainGrallocUsage3ANDROID" => pfn!(vkGetSwapchainGrallocUsage3ANDROID),
        "vkGetSwapchainGrallocUsage4ANDROID" => pfn!(vkGetSwapchainGrallocUsage4ANDROID),
        "vkAcquireImageANDROID" => pfn!(vkAcquireImageANDROID),
        "vkQueueSignalReleaseImageANDROID" => pfn!(vkQueueSignalReleaseImageANDROID),
        "vkEnumerateInstanceLayerProperties" => pfn!(vkEnumerateInstanceLayerProperties),
        "vkEnumerateDeviceLayerProperties" => pfn!(vkEnumerateDeviceLayerProperties),
        "vkGetPhysicalDeviceSparseImageFormatProperties" => pfn!(vkGetPhysicalDeviceSparseImageFormatProperties),
        "vkGetPhysicalDeviceSparseImageFormatProperties2" => pfn!(vkGetPhysicalDeviceSparseImageFormatProperties2),
        "vkGetPhysicalDeviceSparseImageFormatProperties2KHR" => pfn!(vkGetPhysicalDeviceSparseImageFormatProperties2),
        "vkGetPhysicalDeviceExternalBufferProperties" => pfn!(vkGetPhysicalDeviceExternalBufferProperties),
        "vkGetPhysicalDeviceExternalBufferPropertiesKHR" => pfn!(vkGetPhysicalDeviceExternalBufferProperties),
        "vkGetPhysicalDeviceExternalSemaphoreProperties" => pfn!(vkGetPhysicalDeviceExternalSemaphoreProperties),
        "vkGetPhysicalDeviceExternalSemaphorePropertiesKHR" => pfn!(vkGetPhysicalDeviceExternalSemaphoreProperties),
        "vkGetPhysicalDeviceExternalFenceProperties" => pfn!(vkGetPhysicalDeviceExternalFenceProperties),
        "vkGetPhysicalDeviceExternalFencePropertiesKHR" => pfn!(vkGetPhysicalDeviceExternalFenceProperties),
        "vkEnumeratePhysicalDeviceGroups" => pfn!(vkEnumeratePhysicalDeviceGroups),
        "vkEnumeratePhysicalDeviceGroupsKHR" => pfn!(vkEnumeratePhysicalDeviceGroups),
        "vkGetPhysicalDeviceToolProperties" => pfn!(vkGetPhysicalDeviceToolProperties),
        "vkGetPhysicalDeviceToolPropertiesEXT" => pfn!(vkGetPhysicalDeviceToolProperties),
        "vkGetDeviceQueue2" => pfn!(vkGetDeviceQueue2),
        "vkGetFenceStatus" => pfn!(vkGetFenceStatus),
        "vkFlushMappedMemoryRanges" => pfn!(vkFlushMappedMemoryRanges),
        "vkInvalidateMappedMemoryRanges" => pfn!(vkInvalidateMappedMemoryRanges),
        "vkGetDeviceMemoryCommitment" => pfn!(vkGetDeviceMemoryCommitment),
        "vkGetImageSparseMemoryRequirements" => pfn!(vkGetImageSparseMemoryRequirements),
        "vkGetImageSparseMemoryRequirements2" => pfn!(vkGetImageSparseMemoryRequirements2),
        "vkGetImageSparseMemoryRequirements2KHR" => pfn!(vkGetImageSparseMemoryRequirements2),
        "vkGetDeviceImageSparseMemoryRequirements" => pfn!(vkGetDeviceImageSparseMemoryRequirements),
        "vkQueueBindSparse" => pfn!(vkQueueBindSparse),
        "vkGetImageSubresourceLayout" => pfn!(vkGetImageSubresourceLayout),
        "vkGetImageSubresourceLayout2" => pfn!(vkGetImageSubresourceLayout2),
        "vkGetDeviceImageSubresourceLayout" => pfn!(vkGetDeviceImageSubresourceLayout),
        "vkCreateBufferView" => pfn!(vkCreateBufferView),
        "vkDestroyBufferView" => pfn!(vkDestroyBufferView),
        "vkResetDescriptorPool" => pfn!(vkResetDescriptorPool),
        "vkFreeDescriptorSets" => pfn!(vkFreeDescriptorSets),
        "vkResetCommandPool" => pfn!(vkResetCommandPool),
        "vkTrimCommandPool" => pfn!(vkTrimCommandPool),
        "vkTrimCommandPoolKHR" => pfn!(vkTrimCommandPool),
        "vkGetRenderAreaGranularity" => pfn!(vkGetRenderAreaGranularity),
        "vkGetRenderingAreaGranularity" => pfn!(vkGetRenderingAreaGranularity),
        "vkGetDescriptorSetLayoutSupport" => pfn!(vkGetDescriptorSetLayoutSupport),
        "vkGetDescriptorSetLayoutSupportKHR" => pfn!(vkGetDescriptorSetLayoutSupport),
        "vkGetDeviceGroupPeerMemoryFeatures" => pfn!(vkGetDeviceGroupPeerMemoryFeatures),
        "vkCreateSamplerYcbcrConversion" => pfn!(vkCreateSamplerYcbcrConversion),
        "vkDestroySamplerYcbcrConversion" => pfn!(vkDestroySamplerYcbcrConversion),
        "vkGetBufferOpaqueCaptureAddress" => pfn!(vkGetBufferOpaqueCaptureAddress),
        "vkGetDeviceMemoryOpaqueCaptureAddress" => pfn!(vkGetDeviceMemoryOpaqueCaptureAddress),
        "vkCreatePrivateDataSlot" => pfn!(vkCreatePrivateDataSlot),
        "vkDestroyPrivateDataSlot" => pfn!(vkDestroyPrivateDataSlot),
        "vkSetPrivateData" => pfn!(vkSetPrivateData),
        "vkGetPrivateData" => pfn!(vkGetPrivateData),
        "vkGetDeviceBufferMemoryRequirements" => pfn!(vkGetDeviceBufferMemoryRequirements),
        "vkGetDeviceImageMemoryRequirements" => pfn!(vkGetDeviceImageMemoryRequirements),
        "vkCmdClearAttachments" => pfn!(vkCmdClearAttachments),
        "vkCmdUpdateBuffer" => pfn!(vkCmdUpdateBuffer),
        "vkCmdFillBuffer" => pfn!(vkCmdFillBuffer),
        "vkCmdResolveImage" => pfn!(vkCmdResolveImage),
        "vkCmdExecuteCommands" => pfn!(vkCmdExecuteCommands),
        "vkCmdDrawIndirect" => pfn!(vkCmdDrawIndirect),
        "vkCmdDrawIndexedIndirect" => pfn!(vkCmdDrawIndexedIndirect),
        "vkCmdDrawIndirectCount" => pfn!(vkCmdDrawIndirectCount),
        "vkCmdDrawIndexedIndirectCount" => pfn!(vkCmdDrawIndexedIndirectCount),
        "vkCmdDispatchIndirect" => pfn!(vkCmdDispatchIndirect),
        "vkCmdDispatchBase" => pfn!(vkCmdDispatchBase),
        "vkCmdCopyQueryPoolResults" => pfn!(vkCmdCopyQueryPoolResults),
        "vkCmdSetLineWidth" => pfn!(vkCmdSetLineWidth),
        "vkCmdSetDepthBounds" => pfn!(vkCmdSetDepthBounds),
        "vkCmdSetStencilCompareMask" => pfn!(vkCmdSetStencilCompareMask),
        "vkCmdSetStencilWriteMask" => pfn!(vkCmdSetStencilWriteMask),
        "vkCmdSetDeviceMask" => pfn!(vkCmdSetDeviceMask),
        "vkCmdSetPrimitiveTopology" => pfn!(vkCmdSetPrimitiveTopology),
        "vkCmdSetViewportWithCount" => pfn!(vkCmdSetViewportWithCount),
        "vkCmdSetScissorWithCount" => pfn!(vkCmdSetScissorWithCount),
        "vkCmdBindVertexBuffers2" => pfn!(vkCmdBindVertexBuffers2),
        "vkCmdSetDepthBoundsTestEnable" => pfn!(vkCmdSetDepthBoundsTestEnable),
        "vkCmdSetStencilTestEnable" => pfn!(vkCmdSetStencilTestEnable),
        "vkCmdSetStencilOp" => pfn!(vkCmdSetStencilOp),
        "vkCmdSetRasterizerDiscardEnable" => pfn!(vkCmdSetRasterizerDiscardEnable),
        "vkCmdSetDepthBiasEnable" => pfn!(vkCmdSetDepthBiasEnable),
        "vkCmdSetPrimitiveRestartEnable" => pfn!(vkCmdSetPrimitiveRestartEnable),
        "vkCmdCopyBuffer2" => pfn!(vkCmdCopyBuffer2),
        "vkCmdCopyImage2" => pfn!(vkCmdCopyImage2),
        "vkCmdCopyBufferToImage2" => pfn!(vkCmdCopyBufferToImage2),
        "vkCmdCopyImageToBuffer2" => pfn!(vkCmdCopyImageToBuffer2),
        "vkCmdBlitImage2" => pfn!(vkCmdBlitImage2),
        "vkCmdResolveImage2" => pfn!(vkCmdResolveImage2),
        _ => {
            log_missing_proc_once(name);
            None
        }
    }
}

// --- Vulkan Instance & PhysicalDevice ---

#[no_mangle]
pub unsafe extern "C" fn vkEnumerateInstanceVersion(p_api_version: *mut u32) -> VkResult {
    if !p_api_version.is_null() {
        *p_api_version = VK_API_VERSION_1_3;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkEnumerateInstanceExtensionProperties(
    _p_layer_name: *const c_char,
    p_property_count: *mut u32,
    _p_properties: *mut VkExtensionProperties,
) -> VkResult {
    if !p_property_count.is_null() {
        *p_property_count = 0;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkCreateInstance(
    _p_create_info: *const VkInstanceCreateInfo,
    _p_allocator: *const c_void,
    p_instance: *mut VkInstance,
) -> VkResult {
    if p_instance.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let dev = match KgslDevice::open() {
        Ok(d) => d,
        Err(_) => return VK_ERROR_INITIALIZATION_FAILED,
    };
    let probe = match dev.probe() {
        Ok(p) => p,
        Err(e) => {
            vk_log(ANDROID_LOG_ERROR, &format!("vkCreateInstance: KGSL probe failed: {e:?}"));
            return VK_ERROR_INITIALIZATION_FAILED;
        }
    };
    vk_log(
        ANDROID_LOG_INFO,
        &format!(
            "vkCreateInstance OK: chip_id=0x{:08x} gmem={}KB",
            probe.devinfo.chip_id,
            probe.devinfo.gmem_sizebytes / 1024
        ),
    );
    let phys = Box::into_raw(Box::new(PhysicalDeviceObj {
        dispatch: HwVulkanDispatch::default(),
        probe,
    }));
    let inst = Box::into_raw(Box::new(InstanceObj {
        dispatch: HwVulkanDispatch::default(),
        phys,
    }));
    *p_instance = inst.cast::<c_void>();
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyInstance(instance: VkInstance, _p_allocator: *const c_void) {
    if instance.is_null() {
        return;
    }
    let inst = Box::from_raw(instance.cast::<InstanceObj>());
    if !inst.phys.is_null() {
        drop(Box::from_raw(inst.phys));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkEnumeratePhysicalDevices(
    instance: VkInstance,
    p_count: *mut u32,
    p_devices: *mut VkPhysicalDevice,
) -> VkResult {
    if instance.is_null() || p_count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let inst = &*(instance.cast::<InstanceObj>());
    if p_devices.is_null() {
        *p_count = 1;
        return VK_SUCCESS;
    }
    if *p_count == 0 {
        return VK_INCOMPLETE;
    }
    *p_devices = inst.phys.cast::<c_void>();
    *p_count = 1;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceProperties(
    physical_device: VkPhysicalDevice,
    p_properties: *mut VkPhysicalDeviceProperties,
) {
    if physical_device.is_null() || p_properties.is_null() {
        return;
    }
    let phys = &*(physical_device.cast::<PhysicalDeviceObj>());
    ptr::write_bytes(p_properties, 0, 1);
    let props = &mut *p_properties;
    props.apiVersion = VK_API_VERSION_1_3;
    props.driverVersion = vk_make_api_version(0, 0, 1, 0);
    props.vendorID = 0x5143; // Qualcomm
    props.deviceID = phys.probe.devinfo.chip_id;
    props.deviceType = 1; // VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU

    let name = b"Yasvara Adreno 825 (gen8_6_0)\0";
    for (i, &b) in name.iter().enumerate() {
        props.deviceName[i] = b as c_char;
    }
    props.pipelineCacheUUID[0..4].copy_from_slice(&a825::CHIP_ID.to_le_bytes());

    // Populate real Adreno 825 (gen8_6_0) hardware limits (never leave zeroed!)
    props.limits = VkPhysicalDeviceLimits {
        maxImageDimension1D: 16384,
        maxImageDimension2D: 16384,
        maxImageDimension3D: 2048,
        maxImageDimensionCube: 16384,
        maxImageArrayLayers: 2048,
        maxTexelBufferElements: 128 * 1024 * 1024,
        maxUniformBufferRange: 65536,
        maxStorageBufferRange: u32::MAX,
        maxPushConstantsSize: 512, // A8XX SP_SHARED_CONSTANT_GFX (128 dwords)
        maxMemoryAllocationCount: 4096,
        maxSamplerAllocationCount: 4000,
        bufferImageGranularity: 4096,
        sparseAddressSpaceSize: 0,
        maxBoundDescriptorSets: 8,
        maxPerStageDescriptorSamplers: 16,
        maxPerStageDescriptorUniformBuffers: 16,
        maxPerStageDescriptorStorageBuffers: 16,
        maxPerStageDescriptorSampledImages: 128,
        maxPerStageDescriptorStorageImages: 16,
        maxPerStageDescriptorInputAttachments: 8,
        maxPerStageResources: 128,
        maxDescriptorSetSamplers: 96,
        maxDescriptorSetUniformBuffers: 96,
        maxDescriptorSetUniformBuffersDynamic: 16,
        maxDescriptorSetStorageBuffers: 96,
        maxDescriptorSetStorageBuffersDynamic: 16,
        maxDescriptorSetSampledImages: 512,
        maxDescriptorSetStorageImages: 64,
        maxDescriptorSetInputAttachments: 8,
        maxVertexInputAttributes: 32,
        maxVertexInputBindings: 32,
        maxVertexInputAttributeOffset: 4095,
        maxVertexInputBindingStride: 2048,
        maxVertexOutputComponents: 128,
        maxTessellationGenerationLevel: 64,
        maxTessellationPatchSize: 32,
        maxTessellationControlPerVertexInputComponents: 128,
        maxTessellationControlPerVertexOutputComponents: 128,
        maxTessellationControlPerPatchOutputComponents: 120,
        maxTessellationControlTotalOutputComponents: 4096,
        maxTessellationEvaluationInputComponents: 128,
        maxTessellationEvaluationOutputComponents: 128,
        maxGeometryShaderInvocations: 32,
        maxGeometryInputComponents: 128,
        maxGeometryOutputComponents: 128,
        maxGeometryOutputVertices: 256,
        maxGeometryTotalOutputComponents: 1024,
        maxFragmentInputComponents: 128,
        maxFragmentOutputAttachments: 8,
        maxFragmentDualSrcAttachments: 1,
        maxFragmentCombinedOutputResources: 16,
        maxComputeSharedMemorySize: 32768,
        maxComputeWorkGroupCount: [65535, 65535, 65535],
        maxComputeWorkGroupInvocations: 1024,
        maxComputeWorkGroupSize: [1024, 1024, 64],
        subPixelPrecisionBits: 8,
        subTexelPrecisionBits: 8,
        mipmapPrecisionBits: 8,
        maxDrawIndexedIndexValue: u32::MAX,
        maxDrawIndirectCount: u32::MAX,
        maxSamplerLodBias: 15.0,
        maxSamplerAnisotropy: 16.0,
        maxViewports: 16,
        maxViewportDimensions: [16384, 16384],
        viewportBoundsRange: [-32768.0, 32767.0],
        viewportSubPixelBits: 8,
        minMemoryMapAlignment: 64,
        minTexelBufferOffsetAlignment: 64,
        minUniformBufferOffsetAlignment: 64,
        minStorageBufferOffsetAlignment: 64,
        minTexelOffset: -16,
        maxTexelOffset: 15,
        minTexelGatherOffset: -32,
        maxTexelGatherOffset: 31,
        minInterpolationOffset: -0.5,
        maxInterpolationOffset: 0.4375,
        subPixelInterpolationOffsetBits: 4,
        maxFramebufferWidth: 16384,
        maxFramebufferHeight: 16384,
        maxFramebufferLayers: 2048,
        framebufferColorSampleCounts: 0x0f, // 1, 2, 4, 8
        framebufferDepthSampleCounts: 0x0f,
        framebufferStencilSampleCounts: 0x0f,
        framebufferNoAttachmentsSampleCounts: 0x0f,
        maxColorAttachments: 8,
        sampledImageColorSampleCounts: 0x0f,
        sampledImageIntegerSampleCounts: 0x0f,
        sampledImageDepthSampleCounts: 0x0f,
        sampledImageStencilSampleCounts: 0x0f,
        storageImageSampleCounts: 0x01,
        maxSampleMaskWords: 1,
        timestampComputeAndGraphics: VK_TRUE,
        timestampPeriod: 52.083333, // 19.2 MHz XO clock
        maxClipDistances: 8,
        maxCullDistances: 8,
        maxCombinedClipAndCullDistances: 8,
        discreteQueuePriorities: 2,
        pointSizeRange: [1.0, 4092.0],
        lineWidthRange: [1.0, 127.5],
        pointSizeGranularity: 0.0625,
        lineWidthGranularity: 0.5,
        strictLines: VK_TRUE,
        standardSampleLocations: VK_TRUE,
        optimalBufferCopyOffsetAlignment: 64,
        optimalBufferCopyRowPitchAlignment: 64,
        nonCoherentAtomSize: 64,
    };
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceFeatures(
    _physical_device: VkPhysicalDevice,
    p_features: *mut VkPhysicalDeviceFeatures,
) {
    if p_features.is_null() {
        return;
    }
    *p_features = VkPhysicalDeviceFeatures {
        robustBufferAccess: VK_TRUE,
        fullDrawIndexUint32: VK_TRUE,
        imageCubeArray: VK_TRUE,
        independentBlend: VK_TRUE,
        sampleRateShading: VK_TRUE,
        dualSrcBlend: VK_TRUE,
        logicOp: VK_TRUE,
        multiDrawIndirect: VK_TRUE,
        drawIndirectFirstInstance: VK_TRUE,
        depthClamp: VK_TRUE,
        depthBiasClamp: VK_TRUE,
        fillModeNonSolid: VK_TRUE,
        depthBounds: VK_TRUE,
        wideLines: VK_TRUE,
        largePoints: VK_TRUE,
        alphaToOne: VK_TRUE,
        multiViewport: VK_TRUE,
        samplerAnisotropy: VK_TRUE,
        textureCompressionETC2: VK_TRUE,
        textureCompressionASTC_LDR: VK_TRUE,
        textureCompressionBC: VK_TRUE,
        occlusionQueryPrecise: VK_TRUE,
        vertexPipelineStoresAndAtomics: VK_TRUE,
        fragmentStoresAndAtomics: VK_TRUE,
        shaderImageGatherExtended: VK_TRUE,
        shaderStorageImageExtendedFormats: VK_TRUE,
        shaderStorageImageReadWithoutFormat: VK_TRUE,
        shaderStorageImageWriteWithoutFormat: VK_TRUE,
        shaderUniformBufferArrayDynamicIndexing: VK_TRUE,
        shaderSampledImageArrayDynamicIndexing: VK_TRUE,
        shaderStorageBufferArrayDynamicIndexing: VK_TRUE,
        shaderStorageImageArrayDynamicIndexing: VK_TRUE,
        shaderClipDistance: VK_TRUE,
        shaderCullDistance: VK_TRUE,
        shaderInt16: VK_TRUE,
        ..Default::default()
    };
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceFeatures2(
    physical_device: VkPhysicalDevice,
    p_features: *mut VkPhysicalDeviceFeatures2,
) {
    if p_features.is_null() {
        return;
    }
    vkGetPhysicalDeviceFeatures(physical_device, &mut (*p_features).features);
    walk_features2_pnext((*p_features).pNext.cast::<VkBaseOutStructure>());
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceFormatProperties(
    _physical_device: VkPhysicalDevice,
    format: u32,
    p_format_properties: *mut VkFormatProperties,
) {
    if p_format_properties.is_null() {
        return;
    }
    let Some(info) = vk_format_to_a8x(format) else {
        *p_format_properties = VkFormatProperties::default();
        return;
    };
    let mut optimal = VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT
        | VK_FORMAT_FEATURE_TRANSFER_SRC_BIT
        | VK_FORMAT_FEATURE_TRANSFER_DST_BIT
        | VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT;
    let mut linear = VK_FORMAT_FEATURE_TRANSFER_SRC_BIT | VK_FORMAT_FEATURE_TRANSFER_DST_BIT;
    let mut buffer = 0u32;

    if info.is_depth || info.is_stencil {
        optimal |= VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT | VK_FORMAT_FEATURE_BLIT_SRC_BIT;
    } else if !info.is_compressed {
        optimal |= VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT
            | VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BLEND_BIT
            | VK_FORMAT_FEATURE_BLIT_SRC_BIT
            | VK_FORMAT_FEATURE_BLIT_DST_BIT
            | VK_FORMAT_FEATURE_STORAGE_IMAGE_BIT;
        linear |= VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT
            | VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT
            | VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT
            | VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BLEND_BIT
            | VK_FORMAT_FEATURE_BLIT_SRC_BIT
            | VK_FORMAT_FEATURE_BLIT_DST_BIT;
        buffer |= VK_FORMAT_FEATURE_VERTEX_BUFFER_BIT
            | VK_FORMAT_FEATURE_UNIFORM_TEXEL_BUFFER_BIT
            | VK_FORMAT_FEATURE_STORAGE_TEXEL_BUFFER_BIT;
    }
    *p_format_properties = VkFormatProperties {
        linearTilingFeatures: linear,
        optimalTilingFeatures: optimal,
        bufferFeatures: buffer,
    };
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceFormatProperties2(
    physical_device: VkPhysicalDevice,
    format: u32,
    p_format_properties: *mut VkFormatProperties2,
) {
    if p_format_properties.is_null() {
        return;
    }
    vkGetPhysicalDeviceFormatProperties(
        physical_device,
        format,
        &mut (*p_format_properties).formatProperties,
    );
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceImageFormatProperties(
    _physical_device: VkPhysicalDevice,
    format: u32,
    _ty: u32,
    _tiling: u32,
    _usage: VkFlags,
    _flags: VkFlags,
    p_image_format_properties: *mut VkImageFormatProperties,
) -> VkResult {
    if p_image_format_properties.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if vk_format_to_a8x(format).is_none() {
        *p_image_format_properties = VkImageFormatProperties::default();
        return -11; // VK_ERROR_FORMAT_NOT_SUPPORTED
    }
    *p_image_format_properties = VkImageFormatProperties {
        maxExtent: VkExtent3D {
            width: 16384,
            height: 16384,
            depth: 2048,
        },
        maxMipLevels: 15,
        maxArrayLayers: 2048,
        sampleCounts: 0x0f,
        maxResourceSize: 2u64 * 1024 * 1024 * 1024,
    };
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceImageFormatProperties2(
    physical_device: VkPhysicalDevice,
    p_image_format_info: *const VkPhysicalDeviceImageFormatInfo2,
    p_image_format_properties: *mut VkImageFormatProperties2,
) -> VkResult {
    if p_image_format_info.is_null() || p_image_format_properties.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let info = &*p_image_format_info;
    vkGetPhysicalDeviceImageFormatProperties(
        physical_device,
        info.format,
        info.ty,
        info.tiling,
        info.usage,
        info.flags,
        &mut (*p_image_format_properties).imageFormatProperties,
    )
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceQueueFamilyProperties2(
    physical_device: VkPhysicalDevice,
    p_count: *mut u32,
    p_props: *mut VkQueueFamilyProperties2,
) {
    if p_count.is_null() {
        return;
    }
    if p_props.is_null() {
        *p_count = 1;
        return;
    }
    if *p_count >= 1 {
        let mut cnt = 1u32;
        vkGetPhysicalDeviceQueueFamilyProperties(
            physical_device,
            &mut cnt,
            &mut (*p_props).queueFamilyProperties,
        );
        *p_count = cnt;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceMemoryProperties2(
    physical_device: VkPhysicalDevice,
    p_mem_props: *mut VkPhysicalDeviceMemoryProperties2,
) {
    if p_mem_props.is_null() {
        return;
    }
    vkGetPhysicalDeviceMemoryProperties(physical_device, &mut (*p_mem_props).memoryProperties);
    walk_mem_properties2_pnext((*p_mem_props).pNext.cast::<VkBaseOutStructure>());
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceProperties2(
    physical_device: VkPhysicalDevice,
    p_properties: *mut VkPhysicalDeviceProperties2,
) {
    if physical_device.is_null() || p_properties.is_null() {
        return;
    }
    vkGetPhysicalDeviceProperties(physical_device, &mut (*p_properties).properties);
    walk_properties2_pnext((*p_properties).pNext.cast::<VkBaseOutStructure>());
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceQueueFamilyProperties(
    _physical_device: VkPhysicalDevice,
    p_count: *mut u32,
    p_props: *mut VkQueueFamilyProperties,
) {
    if p_count.is_null() {
        return;
    }
    if p_props.is_null() {
        *p_count = 1;
        return;
    }
    if *p_count >= 1 {
        *p_props = VkQueueFamilyProperties {
            queueFlags: VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT | VK_QUEUE_TRANSFER_BIT,
            queueCount: 2,
            timestampValidBits: 48,
            minImageTransferGranularity: VkExtent3D {
                width: 1,
                height: 1,
                depth: 1,
            },
        };
        *p_count = 1;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceMemoryProperties(
    _physical_device: VkPhysicalDevice,
    p_mem_props: *mut VkPhysicalDeviceMemoryProperties,
) {
    if p_mem_props.is_null() {
        return;
    }
    ptr::write_bytes(p_mem_props, 0, 1);
    let mp = &mut *p_mem_props;
    mp.memoryHeapCount = 1;
    mp.memoryHeaps[0] = VkMemoryHeap {
        size: 4u64 * 1024 * 1024 * 1024, // 4 GiB unified LPDDR5X
        flags: VK_MEMORY_HEAP_DEVICE_LOCAL_BIT,
    };
    mp.memoryTypeCount = 1;
    mp.memoryTypes[0] = VkMemoryType {
        propertyFlags: VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT
            | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT
            | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT
            | VK_MEMORY_PROPERTY_HOST_CACHED_BIT,
        heapIndex: 0,
    };
}

#[no_mangle]
pub unsafe extern "C" fn vkEnumerateDeviceExtensionProperties(
    _physical_device: VkPhysicalDevice,
    _p_layer_name: *const c_char,
    p_count: *mut u32,
    p_props: *mut VkExtensionProperties,
) -> VkResult {
    const EXTS: &[(&[u8], u32)] = &[
        (b"VK_ANDROID_native_buffer\0", 11),
        (b"VK_KHR_external_fence_fd\0", 1),
        (b"VK_KHR_external_semaphore_fd\0", 1),
        (b"VK_KHR_dynamic_rendering\0", 1),
        (b"VK_KHR_synchronization2\0", 1),
        (b"VK_KHR_timeline_semaphore\0", 2),
    ];
    if p_count.is_null() {
        return VK_SUCCESS;
    }
    if p_props.is_null() {
        *p_count = EXTS.len() as u32;
        return VK_SUCCESS;
    }
    let cap = (*p_count as usize).min(EXTS.len());
    let out = slice::from_raw_parts_mut(p_props, cap);
    for (i, &(name, ver)) in EXTS.iter().take(cap).enumerate() {
        out[i].extensionName = [0; 256];
        for (j, &b) in name.iter().enumerate() {
            out[i].extensionName[j] = b as c_char;
        }
        out[i].specVersion = ver;
    }
    *p_count = cap as u32;
    if cap < EXTS.len() {
        VK_INCOMPLETE
    } else {
        VK_SUCCESS
    }
}

// --- Vulkan Device & Queue ---

#[no_mangle]
pub unsafe extern "C" fn vkCreateDevice(
    _physical_device: VkPhysicalDevice,
    _p_create_info: *const VkDeviceCreateInfo,
    _p_allocator: *const c_void,
    p_device: *mut VkDevice,
) -> VkResult {
    if p_device.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if !_p_create_info.is_null() {
        let ci = &*_p_create_info;
        let mut exts = Vec::new();
        if !ci.ppEnabledExtensionNames.is_null() && ci.enabledExtensionCount > 0 {
            let raw = slice::from_raw_parts(
                ci.ppEnabledExtensionNames,
                (ci.enabledExtensionCount as usize).min(64),
            );
            for &p in raw {
                if !p.is_null() {
                    if let Ok(s) = CStr::from_ptr(p).to_str() {
                        exts.push(s);
                    }
                }
            }
        }
        vk_log(
            ANDROID_LOG_INFO,
            &format!("vkCreateDevice: requested {} exts: {:?}", ci.enabledExtensionCount, exts),
        );
    }
    let kgsl = match KgslDevice::open() {
        Ok(d) => Box::into_raw(Box::new(d)),
        Err(_) => return VK_ERROR_INITIALIZATION_FAILED,
    };
    let flags = KGSL_CONTEXT_SAVE_GMEM
        | KGSL_CONTEXT_NO_GMEM_ALLOC
        | KGSL_CONTEXT_PREAMBLE
        | KGSL_CONTEXT_PER_CONTEXT_TS;
    let ctx = match (*kgsl).create_context(flags) {
        Ok(c) => mem::transmute::<KgslContext<'_>, KgslContext<'static>>(c),
        Err(_) => {
            drop(Box::from_raw(kgsl));
            return VK_ERROR_INITIALIZATION_FAILED;
        }
    };
    let ring = match (*kgsl).alloc_pm4_ring(4 * 1024 * 1024) {
        Ok(r) => mem::transmute::<Pm4Ring<'_>, Pm4Ring<'static>>(r),
        Err(_) => {
            drop(ctx);
            drop(Box::from_raw(kgsl));
            return VK_ERROR_OUT_OF_DEVICE_MEMORY;
        }
    };
    let desc_table_bo = match (*kgsl).alloc_bo(8 * 1024 * 1024, 0) {
        Ok(b) => mem::transmute::<KgslBo<'_>, KgslBo<'static>>(b),
        Err(_) => {
            drop(ring);
            drop(ctx);
            drop(Box::from_raw(kgsl));
            return VK_ERROR_OUT_OF_DEVICE_MEMORY;
        }
    };
    let dummy_zero_bo = match (*kgsl).alloc_bo(65536, 0) {
        Ok(b) => mem::transmute::<KgslBo<'_>, KgslBo<'static>>(b),
        Err(_) => {
            drop(desc_table_bo);
            drop(ring);
            drop(ctx);
            drop(Box::from_raw(kgsl));
            return VK_ERROR_OUT_OF_DEVICE_MEMORY;
        }
    };
    // Pre-populate all 8 texture slots + 8 sampler slots with valid 1x1 dummy descriptors
    let tbl_init = desc_table_bo.cpu_ptr();
    if !tbl_init.is_null() {
        let dummy_tex = A8xxTexMemobj::build_2d(
            fmt::FMT6_8_8_8_8_UNORM,
            fmt::TILE6_LINEAR,
            fmt::SWAP_WZYX,
            false,
            1,
            1,
            64,
            dummy_zero_bo.gpuaddr(),
            1,
        );
        let dummy_samp = A8xxTexSamp::build(true, true, false, true, 1, 1, 1, 0);
        for slot in 0..8usize {
            ptr::copy_nonoverlapping(dummy_tex.dw.as_ptr(), tbl_init.add(slot * 64).cast::<u32>(), 16);
            ptr::copy_nonoverlapping(dummy_samp.dw.as_ptr(), tbl_init.add((8 + slot) * 64).cast::<u32>(), 4);
        }
    }

    let blit_vs_code = a825_ir3::assemble_blit_vs();
    let blit_fs_code = a825_ir3::assemble_blit_fs();
    let blit_vs_blocks = (((blit_vs_code.len() * 8) + 127) / 128).max(1) as u32;
    let blit_fs_blocks = (((blit_fs_code.len() * 8) + 127) / 128).max(1) as u32;
    let blit_vs_bo = match (*kgsl).alloc_bo(4096, KGSL_MEMTYPE_SHADER) {
        Ok(b) => mem::transmute::<KgslBo<'_>, KgslBo<'static>>(b),
        Err(_) => {
            drop(dummy_zero_bo);
            drop(desc_table_bo);
            drop(ring);
            drop(ctx);
            drop(Box::from_raw(kgsl));
            return VK_ERROR_OUT_OF_DEVICE_MEMORY;
        }
    };
    let blit_fs_bo = match (*kgsl).alloc_bo(4096, KGSL_MEMTYPE_SHADER) {
        Ok(b) => mem::transmute::<KgslBo<'_>, KgslBo<'static>>(b),
        Err(_) => {
            drop(blit_vs_bo);
            drop(dummy_zero_bo);
            drop(desc_table_bo);
            drop(ring);
            drop(ctx);
            drop(Box::from_raw(kgsl));
            return VK_ERROR_OUT_OF_DEVICE_MEMORY;
        }
    };
    let blit_desc_bo = match (*kgsl).alloc_bo(512 * 1024, 0) {
        Ok(b) => mem::transmute::<KgslBo<'_>, KgslBo<'static>>(b),
        Err(_) => {
            drop(blit_fs_bo);
            drop(blit_vs_bo);
            drop(dummy_zero_bo);
            drop(desc_table_bo);
            drop(ring);
            drop(ctx);
            drop(Box::from_raw(kgsl));
            return VK_ERROR_OUT_OF_DEVICE_MEMORY;
        }
    };
    if !blit_vs_bo.cpu_ptr().is_null() {
        ptr::copy_nonoverlapping(
            blit_vs_code.as_ptr().cast::<u8>(),
            blit_vs_bo.cpu_ptr(),
            blit_vs_code.len() * 8,
        );
    }
    if !blit_fs_bo.cpu_ptr().is_null() {
        ptr::copy_nonoverlapping(
            blit_fs_code.as_ptr().cast::<u8>(),
            blit_fs_bo.cpu_ptr(),
            blit_fs_code.len() * 8,
        );
    }
    let dev = Box::into_raw(Box::new(DeviceObj {
        dispatch: HwVulkanDispatch::default(),
        kgsl,
        queue: ptr::null_mut(),
        queue1: ptr::null_mut(),
        desc_table_bo,
        desc_ring_idx: AtomicU32::new(0),
        dummy_zero_bo,
        blit_vs_bo,
        blit_fs_bo,
        blit_desc_bo,
        blit_ring_idx: AtomicU32::new(0),
        blit_vs_blocks,
        blit_fs_blocks,
        retired_bos: Mutex::new(Vec::new()),
        retired_imported_ids: Mutex::new(Vec::new()),
    }));
    let shared_qstate = Arc::new(Mutex::new(QueueState {
        ctx,
        ring,
        last_ts: 0,
    }));
    let queue = Box::into_raw(Box::new(QueueObj {
        dispatch: HwVulkanDispatch::default(),
        device: dev,
        state: Arc::clone(&shared_qstate),
    }));
    let queue1 = Box::into_raw(Box::new(QueueObj {
        dispatch: HwVulkanDispatch::default(),
        device: dev,
        state: shared_qstate,
    }));
    (*dev).queue = queue;
    (*dev).queue1 = queue1;
    *p_device = dev.cast::<c_void>();
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyDevice(device: VkDevice, _p_allocator: *const c_void) {
    if device.is_null() {
        return;
    }
    let dev = Box::from_raw(device.cast::<DeviceObj>());
    // Drop GPU-allocated BOs before freeing the KGSL device fd!
    let DeviceObj { kgsl, queue, queue1, desc_table_bo, dummy_zero_bo, blit_vs_bo, blit_fs_bo, blit_desc_bo, retired_bos, retired_imported_ids, .. } = *dev;
    if !kgsl.is_null() {
        if let Ok(ids) = retired_imported_ids.lock() {
            for &id in ids.iter() {
                (*kgsl).free_obj_id(id);
            }
        }
    }
    drop(retired_imported_ids);
    drop(retired_bos);
    drop(blit_desc_bo);
    drop(blit_fs_bo);
    drop(blit_vs_bo);
    drop(dummy_zero_bo);
    drop(desc_table_bo);
    if !queue1.is_null() {
        drop(Box::from_raw(queue1));
    }
    if !queue.is_null() {
        drop(Box::from_raw(queue));
    }
    if !kgsl.is_null() {
        drop(Box::from_raw(kgsl));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetDeviceQueue(
    device: VkDevice,
    _queue_family_index: u32,
    queue_index: u32,
    p_queue: *mut VkQueue,
) {
    if device.is_null() || p_queue.is_null() {
        return;
    }
    let dev = &*(device.cast::<DeviceObj>());
    *p_queue = if queue_index >= 1 {
        dev.queue1.cast::<c_void>()
    } else {
        dev.queue.cast::<c_void>()
    };
}

#[no_mangle]
pub unsafe extern "C" fn vkDeviceWaitIdle(device: VkDevice) -> VkResult {
    if device.is_null() {
        return VK_SUCCESS;
    }
    let dev = &*(device.cast::<DeviceObj>());
    let r0 = vkQueueWaitIdle(dev.queue.cast::<c_void>());
    if !dev.queue1.is_null() {
        let r1 = vkQueueWaitIdle(dev.queue1.cast::<c_void>());
        if r0 != VK_SUCCESS {
            return r0;
        }
        return r1;
    }
    r0
}

#[no_mangle]
pub unsafe extern "C" fn vkQueueWaitIdle(queue: VkQueue) -> VkResult {
    if queue.is_null() {
        return VK_SUCCESS;
    }
    let q = &*(queue.cast::<QueueObj>());
    let st = match q.state.lock() {
        Ok(s) => s,
        Err(_) => return VK_ERROR_DEVICE_LOST,
    };
    if st.last_ts != 0 {
        if st.ctx.wait_timestamp(st.last_ts, 5000).is_err() {
            return VK_ERROR_DEVICE_LOST;
        }
        if st.ctx.reset_stat().unwrap_or(99) != KGSL_CTX_STAT_NO_ERROR {
            return VK_ERROR_DEVICE_LOST;
        }
    }
    VK_SUCCESS
}

// --- Memory & Buffers ---

#[no_mangle]
pub unsafe extern "C" fn vkAllocateMemory(
    device: VkDevice,
    p_allocate_info: *const VkMemoryAllocateInfo,
    _p_allocator: *const c_void,
    p_memory: *mut VkDeviceMemory,
) -> VkResult {
    if device.is_null() || p_allocate_info.is_null() || p_memory.is_null() {
        return VK_ERROR_OUT_OF_DEVICE_MEMORY;
    }
    let dev = &*(device.cast::<DeviceObj>());
    let info = &*p_allocate_info;
    let bo = match (*dev.kgsl).alloc_bo(info.allocationSize as usize, 0) {
        Ok(b) => mem::transmute::<KgslBo<'_>, KgslBo<'static>>(b),
        Err(_) => return VK_ERROR_OUT_OF_DEVICE_MEMORY,
    };
    if bo.gpuaddr() >= 0x400f_f000_00 && bo.gpuaddr() <= 0x4014_0000_00 {
        static ALLOC_DIAG: AtomicU32 = AtomicU32::new(0);
        if ALLOC_DIAG.fetch_add(1, Ordering::Relaxed) < 20 {
            vk_log(4, &format!("ALLOC_4010: va=0x{:x} sz=0x{:x}", bo.gpuaddr(), info.allocationSize));
        }
    }
    let mem_obj = Box::into_raw(Box::new(MemoryObj { bo }));
    *p_memory = mem_obj as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkFreeMemory(
    device: VkDevice,
    memory: VkDeviceMemory,
    _p_allocator: *const c_void,
) {
    if memory != 0 {
        let mem_obj = Box::from_raw(memory as *mut MemoryObj);
        if !device.is_null() {
            vkDeviceWaitIdle(device);
            let dev = &*(device.cast::<DeviceObj>());
            if let Ok(mut rb) = dev.retired_bos.lock() {
                rb.push(mem_obj.bo);
                if rb.len() > 2048 {
                    rb.remove(0);
                }
                return;
            }
        }
        drop(mem_obj);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkMapMemory(
    _device: VkDevice,
    memory: VkDeviceMemory,
    offset: VkDeviceSize,
    _size: VkDeviceSize,
    _flags: VkFlags,
    pp_data: *mut *mut c_void,
) -> VkResult {
    if memory == 0 || pp_data.is_null() {
        return VK_ERROR_MEMORY_MAP_FAILED;
    }
    let mem_obj = &mut *(memory as *mut MemoryObj);
    let base = mem_obj.bo.as_bytes_mut().as_mut_ptr();
    *pp_data = base.add(offset as usize).cast::<c_void>();
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkUnmapMemory(_device: VkDevice, _memory: VkDeviceMemory) {}

#[no_mangle]
pub unsafe extern "C" fn vkCreateBuffer(
    _device: VkDevice,
    p_create_info: *const VkBufferCreateInfo,
    _p_allocator: *const c_void,
    p_buffer: *mut VkBuffer,
) -> VkResult {
    if p_create_info.is_null() || p_buffer.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    let info = &*p_create_info;
    let buf = Box::into_raw(Box::new(BufferObj {
        size: info.size,
        gpuaddr: 0,
        cpu_ptr: ptr::null_mut(),
    }));
    *p_buffer = buf as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyBuffer(
    _device: VkDevice,
    buffer: VkBuffer,
    _p_allocator: *const c_void,
) {
    if buffer != 0 {
        drop(Box::from_raw(buffer as *mut BufferObj));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetBufferMemoryRequirements(
    _device: VkDevice,
    buffer: VkBuffer,
    p_reqs: *mut VkMemoryRequirements,
) {
    if buffer == 0 || p_reqs.is_null() {
        return;
    }
    let buf = &*(buffer as *const BufferObj);
    let aligned = (buf.size + 4095) & !4095;
    *p_reqs = VkMemoryRequirements {
        size: aligned.max(4096),
        alignment: 4096,
        memoryTypeBits: 0x1,
    };
}

#[no_mangle]
pub unsafe extern "C" fn vkBindBufferMemory(
    _device: VkDevice,
    buffer: VkBuffer,
    memory: VkDeviceMemory,
    memory_offset: VkDeviceSize,
) -> VkResult {
    if buffer == 0 || memory == 0 {
        return VK_ERROR_OUT_OF_DEVICE_MEMORY;
    }
    let buf = &mut *(buffer as *mut BufferObj);
    let mem_obj = &mut *(memory as *mut MemoryObj);
    buf.gpuaddr = mem_obj.bo.gpuaddr() + memory_offset;
    buf.cpu_ptr = mem_obj.bo.as_bytes_mut().as_mut_ptr().add(memory_offset as usize);
    VK_SUCCESS
}

// --- Shader Modules & Compute/Graphics Pipelines ---

#[no_mangle]
pub unsafe extern "C" fn vkCreateShaderModule(
    _device: VkDevice,
    p_create_info: *const VkShaderModuleCreateInfo,
    _p_allocator: *const c_void,
    p_shader_module: *mut VkShaderModule,
) -> VkResult {
    if p_create_info.is_null() || p_shader_module.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let info = &*p_create_info;
    if info.pCode.is_null() || info.codeSize < 20 || (info.codeSize % 4) != 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let words = slice::from_raw_parts(info.pCode, info.codeSize / 4).to_vec();
    if words[0] != a825_spirv::SPIRV_MAGIC {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let sm = Box::into_raw(Box::new(ShaderModuleObj { spirv: words }));
    *p_shader_module = sm as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyShaderModule(
    _device: VkDevice,
    shader_module: VkShaderModule,
    _p_allocator: *const c_void,
) {
    if shader_module != 0 {
        drop(Box::from_raw(shader_module as *mut ShaderModuleObj));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCreateDescriptorSetLayout(
    _device: VkDevice,
    _p_create_info: *const c_void,
    _p_allocator: *const c_void,
    p_set_layout: *mut VkDescriptorSetLayout,
) -> VkResult {
    if !p_set_layout.is_null() {
        *p_set_layout = 0x1001;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyDescriptorSetLayout(
    _device: VkDevice,
    _layout: VkDescriptorSetLayout,
    _p_allocator: *const c_void,
) {
}

#[no_mangle]
pub unsafe extern "C" fn vkCreatePipelineLayout(
    _device: VkDevice,
    _p_create_info: *const c_void,
    _p_allocator: *const c_void,
    p_pipeline_layout: *mut VkPipelineLayout,
) -> VkResult {
    if !p_pipeline_layout.is_null() {
        *p_pipeline_layout = 0x2001;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyPipelineLayout(
    _device: VkDevice,
    _layout: VkPipelineLayout,
    _p_allocator: *const c_void,
) {
}

#[no_mangle]
pub unsafe extern "C" fn vkCreateComputePipelines(
    device: VkDevice,
    _pipeline_cache: VkPipelineCache,
    create_info_count: u32,
    p_create_infos: *const VkComputePipelineCreateInfo,
    _p_allocator: *const c_void,
    p_pipelines: *mut VkPipeline,
) -> VkResult {
    if device.is_null() || p_create_infos.is_null() || p_pipelines.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let dev = &*(device.cast::<DeviceObj>());
    let infos = slice::from_raw_parts(p_create_infos, create_info_count as usize);
    let outs = slice::from_raw_parts_mut(p_pipelines, create_info_count as usize);
    outs.fill(0);

    for (i, info) in infos.iter().enumerate() {
        if info.stage.module == 0 {
            return VK_ERROR_INITIALIZATION_FAILED;
        }
        let sm = &*(info.stage.module as *const ShaderModuleObj);
        let compiled = match compile_spirv_compute(&sm.spirv) {
            Ok(c) => c,
            Err(e) => {
                static CS_ERRS: AtomicU32 = AtomicU32::new(0);
                let cn = CS_ERRS.fetch_add(1, Ordering::Relaxed);
                if cn < 40 {
                    vk_log(ANDROID_LOG_ERROR, &format!("SPIRV_CS_ERR: {e:?}"));
                }
                return VK_ERROR_INITIALIZATION_FAILED;
            }
        };
        let code_bytes = compiled.code.len() * 8;
        let mut shader_bo = match (*dev.kgsl).alloc_bo(code_bytes.max(4096), KGSL_MEMTYPE_SHADER) {
            Ok(b) => mem::transmute::<KgslBo<'_>, KgslBo<'static>>(b),
            Err(_) => return VK_ERROR_OUT_OF_DEVICE_MEMORY,
        };
        shader_bo.write_u64_slice(0, &compiled.code);
        let pipe = Box::into_raw(Box::new(PipelineObj::Compute { shader_bo, compiled }));
        outs[i] = pipe as u64;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyPipeline(
    _device: VkDevice,
    pipeline: VkPipeline,
    _p_allocator: *const c_void,
) {
    if pipeline != 0 {
        drop(Box::from_raw(pipeline as *mut PipelineObj));
    }
}

// --- Descriptors ---

#[no_mangle]
pub unsafe extern "C" fn vkCreateDescriptorPool(
    _device: VkDevice,
    _p_create_info: *const c_void,
    _p_allocator: *const c_void,
    p_pool: *mut VkDescriptorPool,
) -> VkResult {
    if !p_pool.is_null() {
        *p_pool = 0x3001;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyDescriptorPool(
    _device: VkDevice,
    _pool: VkDescriptorPool,
    _p_allocator: *const c_void,
) {
}

#[no_mangle]
pub unsafe extern "C" fn vkAllocateDescriptorSets(
    _device: VkDevice,
    p_allocate_info: *const VkDescriptorSetAllocateInfo,
    p_descriptor_sets: *mut VkDescriptorSet,
) -> VkResult {
    if p_allocate_info.is_null() || p_descriptor_sets.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    let info = &*p_allocate_info;
    let outs = slice::from_raw_parts_mut(p_descriptor_sets, info.descriptorSetCount as usize);
    for out in outs {
        let ds = Box::into_raw(Box::new(DescriptorSetObj {
            bindings: HashMap::new(),
            binding_cpu: HashMap::new(),
            images: HashMap::new(),
            dynamic_bindings: Vec::new(),
        }));
        *out = ds as u64;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkUpdateDescriptorSets(
    _device: VkDevice,
    descriptor_write_count: u32,
    p_descriptor_writes: *const VkWriteDescriptorSet,
    _descriptor_copy_count: u32,
    _p_descriptor_copies: *const c_void,
) {
    if p_descriptor_writes.is_null() {
        return;
    }
    let writes = slice::from_raw_parts(p_descriptor_writes, descriptor_write_count as usize);
    for w in writes {
        if w.dstSet == 0 || w.descriptorCount == 0 {
            continue;
        }
        let ds = &mut *(w.dstSet as *mut DescriptorSetObj);
        if w.descriptorType == 8 || w.descriptorType == 9 {
            if !ds.dynamic_bindings.contains(&w.dstBinding) {
                ds.dynamic_bindings.push(w.dstBinding);
                ds.dynamic_bindings.sort_unstable();
            }
        }
        if !w.pBufferInfo.is_null() {
            let binfos = slice::from_raw_parts(w.pBufferInfo, w.descriptorCount as usize);
            for (idx, binfo) in binfos.iter().enumerate() {
                if binfo.buffer != 0 {
                    let buf = &*(binfo.buffer as *const BufferObj);
                    let addr = buf.gpuaddr + binfo.offset;
                    let len = if binfo.range == u64::MAX {
                        buf.size.saturating_sub(binfo.offset)
                    } else {
                        binfo.range
                    };
                    let b = w.dstBinding.saturating_add(w.dstArrayElement).saturating_add(idx as u32);
                    ds.bindings.insert(b, (addr, len));
                    if !buf.cpu_ptr.is_null() {
                        ds.binding_cpu.insert(b, buf.cpu_ptr.add(binfo.offset as usize));
                    }
                }
            }
        }
        if !w.pImageInfo.is_null() {
            let iinfos = slice::from_raw_parts(
                w.pImageInfo.cast::<VkDescriptorImageInfo>(),
                w.descriptorCount as usize,
            );
            for (idx, iinfo) in iinfos.iter().enumerate() {
                let b = w.dstBinding.saturating_add(w.dstArrayElement).saturating_add(idx as u32);
                let entry = ds.images.entry(b).or_insert((0, 0));
                if iinfo.imageView != 0 {
                    entry.0 = iinfo.imageView;
                }
                if iinfo.sampler != 0 {
                    entry.1 = iinfo.sampler;
                }
            }
        }
    }
}

// --- Command Pools & Command Buffers ---

#[no_mangle]
pub unsafe extern "C" fn vkCreateCommandPool(
    _device: VkDevice,
    _p_create_info: *const VkCommandPoolCreateInfo,
    _p_allocator: *const c_void,
    p_command_pool: *mut VkCommandPool,
) -> VkResult {
    if !p_command_pool.is_null() {
        *p_command_pool = 0x4001;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyCommandPool(
    _device: VkDevice,
    _pool: VkCommandPool,
    _p_allocator: *const c_void,
) {
}

#[no_mangle]
pub unsafe extern "C" fn vkAllocateCommandBuffers(
    device: VkDevice,
    p_allocate_info: *const VkCommandBufferAllocateInfo,
    p_command_buffers: *mut VkCommandBuffer,
) -> VkResult {
    if device.is_null() || p_allocate_info.is_null() || p_command_buffers.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    let info = &*p_allocate_info;
    let outs = slice::from_raw_parts_mut(p_command_buffers, info.commandBufferCount as usize);
    for out in outs {
        let cb = Box::into_raw(Box::new(CommandBufferObj {
            dispatch: HwVulkanDispatch::default(),
            device: device.cast::<DeviceObj>(),
            cmds: Vec::new(),
        }));
        *out = cb.cast::<c_void>();
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkFreeCommandBuffers(
    _device: VkDevice,
    _command_pool: VkCommandPool,
    command_buffer_count: u32,
    p_command_buffers: *const VkCommandBuffer,
) {
    if p_command_buffers.is_null() {
        return;
    }
    let cbs = slice::from_raw_parts(p_command_buffers, command_buffer_count as usize);
    for &cb in cbs {
        if !cb.is_null() {
            drop(Box::from_raw(cb.cast::<CommandBufferObj>()));
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkBeginCommandBuffer(
    command_buffer: VkCommandBuffer,
    _p_begin_info: *const VkCommandBufferBeginInfo,
) -> VkResult {
    if command_buffer.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    cb.cmds.clear();
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkEndCommandBuffer(_command_buffer: VkCommandBuffer) -> VkResult {
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkResetCommandBuffer(
    command_buffer: VkCommandBuffer,
    _flags: VkFlags,
) -> VkResult {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.clear();
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdBindPipeline(
    command_buffer: VkCommandBuffer,
    pipeline_bind_point: u32,
    pipeline: VkPipeline,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::BindPipeline {
            bind_point: pipeline_bind_point,
            pipeline,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdBindDescriptorSets(
    command_buffer: VkCommandBuffer,
    _pipeline_bind_point: u32,
    _layout: VkPipelineLayout,
    first_set: u32,
    descriptor_set_count: u32,
    p_descriptor_sets: *const VkDescriptorSet,
    dynamic_offset_count: u32,
    p_dynamic_offsets: *const u32,
) {
    if command_buffer.is_null() || p_descriptor_sets.is_null() || descriptor_set_count == 0 {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let sets = slice::from_raw_parts(p_descriptor_sets, descriptor_set_count as usize);
    let dyn_offs: &[u32] = if dynamic_offset_count > 0 && !p_dynamic_offsets.is_null() {
        slice::from_raw_parts(p_dynamic_offsets, dynamic_offset_count as usize)
    } else {
        &[]
    };
    let mut off_cursor = 0usize;
    for (i, &ds) in sets.iter().enumerate() {
        let mut set_offs = Vec::new();
        if !dyn_offs.is_empty() && ds != 0 && ds != u64::MAX {
            let n = (&*(ds as *const DescriptorSetObj)).dynamic_bindings.len();
            if n > 0 && off_cursor + n <= dyn_offs.len() {
                set_offs.extend_from_slice(&dyn_offs[off_cursor..off_cursor + n]);
                off_cursor += n;
            } else if descriptor_set_count == 1 {
                set_offs.extend_from_slice(dyn_offs);
                off_cursor = dyn_offs.len();
            }
        }
        cb.cmds.push(RecordedCmd::BindDescriptorSet {
            set_idx: first_set + i as u32,
            ds,
            dynamic_offsets: set_offs,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdPushConstants(
    command_buffer: VkCommandBuffer,
    _layout: VkPipelineLayout,
    stage_flags: VkFlags,
    offset: u32,
    size: u32,
    p_values: *const c_void,
) {
    if command_buffer.is_null() || p_values.is_null() || size == 0 {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let dwords = slice::from_raw_parts(p_values.cast::<u32>(), (size as usize + 3) / 4).to_vec();
    cb.cmds.push(RecordedCmd::PushConstants {
        stage_flags,
        offset: offset / 4,
        data: dwords,
    });
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdDispatch(
    command_buffer: VkCommandBuffer,
    gx: u32,
    gy: u32,
    gz: u32,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::Dispatch { gx, gy, gz });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdPipelineBarrier(
    command_buffer: VkCommandBuffer,
    _src_stage: VkFlags,
    _dst_stage: VkFlags,
    _dep_flags: VkFlags,
    _mem_barrier_cnt: u32,
    _p_mem_barriers: *const c_void,
    _buf_barrier_cnt: u32,
    _p_buf_barriers: *const c_void,
    _img_barrier_cnt: u32,
    _p_img_barriers: *const c_void,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::PipelineBarrier);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdPipelineBarrier2(
    command_buffer: VkCommandBuffer,
    _p_dependency_info: *const c_void,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::PipelineBarrier);
    }
}

// --- Fences, Semaphores & Queue Submission ---

#[no_mangle]
pub unsafe extern "C" fn vkCreateSemaphore(
    _device: VkDevice,
    p_create_info: *const VkSemaphoreCreateInfo,
    _p_allocator: *const c_void,
    p_semaphore: *mut VkSemaphore,
) -> VkResult {
    if p_semaphore.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    let mut init_val = 0u64;
    if !p_create_info.is_null() {
        let mut next = (*p_create_info).pNext.cast::<VkBaseInStructure>();
        while !next.is_null() {
            if (*next).sType == VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO {
                let st = &*(next.cast::<VkSemaphoreTypeCreateInfo>());
                init_val = st.initialValue;
                break;
            }
            next = (*next).pNext;
        }
    }
    let s = Box::into_raw(Box::new(SemaphoreObj {
        sync_fd: Mutex::new(None),
        timeline_value: AtomicU64::new(init_val),
    }));
    *p_semaphore = s as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroySemaphore(
    _device: VkDevice,
    semaphore: VkSemaphore,
    _p_allocator: *const c_void,
) {
    if semaphore != 0 {
        drop(Box::from_raw(semaphore as *mut SemaphoreObj));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCreateFence(
    _device: VkDevice,
    p_create_info: *const VkFenceCreateInfo,
    _p_allocator: *const c_void,
    p_fence: *mut VkFence,
) -> VkResult {
    if p_fence.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    let signaled = if !p_create_info.is_null() {
        ((*p_create_info).flags & 1) != 0
    } else {
        false
    };
    let f = Box::into_raw(Box::new(FenceObj {
        signaled,
        last_ts: None,
    }));
    *p_fence = f as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyFence(
    _device: VkDevice,
    fence: VkFence,
    _p_allocator: *const c_void,
) {
    if fence != 0 {
        drop(Box::from_raw(fence as *mut FenceObj));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkResetFences(
    _device: VkDevice,
    fence_count: u32,
    p_fences: *const VkFence,
) -> VkResult {
    if p_fences.is_null() {
        return VK_SUCCESS;
    }
    let fences = slice::from_raw_parts(p_fences, fence_count as usize);
    for &f in fences {
        if f != 0 {
            let fo = &mut *(f as *mut FenceObj);
            fo.signaled = false;
            fo.last_ts = None;
        }
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkWaitForFences(
    device: VkDevice,
    fence_count: u32,
    p_fences: *const VkFence,
    wait_all: VkBool32,
    timeout_ns: u64,
) -> VkResult {
    if device.is_null() || p_fences.is_null() || fence_count == 0 {
        return VK_SUCCESS;
    }
    let dev = &*(device.cast::<DeviceObj>());
    let queue = &*(dev.queue);
    let fences = slice::from_raw_parts(p_fences, fence_count as usize);
    let timeout_ms = if timeout_ns == 0 {
        0u32
    } else {
        (timeout_ns / 1_000_000).clamp(1, 10_000) as u32
    };

    // Copy raw KGSL fd + ctx_id briefly under lock, then drop the mutex BEFORE blocking
    // so concurrent async vkQueueSubmit calls on other threads are never stalled!
    let raw_fd = (*dev.kgsl).raw_fd();
    let ctx_id = match queue.state.lock() {
        Ok(s) => s.ctx.id(),
        Err(_) => return VK_ERROR_DEVICE_LOST,
    };

    if wait_all == 0 {
        for &f in fences {
            if f == 0 {
                continue;
            }
            let fo = &mut *(f as *mut FenceObj);
            if fo.signaled && fo.last_ts.is_none() {
                return VK_SUCCESS;
            }
            if let Some(ts) = fo.last_ts {
                if wait_timestamp_raw(raw_fd, ctx_id, ts, timeout_ms).is_ok() {
                    fo.signaled = true;
                    fo.last_ts = None;
                    return VK_SUCCESS;
                }
            }
        }
        return VK_TIMEOUT;
    }

    for &f in fences {
        if f == 0 {
            continue;
        }
        let fo = &mut *(f as *mut FenceObj);
        if let Some(ts) = fo.last_ts {
            if wait_timestamp_raw(raw_fd, ctx_id, ts, timeout_ms).is_err() {
                return VK_TIMEOUT;
            }
            fo.signaled = true;
            fo.last_ts = None;
        }
    }
    VK_SUCCESS
}

#[allow(clippy::too_many_arguments)]
unsafe fn snapshot_gfx_draw_item(
    dev: &DeviceObj,
    bound_graphics: Option<*const PipelineObj>,
    bound_vertex_bufs: &[Option<(u64, u64)>; 8],
    bound_ds: &[Option<*const DescriptorSetObj>; 8],
    bound_ds_dyn: &[Vec<u32>; 8],
    vs_push_consts: &[u32; 64],
    vs_push_dirty: bool,
    fs_push_consts: &[u32; 64],
    fs_push_dirty: bool,
    viewport: Option<GfxViewport>,
    scissor: Option<GfxScissor>,
    depth_stencil: GfxDepthStencilState,
    blend: GfxBlendState,
    raster: GfxRasterState,
    draw: GfxDrawKind,
) -> Option<GfxDrawItem> {
    let pipe_ptr = bound_graphics?;
    let PipelineObj::Graphics {
        vs_bo,
        fs_bo,
        vs,
        fs,
        vertex_bindings,
        vertex_attrs,
        ..
    } = &*pipe_ptr
    else {
        return None;
    };

    let mut vfd_bindings: Vec<GfxVertexBinding> = Vec::new();
    let mut vfd_attrs: Vec<GfxVertexAttr> = Vec::new();
    for vb in vertex_bindings {
        if let Some((iova, sz)) = bound_vertex_bufs
            .get(vb.binding as usize)
            .and_then(|x| *x)
        {
            if iova == 0 || sz == 0 {
                continue;
            }
            vfd_bindings.push(GfxVertexBinding {
                binding: vb.binding,
                base_iova: iova,
                size_bytes: sz as u32,
                stride: vb.stride,
            });
        }
    }
    for va in vertex_attrs {
        let dst_gpr = vs
            .vfd_inputs
            .iter()
            .find(|inp| inp.location == va.location)
            .map(|inp| inp.gpr_base)
            .unwrap_or(va.location as u8);
        let (hw_fmt, writemask, is_float) = match va.format {
            9 => (fmt::FMT6_8_UNORM, 0x1, true),
            16 => (fmt::FMT6_8_8_UNORM, 0x3, true),
            37 | 43 => (fmt::FMT6_8_8_8_8_UNORM, 0xf, true),
            38 => (fmt::FMT6_8_8_8_8_SNORM, 0xf, true),
            76 => (fmt::FMT6_16_FLOAT, 0x1, true),
            83 => (fmt::FMT6_16_16_FLOAT, 0x3, true),
            97 => (fmt::FMT6_16_16_16_16_FLOAT, 0xf, true),
            100 => (fmt::FMT6_32_FLOAT, 0x1, true),
            103 => (fmt::FMT6_32_32_FLOAT, 0x3, true),
            106 => (fmt::FMT6_32_32_32_FLOAT, 0x7, true),
            109 => (fmt::FMT6_32_32_32_32_FLOAT, 0xf, true),
            _ => (fmt::FMT6_32_32_32_32_FLOAT, 0xf, true),
        };
        let instanced = vertex_bindings
            .iter()
            .find(|vb| vb.binding == va.binding)
            .map(|vb| vb.inputRate != 0)
            .unwrap_or(false);
        vfd_attrs.push(GfxVertexAttr {
            binding: va.binding,
            offset: va.offset,
            hw_fmt,
            swap: 0,
            is_float,
            instanced,
            step_rate: 1,
            dst_regid: regid(dst_gpr as u32, 0),
            writemask,
        });
    }
    vfd_attrs.retain(|va| vfd_bindings.iter().any(|vb| vb.binding == va.binding));

    let pipeline = GfxPipelineState {
        vs_iova: vs_bo.gpuaddr(),
        vs_instr_blocks_128b: (((vs.code.len() * 8) + 127) / 128).max(1) as u32,
        vs_full_regs: vs.full_regs,
        vs_half_regs: vs.half_regs,
        vs_constlen_vec4: vs.constlen_vec4,
        vs_vertex_id_regid: vs.vertex_id_regid,
        vs_pos_regid: vs.pos_regid,
        vs_out_color_regid: vs.out_color_regid,
        fs_iova: fs_bo.gpuaddr(),
        fs_instr_blocks_128b: (((fs.code.len() * 8) + 127) / 128).max(1) as u32,
        fs_full_regs: fs.full_regs,
        fs_half_regs: fs.half_regs,
        fs_constlen_vec4: fs.constlen_vec4,
        fs_ij_persp_regid: fs.ij_persp_regid,
        fs_frag_coord_regid: fs.frag_coord_regid,
        fs_face_regid: fs.face_regid,
        fs_out_color_regid: fs.fs_out_color_regid,
        num_varyings_scalar: vs.num_varyings_scalar.max(fs.num_varyings_scalar).min(28),
        fs_flat_mask: fs.flat_interp_mask,
        fs_has_color_out: fs.fs_has_color_out,
        fs_frag_depth_regid: fs.fs_frag_depth_regid,
    };

    // Build per-draw constant RAM (c0..c15 push constants = 64 dwords, c16..c31 UBO/SSBO 64-bit VAs for sets 0..3 x bindings 0..7)
    let dummy_va = dev.dummy_zero_bo.gpuaddr();
    let mut gfx_consts = [0u32; 128];
    for slot in 0..32u32 {
        let off = (GFX_UBO_CONST_BASE_DWORD + slot * 2) as usize;
        gfx_consts[off] = dummy_va as u32;
        gfx_consts[off + 1] = (dummy_va >> 32) as u32;
    }

    let mut any_images = false;
    for (set_i, ds_opt) in bound_ds.iter().take(4).enumerate() {
        let Some(ds_ptr) = ds_opt else { continue; };
        let ds = &**ds_ptr;
        let dyn_offs = &bound_ds_dyn[set_i];
        let fallback_sorted: Vec<u32> = if ds.dynamic_bindings.is_empty() && !dyn_offs.is_empty() {
            let mut ks: Vec<u32> = ds.bindings.keys().copied().collect();
            ks.sort_unstable();
            ks
        } else {
            Vec::new()
        };
        for (&b, &(base_addr, _sz)) in &ds.bindings {
            if b < 8 && base_addr != 0 {
                let dyn_off: u64 = if !ds.dynamic_bindings.is_empty() {
                    ds.dynamic_bindings
                        .iter()
                        .position(|&db| db == b)
                        .and_then(|pos| dyn_offs.get(pos).copied())
                        .unwrap_or(0) as u64
                } else if !fallback_sorted.is_empty() {
                    fallback_sorted
                        .iter()
                        .position(|&db| db == b)
                        .and_then(|pos| dyn_offs.get(pos).copied())
                        .unwrap_or(0) as u64
                } else {
                    0
                };
                let addr = base_addr.wrapping_add(dyn_off);
                let slot = (set_i as u32) * 8 + b;
                let off = (GFX_UBO_CONST_BASE_DWORD + slot * 2) as usize;
                gfx_consts[off] = addr as u32;
                gfx_consts[off + 1] = (addr >> 32) as u32;
            }
        }
        if !ds.images.is_empty() {
            any_images = true;
        }
    }

    let tbl_base = dev.desc_table_bo.cpu_ptr();
    let dummy_tbl_va = dev.desc_table_bo.gpuaddr();
    let mut bindless_bases = [dummy_tbl_va; 4];
    if any_images && !tbl_base.is_null() {
        let ring_slot = 1 + (dev.desc_ring_idx.fetch_add(1, Ordering::Relaxed) % 2047) as usize;
        let ring_byte_off = ring_slot * 4096;
        for set_i in 0..4usize {
            let Some(ds_ptr) = bound_ds[set_i] else { continue; };
            let ds = &*ds_ptr;
            if ds.images.is_empty() {
                continue;
            }
            let set_byte_off = ring_byte_off + set_i * 1024;
            let slot_ptr = tbl_base.add(set_byte_off);
            ptr::copy_nonoverlapping(tbl_base, slot_ptr, 1024);
            for (&b, &(iv_h, samp_h)) in &ds.images {
                if b < 8 {
                    let mut wrote_tex = false;
                    if iv_h != 0 {
                        let iv = &*(iv_h as *const ImageViewObj);
                        if !iv.image.is_null() {
                            let timg = &*iv.image;
                            if timg.gpuaddr != 0 && timg.pitch_bytes >= 64 {
                                let view_fmt = if iv.format != 0 { iv.format } else { timg._format };
                                let finfo = vk_format_to_a8x(view_fmt);
                                let hw_fmt = finfo.map(|f| f.hw_fmt).unwrap_or(fmt::FMT6_8_8_8_8_UNORM);
                                let swap = finfo.map(|f| f.swap).unwrap_or(fmt::SWAP_WZYX);
                                let srgb = finfo.map(|f| f.srgb).unwrap_or(false);
                                let is_ds = finfo.map(|f| f.is_depth || f.is_stencil).unwrap_or(false);
                                let tile_mode = if is_ds { fmt::TILE6_3 } else { fmt::TILE6_LINEAR };
                                let desc = A8xxTexMemobj::build_2d_swiz(
                                    hw_fmt,
                                    tile_mode,
                                    swap,
                                    srgb,
                                    timg.width,
                                    timg.height,
                                    timg.pitch_bytes,
                                    timg.gpuaddr,
                                    1,
                                    iv.swiz,
                                );
                                let dst_slot = slot_ptr.add((b as usize) * 64).cast::<u32>();
                                ptr::copy_nonoverlapping(desc.dw.as_ptr(), dst_slot, 16);
                                wrote_tex = true;
                            }
                        }
                    }
                    if samp_h != 0 {
                        let so = &*(samp_h as *const SamplerObj);
                        let dst_slot = slot_ptr.add(((8 + b) as usize) * 64).cast::<u32>();
                        ptr::copy_nonoverlapping(so.hw_samp.dw.as_ptr(), dst_slot, 4);
                    } else if wrote_tex {
                        let def = A8xxTexSamp::build(true, true, false, true, 1, 1, 1, 0);
                        let dst_slot = slot_ptr.add(((8 + b) as usize) * 64).cast::<u32>();
                        ptr::copy_nonoverlapping(def.dw.as_ptr(), dst_slot, 4);
                    }
                }
            }
            bindless_bases[set_i] = dummy_tbl_va + set_byte_off as u64;
        }
    }

    static DIAG_DRAW_CNT: AtomicU32 = AtomicU32::new(0);
    let ddn = DIAG_DRAW_CNT.fetch_add(1, Ordering::Relaxed);
    if ddn == 0 || ddn == 1 || ddn == 500 || ddn == 2000 {
        let fmts: Vec<u32> = vertex_attrs.iter().map(|a| a.format).collect();
        let vfd_dbg: Vec<(u32, u32, u32, u32)> = vfd_attrs
            .iter()
            .map(|a| (a.binding, a.offset, a.hw_fmt, a.dst_regid))
            .collect();
        let vb_dbg: Vec<(u32, u32, u32)> = vfd_bindings
            .iter()
            .map(|b| (b.binding, b.stride, b.size_bytes))
            .collect();
        let ds_dbg: Vec<(usize, Vec<u32>, Vec<u32>)> = bound_ds
            .iter()
            .take(4)
            .enumerate()
            .filter_map(|(si, opt)| {
                let ds = &*(*opt)?;
                let mut bs: Vec<u32> = ds.bindings.keys().copied().collect();
                bs.sort_unstable();
                let mut ims: Vec<u32> = ds.images.keys().copied().collect();
                ims.sort_unstable();
                Some((si, bs, ims))
            })
            .collect();
        let mut tex0_dbg = String::from("none");
        if let Some(Some(ds0_ptr)) = bound_ds.first() {
            let ds0 = &**ds0_ptr;
            if let Some(&(iv_h, _)) = ds0.images.get(&0) {
                if iv_h != 0 {
                    let iv = &*(iv_h as *const ImageViewObj);
                    if !iv.image.is_null() {
                        let ti = &*iv.image;
                        let px0 = if !ti.cpu_ptr.is_null() {
                            let s4 = slice::from_raw_parts(ti.cpu_ptr.cast::<u32>(), 4);
                            [s4[0], s4[1], s4[2], s4[3]]
                        } else { [0; 4] };
                        tex0_dbg = format!("{}x{} fmt={} p={} va=0x{:x} px={:08x?}", ti.width, ti.height, ti._format, ti.pitch_bytes, ti.gpuaddr, px0);
                    }
                }
            }
        }
        vk_log(4, &format!(
            "DIAG_DRAW #{ddn}: fmts={fmts:?} vb={vb_dbg:?} vfd={vfd_dbg:?} ds={ds_dbg:?} bl={}/{}/{}/{} vs_len={} fs_len={} vs_pos={} vs_out={} fs_out={} var={} vp={viewport:?} sc={scissor:?} z={}/{}/{} rast={}/{}/{} tex0=({tex0_dbg}) draw={:?}",
            blend.blend_enable, blend.src_color_factor, blend.dst_color_factor, blend.color_blend_op,
            vs.code.len(), fs.code.len(), pipeline.vs_pos_regid, pipeline.vs_out_color_regid,
            pipeline.fs_out_color_regid, pipeline.num_varyings_scalar,
            depth_stencil.depth_test_enable, depth_stencil.depth_write_enable, depth_stencil.depth_compare_op,
            raster.cull_front, raster.cull_back, raster.ccw_is_front, draw
        ));
    }

    let mut vs_consts = gfx_consts;
    if vs_push_dirty {
        vs_consts[..64].copy_from_slice(vs_push_consts);
    }
    let mut fs_consts = gfx_consts;
    if fs_push_dirty {
        fs_consts[..64].copy_from_slice(fs_push_consts);
    } else if vs_push_dirty {
        fs_consts[..64].copy_from_slice(vs_push_consts);
    }

    let fs_blks_d = (((fs.code.len() * 8) + 127) / 128).max(1);
    static RP10_WIN: AtomicU32 = AtomicU32::new(0);
    if ddn >= 3000 && fs_blks_d == 171 && RP10_WIN.compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        // armed
    }
    let rp10_step = if RP10_WIN.load(Ordering::Relaxed) > 0 {
        RP10_WIN.fetch_add(1, Ordering::Relaxed)
    } else { 0 };
    if (66..=180).contains(&rp10_step) && !matches!(fs_blks_d, 121 | 87 | 78 | 40 | 89) {
        if true {
            fn dec_f11(bits: u32) -> f32 {
                let e = (bits >> 6) & 0x1f;
                let m = bits & 0x3f;
                if e == 0 { (m as f32) / 64.0 * 2.0f32.powi(-14) }
                else if e == 31 { if m == 0 { f32::INFINITY } else { f32::NAN } }
                else { (1.0 + (m as f32) / 64.0) * 2.0f32.powi(e as i32 - 15) }
            }
            fn dec_f10(bits: u32) -> f32 {
                let e = (bits >> 5) & 0x1f;
                let m = bits & 0x1f;
                if e == 0 { (m as f32) / 32.0 * 2.0f32.powi(-14) }
                else if e == 31 { if m == 0 { f32::INFINITY } else { f32::NAN } }
                else { (1.0 + (m as f32) / 32.0) * 2.0f32.powi(e as i32 - 15) }
            }
            fn dec_f16(bits: u16) -> f32 {
                let s = if (bits >> 15) != 0 { -1.0f32 } else { 1.0f32 };
                let e = ((bits >> 10) & 0x1f) as i32;
                let m = (bits & 0x3ff) as f32;
                if e == 0 { s * (m / 1024.0) * 2.0f32.powi(-14) }
                else if e == 31 { if m == 0.0 { s * f32::INFINITY } else { f32::NAN } }
                else { s * (1.0 + m / 1024.0) * 2.0f32.powi(e - 15) }
            }
            let mut ds_info = Vec::new();
            for (si, opt) in bound_ds.iter().take(4).enumerate() {
                if let Some(ds_ptr) = opt {
                    let ds = &**ds_ptr;
                    let dyn_offs = &bound_ds_dyn[si];
                    let mut ubos: Vec<String> = Vec::new();
                    let mut bs: Vec<u32> = ds.bindings.keys().copied().collect();
                    bs.sort_unstable();
                    for b in bs {
                        if let Some(&(_base_addr, sz)) = ds.bindings.get(&b) {
                            let dyn_off = ds.dynamic_bindings.iter().position(|&db| db == b)
                                .and_then(|pos| dyn_offs.get(pos).copied()).unwrap_or(0);
                            let slot = (si as u32) * 8 + b;
                            let off = (GFX_UBO_CONST_BASE_DWORD + slot * 2) as usize;
                            let eff_va = (gfx_consts[off] as u64) | ((gfx_consts[off + 1] as u64) << 32);
                            let mut fstr = String::new();
                            if si == 1 {
                                if let Some(&cptr) = ds.binding_cpu.get(&b) {
                                    if !cptr.is_null() {
                                        let n = ((sz as usize) / 4).min(if fs_blks_d == 120 && b == 0 { 68 } else { 8 });
                                        let p = cptr.add(dyn_off as usize).cast::<f32>();
                                        let fs_vals: Vec<String> = (0..n).map(|i| format!("{:.4}", *p.add(i))).collect();
                                        fstr = format!("f=[{}]", fs_vals.join(","));
                                        if fs_blks_d == 93 && b == 0 && sz >= 1264 {
                                            let mp = cptr.add(dyn_off as usize + 1200).cast::<f32>();
                                            let ms: Vec<String> = (0..12).map(|i| format!("{:.3}", *mp.add(i))).collect();
                                            fstr.push_str(&format!(" wb=[{}]", ms.join(",")));
                                        }
                                    }
                                }
                            }
                            ubos.push(format!("b{b}:va=0x{eff_va:x}(sz={sz},dyn={dyn_off},{fstr})"));
                        }
                    }
                    let mut ims: Vec<String> = Vec::new();
                    let mut iks: Vec<u32> = ds.images.keys().copied().collect();
                    iks.sort_unstable();
                    for b in iks {
                        if let Some(&(iv_h, _samp_h)) = ds.images.get(&b) {
                            if iv_h != 0 {
                                let iv = &*(iv_h as *const ImageViewObj);
                                if !iv.image.is_null() {
                                    let ti = &*iv.image;
                                    let stats = if !ti.cpu_ptr.is_null() && ti.pitch_bytes >= 16 && (ti._format == 122 || ti._format == 97 || ti._format == 37 || ti._format == 43) {
                                        let mut sr = 0.0f64; let mut sg = 0.0f64; let mut sb = 0.0f64;
                                        let mut mr = 0.0f32; let mut mg = 0.0f32; let mut mb = 0.0f32;
                                        let mut cnt = 0u32;
                                        for gy in 0..16u32 {
                                            let y = (gy * ti.height) / 16;
                                            let row = ti.cpu_ptr.add((y * ti.pitch_bytes) as usize);
                                            for gx in 0..16u32 {
                                                let x = (gx * ti.width) / 16;
                                                let (r, g, b_ch) = if ti._format == 122 {
                                                    let w = *(row.add((x * 4) as usize).cast::<u32>());
                                                    (dec_f11(w & 0x7ff), dec_f11((w >> 11) & 0x7ff), dec_f10((w >> 22) & 0x3ff))
                                                } else if ti._format == 97 {
                                                    let p = row.add((x * 8) as usize).cast::<u16>();
                                                    (dec_f16(*p), dec_f16(*p.add(1)), dec_f16(*p.add(2)))
                                                } else {
                                                    let w = *(row.add((x * 4) as usize).cast::<u32>());
                                                    ((w & 0xff) as f32 / 255.0, ((w >> 8) & 0xff) as f32 / 255.0, ((w >> 16) & 0xff) as f32 / 255.0)
                                                };
                                                if r.is_finite() && g.is_finite() && b_ch.is_finite() {
                                                    sr += r as f64; sg += g as f64; sb += b_ch as f64;
                                                    if r > mr { mr = r; }
                                                    if g > mg { mg = g; }
                                                    if b_ch > mb { mb = b_ch; }
                                                    cnt += 1;
                                                }
                                            }
                                        }
                                        let d = cnt.max(1) as f64;
                                        format!("mean=({:.3},{:.3},{:.3})max=({:.2},{:.2},{:.2})n={cnt}", sr/d, sg/d, sb/d, mr, mg, mb)
                                    } else { String::from("other") };
                                    ims.push(format!("b{b}:{}x{}f{}va=0x{:x}({stats})",
                                        ti.width, ti.height, ti._format, ti.gpuaddr));
                                }
                            }
                        }
                    }
                    ds_info.push(format!("s{si}(ubo=[{}],img=[{}])", ubos.join(","), ims.join(",")));
                }
            }
            vk_log(4, &format!(
                "DUMP_POST step={rp10_step} fs_b={fs_blks_d} ddn={ddn} bl={}/{}/{}/{}(cwm={:x}) z={}/{} ds=[{}]",
                blend.blend_enable, blend.src_color_factor, blend.dst_color_factor, blend.color_blend_op,
                blend.color_write_mask,
                depth_stencil.depth_test_enable, depth_stencil.depth_write_enable,
                ds_info.join("; ")
            ));
        }
    }

    Some(GfxDrawItem {
        pipeline,
        draw,
        viewport,
        scissor,
        vs_consts: Some(vs_consts),
        fs_consts: Some(fs_consts),
        vfd_bindings,
        vfd_attrs,
        depth_stencil: Some(depth_stencil),
        blend: Some(blend),
        raster: Some(raster),
        bindless_bases,
    })
}

#[no_mangle]
pub unsafe extern "C" fn vkQueueSubmit(
    queue: VkQueue,
    submit_count: u32,
    p_submits: *const VkSubmitInfo,
    fence: VkFence,
) -> VkResult {
    static SUBMIT_CNT: AtomicU32 = AtomicU32::new(0);
    let sn = SUBMIT_CNT.fetch_add(1, Ordering::Relaxed);
    if sn < 10 || (sn % 120) == 0 {
        vk_log(ANDROID_LOG_INFO, &format!("vkQueueSubmit #{sn} count={submit_count}"));
    }
    if queue.is_null() || p_submits.is_null() {
        return VK_SUCCESS;
    }
    let q = &*(queue.cast::<QueueObj>());
    let submits = slice::from_raw_parts(p_submits, submit_count as usize);

    let force_gmem = std::env::var("YASVARA_RENDER_MODE")
        .map(|v| v.eq_ignore_ascii_case("gmem"))
        .unwrap_or(false);

    let mut cs = CmdStream::new();
    let mut bound_compute: Option<*const PipelineObj> = None;
    let mut bound_graphics: Option<*const PipelineObj> = None;
    let mut bound_ds: [Option<*const DescriptorSetObj>; 8] = [None; 8];
    let mut bound_ds_dyn: [Vec<u32>; 8] = Default::default();
    let mut push_consts = [0u32; 32]; // c8..c15 (128 bytes)
    let mut vs_push_consts = [0u32; 64]; // c0..c15 (256 bytes)
    let mut vs_push_dirty = false;
    let mut fs_push_consts = [0u32; 64]; // c0..c15 (256 bytes)
    let mut fs_push_dirty = false;
    let mut active_viewport: Option<GfxViewport> = None;
    let mut active_scissor: Option<GfxScissor> = None;
    let mut dyn_blend = GfxBlendState::default();
    let mut dyn_depth = GfxDepthStencilState::default();
    let mut dyn_raster = GfxRasterState::default();
    let mut bound_index_buf: Option<(u64, u64, bool)> = None; // (iova, size, is_32bit)
    let mut bound_vertex_bufs: [Option<(u64, u64)>; 8] = [None; 8]; // (iova, size) per binding
    let mut in_sync_fds: Vec<c_int> = Vec::new();
    let mut signal_sems: Vec<VkSemaphore> = Vec::new();

    // Active render pass accumulator: (color_rts, color_img_ptrs, fb_w, fb_h, depth_target, per-draw items)
    let mut active_rp: Option<(
        Vec<GfxRenderTarget>,
        Vec<*const ImageObj>,
        u32,
        u32,
        Option<GfxDepthTarget>,
        Vec<GfxDrawItem>,
    )> = None;
    let mut diag_rp_imgs: Vec<(u32, u32, *const ImageObj)> = Vec::new();
    let mut post_copies: Vec<(u64, u64, u64, u32, u32)> = Vec::new();
    let mut pre_buf_copies: Vec<(u64, u64, u64, u64, u64)> = Vec::new();
    let mut post_buf_copies: Vec<(u64, u64, u64, u64, u64)> = Vec::new();
    // (src_buf, dst_img, buf_off, buf_row_len, dst_x, dst_y, copy_w, copy_h)
    let mut pre_buf_to_img: Vec<(u64, u64, u64, u32, u32, u32, u32, u32)> = Vec::new();
    let mut diag_blit_src_img: u64 = 0;
    let mut diag_rp: u32 = 0;
    let mut diag_rp_trace: Vec<String> = Vec::new();
    let mut diag_clear: u32 = 0;
    let mut diag_copy: u32 = 0;
    let mut diag_blit: u32 = 0;
    let mut diag_disp: u32 = 0;
    let mut diag_draws: u32 = 0;
    let mut diag_idraws: u32 = 0;
    let mut diag_last_rp: (u32, u32, bool, bool, u32, u32, u32, u32) = (0, 0, false, false, 0, 0, 0, 0);
    let mut diag_last_disp: (u32, u32, u32, u32, u32) = (0, 0, 0, 0, 0);

    for sub in submits {
        // Collect KGSL sync_file wait fds from wait semaphores
        if !sub.pWaitSemaphores.is_null() && sub.waitSemaphoreCount > 0 {
            let wsems = slice::from_raw_parts(sub.pWaitSemaphores, sub.waitSemaphoreCount as usize);
            for &s in wsems {
                if s != 0 {
                    let so = &*(s as *const SemaphoreObj);
                    if let Ok(mut guard) = so.sync_fd.lock() {
                        if let Some(fd) = guard.take() {
                            if fd >= 0 {
                                in_sync_fds.push(fd);
                            }
                        }
                    }
                }
            }
        }
        if !sub.pSignalSemaphores.is_null() && sub.signalSemaphoreCount > 0 {
            let ssems =
                slice::from_raw_parts(sub.pSignalSemaphores, sub.signalSemaphoreCount as usize);
            for &s in ssems {
                if s != 0 {
                    signal_sems.push(s);
                }
            }
        }

        if sub.pCommandBuffers.is_null() || sub.commandBufferCount == 0 {
            continue;
        }
        let cbs = slice::from_raw_parts(sub.pCommandBuffers, sub.commandBufferCount as usize);
        for &cb_handle in cbs {
            if cb_handle.is_null() {
                continue;
            }
            let cb = &*(cb_handle.cast::<CommandBufferObj>());
            for cmd in &cb.cmds {
                match cmd {
                    RecordedCmd::BindPipeline { bind_point, pipeline } => {
                        let ptr = if *pipeline != 0 && *pipeline != u64::MAX {
                            Some(*pipeline as *const PipelineObj)
                        } else {
                            None
                        };
                        if *bind_point == VK_PIPELINE_BIND_POINT_GRAPHICS {
                            bound_graphics = ptr;
                            if let Some(p) = ptr {
                                if let PipelineObj::Graphics { blend, depth_stencil, raster, .. } = &*p {
                                    dyn_blend = *blend;
                                    dyn_depth = *depth_stencil;
                                    dyn_raster = *raster;
                                }
                            }
                        } else {
                            bound_compute = ptr;
                        }
                    }
                    RecordedCmd::BindDescriptorSet {
                        set_idx,
                        ds,
                        dynamic_offsets,
                    } => {
                        if (*set_idx as usize) < bound_ds.len() {
                            bound_ds[*set_idx as usize] = if *ds != 0 && *ds != u64::MAX {
                                Some(*ds as *const DescriptorSetObj)
                            } else {
                                None
                            };
                            bound_ds_dyn[*set_idx as usize] = dynamic_offsets.clone();
                        }
                    }
                    RecordedCmd::PushConstants {
                        stage_flags,
                        offset,
                        data,
                    } => {
                        for (i, &w) in data.iter().enumerate() {
                            let idx = (*offset as usize) + i;
                            if idx < push_consts.len() {
                                push_consts[idx] = w;
                            }
                            if (*stage_flags & VK_SHADER_STAGE_VERTEX_BIT) != 0
                                && idx < vs_push_consts.len()
                            {
                                vs_push_consts[idx] = w;
                                vs_push_dirty = true;
                            }
                            if (*stage_flags & 0x10) != 0
                                && idx < fs_push_consts.len()
                            {
                                fs_push_consts[idx] = w;
                                fs_push_dirty = true;
                            }
                        }
                    }
                    RecordedCmd::SetViewport(vp) => {
                        active_viewport = Some(*vp);
                    }
                    RecordedCmd::SetScissor(sc) => {
                        active_scissor = Some(*sc);
                    }
                    RecordedCmd::SetBlendConstants(c) => {
                        dyn_blend.blend_constants = *c;
                    }
                    RecordedCmd::SetDepthBias { .. } => {
                        dyn_raster.poly_offset_enable = true;
                    }
                    RecordedCmd::SetStencilReference(r) => {
                        dyn_depth.stencil_ref = *r;
                        dyn_depth.stencil_back_ref = *r;
                    }
                    RecordedCmd::SetCullMode { cull_front, cull_back } => {
                        dyn_raster.cull_front = *cull_front;
                        dyn_raster.cull_back = *cull_back;
                    }
                    RecordedCmd::SetFrontFace { ccw_is_front } => {
                        dyn_raster.ccw_is_front = *ccw_is_front;
                    }
                    RecordedCmd::SetDepthTestEnable(en) => {
                        dyn_depth.depth_test_enable = *en;
                    }
                    RecordedCmd::SetDepthWriteEnable(en) => {
                        dyn_depth.depth_write_enable = *en;
                    }
                    RecordedCmd::SetDepthCompareOp(op) => {
                        dyn_depth.depth_compare_op = *op;
                    }
                    RecordedCmd::BindVertexBuffer { binding, buffer, offset } => {
                        if (*binding as usize) < bound_vertex_bufs.len() && *buffer != 0 && *buffer != u64::MAX {
                            let buf = &*(*buffer as *const BufferObj);
                            bound_vertex_bufs[*binding as usize] = Some((
                                buf.gpuaddr.wrapping_add(*offset),
                                buf.size.saturating_sub(*offset),
                            ));
                        }
                    }
                    RecordedCmd::BindIndexBuffer { buffer, offset, is_32bit } => {
                        if *buffer != 0 && *buffer != u64::MAX {
                            let buf = &*(*buffer as *const BufferObj);
                            bound_index_buf = Some((
                                buf.gpuaddr.wrapping_add(*offset),
                                buf.size.saturating_sub(*offset),
                                *is_32bit,
                            ));
                        }
                    }
                    RecordedCmd::PipelineBarrier => {
                        if !cs.as_dwords().is_empty() {
                            cs.emit_ordered_barrier();
                        }
                    }
                    RecordedCmd::Dispatch { gx, gy, gz } => {
                        if *gx == 0 || *gy == 0 || *gz == 0 {
                            continue;
                        }
                        let Some(pipe_ptr) = bound_compute else {
                            continue;
                        };
                        let PipelineObj::Compute { shader_bo, compiled } = &*pipe_ptr else {
                            continue;
                        };
                        let dev = &*q.device;
                        let dummy_va = dev.dummy_zero_bo.gpuaddr();
                        let mut const_ram = [0u32; (CONST_PUSH_BASE_VEC4 as usize + 8) * 4];
                        for binding in 0..8usize {
                            let base = binding * 4;
                            const_ram[base] = dummy_va as u32;
                            const_ram[base + 1] = (dummy_va >> 32) as u32;
                        }
                        for (set_i, ds_opt) in bound_ds.iter().enumerate() {
                            let Some(ds_ptr) = ds_opt else { continue; };
                            let ds = &**ds_ptr;
                            let dyn_offs = &bound_ds_dyn[set_i];
                            for (&binding, &(base_addr, _size)) in &ds.bindings {
                                if binding < 8 && base_addr != 0 {
                                    let dyn_off: u64 = if let Some(pos) = ds.dynamic_bindings.iter().position(|&db| db == binding) {
                                        dyn_offs.get(pos).copied().unwrap_or(0) as u64
                                    } else {
                                        0
                                    };
                                    let gpuaddr = base_addr.wrapping_add(dyn_off);
                                    let base = (binding as usize) * 4;
                                    const_ram[base] = gpuaddr as u32;
                                    const_ram[base + 1] = (gpuaddr >> 32) as u32;
                                }
                            }
                        }
                        let pc_base = (CONST_PUSH_BASE_VEC4 as usize) * 4;
                        const_ram[pc_base..pc_base + 32].copy_from_slice(&push_consts);

                        let dispatch = ComputeDispatch {
                            shader_iova: shader_bo.gpuaddr(),
                            instr_blocks: (compiled.code.len() / 4) as u32,
                            full_regs: compiled.full_regs,
                            half_regs: 0,
                            constlen_vec4: CONST_TOTAL_VEC4,
                            local_size: compiled.local_size,
                            num_groups: [*gx, *gy, *gz],
                            wgid_const: Some(regid(GPR_WGID, 0)),
                            wgsize_const: None,
                            local_id_reg: Some(regid(GPR_LOCAL_ID, 0)),
                            linear_local_id_reg: Some(regid(GPR_LOCAL_ID, 3)),
                        };
                        cs.emit_compute_dispatch(&dispatch, Some(&const_ram));
                        diag_disp += 1;
                        diag_last_disp = (*gx, *gy, *gz, compiled.code.len() as u32, compiled.full_regs);
                    }
                    RecordedCmd::BeginRenderPass {
                        render_pass,
                        framebuffer,
                        clear_colors,
                        clear_depth,
                    } => {
                        if *framebuffer == 0 {
                            continue;
                        }
                        let fb = &*(*framebuffer as *const FramebufferObj);
                        let mut rts: Vec<GfxRenderTarget> = Vec::new();
                        let mut rt_imgs: Vec<*const ImageObj> = Vec::new();
                        let mut depth_img: *const ImageObj = ptr::null();
                        let mut depth_load_clear: Option<f32> = None;

                        if *render_pass != 0 {
                            let rp = &*(*render_pass as *const RenderPassObj);
                            for (mrt_i, &(att_idx, load_op, _fmt)) in rp.color_atts.iter().enumerate() {
                                if let Some(&img_ptr) = fb.attachments.get(att_idx) {
                                    if !img_ptr.is_null() {
                                        let img = &*img_ptr;
                                        let cf = vk_format_to_a8x(img._format);
                                        let load_clear = if load_op == VK_ATTACHMENT_LOAD_OP_CLEAR {
                                            clear_colors.get(mrt_i).copied().flatten()
                                        } else {
                                            None
                                        };
                                        rts.push(GfxRenderTarget {
                                            width: fb.width.min(img.width),
                                            height: fb.height.min(img.height),
                                            pitch_bytes: img.pitch_bytes,
                                            gpuaddr: img.gpuaddr,
                                            clear_color_rgba8: load_clear,
                                            ubwc: img.ubwc,
                                            hw_fmt: cf.map(|f| f.hw_fmt).unwrap_or(fmt::FMT6_8_8_8_8_UNORM),
                                            swap: cf.map(|f| f.swap).unwrap_or(fmt::SWAP_WZYX),
                                            srgb: cf.map(|f| f.srgb).unwrap_or(false),
                                        });
                                        rt_imgs.push(img_ptr);
                                    }
                                }
                            }
                            if let Some(di) = rp.depth_att_idx {
                                if let Some(&d_ptr) = fb.attachments.get(di) {
                                    depth_img = d_ptr;
                                }
                                if rp.depth_load_op == VK_ATTACHMENT_LOAD_OP_CLEAR {
                                    depth_load_clear = *clear_depth;
                                }
                            }
                        } else {
                            for (idx, &img_ptr) in fb.attachments.iter().enumerate() {
                                if img_ptr.is_null() {
                                    continue;
                                }
                                let img = &*img_ptr;
                                let is_depth = matches!(img._format, 124 | 125 | 126 | 128 | 129 | 130);
                                if is_depth {
                                    if depth_img.is_null() {
                                        depth_img = img_ptr;
                                        depth_load_clear = *clear_depth;
                                    }
                                } else if rts.len() < 8 {
                                    let cf = vk_format_to_a8x(img._format);
                                    rts.push(GfxRenderTarget {
                                        width: fb.width.min(img.width),
                                        height: fb.height.min(img.height),
                                        pitch_bytes: img.pitch_bytes,
                                        gpuaddr: img.gpuaddr,
                                        clear_color_rgba8: clear_colors.get(idx).copied().flatten(),
                                        ubwc: img.ubwc,
                                        hw_fmt: cf.map(|f| f.hw_fmt).unwrap_or(fmt::FMT6_8_8_8_8_UNORM),
                                        swap: cf.map(|f| f.swap).unwrap_or(fmt::SWAP_WZYX),
                                        srgb: cf.map(|f| f.srgb).unwrap_or(false),
                                    });
                                    rt_imgs.push(img_ptr);
                                }
                            }
                        }

                        let fb_w = rts.first().map(|r| r.width).unwrap_or(fb.width);
                        let fb_h = rts.first().map(|r| r.height).unwrap_or(fb.height);
                        let depth_target = if !depth_img.is_null() {
                            let dimg = &*depth_img;
                            if let Some(cd) = depth_load_clear {
                                if !dimg.cpu_ptr.is_null() {
                                    let bpp = vk_format_to_a8x(dimg._format).map(|f| f.cpp).unwrap_or(4);
                                    if bpp == 2 {
                                        let v = (cd.clamp(0.0, 1.0) * 65535.0).round() as u16;
                                        let cnt = ((dimg.pitch_bytes as usize) * (dimg.height as usize)) / 2;
                                        slice::from_raw_parts_mut(dimg.cpu_ptr.cast::<u16>(), cnt).fill(v);
                                    } else if dimg._format == 129 || dimg._format == 125 {
                                        let v = ((cd.clamp(0.0, 1.0) * 16777215.0).round() as u32) & 0x00ff_ffff;
                                        let cnt = ((dimg.pitch_bytes as usize) * (dimg.height as usize)) / 4;
                                        slice::from_raw_parts_mut(dimg.cpu_ptr.cast::<u32>(), cnt).fill(v);
                                    } else {
                                        let v = cd.to_bits();
                                        let cnt = ((dimg.pitch_bytes as usize) * (dimg.height as usize)) / 4;
                                        slice::from_raw_parts_mut(dimg.cpu_ptr.cast::<u32>(), cnt).fill(v);
                                    }
                                }
                            }
                            let hw_fmt = vk_format_to_a8x(dimg._format)
                                .map(|f| f.hw_fmt)
                                .unwrap_or(fmt::FMT6_32_FLOAT);
                            let dw = fb_w.min(dimg.width);
                            let dh = fb_h.min(dimg.height);
                            if dimg.gpuaddr != 0
                                && dimg.pitch_bytes >= 64
                                && dw > 0
                                && dh > 0
                            {
                                Some(GfxDepthTarget {
                                    gpuaddr: dimg.gpuaddr,
                                    pitch_bytes: dimg.pitch_bytes,
                                    array_pitch_bytes: 0,
                                    hw_fmt,
                                    tile_mode: fmt::TILE6_3,
                                    ubwc: false,
                                    clear_depth: depth_load_clear,
                                    clear_stencil: None,
                                })
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if rts.is_empty() && depth_target.is_none() {
                            continue;
                        }
                        active_rp = Some((rts, rt_imgs, fb_w, fb_h, depth_target, Vec::new()));
                    }
                    RecordedCmd::BeginRendering {
                        color_image_view,
                        depth_image_view,
                        clear_rgba8,
                        clear_depth,
                    } => {
                        if *color_image_view == 0 {
                            continue;
                        }
                        let iv = &*(*color_image_view as *const ImageViewObj);
                        if iv.image.is_null() {
                            continue;
                        }
                        let img = &*iv.image;
                        let cf = vk_format_to_a8x(img._format);
                        let rt = GfxRenderTarget {
                            width: img.width,
                            height: img.height,
                            pitch_bytes: img.pitch_bytes,
                            gpuaddr: img.gpuaddr,
                            clear_color_rgba8: *clear_rgba8,
                            ubwc: img.ubwc,
                            hw_fmt: cf.map(|f| f.hw_fmt).unwrap_or(fmt::FMT6_8_8_8_8_UNORM),
                            swap: cf.map(|f| f.swap).unwrap_or(fmt::SWAP_WZYX),
                            srgb: cf.map(|f| f.srgb).unwrap_or(false),
                        };
                        let depth_target = if *depth_image_view != 0 {
                            let div = &*(*depth_image_view as *const ImageViewObj);
                            if !div.image.is_null() {
                                let dimg = &*div.image;
                                if let Some(cd) = *clear_depth {
                                    if !dimg.cpu_ptr.is_null() {
                                        let cnt = ((dimg.pitch_bytes as usize) * (dimg.height as usize)) / 4;
                                        slice::from_raw_parts_mut(dimg.cpu_ptr.cast::<u32>(), cnt)
                                            .fill(cd.to_bits());
                                    }
                                }
                                let hw_fmt = vk_format_to_a8x(dimg._format)
                                    .map(|f| f.hw_fmt)
                                    .unwrap_or(fmt::FMT6_32_FLOAT);
                                if dimg.gpuaddr != 0
                                    && dimg.pitch_bytes >= 64
                                    && dimg.width >= rt.width
                                    && dimg.height >= rt.height
                                {
                                    Some(GfxDepthTarget {
                                        gpuaddr: dimg.gpuaddr,
                                        pitch_bytes: dimg.pitch_bytes,
                                        array_pitch_bytes: 0,
                                        hw_fmt,
                                        tile_mode: fmt::TILE6_3,
                                        ubwc: false,
                                        clear_depth: *clear_depth,
                                        clear_stencil: None,
                                    })
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let fb_w = rt.width;
                        let fb_h = rt.height;
                        active_rp = Some((vec![rt], vec![iv.image], fb_w, fb_h, depth_target, Vec::new()));
                    }
                    RecordedCmd::Draw {
                        vertex_count,
                        instance_count,
                        first_vertex,
                        first_instance,
                    } => {
                        if *vertex_count > 0 && *instance_count > 0 {
                            if let Some((_, _, _, _, _, ref mut items)) = active_rp {
                                let dev = &*q.device;
                                if let Some(item) = snapshot_gfx_draw_item(
                                    dev,
                                    bound_graphics,
                                    &bound_vertex_bufs,
                                    &bound_ds,
                                    &bound_ds_dyn,
                                    &vs_push_consts,
                                    vs_push_dirty,
                                    &fs_push_consts,
                                    fs_push_dirty,
                                    active_viewport,
                                    active_scissor,
                                    dyn_depth,
                                    dyn_blend,
                                    dyn_raster,
                                    GfxDrawKind::NonIndexed(GfxDrawCall {
                                        vertex_count: *vertex_count,
                                        instance_count: *instance_count,
                                        first_vertex: *first_vertex,
                                        first_instance: *first_instance,
                                    }),
                                ) {
                                    items.push(item);
                                }
                            }
                        }
                    }
                    RecordedCmd::DrawIndexed {
                        index_count,
                        instance_count,
                        first_index,
                        vertex_offset,
                        first_instance,
                    } => {
                        if let (Some((_, _, _, _, _, ref mut items)), Some((ib_va, ib_sz, is_32))) =
                            (&mut active_rp, bound_index_buf)
                        {
                            if ib_va == 0 || *index_count == 0 || *instance_count == 0 {
                                continue;
                            }
                            let stride = if is_32 { 4 } else { 2 };
                            let dev = &*q.device;
                            if let Some(item) = snapshot_gfx_draw_item(
                                dev,
                                bound_graphics,
                                &bound_vertex_bufs,
                                &bound_ds,
                                &bound_ds_dyn,
                                &vs_push_consts,
                                vs_push_dirty,
                                &fs_push_consts,
                                fs_push_dirty,
                                active_viewport,
                                active_scissor,
                                dyn_depth,
                                dyn_blend,
                                dyn_raster,
                                GfxDrawKind::Indexed(GfxIndexedDrawCall {
                                    index_buffer_iova: ib_va,
                                    index_size_32bit: is_32,
                                    index_count: *index_count,
                                    instance_count: *instance_count,
                                    first_index: *first_index,
                                    vertex_offset: *vertex_offset,
                                    first_instance: *first_instance,
                                    max_indices: (ib_sz / stride) as u32,
                                    prim_type: fmt::DI_PT_TRILIST,
                                }),
                            ) {
                                items.push(item);
                            }
                        }
                    }
                    RecordedCmd::EndRenderPass => {
                        if let Some((rts, rt_imgs, fb_w, fb_h, depth_target, items)) = active_rp.take() {
                            if (rts.is_empty() && depth_target.is_none()) || fb_w == 0 || fb_h == 0 {
                                continue;
                            }
                            let first_rt = rts.first().copied();
                            let n_draws = items
                                .iter()
                                .filter(|i| matches!(i.draw, GfxDrawKind::NonIndexed(_)))
                                .count();
                            let n_idraws = items.len() - n_draws;
                            if !items.is_empty() {
                                static DRAW_RP_LOG: AtomicU64 = AtomicU64::new(0);
                                let dn = DRAW_RP_LOG.fetch_add(1, Ordering::Relaxed);
                                if dn < 12 || dn % 120 == 0 {
                                    let first = &items[0];
                                    vk_log(4, &format!(
                                        "DRAW_RP #{dn}: {}x{} mrts={} ubwc={} depth={} items={} draws={} idraws={} var={} fc={} vfd={}",
                                        fb_w, fb_h, rts.len(),
                                        first_rt.map(|r| r.ubwc.is_some()).unwrap_or(false),
                                        depth_target.is_some(),
                                        items.len(), n_draws, n_idraws,
                                        first.pipeline.num_varyings_scalar,
                                        first.pipeline.fs_frag_coord_regid != REGID_UNUSED,
                                        first.vfd_attrs.len()
                                    ));
                                }
                            }
                            let rp_idx = diag_rp;
                            diag_rp += 1;
                            diag_draws += n_draws as u32;
                            diag_idraws += n_idraws as u32;
                            let last_item = items.last();
                            diag_last_rp = (
                                fb_w,
                                fb_h,
                                first_rt.map(|r| r.ubwc.is_some()).unwrap_or(false),
                                depth_target.is_some(),
                                last_item.map(|g| g.pipeline.num_varyings_scalar).unwrap_or(0),
                                last_item.map(|g| g.vfd_attrs.len() as u32).unwrap_or(0),
                                last_item.map(|g| g.pipeline.vs_instr_blocks_128b).unwrap_or(0),
                                last_item.map(|g| g.pipeline.fs_instr_blocks_128b).unwrap_or(0),
                            );
                            let dw_start = cs.as_dwords().len();
                            cs.emit_reg64(
                                a825_hw::gfx_reg::TPL1_GFX_BORDER_COLOR_BASE_LO,
                                (*q.device).dummy_zero_bo.gpuaddr(),
                            );
                            if rts.len() == 1 && depth_target.is_none() && (force_gmem || rts[0].ubwc.is_some()) {
                                cs.emit_gmem_render_pass_multi(&rts[0], None, &items);
                            } else {
                                cs.emit_sysmem_render_pass_mrt(&rts, fb_w, fb_h, depth_target, &items);
                            }
                            for (mi, &img_ptr) in rt_imgs.iter().enumerate() {
                                if diag_rp_imgs.len() < 48 {
                                    diag_rp_imgs.push((rp_idx, mi as u32, img_ptr));
                                }
                            }
                            let dw_end = cs.as_dwords().len();
                            if diag_rp_trace.len() < 32 {
                                let it0 = items.first().map(|g| format!(
                                    "v{}/a{}/vs{}(r{})/fs{}(r{})/bb={:x?}/vfd={:?}/draw={:?}",
                                    g.pipeline.num_varyings_scalar,
                                    g.vfd_attrs.len(),
                                    g.pipeline.vs_instr_blocks_128b,
                                    g.pipeline.vs_full_regs,
                                    g.pipeline.fs_instr_blocks_128b,
                                    g.pipeline.fs_full_regs,
                                    g.bindless_bases,
                                    g.vfd_attrs.iter().map(|a| (a.binding, a.offset, a.hw_fmt, a.dst_regid, a.writemask)).collect::<Vec<_>>(),
                                    g.draw,
                                )).unwrap_or_else(|| "none".to_string());
                                let r0_va = first_rt.map(|r| r.gpuaddr).unwrap_or(0);
                                let r0_p = first_rt.map(|r| r.pitch_bytes).unwrap_or(0);
                                let r0_fmt = first_rt.map(|r| r.hw_fmt).unwrap_or(0);
                                let r0_sw = first_rt.map(|r| r.swap).unwrap_or(0);
                                let r0_sr = first_rt.map(|r| r.srgb as u8).unwrap_or(0);
                                let r0_u = first_rt.map(|r| r.ubwc.is_some() as u8).unwrap_or(0);
                                let r0_clr = first_rt.map(|r| r.clear_color_rgba8.is_some() as u8).unwrap_or(0);
                                diag_rp_trace.push(format!(
                                    "rp#{rp_idx}: mrts={} dw={}..{} {}x{} rt0=0x{:x}(p={}) z=0x{:x} fmt=0x{:x} sw={} sr={} u={} clr={} zf={:?} n={} [{}]",
                                    rts.len(), dw_start, dw_end, fb_w, fb_h, r0_va, r0_p,
                                    depth_target.map(|d| d.gpuaddr).unwrap_or(0),
                                    r0_fmt, r0_sw, r0_sr, r0_u, r0_clr,
                                    depth_target.map(|d| d.hw_fmt), items.len(), it0
                                ));
                            }
                        }
                    }
                    RecordedCmd::ClearColorImage { image, rgba8 } => {
                        if *image == 0 {
                            continue;
                        }
                        let img = &*(*image as *const ImageObj);
                        if img.gpuaddr == 0 || img.width == 0 || img.height == 0 || img.pitch_bytes < 64 {
                            continue;
                        }
                        let cf = vk_format_to_a8x(img._format);
                        let rt = GfxRenderTarget {
                            width: img.width,
                            height: img.height,
                            pitch_bytes: img.pitch_bytes,
                            gpuaddr: img.gpuaddr,
                            clear_color_rgba8: Some(*rgba8),
                            ubwc: img.ubwc,
                            hw_fmt: cf.map(|f| f.hw_fmt).unwrap_or(fmt::FMT6_8_8_8_8_UNORM),
                            swap: cf.map(|f| f.swap).unwrap_or(fmt::SWAP_WZYX),
                            srgb: cf.map(|f| f.srgb).unwrap_or(false),
                        };
                        if force_gmem || rt.ubwc.is_some() {
                            cs.emit_gmem_render_pass(&rt, None, &[]);
                        } else {
                            cs.emit_sysmem_render_pass(&rt, None, &[]);
                        }
                        diag_clear += 1;
                    }
                    RecordedCmd::CopyBuffer {
                        src_buffer,
                        dst_buffer,
                        src_offset,
                        dst_offset,
                        size,
                    } => {
                        if cs.as_dwords().is_empty() {
                            pre_buf_copies.push((*src_buffer, *dst_buffer, *src_offset, *dst_offset, *size));
                        } else {
                            post_buf_copies.push((*src_buffer, *dst_buffer, *src_offset, *dst_offset, *size));
                        }
                    }
                    RecordedCmd::CopyBufferToImage {
                        src_buffer,
                        dst_image,
                        buffer_offset,
                        buffer_row_length,
                        dst_x,
                        dst_y,
                        width,
                        height,
                    } => {
                        pre_buf_to_img.push((
                            *src_buffer,
                            *dst_image,
                            *buffer_offset,
                            *buffer_row_length,
                            *dst_x,
                            *dst_y,
                            *width,
                            *height,
                        ));
                    }
                    RecordedCmd::CopyImage {
                        src_image,
                        dst_image,
                        width,
                        height,
                    } => {
                        if *src_image != 0 && *dst_image != 0 && *width > 0 && *height > 0 {
                            let si = &*(*src_image as *const ImageObj);
                            let di = &*(*dst_image as *const ImageObj);
                            let dev = &*q.device;
                            if si.gpuaddr != 0
                                && di.gpuaddr != 0
                                && si.width > 0
                                && si.height > 0
                                && di.width > 0
                                && di.height > 0
                                && si.pitch_bytes >= 64
                                && di.pitch_bytes >= 64
                                && si.ubwc.is_none()
                                && !dev.blit_desc_bo.cpu_ptr().is_null()
                            {
                                static COPY_IMG_LOG: AtomicU32 = AtomicU32::new(0);
                                let cln = COPY_IMG_LOG.fetch_add(1, Ordering::Relaxed);
                                if cln < 8 {
                                    vk_log(4, &format!(
                                        "COPY_IMG #{cln}: {}x{} src_fmt={} va=0x{:x} -> dst_fmt={} va=0x{:x}",
                                        *width, *height, si._format, si.gpuaddr, di._format, di.gpuaddr
                                    ));
                                }
                                let sf = vk_format_to_a8x(si._format);
                                let df = vk_format_to_a8x(di._format);
                                let is_cmp = sf.map(|f| f.is_compressed).unwrap_or(false)
                                    || df.map(|f| f.is_compressed).unwrap_or(false);
                                if is_cmp {
                                    if !si.cpu_ptr.is_null() && !di.cpu_ptr.is_null() {
                                        let rows = (*height).min(si.height).min(di.height) as usize;
                                        let row_bytes = (si.pitch_bytes as usize).min(di.pitch_bytes as usize);
                                        let total_src = si.size_bytes as usize;
                                        let total_dst = di.size_bytes as usize;
                                        for r in 0..rows {
                                            let so = r.saturating_mul(si.pitch_bytes as usize);
                                            let do_ = r.saturating_mul(di.pitch_bytes as usize);
                                            if so >= total_src || do_ >= total_dst { break; }
                                            let n = row_bytes.min(total_src - so).min(total_dst - do_);
                                            if n > 0 {
                                                ptr::copy_nonoverlapping(si.cpu_ptr.add(so), di.cpu_ptr.add(do_), n);
                                            }
                                        }
                                    }
                                    diag_copy += 1;
                                    continue;
                                }
                                let is_ds = matches!(si._format, 124 | 125 | 126 | 127 | 128 | 129 | 130)
                                    || matches!(di._format, 124 | 125 | 126 | 127 | 128 | 129 | 130);
                                let (src_hw_fmt, src_swap, src_srgb) = if is_ds {
                                    let bpp = sf.map(|f| f.cpp).unwrap_or(4);
                                    let f = match bpp {
                                        1 => fmt::FMT6_8_UNORM,
                                        2 => fmt::FMT6_8_8_UNORM,
                                        _ => fmt::FMT6_8_8_8_8_UNORM,
                                    };
                                    (f, fmt::SWAP_WZYX, false)
                                } else {
                                    (
                                        sf.map(|f| f.hw_fmt).unwrap_or(fmt::FMT6_8_8_8_8_UNORM),
                                        sf.map(|f| f.swap).unwrap_or(fmt::SWAP_WZYX),
                                        sf.map(|f| f.srgb).unwrap_or(false),
                                    )
                                };
                                let tex_desc = A8xxTexMemobj::build_2d(
                                    src_hw_fmt,
                                    fmt::TILE6_LINEAR,
                                    src_swap,
                                    src_srgb,
                                    si.width,
                                    si.height,
                                    si.pitch_bytes,
                                    si.gpuaddr,
                                    1,
                                );
                                let samp_desc = A8xxTexSamp::build(false, false, false, true, 1, 1, 1, 0);
                                let blit_slot = (dev.blit_ring_idx.fetch_add(1, Ordering::Relaxed) & 511) as usize;
                                let bptr = dev.blit_desc_bo.cpu_ptr().add(blit_slot * 1024);
                                ptr::copy_nonoverlapping(tex_desc.dw.as_ptr(), bptr.cast::<u32>(), 16);
                                ptr::copy_nonoverlapping(samp_desc.dw.as_ptr(), bptr.add(8 * 64).cast::<u32>(), 4);
                                let cw = (*width).min(si.width).min(di.width).max(1);
                                let ch = (*height).min(si.height).min(di.height).max(1);
                                let uv_consts = [
                                    0.0f32.to_bits(),
                                    0.0f32.to_bits(),
                                    (cw as f32 / si.width as f32).to_bits(),
                                    (ch as f32 / si.height as f32).to_bits(),
                                ];
                                let blit_pipe = GfxPipelineState {
                                    vs_iova: dev.blit_vs_bo.gpuaddr(),
                                    vs_instr_blocks_128b: dev.blit_vs_blocks,
                                    vs_full_regs: 8,
                                    vs_half_regs: 0,
                                    vs_constlen_vec4: 4,
                                    vs_vertex_id_regid: regid(0, 0),
                                    vs_pos_regid: regid(1, 0),
                                    vs_out_color_regid: regid(2, 0),
                                    fs_iova: dev.blit_fs_bo.gpuaddr(),
                                    fs_instr_blocks_128b: dev.blit_fs_blocks,
                                    fs_full_regs: 4,
                                    fs_half_regs: 0,
                                    fs_constlen_vec4: 4,
                                    fs_ij_persp_regid: regid(0, 0),
                                    fs_frag_coord_regid: REGID_UNUSED,
                                    fs_face_regid: REGID_UNUSED,
                                    fs_out_color_regid: regid(2, 0),
                                    num_varyings_scalar: 4,
                                    fs_flat_mask: 0,
                                    fs_has_color_out: true,
                                    fs_frag_depth_regid: 0xfc,
                                };
                                let (dst_hw_fmt, dst_swap, dst_srgb) = if is_ds {
                                    (src_hw_fmt, fmt::SWAP_WZYX, false)
                                } else {
                                    (
                                        df.map(|f| f.hw_fmt).unwrap_or(fmt::FMT6_8_8_8_8_UNORM),
                                        df.map(|f| f.swap).unwrap_or(fmt::SWAP_WZYX),
                                        df.map(|f| f.srgb).unwrap_or(false),
                                    )
                                };
                                let rt = GfxRenderTarget {
                                    width: di.width,
                                    height: di.height,
                                    pitch_bytes: di.pitch_bytes,
                                    gpuaddr: di.gpuaddr,
                                    clear_color_rgba8: None,
                                    ubwc: di.ubwc,
                                    hw_fmt: dst_hw_fmt,
                                    swap: dst_swap,
                                    srgb: dst_srgb,
                                };
                                let vp = GfxViewport { x: 0.0, y: 0.0, width: cw as f32, height: ch as f32, min_depth: 0.0, max_depth: 1.0 };
                                let sc = GfxScissor { x: 0, y: 0, width: cw, height: ch };
                                let draw = [GfxDrawCall { vertex_count: 3, instance_count: 1, first_vertex: 0, first_instance: 0 }];
                                let bbase = [(0u32, dev.blit_desc_bo.gpuaddr() + (blit_slot as u64) * 1024)];
                                let extras = GfxRenderPassExtras {
                                    depth_target: None,
                                    depth_stencil: Some(GfxDepthStencilState::default()),
                                    blend: Some(GfxBlendState::default()),
                                    raster: Some(GfxRasterState::default()),
                                    fs_consts: None,
                                    bindless_bases: &bbase,
                                };
                                if force_gmem || rt.ubwc.is_some() {
                                    cs.emit_gmem_render_pass_ext(&rt, Some(&blit_pipe), &draw, &[], Some(vp), Some(sc), Some(&uv_consts), None, Some(&extras));
                                } else {
                                    cs.emit_sysmem_render_pass_ext(&rt, Some(&blit_pipe), &draw, &[], Some(vp), Some(sc), Some(&uv_consts), None, Some(&extras));
                                }
                                diag_copy += 1;
                            }
                        }
                    }
                    RecordedCmd::BlitImage {
                        src_image,
                        dst_image,
                        src_rect,
                        dst_rect,
                        linear,
                    } => {
                        if *src_image != 0 && *dst_image != 0 {
                            let si = &*(*src_image as *const ImageObj);
                            let di = &*(*dst_image as *const ImageObj);
                            let dev = &*q.device;
                            if si.gpuaddr != 0
                                && di.gpuaddr != 0
                                && si.width > 0
                                && si.height > 0
                                && di.width > 0
                                && di.height > 0
                                && si.pitch_bytes >= 64
                                && di.pitch_bytes >= 64
                                && si.ubwc.is_none()
                                && !dev.blit_desc_bo.cpu_ptr().is_null()
                            {
                                let sf = vk_format_to_a8x(si._format);
                                let tex_desc = A8xxTexMemobj::build_2d(
                                    sf.map(|f| f.hw_fmt).unwrap_or(fmt::FMT6_8_8_8_8_UNORM),
                                    fmt::TILE6_LINEAR,
                                    sf.map(|f| f.swap).unwrap_or(fmt::SWAP_WZYX),
                                    sf.map(|f| f.srgb).unwrap_or(false),
                                    si.width,
                                    si.height,
                                    si.pitch_bytes,
                                    si.gpuaddr,
                                    1,
                                );
                                let samp_desc = A8xxTexSamp::build(*linear, *linear, false, true, 1, 1, 1, 0);
                                let slot = (dev.blit_ring_idx.fetch_add(1, Ordering::Relaxed) & 511) as usize;
                                let slot_off = slot * 1024;
                                let bptr = dev.blit_desc_bo.cpu_ptr().add(slot_off);
                                ptr::copy_nonoverlapping(tex_desc.dw.as_ptr(), bptr.cast::<u32>(), 16);
                                ptr::copy_nonoverlapping(samp_desc.dw.as_ptr(), bptr.add(8 * 64).cast::<u32>(), 4);
                                let sx0 = src_rect[0].min(si.width - 1);
                                let sy0 = src_rect[1].min(si.height - 1);
                                let sx1 = src_rect[2].min(si.width - 1).max(sx0);
                                let sy1 = src_rect[3].min(si.height - 1).max(sy0);
                                let dx0 = dst_rect[0].min(di.width - 1);
                                let dy0 = dst_rect[1].min(di.height - 1);
                                let dx1 = dst_rect[2].min(di.width - 1).max(dx0);
                                let dy1 = dst_rect[3].min(di.height - 1).max(dy0);
                                let dw = (dx1 + 1 - dx0).max(1);
                                let dh = (dy1 + 1 - dy0).max(1);
                                let uv_consts = [
                                    (sx0 as f32 / si.width as f32).to_bits(),
                                    (sy0 as f32 / si.height as f32).to_bits(),
                                    ((sx1 + 1 - sx0) as f32 / si.width as f32).to_bits(),
                                    ((sy1 + 1 - sy0) as f32 / si.height as f32).to_bits(),
                                ];
                                let blit_pipe = GfxPipelineState {
                                    vs_iova: dev.blit_vs_bo.gpuaddr(),
                                    vs_instr_blocks_128b: dev.blit_vs_blocks,
                                    vs_full_regs: 8,
                                    vs_half_regs: 0,
                                    vs_constlen_vec4: 4,
                                    vs_vertex_id_regid: regid(0, 0),
                                    vs_pos_regid: regid(1, 0),
                                    vs_out_color_regid: regid(2, 0),
                                    fs_iova: dev.blit_fs_bo.gpuaddr(),
                                    fs_instr_blocks_128b: dev.blit_fs_blocks,
                                    fs_full_regs: 4,
                                    fs_half_regs: 0,
                                    fs_constlen_vec4: 4,
                                    fs_ij_persp_regid: regid(0, 0),
                                    fs_frag_coord_regid: REGID_UNUSED,
                                    fs_face_regid: REGID_UNUSED,
                                    fs_out_color_regid: regid(2, 0),
                                    num_varyings_scalar: 4,
                                    fs_flat_mask: 0,
                                    fs_has_color_out: true,
                                    fs_frag_depth_regid: 0xfc,
                                };
                                let df = vk_format_to_a8x(di._format);
                                let rt = GfxRenderTarget {
                                    width: di.width,
                                    height: di.height,
                                    pitch_bytes: di.pitch_bytes,
                                    gpuaddr: di.gpuaddr,
                                    clear_color_rgba8: None,
                                    ubwc: di.ubwc,
                                    hw_fmt: df.map(|f| f.hw_fmt).unwrap_or(fmt::FMT6_8_8_8_8_UNORM),
                                    swap: df.map(|f| f.swap).unwrap_or(fmt::SWAP_WZYX),
                                    srgb: df.map(|f| f.srgb).unwrap_or(false),
                                };
                                let vp = GfxViewport { x: dx0 as f32, y: dy0 as f32, width: dw as f32, height: dh as f32, min_depth: 0.0, max_depth: 1.0 };
                                let sc = GfxScissor { x: dx0, y: dy0, width: dw, height: dh };
                                let draw = [GfxDrawCall { vertex_count: 3, instance_count: 1, first_vertex: 0, first_instance: 0 }];
                                let bbase = [(0u32, dev.blit_desc_bo.gpuaddr() + slot_off as u64)];
                                let extras = GfxRenderPassExtras {
                                    depth_target: None,
                                    depth_stencil: Some(GfxDepthStencilState::default()),
                                    blend: Some(GfxBlendState::default()),
                                    raster: Some(GfxRasterState::default()),
                                    fs_consts: None,
                                    bindless_bases: &bbase,
                                };
                                if force_gmem || rt.ubwc.is_some() {
                                    cs.emit_gmem_render_pass_ext(&rt, Some(&blit_pipe), &draw, &[], Some(vp), Some(sc), Some(&uv_consts), None, Some(&extras));
                                } else {
                                    cs.emit_sysmem_render_pass_ext(&rt, Some(&blit_pipe), &draw, &[], Some(vp), Some(sc), Some(&uv_consts), None, Some(&extras));
                                }
                                static BLIT_LOG: AtomicU64 = AtomicU64::new(0);
                                let bn = BLIT_LOG.fetch_add(1, Ordering::Relaxed);
                                if bn < 16 || bn == 60 {
                                    vk_log(4, &format!(
                                        "BLIT_INFO #{bn}: src={}x{} fmt={} pitch={} va=0x{:x} ubwc={} rect={:?} -> dst={}x{} fmt={} pitch={} va=0x{:x} ubwc={} rect={:?} lin={}",
                                        si.width, si.height, si._format, si.pitch_bytes, si.gpuaddr, si.ubwc.is_some(), src_rect,
                                        di.width, di.height, di._format, di.pitch_bytes, di.gpuaddr, di.ubwc.is_some(), dst_rect, linear
                                    ));
                                }
                                if bn == 5 || bn == 60 || bn == 250 {
                                    diag_blit_src_img = *src_image;
                                }
                                diag_blit += 1;
                            }
                        }
                    }
                    RecordedCmd::CopyImageToBuffer {
                        src_image,
                        dst_buffer,
                        buffer_offset,
                        width,
                        height,
                    } => {
                        post_copies.push((*src_image, *dst_buffer, *buffer_offset, *width, *height));
                    }
                }
            }
        }
    }

    // Execute host-visible staging -> VBO/IBO/UBO buffer copies BEFORE GPU IB submission!
    for (src_h, dst_h, src_off, dst_off, size) in pre_buf_copies {
        if src_h == 0 || dst_h == 0 || size == 0 {
            continue;
        }
        let sb = &*(src_h as *const BufferObj);
        let db = &*(dst_h as *const BufferObj);
        if sb.cpu_ptr.is_null() || db.cpu_ptr.is_null() {
            continue;
        }
        let n = (size as usize)
            .min((sb.size.saturating_sub(src_off)) as usize)
            .min((db.size.saturating_sub(dst_off)) as usize);
        ptr::copy_nonoverlapping(sb.cpu_ptr.add(src_off as usize), db.cpu_ptr.add(dst_off as usize), n);
    }

    // Execute host-visible staging -> texture uploads BEFORE GPU IB submission so shaders
    // sampling those textures in the same submit see freshly uploaded texels.
    for (src_buf_h, dst_img_h, buf_off, buf_row_len, dst_x, dst_y, copy_w, copy_h) in pre_buf_to_img
    {
        if src_buf_h == 0 || dst_img_h == 0 {
            continue;
        }
        let buf = &*(src_buf_h as *const BufferObj);
        let img = &*(dst_img_h as *const ImageObj);
        static B2I_LOG: AtomicU32 = AtomicU32::new(0);
        let b2i_n = B2I_LOG.fetch_add(1, Ordering::Relaxed);
        if b2i_n < 12 {
            vk_log(4, &format!(
                "DIAG_B2I #{b2i_n}: fmt={} {}x{} pitch={} row_len={} buf_null={} img_null={}",
                img._format, copy_w, copy_h, img.pitch_bytes, buf_row_len,
                buf.cpu_ptr.is_null(), img.cpu_ptr.is_null()
            ));
        }
        if buf.cpu_ptr.is_null() || img.cpu_ptr.is_null() {
            continue;
        }
        let (bw, bh, bpb) = vk_format_to_a8x(img._format)
            .map(|f| (f.block_w.max(1) as usize, f.block_h.max(1) as usize, f.cpp as usize))
            .unwrap_or((1, 1, 4));
        let src_row_texels = if buf_row_len > 0 { buf_row_len as usize } else { copy_w as usize };
        let src_blocks_x = (src_row_texels + bw - 1) / bw;
        let copy_blocks_x = (copy_w as usize + bw - 1) / bw;
        let copy_blocks_y = (copy_h as usize + bh - 1) / bh;
        let dst_bx = (dst_x as usize) / bw;
        let dst_by = (dst_y as usize) / bh;
        let img_blocks_y = (img.height as usize + bh - 1) / bh;
        let src_stride = src_blocks_x.saturating_mul(bpb);
        let copy_row_bytes = copy_blocks_x.saturating_mul(bpb);
        let buf_total = buf.size as usize;
        let img_total = (img.pitch_bytes as usize).saturating_mul(img_blocks_y);
        for by in 0..copy_blocks_y {
            let src_off = (buf_off as usize).saturating_add(by.saturating_mul(src_stride));
            let dst_off = (dst_by.saturating_add(by))
                .saturating_mul(img.pitch_bytes as usize)
                .saturating_add(dst_bx.saturating_mul(bpb));
            if src_off >= buf_total || dst_off >= img_total {
                break;
            }
            let n = copy_row_bytes
                .min(buf_total - src_off)
                .min(img_total - dst_off);
            if n > 0 {
                ptr::copy_nonoverlapping(buf.cpu_ptr.add(src_off), img.cpu_ptr.add(dst_off), n);
            }
        }
    }

    let has_cpu_copies = !post_copies.is_empty() || !post_buf_copies.is_empty();
    if !cs.as_dwords().is_empty() {
        let mut st = match q.state.lock() {
            Ok(s) => s,
            Err(_) => {
                for fd in in_sync_fds {
                    let _ = close(fd);
                }
                return VK_ERROR_DEVICE_LOST;
            }
        };
        let ctx_id = st.ctx.id();
        // Zero-alloc persistent Pm4Ring submission with safe wrap-around timestamp guard!
        let (ib_gpuaddr, ib_size) = match st.ring.write_ib_safe(ctx_id, cs.as_dwords()) {
            Ok(ib) => ib,
            Err(_) => {
                for fd in in_sync_fds {
                    let _ = close(fd);
                }
                return VK_ERROR_OUT_OF_DEVICE_MEMORY;
            }
        };
        let ts = match st
            .ctx
            .submit_ibs_with_syncs(&[(ib_gpuaddr, ib_size)], &in_sync_fds)
        {
            Ok(t) => t,
            Err(_) => {
                for fd in in_sync_fds {
                    let _ = close(fd);
                }
                return VK_ERROR_DEVICE_LOST;
            }
        };
        for fd in in_sync_fds {
            let _ = close(fd);
        }
        st.last_ts = ts;
        st.ring.note_submitted(ts);
        let dw_len = cs.as_dwords().len();
        if (ts >= 645 && ts <= 685)
            || (diag_disp > 0 && ts < 420)
            || (ts >= 360 && ts <= 520 && (diag_clear > 0 || diag_copy > 0 || diag_blit > 0 || (diag_rp > 0 && diag_last_rp.0 != 2772)))
        {
            vk_log(4, &format!(
                "TS_DIAG ts={ts} ib=0x{ib_gpuaddr:x} dw={dw_len} rp={diag_rp} clr={diag_clear} cp={diag_copy} blt={diag_blit} disp={diag_disp} d={diag_draws} id={diag_idraws} lrp={}x{}/u={}/z={}/v={}/vfd={}/vb={}/fb={} ldisp={}x{}x{}/len={}/r={}",
                diag_last_rp.0, diag_last_rp.1, diag_last_rp.2, diag_last_rp.3,
                diag_last_rp.4, diag_last_rp.5, diag_last_rp.6, diag_last_rp.7,
                diag_last_disp.0, diag_last_disp.1, diag_last_disp.2, diag_last_disp.3, diag_last_disp.4
            ));
            if ts >= 675 && ts <= 685 {
                for line in &diag_rp_trace {
                    vk_log(4, &format!("RP_TRACE ts={ts} {line}"));
                }
            }
        }
        let _ = &diag_rp_imgs;

        if diag_blit_src_img != 0 {
            let si = &*(diag_blit_src_img as *const ImageObj);
            if !si.cpu_ptr.is_null() && si.pitch_bytes >= 64 && si.height > 0 {
                let total_dw = ((si.pitch_bytes as usize) * (si.height as usize)) / 4;
                let px = slice::from_raw_parts(si.cpu_ptr.cast::<u32>(), total_dw);
                let step = (total_dw / 4096).max(1);
                let mut nz = 0u32;
                let mut sample_px = [0u32; 4];
                let mut si_idx = 0usize;
                for i in (0..total_dw).step_by(step) {
                    let v = px[i];
                    if (v & 0x00ff_ffff) != 0 {
                        nz += 1;
                        if si_idx < 4 {
                            sample_px[si_idx] = v;
                            si_idx += 1;
                        }
                    }
                }
                vk_log(4, &format!(
                    "DIAG_BLIT_PX: src={}x{} fmt={} non_zero_samples={nz} samples=[0x{:08x}, 0x{:08x}, 0x{:08x}, 0x{:08x}]",
                    si.width, si.height, si._format, sample_px[0], sample_px[1], sample_px[2], sample_px[3]
                ));
            } else {
                vk_log(4, &format!("DIAG_BLIT_PX: src_cpu_null={}", si.cpu_ptr.is_null()));
            }
        }
        // Export KGSL sync_file fd into any signal semaphores
        for s in signal_sems {
            if let Ok(fd) = st.ctx.export_sync_fd(ts) {
                let so = &*(s as *const SemaphoreObj);
                if let Ok(mut guard) = so.sync_fd.lock() {
                    if let Some(old_fd) = guard.replace(fd) {
                        if old_fd >= 0 {
                            let _ = close(old_fd);
                        }
                    }
                } else {
                    let _ = close(fd);
                }
            }
        }

        if has_cpu_copies {
            if st.ctx.wait_timestamp(ts, 5000).is_err() {
                return VK_ERROR_DEVICE_LOST;
            }
            if st.ctx.reset_stat().unwrap_or(99) != KGSL_CTX_STAT_NO_ERROR {
                return VK_ERROR_DEVICE_LOST;
            }
            if fence != 0 {
                let fo = &mut *(fence as *mut FenceObj);
                fo.signaled = true;
                fo.last_ts = None;
            }
        } else if fence != 0 {
            let fo = &mut *(fence as *mut FenceObj);
            fo.signaled = false;
            fo.last_ts = Some(ts);
        }
    } else {
        for fd in in_sync_fds {
            let _ = close(fd);
        }
        if fence != 0 {
            let fo = &mut *(fence as *mut FenceObj);
            fo.signaled = true;
            fo.last_ts = None;
        }
    }

    // Execute any coherent host-mapped buffer/image copies
    for (src_h, dst_h, src_off, dst_off, size) in post_buf_copies {
        if src_h == 0 || dst_h == 0 || size == 0 {
            continue;
        }
        let sb = &*(src_h as *const BufferObj);
        let db = &*(dst_h as *const BufferObj);
        if sb.cpu_ptr.is_null() || db.cpu_ptr.is_null() {
            continue;
        }
        let n = (size as usize)
            .min((sb.size.saturating_sub(src_off)) as usize)
            .min((db.size.saturating_sub(dst_off)) as usize);
        ptr::copy_nonoverlapping(sb.cpu_ptr.add(src_off as usize), db.cpu_ptr.add(dst_off as usize), n);
    }
    for (src_img_h, dst_buf_h, buf_off, copy_w, copy_h) in post_copies {
        if src_img_h == 0 || dst_buf_h == 0 {
            continue;
        }
        let img = &*(src_img_h as *const ImageObj);
        let buf = &*(dst_buf_h as *const BufferObj);
        if img.cpu_ptr.is_null() || buf.cpu_ptr.is_null() {
            continue;
        }
        let row_bytes = (copy_w as usize).saturating_mul(4);
        let img_total = (img.pitch_bytes as usize).saturating_mul(img.height as usize);
        let buf_total = buf.size as usize;
        for y in 0..(copy_h as usize) {
            let src_off = y.saturating_mul(img.pitch_bytes as usize);
            let dst_off = (buf_off as usize).saturating_add(y.saturating_mul(row_bytes));
            if src_off >= img_total || dst_off >= buf_total {
                break;
            }
            let n = row_bytes
                .min(img_total - src_off)
                .min(buf_total - dst_off);
            if n > 0 {
                ptr::copy_nonoverlapping(img.cpu_ptr.add(src_off), buf.cpu_ptr.add(dst_off), n);
            }
        }
    }

    VK_SUCCESS
}

// --- Vulkan 1.3 Graphics Objects (Image, ImageView, RenderPass, Framebuffer, GraphicsPipeline) ---

#[no_mangle]
pub unsafe extern "C" fn vkCreateImage(
    device: VkDevice,
    p_create_info: *const VkImageCreateInfo,
    _p_allocator: *const c_void,
    p_image: *mut VkImage,
) -> VkResult {
    if device.is_null() || p_create_info.is_null() || p_image.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    let dev = &*(device.cast::<DeviceObj>());
    let info = &*p_create_info;
    let w = info.extent.width.max(1);
    let h = info.extent.height.max(1);
    // Linear pitch aligned to 64 bytes (A8XX RB_MRT_PITCH shr=6 requirement)
    let (bw, bh, bpb, is_cmp) = vk_format_to_a8x(info.format)
        .map(|f| (f.block_w.max(1), f.block_h.max(1), f.cpp, f.is_compressed))
        .unwrap_or((1, 1, 4, false));
    let blocks_x = (w + bw - 1) / bw;
    let blocks_y = (h + bh - 1) / bh;
    let bpb_alloc = if is_cmp { bpb } else { bpb.max(4) };
    let mut pitch_bytes = ((blocks_x * bpb_alloc) + 63) & !63;
    let alloc_rows = if is_cmp { ((blocks_y + 7) & !7) + 8 } else { ((blocks_y + 63) & !63) + 128 };
    let mut size_bytes = (((pitch_bytes as u64) * (alloc_rows as u64)) + 4095) & !4095;
    let mut gpuaddr = 0u64;
    let mut imported_bo_id = 0u32;
    let mut ubwc: Option<UbwcLayout> = None;

    let force_ubwc = std::env::var("YASVARA_FORCE_UBWC")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    // Scan pNext chain for Android 17 `VkNativeBufferANDROID` DMA-BUF import (Linear + UBWC 5.0)
    let mut next = info.pNext.cast::<VkBaseInStructure>();
    while !next.is_null() {
        if (*next).sType == VK_STRUCTURE_TYPE_NATIVE_BUFFER_ANDROID {
            let nb = &*(next.cast::<VkNativeBufferANDROID>());
            if nb.stride > 0 {
                pitch_bytes = ((nb.stride as u32) * 4 + 63) & !63;
                size_bytes = (((pitch_bytes as u64) * (h as u64)) + 4095) & !4095;
            }
            if let Some(meta) = parse_qti_private_handle(nb.handle) {
                match (*dev.kgsl).import_dmabuf(meta.dmabuf_fd) {
                    Ok(bo) => {
                        gpuaddr = bo.gpuaddr();
                        let bo_sz = bo.size() as u64;
                        if meta.is_ubwc || force_ubwc {
                            let u5 = compute_ubwc5_layout_32bpp(w, h);
                            if u5.total_size <= bo_sz {
                                pitch_bytes = u5.pixel_pitch;
                                size_bytes = bo_sz.max(u5.total_size);
                                ubwc = Some(UbwcLayout::from_ubwc5(&u5));
                            } else {
                                vk_log(5, &format!(
                                    "UBWC_SIZE_FALLBACK {}x{} u5={} > bo_sz={}",
                                    w, h, u5.total_size, bo_sz
                                ));
                                size_bytes = bo_sz;
                            }
                        } else if bo_sz > size_bytes {
                            size_bytes = bo_sz;
                        }
                        imported_bo_id = bo.into_raw_id();
                        vk_log(4, &format!(
                            "SWAP_IMG: {}x{} fmt={} va=0x{:x} bo_sz=0x{:x} pitch={} ubwc={} nb_stride={}",
                            w, h, info.format, gpuaddr, bo_sz, pitch_bytes, ubwc.is_some(), nb.stride
                        ));
                    }
                    Err(_) => return VK_ERROR_OUT_OF_DEVICE_MEMORY,
                }
            }
            break;
        }
        next = (*next).pNext;
    }

    let img = Box::into_raw(Box::new(ImageObj {
        device: device.cast::<DeviceObj>(),
        width: w,
        height: h,
        _format: info.format,
        pitch_bytes,
        size_bytes: size_bytes.max(4096),
        gpuaddr,
        cpu_ptr: ptr::null_mut(),
        imported_bo_id,
        ubwc,
    }));
    *p_image = img as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyImage(
    device: VkDevice,
    image: VkImage,
    _p_allocator: *const c_void,
) {
    if image != 0 {
        let img = Box::from_raw(image as *mut ImageObj);
        if img.imported_bo_id != 0 && !img.device.is_null() {
            let idle_ok = if !device.is_null() {
                vkDeviceWaitIdle(device) == VK_SUCCESS
            } else {
                false
            };
            let dev = &*img.device;
            if let Ok(mut ids) = dev.retired_imported_ids.lock() {
                ids.push(img.imported_bo_id);
                if idle_ok && ids.len() > 32 && !dev.kgsl.is_null() {
                    let old_id = ids.remove(0);
                    (*dev.kgsl).free_obj_id(old_id);
                }
            } else if idle_ok && !dev.kgsl.is_null() {
                (*dev.kgsl).free_obj_id(img.imported_bo_id);
            }
        }
        drop(img);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetImageMemoryRequirements(
    _device: VkDevice,
    image: VkImage,
    p_reqs: *mut VkMemoryRequirements,
) {
    if image == 0 || p_reqs.is_null() {
        return;
    }
    let img = &*(image as *const ImageObj);
    *p_reqs = VkMemoryRequirements {
        size: img.size_bytes,
        alignment: 4096,
        memoryTypeBits: 0x1,
    };
}

#[no_mangle]
pub unsafe extern "C" fn vkBindImageMemory(
    _device: VkDevice,
    image: VkImage,
    memory: VkDeviceMemory,
    memory_offset: VkDeviceSize,
) -> VkResult {
    if image == 0 || memory == 0 {
        return VK_ERROR_OUT_OF_DEVICE_MEMORY;
    }
    let img = &mut *(image as *mut ImageObj);
    let mem_obj = &mut *(memory as *mut MemoryObj);
    img.gpuaddr = mem_obj.bo.gpuaddr() + memory_offset;
    img.cpu_ptr = mem_obj.bo.as_bytes_mut().as_mut_ptr().add(memory_offset as usize);
    if img.gpuaddr >= 0x400f_f000_00 && img.gpuaddr <= 0x4014_0000_00 {
        static BIND_DIAG: AtomicU32 = AtomicU32::new(0);
        if BIND_DIAG.fetch_add(1, Ordering::Relaxed) < 20 {
            vk_log(4, &format!("BIND_4010: va=0x{:x} off=0x{:x} {}x{} fmt={} pitch={} sz=0x{:x} bo_sz=0x{:x}", img.gpuaddr, memory_offset, img.width, img.height, img._format, img.pitch_bytes, img.size_bytes, mem_obj.bo.size()));
        }
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkCreateImageView(
    _device: VkDevice,
    p_create_info: *const VkImageViewCreateInfo,
    _p_allocator: *const c_void,
    p_view: *mut VkImageView,
) -> VkResult {
    if p_create_info.is_null() || p_view.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    let info = &*p_create_info;
    let map_swiz = |c: u32, def: u32| -> u32 {
        match c {
            0 => def,          // VK_COMPONENT_SWIZZLE_IDENTITY
            1..=6 => c,        // ZERO=1, ONE=2, R=3, G=4, B=5, A=6 (matches a8xx_tex_swiz 1:1!)
            _ => def,
        }
    };
    let swiz = [
        map_swiz(info.components.r, 3),
        map_swiz(info.components.g, 4),
        map_swiz(info.components.b, 5),
        map_swiz(info.components.a, 6),
    ];
    if swiz != [3, 4, 5, 6] {
        static SWIZ_LOG: AtomicU32 = AtomicU32::new(0);
        if SWIZ_LOG.fetch_add(1, Ordering::Relaxed) < 16 {
            vk_log(4, &format!("IV_SWIZ: fmt={} swiz={:?}", info.format, swiz));
        }
    }
    let iv = Box::into_raw(Box::new(ImageViewObj {
        image: info.image as *const ImageObj,
        format: info.format,
        swiz,
    }));
    *p_view = iv as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyImageView(
    _device: VkDevice,
    image_view: VkImageView,
    _p_allocator: *const c_void,
) {
    if image_view != 0 {
        drop(Box::from_raw(image_view as *mut ImageViewObj));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCreateRenderPass(
    _device: VkDevice,
    p_create_info: *const VkRenderPassCreateInfo,
    _p_allocator: *const c_void,
    p_render_pass: *mut VkRenderPass,
) -> VkResult {
    if p_create_info.is_null() || p_render_pass.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    let info = &*p_create_info;
    let mut color_atts: Vec<(usize, u32, u32)> = Vec::new();
    let mut depth_att_idx: Option<usize> = None;
    let mut depth_load_op = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    let mut depth_fmt = 0u32;
    if info.attachmentCount > 0 && !info.pAttachments.is_null() {
        let atts = slice::from_raw_parts(info.pAttachments, info.attachmentCount as usize);
        for (idx, att) in atts.iter().enumerate() {
            let is_depth = matches!(att.format, 124 | 125 | 126 | 128 | 129 | 130);
            if is_depth {
                if depth_att_idx.is_none() {
                    depth_att_idx = Some(idx);
                    depth_load_op = att.loadOp;
                    depth_fmt = att.format;
                }
            } else if color_atts.len() < 8 {
                color_atts.push((idx, att.loadOp, att.format));
            }
        }
    }
    let rp = Box::into_raw(Box::new(RenderPassObj {
        color_atts,
        depth_att_idx,
        depth_load_op,
        depth_format: depth_fmt,
    }));
    *p_render_pass = rp as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyRenderPass(
    _device: VkDevice,
    render_pass: VkRenderPass,
    _p_allocator: *const c_void,
) {
    if render_pass != 0 {
        drop(Box::from_raw(render_pass as *mut RenderPassObj));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCreateFramebuffer(
    _device: VkDevice,
    p_create_info: *const VkFramebufferCreateInfo,
    _p_allocator: *const c_void,
    p_framebuffer: *mut VkFramebuffer,
) -> VkResult {
    if p_create_info.is_null() || p_framebuffer.is_null() {
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    let info = &*p_create_info;
    let mut attachments: Vec<*const ImageObj> = Vec::new();
    if info.attachmentCount > 0 && !info.pAttachments.is_null() {
        let views = slice::from_raw_parts(info.pAttachments, info.attachmentCount as usize);
        attachments.reserve(views.len());
        for &iv_h in views {
            if iv_h == 0 {
                attachments.push(ptr::null());
            } else {
                attachments.push((*(iv_h as *const ImageViewObj)).image);
            }
        }
    }
    let fb = Box::into_raw(Box::new(FramebufferObj {
        attachments,
        width: info.width,
        height: info.height,
    }));
    *p_framebuffer = fb as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyFramebuffer(
    _device: VkDevice,
    framebuffer: VkFramebuffer,
    _p_allocator: *const c_void,
) {
    if framebuffer != 0 {
        drop(Box::from_raw(framebuffer as *mut FramebufferObj));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCreateGraphicsPipelines(
    device: VkDevice,
    _pipeline_cache: VkPipelineCache,
    create_info_count: u32,
    p_create_infos: *const VkGraphicsPipelineCreateInfo,
    _p_allocator: *const c_void,
    p_pipelines: *mut VkPipeline,
) -> VkResult {
    if device.is_null() || p_create_infos.is_null() || p_pipelines.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let dev = &*(device.cast::<DeviceObj>());
    let infos = slice::from_raw_parts(p_create_infos, create_info_count as usize);
    let outs = slice::from_raw_parts_mut(p_pipelines, create_info_count as usize);
    outs.fill(0);

    for (i, info) in infos.iter().enumerate() {
        if info.pStages.is_null() || info.stageCount < 2 {
            return VK_ERROR_INITIALIZATION_FAILED;
        }
        let stages = slice::from_raw_parts(info.pStages, info.stageCount as usize);
        let mut vs_compiled: Option<CompiledGraphicsShader> = None;
        let mut fs_compiled: Option<CompiledGraphicsShader> = None;
        let mut vs_spv_ref: Option<&[u32]> = None;
        let mut fs_spv_ref: Option<&[u32]> = None;

        for st in stages {
            if st.module == 0 {
                return VK_ERROR_INITIALIZATION_FAILED;
            }
            let sm = &*(st.module as *const ShaderModuleObj);
            let compiled = match compile_spirv_graphics(&sm.spirv) {
                Ok(c) => c,
                Err(e) => {
                    static GFX_ERRS: AtomicU32 = AtomicU32::new(0);
                    let gn = GFX_ERRS.fetch_add(1, Ordering::Relaxed);
                    if gn < 60 {
                        vk_log(ANDROID_LOG_ERROR, &format!("SPIRV_GFX_ERR: {e:?}"));
                    }
                    return VK_ERROR_INITIALIZATION_FAILED;
                }
            };
            match compiled.stage {
                GraphicsStage::Vertex => {
                    vs_compiled = Some(compiled);
                    vs_spv_ref = Some(&sm.spirv);
                }
                GraphicsStage::Fragment => {
                    fs_compiled = Some(compiled);
                    fs_spv_ref = Some(&sm.spirv);
                }
            }
        }
        let (Some(vs), Some(fs)) = (vs_compiled, fs_compiled) else {
            return VK_ERROR_INITIALIZATION_FAILED;
        };
        let fs_blks = (((fs.code.len() * 8) + 127) / 128).max(1);
        let vs_blks = (((vs.code.len() * 8) + 127) / 128).max(1);
        if fs_blks == 2 && vs_blks == 18 {
            if let Some(spv) = fs_spv_ref {
                static D2_18: AtomicU32 = AtomicU32::new(0);
                if D2_18.fetch_add(1, Ordering::Relaxed) == 0 {
                    for (ci, ch) in spv.chunks(48).enumerate() {
                        let hx: Vec<String> = ch.iter().map(|w| format!("{w:08x}")).collect();
                        vk_log(4, &format!("SPV_DUMP id=2_18 fs_b={fs_blks} vs_b={vs_blks} ch={ci} {}", hx.join("")));
                    }
                }
            }
        }
        let _ = (vs_spv_ref, fs_spv_ref, vs_blks, fs_blks);

        let mut vs_bo = match (*dev.kgsl).alloc_bo((vs.code.len() * 8).max(4096), KGSL_MEMTYPE_SHADER) {
            Ok(b) => mem::transmute::<KgslBo<'_>, KgslBo<'static>>(b),
            Err(_) => return VK_ERROR_OUT_OF_DEVICE_MEMORY,
        };
        vs_bo.write_u64_slice(0, &vs.code);

        let mut fs_bo = match (*dev.kgsl).alloc_bo((fs.code.len() * 8).max(4096), KGSL_MEMTYPE_SHADER) {
            Ok(b) => mem::transmute::<KgslBo<'_>, KgslBo<'static>>(b),
            Err(_) => return VK_ERROR_OUT_OF_DEVICE_MEMORY,
        };
        fs_bo.write_u64_slice(0, &fs.code);

        let vk_to_adreno_blend = |f: u32| -> u32 {
            match f {
                0 => 0,  // ZERO
                1 => 1,  // ONE
                2 => 4,  // SRC_COLOR
                3 => 5,  // ONE_MINUS_SRC_COLOR
                4 => 8,  // DST_COLOR
                5 => 9,  // ONE_MINUS_DST_COLOR
                6 => 6,  // SRC_ALPHA
                7 => 7,  // ONE_MINUS_SRC_ALPHA
                8 => 10, // DST_ALPHA
                9 => 11, // ONE_MINUS_DST_ALPHA
                10 => 12, // CONSTANT_COLOR
                11 => 13, // ONE_MINUS_CONSTANT_COLOR
                12 => 14, // CONSTANT_ALPHA
                13 => 15, // ONE_MINUS_CONSTANT_ALPHA
                14 => 16, // SRC_ALPHA_SATURATE
                _ => 1,
            }
        };
        let mut blend = GfxBlendState::default();
        if !info.pColorBlendState.is_null() {
            let cb = &*(info.pColorBlendState.cast::<VkPipelineColorBlendStateCreateInfo>());
            blend.blend_constants = cb.blendConstants;
            if cb.attachmentCount > 0 && !cb.pAttachments.is_null() {
                let att = &*cb.pAttachments;
                blend.blend_enable = att.blendEnable != 0;
                blend.src_color_factor = vk_to_adreno_blend(att.srcColorBlendFactor);
                blend.dst_color_factor = vk_to_adreno_blend(att.dstColorBlendFactor);
                blend.color_blend_op = att.colorBlendOp;
                blend.src_alpha_factor = vk_to_adreno_blend(att.srcAlphaBlendFactor);
                blend.dst_alpha_factor = vk_to_adreno_blend(att.dstAlphaBlendFactor);
                blend.alpha_blend_op = att.alphaBlendOp;
                blend.color_write_mask = att.colorWriteMask & 0xf;
            }
        }
        let mut depth_stencil = GfxDepthStencilState::default();
        if !info.pDepthStencilState.is_null() {
            let ds = &*(info.pDepthStencilState.cast::<VkPipelineDepthStencilStateCreateInfo>());
            depth_stencil.depth_test_enable = ds.depthTestEnable != 0;
            depth_stencil.depth_write_enable = ds.depthWriteEnable != 0;
            depth_stencil.depth_compare_op = ds.depthCompareOp;
            depth_stencil.depth_bounds_test = ds.depthBoundsTestEnable != 0;
            depth_stencil.min_depth_bounds = ds.minDepthBounds;
            depth_stencil.max_depth_bounds = ds.maxDepthBounds;
            depth_stencil.stencil_test_enable = ds.stencilTestEnable != 0;
            depth_stencil.stencil_ref = ds.front.reference as u8;
            depth_stencil.stencil_compare_mask = ds.front.compareMask as u8;
            depth_stencil.stencil_write_mask = ds.front.writeMask as u8;
            depth_stencil.stencil_back_ref = ds.back.reference as u8;
            depth_stencil.stencil_back_compare_mask = ds.back.compareMask as u8;
            depth_stencil.stencil_back_write_mask = ds.back.writeMask as u8;
            depth_stencil.stencil_front_func = ds.front.compareOp;
            depth_stencil.stencil_front_fail = ds.front.failOp;
            depth_stencil.stencil_front_pass = ds.front.passOp;
            depth_stencil.stencil_front_depth_fail = ds.front.depthFailOp;
            depth_stencil.stencil_back_func = ds.back.compareOp;
            depth_stencil.stencil_back_fail = ds.back.failOp;
            depth_stencil.stencil_back_pass = ds.back.passOp;
            depth_stencil.stencil_back_depth_fail = ds.back.depthFailOp;
        }
        let mut raster = GfxRasterState::default();
        if !info.pRasterizationState.is_null() {
            let rs = &*(info.pRasterizationState.cast::<VkPipelineRasterizationStateCreateInfo>());
            raster.cull_front = (rs.cullMode & 1) != 0;
            raster.cull_back = (rs.cullMode & 2) != 0;
            raster.ccw_is_front = rs.frontFace == 0;
            raster.poly_offset_enable = rs.depthBiasEnable != 0;
        }

        let mut vertex_bindings: Vec<VkVertexInputBindingDescription> = Vec::new();
        let mut vertex_attrs: Vec<VkVertexInputAttributeDescription> = Vec::new();
        if !info.pVertexInputState.is_null() {
            let vi = &*(info.pVertexInputState.cast::<VkPipelineVertexInputStateCreateInfo>());
            if vi.vertexBindingDescriptionCount > 0 && !vi.pVertexBindingDescriptions.is_null() {
                vertex_bindings = slice::from_raw_parts(
                    vi.pVertexBindingDescriptions,
                    vi.vertexBindingDescriptionCount as usize,
                )
                .to_vec();
            }
            if vi.vertexAttributeDescriptionCount > 0 && !vi.pVertexAttributeDescriptions.is_null() {
                vertex_attrs = slice::from_raw_parts(
                    vi.pVertexAttributeDescriptions,
                    vi.vertexAttributeDescriptionCount as usize,
                )
                .to_vec();
            }
        }

        let pipe = Box::into_raw(Box::new(PipelineObj::Graphics {
            vs_bo,
            fs_bo,
            vs,
            fs,
            blend,
            depth_stencil,
            raster,
            vertex_bindings,
            vertex_attrs,
        }));
        outs[i] = pipe as u64;
    }
    VK_SUCCESS
}

fn float_rgba_to_u8(c: [f32; 4]) -> [u8; 4] {
    [
        (c[0].clamp(0.0, 1.0) * 255.0).round() as u8,
        (c[1].clamp(0.0, 1.0) * 255.0).round() as u8,
        (c[2].clamp(0.0, 1.0) * 255.0).round() as u8,
        (c[3].clamp(0.0, 1.0) * 255.0).round() as u8,
    ]
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdBeginRenderPass(
    command_buffer: VkCommandBuffer,
    p_render_pass_begin: *const VkRenderPassBeginInfo,
    _contents: u32,
) {
    if command_buffer.is_null() || p_render_pass_begin.is_null() {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let info = &*p_render_pass_begin;
    let (clear_colors, clear_depth) = if info.clearValueCount > 0 && !info.pClearValues.is_null() {
        let cvs = slice::from_raw_parts(info.pClearValues, info.clearValueCount as usize);
        if info.renderPass != 0 {
            let rp = &*(info.renderPass as *const RenderPassObj);
            let cols: Vec<Option<[u8; 4]>> = rp
                .color_atts
                .iter()
                .map(|&(att_idx, _, _)| cvs.get(att_idx).map(|cv| float_rgba_to_u8(cv.color.float32)))
                .collect();
            let d = rp
                .depth_att_idx
                .and_then(|di| cvs.get(di))
                .map(|cv| f32::from_bits(cv.depthStencil[0]));
            (cols, d)
        } else {
            let cols: Vec<Option<[u8; 4]>> = cvs
                .iter()
                .map(|cv| Some(float_rgba_to_u8(cv.color.float32)))
                .collect();
            (cols, None)
        }
    } else {
        (Vec::new(), None)
    };
    cb.cmds.push(RecordedCmd::BeginRenderPass {
        render_pass: info.renderPass,
        framebuffer: info.framebuffer,
        clear_colors,
        clear_depth,
    });
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdEndRenderPass(command_buffer: VkCommandBuffer) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::EndRenderPass);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetViewport(
    command_buffer: VkCommandBuffer,
    _first_viewport: u32,
    viewport_count: u32,
    p_viewports: *const VkViewport,
) {
    if command_buffer.is_null() || p_viewports.is_null() || viewport_count == 0 {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let vp = &*p_viewports;
    cb.cmds.push(RecordedCmd::SetViewport(GfxViewport {
        x: vp.x,
        y: vp.y,
        width: vp.width,
        height: vp.height,
        min_depth: vp.minDepth,
        max_depth: vp.maxDepth,
    }));
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetScissor(
    command_buffer: VkCommandBuffer,
    _first_scissor: u32,
    scissor_count: u32,
    p_scissors: *const VkRect2D,
) {
    if command_buffer.is_null() || p_scissors.is_null() || scissor_count == 0 {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let sc = &*p_scissors;
    cb.cmds.push(RecordedCmd::SetScissor(GfxScissor {
        x: sc.offset.x.max(0) as u32,
        y: sc.offset.y.max(0) as u32,
        width: sc.extent.width,
        height: sc.extent.height,
    }));
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdBindVertexBuffers(
    command_buffer: VkCommandBuffer,
    first_binding: u32,
    binding_count: u32,
    p_buffers: *const VkBuffer,
    p_offsets: *const VkDeviceSize,
) {
    if command_buffer.is_null() || p_buffers.is_null() || p_offsets.is_null() || binding_count == 0
    {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let bufs = slice::from_raw_parts(p_buffers, binding_count as usize);
    let offs = slice::from_raw_parts(p_offsets, binding_count as usize);
    for i in 0..(binding_count as usize) {
        cb.cmds.push(RecordedCmd::BindVertexBuffer {
            binding: first_binding + i as u32,
            buffer: bufs[i],
            offset: offs[i],
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdBindIndexBuffer(
    command_buffer: VkCommandBuffer,
    buffer: VkBuffer,
    offset: VkDeviceSize,
    index_type: u32,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::BindIndexBuffer {
            buffer,
            offset,
            is_32bit: index_type == 1, // VK_INDEX_TYPE_UINT32 = 1
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdDraw(
    command_buffer: VkCommandBuffer,
    vertex_count: u32,
    instance_count: u32,
    first_vertex: u32,
    first_instance: u32,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::Draw {
            vertex_count,
            instance_count,
            first_vertex,
            first_instance,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdDrawIndexed(
    command_buffer: VkCommandBuffer,
    index_count: u32,
    instance_count: u32,
    first_index: u32,
    vertex_offset: i32,
    first_instance: u32,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::DrawIndexed {
            index_count,
            instance_count,
            first_index,
            vertex_offset,
            first_instance,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdCopyBuffer(
    command_buffer: VkCommandBuffer,
    src_buffer: VkBuffer,
    dst_buffer: VkBuffer,
    region_count: u32,
    p_regions: *const VkBufferCopy,
) {
    if command_buffer.is_null() || p_regions.is_null() || region_count == 0 {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let regions = slice::from_raw_parts(p_regions, region_count as usize);
    for r in regions {
        cb.cmds.push(RecordedCmd::CopyBuffer {
            src_buffer,
            dst_buffer,
            src_offset: r.srcOffset,
            dst_offset: r.dstOffset,
            size: r.size,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdCopyBufferToImage(
    command_buffer: VkCommandBuffer,
    src_buffer: VkBuffer,
    dst_image: VkImage,
    _dst_image_layout: u32,
    region_count: u32,
    p_regions: *const VkBufferImageCopy,
) {
    if command_buffer.is_null() || p_regions.is_null() || region_count == 0 {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let regions = slice::from_raw_parts(p_regions, region_count as usize);
    for r in regions {
        if r.imageSubresource.mipLevel != 0 || r.imageSubresource.baseArrayLayer != 0 {
            continue;
        }
        cb.cmds.push(RecordedCmd::CopyBufferToImage {
            src_buffer,
            dst_image,
            buffer_offset: r.bufferOffset,
            buffer_row_length: r.bufferRowLength,
            dst_x: r.imageOffset.x.max(0) as u32,
            dst_y: r.imageOffset.y.max(0) as u32,
            width: r.imageExtent.width,
            height: r.imageExtent.height,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdCopyImage(
    command_buffer: VkCommandBuffer,
    src_image: VkImage,
    _src_image_layout: u32,
    dst_image: VkImage,
    _dst_image_layout: u32,
    region_count: u32,
    p_regions: *const VkImageCopy,
) {
    if command_buffer.is_null() || p_regions.is_null() || region_count == 0 {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let regions = slice::from_raw_parts(p_regions, region_count as usize);
    for r in regions {
        cb.cmds.push(RecordedCmd::CopyImage {
            src_image,
            dst_image,
            width: r.extent.width,
            height: r.extent.height,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdBlitImage(
    command_buffer: VkCommandBuffer,
    src_image: VkImage,
    _src_image_layout: u32,
    dst_image: VkImage,
    _dst_image_layout: u32,
    region_count: u32,
    p_regions: *const VkImageBlit,
    filter: u32,
) {
    if command_buffer.is_null() || p_regions.is_null() || region_count == 0 {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let regions = slice::from_raw_parts(p_regions, region_count as usize);
    for r in regions {
        let sx0 = r.srcOffsets[0].x.max(0) as u32;
        let sy0 = r.srcOffsets[0].y.max(0) as u32;
        let sx1 = r.srcOffsets[1].x.max(1) as u32 - 1;
        let sy1 = r.srcOffsets[1].y.max(1) as u32 - 1;
        let dx0 = r.dstOffsets[0].x.max(0) as u32;
        let dy0 = r.dstOffsets[0].y.max(0) as u32;
        let dx1 = r.dstOffsets[1].x.max(1) as u32 - 1;
        let dy1 = r.dstOffsets[1].y.max(1) as u32 - 1;
        cb.cmds.push(RecordedCmd::BlitImage {
            src_image,
            dst_image,
            src_rect: [sx0, sy0, sx1, sy1],
            dst_rect: [dx0, dy0, dx1, dy1],
            linear: filter == 1,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdBeginRendering(
    command_buffer: VkCommandBuffer,
    p_rendering_info: *const VkRenderingInfo,
) {
    if command_buffer.is_null() || p_rendering_info.is_null() {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let info = &*p_rendering_info;
    if info.colorAttachmentCount > 0 && !info.pColorAttachments.is_null() {
        let att = &*info.pColorAttachments;
        let clear_rgba8 = if att.loadOp == VK_ATTACHMENT_LOAD_OP_CLEAR {
            Some(float_rgba_to_u8(att.clearValue.color.float32))
        } else {
            None
        };
        let (depth_image_view, clear_depth) = if !info.pDepthAttachment.is_null() {
            let datt = &*info.pDepthAttachment;
            let cd = if datt.loadOp == VK_ATTACHMENT_LOAD_OP_CLEAR {
                Some(f32::from_bits(datt.clearValue.depthStencil[0]))
            } else {
                None
            };
            (datt.imageView, cd)
        } else {
            (0, None)
        };
        cb.cmds.push(RecordedCmd::BeginRendering {
            color_image_view: att.imageView,
            depth_image_view,
            clear_rgba8,
            clear_depth,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdEndRendering(command_buffer: VkCommandBuffer) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::EndRenderPass);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetDepthBias(
    command_buffer: VkCommandBuffer,
    constant: f32,
    clamp: f32,
    slope: f32,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::SetDepthBias { constant, clamp, slope });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetBlendConstants(
    command_buffer: VkCommandBuffer,
    blend_constants: *const f32,
) {
    if command_buffer.is_null() || blend_constants.is_null() {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let s = slice::from_raw_parts(blend_constants, 4);
    cb.cmds.push(RecordedCmd::SetBlendConstants([s[0], s[1], s[2], s[3]]));
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetStencilReference(
    command_buffer: VkCommandBuffer,
    _face_mask: VkFlags,
    reference: u32,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::SetStencilReference((reference & 0xff) as u8));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetCullMode(
    command_buffer: VkCommandBuffer,
    cull_mode: VkFlags,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::SetCullMode {
            cull_front: (cull_mode & 1) != 0,
            cull_back: (cull_mode & 2) != 0,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetFrontFace(
    command_buffer: VkCommandBuffer,
    front_face: u32,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::SetFrontFace {
            ccw_is_front: front_face == 0,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetDepthTestEnable(
    command_buffer: VkCommandBuffer,
    enable: VkBool32,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::SetDepthTestEnable(enable != 0));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetDepthWriteEnable(
    command_buffer: VkCommandBuffer,
    enable: VkBool32,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::SetDepthWriteEnable(enable != 0));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetDepthCompareOp(
    command_buffer: VkCommandBuffer,
    compare_op: u32,
) {
    if !command_buffer.is_null() {
        let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
        cb.cmds.push(RecordedCmd::SetDepthCompareOp(compare_op));
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCreateSampler(
    _device: VkDevice,
    p_create_info: *const VkSamplerCreateInfo,
    _p_allocator: *const c_void,
    p_sampler: *mut VkSampler,
) -> VkResult {
    if p_create_info.is_null() || p_sampler.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let ci = &*p_create_info;
    let aniso = if ci.anisotropyEnable != 0 {
        (ci.maxAnisotropy.clamp(1.0, 16.0).log2().round() as u32).min(4)
    } else {
        0
    };
    // Remap Vulkan VkSamplerAddressMode -> a6xx_tex_clamp:
    // VK: 0=REPEAT, 1=MIRRORED_REPEAT, 2=CLAMP_TO_EDGE, 3=CLAMP_TO_BORDER, 4=MIRROR_CLAMP_TO_EDGE
    // HW: 0=REPEAT, 1=CLAMP_TO_EDGE,   2=MIRROR_REPEAT, 3=CLAMP_TO_BORDER, 4=MIRROR_CLAMP
    let map_wrap = |vk_mode: u32| -> u32 {
        match vk_mode {
            1 => 2,
            2 => 1,
            other => other & 0x7,
        }
    };
    let hw_samp = A8xxTexSamp::build(
        ci.magFilter == 1,
        ci.minFilter == 1,
        ci.mipmapMode == 1,
        ci.maxLod <= 0.0,
        map_wrap(ci.addressModeU),
        map_wrap(ci.addressModeV),
        map_wrap(ci.addressModeW),
        aniso,
    );
    let obj = Box::into_raw(Box::new(SamplerObj { hw_samp }));
    *p_sampler = obj as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroySampler(
    _device: VkDevice,
    sampler: VkSampler,
    _p_allocator: *const c_void,
) {
    if sampler != 0 {
        let _ = Box::from_raw(sampler as *mut SamplerObj);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCreatePipelineCache(
    _device: VkDevice,
    p_create_info: *const VkPipelineCacheCreateInfo,
    _p_allocator: *const c_void,
    p_pipeline_cache: *mut VkPipelineCache,
) -> VkResult {
    if p_pipeline_cache.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let mut data = Vec::new();
    if !p_create_info.is_null() {
        let ci = &*p_create_info;
        if ci.initialDataSize > 0 && !ci.pInitialData.is_null() {
            data.extend_from_slice(slice::from_raw_parts(
                ci.pInitialData.cast::<u8>(),
                ci.initialDataSize,
            ));
        }
    }
    if data.len() < 32 {
        // Minimal valid Vulkan pipeline cache header (32 bytes): len=32, version=1, vendor=0x5143, dev=CHIP_ID, uuid
        data.resize(32, 0);
        data[0..4].copy_from_slice(&32u32.to_le_bytes());
        data[4..8].copy_from_slice(&1u32.to_le_bytes());
        data[8..12].copy_from_slice(&0x5143u32.to_le_bytes());
        data[12..16].copy_from_slice(&a825::CHIP_ID.to_le_bytes());
        data[16..20].copy_from_slice(&a825::CHIP_ID.to_le_bytes());
    }
    let obj = Box::into_raw(Box::new(PipelineCacheObj {
        blob: Mutex::new(data),
    }));
    *p_pipeline_cache = obj as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyPipelineCache(
    _device: VkDevice,
    pipeline_cache: VkPipelineCache,
    _p_allocator: *const c_void,
) {
    if pipeline_cache != 0 {
        let _ = Box::from_raw(pipeline_cache as *mut PipelineCacheObj);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPipelineCacheData(
    _device: VkDevice,
    pipeline_cache: VkPipelineCache,
    p_data_size: *mut usize,
    p_data: *mut c_void,
) -> VkResult {
    if pipeline_cache == 0 || p_data_size.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let obj = &*(pipeline_cache as *const PipelineCacheObj);
    let guard = match obj.blob.lock() {
        Ok(g) => g,
        Err(_) => return VK_ERROR_DEVICE_LOST,
    };
    if p_data.is_null() {
        *p_data_size = guard.len();
        return VK_SUCCESS;
    }
    let cap = *p_data_size;
    let copy_len = cap.min(guard.len());
    ptr::copy_nonoverlapping(guard.as_ptr(), p_data.cast::<u8>(), copy_len);
    *p_data_size = copy_len;
    if copy_len < guard.len() {
        VK_INCOMPLETE
    } else {
        VK_SUCCESS
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkMergePipelineCaches(
    _device: VkDevice,
    _dst_cache: VkPipelineCache,
    _src_cache_count: u32,
    _p_src_caches: *const VkPipelineCache,
) -> VkResult {
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdCopyImageToBuffer(
    command_buffer: VkCommandBuffer,
    src_image: VkImage,
    _src_image_layout: u32,
    dst_buffer: VkBuffer,
    region_count: u32,
    p_regions: *const VkBufferImageCopy,
) {
    if command_buffer.is_null() || p_regions.is_null() || region_count == 0 {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    let regions = slice::from_raw_parts(p_regions, region_count as usize);
    for r in regions {
        cb.cmds.push(RecordedCmd::CopyImageToBuffer {
            src_image,
            dst_buffer,
            buffer_offset: r.bufferOffset,
            width: r.imageExtent.width,
            height: r.imageExtent.height,
        });
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdClearColorImage(
    command_buffer: VkCommandBuffer,
    image: VkImage,
    _image_layout: u32,
    p_color: *const VkClearColorValue,
    _range_count: u32,
    _p_ranges: *const VkImageSubresourceRange,
) {
    if command_buffer.is_null() || p_color.is_null() || image == 0 {
        return;
    }
    let cb = &mut *(command_buffer.cast::<CommandBufferObj>());
    cb.cmds.push(RecordedCmd::ClearColorImage {
        image,
        rgba8: float_rgba_to_u8((*p_color).float32),
    });
}

// --- Android 17 WSI (`VK_ANDROID_native_buffer`, specVersion = 11) ---

#[no_mangle]
pub unsafe extern "C" fn vkGetSwapchainGrallocUsageANDROID(
    _device: VkDevice,
    _format: u32,
    _image_usage: VkFlags,
    gralloc_usage: *mut c_int,
) -> VkResult {
    // GRALLOC_USAGE_HW_TEXTURE (0x100) | GRALLOC_USAGE_HW_RENDER (0x200)
    if !gralloc_usage.is_null() {
        *gralloc_usage = 0x300;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkGetSwapchainGrallocUsage2ANDROID(
    _device: VkDevice,
    _format: u32,
    _image_usage: VkFlags,
    _swapchain_image_usage: VkFlags,
    gralloc_consumer_usage: *mut u64,
    gralloc_producer_usage: *mut u64,
) -> VkResult {
    // Standard Android Gralloc GPU_TEXTURE (0x100) + GPU_RENDER_TARGET (0x200)
    if !gralloc_consumer_usage.is_null() {
        *gralloc_consumer_usage = 0x100;
    }
    if !gralloc_producer_usage.is_null() {
        *gralloc_producer_usage = 0x200;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkGetSwapchainGrallocUsage3ANDROID(
    _device: VkDevice,
    _format: u32,
    _image_usage: VkFlags,
    _swapchain_image_usage: VkFlags,
    gralloc_consumer_usage: *mut u64,
    gralloc_producer_usage: *mut u64,
) -> VkResult {
    if !gralloc_consumer_usage.is_null() {
        *gralloc_consumer_usage = 0x100;
    }
    if !gralloc_producer_usage.is_null() {
        *gralloc_producer_usage = 0x200;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkGetSwapchainGrallocUsage4ANDROID(
    _device: VkDevice,
    _format: u32,
    _image_usage: VkFlags,
    _swapchain_image_usage: VkFlags,
    gralloc_consumer_usage: *mut u64,
    gralloc_producer_usage: *mut u64,
) -> VkResult {
    if !gralloc_consumer_usage.is_null() {
        *gralloc_consumer_usage = 0x100;
    }
    if !gralloc_producer_usage.is_null() {
        *gralloc_producer_usage = 0x200;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkAcquireImageANDROID(
    _device: VkDevice,
    _image: VkImage,
    native_fence_fd: c_int,
    semaphore: VkSemaphore,
    fence: VkFence,
) -> VkResult {
    // Per Android `libvulkan` contract: driver MUST ALWAYS take ownership of `nativeFenceFd`!
    // Attach it to `semaphore` so `vkQueueSubmit` passes it as a KGSL sync_file wait fd,
    // or close it immediately if no semaphore was supplied.
    if native_fence_fd >= 0 {
        if semaphore != 0 {
            let so = &*(semaphore as *const SemaphoreObj);
            if let Ok(mut guard) = so.sync_fd.lock() {
                if let Some(old_fd) = guard.replace(native_fence_fd) {
                    if old_fd >= 0 {
                        let _ = close(old_fd);
                    }
                }
            } else {
                let _ = close(native_fence_fd);
            }
        } else {
            let _ = close(native_fence_fd);
        }
    }
    if fence != 0 {
        let fo = &mut *(fence as *mut FenceObj);
        fo.signaled = true;
        fo.last_ts = None;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkQueueSignalReleaseImageANDROID(
    queue: VkQueue,
    wait_semaphore_count: u32,
    p_wait_semaphores: *const VkSemaphore,
    _image: VkImage,
    p_native_fence_fd: *mut c_int,
) -> VkResult {
    static PRESENT_CNT: AtomicU32 = AtomicU32::new(0);
    let n = PRESENT_CNT.fetch_add(1, Ordering::Relaxed);
    if n < 5 || (n % 60) == 0 {
        vk_log(ANDROID_LOG_INFO, &format!("WSI_PRESENT frame#{n}"));
    }
    // Consume any wait semaphores passed by Android WSI
    let mut fallback_fd: Option<c_int> = None;
    if !p_wait_semaphores.is_null() && wait_semaphore_count > 0 {
        let sems = slice::from_raw_parts(p_wait_semaphores, wait_semaphore_count as usize);
        for &s in sems {
            if s != 0 {
                let so = &*(s as *const SemaphoreObj);
                if let Ok(mut guard) = so.sync_fd.lock() {
                    if let Some(fd) = guard.take() {
                        if fd >= 0 {
                            if fallback_fd.is_none() {
                                fallback_fd = Some(fd);
                            } else {
                                let _ = close(fd);
                            }
                        }
                    }
                }
            }
        }
    }

    if p_native_fence_fd.is_null() {
        if let Some(fd) = fallback_fd {
            let _ = close(fd);
        }
        return VK_SUCCESS;
    }

    *p_native_fence_fd = -1;
    if !queue.is_null() {
        let q = &*(queue.cast::<QueueObj>());
        if let Ok(st) = q.state.lock() {
            if st.last_ts != 0 {
                if let Ok(fd) = st.ctx.export_sync_fd(st.last_ts) {
                    *p_native_fence_fd = fd;
                    if let Some(old_fd) = fallback_fd {
                        let _ = close(old_fd);
                    }
                    return VK_SUCCESS;
                }
            }
        }
    }
    if let Some(fd) = fallback_fd {
        *p_native_fence_fd = fd;
    }
    VK_SUCCESS
}
