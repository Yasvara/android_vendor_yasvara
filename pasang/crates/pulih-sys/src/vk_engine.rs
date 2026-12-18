// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Vulkan 1.3 Headless Compute + DMA-BUF Zero-Copy Engine (`std`-only).
//!
//! Designed for Qualcomm Adreno 840 (`/dev/kgsl-3d0`) in Android recovery with
//! zero external crate dependencies:
//! - Dynamically loads Vulkan via raw `dlopen`/`dlsym`/`dlclose`.
//! - Embeds a spec-valid SPIR-V 1.0 compute shader (`SPIRV_CLEAR_COMPOSITE_WORDS`).
//! - Exports linear RGBA/BGRA images as Linux DMA-BUF file descriptors via
//!   `VK_KHR_external_memory_fd` + `VK_EXT_external_memory_dma_buf` so
//!   `DrmDevice::import_dmabuf_fb` can scan them out zero-copy.
//! - Never panics if Vulkan or Adreno ICDs are absent; returns clean `Err(String)`.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::mem;
use std::ptr;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Minimal POSIX / Bionic dynamic linker & fd FFI (zero external crates)
// ---------------------------------------------------------------------------

const RTLD_NOW: c_int = 0x0002;
const RTLD_LOCAL: c_int = 0x0000;

extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn dlerror() -> *const c_char;
    fn close(fd: c_int) -> c_int;
}

/// Vulkan shared library search order for Android recovery and Adreno 840.
pub const VULKAN_LOADER_CANDIDATES: &[&str] = &[
    "libvulkan.so",
    "/system/lib64/libvulkan.so",
    "/mnt/vendor_ro/lib64/hw/vulkan.adreno.so",
    "/vendor/lib64/hw/vulkan.adreno.so",
];

// ---------------------------------------------------------------------------
// Vulkan 1.1 / 1.3 C-ABI types, constants, and structs
// ---------------------------------------------------------------------------

type VkInstance = *mut c_void;
type VkPhysicalDevice = *mut c_void;
type VkDevice = *mut c_void;
type VkQueue = *mut c_void;
type VkCommandBuffer = *mut c_void;

// Non-dispatchable handles are always 64-bit integers in the Vulkan C ABI.
type VkImage = u64;
type VkDeviceMemory = u64;
type VkShaderModule = u64;
type VkPipelineLayout = u64;
type VkPipeline = u64;
type VkPipelineCache = u64;
type VkCommandPool = u64;
type VkFence = u64;
type VkSemaphore = u64;
type VkDescriptorSetLayout = u64;

type VkResult = i32;
type VkStructureType = u32;
type VkFlags = u32;
type VkDeviceSize = u64;

const VK_NULL_HANDLE: u64 = 0;

const VK_SUCCESS: VkResult = 0;
const VK_INCOMPLETE: VkResult = 5;
const VK_ERROR_INCOMPATIBLE_DRIVER: VkResult = -9;

const VK_STRUCTURE_TYPE_APPLICATION_INFO: VkStructureType = 0;
const VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO: VkStructureType = 1;
const VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO: VkStructureType = 2;
const VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO: VkStructureType = 3;
const VK_STRUCTURE_TYPE_SUBMIT_INFO: VkStructureType = 4;
const VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO: VkStructureType = 5;
const VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO: VkStructureType = 14;
const VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO: VkStructureType = 16;
const VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO: VkStructureType = 18;
const VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO: VkStructureType = 29;
const VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO: VkStructureType = 30;
const VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO: VkStructureType = 39;
const VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO: VkStructureType = 40;
const VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO: VkStructureType = 42;
const VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO: VkStructureType = 1_000_072_001;
const VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO: VkStructureType = 1_000_072_002;
const VK_STRUCTURE_TYPE_MEMORY_GET_FD_INFO_KHR: VkStructureType = 1_000_074_002;

const VK_QUEUE_COMPUTE_BIT: VkFlags = 0x0000_0002;

const VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT: VkFlags = 0x0000_0001;

const VK_IMAGE_TYPE_2D: u32 = 1;
/// Little-endian `[B, G, R, A]` matching `DRM_FORMAT_ARGB8888` / `DRM_FORMAT_XRGB8888`.
pub const VK_FORMAT_B8G8R8A8_UNORM: u32 = 44;
const VK_SAMPLE_COUNT_1_BIT: u32 = 1;
const VK_IMAGE_TILING_LINEAR: u32 = 1;
const VK_IMAGE_USAGE_TRANSFER_SRC_BIT: VkFlags = 0x0000_0001;
const VK_IMAGE_USAGE_TRANSFER_DST_BIT: VkFlags = 0x0000_0002;
const VK_IMAGE_USAGE_STORAGE_BIT: VkFlags = 0x0000_0008;
const VK_SHARING_MODE_EXCLUSIVE: u32 = 0;
const VK_IMAGE_LAYOUT_UNDEFINED: u32 = 0;

const VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT: VkFlags = 0x0000_0200;

const VK_SHADER_STAGE_COMPUTE_BIT: VkFlags = 0x0000_0020;
const VK_PIPELINE_BIND_POINT_COMPUTE: u32 = 1;
const VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT: VkFlags = 0x0000_0002;
const VK_COMMAND_BUFFER_LEVEL_PRIMARY: u32 = 0;
const VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT: VkFlags = 0x0000_0001;

const VK_MAX_PHYSICAL_DEVICE_NAME_SIZE: usize = 256;
const VK_MAX_EXTENSION_NAME_SIZE: usize = 256;
const VK_UUID_SIZE: usize = 16;
const VK_MAX_MEMORY_TYPES: usize = 32;
const VK_MAX_MEMORY_HEAPS: usize = 16;

const VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU: u32 = 1;
const VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU: u32 = 2;

const EXT_KHR_EXTERNAL_MEMORY_FD: &str = "VK_KHR_external_memory_fd";
const EXT_EXT_EXTERNAL_MEMORY_DMA_BUF: &str = "VK_EXT_external_memory_dma_buf";

const fn vk_make_api_version(variant: u32, major: u32, minor: u32, patch: u32) -> u32 {
    (variant << 29) | (major << 22) | (minor << 12) | patch
}

const VK_API_VERSION_1_1: u32 = vk_make_api_version(0, 1, 1, 0);
const VK_API_VERSION_1_3: u32 = vk_make_api_version(0, 1, 3, 0);

#[repr(C)]
#[derive(Clone, Copy)]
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
#[derive(Clone, Copy)]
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

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VkMemoryGetFdInfoKHR {
    pub s_type: VkStructureType,
    pub p_next: *const c_void,
    pub memory: VkDeviceMemory,
    pub handle_type: VkFlags,
}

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

#[repr(C)]
#[derive(Clone, Copy)]
struct VkExtent3D {
    width: u32,
    height: u32,
    depth: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkQueueFamilyProperties {
    queue_flags: VkFlags,
    queue_count: u32,
    timestamp_valid_bits: u32,
    min_image_transfer_granularity: VkExtent3D,
}

impl VkQueueFamilyProperties {
    fn zeroed() -> Self {
        Self {
            queue_flags: 0,
            queue_count: 0,
            timestamp_valid_bits: 0,
            min_image_transfer_granularity: VkExtent3D {
                width: 0,
                height: 0,
                depth: 0,
            },
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkMemoryType {
    property_flags: VkFlags,
    heap_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkMemoryHeap {
    size: VkDeviceSize,
    flags: VkFlags,
}

#[repr(C)]
struct VkPhysicalDeviceMemoryProperties {
    memory_type_count: u32,
    memory_types: [VkMemoryType; VK_MAX_MEMORY_TYPES],
    memory_heap_count: u32,
    memory_heaps: [VkMemoryHeap; VK_MAX_MEMORY_HEAPS],
}

impl VkPhysicalDeviceMemoryProperties {
    fn zeroed() -> Self {
        Self {
            memory_type_count: 0,
            memory_types: [VkMemoryType {
                property_flags: 0,
                heap_index: 0,
            }; VK_MAX_MEMORY_TYPES],
            memory_heap_count: 0,
            memory_heaps: [VkMemoryHeap { size: 0, flags: 0 }; VK_MAX_MEMORY_HEAPS],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkExtensionProperties {
    extension_name: [c_char; VK_MAX_EXTENSION_NAME_SIZE],
    spec_version: u32,
}

impl VkExtensionProperties {
    fn zeroed() -> Self {
        Self {
            extension_name: [0; VK_MAX_EXTENSION_NAME_SIZE],
            spec_version: 0,
        }
    }
}

#[repr(C)]
struct VkDeviceQueueCreateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    flags: VkFlags,
    queue_family_index: u32,
    queue_count: u32,
    p_queue_priorities: *const f32,
}

#[repr(C)]
struct VkDeviceCreateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    flags: VkFlags,
    queue_create_info_count: u32,
    p_queue_create_infos: *const VkDeviceQueueCreateInfo,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const c_char,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const c_char,
    p_enabled_features: *const c_void,
}

#[repr(C)]
struct VkExternalMemoryImageCreateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    handle_types: VkFlags,
}

#[repr(C)]
struct VkImageCreateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    flags: VkFlags,
    image_type: u32,
    format: u32,
    extent: VkExtent3D,
    mip_levels: u32,
    array_layers: u32,
    samples: u32,
    tiling: u32,
    usage: VkFlags,
    sharing_mode: u32,
    queue_family_index_count: u32,
    p_queue_family_indices: *const u32,
    initial_layout: u32,
}

#[repr(C)]
struct VkMemoryRequirements {
    size: VkDeviceSize,
    alignment: VkDeviceSize,
    memory_type_bits: u32,
}

#[repr(C)]
struct VkExportMemoryAllocateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    handle_types: VkFlags,
}

#[repr(C)]
struct VkMemoryAllocateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    allocation_size: VkDeviceSize,
    memory_type_index: u32,
}

#[repr(C)]
struct VkShaderModuleCreateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    flags: VkFlags,
    code_size: usize,
    p_code: *const u32,
}

#[repr(C)]
struct VkPushConstantRange {
    stage_flags: VkFlags,
    offset: u32,
    size: u32,
}

#[repr(C)]
struct VkPipelineLayoutCreateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    flags: VkFlags,
    set_layout_count: u32,
    p_set_layouts: *const VkDescriptorSetLayout,
    push_constant_range_count: u32,
    p_push_constant_ranges: *const VkPushConstantRange,
}

#[repr(C)]
struct VkPipelineShaderStageCreateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    flags: VkFlags,
    stage: VkFlags,
    module: VkShaderModule,
    p_name: *const c_char,
    p_specialization_info: *const c_void,
}

#[repr(C)]
struct VkComputePipelineCreateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    flags: VkFlags,
    stage: VkPipelineShaderStageCreateInfo,
    layout: VkPipelineLayout,
    base_pipeline_handle: VkPipeline,
    base_pipeline_index: i32,
}

#[repr(C)]
struct VkCommandPoolCreateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    flags: VkFlags,
    queue_family_index: u32,
}

#[repr(C)]
struct VkCommandBufferAllocateInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    command_pool: VkCommandPool,
    level: u32,
    command_buffer_count: u32,
}

#[repr(C)]
struct VkCommandBufferBeginInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    flags: VkFlags,
    p_inheritance_info: *const c_void,
}

#[repr(C)]
struct VkSubmitInfo {
    s_type: VkStructureType,
    p_next: *const c_void,
    wait_semaphore_count: u32,
    p_wait_semaphores: *const VkSemaphore,
    p_wait_dst_stage_mask: *const VkFlags,
    command_buffer_count: u32,
    p_command_buffers: *const VkCommandBuffer,
    signal_semaphore_count: u32,
    p_signal_semaphores: *const VkSemaphore,
}

// ---------------------------------------------------------------------------
// Vulkan Function Pointer Types
// ---------------------------------------------------------------------------

type PfnVkVoidFunction = unsafe extern "C" fn();

type PfnVkGetInstanceProcAddr =
    unsafe extern "C" fn(instance: VkInstance, p_name: *const c_char) -> Option<PfnVkVoidFunction>;

type PfnVkGetDeviceProcAddr =
    unsafe extern "C" fn(device: VkDevice, p_name: *const c_char) -> Option<PfnVkVoidFunction>;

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

type PfnVkGetPhysicalDeviceMemoryProperties = unsafe extern "C" fn(
    physical_device: VkPhysicalDevice,
    p_memory_properties: *mut VkPhysicalDeviceMemoryProperties,
);

type PfnVkGetPhysicalDeviceQueueFamilyProperties = unsafe extern "C" fn(
    physical_device: VkPhysicalDevice,
    p_queue_family_property_count: *mut u32,
    p_queue_family_properties: *mut VkQueueFamilyProperties,
);

type PfnVkEnumerateDeviceExtensionProperties = unsafe extern "C" fn(
    physical_device: VkPhysicalDevice,
    p_layer_name: *const c_char,
    p_property_count: *mut u32,
    p_properties: *mut VkExtensionProperties,
) -> VkResult;

type PfnVkCreateDevice = unsafe extern "C" fn(
    physical_device: VkPhysicalDevice,
    p_create_info: *const VkDeviceCreateInfo,
    p_allocator: *const c_void,
    p_device: *mut VkDevice,
) -> VkResult;

type PfnVkDestroyDevice = unsafe extern "C" fn(device: VkDevice, p_allocator: *const c_void);

type PfnVkGetDeviceQueue = unsafe extern "C" fn(
    device: VkDevice,
    queue_family_index: u32,
    queue_index: u32,
    p_queue: *mut VkQueue,
);

type PfnVkCreateImage = unsafe extern "C" fn(
    device: VkDevice,
    p_create_info: *const VkImageCreateInfo,
    p_allocator: *const c_void,
    p_image: *mut VkImage,
) -> VkResult;

type PfnVkDestroyImage =
    unsafe extern "C" fn(device: VkDevice, image: VkImage, p_allocator: *const c_void);

type PfnVkGetImageMemoryRequirements = unsafe extern "C" fn(
    device: VkDevice,
    image: VkImage,
    p_memory_requirements: *mut VkMemoryRequirements,
);

type PfnVkAllocateMemory = unsafe extern "C" fn(
    device: VkDevice,
    p_allocate_info: *const VkMemoryAllocateInfo,
    p_allocator: *const c_void,
    p_memory: *mut VkDeviceMemory,
) -> VkResult;

type PfnVkFreeMemory =
    unsafe extern "C" fn(device: VkDevice, memory: VkDeviceMemory, p_allocator: *const c_void);

type PfnVkBindImageMemory = unsafe extern "C" fn(
    device: VkDevice,
    image: VkImage,
    memory: VkDeviceMemory,
    memory_offset: VkDeviceSize,
) -> VkResult;

type PfnVkGetMemoryFdKHR = unsafe extern "C" fn(
    device: VkDevice,
    p_get_fd_info: *const VkMemoryGetFdInfoKHR,
    p_fd: *mut c_int,
) -> VkResult;

type PfnVkCreateShaderModule = unsafe extern "C" fn(
    device: VkDevice,
    p_create_info: *const VkShaderModuleCreateInfo,
    p_allocator: *const c_void,
    p_shader_module: *mut VkShaderModule,
) -> VkResult;

type PfnVkDestroyShaderModule = unsafe extern "C" fn(
    device: VkDevice,
    shader_module: VkShaderModule,
    p_allocator: *const c_void,
);

type PfnVkCreatePipelineLayout = unsafe extern "C" fn(
    device: VkDevice,
    p_create_info: *const VkPipelineLayoutCreateInfo,
    p_allocator: *const c_void,
    p_pipeline_layout: *mut VkPipelineLayout,
) -> VkResult;

type PfnVkDestroyPipelineLayout = unsafe extern "C" fn(
    device: VkDevice,
    pipeline_layout: VkPipelineLayout,
    p_allocator: *const c_void,
);

type PfnVkCreateComputePipelines = unsafe extern "C" fn(
    device: VkDevice,
    pipeline_cache: VkPipelineCache,
    create_info_count: u32,
    p_create_infos: *const VkComputePipelineCreateInfo,
    p_allocator: *const c_void,
    p_pipelines: *mut VkPipeline,
) -> VkResult;

type PfnVkDestroyPipeline =
    unsafe extern "C" fn(device: VkDevice, pipeline: VkPipeline, p_allocator: *const c_void);

type PfnVkCreateCommandPool = unsafe extern "C" fn(
    device: VkDevice,
    p_create_info: *const VkCommandPoolCreateInfo,
    p_allocator: *const c_void,
    p_command_pool: *mut VkCommandPool,
) -> VkResult;

type PfnVkDestroyCommandPool = unsafe extern "C" fn(
    device: VkDevice,
    command_pool: VkCommandPool,
    p_allocator: *const c_void,
);

type PfnVkAllocateCommandBuffers = unsafe extern "C" fn(
    device: VkDevice,
    p_allocate_info: *const VkCommandBufferAllocateInfo,
    p_command_buffers: *mut VkCommandBuffer,
) -> VkResult;

type PfnVkFreeCommandBuffers = unsafe extern "C" fn(
    device: VkDevice,
    command_pool: VkCommandPool,
    command_buffer_count: u32,
    p_command_buffers: *const VkCommandBuffer,
);

type PfnVkBeginCommandBuffer = unsafe extern "C" fn(
    command_buffer: VkCommandBuffer,
    p_begin_info: *const VkCommandBufferBeginInfo,
) -> VkResult;

type PfnVkEndCommandBuffer = unsafe extern "C" fn(command_buffer: VkCommandBuffer) -> VkResult;

type PfnVkCmdBindPipeline = unsafe extern "C" fn(
    command_buffer: VkCommandBuffer,
    pipeline_bind_point: u32,
    pipeline: VkPipeline,
);

type PfnVkCmdPushConstants = unsafe extern "C" fn(
    command_buffer: VkCommandBuffer,
    layout: VkPipelineLayout,
    stage_flags: VkFlags,
    offset: u32,
    size: u32,
    p_values: *const c_void,
);

type PfnVkCmdDispatch = unsafe extern "C" fn(
    command_buffer: VkCommandBuffer,
    group_count_x: u32,
    group_count_y: u32,
    group_count_z: u32,
);

type PfnVkQueueSubmit = unsafe extern "C" fn(
    queue: VkQueue,
    submit_count: u32,
    p_submits: *const VkSubmitInfo,
    fence: VkFence,
) -> VkResult;

type PfnVkQueueWaitIdle = unsafe extern "C" fn(queue: VkQueue) -> VkResult;

// ---------------------------------------------------------------------------
// Embedded Spec-Valid SPIR-V 1.0 Compute Shader
// ---------------------------------------------------------------------------

/// SPIR-V magic number (`0x07230203`).
pub const SPIRV_MAGIC: u32 = 0x0723_0203;
const SPIRV_VERSION_1_0: u32 = 0x0001_0000;

const fn spv_op(word_count: u16, opcode: u16) -> u32 {
    ((word_count as u32) << 16) | (opcode as u32)
}

// SPIR-V opcodes used by `SPIRV_CLEAR_COMPOSITE_WORDS`.
const SPV_OP_MEMORY_MODEL: u16 = 14;
const SPV_OP_ENTRY_POINT: u16 = 15;
const SPV_OP_EXECUTION_MODE: u16 = 16;
const SPV_OP_CAPABILITY: u16 = 17;
const SPV_OP_TYPE_VOID: u16 = 19;
const SPV_OP_TYPE_INT: u16 = 21;
const SPV_OP_TYPE_STRUCT: u16 = 30;
const SPV_OP_TYPE_POINTER: u16 = 32;
const SPV_OP_TYPE_FUNCTION: u16 = 33;
const SPV_OP_FUNCTION: u16 = 54;
const SPV_OP_FUNCTION_END: u16 = 56;
const SPV_OP_VARIABLE: u16 = 59;
const SPV_OP_DECORATE: u16 = 71;
const SPV_OP_MEMBER_DECORATE: u16 = 72;
const SPV_OP_LABEL: u16 = 248;
const SPV_OP_RETURN: u16 = 253;

// SPIR-V enum operands.
const SPV_CAPABILITY_SHADER: u32 = 1;
const SPV_ADDRESSING_MODEL_LOGICAL: u32 = 0;
const SPV_MEMORY_MODEL_GLSL450: u32 = 1;
const SPV_EXECUTION_MODEL_GLCOMPUTE: u32 = 5;
const SPV_EXECUTION_MODE_LOCAL_SIZE: u32 = 17;
const SPV_DECORATION_BLOCK: u32 = 2;
const SPV_DECORATION_OFFSET: u32 = 35;
const SPV_STORAGE_CLASS_PUSH_CONSTANT: u32 = 9;
const SPV_FUNCTION_CONTROL_NONE: u32 = 0;

// Result IDs for the embedded compute shader.
const ID_MAIN: u32 = 1;
const ID_VOID: u32 = 2;
const ID_FN_VOID: u32 = 3;
const ID_U32: u32 = 4;
const ID_PUSH_STRUCT: u32 = 5;
const ID_PTR_PUSH: u32 = 6;
const ID_VAR_PUSH: u32 = 7;
const ID_ENTRY_LABEL: u32 = 8;
const SPIRV_ID_BOUND: u32 = 9;

/// Push-constant payload layout matching `SPIRV_CLEAR_COMPOSITE_WORDS` (20 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClearCompositePushConstants {
    pub rect_x: u32,
    pub rect_y: u32,
    pub rect_w: u32,
    pub rect_h: u32,
    pub color_rgba: u32,
}

/// Embedded spec-valid SPIR-V 1.0 compute shader (`GLCompute`, `LocalSize(16, 16, 1)`)
/// declaring a `PushConstant` block for `(rect_x, rect_y, rect_w, rect_h, color_rgba)`.
pub const SPIRV_CLEAR_COMPOSITE_WORDS: &[u32] = &[
    // 5-word SPIR-V 1.0 header
    SPIRV_MAGIC,
    SPIRV_VERSION_1_0,
    0x0000_0000, // Generator magic (unregistered)
    SPIRV_ID_BOUND,
    0x0000_0000, // Instruction schema (reserved = 0)
    // OpCapability Shader
    spv_op(2, SPV_OP_CAPABILITY),
    SPV_CAPABILITY_SHADER,
    // OpMemoryModel Logical GLSL450
    spv_op(3, SPV_OP_MEMORY_MODEL),
    SPV_ADDRESSING_MODEL_LOGICAL,
    SPV_MEMORY_MODEL_GLSL450,
    // OpEntryPoint GLCompute %main "main"
    spv_op(5, SPV_OP_ENTRY_POINT),
    SPV_EXECUTION_MODEL_GLCOMPUTE,
    ID_MAIN,
    0x6E69_616D, // "main" in UTF-8 little-endian
    0x0000_0000, // NUL terminator word
    // OpExecutionMode %main LocalSize 16 16 1
    spv_op(6, SPV_OP_EXECUTION_MODE),
    ID_MAIN,
    SPV_EXECUTION_MODE_LOCAL_SIZE,
    16,
    16,
    1,
    // OpDecorate %PushStruct Block
    spv_op(3, SPV_OP_DECORATE),
    ID_PUSH_STRUCT,
    SPV_DECORATION_BLOCK,
    // OpMemberDecorate %PushStruct 0..4 Offset 0..16
    spv_op(5, SPV_OP_MEMBER_DECORATE),
    ID_PUSH_STRUCT,
    0,
    SPV_DECORATION_OFFSET,
    0,
    spv_op(5, SPV_OP_MEMBER_DECORATE),
    ID_PUSH_STRUCT,
    1,
    SPV_DECORATION_OFFSET,
    4,
    spv_op(5, SPV_OP_MEMBER_DECORATE),
    ID_PUSH_STRUCT,
    2,
    SPV_DECORATION_OFFSET,
    8,
    spv_op(5, SPV_OP_MEMBER_DECORATE),
    ID_PUSH_STRUCT,
    3,
    SPV_DECORATION_OFFSET,
    12,
    spv_op(5, SPV_OP_MEMBER_DECORATE),
    ID_PUSH_STRUCT,
    4,
    SPV_DECORATION_OFFSET,
    16,
    // Types & push-constant variable
    spv_op(2, SPV_OP_TYPE_VOID),
    ID_VOID,
    spv_op(3, SPV_OP_TYPE_FUNCTION),
    ID_FN_VOID,
    ID_VOID,
    spv_op(4, SPV_OP_TYPE_INT),
    ID_U32,
    32,
    0,
    spv_op(7, SPV_OP_TYPE_STRUCT),
    ID_PUSH_STRUCT,
    ID_U32,
    ID_U32,
    ID_U32,
    ID_U32,
    ID_U32,
    spv_op(4, SPV_OP_TYPE_POINTER),
    ID_PTR_PUSH,
    SPV_STORAGE_CLASS_PUSH_CONSTANT,
    ID_PUSH_STRUCT,
    spv_op(4, SPV_OP_VARIABLE),
    ID_PTR_PUSH,
    ID_VAR_PUSH,
    SPV_STORAGE_CLASS_PUSH_CONSTANT,
    // %main = OpFunction %void None %fn_void
    spv_op(5, SPV_OP_FUNCTION),
    ID_VOID,
    ID_MAIN,
    SPV_FUNCTION_CONTROL_NONE,
    ID_FN_VOID,
    spv_op(2, SPV_OP_LABEL),
    ID_ENTRY_LABEL,
    spv_op(1, SPV_OP_RETURN),
    spv_op(1, SPV_OP_FUNCTION_END),
];

/// Validates a SPIR-V module's 5-word header and instruction word-count framing.
pub fn validate_spirv_header(words: &[u32]) -> bool {
    if words.len() < 5 {
        return false;
    }
    if words[0] != SPIRV_MAGIC {
        return false;
    }
    let version = words[1];
    // High byte and low byte must be zero; major version must be >= 1.
    if (version & 0xFF00_00FF) != 0 || ((version >> 16) & 0xFF) < 1 {
        return false;
    }
    // Bound must be strictly positive; reserved schema word must be 0.
    if words[3] == 0 || words[4] != 0 {
        return false;
    }

    // Verify every instruction's word-count framing reaches the exact end of the buffer.
    let mut idx = 5usize;
    while idx < words.len() {
        let word_count = (words[idx] >> 16) as usize;
        if word_count == 0 || idx + word_count > words.len() {
            return false;
        }
        idx += word_count;
    }
    idx == words.len()
}

// ---------------------------------------------------------------------------
// Public Engine Info & DMA-BUF Surface Types
// ---------------------------------------------------------------------------

/// Summary of the initialized headless Vulkan physical device and capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VkEngineInfo {
    pub device_name: String,
    pub api_version: u32,
    pub supports_dmabuf_export: bool,
    pub compute_queue_family: u32,
}

/// Exported Vulkan linear image backed by a Linux DMA-BUF file descriptor.
///
/// The `dma_buf_fd` can be imported directly into DRM/KMS via
/// `DrmDevice::import_dmabuf_fb` for zero-copy scanout. All Vulkan resources
/// and the file descriptor are released cleanly on `Drop`.
pub struct VkDmaBufImage {
    pub dma_buf_fd: i32,
    pub width: u32,
    pub height: u32,
    pub format: u32,
    pub size_bytes: u64,
    image: VkImage,
    memory: VkDeviceMemory,
    ctx: Arc<VkContext>,
}

/// Alias for [`VkDmaBufImage`] representing a DMA-BUF exportable surface.
pub type VkDmaBufSurface = VkDmaBufImage;

impl Drop for VkDmaBufImage {
    fn drop(&mut self) {
        if self.dma_buf_fd >= 0 {
            unsafe {
                let _ = close(self.dma_buf_fd);
            }
            self.dma_buf_fd = -1;
        }
        if self.image != VK_NULL_HANDLE {
            unsafe {
                (self.ctx.dev.destroy_image)(self.ctx.device, self.image, ptr::null());
            }
            self.image = VK_NULL_HANDLE;
        }
        if self.memory != VK_NULL_HANDLE {
            unsafe {
                (self.ctx.dev.free_memory)(self.ctx.device, self.memory, ptr::null());
            }
            self.memory = VK_NULL_HANDLE;
        }
    }
}

// ---------------------------------------------------------------------------
// Internal RAII Vulkan Context & Function Tables
// ---------------------------------------------------------------------------

struct VkLib {
    handle: *mut c_void,
}

impl VkLib {
    fn load(candidates: &[&str]) -> Result<Self, String> {
        let mut errors = Vec::new();
        for &path in candidates {
            let Ok(c_path) = CString::new(path) else {
                continue;
            };
            let handle = unsafe { dlopen(c_path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
            if !handle.is_null() {
                return Ok(Self { handle });
            }
            let err = unsafe {
                let raw = dlerror();
                if raw.is_null() {
                    "unknown dlopen error".to_string()
                } else {
                    CStr::from_ptr(raw).to_string_lossy().into_owned()
                }
            };
            errors.push(format!("{path}: {err}"));
        }
        Err(format!(
            "failed to load Vulkan loader ({})",
            errors.join("; ")
        ))
    }

    fn get_instance_proc_addr(&self) -> Result<PfnVkGetInstanceProcAddr, String> {
        let sym = unsafe {
            dlsym(
                self.handle,
                b"vkGetInstanceProcAddr\0".as_ptr() as *const c_char,
            )
        };
        if sym.is_null() {
            return Err("dlsym(vkGetInstanceProcAddr) returned NULL".to_string());
        }
        Ok(unsafe { mem::transmute::<*mut c_void, PfnVkGetInstanceProcAddr>(sym) })
    }
}

impl Drop for VkLib {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                let _ = dlclose(self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}

struct InstanceFns {
    destroy_instance: PfnVkDestroyInstance,
    get_physical_device_memory_properties: PfnVkGetPhysicalDeviceMemoryProperties,
}

struct DeviceFns {
    destroy_device: PfnVkDestroyDevice,
    create_image: PfnVkCreateImage,
    destroy_image: PfnVkDestroyImage,
    get_image_memory_requirements: PfnVkGetImageMemoryRequirements,
    allocate_memory: PfnVkAllocateMemory,
    free_memory: PfnVkFreeMemory,
    bind_image_memory: PfnVkBindImageMemory,
    get_memory_fd_khr: Option<PfnVkGetMemoryFdKHR>,
    destroy_shader_module: PfnVkDestroyShaderModule,
    destroy_pipeline_layout: PfnVkDestroyPipelineLayout,
    destroy_pipeline: PfnVkDestroyPipeline,
    destroy_command_pool: PfnVkDestroyCommandPool,
    allocate_command_buffers: PfnVkAllocateCommandBuffers,
    free_command_buffers: PfnVkFreeCommandBuffers,
    begin_command_buffer: PfnVkBeginCommandBuffer,
    end_command_buffer: PfnVkEndCommandBuffer,
    cmd_bind_pipeline: PfnVkCmdBindPipeline,
    cmd_push_constants: PfnVkCmdPushConstants,
    cmd_dispatch: PfnVkCmdDispatch,
    queue_submit: PfnVkQueueSubmit,
    queue_wait_idle: PfnVkQueueWaitIdle,
}

struct VkContext {
    // Field drop order is significant: Vulkan children are destroyed in `Drop`
    // before `_lib` is `dlclose`d.
    instance: VkInstance,
    physical_device: VkPhysicalDevice,
    device: VkDevice,
    compute_queue: VkQueue,
    command_pool: VkCommandPool,
    shader_module: VkShaderModule,
    pipeline_layout: VkPipelineLayout,
    compute_pipeline: VkPipeline,
    inst: InstanceFns,
    dev: DeviceFns,
    _lib: VkLib,
}

impl Drop for VkContext {
    fn drop(&mut self) {
        unsafe {
            if !self.compute_queue.is_null() {
                let _ = (self.dev.queue_wait_idle)(self.compute_queue);
            }
            if self.compute_pipeline != VK_NULL_HANDLE {
                (self.dev.destroy_pipeline)(self.device, self.compute_pipeline, ptr::null());
            }
            if self.pipeline_layout != VK_NULL_HANDLE {
                (self.dev.destroy_pipeline_layout)(self.device, self.pipeline_layout, ptr::null());
            }
            if self.shader_module != VK_NULL_HANDLE {
                (self.dev.destroy_shader_module)(self.device, self.shader_module, ptr::null());
            }
            if self.command_pool != VK_NULL_HANDLE {
                (self.dev.destroy_command_pool)(self.device, self.command_pool, ptr::null());
            }
            if !self.device.is_null() {
                (self.dev.destroy_device)(self.device, ptr::null());
            }
            if !self.instance.is_null() {
                (self.inst.destroy_instance)(self.instance, ptr::null());
            }
        }
    }
}

unsafe fn load_instance_fn<T>(
    get_proc: PfnVkGetInstanceProcAddr,
    instance: VkInstance,
    name: &[u8],
) -> Result<T, String> {
    let raw = get_proc(instance, name.as_ptr() as *const c_char).ok_or_else(|| {
        let label = CStr::from_bytes_with_nul(name)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "<invalid>".to_string());
        format!("missing Vulkan instance symbol: {label}")
    })?;
    Ok(mem::transmute_copy(&raw))
}

unsafe fn load_device_fn<T>(
    get_proc: PfnVkGetDeviceProcAddr,
    device: VkDevice,
    name: &[u8],
) -> Result<T, String> {
    let raw = get_proc(device, name.as_ptr() as *const c_char).ok_or_else(|| {
        let label = CStr::from_bytes_with_nul(name)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "<invalid>".to_string());
        format!("missing Vulkan device symbol: {label}")
    })?;
    Ok(mem::transmute_copy(&raw))
}

fn c_char_buf_to_string(buf: &[c_char]) -> String {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let bytes: Vec<u8> = buf[..len].iter().map(|&b| b as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

// ---------------------------------------------------------------------------
// Headless Vulkan 1.3 Compute & DMA-BUF Engine
// ---------------------------------------------------------------------------

/// Pure-Rust headless Vulkan 1.3 compute engine with DMA-BUF zero-copy export.
pub struct VkHeadlessEngine {
    info: VkEngineInfo,
    ctx: Arc<VkContext>,
}

impl VkHeadlessEngine {
    /// Initializes a headless Vulkan 1.3 (with 1.1 fallback) compute engine.
    ///
    /// Probes [`VULKAN_LOADER_CANDIDATES`] in priority order, prefers an Adreno
    /// or hardware GPU with a compute queue family, enables
    /// `VK_KHR_external_memory_fd` + `VK_EXT_external_memory_dma_buf` when
    /// advertised, and compiles [`SPIRV_CLEAR_COMPOSITE_WORDS`] into a compute
    /// pipeline. Never panics if Vulkan is unavailable.
    pub fn try_init() -> Result<Self, String> {
        Self::try_init_with_candidates(VULKAN_LOADER_CANDIDATES)
    }

    fn try_init_with_candidates(candidates: &[&str]) -> Result<Self, String> {
        if !validate_spirv_header(SPIRV_CLEAR_COMPOSITE_WORDS) {
            return Err("embedded SPIR-V compute shader failed header validation".to_string());
        }

        let lib = VkLib::load(candidates)?;
        let get_instance_proc_addr = lib.get_instance_proc_addr()?;

        let create_instance: PfnVkCreateInstance = unsafe {
            load_instance_fn(
                get_instance_proc_addr,
                ptr::null_mut(),
                b"vkCreateInstance\0",
            )?
        };

        let app_name = b"pulih-recovery\0";
        let engine_name = b"pulih-vk-engine\0";

        let mut instance: VkInstance = ptr::null_mut();
        let mut last_res = VK_ERROR_INCOMPATIBLE_DRIVER;
        for &target_api in &[VK_API_VERSION_1_3, VK_API_VERSION_1_1] {
            let app_info = VkApplicationInfo {
                s_type: VK_STRUCTURE_TYPE_APPLICATION_INFO,
                p_next: ptr::null(),
                p_application_name: app_name.as_ptr() as *const c_char,
                application_version: 1,
                p_engine_name: engine_name.as_ptr() as *const c_char,
                engine_version: 1,
                api_version: target_api,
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
            last_res = unsafe { create_instance(&create_info, ptr::null(), &mut instance) };
            if last_res == VK_SUCCESS && !instance.is_null() {
                break;
            }
            if last_res != VK_ERROR_INCOMPATIBLE_DRIVER {
                break;
            }
        }
        if last_res != VK_SUCCESS || instance.is_null() {
            return Err(format!("vkCreateInstance failed with VkResult({last_res})"));
        }

        let destroy_instance: PfnVkDestroyInstance = match unsafe {
            load_instance_fn(get_instance_proc_addr, instance, b"vkDestroyInstance\0")
        } {
            Ok(f) => f,
            Err(e) => return Err(e),
        };

        // Guard ensures `instance` is destroyed if any subsequent init step fails.
        struct InstanceGuard {
            instance: VkInstance,
            destroy: PfnVkDestroyInstance,
        }
        impl Drop for InstanceGuard {
            fn drop(&mut self) {
                if !self.instance.is_null() {
                    unsafe {
                        (self.destroy)(self.instance, ptr::null());
                    }
                }
            }
        }
        let mut inst_guard = InstanceGuard {
            instance,
            destroy: destroy_instance,
        };

        let enumerate_physical_devices: PfnVkEnumeratePhysicalDevices = unsafe {
            load_instance_fn(
                get_instance_proc_addr,
                instance,
                b"vkEnumeratePhysicalDevices\0",
            )?
        };
        let get_physical_device_properties: PfnVkGetPhysicalDeviceProperties = unsafe {
            load_instance_fn(
                get_instance_proc_addr,
                instance,
                b"vkGetPhysicalDeviceProperties\0",
            )?
        };
        let get_physical_device_memory_properties: PfnVkGetPhysicalDeviceMemoryProperties = unsafe {
            load_instance_fn(
                get_instance_proc_addr,
                instance,
                b"vkGetPhysicalDeviceMemoryProperties\0",
            )?
        };
        let get_physical_device_queue_family_properties: PfnVkGetPhysicalDeviceQueueFamilyProperties = unsafe {
            load_instance_fn(
                get_instance_proc_addr,
                instance,
                b"vkGetPhysicalDeviceQueueFamilyProperties\0",
            )?
        };
        let enumerate_device_extension_properties: PfnVkEnumerateDeviceExtensionProperties = unsafe {
            load_instance_fn(
                get_instance_proc_addr,
                instance,
                b"vkEnumerateDeviceExtensionProperties\0",
            )?
        };
        let create_device: PfnVkCreateDevice = unsafe {
            load_instance_fn(get_instance_proc_addr, instance, b"vkCreateDevice\0")?
        };
        let get_device_proc_addr: PfnVkGetDeviceProcAddr = unsafe {
            load_instance_fn(get_instance_proc_addr, instance, b"vkGetDeviceProcAddr\0")?
        };

        // Enumerate physical devices.
        let mut dev_count: u32 = 0;
        let res = unsafe { enumerate_physical_devices(instance, &mut dev_count, ptr::null_mut()) };
        if (res != VK_SUCCESS && res != VK_INCOMPLETE) || dev_count == 0 {
            return Err(format!(
                "no Vulkan physical devices found (VkResult={res}, count={dev_count})"
            ));
        }
        let mut phys_devices = vec![ptr::null_mut(); dev_count as usize];
        let res =
            unsafe { enumerate_physical_devices(instance, &mut dev_count, phys_devices.as_mut_ptr()) };
        if res != VK_SUCCESS && res != VK_INCOMPLETE {
            return Err(format!("vkEnumeratePhysicalDevices failed (VkResult={res})"));
        }
        phys_devices.truncate(dev_count as usize);

        // Select best physical device with a compute queue (preferring Adreno / HW GPU).
        let mut chosen: Option<(VkPhysicalDevice, String, u32, u32, u32)> = None;
        for phys in phys_devices {
            let mut props = VkPhysicalDevicePropertiesBuf::zeroed();
            unsafe { get_physical_device_properties(phys, &mut props) };
            let name = c_char_buf_to_string(&props.device_name);

            let mut q_count: u32 = 0;
            unsafe {
                get_physical_device_queue_family_properties(phys, &mut q_count, ptr::null_mut());
            }
            if q_count == 0 {
                continue;
            }
            let mut q_props = vec![VkQueueFamilyProperties::zeroed(); q_count as usize];
            unsafe {
                get_physical_device_queue_family_properties(
                    phys,
                    &mut q_count,
                    q_props.as_mut_ptr(),
                );
            }
            let compute_family = q_props
                .iter()
                .enumerate()
                .find(|(_, q)| q.queue_count > 0 && (q.queue_flags & VK_QUEUE_COMPUTE_BIT) != 0)
                .map(|(idx, _)| idx as u32);
            let Some(queue_family) = compute_family else {
                continue;
            };

            let mut score: u32 = 1;
            if name.to_ascii_lowercase().contains("adreno") {
                score += 100;
            }
            if props.device_type == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU
                || props.device_type == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU
            {
                score += 20;
            }

            if chosen
                .as_ref()
                .map(|(_, _, _, _, best)| score > *best)
                .unwrap_or(true)
            {
                chosen = Some((phys, name, props.api_version, queue_family, score));
            }
        }

        let (physical_device, device_name, api_version, compute_queue_family, _) = chosen
            .ok_or_else(|| "no Vulkan physical device exposes a compute queue family".to_string())?;

        // Check DMA-BUF export extensions.
        let mut ext_count: u32 = 0;
        let mut has_ext_mem_fd = false;
        let mut has_ext_mem_dmabuf = false;
        let ext_res = unsafe {
            enumerate_device_extension_properties(
                physical_device,
                ptr::null(),
                &mut ext_count,
                ptr::null_mut(),
            )
        };
        if (ext_res == VK_SUCCESS || ext_res == VK_INCOMPLETE) && ext_count > 0 {
            let mut exts = vec![VkExtensionProperties::zeroed(); ext_count as usize];
            let ext_res = unsafe {
                enumerate_device_extension_properties(
                    physical_device,
                    ptr::null(),
                    &mut ext_count,
                    exts.as_mut_ptr(),
                )
            };
            if ext_res == VK_SUCCESS || ext_res == VK_INCOMPLETE {
                for ext in &exts[..ext_count as usize] {
                    let name = c_char_buf_to_string(&ext.extension_name);
                    if name == EXT_KHR_EXTERNAL_MEMORY_FD {
                        has_ext_mem_fd = true;
                    } else if name == EXT_EXT_EXTERNAL_MEMORY_DMA_BUF {
                        has_ext_mem_dmabuf = true;
                    }
                }
            }
        }

        let mut enabled_ext_cstrings: Vec<CString> = Vec::new();
        if has_ext_mem_fd && has_ext_mem_dmabuf {
            enabled_ext_cstrings.push(CString::new(EXT_KHR_EXTERNAL_MEMORY_FD).unwrap());
            enabled_ext_cstrings.push(CString::new(EXT_EXT_EXTERNAL_MEMORY_DMA_BUF).unwrap());
        }
        let enabled_ext_ptrs: Vec<*const c_char> =
            enabled_ext_cstrings.iter().map(|s| s.as_ptr()).collect();

        // Create logical device with single compute queue.
        let queue_priority: f32 = 1.0;
        let queue_create_info = VkDeviceQueueCreateInfo {
            s_type: VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            queue_family_index: compute_queue_family,
            queue_count: 1,
            p_queue_priorities: &queue_priority,
        };
        let device_create_info = VkDeviceCreateInfo {
            s_type: VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            queue_create_info_count: 1,
            p_queue_create_infos: &queue_create_info,
            enabled_layer_count: 0,
            pp_enabled_layer_names: ptr::null(),
            enabled_extension_count: enabled_ext_ptrs.len() as u32,
            pp_enabled_extension_names: if enabled_ext_ptrs.is_empty() {
                ptr::null()
            } else {
                enabled_ext_ptrs.as_ptr()
            },
            p_enabled_features: ptr::null(),
        };
        let mut device: VkDevice = ptr::null_mut();
        let res =
            unsafe { create_device(physical_device, &device_create_info, ptr::null(), &mut device) };
        if res != VK_SUCCESS || device.is_null() {
            return Err(format!("vkCreateDevice failed with VkResult({res})"));
        }

        // Resolve device entry points.
        let destroy_device: PfnVkDestroyDevice =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkDestroyDevice\0")? };
        let get_device_queue: PfnVkGetDeviceQueue =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkGetDeviceQueue\0")? };
        let create_image: PfnVkCreateImage =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkCreateImage\0")? };
        let destroy_image: PfnVkDestroyImage =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkDestroyImage\0")? };
        let get_image_memory_requirements: PfnVkGetImageMemoryRequirements = unsafe {
            load_device_fn(
                get_device_proc_addr,
                device,
                b"vkGetImageMemoryRequirements\0",
            )?
        };
        let allocate_memory: PfnVkAllocateMemory =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkAllocateMemory\0")? };
        let free_memory: PfnVkFreeMemory =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkFreeMemory\0")? };
        let bind_image_memory: PfnVkBindImageMemory =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkBindImageMemory\0")? };
        let get_memory_fd_khr: Option<PfnVkGetMemoryFdKHR> = if has_ext_mem_fd && has_ext_mem_dmabuf
        {
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkGetMemoryFdKHR\0").ok() }
        } else {
            None
        };
        let create_shader_module: PfnVkCreateShaderModule =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkCreateShaderModule\0")? };
        let destroy_shader_module: PfnVkDestroyShaderModule =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkDestroyShaderModule\0")? };
        let create_pipeline_layout: PfnVkCreatePipelineLayout =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkCreatePipelineLayout\0")? };
        let destroy_pipeline_layout: PfnVkDestroyPipelineLayout =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkDestroyPipelineLayout\0")? };
        let create_compute_pipelines: PfnVkCreateComputePipelines = unsafe {
            load_device_fn(get_device_proc_addr, device, b"vkCreateComputePipelines\0")?
        };
        let destroy_pipeline: PfnVkDestroyPipeline =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkDestroyPipeline\0")? };
        let create_command_pool: PfnVkCreateCommandPool =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkCreateCommandPool\0")? };
        let destroy_command_pool: PfnVkDestroyCommandPool =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkDestroyCommandPool\0")? };
        let allocate_command_buffers: PfnVkAllocateCommandBuffers = unsafe {
            load_device_fn(get_device_proc_addr, device, b"vkAllocateCommandBuffers\0")?
        };
        let free_command_buffers: PfnVkFreeCommandBuffers =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkFreeCommandBuffers\0")? };
        let begin_command_buffer: PfnVkBeginCommandBuffer =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkBeginCommandBuffer\0")? };
        let end_command_buffer: PfnVkEndCommandBuffer =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkEndCommandBuffer\0")? };
        let cmd_bind_pipeline: PfnVkCmdBindPipeline =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkCmdBindPipeline\0")? };
        let cmd_push_constants: PfnVkCmdPushConstants =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkCmdPushConstants\0")? };
        let cmd_dispatch: PfnVkCmdDispatch =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkCmdDispatch\0")? };
        let queue_submit: PfnVkQueueSubmit =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkQueueSubmit\0")? };
        let queue_wait_idle: PfnVkQueueWaitIdle =
            unsafe { load_device_fn(get_device_proc_addr, device, b"vkQueueWaitIdle\0")? };

        let mut compute_queue: VkQueue = ptr::null_mut();
        unsafe { get_device_queue(device, compute_queue_family, 0, &mut compute_queue) };

        // Transfer ownership of `instance` and `device` into `VkContext` so any
        // error during pool/shader/pipeline creation cleans up cleanly via `Drop`.
        inst_guard.instance = ptr::null_mut();
        let mut ctx = VkContext {
            instance,
            physical_device,
            device,
            compute_queue,
            command_pool: VK_NULL_HANDLE,
            shader_module: VK_NULL_HANDLE,
            pipeline_layout: VK_NULL_HANDLE,
            compute_pipeline: VK_NULL_HANDLE,
            inst: InstanceFns {
                destroy_instance,
                get_physical_device_memory_properties,
            },
            dev: DeviceFns {
                destroy_device,
                create_image,
                destroy_image,
                get_image_memory_requirements,
                allocate_memory,
                free_memory,
                bind_image_memory,
                get_memory_fd_khr,
                destroy_shader_module,
                destroy_pipeline_layout,
                destroy_pipeline,
                destroy_command_pool,
                allocate_command_buffers,
                free_command_buffers,
                begin_command_buffer,
                end_command_buffer,
                cmd_bind_pipeline,
                cmd_push_constants,
                cmd_dispatch,
                queue_submit,
                queue_wait_idle,
            },
            _lib: lib,
        };

        // Create command pool for compute submissions.
        let pool_info = VkCommandPoolCreateInfo {
            s_type: VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
            p_next: ptr::null(),
            flags: VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
            queue_family_index: compute_queue_family,
        };
        let res = unsafe {
            create_command_pool(ctx.device, &pool_info, ptr::null(), &mut ctx.command_pool)
        };
        if res != VK_SUCCESS {
            return Err(format!("vkCreateCommandPool failed with VkResult({res})"));
        }

        // Create shader module from embedded SPIR-V bytecode.
        let shader_info = VkShaderModuleCreateInfo {
            s_type: VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            code_size: mem::size_of_val(SPIRV_CLEAR_COMPOSITE_WORDS),
            p_code: SPIRV_CLEAR_COMPOSITE_WORDS.as_ptr(),
        };
        let res = unsafe {
            create_shader_module(
                ctx.device,
                &shader_info,
                ptr::null(),
                &mut ctx.shader_module,
            )
        };
        if res != VK_SUCCESS {
            return Err(format!("vkCreateShaderModule failed with VkResult({res})"));
        }

        // Create pipeline layout with push constants matching ClearCompositePushConstants.
        let push_range = VkPushConstantRange {
            stage_flags: VK_SHADER_STAGE_COMPUTE_BIT,
            offset: 0,
            size: mem::size_of::<ClearCompositePushConstants>() as u32,
        };
        let layout_info = VkPipelineLayoutCreateInfo {
            s_type: VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            set_layout_count: 0,
            p_set_layouts: ptr::null(),
            push_constant_range_count: 1,
            p_push_constant_ranges: &push_range,
        };
        let res = unsafe {
            create_pipeline_layout(
                ctx.device,
                &layout_info,
                ptr::null(),
                &mut ctx.pipeline_layout,
            )
        };
        if res != VK_SUCCESS {
            return Err(format!(
                "vkCreatePipelineLayout failed with VkResult({res})"
            ));
        }

        // Compile compute pipeline.
        let entry_name = b"main\0";
        let pipeline_info = VkComputePipelineCreateInfo {
            s_type: VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
            p_next: ptr::null(),
            flags: 0,
            stage: VkPipelineShaderStageCreateInfo {
                s_type: VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
                p_next: ptr::null(),
                flags: 0,
                stage: VK_SHADER_STAGE_COMPUTE_BIT,
                module: ctx.shader_module,
                p_name: entry_name.as_ptr() as *const c_char,
                p_specialization_info: ptr::null(),
            },
            layout: ctx.pipeline_layout,
            base_pipeline_handle: VK_NULL_HANDLE,
            base_pipeline_index: -1,
        };
        let res = unsafe {
            create_compute_pipelines(
                ctx.device,
                VK_NULL_HANDLE,
                1,
                &pipeline_info,
                ptr::null(),
                &mut ctx.compute_pipeline,
            )
        };
        if res != VK_SUCCESS {
            return Err(format!(
                "vkCreateComputePipelines failed with VkResult({res})"
            ));
        }

        let supports_dmabuf_export = ctx.dev.get_memory_fd_khr.is_some();
        Ok(Self {
            info: VkEngineInfo {
                device_name,
                api_version,
                supports_dmabuf_export,
                compute_queue_family,
            },
            ctx: Arc::new(ctx),
        })
    }

    /// Returns static metadata about the initialized Vulkan device and queue.
    pub fn info(&self) -> &VkEngineInfo {
        &self.info
    }

    /// Allocates a linear `VK_FORMAT_B8G8R8A8_UNORM` image and exports it as a
    /// Linux DMA-BUF fd via `vkGetMemoryFdKHR` (`VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT`).
    pub fn create_dmabuf_image(&self, width: u32, height: u32) -> Result<VkDmaBufImage, String> {
        if width == 0 || height == 0 {
            return Err(format!(
                "invalid DMA-BUF image dimensions: {width}x{height}"
            ));
        }
        let get_memory_fd_khr = self.ctx.dev.get_memory_fd_khr.ok_or_else(|| {
            "Vulkan device does not support VK_KHR_external_memory_fd + VK_EXT_external_memory_dma_buf"
                .to_string()
        })?;

        let ext_img_info = VkExternalMemoryImageCreateInfo {
            s_type: VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
            p_next: ptr::null(),
            handle_types: VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
        };
        let img_info = VkImageCreateInfo {
            s_type: VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
            p_next: (&ext_img_info as *const VkExternalMemoryImageCreateInfo).cast(),
            flags: 0,
            image_type: VK_IMAGE_TYPE_2D,
            format: VK_FORMAT_B8G8R8A8_UNORM,
            extent: VkExtent3D {
                width,
                height,
                depth: 1,
            },
            mip_levels: 1,
            array_layers: 1,
            samples: VK_SAMPLE_COUNT_1_BIT,
            tiling: VK_IMAGE_TILING_LINEAR,
            usage: VK_IMAGE_USAGE_TRANSFER_SRC_BIT
                | VK_IMAGE_USAGE_TRANSFER_DST_BIT
                | VK_IMAGE_USAGE_STORAGE_BIT,
            sharing_mode: VK_SHARING_MODE_EXCLUSIVE,
            queue_family_index_count: 0,
            p_queue_family_indices: ptr::null(),
            initial_layout: VK_IMAGE_LAYOUT_UNDEFINED,
        };

        let mut image: VkImage = VK_NULL_HANDLE;
        let res = unsafe {
            (self.ctx.dev.create_image)(self.ctx.device, &img_info, ptr::null(), &mut image)
        };
        if res != VK_SUCCESS || image == VK_NULL_HANDLE {
            return Err(format!("vkCreateImage failed with VkResult({res})"));
        }

        let mut reqs = VkMemoryRequirements {
            size: 0,
            alignment: 0,
            memory_type_bits: 0,
        };
        unsafe {
            (self.ctx.dev.get_image_memory_requirements)(self.ctx.device, image, &mut reqs);
        }

        let mem_type_index = match self.find_memory_type(reqs.memory_type_bits) {
            Ok(idx) => idx,
            Err(e) => {
                unsafe { (self.ctx.dev.destroy_image)(self.ctx.device, image, ptr::null()) };
                return Err(e);
            }
        };

        let export_info = VkExportMemoryAllocateInfo {
            s_type: VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO,
            p_next: ptr::null(),
            handle_types: VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
        };
        let alloc_info = VkMemoryAllocateInfo {
            s_type: VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
            p_next: (&export_info as *const VkExportMemoryAllocateInfo).cast(),
            allocation_size: reqs.size,
            memory_type_index: mem_type_index,
        };

        let mut memory: VkDeviceMemory = VK_NULL_HANDLE;
        let res = unsafe {
            (self.ctx.dev.allocate_memory)(self.ctx.device, &alloc_info, ptr::null(), &mut memory)
        };
        if res != VK_SUCCESS || memory == VK_NULL_HANDLE {
            unsafe { (self.ctx.dev.destroy_image)(self.ctx.device, image, ptr::null()) };
            return Err(format!("vkAllocateMemory failed with VkResult({res})"));
        }

        let res = unsafe { (self.ctx.dev.bind_image_memory)(self.ctx.device, image, memory, 0) };
        if res != VK_SUCCESS {
            unsafe {
                (self.ctx.dev.free_memory)(self.ctx.device, memory, ptr::null());
                (self.ctx.dev.destroy_image)(self.ctx.device, image, ptr::null());
            }
            return Err(format!("vkBindImageMemory failed with VkResult({res})"));
        }

        let fd_info = VkMemoryGetFdInfoKHR {
            s_type: VK_STRUCTURE_TYPE_MEMORY_GET_FD_INFO_KHR,
            p_next: ptr::null(),
            memory,
            handle_type: VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
        };
        let mut dma_buf_fd: c_int = -1;
        let res = unsafe { get_memory_fd_khr(self.ctx.device, &fd_info, &mut dma_buf_fd) };
        if res != VK_SUCCESS || dma_buf_fd < 0 {
            unsafe {
                (self.ctx.dev.free_memory)(self.ctx.device, memory, ptr::null());
                (self.ctx.dev.destroy_image)(self.ctx.device, image, ptr::null());
            }
            return Err(format!(
                "vkGetMemoryFdKHR(DMA_BUF) failed with VkResult({res})"
            ));
        }

        Ok(VkDmaBufImage {
            dma_buf_fd,
            width,
            height,
            format: VK_FORMAT_B8G8R8A8_UNORM,
            size_bytes: reqs.size,
            image,
            memory,
            ctx: Arc::clone(&self.ctx),
        })
    }

    /// Dispatches the embedded `SPIRV_CLEAR_COMPOSITE_WORDS` compute pipeline on
    /// the compute queue and waits for completion via `vkQueueWaitIdle`.
    pub fn dispatch_clear_composite(
        &self,
        push: ClearCompositePushConstants,
    ) -> Result<(), String> {
        let alloc_info = VkCommandBufferAllocateInfo {
            s_type: VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
            p_next: ptr::null(),
            command_pool: self.ctx.command_pool,
            level: VK_COMMAND_BUFFER_LEVEL_PRIMARY,
            command_buffer_count: 1,
        };
        let mut cmd: VkCommandBuffer = ptr::null_mut();
        let res = unsafe {
            (self.ctx.dev.allocate_command_buffers)(self.ctx.device, &alloc_info, &mut cmd)
        };
        if res != VK_SUCCESS || cmd.is_null() {
            return Err(format!(
                "vkAllocateCommandBuffers failed with VkResult({res})"
            ));
        }

        let begin_info = VkCommandBufferBeginInfo {
            s_type: VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
            p_next: ptr::null(),
            flags: VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
            p_inheritance_info: ptr::null(),
        };
        let run_result = (|| -> Result<(), String> {
            let res = unsafe { (self.ctx.dev.begin_command_buffer)(cmd, &begin_info) };
            if res != VK_SUCCESS {
                return Err(format!("vkBeginCommandBuffer failed with VkResult({res})"));
            }

            let groups_x = push.rect_w.max(1).div_ceil(16);
            let groups_y = push.rect_h.max(1).div_ceil(16);

            unsafe {
                (self.ctx.dev.cmd_bind_pipeline)(
                    cmd,
                    VK_PIPELINE_BIND_POINT_COMPUTE,
                    self.ctx.compute_pipeline,
                );
                (self.ctx.dev.cmd_push_constants)(
                    cmd,
                    self.ctx.pipeline_layout,
                    VK_SHADER_STAGE_COMPUTE_BIT,
                    0,
                    mem::size_of::<ClearCompositePushConstants>() as u32,
                    (&push as *const ClearCompositePushConstants).cast(),
                );
                (self.ctx.dev.cmd_dispatch)(cmd, groups_x, groups_y, 1);
            }

            let res = unsafe { (self.ctx.dev.end_command_buffer)(cmd) };
            if res != VK_SUCCESS {
                return Err(format!("vkEndCommandBuffer failed with VkResult({res})"));
            }

            let submit_info = VkSubmitInfo {
                s_type: VK_STRUCTURE_TYPE_SUBMIT_INFO,
                p_next: ptr::null(),
                wait_semaphore_count: 0,
                p_wait_semaphores: ptr::null(),
                p_wait_dst_stage_mask: ptr::null(),
                command_buffer_count: 1,
                p_command_buffers: &cmd,
                signal_semaphore_count: 0,
                p_signal_semaphores: ptr::null(),
            };
            let res = unsafe {
                (self.ctx.dev.queue_submit)(self.ctx.compute_queue, 1, &submit_info, VK_NULL_HANDLE)
            };
            if res != VK_SUCCESS {
                return Err(format!("vkQueueSubmit failed with VkResult({res})"));
            }

            let res = unsafe { (self.ctx.dev.queue_wait_idle)(self.ctx.compute_queue) };
            if res != VK_SUCCESS {
                return Err(format!("vkQueueWaitIdle failed with VkResult({res})"));
            }
            Ok(())
        })();

        unsafe {
            (self.ctx.dev.free_command_buffers)(self.ctx.device, self.ctx.command_pool, 1, &cmd);
        }
        run_result
    }

    fn find_memory_type(&self, type_filter: u32) -> Result<u32, String> {
        let mut mem_props = VkPhysicalDeviceMemoryProperties::zeroed();
        unsafe {
            (self.ctx.inst.get_physical_device_memory_properties)(
                self.ctx.physical_device,
                &mut mem_props,
            );
        }
        let count = (mem_props.memory_type_count as usize).min(VK_MAX_MEMORY_TYPES);
        // Prefer DEVICE_LOCAL memory for Adreno GPU scanout.
        for i in 0..count {
            let bit = 1u32 << i;
            if (type_filter & bit) != 0
                && (mem_props.memory_types[i].property_flags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)
                    != 0
            {
                return Ok(i as u32);
            }
        }
        // Fallback to any compatible memory type.
        for i in 0..count {
            if (type_filter & (1u32 << i)) != 0 {
                return Ok(i as u32);
            }
        }
        Err(format!(
            "no compatible Vulkan memory type found for filter 0x{type_filter:08x}"
        ))
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spirv_clear_composite_header_and_instruction_integrity() {
        assert!(
            SPIRV_CLEAR_COMPOSITE_WORDS.len() > 5,
            "SPIR-V module must contain header and instructions"
        );
        assert_eq!(SPIRV_CLEAR_COMPOSITE_WORDS[0], SPIRV_MAGIC);
        assert_eq!(SPIRV_CLEAR_COMPOSITE_WORDS[1], SPIRV_VERSION_1_0);
        assert_eq!(SPIRV_CLEAR_COMPOSITE_WORDS[3], SPIRV_ID_BOUND);
        assert_eq!(SPIRV_CLEAR_COMPOSITE_WORDS[4], 0);
        assert!(validate_spirv_header(SPIRV_CLEAR_COMPOSITE_WORDS));

        // Walk instruction stream and verify required opcodes are present.
        let mut idx = 5usize;
        let mut has_capability = false;
        let mut has_memory_model = false;
        let mut has_entry_point = false;
        let mut has_local_size = false;
        let mut has_function_end = false;
        while idx < SPIRV_CLEAR_COMPOSITE_WORDS.len() {
            let word = SPIRV_CLEAR_COMPOSITE_WORDS[idx];
            let wc = (word >> 16) as usize;
            let op = (word & 0xFFFF) as u16;
            assert!(wc >= 1, "SPIR-V instruction at {} has zero word count", idx);
            assert!(
                idx + wc <= SPIRV_CLEAR_COMPOSITE_WORDS.len(),
                "SPIR-V instruction at {} overruns buffer",
                idx
            );
            match op {
                SPV_OP_CAPABILITY => has_capability = true,
                SPV_OP_MEMORY_MODEL => has_memory_model = true,
                SPV_OP_ENTRY_POINT => has_entry_point = true,
                SPV_OP_EXECUTION_MODE => {
                    if wc == 6
                        && SPIRV_CLEAR_COMPOSITE_WORDS[idx + 2] == SPV_EXECUTION_MODE_LOCAL_SIZE
                        && SPIRV_CLEAR_COMPOSITE_WORDS[idx + 3] == 16
                        && SPIRV_CLEAR_COMPOSITE_WORDS[idx + 4] == 16
                        && SPIRV_CLEAR_COMPOSITE_WORDS[idx + 5] == 1
                    {
                        has_local_size = true;
                    }
                }
                SPV_OP_FUNCTION_END => has_function_end = true,
                _ => {}
            }
            idx += wc;
        }
        assert_eq!(idx, SPIRV_CLEAR_COMPOSITE_WORDS.len());
        assert!(has_capability);
        assert!(has_memory_model);
        assert!(has_entry_point);
        assert!(has_local_size);
        assert!(has_function_end);
    }

    #[test]
    fn spirv_validator_rejects_corrupt_modules() {
        assert!(!validate_spirv_header(&[]));
        assert!(!validate_spirv_header(&[SPIRV_MAGIC, SPIRV_VERSION_1_0, 0, 1]));

        let mut bad_magic = SPIRV_CLEAR_COMPOSITE_WORDS.to_vec();
        bad_magic[0] = 0xDEAD_BEEF;
        assert!(!validate_spirv_header(&bad_magic));

        let mut bad_bound = SPIRV_CLEAR_COMPOSITE_WORDS.to_vec();
        bad_bound[3] = 0;
        assert!(!validate_spirv_header(&bad_bound));

        // Truncate mid-instruction (cutting off the operand of OpLabel) so word-count framing fails.
        let mut truncated = SPIRV_CLEAR_COMPOSITE_WORDS.to_vec();
        truncated.truncate(SPIRV_CLEAR_COMPOSITE_WORDS.len() - 3);
        assert!(!validate_spirv_header(&truncated));
    }

    #[test]
    fn vulkan_ffi_struct_sizes_match_c_abi() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(mem::size_of::<VkApplicationInfo>(), 48);
            assert_eq!(mem::size_of::<VkInstanceCreateInfo>(), 64);
            assert_eq!(mem::size_of::<VkMemoryGetFdInfoKHR>(), 32);
        }
        assert_eq!(mem::size_of::<ClearCompositePushConstants>(), 20);
        assert_eq!(
            VULKAN_LOADER_CANDIDATES,
            &[
                "libvulkan.so",
                "/system/lib64/libvulkan.so",
                "/mnt/vendor_ro/lib64/hw/vulkan.adreno.so",
                "/vendor/lib64/hw/vulkan.adreno.so",
            ]
        );
    }

    #[test]
    fn graceful_error_when_vulkan_loader_missing() {
        let res = VkHeadlessEngine::try_init_with_candidates(&[
            "/nonexistent/libvulkan_missing_0.so",
            "/nonexistent/vulkan.adreno.missing.so",
        ]);
        match res {
            Err(err) => {
                assert!(
                    err.contains("failed to load Vulkan loader"),
                    "unexpected: {}",
                    err
                );
            }
            Ok(_) => panic!("expected Err when no Vulkan loader exists"),
        }
    }

    #[test]
    fn try_init_never_panics_on_host() {
        match VkHeadlessEngine::try_init() {
            Ok(engine) => {
                let info = engine.info();
                assert!(!info.device_name.is_empty());
                assert!(info.api_version > 0);
                // Clean Drop runs on scope exit.
            }
            Err(reason) => {
                assert!(!reason.is_empty());
            }
        }
    }
}
