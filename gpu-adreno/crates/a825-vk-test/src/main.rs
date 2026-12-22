//! End-to-end Android ARM64 Vulkan Compute ICD & HAL (`HMI`) test harness.
//!
//! Dynamically loads `libvulkan_yasvara.so` via `dlopen`, opens the Android HAL `HMI`
//! device (`"vk0"`), and executes a full Vulkan 1.3 Compute pipeline:
//!   `out[i] = (a[i] + b[i]) * 2 + 7` across 1,024 parallel GPU invocations (`16 x 64`).

#![allow(non_snake_case, non_camel_case_types)]

use a825_spirv::{
    build_test_spirv_add_mul_bias, build_test_spirv_triangle_fs, build_test_spirv_triangle_vs,
};
use std::env;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs::File;
use std::io::Write;
use std::mem;
use std::process::ExitCode;
use std::ptr;
use std::slice;
use std::time::Instant;

const RTLD_NOW: c_int = 2;

extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
}

type VkResult = i32;
type VkInstance = *mut c_void;
type VkPhysicalDevice = *mut c_void;
type VkDevice = *mut c_void;
type VkQueue = *mut c_void;
type VkCommandBuffer = *mut c_void;
type VkDeviceMemory = u64;
type VkBuffer = u64;
type VkShaderModule = u64;
type VkDescriptorSetLayout = u64;
type VkPipelineLayout = u64;
type VkPipeline = u64;
type VkDescriptorPool = u64;
type VkDescriptorSet = u64;
type VkCommandPool = u64;
type VkFence = u64;

#[repr(C)]
struct HwModuleMethods {
    open: Option<
        unsafe extern "C" fn(*const HwModule, *const c_char, *mut *mut HwVulkanDevice) -> c_int,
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
    reserved: [u64; 32 - 7],
}

#[repr(C)]
struct HwDevice {
    tag: u32,
    version: u32,
    module: *const HwModule,
    reserved: [u64; 12],
    close: Option<unsafe extern "C" fn(*mut HwDevice) -> c_int>,
}

#[repr(C)]
struct HwVulkanDevice {
    common: HwDevice,
    enum_ext: Option<unsafe extern "C" fn(*const c_char, *mut u32, *mut c_void) -> VkResult>,
    create_instance: Option<
        unsafe extern "C" fn(*const c_void, *const c_void, *mut VkInstance) -> VkResult,
    >,
    get_instance_proc_addr:
        Option<unsafe extern "C" fn(VkInstance, *const c_char) -> *const c_void>,
}

#[repr(C)]
struct VkPhysicalDeviceProperties {
    apiVersion: u32,
    driverVersion: u32,
    vendorID: u32,
    deviceID: u32,
    deviceType: u32,
    deviceName: [c_char; 256],
    pipelineCacheUUID: [u8; 16],
    limits: [u64; 63], // 504 bytes, align 8 (matches Vulkan LP64 C ABI offset 296)
    sparseProperties: [u32; 5],
}

#[repr(C)]
struct VkMemoryAllocateInfo {
    sType: u32,
    pNext: *const c_void,
    allocationSize: u64,
    memoryTypeIndex: u32,
}

#[repr(C)]
struct VkBufferCreateInfo {
    sType: u32,
    pNext: *const c_void,
    flags: u32,
    size: u64,
    usage: u32,
    sharingMode: u32,
    queueFamilyIndexCount: u32,
    pQueueFamilyIndices: *const u32,
}

#[repr(C)]
#[derive(Default)]
struct VkMemoryRequirements {
    size: u64,
    alignment: u64,
    memoryTypeBits: u32,
}

#[repr(C)]
struct VkShaderModuleCreateInfo {
    sType: u32,
    pNext: *const c_void,
    flags: u32,
    codeSize: usize,
    pCode: *const u32,
}

#[repr(C)]
struct VkPipelineShaderStageCreateInfo {
    sType: u32,
    pNext: *const c_void,
    flags: u32,
    stage: u32,
    module: VkShaderModule,
    pName: *const c_char,
    pSpecializationInfo: *const c_void,
}

#[repr(C)]
struct VkComputePipelineCreateInfo {
    sType: u32,
    pNext: *const c_void,
    flags: u32,
    stage: VkPipelineShaderStageCreateInfo,
    layout: VkPipelineLayout,
    basePipelineHandle: VkPipeline,
    basePipelineIndex: i32,
}

#[repr(C)]
struct VkDescriptorSetAllocateInfo {
    sType: u32,
    pNext: *const c_void,
    descriptorPool: VkDescriptorPool,
    descriptorSetCount: u32,
    pSetLayouts: *const VkDescriptorSetLayout,
}

#[repr(C)]
struct VkDescriptorBufferInfo {
    buffer: VkBuffer,
    offset: u64,
    range: u64,
}

#[repr(C)]
struct VkWriteDescriptorSet {
    sType: u32,
    pNext: *const c_void,
    dstSet: VkDescriptorSet,
    dstBinding: u32,
    dstArrayElement: u32,
    descriptorCount: u32,
    descriptorType: u32,
    pImageInfo: *const c_void,
    pBufferInfo: *const VkDescriptorBufferInfo,
    pTexelBufferView: *const c_void,
}

#[repr(C)]
struct VkCommandBufferAllocateInfo {
    sType: u32,
    pNext: *const c_void,
    commandPool: VkCommandPool,
    level: u32,
    commandBufferCount: u32,
}

#[repr(C)]
struct VkSubmitInfo {
    sType: u32,
    pNext: *const c_void,
    waitSemaphoreCount: u32,
    pWaitSemaphores: *const u64,
    pWaitDstStageMask: *const u32,
    commandBufferCount: u32,
    pCommandBuffers: *const VkCommandBuffer,
    signalSemaphoreCount: u32,
    pSignalSemaphores: *const u64,
}

fn main() -> ExitCode {
    let lib_path = env::args()
        .nth(1)
        .unwrap_or_else(|| "/data/local/tmp/libvulkan_yasvara.so".to_string());
    match unsafe { run(&lib_path) } {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

unsafe fn run(lib_path: &str) -> Result<(), String> {
    let c_path = CString::new(lib_path).unwrap();
    let handle = dlopen(c_path.as_ptr(), RTLD_NOW);
    if handle.is_null() {
        let err = CStr::from_ptr(dlerror()).to_string_lossy().into_owned();
        return Err(format!("dlopen({lib_path}): {err}"));
    }

    // 1. Verify Android HAL `HMI` open("vk0")
    let hmi = dlsym(handle, b"HMI\0".as_ptr().cast::<c_char>()) as *const HwModule;
    if hmi.is_null() {
        return Err("HMI symbol not found".into());
    }
    let hal_id = CStr::from_ptr((*hmi).id).to_string_lossy();
    let hal_name = CStr::from_ptr((*hmi).name).to_string_lossy();
    println!("[1/5 HAL HMI] id=\"{hal_id}\" name=\"{hal_name}\" tag=0x{:08x}", (*hmi).tag);

    let mut hal_dev: *mut HwVulkanDevice = ptr::null_mut();
    let open_fn = (*(*hmi).methods).open.ok_or("HMI.methods.open is null")?;
    let rc = open_fn(hmi, b"vk0\0".as_ptr().cast::<c_char>(), &mut hal_dev);
    if rc != 0 || hal_dev.is_null() {
        return Err(format!("HMI open(\"vk0\") failed: {rc}"));
    }

    let create_inst = (*hal_dev).create_instance.ok_or("no CreateInstance")?;
    let gipa = (*hal_dev)
        .get_instance_proc_addr
        .ok_or("no GetInstanceProcAddr")?;

    let mut instance: VkInstance = ptr::null_mut();
    if create_inst(ptr::null(), ptr::null(), &mut instance) != 0 {
        return Err("vkCreateInstance failed".into());
    }

    macro_rules! load {
        ($name:literal, $ty:ty) => {{
            let p = gipa(instance, concat!($name, "\0").as_ptr().cast::<c_char>());
            if p.is_null() {
                return Err(format!("missing proc {}", $name));
            }
            mem::transmute::<*const c_void, $ty>(p)
        }};
    }

    let vkEnumeratePhysicalDevices = load!(
        "vkEnumeratePhysicalDevices",
        unsafe extern "C" fn(VkInstance, *mut u32, *mut VkPhysicalDevice) -> VkResult
    );
    let vkGetPhysicalDeviceProperties = load!(
        "vkGetPhysicalDeviceProperties",
        unsafe extern "C" fn(VkPhysicalDevice, *mut VkPhysicalDeviceProperties)
    );
    let vkCreateDevice = load!(
        "vkCreateDevice",
        unsafe extern "C" fn(VkPhysicalDevice, *const c_void, *const c_void, *mut VkDevice) -> VkResult
    );
    let vkGetDeviceQueue = load!(
        "vkGetDeviceQueue",
        unsafe extern "C" fn(VkDevice, u32, u32, *mut VkQueue)
    );
    let vkCreateBuffer = load!(
        "vkCreateBuffer",
        unsafe extern "C" fn(VkDevice, *const VkBufferCreateInfo, *const c_void, *mut VkBuffer) -> VkResult
    );
    let vkGetBufferMemoryRequirements = load!(
        "vkGetBufferMemoryRequirements",
        unsafe extern "C" fn(VkDevice, VkBuffer, *mut VkMemoryRequirements)
    );
    let vkAllocateMemory = load!(
        "vkAllocateMemory",
        unsafe extern "C" fn(VkDevice, *const VkMemoryAllocateInfo, *const c_void, *mut VkDeviceMemory) -> VkResult
    );
    let vkBindBufferMemory = load!(
        "vkBindBufferMemory",
        unsafe extern "C" fn(VkDevice, VkBuffer, VkDeviceMemory, u64) -> VkResult
    );
    let vkMapMemory = load!(
        "vkMapMemory",
        unsafe extern "C" fn(VkDevice, VkDeviceMemory, u64, u64, u32, *mut *mut c_void) -> VkResult
    );
    let vkCreateShaderModule = load!(
        "vkCreateShaderModule",
        unsafe extern "C" fn(VkDevice, *const VkShaderModuleCreateInfo, *const c_void, *mut VkShaderModule) -> VkResult
    );
    let vkCreateComputePipelines = load!(
        "vkCreateComputePipelines",
        unsafe extern "C" fn(VkDevice, u64, u32, *const VkComputePipelineCreateInfo, *const c_void, *mut VkPipeline) -> VkResult
    );
    let vkCreateDescriptorPool = load!(
        "vkCreateDescriptorPool",
        unsafe extern "C" fn(VkDevice, *const c_void, *const c_void, *mut VkDescriptorPool) -> VkResult
    );
    let vkAllocateDescriptorSets = load!(
        "vkAllocateDescriptorSets",
        unsafe extern "C" fn(VkDevice, *const VkDescriptorSetAllocateInfo, *mut VkDescriptorSet) -> VkResult
    );
    let vkUpdateDescriptorSets = load!(
        "vkUpdateDescriptorSets",
        unsafe extern "C" fn(VkDevice, u32, *const VkWriteDescriptorSet, u32, *const c_void)
    );
    let vkCreateCommandPool = load!(
        "vkCreateCommandPool",
        unsafe extern "C" fn(VkDevice, *const c_void, *const c_void, *mut VkCommandPool) -> VkResult
    );
    let vkAllocateCommandBuffers = load!(
        "vkAllocateCommandBuffers",
        unsafe extern "C" fn(VkDevice, *const VkCommandBufferAllocateInfo, *mut VkCommandBuffer) -> VkResult
    );
    let vkBeginCommandBuffer = load!(
        "vkBeginCommandBuffer",
        unsafe extern "C" fn(VkCommandBuffer, *const c_void) -> VkResult
    );
    let vkCmdBindPipeline = load!(
        "vkCmdBindPipeline",
        unsafe extern "C" fn(VkCommandBuffer, u32, VkPipeline)
    );
    let vkCmdBindDescriptorSets = load!(
        "vkCmdBindDescriptorSets",
        unsafe extern "C" fn(VkCommandBuffer, u32, VkPipelineLayout, u32, u32, *const VkDescriptorSet, u32, *const u32)
    );
    let vkCmdPushConstants = load!(
        "vkCmdPushConstants",
        unsafe extern "C" fn(VkCommandBuffer, VkPipelineLayout, u32, u32, u32, *const c_void)
    );
    let vkCmdDispatch = load!(
        "vkCmdDispatch",
        unsafe extern "C" fn(VkCommandBuffer, u32, u32, u32)
    );
    let vkEndCommandBuffer = load!(
        "vkEndCommandBuffer",
        unsafe extern "C" fn(VkCommandBuffer) -> VkResult
    );
    let vkCreateFence = load!(
        "vkCreateFence",
        unsafe extern "C" fn(VkDevice, *const c_void, *const c_void, *mut VkFence) -> VkResult
    );
    let vkQueueSubmit = load!(
        "vkQueueSubmit",
        unsafe extern "C" fn(VkQueue, u32, *const VkSubmitInfo, VkFence) -> VkResult
    );
    let vkWaitForFences = load!(
        "vkWaitForFences",
        unsafe extern "C" fn(VkDevice, u32, *const VkFence, u32, u64) -> VkResult
    );
    let vkDestroyDevice = load!(
        "vkDestroyDevice",
        unsafe extern "C" fn(VkDevice, *const c_void)
    );
    let vkDestroyInstance = load!(
        "vkDestroyInstance",
        unsafe extern "C" fn(VkInstance, *const c_void)
    );

    // 2. Enumerate Physical Device & Properties
    let mut pd_count = 1u32;
    let mut phys: VkPhysicalDevice = ptr::null_mut();
    if vkEnumeratePhysicalDevices(instance, &mut pd_count, &mut phys) != 0 || pd_count == 0 {
        return Err("vkEnumeratePhysicalDevices failed".into());
    }
    let mut props: VkPhysicalDeviceProperties = mem::zeroed();
    vkGetPhysicalDeviceProperties(phys, &mut props);
    let dev_name = CStr::from_ptr(props.deviceName.as_ptr()).to_string_lossy();
    println!(
        "[2/5 VkPhysicalDevice] \"{dev_name}\" vendor=0x{:04x} device=0x{:08x} api=1.{}.{}",
        props.vendorID,
        props.deviceID,
        (props.apiVersion >> 12) & 0x3ff,
        props.apiVersion & 0xfff
    );

    // 3. Create Device, Queue, and 3 SSBOs (1024 x u32 = 4096 B each)
    let mut device: VkDevice = ptr::null_mut();
    if vkCreateDevice(phys, ptr::null(), ptr::null(), &mut device) != 0 {
        return Err("vkCreateDevice failed".into());
    }
    let mut queue: VkQueue = ptr::null_mut();
    vkGetDeviceQueue(device, 0, 0, &mut queue);

    const N: usize = 1024;
    const BYTES: u64 = (N * 4) as u64;

    let make_buf = |device: VkDevice| -> Result<(VkBuffer, VkDeviceMemory, *mut u32), String> {
        let mut buf: VkBuffer = 0;
        let bci = VkBufferCreateInfo {
            sType: 12,
            pNext: ptr::null(),
            flags: 0,
            size: BYTES,
            usage: 0x20, // STORAGE_BUFFER
            sharingMode: 0,
            queueFamilyIndexCount: 0,
            pQueueFamilyIndices: ptr::null(),
        };
        if vkCreateBuffer(device, &bci, ptr::null(), &mut buf) != 0 {
            return Err("vkCreateBuffer failed".into());
        }
        let mut reqs = VkMemoryRequirements::default();
        vkGetBufferMemoryRequirements(device, buf, &mut reqs);
        let mai = VkMemoryAllocateInfo {
            sType: 5,
            pNext: ptr::null(),
            allocationSize: reqs.size,
            memoryTypeIndex: 0,
        };
        let mut mem_h: VkDeviceMemory = 0;
        if vkAllocateMemory(device, &mai, ptr::null(), &mut mem_h) != 0 {
            return Err("vkAllocateMemory failed".into());
        }
        if vkBindBufferMemory(device, buf, mem_h, 0) != 0 {
            return Err("vkBindBufferMemory failed".into());
        }
        let mut mapped: *mut c_void = ptr::null_mut();
        if vkMapMemory(device, mem_h, 0, BYTES, 0, &mut mapped) != 0 {
            return Err("vkMapMemory failed".into());
        }
        Ok((buf, mem_h, mapped.cast::<u32>()))
    };

    let (buf_a, _mem_a, ptr_a) = make_buf(device)?;
    let (buf_b, _mem_b, ptr_b) = make_buf(device)?;
    let (buf_out, _mem_out, ptr_out) = make_buf(device)?;

    let sl_a = slice::from_raw_parts_mut(ptr_a, N);
    let sl_b = slice::from_raw_parts_mut(ptr_b, N);
    let sl_out = slice::from_raw_parts_mut(ptr_out, N);
    for i in 0..N {
        sl_a[i] = (i as u32) * 3 + 1;
        sl_b[i] = (i as u32) * 5 + 2;
        sl_out[i] = 0xBAD0_BAD0;
    }

    // 4. Compile SPIR-V compute shader -> Adreno 825 ir3 & build pipeline
    let spv = build_test_spirv_add_mul_bias(64);
    let smci = VkShaderModuleCreateInfo {
        sType: 16,
        pNext: ptr::null(),
        flags: 0,
        codeSize: spv.len() * 4,
        pCode: spv.as_ptr(),
    };
    let mut shader: VkShaderModule = 0;
    if vkCreateShaderModule(device, &smci, ptr::null(), &mut shader) != 0 {
        return Err("vkCreateShaderModule failed".into());
    }
    let cpci = VkComputePipelineCreateInfo {
        sType: 29,
        pNext: ptr::null(),
        flags: 0,
        stage: VkPipelineShaderStageCreateInfo {
            sType: 18,
            pNext: ptr::null(),
            flags: 0,
            stage: 0x20, // COMPUTE_BIT
            module: shader,
            pName: b"main\0".as_ptr().cast::<c_char>(),
            pSpecializationInfo: ptr::null(),
        },
        layout: 0x2001,
        basePipelineHandle: 0,
        basePipelineIndex: -1,
    };
    let mut pipeline: VkPipeline = 0;
    if vkCreateComputePipelines(device, 0, 1, &cpci, ptr::null(), &mut pipeline) != 0 {
        return Err("vkCreateComputePipelines failed".into());
    }
    println!("[3/5 SPIR-V -> ir3] compiled {} SPIR-V words into Adreno 825 compute pipeline", spv.len());

    // Bind descriptors (bindings 0=A, 1=B, 2=Out)
    let mut dpool: VkDescriptorPool = 0;
    vkCreateDescriptorPool(device, ptr::null(), ptr::null(), &mut dpool);
    let dsl: VkDescriptorSetLayout = 0x1001;
    let dsai = VkDescriptorSetAllocateInfo {
        sType: 34,
        pNext: ptr::null(),
        descriptorPool: dpool,
        descriptorSetCount: 1,
        pSetLayouts: &dsl,
    };
    let mut dset: VkDescriptorSet = 0;
    vkAllocateDescriptorSets(device, &dsai, &mut dset);
    let bi_a = VkDescriptorBufferInfo { buffer: buf_a, offset: 0, range: BYTES };
    let bi_b = VkDescriptorBufferInfo { buffer: buf_b, offset: 0, range: BYTES };
    let bi_o = VkDescriptorBufferInfo { buffer: buf_out, offset: 0, range: BYTES };
    let writes = [
        VkWriteDescriptorSet {
            sType: 35, pNext: ptr::null(), dstSet: dset, dstBinding: 0, dstArrayElement: 0,
            descriptorCount: 1, descriptorType: 7, pImageInfo: ptr::null(), pBufferInfo: &bi_a, pTexelBufferView: ptr::null(),
        },
        VkWriteDescriptorSet {
            sType: 35, pNext: ptr::null(), dstSet: dset, dstBinding: 1, dstArrayElement: 0,
            descriptorCount: 1, descriptorType: 7, pImageInfo: ptr::null(), pBufferInfo: &bi_b, pTexelBufferView: ptr::null(),
        },
        VkWriteDescriptorSet {
            sType: 35, pNext: ptr::null(), dstSet: dset, dstBinding: 2, dstArrayElement: 0,
            descriptorCount: 1, descriptorType: 7, pImageInfo: ptr::null(), pBufferInfo: &bi_o, pTexelBufferView: ptr::null(),
        },
    ];
    vkUpdateDescriptorSets(device, 3, writes.as_ptr(), 0, ptr::null());

    // 5. Record command buffer & dispatch 16 workgroups x 64 threads = 1,024 invocations
    let mut cpool: VkCommandPool = 0;
    vkCreateCommandPool(device, ptr::null(), ptr::null(), &mut cpool);
    let cbai = VkCommandBufferAllocateInfo {
        sType: 40,
        pNext: ptr::null(),
        commandPool: cpool,
        level: 0,
        commandBufferCount: 1,
    };
    let mut cb: VkCommandBuffer = ptr::null_mut();
    vkAllocateCommandBuffers(device, &cbai, &mut cb);

    const BIAS: u32 = 7;
    vkBeginCommandBuffer(cb, ptr::null());
    vkCmdBindPipeline(cb, 1, pipeline);
    vkCmdBindDescriptorSets(cb, 1, 0x2001, 0, 1, &dset, 0, ptr::null());
    vkCmdPushConstants(cb, 0x2001, 0x20, 0, 4, (&BIAS as *const u32).cast::<c_void>());
    vkCmdDispatch(cb, (N / 64) as u32, 1, 1);
    vkEndCommandBuffer(cb);

    let mut fence: VkFence = 0;
    vkCreateFence(device, ptr::null(), ptr::null(), &mut fence);
    let submit = VkSubmitInfo {
        sType: 4,
        pNext: ptr::null(),
        waitSemaphoreCount: 0,
        pWaitSemaphores: ptr::null(),
        pWaitDstStageMask: ptr::null(),
        commandBufferCount: 1,
        pCommandBuffers: &cb,
        signalSemaphoreCount: 0,
        pSignalSemaphores: ptr::null(),
    };

    let t0 = Instant::now();
    let res = vkQueueSubmit(queue, 1, &submit, fence);
    if res != 0 {
        return Err(format!("vkQueueSubmit failed: {res}"));
    }
    if vkWaitForFences(device, 1, &fence, 1, 5_000_000_000) != 0 {
        return Err("vkWaitForFences failed".into());
    }
    let elapsed_us = t0.elapsed().as_micros();
    println!("[4/5 vkCmdDispatch(16,1,1)] 1024 GPU threads completed in {elapsed_us}us");

    // Verify all 1,024 elements!
    let mut mismatches = 0usize;
    for i in 0..N {
        let expect = (sl_a[i] + sl_b[i]) * 2 + BIAS;
        if sl_out[i] != expect {
            if mismatches < 5 {
                eprintln!("  mismatch[{i}]: got={} (0x{:08x}) expect={} (0x{:08x})", sl_out[i], sl_out[i], expect, expect);
            }
            mismatches += 1;
        }
    }
    if mismatches > 0 {
        return Err(format!("{mismatches}/{N} output elements mismatched!"));
    }
    println!(
        "[5/5 VERIFIED] 1024/1024 elements EXACT! sample: out[0]={} out[63]={} out[64]={} out[1023]={}",
        sl_out[0], sl_out[63], sl_out[64], sl_out[1023]
    );

    // =========================================================================
    // STEP 4 GRAPHICS VERIFICATION SUITE (Tests A, B, C, D)
    // =========================================================================
    type VkImage = u64;
    type VkImageView = u64;
    type VkRenderPass = u64;
    type VkFramebuffer = u64;

    #[repr(C)]
    struct VkExtent3D { width: u32, height: u32, depth: u32 }
    #[repr(C)]
    struct VkImageCreateInfo {
        sType: u32, pNext: *const c_void, flags: u32, imageType: u32, format: u32,
        extent: VkExtent3D, mipLevels: u32, arrayLayers: u32, samples: u32, tiling: u32,
        usage: u32, sharingMode: u32, queueFamilyIndexCount: u32, pQueueFamilyIndices: *const u32,
        initialLayout: u32,
    }
    #[repr(C)]
    struct VkImageViewCreateInfo {
        sType: u32, pNext: *const c_void, flags: u32, image: VkImage, viewType: u32,
        format: u32, components: [u32; 4], subresourceRange: [u32; 5],
    }
    #[repr(C)]
    struct VkAttachmentDescription {
        flags: u32, format: u32, samples: u32, loadOp: u32, storeOp: u32,
        stencilLoadOp: u32, stencilStoreOp: u32, initialLayout: u32, finalLayout: u32,
    }
    #[repr(C)]
    struct VkRenderPassCreateInfo {
        sType: u32, pNext: *const c_void, flags: u32, attachmentCount: u32,
        pAttachments: *const VkAttachmentDescription, subpassCount: u32, pSubpasses: *const c_void,
        dependencyCount: u32, pDependencies: *const c_void,
    }
    #[repr(C)]
    struct VkFramebufferCreateInfo {
        sType: u32, pNext: *const c_void, flags: u32, renderPass: VkRenderPass,
        attachmentCount: u32, pAttachments: *const VkImageView, width: u32, height: u32, layers: u32,
    }
    #[repr(C)]
    struct VkGraphicsPipelineCreateInfo {
        sType: u32, pNext: *const c_void, flags: u32, stageCount: u32,
        pStages: *const VkPipelineShaderStageCreateInfo, pVertexInputState: *const c_void,
        pInputAssemblyState: *const c_void, pTessellationState: *const c_void,
        pViewportState: *const c_void, pRasterizationState: *const c_void,
        pMultisampleState: *const c_void, pDepthStencilState: *const c_void,
        pColorBlendState: *const c_void, pDynamicState: *const c_void,
        layout: VkPipelineLayout, renderPass: VkRenderPass, subpass: u32,
        basePipelineHandle: VkPipeline, basePipelineIndex: i32,
    }
    #[repr(C)]
    struct VkRenderPassBeginInfo {
        sType: u32, pNext: *const c_void, renderPass: VkRenderPass, framebuffer: VkFramebuffer,
        renderArea: [u32; 4], clearValueCount: u32, pClearValues: *const [f32; 4],
    }

    let vkCreateImage = load!(
        "vkCreateImage",
        unsafe extern "C" fn(VkDevice, *const VkImageCreateInfo, *const c_void, *mut VkImage) -> VkResult
    );
    let vkGetImageMemoryRequirements = load!(
        "vkGetImageMemoryRequirements",
        unsafe extern "C" fn(VkDevice, VkImage, *mut VkMemoryRequirements)
    );
    let vkBindImageMemory = load!(
        "vkBindImageMemory",
        unsafe extern "C" fn(VkDevice, VkImage, VkDeviceMemory, u64) -> VkResult
    );
    let vkCreateImageView = load!(
        "vkCreateImageView",
        unsafe extern "C" fn(VkDevice, *const VkImageViewCreateInfo, *const c_void, *mut VkImageView) -> VkResult
    );
    let vkCreateRenderPass = load!(
        "vkCreateRenderPass",
        unsafe extern "C" fn(VkDevice, *const VkRenderPassCreateInfo, *const c_void, *mut VkRenderPass) -> VkResult
    );
    let vkCreateFramebuffer = load!(
        "vkCreateFramebuffer",
        unsafe extern "C" fn(VkDevice, *const VkFramebufferCreateInfo, *const c_void, *mut VkFramebuffer) -> VkResult
    );
    let vkCreateGraphicsPipelines = load!(
        "vkCreateGraphicsPipelines",
        unsafe extern "C" fn(VkDevice, u64, u32, *const VkGraphicsPipelineCreateInfo, *const c_void, *mut VkPipeline) -> VkResult
    );
    let vkCmdBeginRenderPass = load!(
        "vkCmdBeginRenderPass",
        unsafe extern "C" fn(VkCommandBuffer, *const VkRenderPassBeginInfo, u32)
    );
    let vkCmdEndRenderPass = load!(
        "vkCmdEndRenderPass",
        unsafe extern "C" fn(VkCommandBuffer)
    );
    let vkCmdDraw = load!(
        "vkCmdDraw",
        unsafe extern "C" fn(VkCommandBuffer, u32, u32, u32, u32)
    );
    let vkResetFences = load!(
        "vkResetFences",
        unsafe extern "C" fn(VkDevice, u32, *const VkFence) -> VkResult
    );

    const W: u32 = 256;
    const H: u32 = 256;
    let ici = VkImageCreateInfo {
        sType: 14, pNext: ptr::null(), flags: 0, imageType: 1, format: 37, // R8G8B8A8_UNORM
        extent: VkExtent3D { width: W, height: H, depth: 1 },
        mipLevels: 1, arrayLayers: 1, samples: 1, tiling: 1, // LINEAR
        usage: 0x11, sharingMode: 0, queueFamilyIndexCount: 0, pQueueFamilyIndices: ptr::null(),
        initialLayout: 0,
    };
    let mut img: VkImage = 0;
    if vkCreateImage(device, &ici, ptr::null(), &mut img) != 0 {
        return Err("vkCreateImage failed".into());
    }
    let mut img_reqs = VkMemoryRequirements::default();
    vkGetImageMemoryRequirements(device, img, &mut img_reqs);
    let mut img_mem: VkDeviceMemory = 0;
    let mai = VkMemoryAllocateInfo { sType: 5, pNext: ptr::null(), allocationSize: img_reqs.size, memoryTypeIndex: 0 };
    if vkAllocateMemory(device, &mai, ptr::null(), &mut img_mem) != 0 {
        return Err("vkAllocateMemory(image) failed".into());
    }
    vkBindImageMemory(device, img, img_mem, 0);
    let mut img_ptr: *mut c_void = ptr::null_mut();
    vkMapMemory(device, img_mem, 0, img_reqs.size, 0, &mut img_ptr);
    let fb_pixels = slice::from_raw_parts_mut(img_ptr.cast::<u8>(), (W * H * 4) as usize);

    let ivci = VkImageViewCreateInfo {
        sType: 15, pNext: ptr::null(), flags: 0, image: img, viewType: 1, format: 37,
        components: [0; 4], subresourceRange: [1, 0, 1, 0, 1],
    };
    let mut img_view: VkImageView = 0;
    vkCreateImageView(device, &ivci, ptr::null(), &mut img_view);

    let att = VkAttachmentDescription {
        flags: 0, format: 37, samples: 1, loadOp: 1, storeOp: 0, // LOAD_OP_CLEAR
        stencilLoadOp: 2, stencilStoreOp: 1, initialLayout: 0, finalLayout: 0,
    };
    let rpci = VkRenderPassCreateInfo {
        sType: 38, pNext: ptr::null(), flags: 0, attachmentCount: 1, pAttachments: &att,
        subpassCount: 1, pSubpasses: ptr::null(), dependencyCount: 0, pDependencies: ptr::null(),
    };
    let mut rpass: VkRenderPass = 0;
    vkCreateRenderPass(device, &rpci, ptr::null(), &mut rpass);

    let fbci = VkFramebufferCreateInfo {
        sType: 37, pNext: ptr::null(), flags: 0, renderPass: rpass,
        attachmentCount: 1, pAttachments: &img_view, width: W, height: H, layers: 1,
    };
    let mut fbuf: VkFramebuffer = 0;
    vkCreateFramebuffer(device, &fbci, ptr::null(), &mut fbuf);

    // --- Test A: Sysmem LOAD_OP_CLEAR (0.2, 0.4, 0.8, 1.0) -> (51, 102, 204, 255) ---
    env::set_var("YASVARA_RENDER_MODE", "sysmem");
    let clear_col = [0.2f32, 0.4, 0.8, 1.0];
    let rpbi = VkRenderPassBeginInfo {
        sType: 43, pNext: ptr::null(), renderPass: rpass, framebuffer: fbuf,
        renderArea: [0, 0, W, H], clearValueCount: 1, pClearValues: &clear_col,
    };
    vkResetFences(device, 1, &fence);
    vkBeginCommandBuffer(cb, ptr::null());
    vkCmdBeginRenderPass(cb, &rpbi, 0);
    vkCmdEndRenderPass(cb);
    vkEndCommandBuffer(cb);

    let t_clr = Instant::now();
    if vkQueueSubmit(queue, 1, &submit, fence) != 0 || vkWaitForFences(device, 1, &fence, 1, 5_000_000_000) != 0 {
        return Err("Test A (Sysmem Clear) submit/wait failed".into());
    }
    let clr_us = t_clr.elapsed().as_micros();
    let expect_bg = [51u8, 102, 204, 255];
    let mut bad_clr = 0usize;
    for px in fb_pixels.chunks_exact(4) {
        if px != expect_bg {
            bad_clr += 1;
        }
    }
    if bad_clr > 0 {
        return Err(format!(
            "Test A (Sysmem Clear): {bad_clr}/65536 pixels mismatched (px[0]={:?}, expect={:?})",
            &fb_pixels[0..4], expect_bg
        ));
    }
    println!("[TEST A PASS] Sysmem LOAD_OP_CLEAR 256x256: 65536/65536 EXACT ({:?}) in {clr_us}us", expect_bg);

    // --- Test B: First Rendered RGB Triangle (Sysmem) ---
    let vs_spv = build_test_spirv_triangle_vs();
    let fs_spv = build_test_spirv_triangle_fs();
    let mut vs_mod: VkShaderModule = 0;
    let mut fs_mod: VkShaderModule = 0;
    let vs_ci = VkShaderModuleCreateInfo { sType: 16, pNext: ptr::null(), flags: 0, codeSize: vs_spv.len() * 4, pCode: vs_spv.as_ptr() };
    let fs_ci = VkShaderModuleCreateInfo { sType: 16, pNext: ptr::null(), flags: 0, codeSize: fs_spv.len() * 4, pCode: fs_spv.as_ptr() };
    if vkCreateShaderModule(device, &vs_ci, ptr::null(), &mut vs_mod) != 0 {
        return Err("vkCreateShaderModule(VS) failed".into());
    }
    if vkCreateShaderModule(device, &fs_ci, ptr::null(), &mut fs_mod) != 0 {
        return Err("vkCreateShaderModule(FS) failed".into());
    }
    let stages = [
        VkPipelineShaderStageCreateInfo { sType: 18, pNext: ptr::null(), flags: 0, stage: 0x01, module: vs_mod, pName: b"main\0".as_ptr().cast(), pSpecializationInfo: ptr::null() },
        VkPipelineShaderStageCreateInfo { sType: 18, pNext: ptr::null(), flags: 0, stage: 0x10, module: fs_mod, pName: b"main\0".as_ptr().cast(), pSpecializationInfo: ptr::null() },
    ];
    let gpci = VkGraphicsPipelineCreateInfo {
        sType: 28, pNext: ptr::null(), flags: 0, stageCount: 2, pStages: stages.as_ptr(),
        pVertexInputState: ptr::null(), pInputAssemblyState: ptr::null(), pTessellationState: ptr::null(),
        pViewportState: ptr::null(), pRasterizationState: ptr::null(), pMultisampleState: ptr::null(),
        pDepthStencilState: ptr::null(), pColorBlendState: ptr::null(), pDynamicState: ptr::null(),
        layout: 0x2001, renderPass: rpass, subpass: 0, basePipelineHandle: 0, basePipelineIndex: -1,
    };
    let mut gfx_pipe: VkPipeline = 0;
    if vkCreateGraphicsPipelines(device, 0, 1, &gpci, ptr::null(), &mut gfx_pipe) != 0 {
        return Err("vkCreateGraphicsPipelines failed".into());
    }

    fb_pixels.fill(0);
    vkResetFences(device, 1, &fence);
    vkBeginCommandBuffer(cb, ptr::null());
    vkCmdBeginRenderPass(cb, &rpbi, 0);
    vkCmdBindPipeline(cb, 0, gfx_pipe); // GRAPHICS
    vkCmdDraw(cb, 3, 1, 0, 0);
    vkCmdEndRenderPass(cb);
    vkEndCommandBuffer(cb);

    let t_tri = Instant::now();
    if vkQueueSubmit(queue, 1, &submit, fence) != 0 || vkWaitForFences(device, 1, &fence, 1, 5_000_000_000) != 0 {
        return Err("Test B (Sysmem Triangle) submit/wait failed".into());
    }
    let tri_us = t_tri.elapsed().as_micros();
    let sysmem_snapshot = fb_pixels.to_vec();

    let px_at = |buf: &[u8], x: u32, y: u32| -> [u8; 4] {
        let o = ((y * W + x) * 4) as usize;
        [buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]
    };
    let corner = px_at(&sysmem_snapshot, 2, 2);
    let center = px_at(&sysmem_snapshot, 128, 128);
    let red_near = px_at(&sysmem_snapshot, 48, 42);
    let green_near = px_at(&sysmem_snapshot, 208, 42);
    let blue_near = px_at(&sysmem_snapshot, 128, 210);
    let mut non_bg = 0usize;
    for px in sysmem_snapshot.chunks_exact(4) {
        if px != expect_bg {
            non_bg += 1;
        }
    }
    if corner != expect_bg || non_bg < 10_000 || red_near[0] < 150 || green_near[1] < 150 || blue_near[2] < 150 {
        return Err(format!(
            "Test B (Sysmem Triangle) unexpected pixels: corner={corner:?} center={center:?} R={red_near:?} G={green_near:?} B={blue_near:?} non_bg={non_bg}"
        ));
    }
    // Dump PPM for visual inspection
    if let Ok(mut f) = File::create("/data/local/tmp/triangle_sysmem.ppm") {
        let _ = write!(f, "P6\n{W} {H}\n255\n");
        for px in sysmem_snapshot.chunks_exact(4) {
            let _ = f.write_all(&px[0..3]);
        }
    }
    println!(
        "[TEST B PASS] Sysmem RGB Triangle 256x256 in {tri_us}us! non_bg={non_bg}px corner={corner:?} center={center:?} R={red_near:?} G={green_near:?} B={blue_near:?}"
    );

    // --- Test C: GMEM 2.375 MiB Binned Render + Resolve == Sysmem Bit-for-Bit ---
    env::set_var("YASVARA_RENDER_MODE", "gmem");
    fb_pixels.fill(0);
    vkResetFences(device, 1, &fence);
    let t_gmem = Instant::now();
    if vkQueueSubmit(queue, 1, &submit, fence) != 0 || vkWaitForFences(device, 1, &fence, 1, 5_000_000_000) != 0 {
        return Err("Test C (GMEM Triangle) submit/wait failed".into());
    }
    let gmem_us = t_gmem.elapsed().as_micros();
    let mut diff_px = 0usize;
    for i in 0..(W * H) as usize {
        let o = i * 4;
        if fb_pixels[o..o + 4] != sysmem_snapshot[o..o + 4] {
            if diff_px < 5 {
                eprintln!(
                    "  GMEM diff px[{i}]: gmem={:?} sysmem={:?}",
                    &fb_pixels[o..o + 4], &sysmem_snapshot[o..o + 4]
                );
            }
            diff_px += 1;
        }
    }
    if diff_px > 0 {
        return Err(format!("Test C (GMEM == Sysmem): {diff_px}/65536 pixels differed!"));
    }
    println!(
        "[TEST C PASS] GMEM 2.375 MiB Binned Render + Resolve in {gmem_us}us: 65536/65536 BIT-FOR-BIT IDENTICAL to Sysmem!"
    );

    // --- Test D: Persistent Pm4Ring 100-Submit Latency Benchmark ---
    env::set_var("YASVARA_RENDER_MODE", "sysmem");
    let mut latencies_us = Vec::with_capacity(100);
    for i in 0..100 {
        vkResetFences(device, 1, &fence);
        let t = Instant::now();
        let rc_sub = vkQueueSubmit(queue, 1, &submit, fence);
        let rc_wait = if rc_sub == 0 {
            vkWaitForFences(device, 1, &fence, 1, 5_000_000_000)
        } else {
            rc_sub
        };
        if rc_sub != 0 || rc_wait != 0 {
            return Err(format!(
                "Test D (Pm4Ring bench) failed at iter={i}: submit={rc_sub} wait={rc_wait}"
            ));
        }
        latencies_us.push(t.elapsed().as_micros());
    }
    latencies_us.sort_unstable();
    let p50 = latencies_us[50];
    let p99 = latencies_us[99];
    let min_us = latencies_us[0];
    println!(
        "[TEST D PASS] Persistent Pm4Ring 100x submits: min={min_us}us median(p50)={p50}us p99={p99}us"
    );

    // --- Test E: Step 6 Vulkan 1.3 Gaming API Live Verification ---
    {
        #[repr(C)]
        struct VkFormatProperties {
            linearTilingFeatures: u32,
            optimalTilingFeatures: u32,
            bufferFeatures: u32,
        }
        #[repr(C)]
        struct VkFormatProperties2 {
            sType: u32,
            pNext: *mut c_void,
            formatProperties: VkFormatProperties,
        }
        #[repr(C)]
        struct VkPhysicalDeviceImageFormatInfo2 {
            sType: u32,
            pNext: *const c_void,
            format: u32,
            ty: u32,
            tiling: u32,
            usage: u32,
            flags: u32,
        }
        #[repr(C)]
        struct VkImageFormatProperties {
            maxExtent: VkExtent3D,
            maxMipLevels: u32,
            maxArrayLayers: u32,
            sampleCounts: u32,
            maxResourceSize: u64,
        }
        #[repr(C)]
        struct VkImageFormatProperties2 {
            sType: u32,
            pNext: *mut c_void,
            imageFormatProperties: VkImageFormatProperties,
        }
        #[repr(C)]
        struct VkPhysicalDeviceFeatures2 {
            sType: u32,
            pNext: *mut c_void,
            features: [u32; 55],
        }
        #[repr(C)]
        struct VkSamplerCreateInfo {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
            magFilter: u32,
            minFilter: u32,
            mipmapMode: u32,
            addressModeU: u32,
            addressModeV: u32,
            addressModeW: u32,
            mipLodBias: f32,
            anisotropyEnable: u32,
            maxAnisotropy: f32,
            compareEnable: u32,
            compareOp: u32,
            minLod: f32,
            maxLod: f32,
            borderColor: u32,
            unnormalizedCoordinates: u32,
        }
        #[repr(C)]
        struct VkPipelineCacheCreateInfo {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
            initialDataSize: usize,
            pInitialData: *const c_void,
        }
        #[repr(C)]
        struct VkBufferCopy {
            srcOffset: u64,
            dstOffset: u64,
            size: u64,
        }
        #[repr(C)]
        struct VkRenderingAttachmentInfo {
            sType: u32,
            pNext: *const c_void,
            imageView: VkImageView,
            imageLayout: u32,
            resolveMode: u32,
            resolveImageView: VkImageView,
            resolveImageLayout: u32,
            loadOp: u32,
            storeOp: u32,
            clearValue: [f32; 4],
        }
        #[repr(C)]
        struct VkRenderingInfo {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
            renderArea: [i32; 4],
            layerCount: u32,
            viewMask: u32,
            colorAttachmentCount: u32,
            pColorAttachments: *const VkRenderingAttachmentInfo,
            pDepthAttachment: *const VkRenderingAttachmentInfo,
            pStencilAttachment: *const VkRenderingAttachmentInfo,
        }

        // E1. Verify populated VkPhysicalDeviceLimits (LP64 offsets)
        let lim_bytes = slice::from_raw_parts(props.limits.as_ptr().cast::<u8>(), 504);
        let lim_u32 = |off: usize| u32::from_ne_bytes(lim_bytes[off..off + 4].try_into().unwrap());
        let max_2d = lim_u32(4);
        let max_push = lim_u32(32);
        let max_sets = lim_u32(64);
        if max_2d < 16384 || max_push < 256 || max_sets < 4 {
            return Err(format!(
                "Test E1 (Limits) invalid: maxImageDimension2D={max_2d} maxPushConstantsSize={max_push} maxBoundDescriptorSets={max_sets}"
            ));
        }

        // E2. Features2, FormatProperties2, ImageFormatProperties2
        let vkGetPhysicalDeviceFeatures2 = load!(
            "vkGetPhysicalDeviceFeatures2",
            unsafe extern "C" fn(VkPhysicalDevice, *mut VkPhysicalDeviceFeatures2)
        );
        let vkGetPhysicalDeviceFormatProperties2 = load!(
            "vkGetPhysicalDeviceFormatProperties2",
            unsafe extern "C" fn(VkPhysicalDevice, u32, *mut VkFormatProperties2)
        );
        let vkGetPhysicalDeviceImageFormatProperties2 = load!(
            "vkGetPhysicalDeviceImageFormatProperties2",
            unsafe extern "C" fn(VkPhysicalDevice, *const VkPhysicalDeviceImageFormatInfo2, *mut VkImageFormatProperties2) -> VkResult
        );
        let mut feats2: VkPhysicalDeviceFeatures2 = mem::zeroed();
        feats2.sType = 1000059000;
        vkGetPhysicalDeviceFeatures2(phys, &mut feats2);
        let nonzero_feats = feats2.features.iter().filter(|&&v| v != 0).count();
        if nonzero_feats == 0 {
            return Err("Test E2: vkGetPhysicalDeviceFeatures2 returned all zeros".into());
        }
        for &(fmt, name) in &[(37u32, "RGBA8"), (126, "D32F"), (157, "ASTC_4x4"), (145, "BC7")] {
            let mut fp2: VkFormatProperties2 = mem::zeroed();
            fp2.sType = 1000059002;
            vkGetPhysicalDeviceFormatProperties2(phys, fmt, &mut fp2);
            if fp2.formatProperties.optimalTilingFeatures == 0 {
                return Err(format!("Test E2: format {name} ({fmt}) has 0 optimalTilingFeatures"));
            }
        }
        let ifi2 = VkPhysicalDeviceImageFormatInfo2 {
            sType: 1000059004, pNext: ptr::null(), format: 37, ty: 1, tiling: 0, usage: 0x11, flags: 0,
        };
        let mut ifp2: VkImageFormatProperties2 = mem::zeroed();
        ifp2.sType = 1000059003;
        if vkGetPhysicalDeviceImageFormatProperties2(phys, &ifi2, &mut ifp2) != 0
            || ifp2.imageFormatProperties.maxExtent.width < 16384
        {
            return Err("Test E2: vkGetPhysicalDeviceImageFormatProperties2 failed".into());
        }

        // E3. Sampler & PipelineCache lifecycle
        let vkCreateSampler = load!(
            "vkCreateSampler",
            unsafe extern "C" fn(VkDevice, *const VkSamplerCreateInfo, *const c_void, *mut u64) -> VkResult
        );
        let vkDestroySampler = load!(
            "vkDestroySampler",
            unsafe extern "C" fn(VkDevice, u64, *const c_void)
        );
        let vkCreatePipelineCache = load!(
            "vkCreatePipelineCache",
            unsafe extern "C" fn(VkDevice, *const VkPipelineCacheCreateInfo, *const c_void, *mut u64) -> VkResult
        );
        let vkGetPipelineCacheData = load!(
            "vkGetPipelineCacheData",
            unsafe extern "C" fn(VkDevice, u64, *mut usize, *mut c_void) -> VkResult
        );
        let vkDestroyPipelineCache = load!(
            "vkDestroyPipelineCache",
            unsafe extern "C" fn(VkDevice, u64, *const c_void)
        );
        let sci = VkSamplerCreateInfo {
            sType: 31, pNext: ptr::null(), flags: 0,
            magFilter: 1, minFilter: 1, mipmapMode: 1,
            addressModeU: 0, addressModeV: 0, addressModeW: 0,
            mipLodBias: 0.0, anisotropyEnable: 1, maxAnisotropy: 16.0,
            compareEnable: 0, compareOp: 0, minLod: 0.0, maxLod: 12.0,
            borderColor: 0, unnormalizedCoordinates: 0,
        };
        let mut samp: u64 = 0;
        if vkCreateSampler(device, &sci, ptr::null(), &mut samp) != 0 || samp == 0 {
            return Err("Test E3: vkCreateSampler failed".into());
        }
        vkDestroySampler(device, samp, ptr::null());

        let pcci = VkPipelineCacheCreateInfo {
            sType: 17, pNext: ptr::null(), flags: 0, initialDataSize: 0, pInitialData: ptr::null(),
        };
        let mut pcache: u64 = 0;
        if vkCreatePipelineCache(device, &pcci, ptr::null(), &mut pcache) != 0 || pcache == 0 {
            return Err("Test E3: vkCreatePipelineCache failed".into());
        }
        let mut cache_sz: usize = 0;
        if vkGetPipelineCacheData(device, pcache, &mut cache_sz, ptr::null_mut()) != 0 || cache_sz < 32 {
            return Err(format!("Test E3: vkGetPipelineCacheData size={cache_sz} < 32"));
        }
        let mut cache_buf = vec![0u8; cache_sz];
        if vkGetPipelineCacheData(device, pcache, &mut cache_sz, cache_buf.as_mut_ptr().cast()) != 0 {
            return Err("Test E3: vkGetPipelineCacheData read failed".into());
        }
        vkDestroyPipelineCache(device, pcache, ptr::null());

        // E4. Live vkCmdCopyBuffer + Vulkan 1.3 Dynamic Rendering (vkCmdBeginRendering/EndRendering + vkCmdPipelineBarrier2)
        let vkCmdCopyBuffer = load!(
            "vkCmdCopyBuffer",
            unsafe extern "C" fn(VkCommandBuffer, VkBuffer, VkBuffer, u32, *const VkBufferCopy)
        );
        let vkCmdPipelineBarrier2 = load!(
            "vkCmdPipelineBarrier2",
            unsafe extern "C" fn(VkCommandBuffer, *const c_void)
        );
        let vkCmdBeginRendering = load!(
            "vkCmdBeginRendering",
            unsafe extern "C" fn(VkCommandBuffer, *const VkRenderingInfo)
        );
        let vkCmdEndRendering = load!(
            "vkCmdEndRendering",
            unsafe extern "C" fn(VkCommandBuffer)
        );

        for i in 0..N {
            sl_a[i] = 0xCAFE_0000u32 + (i as u32);
            sl_out[i] = 0;
        }
        fb_pixels.fill(0);

        let copy_reg = VkBufferCopy { srcOffset: 0, dstOffset: 0, size: BYTES };
        let color_att = VkRenderingAttachmentInfo {
            sType: 1000044001, pNext: ptr::null(),
            imageView: img_view, imageLayout: 2,
            resolveMode: 0, resolveImageView: 0, resolveImageLayout: 0,
            loadOp: 1, storeOp: 0,
            clearValue: [0.2, 0.4, 0.8, 1.0],
        };
        let ri = VkRenderingInfo {
            sType: 1000044000, pNext: ptr::null(), flags: 0,
            renderArea: [0, 0, W as i32, H as i32],
            layerCount: 1, viewMask: 0,
            colorAttachmentCount: 1, pColorAttachments: &color_att,
            pDepthAttachment: ptr::null(), pStencilAttachment: ptr::null(),
        };

        vkResetFences(device, 1, &fence);
        vkBeginCommandBuffer(cb, ptr::null());
        vkCmdCopyBuffer(cb, buf_a, buf_out, 1, &copy_reg);
        vkCmdPipelineBarrier2(cb, ptr::null());
        vkCmdBeginRendering(cb, &ri);
        vkCmdBindPipeline(cb, 0, gfx_pipe);
        vkCmdDraw(cb, 3, 1, 0, 0);
        vkCmdEndRendering(cb);
        vkEndCommandBuffer(cb);

        let t_dyn = Instant::now();
        if vkQueueSubmit(queue, 1, &submit, fence) != 0
            || vkWaitForFences(device, 1, &fence, 1, 5_000_000_000) != 0
        {
            return Err("Test E4 (CopyBuffer + DynamicRendering) submit/wait failed".into());
        }
        let dyn_us = t_dyn.elapsed().as_micros();

        let copy_ok = (0..N).all(|i| sl_out[i] == 0xCAFE_0000u32 + (i as u32));
        if !copy_ok {
            return Err(format!("Test E4: vkCmdCopyBuffer mismatch at [0]=0x{:08x}", sl_out[0]));
        }
        let dyn_diff = (0..(W * H) as usize)
            .filter(|&i| fb_pixels[i * 4..i * 4 + 4] != sysmem_snapshot[i * 4..i * 4 + 4])
            .count();
        if dyn_diff > 0 {
            return Err(format!("Test E4: DynamicRendering differed by {dyn_diff}/65536 pixels!"));
        }
        println!(
            "[TEST E PASS] Vulkan 1.3 Gaming APIs in {dyn_us}us: Limits(2D={max_2d},push={max_push}B,sets={max_sets}), Features2({nonzero_feats} enabled), FormatProps2(RGBA8/D32F/ASTC/BC7), Sampler, PipelineCache({cache_sz}B), CopyBuffer(1024/1024), DynamicRendering(65536/65536 BIT-FOR-BIT)!"
        );
    }

    // --- Test F: Live GPU Control-Flow Compute Shader (Loop + OpPhi + If/Else + GLSL.std.450) ---
    {
        let cf_spv = a825_spirv::test_shaders::build_spirv_control_flow_cs(64);
        let cf_ci = VkShaderModuleCreateInfo {
            sType: 16,
            pNext: ptr::null(),
            flags: 0,
            codeSize: cf_spv.len() * 4,
            pCode: cf_spv.as_ptr(),
        };
        let mut cf_mod: VkShaderModule = 0;
        if vkCreateShaderModule(device, &cf_ci, ptr::null(), &mut cf_mod) != 0 {
            return Err("Test F: vkCreateShaderModule(control_flow_cs) failed".into());
        }
        let cpci = VkComputePipelineCreateInfo {
            sType: 29,
            pNext: ptr::null(),
            flags: 0,
            stage: VkPipelineShaderStageCreateInfo {
                sType: 18,
                pNext: ptr::null(),
                flags: 0,
                stage: 0x20,
                module: cf_mod,
                pName: b"main\0".as_ptr().cast(),
                pSpecializationInfo: ptr::null(),
            },
            layout: 0x2001,
            basePipelineHandle: 0,
            basePipelineIndex: -1,
        };
        let mut cf_pipe: VkPipeline = 0;
        if vkCreateComputePipelines(device, 0, 1, &cpci, ptr::null(), &mut cf_pipe) != 0 {
            return Err("Test F: vkCreateComputePipelines(control_flow_cs) failed".into());
        }
        for i in 0..64 {
            sl_a[i] = 0;
        }
        vkResetFences(device, 1, &fence);
        vkBeginCommandBuffer(cb, ptr::null());
        vkCmdBindPipeline(cb, 1, cf_pipe);
        vkCmdBindDescriptorSets(cb, 1, 0x2001, 0, 1, &dset, 0, ptr::null());
        vkCmdDispatch(cb, 1, 1, 1);
        vkEndCommandBuffer(cb);

        let t_cf = Instant::now();
        if vkQueueSubmit(queue, 1, &submit, fence) != 0
            || vkWaitForFences(device, 1, &fence, 1, 5_000_000_000) != 0
        {
            return Err("Test F (Control-Flow CS) submit/wait failed".into());
        }
        let cf_us = t_cf.elapsed().as_micros();
        let mut cf_bad = 0usize;
        for i in 0..64u32 {
            let got = f32::from_bits(sl_a[i as usize]);
            let exp = a825_spirv::test_shaders::eval_control_flow_cs_cpu(i);
            if (got - exp).abs() > 1e-3 {
                if cf_bad < 10 {
                    eprintln!("Test F mismatch at idx={i}: got={got} (0x{:08x}) exp={exp}", sl_a[i as usize]);
                }
                cf_bad += 1;
            }
        }
        if cf_bad > 0 {
            return Err(format!("Test F (Control-Flow CS): {cf_bad}/64 elements mismatched"));
        }
        println!(
            "[TEST F PASS] Control-Flow Compute Shader (Loop+OpPhi+If/Else+GLSL450) on Adreno 825: 64/64 EXACT in {cf_us}us! sample: out[0]={:.2} out[1]={:.2} out[63]={:.2}",
            f32::from_bits(sl_a[0]),
            f32::from_bits(sl_a[1]),
            f32::from_bits(sl_a[63])
        );
    }

    // --- Test G: Live GPU 3D vkcube (VFD Vertex Buffer + mat4 MVP Push Constants + Sysmem & GMEM) ---
    {
        #[repr(C)]
        struct VkVertexInputBindingDescription {
            binding: u32,
            stride: u32,
            inputRate: u32,
        }
        #[repr(C)]
        struct VkVertexInputAttributeDescription {
            location: u32,
            binding: u32,
            format: u32,
            offset: u32,
        }
        #[repr(C)]
        struct VkPipelineVertexInputStateCreateInfo {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
            vertexBindingDescriptionCount: u32,
            pVertexBindingDescriptions: *const VkVertexInputBindingDescription,
            vertexAttributeDescriptionCount: u32,
            pVertexAttributeDescriptions: *const VkVertexInputAttributeDescription,
        }
        let vkCmdBindVertexBuffers = load!(
            "vkCmdBindVertexBuffers",
            unsafe extern "C" fn(VkCommandBuffer, u32, u32, *const VkBuffer, *const u64)
        );

        // 36 vertices (6 faces * 2 triangles * 3 vertices), interleaved [x, y, z, r, g, b] (24 bytes/vertex)
        #[rustfmt::skip]
        let cube_verts: [[f32; 6]; 36] = [
            // Front (+Z) - Red
            [-0.5, -0.5,  0.5, 0.95, 0.15, 0.15], [ 0.5, -0.5,  0.5, 0.95, 0.15, 0.15], [ 0.5,  0.5,  0.5, 0.95, 0.35, 0.15],
            [-0.5, -0.5,  0.5, 0.95, 0.15, 0.15], [ 0.5,  0.5,  0.5, 0.95, 0.35, 0.15], [-0.5,  0.5,  0.5, 0.95, 0.35, 0.15],
            // Back (-Z) - Cyan
            [ 0.5, -0.5, -0.5, 0.10, 0.85, 0.90], [-0.5, -0.5, -0.5, 0.10, 0.85, 0.90], [-0.5,  0.5, -0.5, 0.10, 0.95, 0.95],
            [ 0.5, -0.5, -0.5, 0.10, 0.85, 0.90], [-0.5,  0.5, -0.5, 0.10, 0.95, 0.95], [ 0.5,  0.5, -0.5, 0.10, 0.95, 0.95],
            // Right (+X) - Green
            [ 0.5, -0.5,  0.5, 0.15, 0.90, 0.20], [ 0.5, -0.5, -0.5, 0.15, 0.90, 0.20], [ 0.5,  0.5, -0.5, 0.30, 0.95, 0.35],
            [ 0.5, -0.5,  0.5, 0.15, 0.90, 0.20], [ 0.5,  0.5, -0.5, 0.30, 0.95, 0.35], [ 0.5,  0.5,  0.5, 0.30, 0.95, 0.35],
            // Left (-X) - Magenta
            [-0.5, -0.5, -0.5, 0.90, 0.15, 0.85], [-0.5, -0.5,  0.5, 0.90, 0.15, 0.85], [-0.5,  0.5,  0.5, 0.95, 0.35, 0.95],
            [-0.5, -0.5, -0.5, 0.90, 0.15, 0.85], [-0.5,  0.5,  0.5, 0.95, 0.35, 0.95], [-0.5,  0.5, -0.5, 0.95, 0.35, 0.95],
            // Top (+Y) - Yellow
            [-0.5,  0.5,  0.5, 0.95, 0.90, 0.15], [ 0.5,  0.5,  0.5, 0.95, 0.90, 0.15], [ 0.5,  0.5, -0.5, 0.95, 0.95, 0.40],
            [-0.5,  0.5,  0.5, 0.95, 0.90, 0.15], [ 0.5,  0.5, -0.5, 0.95, 0.95, 0.40], [-0.5,  0.5, -0.5, 0.95, 0.95, 0.40],
            // Bottom (-Y) - Orange
            [-0.5, -0.5, -0.5, 0.95, 0.50, 0.10], [ 0.5, -0.5, -0.5, 0.95, 0.50, 0.10], [ 0.5, -0.5,  0.5, 0.95, 0.65, 0.20],
            [-0.5, -0.5, -0.5, 0.95, 0.50, 0.10], [ 0.5, -0.5,  0.5, 0.95, 0.65, 0.20], [-0.5, -0.5,  0.5, 0.95, 0.65, 0.20],
        ];
        // Copy 36*6 = 216 floats (864 bytes) into buf_b (already 4096 bytes mapped as sl_b)
        let flat_verts: &[u32] =
            slice::from_raw_parts(cube_verts.as_ptr().cast::<u32>(), 36 * 6);
        sl_b[..flat_verts.len()].copy_from_slice(flat_verts);

        // Build rotated orthographic/perspective 3D MVP matrix (column-major, yaw=35deg, pitch=25deg, scale=0.85)
        let (sy, cy) = (35.0f32.to_radians().sin(), 35.0f32.to_radians().cos());
        let (sp, cp) = (25.0f32.to_radians().sin(), 25.0f32.to_radians().cos());
        let s = 0.85f32;
        #[rustfmt::skip]
        let mvp_col_major: [f32; 16] = [
            s * cy,        s * sy * sp,   s * sy * cp * 0.25, 0.0,
            0.0,           s * cp,       -s * sp * 0.25,      0.0,
           -s * sy,        s * cy * sp,   s * cy * cp * 0.25, 0.0,
            0.0,           0.0,           0.5,                1.0,
        ];

        let cube_vs_spv = a825_spirv::test_shaders::build_spirv_vkcube_color_vs();
        let cube_vs_ci = VkShaderModuleCreateInfo {
            sType: 16,
            pNext: ptr::null(),
            flags: 0,
            codeSize: cube_vs_spv.len() * 4,
            pCode: cube_vs_spv.as_ptr(),
        };
        let mut cube_vs_mod: VkShaderModule = 0;
        if vkCreateShaderModule(device, &cube_vs_ci, ptr::null(), &mut cube_vs_mod) != 0 {
            return Err("Test G: vkCreateShaderModule(vkcube_color_vs) failed".into());
        }
        let vbind = VkVertexInputBindingDescription {
            binding: 0,
            stride: 24,
            inputRate: 0,
        };
        let vattrs = [
            VkVertexInputAttributeDescription { location: 0, binding: 0, format: 106, offset: 0 },
            VkVertexInputAttributeDescription { location: 1, binding: 0, format: 106, offset: 12 },
        ];
        let vi_ci = VkPipelineVertexInputStateCreateInfo {
            sType: 19,
            pNext: ptr::null(),
            flags: 0,
            vertexBindingDescriptionCount: 1,
            pVertexBindingDescriptions: &vbind,
            vertexAttributeDescriptionCount: 2,
            pVertexAttributeDescriptions: vattrs.as_ptr(),
        };
        let cube_stages = [
            VkPipelineShaderStageCreateInfo {
                sType: 18,
                pNext: ptr::null(),
                flags: 0,
                stage: 0x01,
                module: cube_vs_mod,
                pName: b"main\0".as_ptr().cast(),
                pSpecializationInfo: ptr::null(),
            },
            VkPipelineShaderStageCreateInfo {
                sType: 18,
                pNext: ptr::null(),
                flags: 0,
                stage: 0x10,
                module: fs_mod,
                pName: b"main\0".as_ptr().cast(),
                pSpecializationInfo: ptr::null(),
            },
        ];
        let cube_gpci = VkGraphicsPipelineCreateInfo {
            sType: 28,
            pNext: ptr::null(),
            flags: 0,
            stageCount: 2,
            pStages: cube_stages.as_ptr(),
            pVertexInputState: (&vi_ci as *const VkPipelineVertexInputStateCreateInfo).cast(),
            pInputAssemblyState: ptr::null(),
            pTessellationState: ptr::null(),
            pViewportState: ptr::null(),
            pRasterizationState: ptr::null(),
            pMultisampleState: ptr::null(),
            pDepthStencilState: ptr::null(),
            pColorBlendState: ptr::null(),
            pDynamicState: ptr::null(),
            layout: 0x2001,
            renderPass: rpass,
            subpass: 0,
            basePipelineHandle: 0,
            basePipelineIndex: -1,
        };
        let mut cube_pipe: VkPipeline = 0;
        if vkCreateGraphicsPipelines(device, 0, 1, &cube_gpci, ptr::null(), &mut cube_pipe) != 0 {
            return Err("Test G: vkCreateGraphicsPipelines(vkcube) failed".into());
        }

        // Render 3D cube in Sysmem
        env::set_var("YASVARA_RENDER_MODE", "sysmem");
        fb_pixels.fill(0);
        let vbo_off: u64 = 0;
        vkResetFences(device, 1, &fence);
        vkBeginCommandBuffer(cb, ptr::null());
        vkCmdBeginRenderPass(cb, &rpbi, 0);
        vkCmdBindPipeline(cb, 0, cube_pipe);
        vkCmdBindVertexBuffers(cb, 0, 1, &buf_b, &vbo_off);
        vkCmdPushConstants(cb, 0x2001, 0x01, 0, 64, mvp_col_major.as_ptr().cast());
        vkCmdDraw(cb, 36, 1, 0, 0);
        vkCmdEndRenderPass(cb);
        vkEndCommandBuffer(cb);

        let t_cube = Instant::now();
        if vkQueueSubmit(queue, 1, &submit, fence) != 0
            || vkWaitForFences(device, 1, &fence, 1, 5_000_000_000) != 0
        {
            return Err("Test G (3D vkcube Sysmem) submit/wait failed".into());
        }
        let cube_sys_us = t_cube.elapsed().as_micros();
        let cube_sysmem_snap = fb_pixels.to_vec();
        let cube_non_bg = cube_sysmem_snap
            .chunks_exact(4)
            .filter(|px| *px != expect_bg)
            .count();
        let center_idx = ((H / 2) * W + (W / 2)) as usize * 4;
        let cube_center = &cube_sysmem_snap[center_idx..center_idx + 4];
        let cube_corner = &cube_sysmem_snap[0..4];
        if cube_non_bg < 2000 || cube_corner != expect_bg {
            return Err(format!(
                "Test G (3D vkcube): unexpected rasterization non_bg={cube_non_bg} corner={cube_corner:?} center={cube_center:?}"
            ));
        }

        // Render exact same 3D cube in GMEM 2.375 MiB and verify bit-for-bit identical!
        env::set_var("YASVARA_RENDER_MODE", "gmem");
        fb_pixels.fill(0);
        vkResetFences(device, 1, &fence);
        let t_cube_gmem = Instant::now();
        if vkQueueSubmit(queue, 1, &submit, fence) != 0
            || vkWaitForFences(device, 1, &fence, 1, 5_000_000_000) != 0
        {
            return Err("Test G (3D vkcube GMEM) submit/wait failed".into());
        }
        let cube_gmem_us = t_cube_gmem.elapsed().as_micros();
        let cube_diff = (0..(W * H) as usize)
            .filter(|&i| fb_pixels[i * 4..i * 4 + 4] != cube_sysmem_snap[i * 4..i * 4 + 4])
            .count();
        if cube_diff > 0 {
            return Err(format!("Test G (3D vkcube GMEM vs Sysmem): {cube_diff}/65536 pixels differed!"));
        }
        println!(
            "[TEST G PASS] 3D vkcube (VFD VBO 36v + mat4 MVP PushConst + SPIR-V 1.3): non_bg={cube_non_bg}px corner={cube_corner:?} center={cube_center:?} | Sysmem={cube_sys_us}us GMEM={cube_gmem_us}us (65536/65536 BIT-FOR-BIT)!"
        );
    }

    // --- Test H: UE / Unity Readiness Hardware Verification ---
    // H1: Vulkan 1.1-1.3 entrypoints + pNext chains (Features2, BDA, QueryPool, Event, TimelineSem)
    // H2: Hardware Depth Test (D32_SFLOAT, LESS) + Graphics UBO (SC_UNIFORM)
    // H3: Hardware Alpha Blending (SRC_ALPHA, ONE_MINUS_SRC_ALPHA)
    // H4: Hardware 2D Texture Sampling (vkCmdCopyBufferToImage + A8xxTexMemobj/Samp + UBO tint)
    {
        #[repr(C)]
        struct VkPhysicalDeviceVulkan12Features {
            sType: u32,
            pNext: *mut c_void,
            flags: [u32; 47],
        }
        #[repr(C)]
        struct VkPhysicalDeviceVulkan13Features {
            sType: u32,
            pNext: *mut c_void,
            flags: [u32; 15],
        }
        #[repr(C)]
        struct VkPhysicalDeviceFeatures2H {
            sType: u32,
            pNext: *mut c_void,
            features: [u32; 55],
        }
        #[repr(C)]
        struct VkBufferDeviceAddressInfo {
            sType: u32,
            pNext: *const c_void,
            buffer: VkBuffer,
        }
        #[repr(C)]
        struct VkQueryPoolCreateInfo {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
            queryType: u32,
            queryCount: u32,
            pipelineStatistics: u32,
        }
        #[repr(C)]
        struct VkEventCreateInfo {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
        }
        #[repr(C)]
        struct VkSemaphoreTypeCreateInfo {
            sType: u32,
            pNext: *const c_void,
            semaphoreType: u32,
            initialValue: u64,
        }
        #[repr(C)]
        struct VkSemaphoreCreateInfo {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
        }
        #[repr(C)]
        struct VkSemaphoreSignalInfo {
            sType: u32,
            pNext: *const c_void,
            semaphore: u64,
            value: u64,
        }
        #[repr(C)]
        struct VkSemaphoreWaitInfo {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
            semaphoreCount: u32,
            pSemaphores: *const u64,
            pValues: *const u64,
        }
        #[repr(C)]
        struct VkDescriptorImageInfo {
            sampler: u64,
            imageView: VkImageView,
            imageLayout: u32,
        }
        #[repr(C)]
        struct VkBufferImageCopy {
            bufferOffset: u64,
            bufferRowLength: u32,
            bufferImageHeight: u32,
            imageSubresource: [u32; 4],
            imageOffset: [i32; 3],
            imageExtent: [u32; 3],
        }
        #[repr(C)]
        struct VkSamplerCreateInfoH {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
            magFilter: u32,
            minFilter: u32,
            mipmapMode: u32,
            addressModeU: u32,
            addressModeV: u32,
            addressModeW: u32,
            mipLodBias: f32,
            anisotropyEnable: u32,
            maxAnisotropy: f32,
            compareEnable: u32,
            compareOp: u32,
            minLod: f32,
            maxLod: f32,
            borderColor: u32,
            unnormalizedCoordinates: u32,
        }
        #[repr(C)]
        struct VkPipelineDepthStencilStateCreateInfo {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
            depthTestEnable: u32,
            depthWriteEnable: u32,
            depthCompareOp: u32,
            depthBoundsTestEnable: u32,
            stencilTestEnable: u32,
            front: [u32; 7],
            back: [u32; 7],
            minDepthBounds: f32,
            maxDepthBounds: f32,
        }
        #[repr(C)]
        struct VkPipelineColorBlendAttachmentState {
            blendEnable: u32,
            srcColorBlendFactor: u32,
            dstColorBlendFactor: u32,
            colorBlendOp: u32,
            srcAlphaBlendFactor: u32,
            dstAlphaBlendFactor: u32,
            alphaBlendOp: u32,
            colorWriteMask: u32,
        }
        #[repr(C)]
        struct VkPipelineColorBlendStateCreateInfo {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
            logicOpEnable: u32,
            logicOp: u32,
            attachmentCount: u32,
            pAttachments: *const VkPipelineColorBlendAttachmentState,
            blendConstants: [f32; 4],
        }
        #[repr(C)]
        struct VkVertexInputBindingDescriptionH {
            binding: u32,
            stride: u32,
            inputRate: u32,
        }
        #[repr(C)]
        struct VkVertexInputAttributeDescriptionH {
            location: u32,
            binding: u32,
            format: u32,
            offset: u32,
        }
        #[repr(C)]
        struct VkPipelineVertexInputStateCreateInfoH {
            sType: u32,
            pNext: *const c_void,
            flags: u32,
            vertexBindingDescriptionCount: u32,
            pVertexBindingDescriptions: *const VkVertexInputBindingDescriptionH,
            vertexAttributeDescriptionCount: u32,
            pVertexAttributeDescriptions: *const VkVertexInputAttributeDescriptionH,
        }

        // Resolve H1 entrypoints
        let vkGetPhysicalDeviceFeatures2H = load!("vkGetPhysicalDeviceFeatures2", unsafe extern "C" fn(VkPhysicalDevice, *mut VkPhysicalDeviceFeatures2H));
        let vkGetBufferDeviceAddress = load!("vkGetBufferDeviceAddress", unsafe extern "C" fn(VkDevice, *const VkBufferDeviceAddressInfo) -> u64);
        let vkCreateQueryPool = load!("vkCreateQueryPool", unsafe extern "C" fn(VkDevice, *const VkQueryPoolCreateInfo, *const c_void, *mut u64) -> VkResult);
        let vkDestroyQueryPool = load!("vkDestroyQueryPool", unsafe extern "C" fn(VkDevice, u64, *const c_void));
        let vkGetQueryPoolResults = load!("vkGetQueryPoolResults", unsafe extern "C" fn(VkDevice, u64, u32, u32, usize, *mut c_void, u64, u32) -> VkResult);
        let vkCreateEvent = load!("vkCreateEvent", unsafe extern "C" fn(VkDevice, *const VkEventCreateInfo, *const c_void, *mut u64) -> VkResult);
        let vkDestroyEvent = load!("vkDestroyEvent", unsafe extern "C" fn(VkDevice, u64, *const c_void));
        let vkSetEvent = load!("vkSetEvent", unsafe extern "C" fn(VkDevice, u64) -> VkResult);
        let vkGetEventStatus = load!("vkGetEventStatus", unsafe extern "C" fn(VkDevice, u64) -> VkResult);
        let vkResetEvent = load!("vkResetEvent", unsafe extern "C" fn(VkDevice, u64) -> VkResult);
        let vkCreateSemaphore = load!("vkCreateSemaphore", unsafe extern "C" fn(VkDevice, *const VkSemaphoreCreateInfo, *const c_void, *mut u64) -> VkResult);
        let vkDestroySemaphore = load!("vkDestroySemaphore", unsafe extern "C" fn(VkDevice, u64, *const c_void));
        let vkSignalSemaphore = load!("vkSignalSemaphore", unsafe extern "C" fn(VkDevice, *const VkSemaphoreSignalInfo) -> VkResult);
        let vkWaitSemaphores = load!("vkWaitSemaphores", unsafe extern "C" fn(VkDevice, *const VkSemaphoreWaitInfo, u64) -> VkResult);
        let vkGetSemaphoreCounterValue = load!("vkGetSemaphoreCounterValue", unsafe extern "C" fn(VkDevice, u64, *mut u64) -> VkResult);
        let vkCreateSamplerH = load!("vkCreateSampler", unsafe extern "C" fn(VkDevice, *const VkSamplerCreateInfoH, *const c_void, *mut u64) -> VkResult);
        let vkCmdCopyBufferToImage = load!("vkCmdCopyBufferToImage", unsafe extern "C" fn(VkCommandBuffer, VkBuffer, VkImage, u32, u32, *const VkBufferImageCopy));
        let vkCmdBindVertexBuffers = load!("vkCmdBindVertexBuffers", unsafe extern "C" fn(VkCommandBuffer, u32, u32, *const VkBuffer, *const u64));

        // H1: pNext Features2 + BDA + QueryPool + Event + TimelineSemaphore
        let mut f13 = VkPhysicalDeviceVulkan13Features { sType: 53, pNext: ptr::null_mut(), flags: [0; 15] };
        let mut f12 = VkPhysicalDeviceVulkan12Features { sType: 51, pNext: (&mut f13 as *mut VkPhysicalDeviceVulkan13Features).cast(), flags: [0; 47] };
        let mut f2 = VkPhysicalDeviceFeatures2H { sType: 1000059000, pNext: (&mut f12 as *mut VkPhysicalDeviceVulkan12Features).cast(), features: [0; 55] };
        vkGetPhysicalDeviceFeatures2H(phys, &mut f2);
        // f13: dynamicRendering is flags[11], synchronization2 is flags[12]
        // f12: timelineSemaphore is flags[37], bufferDeviceAddress is flags[38]
        if f13.flags[11] != 1 || f13.flags[12] != 1 || f12.flags[37] != 1 || f12.flags[38] != 1 {
            return Err(format!("Test H1: pNext Features2 mismatch f13={:?} f12[37,38]={:?}", &f13.flags[11..13], [f12.flags[37], f12.flags[38]]));
        }
        let bda_info = VkBufferDeviceAddressInfo { sType: 1000244001, pNext: ptr::null(), buffer: buf_a };
        let bda = vkGetBufferDeviceAddress(device, &bda_info);
        if bda == 0 {
            return Err("Test H1: vkGetBufferDeviceAddress returned 0".into());
        }
        let mut qpool: u64 = 0;
        let qpci = VkQueryPoolCreateInfo { sType: 11, pNext: ptr::null(), flags: 0, queryType: 2, queryCount: 2, pipelineStatistics: 0 };
        if vkCreateQueryPool(device, &qpci, ptr::null(), &mut qpool) != 0 {
            return Err("Test H1: vkCreateQueryPool failed".into());
        }
        let mut qres = [0u64; 2];
        let _ = vkGetQueryPoolResults(device, qpool, 0, 2, 16, qres.as_mut_ptr().cast(), 8, 1);
        vkDestroyQueryPool(device, qpool, ptr::null());

        let mut evt: u64 = 0;
        let eci = VkEventCreateInfo { sType: 10, pNext: ptr::null(), flags: 0 };
        if vkCreateEvent(device, &eci, ptr::null(), &mut evt) != 0
            || vkSetEvent(device, evt) != 0
            || vkGetEventStatus(device, evt) != 1
            || vkResetEvent(device, evt) != 0
        {
            return Err("Test H1: Event lifecycle failed".into());
        }
        vkDestroyEvent(device, evt, ptr::null());

        let ttype = VkSemaphoreTypeCreateInfo { sType: 1000207002, pNext: ptr::null(), semaphoreType: 1, initialValue: 5 };
        let sci = VkSemaphoreCreateInfo { sType: 9, pNext: (&ttype as *const VkSemaphoreTypeCreateInfo).cast(), flags: 0 };
        let mut tsem: u64 = 0;
        if vkCreateSemaphore(device, &sci, ptr::null(), &mut tsem) != 0 {
            return Err("Test H1: Timeline vkCreateSemaphore failed".into());
        }
        let sig_info = VkSemaphoreSignalInfo { sType: 1000207005, pNext: ptr::null(), semaphore: tsem, value: 42 };
        let wait_val = 42u64;
        let wait_info = VkSemaphoreWaitInfo { sType: 1000207004, pNext: ptr::null(), flags: 0, semaphoreCount: 1, pSemaphores: &tsem, pValues: &wait_val };
        let mut cur_val = 0u64;
        if vkSignalSemaphore(device, &sig_info) != 0
            || vkGetSemaphoreCounterValue(device, tsem, &mut cur_val) != 0
            || cur_val != 42
            || vkWaitSemaphores(device, &wait_info, 1_000_000) != 0
        {
            return Err(format!("Test H1: Timeline semaphore failed (val={cur_val})"));
        }
        vkDestroySemaphore(device, tsem, ptr::null());

        // Helper: allocate host-visible buffer + memory
        let alloc_host_buf = |sz: u64, usage: u32| -> Result<(VkBuffer, VkDeviceMemory, *mut u8), String> {
            let bci = VkBufferCreateInfo {
                sType: 12, pNext: ptr::null(), flags: 0, size: sz, usage,
                sharingMode: 0, queueFamilyIndexCount: 0, pQueueFamilyIndices: ptr::null(),
            };
            let mut b: VkBuffer = 0;
            if vkCreateBuffer(device, &bci, ptr::null(), &mut b) != 0 {
                return Err("vkCreateBuffer failed".into());
            }
            let mut req = VkMemoryRequirements::default();
            vkGetBufferMemoryRequirements(device, b, &mut req);
            let mai = VkMemoryAllocateInfo { sType: 5, pNext: ptr::null(), allocationSize: req.size.max(4096), memoryTypeIndex: 0 };
            let mut m: VkDeviceMemory = 0;
            if vkAllocateMemory(device, &mai, ptr::null(), &mut m) != 0 || vkBindBufferMemory(device, b, m, 0) != 0 {
                return Err("vkAllocateMemory/BindBuffer failed".into());
            }
            let mut p: *mut c_void = ptr::null_mut();
            if vkMapMemory(device, m, 0, req.size.max(4096), 0, &mut p) != 0 {
                return Err("vkMapMemory failed".into());
            }
            Ok((b, m, p.cast::<u8>()))
        };

        // Compile quad_uv VS, ubo_color FS, ubo_tex FS
        let make_shader = |words: &[u32]| -> Result<VkShaderModule, String> {
            let ci = VkShaderModuleCreateInfo { sType: 16, pNext: ptr::null(), flags: 0, codeSize: words.len() * 4, pCode: words.as_ptr() };
            let mut m: VkShaderModule = 0;
            if vkCreateShaderModule(device, &ci, ptr::null(), &mut m) != 0 {
                return Err("vkCreateShaderModule failed".into());
            }
            Ok(m)
        };
        let quad_vs_mod = make_shader(&a825_spirv::test_shaders::build_spirv_quad_uv_vs())?;
        let ubo_col_fs_mod = make_shader(&a825_spirv::test_shaders::build_spirv_ubo_color_fs())?;
        let ubo_tex_fs_mod = make_shader(&a825_spirv::test_shaders::build_spirv_ubo_tex_fs())?;

        // Fullscreen quad vertex buffers (pos vec3 + uv vec2 = 20 bytes/vert, 6 verts)
        let make_quad_vbo = |z: f32| -> Result<VkBuffer, String> {
            let (b, _m, ptr) = alloc_host_buf(4096, 0x80)?;
            let verts: [[f32; 5]; 6] = [
                [-1.0, -1.0, z, 0.0, 0.0],
                [ 1.0, -1.0, z, 1.0, 0.0],
                [ 1.0,  1.0, z, 1.0, 1.0],
                [-1.0, -1.0, z, 0.0, 0.0],
                [ 1.0,  1.0, z, 1.0, 1.0],
                [-1.0,  1.0, z, 0.0, 1.0],
            ];
            ptr::copy_nonoverlapping(verts.as_ptr().cast::<u8>(), ptr, std::mem::size_of_val(&verts));
            Ok(b)
        };
        let vbo_near = make_quad_vbo(0.2)?;
        let vbo_far = make_quad_vbo(0.8)?;

        let q_bind = VkVertexInputBindingDescriptionH { binding: 0, stride: 20, inputRate: 0 };
        let q_attrs = [
            VkVertexInputAttributeDescriptionH { location: 0, binding: 0, format: 106, offset: 0 }, // R32G32B32_SFLOAT
            VkVertexInputAttributeDescriptionH { location: 1, binding: 0, format: 103, offset: 12 }, // R32G32_SFLOAT
        ];
        let q_vi = VkPipelineVertexInputStateCreateInfoH {
            sType: 19, pNext: ptr::null(), flags: 0,
            vertexBindingDescriptionCount: 1, pVertexBindingDescriptions: &q_bind,
            vertexAttributeDescriptionCount: 2, pVertexAttributeDescriptions: q_attrs.as_ptr(),
        };

        // H2: Depth Test (D32_SFLOAT, LESS) + Graphics UBO
        let depth_ici = VkImageCreateInfo {
            sType: 14, pNext: ptr::null(), flags: 0, imageType: 1, format: 126, // D32_SFLOAT
            extent: VkExtent3D { width: W, height: H, depth: 1 },
            mipLevels: 1, arrayLayers: 1, samples: 1, tiling: 1,
            usage: 0x20, sharingMode: 0, queueFamilyIndexCount: 0, pQueueFamilyIndices: ptr::null(), initialLayout: 0,
        };
        let mut depth_img: VkImage = 0;
        if vkCreateImage(device, &depth_ici, ptr::null(), &mut depth_img) != 0 {
            return Err("Test H2: vkCreateImage(D32_SFLOAT) failed".into());
        }
        let mut dreq = VkMemoryRequirements::default();
        vkGetImageMemoryRequirements(device, depth_img, &mut dreq);
        let dmai = VkMemoryAllocateInfo { sType: 5, pNext: ptr::null(), allocationSize: dreq.size, memoryTypeIndex: 0 };
        let mut depth_mem: VkDeviceMemory = 0;
        if vkAllocateMemory(device, &dmai, ptr::null(), &mut depth_mem) != 0
            || vkBindImageMemory(device, depth_img, depth_mem, 0) != 0
        {
            return Err("Test H2: depth image alloc/bind failed".into());
        }
        let divci = VkImageViewCreateInfo {
            sType: 15, pNext: ptr::null(), flags: 0, image: depth_img, viewType: 1, format: 126,
            components: [0; 4], subresourceRange: [2, 0, 1, 0, 1],
        };
        let mut depth_view: VkImageView = 0;
        if vkCreateImageView(device, &divci, ptr::null(), &mut depth_view) != 0 {
            return Err("Test H2: depth vkCreateImageView failed".into());
        }
        let rp_clear_atts = [
            VkAttachmentDescription { flags: 0, format: 37, samples: 1, loadOp: 1, storeOp: 0, stencilLoadOp: 2, stencilStoreOp: 1, initialLayout: 0, finalLayout: 2 },
            VkAttachmentDescription { flags: 0, format: 126, samples: 1, loadOp: 1, storeOp: 0, stencilLoadOp: 2, stencilStoreOp: 1, initialLayout: 0, finalLayout: 3 },
        ];
        let rp_load_atts = [
            VkAttachmentDescription { flags: 0, format: 37, samples: 1, loadOp: 0, storeOp: 0, stencilLoadOp: 2, stencilStoreOp: 1, initialLayout: 2, finalLayout: 2 },
            VkAttachmentDescription { flags: 0, format: 126, samples: 1, loadOp: 0, storeOp: 0, stencilLoadOp: 2, stencilStoreOp: 1, initialLayout: 3, finalLayout: 3 },
        ];
        let mut rp_depth_clear: VkRenderPass = 0;
        let mut rp_depth_load: VkRenderPass = 0;
        let rpci_dc = VkRenderPassCreateInfo { sType: 38, pNext: ptr::null(), flags: 0, attachmentCount: 2, pAttachments: rp_clear_atts.as_ptr(), subpassCount: 0, pSubpasses: ptr::null(), dependencyCount: 0, pDependencies: ptr::null() };
        let rpci_dl = VkRenderPassCreateInfo { sType: 38, pNext: ptr::null(), flags: 0, attachmentCount: 2, pAttachments: rp_load_atts.as_ptr(), subpassCount: 0, pSubpasses: ptr::null(), dependencyCount: 0, pDependencies: ptr::null() };
        if vkCreateRenderPass(device, &rpci_dc, ptr::null(), &mut rp_depth_clear) != 0
            || vkCreateRenderPass(device, &rpci_dl, ptr::null(), &mut rp_depth_load) != 0
        {
            return Err("Test H2: vkCreateRenderPass(depth) failed".into());
        }
        let fb_atts = [img_view, depth_view];
        let fbci_d = VkFramebufferCreateInfo { sType: 37, pNext: ptr::null(), flags: 0, renderPass: rp_depth_clear, attachmentCount: 2, pAttachments: fb_atts.as_ptr(), width: W, height: H, layers: 1 };
        let mut fb_depth: VkFramebuffer = 0;
        if vkCreateFramebuffer(device, &fbci_d, ptr::null(), &mut fb_depth) != 0 {
            return Err("Test H2: vkCreateFramebuffer(depth) failed".into());
        }
        let ds_state = VkPipelineDepthStencilStateCreateInfo {
            sType: 25, pNext: ptr::null(), flags: 0,
            depthTestEnable: 1, depthWriteEnable: 1, depthCompareOp: 1, // VK_COMPARE_OP_LESS
            depthBoundsTestEnable: 0, stencilTestEnable: 0,
            front: [0; 7], back: [0; 7], minDepthBounds: 0.0, maxDepthBounds: 1.0,
        };
        let depth_stages = [
            VkPipelineShaderStageCreateInfo { sType: 18, pNext: ptr::null(), flags: 0, stage: 0x01, module: quad_vs_mod, pName: b"main\0".as_ptr().cast(), pSpecializationInfo: ptr::null() },
            VkPipelineShaderStageCreateInfo { sType: 18, pNext: ptr::null(), flags: 0, stage: 0x10, module: ubo_col_fs_mod, pName: b"main\0".as_ptr().cast(), pSpecializationInfo: ptr::null() },
        ];
        let depth_gpci = VkGraphicsPipelineCreateInfo {
            sType: 28, pNext: ptr::null(), flags: 0, stageCount: 2, pStages: depth_stages.as_ptr(),
            pVertexInputState: (&q_vi as *const VkPipelineVertexInputStateCreateInfoH).cast(),
            pInputAssemblyState: ptr::null(), pTessellationState: ptr::null(), pViewportState: ptr::null(),
            pRasterizationState: ptr::null(), pMultisampleState: ptr::null(),
            pDepthStencilState: (&ds_state as *const VkPipelineDepthStencilStateCreateInfo).cast(),
            pColorBlendState: ptr::null(), pDynamicState: ptr::null(),
            layout: 0x2001, renderPass: rp_depth_clear, subpass: 0, basePipelineHandle: 0, basePipelineIndex: -1,
        };
        let mut depth_pipe: VkPipeline = 0;
        if vkCreateGraphicsPipelines(device, 0, 1, &depth_gpci, ptr::null(), &mut depth_pipe) != 0 {
            return Err("Test H2: vkCreateGraphicsPipelines(depth) failed".into());
        }

        // UBOs: green (0,1,0,1), red (1,0,0,1), half-alpha red (1,0,0,0.5), tint (0.5,1,0.5,1)
        let make_ubo_ds = |rgba: [f32; 4]| -> Result<VkDescriptorSet, String> {
            let (b, _m, ptr) = alloc_host_buf(256, 0x10)?;
            ptr::copy_nonoverlapping(rgba.as_ptr().cast::<u8>(), ptr, 16);
            let mut ds: VkDescriptorSet = 0;
            let dsai = VkDescriptorSetAllocateInfo { sType: 34, pNext: ptr::null(), descriptorPool: dpool, descriptorSetCount: 1, pSetLayouts: &dsl };
            if vkAllocateDescriptorSets(device, &dsai, &mut ds) != 0 {
                return Err("vkAllocateDescriptorSets failed".into());
            }
            let bi = VkDescriptorBufferInfo { buffer: b, offset: 0, range: 16 };
            let w = VkWriteDescriptorSet {
                sType: 35, pNext: ptr::null(), dstSet: ds, dstBinding: 0, dstArrayElement: 0,
                descriptorCount: 1, descriptorType: 6, // UNIFORM_BUFFER
                pImageInfo: ptr::null(), pBufferInfo: &bi, pTexelBufferView: ptr::null(),
            };
            vkUpdateDescriptorSets(device, 1, &w, 0, ptr::null());
            Ok(ds)
        };
        let ds_green = make_ubo_ds([0.0, 1.0, 0.0, 1.0])?;
        let ds_red = make_ubo_ds([1.0, 0.0, 0.0, 1.0])?;
        let ds_half_red = make_ubo_ds([1.0, 0.0, 0.0, 0.5])?;

        // Pass 1: clear color=(0,0,0,1), depth=1.0, draw near green quad (z=0.2)
        // Pass 2: load color & depth, draw far red quad (z=0.8) -> MUST be rejected by depth test!
        let clear_cd = [[0.0f32, 0.0, 0.0, 1.0], [1.0f32, 0.0, 0.0, 0.0]];
        let rpbi_dc = VkRenderPassBeginInfo {
            sType: 43, pNext: ptr::null(), renderPass: rp_depth_clear, framebuffer: fb_depth,
            renderArea: [0, 0, W, H], clearValueCount: 2, pClearValues: clear_cd.as_ptr(),
        };
        let rpbi_dl = VkRenderPassBeginInfo {
            sType: 43, pNext: ptr::null(), renderPass: rp_depth_load, framebuffer: fb_depth,
            renderArea: [0, 0, W, H], clearValueCount: 0, pClearValues: ptr::null(),
        };
        let vbo_off0: u64 = 0;
        env::set_var("YASVARA_RENDER_MODE", "sysmem");
        fb_pixels.fill(0);
        vkResetFences(device, 1, &fence);
        vkBeginCommandBuffer(cb, ptr::null());
        vkCmdBeginRenderPass(cb, &rpbi_dc, 0);
        vkCmdBindPipeline(cb, 0, depth_pipe);
        vkCmdBindDescriptorSets(cb, 0, 0x2001, 0, 1, &ds_green, 0, ptr::null());
        vkCmdBindVertexBuffers(cb, 0, 1, &vbo_near, &vbo_off0);
        vkCmdDraw(cb, 6, 1, 0, 0);
        vkCmdEndRenderPass(cb);
        vkCmdBeginRenderPass(cb, &rpbi_dl, 0);
        vkCmdBindPipeline(cb, 0, depth_pipe);
        vkCmdBindDescriptorSets(cb, 0, 0x2001, 0, 1, &ds_red, 0, ptr::null());
        vkCmdBindVertexBuffers(cb, 0, 1, &vbo_far, &vbo_off0);
        vkCmdDraw(cb, 6, 1, 0, 0);
        vkCmdEndRenderPass(cb);
        vkEndCommandBuffer(cb);
        let t_h2 = Instant::now();
        if vkQueueSubmit(queue, 1, &submit, fence) != 0
            || vkWaitForFences(device, 1, &fence, 1, 5_000_000_000) != 0
        {
            return Err("Test H2 (Depth Test) submit/wait failed".into());
        }
        let h2_us = t_h2.elapsed().as_micros();
        let c_idx = ((H / 2) * W + (W / 2)) as usize * 4;
        let depth_px = [fb_pixels[c_idx], fb_pixels[c_idx + 1], fb_pixels[c_idx + 2], fb_pixels[c_idx + 3]];
        if depth_px[0] > 2 || depth_px[1] < 253 || depth_px[2] > 2 {
            return Err(format!("Test H2 (Depth Test): expected GREEN [0,255,0,255], got {depth_px:?}"));
        }

        // H3: Hardware Alpha Blending (50% red over solid blue -> purple ~[128, 0, 128, 255])
        let blend_att = VkPipelineColorBlendAttachmentState {
            blendEnable: 1,
            srcColorBlendFactor: 6, // SRC_ALPHA
            dstColorBlendFactor: 7, // ONE_MINUS_SRC_ALPHA
            colorBlendOp: 0,        // ADD
            srcAlphaBlendFactor: 1, // ONE
            dstAlphaBlendFactor: 0, // ZERO
            alphaBlendOp: 0,
            colorWriteMask: 0xf,
        };
        let blend_ci = VkPipelineColorBlendStateCreateInfo {
            sType: 26, pNext: ptr::null(), flags: 0, logicOpEnable: 0, logicOp: 0,
            attachmentCount: 1, pAttachments: &blend_att, blendConstants: [0.0; 4],
        };
        let blend_gpci = VkGraphicsPipelineCreateInfo {
            sType: 28, pNext: ptr::null(), flags: 0, stageCount: 2, pStages: depth_stages.as_ptr(),
            pVertexInputState: (&q_vi as *const VkPipelineVertexInputStateCreateInfoH).cast(),
            pInputAssemblyState: ptr::null(), pTessellationState: ptr::null(), pViewportState: ptr::null(),
            pRasterizationState: ptr::null(), pMultisampleState: ptr::null(),
            pDepthStencilState: ptr::null(),
            pColorBlendState: (&blend_ci as *const VkPipelineColorBlendStateCreateInfo).cast(),
            pDynamicState: ptr::null(),
            layout: 0x2001, renderPass: rpass, subpass: 0, basePipelineHandle: 0, basePipelineIndex: -1,
        };
        let mut blend_pipe: VkPipeline = 0;
        if vkCreateGraphicsPipelines(device, 0, 1, &blend_gpci, ptr::null(), &mut blend_pipe) != 0 {
            return Err("Test H3: vkCreateGraphicsPipelines(blend) failed".into());
        }
        let blue_clear = [0.0f32, 0.0, 1.0, 1.0];
        let rpbi_blue = VkRenderPassBeginInfo {
            sType: 43, pNext: ptr::null(), renderPass: rpass, framebuffer: fbuf,
            renderArea: [0, 0, W, H], clearValueCount: 1, pClearValues: &blue_clear,
        };
        fb_pixels.fill(0);
        vkResetFences(device, 1, &fence);
        vkBeginCommandBuffer(cb, ptr::null());
        vkCmdBeginRenderPass(cb, &rpbi_blue, 0);
        vkCmdBindPipeline(cb, 0, blend_pipe);
        vkCmdBindDescriptorSets(cb, 0, 0x2001, 0, 1, &ds_half_red, 0, ptr::null());
        vkCmdBindVertexBuffers(cb, 0, 1, &vbo_near, &vbo_off0);
        vkCmdDraw(cb, 6, 1, 0, 0);
        vkCmdEndRenderPass(cb);
        vkEndCommandBuffer(cb);
        let t_h3 = Instant::now();
        if vkQueueSubmit(queue, 1, &submit, fence) != 0
            || vkWaitForFences(device, 1, &fence, 1, 5_000_000_000) != 0
        {
            return Err("Test H3 (Alpha Blend) submit/wait failed".into());
        }
        let h3_us = t_h3.elapsed().as_micros();
        let blend_px = [fb_pixels[c_idx], fb_pixels[c_idx + 1], fb_pixels[c_idx + 2], fb_pixels[c_idx + 3]];
        if !(122..=134).contains(&blend_px[0]) || blend_px[1] > 2 || !(122..=134).contains(&blend_px[2]) {
            return Err(format!("Test H3 (Alpha Blend): expected PURPLE ~[128,0,128,*], got {blend_px:?}"));
        }

        // H4: Hardware 2D Texture Sampling (4x4 RGBA8 checkerboard via vkCmdCopyBufferToImage + UBO tint)
        let tex_ici = VkImageCreateInfo {
            sType: 14, pNext: ptr::null(), flags: 0, imageType: 1, format: 37, // R8G8B8A8_UNORM
            extent: VkExtent3D { width: 4, height: 4, depth: 1 },
            mipLevels: 1, arrayLayers: 1, samples: 1, tiling: 1,
            usage: 0x06, // TRANSFER_DST | SAMPLED
            sharingMode: 0, queueFamilyIndexCount: 0, pQueueFamilyIndices: ptr::null(), initialLayout: 0,
        };
        let mut tex_img: VkImage = 0;
        if vkCreateImage(device, &tex_ici, ptr::null(), &mut tex_img) != 0 {
            return Err("Test H4: vkCreateImage(4x4 tex) failed".into());
        }
        let mut treq = VkMemoryRequirements::default();
        vkGetImageMemoryRequirements(device, tex_img, &mut treq);
        let tmai = VkMemoryAllocateInfo { sType: 5, pNext: ptr::null(), allocationSize: treq.size.max(4096), memoryTypeIndex: 0 };
        let mut tex_mem: VkDeviceMemory = 0;
        if vkAllocateMemory(device, &tmai, ptr::null(), &mut tex_mem) != 0
            || vkBindImageMemory(device, tex_img, tex_mem, 0) != 0
        {
            return Err("Test H4: tex image alloc/bind failed".into());
        }
        let tivci = VkImageViewCreateInfo {
            sType: 15, pNext: ptr::null(), flags: 0, image: tex_img, viewType: 1, format: 37,
            components: [0; 4], subresourceRange: [1, 0, 1, 0, 1],
        };
        let mut tex_view: VkImageView = 0;
        if vkCreateImageView(device, &tivci, ptr::null(), &mut tex_view) != 0 {
            return Err("Test H4: tex vkCreateImageView failed".into());
        }
        let samp_ci = VkSamplerCreateInfoH {
            sType: 31, pNext: ptr::null(), flags: 0,
            magFilter: 0, minFilter: 0, mipmapMode: 0, // NEAREST
            addressModeU: 2, addressModeV: 2, addressModeW: 2, // CLAMP_TO_EDGE
            mipLodBias: 0.0, anisotropyEnable: 0, maxAnisotropy: 1.0,
            compareEnable: 0, compareOp: 0, minLod: 0.0, maxLod: 0.0,
            borderColor: 0, unnormalizedCoordinates: 0,
        };
        let mut tex_samp: u64 = 0;
        if vkCreateSamplerH(device, &samp_ci, ptr::null(), &mut tex_samp) != 0 {
            return Err("Test H4: vkCreateSampler failed".into());
        }
        let (stg_buf, _stg_m, stg_ptr) = alloc_host_buf(256, 0x01)?;
        for y in 0..4usize {
            for x in 0..4usize {
                let px: [u8; 4] = if (x + y) % 2 == 0 { [255, 0, 0, 255] } else { [0, 255, 255, 255] };
                ptr::copy_nonoverlapping(px.as_ptr(), stg_ptr.add((y * 4 + x) * 4), 4);
            }
        }
        let (tint_buf, _tint_m, tint_ptr) = alloc_host_buf(256, 0x10)?;
        let tint_val = [0.5f32, 1.0, 0.5, 1.0];
        ptr::copy_nonoverlapping(tint_val.as_ptr().cast::<u8>(), tint_ptr, 16);

        let mut ds_tex: VkDescriptorSet = 0;
        let dsai_t = VkDescriptorSetAllocateInfo { sType: 34, pNext: ptr::null(), descriptorPool: dpool, descriptorSetCount: 1, pSetLayouts: &dsl };
        if vkAllocateDescriptorSets(device, &dsai_t, &mut ds_tex) != 0 {
            return Err("Test H4: vkAllocateDescriptorSets failed".into());
        }
        let tint_bi = VkDescriptorBufferInfo { buffer: tint_buf, offset: 0, range: 16 };
        let tex_ii = VkDescriptorImageInfo { sampler: tex_samp, imageView: tex_view, imageLayout: 5 };
        let writes_t = [
            VkWriteDescriptorSet {
                sType: 35, pNext: ptr::null(), dstSet: ds_tex, dstBinding: 0, dstArrayElement: 0,
                descriptorCount: 1, descriptorType: 6,
                pImageInfo: ptr::null(), pBufferInfo: &tint_bi, pTexelBufferView: ptr::null(),
            },
            VkWriteDescriptorSet {
                sType: 35, pNext: ptr::null(), dstSet: ds_tex, dstBinding: 1, dstArrayElement: 0,
                descriptorCount: 1, descriptorType: 1, // COMBINED_IMAGE_SAMPLER
                pImageInfo: (&tex_ii as *const VkDescriptorImageInfo).cast(), pBufferInfo: ptr::null(), pTexelBufferView: ptr::null(),
            },
        ];
        vkUpdateDescriptorSets(device, 2, writes_t.as_ptr(), 0, ptr::null());

        let tex_stages = [
            VkPipelineShaderStageCreateInfo { sType: 18, pNext: ptr::null(), flags: 0, stage: 0x01, module: quad_vs_mod, pName: b"main\0".as_ptr().cast(), pSpecializationInfo: ptr::null() },
            VkPipelineShaderStageCreateInfo { sType: 18, pNext: ptr::null(), flags: 0, stage: 0x10, module: ubo_tex_fs_mod, pName: b"main\0".as_ptr().cast(), pSpecializationInfo: ptr::null() },
        ];
        let tex_gpci = VkGraphicsPipelineCreateInfo {
            sType: 28, pNext: ptr::null(), flags: 0, stageCount: 2, pStages: tex_stages.as_ptr(),
            pVertexInputState: (&q_vi as *const VkPipelineVertexInputStateCreateInfoH).cast(),
            pInputAssemblyState: ptr::null(), pTessellationState: ptr::null(), pViewportState: ptr::null(),
            pRasterizationState: ptr::null(), pMultisampleState: ptr::null(),
            pDepthStencilState: ptr::null(), pColorBlendState: ptr::null(), pDynamicState: ptr::null(),
            layout: 0x2001, renderPass: rpass, subpass: 0, basePipelineHandle: 0, basePipelineIndex: -1,
        };
        let mut tex_pipe: VkPipeline = 0;
        if vkCreateGraphicsPipelines(device, 0, 1, &tex_gpci, ptr::null(), &mut tex_pipe) != 0 {
            return Err("Test H4: vkCreateGraphicsPipelines(tex) failed".into());
        }
        let bic = VkBufferImageCopy {
            bufferOffset: 0, bufferRowLength: 0, bufferImageHeight: 0,
            imageSubresource: [1, 0, 0, 1], imageOffset: [0, 0, 0], imageExtent: [4, 4, 1],
        };
        fb_pixels.fill(0);
        vkResetFences(device, 1, &fence);
        vkBeginCommandBuffer(cb, ptr::null());
        vkCmdCopyBufferToImage(cb, stg_buf, tex_img, 7, 1, &bic);
        vkCmdBeginRenderPass(cb, &rpbi_blue, 0);
        vkCmdBindPipeline(cb, 0, tex_pipe);
        vkCmdBindDescriptorSets(cb, 0, 0x2001, 0, 1, &ds_tex, 0, ptr::null());
        vkCmdBindVertexBuffers(cb, 0, 1, &vbo_near, &vbo_off0);
        vkCmdDraw(cb, 6, 1, 0, 0);
        vkCmdEndRenderPass(cb);
        vkEndCommandBuffer(cb);
        let t_h4 = Instant::now();
        if vkQueueSubmit(queue, 1, &submit, fence) != 0
            || vkWaitForFences(device, 1, &fence, 1, 5_000_000_000) != 0
        {
            return Err("Test H4 (2D Texture + UBO) submit/wait failed".into());
        }
        let h4_us = t_h4.elapsed().as_micros();
        let px_at = |x: u32, y: u32| -> [u8; 4] {
            let i = (y * W + x) as usize * 4;
            [fb_pixels[i], fb_pixels[i + 1], fb_pixels[i + 2], fb_pixels[i + 3]]
        };
        let p00 = px_at(32, 32);
        let p10 = px_at(96, 32);
        let p11 = px_at(96, 96);
        let ok00 = (122..=134).contains(&p00[0]) && p00[1] <= 3 && p00[2] <= 3;
        let ok10 = p10[0] <= 3 && p10[1] >= 252 && (122..=134).contains(&p10[2]);
        let ok11 = (122..=134).contains(&p11[0]) && p11[1] <= 3 && p11[2] <= 3;
        if !ok00 || !ok10 || !ok11 {
            return Err(format!(
                "Test H4 (2D Texture + UBO): expected p00=[128,0,0,255] p10=[0,255,128,255] p11=[128,0,0,255], got p00={p00:?} p10={p10:?} p11={p11:?}"
            ));
        }
        println!(
            "[TEST H PASS] UE/Unity Readiness Suite: pNext+BDA(0x{bda:x})+QueryPool+Event+TimelineSem | DepthTest(D32F LESS)={depth_px:?} ({h2_us}us) | AlphaBlend={blend_px:?} ({h3_us}us) | 2D Texture+UBO p00={p00:?} p10={p10:?} p11={p11:?} ({h4_us}us)!"
        );
    }

    vkDestroyDevice(device, ptr::null());
    vkDestroyInstance(instance, ptr::null());
    if let Some(close_fn) = (*hal_dev).common.close {
        close_fn(&mut (*hal_dev).common);
    }
    println!("YASVARA VULKAN 1.3 COMPUTE + GRAPHICS (SYSMEM + GMEM + RING) ON ADRENO 825: 100% PASS!");
    Ok(())
}
