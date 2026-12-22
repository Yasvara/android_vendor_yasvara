//! Step 5 Live WSI Verification Harness (`a825-wsi-test`) for `libvulkan_yasvara.so`
//! on Adreno 825 (SM8735 / POCO F7 `onyx`):
//! 1. Verifies Android HAL (`HMI`) + ICD entry points + `vkGetPhysicalDeviceProperties2` + `VK_ANDROID_native_buffer` v11.
//! 2. Allocates real DMA-BUF swapchain images from `/dev/dma_heap/system` (zero external crates).
//! 3. Tests 512x512 Linear DMA-BUF swapchain + sync_file acquire/release + pixel verification.
//! 4. Tests 1280x2772 Portrait (POCO F7 native) GMEM 18-tile DMA-BUF swapchain + pixel verification.
//! 5. Optional `--ubwc`: tests QTI `private_handle_t` (`magic='gmsm'`, `PRIV_FLAGS_UBWC_ALIGNED`) UBWC 5.0 resolve!
//! 6. Benchmarks 10 chained WSI frames (frame N's KGSL release `sync_file` fd -> frame N+1's `vkAcquireImageANDROID`).

use a825_hw::gfx::{compute_a825_gmem_bins, compute_ubwc5_layout_32bpp};
use a825_spirv::{build_test_spirv_triangle_fs, build_test_spirv_triangle_vs};
use vulkan_yasvara::abi::*;
use std::ffi::{c_char, c_int, c_ulong, c_void, CStr, CString};
use std::fs::OpenOptions;
use std::mem;
use std::os::fd::AsRawFd;
use std::ptr;
use std::slice;
use std::time::Instant;

// --- Linux / Android libc FFI (zero external crates) ---

const RTLD_NOW: c_int = 0x0002;
const PROT_READ: c_int = 0x1;
const PROT_WRITE: c_int = 0x2;
const MAP_SHARED: c_int = 0x01;
const MAP_FAILED: *mut c_void = !0usize as *mut c_void;
const POLLIN: i16 = 0x0001;

// DMA-HEAP & DMA-BUF ioctls (Linux arm64)
const DMA_HEAP_IOCTL_ALLOC: c_ulong = 0xc018_4800;
const DMA_BUF_IOCTL_SYNC: c_ulong = 0x4008_6200;
const DMA_BUF_SYNC_READ: u64 = 1 << 0;
const DMA_BUF_SYNC_START: u64 = 0 << 2;
const DMA_BUF_SYNC_END: u64 = 1 << 2;
const O_RDWR: u32 = 2;
const O_CLOEXEC: u32 = 0o2000000;

#[repr(C)]
struct DmaHeapAllocationData {
    len: u64,
    fd: u32,
    fd_flags: u32,
    heap_flags: u64,
}

#[repr(C)]
struct DmaBufSync {
    flags: u64,
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: isize,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
}

fn alloc_dmabuf(size: usize) -> Result<c_int, String> {
    let heap = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/dma_heap/system")
        .map_err(|e| format!("open /dev/dma_heap/system failed: {e}"))?;
    let mut data = DmaHeapAllocationData {
        len: ((size + 4095) & !4095) as u64,
        fd: 0,
        fd_flags: O_RDWR | O_CLOEXEC,
        heap_flags: 0,
    };
    let ret = unsafe { ioctl(heap.as_raw_fd(), DMA_HEAP_IOCTL_ALLOC, &mut data) };
    if ret != 0 {
        return Err(format!(
            "DMA_HEAP_IOCTL_ALLOC({size}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(data.fd as c_int)
}

fn wait_sync_fd(fd: c_int, timeout_ms: c_int) -> Result<(), String> {
    if fd < 0 {
        return Ok(());
    }
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    let rc = unsafe { poll(&mut pfd, 1, timeout_ms) };
    if rc <= 0 || (pfd.revents & POLLIN) == 0 {
        return Err(format!("poll(sync_fd={fd}) failed: rc={rc}, revents={}", pfd.revents));
    }
    Ok(())
}

/// Build a heap-allocated `native_handle_t` (generic 1-fd linear or QTI `private_handle_t` UBWC 5.0).
fn make_native_handle(dmabuf_fd: c_int, width: u32, height: u32, size: u32, ubwc: bool) -> Vec<c_int> {
    if !ubwc {
        // Minimal standard native_handle_t: version=12, numFds=1, numInts=0, data[0]=dmabuf_fd
        vec![12, 1, 0, dmabuf_fd]
    } else {
        // SM8735 QTI private_handle_t: version=12, numFds=2, numInts=26
        let mut buf = vec![0 as c_int; 3 + 2 + 26];
        buf[0] = 12; // sizeof(native_handle_t)
        buf[1] = 2; // kNumFds
        buf[2] = 26; // numInts
        buf[3] = dmabuf_fd; // data[0] = fd
        buf[4] = -1; // data[1] = fd_metadata
        // ints[0..] start at index 5
        buf[5] = QTI_GRALLOC_MAGIC as c_int; // ints[0] = 'gmsm'
        buf[6] = QTI_PRIV_FLAGS_UBWC_ALIGNED as c_int; // ints[1] = flags
        buf[7] = width as c_int; // ints[2] = width
        buf[8] = height as c_int; // ints[3] = height
        buf[5 + 13] = size as c_int; // ints[13] = size (byte offset 72)
        buf
    }
}

macro_rules! load_vk {
    ($get_proc:expr, $inst:expr, $name:literal, $ty:ty) => {{
        let cname = CString::new($name).unwrap();
        let p = ($get_proc)($inst, cname.as_ptr());
        assert!(p.is_some(), "missing Vulkan function: {}", $name);
        mem::transmute::<unsafe extern "C" fn(), $ty>(p.unwrap())
    }};
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let test_ubwc = args.iter().any(|a| a == "--ubwc");
    let lib_path = args
        .iter()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .map(|s| s.as_str())
        .unwrap_or("./libvulkan_yasvara.so");

    println!("=== Yasvara Adreno 825 Step 5 Android 17 WSI Verification ===");
    println!("ICD/HAL: {lib_path} (ubwc_test={test_ubwc})");

    unsafe {
        let c_lib = CString::new(lib_path).unwrap();
        let lib = dlopen(c_lib.as_ptr(), RTLD_NOW);
        assert!(!lib.is_null(), "dlopen({lib_path}) failed");

        // 1. Verify Android HAL `HMI` (`hwvulkan_module_t`)
        let hmi_sym = dlsym(lib, b"HMI\0".as_ptr().cast::<c_char>());
        assert!(!hmi_sym.is_null(), "HMI symbol missing");
        let hmi = &*(hmi_sym.cast::<HwVulkanModule>());
        assert_eq!(hmi.common.tag, HARDWARE_MODULE_TAG);
        let hal_id = CStr::from_ptr(hmi.common.id).to_str().unwrap();
        let hal_name = CStr::from_ptr(hmi.common.name).to_str().unwrap();
        let mut hw_dev: *mut HwDevice = ptr::null_mut();
        let open_fn = (*hmi.common.methods).open.expect("HMI.methods.open missing");
        assert_eq!(
            open_fn(&hmi.common, b"vk0\0".as_ptr().cast::<c_char>(), &mut hw_dev),
            0,
            "HMI open(\"vk0\") failed"
        );
        let vk_hw_dev = &*(hw_dev.cast::<HwVulkanDevice>());
        assert!(vk_hw_dev.create_instance.is_some());
        assert!(vk_hw_dev.get_instance_proc_addr.is_some());
        assert_eq!((vk_hw_dev.common.close.unwrap())(hw_dev), 0);
        println!("[PASS] Android HAL HMI: id={hal_id:?}, name={hal_name:?}, open/close vk0 OK");

        // 2. Verify ICD loader negotiation
        let neg_sym = dlsym(
            lib,
            b"vk_icdNegotiateLoaderICDInterfaceVersion\0"
                .as_ptr()
                .cast::<c_char>(),
        );
        assert!(!neg_sym.is_null());
        let neg_fn: unsafe extern "C" fn(*mut u32) -> VkResult = mem::transmute(neg_sym);
        let mut icd_ver = 6u32;
        assert_eq!(neg_fn(&mut icd_ver), VK_SUCCESS);
        assert_eq!(icd_ver, 5);

        let gipa_sym = dlsym(lib, b"vk_icdGetInstanceProcAddr\0".as_ptr().cast::<c_char>());
        assert!(!gipa_sym.is_null());
        let gipa: unsafe extern "C" fn(VkInstance, *const c_char) -> PFN_vkVoidFunction =
            mem::transmute(gipa_sym);

        // Load core + WSI Vulkan entry points
        let create_instance = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCreateInstance",
            unsafe extern "C" fn(*const VkInstanceCreateInfo, *const c_void, *mut VkInstance) -> VkResult
        );
        let destroy_instance = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkDestroyInstance",
            unsafe extern "C" fn(VkInstance, *const c_void)
        );
        let enum_phys = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkEnumeratePhysicalDevices",
            unsafe extern "C" fn(VkInstance, *mut u32, *mut VkPhysicalDevice) -> VkResult
        );
        let get_props2 = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkGetPhysicalDeviceProperties2",
            unsafe extern "C" fn(VkPhysicalDevice, *mut VkPhysicalDeviceProperties2)
        );
        let enum_dev_ext = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkEnumerateDeviceExtensionProperties",
            unsafe extern "C" fn(VkPhysicalDevice, *const c_char, *mut u32, *mut VkExtensionProperties) -> VkResult
        );
        let create_device = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCreateDevice",
            unsafe extern "C" fn(VkPhysicalDevice, *const VkDeviceCreateInfo, *const c_void, *mut VkDevice) -> VkResult
        );
        let destroy_device = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkDestroyDevice",
            unsafe extern "C" fn(VkDevice, *const c_void)
        );
        let get_queue = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkGetDeviceQueue",
            unsafe extern "C" fn(VkDevice, u32, u32, *mut VkQueue)
        );
        let device_wait_idle = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkDeviceWaitIdle",
            unsafe extern "C" fn(VkDevice) -> VkResult
        );
        let get_gralloc2 = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkGetSwapchainGrallocUsage2ANDROID",
            unsafe extern "C" fn(VkDevice, u32, VkFlags, VkFlags, *mut u64, *mut u64) -> VkResult
        );
        let get_gralloc3 = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkGetSwapchainGrallocUsage3ANDROID",
            unsafe extern "C" fn(VkDevice, u32, VkFlags, VkFlags, *mut u64, *mut u64) -> VkResult
        );
        let acquire_img = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkAcquireImageANDROID",
            unsafe extern "C" fn(VkDevice, VkImage, c_int, VkSemaphore, VkFence) -> VkResult
        );
        let signal_release = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkQueueSignalReleaseImageANDROID",
            unsafe extern "C" fn(VkQueue, u32, *const VkSemaphore, VkImage, *mut c_int) -> VkResult
        );
        let create_sem = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCreateSemaphore",
            unsafe extern "C" fn(VkDevice, *const VkSemaphoreCreateInfo, *const c_void, *mut VkSemaphore) -> VkResult
        );
        let destroy_sem = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkDestroySemaphore",
            unsafe extern "C" fn(VkDevice, VkSemaphore, *const c_void)
        );
        let create_fence = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCreateFence",
            unsafe extern "C" fn(VkDevice, *const VkFenceCreateInfo, *const c_void, *mut VkFence) -> VkResult
        );
        let destroy_fence = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkDestroyFence",
            unsafe extern "C" fn(VkDevice, VkFence, *const c_void)
        );
        let reset_fences = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkResetFences",
            unsafe extern "C" fn(VkDevice, u32, *const VkFence) -> VkResult
        );
        let create_image = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCreateImage",
            unsafe extern "C" fn(VkDevice, *const VkImageCreateInfo, *const c_void, *mut VkImage) -> VkResult
        );
        let destroy_image = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkDestroyImage",
            unsafe extern "C" fn(VkDevice, VkImage, *const c_void)
        );
        let create_iv = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCreateImageView",
            unsafe extern "C" fn(VkDevice, *const VkImageViewCreateInfo, *const c_void, *mut VkImageView) -> VkResult
        );
        let destroy_iv = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkDestroyImageView",
            unsafe extern "C" fn(VkDevice, VkImageView, *const c_void)
        );
        let create_rp = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCreateRenderPass",
            unsafe extern "C" fn(VkDevice, *const VkRenderPassCreateInfo, *const c_void, *mut VkRenderPass) -> VkResult
        );
        let destroy_rp = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkDestroyRenderPass",
            unsafe extern "C" fn(VkDevice, VkRenderPass, *const c_void)
        );
        let create_fb = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCreateFramebuffer",
            unsafe extern "C" fn(VkDevice, *const VkFramebufferCreateInfo, *const c_void, *mut VkFramebuffer) -> VkResult
        );
        let destroy_fb = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkDestroyFramebuffer",
            unsafe extern "C" fn(VkDevice, VkFramebuffer, *const c_void)
        );
        let create_sm = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCreateShaderModule",
            unsafe extern "C" fn(VkDevice, *const VkShaderModuleCreateInfo, *const c_void, *mut VkShaderModule) -> VkResult
        );
        let destroy_sm = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkDestroyShaderModule",
            unsafe extern "C" fn(VkDevice, VkShaderModule, *const c_void)
        );
        let create_gfx_pipes = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCreateGraphicsPipelines",
            unsafe extern "C" fn(VkDevice, VkPipelineCache, u32, *const VkGraphicsPipelineCreateInfo, *const c_void, *mut VkPipeline) -> VkResult
        );
        let destroy_pipe = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkDestroyPipeline",
            unsafe extern "C" fn(VkDevice, VkPipeline, *const c_void)
        );
        let create_pool = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCreateCommandPool",
            unsafe extern "C" fn(VkDevice, *const VkCommandPoolCreateInfo, *const c_void, *mut VkCommandPool) -> VkResult
        );
        let alloc_cbs = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkAllocateCommandBuffers",
            unsafe extern "C" fn(VkDevice, *const VkCommandBufferAllocateInfo, *mut VkCommandBuffer) -> VkResult
        );
        let free_cbs = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkFreeCommandBuffers",
            unsafe extern "C" fn(VkDevice, VkCommandPool, u32, *const VkCommandBuffer)
        );
        let begin_cb = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkBeginCommandBuffer",
            unsafe extern "C" fn(VkCommandBuffer, *const VkCommandBufferBeginInfo) -> VkResult
        );
        let end_cb = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkEndCommandBuffer",
            unsafe extern "C" fn(VkCommandBuffer) -> VkResult
        );
        let cmd_set_vp = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCmdSetViewport",
            unsafe extern "C" fn(VkCommandBuffer, u32, u32, *const VkViewport)
        );
        let cmd_set_sc = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCmdSetScissor",
            unsafe extern "C" fn(VkCommandBuffer, u32, u32, *const VkRect2D)
        );
        let cmd_begin_rp = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCmdBeginRenderPass",
            unsafe extern "C" fn(VkCommandBuffer, *const VkRenderPassBeginInfo, u32)
        );
        let cmd_bind_pipe = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCmdBindPipeline",
            unsafe extern "C" fn(VkCommandBuffer, u32, VkPipeline)
        );
        let cmd_draw = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCmdDraw",
            unsafe extern "C" fn(VkCommandBuffer, u32, u32, u32, u32)
        );
        let cmd_end_rp = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkCmdEndRenderPass",
            unsafe extern "C" fn(VkCommandBuffer)
        );
        let queue_submit = load_vk!(
            gipa,
            ptr::null_mut(),
            "vkQueueSubmit",
            unsafe extern "C" fn(VkQueue, u32, *const VkSubmitInfo, VkFence) -> VkResult
        );

        // 3. Create Instance, PhysicalDevice, Properties2 + PresentationPropertiesANDROID, Extensions
        let mut instance: VkInstance = ptr::null_mut();
        let ici = VkInstanceCreateInfo {
            sType: 1,
            pNext: ptr::null(),
            flags: 0,
            pApplicationInfo: ptr::null(),
            enabledLayerCount: 0,
            ppEnabledLayerNames: ptr::null(),
            enabledExtensionCount: 0,
            ppEnabledExtensionNames: ptr::null(),
        };
        assert_eq!(create_instance(&ici, ptr::null(), &mut instance), VK_SUCCESS);

        let mut pdev_cnt = 1u32;
        let mut pdev: VkPhysicalDevice = ptr::null_mut();
        assert_eq!(enum_phys(instance, &mut pdev_cnt, &mut pdev), VK_SUCCESS);
        assert_eq!(pdev_cnt, 1);

        let mut pres_props = VkPhysicalDevicePresentationPropertiesANDROID {
            sType: VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENTATION_PROPERTIES_ANDROID,
            pNext: ptr::null_mut(),
            sharedImage: VK_TRUE,
        };
        let mut props2: VkPhysicalDeviceProperties2 = mem::zeroed();
        props2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
        props2.pNext = (&mut pres_props as *mut VkPhysicalDevicePresentationPropertiesANDROID).cast();
        get_props2(pdev, &mut props2);
        let dev_name = CStr::from_ptr(props2.properties.deviceName.as_ptr())
            .to_str()
            .unwrap();
        assert_eq!(pres_props.sharedImage, VK_FALSE);

        let mut ext_cnt = 0u32;
        assert_eq!(enum_dev_ext(pdev, ptr::null(), &mut ext_cnt, ptr::null_mut()), VK_SUCCESS);
        let mut exts = vec![mem::zeroed::<VkExtensionProperties>(); ext_cnt as usize];
        assert_eq!(enum_dev_ext(pdev, ptr::null(), &mut ext_cnt, exts.as_mut_ptr()), VK_SUCCESS);
        let nb_ext = exts.iter().find(|e| {
            CStr::from_ptr(e.extensionName.as_ptr()).to_str().unwrap_or("")
                == "VK_ANDROID_native_buffer"
        });
        assert!(nb_ext.is_some(), "VK_ANDROID_native_buffer not advertised");
        assert_eq!(nb_ext.unwrap().specVersion, 11);
        println!(
            "[PASS] Properties2 & WSI v11: device={dev_name:?}, chip_id=0x{:08x}, sharedImage=FALSE, VK_ANDROID_native_buffer=v11",
            props2.properties.deviceID
        );

        // 4. Create Device, Queue, RenderPass, GraphicsPipeline (SPIR-V RGB Triangle), Pool, CB, Semaphores, Fence
        let mut device: VkDevice = ptr::null_mut();
        let dci: VkDeviceCreateInfo = mem::zeroed();
        assert_eq!(create_device(pdev, &dci, ptr::null(), &mut device), VK_SUCCESS);
        let mut queue: VkQueue = ptr::null_mut();
        get_queue(device, 0, 0, &mut queue);

        let (mut c_u2, mut p_u2, mut c_u3, mut p_u3) = (0u64, 0u64, 0u64, 0u64);
        assert_eq!(get_gralloc2(device, VK_FORMAT_R8G8B8A8_UNORM, 0x10, 0, &mut c_u2, &mut p_u2), VK_SUCCESS);
        assert_eq!(get_gralloc3(device, VK_FORMAT_R8G8B8A8_UNORM, 0x10, 0, &mut c_u3, &mut p_u3), VK_SUCCESS);
        assert_eq!((c_u2, p_u2), (0x100, 0x200));
        assert_eq!((c_u3, p_u3), (0x100, 0x200));

        let att = VkAttachmentDescription {
            flags: 0,
            format: VK_FORMAT_R8G8B8A8_UNORM,
            samples: 1,
            loadOp: VK_ATTACHMENT_LOAD_OP_CLEAR,
            storeOp: 0,
            stencilLoadOp: 2,
            stencilStoreOp: 1,
            initialLayout: 0,
            finalLayout: 2,
        };
        let rpci = VkRenderPassCreateInfo {
            sType: 38,
            pNext: ptr::null(),
            flags: 0,
            attachmentCount: 1,
            pAttachments: &att,
            subpassCount: 0,
            pSubpasses: ptr::null(),
            dependencyCount: 0,
            pDependencies: ptr::null(),
        };
        let mut rp: VkRenderPass = 0;
        assert_eq!(create_rp(device, &rpci, ptr::null(), &mut rp), VK_SUCCESS);

        let vs_words = build_test_spirv_triangle_vs();
        let fs_words = build_test_spirv_triangle_fs();
        let mut vs_sm: VkShaderModule = 0;
        let mut fs_sm: VkShaderModule = 0;
        assert_eq!(
            create_sm(
                device,
                &VkShaderModuleCreateInfo {
                    sType: 16,
                    pNext: ptr::null(),
                    flags: 0,
                    codeSize: vs_words.len() * 4,
                    pCode: vs_words.as_ptr(),
                },
                ptr::null(),
                &mut vs_sm,
            ),
            VK_SUCCESS
        );
        assert_eq!(
            create_sm(
                device,
                &VkShaderModuleCreateInfo {
                    sType: 16,
                    pNext: ptr::null(),
                    flags: 0,
                    codeSize: fs_words.len() * 4,
                    pCode: fs_words.as_ptr(),
                },
                ptr::null(),
                &mut fs_sm,
            ),
            VK_SUCCESS
        );
        let main_c = b"main\0".as_ptr().cast::<c_char>();
        let stages = [
            VkPipelineShaderStageCreateInfo {
                sType: 18,
                pNext: ptr::null(),
                flags: 0,
                stage: VK_SHADER_STAGE_VERTEX_BIT,
                module: vs_sm,
                pName: main_c,
                pSpecializationInfo: ptr::null(),
            },
            VkPipelineShaderStageCreateInfo {
                sType: 18,
                pNext: ptr::null(),
                flags: 0,
                stage: VK_SHADER_STAGE_FRAGMENT_BIT,
                module: fs_sm,
                pName: main_c,
                pSpecializationInfo: ptr::null(),
            },
        ];
        let mut gpci: VkGraphicsPipelineCreateInfo = mem::zeroed();
        gpci.stageCount = 2;
        gpci.pStages = stages.as_ptr();
        gpci.renderPass = rp;
        let mut gfx_pipe: VkPipeline = 0;
        assert_eq!(create_gfx_pipes(device, 0, 1, &gpci, ptr::null(), &mut gfx_pipe), VK_SUCCESS);

        let mut pool: VkCommandPool = 0;
        let cpci: VkCommandPoolCreateInfo = mem::zeroed();
        assert_eq!(create_pool(device, &cpci, ptr::null(), &mut pool), VK_SUCCESS);
        let mut cb: VkCommandBuffer = ptr::null_mut();
        let cbai = VkCommandBufferAllocateInfo {
            sType: 40,
            pNext: ptr::null(),
            commandPool: pool,
            level: 0,
            commandBufferCount: 1,
        };
        assert_eq!(alloc_cbs(device, &cbai, &mut cb), VK_SUCCESS);

        let sci: VkSemaphoreCreateInfo = mem::zeroed();
        let (mut acq_sem, mut render_sem): (VkSemaphore, VkSemaphore) = (0, 0);
        assert_eq!(create_sem(device, &sci, ptr::null(), &mut acq_sem), VK_SUCCESS);
        assert_eq!(create_sem(device, &sci, ptr::null(), &mut render_sem), VK_SUCCESS);
        let fci: VkFenceCreateInfo = mem::zeroed();
        let mut fence: VkFence = 0;
        assert_eq!(create_fence(device, &fci, ptr::null(), &mut fence), VK_SUCCESS);

        // Helper closure to run a full WSI DMA-BUF swapchain test (Linear or UBWC 5.0)
        let run_wsi_case = |label: &str, w: u32, h: u32, ubwc: bool, frames: usize| {
            let (pitch_bytes, alloc_size) = if ubwc {
                let u5 = compute_ubwc5_layout_32bpp(w, h);
                (u5.pixel_pitch, u5.total_size as usize)
            } else {
                let p = ((w * 4) + 63) & !63;
                (p, (p as usize) * (h as usize))
            };
            let dmabuf_fd = alloc_dmabuf(alloc_size).expect("alloc_dmabuf failed");
            let nh_storage = make_native_handle(dmabuf_fd, w, h, alloc_size as u32, ubwc);
            let nb = VkNativeBufferANDROID {
                sType: VK_STRUCTURE_TYPE_NATIVE_BUFFER_ANDROID,
                pNext: ptr::null(),
                handle: nh_storage.as_ptr().cast::<NativeHandle>(),
                stride: (pitch_bytes / 4) as c_int,
                format: 1, // HAL_PIXEL_FORMAT_RGBA_8888
                usage: 0x300,
                usage2: VkNativeBufferUsage2ANDROID {
                    consumer: 0x100,
                    producer: 0x200,
                },
            };
            let ici = VkImageCreateInfo {
                sType: 14,
                pNext: (&nb as *const VkNativeBufferANDROID).cast(),
                flags: 0,
                imageType: 1,
                format: VK_FORMAT_R8G8B8A8_UNORM,
                extent: VkExtent3D { width: w, height: h, depth: 1 },
                mipLevels: 1,
                arrayLayers: 1,
                samples: 1,
                tiling: if ubwc { VK_IMAGE_TILING_OPTIMAL } else { VK_IMAGE_TILING_LINEAR },
                usage: 0x10,
                sharingMode: 0,
                queueFamilyIndexCount: 0,
                pQueueFamilyIndices: ptr::null(),
                initialLayout: 0,
            };
            let mut img: VkImage = 0;
            assert_eq!(create_image(device, &ici, ptr::null(), &mut img), VK_SUCCESS);

            let ivci = VkImageViewCreateInfo {
                sType: 15,
                pNext: ptr::null(),
                flags: 0,
                image: img,
                viewType: 1,
                format: VK_FORMAT_R8G8B8A8_UNORM,
                components: VkComponentMapping::default(),
                subresourceRange: VkImageSubresourceRange {
                    aspectMask: 1,
                    baseMipLevel: 0,
                    levelCount: 1,
                    baseArrayLayer: 0,
                    layerCount: 1,
                },
            };
            let mut iv: VkImageView = 0;
            assert_eq!(create_iv(device, &ivci, ptr::null(), &mut iv), VK_SUCCESS);

            let fbci = VkFramebufferCreateInfo {
                sType: 37,
                pNext: ptr::null(),
                flags: 0,
                renderPass: rp,
                attachmentCount: 1,
                pAttachments: &iv,
                width: w,
                height: h,
                layers: 1,
            };
            let mut fb: VkFramebuffer = 0;
            assert_eq!(create_fb(device, &fbci, ptr::null(), &mut fb), VK_SUCCESS);

            let mut prev_release_fd: c_int = -1;
            let mut frame_us = Vec::with_capacity(frames);

            for _f in 0..frames {
                let t0 = Instant::now();
                // 1. Acquire image (pass previous frame's sync_file fd to test real KGSL sync_file in-fence!)
                assert_eq!(acquire_img(device, img, prev_release_fd, acq_sem, 0), VK_SUCCESS);
                prev_release_fd = -1;

                // 2. Record command buffer with dynamic viewport + scissor + RGB triangle draw
                let cbbi: VkCommandBufferBeginInfo = mem::zeroed();
                assert_eq!(begin_cb(cb, &cbbi), VK_SUCCESS);
                let vp = VkViewport {
                    x: 0.0,
                    y: 0.0,
                    width: w as f32,
                    height: h as f32,
                    minDepth: 0.0,
                    maxDepth: 1.0,
                };
                let sc = VkRect2D {
                    offset: VkOffset2D { x: 0, y: 0 },
                    extent: VkExtent2D { width: w, height: h },
                };
                cmd_set_vp(cb, 0, 1, &vp);
                cmd_set_sc(cb, 0, 1, &sc);
                let cv = VkClearValue {
                    color: VkClearColorValue {
                        float32: [0.2, 0.4, 0.8, 1.0], // RGBA [51, 102, 204, 255]
                    },
                };
                let rpbi = VkRenderPassBeginInfo {
                    sType: 43,
                    pNext: ptr::null(),
                    renderPass: rp,
                    framebuffer: fb,
                    renderArea: sc,
                    clearValueCount: 1,
                    pClearValues: &cv,
                };
                cmd_begin_rp(cb, &rpbi, 0);
                cmd_bind_pipe(cb, VK_PIPELINE_BIND_POINT_GRAPHICS, gfx_pipe);
                cmd_draw(cb, 3, 1, 0, 0);
                cmd_end_rp(cb);
                assert_eq!(end_cb(cb), VK_SUCCESS);

                // 3. Submit with wait=acq_sem, signal=render_sem
                assert_eq!(reset_fences(device, 1, &fence), VK_SUCCESS);
                let wait_stage: VkFlags = 0x400; // COLOR_ATTACHMENT_OUTPUT
                let si = VkSubmitInfo {
                    sType: 4,
                    pNext: ptr::null(),
                    waitSemaphoreCount: 1,
                    pWaitSemaphores: &acq_sem,
                    pWaitDstStageMask: &wait_stage,
                    commandBufferCount: 1,
                    pCommandBuffers: &cb,
                    signalSemaphoreCount: 1,
                    pSignalSemaphores: &render_sem,
                };
                assert_eq!(queue_submit(queue, 1, &si, fence), VK_SUCCESS);

                // 4. Signal release -> exports real KGSL sync_file fd!
                let mut rel_fd: c_int = -1;
                assert_eq!(
                    signal_release(queue, 1, &render_sem, img, &mut rel_fd),
                    VK_SUCCESS
                );
                assert!(rel_fd >= 0, "{label}: vkQueueSignalReleaseImageANDROID returned invalid fd={rel_fd}");
                wait_sync_fd(rel_fd, 5000).expect("sync_file wait failed");
                frame_us.push(t0.elapsed().as_micros() as u64);
                prev_release_fd = rel_fd;
            }
            if prev_release_fd >= 0 {
                let _ = close(prev_release_fd);
            }

            // CPU readback of DMA-BUF to verify pixels!
            let sync_start = DmaBufSync {
                flags: DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ,
            };
            let _ = ioctl(dmabuf_fd, DMA_BUF_IOCTL_SYNC, &sync_start);
            let mapped = mmap(
                ptr::null_mut(),
                alloc_size,
                PROT_READ,
                MAP_SHARED,
                dmabuf_fd,
                0,
            );
            assert_ne!(mapped, MAP_FAILED, "mmap(dmabuf_fd) failed");
            let bytes = slice::from_raw_parts(mapped.cast::<u8>(), alloc_size);

            frame_us.sort_unstable();
            let p50 = frame_us[frame_us.len() / 2];
            let min_u = frame_us[0];
            let max_u = *frame_us.last().unwrap();

            if !ubwc {
                let px = |x: u32, y: u32| -> [u8; 4] {
                    let o = (y as usize) * (pitch_bytes as usize) + (x as usize) * 4;
                    [bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]
                };
                let corner = px(4, 4);
                let center = px(w / 2, h / 2);
                assert_eq!(
                    corner,
                    [51, 102, 204, 255],
                    "{label}: corner clear mismatch: got {corner:?}"
                );
                assert_ne!(
                    center, corner,
                    "{label}: center pixel equals clear color — triangle not rasterized!"
                );
                // Center of RGB triangle should have interpolated R, G, B > 50 and A == 255
                assert_eq!(center[3], 255, "{label}: center alpha != 255: {center:?}");
                assert!(
                    center[0] > 40 && center[1] > 40 && center[2] > 40,
                    "{label}: unexpected center RGB: {center:?}"
                );
                println!(
                    "[PASS] {label} ({w}x{h} Linear, {frames}f): corner={corner:?} center={center:?} | p50={p50} us (min={min_u}, max={max_u})"
                );
            } else {
                let u5 = compute_ubwc5_layout_32bpp(w, h);
                let meta_nz = bytes[..u5.meta_size as usize].iter().filter(|&&b| b != 0).count();
                let pix_nz = bytes[u5.meta_size as usize..alloc_size]
                    .iter()
                    .step_by(64)
                    .filter(|&&b| b != 0)
                    .count();
                assert!(meta_nz > 0, "{label}: UBWC 5.0 metadata plane is all-zero!");
                assert!(pix_nz > 0, "{label}: UBWC 5.0 pixel plane is all-zero!");
                println!(
                    "[PASS] {label} ({w}x{h} UBWC 5.0, {frames}f): meta_nz={meta_nz}/{} pix_samples_nz={pix_nz} | p50={p50} us (min={min_u}, max={max_u})",
                    u5.meta_size
                );
            }

            let _ = munmap(mapped, alloc_size);
            let sync_end = DmaBufSync {
                flags: DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ,
            };
            let _ = ioctl(dmabuf_fd, DMA_BUF_IOCTL_SYNC, &sync_end);

            destroy_fb(device, fb, ptr::null());
            destroy_iv(device, iv, ptr::null());
            destroy_image(device, img, ptr::null());
            let _ = close(dmabuf_fd);
        };

        // Run Test 1: 512x512 Linear DMA-BUF WSI (10 chained frames!)
        run_wsi_case("WSI-512-Linear", 512, 512, false, 10);

        // Run Test 2: 1280x2772 Portrait (POCO F7 Native) GMEM 18-tile DMA-BUF WSI
        std::env::set_var("YASVARA_RENDER_MODE", "gmem");
        let (bw, bh, nx, ny) = compute_a825_gmem_bins(1280, 2772, 4);
        println!("Portrait GMEM tiling: bin={bw}x{bh}, grid={nx}x{ny} ({} tiles)", nx * ny);
        run_wsi_case("WSI-1280x2772-GMEM", 1280, 2772, false, 5);

        // Run Test 3 (optional --ubwc): UBWC 5.0 QTI private_handle_t GMEM Resolve
        if test_ubwc {
            run_wsi_case("WSI-512-UBWC5", 512, 512, true, 3);
            run_wsi_case("WSI-1280x2772-UBWC5", 1280, 2772, true, 3);
        }

        // Cleanup
        assert_eq!(device_wait_idle(device), VK_SUCCESS);
        destroy_fence(device, fence, ptr::null());
        destroy_sem(device, acq_sem, ptr::null());
        destroy_sem(device, render_sem, ptr::null());
        free_cbs(device, pool, 1, &cb);
        destroy_pipe(device, gfx_pipe, ptr::null());
        destroy_sm(device, vs_sm, ptr::null());
        destroy_sm(device, fs_sm, ptr::null());
        destroy_rp(device, rp, ptr::null());
        destroy_device(device, ptr::null());
        destroy_instance(instance, ptr::null());
        let _ = dlclose(lib);
    }

    println!("=== ALL STEP 5 WSI CHECKS PASSED ===");
}
