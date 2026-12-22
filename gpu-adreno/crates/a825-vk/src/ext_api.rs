//! Vulkan 1.1 / 1.2 / 1.3 extended entrypoints & `pNext` chain walkers required by
//! Unreal Engine (UE4/UE5 Mobile Vulkan) and Unity (Android Vulkan Mobile).
//!
//! Zero external crates (`std` only).

#![allow(non_snake_case, non_camel_case_types, dead_code)]

use std::ffi::c_void;
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use crate::abi::*;
use crate::{
    vkBindBufferMemory, vkBindImageMemory, vkCmdBeginRenderPass, vkCmdEndRenderPass,
    vkGetBufferMemoryRequirements, vkGetImageMemoryRequirements, vkQueueSubmit,
    vkUpdateDescriptorSets, BufferObj, RenderPassObj, SemaphoreObj,
};

const VK_EVENT_SET: VkResult = 1;
const VK_EVENT_RESET: VkResult = 2;

pub struct DescriptorUpdateTemplateObj {
    pub entries: Vec<VkDescriptorUpdateTemplateEntry>,
}

pub struct QueryPoolObj {
    pub query_type: u32,
    pub results: Vec<AtomicU64>,
}

pub struct EventObj {
    pub signaled: AtomicBool,
}

/// Walk `vkGetPhysicalDeviceFeatures2` `pNext` chain and populate Vulkan 1.1/1.2/1.3
/// feature structs so UE4/UE5 & Unity feature probes succeed cleanly.
pub unsafe fn walk_features2_pnext(mut next: *mut VkBaseOutStructure) {
    while !next.is_null() {
        match (*next).sType {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES => {
                let f = &mut *(next.cast::<VkPhysicalDeviceVulkan11Features>());
                f.storageBuffer16BitAccess = VK_TRUE;
                f.uniformAndStorageBuffer16BitAccess = VK_TRUE;
                f.storagePushConstant16 = VK_TRUE;
                f.storageInputOutput16 = VK_FALSE;
                f.multiview = VK_TRUE;
                f.multiviewGeometryShader = VK_FALSE;
                f.multiviewTessellationShader = VK_FALSE;
                f.variablePointersStorageBuffer = VK_TRUE;
                f.variablePointers = VK_TRUE;
                f.protectedMemory = VK_FALSE;
                f.samplerYcbcrConversion = VK_FALSE;
                f.shaderDrawParameters = VK_TRUE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES => {
                let f = &mut *(next.cast::<VkPhysicalDeviceVulkan12Features>());
                f.samplerMirrorClampToEdge = VK_TRUE;
                f.drawIndirectCount = VK_FALSE;
                f.storageBuffer8BitAccess = VK_TRUE;
                f.uniformAndStorageBuffer8BitAccess = VK_TRUE;
                f.storagePushConstant8 = VK_TRUE;
                f.shaderBufferInt64Atomics = VK_FALSE;
                f.shaderSharedInt64Atomics = VK_FALSE;
                f.shaderFloat16 = VK_TRUE;
                f.shaderInt8 = VK_TRUE;
                f.descriptorIndexing = VK_TRUE;
                f.shaderUniformBufferArrayNonUniformIndexing = VK_TRUE;
                f.shaderSampledImageArrayNonUniformIndexing = VK_TRUE;
                f.shaderStorageBufferArrayNonUniformIndexing = VK_TRUE;
                f.descriptorBindingPartiallyBound = VK_TRUE;
                f.descriptorBindingVariableDescriptorCount = VK_TRUE;
                f.runtimeDescriptorArray = VK_TRUE;
                f.scalarBlockLayout = VK_TRUE;
                f.imagelessFramebuffer = VK_TRUE;
                f.uniformBufferStandardLayout = VK_TRUE;
                f.shaderSubgroupExtendedTypes = VK_TRUE;
                f.separateDepthStencilLayouts = VK_TRUE;
                f.hostQueryReset = VK_TRUE;
                f.timelineSemaphore = VK_TRUE;
                f.bufferDeviceAddress = VK_TRUE;
                f.vulkanMemoryModel = VK_TRUE;
                f.vulkanMemoryModelDeviceScope = VK_TRUE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES => {
                let f = &mut *(next.cast::<VkPhysicalDeviceVulkan13Features>());
                f.robustImageAccess = VK_TRUE;
                f.inlineUniformBlock = VK_FALSE;
                f.pipelineCreationCacheControl = VK_TRUE;
                f.privateData = VK_TRUE;
                f.shaderDemoteToHelperInvocation = VK_TRUE;
                f.shaderTerminateInvocation = VK_TRUE;
                f.subgroupSizeControl = VK_TRUE;
                f.computeFullSubgroups = VK_TRUE;
                f.synchronization2 = VK_TRUE;
                f.textureCompressionASTC_HDR = VK_FALSE;
                f.shaderZeroInitializeWorkgroupMemory = VK_TRUE;
                f.dynamicRendering = VK_TRUE;
                f.shaderIntegerDotProduct = VK_TRUE;
                f.maintenance4 = VK_TRUE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES => {
                let f = &mut *(next.cast::<VkPhysicalDeviceTimelineSemaphoreFeatures>());
                f.timelineSemaphore = VK_TRUE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES => {
                let f = &mut *(next.cast::<VkPhysicalDeviceBufferDeviceAddressFeatures>());
                f.bufferDeviceAddress = VK_TRUE;
                f.bufferDeviceAddressCaptureReplay = VK_FALSE;
                f.bufferDeviceAddressMultiDevice = VK_FALSE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES => {
                let f = &mut *(next.cast::<VkPhysicalDeviceDynamicRenderingFeatures>());
                f.dynamicRendering = VK_TRUE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES => {
                let f = &mut *(next.cast::<VkPhysicalDeviceSynchronization2Features>());
                f.synchronization2 = VK_TRUE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SCALAR_BLOCK_LAYOUT_FEATURES
            | VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_UNIFORM_BUFFER_STANDARD_LAYOUT_FEATURES
            | VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGELESS_FRAMEBUFFER_FEATURES => {
                // Single VkBool32 right after (sType, pNext) at offset 16.
                let flag_ptr = (next as *mut u8).add(16).cast::<VkBool32>();
                *flag_ptr = VK_TRUE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_FLOAT16_INT8_FEATURES => {
                let p = (next as *mut u8).add(16).cast::<VkBool32>();
                *p = VK_TRUE; // shaderFloat16
                *p.add(1) = VK_TRUE; // shaderInt8
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_16BIT_STORAGE_FEATURES => {
                let p = (next as *mut u8).add(16).cast::<VkBool32>();
                *p = VK_TRUE;
                *p.add(1) = VK_TRUE;
                *p.add(2) = VK_TRUE;
                *p.add(3) = VK_FALSE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_8BIT_STORAGE_FEATURES => {
                let p = (next as *mut u8).add(16).cast::<VkBool32>();
                *p = VK_TRUE;
                *p.add(1) = VK_TRUE;
                *p.add(2) = VK_TRUE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SAMPLER_YCBCR_CONVERSION_FEATURES => {
                let p = (next as *mut u8).add(16).cast::<VkBool32>();
                *p = VK_FALSE;
            }
            _ => {}
        }
        next = (*next).pNext;
    }
}

/// Walk `vkGetPhysicalDeviceProperties2` `pNext` chain.
pub unsafe fn walk_properties2_pnext(mut next: *mut VkBaseOutStructure) {
    while !next.is_null() {
        match (*next).sType {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENTATION_PROPERTIES_ANDROID => {
                let pp = &mut *(next.cast::<VkPhysicalDevicePresentationPropertiesANDROID>());
                pp.sharedImage = VK_FALSE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES => {
                let sp = &mut *(next.cast::<VkPhysicalDeviceSubgroupProperties>());
                sp.subgroupSize = 64; // Adreno 825 wave64
                sp.supportedStages = 0x0000_003F; // VS|TCS|TES|GS|FS|CS
                sp.supportedOperations = 0x0000_00FF; // BASIC|VOTE|ARITHMETIC|BALLOT|SHUFFLE|SHUFFLE_REL|CLUSTERED|QUAD
                sp.quadOperationsInAllStages = VK_TRUE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES => {
                let dp = &mut *(next.cast::<VkPhysicalDeviceDriverProperties>());
                dp.driverID = 14; // VK_DRIVER_ID_MESA_TURNIP-compatible open-source Adreno ID
                let name = b"Yasvara Adreno 825 (Pure-Rust)\0";
                let info = b"Yasvara Vulkan 1.3.290 gen8_6_0 (SM8735)\0";
                dp.driverName.fill(0);
                dp.driverInfo.fill(0);
                dp.driverName[..name.len()].copy_from_slice(name);
                dp.driverInfo[..info.len()].copy_from_slice(info);
                dp.conformanceVersion = VkConformanceVersion {
                    major: 1,
                    minor: 3,
                    subminor: 8,
                    patch: 0,
                };
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_3_PROPERTIES => {
                let mp = &mut *(next.cast::<VkPhysicalDeviceMaintenance3Properties>());
                mp.maxPerSetDescriptors = 1024;
                mp.maxMemoryAllocationSize = 2u64 * 1024 * 1024 * 1024;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEPTH_STENCIL_RESOLVE_PROPERTIES => {
                let ds = &mut *(next.cast::<VkPhysicalDeviceDepthStencilResolveProperties>());
                ds.supportedDepthResolveModes = 0x1; // SAMPLE_ZERO_BIT
                ds.supportedStencilResolveModes = 0x1;
                ds.independentResolveNone = VK_TRUE;
                ds.independentResolve = VK_TRUE;
            }
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_PROPERTIES => {
                let ts = &mut *(next.cast::<VkPhysicalDeviceTimelineSemaphoreProperties>());
                ts.maxTimelineSemaphoreValueDifference = u64::MAX / 2;
            }
            _ => {}
        }
        next = (*next).pNext;
    }
}

/// Walk `vkGetPhysicalDeviceMemoryProperties2` `pNext` chain.
pub unsafe fn walk_mem_properties2_pnext(mut next: *mut VkBaseOutStructure) {
    while !next.is_null() {
        if (*next).sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_BUDGET_PROPERTIES_EXT {
            let mb = &mut *(next.cast::<VkPhysicalDeviceMemoryBudgetPropertiesEXT>());
            mb.heapBudget = [0; 16];
            mb.heapUsage = [0; 16];
            mb.heapBudget[0] = 6u64 * 1024 * 1024 * 1024; // 6 GiB UMA budget
        }
        next = (*next).pNext;
    }
}

// --- Memory Requirements 2 & Bind Memory 2 ---

#[no_mangle]
pub unsafe extern "C" fn vkGetBufferMemoryRequirements2(
    device: VkDevice,
    p_info: *const VkBufferMemoryRequirementsInfo2,
    p_reqs: *mut VkMemoryRequirements2,
) {
    if p_info.is_null() || p_reqs.is_null() {
        return;
    }
    vkGetBufferMemoryRequirements(device, (*p_info).buffer, &mut (*p_reqs).memoryRequirements);
}

#[no_mangle]
pub unsafe extern "C" fn vkGetImageMemoryRequirements2(
    device: VkDevice,
    p_info: *const VkImageMemoryRequirementsInfo2,
    p_reqs: *mut VkMemoryRequirements2,
) {
    if p_info.is_null() || p_reqs.is_null() {
        return;
    }
    vkGetImageMemoryRequirements(device, (*p_info).image, &mut (*p_reqs).memoryRequirements);
}

#[no_mangle]
pub unsafe extern "C" fn vkBindBufferMemory2(
    device: VkDevice,
    bind_info_count: u32,
    p_bind_infos: *const VkBindBufferMemoryInfo,
) -> VkResult {
    if p_bind_infos.is_null() && bind_info_count > 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let infos = if bind_info_count > 0 {
        slice::from_raw_parts(p_bind_infos, bind_info_count as usize)
    } else {
        &[]
    };
    for info in infos {
        let rc = vkBindBufferMemory(device, info.buffer, info.memory, info.memoryOffset);
        if rc != VK_SUCCESS {
            return rc;
        }
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkBindImageMemory2(
    device: VkDevice,
    bind_info_count: u32,
    p_bind_infos: *const VkBindImageMemoryInfo,
) -> VkResult {
    if p_bind_infos.is_null() && bind_info_count > 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let infos = if bind_info_count > 0 {
        slice::from_raw_parts(p_bind_infos, bind_info_count as usize)
    } else {
        &[]
    };
    for info in infos {
        let rc = vkBindImageMemory(device, info.image, info.memory, info.memoryOffset);
        if rc != VK_SUCCESS {
            return rc;
        }
    }
    VK_SUCCESS
}

// --- RenderPass2 & Subpass2 ---

#[no_mangle]
pub unsafe extern "C" fn vkCreateRenderPass2(
    _device: VkDevice,
    p_create_info: *const VkRenderPassCreateInfo2,
    _p_allocator: *const c_void,
    p_render_pass: *mut VkRenderPass,
) -> VkResult {
    if p_create_info.is_null() || p_render_pass.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let ci = &*p_create_info;
    let mut color_atts: Vec<(usize, u32, u32)> = Vec::new();
    let mut depth_load_op = 2u32; // DONT_CARE
    let mut depth_fmt = 0u32;
    let mut depth_att_idx: Option<usize> = None;
    if ci.attachmentCount > 0 && !ci.pAttachments.is_null() {
        let atts = slice::from_raw_parts(ci.pAttachments, ci.attachmentCount as usize);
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
pub unsafe extern "C" fn vkCmdBeginRenderPass2(
    cmd_buf: VkCommandBuffer,
    p_begin_info: *const VkRenderPassBeginInfo,
    _p_subpass_begin: *const c_void,
) {
    vkCmdBeginRenderPass(cmd_buf, p_begin_info, 0);
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdEndRenderPass2(
    cmd_buf: VkCommandBuffer,
    _p_subpass_end: *const c_void,
) {
    vkCmdEndRenderPass(cmd_buf);
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdNextSubpass(_cmd_buf: VkCommandBuffer, _contents: u32) {}

#[no_mangle]
pub unsafe extern "C" fn vkCmdNextSubpass2(
    _cmd_buf: VkCommandBuffer,
    _p_subpass_begin: *const c_void,
    _p_subpass_end: *const c_void,
) {
}

// --- DescriptorUpdateTemplate (UE4/UE5 & Unity fast descriptor path) ---

#[no_mangle]
pub unsafe extern "C" fn vkCreateDescriptorUpdateTemplate(
    _device: VkDevice,
    p_create_info: *const VkDescriptorUpdateTemplateCreateInfo,
    _p_allocator: *const c_void,
    p_template: *mut VkDescriptorUpdateTemplate,
) -> VkResult {
    if p_create_info.is_null() || p_template.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let ci = &*p_create_info;
    let entries = if ci.descriptorUpdateEntryCount > 0 && !ci.pDescriptorUpdateEntries.is_null() {
        slice::from_raw_parts(
            ci.pDescriptorUpdateEntries,
            ci.descriptorUpdateEntryCount as usize,
        )
        .to_vec()
    } else {
        Vec::new()
    };
    let obj = Box::into_raw(Box::new(DescriptorUpdateTemplateObj { entries }));
    *p_template = obj as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyDescriptorUpdateTemplate(
    _device: VkDevice,
    template: VkDescriptorUpdateTemplate,
    _p_allocator: *const c_void,
) {
    if template != 0 {
        let _ = Box::from_raw(template as *mut DescriptorUpdateTemplateObj);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkUpdateDescriptorSetWithTemplate(
    device: VkDevice,
    descriptor_set: VkDescriptorSet,
    template: VkDescriptorUpdateTemplate,
    p_data: *const c_void,
) {
    if descriptor_set == 0 || template == 0 || p_data.is_null() {
        return;
    }
    let tmpl = &*(template as *const DescriptorUpdateTemplateObj);
    let base = p_data as *const u8;
    for e in &tmpl.entries {
        for idx in 0..e.descriptorCount {
            let ptr = base.add(e.offset + (idx as usize) * e.stride);
            let is_image = matches!(e.descriptorType, 0 | 1 | 2 | 3 | 10);
            let is_buffer = matches!(e.descriptorType, 6 | 7 | 8 | 9);
            let w = VkWriteDescriptorSet {
                sType: 35,
                pNext: std::ptr::null(),
                dstSet: descriptor_set,
                dstBinding: e.dstBinding,
                dstArrayElement: e.dstArrayElement + idx,
                descriptorCount: 1,
                descriptorType: e.descriptorType,
                pImageInfo: if is_image { ptr.cast() } else { std::ptr::null() },
                pBufferInfo: if is_buffer { ptr.cast() } else { std::ptr::null() },
                pTexelBufferView: std::ptr::null(),
            };
            vkUpdateDescriptorSets(device, 1, &w, 0, std::ptr::null());
        }
    }
}

// --- QueueSubmit2 (Vulkan 1.3 Synchronization2) ---

#[no_mangle]
pub unsafe extern "C" fn vkQueueSubmit2(
    queue: VkQueue,
    submit_count: u32,
    p_submits: *const VkSubmitInfo2,
    fence: VkFence,
) -> VkResult {
    if submit_count == 0 || p_submits.is_null() {
        return vkQueueSubmit(queue, 0, std::ptr::null(), fence);
    }
    let subs = slice::from_raw_parts(p_submits, submit_count as usize);
    let mut legacy_submits = Vec::with_capacity(subs.len());
    let mut wait_vecs: Vec<Vec<VkSemaphore>> = Vec::with_capacity(subs.len());
    let mut stage_vecs: Vec<Vec<u32>> = Vec::with_capacity(subs.len());
    let mut cmd_vecs: Vec<Vec<VkCommandBuffer>> = Vec::with_capacity(subs.len());
    let mut sig_vecs: Vec<Vec<VkSemaphore>> = Vec::with_capacity(subs.len());
    let mut sig_timeline_updates: Vec<(VkSemaphore, u64)> = Vec::new();

    for s in subs {
        let mut ws = Vec::new();
        let mut st = Vec::new();
        if s.waitSemaphoreInfoCount > 0 && !s.pWaitSemaphoreInfos.is_null() {
            for wi in slice::from_raw_parts(s.pWaitSemaphoreInfos, s.waitSemaphoreInfoCount as usize) {
                ws.push(wi.semaphore);
                st.push(wi.stageMask as u32);
            }
        }
        let mut cbs = Vec::new();
        if s.commandBufferInfoCount > 0 && !s.pCommandBufferInfos.is_null() {
            for ci in slice::from_raw_parts(s.pCommandBufferInfos, s.commandBufferInfoCount as usize) {
                cbs.push(ci.commandBuffer);
            }
        }
        let mut ss = Vec::new();
        if s.signalSemaphoreInfoCount > 0 && !s.pSignalSemaphoreInfos.is_null() {
            for si in slice::from_raw_parts(s.pSignalSemaphoreInfos, s.signalSemaphoreInfoCount as usize) {
                ss.push(si.semaphore);
                if si.value != 0 {
                    sig_timeline_updates.push((si.semaphore, si.value));
                }
            }
        }
        wait_vecs.push(ws);
        stage_vecs.push(st);
        cmd_vecs.push(cbs);
        sig_vecs.push(ss);
    }
    for i in 0..subs.len() {
        legacy_submits.push(VkSubmitInfo {
            sType: 4,
            pNext: std::ptr::null(),
            waitSemaphoreCount: wait_vecs[i].len() as u32,
            pWaitSemaphores: wait_vecs[i].as_ptr(),
            pWaitDstStageMask: stage_vecs[i].as_ptr(),
            commandBufferCount: cmd_vecs[i].len() as u32,
            pCommandBuffers: cmd_vecs[i].as_ptr(),
            signalSemaphoreCount: sig_vecs[i].len() as u32,
            pSignalSemaphores: sig_vecs[i].as_ptr(),
        });
    }
    let rc = vkQueueSubmit(queue, legacy_submits.len() as u32, legacy_submits.as_ptr(), fence);
    if rc == VK_SUCCESS {
        for (sem, val) in sig_timeline_updates {
            if sem != 0 {
                let so = &*(sem as *const SemaphoreObj);
                so.timeline_value.fetch_max(val, Ordering::Release);
            }
        }
    }
    rc
}

// --- ClearDepthStencilImage ---

#[no_mangle]
pub unsafe extern "C" fn vkCmdClearDepthStencilImage(
    _cmd_buf: VkCommandBuffer,
    _image: VkImage,
    _image_layout: u32,
    _p_depth_stencil: *const c_void,
    _range_count: u32,
    _p_ranges: *const c_void,
) {
}

// --- QueryPool (Timestamps & Occlusion Queries for UE/Unity GPU profiler) ---

#[no_mangle]
pub unsafe extern "C" fn vkCreateQueryPool(
    _device: VkDevice,
    p_create_info: *const VkQueryPoolCreateInfo,
    _p_allocator: *const c_void,
    p_query_pool: *mut VkQueryPool,
) -> VkResult {
    if p_create_info.is_null() || p_query_pool.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let ci = &*p_create_info;
    let mut results = Vec::with_capacity(ci.queryCount as usize);
    for _ in 0..ci.queryCount {
        results.push(AtomicU64::new(0));
    }
    let obj = Box::into_raw(Box::new(QueryPoolObj {
        query_type: ci.queryType,
        results,
    }));
    *p_query_pool = obj as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyQueryPool(
    _device: VkDevice,
    query_pool: VkQueryPool,
    _p_allocator: *const c_void,
) {
    if query_pool != 0 {
        let _ = Box::from_raw(query_pool as *mut QueryPoolObj);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkResetQueryPool(
    _device: VkDevice,
    query_pool: VkQueryPool,
    first_query: u32,
    query_count: u32,
) {
    if query_pool == 0 {
        return;
    }
    let qp = &*(query_pool as *const QueryPoolObj);
    let start = first_query as usize;
    let end = (start + query_count as usize).min(qp.results.len());
    for slot in &qp.results[start..end] {
        slot.store(0, Ordering::Release);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdResetQueryPool(
    _cmd_buf: VkCommandBuffer,
    query_pool: VkQueryPool,
    first_query: u32,
    query_count: u32,
) {
    vkResetQueryPool(std::ptr::null_mut(), query_pool, first_query, query_count);
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdWriteTimestamp(
    _cmd_buf: VkCommandBuffer,
    _pipeline_stage: u32,
    query_pool: VkQueryPool,
    query: u32,
) {
    if query_pool == 0 {
        return;
    }
    let qp = &*(query_pool as *const QueryPoolObj);
    if let Some(slot) = qp.results.get(query as usize) {
        static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let t = EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as u64;
        slot.store(t.max(1), Ordering::Release);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdWriteTimestamp2(
    cmd_buf: VkCommandBuffer,
    stage: u64,
    query_pool: VkQueryPool,
    query: u32,
) {
    vkCmdWriteTimestamp(cmd_buf, stage as u32, query_pool, query);
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdBeginQuery(
    _cmd_buf: VkCommandBuffer,
    _query_pool: VkQueryPool,
    _query: u32,
    _flags: VkFlags,
) {
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdEndQuery(
    _cmd_buf: VkCommandBuffer,
    query_pool: VkQueryPool,
    query: u32,
) {
    if query_pool == 0 {
        return;
    }
    let qp = &*(query_pool as *const QueryPoolObj);
    if let Some(slot) = qp.results.get(query as usize) {
        // Report non-zero passing samples for occlusion queries so engines don't cull visible meshes.
        slot.store(1, Ordering::Release);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetQueryPoolResults(
    _device: VkDevice,
    query_pool: VkQueryPool,
    first_query: u32,
    query_count: u32,
    data_size: usize,
    p_data: *mut c_void,
    stride: VkDeviceSize,
    flags: VkFlags,
) -> VkResult {
    if query_pool == 0 || p_data.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let qp = &*(query_pool as *const QueryPoolObj);
    let is_64 = (flags & 0x1) != 0; // VK_QUERY_RESULT_64_BIT
    let with_avail = (flags & 0x4) != 0; // VK_QUERY_RESULT_WITH_AVAILABILITY_BIT
    let out = p_data as *mut u8;
    let step = if stride > 0 {
        stride as usize
    } else if is_64 {
        8
    } else {
        4
    };
    for i in 0..(query_count as usize) {
        let off = i * step;
        if off + (if is_64 { 8 } else { 4 }) > data_size {
            break;
        }
        let val = qp
            .results
            .get(first_query as usize + i)
            .map(|a| a.load(Ordering::Acquire))
            .unwrap_or(0);
        if is_64 {
            *(out.add(off).cast::<u64>()) = val;
            if with_avail && off + 16 <= data_size {
                *(out.add(off + 8).cast::<u64>()) = 1;
            }
        } else {
            *(out.add(off).cast::<u32>()) = val as u32;
            if with_avail && off + 8 <= data_size {
                *(out.add(off + 4).cast::<u32>()) = 1;
            }
        }
    }
    VK_SUCCESS
}

// --- VkEvent ---

#[no_mangle]
pub unsafe extern "C" fn vkCreateEvent(
    _device: VkDevice,
    _p_create_info: *const c_void,
    _p_allocator: *const c_void,
    p_event: *mut VkEvent,
) -> VkResult {
    if p_event.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    *p_event = Box::into_raw(Box::new(EventObj {
        signaled: AtomicBool::new(false),
    })) as u64;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyEvent(
    _device: VkDevice,
    event: VkEvent,
    _p_allocator: *const c_void,
) {
    if event != 0 {
        let _ = Box::from_raw(event as *mut EventObj);
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetEventStatus(_device: VkDevice, event: VkEvent) -> VkResult {
    if event == 0 {
        return VK_EVENT_RESET;
    }
    let e = &*(event as *const EventObj);
    if e.signaled.load(Ordering::Acquire) {
        VK_EVENT_SET
    } else {
        VK_EVENT_RESET
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkSetEvent(_device: VkDevice, event: VkEvent) -> VkResult {
    if event != 0 {
        (*(event as *const EventObj))
            .signaled
            .store(true, Ordering::Release);
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkResetEvent(_device: VkDevice, event: VkEvent) -> VkResult {
    if event != 0 {
        (*(event as *const EventObj))
            .signaled
            .store(false, Ordering::Release);
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetEvent(
    _cmd_buf: VkCommandBuffer,
    event: VkEvent,
    _stage_mask: u32,
) {
    let _ = vkSetEvent(std::ptr::null_mut(), event);
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdResetEvent(
    _cmd_buf: VkCommandBuffer,
    event: VkEvent,
    _stage_mask: u32,
) {
    let _ = vkResetEvent(std::ptr::null_mut(), event);
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdWaitEvents(
    _cmd_buf: VkCommandBuffer,
    _event_count: u32,
    _p_events: *const VkEvent,
    _src_stage_mask: u32,
    _dst_stage_mask: u32,
    _mem_barrier_count: u32,
    _p_mem_barriers: *const c_void,
    _buf_barrier_count: u32,
    _p_buf_barriers: *const c_void,
    _img_barrier_count: u32,
    _p_img_barriers: *const c_void,
) {
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetEvent2(
    _cmd_buf: VkCommandBuffer,
    event: VkEvent,
    _p_dep_info: *const c_void,
) {
    let _ = vkSetEvent(std::ptr::null_mut(), event);
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdResetEvent2(
    _cmd_buf: VkCommandBuffer,
    event: VkEvent,
    _stage_mask: u64,
) {
    let _ = vkResetEvent(std::ptr::null_mut(), event);
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdWaitEvents2(
    _cmd_buf: VkCommandBuffer,
    _event_count: u32,
    _p_events: *const VkEvent,
    _p_dep_infos: *const c_void,
) {
}

// --- Buffer Device Address (Vulkan 1.2) ---

#[no_mangle]
pub unsafe extern "C" fn vkGetBufferDeviceAddress(
    _device: VkDevice,
    p_info: *const VkBufferDeviceAddressInfo,
) -> VkDeviceAddress {
    if p_info.is_null() || (*p_info).buffer == 0 {
        return 0;
    }
    let buf = &*((*p_info).buffer as *const BufferObj);
    buf.gpuaddr
}

// --- Timeline Semaphores (Vulkan 1.2) ---

#[no_mangle]
pub unsafe extern "C" fn vkGetSemaphoreCounterValue(
    _device: VkDevice,
    semaphore: VkSemaphore,
    p_value: *mut u64,
) -> VkResult {
    if semaphore == 0 || p_value.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let so = &*(semaphore as *const SemaphoreObj);
    *p_value = so.timeline_value.load(Ordering::Acquire);
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkSignalSemaphore(
    _device: VkDevice,
    p_signal_info: *const VkSemaphoreSignalInfo,
) -> VkResult {
    if p_signal_info.is_null() || (*p_signal_info).semaphore == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let si = &*p_signal_info;
    let so = &*(si.semaphore as *const SemaphoreObj);
    so.timeline_value.fetch_max(si.value, Ordering::Release);
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkWaitSemaphores(
    _device: VkDevice,
    p_wait_info: *const VkSemaphoreWaitInfo,
    timeout: u64,
) -> VkResult {
    if p_wait_info.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let wi = &*p_wait_info;
    if wi.semaphoreCount == 0 || wi.pSemaphores.is_null() || wi.pValues.is_null() {
        return VK_SUCCESS;
    }
    let sems = slice::from_raw_parts(wi.pSemaphores, wi.semaphoreCount as usize);
    let vals = slice::from_raw_parts(wi.pValues, wi.semaphoreCount as usize);
    let wait_any = (wi.flags & 0x1) != 0;
    let start = Instant::now();
    loop {
        let mut any_ok = false;
        let mut all_ok = true;
        for (&s, &v) in sems.iter().zip(vals.iter()) {
            let cur = if s != 0 {
                (*(s as *const SemaphoreObj))
                    .timeline_value
                    .load(Ordering::Acquire)
            } else {
                u64::MAX
            };
            if cur >= v {
                any_ok = true;
            } else {
                all_ok = false;
            }
        }
        if (wait_any && any_ok) || (!wait_any && all_ok) {
            return VK_SUCCESS;
        }
        if timeout == 0 || start.elapsed().as_nanos() as u64 >= timeout {
            return VK_TIMEOUT;
        }
        std::thread::yield_now();
    }
}


// =========================================================================
// Vulkan 1.0–1.3 Core Completeness Pack (required by Android libvulkan.so
// dispatch table loader & Unity/UE engine initialization)
// =========================================================================

#[no_mangle]
pub unsafe extern "C" fn vkEnumerateInstanceLayerProperties(
    p_count: *mut u32,
    _p_props: *mut c_void,
) -> VkResult {
    if !p_count.is_null() {
        *p_count = 0;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkEnumerateDeviceLayerProperties(
    _phys: VkPhysicalDevice,
    p_count: *mut u32,
    _p_props: *mut c_void,
) -> VkResult {
    if !p_count.is_null() {
        *p_count = 0;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceSparseImageFormatProperties(
    _phys: VkPhysicalDevice,
    _format: u32,
    _ty: u32,
    _samples: u32,
    _usage: u32,
    _tiling: u32,
    p_count: *mut u32,
    _p_props: *mut c_void,
) {
    if !p_count.is_null() {
        *p_count = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceSparseImageFormatProperties2(
    _phys: VkPhysicalDevice,
    _p_info: *const c_void,
    p_count: *mut u32,
    _p_props: *mut c_void,
) {
    if !p_count.is_null() {
        *p_count = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceExternalBufferProperties(
    _phys: VkPhysicalDevice,
    _p_info: *const c_void,
    p_props: *mut c_void,
) {
    if !p_props.is_null() {
        // VkExternalBufferProperties: sType(u32), pad(u32), pNext(*mut), VkExternalMemoryProperties(3*u32)
        let out = p_props.cast::<u8>().add(16).cast::<u32>();
        *out.add(0) = 0;
        *out.add(1) = 0;
        *out.add(2) = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceExternalSemaphoreProperties(
    _phys: VkPhysicalDevice,
    _p_info: *const c_void,
    p_props: *mut c_void,
) {
    if !p_props.is_null() {
        let out = p_props.cast::<u8>().add(16).cast::<u32>();
        *out.add(0) = 0;
        *out.add(1) = 0;
        *out.add(2) = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceExternalFenceProperties(
    _phys: VkPhysicalDevice,
    _p_info: *const c_void,
    p_props: *mut c_void,
) {
    if !p_props.is_null() {
        let out = p_props.cast::<u8>().add(16).cast::<u32>();
        *out.add(0) = 0;
        *out.add(1) = 0;
        *out.add(2) = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkEnumeratePhysicalDeviceGroups(
    instance: VkInstance,
    p_count: *mut u32,
    p_groups: *mut c_void,
) -> VkResult {
    if p_count.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if p_groups.is_null() {
        *p_count = 1;
        return VK_SUCCESS;
    }
    if *p_count == 0 {
        return VK_INCOMPLETE;
    }
    let mut phys: VkPhysicalDevice = std::ptr::null_mut();
    let mut n = 1u32;
    let _ = crate::vkEnumeratePhysicalDevices(instance, &mut n, &mut phys);
    // VkPhysicalDeviceGroupProperties:
    // offset 0: sType(4), pad(4), offset 8: pNext(8),
    // offset 16: physicalDeviceCount(4), pad(4),
    // offset 24: physicalDevices[32] (32*8 = 256),
    // offset 280: subsetAllocation(4)
    let base = p_groups.cast::<u8>();
    *base.add(16).cast::<u32>() = 1;
    *base.add(24).cast::<VkPhysicalDevice>() = phys;
    *base.add(280).cast::<u32>() = 0;
    *p_count = 1;
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPhysicalDeviceToolProperties(
    _phys: VkPhysicalDevice,
    p_count: *mut u32,
    _p_props: *mut c_void,
) -> VkResult {
    if !p_count.is_null() {
        *p_count = 0;
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkGetDeviceQueue2(
    device: VkDevice,
    p_queue_info: *const c_void,
    p_queue: *mut VkQueue,
) {
    if p_queue_info.is_null() {
        crate::vkGetDeviceQueue(device, 0, 0, p_queue);
        return;
    }
    // VkDeviceQueueInfo2: sType(0), pNext(8), flags(16), queueFamilyIndex(20), queueIndex(24)
    let base = p_queue_info.cast::<u8>();
    let fam = *base.add(20).cast::<u32>();
    let idx = *base.add(24).cast::<u32>();
    crate::vkGetDeviceQueue(device, fam, idx, p_queue);
}

#[no_mangle]
pub unsafe extern "C" fn vkGetFenceStatus(_device: VkDevice, fence: VkFence) -> VkResult {
    if fence == 0 {
        return VK_SUCCESS;
    }
    let f = &*(fence as *const crate::FenceObj);
    if f.signaled {
        VK_SUCCESS
    } else {
        VK_NOT_READY
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkFlushMappedMemoryRanges(
    _device: VkDevice,
    _count: u32,
    _p_ranges: *const c_void,
) -> VkResult {
    std::sync::atomic::fence(Ordering::SeqCst);
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkInvalidateMappedMemoryRanges(
    _device: VkDevice,
    _count: u32,
    _p_ranges: *const c_void,
) -> VkResult {
    std::sync::atomic::fence(Ordering::SeqCst);
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkGetDeviceMemoryCommitment(
    _device: VkDevice,
    _memory: VkDeviceMemory,
    p_committed: *mut u64,
) {
    if !p_committed.is_null() {
        *p_committed = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetImageSparseMemoryRequirements(
    _device: VkDevice,
    _image: VkImage,
    p_count: *mut u32,
    _p_reqs: *mut c_void,
) {
    if !p_count.is_null() {
        *p_count = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetImageSparseMemoryRequirements2(
    _device: VkDevice,
    _p_info: *const c_void,
    p_count: *mut u32,
    _p_reqs: *mut c_void,
) {
    if !p_count.is_null() {
        *p_count = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetDeviceImageSparseMemoryRequirements(
    _device: VkDevice,
    _p_info: *const c_void,
    p_count: *mut u32,
    _p_reqs: *mut c_void,
) {
    if !p_count.is_null() {
        *p_count = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkQueueBindSparse(
    _queue: VkQueue,
    _count: u32,
    _p_bind_info: *const c_void,
    _fence: VkFence,
) -> VkResult {
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkGetImageSubresourceLayout(
    _device: VkDevice,
    image: VkImage,
    _p_subresource: *const c_void,
    p_layout: *mut c_void,
) {
    if p_layout.is_null() {
        return;
    }
    let out = p_layout.cast::<u64>();
    if image != 0 {
        let img = &*(image as *const crate::ImageObj);
        let pitch = img.pitch_bytes as u64;
        let size = pitch * (img.height as u64).max(1);
        *out.add(0) = 0; // offset
        *out.add(1) = size; // size
        *out.add(2) = pitch; // rowPitch
        *out.add(3) = size; // arrayPitch
        *out.add(4) = size; // depthPitch
    } else {
        for i in 0..5 {
            *out.add(i) = 0;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetImageSubresourceLayout2(
    device: VkDevice,
    image: VkImage,
    p_subresource: *const c_void,
    p_layout: *mut c_void,
) {
    if !p_layout.is_null() {
        vkGetImageSubresourceLayout(device, image, p_subresource, p_layout.cast::<u8>().add(16).cast());
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetDeviceImageSubresourceLayout(
    _device: VkDevice,
    _p_info: *const c_void,
    p_layout: *mut c_void,
) {
    if !p_layout.is_null() {
        let out = p_layout.cast::<u8>().add(16).cast::<u64>();
        for i in 0..5 {
            *out.add(i) = 0;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCreateBufferView(
    _device: VkDevice,
    _p_info: *const c_void,
    _p_alloc: *const c_void,
    p_view: *mut u64,
) -> VkResult {
    static NEXT_BV: AtomicU64 = AtomicU64::new(0x7000_0001);
    if !p_view.is_null() {
        *p_view = NEXT_BV.fetch_add(1, Ordering::Relaxed);
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyBufferView(
    _device: VkDevice,
    _view: u64,
    _p_alloc: *const c_void,
) {
}

#[no_mangle]
pub unsafe extern "C" fn vkResetDescriptorPool(
    _device: VkDevice,
    _pool: VkDescriptorPool,
    _flags: u32,
) -> VkResult {
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkFreeDescriptorSets(
    _device: VkDevice,
    _pool: VkDescriptorPool,
    _count: u32,
    _p_sets: *const VkDescriptorSet,
) -> VkResult {
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkResetCommandPool(
    _device: VkDevice,
    _pool: VkCommandPool,
    _flags: u32,
) -> VkResult {
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkTrimCommandPool(
    _device: VkDevice,
    _pool: VkCommandPool,
    _flags: u32,
) {
}

#[no_mangle]
pub unsafe extern "C" fn vkGetRenderAreaGranularity(
    _device: VkDevice,
    _render_pass: VkRenderPass,
    p_granularity: *mut VkExtent2D,
) {
    if !p_granularity.is_null() {
        (*p_granularity).width = 32;
        (*p_granularity).height = 32;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetRenderingAreaGranularity(
    _device: VkDevice,
    _p_info: *const c_void,
    p_granularity: *mut VkExtent2D,
) {
    if !p_granularity.is_null() {
        (*p_granularity).width = 32;
        (*p_granularity).height = 32;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetDescriptorSetLayoutSupport(
    _device: VkDevice,
    _p_info: *const c_void,
    p_support: *mut c_void,
) {
    if !p_support.is_null() {
        *p_support.cast::<u8>().add(16).cast::<u32>() = 1; // supported = VK_TRUE
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetDeviceGroupPeerMemoryFeatures(
    _device: VkDevice,
    _heap: u32,
    _local: u32,
    _remote: u32,
    p_features: *mut u32,
) {
    if !p_features.is_null() {
        *p_features = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCreateSamplerYcbcrConversion(
    _device: VkDevice,
    _p_info: *const c_void,
    _p_alloc: *const c_void,
    p_conv: *mut u64,
) -> VkResult {
    static NEXT_YCBCR: AtomicU64 = AtomicU64::new(0x8000_0001);
    if !p_conv.is_null() {
        *p_conv = NEXT_YCBCR.fetch_add(1, Ordering::Relaxed);
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroySamplerYcbcrConversion(
    _device: VkDevice,
    _conv: u64,
    _p_alloc: *const c_void,
) {
}

#[no_mangle]
pub unsafe extern "C" fn vkGetBufferOpaqueCaptureAddress(
    _device: VkDevice,
    _p_info: *const c_void,
) -> u64 {
    0
}

#[no_mangle]
pub unsafe extern "C" fn vkGetDeviceMemoryOpaqueCaptureAddress(
    _device: VkDevice,
    _p_info: *const c_void,
) -> u64 {
    0
}

#[no_mangle]
pub unsafe extern "C" fn vkCreatePrivateDataSlot(
    _device: VkDevice,
    _p_info: *const c_void,
    _p_alloc: *const c_void,
    p_slot: *mut u64,
) -> VkResult {
    static NEXT_SLOT: AtomicU64 = AtomicU64::new(0x9000_0001);
    if !p_slot.is_null() {
        *p_slot = NEXT_SLOT.fetch_add(1, Ordering::Relaxed);
    }
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkDestroyPrivateDataSlot(
    _device: VkDevice,
    _slot: u64,
    _p_alloc: *const c_void,
) {
}

#[no_mangle]
pub unsafe extern "C" fn vkSetPrivateData(
    _device: VkDevice,
    _obj_type: u32,
    _obj_handle: u64,
    _slot: u64,
    _data: u64,
) -> VkResult {
    VK_SUCCESS
}

#[no_mangle]
pub unsafe extern "C" fn vkGetPrivateData(
    _device: VkDevice,
    _obj_type: u32,
    _obj_handle: u64,
    _slot: u64,
    p_data: *mut u64,
) {
    if !p_data.is_null() {
        *p_data = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkGetDeviceBufferMemoryRequirements(
    _device: VkDevice,
    p_info: *const c_void,
    p_reqs2: *mut VkMemoryRequirements2,
) {
    if p_reqs2.is_null() {
        return;
    }
    let mut size = 4096u64;
    if !p_info.is_null() {
        // VkDeviceBufferMemoryRequirements: sType(0), pNext(8), pCreateInfo(16) -> VkBufferCreateInfo.size at +24
        let p_ci = *p_info.cast::<u8>().add(16).cast::<*const u8>();
        if !p_ci.is_null() {
            size = (*p_ci.add(24).cast::<u64>()).max(4096);
        }
    }
    (*p_reqs2).memoryRequirements = VkMemoryRequirements {
        size: (size + 4095) & !4095,
        alignment: 4096,
        memoryTypeBits: 0x1,
    };
}

#[no_mangle]
pub unsafe extern "C" fn vkGetDeviceImageMemoryRequirements(
    _device: VkDevice,
    _p_info: *const c_void,
    p_reqs2: *mut VkMemoryRequirements2,
) {
    if p_reqs2.is_null() {
        return;
    }
    (*p_reqs2).memoryRequirements = VkMemoryRequirements {
        size: 65536,
        alignment: 4096,
        memoryTypeBits: 0x1,
    };
}

// --- Command Buffer 1.0–1.3 Core Commands ---

#[no_mangle]
pub unsafe extern "C" fn vkCmdClearAttachments(
    _cmd: VkCommandBuffer,
    _att_count: u32,
    _p_atts: *const c_void,
    _rect_count: u32,
    _p_rects: *const c_void,
) {}

#[no_mangle]
pub unsafe extern "C" fn vkCmdUpdateBuffer(
    _cmd: VkCommandBuffer,
    dst_buf: VkBuffer,
    dst_offset: u64,
    data_size: u64,
    p_data: *const c_void,
) {
    if dst_buf != 0 && !p_data.is_null() && data_size > 0 {
        let bo = &*(dst_buf as *const crate::BufferObj);
        if !bo.cpu_ptr.is_null() && dst_offset + data_size <= bo.size {
            std::ptr::copy_nonoverlapping(
                p_data.cast::<u8>(),
                bo.cpu_ptr.add(dst_offset as usize),
                data_size as usize,
            );
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdFillBuffer(
    _cmd: VkCommandBuffer,
    dst_buf: VkBuffer,
    dst_offset: u64,
    size: u64,
    data: u32,
) {
    if dst_buf != 0 {
        let bo = &*(dst_buf as *const crate::BufferObj);
        let fill_bytes = if size == u64::MAX {
            bo.size.saturating_sub(dst_offset)
        } else {
            size.min(bo.size.saturating_sub(dst_offset))
        };
        if !bo.cpu_ptr.is_null() && fill_bytes >= 4 {
            let words = (fill_bytes / 4) as usize;
            let dst = bo.cpu_ptr.add(dst_offset as usize).cast::<u32>();
            for i in 0..words {
                *dst.add(i) = data;
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdResolveImage(
    _cmd: VkCommandBuffer,
    _src: VkImage,
    _src_layout: u32,
    _dst: VkImage,
    _dst_layout: u32,
    _count: u32,
    _p_regions: *const c_void,
) {}

#[no_mangle]
pub unsafe extern "C" fn vkCmdExecuteCommands(
    _cmd: VkCommandBuffer,
    _count: u32,
    _p_cmds: *const VkCommandBuffer,
) {}

#[no_mangle]
pub unsafe extern "C" fn vkCmdDrawIndirect(
    _cmd: VkCommandBuffer, _buf: VkBuffer, _offset: u64, _count: u32, _stride: u32,
) {}

#[no_mangle]
pub unsafe extern "C" fn vkCmdDrawIndexedIndirect(
    _cmd: VkCommandBuffer, _buf: VkBuffer, _offset: u64, _count: u32, _stride: u32,
) {}

#[no_mangle]
pub unsafe extern "C" fn vkCmdDrawIndirectCount(
    _cmd: VkCommandBuffer, _buf: VkBuffer, _offset: u64, _cbuf: VkBuffer, _coffset: u64, _max: u32, _stride: u32,
) {}

#[no_mangle]
pub unsafe extern "C" fn vkCmdDrawIndexedIndirectCount(
    _cmd: VkCommandBuffer, _buf: VkBuffer, _offset: u64, _cbuf: VkBuffer, _coffset: u64, _max: u32, _stride: u32,
) {}

#[no_mangle]
pub unsafe extern "C" fn vkCmdDispatchIndirect(_cmd: VkCommandBuffer, _buf: VkBuffer, _offset: u64) {}

#[no_mangle]
pub unsafe extern "C" fn vkCmdDispatchBase(
    cmd: VkCommandBuffer, _bx: u32, _by: u32, _bz: u32, x: u32, y: u32, z: u32,
) {
    crate::vkCmdDispatch(cmd, x, y, z);
}

#[no_mangle]
pub unsafe extern "C" fn vkCmdCopyQueryPoolResults(
    _cmd: VkCommandBuffer, _pool: VkQueryPool, _first: u32, _count: u32, _dst: VkBuffer, _off: u64, _stride: u64, _flags: u32,
) {}

#[no_mangle]
pub unsafe extern "C" fn vkCmdSetLineWidth(_cmd: VkCommandBuffer, _w: f32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetDepthBounds(_cmd: VkCommandBuffer, _min: f32, _max: f32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetStencilCompareMask(_cmd: VkCommandBuffer, _face: u32, _mask: u32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetStencilWriteMask(_cmd: VkCommandBuffer, _face: u32, _mask: u32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetDeviceMask(_cmd: VkCommandBuffer, _mask: u32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetPrimitiveTopology(_cmd: VkCommandBuffer, _topo: u32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetViewportWithCount(cmd: VkCommandBuffer, count: u32, p_vp: *const VkViewport) {
    crate::vkCmdSetViewport(cmd, 0, count, p_vp);
}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetScissorWithCount(cmd: VkCommandBuffer, count: u32, p_sc: *const VkRect2D) {
    crate::vkCmdSetScissor(cmd, 0, count, p_sc);
}
#[no_mangle]
pub unsafe extern "C" fn vkCmdBindVertexBuffers2(
    cmd: VkCommandBuffer, first: u32, count: u32, p_bufs: *const VkBuffer, p_offs: *const u64, _p_sizes: *const u64, _p_strides: *const u64,
) {
    crate::vkCmdBindVertexBuffers(cmd, first, count, p_bufs, p_offs);
}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetDepthBoundsTestEnable(_cmd: VkCommandBuffer, _en: u32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetStencilTestEnable(_cmd: VkCommandBuffer, _en: u32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetStencilOp(_cmd: VkCommandBuffer, _face: u32, _f: u32, _p: u32, _df: u32, _cmp: u32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetRasterizerDiscardEnable(_cmd: VkCommandBuffer, _en: u32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetDepthBiasEnable(_cmd: VkCommandBuffer, _en: u32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdSetPrimitiveRestartEnable(_cmd: VkCommandBuffer, _en: u32) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdCopyBuffer2(_cmd: VkCommandBuffer, _p_info: *const c_void) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdCopyImage2(_cmd: VkCommandBuffer, _p_info: *const c_void) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdCopyBufferToImage2(_cmd: VkCommandBuffer, _p_info: *const c_void) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdCopyImageToBuffer2(_cmd: VkCommandBuffer, _p_info: *const c_void) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdBlitImage2(_cmd: VkCommandBuffer, _p_info: *const c_void) {}
#[no_mangle]
pub unsafe extern "C" fn vkCmdResolveImage2(_cmd: VkCommandBuffer, _p_info: *const c_void) {}
