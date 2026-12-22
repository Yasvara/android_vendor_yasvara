// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_GRALLOC_STACK_RS_H_
#define YASVARA_GRALLOC_STACK_RS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------------------
// Verified Onyx (SM8735 / Poco F7) ABI Constants
// ---------------------------------------------------------------------------
#define YAS_GS_PRIVATE_HANDLE_SIZE 124u
#define YAS_GS_PRIVATE_HANDLE_MAGIC 0x676d736du  // 'gmsm'
#define YAS_GS_NATIVE_HANDLE_HEADER_SIZE 12u     // version, numFds, numInts
#define YAS_GS_METADATA_SIZE 30600u              // sizeof(MetaData_t)
#define YAS_GS_CUSTOM_CONTENT_MD_RESERVED_SIZE 43016u  // 0xa808
#define YAS_GS_DEFAULT_NUM_FDS 2
#define YAS_GS_DEFAULT_NUM_INTS 26  // (124 - 12 - 2*4) / 4

// ---------------------------------------------------------------------------
// Status Codes
// ---------------------------------------------------------------------------
#define YAS_GS_OK 0
#define YAS_GS_ERR_NULL (-1)
#define YAS_GS_ERR_BAD_SIZE (-2)
#define YAS_GS_ERR_BAD_MAGIC (-3)
#define YAS_GS_ERR_BAD_VERSION (-4)
#define YAS_GS_ERR_BAD_FDS (-5)
#define YAS_GS_ERR_BAD_INTS (-6)
#define YAS_GS_ERR_BAD_RESERVED (-7)
#define YAS_GS_ERR_BAD_LINEAR_SIZE (-8)
#define YAS_GS_ERR_BAD_UBWCP_FORMAT (-9)
#define YAS_GS_ERR_BAD_VALUE (-10)
#define YAS_GS_ERR_OVERFLOW (-11)
#define YAS_GS_ERR_UNSUPPORTED (-12)
#define YAS_GS_ERR_BAD_FD (-13)

// ---------------------------------------------------------------------------
// DMA-BUF Heap IDs & Allocation Flags
// ---------------------------------------------------------------------------
enum YasGsHeapId {
    YAS_GS_HEAP_UNKNOWN = 0,
    YAS_GS_HEAP_SYSTEM = 1,             // "qcom,system"
    YAS_GS_HEAP_SYSTEM_UNCACHED = 2,    // "system-uncached"
    YAS_GS_HEAP_SYSTEM_MOVABLE = 3,     // "qcom,system-movable"
    YAS_GS_HEAP_SECURE_DISPLAY = 4,     // "qcom,cp_sec_display"
    YAS_GS_HEAP_SECURE_PIXEL = 5,       // "qcom,secure-pixel"
    YAS_GS_HEAP_QSEECOM = 6,            // "qcom,qseecom"
    YAS_GS_HEAP_CAMERA = 7,             // "qcom,cp_camera"
    YAS_GS_HEAP_CAMERA_PREVIEW = 8,     // "qcom,cp_camera_preview"
    YAS_GS_HEAP_ADSP = 9,               // "qcom,adsp"
    YAS_GS_HEAP_SECURE_CDSP = 10,       // "qcom,secure-cdsp"
    YAS_GS_HEAP_CDSP = 11,              // "qcom,cp_cdsp"
    YAS_GS_HEAP_UBWCP = 12,             // "qcom,ubwcp"
    YAS_GS_HEAP_DISPLAY = 13,           // "qcom,display"
};

#define YAS_GS_ALLOC_FLAG_NONE 0u
#define YAS_GS_ALLOC_FLAG_CACHED (1u << 0)
#define YAS_GS_ALLOC_FLAG_UNCACHED (1u << 1)
#define YAS_GS_ALLOC_FLAG_SECURE (1u << 2)
#define YAS_GS_ALLOC_FLAG_PROTECTED (1u << 3)
#define YAS_GS_ALLOC_FLAG_CONTIGUOUS (1u << 4)
#define YAS_GS_ALLOC_FLAG_MOVABLE (1u << 5)
#define YAS_GS_ALLOC_FLAG_UBWCP (1u << 6)
#define YAS_GS_ALLOC_FLAG_SMMU_PROXY (1u << 7)

// ---------------------------------------------------------------------------
// libmemutils VM Types (`MemBufImplV2::GetVmString`)
// ---------------------------------------------------------------------------
enum YasGsVmType {
    YAS_GS_VM_HLOS = 0,        // "qcom,hlos"
    YAS_GS_VM_TRUSTED_VM = 1,  // "qcom,trusted_vm"
    YAS_GS_VM_TUI_DEMURA = 2,  // "qcom,tui_demura"
    YAS_GS_VM_CP_PIXEL = 3,    // "qcom,cp_pixel"
};

// ---------------------------------------------------------------------------
// C-ABI POD Structs
// ---------------------------------------------------------------------------
typedef struct YasGsPrivateHandleView {
    int32_t version;
    int32_t num_fds;
    int32_t num_ints;
    uint32_t magic;
    uint32_t size;
    uint32_t reserved_size;
    uint32_t custom_content_md_reserved_size;
    uint32_t linear_size;
    uint32_t ubwcp_format;
    uint32_t flags;
} YasGsPrivateHandleView;

typedef struct YasGsHeapPlan {
    uint32_t heap_id;
    uint32_t fallback_heap_id;
    uint32_t alloc_flags;
    uint32_t align_bytes;
    uint8_t is_secure;
    uint8_t is_uncached;
    uint8_t use_ubwcp;
    uint8_t needs_smmu_proxy;
} YasGsHeapPlan;

// ---------------------------------------------------------------------------
// 1. Onyx `private_handle_t` (124 B) Zero-Copy ABI Validation
// ---------------------------------------------------------------------------
int32_t yas_gs_validate_private_handle_raw(const uint8_t *raw_ptr,
                                           size_t raw_len,
                                           size_t magic_offset,
                                           int32_t expected_version,
                                           int32_t expected_num_fds,
                                           int32_t expected_num_ints);

int32_t yas_gs_validate_private_handle_view(const YasGsPrivateHandleView *view,
                                            int32_t expected_version,
                                            int32_t expected_num_fds,
                                            int32_t expected_num_ints,
                                            bool require_exact_custom_md);

int32_t yas_gs_private_handle_meta_total_bytes(uint32_t reserved_size,
                                               uint32_t custom_content_md_reserved_size,
                                               uint64_t page_size,
                                               uint64_t *out_total_bytes);

// ---------------------------------------------------------------------------
// 2. DMA-BUF Heap Selection & Allocation Flag Mapping (`libgralloccore`)
// ---------------------------------------------------------------------------
const char *yas_gs_dmabuf_heap_name(uint32_t heap_id, size_t *out_len);

uint32_t yas_gs_map_alloc_flags(uint64_t usage,
                                bool is_secure_heap,
                                bool is_uncached,
                                bool force_contiguous,
                                bool use_ubwcp,
                                bool movable);

int32_t yas_gs_select_dmabuf_heap(uint64_t usage,
                                  uint32_t format,
                                  bool ubwcp_enabled,
                                  bool secure_preview_only,
                                  bool system_movable_enabled,
                                  YasGsHeapPlan *out_plan);

// ---------------------------------------------------------------------------
// 3. `libmemutils` Pure-Logic Fast Paths (`MemBufImplV1` / `MemBufImplV2`)
// ---------------------------------------------------------------------------
const char *yas_gs_membuf_vm_name(uint32_t vm_type, size_t *out_len);

uint32_t yas_gs_membuf_vm_perm_mask(uint32_t bitset3);

bool yas_gs_membuf_validate_usage_hints(uint32_t usage_hints, bool is_v2);

int32_t yas_gs_membuf_align_heap_size(uint64_t requested_bytes,
                                      uint64_t page_size,
                                      uint64_t align_bytes,
                                      uint64_t *out_aligned_bytes);

int32_t yas_gs_membuf_validate_transfer(int32_t fd, int64_t memparcel_handle, bool is_import);

// ---------------------------------------------------------------------------
// 4. `libcom.xiaomi.grallocutils` Wrapper Pre-Validation Fast Paths
// ---------------------------------------------------------------------------
int32_t yas_gs_xiaomi_validate_alloc_req(uint32_t width,
                                         uint32_t height,
                                         int32_t format,
                                         uint64_t usage,
                                         uint32_t max_dim);

int32_t yas_gs_xiaomi_validate_handle_query(const void *handle_ptr, const uint64_t *out_val_ptr);

int32_t yas_gs_xiaomi_validate_lock_args(const void *handle_ptr,
                                         uint64_t usage,
                                         const void *const *vaddr_out_ptr);

int32_t yas_gs_xiaomi_estimate_min_buf_bytes(uint32_t width,
                                             uint32_t height,
                                             uint32_t bpp_bytes,
                                             uint64_t page_size,
                                             uint64_t *out_bytes);

#ifdef __cplusplus
}
#endif

#endif  // YASVARA_GRALLOC_STACK_RS_H_
