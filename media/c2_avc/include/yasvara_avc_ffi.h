/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct YasvaraAvcDecoder YasvaraAvcDecoder;

typedef enum YasvaraAvcPixelFormat {
    YASVARA_AVC_FMT_QC08C_UBWC = 0,
    YASVARA_AVC_FMT_NV12 = 1,
} YasvaraAvcPixelFormat;

typedef struct YasvaraAvcStreamInfo {
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t slice_height;
    uint32_t crop_left;
    uint32_t crop_top;
    uint32_t crop_width;
    uint32_t crop_height;
    uint32_t min_capture_buffers;
    uint32_t capture_plane_size;
    uint32_t pixel_format;  /* YasvaraAvcPixelFormat */
    uint8_t color_primaries;
    uint8_t transfer_characteristics;
    uint8_t matrix_coeffs;
    uint8_t full_range;
    uint8_t profile_idc;
    uint8_t level_idc;
    uint8_t bit_depth_luma;
    uint8_t has_vui;
} YasvaraAvcStreamInfo;

typedef struct YasvaraAvcConfig {
    const char* device_path;    /* NULL -> "/dev/video32" */
    uint32_t initial_width;     /* e.g. 1920 */
    uint32_t initial_height;    /* e.g. 1080 */
    uint32_t operating_rate_fps;/* 0 = auto */
    bool low_latency;
    bool prefer_ubwc;
} YasvaraAvcConfig;

typedef struct YasvaraAvcDecodedFrame {
    uint32_t slot_index;
    int64_t timestamp_us;
    uint32_t bytes_used;
    uint32_t flags;             /* bit 0: EOS, bit 1: corrupt/error, bit 2: keyframe */
} YasvaraAvcDecodedFrame;

typedef enum YasvaraAvcPollStatus {
    YASVARA_AVC_POLL_TIMEOUT = 0,
    YASVARA_AVC_POLL_FRAME = 1,
    YASVARA_AVC_POLL_RESOLUTION_CHANGED = 2,
    YASVARA_AVC_POLL_EOS = 3,
    YASVARA_AVC_POLL_EMPTY_SLOT = 4,
    YASVARA_AVC_POLL_ERROR = -1,
} YasvaraAvcPollStatus;

/* Create/destroy V4L2 stateful M2M decoder instance. */
YasvaraAvcDecoder* yasvara_avc_create(const YasvaraAvcConfig* cfg);
void yasvara_avc_destroy(YasvaraAvcDecoder* dec);

/* Parse Annex-B or AVCC H.264 bitstream (NEON-accelerated) to extract SPS/VUI without opening HW. */
int32_t yasvara_avc_probe_bitstream(const uint8_t* data, size_t len, YasvaraAvcStreamInfo* out_info);

/* Queue an input compressed H.264 access unit (Annex-B or AVCC; auto-normalized to Annex-B). */
int32_t yasvara_avc_queue_input(YasvaraAvcDecoder* dec,
                                const uint8_t* data,
                                size_t len,
                                int64_t timestamp_us,
                                bool is_csd,
                                bool is_eos);

/* Switch CAPTURE pixel format preference (QC08C UBWC vs linear NV12) before REQBUFS/STREAMON. */
int32_t yasvara_avc_set_prefer_ubwc(YasvaraAvcDecoder* dec, bool prefer_ubwc);

/* Allocate/reallocate CAPTURE queue slots for DMA-BUF zero-copy import. */
int32_t yasvara_avc_configure_capture_buffers(YasvaraAvcDecoder* dec, uint32_t count);

/* Queue a Gralloc DMA-BUF fd into a CAPTURE slot for hardware Venus/Iris writeback. */
int32_t yasvara_avc_queue_capture_dmabuf(YasvaraAvcDecoder* dec,
                                         uint32_t slot_index,
                                         int32_t dmabuf_fd,
                                         uint32_t buffer_size);

/* Start CAPTURE streaming (VIDIOC_STREAMON) once initial batch of DMA-BUFs is queued. */
int32_t yasvara_avc_start_capture(YasvaraAvcDecoder* dec);

/* Poll for decoded frame, SOURCE_CHANGE event, or EOS. */
int32_t yasvara_avc_poll_output(YasvaraAvcDecoder* dec,
                                int32_t timeout_ms,
                                YasvaraAvcDecodedFrame* out_frame);

/* Return underlying V4L2 device fd for lock-free poll() wakeup (-1 if invalid). */
int32_t yasvara_avc_get_fd(const YasvaraAvcDecoder* dec);

/* Reclaim any completed OUTPUT_MPLANE (compressed input) buffers asynchronously. */
uint32_t yasvara_avc_reclaim_output(YasvaraAvcDecoder* dec);

/* Return true if at least one OUTPUT_MPLANE input buffer is currently in flight in HW. */
bool yasvara_avc_has_inflight_input(const YasvaraAvcDecoder* dec);

/* Query active negotiated stream format, crop, min capture count, and VUI color aspects. */
int32_t yasvara_avc_get_stream_info(const YasvaraAvcDecoder* dec, YasvaraAvcStreamInfo* out_info);

/* Check if compressed AU contains an SPS whose coded geometry/DPB differs from active config. */
bool yasvara_avc_au_changes_sps(const YasvaraAvcDecoder* dec,
                                const uint8_t* data,
                                size_t len,
                                uint32_t* out_width,
                                uint32_t* out_height);

/* Reopen underlying /dev/video32 session cleanly for post-flush resolution change (Iris3/msm_vidc). */
int32_t yasvara_avc_reopen(YasvaraAvcDecoder* dec, uint32_t new_width, uint32_t new_height);

/* Return true if the latest queued SPS changed coded geometry/DPB vs active CAPTURE format. */
bool yasvara_avc_has_pending_sps_change(const YasvaraAvcDecoder* dec);

/* Return true while a mid-stream dynamic resolution change (PSC/DRC) drain is in progress. */
bool yasvara_avc_is_drc_pending(const YasvaraAvcDecoder* dec);

/* Flush OUTPUT and CAPTURE queues cleanly (STREAMOFF both, reset buffers, keep SPS/PPS cache). */
int32_t yasvara_avc_flush(YasvaraAvcDecoder* dec);

/* Signal EOS drain via V4L2_DEC_CMD_STOP. */
int32_t yasvara_avc_drain(YasvaraAvcDecoder* dec);

#ifdef __cplusplus
}
#endif
