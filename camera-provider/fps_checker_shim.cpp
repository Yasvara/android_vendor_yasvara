// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Clean-room C++20 ABI shim for `libmicamera_fps_checker.so`, backed by `#![no_std]`
// AArch64 NEON Rust core (`libyasvara_micam_core`).
// Drops `libcom.xiaomi.debug`, `libcamlog`, and `libcameraopt` from DT_NEEDED.

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <memory>

#include "yasvara_micam_core.h"

// Exact AOSP `libcamera_metadata.so` C ABI (avoids pulling `libcutils_headers`).
extern "C" {
typedef struct camera_metadata camera_metadata_t;
typedef struct camera_metadata_rational {
    int32_t numerator;
    int32_t denominator;
} camera_metadata_rational_t;
typedef struct camera_metadata_ro_entry {
    size_t index;
    uint32_t tag;
    uint8_t type;
    size_t count;
    union {
        const uint8_t* u8;
        const int32_t* i32;
        const float* f;
        const int64_t* i64;
        const double* d;
        const camera_metadata_rational_t* r;
    } data;
} camera_metadata_ro_entry_t;

int find_camera_metadata_ro_entry(const camera_metadata_t* src, uint32_t tag,
                                  camera_metadata_ro_entry_t* entry);
}  // extern "C"

namespace {
constexpr uint32_t kAndroidControlAeTargetFpsRange = 0x10008;
constexpr uint32_t kAndroidControlCaptureIntent = 0x1000d;
constexpr uint8_t kCaptureIntentStillCapture = 2;
constexpr uint32_t kAndroidSensorFrameDuration = 0xe0001;
}  // namespace

// Forward-declare MiMetadata ABI exported by `libcom.xiaomi.metadatautils.so`.
class MiMetadata {
public:
    const camera_metadata_t* toAndroidMeta() const;
};

namespace mihal {

class __attribute__((visibility("default"))) FPSChecker {
public:
    void init(int cameraId, int streamId, unsigned int frameNumber,
              const camera_metadata_t* meta);
    void checkFrameDrop(int cameraId, int streamId, unsigned int frameNumber);
    int64_t getNanoSeconds();
    bool shouldSkipCheck(const camera_metadata_t* meta);
    void checkIsCaptureRequest(std::shared_ptr<MiMetadata>& meta, unsigned int frameNumber,
                               int streamId);
    void updateFrameDropResult(const camera_metadata_t* meta, int streamId,
                               unsigned int frameNumber);
    void skipCheck();

private:
    YasvaraFpsState mState;
};

int64_t FPSChecker::getNanoSeconds() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

void FPSChecker::init(int cameraId, int streamId, unsigned int /*frameNumber*/,
                      const camera_metadata_t* meta) {
    int32_t appModule = -1;
    float defaultFps = 30.0f;
    if (meta != nullptr) {
        camera_metadata_ro_entry_t entry {};
        // ANDROID_CONTROL_AE_TARGET_FPS_RANGE (0x10008)
        if (find_camera_metadata_ro_entry(meta, kAndroidControlAeTargetFpsRange, &entry) == 0 &&
            entry.count >= 2 && entry.data.i32[1] > 0) {
            defaultFps = static_cast<float>(entry.data.i32[1]);
        }
    }
    yasvara_micam_fps_init(&mState, cameraId, streamId, appModule, defaultFps);
}

void FPSChecker::skipCheck() {
    yasvara_micam_fps_skip(&mState);
}

bool FPSChecker::shouldSkipCheck(const camera_metadata_t* meta) {
    if (meta == nullptr) {
        return false;
    }
    camera_metadata_ro_entry_t entry {};
    // ANDROID_CONTROL_CAPTURE_INTENT (0x1000d) == STILL_CAPTURE (2)
    if (find_camera_metadata_ro_entry(meta, kAndroidControlCaptureIntent, &entry) == 0 &&
        entry.count >= 1 && entry.data.u8[0] == kCaptureIntentStillCapture) {
        return true;
    }
    return false;
}

void FPSChecker::checkIsCaptureRequest(std::shared_ptr<MiMetadata>& meta, unsigned int frameNumber,
                                       int /*streamId*/) {
    if (!meta) {
        return;
    }
    const camera_metadata_t* raw = meta->toAndroidMeta();
    if (shouldSkipCheck(raw)) {
        yasvara_micam_fps_mark_capture(&mState, frameNumber);
    }
}

void FPSChecker::updateFrameDropResult(const camera_metadata_t* meta, int /*streamId*/,
                                       unsigned int /*frameNumber*/) {
    if (meta == nullptr) {
        return;
    }
    if (shouldSkipCheck(meta)) {
        yasvara_micam_fps_skip(&mState);
    }
    camera_metadata_ro_entry_t entry {};
    // ANDROID_SENSOR_FRAME_DURATION (0xe0001)
    if (find_camera_metadata_ro_entry(meta, kAndroidSensorFrameDuration, &entry) == 0 &&
        entry.count >= 1 && entry.data.i64[0] > 0) {
        yasvara_micam_fps_update_duration(&mState, entry.data.i64[0]);
    }
}

void FPSChecker::checkFrameDrop(int /*cameraId*/, int /*streamId*/, unsigned int frameNumber) {
    const int64_t nowNs = getNanoSeconds();
    (void)yasvara_micam_fps_check_drop(&mState, frameNumber, nowNs);
}

}  // namespace mihal
