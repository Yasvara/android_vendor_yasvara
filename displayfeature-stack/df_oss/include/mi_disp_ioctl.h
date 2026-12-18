// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Clean OSS wrapper for `/dev/mi_display/disp_feature` ioctls (magic 'D' = 0x44,
// commands 0x00..0x0D). Respects Onyx Tianma o10u panel realities and strictly
// forbids MI_DISP_IOCTL_SET_LOCAL_HBM (0x0E) / DISP_FEATURE_LOCAL_HBM (9).

#pragma once

#include <sys/ioctl.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

namespace yasvara::df {

inline constexpr const char* kMiDispFeatureDevPath = "/dev/mi_display/disp_feature";
inline constexpr const char* kPanel0BacklightPath =
    "/sys/class/backlight/panel0-backlight/brightness";
inline constexpr const char* kFodUiReadySysfsPath =
    "/sys/class/drm/card0-DSI-1/fod_ui_ready";

inline constexpr uint8_t kMiDispIoctlMagic = 'D';  // 0x44

// Strictly forbidden ioctl number (owned exclusively by UdfpsHandler.cpp & sdm-stack).
inline constexpr uint8_t kForbiddenLhbmIoctlNr = 0x0E;

enum DispDisplayId : uint32_t {
    kMiDispPrimary = 0,
    kMiDispSecondary = 1,
};

enum DispFeatureId : uint32_t {
    kDispFeatureDimming = 0,          // No-op on Onyx Tianma o10u
    kDispFeatureHbm = 1,              // Translated to HBM_BACKLIGHT (22) on Tianma o10u
    kDispFeatureHbmFod = 2,
    kDispFeatureDozeBrightness = 3,
    kDispFeatureFlatMode = 6,
    kDispFeatureCrc = 7,
    kDispFeatureDc = 8,
    kDispFeatureLocalHbm = 9,         // FORBIDDEN in DisplayFeature (owned by UdfpsHandler)
    kDispFeatureSensorLux = 10,
    kDispFeatureNatureFlatMode = 14,
    kDispFeatureSprRender = 15,
    kDispFeatureColorInvert = 17,
    kDispFeatureDcBacklight = 18,
    kDispFeatureGir = 19,
    kDispFeatureDbi = 20,             // CSOT-only; ignored on Tianma o10u
    kDispFeatureHbmBacklight = 22,    // Real HBM backlight path on Tianma o10u
    kDispFeatureBacklight = 23,
    kDispFeatureBrightness = 24,
    kDispFeaturePeakHdrMode = 27,
    kDispFeatureGamut = 32,
    kDispFeatureColorModeNotify = 33,
    kDispFeatureDolbyStatus = 34,
    kDispFeatureMax = 36,
};

enum DispEventType : uint32_t {
    kMiDispEventPower = 0,
    kMiDispEventBacklight = 1,
    kMiDispEventFod = 2,
    kMiDispEventDoze = 3,
    kMiDispEventFps = 4,
    kMiDispEventHbm = 7,
    kMiDispEventDc = 8,
    kMiDispEventLocalHbmValue = 14,
    kMiDispEventMax = 16,
};

// Bitmask returned in MI_DISP_EVENT_FOD data[0] / fod_ui_ready sysfs.
inline constexpr uint32_t kFodGlobalHbmOverlayBit = 1u << 0;
inline constexpr uint32_t kFodLocalHbmUiReadyBit = 1u << 3;
inline constexpr uint32_t kFodNeedUpdateFpsBit = 1u << 4;

// Kernel UAPI structs matching `include/uapi/display/drm/mi_disp.h` (64-bit ABI).
struct DispBase {
    uint32_t flag = 0;
    uint32_t disp_id = kMiDispPrimary;
};

struct DispVersion {
    DispBase base{};
    uint32_t version = 0;
};

struct DispFeatureReq {
    DispBase base{};
    uint32_t feature_id = 0;
    int32_t feature_val = 0;
    uint32_t tx_len = 0;
    uint64_t tx_ptr = 0;
    uint32_t rx_len = 0;
    uint64_t rx_ptr = 0;
};

struct DispDozeBrightnessReq {
    DispBase base{};
    uint32_t doze_brightness = 0;
};

struct DispPanelInfo {
    DispBase base{};
    uint32_t info_len = 0;
    char* info = nullptr;
};

struct DispWpInfo {
    DispBase base{};
    uint32_t info_len = 0;
    char* info = nullptr;
};

struct MiModeInfo {
    uint32_t ddic_mode = 0;
    uint32_t timing_refresh_rate = 0;
    uint32_t sf_refresh_rate = 0;
    uint32_t ddic_min_refresh_rate = 0;
};

struct DispFpsInfo {
    DispBase base{};
    uint32_t fps = 0;
    MiModeInfo mode{};
};

struct DispEventReq {
    DispBase base{};
    uint32_t type = 0;
};

struct DispDsiCmdReq {
    DispBase base{};
    uint8_t tx_state = 0;
    uint32_t tx_len = 0;
    uint64_t tx_ptr = 0;
    uint8_t rx_state = 0;
    uint32_t rx_len = 0;
    uint64_t rx_ptr = 0;
};

struct DispBrightnessReq {
    DispBase base{};
    uint32_t brightness = 0;
    uint32_t brightness_clone = 0;
};

struct DispCountInfoReq {
    DispBase base{};
    uint32_t count_info_type = 0;
    int32_t count_info_val = 0;
    uint32_t tx_len = 0;
    uint64_t tx_ptr = 0;
    uint32_t rx_len = 0;
    uint64_t rx_ptr = 0;
};

// Exact 64-bit UAPI layout assertions verified against Ghidra `libMiDispDevManager.so`.
static_assert(sizeof(DispBase) == 8, "DispBase ABI size mismatch");
static_assert(sizeof(DispFeatureReq) == 48, "DispFeatureReq ABI size mismatch");
static_assert(sizeof(DispDozeBrightnessReq) == 12, "DispDozeBrightnessReq ABI size mismatch");
static_assert(sizeof(DispPanelInfo) == 24, "DispPanelInfo ABI size mismatch");
static_assert(sizeof(DispWpInfo) == 24, "DispWpInfo ABI size mismatch");
static_assert(sizeof(DispFpsInfo) == 28, "DispFpsInfo ABI size mismatch");
static_assert(sizeof(DispEventReq) == 12, "DispEventReq ABI size mismatch");
static_assert(sizeof(DispDsiCmdReq) == 40, "DispDsiCmdReq ABI size mismatch");
static_assert(sizeof(DispCountInfoReq) == 48, "DispCountInfoReq ABI size mismatch");

// Allowed ioctl numbers (0x00..0x0D). 0x0E (SET_LOCAL_HBM) is intentionally omitted.
inline constexpr unsigned long kMiDispIoctlVersion = _IOR('D', 0x00, DispVersion);
inline constexpr unsigned long kMiDispIoctlSetFeature = _IOWR('D', 0x01, DispFeatureReq);
inline constexpr unsigned long kMiDispIoctlSetDozeBrightness =
    _IOW('D', 0x02, DispDozeBrightnessReq);
inline constexpr unsigned long kMiDispIoctlGetDozeBrightness =
    _IOR('D', 0x03, DispDozeBrightnessReq);
inline constexpr unsigned long kMiDispIoctlGetPanelInfo = _IOWR('D', 0x04, DispPanelInfo);
inline constexpr unsigned long kMiDispIoctlGetWpInfo = _IOWR('D', 0x05, DispWpInfo);
inline constexpr unsigned long kMiDispIoctlGetFps = _IOR('D', 0x06, DispFpsInfo);
inline constexpr unsigned long kMiDispIoctlRegisterEvent = _IOW('D', 0x07, DispEventReq);
inline constexpr unsigned long kMiDispIoctlDeregisterEvent = _IOW('D', 0x08, DispEventReq);
inline constexpr unsigned long kMiDispIoctlWriteDsiCmd = _IOW('D', 0x09, DispDsiCmdReq);
inline constexpr unsigned long kMiDispIoctlReadDsiCmd = _IOWR('D', 0x0A, DispDsiCmdReq);
inline constexpr unsigned long kMiDispIoctlGetBrightness = _IOR('D', 0x0B, DispBrightnessReq);
inline constexpr unsigned long kMiDispIoctlSetBrightness = _IOW('D', 0x0C, DispBrightnessReq);
inline constexpr unsigned long kMiDispIoctlSetCountInfo = _IOWR('D', 0x0D, DispCountInfoReq);

enum class PanelVendor {
    kTianmaO10u = 0,
    kCsot = 1,
    kUnknown = 2,
};

// Pluggable low-level transport so host unit tests can inspect exact ioctl & sysfs framing.
class IMiDispTransport {
public:
    virtual ~IMiDispTransport() = default;
    virtual bool isOpen() const = 0;
    virtual int ioctlCall(unsigned long request, void* arg) = 0;
    virtual int writeSysfs(const char* path, const std::string& value) = 0;
    virtual int readSysfs(const char* path, std::string* out_value) = 0;
};

class MiDispIoctlClient {
public:
    // Uses real Posix `/dev/mi_display/disp_feature` transport if `transport` is nullptr.
    explicit MiDispIoctlClient(IMiDispTransport* transport = nullptr,
                               PanelVendor default_vendor = PanelVendor::kTianmaO10u);
    ~MiDispIoctlClient();

    MiDispIoctlClient(const MiDispIoctlClient&) = delete;
    MiDispIoctlClient& operator=(const MiDispIoctlClient&) = delete;

    bool isReady() const;
    PanelVendor panelVendor() const { return vendor_; }
    void setPanelVendor(PanelVendor vendor) { vendor_ = vendor; }
    void setDryRun(bool dry_run) { dry_run_.store(dry_run, std::memory_order_release); }
    bool isDryRun() const { return dry_run_.load(std::memory_order_acquire); }

    // Safe feature dispatch with Tianma o10u filtering and LHBM prohibition.
    int setFeature(uint32_t disp_id, uint32_t feature_id, int32_t feature_val);
    int setHbmBacklight(uint32_t disp_id, int32_t level, bool also_write_sysfs = false);
    int setDozeBrightness(uint32_t disp_id, uint32_t doze_brightness);
    int getDozeBrightness(uint32_t disp_id, uint32_t* out_brightness);
    int getPanelInfo(uint32_t disp_id, std::string* out_info);
    int getWpInfo(uint32_t disp_id, std::string* out_info);
    int getFps(uint32_t disp_id, DispFpsInfo* out_fps);
    int registerEvent(uint32_t disp_id, uint32_t event_type);
    int deregisterEvent(uint32_t disp_id, uint32_t event_type);
    int writeDsiCmd(const DispDsiCmdReq& req);
    int readDsiCmd(DispDsiCmdReq* req);
    int getBrightness(uint32_t disp_id, DispBrightnessReq* out_req);
    int setBrightness(uint32_t disp_id, uint32_t brightness, uint32_t brightness_clone = 0);
    int setCountInfo(uint32_t disp_id, uint32_t count_type, int32_t count_val,
                     uint32_t tx_len = 0, uint64_t tx_ptr = 0);

    // Raw ioctl gate that explicitly rejects 0x0E (SET_LOCAL_HBM) with -EPERM.
    int rawIoctl(unsigned long request, void* arg);

    // Reads `/sys/class/drm/card0-DSI-1/fod_ui_ready` to detect live LHBM state.
    bool queryFodUiReady(bool* out_lhbm_active);

    static PanelVendor detectVendorFromPanelInfo(const std::string& panel_info);

private:
    IMiDispTransport* transport_ = nullptr;
    bool owns_transport_ = false;
    PanelVendor vendor_ = PanelVendor::kTianmaO10u;
    std::atomic<bool> dry_run_{false};
};

}  // namespace yasvara::df
