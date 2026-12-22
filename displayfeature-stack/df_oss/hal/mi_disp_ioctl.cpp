// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "yasvara-df-midisp"

#include "mi_disp_ioctl.h"

#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

#ifdef __ANDROID__
#include <log/log.h>
#else
#include <cstdio>
#define ALOGD(...) ((void)0)
#define ALOGI(...) ((void)0)
#define ALOGW(...) ((void)0)
#define ALOGE(...) ((void)0)
#endif

namespace yasvara::df {

namespace {

class PosixMiDispTransport final : public IMiDispTransport {
public:
    PosixMiDispTransport() {
        fd_ = ::open(kMiDispFeatureDevPath, O_RDWR | O_CLOEXEC);
        if (fd_ < 0) {
            ALOGW("Could not open %s: %s", kMiDispFeatureDevPath, std::strerror(errno));
        }
    }

    ~PosixMiDispTransport() override {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    bool isOpen() const override { return fd_ >= 0; }

    int ioctlCall(unsigned long request, void* arg) override {
        if (fd_ < 0) {
            return -EBADF;
        }
        int ret = 0;
        do {
            ret = ::ioctl(fd_, request, arg);
        } while (ret < 0 && errno == EINTR);
        if (ret < 0) {
            return -errno;
        }
        return 0;
    }

    int writeSysfs(const char* path, const std::string& value) override {
        if (path == nullptr) {
            return -EINVAL;
        }
        int fd = -1;
        do {
            fd = ::open(path, O_WRONLY | O_CLOEXEC);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) {
            return -errno;
        }
        ssize_t n = 0;
        do {
            n = ::write(fd, value.data(), value.size());
        } while (n < 0 && errno == EINTR);
        int err = (n < 0) ? -errno : 0;
        ::close(fd);
        return err;
    }

    int readSysfs(const char* path, std::string* out_value) override {
        if (path == nullptr || out_value == nullptr) {
            return -EINVAL;
        }
        int fd = -1;
        do {
            fd = ::open(path, O_RDONLY | O_CLOEXEC);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) {
            return -errno;
        }
        out_value->clear();
        char buf[256];
        for (;;) {
            ssize_t n = 0;
            do {
                n = ::read(fd, buf, sizeof(buf));
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                int err = -errno;
                ::close(fd);
                return err;
            }
            if (n == 0) {
                break;
            }
            out_value->append(buf, static_cast<size_t>(n));
        }
        ::close(fd);
        return 0;
    }

private:
    int fd_ = -1;
};

bool isForbiddenLhbmIoctl(unsigned long request) {
    return _IOC_TYPE(request) == kMiDispIoctlMagic &&
           _IOC_NR(request) == kForbiddenLhbmIoctlNr;
}

}  // namespace

MiDispIoctlClient::MiDispIoctlClient(IMiDispTransport* transport, PanelVendor default_vendor)
    : transport_(transport), owns_transport_(transport == nullptr), vendor_(default_vendor) {
    if (owns_transport_) {
        transport_ = new PosixMiDispTransport();
    }
    if (transport_ != nullptr && transport_->isOpen()) {
        std::string panel_info;
        if (getPanelInfo(kMiDispPrimary, &panel_info) == 0 && !panel_info.empty()) {
            PanelVendor detected = detectVendorFromPanelInfo(panel_info);
            if (detected != PanelVendor::kUnknown) {
                vendor_ = detected;
            }
        }
    }
}

MiDispIoctlClient::~MiDispIoctlClient() {
    if (owns_transport_) {
        delete transport_;
        transport_ = nullptr;
    }
}

bool MiDispIoctlClient::isReady() const {
    return transport_ != nullptr && transport_->isOpen();
}

PanelVendor MiDispIoctlClient::detectVendorFromPanelInfo(const std::string& panel_info) {
    std::string lower = panel_info;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower.find("tianma") != std::string::npos || lower.find("o10u") != std::string::npos ||
        lower.find("36_02") != std::string::npos) {
        return PanelVendor::kTianmaO10u;
    }
    if (lower.find("csot") != std::string::npos || lower.find("42_02") != std::string::npos) {
        return PanelVendor::kCsot;
    }
    return PanelVendor::kUnknown;
}

int MiDispIoctlClient::rawIoctl(unsigned long request, void* arg) {
    // Hard security/isolation barrier: NEVER emit MI_DISP_IOCTL_SET_LOCAL_HBM (0x0E).
    if (isForbiddenLhbmIoctl(request)) {
        ALOGE("Blocked forbidden MI_DISP_IOCTL_SET_LOCAL_HBM (0x0E); owned by UdfpsHandler");
        return -EPERM;
    }
    if (arg == nullptr) {
        return -EINVAL;
    }
    if (dry_run_) {
        ALOGD("dry-run ioctl 0x%lx", request);
        return 0;
    }
    if (!isReady()) {
        return -ENODEV;
    }
    return transport_->ioctlCall(request, arg);
}

int MiDispIoctlClient::setFeature(uint32_t disp_id, uint32_t feature_id, int32_t feature_val) {
    // Strictly forbid Local HBM control from DisplayFeature.
    if (feature_id == kDispFeatureLocalHbm) {
        ALOGE("Blocked DISP_FEATURE_LOCAL_HBM (9); owned by UdfpsHandler/sdm-stack");
        return -EPERM;
    }
    if (feature_id >= kDispFeatureMax) {
        return -EINVAL;
    }

    // Onyx Tianma o10u panel realities:
    if (vendor_ == PanelVendor::kTianmaO10u) {
        // DISP_FEATURE_DIMMING (0) is a kernel no-op on Tianma o10u.
        if (feature_id == kDispFeatureDimming) {
            ALOGD("Ignoring no-op DISP_FEATURE_DIMMING (0) on Tianma o10u");
            return 0;
        }
        // DISP_FEATURE_DBI (20) is CSOT-only; skip on Tianma o10u.
        if (feature_id == kDispFeatureDbi) {
            ALOGD("Ignoring CSOT-only DISP_FEATURE_DBI (20) on Tianma o10u");
            return 0;
        }
        // Real HBM on Tianma o10u routes through DISP_FEATURE_HBM_BACKLIGHT (22).
        if (feature_id == kDispFeatureHbm) {
            return setHbmBacklight(disp_id, feature_val, false);
        }
    }

    DispFeatureReq req{};
    req.base.flag = 0;
    req.base.disp_id = disp_id;
    req.feature_id = feature_id;
    req.feature_val = feature_val;
    return rawIoctl(kMiDispIoctlSetFeature, &req);
}

int MiDispIoctlClient::setHbmBacklight(uint32_t disp_id, int32_t level, bool also_write_sysfs) {
    DispFeatureReq req{};
    req.base.flag = 0;
    req.base.disp_id = disp_id;
    req.feature_id = kDispFeatureHbmBacklight;
    req.feature_val = level;
    int ret = rawIoctl(kMiDispIoctlSetFeature, &req);
    if (ret == 0 && also_write_sysfs && !dry_run_ && transport_ != nullptr) {
        (void)transport_->writeSysfs(kPanel0BacklightPath, std::to_string(level));
    }
    return ret;
}

int MiDispIoctlClient::setDozeBrightness(uint32_t disp_id, uint32_t doze_brightness) {
    DispDozeBrightnessReq req{};
    req.base.flag = 0;
    req.base.disp_id = disp_id;
    req.doze_brightness = doze_brightness;
    return rawIoctl(kMiDispIoctlSetDozeBrightness, &req);
}

int MiDispIoctlClient::getDozeBrightness(uint32_t disp_id, uint32_t* out_brightness) {
    if (out_brightness == nullptr) {
        return -EINVAL;
    }
    DispDozeBrightnessReq req{};
    req.base.flag = 0;
    req.base.disp_id = disp_id;
    req.doze_brightness = 0;
    int ret = rawIoctl(kMiDispIoctlGetDozeBrightness, &req);
    if (ret == 0) {
        *out_brightness = req.doze_brightness;
    }
    return ret;
}

int MiDispIoctlClient::getPanelInfo(uint32_t disp_id, std::string* out_info) {
    if (out_info == nullptr) {
        return -EINVAL;
    }
    char buf[128] = {};
    DispPanelInfo req{};
    req.base.flag = 0;
    req.base.disp_id = disp_id;
    req.info_len = sizeof(buf) - 1;
    req.info = buf;
    int ret = rawIoctl(kMiDispIoctlGetPanelInfo, &req);
    if (ret == 0) {
        buf[sizeof(buf) - 1] = '\0';
        *out_info = buf;
    }
    return ret;
}

int MiDispIoctlClient::getWpInfo(uint32_t disp_id, std::string* out_info) {
    if (out_info == nullptr) {
        return -EINVAL;
    }
    char buf[128] = {};
    DispWpInfo req{};
    req.base.flag = 0;
    req.base.disp_id = disp_id;
    req.info_len = sizeof(buf) - 1;
    req.info = buf;
    int ret = rawIoctl(kMiDispIoctlGetWpInfo, &req);
    if (ret == 0) {
        buf[sizeof(buf) - 1] = '\0';
        *out_info = buf;
    }
    return ret;
}

int MiDispIoctlClient::getFps(uint32_t disp_id, DispFpsInfo* out_fps) {
    if (out_fps == nullptr) {
        return -EINVAL;
    }
    *out_fps = DispFpsInfo{};
    out_fps->base.flag = 0;
    out_fps->base.disp_id = disp_id;
    return rawIoctl(kMiDispIoctlGetFps, out_fps);
}

int MiDispIoctlClient::registerEvent(uint32_t disp_id, uint32_t event_type) {
    if (event_type >= kMiDispEventMax) {
        return -EINVAL;
    }
    DispEventReq req{};
    req.base.flag = 0;
    req.base.disp_id = disp_id;
    req.type = event_type;
    return rawIoctl(kMiDispIoctlRegisterEvent, &req);
}

int MiDispIoctlClient::deregisterEvent(uint32_t disp_id, uint32_t event_type) {
    if (event_type >= kMiDispEventMax) {
        return -EINVAL;
    }
    DispEventReq req{};
    req.base.flag = 0;
    req.base.disp_id = disp_id;
    req.type = event_type;
    return rawIoctl(kMiDispIoctlDeregisterEvent, &req);
}

int MiDispIoctlClient::writeDsiCmd(const DispDsiCmdReq& req) {
    DispDsiCmdReq copy = req;
    return rawIoctl(kMiDispIoctlWriteDsiCmd, &copy);
}

int MiDispIoctlClient::readDsiCmd(DispDsiCmdReq* req) {
    if (req == nullptr) {
        return -EINVAL;
    }
    return rawIoctl(kMiDispIoctlReadDsiCmd, req);
}

int MiDispIoctlClient::getBrightness(uint32_t disp_id, DispBrightnessReq* out_req) {
    if (out_req == nullptr) {
        return -EINVAL;
    }
    *out_req = DispBrightnessReq{};
    out_req->base.disp_id = disp_id;
    return rawIoctl(kMiDispIoctlGetBrightness, out_req);
}

int MiDispIoctlClient::setBrightness(uint32_t disp_id,
                                     uint32_t brightness,
                                     uint32_t brightness_clone) {
    DispBrightnessReq req{};
    req.base.disp_id = disp_id;
    req.brightness = brightness;
    req.brightness_clone = brightness_clone;
    return rawIoctl(kMiDispIoctlSetBrightness, &req);
}

int MiDispIoctlClient::setCountInfo(uint32_t disp_id,
                                    uint32_t count_type,
                                    int32_t count_val,
                                    uint32_t tx_len,
                                    uint64_t tx_ptr) {
    if (count_type >= 8u) {
        return -EINVAL;
    }
    DispCountInfoReq req{};
    req.base.disp_id = disp_id;
    req.count_info_type = count_type;
    req.count_info_val = count_val;
    req.tx_len = tx_len;
    req.tx_ptr = tx_ptr;
    return rawIoctl(kMiDispIoctlSetCountInfo, &req);
}

bool MiDispIoctlClient::queryFodUiReady(bool* out_lhbm_active) {
    if (out_lhbm_active == nullptr || transport_ == nullptr) {
        return false;
    }
    std::string raw;
    if (transport_->readSysfs(kFodUiReadySysfsPath, &raw) != 0) {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    const unsigned long parsed = std::strtoul(raw.c_str(), &end, 0);
    if (errno != 0 || end == raw.c_str()) {
        return false;
    }
    const uint32_t val = static_cast<uint32_t>(parsed);
    if ((val & kFodNeedUpdateFpsBit) != 0u) {
        // Transient FPS switch bit; do not treat as LHBM off.
        return false;
    }
    *out_lhbm_active =
        ((val & kFodLocalHbmUiReadyBit) != 0u) || ((val & kFodGlobalHbmOverlayBit) != 0u);
    return true;
}

}  // namespace yasvara::df
