/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 *
 * Lazy Emergency DRM/KMS console renderer for `pasang-boot-watchdog`.
 *
 * NEVER opens `/dev/dri/card*` during healthy boots. Only activated on
 * `userdebug`/`eng` builds when boot stalls past 30s AND `surfaceflinger` is
 * still not running (early bringup / A18 rebase / `apexd` / `vold` / `init`
 * hangs where `bootanimation` has not started yet).
 *
 * Supports QTI SDE dual-LM / quad-LM atomic modeset (`sde_dualpipe` /
 * `sde_quadpipe`) as well as standard single-plane KMS panels, rendering text
 * via `libyasvara_liveboot_rs` directly into a `DRM_FORMAT_XBGR8888` dumb buffer.
 */
#define LOG_TAG "pasangd-drm"

#include <drm_fourcc.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <xf86drm.h>
#include <xf86drmMode.h>

#include <string>
#include <vector>

#include <android-base/logging.h>

extern "C" {
size_t yas_liveboot_state_size();
void yas_liveboot_init(uint8_t* state_buf, size_t state_len, bool color_coded);
void yas_liveboot_push_line(uint8_t* state_buf, size_t state_len, const uint8_t* line,
                            size_t line_len, bool is_kernel);
void yas_liveboot_render_rgba(const uint8_t* state_buf, size_t state_len, uint8_t* rgba_out,
                              uint32_t width, uint32_t height, uint32_t scale);
}

namespace yasvara {

namespace {

constexpr uint32_t kMaxPlanes = 4;

uint32_t findObjProp(int fd, uint32_t objId, uint32_t objType, const char* name) {
    drmModeObjectProperties* props = drmModeObjectGetProperties(fd, objId, objType);
    if (!props) return 0;
    uint32_t found = 0;
    for (uint32_t i = 0; i < props->count_props; ++i) {
        drmModePropertyRes* p = drmModeGetProperty(fd, props->props[i]);
        if (!p) continue;
        if (strcmp(p->name, name) == 0) {
            found = p->prop_id;
            drmModeFreeProperty(p);
            break;
        }
        drmModeFreeProperty(p);
    }
    drmModeFreeObjectProperties(props);
    return found;
}

void addAtomic(drmModeAtomicReq* req, int fd, uint32_t objId, uint32_t objType, const char* name,
               uint64_t val) {
    uint32_t pid = findObjProp(fd, objId, objType, name);
    if (pid) drmModeAtomicAddProperty(req, objId, pid, val);
}

uint32_t detectSdeLms(int fd, uint32_t connId) {
    drmModeObjectProperties* props =
            drmModeObjectGetProperties(fd, connId, DRM_MODE_OBJECT_CONNECTOR);
    if (!props) return 1;
    uint32_t lms = 1;
    for (uint32_t i = 0; i < props->count_props; ++i) {
        drmModePropertyRes* p = drmModeGetProperty(fd, props->props[i]);
        if (!p) continue;
        if (strcmp(p->name, "mode_properties") == 0 && (p->flags & DRM_MODE_PROP_BLOB)) {
            drmModePropertyBlobRes* blob = drmModeGetPropertyBlob(fd, props->prop_values[i]);
            if (blob && blob->data && blob->length > 0) {
                const char* txt = static_cast<const char*>(blob->data);
                if (strstr(txt, "topology=sde_dualpipe")) {
                    lms = 2;
                } else if (strstr(txt, "topology=sde_quadpipe")) {
                    lms = 4;
                }
            }
            if (blob) drmModeFreePropertyBlob(blob);
            drmModeFreeProperty(p);
            break;
        }
        drmModeFreeProperty(p);
    }
    drmModeFreeObjectProperties(props);
    return lms;
}

drmModeConnector* findPreferredConnector(int fd, drmModeRes* res) {
    static const uint32_t kPriority[] = {
            DRM_MODE_CONNECTOR_DSI,
            DRM_MODE_CONNECTOR_eDP,
            DRM_MODE_CONNECTOR_LVDS,
    };
    for (uint32_t want : kPriority) {
        for (int i = 0; i < res->count_connectors; ++i) {
            drmModeConnector* c = drmModeGetConnector(fd, res->connectors[i]);
            if (!c) continue;
            if (c->connector_type == want && c->connection == DRM_MODE_CONNECTED &&
                c->count_modes > 0) {
                return c;
            }
            drmModeFreeConnector(c);
        }
    }
    for (int i = 0; i < res->count_connectors; ++i) {
        drmModeConnector* c = drmModeGetConnector(fd, res->connectors[i]);
        if (!c) continue;
        if (c->connection == DRM_MODE_CONNECTED && c->count_modes > 0) {
            return c;
        }
        drmModeFreeConnector(c);
    }
    return nullptr;
}

bool findCrtc(int fd, drmModeRes* res, drmModeConnector* conn, uint32_t* outId) {
    if (conn->encoder_id) {
        if (drmModeEncoder* enc = drmModeGetEncoder(fd, conn->encoder_id)) {
            if (enc->crtc_id) {
                *outId = enc->crtc_id;
                drmModeFreeEncoder(enc);
                return true;
            }
            drmModeFreeEncoder(enc);
        }
    }
    for (int i = 0; i < conn->count_encoders; ++i) {
        drmModeEncoder* enc = drmModeGetEncoder(fd, conn->encoders[i]);
        if (!enc) continue;
        for (int j = 0; j < res->count_crtcs; ++j) {
            if (enc->possible_crtcs & (1u << j)) {
                *outId = res->crtcs[j];
                drmModeFreeEncoder(enc);
                return true;
            }
        }
        drmModeFreeEncoder(enc);
    }
    if (res->count_crtcs > 0) {
        *outId = res->crtcs[0];
        return true;
    }
    return false;
}

struct EmergencyDrmCtx {
    int fd = -1;
    uint32_t connId = 0;
    uint32_t crtcId = 0;
    uint32_t modeBlobId = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t numLms = 1;
    uint32_t planeIds[kMaxPlanes] = {};
    uint32_t fbId = 0;
    uint32_t dumbHandle = 0;
    uint32_t pitch = 0;
    uint64_t size = 0;
    uint8_t* map = nullptr;
    bool modesetDone = false;
};

EmergencyDrmCtx gDrm;

void closeDrm() {
    if (gDrm.map) {
        munmap(gDrm.map, gDrm.size);
        gDrm.map = nullptr;
    }
    if (gDrm.fd >= 0) {
        if (gDrm.fbId) {
            drmModeRmFB(gDrm.fd, gDrm.fbId);
            gDrm.fbId = 0;
        }
        if (gDrm.dumbHandle) {
            drm_mode_destroy_dumb dreq = {gDrm.dumbHandle};
            drmIoctl(gDrm.fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dreq);
            gDrm.dumbHandle = 0;
        }
        if (gDrm.modeBlobId) {
            drmModeDestroyPropertyBlob(gDrm.fd, gDrm.modeBlobId);
            gDrm.modeBlobId = 0;
        }
        drmDropMaster(gDrm.fd);
        close(gDrm.fd);
        gDrm.fd = -1;
    }
    gDrm.modesetDone = false;
}

bool openDrm() {
    if (gDrm.fd >= 0) return true;
    const char* nodes[] = {"/dev/dri/card0", "/dev/dri/card1"};
    for (const char* node : nodes) {
        int fd = open(node, O_RDWR | O_CLOEXEC);
        if (fd < 0) continue;

        uint64_t dumbCap = 0;
        if (drmGetCap(fd, DRM_CAP_DUMB_BUFFER, &dumbCap) != 0 || dumbCap == 0) {
            close(fd);
            continue;
        }
        drmModeRes* res = drmModeGetResources(fd);
        if (!res) {
            close(fd);
            continue;
        }
        drmModeConnector* conn = findPreferredConnector(fd, res);
        uint32_t crtcId = 0;
        if (!conn || !findCrtc(fd, res, conn, &crtcId)) {
            if (conn) drmModeFreeConnector(conn);
            drmModeFreeResources(res);
            close(fd);
            continue;
        }
        drmModeFreeResources(res);

        drmSetClientCap(fd, DRM_CLIENT_CAP_UNIVERSAL_PLANES, 1);
        drmSetClientCap(fd, DRM_CLIENT_CAP_ATOMIC, 1);

        drmModeModeInfo mode = conn->modes[0];
        uint32_t numLms = detectSdeLms(fd, conn->connector_id);
        if (numLms < 1 || numLms > kMaxPlanes) numLms = 1;

        drmModePlaneRes* pres = drmModeGetPlaneResources(fd);
        if (!pres || pres->count_planes < numLms) {
            if (pres) drmModeFreePlaneResources(pres);
            drmModeFreeConnector(conn);
            close(fd);
            continue;
        }
        for (uint32_t i = 0; i < numLms; ++i) {
            gDrm.planeIds[i] = pres->planes[i];
        }
        drmModeFreePlaneResources(pres);

        drm_mode_create_dumb creq = {};
        creq.width = mode.hdisplay;
        creq.height = mode.vdisplay;
        creq.bpp = 32;
        if (drmIoctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &creq) < 0) {
            drmModeFreeConnector(conn);
            close(fd);
            continue;
        }

        uint32_t handles[4] = {creq.handle, 0, 0, 0};
        uint32_t pitches[4] = {creq.pitch, 0, 0, 0};
        uint32_t offsets[4] = {0, 0, 0, 0};
        uint32_t fbId = 0;
        if (drmModeAddFB2(fd, mode.hdisplay, mode.vdisplay, DRM_FORMAT_XBGR8888, handles, pitches,
                          offsets, &fbId, 0) != 0) {
            drm_mode_destroy_dumb dreq = {creq.handle};
            drmIoctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dreq);
            drmModeFreeConnector(conn);
            close(fd);
            continue;
        }

        drm_mode_map_dumb mreq = {};
        mreq.handle = creq.handle;
        if (drmIoctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &mreq) < 0) {
            drmModeRmFB(fd, fbId);
            drm_mode_destroy_dumb dreq = {creq.handle};
            drmIoctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dreq);
            drmModeFreeConnector(conn);
            close(fd);
            continue;
        }

        void* ptr = mmap(nullptr, creq.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, mreq.offset);
        if (ptr == MAP_FAILED) {
            drmModeRmFB(fd, fbId);
            drm_mode_destroy_dumb dreq = {creq.handle};
            drmIoctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dreq);
            drmModeFreeConnector(conn);
            close(fd);
            continue;
        }

        uint32_t blobId = 0;
        drmModeCreatePropertyBlob(fd, &mode, sizeof(mode), &blobId);

        gDrm.fd = fd;
        gDrm.connId = conn->connector_id;
        gDrm.crtcId = crtcId;
        gDrm.modeBlobId = blobId;
        gDrm.width = mode.hdisplay;
        gDrm.height = mode.vdisplay;
        gDrm.numLms = numLms;
        gDrm.fbId = fbId;
        gDrm.dumbHandle = creq.handle;
        gDrm.pitch = creq.pitch;
        gDrm.size = creq.size;
        gDrm.map = static_cast<uint8_t*>(ptr);
        gDrm.modesetDone = false;
        drmModeFreeConnector(conn);

        LOG(INFO) << "Emergency DRM console opened on " << node << " (" << gDrm.width << "x"
                  << gDrm.height << ", lms=" << gDrm.numLms << ")";
        return true;
    }
    return false;
}

}  // namespace

void emergencyDrmRenderText(const std::string& text) {
    if (!openDrm()) return;

    const size_t stateSz = yas_liveboot_state_size();
    std::vector<uint8_t> stateBuf(stateSz > 64 ? stateSz : 64, 0);
    yas_liveboot_init(stateBuf.data(), stateBuf.size(), true);

    size_t start = 0;
    while (start < text.size()) {
        size_t nl = text.find('\n', start);
        size_t len = (nl == std::string::npos) ? (text.size() - start) : (nl - start);
        if (len > 0) {
            yas_liveboot_push_line(stateBuf.data(), stateBuf.size(),
                                   reinterpret_cast<const uint8_t*>(text.data() + start), len,
                                   true);
        }
        if (nl == std::string::npos) break;
        start = nl + 1;
    }

    const uint32_t w = gDrm.width;
    const uint32_t h = gDrm.height;
    const uint32_t scale = (w >= 900) ? 2 : 1;
    const size_t rowBytes = static_cast<size_t>(w) * 4;

    if (gDrm.pitch == rowBytes) {
        yas_liveboot_render_rgba(stateBuf.data(), stateBuf.size(), gDrm.map, w, h, scale);
    } else {
        std::vector<uint8_t> tmp(rowBytes * h, 0);
        yas_liveboot_render_rgba(stateBuf.data(), stateBuf.size(), tmp.data(), w, h, scale);
        for (uint32_t y = 0; y < h; ++y) {
            memcpy(gDrm.map + static_cast<size_t>(y) * gDrm.pitch, tmp.data() + y * rowBytes,
                   rowBytes);
        }
    }

    drmModeAtomicReq* req = drmModeAtomicAlloc();
    if (!req) return;
    uint32_t flags = gDrm.modesetDone ? 0 : DRM_MODE_ATOMIC_ALLOW_MODESET;
    addAtomic(req, gDrm.fd, gDrm.connId, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", gDrm.crtcId);
    if (!gDrm.modesetDone) {
        addAtomic(req, gDrm.fd, gDrm.crtcId, DRM_MODE_OBJECT_CRTC, "MODE_ID", gDrm.modeBlobId);
        addAtomic(req, gDrm.fd, gDrm.crtcId, DRM_MODE_OBJECT_CRTC, "ACTIVE", 1);
    }

    const uint32_t sliceW = w / gDrm.numLms;
    for (uint32_t i = 0; i < gDrm.numLms; ++i) {
        const uint32_t pid = gDrm.planeIds[i];
        const uint32_t x = sliceW * i;
        addAtomic(req, gDrm.fd, pid, DRM_MODE_OBJECT_PLANE, "FB_ID", gDrm.fbId);
        if (!gDrm.modesetDone) {
            addAtomic(req, gDrm.fd, pid, DRM_MODE_OBJECT_PLANE, "CRTC_ID", gDrm.crtcId);
            addAtomic(req, gDrm.fd, pid, DRM_MODE_OBJECT_PLANE, "SRC_X",
                      static_cast<uint64_t>(x) << 16);
            addAtomic(req, gDrm.fd, pid, DRM_MODE_OBJECT_PLANE, "SRC_Y", 0);
            addAtomic(req, gDrm.fd, pid, DRM_MODE_OBJECT_PLANE, "SRC_W",
                      static_cast<uint64_t>(sliceW) << 16);
            addAtomic(req, gDrm.fd, pid, DRM_MODE_OBJECT_PLANE, "SRC_H",
                      static_cast<uint64_t>(h) << 16);
            addAtomic(req, gDrm.fd, pid, DRM_MODE_OBJECT_PLANE, "CRTC_X", x);
            addAtomic(req, gDrm.fd, pid, DRM_MODE_OBJECT_PLANE, "CRTC_Y", 0);
            addAtomic(req, gDrm.fd, pid, DRM_MODE_OBJECT_PLANE, "CRTC_W", sliceW);
            addAtomic(req, gDrm.fd, pid, DRM_MODE_OBJECT_PLANE, "CRTC_H", h);
            addAtomic(req, gDrm.fd, pid, DRM_MODE_OBJECT_PLANE, "zpos", 0);
        }
    }

    int ret = drmModeAtomicCommit(gDrm.fd, req, flags, nullptr);
    drmModeAtomicFree(req);
    if (ret == 0) {
        gDrm.modesetDone = true;
    } else {
        LOG(ERROR) << "Emergency DRM atomic commit failed: ret=" << ret << " errno=" << errno;
    }
}

void emergencyDrmClose() {
    closeDrm();
}

}  // namespace yasvara
