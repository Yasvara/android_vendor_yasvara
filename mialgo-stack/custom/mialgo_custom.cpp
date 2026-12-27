// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "YasvaraMialgoCustom"

#include "mialgo_custom_abi.h"
#include "yasvara_mialgo_core.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <mutex>
#include <sstream>
#include <sys/mman.h>
#include <unistd.h>

#ifdef __ANDROID__
#include <BufferAllocator/BufferAllocatorWrapper.h>
#include <cutils/properties.h>
#include <linux/dma-buf.h>
#include <sys/ioctl.h>
#endif

#include <log/log.h>

namespace mialgo2 {

namespace {

// Exact 32-byte ABI of Android camera_metadata_ro_entry_t returned by MiMetadata::find(const char*)
struct CameraMetadataRoEntry {
    size_t index = 0;       // +0x00
    uint32_t tag = 0;       // +0x08
    uint8_t type = 0;       // +0x0c
    uint8_t reserved[3]{};  // +0x0d
    size_t count = 0;       // +0x10
    union {
        const uint8_t* u8;
        const int32_t* i32;
        const float* f;
        const int64_t* i64;
        const double* d;
    } data{nullptr};        // +0x18
};
static_assert(sizeof(CameraMetadataRoEntry) == 32, "CameraMetadataRoEntry must be 32 bytes");

using MiMetadataFindFn = CameraMetadataRoEntry (*)(const MiMetadata*, const char*);

MiMetadataFindFn resolveMiMetadataFind() {
    static MiMetadataFindFn sFn = []() -> MiMetadataFindFn {
        void* sym = dlsym(RTLD_DEFAULT, "_ZNK10MiMetadata4findEPKc");
#ifdef __ANDROID__
        if (!sym) {
            void* h = dlopen("libcom.xiaomi.metadatautils.so", RTLD_NOW | RTLD_NOLOAD);
            if (!h) h = dlopen("libcom.xiaomi.metadatautils.so", RTLD_NOW);
            if (h) sym = dlsym(h, "_ZNK10MiMetadata4findEPKc");
        }
#endif
        return reinterpret_cast<MiMetadataFindFn>(sym);
    }();
    return sFn;
}

CameraMetadataRoEntry findMeta(const std::shared_ptr<MiMetadata>& meta, const char* key) {
    CameraMetadataRoEntry empty{};
    if (!meta || !key) return empty;
    auto fn = resolveMiMetadataFind();
    if (!fn) return empty;
    return fn(meta.get(), key);
}

bool metaFindU8(const std::shared_ptr<MiMetadata>& meta, const char* key, uint8_t& outVal) {
    auto entry = findMeta(meta, key);
    if (entry.count > 0 && entry.data.u8 != nullptr) {
        outVal = entry.data.u8[0];
        return true;
    }
    return false;
}

bool metaFindI32(const std::shared_ptr<MiMetadata>& meta, const char* key, int32_t& outVal) {
    auto entry = findMeta(meta, key);
    if (entry.count > 0 && entry.data.i32 != nullptr) {
        outVal = entry.data.i32[0];
        return true;
    }
    return false;
}

bool metaHasTag(const std::shared_ptr<MiMetadata>& meta, const char* key) {
    auto entry = findMeta(meta, key);
    return entry.count > 0 && entry.data.u8 != nullptr;
}

constexpr int32_t kPortInput = 0;
constexpr int32_t kPortOutput = 1;

void addDisablePort(std::map<std::string, std::set<DisablePort>>& disablePorts,
                    const std::string& pipelineName,
                    const char* nodeInstance,
                    int32_t portId,
                    int32_t portType) {
    disablePorts[pipelineName + "_" + nodeInstance].insert(DisablePort{portId, portType});
}

void addThroughPath(std::map<std::string, std::vector<ThroughPath>>& throughPaths,
                    const std::string& pipelineName,
                    const char* nodeInstance,
                    int32_t inPort,
                    int32_t outPort) {
    throughPaths[pipelineName + "_" + nodeInstance].push_back(ThroughPath{inPort, outPort});
}

void addBypassGainmapSplitter(std::map<std::string, std::vector<ThroughPath>>& throughPaths,
                              std::map<std::string, std::set<DisablePort>>& disablePorts,
                              const std::string& pipelineName,
                              const char* nodeInstance) {
    addThroughPath(throughPaths, pipelineName, nodeInstance, 0, 0);
    addDisablePort(disablePorts, pipelineName, nodeInstance, 1, kPortOutput);
}

void addBypassAggrNode(std::map<std::string, std::vector<ThroughPath>>& throughPaths,
                       std::map<std::string, std::set<DisablePort>>& disablePorts,
                       const std::string& pipelineName,
                       const char* nodeInstance) {
    addThroughPath(throughPaths, pipelineName, nodeInstance, 0, 0);
    addDisablePort(disablePorts, pipelineName, nodeInstance, 1, kPortInput);
    addDisablePort(disablePorts, pipelineName, nodeInstance, 3, kPortInput);
    addDisablePort(disablePorts, pipelineName, nodeInstance, 4, kPortInput);
    addDisablePort(disablePorts, pipelineName, nodeInstance, 8, kPortInput);
}

void customizeForUltraHdr(const std::string& pipelineName,
                          const std::shared_ptr<MiMetadata>& meta,
                          std::map<std::string, std::vector<ThroughPath>>& throughPaths,
                          std::map<std::string, std::set<DisablePort>>& disablePorts) {
    uint8_t ultraHdr = 0;
    metaFindU8(meta, "com.xiaomi.ultraHDR.enabled", ultraHdr);
    if (ultraHdr != 0) {
        if (pipelineName == "SatSnapshot") {
            uint8_t mfnrEnabled = 0;
            uint8_t bayer2YuvEnabled = 0;
            metaFindU8(meta, "xiaomi.mfnr.enabled", mfnrEnabled);
            metaFindU8(meta, "xiaomi.bayer2yuv.enabled", bayer2YuvEnabled);
            if (mfnrEnabled != 0 || bayer2YuvEnabled != 0) {
                addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                         "virtualInstanceP010ToGainmap");
                addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                         "virtualInstanceRawToGainmap");
                addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                         "virtualInstanceYuvToGainmap");
            }
        }
        return;
    }

    if (pipelineName == "SatSnapshot") {
        addDisablePort(disablePorts, pipelineName, "WideLDCInstance0", 1, kPortOutput);
        addDisablePort(disablePorts, pipelineName, "LDCInstance0", 1, kPortOutput);
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceAnchorToGainmap");
        addDisablePort(disablePorts, pipelineName, "MiaiRawHDRInstance0", 1, kPortOutput);
        addDisablePort(disablePorts, pipelineName, "RawHDRInstance0", 1, kPortOutput);
        addDisablePort(disablePorts, pipelineName, "ArcsoftTFSNInstance0", 2, kPortOutput);
        addDisablePort(disablePorts, pipelineName, "SrInstance0", 1, kPortOutput);
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceP010ToGainmap");
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceRawToGainmap");
        addDisablePort(disablePorts, pipelineName, "MiAlgoELLCInstance0", 1, kPortOutput);
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceYuvToGainmap");
        return;
    }

    if (pipelineName == "FrontSingleSnapshot") {
        addDisablePort(disablePorts, pipelineName, "SkinBeautifierInstance0", 1, kPortOutput);
        addDisablePort(disablePorts, pipelineName, "FrontLDCInstance0", 1, kPortOutput);
        addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 1, kPortOutput);
        addDisablePort(disablePorts, pipelineName, "WatermarkInstance0", 4, kPortOutput);
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceAnchorToGainmap");
        addDisablePort(disablePorts, pipelineName, "RawHDRInstance0", 1, kPortOutput);
        addDisablePort(disablePorts, pipelineName, "ArcsoftTFPSNInstance0", 2, kPortOutput);
        return;
    }

    if (pipelineName == "FrontBokehSnapshot") {
        addDisablePort(disablePorts, pipelineName, "SkinBeautifierInstance0", 1, kPortOutput);
        addDisablePort(disablePorts, pipelineName, "FrontLDCInstance0", 1, kPortOutput);
        return;
    }

    if (pipelineName == "DualBokehSnapshot") {
        addDisablePort(disablePorts, pipelineName, "CapbokehInstance0", 3, kPortOutput);
        addDisablePort(disablePorts, pipelineName, "CapbeautydeformationInstance0", 2, kPortOutput);
        uint8_t sdkEnabled = 0;
        if (metaFindU8(meta, "com.xiaomi.camera.sdk.enabled", sdkEnabled) && sdkEnabled != 0) {
            addDisablePort(disablePorts, pipelineName, "virtualInstance4", 5, kPortOutput);
        }
        return;
    }

    if (pipelineName == "FrontSuperNightSnapshot") {
        addDisablePort(disablePorts, pipelineName, "SkinBeautifierInstance0", 1, kPortOutput);
        addDisablePort(disablePorts, pipelineName, "FrontLDCInstance0", 1, kPortOutput);
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceAnchorToGainmap");
        addDisablePort(disablePorts, pipelineName, "ArcsoftTFPSNInstance0", 2, kPortOutput);
        return;
    }

    if (pipelineName == "LeicaSnapshot") {
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceAnchorToGainmap");
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceP010ToGainmap");
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceRawToGainmap");
        return;
    }

    if (pipelineName == "manualsnapshot" || pipelineName == "IDCardSnapshot" ||
        pipelineName == "rearsupernightsnapshot") {
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceAnchorToGainmap");
        return;
    }

    if (pipelineName == "superhdsnapshot" || pipelineName == "normalsnapshot") {
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceAnchorToGainmap");
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceYuvToGainmap");
        return;
    }
}

struct IonAllocRecord {
    int fd = -1;
    uint8_t* addr = nullptr;
    uint32_t size = 0;
};

#ifdef __ANDROID__
BufferAllocator* getCustomHeapAllocator() {
    static BufferAllocator* sAlloc = CreateDmabufHeapBufferAllocator();
    return sAlloc;
}
#endif

}  // namespace

// ---------------------------------------------------------------------------
// QcomPrunerCustomization (clean-room for SM8735 / onyx)
// ---------------------------------------------------------------------------
QcomPrunerCustomization::~QcomPrunerCustomization() = default;

void QcomPrunerCustomization::disablePortSelect(
        bool isPreview,
        const std::string& pipelineName,
        std::shared_ptr<MiMetadata> meta,
        uint32_t /*opMode*/,
        std::map<std::string, std::set<DisablePort>>& disablePorts,
        int& /*outFlag*/) {
    // 1. Common non-preview snapshot output pruning (HEIC vs JPEG / Watermark / SDK)
    if (!isPreview && pipelineName != "LongExposure") {
        uint8_t heicEnabled = 0;
        metaFindU8(meta, "xiaomi.HeicSnapshot.enabled", heicEnabled);
        if (heicEnabled != 0) {
            addDisablePort(disablePorts, pipelineName, "WatermarkInstance0", 2, kPortOutput);
        } else {
            addDisablePort(disablePorts, pipelineName, "HeicInstance0", 1, kPortOutput);
        }

        int32_t wmType = 0;
        metaFindI32(meta, "com.xiaomi.mivi2.watermarkType", wmType);
        uint8_t ultraHdr = 0;
        metaFindU8(meta, "com.xiaomi.ultraHDR.enabled", ultraHdr);
        if (wmType == 0) {
            addDisablePort(disablePorts, pipelineName, "WatermarkInstance0", 1, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "WatermarkInstance0", 2, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "WatermarkInstance0", 3, kPortOutput);
            if (ultraHdr == 0) {
                addDisablePort(disablePorts, pipelineName, "WatermarkInstance0", 4, kPortOutput);
            }
            addDisablePort(disablePorts, pipelineName, "WatermarkInstance0", 5, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "jpegrAggrInstance", 1, kPortInput);
            addDisablePort(disablePorts, pipelineName, "jpegrAggrInstance", 3, kPortInput);
            addDisablePort(disablePorts, pipelineName, "jpegrAggrInstance", 4, kPortInput);
            addDisablePort(disablePorts, pipelineName, "jpegrAggrInstance", 8, kPortInput);
            addDisablePort(disablePorts, pipelineName, "HeifEditInstance", 1, kPortInput);
            addDisablePort(disablePorts, pipelineName, "HeifEditInstance", 3, kPortInput);
            addDisablePort(disablePorts, pipelineName, "HeifEditInstance", 4, kPortInput);
            addDisablePort(disablePorts, pipelineName, "HeifEditInstance", 8, kPortInput);
        }

        uint8_t sdkEnabled = 0;
        if (metaFindU8(meta, "com.xiaomi.camera.sdk.enabled", sdkEnabled) && sdkEnabled != 0) {
            addDisablePort(disablePorts, pipelineName, "HeicInstance0", 1, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "WatermarkInstance0", 1, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "WatermarkInstance0", 2, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "WatermarkInstance0", 3, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "WatermarkInstance0", 5, kPortOutput);
        }
    }

    // 2. SatPreview: VirtualInstance0 fans out to Y2YSplitInstance1 (out 0) OR
    //    MemcpyInstance0/MemcpyInstance1 (out 1/2). Only one path may be active.
    if (pipelineName == "SatPreview") {
        uint8_t firstFrameQuickview = 0;
        metaFindU8(meta, "com.xiaomi.ext.control.firstFrame.quickview.enable", firstFrameQuickview);
        if (firstFrameQuickview == 0) {
            addDisablePort(disablePorts, pipelineName, "VirtualInstance0", 1, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "VirtualInstance0", 2, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "MemcpyInstance0", 0, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "MemcpyInstance1", 0, kPortOutput);
        } else {
            addDisablePort(disablePorts, pipelineName, "VirtualInstance0", 0, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "Y2YSplitInstance1", 0, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "Y2YSplitInstance1", 1, kPortOutput);
        }
        return;
    }

    // 3. ThirdNormalPreview / video pipelines with dynamic output counts
    if (pipelineName == "ThirdNormalPreview") {
        int32_t reqCount = 0;
        if (!metaFindI32(meta, "xiaomi.third.request.count", reqCount) || reqCount <= 1) {
            addDisablePort(disablePorts, pipelineName, "Y2YSplitInstance0", 1, kPortOutput);
        }
        return;
    }
    if (pipelineName == "FrontMagicWandVideo" || pipelineName == "Cinematic") {
        int32_t outCount = 0;
        if (metaFindI32(meta, "xiaomi.video.output.count", outCount) && outCount == 1) {
            addDisablePort(disablePorts, pipelineName, "Y2YSplitInstance1", 1, kPortOutput);
        }
        return;
    }
    if (pipelineName == "RearMagicWandVideo") {
        int32_t outCount = 0;
        if (metaFindI32(meta, "xiaomi.video.output.count", outCount)) {
            if (outCount == 1) {
                addDisablePort(disablePorts, pipelineName, "Y2YSplitInstance0", 1, kPortOutput);
                addDisablePort(disablePorts, pipelineName, "VirtualInstance0", 1, kPortOutput);
            } else if (outCount == 2) {
                addDisablePort(disablePorts, pipelineName, "VirtualInstance0", 1, kPortOutput);
            }
        }
        return;
    }

    // 4. SatSnapshot / SatSnapshotJpeg pruning (SmartAE/SuperNight, ZSLHDR, DOL2)
    if (pipelineName == "SatSnapshot" || pipelineName == "SatSnapshotJpeg") {
        if (pipelineName == "SatSnapshot") {
            const bool hasSmartAE = metaHasTag(meta, "xiaomi.ai.asd.SmartAE");
            if (hasSmartAE) {
                uint8_t snMode = 0;
                if (metaFindU8(meta, "xiaomi.mivi.supernight.mode", snMode) &&
                    snMode >= 5 && snMode <= 8) {
                    addDisablePort(disablePorts, pipelineName, "virtualInstanceAIORGBSplit", 0, kPortInput);
                    addDisablePort(disablePorts, pipelineName, "virtualInstanceAIORGBSplit", 0, kPortOutput);
                } else {
                    addDisablePort(disablePorts, pipelineName, "BayerRaw2YuvInstance0", 0, kPortInput);
                    addDisablePort(disablePorts, pipelineName, "BayerRaw2YuvInstance0", 0, kPortOutput);
                    addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 1, kPortInput);
                    addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 0, kPortOutput);
                    addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 3, kPortOutput);
                }
            } else {
                addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 1, kPortInput);
                addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 0, kPortOutput);
                addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 3, kPortOutput);
                addDisablePort(disablePorts, pipelineName, "virtualInstanceAIORGBSplit", 0, kPortInput);
                addDisablePort(disablePorts, pipelineName, "virtualInstanceAIORGBSplit", 0, kPortOutput);
            }

            uint8_t isZslHdr = 0;
            if (!metaFindU8(meta, "xiaomi.hdr.isZSLHDR", isZslHdr) || isZslHdr == 0) {
                addDisablePort(disablePorts, pipelineName, "SourceBuffer1", 1, kPortOutput);
                addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 1, kPortOutput);
            }

            int32_t dol2Mode = 0;
            if (metaFindI32(meta, "xiaomi.dol2.snapshot.mode", dol2Mode) && dol2Mode == 1) {
                addDisablePort(disablePorts, pipelineName, "FormatConvertorInstance1", 0, kPortInput);
                addDisablePort(disablePorts, pipelineName, "EcdInstance1", 0, kPortInput);
                addDisablePort(disablePorts, pipelineName, "EcdInstance1", 0, kPortOutput);
            } else {
                addDisablePort(disablePorts, pipelineName, "Raw2YUVHDRInstance0", 0, kPortInput);
            }
        }
        return;
    }
}

void QcomPrunerCustomization::lookForDisableNodesForPreAnchorProc(
        std::shared_ptr<MiMetadata> meta,
        NodeItemCustom& outNode) {
    int32_t preAnchorProc = 0;
    metaFindI32(meta, "com.xiaomi.mivi2.preAnchorProc", preAnchorProc);
    if (preAnchorProc == 1 &&
        outNode.nodeInstanceName.find("PreAnchor") == std::string::npos) {
        outNode.isEnable = false;
    }
}

void QcomPrunerCustomization::nodeBypassRuleSelect(
        bool isPreview,
        const std::string& pipelineName,
        std::shared_ptr<MiMetadata> appMeta,
        const std::string& /*extraParam*/,
        std::map<std::string, std::vector<ThroughPath>>& throughPaths,
        std::map<std::string, std::set<DisablePort>>& disablePorts) {
    if (isPreview) {
        return;
    }

    const bool hasSmartAE = metaHasTag(appMeta, "xiaomi.ai.asd.SmartAE");
    if (!hasSmartAE) {
        addThroughPath(throughPaths, pipelineName, "AllinOneInstance0", 0, 0);
    }

    int32_t dol2Mode = 0;
    if (metaFindI32(appMeta, "xiaomi.dol2.snapshot.mode", dol2Mode) && dol2Mode == 1) {
        addThroughPath(throughPaths, pipelineName, "MfnrInstance0", 0, 0);
    } else {
        addThroughPath(throughPaths, pipelineName, "MfnrInstancefor2expo", 0, 0);
    }

    uint8_t sdkEnabled = 0;
    metaFindU8(appMeta, "com.xiaomi.camera.sdk.enabled", sdkEnabled);
    if (sdkEnabled != 0) {
        addThroughPath(throughPaths, pipelineName, "WatermarkInstance0", 4, 4);
    }

    int32_t wmType = 0;
    metaFindI32(appMeta, "com.xiaomi.mivi2.watermarkType", wmType);
    const bool hasGainmapWatermark = (wmType & (1 << 21)) != 0;
    if (!hasGainmapWatermark) {
        addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                 "virtualInstanceGainmapSplitForWatermark");
    }
    if (wmType == 0) {
        addThroughPath(throughPaths, pipelineName, "WatermarkInstance0", 0, 0);
        addThroughPath(throughPaths, pipelineName, "WatermarkInstance0", 4, 4);
    }

    // When LDC is disabled (e.g. main wide 1x camera), bypass BOTH main YUV (0->0)
    // and UltraHDR Y8 gainmap (1->1) ports so LDCPlugin::processRequest is never
    // invoked with only port 1 populated.
    addThroughPath(throughPaths, pipelineName, "LDCInstance0", 0, 0);
    addThroughPath(throughPaths, pipelineName, "LDCInstance0", 1, 1);
    addThroughPath(throughPaths, pipelineName, "WideLDCInstance0", 0, 0);
    addThroughPath(throughPaths, pipelineName, "WideLDCInstance0", 1, 1);
    addThroughPath(throughPaths, pipelineName, "FrontLDCInstance0", 0, 0);
    addThroughPath(throughPaths, pipelineName, "FrontLDCInstance0", 1, 1);

    uint8_t heicEnabled = 0;
    metaFindU8(appMeta, "xiaomi.HeicSnapshot.enabled", heicEnabled);
    if (heicEnabled != 0) {
        if ((wmType & (1 << 18)) == 0) {
            addThroughPath(throughPaths, pipelineName, "WatermarkInstance0", 4, 4);
        }
        addBypassAggrNode(throughPaths, disablePorts, pipelineName, "jpegrAggrInstance");
    } else {
        uint8_t ultraHdr = 0;
        metaFindU8(appMeta, "com.xiaomi.ultraHDR.enabled", ultraHdr);
        addBypassAggrNode(throughPaths, disablePorts, pipelineName, "HeifEditInstance");
        addThroughPath(throughPaths, pipelineName, "yuv2HeicInstance", 0, 0);
        if (ultraHdr == 0 && !hasGainmapWatermark) {
            addBypassAggrNode(throughPaths, disablePorts, pipelineName, "jpegrAggrInstance");
        }
        addThroughPath(throughPaths, pipelineName, "jpegrAggrInstanceForHeic", 0, 0);
    }
}

void QcomPrunerCustomization::customizedForBokeh(
        const std::string& pipelineName,
        std::shared_ptr<MiMetadata> meta,
        std::map<std::string, std::vector<ThroughPath>>& throughPaths,
        std::map<std::string, std::set<DisablePort>>& disablePorts) {
    uint8_t sdkEnabled = 0;
    metaFindU8(meta, "com.xiaomi.camera.sdk.enabled", sdkEnabled);

    if (pipelineName == "FrontBokehSnapshot") {
        if (sdkEnabled != 0) {
            addDisablePort(disablePorts, pipelineName, "FrontbokehInstance0", 1, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "FrontbokehInstance0", 2, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "virtualInstanceGainmapSplit", 1, kPortOutput);
        }

        uint8_t ultraHdr = 0;
        metaFindU8(meta, "com.xiaomi.ultraHDR.enabled", ultraHdr);
        uint8_t rawHdr = 0;
        metaFindU8(meta, "xiaomi.hdr.raw.enabled", rawHdr);

        if (ultraHdr == 0) {
            addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                     "virtualInstanceAnchorToGainmap");
            addDisablePort(disablePorts, pipelineName, "FrontbokehInstance0", 3, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "RawHDRInstance0", 1, kPortOutput);
        } else if (rawHdr != 0) {
            addBypassGainmapSplitter(throughPaths, disablePorts, pipelineName,
                                     "virtualInstanceAnchorToGainmap");
        } else {
            addDisablePort(disablePorts, pipelineName, "RawHDRInstance0", 1, kPortOutput);
        }
        return;
    }

    if (pipelineName == "DualBokehSnapshot") {
        int32_t mdMode = 0;
        metaFindI32(meta, "xiaomi.bokeh.MDMode", mdMode);

        uint8_t superNightEnabled = 0;
        metaFindU8(meta, "xiaomi.bokeh.superNightEnabled", superNightEnabled);

        int32_t bokehSuperNightDepthType = 1;
        auto bokehCapsEntry = findMeta(meta, "com.xiaomi.camera.bokehCaps.info");
        if (bokehCapsEntry.count >= 0x22dcu && bokehCapsEntry.data.u8 != nullptr) {
            int32_t capDepthType = 1;
            std::memcpy(&capDepthType, bokehCapsEntry.data.u8 + 0x22d8, sizeof(capDepthType));
            bokehSuperNightDepthType = capDepthType;
        } else {
            metaFindI32(meta, "com.xiaomi.camera.bokehinfo.bokehSuperNightDepthType",
                        bokehSuperNightDepthType);
        }

        if (mdMode != 0 || sdkEnabled != 0) {
            addThroughPath(throughPaths, pipelineName, "virtualSinkbuffer2", 2, 2);
            addDisablePort(disablePorts, pipelineName, "CapbokehInstance0", 1, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "CapbokehInstance0", 2, kPortInput);
            addDisablePort(disablePorts, pipelineName, "SinkBuffer2", 2, kPortInput);
            addDisablePort(disablePorts, pipelineName, "virtualInstanceGainmapSplit", 1,
                           kPortOutput);
        }

        if (superNightEnabled != 0 && bokehSuperNightDepthType == 1) {
            addDisablePort(disablePorts, pipelineName, "CapdepthInstance0", 1, kPortInput);
        }

        int32_t propAllinOne = -1;
        int32_t propParallel = -1;
        int32_t propSpotDrop = -1;
#ifdef __ANDROID__
        propAllinOne = property_get_int32(
                "persist.vendor.camera.bokehdebug.AllinOneBokehEnabled", -1);
        propParallel = property_get_int32(
                "persist.vendor.camera.bokehdebug.AISPBokehParallel", -1);
        propSpotDrop = property_get_int32(
                "persist.vendor.camera.bokehdebug.spotDropNegativeEv", -1);
#endif

        bool isAllinOneBokehEnabled = false;
        bool isAISPBokehParallel = false;
        auto smartAeEntry = findMeta(meta, "xiaomi.ai.asd.SmartAE");
        if (smartAeEntry.count >= 0x1b0u && smartAeEntry.data.u8 != nullptr) {
            uint32_t algoType = 0;
            uint32_t bokehSettingType = 0;
            std::memcpy(&algoType, smartAeEntry.data.u8 + 0x194, sizeof(algoType));
            std::memcpy(&bokehSettingType, smartAeEntry.data.u8 + 0x1ac, sizeof(bokehSettingType));
            isAllinOneBokehEnabled = (algoType != 0);
            isAISPBokehParallel = (bokehSettingType == 2);
        }
        if (propAllinOne != -1) {
            isAllinOneBokehEnabled = (propAllinOne != 0);
        }
        if (propParallel != -1) {
            isAISPBokehParallel = (propParallel != 0);
        }

        bool spotDropNegativeEv = true;
        uint8_t spotDropVal = 1;
        if (metaFindU8(meta, "xiaomi.bokeh.spotDropNegativeEv", spotDropVal)) {
            spotDropNegativeEv = (spotDropVal != 0);
        }
        if (propSpotDrop != -1) {
            spotDropNegativeEv = (propSpotDrop != 0);
        }

        if (!isAllinOneBokehEnabled) {
            // Classic MFNR + Capdepth path: prune AllinOneInstance0 and route virtualInstance4 0->1
            addDisablePort(disablePorts, pipelineName, "virtualInstance4", 0, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "virtualInstance4", 2, kPortOutput);
            addThroughPath(throughPaths, pipelineName, "virtualInstance4", 0, 1);
            addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 0, kPortInput);
            addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 1, kPortInput);
            addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 2, kPortInput);
            addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 0, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 1, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 2, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "virtualInstance6", 0, kPortInput);
        } else if (isAISPBokehParallel) {
            // AISP AllinOne parallel depth path: prune CapdepthInstance0 and MFNR branch
            addThroughPath(throughPaths, pipelineName, "virtualInstance6", 0, 0);
            addDisablePort(disablePorts, pipelineName, "CapdepthInstance0", 0, kPortInput);
            addDisablePort(disablePorts, pipelineName, "CapdepthInstance0", 1, kPortInput);
            addDisablePort(disablePorts, pipelineName, "CapdepthInstance0", 0, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "virtualInstance4", 1, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "virtualInstance6", 1, kPortInput);
        } else {
            // AllinOne RGB + classic Capdepth path: prune AllinOne depth ports and MFNR branch
            addDisablePort(disablePorts, pipelineName, "virtualInstance4", 2, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "virtualInstance5", 0, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 1, kPortInput);
            addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 2, kPortInput);
            addDisablePort(disablePorts, pipelineName, "AllinOneInstance0", 1, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "virtualInstance4", 1, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "virtualInstance6", 1, kPortInput);
        }

        if (superNightEnabled != 0 && bokehSuperNightDepthType == 1) {
            addDisablePort(disablePorts, pipelineName, "SourceBuffer1", 1, kPortOutput);
            addDisablePort(disablePorts, pipelineName, "virtualInstance5", 1, kPortOutput);
            if (!isAISPBokehParallel) {
                addThroughPath(throughPaths, pipelineName, "virtualInstance5", 0, 2);
            }
            addDisablePort(disablePorts, pipelineName, "CapdepthInstance0", 1, kPortInput);
        } else {
            addThroughPath(throughPaths, pipelineName, "ArcsoftTFSNInstance0", 0, 0);
            addDisablePort(disablePorts, pipelineName, "ArcsoftTFSNInstance0", 1, kPortOutput);
        }

        if (spotDropNegativeEv) {
            addDisablePort(disablePorts, pipelineName, "SourceBuffer2", 2, kPortOutput);
        }
        return;
    }
}

void QcomPrunerCustomization::customizeFinal(
        const std::string& pipelineName,
        std::shared_ptr<MiMetadata> meta,
        std::vector<std::string>& /*disableNodes*/,
        std::map<std::string, std::vector<ThroughPath>>& throughPaths,
        std::map<std::string, std::set<DisablePort>>& disablePorts) {
    customizeForUltraHdr(pipelineName, meta, throughPaths, disablePorts);
}

std::string QcomPrunerCustomization::decideFeaturePipeline(
        std::vector<std::string>& featureFiles,
        std::shared_ptr<MiMetadata> meta) {
    int32_t preAnchorProc = 0;
    metaFindI32(meta, "com.xiaomi.mivi2.preAnchorProc", preAnchorProc);
    uint8_t mfnrEnable = 0;
    metaFindU8(meta, "xiaomi.mfnr.enabled", mfnrEnable);
    const bool hasSmartAE = metaHasTag(meta, "xiaomi.ai.asd.SmartAE");

    if (preAnchorProc == 1 && (mfnrEnable != 0 || hasSmartAE)) {
        const char* target = hasSmartAE ? "PreAnchorAllinone" : "PreAnchorMfnr";
        for (const auto& f : featureFiles) {
            if (f.find(target) != std::string::npos) {
                return f;
            }
        }
    }
    return {};
}

void QcomPrunerCustomization::disableNodeByCustomization(
        const std::string& pipelineName,
        std::shared_ptr<MiMetadata> meta,
        std::vector<std::string>& disableNodes,
        std::vector<MiaFrameInfo>& frameInfos) {
    if (pipelineName == "ThirdPartySnapshotJpeg" && !frameInfos.empty() &&
        frameInfos[0].format != 0x21u) {
        disableNodes.emplace_back("ThirdPartySnapshotJpeg_JpegInstance");
    }

    uint8_t wtFusion = 0;
    if (pipelineName == "SatSnapshot" &&
        metaFindU8(meta, "xiaomi.capturefusion.isSetWAndTFusion", wtFusion) &&
        wtFusion != 0 &&
        metaHasTag(meta, "xiaomi.ai.asd.SmartAE")) {
        disableNodes.emplace_back("SatSnapshot_AnchorInstance0");
        disableNodes.emplace_back("SatSnapshot_MfnrInstance0");
    }
}

// ---------------------------------------------------------------------------
// QcomPlatformBufferAllocator (DMABUF heap on Android 17, POSIX tmpfile on host)
// ---------------------------------------------------------------------------
QcomPlatformBufferAllocator::QcomPlatformBufferAllocator(const std::string& name)
    : mName(name) {}

QcomPlatformBufferAllocator::~QcomPlatformBufferAllocator() = default;

bool QcomPlatformBufferAllocator::isFormatSupport(uint32_t format) {
    bool debugEnabled = true;
#ifdef __ANDROID__
    debugEnabled =
            property_get_int32("vendor.camera.mialgo.platformbufferallocator.debugtype", 1) != 0;
#endif
    return yasvara_mialgo_is_custom_format_supported(format, debugEnabled);
}

int QcomPlatformBufferAllocator::allocateIonBuffer(uint32_t width,
                                                   uint32_t height,
                                                   uint32_t format,
                                                   uint8_t*& outAddr,
                                                   uint32_t& outSize,
                                                   int& outFd,
                                                   std::string tag,
                                                   void*& outHandle) {
    outAddr = nullptr;
    outSize = 0;
    outFd = -1;
    outHandle = nullptr;

    if (!isFormatSupport(format)) {
        return -1;
    }

    MiaLenOffsetInfo offsetInfo{};
    MiaPaddingInfo pad{64, 64, 64};
    if (yasvara_mialgo_calc_offset(format, width, height, 0, &pad, &offsetInfo) != 0 ||
        offsetInfo.total_size == 0) {
        return MIAS_INVALID_PARAM;
    }

    int fd = -1;
#ifdef __ANDROID__
    BufferAllocator* alloc = getCustomHeapAllocator();
    if (!alloc) return MIAS_FAIL;
    fd = DmabufHeapAllocSystem2(alloc, /*cpu_access=*/true, offsetInfo.total_size, 0);
    if (fd < 0) return MIAS_FAIL;
    if (!tag.empty()) {
        std::string dbg = "MialgoCustom_" + tag;
        if (dbg.size() >= DMA_BUF_NAME_LEN) dbg.resize(DMA_BUF_NAME_LEN - 1);
        ioctl(fd, DMA_BUF_SET_NAME_B, reinterpret_cast<uint64_t>(dbg.c_str()));
    }
#else
    (void)tag;
    char tmpl[] = "/tmp/yasvara_mialgo_custom_XXXXXX";
    fd = mkstemp(tmpl);
    if (fd < 0) return MIAS_FAIL;
    unlink(tmpl);
    if (ftruncate(fd, static_cast<off_t>(offsetInfo.total_size)) != 0) {
        close(fd);
        return MIAS_FAIL;
    }
#endif

    void* va = mmap(nullptr, offsetInfo.total_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (va == MAP_FAILED) {
        close(fd);
        return MIAS_FAIL;
    }

    auto* rec = new IonAllocRecord{fd, static_cast<uint8_t*>(va), offsetInfo.total_size};
    outAddr = rec->addr;
    outSize = rec->size;
    outFd = rec->fd;
    outHandle = rec;
    return MIAS_OK;
}

int QcomPlatformBufferAllocator::allocateGrallocBuffer(uint32_t /*width*/,
                                                       uint32_t /*height*/,
                                                       uint32_t /*format*/,
                                                       uint64_t /*usage*/,
                                                       void*& /*outNativeHandle*/,
                                                       uint32_t& /*outStride*/,
                                                       std::string /*tag*/,
                                                       void*& /*outHandle*/) {
    return -1;  // Matches stock QcomPlatformBufferAllocator::allocateGrallocBuffer (mov w0, #-1; ret)
}

int QcomPlatformBufferAllocator::releaseBuffer(void* handle) {
    if (!handle) return MIAS_INVALID_PARAM;
    auto* rec = static_cast<IonAllocRecord*>(handle);
    if (rec->addr && rec->size > 0) {
        munmap(rec->addr, rec->size);
    }
    if (rec->fd >= 0) {
        close(rec->fd);
    }
    delete rec;
    return MIAS_OK;
}

// ---------------------------------------------------------------------------
// QcomSessionCustomization (19.2 MHz QTimer EXIF, face clamp <= 16, concurrency)
// ---------------------------------------------------------------------------
QcomSessionCustomization::~QcomSessionCustomization() = default;

void QcomSessionCustomization::prepareForExifUpdate(long ts,
                                                    uint32_t frameNum,
                                                    std::shared_ptr<MiMetadata> /*meta*/,
                                                    ExifInfoOfRequest& outExif) {
    if (outExif.flag == 1) {
        outExif.timestamp = ts;
        outExif.frameNum = frameNum;
    }
}

void QcomSessionCustomization::updateExifInfo(std::shared_ptr<MiMetadata> /*meta*/,
                                              ExifInfoOfRequest& exif,
                                              std::string& outExifStr) {
    const uint64_t qtimerUs =
            (exif.timestamp > 0) ? yasvara_mialgo_qtimer_to_us(static_cast<uint64_t>(exif.timestamp))
                                 : 0;
    std::ostringstream oss;
    oss << "frame:" << exif.frameNum << ",qtimer_us:" << qtimerUs;
    outExifStr = oss.str();
}

void QcomSessionCustomization::getFaceExifInfo(std::shared_ptr<MiMetadata> /*meta*/,
                                               uint32_t faceCount,
                                               uint32_t flags,
                                               std::string& outFaceStr) {
    const uint32_t clamped = yasvara_mialgo_clamp_face_count(faceCount);
    std::ostringstream oss;
    oss << "faces:" << clamped << ",flags:" << flags;
    outFaceStr = oss.str();
}

bool QcomSessionCustomization::PipelineConcurrencyProcess(uint32_t opMode,
                                                          uint32_t format,
                                                          std::shared_ptr<MiMetadata> meta,
                                                          bool metaAllows) {
    if (opMode != 0x8002u) {
        return true;
    }
    bool effectiveAllows = metaAllows;
    if (meta != nullptr) {
        int32_t superNight = 0;
        int32_t preAnchor = 0;
        metaFindI32(meta, "xiaomi.bokeh.superNightEnabled", superNight);
        metaFindI32(meta, "com.xiaomi.mivi2.preAnchorProc", preAnchor);
        effectiveAllows = (preAnchor == 1) || (metaAllows && superNight == 1);
    }
    return yasvara_mialgo_concurrency_allowed(opMode, format, effectiveAllows);
}

// ---------------------------------------------------------------------------
// CustomizationManagerImpl (singleton returned by C `GetInstance()`)
// ---------------------------------------------------------------------------
namespace {
std::mutex& customInitMutex() {
    static std::mutex* sMutex = new std::mutex();
    return *sMutex;
}
}  // namespace

CustomizationManagerImpl::CustomizationManagerImpl() = default;

CustomizationManagerImpl::~CustomizationManagerImpl() {
    std::lock_guard<std::mutex> lk(customInitMutex());
    auto* pruner = __atomic_exchange_n(&mPruner, nullptr, __ATOMIC_ACQ_REL);
    auto* session = __atomic_exchange_n(&mSession, nullptr, __ATOMIC_ACQ_REL);
    delete pruner;
    delete session;
}

int CustomizationManagerImpl::Init() {
    std::lock_guard<std::mutex> lk(customInitMutex());
    if (!__atomic_load_n(&mPruner, __ATOMIC_RELAXED)) {
        __atomic_store_n(&mPruner, new QcomPrunerCustomization(), __ATOMIC_RELEASE);
    }
    if (!__atomic_load_n(&mSession, __ATOMIC_RELAXED)) {
        __atomic_store_n(&mSession, new QcomSessionCustomization(), __ATOMIC_RELEASE);
    }
    ALOGI("CustomizationManagerImpl::Init OK (Yasvara clean-room)");
    return MIAS_OK;
}

QcomPrunerCustomization* CustomizationManagerImpl::GetPrunerCustomization() {
    auto* p = __atomic_load_n(&mPruner, __ATOMIC_ACQUIRE);
    if (!p) {
        Init();
        p = __atomic_load_n(&mPruner, __ATOMIC_ACQUIRE);
    }
    return p;
}

QcomSessionCustomization* CustomizationManagerImpl::GetSessionCustomization() {
    auto* s = __atomic_load_n(&mSession, __ATOMIC_ACQUIRE);
    if (!s) {
        Init();
        s = __atomic_load_n(&mSession, __ATOMIC_ACQUIRE);
    }
    return s;
}

std::shared_ptr<QcomPlatformBufferAllocator>
CustomizationManagerImpl::CreatePlatformBufferAllocator(const std::string& name) {
    return std::make_shared<QcomPlatformBufferAllocator>(name);
}

}  // namespace mialgo2

extern "C" __attribute__((visibility("default"))) void* GetInstance() {
    static mialgo2::CustomizationManagerImpl* sInstance =
            new mialgo2::CustomizationManagerImpl();
    return sInstance;
}
