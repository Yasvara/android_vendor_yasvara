/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#define LOG_TAG "YasvaraHwDsp"

#include <cctype>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include <aidl/android/hardware/audio/effect/BnEffect.h>
#include <aidl/android/hardware/audio/effect/CommandId.h>
#include <aidl/android/hardware/audio/effect/DefaultExtension.h>
#include <aidl/android/hardware/audio/effect/Descriptor.h>
#include <aidl/android/hardware/audio/effect/Flags.h>
#include <aidl/android/hardware/audio/effect/Parameter.h>
#include <aidl/android/hardware/audio/effect/State.h>
#include <aidl/android/hardware/audio/effect/VendorExtension.h>
#include <aidl/android/media/audio/common/AudioDevice.h>
#include <aidl/android/media/audio/common/AudioDeviceDescription.h>
#include <aidl/android/media/audio/common/AudioDeviceType.h>
#include <aidl/android/media/audio/common/AudioUuid.h>
#include <android/binder_status.h>
#include <log/log.h>

#include "yasvara_hwdsp.h"

namespace {

using aidl::android::hardware::audio::effect::BnEffect;
using aidl::android::hardware::audio::effect::CommandId;
using aidl::android::hardware::audio::effect::DefaultExtension;
using aidl::android::hardware::audio::effect::Descriptor;
using aidl::android::hardware::audio::effect::Flags;
using aidl::android::hardware::audio::effect::IEffect;
using aidl::android::hardware::audio::effect::Parameter;
using aidl::android::hardware::audio::effect::State;
using aidl::android::hardware::audio::effect::VendorExtension;
using aidl::android::media::audio::common::AudioDevice;
using aidl::android::media::audio::common::AudioDeviceDescription;
using aidl::android::media::audio::common::AudioDeviceType;
using aidl::android::media::audio::common::AudioMode;
using aidl::android::media::audio::common::AudioSource;
using aidl::android::media::audio::common::AudioUuid;

constexpr uint32_t kStreamTypes[] = {4u, 3u, 0u};
constexpr uint32_t kCacheStreamType = 3u;

AudioUuid makeDapTypeUuid() {
    // Standard SL_IID_DAP (46d279d9-9be7-453d-9d7c-ef937f675587) so
    // AudioFlinger/Effects.cpp protects dap_hw from suspension on AUDIO_SESSION_OUTPUT_MIX.
    AudioUuid u;
    u.timeLow = static_cast<int32_t>(0x46d279d9U);
    u.timeMid = 0x9be7;
    u.timeHiAndVersion = 0x453d;
    u.clockSeq = static_cast<int32_t>(0x9d7c);
    u.node = {0xef, 0x93, 0x7f, 0x67, 0x55, 0x87};
    return u;
}

AudioUuid makeDapUuid() {
    AudioUuid u;
    u.timeLow = static_cast<int32_t>(0x9d4921daU);
    u.timeMid = 0x8225;
    u.timeHiAndVersion = 0x4f29;
    u.clockSeq = static_cast<int32_t>(0xaefa);
    u.node = {0x39, 0x53, 0x7a, 0x04, 0xbc, 0xaa};
    return u;
}

bool isDapUuid(const AudioUuid* u) {
    if (!u) return false;
    static const AudioUuid kUuid = makeDapUuid();
    return u->timeLow == kUuid.timeLow && u->timeMid == kUuid.timeMid &&
           u->timeHiAndVersion == kUuid.timeHiAndVersion && u->clockSeq == kUuid.clockSeq &&
           u->node == kUuid.node;
}

Descriptor makeDescriptor() {
    Descriptor d;
    d.common.id.type = makeDapTypeUuid();
    d.common.id.uuid = makeDapUuid();
    d.common.flags.type = Flags::Type::INSERT;
    d.common.flags.insert = Flags::Insert::FIRST;
    d.common.flags.volume = Flags::Volume::IND;
    d.common.flags.hwAcceleratorMode = Flags::HardwareAccelerator::TUNNEL;
    d.common.flags.offloadIndication = true;
    d.common.flags.deviceIndication = true;
    d.common.flags.audioModeIndication = true;
    d.common.flags.bypass = true;
    d.common.cpuLoad = 0;
    d.common.memoryUsage = 8;
    d.common.name = "Yasvara HW-DSP";
    d.common.implementor = "The Yasvara Project";
    return d;
}

/* Qualcomm GEF (`libqtigefar.so`) ABI structures. */
struct effect_config_params_t {
    uint32_t stream_type;
    std::vector<AudioDevice> devices;
    uint32_t sample_rate;
    bool persist;
};

struct effect_custom_param_t {
    void* data;
    uint32_t size;
};

using GefRegisterSessionFn = void* (*)(const AudioUuid*);
using GefDeregisterSessionFn = int (*)(void*);
using GefEnableEffectFn = int (*)(void*);
using GefDisableEffectFn = int (*)(void*);
using GefSetArParamFn = int (*)(void*, const effect_config_params_t*, const effect_custom_param_t*);
using GefStoreArCacheParamFn = int (*)(void*, const effect_config_params_t*,
                                       const effect_custom_param_t*);

class GefBridge {
  public:
    GefBridge() = default;
    ~GefBridge() {
        closeSession();
        if (mLib) {
            dlclose(mLib);
            mLib = nullptr;
        }
    }

    GefBridge(const GefBridge&) = delete;
    GefBridge& operator=(const GefBridge&) = delete;

    bool init() {
        if (mSession) return true;
        if (!mLib) {
            mLib = dlopen("libqtigefar.so", RTLD_NOW | RTLD_LOCAL);
            if (!mLib) {
                ALOGE("dlopen(libqtigefar.so) failed: %s", dlerror());
                return false;
            }
            mRegister = reinterpret_cast<GefRegisterSessionFn>(dlsym(mLib, "gef_register_session"));
            mDeregister =
                    reinterpret_cast<GefDeregisterSessionFn>(dlsym(mLib, "gef_deregister_session"));
            mEnable = reinterpret_cast<GefEnableEffectFn>(dlsym(mLib, "gef_enable_effect"));
            mDisable = reinterpret_cast<GefDisableEffectFn>(dlsym(mLib, "gef_disable_effect"));
            mSetParam = reinterpret_cast<GefSetArParamFn>(dlsym(mLib, "gef_set_ar_param"));
            mStoreCache = reinterpret_cast<GefStoreArCacheParamFn>(
                    dlsym(mLib, "gef_store_ar_cacheparam"));
        }
        if (!mRegister || !mSetParam) {
            ALOGE("libqtigefar.so missing required symbols");
            return false;
        }
        const AudioUuid uuid = makeDapUuid();
        mSession = mRegister(&uuid);
        if (!mSession) {
            ALOGE("gef_register_session failed");
            return false;
        }
        return true;
    }

    void closeSession() {
        if (mSession && mDeregister) {
            mDeregister(mSession);
        }
        mSession = nullptr;
    }

    void storeCache(uint8_t* buf, size_t bufCap, size_t liveLen,
                    const std::vector<AudioDevice>& devices, uint32_t sampleRate) {
        if (!mStoreCache) return;
        const size_t cacheLen = yasvara_hwdsp_live_to_cache_pkt(buf, bufCap, liveLen);
        if (cacheLen == 0) return;

        effect_config_params_t cfg{};
        cfg.stream_type = kCacheStreamType;
        cfg.sample_rate = sampleRate;
        cfg.persist = true;
        if (!devices.empty() &&
            (devices[0].type.connection == AudioDeviceDescription::CONNECTION_BT_A2DP ||
             devices[0].type.connection == AudioDeviceDescription::CONNECTION_BT_LE)) {
            AudioDevice a2dp{};
            a2dp.type.type = AudioDeviceType::OUT_DEVICE;
            a2dp.type.connection = AudioDeviceDescription::CONNECTION_BT_A2DP;
            AudioDevice btle{};
            btle.type.type = AudioDeviceType::OUT_HEADSET;
            btle.type.connection = AudioDeviceDescription::CONNECTION_BT_LE;
            cfg.devices = {std::move(a2dp), std::move(btle)};
        } else {
            cfg.devices = devices;
        }

        effect_custom_param_t param{buf, static_cast<uint32_t>(cacheLen)};
        mStoreCache(mSession, &cfg, &param);
    }

    void sendEnable(bool enabled, const std::vector<AudioDevice>& devices, uint32_t sampleRate,
                    bool persistCache = true) {
        if (!init()) return;
        if (enabled && mEnable) {
            mEnable(mSession);
        } else if (!enabled && mDisable) {
            mDisable(mSession);
        }
        uint8_t pkt[64];
        const size_t n = yasvara_hwdsp_build_enable_pkt(enabled, pkt, sizeof(pkt));
        if (n == 0) return;

        effect_custom_param_t param{pkt, static_cast<uint32_t>(n)};
        effect_config_params_t cfg{};
        cfg.devices = devices;
        cfg.sample_rate = sampleRate;
        cfg.persist = false;

        for (uint32_t st : kStreamTypes) {
            cfg.stream_type = st;
            mSetParam(mSession, &cfg, &param);
        }
        if (persistCache) {
            storeCache(pkt, sizeof(pkt), n, devices, sampleRate);
        }
    }

    void sendVolume(int32_t volQ4, const std::vector<AudioDevice>& devices, uint32_t sampleRate) {
        if (!init()) return;
        uint8_t pkt[64];
        const size_t n = yasvara_hwdsp_build_volume_pkt(volQ4, pkt, sizeof(pkt));
        if (n == 0) return;

        effect_custom_param_t param{pkt, static_cast<uint32_t>(n)};
        effect_config_params_t cfg{};
        cfg.devices = devices;
        cfg.sample_rate = sampleRate;
        cfg.persist = false;

        for (uint32_t st : kStreamTypes) {
            cfg.stream_type = st;
            mSetParam(mSession, &cfg, &param);
        }
    }

    void commitBatch(const YasvaraHwDspStorage* core, const std::vector<AudioDevice>& devices,
                     uint32_t sampleRate) {
        if (!init()) return;
        const size_t liveLen = yasvara_hwdsp_build_commit_pkt(core, mBuf, sizeof(mBuf));
        if (liveLen == 0) {
            ALOGW("build_commit_pkt returned 0");
            return;
        }

        effect_custom_param_t param{mBuf, static_cast<uint32_t>(liveLen)};
        effect_config_params_t cfg{};
        cfg.devices = devices;
        cfg.sample_rate = sampleRate;
        cfg.persist = false;

        int okCount = 0;
        int lastErr = 0;
        for (uint32_t st : kStreamTypes) {
            cfg.stream_type = st;
            const int rc = mSetParam(mSession, &cfg, &param);
            if (rc == 0) {
                ++okCount;
            } else {
                lastErr = rc;
            }
        }
        if (okCount == 0) {
            ALOGW("commitBatch: no active stream accepted batch (liveLen=%zu, lastErr=%d)",
                  liveLen, lastErr);
        }
        storeCache(mBuf, sizeof(mBuf), liveLen, devices, sampleRate);
    }

  private:
    void* mLib = nullptr;
    void* mSession = nullptr;
    GefRegisterSessionFn mRegister = nullptr;
    GefDeregisterSessionFn mDeregister = nullptr;
    GefEnableEffectFn mEnable = nullptr;
    GefDisableEffectFn mDisable = nullptr;
    GefSetArParamFn mSetParam = nullptr;
    GefStoreArCacheParamFn mStoreCache = nullptr;
    uint8_t mBuf[YASVARA_HWDSP_AR_BUF_CAP] = {};
};

uint32_t mapDeviceToRoute(const std::vector<AudioDeviceDescription>& descs) {
    for (const auto& d : descs) {
        if (d.connection == AudioDeviceDescription::CONNECTION_BT_A2DP ||
            d.connection == AudioDeviceDescription::CONNECTION_BT_LE ||
            d.connection == AudioDeviceDescription::CONNECTION_BT_SCO) {
            return YASVARA_HWDSP_ROUTE_BLUETOOTH;
        }
        if (d.connection == AudioDeviceDescription::CONNECTION_USB) {
            return YASVARA_HWDSP_ROUTE_USB;
        }
        switch (d.type) {
            case AudioDeviceType::OUT_HEADSET:
            case AudioDeviceType::OUT_HEADPHONE:
                return YASVARA_HWDSP_ROUTE_HEADPHONE;
            case AudioDeviceType::OUT_SPEAKER:
            case AudioDeviceType::OUT_SPEAKER_EARPIECE:
            case AudioDeviceType::OUT_SPEAKER_SAFE:
                return YASVARA_HWDSP_ROUTE_SPEAKER_LANDSCAPE;
            default:
                break;
        }
    }
    return YASVARA_HWDSP_ROUTE_SPEAKER_LANDSCAPE;
}

constexpr int32_t kPregMinQ4 = -2080;       // -130.0 dB in Q4 (libdlbpreg.so floor)
constexpr int32_t kPregMaxQ4 = 0;           //    0.0 dB in Q4
constexpr int32_t kTinyVolBypassQ4 = -830;  // ~-51.875 dB in Q4 (tiny-volume bypass threshold)

int32_t linearToQ4Db(float linear) {
    if (linear <= 0.0001f) return -1536;
    if (linear >= 1.0f) return 0;
    const float db = 20.0f * std::log10(linear);
    const int32_t q4 = static_cast<int32_t>(std::lround(db * 16.0f));
    if (q4 < -1536) return -1536;
    if (q4 > 0) return 0;
    return q4;
}

int32_t linearToPregQ4Db(float linear) {
    if (!(linear > 0.0f)) return kPregMinQ4;
    if (linear >= 1.0f) return kPregMaxQ4;
    const double db = 20.0 * std::log10(static_cast<double>(linear));
    const long q4 = std::lround(db * 16.0);
    if (q4 <= kPregMinQ4) return kPregMinQ4;
    if (q4 >= kPregMaxQ4) return kPregMaxQ4;
    return static_cast<int32_t>(q4);
}

AudioDevice makeDefaultSpeakerDevice() {
    AudioDevice dev;
    dev.type.type = AudioDeviceType::OUT_SPEAKER;
    return dev;
}

class YasvaraHwDspEffect final : public BnEffect {
  public:
    YasvaraHwDspEffect() : mDevices{makeDefaultSpeakerDevice()} { yasvara_hwdsp_init(&mCore); }

    ~YasvaraHwDspEffect() override {
        std::lock_guard<std::mutex> lock(mMutex);
        mGef.closeSession();
    }

    ndk::ScopedAStatus open(const Parameter::Common& common,
                            const std::optional<Parameter::Specific>& specific,
                            OpenEffectReturn* ret) override {
        if (!ret) {
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT,
                                                                    "ret is null");
        }
        std::lock_guard<std::mutex> lock(mMutex);
        mCommon = common;
        if (common.output.base.sampleRate > 0) {
            mSampleRate = static_cast<uint32_t>(common.output.base.sampleRate);
        }
        if (mState == State::INIT) {
            mState = State::IDLE;
        }
        if (specific.has_value()) {
            applySpecificLocked(*specific);
        }
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus close() override {
        std::lock_guard<std::mutex> lock(mMutex);
        if (mState == State::PROCESSING) {
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_STATE,
                                                                    "still processing");
        }
        mState = State::INIT;
        mGef.closeSession();
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus getDescriptor(Descriptor* desc) override {
        if (!desc) {
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT,
                                                                    "desc is null");
        }
        *desc = makeDescriptor();
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus command(CommandId id) override {
        std::lock_guard<std::mutex> lock(mMutex);
        if (mState == State::INIT) {
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_STATE,
                                                                    "effect not open");
        }
        switch (id) {
            case CommandId::START:
                if (mState == State::PROCESSING) {
                    return ndk::ScopedAStatus::ok();
                }
                mState = State::PROCESSING;
                if (yasvara_hwdsp_is_enabled(&mCore)) {
                    if (mTinyVolumeBypassed) {
                        mGef.sendEnable(false, mDevices, mSampleRate, /*persistCache=*/false);
                    } else {
                        // Commit calibrated batch BEFORE enabling so Hexagon ADSP never
                        // processes initial audio frames with uncalibrated default AGC state.
                        mGef.commitBatch(&mCore, mDevices, mSampleRate);
                        mGef.sendEnable(true, mDevices, mSampleRate);
                    }
                } else {
                    mGef.sendEnable(false, mDevices, mSampleRate);
                }
                return ndk::ScopedAStatus::ok();
            case CommandId::STOP:
                if (mState == State::IDLE) {
                    return ndk::ScopedAStatus::ok();
                }
                mState = State::IDLE;
                if (yasvara_hwdsp_is_enabled(&mCore)) {
                    // Clean stop on active stream without clobbering GEF persistent cache;
                    // next START re-commits full calibrated batch before re-enabling.
                    mGef.sendEnable(false, mDevices, mSampleRate, /*persistCache=*/false);
                }
                return ndk::ScopedAStatus::ok();
            case CommandId::RESET: {
                const bool userEnabled = yasvara_hwdsp_is_enabled(&mCore);
                yasvara_hwdsp_init(&mCore);
                yasvara_hwdsp_set_route(&mCore, mapDeviceToRoute(mDeviceDescs));
                yasvara_hwdsp_set_enabled(&mCore, userEnabled);
                mLastPregQ4 = INT32_MIN;
                applyVolumeLocked(/*pushToGef=*/false);
                if (mState == State::PROCESSING && userEnabled) {
                    if (mTinyVolumeBypassed) {
                        mGef.sendEnable(false, mDevices, mSampleRate, /*persistCache=*/false);
                    } else {
                        mGef.commitBatch(&mCore, mDevices, mSampleRate);
                    }
                }
                return ndk::ScopedAStatus::ok();
            }
            default:
                return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT,
                                                                        "unsupported command");
        }
    }

    ndk::ScopedAStatus getState(State* state) override {
        if (!state) {
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT,
                                                                    "state is null");
        }
        std::lock_guard<std::mutex> lock(mMutex);
        *state = mState;
        return ndk::ScopedAStatus::ok();
    }

    ndk::ScopedAStatus setParameter(const Parameter& param) override {
        std::lock_guard<std::mutex> lock(mMutex);
        switch (param.getTag()) {
            case Parameter::common:
                mCommon = param.get<Parameter::common>();
                if (mCommon.output.base.sampleRate > 0) {
                    mSampleRate = static_cast<uint32_t>(mCommon.output.base.sampleRate);
                }
                return ndk::ScopedAStatus::ok();
            case Parameter::deviceDescription: {
                const auto& nextDescs = param.get<Parameter::deviceDescription>();
                if (nextDescs == mDeviceDescs) {
                    return ndk::ScopedAStatus::ok();
                }
                const uint32_t prevRoute = mapDeviceToRoute(mDeviceDescs);
                mDeviceDescs = nextDescs;
                mDevices.clear();
                mDevices.reserve(mDeviceDescs.size());
                for (const auto& desc : mDeviceDescs) {
                    AudioDevice dev;
                    dev.type = desc;
                    mDevices.push_back(std::move(dev));
                }
                if (mDevices.empty()) {
                    mDevices.push_back(makeDefaultSpeakerDevice());
                }
                const uint32_t route = mapDeviceToRoute(mDeviceDescs);
                // Avoid overwriting speaker orientation (portrait/landscape) when staying on speaker.
                if (route != prevRoute || route != YASVARA_HWDSP_ROUTE_SPEAKER_LANDSCAPE) {
                    yasvara_hwdsp_set_route(&mCore, route);
                }
                if (mState == State::PROCESSING && yasvara_hwdsp_is_enabled(&mCore) &&
                    !mTinyVolumeBypassed) {
                    mGef.commitBatch(&mCore, mDevices, mSampleRate);
                }
                return ndk::ScopedAStatus::ok();
            }
            case Parameter::mode:
                mMode = param.get<Parameter::mode>();
                return ndk::ScopedAStatus::ok();
            case Parameter::source:
                mSource = param.get<Parameter::source>();
                return ndk::ScopedAStatus::ok();
            case Parameter::offload:
                mOffload = param.get<Parameter::offload>();
                return ndk::ScopedAStatus::ok();
            case Parameter::volumeStereo: {
                mVolume = param.get<Parameter::volumeStereo>();
                applyVolumeLocked(/*pushToGef=*/true);
                return ndk::ScopedAStatus::ok();
            }
            case Parameter::specific:
                return applySpecificLocked(param.get<Parameter::specific>());
            default:
                return ndk::ScopedAStatus::ok();
        }
    }

    ndk::ScopedAStatus getParameter(const Parameter::Id& id, Parameter* param) override {
        if (!param) {
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT,
                                                                    "param is null");
        }
        std::lock_guard<std::mutex> lock(mMutex);
        if (id.getTag() == Parameter::Id::commonTag) {
            switch (id.get<Parameter::Id::commonTag>()) {
                case Parameter::common:
                    param->set<Parameter::common>(mCommon);
                    return ndk::ScopedAStatus::ok();
                case Parameter::deviceDescription:
                    param->set<Parameter::deviceDescription>(mDeviceDescs);
                    return ndk::ScopedAStatus::ok();
                case Parameter::mode:
                    param->set<Parameter::mode>(mMode);
                    return ndk::ScopedAStatus::ok();
                case Parameter::source:
                    param->set<Parameter::source>(mSource);
                    return ndk::ScopedAStatus::ok();
                case Parameter::offload:
                    param->set<Parameter::offload>(mOffload);
                    return ndk::ScopedAStatus::ok();
                case Parameter::volumeStereo:
                    param->set<Parameter::volumeStereo>(mVolume);
                    return ndk::ScopedAStatus::ok();
                default:
                    return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT,
                                                                            "unsupported tag");
            }
        }
        if (id.getTag() == Parameter::Id::vendorEffectTag) {
            uint8_t dump[512];
            const size_t n = yasvara_hwdsp_dump_state(&mCore, dump, sizeof(dump));
            DefaultExtension ext;
            ext.bytes.assign(dump, dump + n);
            VendorExtension vext;
            vext.extension.setParcelable(ext);
            Parameter::Specific spec;
            spec.set<Parameter::Specific::vendorEffect>(std::move(vext));
            param->set<Parameter::specific>(std::move(spec));
            return ndk::ScopedAStatus::ok();
        }
        return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT,
                                                                "unsupported param id");
    }

    ndk::ScopedAStatus reopen(OpenEffectReturn* ret) override {
        if (!ret) {
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT,
                                                                    "ret is null");
        }
        std::lock_guard<std::mutex> lock(mMutex);
        if (mState == State::INIT) {
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_STATE,
                                                                    "effect closed");
        }
        return ndk::ScopedAStatus::ok();
    }

  private:
    bool isDvmeEnabledLocked() {
        uint8_t dump[512];
        const size_t n = yasvara_hwdsp_dump_state(&mCore, dump, sizeof(dump));
        if (n == 0) return false;
        const std::string s(reinterpret_cast<const char*>(dump), n);
        for (const char* key : {"dvme=", "\"dvme\":"}) {
            size_t pos = s.find(key);
            while (pos != std::string::npos) {
                if (key[0] != '"' && pos > 0 &&
                    (std::isalnum(static_cast<unsigned char>(s[pos - 1])) || s[pos - 1] == '_')) {
                    pos = s.find(key, pos + 1);
                    continue;
                }
                size_t v = pos + std::strlen(key);
                while (v < s.size() && (s[v] == ' ' || s[v] == '\t')) ++v;
                if (v < s.size()) {
                    if (s[v] == '1' || s.compare(v, 4, "true") == 0) return true;
                    if (s[v] == '0' || s.compare(v, 5, "false") == 0) return false;
                }
                break;
            }
        }
        return false;
    }

    void applyVolumeLocked(bool pushToGef) {
        const float peak = mVolume.left > mVolume.right ? mVolume.left : mVolume.right;
        const int32_t pregQ4 = linearToPregQ4Db(peak);
        const bool wantBypass = (pregQ4 < kTinyVolBypassQ4);

        bool pregChanged = false;
        if (pregQ4 != mLastPregQ4) {
            mLastPregQ4 = pregQ4;
            const std::string kv = "preg=" + std::to_string(pregQ4);
            const int32_t pregRc = yasvara_hwdsp_apply_payload(
                    &mCore, reinterpret_cast<const uint8_t*>(kv.data()), kv.size());
            if (pregRc < 0) {
                ALOGW("volumeStereo: apply_payload(%s) failed (rc=%d)", kv.c_str(), pregRc);
            } else if (pregRc > 0) {
                pregChanged = true;
            }
        }

        // Avoid double-attenuating with VOL when DVME == 0; keep VOL at unity (0 dB).
        const bool dvmeEnabled = isDvmeEnabledLocked();
        const int32_t targetVolQ4 = dvmeEnabled ? linearToQ4Db(peak) : 0;
        const bool volChanged = (yasvara_hwdsp_set_volume_q4(&mCore, targetVolQ4) != 0);

        const bool prevBypass = mTinyVolumeBypassed;
        mTinyVolumeBypassed = wantBypass;

        if (!pushToGef || mState != State::PROCESSING || !yasvara_hwdsp_is_enabled(&mCore)) {
            return;
        }

        if (wantBypass != prevBypass) {
            if (wantBypass) {
                mGef.sendEnable(false, mDevices, mSampleRate, /*persistCache=*/false);
            } else {
                mGef.commitBatch(&mCore, mDevices, mSampleRate);
                mGef.sendEnable(true, mDevices, mSampleRate);
                if (volChanged && dvmeEnabled) {
                    mGef.sendVolume(targetVolQ4, mDevices, mSampleRate);
                }
            }
            return;
        }

        if (wantBypass) {
            return;
        }

        if (pregChanged) {
            mGef.commitBatch(&mCore, mDevices, mSampleRate);
        }
        if (volChanged) {
            mGef.sendVolume(targetVolQ4, mDevices, mSampleRate);
        }
    }

    ndk::ScopedAStatus applySpecificLocked(const Parameter::Specific& spec) {
        if (spec.getTag() != Parameter::Specific::vendorEffect) {
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT,
                                                                    "only vendorEffect supported");
        }
        const auto& vext = spec.get<Parameter::Specific::vendorEffect>();
        std::optional<DefaultExtension> ext;
        if (vext.extension.getParcelable(&ext) != STATUS_OK || !ext.has_value()) {
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT,
                                                                    "missing DefaultExtension");
        }
        if (ext->bytes.empty()) {
            return ndk::ScopedAStatus::ok();
        }
        const bool wasEnabled = yasvara_hwdsp_is_enabled(&mCore);
        const int32_t rc =
                yasvara_hwdsp_apply_payload(&mCore, ext->bytes.data(), ext->bytes.size());
        if (rc < 0) {
            ALOGW("apply_payload failed (rc=%d, size=%zu)", rc, ext->bytes.size());
            return ndk::ScopedAStatus::fromExceptionCodeWithMessage(EX_ILLEGAL_ARGUMENT,
                                                                    "invalid hwdsp payload");
        }
        if (rc == 0) {
            ALOGW("apply_payload returned 0 (no state change) for non-empty payload (%zu bytes)",
                  ext->bytes.size());
            return ndk::ScopedAStatus::ok();
        }
        // Keep VOL synchronized with DVME state (unity when DVME == 0).
        const bool dvmeEnabled = isDvmeEnabledLocked();
        const float peak = mVolume.left > mVolume.right ? mVolume.left : mVolume.right;
        const int32_t targetVolQ4 = dvmeEnabled ? linearToQ4Db(peak) : 0;
        const bool volChanged = (yasvara_hwdsp_set_volume_q4(&mCore, targetVolQ4) != 0);

        if (mState == State::PROCESSING) {
            const bool en = yasvara_hwdsp_is_enabled(&mCore);
            if (en) {
                if (mTinyVolumeBypassed) {
                    if (en != wasEnabled) {
                        mGef.sendEnable(false, mDevices, mSampleRate, /*persistCache=*/false);
                    }
                } else {
                    mGef.commitBatch(&mCore, mDevices, mSampleRate);
                    if (en != wasEnabled) {
                        mGef.sendEnable(true, mDevices, mSampleRate);
                    }
                    if (volChanged) {
                        mGef.sendVolume(targetVolQ4, mDevices, mSampleRate);
                    }
                }
            } else if (en != wasEnabled) {
                mGef.sendEnable(false, mDevices, mSampleRate);
            }
        }
        return ndk::ScopedAStatus::ok();
    }

    std::mutex mMutex;
    State mState = State::INIT;
    Parameter::Common mCommon{};
    std::vector<AudioDeviceDescription> mDeviceDescs;
    std::vector<AudioDevice> mDevices;
    AudioMode mMode = AudioMode::NORMAL;
    AudioSource mSource = AudioSource::DEFAULT;
    bool mOffload = false;
    Parameter::VolumeStereo mVolume{1.0f, 1.0f};
    int32_t mLastPregQ4 = 0;
    bool mTinyVolumeBypassed = false;
    uint32_t mSampleRate = 48000u;
    YasvaraHwDspStorage mCore{};
    GefBridge mGef;
};

}  // namespace

extern "C" {

binder_exception_t createEffect(const AudioUuid* in_impl_uuid,
                                std::shared_ptr<IEffect>* instanceSpp) {
    if (!isDapUuid(in_impl_uuid) || !instanceSpp) {
        return EX_ILLEGAL_ARGUMENT;
    }
    *instanceSpp = ndk::SharedRefBase::make<YasvaraHwDspEffect>();
    return EX_NONE;
}

binder_exception_t queryEffect(const AudioUuid* in_impl_uuid, Descriptor* _aidl_return) {
    if (!isDapUuid(in_impl_uuid) || !_aidl_return) {
        return EX_ILLEGAL_ARGUMENT;
    }
    *_aidl_return = makeDescriptor();
    return EX_NONE;
}

binder_exception_t destroyEffect(const std::shared_ptr<IEffect>& instanceSp) {
    if (!instanceSp) {
        return EX_ILLEGAL_ARGUMENT;
    }
    return EX_NONE;
}

}  // extern "C"
