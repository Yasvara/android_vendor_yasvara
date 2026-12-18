/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

#include <system/audio.h>
#include <utils/KeyedVector.h>
#include <utils/Singleton.h>

#include "DapParamCache.h"

namespace dolby {

enum DlbDecProfileId : int {
    DLB_DEC_PROFILE_DYNAMIC = 0,
    DLB_DEC_PROFILE_MOVIE = 1,
    DLB_DEC_PROFILE_MUSIC = 2,
    DLB_DEC_PROFILE_CUSTOM = 3,
    DLB_DEC_PROFILE_OFF = 4,
    DLB_DEC_PROFILE_ATMOS_MUSIC = 5,
};

class DecParamParser : public ParserBuffer {
  public:
    DecParamParser(void* data, int size);
    bool validate();
    bool begin();
    bool next();

    int paramId() const { return mParamId; }
    int valueCount() const { return mValueCount; }
    const int* values() const { return mValues; }

  private:
    int mParamId;
    int mValueCount;
    const int* mValues;
};

class DecParamArray : public android::Singleton<DecParamArray> {
  public:
    DecParamArray();
    ~DecParamArray() = default;

    bool getProfileParams(DlbDecProfileId profile, void* outBuf);
    unsigned int getProfileParamsSize(DlbDecProfileId profile);

    static const int mCommonParams[];
    static const int mDynamicProfileParams[];
    static const int mMovieProfileParams[];
    static const int mMusicProfileParams[];
    static const int mCustomProfileParams[];
    static const int mOffProfileParams[];
    static const int mAtmosMusicProfileParams[];

  private:
    friend class android::Singleton<DecParamArray>;

    android::KeyedVector<DlbDecProfileId, const int*> mProfilePtrs;
    android::KeyedVector<DlbDecProfileId, unsigned int> mProfileSizes;
};

/*
 * Per-device parameter cache container (40-byte ABI size matching
 * android::KeyedVector<audio_devices_t, DapParamCache*>).
 */
class DecParamCache {
  public:
    DecParamCache();
    ~DecParamCache();

    void setProfile(DlbDecProfileId profile);
    DapParamCache* getDeviceParams(audio_devices_t device);
    void markParamModified(int paramId);

  private:
    android::KeyedVector<audio_devices_t, DapParamCache*> mDeviceParams;
};

static_assert(sizeof(DecParamCache) == 40,
              "DecParamCache ABI size mismatch");

/*
 * Abstract decoder configuration interface.
 * Vtable slot order [0..35] matches prebuilt Ac4DecClient / AProcessor callers.
 */
class IDecConfig {
  public:
    virtual ~IDecConfig() = default;                                               // [0, 1]
    virtual bool isConfigChanged() = 0;                                            // [2]  +0x010
    virtual void setConfigChanged(bool changed) = 0;                               // [3]  +0x018
    virtual void setDaxOn(bool on, bool force) = 0;                                // [4]  +0x020
    virtual void setProfileIndex(unsigned int idx, bool force) = 0;                // [5]  +0x028
    virtual void setActiveDevice(audio_devices_t device, bool force) = 0;          // [6]  +0x030
    virtual void setDeGain(int gain, bool force) = 0;                              // [7]  +0x038
    virtual void setOutputLevel(int level, bool force) = 0;                        // [8]  +0x040
    virtual bool getDaxOn() = 0;                                                   // [9]  +0x048
    virtual audio_devices_t getActiveDevice() = 0;                                 // [10] +0x050
    virtual unsigned int getProfileIndex() = 0;                                    // [11] +0x058
    virtual int getDeGain() = 0;                                                   // [12] +0x060
    virtual int getOutputLevel() = 0;                                              // [13] +0x068
    virtual int getEffectiveOutputLevel() = 0;                                     // [14] +0x070
    virtual unsigned int getOutChannelCount() = 0;                                 // [15] +0x078
    virtual int getMaxOutChannelCount() = 0;                                       // [16] +0x080
    virtual void* getExtraData() = 0;                                              // [17] +0x088
    virtual void setExtra0(int64_t val) = 0;                                       // [18] +0x090
    virtual void setExtra1(int64_t val) = 0;                                       // [19] +0x098
    virtual void setOutChannelCount(unsigned int count) = 0;                       // [20] +0x0a0
    virtual void setMaxOutChannelCount(int count) = 0;                             // [21] +0x0a8
    virtual void setMonoInternalSpeaker(bool mono) = 0;                            // [22] +0x0b0
    virtual void setSpeakerPortraitMode(bool portrait) = 0;                        // [23] +0x0b8
    virtual bool isBypassed() = 0;                                                 // [24] +0x0c0
    virtual DapParamCache* getOffParams() = 0;                                     // [25] +0x0c8
    virtual DapParamCache* getDapParams() = 0;                                     // [26] +0x0d0
    virtual void setDapParam(audio_devices_t device, int paramId,
                             const int* values, int length) = 0;                   // [27] +0x0d8
    virtual bool isMusicProfile() = 0;                                             // [28] +0x0e0
    virtual bool isSpeakerDevice() = 0;                                            // [29] +0x0e8
    virtual bool isHeadphoneDevice() = 0;                                          // [30] +0x0f0
    virtual bool isHdmiDevice() = 0;                                               // [31] +0x0f8
    virtual bool isUsbDevice() = 0;                                                // [32] +0x100
    virtual bool isMonoInternalSpeaker() = 0;                                      // [33] +0x108
    virtual bool isSpeakerPortraitMode() = 0;                                      // [34] +0x110
    virtual void setSpecialParams(DapParamCache* cache) = 0;                       // [35] +0x118
};

/*
 * Base decoder configuration state (exact 0x70 = 112-byte ABI layout).
 */
class DecConfig : public IDecConfig {
  public:
    DecConfig();
    ~DecConfig() override;

    bool isConfigChanged() override { return mConfigChanged; }
    void setConfigChanged(bool changed) override { mConfigChanged = changed; }
    void setDaxOn(bool on, bool force) override;
    void setProfileIndex(unsigned int idx, bool force) override;
    void setActiveDevice(audio_devices_t device, bool force) override;
    void setDeGain(int gain, bool force) override;
    void setOutputLevel(int level, bool force) override;
    bool getDaxOn() override { return mDaxOn; }
    audio_devices_t getActiveDevice() override { return mActiveDevice; }
    unsigned int getProfileIndex() override { return mProfileIndex; }
    int getDeGain() override { return mDeGain; }
    int getOutputLevel() override;
    int getEffectiveOutputLevel() override;
    unsigned int getOutChannelCount() override { return mOutChannelCount; }
    int getMaxOutChannelCount() override { return mMaxOutChannelCount; }
    void* getExtraData() override { return &mExtra0; }
    void setExtra0(int64_t val) override { mExtra0 = val; }
    void setExtra1(int64_t val) override { mExtra1 = val; }
    void setOutChannelCount(unsigned int count) override;
    void setMaxOutChannelCount(int count) override;
    void setMonoInternalSpeaker(bool mono) override;
    void setSpeakerPortraitMode(bool portrait) override;
    bool isBypassed() override;
    DapParamCache* getOffParams() override;
    DapParamCache* getDapParams() override;
    void setDapParam(audio_devices_t device, int paramId,
                     const int* values, int length) override;
    bool isMusicProfile() override { return mProfileIndex == DLB_DEC_PROFILE_MUSIC; }
    bool isSpeakerDevice() override { return mActiveDevice == AUDIO_DEVICE_OUT_SPEAKER; }
    bool isHeadphoneDevice() override {
        return mActiveDevice == AUDIO_DEVICE_OUT_WIRED_HEADPHONE ||
               mActiveDevice == AUDIO_DEVICE_OUT_BLUETOOTH_A2DP ||
               mActiveDevice == AUDIO_DEVICE_OUT_USB_ACCESSORY;
    }
    bool isHdmiDevice() override { return mActiveDevice == AUDIO_DEVICE_OUT_AUX_DIGITAL; }
    bool isUsbDevice() override { return mActiveDevice == AUDIO_DEVICE_OUT_USB_DEVICE; }
    bool isMonoInternalSpeaker() override { return mMonoInternalSpeaker; }
    bool isSpeakerPortraitMode() override { return mSpeakerPortraitMode; }
    void setSpecialParams(DapParamCache* cache) override = 0;

    void initState();
    void updateDeviceParams(DapParamCache* cache);

  protected:
    bool mConfigChanged;          // +0x08
    audio_devices_t mActiveDevice;// +0x0c
    unsigned int mOutChannelCount;// +0x10
    int mMaxOutChannelCount;      // +0x14
    bool mMonoInternalSpeaker;    // +0x18
    bool mSpeakerPortraitMode;    // +0x19
    bool mDaxOn;                  // +0x1a
    unsigned int mProfileIndex;   // +0x1c
    int mDeGain;                  // +0x20
    int mOutputLevel;             // +0x24
    DecParamCache mParamCache;    // +0x28..+0x4f (40 bytes)
    DapParamCache* mOffParams;    // +0x50
    DapParamCache* mDapParams;    // +0x58
    int64_t mExtra0;              // +0x60
    int64_t mExtra1;              // +0x68
};

static_assert(sizeof(DecConfig) == 0x70, "DecConfig ABI size mismatch");

/*
 * Dynamic decoder configuration subclassed by Ac4DynamicConfig and
 * DdpDynamicConfig (exact 0xa8 = 168-byte ABI layout).
 * Operates completely standalone without requiring dms.service.
 */
class DecDynamicConfig : public DecConfig {
  public:
    class DecCallbacks {
      public:
        virtual ~DecCallbacks() = default;
    };

    explicit DecDynamicConfig(int codecType);
    ~DecDynamicConfig() override;

    bool isConfigChanged() override;
    void setDaxOn(bool on, bool force) override;
    void setProfileIndex(unsigned int idx, bool force) override;
    void setActiveDevice(audio_devices_t device, bool force) override;
    void setDeGain(int gain, bool force) override;
    void setOutputLevel(int level, bool force) override;
    int getDeGain() override;
    int getOutputLevel() override;

    void connectService();
    void disconnectService();
    void checkShareConfig();
    void updateCodecType(int codecType);

  protected:
    int mCodecType;                         // +0x70
    std::shared_ptr<void> mDmsHal;          // +0x78 (always empty; no dms.service)
    std::shared_ptr<DecCallbacks> mCb;      // +0x88 (always empty)
    bool mServiceConnected;                 // +0x98
    bool mDeGainOverridden;                 // +0x99
    int mDefaultDeGain;                     // +0x9c
    bool mForceDeGain;                      // +0xa0
    bool mDynamicLevelAdjust;               // +0xa1
    bool mUseDynamicDefaults;               // +0xa2
};

static_assert(sizeof(DecDynamicConfig) == 0xa8, "DecDynamicConfig ABI size mismatch");

}  // namespace dolby
