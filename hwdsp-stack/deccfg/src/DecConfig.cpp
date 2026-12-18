/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "DecConfig.h"

#include <cstring>
#include <new>

#include "DapParamStore.h"

namespace android {
ANDROID_SINGLETON_STATIC_INSTANCE(dolby::DecParamArray);
}  // namespace android

namespace dolby {

namespace {

constexpr int kDefaultOutputLevelSpeaker = -14;
constexpr int kDefaultOutputLevelUsb = -20;
constexpr int kDefaultOutputLevelHdmi = -31;

constexpr int makeParamId(char a, char b, char c, char d) {
    return static_cast<int>(static_cast<uint32_t>(static_cast<uint8_t>(a)) |
                            (static_cast<uint32_t>(static_cast<uint8_t>(b)) << 8) |
                            (static_cast<uint32_t>(static_cast<uint8_t>(c)) << 16) |
                            (static_cast<uint32_t>(static_cast<uint8_t>(d)) << 24));
}

// Clean-room default decoder/DAP parameter FourCC identifiers:
//   drcm: DRC mode (0=off, 1=line, 2=rf, 3=portable)
//   dvol: Output reference level (Q4 dB, e.g. -14 << 4 = -224)
//   deon: Dialog Enhancer enable (0/1)
//   dea : Dialog Enhancer amount (0..16)
//   dvle: Volume Leveler enable (0/1)
//   dvla: Volume Leveler amount (0..10)
//   ieon: Intelligent Equalizer enable (0/1)
//   svon: Surround Virtualizer enable (0/1)
//   endp: Endpoint / speaker virtualization capability
constexpr int kParamDrcMode = makeParamId('d', 'r', 'c', 'm');
constexpr int kParamVolLevel = makeParamId('d', 'v', 'o', 'l');
constexpr int kParamDeOn = makeParamId('d', 'e', 'o', 'n');
constexpr int kParamDeAmount = makeParamId('d', 'e', 'a', ' ');
constexpr int kParamVlOn = makeParamId('d', 'v', 'l', 'e');
constexpr int kParamVlAmount = makeParamId('d', 'v', 'l', 'a');
constexpr int kParamIeOn = makeParamId('i', 'e', 'o', 'n');
constexpr int kParamSvOn = makeParamId('s', 'v', 'o', 'n');
constexpr int kParamEndpoint = makeParamId('e', 'n', 'd', 'p');

}  // namespace

// ---------------------------------------------------------------------------
// DecParamParser
// ---------------------------------------------------------------------------

DecParamParser::DecParamParser(void* data, int size)
    : ParserBuffer(data, size), mParamId(0), mValueCount(0), mValues(nullptr) {}

bool DecParamParser::validate() {
    if (mData == nullptr || mSize < static_cast<int>(sizeof(int) * 2)) {
        return false;
    }
    int offset = 0;
    while (offset < mSize) {
        if (offset + static_cast<int>(sizeof(int) * 2) > mSize) {
            return false;
        }
        int count = 0;
        std::memcpy(&count, mData + offset + sizeof(int), sizeof(int));
        if (count < 0) {
            return false;
        }
        const int entryBytes = static_cast<int>(sizeof(int)) * (2 + count);
        if (entryBytes <= 0 || offset + entryBytes > mSize) {
            return false;
        }
        offset += entryBytes;
    }
    return offset == mSize;
}

bool DecParamParser::begin() {
    mPos = 0;
    mParamId = 0;
    mValueCount = 0;
    mValues = nullptr;
    return next();
}

bool DecParamParser::next() {
    if (mData == nullptr || remaining() < static_cast<int>(sizeof(int) * 2)) {
        return false;
    }
    int id = 0;
    int count = 0;
    std::memcpy(&id, mData + mPos, sizeof(int));
    std::memcpy(&count, mData + mPos + sizeof(int), sizeof(int));
    if (count < 0) {
        return false;
    }
    const int entryBytes = static_cast<int>(sizeof(int)) * (2 + count);
    if (entryBytes <= 0 || mPos + entryBytes > mSize) {
        return false;
    }
    mParamId = id;
    mValueCount = count;
    mValues = reinterpret_cast<const int*>(mData + mPos + sizeof(int) * 2);
    mPos += entryBytes;
    return true;
}

// ---------------------------------------------------------------------------
// DecParamArray (clean-room safe default profile tables)
// Format: [paramId, valueCount, values...]
// ---------------------------------------------------------------------------

const int DecParamArray::mCommonParams[] = {
    kParamDrcMode,  1, 1,   // Line-mode DRC (clean dynamic range)
    kParamVolLevel, 1, -224,// -14 dB target output reference (Q4)
    kParamEndpoint, 1, 1,   // Stereo/virtualization-capable endpoint
};

const int DecParamArray::mDynamicProfileParams[] = {
    kParamDeOn,     1, 1,
    kParamDeAmount, 1, 6,
    kParamVlOn,     1, 1,
    kParamVlAmount, 1, 4,
    kParamIeOn,     1, 1,
    kParamSvOn,     1, 1,
};

const int DecParamArray::mMovieProfileParams[] = {
    kParamDeOn,     1, 1,
    kParamDeAmount, 1, 8,
    kParamVlOn,     1, 1,
    kParamVlAmount, 1, 6,
    kParamIeOn,     1, 1,
    kParamSvOn,     1, 1,
};

const int DecParamArray::mMusicProfileParams[] = {
    kParamDeOn,     1, 0,
    kParamDeAmount, 1, 0,
    kParamVlOn,     1, 0,
    kParamVlAmount, 1, 0,
    kParamIeOn,     1, 1,
    kParamSvOn,     1, 0,
};

const int DecParamArray::mCustomProfileParams[] = {
    kParamDeOn,     1, 0,
    kParamDeAmount, 1, 0,
    kParamVlOn,     1, 0,
    kParamVlAmount, 1, 0,
    kParamIeOn,     1, 0,
    kParamSvOn,     1, 0,
};

const int DecParamArray::mOffProfileParams[] = {
    kParamDeOn,     1, 0,
    kParamDeAmount, 1, 0,
    kParamVlOn,     1, 0,
    kParamVlAmount, 1, 0,
    kParamIeOn,     1, 0,
    kParamSvOn,     1, 0,
};

const int DecParamArray::mAtmosMusicProfileParams[] = {
    kParamDeOn,     1, 0,
    kParamDeAmount, 1, 0,
    kParamVlOn,     1, 0,
    kParamVlAmount, 1, 0,
    kParamIeOn,     1, 0,
    kParamSvOn,     1, 1,
};

DecParamArray::DecParamArray() {
    mProfilePtrs.add(DLB_DEC_PROFILE_DYNAMIC, mDynamicProfileParams);
    mProfileSizes.add(DLB_DEC_PROFILE_DYNAMIC, sizeof(mDynamicProfileParams));

    mProfilePtrs.add(DLB_DEC_PROFILE_MOVIE, mMovieProfileParams);
    mProfileSizes.add(DLB_DEC_PROFILE_MOVIE, sizeof(mMovieProfileParams));

    mProfilePtrs.add(DLB_DEC_PROFILE_MUSIC, mMusicProfileParams);
    mProfileSizes.add(DLB_DEC_PROFILE_MUSIC, sizeof(mMusicProfileParams));

    mProfilePtrs.add(DLB_DEC_PROFILE_CUSTOM, mCustomProfileParams);
    mProfileSizes.add(DLB_DEC_PROFILE_CUSTOM, sizeof(mCustomProfileParams));

    mProfilePtrs.add(DLB_DEC_PROFILE_OFF, mOffProfileParams);
    mProfileSizes.add(DLB_DEC_PROFILE_OFF, sizeof(mOffProfileParams));

    mProfilePtrs.add(DLB_DEC_PROFILE_ATMOS_MUSIC, mAtmosMusicProfileParams);
    mProfileSizes.add(DLB_DEC_PROFILE_ATMOS_MUSIC, sizeof(mAtmosMusicProfileParams));
}

unsigned int DecParamArray::getProfileParamsSize(DlbDecProfileId profile) {
    const ssize_t idx = mProfileSizes.indexOfKey(profile);
    if (idx < 0) {
        return sizeof(mCommonParams) + sizeof(mDynamicProfileParams);
    }
    return static_cast<unsigned int>(sizeof(mCommonParams)) +
           mProfileSizes.valueAt(static_cast<size_t>(idx));
}

bool DecParamArray::getProfileParams(DlbDecProfileId profile, void* outBuf) {
    if (outBuf == nullptr) {
        return false;
    }
    const ssize_t idx = mProfilePtrs.indexOfKey(profile);
    const int* profPtr = (idx >= 0) ? mProfilePtrs.valueAt(static_cast<size_t>(idx))
                                    : mDynamicProfileParams;
    const unsigned int profSize = (idx >= 0) ? mProfileSizes.valueAt(static_cast<size_t>(idx))
                                             : static_cast<unsigned int>(sizeof(mDynamicProfileParams));
    auto* dst = static_cast<uint8_t*>(outBuf);
    std::memcpy(dst, mCommonParams, sizeof(mCommonParams));
    std::memcpy(dst + sizeof(mCommonParams), profPtr, profSize);
    return true;
}

// ---------------------------------------------------------------------------
// DecParamCache
// ---------------------------------------------------------------------------

DecParamCache::DecParamCache() = default;

DecParamCache::~DecParamCache() {
    const size_t count = mDeviceParams.size();
    for (size_t i = 0; i < count; ++i) {
        delete mDeviceParams.valueAt(i);
    }
    mDeviceParams.clear();
}

void DecParamCache::setProfile(DlbDecProfileId profile) {
    DecParamArray& arr = DecParamArray::getInstance();
    const unsigned int totalSize = arr.getProfileParamsSize(profile);
    if (totalSize == 0) {
        return;
    }
    auto* buf = new (std::nothrow) uint8_t[totalSize];
    if (buf == nullptr) {
        return;
    }
    if (arr.getProfileParams(profile, buf)) {
        DapParamCache* speakerCache = getDeviceParams(AUDIO_DEVICE_OUT_SPEAKER);
        if (speakerCache != nullptr) {
            DecParamParser parser(buf, static_cast<int>(totalSize));
            if (parser.validate() && parser.begin()) {
                do {
                    speakerCache->set(parser.paramId(), parser.values(), parser.valueCount());
                } while (parser.next());
            }
        }
    }
    delete[] buf;
}

DapParamCache* DecParamCache::getDeviceParams(audio_devices_t device) {
    const ssize_t idx = mDeviceParams.indexOfKey(device);
    if (idx >= 0) {
        return mDeviceParams.valueAt(static_cast<size_t>(idx));
    }
    auto* cache = new (std::nothrow) DapParamCache();
    if (cache != nullptr) {
        mDeviceParams.add(device, cache);
    }
    return cache;
}

void DecParamCache::markParamModified(int /*paramId*/) {}

// ---------------------------------------------------------------------------
// DecConfig
// ---------------------------------------------------------------------------

DecConfig::DecConfig()
    : mConfigChanged(false),
      mActiveDevice(AUDIO_DEVICE_OUT_SPEAKER),
      mOutChannelCount(2),
      mMaxOutChannelCount(-1),
      mMonoInternalSpeaker(false),
      mSpeakerPortraitMode(false),
      mDaxOn(true),
      mProfileIndex(DLB_DEC_PROFILE_DYNAMIC),
      mDeGain(-1),
      mOutputLevel(kDefaultOutputLevelSpeaker),
      mParamCache(),
      mOffParams(new (std::nothrow) DapParamCache()),
      mDapParams(new (std::nothrow) DapParamCache()),
      mExtra0(0),
      mExtra1(0) {
    initState();
}

DecConfig::~DecConfig() {
    delete mOffParams;
    mOffParams = nullptr;
    delete mDapParams;
    mDapParams = nullptr;
}

void DecConfig::initState() {
    mParamCache.setProfile(static_cast<DlbDecProfileId>(mProfileIndex));
    if (mOffParams != nullptr) {
        DecParamArray& arr = DecParamArray::getInstance();
        const unsigned int offSize = arr.getProfileParamsSize(DLB_DEC_PROFILE_OFF);
        auto* buf = new (std::nothrow) uint8_t[offSize];
        if (buf != nullptr && arr.getProfileParams(DLB_DEC_PROFILE_OFF, buf)) {
            DecParamParser parser(buf, static_cast<int>(offSize));
            if (parser.validate() && parser.begin()) {
                do {
                    mOffParams->set(parser.paramId(), parser.values(), parser.valueCount());
                } while (parser.next());
            }
        }
        delete[] buf;
    }
}

void DecConfig::setDaxOn(bool on, bool force) {
    if (force || mDaxOn != on) {
        mDaxOn = on;
        mConfigChanged = true;
    }
}

void DecConfig::setProfileIndex(unsigned int idx, bool force) {
    if (force || mProfileIndex != idx) {
        mProfileIndex = idx;
        mParamCache.setProfile(static_cast<DlbDecProfileId>(idx));
        mConfigChanged = true;
    }
}

void DecConfig::setActiveDevice(audio_devices_t device, bool force) {
    if (force || mActiveDevice != device) {
        mActiveDevice = device;
        mConfigChanged = true;
    }
}

void DecConfig::setDeGain(int gain, bool force) {
    if (force || mDeGain != gain) {
        mDeGain = gain;
        mConfigChanged = true;
    }
}

void DecConfig::setOutputLevel(int level, bool force) {
    if (force || mOutputLevel != level) {
        mOutputLevel = level;
        mConfigChanged = true;
    }
}

int DecConfig::getOutputLevel() {
    if (isHdmiDevice()) {
        return kDefaultOutputLevelHdmi;
    }
    if (isUsbDevice()) {
        return kDefaultOutputLevelUsb;
    }
    return mOutputLevel;
}

int DecConfig::getEffectiveOutputLevel() {
    return getOutputLevel();
}

void DecConfig::setOutChannelCount(unsigned int count) {
    if (mOutChannelCount != count) {
        mOutChannelCount = count;
        mConfigChanged = true;
    }
}

void DecConfig::setMaxOutChannelCount(int count) {
    if (mMaxOutChannelCount != count) {
        mMaxOutChannelCount = count;
        mConfigChanged = true;
    }
}

void DecConfig::setMonoInternalSpeaker(bool mono) {
    if (mMonoInternalSpeaker != mono) {
        mMonoInternalSpeaker = mono;
        mConfigChanged = true;
    }
}

void DecConfig::setSpeakerPortraitMode(bool portrait) {
    if (mSpeakerPortraitMode != portrait) {
        mSpeakerPortraitMode = portrait;
        mConfigChanged = true;
    }
}

bool DecConfig::isBypassed() {
    if (!getDaxOn() || isHdmiDevice()) {
        return true;
    }
    return isUsbDevice();
}

void DecConfig::setDapParam(audio_devices_t device, int paramId,
                            const int* values, int length) {
    if (values == nullptr || length <= 0) {
        return;
    }
    DapParamCache* devCache = mParamCache.getDeviceParams(device);
    if (devCache != nullptr) {
        devCache->set(paramId, values, length);
        mParamCache.markParamModified(paramId);
        mConfigChanged = true;
    }
}

void DecConfig::updateDeviceParams(DapParamCache* cache) {
    if (cache == nullptr) {
        return;
    }
    const int drcMode = (isHdmiDevice() || isUsbDevice()) ? 0 : 1;
    cache->set(kParamDrcMode, &drcMode, 1);

    const int volLevelQ4 = getOutputLevel() << 4;
    cache->set(kParamVolLevel, &volLevelQ4, 1);

    const int endpoint = isHeadphoneDevice() ? 2 : (isSpeakerDevice() ? 1 : 0);
    cache->set(kParamEndpoint, &endpoint, 1);
}

DapParamCache* DecConfig::getOffParams() {
    if (mOffParams != nullptr) {
        setSpecialParams(mOffParams);
    }
    return mOffParams;
}

DapParamCache* DecConfig::getDapParams() {
    if (mDapParams != nullptr) {
        DapParamCache* devCache = mParamCache.getDeviceParams(mActiveDevice);
        if (devCache == nullptr || devCache->size() == 0) {
            devCache = mParamCache.getDeviceParams(AUDIO_DEVICE_OUT_SPEAKER);
        }
        if (devCache != nullptr) {
            devCache->copyTo(mDapParams);
        }
        updateDeviceParams(mDapParams);
        setSpecialParams(mDapParams);
    }
    return mDapParams;
}

// ---------------------------------------------------------------------------
// DecDynamicConfig (standalone, zero dms.service dependency)
// ---------------------------------------------------------------------------

DecDynamicConfig::DecDynamicConfig(int codecType)
    : DecConfig(),
      mCodecType(codecType),
      mDmsHal(),
      mCb(),
      mServiceConnected(false),
      mDeGainOverridden(false),
      mDefaultDeGain(-1),
      mForceDeGain(false),
      mDynamicLevelAdjust(true),
      mUseDynamicDefaults(true) {}

DecDynamicConfig::~DecDynamicConfig() {
    disconnectService();
}

void DecDynamicConfig::connectService() {
    // Standalone clean-room operation: no dms.service IPC required.
    mServiceConnected = false;
}

void DecDynamicConfig::disconnectService() {
    mServiceConnected = false;
    mDmsHal.reset();
    mCb.reset();
}

void DecDynamicConfig::checkShareConfig() {
    // Pull any locally stored overrides from DapParamStore if present.
    android::KeyedVector<audio_devices_t, std::shared_ptr<DapParamCache>> stored;
    int rev = -1;
    if (DapParamStore::getInstance().getStoredParams(&stored, false, &rev) && stored.size() > 0) {
        const ssize_t idx = stored.indexOfKey(mActiveDevice);
        if (idx >= 0 && stored.valueAt(static_cast<size_t>(idx))) {
            const auto& src = stored.valueAt(static_cast<size_t>(idx));
            if (mDapParams != nullptr) {
                src->copyTo(mDapParams);
            }
        }
    }
}

void DecDynamicConfig::updateCodecType(int codecType) {
    if (mCodecType != codecType) {
        mCodecType = codecType;
        mConfigChanged = true;
    }
}

bool DecDynamicConfig::isConfigChanged() {
    checkShareConfig();
    return mConfigChanged;
}

void DecDynamicConfig::setDaxOn(bool on, bool force) {
    DecConfig::setDaxOn(on, force);
}

void DecDynamicConfig::setProfileIndex(unsigned int idx, bool force) {
    DecConfig::setProfileIndex(idx, force);
}

void DecDynamicConfig::setActiveDevice(audio_devices_t device, bool force) {
    DecConfig::setActiveDevice(device, force);
}

void DecDynamicConfig::setDeGain(int gain, bool force) {
    mDeGainOverridden = true;
    DecConfig::setDeGain(gain, force);
}

void DecDynamicConfig::setOutputLevel(int level, bool force) {
    DecConfig::setOutputLevel(level, force);
}

int DecDynamicConfig::getDeGain() {
    if (mDeGainOverridden) {
        return mDeGain;
    }
    return mUseDynamicDefaults ? mDefaultDeGain : 0;
}

int DecDynamicConfig::getOutputLevel() {
    int level = DecConfig::getOutputLevel();
    if ((mDynamicLevelAdjust || mUseDynamicDefaults) && !isHdmiDevice() && !isUsbDevice()) {
        level -= 4;
    }
    return level;
}

}  // namespace dolby
