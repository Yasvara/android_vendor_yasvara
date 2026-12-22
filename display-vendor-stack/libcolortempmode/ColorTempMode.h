// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <utils/RefBase.h>
#include <utils/Singleton.h>
#include <utils/StrongPointer.h>

#include <cstdint>
#include <string>

namespace android {

class DisplayEffectBase : public RefBase {
public:
    ~DisplayEffectBase() override = default;
};

// Minimal ABI shim for proprietary libmiXmlParser.so
class MiParseXml : public Singleton<MiParseXml> {
public:
    MiParseXml();
    int parseXml(int displayId, std::string paramName, char* outBuf, unsigned int outLen);
};

class ColorTempMode : public RefBase {
public:
    explicit ColorTempMode(const sp<DisplayEffectBase>& displayEffect);
    ~ColorTempMode() override;

    int init();
    void setDefaultPCC();
    void setColorTempPCC(int value);
    void notifyColorTempPCC(int value);
    int enableColorTempMode(int modeId, int cookie);

private:
    sp<DisplayEffectBase> mDisplayEffect;
    int mEnableColorTempLut = 0;
    int mCurrentModeId = 0;
    int mCurrentCookie = 0;
    bool mInitialized = false;
};

}  // namespace android
