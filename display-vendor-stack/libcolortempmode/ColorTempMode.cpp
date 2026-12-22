// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "COLORTEMPMODE"

#include "ColorTempMode.h"

#include <log/log.h>

#include <cstdlib>
#include <cstring>

namespace android {

ColorTempMode::ColorTempMode(const sp<DisplayEffectBase>& displayEffect)
    : mDisplayEffect(displayEffect) {
    init();
}

ColorTempMode::~ColorTempMode() {
    mDisplayEffect.clear();
}

int ColorTempMode::init() {
    char buf[64]{};
    MiParseXml& parser = MiParseXml::getInstance();
    std::string paramName("EnableColorTempLut");
    int ret = parser.parseXml(0, paramName, buf, static_cast<unsigned int>(sizeof(buf) - 1));
    if (ret == 0 && buf[0] != '\0') {
        mEnableColorTempLut = std::atoi(buf);
    } else {
        mEnableColorTempLut = 0;
    }
    ALOGI("EnableColorTempLut: %d", mEnableColorTempLut);
    mInitialized = true;
    return 0;
}

void ColorTempMode::setDefaultPCC() {
    if (!mInitialized) {
        ALOGE("colortemp param not initialized!");
        return;
    }
    notifyColorTempPCC(0);
}

void ColorTempMode::setColorTempPCC(int value) {
    if (!mInitialized) {
        ALOGE("colortemp param not initialized!");
        return;
    }
    if (!mEnableColorTempLut) {
        return;
    }
    notifyColorTempPCC(value);
}

void ColorTempMode::notifyColorTempPCC(int value) {
    if (!mInitialized) {
        ALOGE("colortemp param not initialized!");
        return;
    }
    ALOGD("notifyColorTempPCC value=%d (lut=%d)", value, mEnableColorTempLut);
}

int ColorTempMode::enableColorTempMode(int modeId, int cookie) {
    ALOGI("%s enter modeId = %d cookie = %d", __func__, modeId, cookie);
    if (!mInitialized) {
        ALOGE("colortemp param not initialized!");
        return -1;
    }

    mCurrentModeId = modeId;
    mCurrentCookie = cookie;

    if (modeId == 0) {
        setDefaultPCC();
    } else {
        setColorTempPCC(cookie);
    }

    ALOGI("%s exit", __func__);
    return 0;
}

}  // namespace android
