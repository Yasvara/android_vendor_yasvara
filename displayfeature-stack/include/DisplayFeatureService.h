// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <atomic>
#include <mutex>
#include <string>
#include <unordered_map>

#include <utils/Singleton.h>

#include "DisplayFeature.h"

namespace android {

class DisplayEffect : public Singleton<DisplayEffect> {
public:
    DisplayEffect();
    ~DisplayEffect() = default;

    void set_displayId(int displayId);
    int get_displayId() const;

    int getEffectStatus() const;
    int getEffectStatus(int mask) const;
    void setEffectStatus(int status);
    int getNightModeStatus() const;

    int handleDisplayRequest(int displayId, int caseId, int modeId, int cookie);
    void NotifyBrightness(int brightness);

    int setInt32(const std::string& key, int value);
    int getInt32(const std::string& key, int* outValue);

private:
    friend class Singleton<DisplayEffect>;

    std::atomic<int> mDisplayId{0};
    std::atomic<int> mEffectStatus{0};
    std::mutex mKvLock;
    std::unordered_map<std::string, int> mKvStore;
};

class DisplayFeatureService : public BnDisplayFeatureControl {
public:
    DisplayFeatureService();
    ~DisplayFeatureService() override = default;

    static void instantiate();

    int setFeatureEnable(int displayId, int caseId, int modeId, int cookie) override;
    int setFunctionEnable(int displayId, int caseId, int modeId, int cookie) override;
    void notify(int displayId, int caseId, int modeId, int cookie) override;

    void sendMessage(int displayId, int index, int value);
    void setBrightness(int brightness);
    int getBrightness() const;

private:
    std::mutex mLock;
    std::atomic<int> mBrightness{0};
};

}  // namespace android
