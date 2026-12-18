/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstdint>
#include <memory>
#include <mutex>

#include <system/audio.h>
#include <utils/KeyedVector.h>
#include <utils/Singleton.h>

#include "DapParamCache.h"

namespace dolby {

class EffectParamParser : public ParserBuffer {
  public:
    EffectParamParser(void* data, int size);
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

class DapParamStore : public android::Singleton<DapParamStore> {
  public:
    DapParamStore();
    ~DapParamStore() = default;

    bool setParam(audio_devices_t device, int paramId, const int* values, int length);
    void commitChange();
    bool getStoredParams(
        android::KeyedVector<audio_devices_t, std::shared_ptr<DapParamCache>>* outParams,
        bool force,
        int* revision);
    std::shared_ptr<DapParamCache> getDeviceParamCache(
        android::KeyedVector<audio_devices_t, std::shared_ptr<DapParamCache>>* map,
        audio_devices_t device);

    static bool isSharedParam(int paramId);
    static bool isDeviceProcDisableParam(int paramId);
    static bool isContentProcDisableParam(int paramId);
    static bool isDeviceProcParamInTuning(int paramId);
    static bool isDeviceProcParamInProfile(int paramId);

  private:
    friend class android::Singleton<DapParamStore>;

    android::KeyedVector<audio_devices_t, std::shared_ptr<DapParamCache>> mStore;
    int mRevision;
    mutable std::mutex mLock;
};

}  // namespace dolby
