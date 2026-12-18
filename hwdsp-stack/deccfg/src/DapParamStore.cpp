/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "DapParamStore.h"

#include <cstring>

namespace android {
ANDROID_SINGLETON_STATIC_INSTANCE(dolby::DapParamStore);
}  // namespace android

namespace dolby {

namespace {

constexpr int makeFourCC(char a, char b, char c, char d) {
    return static_cast<int>(static_cast<uint32_t>(static_cast<uint8_t>(a)) |
                            (static_cast<uint32_t>(static_cast<uint8_t>(b)) << 8) |
                            (static_cast<uint32_t>(static_cast<uint8_t>(c)) << 16) |
                            (static_cast<uint32_t>(static_cast<uint8_t>(d)) << 24));
}

}  // namespace

// ---------------------------------------------------------------------------
// EffectParamParser
// ---------------------------------------------------------------------------

EffectParamParser::EffectParamParser(void* data, int size)
    : ParserBuffer(data, size), mParamId(0), mValueCount(0), mValues(nullptr) {}

bool EffectParamParser::validate() {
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

bool EffectParamParser::begin() {
    mPos = 0;
    mParamId = 0;
    mValueCount = 0;
    mValues = nullptr;
    return next();
}

bool EffectParamParser::next() {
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
// DapParamStore
// ---------------------------------------------------------------------------

DapParamStore::DapParamStore() : mRevision(0) {}

bool DapParamStore::isSharedParam(int /*paramId*/) {
    return true;
}

bool DapParamStore::isDeviceProcDisableParam(int paramId) {
    switch (paramId) {
        case makeFourCC('v', 'o', 'l', 'm'):
        case makeFourCC('v', 'm', 'b', ' '):
        case makeFourCC('a', 'o', 'e', ' '):
        case makeFourCC('r', 'e', 'g', 'e'):
        case makeFourCC('v', 'l', 'm', 'e'):
            return true;
        default:
            return false;
    }
}

bool DapParamStore::isContentProcDisableParam(int paramId) {
    switch (paramId) {
        case makeFourCC('d', 'e', 'o', 'n'):
        case makeFourCC('d', 'e', 'a', ' '):
        case makeFourCC('i', 'e', 'o', 'n'):
        case makeFourCC('i', 'e', 'a', ' '):
        case makeFourCC('d', 'v', 'l', 'e'):
        case makeFourCC('d', 'v', 'l', 'a'):
            return true;
        default:
            return false;
    }
}

bool DapParamStore::isDeviceProcParamInTuning(int paramId) {
    switch (paramId) {
        case makeFourCC('a', 'o', 'b', 'f'):
        case makeFourCC('a', 'o', 'g', ' '):
        case makeFourCC('a', 'o', 'c', ' '):
        case makeFourCC('r', 't', 'b', ' '):
        case makeFourCC('r', 't', 'c', ' '):
        case makeFourCC('v', 'c', 'b', 'g'):
        case makeFourCC('v', 'c', 'b', 'f'):
        case makeFourCC('s', 'v', 'c', 'm'):
            return true;
        default:
            return false;
    }
}

bool DapParamStore::isDeviceProcParamInProfile(int paramId) {
    switch (paramId) {
        case makeFourCC('g', 'e', 'b', 'g'):
        case makeFourCC('g', 'e', 'o', 'n'):
        case makeFourCC('v', 'm', 'b', ' '):
        case makeFourCC('v', 'l', 'm', 'e'):
        case makeFourCC('d', 'v', 'l', 'e'):
            return true;
        default:
            return false;
    }
}

std::shared_ptr<DapParamCache> DapParamStore::getDeviceParamCache(
    android::KeyedVector<audio_devices_t, std::shared_ptr<DapParamCache>>* map,
    audio_devices_t device) {
    if (map == nullptr) {
        return nullptr;
    }
    const ssize_t idx = map->indexOfKey(device);
    if (idx >= 0) {
        return map->valueAt(static_cast<size_t>(idx));
    }
    auto cache = std::make_shared<DapParamCache>();
    map->add(device, cache);
    return cache;
}

bool DapParamStore::setParam(audio_devices_t device, int paramId,
                             const int* values, int length) {
    if (values == nullptr || length <= 0) {
        return false;
    }
    std::lock_guard<std::mutex> guard(mLock);
    auto cache = getDeviceParamCache(&mStore, device);
    if (!cache) {
        return false;
    }
    cache->set(paramId, values, length);
    return true;
}

void DapParamStore::commitChange() {
    std::lock_guard<std::mutex> guard(mLock);
    ++mRevision;
}

bool DapParamStore::getStoredParams(
    android::KeyedVector<audio_devices_t, std::shared_ptr<DapParamCache>>* outParams,
    bool force,
    int* revision) {
    if (outParams == nullptr) {
        return false;
    }
    std::lock_guard<std::mutex> guard(mLock);
    if (!force && revision != nullptr && *revision == mRevision) {
        return false;
    }
    outParams->clear();
    const size_t count = mStore.size();
    for (size_t i = 0; i < count; ++i) {
        const audio_devices_t dev = mStore.keyAt(i);
        const auto& srcCache = mStore.valueAt(i);
        if (!srcCache) {
            continue;
        }
        auto copy = std::make_shared<DapParamCache>();
        srcCache->copyTo(copy.get());
        outParams->add(dev, copy);
    }
    if (revision != nullptr) {
        *revision = mRevision;
    }
    return true;
}

}  // namespace dolby
