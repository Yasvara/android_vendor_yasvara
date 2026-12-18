/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "DapParamCache.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <mutex>
#include <new>

#if defined(__ARM_FEATURE_CRC32)
#include <arm_acle.h>
#endif
#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

namespace dolby {
namespace {

inline uint32_t crc32c_u64(uint32_t crc, uint64_t val) {
#if defined(__ARM_FEATURE_CRC32)
    return __crc32cd(crc, val);
#else
    // Castagnoli (0x82F63B78) scalar fallback for non-CRC32 targets.
    crc ^= static_cast<uint32_t>(val);
    for (int i = 0; i < 32; ++i) {
        crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
    }
    crc ^= static_cast<uint32_t>(val >> 32);
    for (int i = 0; i < 32; ++i) {
        crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
    }
    return crc;
#endif
}

inline uint32_t crc32c_u32(uint32_t crc, uint32_t val) {
#if defined(__ARM_FEATURE_CRC32)
    return __crc32cw(crc, val);
#else
    crc ^= val;
    for (int i = 0; i < 32; ++i) {
        crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
    }
    return crc;
#endif
}

inline uint32_t hashCacheKey(const DapParamCache* cache, int paramId) {
    uint32_t h = crc32c_u64(0x9E3779B9u, reinterpret_cast<uintptr_t>(cache));
    return crc32c_u32(h, static_cast<uint32_t>(paramId));
}

inline uint32_t hashIntArray(const int* values, int length) {
    uint32_t crc = 0xFFFFFFFFu;
    int i = 0;
    for (; i + 1 < length; i += 2) {
        uint64_t pair = static_cast<uint32_t>(values[i]) |
                        (static_cast<uint64_t>(static_cast<uint32_t>(values[i + 1])) << 32);
        crc = crc32c_u64(crc, pair);
    }
    if (i < length) {
        crc = crc32c_u32(crc, static_cast<uint32_t>(values[i]));
    }
    return ~crc;
}

inline void copyIntsFast(int* dst, const int* src, int count) {
    if (count <= 0 || dst == nullptr || src == nullptr) {
        return;
    }
#if defined(__ARM_NEON)
    int i = 0;
    for (; i + 4 <= count; i += 4) {
        int32x4_t v = vld1q_s32(src + i);
        vst1q_s32(dst + i, v);
    }
    for (; i < count; ++i) {
        dst[i] = src[i];
    }
#else
    std::memcpy(dst, src, static_cast<size_t>(count) * sizeof(int));
#endif
}

/*
 * Fixed-size open-addressed hardware CRC32C hash index accelerating
 * DapParamCache lookups without altering the 40-byte KeyedVector ABI layout.
 */
class CrcParamIndex {
  public:
    static constexpr size_t kCapacity = 512;
    static constexpr size_t kMask = kCapacity - 1;
    static constexpr size_t kMaxProbe = 8;

    static CrcParamIndex& instance() {
        static CrcParamIndex sIndex;
        return sIndex;
    }

    DapParamCache::Cache* lookup(const DapParamCache* owner, int paramId) {
        std::lock_guard<std::mutex> guard(mLock);
        const size_t base = hashCacheKey(owner, paramId) & kMask;
        for (size_t i = 0; i < kMaxProbe; ++i) {
            const Slot& slot = mSlots[(base + i) & kMask];
            if (slot.owner == owner && slot.paramId == paramId) {
                return slot.entry;
            }
            if (slot.owner == nullptr && !slot.tombstone) {
                return nullptr;
            }
        }
        return nullptr;
    }

    void insert(const DapParamCache* owner, int paramId, DapParamCache::Cache* entry) {
        std::lock_guard<std::mutex> guard(mLock);
        const size_t base = hashCacheKey(owner, paramId) & kMask;
        size_t firstAvail = kCapacity;
        for (size_t i = 0; i < kMaxProbe; ++i) {
            const size_t idx = (base + i) & kMask;
            Slot& slot = mSlots[idx];
            if (slot.owner == owner && slot.paramId == paramId) {
                slot.entry = entry;
                slot.tombstone = false;
                return;
            }
            if (slot.owner == nullptr && firstAvail == kCapacity) {
                firstAvail = idx;
            }
        }
        const size_t target = (firstAvail < kCapacity) ? firstAvail : base;
        mSlots[target] = Slot{owner, paramId, entry, false};
    }

    void evictOwner(const DapParamCache* owner) {
        std::lock_guard<std::mutex> guard(mLock);
        for (size_t i = 0; i < kCapacity; ++i) {
            if (mSlots[i].owner == owner) {
                mSlots[i].owner = nullptr;
                mSlots[i].entry = nullptr;
                mSlots[i].tombstone = true;
            }
        }
    }

  private:
    struct Slot {
        const DapParamCache* owner = nullptr;
        int paramId = 0;
        DapParamCache::Cache* entry = nullptr;
        bool tombstone = false;
    };

    std::mutex mLock;
    Slot mSlots[kCapacity];
};

}  // namespace

// ---------------------------------------------------------------------------
// ParserBuffer
// ---------------------------------------------------------------------------

ParserBuffer::ParserBuffer(void* data, int size)
    : mData(static_cast<uint8_t*>(data)),
      mSize((data != nullptr && size > 0) ? size : 0),
      mPos(0) {}

bool ParserBuffer::skip(int bytes) {
    if (bytes < 0 || mPos + bytes > mSize) {
        return false;
    }
    mPos += bytes;
    return true;
}

// ---------------------------------------------------------------------------
// DapParamCache::Values
// ---------------------------------------------------------------------------

DapParamCache::Values::Values() : mLength(0), mValues(nullptr) {}

DapParamCache::Values::~Values() {
    delete[] mValues;
    mValues = nullptr;
    mLength = 0;
}

void DapParamCache::Values::set(const int* values, int length) {
    if (values == nullptr || length <= 0) {
        delete[] mValues;
        mValues = nullptr;
        mLength = 0;
        return;
    }
    if (mLength != length || mValues == nullptr) {
        int* buf = new (std::nothrow) int[static_cast<size_t>(length)];
        if (buf == nullptr) {
            return;
        }
        delete[] mValues;
        mValues = buf;
        mLength = length;
    }
    copyIntsFast(mValues, values, length);
}

int DapParamCache::Values::get(int* values, int length) const {
    if (values == nullptr || mValues == nullptr || length <= 0 || mLength <= 0) {
        return 0;
    }
    const int count = std::min(mLength, length);
    copyIntsFast(values, mValues, count);
    return count;
}

// ---------------------------------------------------------------------------
// DapParamCache
// ---------------------------------------------------------------------------

DapParamCache::~DapParamCache() {
    CrcParamIndex::instance().evictOwner(this);
    const size_t count = mCache.size();
    for (size_t i = 0; i < count; ++i) {
        delete mCache.valueAt(i);
    }
    mCache.clear();
}

void DapParamCache::set(int paramId, const int* values, int length) {
    if (values == nullptr || length <= 0) {
        return;
    }
    const uint32_t newCrc = hashIntArray(values, length);
    Cache* entry = CrcParamIndex::instance().lookup(this, paramId);
    if (entry == nullptr) {
        const ssize_t idx = mCache.indexOfKey(paramId);
        if (idx >= 0) {
            entry = mCache.valueAt(static_cast<size_t>(idx));
        } else {
            entry = new (std::nothrow) Cache();
            if (entry == nullptr) {
                return;
            }
            mCache.add(paramId, entry);
        }
        CrcParamIndex::instance().insert(this, paramId, entry);
    }

    if (entry->length() != length || entry->mCrc32 != newCrc ||
        std::memcmp(entry->data(), values, static_cast<size_t>(length) * sizeof(int)) != 0) {
        entry->set(values, length);
        entry->mCrc32 = newCrc;
        entry->mModified = true;
    }
}

const DapParamCache::Values* DapParamCache::get(int paramId) {
    Cache* entry = CrcParamIndex::instance().lookup(this, paramId);
    if (entry != nullptr) {
        return entry;
    }
    const ssize_t idx = mCache.indexOfKey(paramId);
    if (idx < 0) {
        return nullptr;
    }
    entry = mCache.valueAt(static_cast<size_t>(idx));
    if (entry != nullptr) {
        CrcParamIndex::instance().insert(this, paramId, entry);
    }
    return entry;
}

int DapParamCache::get(int paramId, int* values, int* length) {
    if (values == nullptr || length == nullptr || *length <= 0) {
        return -EINVAL;
    }
    const Values* val = get(paramId);
    if (val == nullptr) {
        *length = 0;
        return -ENOENT;
    }
    *length = val->get(values, *length);
    return 0;
}

int DapParamCache::get(int paramId, int* value, int defaultValue) {
    if (value == nullptr) {
        return -EINVAL;
    }
    const Values* val = get(paramId);
    if (val == nullptr || val->length() <= 0 || val->data() == nullptr) {
        *value = defaultValue;
        return -ENOENT;
    }
    *value = val->data()[0];
    return 0;
}

void DapParamCache::copyTo(DapParamCache* dst) const {
    if (dst == nullptr || dst == this) {
        return;
    }
    const size_t count = mCache.size();
    for (size_t i = 0; i < count; ++i) {
        const Cache* entry = mCache.valueAt(i);
        if (entry != nullptr && entry->length() > 0 && entry->data() != nullptr) {
            dst->set(mCache.keyAt(i), entry->data(), entry->length());
        }
    }
}

}  // namespace dolby
