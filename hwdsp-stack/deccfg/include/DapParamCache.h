/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstddef>
#include <cstdint>

#include <utils/KeyedVector.h>

namespace dolby {

/*
 * Bounds-checked binary parameter buffer cursor.
 */
class ParserBuffer {
  public:
    ParserBuffer(void* data, int size);
    bool skip(int bytes);

    uint8_t* data() const { return mData; }
    int size() const { return mSize; }
    int pos() const { return mPos; }
    int remaining() const { return mSize - mPos; }

  protected:
    uint8_t* mData;
    int mSize;
    int mPos;
};

/*
 * ABI-compatible parameter cache with android::KeyedVector<int, Cache*>
 * at offset +0x00 (40-byte SortedVectorImpl layout), accelerated by an
 * internal ARM64 HW __crc32cd hash index for O(1) parameter lookups.
 */
class DapParamCache {
  public:
    class Values {
      public:
        Values();
        ~Values();

        void set(const int* values, int length);
        int get(int* values, int length) const;

        int length() const { return mLength; }
        const int* data() const { return mValues; }

      protected:
        int mLength;
        int* mValues;
    };

    class Cache : public Values {
      public:
        Cache() : Values(), mModified(false), mCrc32(0) {}
        bool mModified;
        uint32_t mCrc32;
    };

    DapParamCache() = default;
    ~DapParamCache();

    void set(int paramId, const int* values, int length);
    const Values* get(int paramId);
    int get(int paramId, int* values, int* length);
    int get(int paramId, int* value, int defaultValue);

    size_t size() const { return mCache.size(); }
    int keyAt(size_t index) const { return mCache.keyAt(index); }
    const Cache* valueAt(size_t index) const { return mCache.valueAt(index); }
    void copyTo(DapParamCache* dst) const;

  private:
    android::KeyedVector<int, Cache*> mCache;
};

static_assert(sizeof(DapParamCache::Values) == 16,
              "DapParamCache::Values ABI size mismatch");
static_assert(sizeof(DapParamCache) == 40,
              "DapParamCache ABI size mismatch with android::KeyedVector");

}  // namespace dolby
