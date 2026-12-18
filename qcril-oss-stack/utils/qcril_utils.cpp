// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Clean-room C++20/C OSS replacement for qcrild_libqcrilnrutils.so.
// Provides monotonic nanosecond timing (ril_nano_time) and length-prefixed
// stream framing (record_stream_*) with NEON-accelerated buffer compaction.

#include <arpa/inet.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <unistd.h>

#ifdef __ARM_NEON
#include <arm_neon.h>
#endif

#define YASVARA_EXPORT [[gnu::visibility("default")]]

struct RecordStream {
    int fd;
    size_t max_record_len;
    uint8_t* buffer;
    uint8_t* unconsumed;
    uint8_t* read_end;
    uint8_t* buffer_end;
};

namespace {

constexpr size_t kHeaderSize = 4;
constexpr uint64_t kNanosPerSec = 1'000'000'000ULL;

// Compact unconsumed bytes toward the start of the stream buffer.
// Precondition: dst < src (strictly lower destination address), so forward
// vector loads/stores are overlap-safe whenever (src - dst) >= vector stride.
inline void compact_buffer_forward(uint8_t* dst, const uint8_t* src, size_t n) noexcept {
    if (n == 0 || dst == src) {
        return;
    }

#ifdef __ARM_NEON
    const size_t gap = static_cast<size_t>(src - dst);

    if (gap >= 64) {
        while (n >= 64) {
            const uint8x16_t v0 = vld1q_u8(src);
            const uint8x16_t v1 = vld1q_u8(src + 16);
            const uint8x16_t v2 = vld1q_u8(src + 32);
            const uint8x16_t v3 = vld1q_u8(src + 48);
            vst1q_u8(dst, v0);
            vst1q_u8(dst + 16, v1);
            vst1q_u8(dst + 32, v2);
            vst1q_u8(dst + 48, v3);
            src += 64;
            dst += 64;
            n -= 64;
        }
    }

    if (gap >= 16) {
        while (n >= 16) {
            const uint8x16_t v = vld1q_u8(src);
            vst1q_u8(dst, v);
            src += 16;
            dst += 16;
            n -= 16;
        }
    }
#endif

    if (n > 0) {
        std::memmove(dst, src, n);
    }
}

inline uint8_t* find_record_end(uint8_t* begin, uint8_t* end) noexcept {
    const size_t buffered = static_cast<size_t>(end - begin);
    if (buffered < kHeaderSize) {
        return nullptr;
    }

    uint32_t net_len = 0;
    std::memcpy(&net_len, begin, sizeof(net_len));
    const size_t record_len = static_cast<size_t>(ntohl(net_len));

    if (record_len > buffered - kHeaderSize) {
        return nullptr;
    }

    return begin + kHeaderSize + record_len;
}

inline void* extract_buffered_record(RecordStream* rs, size_t* out_len) noexcept {
    uint8_t* const record_end = find_record_end(rs->unconsumed, rs->read_end);
    if (record_end == nullptr) {
        return nullptr;
    }

    uint8_t* const record_start = rs->unconsumed + kHeaderSize;
    rs->unconsumed = record_end;
    *out_len = static_cast<size_t>(record_end - record_start);
    return record_start;
}

}  // namespace

extern "C" {

YASVARA_EXPORT uint64_t ril_nano_time(void) {
    struct timespec now {};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return static_cast<uint64_t>(now.tv_sec) * kNanosPerSec +
           static_cast<uint64_t>(now.tv_nsec);
}

YASVARA_EXPORT RecordStream* record_stream_new(int fd, size_t maxRecordLen) {
    if (maxRecordLen > std::numeric_limits<size_t>::max() - kHeaderSize) {
        errno = EINVAL;
        return nullptr;
    }

    auto* rs = static_cast<RecordStream*>(std::calloc(1, sizeof(RecordStream)));
    if (rs == nullptr) {
        return nullptr;
    }

    const size_t total_size = maxRecordLen + kHeaderSize;
    auto* buf = static_cast<uint8_t*>(std::malloc(total_size));
    if (buf == nullptr) {
        std::free(rs);
        return nullptr;
    }

    rs->fd = fd;
    rs->max_record_len = maxRecordLen;
    rs->buffer = buf;
    rs->unconsumed = buf;
    rs->read_end = buf;
    rs->buffer_end = buf + total_size;
    return rs;
}

YASVARA_EXPORT void record_stream_free(RecordStream* rs) {
    if (rs == nullptr) {
        return;
    }
    std::free(rs->buffer);
    std::free(rs);
}

YASVARA_EXPORT int record_stream_get_next(RecordStream* p_rs,
                                          void** p_outRecord,
                                          size_t* p_outRecordLen) {
    if (p_rs == nullptr || p_outRecord == nullptr || p_outRecordLen == nullptr) {
        errno = EINVAL;
        return -1;
    }

    void* record = extract_buffered_record(p_rs, p_outRecordLen);
    if (record != nullptr) {
        *p_outRecord = record;
        return 0;
    }

    if (p_rs->unconsumed == p_rs->buffer && p_rs->read_end == p_rs->buffer_end) {
        errno = EFBIG;
        return -1;
    }

    if (p_rs->unconsumed != p_rs->buffer) {
        const size_t to_move = static_cast<size_t>(p_rs->read_end - p_rs->unconsumed);
        if (to_move > 0) {
            compact_buffer_forward(p_rs->buffer, p_rs->unconsumed, to_move);
        }
        p_rs->read_end = p_rs->buffer + to_move;
        p_rs->unconsumed = p_rs->buffer;
    }

    const ssize_t count_read = read(
        p_rs->fd,
        p_rs->read_end,
        static_cast<size_t>(p_rs->buffer_end - p_rs->read_end));

    if (count_read <= 0) {
        *p_outRecord = nullptr;
        return static_cast<int>(count_read);
    }

    p_rs->read_end += count_read;

    record = extract_buffered_record(p_rs, p_outRecordLen);
    if (record == nullptr) {
        errno = EAGAIN;
        return -1;
    }

    *p_outRecord = record;
    return 0;
}

}  // extern "C"
