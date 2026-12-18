// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Bit-exact Novatek NT38771 (o10u_nova) SPI frame checksum & payload decoder.
// Zero unaligned dereferences, strict bounds checking on every wire field.

#include "thp_hal_novatek.h"

#include <algorithm>
#include <cstring>
#include <limits>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace thp::hal {
namespace {

inline uint16_t ReadLeU16(const uint8_t* p) {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline int16_t ReadLeI16(const uint8_t* p) {
    int16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline int32_t ReadLeI32(const uint8_t* p) {
    int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint64_t ReadLeU64(const uint8_t* p) {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline void WriteUnalignedPtr(void* dst, const void* ptr_val) {
    std::memcpy(dst, &ptr_val, sizeof(ptr_val));
}

template <typename T>
inline T ReadUnaligned(const void* src) {
    T val{};
    std::memcpy(&val, src, sizeof(val));
    return val;
}

template <typename T>
inline void WriteUnaligned(void* dst, T val) {
    std::memcpy(dst, &val, sizeof(val));
}

inline bool CheckRange(size_t offset, size_t count, size_t total) {
    return offset <= total && count <= (total - offset);
}

inline bool IsValidFrameType(uint8_t frame_type) {
    if (frame_type == 0) {
        return false;
    }
    uint32_t idx = static_cast<uint32_t>(frame_type) - 1U;
    if (idx >= 16U) {
        return false;
    }
    return ((kValidFrameTypeMask >> idx) & 1U) != 0U;
}

}  // namespace

bool VerifyNovatekChecksum(const uint8_t* spi_buf, size_t spi_len,
                           bool* bypassed_out) {
    if (bypassed_out != nullptr) {
        *bypassed_out = false;
    }
    if (spi_buf == nullptr || spi_len < kSpiHeaderSize) {
        return false;
    }

    const uint8_t hdr0 = spi_buf[0x00];
    const uint16_t expected = ReadLeU16(spi_buf + 0x04);
    const int32_t len_u32 = ReadLeI32(spi_buf + 0x08);

    if (len_u32 < 0) {
        return false;
    }

    uint32_t sum = 0;
    if (len_u32 > 0) {
        // len_u32 is count of 32-bit words => len_u32 * 4 bytes = len_u32 * 2 u16 words.
        const size_t byte_count = static_cast<size_t>(len_u32) * 4U;
        if (!CheckRange(kChecksumStartOffset, byte_count, spi_len)) {
            return false;
        }
        const size_t word_count = static_cast<size_t>(len_u32) * 2U;
        const uint8_t* p = spi_buf + kChecksumStartOffset;
        size_t i = 0;
#if defined(__aarch64__)
        uint32x4_t acc = vdupq_n_u32(0);
        for (; i + 8U <= word_count; i += 8U) {
            uint16_t tmp[8];
            std::memcpy(tmp, p + i * 2U, sizeof(tmp));
            acc = vpadalq_u16(acc, vld1q_u16(tmp));
        }
        sum += vaddvq_u32(acc);
#endif
        for (; i < word_count; ++i) {
            sum += static_cast<uint32_t>(ReadLeU16(p + i * 2U));
        }
    }

    const uint16_t computed =
        static_cast<uint16_t>((0U - sum) & 0xFFFFU);
    if (computed == expected) {
        return true;
    }
    if (hdr0 == kChecksumBypassMagic) {
        if (bypassed_out != nullptr) {
            *bypassed_out = true;
        }
        return true;
    }
    return false;
}

DecodeStatus DecodeNovatekSpiFrame(const uint8_t* spi_buf, size_t spi_len,
                                   const hal_dims_t& dims,
                                   NovatekDecodedFrame& out) {
    if (spi_buf == nullptr) {
        return DecodeStatus::kInvalidArgs;
    }
    if (spi_len < kSpiHeaderSize) {
        return DecodeStatus::kBufferTooShort;
    }

    // Validate dimensions against static buffer capacities.
    if (dims.hal_row_num == 0 || dims.hal_col_num == 0 ||
        dims.hal_node_num <= 0 || dims.hal_snode_num < 0 ||
        dims.hal_nnode_num < 0) {
        return DecodeStatus::kInvalidDimensions;
    }
    const size_t rows = dims.hal_row_num;
    const size_t cols = dims.hal_col_num;
    const size_t node_num = static_cast<size_t>(dims.hal_node_num);
    const size_t snode_num = static_cast<size_t>(dims.hal_snode_num);
    const size_t nnode_num = static_cast<size_t>(dims.hal_nnode_num);

    if (rows > kNovaRows || cols > kNovaCols ||
        node_num != rows * cols || node_num > kNovaMutualNodes ||
        snode_num > kNovaSelfNodes || nnode_num > kNovaNoiseNodes) {
        return DecodeStatus::kInvalidDimensions;
    }

    bool bypassed = false;
    if (!VerifyNovatekChecksum(spi_buf, spi_len, &bypassed)) {
        return DecodeStatus::kChecksumMismatch;
    }

    // Clear decoded payload state (preserving kernel wrapper timestamps if pre-filled).
    const uint64_t saved_sec = out.ts_sec;
    const uint64_t saved_nsec = out.ts_nsec;
    const uint64_t saved_meta = out.frame_meta;
    out = NovatekDecodedFrame{};
    out.ts_sec = saved_sec;
    out.ts_nsec = saved_nsec;
    out.checksum_bypassed = bypassed;

    // 64-byte SPI header verbatim copy.
    std::memcpy(out.spi_hdr, spi_buf, kSpiHeaderSize);
    out.frame_type = spi_buf[0x38];
    out.status_len = spi_buf[0x3B];
    out.ext_len = ReadLeU16(spi_buf + 0x3C);
    out.is_valid_type = IsValidFrameType(out.frame_type);
    out.is_mode_4 = (spi_buf[0x18] == 0x04);
    if (out.frame_type == kFrameTypeNormal) {
        out.frame_meta = saved_meta;
    }

    // Stylus frames (0x1D) are not active on o10u_nova (stylus_en = 0).
    if (out.frame_type == kFrameTypeStylus) {
        return DecodeStatus::kOk;
    }

    size_t pos = kSpiHeaderSize;

    // 1. Mutual-cap matrix (702 x int16 LE = 1404 B at spi_buf + 0x40).
    const size_t mutual_bytes = node_num * sizeof(int16_t);
    if (!CheckRange(pos, mutual_bytes, spi_len)) {
        return DecodeStatus::kBoundsOverflow;
    }
    std::memcpy(out.mutual_raw, spi_buf + pos, mutual_bytes);
    out.mutual_count = node_num;

    // Unpack into 18x40 NEON-padded row buffer, explicitly zeroing col 39 (and any tail).
    std::memset(out.mutual_padded, 0, sizeof(out.mutual_padded));
    for (size_t r = 0; r < rows; ++r) {
        const size_t src_off = pos + r * cols * sizeof(int16_t);
        int16_t* dst_row = out.mutual_padded + r * kNovaColsPadded;
        std::memcpy(dst_row, spi_buf + src_off, cols * sizeof(int16_t));
        // Explicitly zero NEON padding column(s).
        for (size_t c = cols; c < kNovaColsPadded; ++c) {
            dst_row[c] = 0;
        }
    }
    pos += mutual_bytes;

    // 2. Self-cap array (only present for frame_type == 0x01; 57 x int16 LE = 114 B at spi_buf + 0x5BC).
    if (out.frame_type == kFrameTypeNormal) {
        const size_t self_bytes = snode_num * sizeof(int16_t);
        if (!CheckRange(pos, self_bytes, spi_len)) {
            return DecodeStatus::kBoundsOverflow;
        }
        if (self_bytes > 0) {
            std::memcpy(out.self_cap, spi_buf + pos, self_bytes);
        }
        out.self_count = snode_num;
        pos += self_bytes;
    }

    // 3. Status / reserved bytes (at spi_buf + 0x62E for normal frame, length = status_len <= 255).
    if (out.status_len > 0) {
        if (!CheckRange(pos, out.status_len, spi_len)) {
            return DecodeStatus::kBoundsOverflow;
        }
        std::memcpy(out.status_buf, spi_buf + pos, out.status_len);
        pos += out.status_len;
    }

    // 4. Extended block.
    if (out.frame_type == kFrameTypeNormal) {
        if (out.ext_len > 0) {
            // Sub-header: u16 + i16 sub_len
            if (!CheckRange(pos, 4U, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            out.ext_sub_hdr = ReadLeU16(spi_buf + pos);
            out.ext_sub_len = ReadLeI16(spi_buf + pos + 2U);
            pos += 4U;

            if (out.ext_sub_len < 0) {
                return DecodeStatus::kBoundsOverflow;
            }
            const size_t sub_copy = std::min(static_cast<size_t>(out.ext_sub_len),
                                             kMaxExtSubBytes);
            if (!CheckRange(pos, sub_copy, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            if (sub_copy > 0) {
                std::memcpy(out.ext_sub_buf, spi_buf + pos, sub_copy);
            }
            out.ext_sub_copied = sub_copy;
            pos += sub_copy;

            // Fixed 43-byte (0x2B) telemetry block.
            if (!CheckRange(pos, kExtTelemetryWireBytes, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            const uint8_t* base = spi_buf + pos;
            out.ext_telemetry[0] = base[0x00];
            out.ext_telemetry[1] = base[0x01];
            // Byte base[0x02] is intentionally skipped per stock layout (+0xAA left 0).
            std::memcpy(out.ext_telemetry + 3, base + 0x03, 0x26);  // +0x03..+0x28 -> +0xAB..+0xD0
            out.nnode_cnt = ReadLeI16(base + 0x29);
            pos += kExtTelemetryWireBytes;

            // Dynamic noise / nnode array (max 156 x int16 LE).
            if (out.nnode_cnt < 0 ||
                static_cast<size_t>(out.nnode_cnt) > nnode_num) {
                return DecodeStatus::kBoundsOverflow;
            }
            const size_t nnode_bytes =
                static_cast<size_t>(out.nnode_cnt) * sizeof(int16_t);
            if (!CheckRange(pos, nnode_bytes, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            if (nnode_bytes > 0) {
                std::memcpy(out.nnode_buf, spi_buf + pos, nnode_bytes);
                pos += nnode_bytes;
            }

            // Secondary self-cap count & array (max 57 x int16 LE).
            if (!CheckRange(pos, sizeof(int16_t), spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            out.snode2_cnt = ReadLeI16(spi_buf + pos);
            pos += sizeof(int16_t);

            if (out.snode2_cnt < 0 ||
                static_cast<size_t>(out.snode2_cnt) > snode_num) {
                return DecodeStatus::kBoundsOverflow;
            }
            const size_t snode2_bytes =
                static_cast<size_t>(out.snode2_cnt) * sizeof(int16_t);
            if (!CheckRange(pos, snode2_bytes, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            if (snode2_bytes > 0) {
                std::memcpy(out.snode2_buf, spi_buf + pos, snode2_bytes);
                pos += snode2_bytes;
            }

            // 2-byte gap + 16-byte footer + int16 tail_len.
            const size_t footer_hdr_bytes =
                kExtFooterGapBytes + kExtFooterBytes + sizeof(int16_t);
            if (!CheckRange(pos, footer_hdr_bytes, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            pos += kExtFooterGapBytes;
            out.ext_footer[0] = ReadLeU64(spi_buf + pos);
            out.ext_footer[1] = ReadLeU64(spi_buf + pos + 8U);
            pos += kExtFooterBytes;

            out.tail_len = ReadLeI16(spi_buf + pos);
            pos += sizeof(int16_t);

            if (out.tail_len < 0 ||
                static_cast<size_t>(out.tail_len) > kMaxTailBytes) {
                return DecodeStatus::kBoundsOverflow;
            }
            if (out.tail_len > 0) {
                const size_t tail_bytes = static_cast<size_t>(out.tail_len);
                if (!CheckRange(pos, tail_bytes, spi_len)) {
                    return DecodeStatus::kBoundsOverflow;
                }
                std::memcpy(out.tail_buf, spi_buf + pos, tail_bytes);
            }
            out.has_extended = true;
        }
    } else {
        // Non-0x01, non-0x1D short extended fields.
        if (out.ext_len >= 4U) {
            if (!CheckRange(pos, 4U, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            out.ext_sub_hdr = ReadLeU16(spi_buf + pos);
            out.ext_sub_len = ReadLeI16(spi_buf + pos + 2U);
            pos += 4U;
        }
        if (out.ext_len >= 11U) {
            if (!CheckRange(pos, 7U, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            std::memcpy(out.ext_telemetry, spi_buf + pos, 7U);
        }
    }

    return DecodeStatus::kOk;
}

DecodeStatus DecodeNovatekTpFrame(const uint8_t* tp_frame, size_t tp_frame_len,
                                  const hal_dims_t& dims,
                                  NovatekDecodedFrame& out) {
    if (tp_frame == nullptr) {
        return DecodeStatus::kInvalidArgs;
    }
    if (tp_frame_len < kKernelWrapperSize + kSpiHeaderSize) {
        return DecodeStatus::kBufferTooShort;
    }

    // Kernel 24-byte wrapper header (3 x uint64_t LE).
    out.ts_sec = ReadLeU64(tp_frame + 0x00);
    out.ts_nsec = ReadLeU64(tp_frame + 0x08);
    out.frame_meta = ReadLeU64(tp_frame + 0x10);

    return DecodeNovatekSpiFrame(tp_frame + kKernelWrapperSize,
                                 tp_frame_len - kKernelWrapperSize,
                                 dims, out);
}

DecodeStatus DecodeNovatekSpiFrameToSlot(thp_decoded_frame_t* out_frame,
                                         const uint8_t* spi_buf,
                                         size_t spi_len,
                                         const hal_dims_t& dims) {
    if (out_frame == nullptr || spi_buf == nullptr) {
        return DecodeStatus::kInvalidArgs;
    }
    if (spi_len < kSpiHeaderSize) {
        return DecodeStatus::kBufferTooShort;
    }

    if (dims.hal_row_num == 0 || dims.hal_col_num == 0 ||
        dims.hal_node_num <= 0 || dims.hal_snode_num < 0 ||
        dims.hal_nnode_num < 0) {
        return DecodeStatus::kInvalidDimensions;
    }
    const size_t rows = dims.hal_row_num;
    const size_t cols = dims.hal_col_num;
    const size_t node_num = static_cast<size_t>(dims.hal_node_num);
    const size_t snode_num = static_cast<size_t>(dims.hal_snode_num);
    const size_t nnode_num = static_cast<size_t>(dims.hal_nnode_num);

    if (rows > kNovaRows || cols > kNovaCols ||
        node_num != rows * cols || node_num > kNovaMutualNodes ||
        snode_num > kNovaSelfNodes || nnode_num > kNovaNoiseNodes) {
        return DecodeStatus::kInvalidDimensions;
    }

    if (!VerifyNovatekChecksum(spi_buf, spi_len, nullptr)) {
        return DecodeStatus::kChecksumMismatch;
    }

    // 64-byte SPI header verbatim copy.
    std::memcpy(out_frame->spi_hdr, spi_buf, kSpiHeaderSize);
    const uint8_t frame_type = spi_buf[0x38];
    const uint8_t status_len = spi_buf[0x3B];
    const uint16_t ext_len = ReadLeU16(spi_buf + 0x3C);

    WriteUnaligned(&out_frame->stylus_magic, static_cast<uint16_t>(0));
    out_frame->is_valid_type = IsValidFrameType(frame_type) ? 1U : 0U;
    out_frame->is_mode_4 = (spi_buf[0x18] == 0x04) ? 1U : 0U;

    // Reset extended-block lengths/metadata up front so non-extended frames
    // never expose stale values from a prior frame.
    auto reset_ext_fields = [&]() {
        WriteUnaligned(&out_frame->ext_sub_hdr, static_cast<uint16_t>(0));
        WriteUnaligned(&out_frame->ext_sub_len, static_cast<int16_t>(0));
        std::memset(out_frame->ext_telemetry, 0, sizeof(out_frame->ext_telemetry));
        WriteUnaligned(&out_frame->nnode_cnt, static_cast<int16_t>(0));
        WriteUnaligned(&out_frame->snode2_cnt, static_cast<int16_t>(0));
        std::memset(out_frame->ext_footer, 0, sizeof(out_frame->ext_footer));
        WriteUnaligned(&out_frame->tail_len, static_cast<int16_t>(0));
    };

    if (frame_type == kFrameTypeStylus) {
        reset_ext_fields();
        return DecodeStatus::kOk;
    }

    size_t pos = kSpiHeaderSize;

    // 1. Mutual-cap matrix directly into out_frame->mutual_buf.
    const size_t mutual_bytes = node_num * sizeof(int16_t);
    if (!CheckRange(pos, mutual_bytes, spi_len)) {
        return DecodeStatus::kBoundsOverflow;
    }
    auto* mutual_ptr = ReadUnaligned<int16_t*>(&out_frame->mutual_buf);
    if (mutual_ptr != nullptr && mutual_bytes > 0) {
        std::memcpy(mutual_ptr, spi_buf + pos, mutual_bytes);
    }
    pos += mutual_bytes;

    // 2. Self-cap array (only present for frame_type == 0x01).
    if (frame_type == kFrameTypeNormal) {
        const size_t self_bytes = snode_num * sizeof(int16_t);
        if (!CheckRange(pos, self_bytes, spi_len)) {
            return DecodeStatus::kBoundsOverflow;
        }
        auto* self_ptr = ReadUnaligned<int16_t*>(&out_frame->self_buf);
        if (self_ptr != nullptr && self_bytes > 0) {
            std::memcpy(self_ptr, spi_buf + pos, self_bytes);
        }
        pos += self_bytes;
    }

    // 3. Status / reserved bytes directly into out_frame->status_buf.
    if (status_len > 0) {
        if (!CheckRange(pos, status_len, spi_len)) {
            return DecodeStatus::kBoundsOverflow;
        }
        auto* status_ptr = ReadUnaligned<uint8_t*>(&out_frame->status_buf);
        if (status_ptr != nullptr) {
            std::memcpy(status_ptr, spi_buf + pos, status_len);
        }
        pos += status_len;
    }

    // 4. Extended block.
    if (frame_type == kFrameTypeNormal) {
        if (ext_len > 0) {
            if (!CheckRange(pos, 4U, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            const uint16_t ext_sub_hdr = ReadLeU16(spi_buf + pos);
            const int16_t ext_sub_len = ReadLeI16(spi_buf + pos + 2U);
            pos += 4U;

            if (ext_sub_len < 0) {
                return DecodeStatus::kBoundsOverflow;
            }
            const size_t sub_copy = std::min(static_cast<size_t>(ext_sub_len),
                                             kMaxExtSubBytes);
            if (!CheckRange(pos, sub_copy, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            WriteUnaligned(&out_frame->ext_sub_hdr, ext_sub_hdr);
            WriteUnaligned(&out_frame->ext_sub_len, ext_sub_len);
            auto* sub_ptr = ReadUnaligned<uint8_t*>(&out_frame->ext_sub_buf);
            if (sub_ptr == nullptr) {
                sub_ptr = out_frame->inline_scratch;
                WriteUnalignedPtr(&out_frame->ext_sub_buf, sub_ptr);
            }
            if (sub_copy > 0) {
                std::memcpy(sub_ptr, spi_buf + pos, sub_copy);
            }
            pos += sub_copy;

            // Fixed 43-byte (0x2B) telemetry block.
            if (!CheckRange(pos, kExtTelemetryWireBytes, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            const uint8_t* base = spi_buf + pos;
            std::memset(out_frame->ext_telemetry, 0, sizeof(out_frame->ext_telemetry));
            out_frame->ext_telemetry[0] = base[0x00];
            out_frame->ext_telemetry[1] = base[0x01];
            // Byte base[0x02] is intentionally skipped per stock layout (+0xAA left 0).
            std::memcpy(out_frame->ext_telemetry + 3, base + 0x03, 0x26);
            const int16_t nnode_cnt = ReadLeI16(base + 0x29);
            pos += kExtTelemetryWireBytes;

            if (nnode_cnt < 0 || static_cast<size_t>(nnode_cnt) > nnode_num) {
                return DecodeStatus::kBoundsOverflow;
            }
            const size_t nnode_bytes =
                static_cast<size_t>(nnode_cnt) * sizeof(int16_t);
            if (!CheckRange(pos, nnode_bytes, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            WriteUnaligned(&out_frame->nnode_cnt, nnode_cnt);
            auto* nnode_ptr = ReadUnaligned<int16_t*>(&out_frame->nnode_buf);
            if (nnode_ptr != nullptr && nnode_bytes > 0) {
                std::memcpy(nnode_ptr, spi_buf + pos, nnode_bytes);
            }
            pos += nnode_bytes;

            // Secondary self-cap count & array.
            if (!CheckRange(pos, sizeof(int16_t), spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            const int16_t snode2_cnt = ReadLeI16(spi_buf + pos);
            pos += sizeof(int16_t);

            if (snode2_cnt < 0 || static_cast<size_t>(snode2_cnt) > snode_num) {
                return DecodeStatus::kBoundsOverflow;
            }
            const size_t snode2_bytes =
                static_cast<size_t>(snode2_cnt) * sizeof(int16_t);
            if (!CheckRange(pos, snode2_bytes, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            WriteUnaligned(&out_frame->snode2_cnt, snode2_cnt);
            auto* snode2_ptr = ReadUnaligned<int16_t*>(&out_frame->snode2_buf);
            if (snode2_ptr != nullptr && snode2_bytes > 0) {
                std::memcpy(snode2_ptr, spi_buf + pos, snode2_bytes);
            }
            pos += snode2_bytes;

            // 2-byte gap + 16-byte footer + int16 tail_len.
            const size_t footer_hdr_bytes =
                kExtFooterGapBytes + kExtFooterBytes + sizeof(int16_t);
            if (!CheckRange(pos, footer_hdr_bytes, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            pos += kExtFooterGapBytes;
            std::memcpy(out_frame->ext_footer, spi_buf + pos, kExtFooterBytes);
            pos += kExtFooterBytes;

            const int16_t tail_len = ReadLeI16(spi_buf + pos);
            pos += sizeof(int16_t);

            if (tail_len < 0 || static_cast<size_t>(tail_len) > kMaxTailBytes) {
                return DecodeStatus::kBoundsOverflow;
            }
            const size_t tail_bytes = static_cast<size_t>(tail_len);
            if (!CheckRange(pos, tail_bytes, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            WriteUnaligned(&out_frame->tail_len, tail_len);
            auto* tail_ptr = ReadUnaligned<uint8_t*>(&out_frame->tail_buf);
            if (tail_ptr != nullptr && tail_bytes > 0) {
                std::memcpy(tail_ptr, spi_buf + pos, tail_bytes);
            }
        } else {
            reset_ext_fields();
        }
    } else {
        reset_ext_fields();
        if (ext_len >= 4U) {
            if (!CheckRange(pos, 4U, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            WriteUnaligned(&out_frame->ext_sub_hdr, ReadLeU16(spi_buf + pos));
            WriteUnaligned(&out_frame->ext_sub_len, ReadLeI16(spi_buf + pos + 2U));
            pos += 4U;
        }
        if (ext_len >= 11U) {
            if (!CheckRange(pos, 7U, spi_len)) {
                return DecodeStatus::kBoundsOverflow;
            }
            std::memcpy(out_frame->ext_telemetry, spi_buf + pos, 7U);
        }
    }

    return DecodeStatus::kOk;
}

}  // namespace thp::hal

// ============================================================================
// Stock C ABI Bridge: novatek_decode_frame_data_core
// ============================================================================

extern "C" int novatek_decode_frame_data_core(thp_decoded_frame_t* out_frame,
                                              const uint8_t* spi_buf,
                                              const hal_dims_t* dims) {
    if (out_frame == nullptr || spi_buf == nullptr || dims == nullptr) {
        return 0;
    }
    const size_t max_spi_len = kTpFrameSize - kKernelWrapperSize;
    return thp::hal::DecodeNovatekSpiFrameToSlot(out_frame, spi_buf,
                                                 max_spi_len, *dims) ==
                   thp::hal::DecodeStatus::kOk
               ? 1
               : 0;
}
