/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdint.h>
#include <string.h>

#include <yasvara_hw.h>

int main(void) {
    yasvara_hw_caps_t caps;
    memset(&caps, 0, sizeof(caps));
    yasvara_hw_detect_caps(&caps);

    const uint8_t sample[] = "123456789";
    uint32_t crc = yasvara_hw_crc32c(0, sample, 9);
    if (crc != 0xE3069283u) {
        return 1;
    }

    const uint8_t raw[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    uint8_t hex[8];
    uint8_t dec[4];
    if (yasvara_hw_hex_encode(raw, sizeof(raw), hex, sizeof(hex)) != 8) {
        return 2;
    }
    if (yasvara_hw_hex_decode(hex, sizeof(hex), dec, sizeof(dec)) != 4) {
        return 3;
    }
    if (memcmp(raw, dec, sizeof(raw)) != 0) {
        return 4;
    }

    const uint8_t imsi_bcd[] = {0x08, 0x59, 0x01, 0x01, 0x21, 0x43, 0x65, 0x87, 0x09};
    uint8_t imsi_out[16];
    if (yasvara_hw_bcd_imsi(imsi_bcd, sizeof(imsi_bcd), imsi_out, sizeof(imsi_out)) != 15) {
        return 5;
    }

    const uint8_t iccid_bcd[] = {0x98, 0x26, 0x01, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0xF3};
    uint8_t iccid_out[20];
    if (yasvara_hw_bcd_iccid(iccid_bcd, sizeof(iccid_bcd), iccid_out, sizeof(iccid_out)) != 19) {
        return 6;
    }

    const uint8_t label_in[] = "  Telkomsel 5G \r\n";
    uint8_t label_out[32];
    if (yasvara_hw_trim_label(label_in, sizeof(label_in) - 1, label_out, sizeof(label_out)) != 12) {
        return 7;
    }

    const char *exts[] = {
        "VK_QCOM_tile_properties",
        "VK_ANDROID_external_memory_android_hardware_buffer",
    };
    yasvara_hw_gpu_caps_t gpu_caps;
    memset(&gpu_caps, 0, sizeof(gpu_caps));
    yasvara_hw_gpu_probe_vk_ext(exts, 2, &gpu_caps);
    if (!yasvara_hw_gpu_has_qcom_tile_ops(&gpu_caps) ||
        !yasvara_hw_gpu_ahb_zerocopy_supported(&gpu_caps) ||
        gpu_caps.portable_fallback) {
        return 8;
    }

    return 0;
}
