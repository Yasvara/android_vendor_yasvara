// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_CHARGING_RS_H_
#define YASVARA_CHARGING_RS_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  uint8_t remove_current_compensation;
  uint8_t reverse_authentication;
  uint8_t fold_panel;
  uint8_t skip_fg_auth;
  uint8_t support_eea_charge;
  uint8_t send_vdm_fe;
  uint8_t is_xuanyuan;
  uint8_t _pad;
  uint32_t fg_key_index;
} YasBsDeviceConfig;

typedef struct {
  uint32_t cmd;
  uint32_t timeout_ms;
} YasBsVdmStep;

void yas_bs_resolve_device_config(const uint8_t *device, size_t device_len,
                                  const uint8_t *product_name, size_t product_len,
                                  const uint8_t *hwc, size_t hwc_len,
                                  YasBsDeviceConfig *out);

int32_t yas_bs_evaluate_eu_model(const uint8_t *product_name, size_t product_len,
                                 const uint8_t *region_charger, size_t region_len);

uint32_t yas_bs_parse_uevent_trigger(const uint8_t *buf, size_t len);
uint32_t yas_bs_parse_real_type(const uint8_t *raw, size_t len);
uint8_t yas_bs_is_valid_xiaomi_svid(const uint8_t *raw, size_t len);

size_t yas_bs_hex_encode(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap);

uint8_t yas_bs_verify_fg_hmac(uint32_t fg_key_index, const uint8_t *random_32,
                              const uint8_t *bq_digest_hex, size_t bq_digest_len,
                              uint8_t *out_expected_32, uint8_t *out_bq_32);

uint8_t yas_bs_verify_pd_hmac(uint32_t seed_idx, const uint8_t *random_16_be,
                              const uint8_t *adapter_id_hex, size_t adapter_id_len,
                              const uint8_t *adapter_auth_hex, size_t adapter_auth_len,
                              uint8_t *out_expected_16, uint8_t *out_adapter_16,
                              uint8_t *out_reverse_16);

uint32_t yas_bs_vdm_step_count(void);
uint8_t yas_bs_get_vdm_step(uint32_t step_idx, YasBsVdmStep *out);
uint32_t yas_bs_vdm_step_action(const YasBsDeviceConfig *cfg, uint32_t step_idx);
void yas_bs_get_pd_seed(uint32_t seed_idx, uint8_t *out_16);

enum {
  YAS_POA_EXIT_INVALID = 0,
  YAS_POA_WAIT_ALARM = 1,
  YAS_POA_REBOOT_NOW = 2,
  YAS_POA_MISSED = 3,
};

int64_t yas_poa_rtc_tm_to_utc_epoch(int32_t sec, int32_t min, int32_t hour,
                                    int32_t mday, int32_t mon, int32_t year_since_1900);
uint32_t yas_poa_evaluate(int64_t alarm_sec, int64_t rtc_sec, int64_t boottime_sec,
                          int64_t *out_wait_sec);

#ifdef __cplusplus
}
#endif

#endif  // YASVARA_CHARGING_RS_H_
