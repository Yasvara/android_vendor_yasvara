// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Unsolicited indication kind discriminants (must match Rust IndicationKind)
#define YASVARA_IND_NONE 0
#define YASVARA_IND_RADIO_STATE_CHANGED 1
#define YASVARA_IND_SIM_STATUS_CHANGED 2
#define YASVARA_IND_NETWORK_STATE_CHANGED 3
#define YASVARA_IND_SIGNAL_STRENGTH_CHANGED 4
#define YASVARA_IND_DATA_CALL_LIST_CHANGED 5
#define YASVARA_IND_CALL_STATE_CHANGED 6
#define YASVARA_IND_NEW_SMS 7
#define YASVARA_IND_SIM_SLOT_STATUS_CHANGED 8
#define YASVARA_IND_UICC_APPLICATIONS_ENABLEMENT_CHANGED 9
#define YASVARA_IND_MODEM_RESET 10
#define YASVARA_IND_USSD 11
#define YASVARA_IND_LINK_CAPACITY_ESTIMATE_CHANGED 12

#define YASVARA_MAX_DATA_CALLS 20
#define YASVARA_MAX_VOICE_CALLS 7
#define YASVARA_MAX_CARD_APPS 8

typedef struct YasvaraRildIndication {
    int32_t kind;
    int32_t slot;
    int32_t arg0;
    int32_t arg1;
} YasvaraRildIndication;

typedef struct YasvaraRildDataCall {
    int32_t cid;
    int32_t slot;
    int32_t active;
    int32_t mtu_v4;
    int32_t mtu_v6;
    char ifname[32];
} YasvaraRildDataCall;

typedef struct YasvaraRildDataCallNetInfo {
    int32_t cid;
    int32_t mtu_v4;
    int32_t mtu_v6;
    uint8_t prefix_v4;
    uint8_t prefix_v6;
    char ipv4_addr[32];
    char ipv6_addr[64];
    char gateway_v4[32];
    char gateway_v6[64];
    char dns_v4[64];
    char dns_v6[128];
    char pcscf_v4[256];
    char pcscf_v6[512];
} YasvaraRildDataCallNetInfo;

typedef struct YasvaraRildVoiceCall {
    int32_t index;
    int32_t state;
    int32_t is_mt;
    int32_t is_emergency;
    char number[64];
} YasvaraRildVoiceCall;

typedef struct YasvaraRildSimApp {
    int32_t app_type;
    int32_t app_state;
    int32_t pin1_state;
    int32_t pin2_state;
    char aid_ptr[64];
    char app_label[64];
} YasvaraRildSimApp;

typedef struct YasvaraRildCardStatus {
    int32_t card_state;
    int32_t universal_pin_state;
    int32_t gsm_umts_app_index;
    int32_t cdma_app_index;
    int32_t ims_app_index;
    int32_t num_apps;
    YasvaraRildSimApp apps[YASVARA_MAX_CARD_APPS];
    char atr[128];
    char iccid[32];
    char eid[64];
} YasvaraRildCardStatus;

typedef struct YasvaraRildSignal {
    int32_t gsm_rssi;
    int32_t wcdma_rssi;
    int32_t wcdma_ecio;
    int32_t lte_rssi;
    int32_t lte_rsrp;
    int32_t lte_rsrq;
    int32_t lte_rssnr;
    int32_t nr5g_rsrp;
    int32_t nr5g_rsrq;
    int32_t nr5g_snr;
} YasvaraRildSignal;

typedef struct YasvaraNetworkOperator {
    char alpha_long[64];
    char alpha_short[32];
    char numeric[16];
    int32_t status;
    int32_t rat;
} YasvaraNetworkOperator;

typedef struct YasvaraRildCaScell {
    int32_t pci;
    int32_t earfcn;
    int32_t bandwidth_khz;
    int32_t activated;
} YasvaraRildCaScell;

typedef struct YasvaraRildAbiSizes {
    uint32_t indication;
    uint32_t data_call;
    uint32_t data_call_net_info;
    uint32_t voice_call;
    uint32_t sim_app;
    uint32_t card_status;
    uint32_t signal;
    uint32_t network_operator;
    uint32_t phonebook_capacity;
    uint32_t call_forward_info;
    uint32_t ca_scell;
} YasvaraRildAbiSizes;

// Core lifecycle & QRTR event loop
int32_t yasvara_rild_init(void);
int32_t yasvara_rild_poll_once(int32_t timeout_ms);
int32_t yasvara_rild_poll_events(int32_t timeout_ms);
void yasvara_rild_register_data_call_callback(void (*cb)(int32_t));
void yasvara_rild_shutdown_notify(void);
void yasvara_rild_get_abi_sizes(YasvaraRildAbiSizes* out_sizes);
int32_t yasvara_rild_pop_indication(YasvaraRildIndication* out_ind);
uint32_t yasvara_rild_indication_dropped_count(void);

// IRadioModem / IRadioSim / IRadioConfig FFI
int32_t yasvara_rild_set_radio_power(int32_t slot, int32_t on);
int32_t yasvara_rild_get_radio_state(int32_t slot);
int32_t yasvara_rild_get_sim_card_state(int32_t slot);
int32_t yasvara_rild_get_num_slots(void);
int32_t yasvara_rild_get_card_status(int32_t slot, YasvaraRildCardStatus* out_status);
int32_t yasvara_rild_get_imsi(int32_t slot, const char* aid, char* out_imsi, int32_t max_len);
int32_t yasvara_rild_icc_io(int32_t slot,
                            int32_t command,
                            int32_t file_id,
                            const char* path,
                            int32_t p1,
                            int32_t p2,
                            int32_t p3,
                            const char* data_hex,
                            const char* aid,
                            int32_t* out_sw1,
                            int32_t* out_sw2,
                            char* out_resp_hex,
                            int32_t max_len);
int32_t yasvara_rild_supply_icc_pin(int32_t slot,
                                    const char* pin,
                                    const char* aid,
                                    int32_t* out_retries);
int32_t yasvara_rild_get_imei(int32_t slot,
                              char* out_imei,
                              int32_t imei_len,
                              char* out_imeisv,
                              int32_t imeisv_len,
                              char* out_esn,
                              int32_t esn_len,
                              char* out_meid,
                              int32_t meid_len);
int32_t yasvara_rild_get_baseband_version(int32_t slot, char* out_ver, int32_t max_len);
int32_t yasvara_rild_get_slot_status(int32_t slot,
                                     int32_t* out_card_state,
                                     int32_t* out_logical_slot,
                                     int32_t* out_port_active,
                                     char* out_iccid,
                                     int32_t iccid_len,
                                     char* out_atr,
                                     int32_t atr_len,
                                     char* out_eid,
                                     int32_t eid_len);
int32_t yasvara_rild_enable_uicc_applications(int32_t slot, int32_t enable);
int32_t yasvara_rild_are_uicc_applications_enabled(int32_t slot);
int32_t yasvara_rild_set_sim_card_power(int32_t slot, int32_t power_state);
int32_t yasvara_rild_set_sim_slots_mapping(const int32_t* physical_slots, int32_t count);
int32_t yasvara_rild_set_preferred_data_modem(int32_t modem_id);

// IRadioNetwork / IRadioData FFI
int32_t yasvara_rild_get_reg_state(int32_t slot,
                                   int32_t* out_voice,
                                   int32_t* out_data,
                                   int32_t* out_rat);
int32_t yasvara_rild_get_signal(int32_t slot, int32_t* out_lte_rsrp, int32_t* out_nr_rsrp);
int32_t yasvara_rild_get_signal_ex(int32_t slot, YasvaraRildSignal* out_signal);
int32_t yasvara_rild_get_ims_reg_state(int32_t slot,
                                       int32_t* out_registered,
                                       int32_t* out_rat_family);
int32_t yasvara_rild_get_operator(int32_t slot,
                                  char* out_long,
                                  int32_t long_len,
                                  char* out_short,
                                  int32_t short_len,
                                  char* out_numeric,
                                  int32_t num_len);
int32_t yasvara_rild_get_allowed_network_types(int32_t slot, int32_t* out_bitmap);
int32_t yasvara_rild_set_allowed_network_types(int32_t slot, int32_t bitmap);
int32_t yasvara_rild_get_nr_dc_enabled(int32_t slot);
int32_t yasvara_rild_set_nr_dc_state(int32_t slot, int32_t enable);
int32_t yasvara_rild_get_network_selection_mode(int32_t slot, int32_t* out_manual);
int32_t yasvara_rild_set_network_selection_automatic(int32_t slot);
int32_t yasvara_rild_set_network_selection_manual(int32_t slot,
                                                  const char* operator_numeric,
                                                  int32_t ran);
int32_t yasvara_rild_perform_network_scan(uint32_t slot,
                                          YasvaraNetworkOperator* out_ops,
                                          uint32_t max_ops,
                                          uint32_t* out_count);
int32_t yasvara_rild_get_cell_identity(int32_t slot,
                                       char* out_plmn,
                                       int32_t plmn_len,
                                       int32_t* out_tac,
                                       int64_t* out_cid,
                                       int32_t* out_endc,
                                       int32_t* out_dcnr);

int32_t yasvara_rild_get_cell_rf_info(int32_t slot,
                                      int32_t* out_pci,
                                      int32_t* out_channel);

int32_t yasvara_rild_get_nr_rf_info(int32_t slot,
                                    int32_t* out_nr_arfcn,
                                    int32_t* out_nr_bw_khz);

int32_t yasvara_rild_get_active_internet_cid(int32_t slot);

int32_t yasvara_rild_get_cell_bandwidth_and_ca(int32_t slot,
                                               int32_t* out_bandwidth_khz,
                                               int32_t* out_lte_ca_active,
                                               YasvaraRildCaScell* out_scells,
                                               int32_t max_scells,
                                               int32_t* out_scell_count);

int32_t yasvara_rild_get_lte_vops_supported(int32_t slot);
int32_t yasvara_rild_set_link_capacity_criteria(int32_t slot,
                                                int32_t hysteresis_ms,
                                                int32_t hysteresis_dl_kbps,
                                                int32_t hysteresis_ul_kbps);
int32_t yasvara_rild_setup_data_call(int32_t slot,
                                     const char* apn,
                                     int32_t mtu_v4,
                                     int32_t mtu_v6);
int32_t yasvara_rild_setup_data_call_ex(int32_t slot,
                                        const char* apn,
                                        int32_t protocol,
                                        int32_t auth_type,
                                        const char* user,
                                        const char* password,
                                        int32_t profile_id,
                                        int32_t mtu_v4,
                                        int32_t mtu_v6);
int32_t yasvara_rild_setup_data_call_v2(int32_t slot,
                                        const char* apn,
                                        int32_t protocol,
                                        int32_t auth_type,
                                        const char* user,
                                        const char* password,
                                        int32_t profile_id,
                                        int32_t mtu_v4,
                                        int32_t mtu_v6,
                                        int32_t* out_fail_cause);
int32_t yasvara_rild_set_initial_attach_apn(int32_t slot,
                                            const char* apn,
                                            int32_t protocol,
                                            int32_t auth_type,
                                            const char* user,
                                            const char* password,
                                            int32_t profile_id);
int32_t yasvara_rild_deactivate_data_call(int32_t cid);
int32_t yasvara_rild_deactivate_data_call_for_slot(int32_t slot, int32_t cid);
int32_t yasvara_rild_cleanup_slot_data_calls(int32_t slot);
int32_t yasvara_rild_get_last_data_call_fail_cause(int32_t slot);
int32_t yasvara_rild_active_data_calls(void);
int32_t yasvara_rild_get_data_calls(int32_t slot,
                                    YasvaraRildDataCall* out_calls,
                                    int32_t max_calls);
int32_t yasvara_rild_get_data_call_net_info(int32_t cid, YasvaraRildDataCallNetInfo* out_info);
int32_t yasvara_rild_set_data_allowed(int32_t slot, bool allowed);
int32_t yasvara_rild_set_user_data_enabled(int32_t slot, bool enabled);
int32_t yasvara_rild_set_user_data_roaming_enabled(int32_t slot, bool enabled);
int32_t yasvara_rild_allocate_pdu_session_id(int32_t slot, int32_t* out_id);
int32_t yasvara_rild_release_pdu_session_id(int32_t slot, int32_t id);
int32_t yasvara_rild_get_slicing_config(int32_t slot);
int32_t yasvara_rild_set_data_throttling(int32_t slot, int32_t action, int64_t duration_ms);
int32_t yasvara_rild_start_keepalive(int32_t slot,
                                     int32_t cid,
                                     int32_t ka_type,
                                     const uint8_t* src_addr,
                                     int32_t src_addr_len,
                                     int32_t src_port,
                                     const uint8_t* dst_addr,
                                     int32_t dst_addr_len,
                                     int32_t dst_port,
                                     int32_t interval_ms,
                                     int32_t* out_handle,
                                     int32_t* out_code);
int32_t yasvara_rild_stop_keepalive(int32_t slot, int32_t handle);
int32_t yasvara_rild_set_indication_filter(int32_t slot, int32_t filter);
int32_t yasvara_rild_is_roaming(int32_t slot);

// IRadioVoice / IRadioMessaging FFI
int32_t yasvara_rild_voice_dial(int32_t slot, const char* number);
int32_t yasvara_rild_voice_answer(int32_t slot, int32_t call_index);
int32_t yasvara_rild_voice_hangup(int32_t slot, int32_t call_index);
int32_t yasvara_rild_voice_reject(int32_t slot, int32_t call_index);
int32_t yasvara_rild_voice_dtmf(int32_t slot, int32_t call_index, uint8_t digit, int32_t start);
int32_t yasvara_rild_voice_manage_calls(int32_t slot, int32_t sups_type, int32_t call_index);
int32_t yasvara_rild_voice_set_mute(int32_t slot, int32_t muted);
int32_t yasvara_rild_voice_get_mute(int32_t slot);
int32_t yasvara_rild_get_voice_calls(int32_t slot,
                                     YasvaraRildVoiceCall* out_calls,
                                     int32_t max_calls);
int32_t yasvara_rild_send_ussd(int32_t slot, const char* ussd);
int32_t yasvara_rild_cancel_ussd(int32_t slot);
int32_t yasvara_rild_pop_ussd(int32_t slot,
                              int32_t* out_mode_type,
                              char* out_msg,
                              int32_t max_len);
int32_t yasvara_rild_sms_send(int32_t slot, const char* smsc_pdu, const char* pdu);
int32_t yasvara_rild_sms_send_ex(int32_t slot,
                                 const char* smsc_pdu,
                                 const char* pdu,
                                 int32_t* out_message_ref,
                                 int32_t* out_error_code);
int32_t yasvara_rild_sms_send_expect_more_ex(int32_t slot,
                                             const char* smsc_pdu,
                                             const char* pdu,
                                             int32_t* out_message_ref,
                                             int32_t* out_error_code);
int32_t yasvara_rild_send_ims_sms(int32_t slot,
                                  const char* smsc_pdu,
                                  const char* pdu,
                                  bool retry,
                                  int32_t msg_ref,
                                  int32_t* out_ref,
                                  int32_t* out_err_code);
int32_t yasvara_rild_get_smsc_address(int32_t slot, char* out_smsc, int32_t max_len);
int32_t yasvara_rild_set_smsc_address(int32_t slot, const char* smsc);
int32_t yasvara_rild_pop_sms_pdu(int32_t slot, uint8_t* out_pdu, int32_t max_len);
int32_t yasvara_rild_sms_ack(int32_t slot, int32_t success, int32_t fail_cause);
int32_t yasvara_rild_is_emergency_number(const char* number);


typedef struct YasvaraPhonebookCapacity {
    int32_t max_adn;
    int32_t used_adn;
    int32_t max_email;
    int32_t used_email;
    int32_t max_anr;
    int32_t used_anr;
    int32_t max_name_len;
    int32_t max_number_len;
    int32_t max_email_len;
    int32_t max_anr_len;
} YasvaraPhonebookCapacity;

typedef struct YasvaraCallForwardInfo {
    int32_t status;
    int32_t reason;
    int32_t service_class;
    int32_t toa;
    int32_t time_seconds;
    char number[64];
} YasvaraCallForwardInfo;

// Gap 1: SIM PIN / PUK / Facility Lock
int32_t yasvara_rild_supply_icc_pin2(int32_t slot, const char* pin2, const char* aid, int32_t* out_retries);
int32_t yasvara_rild_supply_icc_puk(int32_t slot, const char* puk, const char* new_pin, const char* aid, int32_t* out_retries);
int32_t yasvara_rild_supply_icc_puk2(int32_t slot, const char* puk2, const char* new_pin2, const char* aid, int32_t* out_retries);
int32_t yasvara_rild_change_icc_pin(int32_t slot, const char* old_pin, const char* new_pin, const char* aid, int32_t* out_retries);
int32_t yasvara_rild_change_icc_pin2(int32_t slot, const char* old_pin2, const char* new_pin2, const char* aid, int32_t* out_retries);
int32_t yasvara_rild_get_facility_lock(int32_t slot, const char* facility, const char* password, int32_t service_class, const char* aid, int32_t* out_status);
int32_t yasvara_rild_set_facility_lock(int32_t slot, const char* facility, int32_t lock_state, const char* password, int32_t service_class, const char* aid, int32_t* out_retries);

// Gap 2: SIM Logical Channel APDU & EAP-SIM/AKA Auth
int32_t yasvara_rild_icc_open_logical_channel(int32_t slot, const char* aid, int32_t p2, int32_t* out_channel_id, uint8_t* out_resp, int32_t max_len, int32_t* out_resp_len);
int32_t yasvara_rild_icc_close_logical_channel(int32_t slot, int32_t channel_id);
int32_t yasvara_rild_icc_transmit_apdu(int32_t slot, int32_t channel_id, int32_t cla, int32_t ins, int32_t p1, int32_t p2, int32_t p3, const char* data_hex, int32_t* out_sw1, int32_t* out_sw2, char* out_resp_hex, int32_t max_len);
int32_t yasvara_rild_icc_sim_authentication(int32_t slot, int32_t auth_context, const char* auth_data_b64, const char* aid, int32_t* out_sw1, int32_t* out_sw2, char* out_resp_b64, int32_t max_len);

// Gap 3: SIM Phonebook & STK
int32_t yasvara_rild_get_phonebook_capacity(int32_t slot, YasvaraPhonebookCapacity* out_cap);
int32_t yasvara_rild_update_phonebook_record(int32_t slot, int32_t record_id, const char* name, const char* number, int32_t* out_record_id);
int32_t yasvara_rild_send_terminal_response(int32_t slot, const char* contents_hex);
int32_t yasvara_rild_send_envelope(int32_t slot, const char* contents_hex, int32_t* out_sw1, int32_t* out_sw2, char* out_resp_hex, int32_t max_len);

// Gap 4: CS Supplementary Services & Call Fail Cause
int32_t yasvara_rild_get_call_forward_status(int32_t slot, int32_t reason, int32_t service_class, YasvaraCallForwardInfo* out_infos, int32_t max_infos, int32_t* out_count);
int32_t yasvara_rild_set_call_forward(int32_t slot, int32_t action, int32_t reason, int32_t service_class, const char* number, int32_t time_seconds);
int32_t yasvara_rild_get_call_waiting(int32_t slot, int32_t service_class, int32_t* out_enable, int32_t* out_service_class);
int32_t yasvara_rild_set_call_waiting(int32_t slot, int32_t enable, int32_t service_class);
int32_t yasvara_rild_get_clip(int32_t slot, int32_t* out_status);
int32_t yasvara_rild_get_clir(int32_t slot, int32_t* out_n, int32_t* out_m);
int32_t yasvara_rild_set_clir(int32_t slot, int32_t status);
int32_t yasvara_rild_get_last_call_fail_cause(int32_t slot);

// Gap 5: UICC Subscription Binding & IRadioIms Control Bridge
int32_t yasvara_rild_set_uicc_subscription(int32_t slot,
                                           int32_t sim_slot,
                                           int32_t app_index,
                                           int32_t sub_type,
                                           int32_t act_status);
int32_t yasvara_rild_ims_update_reg_info(int32_t slot,
                                         int32_t reg_state,
                                         int32_t reg_tech,
                                         int32_t rat);
int32_t yasvara_rild_ims_set_service_enable(int32_t slot,
                                            int32_t volte,
                                            int32_t vilte,
                                            int32_t sms,
                                            int32_t wfc,
                                            int32_t vonr);
int32_t yasvara_rild_ims_traffic_control(int32_t slot,
                                         int32_t token,
                                         int32_t traffic_type,
                                         int32_t access_network,
                                         int32_t direction,
                                         int32_t start);
int32_t yasvara_rild_ims_trigger_eps_fallback(int32_t slot, int32_t reason);
int32_t yasvara_rild_ims_update_call_status(int32_t slot, int32_t active_count);

#ifdef __cplusplus
}  // extern "C"
#endif
