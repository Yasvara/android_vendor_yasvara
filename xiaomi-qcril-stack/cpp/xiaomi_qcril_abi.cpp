// SPDX-License-Identifier: Apache-2.0
// Yasvara Tahap 2: C++20 ABI bridge for vendor/lib64/libxiaomi_qcril.so.
// Exports all 88 active symbols with exact Itanium C++ ABI mangling verified via Ghidra + c++filt.

#include <android/log.h>
#include <dlfcn.h>

#include <atomic>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>

#define YSV_EXPORT __attribute__((visibility("default")))

// ---------------------------------------------------------------------------
// Opaque forward declarations for exact Itanium C++ ABI name mangling
// ---------------------------------------------------------------------------

enum RIL_Errno : int32_t {
    RIL_E_SUCCESS = 0,
    RIL_E_GENERIC_FAILURE = 2,
    RIL_E_REQUEST_NOT_SUPPORTED = 6,
};

enum qcril_uim_card_status_e_type : int32_t {
    QCRIL_UIM_CARD_STATUS_UNKNOWN = 0,
};

enum IxErrnoType : int32_t {
    E_SUCCESS = 0,
    E_FAILURE = 1,
};

enum qcril_instance_id_e_type : int32_t {
    QCRIL_DEFAULT_INSTANCE_ID = 0,
};

enum dms_operating_mode_enum_v01 : int32_t {
    DMS_OP_MODE_ONLINE_V01 = 0,
};

struct qcril_request_params_type;
struct qcril_request_return_type;
struct Message;
struct wms_raw_send_resp_msg_v01;
struct qcril_reqlist_public_struct;
struct qcril_dispatch_tag;
struct imsa_pdp_status_ind_msg_v01;
struct dsd_ui_info_ind_msg_v01;
struct dsd_get_ui_info_v2_result_ind_msg_v01;
struct voice_dial_call_req_msg_v02;

namespace qcril {
namespace interfaces {
struct RIL_EmergencyNumber_t;
}  // namespace interfaces
}  // namespace qcril

// ---------------------------------------------------------------------------
// Rust FFI backing declarations (hidden via version script)
// ---------------------------------------------------------------------------

extern "C" {
bool ysv_xq_check_sub_id(uint32_t sub_id);
const char* ysv_xq_get_current_pid_name(void);
uint32_t ysv_xq_get_ril_process_instance_id(void);
void ysv_xq_set_ril_process_instance_id(uint32_t instance_id);
void ysv_xq_set_modem_hal_chip_id(uint32_t chip_id);
void ysv_xq_set_xiaomi_manufacturer_id(uint32_t id);
bool ysv_xq_hal_get_logcat_print_flag(uint32_t mask);
bool ysv_xq_hal_get_shell_print_flag(uint32_t mask);

bool ysv_xq_is_factory_build(void);
int32_t ysv_xq_force_offline_with_test_sim(void);
int32_t ysv_xq_save_imei(const char* imei);
int32_t ysv_xq_save_meid(const char* meid);
int32_t ysv_xq_update_meid(const char* meid);
int32_t ysv_xq_update_imei_and_meid(const char* imei, const char* meid);
int32_t ysv_xq_get_pin_lock_status(uint32_t sub_id);

void ysv_xq_init(uint8_t instance_id);
void ysv_xq_save_roaming_status(int32_t slot, int32_t status);
int32_t ysv_xq_is_international_roaming(int32_t slot);
int32_t ysv_xq_is_cmcc_card(void);
int32_t ysv_xq_is_cmcc_network(const char* mcc, const char* mnc);
int32_t ysv_xq_find_current_mcc_mnc(char* mcc_out, char* mnc_out);
bool ysv_xq_update_so_mask_needed(void);

void ysv_xq_set_card_status_cb(const void* cb);
int32_t ysv_xq_calling_number_in_ecc_list(int32_t* out_cond, const char* number);
void ysv_xq_get_emergency_flags(int32_t cond, int32_t* out_real, int32_t* out_fake);
void ysv_xq_add_dial_call_req_more_info(uint16_t call_id, void* req);
void ysv_xq_set_property_value_for_ecc(uint8_t slot);

uint8_t ysv_xq_sms_retry_need(uint32_t sub_id, const uint8_t* wms_resp, uint8_t* out_retry);
void ysv_xq_ims_pdp_status_unsol(const void* ind);
void ysv_xq_update_four_point_fiveg_unsol(const void* ind, bool is_v2);
uint64_t ysv_xq_auto_tcp_ka_ind_cd_helper(uint32_t msg_id, const uint8_t* ind_buf, uint32_t ind_len);
bool ysv_xq_nr_update_ci_check(const char* mcc, const char* mnc, unsigned long nci, uint32_t tac,
                               int32_t pci, int32_t earfcn);
bool ysv_xq_lte_update_ci_check(const char* mcc, const char* mnc, int32_t ci, int32_t tac,
                                int32_t pci, int32_t earfcn);
void ysv_xq_useragent_update_card_status(int32_t status);
void ysv_xq_useragent_update_imssubactive(bool active);
void ysv_xq_useragent_update_mccmnc(bool valid, const char* mcc, const char* mnc);

void ysv_xq_hook_common_evt(const qcril_request_params_type* params);
void ysv_xq_get_sar_state(const qcril_request_params_type* params);
void ysv_xq_get_asdiv_state(const qcril_request_params_type* params);
void ysv_xq_set_asdiv_state(const qcril_request_params_type* params);
void ysv_xq_get_nr5g_full_voice_state(const qcril_request_params_type* params);
void ysv_xq_set_nr5g_full_voice_state(const qcril_request_params_type* params);
void ysv_xq_nr5g_sa_nsa_switch(const qcril_request_params_type* params);
void ysv_xq_simple_success_req(const qcril_request_params_type* params);
void ysv_xq_unsupported_req(const qcril_request_params_type* params);
void ysv_xq_set_nrca_state(const qcril_request_params_type* params);
void ysv_xq_set_bwp_switch_state(const qcril_request_params_type* params);
void ysv_xq_high_priority_data_duration(const qcril_request_params_type* params);
void ysv_xq_send_broadcast_hst(const void* data, uint32_t len);
uint64_t ysv_xq_nas_unsol_ind_cb_helper(uint32_t msg_id, const uint8_t* ind_buf, uint32_t ind_len);
}  // extern "C"

// ---------------------------------------------------------------------------
// 23 Exported BSS Globals (extern "C")
// ---------------------------------------------------------------------------

extern "C" {
YSV_EXPORT void* g_xiaomi_pbm_qmi_ril_send_ecc_list_indication_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_cancel_timed_callback_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_default_request_resp_params_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_hook_unsol_response_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_acquire_nas_cache_lock_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_client_get_user_handle_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_nas_check_power_save_and_screen_off_status_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_nas_dms_get_current_operating_mode_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_nas_find_current_mcc_mnc_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_nas_get_card_status_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_nas_get_sim_mcc_mnc_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_nas_ims_registered_wlan_status_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_nas_is_mcc_mnc_info_available = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_nas_wave_voice_data_status_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_release_nas_cache_lock_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_qmi_util_enable_networking_indications_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_send_request_response_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qcril_setup_timed_callback_cb = nullptr;
YSV_EXPORT int32_t g_xiaomi_qcril_variable_test = 0;
YSV_EXPORT void* g_xiaomi_qmi_client_nas_send_sync_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qmi_client_send_msg_sync_with_shm_cb = nullptr;
YSV_EXPORT void* g_xiaomi_qmi_ril_file_observer_register_for_change_event_cb = nullptr;
YSV_EXPORT uint8_t qcril_uim_info[128] = {0};
}

// ---------------------------------------------------------------------------
// 3 QMI Service Object Forwarders (dlopen/dlsym -> libqmiservices.so)
// ---------------------------------------------------------------------------

namespace {

using GetSvcObjFn = void* (*)(int32_t, int32_t, int32_t);

void* resolve_qmiservices_sym(const char* name, std::atomic<void*>& cache) {
    void* fn = cache.load(std::memory_order_acquire);
    if (fn != nullptr) {
        return fn;
    }
    void* handle = dlopen("libqmiservices.so", RTLD_NOLOAD | RTLD_LAZY);
    if (handle == nullptr) {
        handle = dlopen("libqmiservices.so", RTLD_LAZY);
    }
    if (handle == nullptr) {
        return nullptr;
    }
    fn = dlsym(handle, name);
    if (fn != nullptr) {
        cache.store(fn, std::memory_order_release);
    }
    return fn;
}

std::atomic<void*> g_nas_svc_fn{nullptr};
std::atomic<void*> g_pdc_svc_fn{nullptr};
std::atomic<void*> g_sar_svc_fn{nullptr};

}  // namespace

extern "C" {

YSV_EXPORT void* nas_get_service_object_internal_v01(int32_t idl_maj_version,
                                                     int32_t idl_min_version,
                                                     int32_t library_version) {
    auto fn = reinterpret_cast<GetSvcObjFn>(
        resolve_qmiservices_sym("nas_get_service_object_internal_v01", g_nas_svc_fn));
    return fn ? fn(idl_maj_version, idl_min_version, library_version) : nullptr;
}

YSV_EXPORT void* pdc_get_service_object_internal_v01(int32_t idl_maj_version,
                                                     int32_t idl_min_version,
                                                     int32_t library_version) {
    auto fn = reinterpret_cast<GetSvcObjFn>(
        resolve_qmiservices_sym("pdc_get_service_object_internal_v01", g_pdc_svc_fn));
    return fn ? fn(idl_maj_version, idl_min_version, library_version) : nullptr;
}

YSV_EXPORT void* sar_get_service_object_internal_v01(int32_t idl_maj_version,
                                                     int32_t idl_min_version,
                                                     int32_t library_version) {
    auto fn = reinterpret_cast<GetSvcObjFn>(
        resolve_qmiservices_sym("sar_get_service_object_internal_v01", g_sar_svc_fn));
    return fn ? fn(idl_maj_version, idl_min_version, library_version) : nullptr;
}

// ---------------------------------------------------------------------------
// 10 C-linkage Utility Functions
// ---------------------------------------------------------------------------

YSV_EXPORT bool xiaomi_check_sub_id(uint32_t sub_id) {
    return ysv_xq_check_sub_id(sub_id);
}

YSV_EXPORT const char* xiaomi_get_current_pid_name(void) {
    return ysv_xq_get_current_pid_name();
}

YSV_EXPORT uint32_t xiaomi_get_ril_process_instance_id(void) {
    return ysv_xq_get_ril_process_instance_id();
}

YSV_EXPORT bool xiaomi_hal_get_logcat_print_flag(uint32_t mask) {
    return ysv_xq_hal_get_logcat_print_flag(mask);
}

YSV_EXPORT bool xiaomi_hal_get_shell_print_flag(uint32_t mask) {
    return ysv_xq_hal_get_shell_print_flag(mask);
}

YSV_EXPORT void xiaomi_qcril_hook_common_evt(const qcril_request_params_type* params) {
    ysv_xq_hook_common_evt(params);
}

YSV_EXPORT void xiaomi_set_modem_hal_chip_id(uint32_t chip_id) {
    ysv_xq_set_modem_hal_chip_id(chip_id);
}

YSV_EXPORT void xiaomi_set_ril_process_instance_id(uint32_t instance_id) {
    ysv_xq_set_ril_process_instance_id(instance_id);
}

YSV_EXPORT void xiaomi_set_xiaomi_manufacturer_id(uint32_t id) {
    ysv_xq_set_xiaomi_manufacturer_id(id);
}

YSV_EXPORT void xiaomi_utils_syslog(int prio, const char* fmt, ...) {
    if (fmt == nullptr) {
        return;
    }
    char buf[512];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    int android_prio = (prio >= ANDROID_LOG_VERBOSE && prio <= ANDROID_LOG_FATAL)
                           ? prio
                           : ANDROID_LOG_DEBUG;
    __android_log_write(android_prio, "xiaomi_qcril", buf);
}

}  // extern "C"

// ---------------------------------------------------------------------------
// 52 C++-mangled Functions (exact Itanium ABI signatures)
// ---------------------------------------------------------------------------

YSV_EXPORT void xiaomi_ecc_init(RIL_Errno (*cb)()) {
    g_xiaomi_pbm_qmi_ril_send_ecc_list_indication_cb = reinterpret_cast<void*>(cb);
}

YSV_EXPORT bool is_factory_build() {
    return ysv_xq_is_factory_build();
}

YSV_EXPORT int xiaomi_save_imei(char* imei) {
    return ysv_xq_save_imei(imei);
}

YSV_EXPORT int xiaomi_save_meid(char* meid) {
    return ysv_xq_save_meid(meid);
}

YSV_EXPORT int xiaomi_update_meid(char* meid) {
    return ysv_xq_update_meid(meid);
}

YSV_EXPORT int xiaomi_update_imei_and_meid(char* imei, char* meid) {
    return ysv_xq_update_imei_and_meid(imei, meid);
}

YSV_EXPORT void xiaomi_qcril_init(unsigned char instance_id) {
    ysv_xq_init(instance_id);
}

YSV_EXPORT int get_pin_lock_status(unsigned int sub_id) {
    return ysv_xq_get_pin_lock_status(sub_id);
}

YSV_EXPORT void xiaomi_nas_ecc_init(int (*find_mcc_mnc)(char*, char*),
                                    qcril_uim_card_status_e_type (*get_card_status)(unsigned int*),
                                    int (*get_sim_mcc_mnc)(char*, char*)) {
    g_xiaomi_qcril_qmi_nas_find_current_mcc_mnc_cb = reinterpret_cast<void*>(find_mcc_mnc);
    g_xiaomi_qcril_qmi_nas_get_card_status_cb = reinterpret_cast<void*>(get_card_status);
    g_xiaomi_qcril_qmi_nas_get_sim_mcc_mnc_cb = reinterpret_cast<void*>(get_sim_mcc_mnc);
    ysv_xq_set_card_status_cb(reinterpret_cast<const void*>(get_card_status));
}

YSV_EXPORT void xiaomi_uim_ecc_init(unsigned char (*cb)(unsigned int)) {
    (void)cb;
}

YSV_EXPORT int qcril_find_current_mcc_mnc(char* mcc, char* mnc) {
    return ysv_xq_find_current_mcc_mnc(mcc, mnc);
}

YSV_EXPORT void xiaomi_save_roaming_status(int slot, int status) {
    ysv_xq_save_roaming_status(slot, status);
}

YSV_EXPORT bool xiaomi_qcril_sms_retry_need(unsigned int sub_id,
                                            std::shared_ptr<Message> msg,
                                            wms_raw_send_resp_msg_v01* resp,
                                            unsigned char* out_retry) {
    (void)msg;
    return ysv_xq_sms_retry_need(sub_id, reinterpret_cast<const uint8_t*>(resp), out_retry) != 0;
}

YSV_EXPORT void xiaomi_qcril_init_for_qcril_ims(
    int (*send_cb)(unsigned long, void*, int, int,
                   std::function<void(unsigned int, std::shared_ptr<void>, unsigned int, void*, int)>,
                   void*),
    IxErrnoType (*reqlist_cb)(unsigned short, qcril_instance_id_e_type*,
                              qcril_reqlist_public_struct*),
    void (*resp_cb)(qcril_instance_id_e_type, void*, qcril_dispatch_tag*, RIL_Errno)) {
    (void)send_cb;
    (void)reqlist_cb;
    (void)resp_cb;
}

YSV_EXPORT bool xiaomi_qcril_nr_update_ci_check(char* mcc, char* mnc, unsigned long nci,
                                                unsigned int tac, int pci, int earfcn) {
    return ysv_xq_nr_update_ci_check(mcc, mnc, nci, tac, pci, earfcn);
}

YSV_EXPORT bool xiaomi_qcril_lte_update_ci_check(char* mcc, char* mnc, int ci, int tac, int pci,
                                                 int earfcn) {
    return ysv_xq_lte_update_ci_check(mcc, mnc, ci, tac, pci, earfcn);
}

YSV_EXPORT void xiaomi_qcril_ims_pdp_status_unsol(imsa_pdp_status_ind_msg_v01* ind) {
    ysv_xq_ims_pdp_status_unsol(ind);
}

YSV_EXPORT int xiaomi_qcril_qmi_nas_is_cmcc_card() {
    return ysv_xq_is_cmcc_card();
}

YSV_EXPORT int xiaomi_qcril_qmi_nas_is_cmcc_network(char* mcc, char* mnc) {
    return ysv_xq_is_cmcc_network(mcc, mnc);
}

YSV_EXPORT int xiaomi_force_offline_with_test_sim(dms_operating_mode_enum_v01 mode) {
    (void)mode;
    return ysv_xq_force_offline_with_test_sim();
}

YSV_EXPORT bool xiaomi_qcril_update_so_mask_needed() {
    return ysv_xq_update_so_mask_needed();
}

YSV_EXPORT void xiami_qcril_useragent_update_mccmnc(bool valid, char* mcc, char* mnc) {
    ysv_xq_useragent_update_mccmnc(valid, mcc, mnc);
}

YSV_EXPORT void xiami_qcril_useragent_update_card_status(qcril_uim_card_status_e_type status) {
    ysv_xq_useragent_update_card_status(static_cast<int32_t>(status));
}

YSV_EXPORT void xiami_qcril_useragent_update_imssubactive(bool active) {
    ysv_xq_useragent_update_imssubactive(active);
}

YSV_EXPORT void xiaomi_qcril_set_property_value_for_ecc(unsigned char slot) {
    ysv_xq_set_property_value_for_ecc(slot);
}

YSV_EXPORT void xiaomi_qmi_ril_send_ecc_list_indication(
    std::unordered_map<std::string, std::shared_ptr<qcril::interfaces::RIL_EmergencyNumber_t>>&
        ecc_map) {
    (void)ecc_map;
}

YSV_EXPORT void xiaomi_qcril_update_four_point_fiveg_unsol(dsd_ui_info_ind_msg_v01* ind) {
    ysv_xq_update_four_point_fiveg_unsol(ind, false);
}

YSV_EXPORT void xiaomi_qcril_update_four_point_fiveg_unsol(
    dsd_get_ui_info_v2_result_ind_msg_v01* ind) {
    ysv_xq_update_four_point_fiveg_unsol(ind, true);
}

YSV_EXPORT void xiaomi_qcril_qmi_add_dial_call_req_more_info(unsigned short call_id,
                                                             voice_dial_call_req_msg_v02& req) {
    ysv_xq_add_dial_call_req_more_info(call_id, &req);
}

YSV_EXPORT int xiaomi_is_play_in_international_roaming_service(int sub_id) {
    return ysv_xq_is_international_roaming(sub_id);
}

YSV_EXPORT void xiaomi_qcril_send_broadcast_for_hst_info_changed(void* data, unsigned int len) {
    ysv_xq_send_broadcast_hst(data, len);
}

YSV_EXPORT uint64_t xiaomi_qcril_nas_unsolicited_indication_cb_helper(unsigned int msg_id,
                                                                      unsigned char* ind_buf,
                                                                      unsigned int ind_len) {
    return ysv_xq_nas_unsol_ind_cb_helper(msg_id, ind_buf, ind_len);
}

YSV_EXPORT void qcril_qmi_voice_get_emergency_flags_for_xiaomi_num(int condition, int& is_real_ecc,
                                                                   int& is_fake_ecc) {
    ysv_xq_get_emergency_flags(condition, &is_real_ecc, &is_fake_ecc);
}

YSV_EXPORT int calling_number_is_exist_in_matched_xiaomi_ecc_list_flag(int* out_condition,
                                                                       char* number) {
    return ysv_xq_calling_number_in_ecc_list(out_condition, number);
}

class CXiaomiQcrilKeepAlive {
  public:
    YSV_EXPORT uint64_t xiaomi_qcril_auto_tcp_ka_ind_cd_helper(unsigned int msg_id,
                                                               unsigned char* ind_buf,
                                                               unsigned int ind_len);
};

YSV_EXPORT uint64_t CXiaomiQcrilKeepAlive::xiaomi_qcril_auto_tcp_ka_ind_cd_helper(
    unsigned int msg_id, unsigned char* ind_buf, unsigned int ind_len) {
    return ysv_xq_auto_tcp_ka_ind_cd_helper(msg_id, ind_buf, ind_len);
}

// 17 QCRIL Request Handlers: (const qcril_request_params_type*, qcril_request_return_type*)

YSV_EXPORT void qcril_qmi_nas_read_nv(const qcril_request_params_type* params,
                                      qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_unsupported_req(params);
}

YSV_EXPORT void qcril_qmi_nas_write_nv(const qcril_request_params_type* params,
                                       qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_unsupported_req(params);
}

YSV_EXPORT void xiaomi_qcril_hook_EFS_ctl_cmn(const qcril_request_params_type* params,
                                              qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_unsupported_req(params);
}

YSV_EXPORT void xiaomi_qcril_hook_refresh_MBN(const qcril_request_params_type* params,
                                              qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_simple_success_req(params);
}

YSV_EXPORT void qcril_qmi_nas_force_lte_scan_req(const qcril_request_params_type* params,
                                                 qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_simple_success_req(params);
}

YSV_EXPORT void xiaomi_qcril_hook_set_NRCA_state(const qcril_request_params_type* params,
                                                 qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_set_nrca_state(params);
}

YSV_EXPORT void xiaomi_qcril_hook_feature_ctl_cmn(const qcril_request_params_type* params,
                                                  qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_unsupported_req(params);
}

YSV_EXPORT void xiaomi_qcril_qmi_nas_get_sar_state(const qcril_request_params_type* params,
                                                   qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_get_sar_state(params);
}

YSV_EXPORT void xiaomi_qcril_hook_set_BWPSwitch_state(const qcril_request_params_type* params,
                                                      qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_set_bwp_switch_state(params);
}

YSV_EXPORT void qcril_qmi_nas_handle_oem_hook_LTE_reattach(const qcril_request_params_type* params,
                                                           qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_simple_success_req(params);
}

YSV_EXPORT void qcril_qmi_nas_handle_oem_hook_NW_Search_Init(
    const qcril_request_params_type* params, qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_simple_success_req(params);
}

YSV_EXPORT void xiaomi_qcril_qmi_nas_request_get_asdiv_state(
    const qcril_request_params_type* params, qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_get_asdiv_state(params);
}

YSV_EXPORT void xiaomi_qcril_qmi_nas_request_set_asdiv_state(
    const qcril_request_params_type* params, qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_set_asdiv_state(params);
}

YSV_EXPORT void qcril_qmi_imss_high_priority_data_duration_req(
    const qcril_request_params_type* params, qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_high_priority_data_duration(params);
}

YSV_EXPORT void qcril_qmi_nas_request_get_nr5g_full_voice_state(
    const qcril_request_params_type* params, qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_get_nr5g_full_voice_state(params);
}

YSV_EXPORT void qcril_qmi_nas_request_set_nr5g_full_voice_state(
    const qcril_request_params_type* params, qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_set_nr5g_full_voice_state(params);
}

YSV_EXPORT void qcril_qmi_nas_handle_oem_hook_NR5G_SA_NSA_switch(
    const qcril_request_params_type* params, qcril_request_return_type* ret) {
    (void)ret;
    ysv_xq_nr5g_sa_nsa_switch(params);
}
