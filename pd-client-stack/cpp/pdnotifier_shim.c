// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Thin C ABI shim + bit-exact QMI IDL v6 SERVREG_NOTIF service descriptor
// for vendor/lib64/libpdnotifier.so.

#include <stddef.h>
#include <stdint.h>

#define YASVARA_EXPORT __attribute__((visibility("default")))

/* ============================================================================
 * QMI IDL v6 ABI descriptor types (LP64, bit-exact match with Qualcomm IDL v6)
 * ============================================================================ */

typedef struct {
    uint16_t qmi_message_id;
    uint16_t message_table_message_id;
    uint16_t max_msg_len;
} qmi_idl_service_message_table_entry;

_Static_assert(sizeof(qmi_idl_service_message_table_entry) == 6,
               "qmi_idl_service_message_table_entry must be 6 bytes");

typedef struct {
    uint32_t c_struct_sz;
    const uint8_t *p_encoded_type_data;
} qmi_idl_type_table_entry;

_Static_assert(sizeof(qmi_idl_type_table_entry) == 16,
               "qmi_idl_type_table_entry must be 16 bytes on LP64");

typedef struct {
    uint32_t c_struct_sz;
    const uint8_t *p_encoded_tlv_data;
} qmi_idl_message_table_entry;

_Static_assert(sizeof(qmi_idl_message_table_entry) == 16,
               "qmi_idl_message_table_entry must be 16 bytes on LP64");

typedef struct qmi_idl_type_table_object {
    uint16_t n_types;
    uint16_t n_msgs;
    uint8_t n_referenced_tables;
    const qmi_idl_type_table_entry *p_types;
    const qmi_idl_message_table_entry *p_messages;
    const struct qmi_idl_type_table_object *const *p_referenced_tables;
    const void *p_ranges;
} qmi_idl_type_table_object;

_Static_assert(sizeof(qmi_idl_type_table_object) == 40,
               "qmi_idl_type_table_object must be 40 bytes on LP64");

typedef struct qmi_idl_service_object {
    uint32_t library_version;
    uint32_t idl_version;
    uint32_t service_id;
    uint32_t max_msg_len;
    uint16_t n_msgs[3];
    const qmi_idl_service_message_table_entry *msgid_to_msg[3];
    const qmi_idl_type_table_object *p_type_table;
    uint32_t idl_minor_version;
    const struct qmi_idl_service_object *parent_service_obj;
} qmi_idl_service_object;

_Static_assert(sizeof(qmi_idl_service_object) == 72,
               "qmi_idl_service_object ABI size must be exactly 72 bytes on arm64");

/* ============================================================================
 * Self-contained common_qmi_idl_type_table (qmi_response_type_v01)
 * Eliminates DT_NEEDED: libqmi_common_so.so while keeping IDL table valid.
 * ============================================================================ */

static const uint8_t local_common_response_type_data_v01[] = {
    0x05, 0x00, 0x05, 0x04, 0x20
};

static const qmi_idl_type_table_entry local_common_type_table_entries_v01[] = {
    { 8U, local_common_response_type_data_v01 },
};

static const qmi_idl_type_table_object local_common_type_table_v01;

static const qmi_idl_type_table_object *const local_common_ref_tables_v01[] = {
    &local_common_type_table_v01,
};

static const qmi_idl_type_table_object local_common_type_table_v01 = {
    .n_types = 1U,
    .n_msgs = 0U,
    .n_referenced_tables = 1U,
    .p_types = local_common_type_table_entries_v01,
    .p_messages = NULL,
    .p_referenced_tables = local_common_ref_tables_v01,
    .p_ranges = NULL,
};

/* ============================================================================
 * Exact verified SERVREG_NOTIF v01 (0x0042, v1.3, lib 6) IDL bytecode tables
 * ============================================================================ */

static const qmi_idl_service_message_table_entry servreg_notif_req_msgs_v01[4] = {
    { 0x0020U, 0x0000U, 71U },
    { 0x0021U, 0x0002U, 67U },
    { 0x0023U, 0x0005U, 72U },
    { 0x0024U, 0x0007U, 67U },
};

static const qmi_idl_service_message_table_entry servreg_notif_resp_msgs_v01[4] = {
    { 0x0020U, 0x0001U, 14U },
    { 0x0021U, 0x0003U, 14U },
    { 0x0023U, 0x0006U, 7U },
    { 0x0024U, 0x0008U, 7U },
};

static const qmi_idl_service_message_table_entry servreg_notif_ind_msgs_v01[1] = {
    { 0x0022U, 0x0004U, 79U },
};

static const uint8_t servreg_notif_msg0_reg_req_v01[] = {
    0x01, 0x00, 0x00, 0x82, 0x56, 0x01, 0x40
};

static const uint8_t servreg_notif_msg1_reg_resp_v01[] = {
    0x02, 0x07, 0x00, 0x00, 0x01, 0xc4, 0x10, 0x02, 0x0c
};

static const uint8_t servreg_notif_msg2_query_req_v01[] = {
    0x81, 0x56, 0x00, 0x40
};

static const uint8_t servreg_notif_msg3_query_resp_v01[] = {
    0x02, 0x07, 0x00, 0x00, 0x01, 0xc4, 0x10, 0x02, 0x0c
};

static const uint8_t servreg_notif_msg4_state_ind_v01[] = {
    0x01, 0x02, 0x00, 0x02, 0x56, 0x04, 0x40, 0x83, 0x01, 0x46
};

static const uint8_t servreg_notif_msg5_set_ack_req_v01[] = {
    0x01, 0x56, 0x00, 0x40, 0x82, 0x01, 0x42
};

static const uint8_t servreg_notif_msg6_set_ack_resp_v01[] = {
    0x82, 0x07, 0x00, 0x00, 0x01
};

static const uint8_t servreg_notif_msg7_restart_pd_req_v01[] = {
    0x81, 0x56, 0x00, 0x40
};

static const uint8_t servreg_notif_msg8_restart_pd_resp_v01[] = {
    0x82, 0x07, 0x00, 0x00, 0x01
};

static const qmi_idl_message_table_entry servreg_notif_messages_v01[9] = {
    { 66U, servreg_notif_msg0_reg_req_v01 },
    { 16U, servreg_notif_msg1_reg_resp_v01 },
    { 65U, servreg_notif_msg2_query_req_v01 },
    { 16U, servreg_notif_msg3_query_resp_v01 },
    { 72U, servreg_notif_msg4_state_ind_v01 },
    { 68U, servreg_notif_msg5_set_ack_req_v01 },
    { 8U,  servreg_notif_msg6_set_ack_resp_v01 },
    { 65U, servreg_notif_msg7_restart_pd_req_v01 },
    { 8U,  servreg_notif_msg8_restart_pd_resp_v01 },
};

static const qmi_idl_type_table_object servreg_notif_type_table_v01;

static const qmi_idl_type_table_object *const servreg_notif_ref_tables_v01[2] = {
    &servreg_notif_type_table_v01,
    &local_common_type_table_v01,
};

static const qmi_idl_type_table_object servreg_notif_type_table_v01 = {
    .n_types = 0U,
    .n_msgs = 9U,
    .n_referenced_tables = 1U,
    .p_types = NULL,
    .p_messages = servreg_notif_messages_v01,
    .p_referenced_tables = servreg_notif_ref_tables_v01,
    .p_ranges = NULL,
};

YASVARA_EXPORT qmi_idl_service_object servreg_notif_qmi_idl_service_object_v01 = {
    .library_version = 6U,
    .idl_version = 1U,
    .service_id = 0x0042U,
    .max_msg_len = 79U,
    .n_msgs = { 4U, 4U, 1U },
    .msgid_to_msg = {
        servreg_notif_req_msgs_v01,
        servreg_notif_resp_msgs_v01,
        servreg_notif_ind_msgs_v01,
    },
    .p_type_table = &servreg_notif_type_table_v01,
    .idl_minor_version = 3U,
    .parent_service_obj = NULL,
};

YASVARA_EXPORT qmi_idl_service_object *
servreg_notif_get_service_object_internal_v01(int32_t idl_maj_version,
                                              int32_t idl_min_version,
                                              int32_t library_version) {
    if (idl_maj_version == 1 && idl_min_version == 3 && library_version == 6) {
        return &servreg_notif_qmi_idl_service_object_v01;
    }
    return NULL;
}

/* ============================================================================
 * Rust FFI forwarders (guarantees archive extraction + exact C ABI exports)
 * ============================================================================ */

typedef void (*pd_notifier_cb)(void *user_data, int32_t state);

extern int yasvara_pd_notifier_enabled(void);
extern void *yasvara_pd_notifier_alloc(const char *service_name,
                                       const char *client_name,
                                       uint32_t instance,
                                       pd_notifier_cb cb,
                                       void *user_data);
extern int32_t yasvara_pd_notifier_register(void *handle, int32_t *state);
extern int32_t yasvara_pd_notifier_deregister(void *handle);
extern int32_t yasvara_pd_notifier_free(void *handle);
extern int32_t yasvara_pd_notifier_restart_pd(void *handle);
extern void yasvara_pd_notifier_clnt_ind_cb(void *user_handle,
                                            unsigned int msg_id,
                                            void *ind_buf,
                                            unsigned int ind_buf_len,
                                            void *ind_cb_data);
extern void yasvara_root_pd_crash_handler(void *user_handle,
                                          int32_t error,
                                          void *err_cb_data);
extern void *yasvara_root_pd_crash_cleanup(void *arg);

YASVARA_EXPORT int pd_notifier_enabled(void) {
    return yasvara_pd_notifier_enabled();
}

YASVARA_EXPORT void *pd_notifier_alloc(const char *service_name,
                                       const char *client_name,
                                       uint32_t instance,
                                       pd_notifier_cb cb,
                                       void *user_data) {
    return yasvara_pd_notifier_alloc(service_name, client_name, instance, cb, user_data);
}

YASVARA_EXPORT int32_t pd_notifier_register(void *handle, int32_t *state) {
    return yasvara_pd_notifier_register(handle, state);
}

YASVARA_EXPORT int32_t pd_notifier_deregister(void *handle) {
    return yasvara_pd_notifier_deregister(handle);
}

YASVARA_EXPORT int32_t pd_notifier_free(void *handle) {
    return yasvara_pd_notifier_free(handle);
}

YASVARA_EXPORT int32_t pd_notifier_restart_pd(void *handle) {
    return yasvara_pd_notifier_restart_pd(handle);
}

YASVARA_EXPORT void pd_notifier_clnt_ind_cb(void *user_handle,
                                            unsigned int msg_id,
                                            void *ind_buf,
                                            unsigned int ind_buf_len,
                                            void *ind_cb_data) {
    yasvara_pd_notifier_clnt_ind_cb(user_handle, msg_id, ind_buf, ind_buf_len, ind_cb_data);
}

YASVARA_EXPORT void root_pd_crash_handler(void *user_handle,
                                          int32_t error,
                                          void *err_cb_data) {
    yasvara_root_pd_crash_handler(user_handle, error, err_cb_data);
}

YASVARA_EXPORT void *root_pd_crash_cleanup(void *arg) {
    return yasvara_root_pd_crash_cleanup(arg);
}
