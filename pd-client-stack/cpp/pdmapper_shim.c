// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Thin C ABI shim + bit-exact QMI IDL v6 SERVREG_LOC service descriptor
// for vendor/lib64/libpdmapper.so.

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
 * Exact verified SERVREG_LOC v01 (0x0040, v1.1, lib 6) IDL bytecode tables
 * ============================================================================ */

static const qmi_idl_service_message_table_entry servreg_loc_req_msgs_v01[4] = {
    { 0x0020U, 0x0000U, 4U },
    { 0x0021U, 0x0002U, 74U },
    { 0x0022U, 0x0004U, 2439U },
    { 0x0024U, 0x0007U, 326U },
};

static const qmi_idl_service_message_table_entry servreg_loc_resp_msgs_v01[4] = {
    { 0x0020U, 0x0001U, 7U },
    { 0x0021U, 0x0003U, 2389U },
    { 0x0022U, 0x0005U, 7U },
    { 0x0024U, 0x0008U, 7U },
};

static const qmi_idl_service_message_table_entry servreg_loc_ind_msgs_v01[1] = {
    { 0x0023U, 0x0006U, 0U },
};

static const uint8_t servreg_loc_entry_type_data_v01[] = {
    0x56, 0x00, 0x40, 0x02, 0x44, 0x00, 0x48, 0x02, 0x4c, 0x20
};

static const uint8_t servreg_loc_msg0_ind_reg_req_v01[] = {
    0xc1, 0x10, 0x00, 0x01
};

static const uint8_t servreg_loc_msg1_ind_reg_resp_v01[] = {
    0x82, 0x07, 0x00, 0x00, 0x01
};

static const uint8_t servreg_loc_msg2_get_dl_req_v01[] = {
    0x01, 0x56, 0x00, 0x40, 0xc3, 0x10, 0x02, 0x44
};

static const uint8_t servreg_loc_msg3_get_dl_resp_v01[] = {
    0x02, 0x07, 0x00, 0x00, 0x01, 0x42, 0x10, 0x01,
    0x0a, 0x42, 0x11, 0x01, 0x0e, 0xc8, 0x12, 0x57,
    0x18, 0x20, 0x04, 0x00, 0x00
};

static const uint8_t servreg_loc_msg4_reg_svc_list_req_v01[] = {
    0x01, 0x56, 0x00, 0x40, 0x82, 0x57, 0x48, 0x20,
    0x04, 0x00, 0x00
};

static const uint8_t servreg_loc_msg5_reg_svc_list_resp_v01[] = {
    0x82, 0x07, 0x00, 0x00, 0x01
};

static const uint8_t servreg_loc_msg7_pfr_req_v01[] = {
    0x01, 0x56, 0x00, 0x40, 0x82, 0x76, 0x41, 0x00,
    0x01
};

static const uint8_t servreg_loc_msg8_pfr_resp_v01[] = {
    0x82, 0x07, 0x00, 0x00, 0x01
};

static const qmi_idl_type_table_entry servreg_loc_types_v01[1] = {
    { 80U, servreg_loc_entry_type_data_v01 },
};

static const qmi_idl_message_table_entry servreg_loc_messages_v01[9] = {
    { 2U,    servreg_loc_msg0_ind_reg_req_v01 },
    { 8U,    servreg_loc_msg1_ind_reg_resp_v01 },
    { 72U,   servreg_loc_msg2_get_dl_req_v01 },
    { 2584U, servreg_loc_msg3_get_dl_resp_v01 },
    { 2632U, servreg_loc_msg4_reg_svc_list_req_v01 },
    { 8U,    servreg_loc_msg5_reg_svc_list_resp_v01 },
    { 1U,    NULL },
    { 322U,  servreg_loc_msg7_pfr_req_v01 },
    { 8U,    servreg_loc_msg8_pfr_resp_v01 },
};

static const qmi_idl_type_table_object servreg_loc_type_table_v01;

static const qmi_idl_type_table_object *const servreg_loc_ref_tables_v01[2] = {
    &servreg_loc_type_table_v01,
    &local_common_type_table_v01,
};

static const qmi_idl_type_table_object servreg_loc_type_table_v01 = {
    .n_types = 1U,
    .n_msgs = 9U,
    .n_referenced_tables = 1U,
    .p_types = servreg_loc_types_v01,
    .p_messages = servreg_loc_messages_v01,
    .p_referenced_tables = servreg_loc_ref_tables_v01,
    .p_ranges = NULL,
};

YASVARA_EXPORT qmi_idl_service_object servreg_loc_qmi_idl_service_object_v01 = {
    .library_version = 6U,
    .idl_version = 1U,
    .service_id = 0x0040U,
    .max_msg_len = 2439U,
    .n_msgs = { 4U, 4U, 1U },
    .msgid_to_msg = {
        servreg_loc_req_msgs_v01,
        servreg_loc_resp_msgs_v01,
        servreg_loc_ind_msgs_v01,
    },
    .p_type_table = &servreg_loc_type_table_v01,
    .idl_minor_version = 1U,
    .parent_service_obj = NULL,
};

YASVARA_EXPORT qmi_idl_service_object *
servreg_loc_get_service_object_internal_v01(int32_t idl_maj_version,
                                            int32_t idl_min_version,
                                            int32_t library_version) {
    if (idl_maj_version == 1 && idl_min_version == 1 && library_version == 6) {
        return &servreg_loc_qmi_idl_service_object_v01;
    }
    return NULL;
}

/* ============================================================================
 * Rust FFI forwarders (guarantees archive extraction + exact C ABI exports)
 * ============================================================================ */

extern int yasvara_servreg_is_enabled(void);
extern void *yasvara_servreg_alloc_DLHandle(void);
extern void yasvara_servreg_free_DLHandle(void *handle);
extern int32_t yasvara_servreg_get_domainlist(const char *service, void *handle);
extern int yasvara_servreg_get_numentries(void *handle);
extern int32_t yasvara_servreg_get_data_for_notifier(void *handle,
                                                     char **name,
                                                     uint32_t *instance,
                                                     uint32_t entry_number);
extern int32_t yasvara_servreg_get_entry(void *handle,
                                         char **name,
                                         uint32_t *instance,
                                         uint32_t *service_data_valid,
                                         uint32_t *service_data,
                                         uint32_t entry_number);
extern void yasvara_servloc_clnt_cb(void *user_handle,
                                    unsigned int msg_id,
                                    void *ind_buf,
                                    unsigned int ind_buf_len,
                                    void *ind_cb_data);

YASVARA_EXPORT int servreg_is_enabled(void) {
    return yasvara_servreg_is_enabled();
}

YASVARA_EXPORT void *servreg_alloc_DLHandle(void) {
    return yasvara_servreg_alloc_DLHandle();
}

YASVARA_EXPORT void servreg_free_DLHandle(void *handle) {
    yasvara_servreg_free_DLHandle(handle);
}

YASVARA_EXPORT int32_t servreg_get_domainlist(const char *service, void *handle) {
    return yasvara_servreg_get_domainlist(service, handle);
}

YASVARA_EXPORT int servreg_get_numentries(void *handle) {
    return yasvara_servreg_get_numentries(handle);
}

YASVARA_EXPORT int32_t servreg_get_data_for_notifier(void *handle,
                                                     char **name,
                                                     uint32_t *instance,
                                                     uint32_t entry_number) {
    return yasvara_servreg_get_data_for_notifier(handle, name, instance, entry_number);
}

YASVARA_EXPORT int32_t servreg_get_entry(void *handle,
                                         char **name,
                                         uint32_t *instance,
                                         uint32_t *service_data_valid,
                                         uint32_t *service_data,
                                         uint32_t entry_number) {
    return yasvara_servreg_get_entry(handle,
                                     name,
                                     instance,
                                     service_data_valid,
                                     service_data,
                                     entry_number);
}

YASVARA_EXPORT void servloc_clnt_cb(void *user_handle,
                                    unsigned int msg_id,
                                    void *ind_buf,
                                    unsigned int ind_buf_len,
                                    void *ind_cb_data) {
    yasvara_servloc_clnt_cb(user_handle, msg_id, ind_buf, ind_buf_len, ind_cb_data);
}
