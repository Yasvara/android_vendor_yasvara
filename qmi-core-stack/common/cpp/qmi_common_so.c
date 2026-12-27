// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

/*
 * Clean-room drop-in replacement for vendor/lib64/libqmi_common_so.so.
 *
 * Exports the exact 40-byte `common_qmi_idl_type_table_object_v01` descriptor
 * and 43-byte `.rodata` QMI IDL v01 bytecode defining:
 *   - Type 0:    qmi_response_type_v01 (8B)
 *   - Message 0: qmi_get_supported_msgs_req_v01 (1B, empty)
 *   - Message 1: qmi_get_supported_msgs_resp_v01 (8208B)
 *   - Message 2: qmi_get_supported_fields_req_v01 (2B)
 *   - Message 3: qmi_get_supported_fields_resp_v01 (128B)
 */

#include <stddef.h>
#include <stdint.h>

#define YASVARA_EXPORT __attribute__((visibility("default")))

typedef int8_t (*qmi_idl_range_mask_fn)(void *val);

typedef struct {
    uint32_t c_struct_sz;
    const uint8_t *p_encoded_type_data;
} qmi_idl_type_table_entry;

typedef struct {
    uint32_t c_struct_sz;
    const uint8_t *p_encoded_tlv_data;
} qmi_idl_message_table_entry;

typedef struct qmi_idl_type_table_object {
    uint16_t n_types;
    uint16_t n_messages;
    uint8_t n_referenced_tables;
    const qmi_idl_type_table_entry *p_types;
    const qmi_idl_message_table_entry *p_messages;
    const struct qmi_idl_type_table_object **p_referenced_tables;
    const qmi_idl_range_mask_fn *p_range_check_table;
} qmi_idl_type_table_object;

_Static_assert(sizeof(qmi_idl_type_table_entry) == 16,
               "qmi_idl_type_table_entry must be 16 bytes on LP64");
_Static_assert(sizeof(qmi_idl_message_table_entry) == 16,
               "qmi_idl_message_table_entry must be 16 bytes on LP64");
_Static_assert(sizeof(qmi_idl_type_table_object) == 40,
               "qmi_idl_type_table_object must be 40 bytes on LP64");
_Static_assert(offsetof(qmi_idl_type_table_object, n_types) == 0x00,
               "n_types offset mismatch");
_Static_assert(offsetof(qmi_idl_type_table_object, n_messages) == 0x02,
               "n_messages offset mismatch");
_Static_assert(offsetof(qmi_idl_type_table_object, n_referenced_tables) == 0x04,
               "n_referenced_tables offset mismatch");
_Static_assert(offsetof(qmi_idl_type_table_object, p_types) == 0x08,
               "p_types offset mismatch");
_Static_assert(offsetof(qmi_idl_type_table_object, p_messages) == 0x10,
               "p_messages offset mismatch");
_Static_assert(offsetof(qmi_idl_type_table_object, p_referenced_tables) == 0x18,
               "p_referenced_tables offset mismatch");
_Static_assert(offsetof(qmi_idl_type_table_object, p_range_check_table) == 0x20,
               "p_range_check_table offset mismatch");

/* Type 0: qmi_response_type_v01 (5 bytes) */
static const uint8_t common_qmi_response_type_data_v01[5] = {
    0x05, 0x00, /* QMI_IDL_2_BYTE_ENUM at offset 0 (result) */
    0x05, 0x04, /* QMI_IDL_2_BYTE_ENUM at offset 4 (error)  */
    0x20,       /* QMI_IDL_FLAG_END_VALUE                   */
};

/* Message 1: qmi_get_supported_msgs_resp_v01 (12 bytes) */
static const uint8_t common_qmi_get_supported_msgs_resp_data_v01[12] = {
    0x02, 0x07, 0x00, 0x00, 0x00,                   /* Mandatory TLV 0x02: resp */
    0xc8, 0x10, 0x70, 0x10, 0x00, 0x20, 0x04,       /* Optional+Last TLV 0x10: uint8_t[8192] */
};

/* Message 2: qmi_get_supported_fields_req_v01 (3 bytes) */
static const uint8_t common_qmi_get_supported_fields_req_data_v01[3] = {
    0x81, 0x01, 0x00, /* Mandatory+Last TLV 0x01: uint16_t msg_id */
};

/* Message 3: qmi_get_supported_fields_resp_v01 (23 bytes) */
static const uint8_t common_qmi_get_supported_fields_resp_data_v01[23] = {
    0x02, 0x07, 0x00, 0x00, 0x00,       /* Mandatory TLV 0x02: resp */
    0x48, 0x10, 0x50, 0x10, 0x20, 0x04, /* Optional TLV 0x10: request_fields[32] */
    0x48, 0x11, 0x50, 0x38, 0x20, 0x04, /* Optional TLV 0x11: response_fields[32] */
    0xc8, 0x12, 0x50, 0x60, 0x20, 0x04, /* Optional+Last TLV 0x12: indication_fields[32] */
};

_Static_assert(sizeof(common_qmi_response_type_data_v01) +
               sizeof(common_qmi_get_supported_msgs_resp_data_v01) +
               sizeof(common_qmi_get_supported_fields_req_data_v01) +
               sizeof(common_qmi_get_supported_fields_resp_data_v01) == 43,
               "Total common_v01 IDL bytecode size must be exactly 43 bytes");

static const qmi_idl_type_table_entry common_qmi_idl_type_table_v01[1] = {
    { 8U, common_qmi_response_type_data_v01 },
};

static const qmi_idl_message_table_entry common_qmi_idl_message_table_v01[4] = {
    { 1U,    NULL },
    { 8208U, common_qmi_get_supported_msgs_resp_data_v01 },
    { 2U,    common_qmi_get_supported_fields_req_data_v01 },
    { 128U,  common_qmi_get_supported_fields_resp_data_v01 },
};

YASVARA_EXPORT extern const qmi_idl_type_table_object common_qmi_idl_type_table_object_v01;

static const qmi_idl_type_table_object *common_qmi_idl_type_table_object_referenced_tables_v01[1] = {
    &common_qmi_idl_type_table_object_v01,
};

YASVARA_EXPORT const qmi_idl_type_table_object common_qmi_idl_type_table_object_v01 = {
    .n_types = 1U,
    .n_messages = 4U,
    .n_referenced_tables = 1U,
    .p_types = common_qmi_idl_type_table_v01,
    .p_messages = common_qmi_idl_message_table_v01,
    .p_referenced_tables = common_qmi_idl_type_table_object_referenced_tables_v01,
    .p_range_check_table = NULL,
};
