// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

/*
 * Thin C ABI shim for vendor/lib64/libqmi_encdec.so.
 *
 * The 14 standard `qmi_idl_*` entrypoints are exported directly from
 * `libyasvara_qmi_encdec_rs` with zero `setjmp`/`longjmp` overhead.
 *
 * The 3 legacy exception-throwing entrypoints (`qmi_idl_find_msg`,
 * `qmi_idl_decode_verify_mandatory`, `qmi_idl_message_decode_v6`) accept a
 * caller-owned `qmi_idl_lib_exception_type *` (`jmp_buf` + diagnostic fields)
 * and invoke C `longjmp()` ONLY after the Rust core has returned cleanly with
 * no live Rust stack frames.
 */

#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>

#define YASVARA_EXPORT __attribute__((visibility("default")))

typedef int8_t (*qmi_idl_range_mask_fn)(void *val);

typedef struct {
    uint16_t message_id;
    uint16_t message_table_message_id;
    uint16_t max_msg_len;
} qmi_idl_service_message_table_entry;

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

typedef struct qmi_idl_service_object {
    uint32_t library_version;
    uint32_t idl_version;
    uint32_t service_id;
    uint32_t max_msg_len;
    uint16_t n_msgs[3];
    const qmi_idl_service_message_table_entry *msgs[3];
    const qmi_idl_type_table_object *p_type_table;
    uint32_t idl_minor_version;
    struct qmi_idl_service_object *parent_service_obj;
} qmi_idl_service_object;

typedef struct {
    jmp_buf jb;
    int32_t err;
    uint32_t param1;
    uint32_t param2;
    uint32_t param3;
} qmi_idl_lib_exception_type;

typedef struct {
    int32_t err;
    uint32_t param1;
    uint32_t param2;
    uint32_t param3;
} yasvara_encdec_err_info;

_Static_assert(sizeof(qmi_idl_service_message_table_entry) == 6,
               "qmi_idl_service_message_table_entry must be 6 bytes");
_Static_assert(sizeof(qmi_idl_type_table_entry) == 16,
               "qmi_idl_type_table_entry must be 16 bytes on LP64");
_Static_assert(sizeof(qmi_idl_message_table_entry) == 16,
               "qmi_idl_message_table_entry must be 16 bytes on LP64");
_Static_assert(sizeof(qmi_idl_type_table_object) == 40,
               "qmi_idl_type_table_object must be 40 bytes on LP64");
_Static_assert(sizeof(qmi_idl_service_object) == 72,
               "qmi_idl_service_object must be 72 bytes on LP64");
_Static_assert(offsetof(qmi_idl_service_object, p_type_table) == 0x30,
               "p_type_table offset mismatch");
_Static_assert(offsetof(qmi_idl_service_object, idl_minor_version) == 0x38,
               "idl_minor_version offset mismatch");
_Static_assert(offsetof(qmi_idl_service_object, parent_service_obj) == 0x40,
               "parent_service_obj offset mismatch");
#if defined(__aarch64__) && defined(__BIONIC__)
_Static_assert(sizeof(qmi_idl_lib_exception_type) == 272,
               "qmi_idl_lib_exception_type must be 272 bytes on AArch64 Bionic");
_Static_assert(offsetof(qmi_idl_lib_exception_type, err) == 0x100,
               "qmi_idl_lib_exception_type.err offset mismatch");
#endif

extern const qmi_idl_message_table_entry *yasvara_encdec_find_msg(
    const qmi_idl_service_object *p_service,
    uint32_t message_type,
    uint16_t message_id,
    const qmi_idl_type_table_object **p_type_table,
    yasvara_encdec_err_info *err_out);

extern void yasvara_encdec_decode_verify_mandatory(
    const uint8_t *p_tlv_data,
    const uint8_t *p_tlv_present_map,
    yasvara_encdec_err_info *err_out);

extern void yasvara_encdec_message_decode_v6(
    const qmi_idl_service_object *p_service,
    uint32_t message_type,
    uint16_t message_id,
    const void *p_src,
    uint32_t src_len,
    void *p_dst_c_struct,
    uint32_t dst_c_struct_len,
    yasvara_encdec_err_info *err_out);

static inline void yasvara_throw_if_err(qmi_idl_lib_exception_type *p_exc,
                                        const yasvara_encdec_err_info *info) {
    if (info->err != 0 && p_exc != NULL) {
        p_exc->err = info->err;
        p_exc->param1 = info->param1;
        p_exc->param2 = info->param2;
        p_exc->param3 = info->param3;
        longjmp(p_exc->jb, info->err);
    }
}

YASVARA_EXPORT const qmi_idl_message_table_entry *qmi_idl_find_msg(
    const qmi_idl_service_object *p_service,
    uint32_t message_type,
    uint16_t message_id,
    qmi_idl_lib_exception_type *p_exc,
    const qmi_idl_type_table_object **p_type_table) {
    yasvara_encdec_err_info info = {0, 0, 0, 0};
    const qmi_idl_message_table_entry *entry =
        yasvara_encdec_find_msg(p_service, message_type, message_id, p_type_table, &info);
    yasvara_throw_if_err(p_exc, &info);
    return entry;
}

YASVARA_EXPORT void qmi_idl_decode_verify_mandatory(
    const uint8_t *p_tlv_data,
    const uint8_t *p_tlv_present_map,
    qmi_idl_lib_exception_type *p_exc) {
    yasvara_encdec_err_info info = {0, 0, 0, 0};
    yasvara_encdec_decode_verify_mandatory(p_tlv_data, p_tlv_present_map, &info);
    yasvara_throw_if_err(p_exc, &info);
}

YASVARA_EXPORT void qmi_idl_message_decode_v6(
    const qmi_idl_service_object *p_service,
    uint32_t message_type,
    uint16_t message_id,
    const void *p_src,
    uint32_t src_len,
    void *p_dst_c_struct,
    uint32_t dst_c_struct_len,
    qmi_idl_lib_exception_type *p_exc) {
    yasvara_encdec_err_info info = {0, 0, 0, 0};
    yasvara_encdec_message_decode_v6(
        p_service, message_type, message_id, p_src, src_len, p_dst_c_struct, dst_c_struct_len, &info);
    yasvara_throw_if_err(p_exc, &info);
}
