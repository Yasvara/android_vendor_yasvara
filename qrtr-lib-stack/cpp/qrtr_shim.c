/* SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "libqrtr.h"

#include <stddef.h>
#include <stdint.h>

#define YASVARA_EXPORT __attribute__((visibility("default")))

_Static_assert(sizeof(struct sockaddr_qrtr) == 12,
               "sockaddr_qrtr ABI size must be 12 bytes");
_Static_assert(sizeof(struct qrtr_packet) == 40,
               "qrtr_packet ABI size must be 40 bytes on LP64");
_Static_assert(offsetof(struct qrtr_packet, instance) == 0x10,
               "qrtr_packet.instance must be at offset 0x10");
_Static_assert(offsetof(struct qrtr_packet, version) == 0x14,
               "qrtr_packet.version must be at offset 0x14");
_Static_assert(offsetof(struct qrtr_packet, data) == 0x18,
               "qrtr_packet.data must be at offset 0x18");
_Static_assert(offsetof(struct qrtr_packet, data_len) == 0x20,
               "qrtr_packet.data_len must be at offset 0x20");
_Static_assert(sizeof(struct qmi_elem_info) == 32,
               "qmi_elem_info ABI size must be 32 bytes on LP64");

/* Bit-exact 96-byte exported descriptor for qmi_response_type_v01
 * (matches stock libqrtr.so .data 0x00c000..0x00c060: data_type=8, elem_size=2).
 */
YASVARA_EXPORT struct qmi_elem_info qmi_response_type_v01_ei[3] = {
    {
        .data_type  = QMI_SIGNED_2_BYTE_ENUM,
        .elem_len   = 1,
        .elem_size  = 2,
        .array_type = NO_ARRAY,
        .tlv_type   = 0,
        .offset     = 0,
        .ei_array   = NULL,
    },
    {
        .data_type  = QMI_SIGNED_2_BYTE_ENUM,
        .elem_len   = 1,
        .elem_size  = 2,
        .array_type = NO_ARRAY,
        .tlv_type   = 0,
        .offset     = 2,
        .ei_array   = NULL,
    },
    {
        .data_type  = QMI_EOTI,
        .elem_len   = 0,
        .elem_size  = 0,
        .array_type = NO_ARRAY,
        .tlv_type   = 0,
        .offset     = 0,
        .ei_array   = NULL,
    },
};

_Static_assert(sizeof(qmi_response_type_v01_ei) == 96,
               "qmi_response_type_v01_ei ABI size must be 96 bytes");

/* Internal Rust FFI entry points from libyasvara_qrtr_rs. */
extern int yasvara_qrtr_open(uint32_t rport);
extern void yasvara_qrtr_close(int sock);
extern int yasvara_qrtr_sendto(int sock, uint32_t node, uint32_t port,
                               const void *data, uint32_t sz);
extern int yasvara_qrtr_new_server(int sock, uint32_t service, uint32_t version, uint32_t instance);
extern int yasvara_qrtr_remove_server(int sock, uint32_t service, uint32_t version,
                                      uint32_t instance);
extern int yasvara_qrtr_new_lookup(int sock, uint32_t service, uint32_t version, uint32_t instance);
extern int yasvara_qrtr_remove_lookup(int sock, uint32_t service, uint32_t version,
                                      uint32_t instance);
extern int yasvara_qrtr_poll(int sock, uint32_t ms);
extern int yasvara_qrtr_recv(int sock, void *buf, uint32_t bsize);
extern int yasvara_qrtr_recvfrom(int sock, void *buf, uint32_t bsize,
                                 uint32_t *node, uint32_t *port);
extern int yasvara_qrtr_decode(struct qrtr_packet *dest, void *buf, size_t len,
                               const struct sockaddr_qrtr *sq);
extern ssize_t yasvara_qmi_encode_message(struct qrtr_packet *pkt, uint32_t type,
                                          uint32_t msg_id, uint32_t txn_id,
                                          const void *c_struct, struct qmi_elem_info *ei);
extern int yasvara_qmi_decode_header(const struct qrtr_packet *pkt, uint32_t *msg_id);
extern int yasvara_qmi_decode_message(void *c_struct, uint32_t *txn_id,
                                      const struct qrtr_packet *pkt, uint32_t type,
                                      uint32_t msg_id, struct qmi_elem_info *ei);

YASVARA_EXPORT int qrtr_open(unsigned int rport) {
    return yasvara_qrtr_open((uint32_t)rport);
}

YASVARA_EXPORT void qrtr_close(int sock) {
    yasvara_qrtr_close(sock);
}

YASVARA_EXPORT int qrtr_sendto(int sock, uint32_t node, uint32_t port,
                               const void *data, unsigned int sz) {
    return yasvara_qrtr_sendto(sock, node, port, data, (uint32_t)sz);
}

YASVARA_EXPORT int qrtr_new_server(int sock, uint32_t service,
                                   uint16_t version, uint16_t instance) {
    return yasvara_qrtr_new_server(sock, service, (uint32_t)version, (uint32_t)instance);
}

YASVARA_EXPORT int qrtr_remove_server(int sock, uint32_t service,
                                      uint16_t version, uint16_t instance) {
    return yasvara_qrtr_remove_server(sock, service, (uint32_t)version, (uint32_t)instance);
}

YASVARA_EXPORT int qrtr_publish(int sock, uint32_t service,
                                uint16_t version, uint16_t instance) {
    return yasvara_qrtr_new_server(sock, service, (uint32_t)version, (uint32_t)instance);
}

YASVARA_EXPORT int qrtr_bye(int sock, uint32_t service,
                            uint16_t version, uint16_t instance) {
    return yasvara_qrtr_remove_server(sock, service, (uint32_t)version, (uint32_t)instance);
}

YASVARA_EXPORT int qrtr_new_lookup(int sock, uint32_t service,
                                   uint16_t version, uint16_t instance) {
    return yasvara_qrtr_new_lookup(sock, service, (uint32_t)version, (uint32_t)instance);
}

YASVARA_EXPORT int qrtr_remove_lookup(int sock, uint32_t service,
                                      uint16_t version, uint16_t instance) {
    return yasvara_qrtr_remove_lookup(sock, service, (uint32_t)version, (uint32_t)instance);
}

YASVARA_EXPORT int qrtr_poll(int sock, unsigned int ms) {
    return yasvara_qrtr_poll(sock, (uint32_t)ms);
}

YASVARA_EXPORT int qrtr_recv(int sock, void *buf, unsigned int bsize) {
    return yasvara_qrtr_recv(sock, buf, (uint32_t)bsize);
}

YASVARA_EXPORT int qrtr_recvfrom(int sock, void *buf, unsigned int bsize,
                                 uint32_t *node, uint32_t *port) {
    return yasvara_qrtr_recvfrom(sock, buf, (uint32_t)bsize, node, port);
}

YASVARA_EXPORT int qrtr_decode(struct qrtr_packet *dest, void *buf, size_t len,
                               const struct sockaddr_qrtr *sq) {
    return yasvara_qrtr_decode(dest, buf, len, sq);
}

YASVARA_EXPORT ssize_t qmi_encode_message(struct qrtr_packet *pkt, unsigned int type,
                                          unsigned int msg_id, unsigned int txn_id,
                                          const void *c_struct, struct qmi_elem_info *ei) {
    return yasvara_qmi_encode_message(pkt, (uint32_t)type, (uint32_t)msg_id,
                                      (uint32_t)txn_id, c_struct, ei);
}

YASVARA_EXPORT int qmi_decode_header(const struct qrtr_packet *pkt, unsigned int *msg_id) {
    return yasvara_qmi_decode_header(pkt, (uint32_t *)msg_id);
}

YASVARA_EXPORT int qmi_decode_message(void *c_struct, unsigned int *txn_id,
                                      const struct qrtr_packet *pkt, unsigned int type,
                                      unsigned int msg_id, struct qmi_elem_info *ei) {
    return yasvara_qmi_decode_message(c_struct, (uint32_t *)txn_id, pkt,
                                      (uint32_t)type, (uint32_t)msg_id, ei);
}
