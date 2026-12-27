/* SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef YASVARA_LIBQRTR_H
#define YASVARA_LIBQRTR_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif

#define QRTR_NODE_BCAST 0xffffffffU
#define QRTR_PORT_CTRL  0xfffffffeU

enum qrtr_pkt_type {
    QRTR_TYPE_DATA       = 1,
    QRTR_TYPE_HELLO      = 2,
    QRTR_TYPE_BYE        = 3,
    QRTR_TYPE_NEW_SERVER = 4,
    QRTR_TYPE_DEL_SERVER = 5,
    QRTR_TYPE_DEL_CLIENT = 6,
    QRTR_TYPE_RESUME_TX  = 7,
    QRTR_TYPE_EXIT       = 8,
    QRTR_TYPE_PING       = 9,
    QRTR_TYPE_NEW_LOOKUP = 10,
    QRTR_TYPE_DEL_LOOKUP = 11,
};

struct sockaddr_qrtr {
    uint16_t sq_family;
    uint32_t sq_node;
    uint32_t sq_port;
};

/* Bit-exact 40-byte userspace libqrtr.so struct qrtr_packet layout.
 * Note: instance (+0x10) precedes version (+0x14).
 */
struct qrtr_packet {
    int          type;
    unsigned int node;
    unsigned int port;
    unsigned int service;
    unsigned int instance;
    unsigned int version;
    void        *data;
    size_t       data_len;
};

/* Userspace libqrtr.so QMI element data types (QMI_STRUCT = 10, QMI_STRING = 11). */
enum qmi_elem_type {
    QMI_EOTI                 = 0,
    QMI_OPT_FLAG             = 1,
    QMI_DATA_LEN             = 2,
    QMI_UNSIGNED_1_BYTE      = 3,
    QMI_UNSIGNED_2_BYTE      = 4,
    QMI_UNSIGNED_4_BYTE      = 5,
    QMI_UNSIGNED_8_BYTE      = 6,
    QMI_SIGNED_4_BYTE_ENUM   = 7,
    QMI_SIGNED_2_BYTE_ENUM   = 8,
    QMI_UNSIGNED_4_BYTE_ENUM = 9,
    QMI_STRUCT               = 10,
    QMI_STRING               = 11,
};

enum qmi_array_type {
    NO_ARRAY      = 0,
    STATIC_ARRAY  = 1,
    VAR_LEN_ARRAY = 2,
};

struct qmi_elem_info {
    uint32_t              data_type;
    uint32_t              elem_len;
    uint32_t              elem_size;
    uint32_t              array_type;
    uint8_t               tlv_type;
    uint32_t              offset;
    struct qmi_elem_info *ei_array;
};

extern struct qmi_elem_info qmi_response_type_v01_ei[3];

int     qrtr_open(unsigned int rport);
void    qrtr_close(int sock);
int     qrtr_sendto(int sock, uint32_t node, uint32_t port, const void *data, unsigned int sz);
int     qrtr_new_server(int sock, uint32_t service, uint16_t version, uint16_t instance);
int     qrtr_remove_server(int sock, uint32_t service, uint16_t version, uint16_t instance);
int     qrtr_publish(int sock, uint32_t service, uint16_t version, uint16_t instance);
int     qrtr_bye(int sock, uint32_t service, uint16_t version, uint16_t instance);
int     qrtr_new_lookup(int sock, uint32_t service, uint16_t version, uint16_t instance);
int     qrtr_remove_lookup(int sock, uint32_t service, uint16_t version, uint16_t instance);
int     qrtr_poll(int sock, unsigned int ms);
int     qrtr_recv(int sock, void *buf, unsigned int bsize);
int     qrtr_recvfrom(int sock, void *buf, unsigned int bsize, uint32_t *node, uint32_t *port);
int     qrtr_decode(struct qrtr_packet *dest, void *buf, size_t len, const struct sockaddr_qrtr *sq);

ssize_t qmi_encode_message(struct qrtr_packet *pkt, unsigned int type, unsigned int msg_id,
                           unsigned int txn_id, const void *c_struct, struct qmi_elem_info *ei);
int     qmi_decode_header(const struct qrtr_packet *pkt, unsigned int *msg_id);
int     qmi_decode_message(void *c_struct, unsigned int *txn_id, const struct qrtr_packet *pkt,
                           unsigned int type, unsigned int msg_id, struct qmi_elem_info *ei);

#ifdef __cplusplus
}
#endif

#endif /* YASVARA_LIBQRTR_H */
