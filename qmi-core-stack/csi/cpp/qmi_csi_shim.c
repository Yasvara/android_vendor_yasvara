// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

/*
 * Thin C ABI shim for vendor/lib64/libqmi_csi.so.
 *
 * Exports the 3 global data objects matching stock SM8735 ABI byte-for-byte:
 *   - `qcsi_qrtr_ops`       (72B, 9 function pointers; slots 0 and 3 NULL)
 *   - `qcsi_ipc_router_ops` (72B, 9 function pointers; slots 0 and 3 NULL)
 *   - `qmi_csi_debug_level` (4B, initialized to 5)
 *
 * Registers `.init_array` constructor (`qmi_csi_init`) and `.fini_array`
 * destructor (`qmi_csi_exit`) so daemons like `ssgtzd` and `slim_daemon` can
 * call `qmi_csi_register*` directly without calling `qmi_csi_init()`.
 */

#include <stddef.h>
#include <stdint.h>
#include <sys/select.h>

#define YASVARA_EXPORT __attribute__((visibility("default")))

typedef int32_t qmi_csi_error;

typedef struct {
    fd_set fds;
    int max_fd;
} qmi_csi_os_params;

typedef struct {
    uint32_t rate_limited_queue_size;
} qmi_csi_xport_options_type;

typedef struct {
    uint32_t options_set;
    uint32_t instance_id;
    uint32_t max_outstanding_inds;
    uint64_t scope;
    void *raw_request_cb;
    void *pre_request_cb;
    void *resume_ind_cb;
    void *log_msg_cb;
} qmi_csi_options;

/* Exact 72-byte Qualcomm QMI CSI transport ops vtable (9 x 8B pointers on LP64). */
typedef struct qmi_csi_xport_ops_s {
    void *(*open_legacy)(void *xport_data,
                         void *xport,
                         uint32_t max_rx_len,
                         qmi_csi_os_params *os_params);
    qmi_csi_error (*reg)(void *handle, uint32_t service_id, uint32_t version);
    qmi_csi_error (*unreg)(void *handle, uint32_t service_id, uint32_t version);
    qmi_csi_error (*send_legacy)(void *handle,
                                 void *addr,
                                 uint8_t *msg,
                                 uint32_t msg_len,
                                 void **client_data);
    void (*handle_event)(void *handle, qmi_csi_os_params *os_params);
    void (*close)(void *handle);
    uint32_t (*addr_len)(void);
    void *(*open)(void *xport_data,
                  void *xport,
                  uint32_t max_rx_len,
                  qmi_csi_os_params *os_params,
                  qmi_csi_xport_options_type *options);
    qmi_csi_error (*send)(void *handle,
                          void *addr,
                          uint8_t *msg,
                          uint32_t msg_len,
                          uint32_t flags,
                          void **client_data);
} qmi_csi_xport_ops_type;

_Static_assert(sizeof(qmi_csi_os_params) == 136,
               "qmi_csi_os_params ABI size must be exactly 136 bytes on LP64");
_Static_assert(offsetof(qmi_csi_os_params, max_fd) == 0x80,
               "qmi_csi_os_params.max_fd offset must be 0x80");
_Static_assert(sizeof(qmi_csi_options) == 56,
               "qmi_csi_options ABI size must be exactly 56 bytes on LP64");
_Static_assert(offsetof(qmi_csi_options, raw_request_cb) == 0x18,
               "qmi_csi_options.raw_request_cb offset mismatch");
_Static_assert(offsetof(qmi_csi_options, log_msg_cb) == 0x30,
               "qmi_csi_options.log_msg_cb offset mismatch");
_Static_assert(sizeof(qmi_csi_xport_ops_type) == 72,
               "qmi_csi_xport_ops_type ABI size must be exactly 72 bytes on LP64");

extern void qmi_csi_init(void);
extern void qmi_csi_exit(void);

extern qmi_csi_error yasvara_qcsi_qrtr_reg(void *handle, uint32_t service_id, uint32_t version);
extern qmi_csi_error yasvara_qcsi_qrtr_unreg(void *handle, uint32_t service_id, uint32_t version);
extern void yasvara_qcsi_qrtr_handle_event(void *handle, qmi_csi_os_params *os_params);
extern void yasvara_qcsi_qrtr_close(void *handle);
extern uint32_t yasvara_qcsi_qrtr_addr_len(void);
extern void *yasvara_qcsi_qrtr_open(void *xport_data,
                                    void *xport,
                                    uint32_t max_rx_len,
                                    qmi_csi_os_params *os_params,
                                    qmi_csi_xport_options_type *options);
extern qmi_csi_error yasvara_qcsi_qrtr_send(void *handle,
                                            void *addr,
                                            uint8_t *msg,
                                            uint32_t msg_len,
                                            uint32_t flags,
                                            void **client_data);

extern qmi_csi_error yasvara_qcsi_ipcr_reg(void *handle, uint32_t service_id, uint32_t version);
extern qmi_csi_error yasvara_qcsi_ipcr_unreg(void *handle, uint32_t service_id, uint32_t version);
extern void yasvara_qcsi_ipcr_handle_event(void *handle, qmi_csi_os_params *os_params);
extern void yasvara_qcsi_ipcr_close(void *handle);
extern uint32_t yasvara_qcsi_ipcr_addr_len(void);
extern void *yasvara_qcsi_ipcr_open(void *xport_data,
                                    void *xport,
                                    uint32_t max_rx_len,
                                    qmi_csi_os_params *os_params,
                                    qmi_csi_xport_options_type *options);
extern qmi_csi_error yasvara_qcsi_ipcr_send(void *handle,
                                            void *addr,
                                            uint8_t *msg,
                                            uint32_t msg_len,
                                            uint32_t flags,
                                            void **client_data);

YASVARA_EXPORT qmi_csi_xport_ops_type qcsi_ipc_router_ops = {
    .open_legacy = NULL,
    .reg = yasvara_qcsi_ipcr_reg,
    .unreg = yasvara_qcsi_ipcr_unreg,
    .send_legacy = NULL,
    .handle_event = yasvara_qcsi_ipcr_handle_event,
    .close = yasvara_qcsi_ipcr_close,
    .addr_len = yasvara_qcsi_ipcr_addr_len,
    .open = yasvara_qcsi_ipcr_open,
    .send = yasvara_qcsi_ipcr_send,
};

YASVARA_EXPORT uint32_t qmi_csi_debug_level = 5U;

_Static_assert(sizeof(qmi_csi_debug_level) == 4,
               "qmi_csi_debug_level ABI size must be exactly 4 bytes");

YASVARA_EXPORT qmi_csi_xport_ops_type qcsi_qrtr_ops = {
    .open_legacy = NULL,
    .reg = yasvara_qcsi_qrtr_reg,
    .unreg = yasvara_qcsi_qrtr_unreg,
    .send_legacy = NULL,
    .handle_event = yasvara_qcsi_qrtr_handle_event,
    .close = yasvara_qcsi_qrtr_close,
    .addr_len = yasvara_qcsi_qrtr_addr_len,
    .open = yasvara_qcsi_qrtr_open,
    .send = yasvara_qcsi_qrtr_send,
};

__attribute__((constructor))
static void yasvara_qmi_csi_ctor(void) {
    qmi_csi_init();
}

__attribute__((destructor))
static void yasvara_qmi_csi_dtor(void) {
    qmi_csi_exit();
}
