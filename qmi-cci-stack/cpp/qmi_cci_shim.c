#include <stddef.h>
#include <stdint.h>

#define YASVARA_EXPORT __attribute__((visibility("default")))

/* 40-byte Qualcomm QMI CCI transport ops vtable (5 x 8-byte pointers on LP64). */
typedef struct {
    void *(*open)(void *xport_data,
                  void *xport,
                  uint32_t max_rx_len,
                  void *os_params,
                  void *options);
    int32_t (*send)(void *handle,
                    void *addr,
                    uint8_t *buf,
                    uint32_t len);
    void (*close)(void *handle);
    uint32_t (*lookup)(void *xport_data,
                       uint8_t xport_num,
                       uint32_t service_id,
                       uint32_t version,
                       uint32_t *num_entries,
                       void *service_info);
    uint32_t (*addr_len)(void);
} qmi_cci_xport_ops_type;

_Static_assert(sizeof(qmi_cci_xport_ops_type) == 40,
               "qmi_cci_xport_ops_type ABI size must be exactly 40 bytes on arm64");

extern void qmi_fw_cci_init(void);
extern void qmi_fw_cci_deinit(void);

extern void *yasvara_qrtr_xport_open(void *xport_data, void *xport,
                                     uint32_t max_rx_len, void *os_params,
                                     void *options);
extern int32_t yasvara_qrtr_xport_send(void *handle, void *addr,
                                       uint8_t *buf, uint32_t len);
extern void yasvara_qrtr_xport_close(void *handle);
extern uint32_t yasvara_qrtr_xport_lookup(void *xport_data, uint8_t xport_num,
                                          uint32_t service_id, uint32_t version,
                                          uint32_t *num_entries, void *service_info);
extern uint32_t yasvara_qrtr_xport_addr_len(void);

extern void *yasvara_ipcr_xport_open(void *xport_data, void *xport,
                                     uint32_t max_rx_len, void *os_params,
                                     void *options);
extern int32_t yasvara_ipcr_xport_send(void *handle, void *addr,
                                       uint8_t *buf, uint32_t len);
extern void yasvara_ipcr_xport_close(void *handle);
extern uint32_t yasvara_ipcr_xport_lookup(void *xport_data, uint8_t xport_num,
                                          uint32_t service_id, uint32_t version,
                                          uint32_t *num_entries, void *service_info);
extern uint32_t yasvara_ipcr_xport_addr_len(void);

YASVARA_EXPORT qmi_cci_xport_ops_type qcci_qrtr_ops = {
    .open = yasvara_qrtr_xport_open,
    .send = yasvara_qrtr_xport_send,
    .close = yasvara_qrtr_xport_close,
    .lookup = yasvara_qrtr_xport_lookup,
    .addr_len = yasvara_qrtr_xport_addr_len,
};

YASVARA_EXPORT qmi_cci_xport_ops_type qcci_ipc_router_ops = {
    .open = yasvara_ipcr_xport_open,
    .send = yasvara_ipcr_xport_send,
    .close = yasvara_ipcr_xport_close,
    .lookup = yasvara_ipcr_xport_lookup,
    .addr_len = yasvara_ipcr_xport_addr_len,
};

YASVARA_EXPORT uint32_t qmi_cci_debug_level = 4U;

_Static_assert(sizeof(qmi_cci_debug_level) == 4,
               "qmi_cci_debug_level ABI size must be exactly 4 bytes");

__attribute__((constructor))
static void yasvara_qmi_cci_ctor(void) {
    qmi_fw_cci_init();
}

__attribute__((destructor))
static void yasvara_qmi_cci_dtor(void) {
    qmi_fw_cci_deinit();
}
