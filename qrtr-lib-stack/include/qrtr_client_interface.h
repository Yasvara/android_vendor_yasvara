/* SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef YASVARA_QRTR_CLIENT_INTERFACE_H
#define YASVARA_QRTR_CLIENT_INTERFACE_H

#include <stddef.h>
#include <stdint.h>

namespace sdm {

#define QRTR_CLIENT_LIB_NAME               "libqrtrclient.so"
#define CREATE_QRTR_CLIENT_INTERFACE_NAME  "CreateQrtrClientInterface"
#define DESTROY_QRTR_CLIENT_INTERFACE_NAME "DestroyQrtrClientInterface"

class QRTRClientInterface;
class QRTRCallbackInterface;

struct QRTRConfig {
    int32_t server_id       = -1;
    int32_t server_version  = 1;
    int32_t server_instance = 1;
};

typedef int (*CreateQrtrClientIntf)(const QRTRConfig &qrtr_config,
                                    QRTRCallbackInterface *callback,
                                    QRTRClientInterface **qrtr_client_intf);
typedef int (*DestroyQrtrClientIntf)(QRTRClientInterface *qrtr_client_intf);

class QRTRCallbackInterface {
public:
    virtual void OnServerReady() = 0;
    virtual void OnServerExit() = 0;
    virtual int OnResponse(void *rsp, size_t cmd_size) = 0;

protected:
    virtual ~QRTRCallbackInterface() {}
};

class QRTRClientInterface {
public:
    virtual int SendCommand(void *cmd, size_t cmd_size) = 0;

protected:
    virtual ~QRTRClientInterface() {}
};

}  // namespace sdm

extern "C" int CreateQrtrClientInterface(const sdm::QRTRConfig &qrtr_config,
                                         sdm::QRTRCallbackInterface *callback,
                                         sdm::QRTRClientInterface **qrtr_client_intf);
extern "C" int DestroyQrtrClientInterface(sdm::QRTRClientInterface *qrtr_client_intf);

#endif /* YASVARA_QRTR_CLIENT_INTERFACE_H */
