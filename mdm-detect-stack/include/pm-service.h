//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//

#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PM_CLIENT_EXPORT __attribute__((visibility("default")))

enum pm_event {
    EVENT_PERIPH_GOING_OFFLINE = 0,
    EVENT_PERIPH_IS_OFFLINE    = 1,
    EVENT_PERIPH_GOING_ONLINE  = 2,
    EVENT_PERIPH_IS_ONLINE     = 3,
    EVENT_MAX                  = 4,
};

typedef void (*pm_client_notifier)(void *client_data, enum pm_event event);

enum pm_ret_code {
    PM_RET_SUCCESS     = 0,
    PM_RET_FAILED      = -1,
    PM_RET_UNSUPPORTED = -2,
};

PM_CLIENT_EXPORT int pm_client_register(pm_client_notifier notifier,
                                        void *client_data,
                                        const char *dev_name,
                                        const char *client_name,
                                        enum pm_event *event,
                                        void **handle);

PM_CLIENT_EXPORT int pm_client_unregister(void *handle);
PM_CLIENT_EXPORT int pm_client_connect(void *handle);
PM_CLIENT_EXPORT int pm_client_disconnect(void *handle);
PM_CLIENT_EXPORT int pm_client_event_acknowledge(void *handle, enum pm_event event);
PM_CLIENT_EXPORT int pm_client_get_event_status(void *handle, enum pm_event *event);

PM_CLIENT_EXPORT int pm_show_peripherals(void);
PM_CLIENT_EXPORT int pm_service_shutdown(void);

#ifdef __cplusplus
}  // extern "C"
#endif
