// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_ADSP_DEFAULT_LISTENER_H
#define YASVARA_ADSP_DEFAULT_LISTENER_H

#include "remote.h"

#ifdef __cplusplus
extern "C" {
#endif

int adsp_default_listener_start(int argc, char* argv[]);
int adsp_default_listener1_open(const char* uri, remote_handle64* ph);
int adsp_default_listener1_close(remote_handle64 h);
int adsp_default_listener1_register(remote_handle64 h);

#ifdef __cplusplus
}
#endif

#endif /* YASVARA_ADSP_DEFAULT_LISTENER_H */
