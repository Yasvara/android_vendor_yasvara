// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

/*
 * Thin Spec 0 C ABI shim exporting all 4 symbols of `libadsp_default_listener.so`
 * (`-DDEFAULT_DOMAIN_ID=0`) and `libcdsp_default_listener.so` (`-DDEFAULT_DOMAIN_ID=3`).
 */

#include "adsp_default_listener.h"
#include "yasvara_fastrpc.h"

#ifndef DEFAULT_DOMAIN_ID
#define DEFAULT_DOMAIN_ID 0
#endif

#define YASVARA_EXPORT __attribute__((visibility("default")))

YASVARA_EXPORT int adsp_default_listener_start(int argc, char* argv[]) {
    return yasvara_default_listener_start(DEFAULT_DOMAIN_ID, argc, argv);
}

YASVARA_EXPORT int adsp_default_listener1_open(const char* uri, remote_handle64* ph) {
    return yasvara_default_listener1_open(uri, ph);
}

YASVARA_EXPORT int adsp_default_listener1_close(remote_handle64 h) {
    return yasvara_default_listener1_close(h);
}

YASVARA_EXPORT int adsp_default_listener1_register(remote_handle64 h) {
    return yasvara_default_listener1_register(h);
}
