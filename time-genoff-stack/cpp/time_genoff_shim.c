// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Compile-time Bionic C ABI assertions for libtime_genoff_yasvara.
// All runtime exports are implemented in Rust (#![no_std] + alloc) with
// zero static constructors/destructors for SP-HAL compliance.

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>

typedef struct time_genoff_info {
    int32_t base;
    void *p_ts;
    int32_t unit;
    int32_t operation;
} time_genoff_info_type;

typedef struct send_recv_struct {
    int32_t base;
    int32_t unit;
    int32_t operation;
    int32_t pad0;
    uint64_t value;
    int32_t result;
    int32_t pad1;
} send_recv_data_params;

_Static_assert(sizeof(time_genoff_info_type) == 24,
               "time_genoff_info_type ABI size must be 24 bytes");
_Static_assert(offsetof(time_genoff_info_type, base) == 0x00,
               "time_genoff_info_type::base offset mismatch");
_Static_assert(offsetof(time_genoff_info_type, p_ts) == 0x08,
               "time_genoff_info_type::p_ts offset mismatch");
_Static_assert(offsetof(time_genoff_info_type, unit) == 0x10,
               "time_genoff_info_type::unit offset mismatch");
_Static_assert(offsetof(time_genoff_info_type, operation) == 0x14,
               "time_genoff_info_type::operation offset mismatch");

_Static_assert(sizeof(send_recv_data_params) == 32,
               "send_recv_data_params wire packet must be 32 bytes");
_Static_assert(offsetof(send_recv_data_params, base) == 0x00,
               "send_recv_data_params::base offset mismatch");
_Static_assert(offsetof(send_recv_data_params, unit) == 0x04,
               "send_recv_data_params::unit offset mismatch");
_Static_assert(offsetof(send_recv_data_params, operation) == 0x08,
               "send_recv_data_params::operation offset mismatch");
_Static_assert(offsetof(send_recv_data_params, value) == 0x10,
               "send_recv_data_params::value offset mismatch");
_Static_assert(offsetof(send_recv_data_params, result) == 0x18,
               "send_recv_data_params::result offset mismatch");

_Static_assert(sizeof(struct tm) == 56, "LP64 struct tm must be 56 bytes");
_Static_assert(sizeof(struct timeval) == 16, "LP64 struct timeval must be 16 bytes");
_Static_assert(sizeof(struct sockaddr_un) == 110, "struct sockaddr_un must be 110 bytes");
_Static_assert(offsetof(struct sockaddr_un, sun_path) == 2,
               "sockaddr_un::sun_path offset must be 2");
