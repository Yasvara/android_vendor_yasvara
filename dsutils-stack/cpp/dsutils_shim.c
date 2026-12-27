// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Thin C shim for libdsutils_yasvara:
// - Defines the 3 Ghidra-verified exported global OBJECTs (global_imtype, ds_log_mask, ds_logFp)
// - Implements the 3 C variadic logging exports (ds_format_log_msg, ds_log_write, ds_log_multicast)
// - Verifies all C ABI struct sizes/offsets against target libc headers via _Static_assert

#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <time.h>

#ifdef __ANDROID__
#include <android/log.h>
#endif

#define YASVARA_EXPORT __attribute__((visibility("default")))

/* ============================================================================
 * Exported Global Objects (3 OBJECTs matching stock .dynsym initial values)
 * ============================================================================ */

YASVARA_EXPORT int32_t global_imtype = -1;
YASVARA_EXPORT uint32_t ds_log_mask = 1U;
YASVARA_EXPORT FILE *ds_logFp = NULL;

/* ============================================================================
 * Compile-Time C ABI Layout Assertions
 * ============================================================================ */

typedef struct list_link_struct {
    struct list_link_struct *next_ptr;
} list_link_type;

typedef struct {
    list_link_type *front_ptr;
    list_link_type *back_ptr;
    unsigned long size;
    pthread_mutex_t lock;
} list_type;

typedef struct ordered_list_link_struct {
    struct ordered_list_link_struct *next_ptr;
    struct ordered_list_link_struct *prev_ptr;
    uint64_t weight;
} ordered_list_link_type;

typedef struct {
    ordered_list_link_type *front_ptr;
    ordered_list_link_type *back_ptr;
    unsigned long size;
    uint64_t type;
    pthread_mutex_t lock;
} ordered_list_type;

typedef struct q_link_struct {
    struct q_link_struct *next_ptr;
    struct q_link_struct *prev_ptr;
} q_link_type;

typedef struct q_struct {
    q_link_type link;
    int32_t cnt;
    pthread_mutex_t mutex;
} q_type;

typedef struct ds_dll_el_s {
    struct ds_dll_el_s *next;
    struct ds_dll_el_s *prev;
    const void *data;
} ds_dll_el_t;

typedef struct ds_cmdq_info_s {
    ds_dll_el_t *head;
    ds_dll_el_t *tail;
    int32_t cur_depth;
    int32_t max_depth;
    pthread_t thrd;
    pthread_cond_t cond;
    pthread_mutex_t mutx;
    uint8_t running;
    uint8_t pad[7];
} ds_cmdq_info_t;

typedef struct ds_exec_opts_s {
    int *rc;
    char *stdout_buf;
    uint32_t stdout_len;
    uint32_t pad0;
    char *stderr_buf;
    uint32_t stderr_len;
    int32_t stdout_to_stderr;
    int32_t stderr_to_stdout;
    uint32_t pad1;
    const char *outfile;
    struct timeval timeout;
    uint32_t cmd_debug;
    int32_t timeout_action;
    int32_t cmd_wrapper;
    uint32_t pad2;
} ds_exec_opts_t;

_Static_assert(sizeof(pthread_mutex_t) == 40, "pthread_mutex_t must be 40 bytes");
_Static_assert(sizeof(pthread_cond_t) == 48, "pthread_cond_t must be 48 bytes");
_Static_assert(sizeof(list_type) == 64, "list_type ABI size must be 64 bytes");
_Static_assert(offsetof(list_type, lock) == 0x18, "list_type::lock must be at +0x18");
_Static_assert(sizeof(ordered_list_type) == 72, "ordered_list_type ABI size must be 72 bytes");
_Static_assert(offsetof(ordered_list_type, type) == 0x18, "ordered_list_type::type at +0x18");
_Static_assert(offsetof(ordered_list_type, lock) == 0x20, "ordered_list_type::lock at +0x20");
#ifdef __ANDROID__
_Static_assert(sizeof(q_type) == 64, "q_type ABI size must be 64 bytes on Bionic");
_Static_assert(offsetof(q_type, cnt) == 0x10, "q_type::cnt must be at +0x10");
_Static_assert(offsetof(q_type, mutex) == 0x14, "q_type::mutex must be at +0x14 on Bionic");
#endif
_Static_assert(sizeof(ds_cmdq_info_t) == 128, "ds_cmdq_info_t ABI size must be 128 bytes");
_Static_assert(offsetof(ds_cmdq_info_t, cond) == 0x20, "ds_cmdq_info_t::cond at +0x20");
_Static_assert(offsetof(ds_cmdq_info_t, mutx) == 0x50, "ds_cmdq_info_t::mutx at +0x50");
_Static_assert(offsetof(ds_cmdq_info_t, running) == 0x78, "ds_cmdq_info_t::running at +0x78");
_Static_assert(sizeof(ds_exec_opts_t) == 88, "ds_exec_opts_t ABI size must be 88 bytes (0x58)");
_Static_assert(sizeof(struct utsname) == 390, "Linux struct utsname must be 390 bytes");
_Static_assert(offsetof(struct utsname, release) == 130, "utsname::release offset must be 130");
_Static_assert(sizeof(struct timespec) == 16, "LP64 struct timespec must be 16 bytes");

/* ============================================================================
 * Variadic Logging Exports (3 FUNCs)
 * ============================================================================ */

YASVARA_EXPORT int ds_format_log_msg(char *buf, int buf_size, const char *fmt, ...) {
    if (buf == NULL || buf_size < 1 || fmt == NULL) {
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, (size_t)buf_size, fmt, ap);
    va_end(ap);
    return n;
}

YASVARA_EXPORT void ds_log_write(int unused_thresh, int level, const char *fmt, ...) {
    (void)unused_thresh;
    if (fmt == NULL) {
        return;
    }
    char prefix_fmt[128];
    int n = snprintf(prefix_fmt, sizeof(prefix_fmt), "%d: %s", level, fmt);
    if (n < 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, prefix_fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

YASVARA_EXPORT void ds_log_multicast(int level, const char *fmt, ...) {
    if (fmt == NULL) {
        return;
    }
    uint32_t mask = ds_log_mask;
    if ((mask & 0x6U) == 0U) {
        return;
    }

    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    msg[sizeof(msg) - 1] = '\0';

    if ((mask & 4U) != 0U) {
        fputs(msg, stdout);
        fputc('\n', stdout);
    }

#ifdef __ANDROID__
    if ((mask & 2U) != 0U) {
        int prio;
        if (level == 0) {
            prio = ANDROID_LOG_DEBUG;
        } else if (level == 3) {
            prio = ANDROID_LOG_ERROR;
        } else {
            prio = ANDROID_LOG_INFO;
        }
        __android_log_write(prio, "QC-DS-LIB", msg);
    }
#else
    (void)level;
#endif
}
