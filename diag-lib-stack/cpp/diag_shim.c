/* SPDX-FileCopyrightText: The Yasvara Project */
/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Thin C ABI shim for `libdiag_yasvara` (`vendor/lib64/libdiag.so`).
 *
 * Bridges C variadic functions (`msg_sprintf`, `msg_send_var`, `qsr_msg_send_var`,
 * `diag_send_to_output`) into the `#![no_std]` Rust staticlib with a <1 ns fast-path
 * BEFORE `va_start` / `strlen` / `vsnprintf`, and enforces LP64 struct ABI assertions.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define YASVARA_EXPORT __attribute__((visibility("default")))

/* 24-byte F3 message descriptor (`msg_const_type`). */
typedef struct {
    uint16_t line;
    uint16_t ss_id;
    uint32_t ss_mask;
    const char *fmt;
    const char *fname;
} msg_const_type;

/* 16-byte QShrink v1 descriptor (`msg_qsr_const_type`). */
typedef struct {
    uint16_t line;
    uint16_t ss_id;
    uint32_t ss_mask;
    uint32_t msg_hash;
} msg_qsr_const_type;

/* 16-byte dispatch table entry (`diagpkt_user_table_entry_type`). */
typedef struct {
    uint16_t cmd_code_lo;
    uint16_t cmd_code_hi;
    uint32_t _pad;
    void *(*func_ptr)(void *req_pkt, uint16_t pkt_len);
} diagpkt_user_table_entry_type;

/* 24-byte user table descriptor (`diagpkt_user_table_type`). */
typedef struct {
    uint16_t delay_flag;
    uint16_t cmd_code;
    uint16_t subsysid;
    uint16_t count;
    uint16_t proc_id;
    uint16_t _pad[3];
    const diagpkt_user_table_entry_type *user_table;
} diagpkt_user_table_type;

/* 12-byte packed user-visible log header (`log_hdr_type`). */
typedef struct __attribute__((packed)) {
    uint16_t len;
    uint16_t code;
    uint64_t ts;
} log_hdr_type;

/* 24-byte `time_genoff_info_type`. */
typedef struct {
    uint32_t base;
    uint32_t _pad0;
    void *p_ts_val;
    uint32_t unit;
    uint32_t operation;
} time_genoff_info_type;

_Static_assert(sizeof(msg_const_type) == 24, "msg_const_type must be 24B on LP64");
_Static_assert(offsetof(msg_const_type, fmt) == 8, "msg_const_type.fmt offset");
_Static_assert(offsetof(msg_const_type, fname) == 16, "msg_const_type.fname offset");
_Static_assert(sizeof(msg_qsr_const_type) == 12, "msg_qsr_const_type must be 12B");
_Static_assert(sizeof(diagpkt_user_table_entry_type) == 16, "entry_type must be 16B on LP64");
_Static_assert(offsetof(diagpkt_user_table_entry_type, func_ptr) == 8, "func_ptr offset");
_Static_assert(sizeof(diagpkt_user_table_type) == 24, "user_table_type must be 24B on LP64");
_Static_assert(offsetof(diagpkt_user_table_type, user_table) == 16, "user_table offset");
_Static_assert(sizeof(log_hdr_type) == 12, "log_hdr_type must be 12B packed");
_Static_assert(sizeof(time_genoff_info_type) == 24, "time_genoff_info_type must be 24B");

extern uint8_t yasvara_diag_msg_fast_check(const msg_const_type *const_blk);
extern void yasvara_diag_msg_sprintf_send(const msg_const_type *const_blk,
                                          const uint8_t *formatted,
                                          size_t formatted_len);
extern void yasvara_diag_msg_send_args(const msg_const_type *const_blk,
                                       const uint32_t *args,
                                       size_t num_args);
extern uint8_t yasvara_diag_qsr_fast_check(const msg_qsr_const_type *const_blk);
extern void yasvara_diag_qsr_msg_send_args(const msg_qsr_const_type *const_blk,
                                           const uint32_t *args,
                                           size_t num_args);

/* Exported scalar constant matching stock `.rodata` `msg_mask_tbl_size = 28`. */
YASVARA_EXPORT const uint32_t msg_mask_tbl_size = 28U;

YASVARA_EXPORT void msg_sprintf(const msg_const_type *const_blk, ...) {
    /* < 1 ns fast-path BEFORE touching va_list, strlen(fmt), or basename scan! */
    if (!yasvara_diag_msg_fast_check(const_blk)) {
        return;
    }

    char stack_buf[4096];
    const char *fmt = const_blk->fmt ? const_blk->fmt : "";
    size_t fmt_len = strlen(fmt);
    size_t cap = fmt_len + 281U;
    if (cap > sizeof(stack_buf)) {
        cap = sizeof(stack_buf);
    }

    va_list ap;
    va_start(ap, const_blk);
    int n = vsnprintf(stack_buf, cap, fmt, ap);
    va_end(ap);

    size_t out_len = 0;
    if (n > 0) {
        out_len = (size_t)n;
        if (out_len >= cap) {
            out_len = cap - 1U;
        }
    }
    yasvara_diag_msg_sprintf_send(const_blk, (const uint8_t *)stack_buf, out_len);
}

YASVARA_EXPORT void msg_send_var(const msg_const_type *const_blk, uint32_t num_args, ...) {
    if (!yasvara_diag_msg_fast_check(const_blk)) {
        return;
    }

    uint32_t args[64];
    uint32_t count = num_args > 64U ? 64U : num_args;

    va_list ap;
    va_start(ap, num_args);
    for (uint32_t i = 0; i < count; ++i) {
        args[i] = va_arg(ap, uint32_t);
    }
    va_end(ap);

    yasvara_diag_msg_send_args(const_blk, args, (size_t)count);
}

YASVARA_EXPORT void qsr_msg_send_var(const msg_qsr_const_type *const_blk, uint32_t num_args, ...) {
    if (!yasvara_diag_qsr_fast_check(const_blk)) {
        return;
    }

    uint32_t args[64];
    uint32_t count = num_args > 64U ? 64U : num_args;

    va_list ap;
    va_start(ap, num_args);
    for (uint32_t i = 0; i < count; ++i) {
        args[i] = va_arg(ap, uint32_t);
    }
    va_end(ap);

    yasvara_diag_qsr_msg_send_args(const_blk, args, (size_t)count);
}

YASVARA_EXPORT void diag_send_to_output(FILE *fp, const char *fmt, ...) {
    if (!fp || !fmt) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    (void)vfprintf(fp, fmt, ap);
    va_end(ap);
}
