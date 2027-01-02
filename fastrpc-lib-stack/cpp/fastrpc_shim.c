// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

/*
 * Thin Spec 0 C ABI shim exporting all 48 symbols of `libadsprpc.so`
 * (`-DDEFAULT_DOMAIN_ID=0`) and `libcdsprpc.so` (`-DDEFAULT_DOMAIN_ID=3`).
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __ANDROID__
#include <android/log.h>
#endif

#include "yasvara_fastrpc.h"

#ifndef DEFAULT_DOMAIN_ID
#define DEFAULT_DOMAIN_ID 0
#endif

#define YASVARA_EXPORT __attribute__((visibility("default")))
#define YASVARA_WEAK_EXPORT __attribute__((weak, visibility("default")))

__attribute__((constructor)) static void yasvara_fastrpc_init_ctor(void) {
    yasvara_fastrpc_set_default_domain(DEFAULT_DOMAIN_ID);
}

/* ========================================================================= */
/* Handle open / invoke / close / control / session_control                  */
/* ========================================================================= */

YASVARA_EXPORT int remote_handle_open(const char* name, remote_handle* ph) {
    return yasvara_remote_handle_open(DEFAULT_DOMAIN_ID, name, ph);
}

YASVARA_EXPORT int remote_handle64_open(const char* name, remote_handle64* ph) {
    return yasvara_remote_handle64_open(DEFAULT_DOMAIN_ID, name, ph);
}

YASVARA_EXPORT int remote_handle_invoke(remote_handle h, uint32_t dwScalars, remote_arg* pra) {
    return yasvara_remote_handle_invoke(DEFAULT_DOMAIN_ID, h, dwScalars, pra);
}

YASVARA_EXPORT int remote_handle64_invoke(remote_handle64 h, uint32_t dwScalars, remote_arg* pra) {
    return yasvara_remote_handle64_invoke(h, dwScalars, pra);
}

YASVARA_EXPORT int remote_handle_close(remote_handle h) {
    return yasvara_remote_handle_close(DEFAULT_DOMAIN_ID, h);
}

YASVARA_EXPORT int remote_handle64_close(remote_handle64 h) {
    return yasvara_remote_handle64_close(h);
}

YASVARA_EXPORT int remote_handle_control(uint32_t req, void* data, uint32_t datalen) {
    return yasvara_remote_handle_control(DEFAULT_DOMAIN_ID, req, data, datalen);
}

YASVARA_EXPORT int remote_handle64_control(remote_handle64 h, uint32_t req, void* data,
                                           uint32_t datalen) {
    return yasvara_remote_handle64_control(h, req, data, datalen);
}

YASVARA_EXPORT int remote_session_control(uint32_t req, void* data, uint32_t datalen) {
    return yasvara_remote_session_control(req, data, datalen);
}

YASVARA_EXPORT int remote_set_mode(uint32_t mode) {
    return yasvara_remote_set_mode(DEFAULT_DOMAIN_ID, mode);
}

/* ========================================================================= */
/* Memory mapping                                                            */
/* ========================================================================= */

YASVARA_EXPORT int remote_mmap(int fd, uint32_t flags, uint32_t vaddrin, int size,
                               uint32_t* vaddrout) {
    return yasvara_remote_mmap(DEFAULT_DOMAIN_ID, fd, flags, vaddrin, size, vaddrout);
}

YASVARA_EXPORT int remote_munmap(uint32_t vaddrout, int size) {
    return yasvara_remote_munmap(DEFAULT_DOMAIN_ID, vaddrout, size);
}

YASVARA_EXPORT int remote_mmap64(int fd, uint32_t flags, uintptr_t vaddrin, int64_t size,
                                 uintptr_t* vaddrout) {
    return yasvara_remote_mmap64(DEFAULT_DOMAIN_ID, fd, flags, vaddrin, size, vaddrout);
}

YASVARA_EXPORT int remote_munmap64(uintptr_t vaddrout, int64_t size) {
    return yasvara_remote_munmap64(DEFAULT_DOMAIN_ID, vaddrout, size);
}

YASVARA_EXPORT int fastrpc_mmap(int domain, int fd, void* addr, int offset, size_t length,
                                uint32_t flags) {
    return yasvara_fastrpc_mmap(domain, fd, addr, offset, length, flags);
}

YASVARA_EXPORT int fastrpc_munmap(int domain, int fd, void* addr, size_t length) {
    return yasvara_fastrpc_munmap(domain, fd, addr, length);
}

YASVARA_EXPORT int remote_mem_map(int domain, int fd, int flags, uint64_t vaddrin, size_t size,
                                  uint64_t* vaddrout) {
    return yasvara_remote_mem_map(domain, fd, flags, vaddrin, size, vaddrout);
}

YASVARA_EXPORT int remote_mem_unmap(int domain, uint64_t vaddrout, size_t size) {
    return yasvara_remote_mem_unmap(domain, vaddrout, size);
}

/* ========================================================================= */
/* Buffer / FD / DMA-handle registration                                     */
/* ========================================================================= */

YASVARA_EXPORT void remote_register_buf(void* buf, int size, int fd) {
    if (size < 0) {
        return;
    }
    yasvara_remote_register_buf_attr2(buf, (size_t)size, fd, 0);
}

YASVARA_EXPORT void remote_register_buf_attr(void* buf, int size, int fd, int attr) {
    if (size < 0) {
        return;
    }
    yasvara_remote_register_buf_attr2(buf, (size_t)size, fd, attr);
}

YASVARA_EXPORT void remote_register_buf_attr2(void* buf, size_t size, int fd, int attr) {
    yasvara_remote_register_buf_attr2(buf, size, fd, attr);
}

YASVARA_EXPORT void* remote_register_fd(int fd, int size) {
    if (size <= 0) {
        return (void*)(uintptr_t)(-1);
    }
    return yasvara_remote_register_fd2(fd, (size_t)size);
}

YASVARA_EXPORT void* remote_register_fd2(int fd, size_t size) {
    return yasvara_remote_register_fd2(fd, size);
}

YASVARA_EXPORT int remote_register_dma_handle(int fd, uint32_t len) {
    return yasvara_remote_register_dma_handle_attr(fd, len, 0);
}

YASVARA_EXPORT int remote_register_dma_handle_attr(int fd, uint32_t len, uint32_t attr) {
    return yasvara_remote_register_dma_handle_attr(fd, len, attr);
}

/* ========================================================================= */
/* rpcmem DMA-BUF allocator                                                  */
/* ========================================================================= */

YASVARA_EXPORT void rpcmem_init(void) {
    yasvara_rpcmem_init();
}

YASVARA_EXPORT void rpcmem_deinit(void) {
    yasvara_rpcmem_deinit();
}

YASVARA_EXPORT void* rpcmem_alloc(int heapid, uint32_t flags, int size) {
    return yasvara_rpcmem_alloc(heapid, flags, size);
}

YASVARA_EXPORT void* rpcmem_alloc2(int heapid, uint32_t flags, size_t size) {
    return yasvara_rpcmem_alloc2(heapid, flags, size);
}

YASVARA_EXPORT void rpcmem_free(void* po) {
    yasvara_rpcmem_free(po);
}

YASVARA_EXPORT int rpcmem_to_fd(void* po) {
    return yasvara_rpcmem_to_fd(po);
}

/* ========================================================================= */
/* Async invoke & status                                                     */
/* ========================================================================= */

YASVARA_EXPORT int remote_handle_invoke_async(remote_handle h, fastrpc_async_descriptor_t* desc,
                                              uint32_t dwScalars, remote_arg* pra) {
    return yasvara_remote_handle_invoke_async(DEFAULT_DOMAIN_ID, h, desc, dwScalars, pra);
}

YASVARA_EXPORT int remote_handle64_invoke_async(remote_handle64 h,
                                                fastrpc_async_descriptor_t* desc,
                                                uint32_t dwScalars, remote_arg* pra) {
    return yasvara_remote_handle64_invoke_async(h, desc, dwScalars, pra);
}

YASVARA_EXPORT int fastrpc_async_get_status(fastrpc_async_jobid jobid, int timeout_us,
                                            int* result) {
    return yasvara_fastrpc_async_get_status(jobid, timeout_us, result);
}

YASVARA_EXPORT int fastrpc_release_async_job(fastrpc_async_jobid jobid) {
    return yasvara_fastrpc_release_async_job(jobid);
}

/* ========================================================================= */
/* dspqueue API                                                              */
/* ========================================================================= */

YASVARA_EXPORT int dspqueue_create(int domain, uint32_t flags, uint32_t req_queue_size,
                                   uint32_t resp_queue_size, dspqueue_callback_t packet_callback,
                                   dspqueue_error_callback_t error_callback, void* callback_context,
                                   dspqueue_t* queue) {
    return yasvara_dspqueue_create(domain, flags, req_queue_size, resp_queue_size,
                                   (void*)(uintptr_t)packet_callback,
                                   (void*)(uintptr_t)error_callback, callback_context, queue);
}

YASVARA_EXPORT int dspqueue_close(dspqueue_t queue) {
    return yasvara_dspqueue_close(queue);
}

YASVARA_EXPORT int dspqueue_export(dspqueue_t queue, uint64_t* queue_id) {
    return yasvara_dspqueue_export(queue, queue_id);
}

YASVARA_EXPORT int dspqueue_write(dspqueue_t queue, uint32_t flags, uint32_t num_buffers,
                                  const struct dspqueue_buffer* buffers, uint32_t message_length,
                                  const uint8_t* message, uint32_t timeout_us) {
    return yasvara_dspqueue_write(queue, flags, num_buffers, buffers, message_length, message,
                                  timeout_us);
}

YASVARA_EXPORT int dspqueue_write_noblock(dspqueue_t queue, uint32_t flags, uint32_t num_buffers,
                                          const struct dspqueue_buffer* buffers,
                                          uint32_t message_length, const uint8_t* message) {
    return yasvara_dspqueue_write_noblock(queue, flags, num_buffers, buffers, message_length,
                                          message);
}

YASVARA_EXPORT int dspqueue_write_early_wakeup_noblock(dspqueue_t queue, uint32_t wakeup_delay,
                                                       uint32_t packet_flags) {
    return yasvara_dspqueue_write_early_wakeup_noblock(queue, wakeup_delay, packet_flags);
}

YASVARA_EXPORT int dspqueue_read(dspqueue_t queue, uint32_t* flags, uint32_t max_buffers,
                                 uint32_t* num_buffers, struct dspqueue_buffer* buffers,
                                 uint32_t max_message_length, uint32_t* message_length,
                                 uint8_t* message, uint32_t timeout_us) {
    return yasvara_dspqueue_read(queue, flags, max_buffers, num_buffers, buffers,
                                 max_message_length, message_length, message, timeout_us);
}

YASVARA_EXPORT int dspqueue_read_noblock(dspqueue_t queue, uint32_t* flags, uint32_t max_buffers,
                                         uint32_t* num_buffers, struct dspqueue_buffer* buffers,
                                         uint32_t max_message_length, uint32_t* message_length,
                                         uint8_t* message) {
    return yasvara_dspqueue_read_noblock(queue, flags, max_buffers, num_buffers, buffers,
                                         max_message_length, message_length, message);
}

YASVARA_EXPORT int dspqueue_peek(dspqueue_t queue, uint32_t* flags, uint32_t* num_buffers,
                                 uint32_t* message_length, uint32_t timeout_us) {
    return yasvara_dspqueue_peek(queue, flags, num_buffers, message_length, timeout_us);
}

YASVARA_EXPORT int dspqueue_peek_noblock(dspqueue_t queue, uint32_t* flags, uint32_t* num_buffers,
                                         uint32_t* message_length) {
    return yasvara_dspqueue_peek_noblock(queue, flags, num_buffers, message_length);
}

YASVARA_EXPORT int dspqueue_get_stat(dspqueue_t queue, uint32_t stat, uint64_t* value) {
    return yasvara_dspqueue_get_stat(queue, stat, value);
}

/* ========================================================================= */
/* WEAK variadic HAP debug helpers (matches stock WEAK bindings)             */
/* ========================================================================= */

YASVARA_WEAK_EXPORT void HAP_debug_v2(int level, const char* file, int line, const char* format,
                                      ...) {
    (void)file;
    (void)line;
    if (format == NULL) {
        return;
    }
#ifdef __ANDROID__
    int prio = ANDROID_LOG_DEBUG;
    int masked = level & 0x0F;
    if (masked >= 4) {
        prio = ANDROID_LOG_FATAL;
    } else if (masked == 3) {
        prio = ANDROID_LOG_ERROR;
    } else if (masked == 2) {
        prio = ANDROID_LOG_WARN;
    } else if (masked == 1) {
        prio = ANDROID_LOG_INFO;
    }
    va_list args;
    va_start(args, format);
    __android_log_vprint(prio, "yasvara_fastrpc", format, args);
    va_end(args);
#else
    (void)level;
#endif
}

YASVARA_WEAK_EXPORT void HAP_debug_runtime(int level, const char* file, int line,
                                           const char* format, ...) {
    (void)file;
    (void)line;
    if (format == NULL) {
        return;
    }
#ifdef __ANDROID__
    int masked = level & 0x0F;
    if (masked < 3) {
        return;
    }
    va_list args;
    va_start(args, format);
    __android_log_vprint(masked >= 4 ? ANDROID_LOG_FATAL : ANDROID_LOG_ERROR, "yasvara_fastrpc",
                         format, args);
    va_end(args);
#else
    (void)level;
#endif
}
