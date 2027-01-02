// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_FASTRPC_H
#define YASVARA_FASTRPC_H

#include <stddef.h>
#include <stdint.h>

#include "remote.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t remote_buf;
    uint32_t remote_dma_handle;
    uint32_t remote_arg;
    uint32_t fastrpc_invoke;
    uint32_t fastrpc_invoke_args;
    uint32_t fastrpc_enhanced_invoke;
    uint32_t fastrpc_init_create;
    uint32_t fastrpc_init_create_static;
    uint32_t fastrpc_req_mmap;
    uint32_t fastrpc_req_munmap;
    uint32_t fastrpc_mem_map;
    uint32_t fastrpc_mem_unmap;
    uint32_t fastrpc_multimode_invoke;
    uint32_t fastrpc_capability;
    uint32_t async_descriptor;
    uint32_t dspqueue_buffer;
} yasvara_fastrpc_abi_sizes_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && defined(__LP64__)
_Static_assert(sizeof(remote_buf) == 16, "remote_buf ABI size mismatch");
_Static_assert(sizeof(remote_dma_handle) == 8, "remote_dma_handle ABI size mismatch");
_Static_assert(sizeof(remote_arg) == 16, "remote_arg ABI size mismatch");
_Static_assert(sizeof(fastrpc_async_descriptor_t) == 32,
               "fastrpc_async_descriptor_t ABI size mismatch");
_Static_assert(sizeof(struct dspqueue_buffer) == 24,
               "struct dspqueue_buffer ABI size mismatch");
#endif

yasvara_fastrpc_abi_sizes_t yasvara_fastrpc_abi_sizes(void);
void yasvara_fastrpc_set_default_domain(int domain);

int yasvara_remote_handle_open(int default_domain, const char* name, remote_handle* ph);
int yasvara_remote_handle64_open(int default_domain, const char* name, remote_handle64* ph);
int yasvara_remote_handle_invoke(int default_domain, remote_handle h, uint32_t sc,
                                 remote_arg* pra);
int yasvara_remote_handle64_invoke(remote_handle64 h, uint32_t sc, remote_arg* pra);
int yasvara_remote_handle_close(int default_domain, remote_handle h);
int yasvara_remote_handle64_close(remote_handle64 h);
int yasvara_remote_handle_control(int default_domain, uint32_t req, void* data, uint32_t datalen);
int yasvara_remote_handle64_control(remote_handle64 h, uint32_t req, void* data, uint32_t datalen);
int yasvara_remote_session_control(uint32_t req, void* data, uint32_t datalen);
int yasvara_remote_set_mode(int default_domain, uint32_t mode);

int yasvara_remote_mmap(int default_domain, int fd, uint32_t flags, uint32_t vaddrin, int size,
                        uint32_t* vaddrout);
int yasvara_remote_munmap(int default_domain, uint32_t vaddrout, int size);
int yasvara_remote_mmap64(int default_domain, int fd, uint32_t flags, uintptr_t vaddrin,
                          int64_t size, uintptr_t* vaddrout);
int yasvara_remote_munmap64(int default_domain, uintptr_t vaddrout, int64_t size);
int yasvara_fastrpc_mmap(int domain, int fd, void* addr, int offset, size_t length,
                         uint32_t flags);
int yasvara_fastrpc_munmap(int domain, int fd, void* addr, size_t length);
int yasvara_remote_mem_map(int domain, int fd, int flags, uint64_t vaddrin, size_t size,
                           uint64_t* vaddrout);
int yasvara_remote_mem_unmap(int domain, uint64_t vaddrout, size_t size);

void yasvara_remote_register_buf_attr2(void* buf, size_t size, int fd, int attr);
void* yasvara_remote_register_fd2(int fd, size_t size);
int yasvara_remote_register_dma_handle_attr(int fd, uint32_t len, uint32_t attr);

void yasvara_rpcmem_init(void);
void yasvara_rpcmem_deinit(void);
void* yasvara_rpcmem_alloc(int heapid, uint32_t flags, int size);
void* yasvara_rpcmem_alloc2(int heapid, uint32_t flags, size_t size);
void yasvara_rpcmem_free(void* po);
int yasvara_rpcmem_to_fd(void* po);

int yasvara_remote_handle_invoke_async(int default_domain, remote_handle h,
                                       fastrpc_async_descriptor_t* desc, uint32_t sc,
                                       remote_arg* pra);
int yasvara_remote_handle64_invoke_async(remote_handle64 h, fastrpc_async_descriptor_t* desc,
                                         uint32_t sc, remote_arg* pra);
int yasvara_fastrpc_async_get_status(fastrpc_async_jobid jobid, int timeout_us, int* result);
int yasvara_fastrpc_release_async_job(fastrpc_async_jobid jobid);

int yasvara_dspqueue_create(int domain, uint32_t flags, uint32_t req_queue_size,
                            uint32_t resp_queue_size, void* packet_callback,
                            void* error_callback, void* callback_context, dspqueue_t* queue);
int yasvara_dspqueue_close(dspqueue_t queue);
int yasvara_dspqueue_export(dspqueue_t queue, uint64_t* queue_id);
int yasvara_dspqueue_write(dspqueue_t queue, uint32_t flags, uint32_t num_buffers,
                           const struct dspqueue_buffer* buffers, uint32_t message_length,
                           const uint8_t* message, uint32_t timeout_us);
int yasvara_dspqueue_write_noblock(dspqueue_t queue, uint32_t flags, uint32_t num_buffers,
                                   const struct dspqueue_buffer* buffers, uint32_t message_length,
                                   const uint8_t* message);
int yasvara_dspqueue_write_early_wakeup_noblock(dspqueue_t queue, uint32_t wakeup_delay,
                                                uint32_t packet_flags);
int yasvara_dspqueue_read(dspqueue_t queue, uint32_t* flags, uint32_t max_buffers,
                          uint32_t* num_buffers, struct dspqueue_buffer* buffers,
                          uint32_t max_message_length, uint32_t* message_length, uint8_t* message,
                          uint32_t timeout_us);
int yasvara_dspqueue_read_noblock(dspqueue_t queue, uint32_t* flags, uint32_t max_buffers,
                                  uint32_t* num_buffers, struct dspqueue_buffer* buffers,
                                  uint32_t max_message_length, uint32_t* message_length,
                                  uint8_t* message);
int yasvara_dspqueue_peek(dspqueue_t queue, uint32_t* flags, uint32_t* num_buffers,
                          uint32_t* message_length, uint32_t timeout_us);
int yasvara_dspqueue_peek_noblock(dspqueue_t queue, uint32_t* flags, uint32_t* num_buffers,
                                  uint32_t* message_length);
int yasvara_dspqueue_get_stat(dspqueue_t queue, uint32_t stat, uint64_t* value);

/* Default listener FFI entry points (from `libyasvara_fastrpc_listener_rs`). */
int yasvara_default_listener_start(int default_domain, int argc, char* argv[]);
int yasvara_default_listener1_open(const char* uri, remote_handle64* ph);
int yasvara_default_listener1_close(remote_handle64 h);
int yasvara_default_listener1_register(remote_handle64 h);

#ifdef __cplusplus
}
#endif

#endif /* YASVARA_FASTRPC_H */
