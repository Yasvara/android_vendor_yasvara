// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_REMOTE_H
#define YASVARA_REMOTE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint32_t remote_handle;
typedef uint64_t remote_handle64;
typedef uint64_t fastrpc_async_jobid;
typedef void* dspqueue_t;

typedef struct {
    void* pv;
    size_t nLen;
} remote_buf;

typedef struct {
    int32_t fd;
    uint32_t offset;
} remote_dma_handle;

typedef union {
    remote_buf buf;
    remote_handle h;
    remote_handle64 h64;
    remote_dma_handle dma;
} remote_arg;

typedef void (*fastrpc_async_callback_fn)(fastrpc_async_jobid jobid, void* context, int result);

typedef struct {
    uint32_t type;
    uint32_t _pad0;
    fastrpc_async_jobid jobid;
    fastrpc_async_callback_fn cb_fn;
    void* cb_ctx;
} fastrpc_async_descriptor_t;

struct dspqueue_buffer {
    int32_t fd;
    uint32_t size;
    uint32_t offset;
    uint32_t flags;
    void* ptr;
};

typedef void (*dspqueue_callback_t)(dspqueue_t queue, uint32_t error, void* context);
typedef void (*dspqueue_error_callback_t)(dspqueue_t queue, uint32_t error, void* context);

#define REMOTE_SCALARS_METHOD_ATTR(dwScalars) (((dwScalars) >> 29) & 0x7U)
#define REMOTE_SCALARS_METHOD(dwScalars) (((dwScalars) >> 24) & 0x1FU)
#define REMOTE_SCALARS_INBUFS(dwScalars) (((dwScalars) >> 16) & 0xFFU)
#define REMOTE_SCALARS_OUTBUFS(dwScalars) (((dwScalars) >> 8) & 0xFFU)
#define REMOTE_SCALARS_INHANDLES(dwScalars) (((dwScalars) >> 4) & 0x0FU)
#define REMOTE_SCALARS_OUTHANDLES(dwScalars) ((dwScalars) & 0x0FU)

#define REMOTE_SCALARS_MAKEX(nAttr, nMethod, nIn, nOut, noIn, noOut)                              \
    ((((uint32_t)(nAttr) & 0x7U) << 29) | (((uint32_t)(nMethod) & 0x1FU) << 24) |                 \
     (((uint32_t)(nIn) & 0xFFU) << 16) | (((uint32_t)(nOut) & 0xFFU) << 8) |                      \
     (((uint32_t)(noIn) & 0x0FU) << 4) | ((uint32_t)(noOut) & 0x0FU))

#define REMOTE_SCALARS_MAKE(nMethod, nIn, nOut) REMOTE_SCALARS_MAKEX(0, nMethod, nIn, nOut, 0, 0)

#define ADSP_DOMAIN_ID 0
#define MDSP_DOMAIN_ID 1
#define SDSP_DOMAIN_ID 2
#define CDSP_DOMAIN_ID 3

#define ITRANSPORT_PREFIX "'\":;./\\"

int remote_handle_open(const char* name, remote_handle* ph);
int remote_handle64_open(const char* name, remote_handle64* ph);
int remote_handle_invoke(remote_handle h, uint32_t dwScalars, remote_arg* pra);
int remote_handle64_invoke(remote_handle64 h, uint32_t dwScalars, remote_arg* pra);
int remote_handle_close(remote_handle h);
int remote_handle64_close(remote_handle64 h);
int remote_handle_control(uint32_t req, void* data, uint32_t datalen);
int remote_handle64_control(remote_handle64 h, uint32_t req, void* data, uint32_t datalen);
int remote_session_control(uint32_t req, void* data, uint32_t datalen);
int remote_set_mode(uint32_t mode);

int remote_mmap(int fd, uint32_t flags, uint32_t vaddrin, int size, uint32_t* vaddrout);
int remote_munmap(uint32_t vaddrout, int size);
int remote_mmap64(int fd, uint32_t flags, uintptr_t vaddrin, int64_t size, uintptr_t* vaddrout);
int remote_munmap64(uintptr_t vaddrout, int64_t size);
int fastrpc_mmap(int domain, int fd, void* addr, int offset, size_t length, uint32_t flags);
int fastrpc_munmap(int domain, int fd, void* addr, size_t length);
int remote_mem_map(int domain, int fd, int flags, uint64_t vaddrin, size_t size,
                   uint64_t* vaddrout);
int remote_mem_unmap(int domain, uint64_t vaddrout, size_t size);

void remote_register_buf(void* buf, int size, int fd);
void remote_register_buf_attr(void* buf, int size, int fd, int attr);
void remote_register_buf_attr2(void* buf, size_t size, int fd, int attr);
void* remote_register_fd(int fd, int size);
void* remote_register_fd2(int fd, size_t size);
int remote_register_dma_handle(int fd, uint32_t len);
int remote_register_dma_handle_attr(int fd, uint32_t len, uint32_t attr);

void rpcmem_init(void);
void rpcmem_deinit(void);
void* rpcmem_alloc(int heapid, uint32_t flags, int size);
void* rpcmem_alloc2(int heapid, uint32_t flags, size_t size);
void rpcmem_free(void* po);
int rpcmem_to_fd(void* po);

int remote_handle_invoke_async(remote_handle h, fastrpc_async_descriptor_t* desc,
                               uint32_t dwScalars, remote_arg* pra);
int remote_handle64_invoke_async(remote_handle64 h, fastrpc_async_descriptor_t* desc,
                                 uint32_t dwScalars, remote_arg* pra);
int fastrpc_async_get_status(fastrpc_async_jobid jobid, int timeout_us, int* result);
int fastrpc_release_async_job(fastrpc_async_jobid jobid);

int dspqueue_create(int domain, uint32_t flags, uint32_t req_queue_size, uint32_t resp_queue_size,
                    dspqueue_callback_t packet_callback, dspqueue_error_callback_t error_callback,
                    void* callback_context, dspqueue_t* queue);
int dspqueue_close(dspqueue_t queue);
int dspqueue_export(dspqueue_t queue, uint64_t* queue_id);
int dspqueue_write(dspqueue_t queue, uint32_t flags, uint32_t num_buffers,
                   const struct dspqueue_buffer* buffers, uint32_t message_length,
                   const uint8_t* message, uint32_t timeout_us);
int dspqueue_write_noblock(dspqueue_t queue, uint32_t flags, uint32_t num_buffers,
                           const struct dspqueue_buffer* buffers, uint32_t message_length,
                           const uint8_t* message);
int dspqueue_write_early_wakeup_noblock(dspqueue_t queue, uint32_t wakeup_delay,
                                        uint32_t packet_flags);
int dspqueue_read(dspqueue_t queue, uint32_t* flags, uint32_t max_buffers, uint32_t* num_buffers,
                  struct dspqueue_buffer* buffers, uint32_t max_message_length,
                  uint32_t* message_length, uint8_t* message, uint32_t timeout_us);
int dspqueue_read_noblock(dspqueue_t queue, uint32_t* flags, uint32_t max_buffers,
                          uint32_t* num_buffers, struct dspqueue_buffer* buffers,
                          uint32_t max_message_length, uint32_t* message_length, uint8_t* message);
int dspqueue_peek(dspqueue_t queue, uint32_t* flags, uint32_t* num_buffers,
                  uint32_t* message_length, uint32_t timeout_us);
int dspqueue_peek_noblock(dspqueue_t queue, uint32_t* flags, uint32_t* num_buffers,
                          uint32_t* message_length);
int dspqueue_get_stat(dspqueue_t queue, uint32_t stat, uint64_t* value);

void HAP_debug_v2(int level, const char* file, int line, const char* format, ...);
void HAP_debug_runtime(int level, const char* file, int line, const char* format, ...);

#ifdef __cplusplus
}
#endif

#endif /* YASVARA_REMOTE_H */
