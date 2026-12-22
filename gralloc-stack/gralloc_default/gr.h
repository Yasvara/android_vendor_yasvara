// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_GRALLOC_DEFAULT_GR_H_
#define YASVARA_GRALLOC_DEFAULT_GR_H_

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <sys/cdefs.h>
#include <unistd.h>

#include <cutils/native_handle.h>
#include <hardware/gralloc.h>

struct private_module_t;
struct private_handle_t;

static const size_t kPageSize = static_cast<size_t>(getpagesize());

inline size_t roundUpToPageSize(size_t x) {
    return (x + (kPageSize - 1)) & ~(kPageSize - 1);
}

int mapFrameBufferLocked(struct private_module_t* module, int format);
int terminateBuffer(gralloc_module_t const* module, private_handle_t* hnd);
int mapBuffer(gralloc_module_t const* module, private_handle_t* hnd);

class Locker {
    pthread_mutex_t mutex_;

  public:
    class Autolock {
        Locker& locker_;

      public:
        inline explicit Autolock(Locker& locker) : locker_(locker) { locker_.lock(); }
        inline ~Autolock() { locker_.unlock(); }
    };
    inline Locker() { pthread_mutex_init(&mutex_, nullptr); }
    inline ~Locker() { pthread_mutex_destroy(&mutex_); }
    inline void lock() { pthread_mutex_lock(&mutex_); }
    inline void unlock() { pthread_mutex_unlock(&mutex_); }
};

#endif  // YASVARA_GRALLOC_DEFAULT_GR_H_
