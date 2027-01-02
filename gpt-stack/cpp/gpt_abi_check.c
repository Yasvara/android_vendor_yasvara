/* SPDX-FileCopyrightText: The Yasvara Project */
/* SPDX-License-Identifier: Apache-2.0 */

/*
 * Compile-time LP64 ABI assertions and zero-overhead C ABI export forwarders
 * for `libgpt_yasvara` (`vendor/lib64/libgpt.so`).
 */

#include <dirent.h>
#include <fcntl.h>
#include <linux/bsg.h>
#include <stddef.h>
#include <stdint.h>

#define YASVARA_EXPORT __attribute__((visibility("default")))

typedef struct {
    uint32_t sector_size;
    int32_t ctx_id;
    uint32_t num_sectors;
    uint8_t target_guid[16];
} gpt_partition_info_t;

_Static_assert(sizeof(gpt_partition_info_t) == 28, "GptPartitionInfo must be 28B");
_Static_assert(offsetof(gpt_partition_info_t, ctx_id) == 4, "ctx_id offset");
_Static_assert(offsetof(gpt_partition_info_t, num_sectors) == 8, "num_sectors offset");
_Static_assert(offsetof(gpt_partition_info_t, target_guid) == 12, "target_guid offset");

_Static_assert(sizeof(struct sg_io_v4) == 160, "sg_io_v4 must be 160B on LP64");
_Static_assert(offsetof(struct sg_io_v4, request_len) == 0x0c, "sg_io_v4.request_len");
_Static_assert(offsetof(struct sg_io_v4, request) == 0x10, "sg_io_v4.request");
_Static_assert(offsetof(struct sg_io_v4, max_response_len) == 0x2c, "sg_io_v4.max_response_len");
_Static_assert(offsetof(struct sg_io_v4, response) == 0x30, "sg_io_v4.response");
_Static_assert(offsetof(struct sg_io_v4, dout_xfer_len) == 0x3c, "sg_io_v4.dout_xfer_len");
_Static_assert(offsetof(struct sg_io_v4, din_xfer_len) == 0x44, "sg_io_v4.din_xfer_len");
_Static_assert(offsetof(struct sg_io_v4, dout_xferp) == 0x48, "sg_io_v4.dout_xferp");
_Static_assert(offsetof(struct sg_io_v4, din_xferp) == 0x50, "sg_io_v4.din_xferp");
_Static_assert(offsetof(struct sg_io_v4, info) == 0x7c, "sg_io_v4.info");

_Static_assert(offsetof(struct dirent, d_name) == 19, "dirent.d_name must be at offset 19");
_Static_assert(O_RDWR == 2, "O_RDWR == 2");
_Static_assert(O_SYNC == 0x101000, "O_SYNC == 0x101000");
_Static_assert(O_CLOEXEC == 0x80000, "O_CLOEXEC == 0x80000");

extern int32_t yasvara_gpt_init(gpt_partition_info_t *info);
extern int32_t yasvara_gpt_init_service(void);
extern int32_t yasvara_parti_access_sanity_check(uint32_t ctx_id, uint32_t start_lba, uint32_t num_sectors);
extern int32_t yasvara_gpt_read(uint32_t ctx_id, uint32_t start_lba, uint32_t num_sectors, uint8_t *buf, uint32_t *out_bytes);
extern int32_t yasvara_gpt_write(uint32_t ctx_id, uint32_t start_lba, uint32_t num_sectors, const uint8_t *buf, uint32_t *out_bytes);
extern int32_t yasvara_smci_dispatch(uint8_t *buf, size_t len);
extern int32_t yasvara_ufs_bsg_read(const char *bdev_name, uint32_t lba, size_t len, uint8_t *buf);
extern int32_t yasvara_ufs_bsg_write(const char *bdev_name, uint32_t lba, size_t len, const uint8_t *buf);

YASVARA_EXPORT int32_t gpt_init(gpt_partition_info_t *info) {
    return yasvara_gpt_init(info);
}

YASVARA_EXPORT int32_t gpt_init_service(void) {
    return yasvara_gpt_init_service();
}

YASVARA_EXPORT int32_t parti_access_sanity_check(uint32_t ctx_id, uint32_t start_lba, uint32_t num_sectors) {
    return yasvara_parti_access_sanity_check(ctx_id, start_lba, num_sectors);
}

YASVARA_EXPORT int32_t gpt_read(uint32_t ctx_id, uint32_t start_lba, uint32_t num_sectors, uint8_t *buf, uint32_t *out_bytes) {
    return yasvara_gpt_read(ctx_id, start_lba, num_sectors, buf, out_bytes);
}

YASVARA_EXPORT int32_t gpt_write(uint32_t ctx_id, uint32_t start_lba, uint32_t num_sectors, const uint8_t *buf, uint32_t *out_bytes) {
    return yasvara_gpt_write(ctx_id, start_lba, num_sectors, buf, out_bytes);
}

YASVARA_EXPORT int32_t smci_dispatch(uint8_t *buf, size_t len) {
    return yasvara_smci_dispatch(buf, len);
}

YASVARA_EXPORT int32_t ufs_bsg_read(const char *bdev_name, uint32_t lba, size_t len, uint8_t *buf) {
    return yasvara_ufs_bsg_read(bdev_name, lba, len, buf);
}

YASVARA_EXPORT int32_t ufs_bsg_write(const char *bdev_name, uint32_t lba, size_t len, const uint8_t *buf) {
    return yasvara_ufs_bsg_write(bdev_name, lba, len, buf);
}
