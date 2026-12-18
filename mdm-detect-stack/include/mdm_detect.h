//
// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MDM_DETECT_EXPORT __attribute__((visibility("default")))

#define RET_SUCCESS 0
#define RET_FAILED  (-1)

#define MAX_SUPPORTED_MDM 4
#define MAX_NAME_LEN      32
#define MAX_PATH_LEN      255

typedef enum MdmType {
    MDM_TYPE_EXTERNAL = 0,
    MDM_TYPE_INTERNAL = 1,
} MdmType;

typedef enum SubsysState {
    SUBSYS_STATE_UNKNOWN = -1,
    SUBSYS_STATE_OFFLINE = 0,
    SUBSYS_STATE_ONLINE  = 1,
} SubsysState;

// Binary ABI-compatible descriptor (900 bytes / 0x384 stride).
struct mdm_info {
    MdmType type;
    char mdm_name[MAX_NAME_LEN];
    char mdm_link[MAX_NAME_LEN];
    char powerup_node[MAX_PATH_LEN];
    char drv_port[MAX_PATH_LEN];
    char ram_dump_path[MAX_PATH_LEN];
    char esoc_node[MAX_NAME_LEN];
    char mdm_link_extra_data[MAX_NAME_LEN];
};

struct dev_info {
    int num_modems;
    int num_additional_subsystems;
    struct mdm_info mdm_list[MAX_SUPPORTED_MDM];
};

#ifdef __cplusplus
static_assert(sizeof(struct mdm_info) == 0x384, "mdm_info ABI stride must be 900 bytes");
static_assert(offsetof(struct dev_info, mdm_list) == 8, "dev_info::mdm_list must be at offset 8");
#endif

MDM_DETECT_EXPORT int get_system_info(struct dev_info *dev);
MDM_DETECT_EXPORT int get_peripheral_state(const char *subsys_name);
MDM_DETECT_EXPORT int get_subsystem_info(struct dev_info *dev, const char *subsys_name);

MDM_DETECT_EXPORT int esoc_framework_supported(void);
MDM_DETECT_EXPORT int esoc_supported(const char *esoc_dev);
MDM_DETECT_EXPORT int get_esoc_details(struct mdm_info *info, const char *esoc_dev);

MDM_DETECT_EXPORT int get_soc_name(const char *esoc_dev, char *name, size_t len);
MDM_DETECT_EXPORT int get_soc_link(const char *esoc_dev, char *link, size_t len);
MDM_DETECT_EXPORT int get_soc_extra_link_info(const char *esoc_dev, char *info, size_t len);
MDM_DETECT_EXPORT int get_soc_ramdump_path(const char *esoc_dev, char *path, size_t len);
MDM_DETECT_EXPORT int get_soc_port(const char *esoc_dev, char *port, size_t len);
MDM_DETECT_EXPORT int is_sdx(const char *name);

MDM_DETECT_EXPORT extern const char *legacy_modems[];

#ifdef __cplusplus
}  // extern "C"
#endif
