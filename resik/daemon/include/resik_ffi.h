/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void resik_free_string(char* ptr);
bool resik_is_busy(void);
void resik_cancel_operation(void);
char* resik_status_json(void);
char* resik_get_policy_json(void);
char* resik_set_policy_json(const char* policy_json);
char* resik_scan_and_plan_json(const char* pkg_ctx_json, const char* options_json);
char* resik_get_last_plan_json(void);
char* resik_execute_plan_json(const char* req_json);
char* resik_quarantine_path_json(const char* path);
char* resik_list_recovery_bin_json(void);
char* resik_restore_recovery_bin_json(const char* item_ids_json);
char* resik_purge_recovery_bin_json(const char* item_ids_json, bool expired_only);
int resik_run_cli(int argc, const char* const* argv);

#ifdef __cplusplus
}
#endif
