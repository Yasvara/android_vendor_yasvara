/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
package yasvara.resik;

/**
 * Resik — Lazy native storage intelligence and maintenance daemon (`resikd`).
 *
 * Capabilities implemented in zero-dependency Rust (`libresik_core`):
 * - App Cache         : Expendable app caches & transient WebView/shader data
 * - Orphaned Data     : Uninstalled app leftovers corroborated with packages.xml
 * - Clutter & Temp    : Thumbnails, temp files, logs, empty folders & stale APKs
 * - Exact Duplicates  : 5-stage duplicate detector with byte-for-byte verification
 * - Custom Rules      : User-defined structured non-wildcard cleanup rules
 * - Storage Breakdown : Measured vs. physical attribution, large files & dir rollups
 * - Recovery Bin      : Atomic same-mount quarantine vault with TTL & quota guard
 *
 * `resikd` is woken on demand by `servicemanager` and exits to 0 KB RAM after 30s idle.
 */
interface IResik {
    /** Live daemon phase, active scan/clean progress, scanned files and bytes as JSON. */
    @utf8InCpp String statusJson();

    /** Reads persistent policy (Protected list, Custom Rules, Recovery Bin quota, Activity Log). */
    @utf8InCpp String getPolicyJson();

    /** Atomically validates and persists updated policy JSON to `/data/system/resik/policy.json`. */
    @utf8InCpp String setPolicyJson(in @utf8InCpp String policyJson);

    /**
     * Executes a single-pass read-only VFS scan across enabled scopes using the live
     * multi-user package context from Laras, returning a cryptographically tokened
     * CleanupPlan JSON (`plan_digest`, per-item `(dev, ino, size, mtime_sec)` tokens,
     * and full Storage Breakdown including top large files and directory rollups).
     */
    @utf8InCpp String scanAndPlanJson(in @utf8InCpp String packageContextJson, in @utf8InCpp String optionsJson);

    /**
     * Last completed plan, including the Storage Breakdown snapshot written at scan time.
     * Survives `resikd` idle exit. `{}` when no plan is stored.
     */
    @utf8InCpp String getLastPlanJson();

    /** Revalidates selected plan items via `openat(O_NOFOLLOW)` + `fstatat` and executes cleanup. */
    @utf8InCpp String executePlanJson(in @utf8InCpp String executionRequestJson);

    /** Moves a single file from Quick Review directly into the Recovery Bin. */
    @utf8InCpp String quarantinePathJson(in @utf8InCpp String path);

    /** Lists quarantined items currently held in the Recovery Bin with timestamps. */
    @utf8InCpp String listRecoveryBinJson();

    /** Restores selected (or all if empty) Recovery Bin items back to their original paths. */
    @utf8InCpp String restoreRecoveryBinJson(in @utf8InCpp String itemIdsJson);

    /** Permanently purges selected or TTL-expired items from the Recovery Bin. */
    @utf8InCpp String purgeRecoveryBinJson(in @utf8InCpp String itemIdsJson, boolean expiredOnly);

    /** Requests immediate cooperative cancellation of an active scan or cleanup job. */
    oneway void cancelOperation();
}
