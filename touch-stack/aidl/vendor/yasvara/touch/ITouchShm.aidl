/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

package vendor.yasvara.touch;

import vendor.yasvara.touch.TouchShmChannel;

/**
 * Companion VINTF-stable AIDL interface for attaching a shared-memory touch
 * consumer (e.g. InputFlinger) to the Yasvara OSS THP daemon.
 *
 * Registered as `vendor.yasvara.touch.ITouchShm/default` alongside
 * `vendor.xiaomi.hw.touchfeature.ITouchFeature/default`.
 */
@VintfStability
interface ITouchShm {
    TouchShmChannel attachConsumer(int touchId, IBinder clientToken);
    void detachConsumer(int touchId, IBinder clientToken);
}
