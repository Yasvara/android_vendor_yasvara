/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

package vendor.yasvara.touch;

/**
 * Shared-memory ring channel metadata returned by ITouchShm.attachConsumer().
 *
 * The consumer maps ringMemfd (ringSizeBytes) and waits on notifyEventfd for
 * low-latency touch frame delivery from the Yasvara OSS THP daemon.
 */
@VintfStability
parcelable TouchShmChannel {
    ParcelFileDescriptor ringMemfd;
    ParcelFileDescriptor notifyEventfd;
    int ringSizeBytes;
    int maxX;
    int maxY;
    int superResFactor;
    int targetRateHz;
    int generation;
}
