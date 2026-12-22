// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

package org.yasvara.ims;

import android.annotation.NonNull;
import android.content.Context;
import android.media.AudioManager;
import android.telephony.PreciseCallState;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyCallback;
import android.telephony.TelephonyManager;
import android.util.Log;
import android.util.SparseArray;

import java.util.List;
import java.util.concurrent.Executor;

/**
 * Bridges cellular voice call state (CS & VoLTE/IMS) to Qualcomm SM8735/SM8750
 * Audio HAL ({@code audiohalservice.qti} / {@code Telephony.cpp}) via
 * {@code vsid=<VSID>;call_state=<1|2>}.
 */
final class VoiceAudioSessionManager {

    private static final String VOICE_TAG = "YasvaraVoiceAudio";
    private static final long VSID_SLOT_0 = 0x11C05000L; // 297816064
    private static final long VSID_SLOT_1 = 0x11DC5000L; // 299651072
    private static final int CALL_STATE_INACTIVE = 1;
    private static final int CALL_STATE_ACTIVE = 2;
    private static final int MAX_SLOTS = 2;

    private final Context mContext;
    private final Executor mExecutor;
    private final AudioManager mAudioManager;
    private final TelephonyManager mDefaultTelephonyManager;
    private final SubscriptionManager mSubscriptionManager;

    private final Object mLock = new Object();
    private final boolean[] mSlotActive = new boolean[MAX_SLOTS];
    private final boolean[] mSlotCsActive = new boolean[MAX_SLOTS];
    private final boolean[] mSlotImsActive = new boolean[MAX_SLOTS];
    private final SparseArray<SlotCallbackEntry> mSubCallbacks = new SparseArray<>();
    private boolean mStarted = false;
    private DefaultCallStateCallback mDefaultCallback;

    private final SubscriptionManager.OnSubscriptionsChangedListener mSubChangedListener =
            new SubscriptionManager.OnSubscriptionsChangedListener() {
                @Override
                public void onSubscriptionsChanged() {
                    refreshSubscriptionCallbacks();
                }
            };

    private static final class SlotCallbackEntry {
        final TelephonyManager tm;
        final SlotPreciseCallCallback callback;
        final int slotIndex;

        SlotCallbackEntry(TelephonyManager tm, SlotPreciseCallCallback callback, int slotIndex) {
            this.tm = tm;
            this.callback = callback;
            this.slotIndex = slotIndex;
        }
    }

    private final class SlotPreciseCallCallback extends TelephonyCallback
            implements TelephonyCallback.PreciseCallStateListener {
        private final int mSlotIndex;

        SlotPreciseCallCallback(int slotIndex) {
            mSlotIndex = slotIndex;
        }

        @Override
        public void onPreciseCallStateChanged(@NonNull PreciseCallState callState) {
            boolean active = isPreciseStateActive(callState.getForegroundCallState())
                    || isPreciseStateActive(callState.getBackgroundCallState())
                    || isPreciseStateActive(callState.getRingingCallState());
            updateSlotAudioState(mSlotIndex, active, false);
        }
    }

    private final class DefaultCallStateCallback extends TelephonyCallback
            implements TelephonyCallback.CallStateListener {
        @Override
        public void onCallStateChanged(int state) {
            boolean offhook = (state == TelephonyManager.CALL_STATE_OFFHOOK);
            if (offhook) {
                boolean needsRefresh;
                synchronized (mLock) {
                    needsRefresh = (mSubCallbacks.size() == 0);
                }
                if (needsRefresh) {
                    refreshSubscriptionCallbacks();
                }
            }
            int fallbackSlot = resolveDefaultVoiceSlot();
            synchronized (mLock) {
                if (mSubCallbacks.size() == 0) {
                    if (offhook) {
                        mSlotCsActive[fallbackSlot] = true;
                        updateSlotAudioStateLocked(
                                fallbackSlot, mSlotCsActive[fallbackSlot] || mSlotImsActive[fallbackSlot]);
                    } else {
                        for (int slot = 0; slot < MAX_SLOTS; slot++) {
                            mSlotCsActive[slot] = false;
                            updateSlotAudioStateLocked(slot, mSlotImsActive[slot]);
                        }
                    }
                }
            }
        }
    }

    private int resolveDefaultVoiceSlot() {
        try {
            int voiceSubId = SubscriptionManager.getDefaultVoiceSubscriptionId();
            if (SubscriptionManager.isValidSubscriptionId(voiceSubId)) {
                int slotIdx = SubscriptionManager.getSlotIndex(voiceSubId);
                if (slotIdx >= 0 && slotIdx < MAX_SLOTS) {
                    return slotIdx;
                }
            }
        } catch (RuntimeException ignored) {
            // Fall back to slot 0 if SubscriptionManager is not ready.
        }
        return 0;
    }

    VoiceAudioSessionManager(@NonNull Context context, @NonNull Executor executor) {
        mContext = context.getApplicationContext();
        mExecutor = executor;
        mAudioManager = mContext.getSystemService(AudioManager.class);
        mDefaultTelephonyManager = mContext.getSystemService(TelephonyManager.class);
        mSubscriptionManager = mContext.getSystemService(SubscriptionManager.class);
    }

    void start() {
        synchronized (mLock) {
            if (mStarted) {
                return;
            }
            mStarted = true;
        }
        Log.i(VOICE_TAG, "Starting VoiceAudioSessionManager (Qualcomm PAL VSID routing)");
        if (mDefaultTelephonyManager != null) {
            try {
                mDefaultCallback = new DefaultCallStateCallback();
                mDefaultTelephonyManager.registerTelephonyCallback(mExecutor, mDefaultCallback);
            } catch (RuntimeException e) {
                Log.w(VOICE_TAG, "Failed to register default CallStateListener", e);
                mDefaultCallback = null;
            }
        }
        if (mSubscriptionManager != null) {
            try {
                mSubscriptionManager.addOnSubscriptionsChangedListener(
                        mExecutor, mSubChangedListener);
            } catch (RuntimeException e) {
                Log.w(VOICE_TAG, "Failed to register OnSubscriptionsChangedListener", e);
            }
        }
        refreshSubscriptionCallbacks();
    }

    void stop() {
        synchronized (mLock) {
            if (!mStarted) {
                return;
            }
            mStarted = false;
            for (int i = 0; i < mSubCallbacks.size(); i++) {
                SlotCallbackEntry entry = mSubCallbacks.valueAt(i);
                try {
                    entry.tm.unregisterTelephonyCallback(entry.callback);
                } catch (RuntimeException ignored) {
                    // Best-effort teardown.
                }
            }
            mSubCallbacks.clear();
            for (int slot = 0; slot < MAX_SLOTS; slot++) {
                mSlotCsActive[slot] = false;
                mSlotImsActive[slot] = false;
                if (mSlotActive[slot]) {
                    mSlotActive[slot] = false;
                    sendVsidCallState(slot, CALL_STATE_INACTIVE);
                }
            }
        }
        if (mDefaultTelephonyManager != null && mDefaultCallback != null) {
            try {
                mDefaultTelephonyManager.unregisterTelephonyCallback(mDefaultCallback);
            } catch (RuntimeException ignored) {
                // Best-effort teardown.
            }
            mDefaultCallback = null;
        }
        if (mSubscriptionManager != null) {
            try {
                mSubscriptionManager.removeOnSubscriptionsChangedListener(mSubChangedListener);
            } catch (RuntimeException ignored) {
                // Best-effort teardown.
            }
        }
    }

    void notifyImsCallActive(int slotIndex, boolean active) {
        if (slotIndex < 0 || slotIndex >= MAX_SLOTS) {
            return;
        }
        updateSlotAudioState(slotIndex, active, true);
    }

    void clearAllImsCalls() {
        synchronized (mLock) {
            for (int slot = 0; slot < MAX_SLOTS; slot++) {
                mSlotImsActive[slot] = false;
                updateSlotAudioStateLocked(slot, mSlotCsActive[slot]);
            }
        }
    }

    private void refreshSubscriptionCallbacks() {
        if (mSubscriptionManager == null || mDefaultTelephonyManager == null) {
            return;
        }
        List<SubscriptionInfo> subs;
        try {
            subs = mSubscriptionManager.getActiveSubscriptionInfoList();
        } catch (RuntimeException e) {
            Log.w(VOICE_TAG, "getActiveSubscriptionInfoList failed", e);
            return;
        }

        synchronized (mLock) {
            if (!mStarted) {
                return;
            }
            for (int i = mSubCallbacks.size() - 1; i >= 0; i--) {
                int subId = mSubCallbacks.keyAt(i);
                boolean stillActive = false;
                if (subs != null) {
                    for (SubscriptionInfo info : subs) {
                        if (info.getSubscriptionId() == subId) {
                            stillActive = true;
                            break;
                        }
                    }
                }
                if (!stillActive) {
                    SlotCallbackEntry old = mSubCallbacks.valueAt(i);
                    try {
                        old.tm.unregisterTelephonyCallback(old.callback);
                    } catch (RuntimeException ignored) {
                        // Ignore.
                    }
                    mSubCallbacks.removeAt(i);
                    if (old.slotIndex >= 0 && old.slotIndex < MAX_SLOTS) {
                        mSlotCsActive[old.slotIndex] = false;
                        updateSlotAudioStateLocked(
                                old.slotIndex, mSlotImsActive[old.slotIndex]);
                    }
                }
            }

            if (subs == null) {
                return;
            }
            for (SubscriptionInfo info : subs) {
                int subId = info.getSubscriptionId();
                int slotIdx = info.getSimSlotIndex();
                if (slotIdx < 0 || slotIdx >= MAX_SLOTS) {
                    Log.w(VOICE_TAG, "Skipping subscription subId=" + subId
                            + " with invalid slotIdx=" + slotIdx);
                    continue;
                }
                if (mSubCallbacks.get(subId) != null) {
                    continue;
                }
                try {
                    TelephonyManager subTm =
                            mDefaultTelephonyManager.createForSubscriptionId(subId);
                    SlotPreciseCallCallback cb = new SlotPreciseCallCallback(slotIdx);
                    subTm.registerTelephonyCallback(mExecutor, cb);
                    mSubCallbacks.put(subId, new SlotCallbackEntry(subTm, cb, slotIdx));
                    Log.i(VOICE_TAG, "Registered PreciseCallStateListener for subId=" + subId
                            + " slot=" + slotIdx + " (vsid=0x"
                            + Long.toHexString(vsidForSlot(slotIdx)) + ")");
                } catch (RuntimeException e) {
                    Log.w(VOICE_TAG, "Failed to register callback for subId=" + subId, e);
                }
            }
        }
    }

    private void updateSlotAudioState(int slotIndex, boolean active, boolean fromIms) {
        if (slotIndex < 0 || slotIndex >= MAX_SLOTS) {
            return;
        }
        synchronized (mLock) {
            if (fromIms) {
                mSlotImsActive[slotIndex] = active;
            } else {
                mSlotCsActive[slotIndex] = active;
            }
            updateSlotAudioStateLocked(
                    slotIndex, mSlotCsActive[slotIndex] || mSlotImsActive[slotIndex]);
        }
    }

    private void updateSlotAudioStateLocked(int slotIndex, boolean shouldBeActive) {
        if (mSlotActive[slotIndex] == shouldBeActive) {
            return;
        }
        mSlotActive[slotIndex] = shouldBeActive;
        sendVsidCallState(slotIndex, shouldBeActive ? CALL_STATE_ACTIVE : CALL_STATE_INACTIVE);
    }

    private void sendVsidCallState(int slotIndex, int callState) {
        if (mAudioManager == null) {
            Log.w(VOICE_TAG, "AudioManager unavailable; cannot set voice VSID");
            return;
        }
        long vsid = vsidForSlot(slotIndex);
        String params = "vsid=" + vsid + ";call_state=" + callState;
        try {
            mAudioManager.setParameters(params);
            Log.i(VOICE_TAG, "Sent Audio HAL voice params (slot=" + slotIndex + "): " + params);
        } catch (RuntimeException e) {
            Log.e(VOICE_TAG, "AudioManager.setParameters failed: " + params, e);
        }
    }

    /**
     * Engineering self-test hook: explicitly activates or deactivates Qualcomm PAL VSID
     * voice call state for {@code slotIndex} and returns the applied parameter string.
     */
    @NonNull
    String setManualVsidState(int slotIndex, boolean active) {
        int clamped = (slotIndex == 1) ? 1 : 0;
        long vsid = vsidForSlot(clamped);
        int callState = active ? CALL_STATE_ACTIVE : CALL_STATE_INACTIVE;
        synchronized (mLock) {
            mSlotActive[clamped] = active;
        }
        sendVsidCallState(clamped, callState);
        return "vsid=" + vsid + ";call_state=" + callState;
    }

    private static long vsidForSlot(int slotIndex) {
        return (slotIndex == 1) ? VSID_SLOT_1 : VSID_SLOT_0;
    }

    private static boolean isPreciseStateActive(int state) {
        return state == PreciseCallState.PRECISE_CALL_STATE_DIALING
                || state == PreciseCallState.PRECISE_CALL_STATE_ALERTING
                || state == PreciseCallState.PRECISE_CALL_STATE_ACTIVE
                || state == PreciseCallState.PRECISE_CALL_STATE_HOLDING;
    }
}
