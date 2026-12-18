// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

package org.yasvara.ims;

import android.annotation.IntRange;
import android.annotation.NonNull;
import android.annotation.Nullable;
import android.net.Uri;
import android.telephony.ims.ImsReasonInfo;
import android.telephony.ims.ImsRegistrationAttributes;
import android.telephony.ims.stub.ImsRegistrationImplBase;
import android.util.Log;

import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executor;

/**
 * AOSP {@link ImsRegistrationImplBase} implementation for Yasvara OS.
 *
 * <p>Tracks IMS registration state across LTE (VoLTE), NR (VoNR), IWLAN (VoWiFi), and
 * cross-SIM transports, forwarding framework triggers to {@link NativeImsBridge} and
 * reporting native SIP registration state transitions back to Android Telephony.
 */
public class YasvaraImsRegistration extends ImsRegistrationImplBase {

    private static final String TAG = "YasvaraImsRegistration";

    private final int mSlotId;
    private final int mSubscriptionId;
    private final NativeImsBridge mBridge;

    private final Object mStateLock = new Object();
    @ImsRegistrationTech
    private int mCurrentTech = REGISTRATION_TECH_NONE;
    private boolean mRegistered = false;
    private final CopyOnWriteArrayList<Runnable> mDeregisteredListeners =
            new CopyOnWriteArrayList<>();

    public YasvaraImsRegistration(int slotId, int subscriptionId,
            @NonNull NativeImsBridge bridge, @NonNull Executor executor) {
        super(executor);
        mSlotId = slotId;
        mSubscriptionId = subscriptionId;
        mBridge = bridge;
    }

    public int getSlotId() {
        return mSlotId;
    }

    public int getSubscriptionId() {
        return mSubscriptionId;
    }

    @ImsRegistrationTech
    public int getCurrentRegistrationTech() {
        synchronized (mStateLock) {
            return mCurrentTech;
        }
    }

    public boolean isRegistered() {
        synchronized (mStateLock) {
            return mRegistered;
        }
    }

    public void addOnDeregisteredListener(@NonNull Runnable listener) {
        mDeregisteredListeners.addIfAbsent(listener);
    }

    public void removeOnDeregisteredListener(@NonNull Runnable listener) {
        mDeregisteredListeners.remove(listener);
    }

    @Override
    public void updateSipDelegateRegistration() {
        Log.i(TAG, "updateSipDelegateRegistration: slot=" + mSlotId + " sub=" + mSubscriptionId);
        mBridge.updateSipDelegateRegistration(mSlotId);
    }

    @Override
    public void triggerSipDelegateDeregistration() {
        Log.i(TAG, "triggerSipDelegateDeregistration: slot=" + mSlotId + " sub=" + mSubscriptionId);
        mBridge.triggerSipDelegateDeregistration(mSlotId);
    }

    @Override
    public void triggerFullNetworkRegistration(@IntRange(from = 100, to = 699) int sipCode,
            @Nullable String sipReason) {
        Log.i(TAG, "triggerFullNetworkRegistration: slot=" + mSlotId
                + " sipCode=" + sipCode + " reason=" + sipReason);
        mBridge.triggerFullNetworkRegistration(mSlotId, sipCode, sipReason);
    }

    @Override
    public void triggerDeregistration(@ImsDeregistrationReason int reason) {
        Log.i(TAG, "triggerDeregistration: slot=" + mSlotId + " reason=" + reason);
        mBridge.triggerDeregistration(mSlotId, reason);
        handleNativeDeregistered(
                new ImsReasonInfo(ImsReasonInfo.CODE_LOCAL_IMS_SERVICE_DOWN, 0,
                        "Deregistration triggered: " + reason),
                REGISTRATION_TECH_NONE);
    }

    // -------------------------------------------------------------------------
    // Native event callbacks -> AOSP ImsRegistrationImplBase final notifications
    // -------------------------------------------------------------------------

    public void handleNativeRegistering(@ImsRegistrationTech int imsRadioTech,
            @Nullable Set<String> featureTags) {
        synchronized (mStateLock) {
            mCurrentTech = imsRadioTech;
            mRegistered = false;
        }
        ImsRegistrationAttributes.Builder builder =
                new ImsRegistrationAttributes.Builder(imsRadioTech);
        if (featureTags != null && !featureTags.isEmpty()) {
            builder.setFeatureTags(featureTags);
        }
        onRegistering(builder.build());
    }

    public void handleNativeRegistered(@ImsRegistrationTech int imsRadioTech,
            @Nullable Set<String> featureTags) {
        synchronized (mStateLock) {
            mCurrentTech = imsRadioTech;
            mRegistered = true;
        }
        ImsRegistrationAttributes.Builder builder =
                new ImsRegistrationAttributes.Builder(imsRadioTech);
        if (featureTags != null && !featureTags.isEmpty()) {
            builder.setFeatureTags(featureTags);
        }
        onRegistered(builder.build());
    }

    public void handleNativeDeregistered(@Nullable ImsReasonInfo info,
            @ImsRegistrationTech int imsRadioTech) {
        synchronized (mStateLock) {
            mCurrentTech = REGISTRATION_TECH_NONE;
            mRegistered = false;
        }
        for (Runnable listener : mDeregisteredListeners) {
            try {
                listener.run();
            } catch (RuntimeException e) {
                Log.w(TAG, "handleNativeDeregistered: listener failed", e);
            }
        }
        ImsReasonInfo reason = info != null
                ? info
                : new ImsReasonInfo(ImsReasonInfo.CODE_UNSPECIFIED, 0, "Deregistered");
        onDeregistered(reason, 0 /* suggestedAction */, imsRadioTech);
    }

    public void handleNativeTechnologyChangeFailed(@ImsRegistrationTech int imsRadioTech,
            @Nullable ImsReasonInfo info) {
        onTechnologyChangeFailed(imsRadioTech, info);
    }

    public void handleNativeSubscriberAssociatedUriChanged(@NonNull Uri[] uris) {
        onSubscriberAssociatedUriChanged(uris);
    }
}
