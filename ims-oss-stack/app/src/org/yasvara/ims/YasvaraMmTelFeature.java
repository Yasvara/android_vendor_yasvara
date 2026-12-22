// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

package org.yasvara.ims;

import android.annotation.IntRange;
import android.annotation.NonNull;
import android.annotation.Nullable;
import android.os.Bundle;
import android.os.Message;
import android.os.Messenger;
import android.os.RemoteException;
import android.telephony.SmsManager;
import android.telephony.SmsMessage;
import android.telephony.ims.ImsCallProfile;
import android.telephony.ims.ImsCallSessionListener;
import android.telephony.ims.ImsReasonInfo;
import android.telephony.ims.ImsUtListener;
import android.telephony.ims.MediaQualityStatus;
import android.telephony.ims.MediaThreshold;
import android.telephony.ims.RtpHeaderExtensionType;
import android.telephony.ims.SrvccCall;
import android.telephony.ims.feature.CapabilityChangeRequest;
import android.telephony.ims.feature.MmTelFeature;
import android.telephony.ims.stub.ImsCallSessionImplBase;
import android.telephony.ims.stub.ImsRegistrationImplBase;
import android.telephony.ims.stub.ImsSmsImplBase;
import android.telephony.ims.stub.ImsUtImplBase;
import android.util.Log;
import android.util.SparseArray;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * AOSP {@link MmTelFeature} implementation for Yasvara OS supporting VoLTE, ViLTE,
 * SMSoIP ({@link ImsSmsImplBase}), UT/XCAP supplementary services ({@link ImsUtImplBase}),
 * and SRVCC handover hooks.
 */
public class YasvaraMmTelFeature extends MmTelFeature {

    private static final String TAG = "YasvaraMmTelFeature";

    private final int mSlotId;
    private final int mSubscriptionId;
    private final boolean mEmergencyOnly;
    private final NativeImsBridge mBridge;
    private final YasvaraImsRegistration mRegistration;
    private final Executor mExecutor;

    private final Object mCapLock = new Object();
    /** Requested capability configuration per RAT (returned by queryCapabilityConfiguration). */
    private final SparseArray<MmTelCapabilities> mConfigCapsByRat = new SparseArray<>();
    /** Live modem-reported capabilities (reported via notifyCapabilitiesStatusChanged). */
    private MmTelCapabilities mAvailableCaps = new MmTelCapabilities(0);
    private final Runnable mOnDeregisteredCallback = this::clearAvailableCapabilities;
    private final Map<String, YasvaraImsCallSession> mActiveSessions = new ConcurrentHashMap<>();
    private final Map<Integer, MediaThreshold> mMediaThresholds = new ConcurrentHashMap<>();
    private final Map<Integer, MediaQualityStatus> mMediaQuality = new ConcurrentHashMap<>();

    private final YasvaraImsSmsImpl mSmsImpl;
    private final YasvaraImsUtImpl mUtImpl;

    public YasvaraMmTelFeature(int slotId, int subscriptionId, boolean emergencyOnly,
            @NonNull NativeImsBridge bridge, @NonNull YasvaraImsRegistration registration,
            @NonNull Executor executor) {
        super(executor);
        mSlotId = slotId;
        mSubscriptionId = subscriptionId;
        mEmergencyOnly = emergencyOnly;
        mBridge = bridge;
        mRegistration = registration;
        mExecutor = executor;
        mSmsImpl = new YasvaraImsSmsImpl(executor);
        mUtImpl = new YasvaraImsUtImpl();
        mRegistration.addOnDeregisteredListener(mOnDeregisteredCallback);
        setFeatureState(STATE_READY);
    }

    @Override
    public void onFeatureReady() {
        Log.i(TAG, "onFeatureReady: slot=" + mSlotId + " sub=" + mSubscriptionId
                + " emergencyOnly=" + mEmergencyOnly);
        setFeatureState(STATE_READY);
    }

    @Override
    public void onFeatureRemoved() {
        Log.i(TAG, "onFeatureRemoved: slot=" + mSlotId + " sub=" + mSubscriptionId);
        mRegistration.removeOnDeregisteredListener(mOnDeregisteredCallback);
        synchronized (mCapLock) {
            mAvailableCaps = new MmTelCapabilities(0);
        }
        setFeatureState(STATE_UNAVAILABLE);
        for (YasvaraImsCallSession session : mActiveSessions.values()) {
            session.close();
        }
        mActiveSessions.clear();
        mMediaThresholds.clear();
        mMediaQuality.clear();
    }

    @Override
    public boolean queryCapabilityConfiguration(@MmTelCapabilities.MmTelCapability int capability,
            @ImsRegistrationImplBase.ImsRegistrationTech int radioTech) {
        synchronized (mCapLock) {
            MmTelCapabilities caps = mConfigCapsByRat.get(radioTech);
            return caps != null && caps.isCapable(capability);
        }
    }

    @Override
    public void changeEnabledCapabilities(@NonNull CapabilityChangeRequest request,
            @NonNull CapabilityCallbackProxy c) {
        synchronized (mCapLock) {
            for (CapabilityChangeRequest.CapabilityPair pair : request.getCapabilitiesToEnable()) {
                MmTelCapabilities caps = getOrCreateConfigCapsLocked(pair.getRadioTech());
                caps.addCapabilities(pair.getCapability());
                mBridge.updateCapability(mSlotId, pair.getCapability(), pair.getRadioTech(), true);
            }
            for (CapabilityChangeRequest.CapabilityPair pair : request.getCapabilitiesToDisable()) {
                MmTelCapabilities caps = getOrCreateConfigCapsLocked(pair.getRadioTech());
                caps.removeCapabilities(pair.getCapability());
                mBridge.updateCapability(mSlotId, pair.getCapability(), pair.getRadioTech(), false);
            }
        }
        Log.i(TAG, "changeEnabledCapabilities: slot=" + mSlotId
                + " updated requested config (awaiting modem EVT_CAPABILITY_STATUS)");
    }

    /**
     * Updates live modem-reported MMTEL capabilities from {@code EVT_CAPABILITY_STATUS}
     * and notifies Android Telephony.
     */
    public void handleNativeCapabilitiesChanged(int capMask) {
        MmTelCapabilities updated;
        synchronized (mCapLock) {
            mAvailableCaps = new MmTelCapabilities(capMask);
            updated = new MmTelCapabilities(mAvailableCaps.getMask());
        }
        Log.i(TAG, "handleNativeCapabilitiesChanged: slot=" + mSlotId + " available=" + updated);
        notifyCapabilitiesStatusChanged(updated);
    }

    /**
     * Immediately clears live MMTEL capabilities to 0 on IMS deregistration or bridge
     * disconnect so Telephony falls back to CS/NAS for MO SMS and voice.
     */
    public void clearAvailableCapabilities() {
        synchronized (mCapLock) {
            mAvailableCaps = new MmTelCapabilities(0);
        }
        Log.i(TAG, "clearAvailableCapabilities: slot=" + mSlotId + " cleared available caps to 0");
        notifyCapabilitiesStatusChanged(new MmTelCapabilities(0));
    }

    private MmTelCapabilities getOrCreateConfigCapsLocked(int radioTech) {
        MmTelCapabilities caps = mConfigCapsByRat.get(radioTech);
        if (caps == null) {
            caps = new MmTelCapabilities();
            mConfigCapsByRat.put(radioTech, caps);
        }
        return caps;
    }

    @Override
    public @Nullable ImsCallProfile createCallProfile(int callSessionType, int callType) {
        return new ImsCallProfile(callSessionType, callType);
    }

    @Override
    public @Nullable ImsCallSessionImplBase createCallSession(@NonNull ImsCallProfile profile) {
        String callId = UUID.randomUUID().toString();
        YasvaraImsCallSession session = new YasvaraImsCallSession(
                mSlotId, callId, profile, mBridge, mActiveSessions::remove);
        mActiveSessions.put(callId, session);
        Log.i(TAG, "createCallSession: slot=" + mSlotId + " callId=" + callId
                + " callType=" + profile.getCallType());
        return session;
    }

    /** Delivers an incoming SIP INVITE from {@link NativeImsBridge} into Android Telephony. */
    public @Nullable YasvaraImsCallSession handleNativeIncomingCall(@NonNull String callId,
            @NonNull ImsCallProfile profile, @NonNull Bundle extras) {
        YasvaraImsCallSession session = new YasvaraImsCallSession(
                mSlotId, callId, profile, mBridge, mActiveSessions::remove);
        session.markIncoming();
        mActiveSessions.put(callId, session);
        ImsCallSessionListener listener = notifyIncomingCall(session, callId, extras);
        if (listener != null) {
            session.setListener(listener);
        }
        return session;
    }

    @Override
    public @ProcessCallResult int shouldProcessCall(@NonNull String[] numbers) {
        boolean voiceCapable;
        synchronized (mCapLock) {
            voiceCapable = mAvailableCaps.isCapable(MmTelCapabilities.CAPABILITY_TYPE_VOICE);
        }
        if (mRegistration.isRegistered() && voiceCapable) {
            return PROCESS_CALL_IMS;
        }
        return PROCESS_CALL_CSFB;
    }

    @Override
    public void changeOfferedRtpHeaderExtensionTypes(
            @NonNull Set<RtpHeaderExtensionType> extensionTypes) {
        mBridge.changeOfferedRtpHeaderExtensionTypes(mSlotId, extensionTypes);
    }

    @Override
    public void setMediaThreshold(@MediaQualityStatus.MediaSessionType int mediaSessionType,
            @NonNull MediaThreshold mediaThreshold) {
        mMediaThresholds.put(mediaSessionType, mediaThreshold);
    }

    @Override
    public void clearMediaThreshold(@MediaQualityStatus.MediaSessionType int mediaSessionType) {
        mMediaThresholds.remove(mediaSessionType);
    }

    @Override
    public @Nullable MediaQualityStatus queryMediaQualityStatus(
            @MediaQualityStatus.MediaSessionType int mediaSessionType) {
        return mMediaQuality.get(mediaSessionType);
    }

    @Override
    public void setUiTtyMode(int mode, @Nullable Message onCompleteMessage) {
        mBridge.setUiTtyMode(mSlotId, mode);
        if (onCompleteMessage != null && onCompleteMessage.replyTo != null) {
            try {
                Messenger reply = onCompleteMessage.replyTo;
                reply.send(onCompleteMessage);
            } catch (RemoteException e) {
                Log.w(TAG, "setUiTtyMode: failed to notify completion", e);
            }
        }
    }

    @Override
    public void setTerminalBasedCallWaitingStatus(boolean enabled) {
        Log.i(TAG, "setTerminalBasedCallWaitingStatus: slot=" + mSlotId + " enabled=" + enabled);
        mBridge.setTerminalBasedCallWaiting(mSlotId, enabled);
    }

    // -------------------------------------------------------------------------
    // SRVCC Handover Hooks (3GPP TS 23.216 / TS 24.237)
    // -------------------------------------------------------------------------

    @Override
    public void notifySrvccStarted(@NonNull Consumer<List<SrvccCall>> consumer) {
        List<SrvccCall> snapshot = new ArrayList<>();
        for (YasvaraImsCallSession session : mActiveSessions.values()) {
            snapshot.add(session.toSrvccCall());
        }
        Log.i(TAG, "notifySrvccStarted: slot=" + mSlotId + " calls=" + snapshot.size());
        mBridge.notifySrvccEvent(mSlotId, "started", snapshot);
        consumer.accept(snapshot);
    }

    @Override
    public void notifySrvccCompleted() {
        Log.i(TAG, "notifySrvccCompleted: slot=" + mSlotId + " releasing IMS call resources");
        mBridge.notifySrvccEvent(mSlotId, "completed", null);
        for (YasvaraImsCallSession session : mActiveSessions.values()) {
            session.close();
        }
        mActiveSessions.clear();
    }

    @Override
    public void notifySrvccFailed() {
        Log.w(TAG, "notifySrvccFailed: slot=" + mSlotId
                + " recovering IMS calls (SIP UPDATE: failure to transition to CS domain)");
        mBridge.notifySrvccEvent(mSlotId, "failed", null);
    }

    @Override
    public void notifySrvccCanceled() {
        Log.i(TAG, "notifySrvccCanceled: slot=" + mSlotId
                + " recovering IMS calls (SIP UPDATE: handover canceled)");
        mBridge.notifySrvccEvent(mSlotId, "canceled", null);
    }

    // -------------------------------------------------------------------------
    // SMSoIP & UT/SS Implementations
    // -------------------------------------------------------------------------

    @Override
    public @NonNull ImsSmsImplBase getSmsImplementation() {
        return mSmsImpl;
    }

    @Override
    public @NonNull ImsUtImplBase getUt() {
        return mUtImpl;
    }

    public @Nullable YasvaraImsCallSession getSession(@NonNull String callId) {
        return mActiveSessions.get(callId);
    }

    /** Dispatches a native VoLTE/ViLTE call state update from {@link NativeImsBridge}. */
    public void handleNativeCallStateChanged(@NonNull String callId, @NonNull String state,
            boolean held, int reason) {
        YasvaraImsCallSession session = mActiveSessions.get(callId);
        if (session == null) {
            Log.d(TAG, "handleNativeCallStateChanged: slot=" + mSlotId
                    + " unknown callId=" + callId + " state=" + state);
            return;
        }
        session.handleNativeStateChanged(state, held, reason);
    }

    /** Delivers a native MO SMS send success event to {@link YasvaraImsSmsImpl}. */
    public void handleNativeSmsSendSuccess(int token, int messageRef) {
        mSmsImpl.onSendSmsResultSuccess(token, messageRef);
    }

    /** Delivers a native MO SMS send failure event with CS fallback to {@link YasvaraImsSmsImpl}. */
    public void handleNativeSmsSendError(int token, int messageRef, int reason,
            int networkErrorCode) {
        mSmsImpl.onSendSmsResultError(token, messageRef,
                ImsSmsImplBase.SEND_STATUS_ERROR_FALLBACK, reason, networkErrorCode);
    }

    /** Delivers a native MT SMS PDU to {@link YasvaraImsSmsImpl}. */
    public void handleNativeSmsReceived(int token, @NonNull @SmsMessage.Format String format,
            @NonNull byte[] pdu) {
        mSmsImpl.onSmsReceived(token, format, pdu);
    }

    /**
     * SMS over IP ({@link ImsSmsImplBase}) implementation bridging RP-DATA/RP-ACK/RP-SMMA
     * PDUs to {@code yasvara-sip} via {@link NativeImsBridge}.
     */
    private final class YasvaraImsSmsImpl extends ImsSmsImplBase {

        YasvaraImsSmsImpl(@NonNull Executor executor) {
            super(executor);
        }

        @Override
        public void sendSms(int token, @IntRange(from = 0, to = 65535) int messageRef,
                @SmsMessage.Format String format, String smsc, boolean isRetry, byte[] pdu) {
            Log.i(TAG, "sendSms: slot=" + mSlotId + " token=" + token
                    + " ref=" + messageRef + " format=" + format + " retry=" + isRetry);
            boolean sent = mBridge.sendSms(mSlotId, token, messageRef,
                    format != null ? format : SmsMessage.FORMAT_3GPP,
                    smsc, isRetry, pdu != null ? pdu : new byte[0]);
            if (!sent) {
                onSendSmsResultError(token, messageRef, SEND_STATUS_ERROR_FALLBACK,
                        SmsManager.RESULT_ERROR_NO_SERVICE, RESULT_NO_NETWORK_ERROR);
            }
        }

        @Override
        public void onMemoryAvailable(int token) {
            Log.i(TAG, "onMemoryAvailable: slot=" + mSlotId + " token=" + token);
            boolean sent = mBridge.sendSmsMemoryAvailable(mSlotId, token);
            if (!sent) {
                onMemoryAvailableResult(token, SEND_STATUS_ERROR, RESULT_NO_NETWORK_ERROR);
            }
        }

        @Override
        public void acknowledgeSms(int token, @IntRange(from = 0, to = 65535) int messageRef,
                @DeliverStatusResult int result) {
            mBridge.acknowledgeSms(mSlotId, token, messageRef, result, null);
        }

        @Override
        public void acknowledgeSms(int token, @IntRange(from = 0, to = 65535) int messageRef,
                @DeliverStatusResult int result, @NonNull byte[] pdu) {
            mBridge.acknowledgeSms(mSlotId, token, messageRef, result, pdu);
        }

        @Override
        public void acknowledgeSmsReport(int token, @IntRange(from = 0, to = 65535) int messageRef,
                @StatusReportResult int result) {
            mBridge.acknowledgeSmsReport(mSlotId, token, messageRef, result);
        }

        @Override
        public @SmsMessage.Format String getSmsFormat() {
            return SmsMessage.FORMAT_3GPP;
        }

        @Override
        public void onReady() {
            Log.i(TAG, "YasvaraImsSmsImpl ready on slot=" + mSlotId);
        }
    }

    /**
     * UT/XCAP Supplementary Services ({@link ImsUtImplBase}) implementation for call forwarding,
     * call barring, call waiting, and caller ID services.
     */
    private final class YasvaraImsUtImpl extends ImsUtImplBase {

        private final AtomicInteger mNextRequestId = new AtomicInteger(1);
        @Nullable
        private volatile ImsUtListener mUtListener;

        @Override
        public void setListener(ImsUtListener listener) {
            mUtListener = listener;
        }

        private int dispatchUt(@NonNull String op, @Nullable Bundle extras) {
            int reqId = mNextRequestId.getAndIncrement();
            boolean ok = mBridge.sendUtRequest(mSlotId, reqId, op, extras);
            if (!ok) {
                ImsUtListener listener = mUtListener;
                if (listener != null) {
                    listener.onUtConfigurationQueryFailed(reqId, new ImsReasonInfo(
                            ImsReasonInfo.CODE_UT_SERVICE_UNAVAILABLE, 0,
                            "Native IMS UT backend unavailable"));
                }
            }
            return reqId;
        }

        @Override
        public int queryCallBarring(int cbType) {
            return dispatchUt("query_cb:" + cbType, null);
        }

        @Override
        public int queryCallBarringForServiceClass(int cbType, int serviceClass) {
            return dispatchUt("query_cb:" + cbType + ":" + serviceClass, null);
        }

        @Override
        public int queryCallForward(int condition, String number) {
            return dispatchUt("query_cf:" + condition, null);
        }

        @Override
        public int queryCallWaiting() {
            return dispatchUt("query_cw", null);
        }

        @Override
        public int queryClir() {
            return dispatchUt("query_clir", null);
        }

        @Override
        public int queryClip() {
            return dispatchUt("query_clip", null);
        }

        @Override
        public int queryColr() {
            return dispatchUt("query_colr", null);
        }

        @Override
        public int queryColp() {
            return dispatchUt("query_colp", null);
        }

        @Override
        public int transact(Bundle ssInfo) {
            return dispatchUt("transact", ssInfo);
        }

        @Override
        public int updateCallBarring(@CallBarringMode int cbType, int action, String[] barrList) {
            return dispatchUt("update_cb:" + cbType + ":" + action, null);
        }

        @Override
        public int updateCallBarringForServiceClass(@CallBarringMode int cbType, int action,
                String[] barrList, int serviceClass) {
            return dispatchUt("update_cb:" + cbType + ":" + action + ":" + serviceClass, null);
        }

        @Override
        public int updateCallBarringWithPassword(int cbType, int action,
                @Nullable String[] barrList, int serviceClass, @NonNull String password) {
            return dispatchUt("update_cb_pwd:" + cbType + ":" + action + ":" + serviceClass, null);
        }

        @Override
        public int updateCallForward(int action, int condition, String number, int serviceClass,
                int timeSeconds) {
            return dispatchUt("update_cf:" + action + ":" + condition + ":" + serviceClass, null);
        }

        @Override
        public int updateCallWaiting(boolean enable, int serviceClass) {
            return dispatchUt("update_cw:" + enable + ":" + serviceClass, null);
        }

        @Override
        public int updateClir(int clirMode) {
            return dispatchUt("update_clir:" + clirMode, null);
        }

        @Override
        public int updateClip(boolean enable) {
            return dispatchUt("update_clip:" + enable, null);
        }

        @Override
        public int updateColr(int presentation) {
            return dispatchUt("update_colr:" + presentation, null);
        }

        @Override
        public int updateColp(boolean enable) {
            return dispatchUt("update_colp:" + enable, null);
        }
    }
}
