// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

package org.yasvara.ims;

import android.annotation.NonNull;
import android.annotation.Nullable;
import android.net.Uri;
import android.os.Message;
import android.os.Messenger;
import android.os.RemoteException;
import android.telecom.VideoProfile;
import android.telephony.PreciseCallState;
import android.telephony.ims.ImsCallProfile;
import android.telephony.ims.ImsCallSessionListener;
import android.telephony.ims.ImsReasonInfo;
import android.telephony.ims.ImsStreamMediaProfile;
import android.telephony.ims.ImsVideoCallProvider;
import android.telephony.ims.RtpHeaderExtension;
import android.telephony.ims.SrvccCall;
import android.telephony.ims.stub.ImsCallSessionImplBase;
import android.util.Log;
import android.view.Surface;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * AOSP {@link ImsCallSessionImplBase} implementation for VoLTE and ViLTE calls, including
 * an embedded {@link ImsVideoCallProvider} wired to {@link NativeImsBridge}.
 */
public class YasvaraImsCallSession extends ImsCallSessionImplBase {

    private static final String TAG = "YasvaraImsCallSession";

    /** Optional lifecycle callback notified when this session is closed or terminated. */
    public interface SessionCloseCallback {
        void onSessionClosed(@NonNull String callId);
    }

    private final int mSlotId;
    private final String mCallId;
    private final NativeImsBridge mBridge;
    @Nullable
    private final SessionCloseCallback mCloseCallback;
    private final Map<String, String> mProperties = new ConcurrentHashMap<>();
    private final YasvaraVideoCallProvider mVideoCallProvider;

    private final Object mLock = new Object();
    private ImsCallProfile mCallProfile;
    private ImsCallProfile mLocalCallProfile;
    private ImsCallProfile mRemoteCallProfile;
    @Nullable
    private ImsCallSessionListener mListener;
    private int mState = State.IDLE;
    private boolean mMuted = false;
    private boolean mMultiparty = false;
    private boolean mHeld = false;
    private boolean mIncoming = false;

    public YasvaraImsCallSession(int slotId, @NonNull String callId,
            @NonNull ImsCallProfile callProfile, @NonNull NativeImsBridge bridge,
            @Nullable SessionCloseCallback closeCallback) {
        mSlotId = slotId;
        mCallId = callId;
        mCallProfile = callProfile;
        mLocalCallProfile = new ImsCallProfile(
                callProfile.getServiceType(), callProfile.getCallType());
        mRemoteCallProfile = new ImsCallProfile(
                callProfile.getServiceType(), callProfile.getCallType());
        mBridge = bridge;
        mCloseCallback = closeCallback;
        mVideoCallProvider = new YasvaraVideoCallProvider();
    }

    public void markIncoming() {
        synchronized (mLock) {
            mIncoming = true;
            mState = State.INITIATED;
        }
    }

    @Override
    @SuppressWarnings("deprecation")
    public void setListener(ImsCallSessionListener listener) {
        synchronized (mLock) {
            mListener = listener;
        }
    }

    @Override
    public void close() {
        synchronized (mLock) {
            mState = State.TERMINATED;
            mListener = null;
        }
        if (mCloseCallback != null) {
            mCloseCallback.onSessionClosed(mCallId);
        }
    }

    @Override
    public String getCallId() {
        return mCallId;
    }

    @Override
    public ImsCallProfile getCallProfile() {
        synchronized (mLock) {
            return mCallProfile;
        }
    }

    @Override
    public ImsCallProfile getLocalCallProfile() {
        synchronized (mLock) {
            return mLocalCallProfile;
        }
    }

    @Override
    public ImsCallProfile getRemoteCallProfile() {
        synchronized (mLock) {
            return mRemoteCallProfile;
        }
    }

    @Override
    public String getProperty(String name) {
        return name != null ? mProperties.get(name) : null;
    }

    @Override
    public int getState() {
        synchronized (mLock) {
            return mState;
        }
    }

    @Override
    public boolean isInCall() {
        synchronized (mLock) {
            return mState == State.ESTABLISHED || mState == State.RENEGOTIATING;
        }
    }

    @Override
    public boolean isMultiparty() {
        synchronized (mLock) {
            return mMultiparty;
        }
    }

    @Override
    public void setMute(boolean muted) {
        synchronized (mLock) {
            mMuted = muted;
        }
        mBridge.setMute(mSlotId, mCallId, muted);
    }

    @Override
    public void start(String callee, ImsCallProfile profile) {
        ImsCallSessionListener listener;
        synchronized (mLock) {
            if (profile != null) {
                mCallProfile = profile;
            }
            mState = State.INITIATED;
            listener = mListener;
        }
        Log.i(TAG, "start: slot=" + mSlotId + " callId=" + mCallId);
        if (listener != null) {
            listener.callSessionInitiating(getCallProfile());
        }
        boolean ok = mBridge.startCall(mSlotId, mCallId, callee != null ? callee : "",
                getCallProfile());
        if (!ok && listener != null) {
            synchronized (mLock) {
                mState = State.TERMINATED;
            }
            listener.callSessionInitiatingFailed(new ImsReasonInfo(
                    ImsReasonInfo.CODE_LOCAL_IMS_SERVICE_DOWN, 0,
                    "Native IMS daemon unavailable"));
        }
    }

    @Override
    public void startConference(String[] participants, ImsCallProfile profile) {
        ImsCallSessionListener listener;
        synchronized (mLock) {
            if (profile != null) {
                mCallProfile = profile;
            }
            mMultiparty = true;
            mState = State.INITIATED;
            listener = mListener;
        }
        Log.i(TAG, "startConference: slot=" + mSlotId + " callId=" + mCallId);
        if (listener != null) {
            listener.callSessionInitiating(getCallProfile());
        }
        mBridge.startConference(mSlotId, mCallId,
                participants != null ? participants : new String[0], getCallProfile());
    }

    @Override
    public void accept(int callType, ImsStreamMediaProfile profile) {
        synchronized (mLock) {
            mState = State.ESTABLISHING;
            mCallProfile.mCallType = callType;
            if (profile != null) {
                mCallProfile.mMediaProfile = profile;
            }
        }
        Log.i(TAG, "accept: slot=" + mSlotId + " callId=" + mCallId + " callType=" + callType);
        mBridge.acceptCall(mSlotId, mCallId, callType, profile);
    }

    @Override
    public void deflect(String deflectNumber) {
        Log.i(TAG, "deflect: slot=" + mSlotId + " callId=" + mCallId);
        mBridge.deflectCall(mSlotId, mCallId, deflectNumber != null ? deflectNumber : "");
    }

    @Override
    public void reject(int reason) {
        ImsCallSessionListener listener;
        synchronized (mLock) {
            mState = State.TERMINATING;
            listener = mListener;
        }
        Log.i(TAG, "reject: slot=" + mSlotId + " callId=" + mCallId + " reason=" + reason);
        mBridge.rejectCall(mSlotId, mCallId, reason);
        if (listener != null) {
            listener.callSessionTerminated(new ImsReasonInfo(reason, 0, "Rejected"));
        }
    }

    @Override
    public void transfer(@NonNull String number, boolean isConfirmationRequired) {
        Log.i(TAG, "transfer: slot=" + mSlotId + " callId=" + mCallId);
        mBridge.transferCall(mSlotId, mCallId, number, isConfirmationRequired);
    }

    @Override
    public void transfer(@NonNull ImsCallSessionImplBase otherSession) {
        String targetCallId = otherSession.getCallId();
        Log.i(TAG, "consultativeTransfer: slot=" + mSlotId + " callId=" + mCallId
                + " targetCallId=" + targetCallId);
        mBridge.transferCall(mSlotId, mCallId, targetCallId != null ? targetCallId : "", true);
    }

    @Override
    public void terminate(int reason) {
        ImsCallSessionListener listener;
        synchronized (mLock) {
            mState = State.TERMINATING;
            listener = mListener;
        }
        Log.i(TAG, "terminate: slot=" + mSlotId + " callId=" + mCallId + " reason=" + reason);
        mBridge.terminateCall(mSlotId, mCallId, reason);
        synchronized (mLock) {
            mState = State.TERMINATED;
        }
        if (listener != null) {
            listener.callSessionTerminated(new ImsReasonInfo(reason, 0, "Terminated"));
        }
    }

    @Override
    public void hold(ImsStreamMediaProfile profile) {
        Log.i(TAG, "hold: slot=" + mSlotId + " callId=" + mCallId);
        synchronized (mLock) {
            mHeld = true;
        }
        mBridge.holdCall(mSlotId, mCallId, profile);
    }

    @Override
    public void resume(ImsStreamMediaProfile profile) {
        Log.i(TAG, "resume: slot=" + mSlotId + " callId=" + mCallId);
        synchronized (mLock) {
            mHeld = false;
        }
        mBridge.resumeCall(mSlotId, mCallId, profile);
    }

    @Override
    public void merge() {
        Log.i(TAG, "merge: slot=" + mSlotId + " callId=" + mCallId);
        mBridge.mergeCall(mSlotId, mCallId);
    }

    @Override
    public void update(int callType, ImsStreamMediaProfile profile) {
        synchronized (mLock) {
            mState = State.RENEGOTIATING;
            mCallProfile.mCallType = callType;
            if (profile != null) {
                mCallProfile.mMediaProfile = profile;
            }
        }
        Log.i(TAG, "update: slot=" + mSlotId + " callId=" + mCallId + " callType=" + callType);
        mBridge.updateCall(mSlotId, mCallId, callType, profile);
    }

    @Override
    public void extendToConference(String[] participants) {
        mBridge.updateConferenceParticipants(mSlotId, mCallId, "extend",
                participants != null ? participants : new String[0]);
    }

    @Override
    public void inviteParticipants(String[] participants) {
        mBridge.updateConferenceParticipants(mSlotId, mCallId, "invite",
                participants != null ? participants : new String[0]);
    }

    @Override
    public void removeParticipants(String[] participants) {
        mBridge.updateConferenceParticipants(mSlotId, mCallId, "remove",
                participants != null ? participants : new String[0]);
    }

    @Override
    public void sendDtmf(char c, Message result) {
        mBridge.sendDtmf(mSlotId, mCallId, c, "burst");
        if (result != null && result.replyTo != null) {
            try {
                Messenger reply = result.replyTo;
                reply.send(result);
            } catch (RemoteException e) {
                Log.w(TAG, "sendDtmf: failed to deliver completion reply", e);
            }
        }
    }

    @Override
    public void startDtmf(char c) {
        mBridge.sendDtmf(mSlotId, mCallId, c, "start");
    }

    @Override
    public void stopDtmf() {
        mBridge.sendDtmf(mSlotId, mCallId, '\0', "stop");
    }

    @Override
    public void sendUssd(String ussdMessage) {
        mBridge.sendUssd(mSlotId, mCallId, ussdMessage != null ? ussdMessage : "");
    }

    @Override
    public ImsVideoCallProvider getImsVideoCallProvider() {
        return mVideoCallProvider;
    }

    @Override
    public void sendRttModifyRequest(ImsCallProfile toProfile) {
        mBridge.sendRttControl(mSlotId, mCallId, "modify_request",
                toProfile != null ? String.valueOf(toProfile.getCallType()) : null);
    }

    @Override
    public void sendRttModifyResponse(boolean status) {
        mBridge.sendRttControl(mSlotId, mCallId, "modify_response", String.valueOf(status));
    }

    @Override
    public void sendRttMessage(String rttMessage) {
        mBridge.sendRttControl(mSlotId, mCallId, "message", rttMessage);
    }

    @Override
    public void sendRtpHeaderExtensions(@NonNull Set<RtpHeaderExtension> rtpHeaderExtensions) {
        mBridge.sendRtpHeaderExtensions(mSlotId, mCallId, rtpHeaderExtensions);
    }

    @Override
    public void callSessionNotifyAnbr(@MediaStreamType int mediaType,
            @MediaStreamDirection int direction, int bitsPerSecond) {
        mBridge.notifyAnbr(mSlotId, mCallId, mediaType, direction, bitsPerSecond);
    }

    // -------------------------------------------------------------------------
    // Native call state updates & SRVCC snapshot
    // -------------------------------------------------------------------------

    public void handleNativeEstablished(@Nullable ImsCallProfile updatedProfile) {
        ImsCallSessionListener listener;
        synchronized (mLock) {
            if (updatedProfile != null) {
                mCallProfile = updatedProfile;
            }
            mState = State.ESTABLISHED;
            listener = mListener;
        }
        if (listener != null) {
            listener.callSessionInitiated(getCallProfile());
        }
    }

    public void handleNativeTerminated(@NonNull ImsReasonInfo reason) {
        ImsCallSessionListener listener;
        synchronized (mLock) {
            if (mState == State.TERMINATED) {
                return;
            }
            mState = State.TERMINATED;
            listener = mListener;
        }
        if (listener != null) {
            listener.callSessionTerminated(reason);
        }
        if (mCloseCallback != null) {
            mCloseCallback.onSessionClosed(mCallId);
        }
    }

    /**
     * Applies a native modem/SIP call state transition (from {@code EVT_CALL_STATE_CHANGED})
     * and dispatches the matching {@link ImsCallSessionListener} callback into Android Telephony.
     */
    public void handleNativeStateChanged(@NonNull String state, boolean held, int reason) {
        ImsCallSessionListener listener;
        ImsCallProfile profile;
        boolean wasEstablished;
        boolean wasHeld;
        int prevState;
        synchronized (mLock) {
            listener = mListener;
            profile = mCallProfile;
            prevState = mState;
            wasEstablished = (mState == State.ESTABLISHED || mState == State.RENEGOTIATING);
            wasHeld = mHeld;
            switch (state) {
                case "ALERTING":
                case "EARLY_MEDIA":
                case "RINGING":
                    if (mState != State.ESTABLISHED && mState != State.TERMINATED) {
                        mState = State.NEGOTIATING;
                    }
                    break;
                case "ESTABLISHED":
                case "ACTIVE":
                    mState = State.ESTABLISHED;
                    mHeld = held;
                    break;
                case "HOLDING":
                case "HELD":
                    mState = State.ESTABLISHED;
                    mHeld = true;
                    break;
                case "TERMINATED":
                case "DISCONNECTED":
                    mState = State.TERMINATED;
                    mHeld = false;
                    break;
                default:
                    return;
            }
        }
        if (listener == null) {
            if ("TERMINATED".equals(state) || "DISCONNECTED".equals(state)) {
                if (mCloseCallback != null) {
                    mCloseCallback.onSessionClosed(mCallId);
                }
            }
            return;
        }
        Log.i(TAG, "handleNativeStateChanged: slot=" + mSlotId + " callId=" + mCallId
                + " prev=" + prevState + " -> " + state + " held=" + held + " reason=" + reason);
        switch (state) {
            case "ALERTING":
            case "EARLY_MEDIA":
            case "RINGING":
                if (prevState != State.NEGOTIATING && prevState != State.ESTABLISHED) {
                    listener.callSessionProgressing(profile.getMediaProfile());
                }
                break;
            case "ESTABLISHED":
            case "ACTIVE":
                if (wasEstablished && wasHeld && !held) {
                    listener.callSessionResumed(profile);
                } else if (!wasEstablished) {
                    listener.callSessionInitiated(profile);
                }
                break;
            case "HOLDING":
            case "HELD":
                if (!wasHeld) {
                    listener.callSessionHeld(profile);
                }
                break;
            case "TERMINATED":
            case "DISCONNECTED":
                if (prevState != State.TERMINATED) {
                    ImsReasonInfo info = new ImsReasonInfo(
                            reason != 0
                                    ? ImsReasonInfo.CODE_USER_TERMINATED_BY_REMOTE
                                    : ImsReasonInfo.CODE_USER_TERMINATED,
                            reason,
                            "Call ended");
                    if (!wasEstablished && !mIncoming && reason != 0) {
                        listener.callSessionInitiatingFailed(info);
                    } else {
                        listener.callSessionTerminated(info);
                    }
                }
                if (mCloseCallback != null) {
                    mCloseCallback.onSessionClosed(mCallId);
                }
                break;
            default:
                break;
        }
    }

    /** Builds an AOSP {@link SrvccCall} snapshot for SRVCC handover reporting. */
    @NonNull
    public SrvccCall toSrvccCall() {
        synchronized (mLock) {
            int preciseState;
            switch (mState) {
                case State.ESTABLISHED:
                case State.RENEGOTIATING:
                    preciseState = mHeld
                            ? PreciseCallState.PRECISE_CALL_STATE_HOLDING
                            : PreciseCallState.PRECISE_CALL_STATE_ACTIVE;
                    break;
                case State.INITIATED:
                    preciseState = mIncoming
                            ? PreciseCallState.PRECISE_CALL_STATE_INCOMING
                            : PreciseCallState.PRECISE_CALL_STATE_DIALING;
                    break;
                case State.NEGOTIATING:
                case State.ESTABLISHING:
                    preciseState = mIncoming
                            ? PreciseCallState.PRECISE_CALL_STATE_INCOMING
                            : PreciseCallState.PRECISE_CALL_STATE_ALERTING;
                    break;
                case State.TERMINATING:
                    preciseState = PreciseCallState.PRECISE_CALL_STATE_DISCONNECTING;
                    break;
                case State.TERMINATED:
                    preciseState = PreciseCallState.PRECISE_CALL_STATE_DISCONNECTED;
                    break;
                default:
                    preciseState = PreciseCallState.PRECISE_CALL_STATE_IDLE;
                    break;
            }
            return new SrvccCall(mCallId, preciseState, mCallProfile);
        }
    }

    /**
     * ViLTE {@link ImsVideoCallProvider} hooked into {@link NativeImsBridge} for camera,
     * preview/display surfaces, zoom, orientation, and SDP session modification.
     */
    private final class YasvaraVideoCallProvider extends ImsVideoCallProvider {

        @Override
        public void onSetCamera(String cameraId) {
            mBridge.sendVideoControl(mSlotId, mCallId, "set_camera", cameraId, null);
        }

        @Override
        public void onSetCamera(String cameraId, int uid) {
            mBridge.sendVideoControl(mSlotId, mCallId, "set_camera",
                    (cameraId != null ? cameraId : "none") + ",uid=" + uid, null);
        }

        @Override
        public void onSetPreviewSurface(Surface surface) {
            mBridge.sendVideoControl(mSlotId, mCallId, "set_preview_surface", null, surface);
        }

        @Override
        public void onSetDisplaySurface(Surface surface) {
            mBridge.sendVideoControl(mSlotId, mCallId, "set_display_surface", null, surface);
        }

        @Override
        public void onSetDeviceOrientation(int rotation) {
            mBridge.sendVideoControl(mSlotId, mCallId, "set_orientation",
                    String.valueOf(rotation), null);
        }

        @Override
        public void onSetZoom(float value) {
            mBridge.sendVideoControl(mSlotId, mCallId, "set_zoom", String.valueOf(value), null);
        }

        @Override
        public void onSendSessionModifyRequest(VideoProfile fromProfile, VideoProfile toProfile) {
            String detail = "from=" + (fromProfile != null ? fromProfile.getVideoState() : -1)
                    + ",to=" + (toProfile != null ? toProfile.getVideoState() : -1);
            mBridge.sendVideoControl(mSlotId, mCallId, "modify_request", detail, null);
        }

        @Override
        public void onSendSessionModifyResponse(VideoProfile responseProfile) {
            String detail = "resp=" + (responseProfile != null
                    ? responseProfile.getVideoState() : -1);
            mBridge.sendVideoControl(mSlotId, mCallId, "modify_response", detail, null);
        }

        @Override
        public void onRequestCameraCapabilities() {
            mBridge.sendVideoControl(mSlotId, mCallId, "request_camera_caps", null, null);
        }

        @Override
        public void onRequestCallDataUsage() {
            mBridge.sendVideoControl(mSlotId, mCallId, "request_data_usage", null, null);
        }

        @Override
        public void onSetPauseImage(Uri uri) {
            mBridge.sendVideoControl(mSlotId, mCallId, "set_pause_image",
                    uri != null ? uri.toString() : "", null);
        }
    }
}
