// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

package org.yasvara.ims;

import android.annotation.NonNull;
import android.annotation.Nullable;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Uri;
import android.os.Bundle;
import android.telephony.ims.ImsCallProfile;
import android.telephony.ims.ImsReasonInfo;
import android.telephony.ims.ImsStreamMediaProfile;
import android.telephony.ims.RtpHeaderExtension;
import android.telephony.ims.RtpHeaderExtensionType;
import android.telephony.ims.SipMessage;
import android.telephony.ims.SrvccCall;
import android.util.Log;
import android.view.Surface;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * IPC bridge between {@link YasvaraImsService} and the native Yasvara IMS stack
 * ({@code imsdaemon_yasvara}, {@code yasvara-sip}, and {@code yasvara-rtp}).
 *
 * <p>Uses a length-prefixed binary framing protocol over an AF_UNIX domain socket
 * ({@link #DEFAULT_SOCKET_NAME}) with an optional JNI fast-path when
 * {@code libyasvara_ims_jni.so} is present in the image.
 */
public final class NativeImsBridge implements AutoCloseable {

    private static final String TAG = "YasvaraImsBridge";

    /** Abstract/reserved Unix domain socket exposed by imsdaemon. */
    public static final String DEFAULT_SOCKET_NAME = "ims_ipc";

    /** Wire protocol magic header ("YIMS"). */
    private static final int PROTOCOL_MAGIC = 0x59494D53;
    private static final int PROTOCOL_VERSION = 1;
    private static final int MAX_PAYLOAD_BYTES = 256 * 1024;
    private static final long RECONNECT_BACKOFF_MS = 1000L;

    // Outbound command opcodes (Java ImsService -> native imsdaemon_yasvara / yasvara-sip / yasvara-rtp)
    public static final int CMD_ENABLE_IMS = 0x0001;
    public static final int CMD_DISABLE_IMS = 0x0002;
    public static final int CMD_RESET_IMS = 0x0003;
    public static final int CMD_UPDATE_CAPABILITIES = 0x0004;
    public static final int CMD_TRIGGER_FULL_REG = 0x0005;
    public static final int CMD_TRIGGER_DEREG = 0x0006;
    public static final int CMD_UPDATE_SIP_DELEGATE_REG = 0x0007;
    public static final int CMD_DEREG_SIP_DELEGATE = 0x0008;
    public static final int CMD_UPDATE_IMS_PDN = 0x0009;

    public static final int CMD_CALL_START = 0x0101;
    public static final int CMD_CALL_START_CONF = 0x0102;
    public static final int CMD_CALL_ACCEPT = 0x0103;
    public static final int CMD_CALL_REJECT = 0x0104;
    public static final int CMD_CALL_TERMINATE = 0x0105;
    public static final int CMD_CALL_HOLD = 0x0106;
    public static final int CMD_CALL_RESUME = 0x0107;
    public static final int CMD_CALL_MERGE = 0x0108;
    public static final int CMD_CALL_UPDATE = 0x0109;
    public static final int CMD_CALL_DEFLECT = 0x010A;
    public static final int CMD_CALL_TRANSFER = 0x010B;
    public static final int CMD_CALL_MUTE = 0x010C;
    public static final int CMD_CALL_DTMF = 0x010D;
    public static final int CMD_CALL_USSD = 0x010E;
    public static final int CMD_CALL_RTT = 0x010F;
    public static final int CMD_CALL_RTP_EXT = 0x0110;
    public static final int CMD_CALL_ANBR = 0x0111;
    public static final int CMD_CALL_CONF_PARTICIPANTS = 0x0112;

    public static final int CMD_VIDEO_CONTROL = 0x0201;
    public static final int CMD_SMS_SEND = 0x0301;
    public static final int CMD_SMS_ACK = 0x0302;
    public static final int CMD_SMS_ACK_REPORT = 0x0303;
    public static final int CMD_SMS_MEMORY_AVAILABLE = 0x0304;
    public static final int CMD_UT_REQUEST = 0x0401;
    public static final int CMD_SRVCC_EVENT = 0x0501;
    public static final int CMD_SIP_DELEGATE_CREATE = 0x0601;
    public static final int CMD_SIP_DELEGATE_DESTROY = 0x0602;
    public static final int CMD_SIP_DELEGATE_SEND = 0x0603;
    public static final int CMD_TTY_MODE = 0x0701;
    public static final int CMD_TB_CALL_WAITING = 0x0702;

    // Engineering / Self-Test debug opcodes
    public static final int CMD_DEBUG_INJECT_VOICE_IND = 0x0F01;
    public static final int CMD_DEBUG_INJECT_SMS = 0x0F02;
    public static final int CMD_DEBUG_DIAG_SNAPSHOT = 0x0F03;

    // Inbound event opcodes (native imsdaemon_yasvara -> Java ImsService)
    public static final int EVT_REG_STATE_CHANGED = 0x8001;
    public static final int EVT_REG_URI_CHANGED = 0x8002;
    public static final int EVT_CAPABILITY_STATUS = 0x8003;
    public static final int EVT_INCOMING_CALL = 0x8101;
    public static final int EVT_CALL_STATE_CHANGED = 0x8102;
    public static final int EVT_SMS_SEND_RESULT = 0x8301;
    public static final int EVT_SMS_RECEIVED = 0x8302;
    public static final int EVT_SMS_STATUS_REPORT = 0x8303;
    public static final int EVT_UT_RESPONSE = 0x8401;
    public static final int EVT_SIP_DELEGATE_MESSAGE = 0x8601;
    public static final int EVT_DEBUG_DIAG_SNAPSHOT = 0x8F03;

    private static volatile boolean sJniLoaded = false;

    static {
        try {
            System.loadLibrary("yasvara_ims_jni");
            sJniLoaded = true;
            Log.i(TAG, "Loaded libyasvara_ims_jni fast-path");
        } catch (UnsatisfiedLinkError e) {
            Log.i(TAG, "libyasvara_ims_jni not present; using Unix socket IPC ("
                    + DEFAULT_SOCKET_NAME + ")");
        }
    }

    /** Listener for asynchronous unsolicited events from the native IMS stack. */
    public interface NativeImsEventListener {
        void onNativeEvent(int slotId, int eventOpcode, int token, @NonNull byte[] payload);

        /** Called when an active native IPC socket connection drops. */
        default void onBridgeDisconnected() {}
    }

    private final String mSocketName;
    private final AtomicBoolean mRunning = new AtomicBoolean(false);
    private final AtomicInteger mNextToken = new AtomicInteger(1);
    private final CopyOnWriteArrayList<NativeImsEventListener> mListeners =
            new CopyOnWriteArrayList<>();
    private final Object mWriteLock = new Object();
    private final ExecutorService mIoExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "YasvaraImsBridge-IO");
        t.setDaemon(true);
        return t;
    });

    @Nullable
    private volatile LocalSocket mSocket;
    @Nullable
    private volatile DataOutputStream mOut;

    public NativeImsBridge() {
        this(DEFAULT_SOCKET_NAME);
    }

    public NativeImsBridge(@NonNull String socketName) {
        mSocketName = socketName;
    }

    public boolean isJniAvailable() {
        return sJniLoaded;
    }

    public int nextToken() {
        return mNextToken.getAndIncrement();
    }

    public void addEventListener(@NonNull NativeImsEventListener listener) {
        mListeners.addIfAbsent(listener);
    }

    public void removeEventListener(@NonNull NativeImsEventListener listener) {
        mListeners.remove(listener);
    }

    public void start() {
        if (!mRunning.compareAndSet(false, true)) {
            return;
        }
        Log.i(TAG, "Starting NativeImsBridge (socket=" + mSocketName + ", jni=" + sJniLoaded + ")");
        mIoExecutor.execute(this::readerLoop);
    }

    @Override
    public void close() {
        if (!mRunning.compareAndSet(true, false)) {
            return;
        }
        closeSocketQuietly();
        mIoExecutor.shutdownNow();
        mListeners.clear();
        Log.i(TAG, "NativeImsBridge closed");
    }

    // -------------------------------------------------------------------------
    // Registration & IMS lifecycle commands
    // -------------------------------------------------------------------------

    public boolean enableIms(int slotId, int subscriptionId) {
        return sendUtf8Command(slotId, CMD_ENABLE_IMS, nextToken(), "subId=" + subscriptionId);
    }

    public boolean disableIms(int slotId, int subscriptionId) {
        return sendUtf8Command(slotId, CMD_DISABLE_IMS, nextToken(), "subId=" + subscriptionId);
    }

    public boolean resetIms(int slotId) {
        return sendUtf8Command(slotId, CMD_RESET_IMS, nextToken(), "reset");
    }

    public boolean triggerFullNetworkRegistration(int slotId, int sipCode,
            @Nullable String sipReason) {
        String body = "sipCode=" + sipCode + ";reason=" + (sipReason != null ? sipReason : "");
        return sendUtf8Command(slotId, CMD_TRIGGER_FULL_REG, nextToken(), body);
    }

    public boolean triggerDeregistration(int slotId, int reason) {
        return sendUtf8Command(slotId, CMD_TRIGGER_DEREG, nextToken(), "reason=" + reason);
    }

    public boolean updateSipDelegateRegistration(int slotId) {
        return sendUtf8Command(slotId, CMD_UPDATE_SIP_DELEGATE_REG, nextToken(), "update");
    }

    public boolean triggerSipDelegateDeregistration(int slotId) {
        return sendUtf8Command(slotId, CMD_DEREG_SIP_DELEGATE, nextToken(), "dereg");
    }

    public boolean updateCapability(int slotId, int capability, int radioTech, boolean enabled) {
        String body = "cap=" + capability + ";rat=" + radioTech + ";enabled=" + enabled;
        return sendUtf8Command(slotId, CMD_UPDATE_CAPABILITIES, nextToken(), body);
    }

    public boolean updateImsPdn(int slotId, @Nullable String iface, @Nullable String ipv4,
            @Nullable String ipv6) {
        String body = "iface=" + (iface != null ? iface : "")
                + ";ipv4=" + (ipv4 != null ? ipv4 : "")
                + ";ipv6=" + (ipv6 != null ? ipv6 : "");
        return sendUtf8Command(slotId, CMD_UPDATE_IMS_PDN, nextToken(), body);
    }

    // -------------------------------------------------------------------------
    // Call & Media control commands (yasvara-sip / yasvara-rtp)
    // -------------------------------------------------------------------------

    public boolean startCall(int slotId, @NonNull String callId, @NonNull String callee,
            @NonNull ImsCallProfile profile) {
        String body = "callId=" + callId + ";callee=" + callee
                + ";serviceType=" + profile.getServiceType()
                + ";callType=" + profile.getCallType();
        return sendUtf8Command(slotId, CMD_CALL_START, nextToken(), body);
    }

    public boolean startConference(int slotId, @NonNull String callId,
            @NonNull String[] participants, @NonNull ImsCallProfile profile) {
        String body = "callId=" + callId + ";count=" + participants.length
                + ";callType=" + profile.getCallType();
        return sendUtf8Command(slotId, CMD_CALL_START_CONF, nextToken(), body);
    }

    public boolean acceptCall(int slotId, @NonNull String callId, int callType,
            @Nullable ImsStreamMediaProfile profile) {
        String body = "callId=" + callId + ";callType=" + callType
                + ";audioQuality=" + (profile != null ? profile.getAudioQuality() : 0);
        return sendUtf8Command(slotId, CMD_CALL_ACCEPT, nextToken(), body);
    }

    public boolean rejectCall(int slotId, @NonNull String callId, int reason) {
        return sendUtf8Command(slotId, CMD_CALL_REJECT, nextToken(),
                "callId=" + callId + ";reason=" + reason);
    }

    public boolean terminateCall(int slotId, @NonNull String callId, int reason) {
        return sendUtf8Command(slotId, CMD_CALL_TERMINATE, nextToken(),
                "callId=" + callId + ";reason=" + reason);
    }

    public boolean holdCall(int slotId, @NonNull String callId,
            @Nullable ImsStreamMediaProfile profile) {
        return sendUtf8Command(slotId, CMD_CALL_HOLD, nextToken(), "callId=" + callId);
    }

    public boolean resumeCall(int slotId, @NonNull String callId,
            @Nullable ImsStreamMediaProfile profile) {
        return sendUtf8Command(slotId, CMD_CALL_RESUME, nextToken(), "callId=" + callId);
    }

    public boolean mergeCall(int slotId, @NonNull String callId) {
        return sendUtf8Command(slotId, CMD_CALL_MERGE, nextToken(), "callId=" + callId);
    }

    public boolean updateCall(int slotId, @NonNull String callId, int callType,
            @Nullable ImsStreamMediaProfile profile) {
        return sendUtf8Command(slotId, CMD_CALL_UPDATE, nextToken(),
                "callId=" + callId + ";callType=" + callType);
    }

    public boolean deflectCall(int slotId, @NonNull String callId, @NonNull String deflectNumber) {
        return sendUtf8Command(slotId, CMD_CALL_DEFLECT, nextToken(),
                "callId=" + callId + ";target=" + deflectNumber);
    }

    public boolean transferCall(int slotId, @NonNull String callId, @NonNull String target,
            boolean isConfirmationRequired) {
        return sendUtf8Command(slotId, CMD_CALL_TRANSFER, nextToken(),
                "callId=" + callId + ";target=" + target + ";confirm=" + isConfirmationRequired);
    }

    public boolean setMute(int slotId, @NonNull String callId, boolean muted) {
        return sendUtf8Command(slotId, CMD_CALL_MUTE, nextToken(),
                "callId=" + callId + ";muted=" + muted);
    }

    public boolean sendDtmf(int slotId, @NonNull String callId, char digit,
            @NonNull String mode) {
        return sendUtf8Command(slotId, CMD_CALL_DTMF, nextToken(),
                "callId=" + callId + ";mode=" + mode + ";digit=" + digit);
    }

    public boolean sendUssd(int slotId, @NonNull String callId, @NonNull String ussdMessage) {
        return sendUtf8Command(slotId, CMD_CALL_USSD, nextToken(),
                "callId=" + callId + ";ussd=" + ussdMessage);
    }

    /** Engineering API: injects a wire-level QMI_VOICE_ALL_CALL_STATUS_IND into imsdaemon. */
    public boolean debugInjectVoiceInd(int slotId, int modemCallId, @NonNull String state,
            @NonNull String caller, boolean video, boolean isMt, int reason) {
        String body = "modemCallId=" + modemCallId
                + ";state=" + state
                + ";caller=" + caller
                + ";video=" + video
                + ";mt=" + isMt
                + ";reason=" + reason;
        return sendUtf8Command(slotId, CMD_DEBUG_INJECT_VOICE_IND, nextToken(), body);
    }

    /** Engineering API: injects a 3GPP TS 23.040 MT SMSoIP PDU into imsdaemon. */
    public boolean debugInjectSms(int slotId) {
        return sendUtf8Command(slotId, CMD_DEBUG_INJECT_SMS, nextToken(), "test=smsoip");
    }

    /** Engineering API: queries live QMI/IMS/Voice diagnostic snapshot from imsdaemon. */
    public boolean debugQueryDiagSnapshot(int slotId) {
        return sendUtf8Command(slotId, CMD_DEBUG_DIAG_SNAPSHOT, nextToken(), "query=diag");
    }

    public boolean sendRttControl(int slotId, @NonNull String callId, @NonNull String action,
            @Nullable String payload) {
        return sendUtf8Command(slotId, CMD_CALL_RTT, nextToken(),
                "callId=" + callId + ";action=" + action
                        + (payload != null ? ";payload=" + payload : ""));
    }

    public boolean sendRtpHeaderExtensions(int slotId, @NonNull String callId,
            @NonNull Set<RtpHeaderExtension> extensions) {
        return sendUtf8Command(slotId, CMD_CALL_RTP_EXT, nextToken(),
                "callId=" + callId + ";count=" + extensions.size());
    }

    public boolean changeOfferedRtpHeaderExtensionTypes(int slotId,
            @NonNull Set<RtpHeaderExtensionType> types) {
        return sendUtf8Command(slotId, CMD_CALL_RTP_EXT, nextToken(),
                "offeredCount=" + types.size());
    }

    public boolean notifyAnbr(int slotId, @NonNull String callId, int mediaType, int direction,
            int bitsPerSecond) {
        return sendUtf8Command(slotId, CMD_CALL_ANBR, nextToken(),
                "callId=" + callId + ";media=" + mediaType + ";dir=" + direction
                        + ";bps=" + bitsPerSecond);
    }

    public boolean updateConferenceParticipants(int slotId, @NonNull String callId,
            @NonNull String action, @NonNull String[] participants) {
        return sendUtf8Command(slotId, CMD_CALL_CONF_PARTICIPANTS, nextToken(),
                "callId=" + callId + ";action=" + action + ";count=" + participants.length);
    }

    public boolean sendVideoControl(int slotId, @NonNull String callId, @NonNull String action,
            @Nullable String detail, @Nullable Surface surface) {
        if (sJniLoaded && surface != null) {
            nativeSetVideoSurface(slotId, callId, action, surface);
        }
        String body = "callId=" + callId + ";action=" + action
                + (detail != null ? ";detail=" + detail : "")
                + ";hasSurface=" + (surface != null);
        return sendUtf8Command(slotId, CMD_VIDEO_CONTROL, nextToken(), body);
    }

    // -------------------------------------------------------------------------
    // SMSoIP, UT/SS, SRVCC, and SIP Delegate commands
    // -------------------------------------------------------------------------

    public boolean sendSms(int slotId, int token, int messageRef, @NonNull String format,
            @Nullable String smsc, boolean isRetry, @NonNull byte[] pdu) {
        String header = "ref=" + messageRef + ";fmt=" + format
                + ";smsc=" + (smsc != null ? smsc : "") + ";retry=" + isRetry
                + ";pduLen=" + pdu.length;
        byte[] headerBytes = header.getBytes(StandardCharsets.UTF_8);
        byte[] frame = new byte[headerBytes.length + 1 + pdu.length];
        System.arraycopy(headerBytes, 0, frame, 0, headerBytes.length);
        frame[headerBytes.length] = 0;
        System.arraycopy(pdu, 0, frame, headerBytes.length + 1, pdu.length);
        return sendFrame(slotId, CMD_SMS_SEND, token, frame);
    }

    public boolean acknowledgeSms(int slotId, int token, int messageRef, int result,
            @Nullable byte[] pdu) {
        String body = "ref=" + messageRef + ";result=" + result
                + ";pduLen=" + (pdu != null ? pdu.length : 0);
        return sendUtf8Command(slotId, CMD_SMS_ACK, token, body);
    }

    public boolean acknowledgeSmsReport(int slotId, int token, int messageRef, int result) {
        return sendUtf8Command(slotId, CMD_SMS_ACK_REPORT, token,
                "ref=" + messageRef + ";result=" + result);
    }

    public boolean sendSmsMemoryAvailable(int slotId, int token) {
        return sendUtf8Command(slotId, CMD_SMS_MEMORY_AVAILABLE, token, "smma");
    }

    public boolean sendUtRequest(int slotId, int requestId, @NonNull String operation,
            @Nullable Bundle extras) {
        String body = "op=" + operation + (extras != null ? ";keys=" + extras.size() : "");
        return sendUtf8Command(slotId, CMD_UT_REQUEST, requestId, body);
    }

    public boolean notifySrvccEvent(int slotId, @NonNull String state,
            @Nullable List<SrvccCall> calls) {
        int count = calls != null ? calls.size() : 0;
        return sendUtf8Command(slotId, CMD_SRVCC_EVENT, nextToken(),
                "state=" + state + ";callCount=" + count);
    }

    public boolean setUiTtyMode(int slotId, int mode) {
        return sendUtf8Command(slotId, CMD_TTY_MODE, nextToken(), "mode=" + mode);
    }

    public boolean setTerminalBasedCallWaiting(int slotId, boolean enabled) {
        return sendUtf8Command(slotId, CMD_TB_CALL_WAITING, nextToken(), "enabled=" + enabled);
    }

    public boolean createSipDelegate(int slotId, int subscriptionId,
            @NonNull Set<String> featureTags) {
        return sendUtf8Command(slotId, CMD_SIP_DELEGATE_CREATE, nextToken(),
                "subId=" + subscriptionId + ";tags=" + String.join(",", featureTags));
    }

    public boolean destroySipDelegate(int slotId, int reason) {
        return sendUtf8Command(slotId, CMD_SIP_DELEGATE_DESTROY, nextToken(), "reason=" + reason);
    }

    public boolean sendSipDelegateMessage(int slotId, @NonNull SipMessage message) {
        byte[] raw = message.toEncodedMessage();
        return sendFrame(slotId, CMD_SIP_DELEGATE_SEND, nextToken(), raw);
    }

    // -------------------------------------------------------------------------
    // Low-level framed transport
    // -------------------------------------------------------------------------

    private boolean sendUtf8Command(int slotId, int opcode, int token, @NonNull String body) {
        return sendFrame(slotId, opcode, token, body.getBytes(StandardCharsets.UTF_8));
    }

    public boolean sendFrame(int slotId, int opcode, int token, @NonNull byte[] payload) {
        if (sJniLoaded) {
            return nativeSendCommand(slotId, opcode, token, payload) == 0;
        }
        synchronized (mWriteLock) {
            DataOutputStream out = mOut;
            if (out == null) {
                Log.d(TAG, "Bridge not connected; queued/dropped opcode=0x"
                        + Integer.toHexString(opcode) + " slot=" + slotId);
                return false;
            }
            try {
                out.writeInt(PROTOCOL_MAGIC);
                out.writeInt(PROTOCOL_VERSION);
                out.writeInt(slotId);
                out.writeInt(opcode);
                out.writeInt(token);
                out.writeInt(payload.length);
                if (payload.length > 0) {
                    out.write(payload);
                }
                out.flush();
                return true;
            } catch (IOException e) {
                Log.w(TAG, "Failed to write IPC frame opcode=0x" + Integer.toHexString(opcode), e);
                if (closeSocketQuietly()) {
                    notifyBridgeDisconnected();
                }
                return false;
            }
        }
    }

    private void readerLoop() {
        while (mRunning.get()) {
            try {
                LocalSocket socket = new LocalSocket();
                socket.connect(new LocalSocketAddress(
                        mSocketName, LocalSocketAddress.Namespace.RESERVED));
                synchronized (mWriteLock) {
                    mSocket = socket;
                    mOut = new DataOutputStream(socket.getOutputStream());
                }
                Log.i(TAG, "Connected to native IMS daemon socket: " + mSocketName);

                DataInputStream in = new DataInputStream(socket.getInputStream());
                while (mRunning.get()) {
                    int magic = in.readInt();
                    int version = in.readInt();
                    int slotId = in.readInt();
                    int opcode = in.readInt();
                    int token = in.readInt();
                    int length = in.readInt();
                    if (magic != PROTOCOL_MAGIC || version != PROTOCOL_VERSION
                            || length < 0 || length > MAX_PAYLOAD_BYTES) {
                        throw new IOException("Invalid IPC frame header: magic=0x"
                                + Integer.toHexString(magic) + " ver=" + version + " len=" + length);
                    }
                    byte[] payload = new byte[length];
                    if (length > 0) {
                        in.readFully(payload);
                    }
                    dispatchNativeEvent(slotId, opcode, token, payload);
                }
            } catch (EOFException e) {
                Log.w(TAG, "Native IMS daemon closed IPC socket");
            } catch (IOException e) {
                if (mRunning.get()) {
                    Log.d(TAG, "Native IMS socket unavailable (" + e.getMessage()
                            + "); retrying in " + RECONNECT_BACKOFF_MS + "ms");
                }
            } finally {
                if (closeSocketQuietly()) {
                    notifyBridgeDisconnected();
                }
            }

            if (mRunning.get()) {
                try {
                    Thread.sleep(RECONNECT_BACKOFF_MS);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    private void dispatchNativeEvent(int slotId, int opcode, int token, @NonNull byte[] payload) {
        for (NativeImsEventListener listener : mListeners) {
            try {
                listener.onNativeEvent(slotId, opcode, token, payload);
            } catch (RuntimeException e) {
                Log.e(TAG, "Listener failed for opcode=0x" + Integer.toHexString(opcode), e);
            }
        }
    }

    private void notifyBridgeDisconnected() {
        for (NativeImsEventListener listener : mListeners) {
            try {
                listener.onBridgeDisconnected();
            } catch (RuntimeException e) {
                Log.e(TAG, "Listener failed on bridge disconnect", e);
            }
        }
    }

    private boolean closeSocketQuietly() {
        boolean hadSocket;
        synchronized (mWriteLock) {
            mOut = null;
            hadSocket = mSocket != null;
            if (mSocket != null) {
                try {
                    mSocket.close();
                } catch (IOException ignored) {
                }
                mSocket = null;
            }
        }
        return hadSocket;
    }

    /** Optional JNI entrypoints provided by libyasvara_ims_jni.so when built with JNI support. */
    private static native int nativeSendCommand(int slotId, int opcode, int token, byte[] payload);

    private static native int nativeSetVideoSurface(int slotId, String callId, String action,
            Surface surface);
}
