// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

package org.yasvara.ims;

import android.annotation.NonNull;
import android.annotation.Nullable;
import android.content.Context;
import android.media.AudioManager;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.TelephonyNetworkSpecifier;
import android.net.Uri;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import android.os.Bundle;
import android.telephony.PreciseCallState;
import android.telephony.SmsManager;
import android.telephony.SmsMessage;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyCallback;
import android.telephony.TelephonyManager;
import android.telephony.ims.DelegateMessageCallback;
import android.telephony.ims.DelegateRequest;
import android.telephony.ims.DelegateStateCallback;
import android.telephony.ims.ImsCallProfile;
import android.telephony.ims.ImsReasonInfo;
import android.telephony.ims.ImsService;
import android.telephony.ims.SipDelegateManager;
import android.telephony.ims.SipMessage;
import android.telephony.ims.feature.ImsFeature;
import android.telephony.ims.feature.MmTelFeature;
import android.telephony.ims.feature.RcsFeature;
import android.telephony.ims.stub.ImsConfigImplBase;
import android.telephony.ims.stub.ImsFeatureConfiguration;
import android.telephony.ims.stub.ImsRegistrationImplBase;
import android.telephony.ims.stub.ImsSmsImplBase;
import android.telephony.ims.stub.SipDelegate;
import android.telephony.ims.stub.SipTransportImplBase;
import android.util.Log;
import android.util.SparseArray;
import android.util.SparseIntArray;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Pure AOSP {@link ImsService} privileged app for Yasvara OS 17 (Android 16/17 API).
 *
 * <p>Provides VoLTE, ViLTE, Emergency MMTEL, SMSoIP, UT/SS, SRVCC handover hooks,
 * and SIP Delegate transport backed by {@link NativeImsBridge}.
 */
public class YasvaraImsService extends ImsService
        implements NativeImsBridge.NativeImsEventListener {

    private static final String TAG = "YasvaraImsService";
    private static volatile YasvaraImsService sInstance;

    private final ExecutorService mExecutor = Executors.newFixedThreadPool(2, r -> {
        Thread t = new Thread(r, "YasvaraImsService-Worker");
        t.setDaemon(true);
        return t;
    });

    private final NativeImsBridge mBridge = new NativeImsBridge();
    private VoiceAudioSessionManager mVoiceAudioManager;
    private final Object mSlotLock = new Object();
    private final SparseArray<YasvaraMmTelFeature> mMmTelFeatures = new SparseArray<>();
    private final SparseArray<YasvaraImsRegistration> mRegistrations = new SparseArray<>();
    private final SparseArray<ImsConfigImplBase> mConfigs = new SparseArray<>();
    private final SparseArray<YasvaraSipTransport> mSipTransports = new SparseArray<>();
    private final SparseArray<ConnectivityManager.NetworkCallback> mImsPdnCallbacks =
            new SparseArray<>();
    private final SparseArray<Set<String>> mActiveImsCallIds = new SparseArray<>();
    private final SparseIntArray mSlotRegTech = new SparseIntArray();
    private final SparseArray<String> mLastDiagSnapshot = new SparseArray<>();
    private final List<String> mEventRing = new ArrayList<>();

    public static @Nullable YasvaraImsService getInstance() {
        return sInstance;
    }

    public @NonNull NativeImsBridge getBridge() {
        return mBridge;
    }

    public @Nullable VoiceAudioSessionManager getVoiceAudioManager() {
        return mVoiceAudioManager;
    }

    public @Nullable YasvaraMmTelFeature getMmTelFeature(int slotId) {
        synchronized (mSlotLock) {
            return mMmTelFeatures.get(slotId);
        }
    }

    public @Nullable YasvaraImsRegistration getRegistration(int slotId) {
        synchronized (mSlotLock) {
            return mRegistrations.get(slotId);
        }
    }

    public @NonNull String getLastDiagSnapshot(int slotId) {
        synchronized (mSlotLock) {
            String s = mLastDiagSnapshot.get(slotId);
            return s != null ? s : "";
        }
    }

    public @NonNull List<String> getRecentEvents() {
        synchronized (mSlotLock) {
            return new ArrayList<>(mEventRing);
        }
    }

    void recordEngEvent(@NonNull String line) {
        synchronized (mSlotLock) {
            if (mEventRing.size() >= 64) {
                mEventRing.remove(0);
            }
            mEventRing.add(line);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        sInstance = this;
        Log.i(TAG, "onCreate: initializing YasvaraImsService");
        mVoiceAudioManager = new VoiceAudioSessionManager(this, mExecutor);
        mVoiceAudioManager.start();
        mBridge.addEventListener(this);
        mBridge.start();
    }

    @Override
    public void onDestroy() {
        Log.i(TAG, "onDestroy: shutting down YasvaraImsService");
        if (sInstance == this) {
            sInstance = null;
        }
        if (mVoiceAudioManager != null) {
            mVoiceAudioManager.stop();
            mVoiceAudioManager = null;
        }
        releaseAllImsPdns();
        mBridge.removeEventListener(this);
        mBridge.close();
        mExecutor.shutdownNow();
        super.onDestroy();
    }

    @Override
    public @NonNull Executor getExecutor() {
        return mExecutor;
    }

    @Override
    public ImsFeatureConfiguration querySupportedImsFeatures() {
        int slotCount = getActiveSlotCount();
        ImsFeatureConfiguration.Builder builder = new ImsFeatureConfiguration.Builder();
        for (int slotId = 0; slotId < slotCount; slotId++) {
            builder.addFeature(slotId, ImsFeature.FEATURE_MMTEL);
            builder.addFeature(slotId, ImsFeature.FEATURE_EMERGENCY_MMTEL);
            builder.addFeature(slotId, ImsFeature.FEATURE_RCS);
        }
        ImsFeatureConfiguration config = builder.build();
        Log.i(TAG, "querySupportedImsFeatures: slots=" + slotCount + " config=" + config);
        return config;
    }

    @Override
    public @ImsServiceCapability long getImsServiceCapabilities() {
        // CAPABILITY_EMERGENCY_OVER_MMTEL is managed automatically by ImsServiceController
        // from FEATURE_EMERGENCY_MMTEL and must not be set here.
        return CAPABILITY_SIP_DELEGATE_CREATION | CAPABILITY_TERMINAL_BASED_CALL_WAITING;
    }

    @Override
    public void readyForFeatureCreation() {
        Log.i(TAG, "readyForFeatureCreation");
    }

    @Override
    public void enableImsForSubscription(int slotId, int subscriptionId) {
        Log.i(TAG, "enableImsForSubscription: slot=" + slotId + " sub=" + subscriptionId);
        requestImsPdn(slotId, subscriptionId);
        mBridge.enableIms(slotId, subscriptionId);
    }

    @Override
    public void disableImsForSubscription(int slotId, int subscriptionId) {
        Log.i(TAG, "disableImsForSubscription: slot=" + slotId + " sub=" + subscriptionId);
        releaseImsPdn(slotId);
        mBridge.disableIms(slotId, subscriptionId);
    }

    private void requestImsPdn(int slotId, int subscriptionId) {
        if (!SubscriptionManager.isValidSubscriptionId(subscriptionId)) {
            return;
        }
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm == null) {
            Log.w(TAG, "requestImsPdn: ConnectivityManager unavailable");
            return;
        }
        releaseImsPdn(slotId);
        NetworkRequest req = new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_IMS)
                .setNetworkSpecifier(new TelephonyNetworkSpecifier.Builder()
                        .setSubscriptionId(subscriptionId)
                        .build())
                .build();
        ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(@NonNull Network network) {
                Log.i(TAG, "IMS PDN available: slot=" + slotId + " sub=" + subscriptionId
                        + " net=" + network);
                pushImsLinkProperties(slotId, cm.getLinkProperties(network));
                mBridge.enableIms(slotId, subscriptionId);
            }

            @Override
            public void onLinkPropertiesChanged(@NonNull Network network,
                    @NonNull LinkProperties linkProperties) {
                pushImsLinkProperties(slotId, linkProperties);
            }

            @Override
            public void onLost(@NonNull Network network) {
                Log.w(TAG, "IMS PDN lost: slot=" + slotId + " net=" + network);
                mBridge.updateImsPdn(slotId, "", "", "");
            }
        };
        try {
            cm.requestNetwork(req, cb);
            synchronized (mSlotLock) {
                mImsPdnCallbacks.put(slotId, cb);
            }
            Log.i(TAG, "requestImsPdn: requested NET_CAPABILITY_IMS for slot=" + slotId
                    + " sub=" + subscriptionId);
        } catch (RuntimeException e) {
            Log.e(TAG, "requestImsPdn failed for slot=" + slotId, e);
        }
    }

    private void pushImsLinkProperties(int slotId, @Nullable LinkProperties lp) {
        if (lp == null) {
            return;
        }
        String iface = lp.getInterfaceName();
        String ipv4 = "";
        String ipv6 = "";
        for (LinkAddress la : lp.getLinkAddresses()) {
            InetAddress addr = la.getAddress();
            if (addr == null || addr.isLoopbackAddress() || addr.isLinkLocalAddress()
                    || addr.isMulticastAddress() || addr.isAnyLocalAddress()) {
                continue;
            }
            if (addr instanceof Inet4Address && ipv4.isEmpty()) {
                String host = addr.getHostAddress();
                if (host != null) {
                    ipv4 = host;
                }
            } else if (addr instanceof Inet6Address && ipv6.isEmpty()) {
                String host = addr.getHostAddress();
                if (host != null) {
                    int pct = host.indexOf('%');
                    ipv6 = (pct >= 0) ? host.substring(0, pct) : host;
                }
            }
        }
        if ((iface != null && !iface.isEmpty()) || !ipv4.isEmpty() || !ipv6.isEmpty()) {
            Log.i(TAG, "IMS PDN LinkProperties: slot=" + slotId + " iface=" + iface
                    + " ipv4=" + ipv4 + " ipv6=" + ipv6);
            mBridge.updateImsPdn(slotId, iface, ipv4, ipv6);
        }
    }

    private void releaseImsPdn(int slotId) {
        ConnectivityManager.NetworkCallback oldCb;
        synchronized (mSlotLock) {
            oldCb = mImsPdnCallbacks.get(slotId);
            if (oldCb != null) {
                mImsPdnCallbacks.remove(slotId);
            }
        }
        mBridge.updateImsPdn(slotId, "", "", "");
        if (oldCb != null) {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            if (cm != null) {
                try {
                    cm.unregisterNetworkCallback(oldCb);
                } catch (RuntimeException ignored) {
                    // Already unregistered.
                }
            }
        }
    }

    private void releaseAllImsPdns() {
        List<ConnectivityManager.NetworkCallback> callbacks = new ArrayList<>();
        synchronized (mSlotLock) {
            for (int i = 0; i < mImsPdnCallbacks.size(); i++) {
                callbacks.add(mImsPdnCallbacks.valueAt(i));
            }
            mImsPdnCallbacks.clear();
        }
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm != null) {
            for (ConnectivityManager.NetworkCallback cb : callbacks) {
                try {
                    cm.unregisterNetworkCallback(cb);
                } catch (RuntimeException ignored) {
                    // Ignore during teardown.
                }
            }
        }
    }

    @Override
    public void resetIms(int slotId) {
        Log.i(TAG, "resetIms: slot=" + slotId);
        mBridge.resetIms(slotId);
    }

    @Override
    public @Nullable MmTelFeature createMmTelFeatureForSubscription(int slotId,
            int subscriptionId) {
        Log.i(TAG, "createMmTelFeatureForSubscription: slot=" + slotId
                + " sub=" + subscriptionId);
        YasvaraImsRegistration reg = getOrCreateRegistration(slotId, subscriptionId);
        YasvaraMmTelFeature feature = new YasvaraMmTelFeature(
                slotId, subscriptionId, false /* emergencyOnly */, mBridge, reg, mExecutor);
        synchronized (mSlotLock) {
            mMmTelFeatures.put(slotId, feature);
        }
        return feature;
    }

    @Override
    public @Nullable MmTelFeature createEmergencyOnlyMmTelFeature(int slotId) {
        Log.i(TAG, "createEmergencyOnlyMmTelFeature: slot=" + slotId);
        YasvaraImsRegistration reg = getOrCreateRegistration(
                slotId, SubscriptionManager.INVALID_SUBSCRIPTION_ID);
        YasvaraMmTelFeature feature = new YasvaraMmTelFeature(
                slotId, SubscriptionManager.INVALID_SUBSCRIPTION_ID,
                true /* emergencyOnly */, mBridge, reg, mExecutor);
        synchronized (mSlotLock) {
            mMmTelFeatures.put(slotId, feature);
        }
        return feature;
    }

    @Override
    public @Nullable RcsFeature createRcsFeatureForSubscription(int slotId, int subscriptionId) {
        Log.i(TAG, "createRcsFeatureForSubscription: slot=" + slotId + " sub=" + subscriptionId);
        return new YasvaraRcsFeature(mExecutor);
    }

    @Override
    public @NonNull ImsRegistrationImplBase getRegistrationForSubscription(int slotId,
            int subscriptionId) {
        return getOrCreateRegistration(slotId, subscriptionId);
    }

    private @NonNull YasvaraImsRegistration getOrCreateRegistration(int slotId,
            int subscriptionId) {
        synchronized (mSlotLock) {
            YasvaraImsRegistration reg = mRegistrations.get(slotId);
            if (reg == null || (subscriptionId != SubscriptionManager.INVALID_SUBSCRIPTION_ID
                    && reg.getSubscriptionId() != subscriptionId)) {
                reg = new YasvaraImsRegistration(slotId, subscriptionId, mBridge, mExecutor);
                mRegistrations.put(slotId, reg);
            }
            return reg;
        }
    }

    @Override
    public @NonNull ImsConfigImplBase getConfigForSubscription(int slotId, int subscriptionId) {
        synchronized (mSlotLock) {
            ImsConfigImplBase config = mConfigs.get(slotId);
            if (config == null) {
                config = new YasvaraImsConfig(mExecutor);
                mConfigs.put(slotId, config);
            }
            return config;
        }
    }

    /**
     * Stateful {@link ImsConfigImplBase} implementation so AOSP {@code ProvisioningManager},
     * Settings (Carrier Video Calling / ViLTE), and {@code *#*#4636#*#*} see VoLTE, ViLTE (LVC),
     * EAB, and VoWiFi provisioned ON by default and persist runtime toggles cleanly.
     */
    private static final class YasvaraImsConfig extends ImsConfigImplBase {
        private static final int KEY_VLT_SETTING_ENABLED = 10;
        private static final int KEY_LVC_SETTING_ENABLED = 11; // ViLTE
        private static final int KEY_EAB_SETTING_ENABLED = 25;
        private static final int KEY_VOICE_OVER_WIFI_SETTING_ENABLED = 28;

        private final Object mLock = new Object();
        private final SparseIntArray mIntConfigs = new SparseIntArray();
        private final SparseArray<String> mStrConfigs = new SparseArray<>();

        YasvaraImsConfig(@NonNull Executor executor) {
            super(executor);
            mIntConfigs.put(KEY_VLT_SETTING_ENABLED, 1);
            mIntConfigs.put(KEY_LVC_SETTING_ENABLED, 1);
            mIntConfigs.put(KEY_EAB_SETTING_ENABLED, 1);
            mIntConfigs.put(KEY_VOICE_OVER_WIFI_SETTING_ENABLED, 1);
        }

        @Override
        public int setConfig(int item, int value) {
            synchronized (mLock) {
                mIntConfigs.put(item, value);
            }
            return CONFIG_RESULT_SUCCESS;
        }

        @Override
        public int setConfig(int item, String value) {
            synchronized (mLock) {
                if (value == null) {
                    mStrConfigs.remove(item);
                } else {
                    mStrConfigs.put(item, value);
                }
            }
            return CONFIG_RESULT_SUCCESS;
        }

        @Override
        public int getConfigInt(int item) {
            synchronized (mLock) {
                int idx = mIntConfigs.indexOfKey(item);
                return idx >= 0 ? mIntConfigs.valueAt(idx) : CONFIG_RESULT_UNKNOWN;
            }
        }

        @Override
        public String getConfigString(int item) {
            synchronized (mLock) {
                return mStrConfigs.get(item);
            }
        }
    }

    @Override
    public @Nullable SipTransportImplBase getSipTransport(int slotId) {
        synchronized (mSlotLock) {
            YasvaraSipTransport transport = mSipTransports.get(slotId);
            if (transport == null) {
                transport = new YasvaraSipTransport(slotId, mBridge, mExecutor);
                mSipTransports.put(slotId, transport);
            }
            return transport;
        }
    }

    @Override
    public void onBridgeDisconnected() {
        Log.w(TAG, "onBridgeDisconnected: clearing live IMS capabilities and deregistering slots");
        List<YasvaraMmTelFeature> features = new ArrayList<>();
        List<YasvaraImsRegistration> registrations = new ArrayList<>();
        synchronized (mSlotLock) {
            for (int i = 0; i < mMmTelFeatures.size(); i++) {
                features.add(mMmTelFeatures.valueAt(i));
            }
            for (int i = 0; i < mRegistrations.size(); i++) {
                registrations.add(mRegistrations.valueAt(i));
            }
            mActiveImsCallIds.clear();
            mSlotRegTech.clear();
        }
        if (mVoiceAudioManager != null) {
            mVoiceAudioManager.clearAllImsCalls();
        }
        for (YasvaraMmTelFeature feature : features) {
            feature.clearAvailableCapabilities();
        }
        ImsReasonInfo downReason = new ImsReasonInfo(
                ImsReasonInfo.CODE_LOCAL_IMS_SERVICE_DOWN, 0, "Native IMS bridge disconnected");
        for (YasvaraImsRegistration reg : registrations) {
            if (reg.isRegistered()) {
                reg.handleNativeDeregistered(downReason,
                        ImsRegistrationImplBase.REGISTRATION_TECH_NONE);
            }
        }
    }

    @Override
    public void onNativeEvent(int slotId, int eventOpcode, int token, @NonNull byte[] payload) {
        Log.d(TAG, "onNativeEvent: slot=" + slotId + " opcode=0x"
                + Integer.toHexString(eventOpcode) + " token=" + token
                + " len=" + payload.length);

        YasvaraMmTelFeature feature;
        YasvaraImsRegistration reg;
        synchronized (mSlotLock) {
            feature = mMmTelFeatures.get(slotId);
            reg = mRegistrations.get(slotId);
        }

        switch (eventOpcode) {
            case NativeImsBridge.EVT_REG_STATE_CHANGED:
                handleRegStateChangedEvent(slotId, reg, feature, payload);
                break;
            case NativeImsBridge.EVT_REG_URI_CHANGED:
                handleRegUriChangedEvent(reg, payload);
                break;
            case NativeImsBridge.EVT_CAPABILITY_STATUS:
                handleCapabilityStatusEvent(slotId, feature, payload);
                break;
            case NativeImsBridge.EVT_SMS_SEND_RESULT:
                handleSmsSendResultEvent(slotId, feature, token, payload);
                break;
            case NativeImsBridge.EVT_SMS_RECEIVED:
                handleSmsReceivedEvent(slotId, feature, token, payload);
                break;
            case NativeImsBridge.EVT_INCOMING_CALL: {
                Map<String, String> kv = parseKv(payload);
                String callId = kv.getOrDefault("callId",
                        kv.getOrDefault("call_id", "incoming_" + token));
                String caller = kv.getOrDefault("caller", "");
                boolean isVideo = "true".equalsIgnoreCase(kv.getOrDefault("video", "false"));
                updateImsCallVoiceAudio(slotId, callId, true);
                if (feature != null) {
                    int callType = isVideo
                            ? ImsCallProfile.CALL_TYPE_VT
                            : ImsCallProfile.CALL_TYPE_VOICE;
                    ImsCallProfile profile = new ImsCallProfile(
                            ImsCallProfile.SERVICE_TYPE_NORMAL, callType);
                    if (!caller.isEmpty()) {
                        profile.setCallExtra(ImsCallProfile.EXTRA_OI, caller);
                    }
                    Bundle extras = new Bundle();
                    extras.putString(ImsCallProfile.EXTRA_OI, caller);
                    feature.handleNativeIncomingCall(callId, profile, extras);
                }
                break;
            }
            case NativeImsBridge.EVT_CALL_STATE_CHANGED: {
                Map<String, String> kv = parseKv(payload);
                String callId = kv.getOrDefault("callId",
                        kv.getOrDefault("call_id", "call_" + token));
                String state = kv.getOrDefault("state", "").toUpperCase(Locale.US);
                boolean held = "true".equalsIgnoreCase(kv.getOrDefault("held", "false"));
                int reason = 0;
                String reasonStr = kv.get("reason");
                if (reasonStr != null && !reasonStr.isEmpty()) {
                    try {
                        reason = Integer.parseInt(reasonStr);
                    } catch (NumberFormatException ignored) {
                        reason = 0;
                    }
                }
                boolean active = "CALLING".equals(state)
                        || "INCOMING".equals(state)
                        || "EARLY_MEDIA".equals(state)
                        || "RINGING".equals(state)
                        || "ESTABLISHED".equals(state)
                        || "RENEGOTIATING".equals(state)
                        || "ACTIVE".equals(state)
                        || "DIALING".equals(state)
                        || "ALERTING".equals(state)
                        || "HOLDING".equals(state);
                updateImsCallVoiceAudio(slotId, callId, active);
                if (feature != null) {
                    feature.handleNativeCallStateChanged(callId, state, held, reason);
                }
                break;
            }
            case NativeImsBridge.EVT_DEBUG_DIAG_SNAPSHOT: {
                String text = new String(payload, StandardCharsets.UTF_8);
                synchronized (mSlotLock) {
                    mLastDiagSnapshot.put(slotId, text);
                }
                recordEngEvent("DIAG[s" + slotId + "] " + text);
                Log.i(TAG, "EVT_DEBUG_DIAG_SNAPSHOT slot=" + slotId + " " + text);
                break;
            }
            default:
                Log.d(TAG, "onNativeEvent: unhandled opcode=0x"
                        + Integer.toHexString(eventOpcode) + " slot=" + slotId);
                break;
        }
    }

    private void updateImsCallVoiceAudio(int slotId, @NonNull String callId, boolean active) {
        if (mVoiceAudioManager == null) {
            return;
        }
        boolean anyActive;
        synchronized (mSlotLock) {
            int tech = mSlotRegTech.get(slotId, ImsRegistrationImplBase.REGISTRATION_TECH_LTE);
            if (active && tech == ImsRegistrationImplBase.REGISTRATION_TECH_IWLAN) {
                return;
            }
            Set<String> ids = mActiveImsCallIds.get(slotId);
            if (active) {
                if (ids == null) {
                    ids = new HashSet<>();
                    mActiveImsCallIds.put(slotId, ids);
                }
                ids.add(callId);
            } else if (ids != null) {
                ids.remove(callId);
            }
            anyActive = ids != null && !ids.isEmpty();
        }
        mVoiceAudioManager.notifyImsCallActive(slotId, anyActive);
    }

    private void handleRegStateChangedEvent(int slotId, @Nullable YasvaraImsRegistration reg,
            @Nullable YasvaraMmTelFeature feature, @NonNull byte[] payload) {
        Map<String, String> kv = parseKv(payload);
        String state = kv.getOrDefault("state", "").toUpperCase(Locale.US);
        Set<String> featureTags = parseFeatureTags(kv.get("tags"));

        switch (state) {
            case "REGISTERING":
            case "CHALLENGED":
            case "REGISTERING_AUTH":
            case "REREGISTERING": {
                int tech = parseRegistrationTech(kv, ImsRegistrationImplBase.REGISTRATION_TECH_LTE);
                synchronized (mSlotLock) {
                    mSlotRegTech.put(slotId, tech);
                }
                if (reg != null) {
                    reg.handleNativeRegistering(tech, featureTags);
                }
                break;
            }
            case "REGISTERED": {
                int tech = parseRegistrationTech(kv, ImsRegistrationImplBase.REGISTRATION_TECH_LTE);
                synchronized (mSlotLock) {
                    mSlotRegTech.put(slotId, tech);
                }
                if (reg != null) {
                    reg.handleNativeRegistered(tech, featureTags);
                }
                break;
            }
            case "UNREGISTERED":
            case "DEREGISTERED":
            case "DEREGISTERING":
            case "FAILED": {
                int tech = parseRegistrationTech(kv,
                        ImsRegistrationImplBase.REGISTRATION_TECH_NONE);
                int reasonCode = parseIntOrDefault(kv.get("code"), ImsReasonInfo.CODE_UNSPECIFIED);
                int extraCode = parseIntOrDefault(kv.get("extraCode"), 0);
                String reasonMsg = kv.getOrDefault("reason", state);
                ImsReasonInfo reasonInfo = new ImsReasonInfo(reasonCode, extraCode, reasonMsg);
                if (reg != null) {
                    reg.handleNativeDeregistered(reasonInfo, tech);
                } else if (feature != null) {
                    feature.clearAvailableCapabilities();
                }
                break;
            }
            default:
                Log.w(TAG, "EVT_REG_STATE_CHANGED: unknown state='" + state
                        + "' slot=" + slotId);
                break;
        }
    }

    private void handleRegUriChangedEvent(@Nullable YasvaraImsRegistration reg,
            @NonNull byte[] payload) {
        if (reg == null) {
            return;
        }
        Map<String, String> kv = parseKv(payload);
        String uriStr = kv.get("uri");
        if (uriStr == null || uriStr.isEmpty()) {
            return;
        }
        String[] parts = uriStr.split(",");
        List<Uri> uris = new ArrayList<>(parts.length);
        for (String part : parts) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                uris.add(Uri.parse(trimmed));
            }
        }
        if (!uris.isEmpty()) {
            reg.handleNativeSubscriberAssociatedUriChanged(uris.toArray(new Uri[0]));
        }
    }

    private void handleCapabilityStatusEvent(int slotId, @Nullable YasvaraMmTelFeature feature,
            @NonNull byte[] payload) {
        if (feature == null) {
            Log.d(TAG, "EVT_CAPABILITY_STATUS: no MmTelFeature for slot=" + slotId);
            return;
        }
        Map<String, String> kv = parseKv(payload);
        int capMask = 0;
        if (kv.containsKey("caps")) {
            capMask = parseIntOrDefault(kv.get("caps"), 0);
        } else if (kv.containsKey("mask")) {
            capMask = parseIntOrDefault(kv.get("mask"), 0);
        } else if (payload.length == 4) {
            capMask = ByteBuffer.wrap(payload).getInt();
        }
        feature.handleNativeCapabilitiesChanged(capMask);
    }

    private void handleSmsSendResultEvent(int slotId, @Nullable YasvaraMmTelFeature feature,
            int token, @NonNull byte[] payload) {
        if (feature == null) {
            Log.w(TAG, "EVT_SMS_SEND_RESULT: no MmTelFeature for slot=" + slotId);
            return;
        }
        Map<String, String> kv = parseKv(payload);
        int messageRef = parseIntOrDefault(kv.get("ref"), 0);
        boolean success;
        if (kv.containsKey("status")) {
            String status = kv.get("status");
            success = "OK".equalsIgnoreCase(status)
                    || "SUCCESS".equalsIgnoreCase(status)
                    || "0".equals(status);
        } else if (kv.containsKey("ok")) {
            String ok = kv.get("ok");
            success = "true".equalsIgnoreCase(ok) || "1".equals(ok);
        } else if (kv.containsKey("error")) {
            success = parseIntOrDefault(kv.get("error"), -1) == 0;
        } else {
            int sipLen = parseIntOrDefault(kv.get("sipLen"), 0);
            success = sipLen > 0;
        }

        if (success) {
            feature.handleNativeSmsSendSuccess(token, messageRef);
        } else {
            int reason = parseIntOrDefault(kv.get("reason"), SmsManager.RESULT_ERROR_NO_SERVICE);
            int netErr = parseIntOrDefault(kv.get("networkError"),
                    ImsSmsImplBase.RESULT_NO_NETWORK_ERROR);
            feature.handleNativeSmsSendError(token, messageRef, reason, netErr);
        }
    }

    private void handleSmsReceivedEvent(int slotId, @Nullable YasvaraMmTelFeature feature,
            int token, @NonNull byte[] payload) {
        if (feature == null) {
            Log.w(TAG, "EVT_SMS_RECEIVED: no MmTelFeature for slot=" + slotId);
            return;
        }
        int nulIndex = -1;
        for (int i = 0; i < payload.length; i++) {
            if (payload[i] == 0) {
                nulIndex = i;
                break;
            }
        }
        @SmsMessage.Format String format = SmsMessage.FORMAT_3GPP;
        byte[] pdu;
        if (nulIndex >= 0) {
            Map<String, String> kv = parseKv(Arrays.copyOf(payload, nulIndex));
            String fmt = kv.getOrDefault("fmt", kv.getOrDefault("format", ""));
            if (SmsMessage.FORMAT_3GPP2.equalsIgnoreCase(fmt)) {
                format = SmsMessage.FORMAT_3GPP2;
            }
            pdu = Arrays.copyOfRange(payload, nulIndex + 1, payload.length);
        } else {
            pdu = payload;
        }
        feature.handleNativeSmsReceived(token, format, pdu);
    }

    private static @NonNull Map<String, String> parseKv(@NonNull byte[] payload) {
        if (payload.length == 0) {
            return Collections.emptyMap();
        }
        String text = new String(payload, StandardCharsets.UTF_8);
        Map<String, String> map = new HashMap<>();
        for (String part : text.split(";")) {
            int eq = part.indexOf('=');
            if (eq > 0) {
                map.put(part.substring(0, eq).trim(), part.substring(eq + 1).trim());
            }
        }
        return map;
    }

    private static @Nullable Set<String> parseFeatureTags(@Nullable String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        Set<String> tags = new HashSet<>();
        for (String tag : raw.split(",")) {
            String trimmed = tag.trim();
            if (!trimmed.isEmpty()) {
                tags.add(trimmed);
            }
        }
        return tags.isEmpty() ? null : tags;
    }

    @ImsRegistrationImplBase.ImsRegistrationTech
    private static int parseRegistrationTech(@NonNull Map<String, String> kv, int defaultTech) {
        String raw = kv.get("rat");
        if (raw == null || raw.isEmpty()) {
            raw = kv.get("tech");
        }
        if (raw == null || raw.isEmpty()) {
            return defaultTech;
        }
        switch (raw.toUpperCase(Locale.US)) {
            case "LTE":
            case "VOLTE":
                return ImsRegistrationImplBase.REGISTRATION_TECH_LTE;
            case "NR":
            case "VONR":
                return ImsRegistrationImplBase.REGISTRATION_TECH_NR;
            case "IWLAN":
            case "VOWIFI":
                return ImsRegistrationImplBase.REGISTRATION_TECH_IWLAN;
            case "CROSS_SIM":
                return ImsRegistrationImplBase.REGISTRATION_TECH_CROSS_SIM;
            case "NONE":
                return ImsRegistrationImplBase.REGISTRATION_TECH_NONE;
            default:
                return parseIntOrDefault(raw, defaultTech);
        }
    }

    private static int parseIntOrDefault(@Nullable String raw, int defaultValue) {
        if (raw == null || raw.isEmpty()) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    private int getActiveSlotCount() {
        TelephonyManager tm = getSystemService(TelephonyManager.class);
        if (tm != null) {
            int count = tm.getActiveModemCount();
            if (count > 0) {
                return count;
            }
        }
        return 2;
    }

    /** Minimal {@link RcsFeature} required alongside MmTel for single-registration SIP Delegates. */
    private static final class YasvaraRcsFeature extends RcsFeature {
        YasvaraRcsFeature(@NonNull Executor executor) {
            super(executor);
            setFeatureState(STATE_READY);
        }
    }

    /**
     * {@link SipTransportImplBase} implementation enabling single-registration SIP Delegate
     * creation for RCS/IMS client apps via {@link NativeImsBridge}.
     */
    private static final class YasvaraSipTransport extends SipTransportImplBase {

        private final int mSlotId;
        private final NativeImsBridge mBridge;

        YasvaraSipTransport(int slotId, @NonNull NativeImsBridge bridge,
                @NonNull Executor executor) {
            super(executor);
            mSlotId = slotId;
            mBridge = bridge;
        }

        @Override
        public void createSipDelegate(int subscriptionId, @NonNull DelegateRequest request,
                @NonNull DelegateStateCallback dc, @NonNull DelegateMessageCallback mc) {
            Log.i(TAG, "createSipDelegate: slot=" + mSlotId + " sub=" + subscriptionId
                    + " tags=" + request.getFeatureTags());
            mBridge.createSipDelegate(mSlotId, subscriptionId, request.getFeatureTags());
            SipDelegate delegate = new SipDelegate() {
                @Override
                public void sendMessage(@NonNull SipMessage message, long configVersion) {
                    boolean ok = mBridge.sendSipDelegateMessage(mSlotId, message);
                    if (ok) {
                        mc.onMessageSent(message.getViaBranchParameter());
                    } else {
                        mc.onMessageSendFailure(message.getViaBranchParameter(),
                                SipDelegateManager.MESSAGE_FAILURE_REASON_INTERNAL_DELEGATE_STATE_TRANSITION);
                    }
                }

                @Override
                public void cleanupSession(@NonNull String callId) {
                    Log.d(TAG, "SipDelegate.cleanupSession: slot=" + mSlotId
                            + " callId=" + callId);
                }

                @Override
                public void notifyMessageReceived(@NonNull String viaTransactionId) {
                    Log.d(TAG, "SipDelegate.notifyMessageReceived: tx=" + viaTransactionId);
                }

                @Override
                public void notifyMessageReceiveError(@NonNull String viaTransactionId,
                        int reason) {
                    Log.w(TAG, "SipDelegate.notifyMessageReceiveError: tx="
                            + viaTransactionId + " reason=" + reason);
                }
            };
            dc.onCreated(delegate, Collections.emptySet());
        }

        @Override
        public void destroySipDelegate(@NonNull SipDelegate delegate,
                @SipDelegateManager.SipDelegateDestroyReason int reason) {
            Log.i(TAG, "destroySipDelegate: slot=" + mSlotId + " reason=" + reason);
            mBridge.destroySipDelegate(mSlotId, reason);
        }
    }
}
