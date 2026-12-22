// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

package org.yasvara.ims;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.media.AudioManager;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.TelephonyNetworkSpecifier;
import android.os.Bundle;
import android.telephony.CellInfo;
import android.telephony.CellInfoLte;
import android.telephony.CellInfoNr;
import android.telephony.CellSignalStrength;
import android.telephony.CellSignalStrengthLte;
import android.telephony.CellSignalStrengthNr;
import android.telephony.ServiceState;
import android.telephony.SignalStrength;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;
import android.telephony.ims.ImsCallProfile;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.net.InetAddress;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Parameterized Telephony Engineering automation receiver & secret-code launcher.
 *
 * <p>Secret dialer code: {@code *#*#9278#*#*} ("YASV") opens {@link TelephonyEngineeringActivity}.
 *
 * <p>Programmatic / ADB unit-test API (returns structured JSON via {@code setResultData}):
 * <pre>
 * adb shell am broadcast -a org.yasvara.ims.ACTION_ENG_CMD \
 *     -n org.yasvara.ims/.EngineeringCommandReceiver \
 *     --es cmd diag --ei slot 0
 * </pre>
 */
public class EngineeringCommandReceiver extends BroadcastReceiver {

    private static final String TAG = "YasvaraEngCmd";
    public static final String ACTION_ENG_CMD = "org.yasvara.ims.ACTION_ENG_CMD";
    private static final String ACTION_SECRET_CODE = "android.telephony.action.SECRET_CODE";
    private static final ExecutorService ENG_EXECUTOR = Executors.newCachedThreadPool();

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || intent.getAction() == null) {
            return;
        }
        String action = intent.getAction();
        if (ACTION_SECRET_CODE.equals(action)) {
            launchEngineeringUi(context, 0);
            return;
        }
        if (!ACTION_ENG_CMD.equals(action)) {
            return;
        }

        final PendingResult pending = goAsync();
        final Context appContext = context.getApplicationContext();
        ENG_EXECUTOR.execute(() -> handleCommandAsync(appContext, intent, pending));
    }

    private void handleCommandAsync(Context context, Intent intent, PendingResult pending) {
        JSONObject resp = new JSONObject();
        try {
            String cmd = intent.getStringExtra("cmd");
            int slot = clampSlot(intent.getIntExtra("slot", 0));
            resp.put("cmd", cmd != null ? cmd : "");
            resp.put("slot", slot);

            if (cmd == null || cmd.isEmpty()) {
                resp.put("ok", false);
                resp.put("error", "missing_cmd_extra");
                finishJson(pending, resp, Activity.RESULT_CANCELED);
                return;
            }

            if ("open_ui".equalsIgnoreCase(cmd)) {
                launchEngineeringUi(context, slot);
                resp.put("ok", true);
                finishJson(pending, resp, Activity.RESULT_OK);
                return;
            }

            YasvaraImsService svc = YasvaraImsService.getInstance();
            if (svc == null) {
                resp.put("ok", false);
                resp.put("error", "ims_service_not_bound");
                finishJson(pending, resp, Activity.RESULT_CANCELED);
                return;
            }

            NativeImsBridge bridge = svc.getBridge();
            switch (cmd.toLowerCase()) {
                case "diag":
                    handleDiag(context, svc, bridge, slot, intent, resp);
                    break;
                case "inject_voice":
                    handleInjectVoice(svc, bridge, slot, intent, resp);
                    break;
                case "inject_sms":
                    handleInjectSms(svc, bridge, slot, resp);
                    break;
                case "dtmf":
                    handleDtmf(svc, bridge, slot, intent, resp);
                    break;
                case "vsid":
                    handleVsid(context, svc, slot, intent, resp);
                    break;
                case "call_action":
                    handleCallAction(svc, bridge, slot, intent, resp);
                    break;
                case "ims_rereg":
                    handleImsRereg(context, svc, bridge, slot, intent, resp);
                    break;
                case "events":
                    handleEvents(svc, intent, resp);
                    break;
                case "pdn_test":
                    handlePdnTest(context, svc, slot, intent, resp);
                    break;
                case "cell_info":
                    handleCellInfo(context, slot, resp);
                    break;
                default:
                    resp.put("ok", false);
                    resp.put("error", "unknown_cmd:" + cmd);
                    finishJson(pending, resp, Activity.RESULT_CANCELED);
                    return;
            }
            finishJson(pending, resp, resp.optBoolean("ok", false)
                    ? Activity.RESULT_OK : Activity.RESULT_CANCELED);
        } catch (Exception e) {
            Log.e(TAG, "Engineering command failed", e);
            try {
                resp.put("ok", false);
                resp.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
            } catch (JSONException ignored) {
            }
            finishJson(pending, resp, Activity.RESULT_CANCELED);
        }
    }

    private void handleDiag(Context context, YasvaraImsService svc, NativeImsBridge bridge,
            int slot, Intent intent, JSONObject resp) throws JSONException {
        boolean wait = intent.getBooleanExtra("wait", true);
        int timeoutMs = Math.max(50, Math.min(2000, intent.getIntExtra("timeout_ms", 400)));
        String prev = svc.getLastDiagSnapshot(slot);
        boolean sent = bridge.debugQueryDiagSnapshot(slot);
        String snapshot = svc.getLastDiagSnapshot(slot);

        if (sent && wait) {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                snapshot = svc.getLastDiagSnapshot(slot);
                if (!snapshot.isEmpty() && !snapshot.equals(prev)) {
                    break;
                }
                try {
                    Thread.sleep(25);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }

        resp.put("ok", sent);
        resp.put("nativeDiagRaw", snapshot);
        resp.put("nativeDiag", parseKeyValues(snapshot));

        YasvaraImsRegistration reg = svc.getRegistration(slot);
        JSONObject imsObj = new JSONObject();
        imsObj.put("registered", reg != null && reg.isRegistered());
        imsObj.put("regTech", reg != null ? reg.getCurrentRegistrationTech() : -1);
        imsObj.put("mmTelReady", svc.getMmTelFeature(slot) != null);
        resp.put("ims", imsObj);

        resp.put("radio", collectRadioJson(context, slot));

        AudioManager am = context.getSystemService(AudioManager.class);
        JSONObject audioObj = new JSONObject();
        if (am != null) {
            audioObj.put("mode", am.getMode());
            audioObj.put("speakerphoneOn", am.isSpeakerphoneOn());
            audioObj.put("microphoneMute", am.isMicrophoneMute());
        }
        resp.put("audio", audioObj);
    }

    private void handleInjectVoice(YasvaraImsService svc, NativeImsBridge bridge,
            int slot, Intent intent, JSONObject resp) throws JSONException {
        String state = intent.getStringExtra("state");
        if (state == null || state.trim().isEmpty()) {
            resp.put("ok", false);
            resp.put("error", "missing_state_extra");
            return;
        }
        int modemCallId = intent.getIntExtra("modem_call_id", 1);
        String caller = intent.getStringExtra("caller");
        if (caller == null) {
            caller = "";
        }
        boolean video = intent.getBooleanExtra("video", false);
        boolean isMt = intent.getBooleanExtra("mt", true);
        int reason = intent.getIntExtra("reason", 0);

        boolean sent = bridge.debugInjectVoiceInd(
                slot, modemCallId, state.trim(), caller, video, isMt, reason);
        svc.recordEngEvent("ENG_CMD inject_voice slot=" + slot + " id=" + modemCallId
                + " state=" + state + " caller=" + caller + " video=" + video + " mt=" + isMt);

        resp.put("ok", sent);
        resp.put("modemCallId", modemCallId);
        resp.put("state", state.trim());
        resp.put("caller", caller);
        resp.put("video", video);
        resp.put("mt", isMt);
        resp.put("reason", reason);
    }

    private void handleInjectSms(YasvaraImsService svc, NativeImsBridge bridge,
            int slot, JSONObject resp) throws JSONException {
        boolean sent = bridge.debugInjectSms(slot);
        svc.recordEngEvent("ENG_CMD inject_sms slot=" + slot + " sent=" + sent);
        resp.put("ok", sent);
    }

    private void handleDtmf(YasvaraImsService svc, NativeImsBridge bridge,
            int slot, Intent intent, JSONObject resp) throws JSONException {
        String digitStr = intent.getStringExtra("digit");
        if (digitStr == null || digitStr.isEmpty()) {
            resp.put("ok", false);
            resp.put("error", "missing_digit_extra");
            return;
        }
        char digit = digitStr.charAt(0);
        String mode = intent.getStringExtra("mode");
        if (mode == null || mode.isEmpty()) {
            mode = "send";
        }
        String callId = intent.getStringExtra("call_id");
        if (callId == null || callId.isEmpty()) {
            int modemCallId = intent.getIntExtra("modem_call_id", 1);
            callId = "mt-" + slot + "-" + modemCallId;
        }
        boolean sent = bridge.sendDtmf(slot, callId, digit, mode);
        svc.recordEngEvent("ENG_CMD dtmf slot=" + slot + " callId=" + callId
                + " digit=" + digit + " mode=" + mode);
        resp.put("ok", sent);
        resp.put("callId", callId);
        resp.put("digit", String.valueOf(digit));
        resp.put("mode", mode);
    }

    private void handleVsid(Context context, YasvaraImsService svc,
            int slot, Intent intent, JSONObject resp) throws JSONException {
        if (!intent.hasExtra("active")) {
            resp.put("ok", false);
            resp.put("error", "missing_active_extra");
            return;
        }
        boolean active = intent.getBooleanExtra("active", false);
        VoiceAudioSessionManager vam = svc.getVoiceAudioManager();
        if (vam == null) {
            resp.put("ok", false);
            resp.put("error", "voice_audio_manager_unavailable");
            return;
        }
        String applied = vam.setManualVsidState(slot, active);
        if (intent.hasExtra("audio_mode")) {
            AudioManager am = context.getSystemService(AudioManager.class);
            if (am != null) {
                am.setMode(intent.getIntExtra("audio_mode", AudioManager.MODE_NORMAL));
            }
        }
        svc.recordEngEvent("ENG_CMD vsid slot=" + slot + " active=" + active + " -> " + applied);
        resp.put("ok", true);
        resp.put("active", active);
        resp.put("appliedParams", applied);
    }

    private void handleCallAction(YasvaraImsService svc, NativeImsBridge bridge,
            int slot, Intent intent, JSONObject resp) throws JSONException {
        String action = intent.getStringExtra("action");
        String callId = intent.getStringExtra("call_id");
        if (action == null || action.isEmpty()) {
            resp.put("ok", false);
            resp.put("error", "missing_action_extra");
            return;
        }
        if (callId == null || callId.isEmpty()) {
            int modemCallId = intent.getIntExtra("modem_call_id", 1);
            callId = "qmi-call-" + modemCallId;
        }
        boolean sent;
        switch (action.toLowerCase()) {
            case "start": {
                String callee = intent.getStringExtra("callee");
                if (callee == null || callee.isEmpty()) {
                    resp.put("ok", false);
                    resp.put("error", "missing_callee_extra");
                    return;
                }
                int serviceType = intent.getIntExtra("service_type", ImsCallProfile.SERVICE_TYPE_NORMAL);
                int callType = intent.getIntExtra("call_type", ImsCallProfile.CALL_TYPE_VOICE);
                ImsCallProfile profile = new ImsCallProfile(serviceType, callType);
                sent = bridge.startCall(slot, callId, callee, profile);
                resp.put("callee", callee);
                break;
            }
            case "accept": {
                int callType = intent.getIntExtra("call_type", ImsCallProfile.CALL_TYPE_VOICE);
                sent = bridge.acceptCall(slot, callId, callType, null);
                break;
            }
            case "reject": {
                int reason = intent.getIntExtra("reason", 504);
                sent = bridge.rejectCall(slot, callId, reason);
                break;
            }
            case "terminate": {
                int reason = intent.getIntExtra("reason", 501);
                sent = bridge.terminateCall(slot, callId, reason);
                break;
            }
            case "hold":
                sent = bridge.holdCall(slot, callId, null);
                break;
            case "resume":
                sent = bridge.resumeCall(slot, callId, null);
                break;
            case "mute":
                sent = bridge.setMute(slot, callId, intent.getBooleanExtra("muted", true));
                break;
            default:
                resp.put("ok", false);
                resp.put("error", "unknown_call_action:" + action);
                return;
        }
        svc.recordEngEvent("ENG_CMD call_action slot=" + slot + " action=" + action + " callId=" + callId);
        resp.put("ok", sent);
        resp.put("action", action);
        resp.put("callId", callId);
    }

    private void handleImsRereg(Context context, YasvaraImsService svc, NativeImsBridge bridge,
            int slot, Intent intent, JSONObject resp) throws JSONException {
        String mode = intent.getStringExtra("mode");
        if (mode == null || mode.isEmpty()) {
            mode = "full";
        }
        int subId = resolveSubIdForSlot(context, slot);
        boolean sent;
        switch (mode.toLowerCase()) {
            case "enable":
                sent = bridge.enableIms(slot, subId);
                break;
            case "disable":
                sent = bridge.disableIms(slot, subId);
                break;
            case "reset":
                sent = bridge.resetIms(slot);
                break;
            case "dereg":
                sent = bridge.triggerDeregistration(slot, intent.getIntExtra("reason", 1));
                break;
            case "full":
            default:
                sent = bridge.triggerFullNetworkRegistration(
                        slot,
                        intent.getIntExtra("sip_code", 403),
                        intent.getStringExtra("sip_reason"));
                break;
        }
        svc.recordEngEvent("ENG_CMD ims_rereg slot=" + slot + " mode=" + mode + " subId=" + subId);
        resp.put("ok", sent);
        resp.put("mode", mode);
        resp.put("subId", subId);
    }

    private void handleEvents(YasvaraImsService svc, Intent intent, JSONObject resp)
            throws JSONException {
        int limit = Math.max(1, Math.min(64, intent.getIntExtra("limit", 32)));
        List<String> all = svc.getRecentEvents();
        int start = Math.max(0, all.size() - limit);
        JSONArray arr = new JSONArray();
        for (int i = start; i < all.size(); i++) {
            arr.put(all.get(i));
        }
        resp.put("ok", true);
        resp.put("count", arr.length());
        resp.put("events", arr);
    }

    private void handlePdnTest(Context context, YasvaraImsService svc, int slot,
            Intent intent, JSONObject resp) throws JSONException {
        String capName = intent.getStringExtra("cap");
        if (capName == null || capName.trim().isEmpty()) {
            resp.put("ok", false);
            resp.put("error", "missing_cap_extra");
            return;
        }
        int cap;
        switch (capName.trim().toLowerCase()) {
            case "internet":
                cap = NetworkCapabilities.NET_CAPABILITY_INTERNET;
                break;
            case "ims":
                cap = NetworkCapabilities.NET_CAPABILITY_IMS;
                break;
            case "mms":
                cap = NetworkCapabilities.NET_CAPABILITY_MMS;
                break;
            case "xcap":
                cap = NetworkCapabilities.NET_CAPABILITY_XCAP;
                break;
            case "supl":
                cap = NetworkCapabilities.NET_CAPABILITY_SUPL;
                break;
            case "dun":
                cap = NetworkCapabilities.NET_CAPABILITY_DUN;
                break;
            default:
                resp.put("ok", false);
                resp.put("error", "unknown_cap:" + capName);
                return;
        }

        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        if (cm == null) {
            resp.put("ok", false);
            resp.put("error", "connectivity_manager_unavailable");
            return;
        }
        int subId = resolveSubIdForSlot(context, slot);
        int timeoutMs = Math.max(500, Math.min(10000, intent.getIntExtra("timeout_ms", 5000)));

        NetworkRequest.Builder reqBuilder = new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addCapability(cap);
        if (subId >= 0) {
            reqBuilder.setNetworkSpecifier(
                    new TelephonyNetworkSpecifier.Builder().setSubscriptionId(subId).build());
        }

        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<Network> netRef = new AtomicReference<>();
        AtomicReference<String> errRef = new AtomicReference<>();

        ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                netRef.compareAndSet(null, network);
                latch.countDown();
            }

            @Override
            public void onUnavailable() {
                errRef.compareAndSet(null, "unavailable");
                latch.countDown();
            }
        };

        try {
            cm.requestNetwork(reqBuilder.build(), cb, timeoutMs);
            boolean signaled = latch.await(timeoutMs + 500L, TimeUnit.MILLISECONDS);
            Network net = netRef.get();
            resp.put("cap", capName.trim().toLowerCase());
            resp.put("subId", subId);
            if (net == null) {
                resp.put("ok", false);
                resp.put("error", signaled && errRef.get() != null ? errRef.get() : "timeout");
                return;
            }
            LinkProperties lp = cm.getLinkProperties(net);
            NetworkCapabilities nc = cm.getNetworkCapabilities(net);
            resp.put("ok", true);
            resp.put("netId", net.toString());
            if (lp != null) {
                resp.put("interface", safeStr(lp.getInterfaceName()));
                resp.put("mtu", lp.getMtu());
                JSONArray addrs = new JSONArray();
                for (LinkAddress la : lp.getLinkAddresses()) {
                    addrs.put(la.toString());
                }
                resp.put("addresses", addrs);
                JSONArray dns = new JSONArray();
                for (InetAddress ia : lp.getDnsServers()) {
                    dns.put(ia.getHostAddress());
                }
                resp.put("dns", dns);
            }
            if (nc != null) {
                resp.put("validated",
                        nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
            }
            svc.recordEngEvent("ENG_CMD pdn_test slot=" + slot + " cap=" + capName
                    + " iface=" + resp.optString("interface", "?"));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            resp.put("ok", false);
            resp.put("error", "interrupted");
        } catch (RuntimeException e) {
            resp.put("ok", false);
            resp.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
        } finally {
            try {
                cm.unregisterNetworkCallback(cb);
            } catch (RuntimeException ignored) {
            }
        }
    }

    private void handleCellInfo(Context context, int slot, JSONObject resp) throws JSONException {
        int subId = resolveSubIdForSlot(context, slot);
        TelephonyManager baseTm = context.getSystemService(TelephonyManager.class);
        if (baseTm == null) {
            resp.put("ok", false);
            resp.put("error", "telephony_manager_unavailable");
            return;
        }
        TelephonyManager tm = (subId >= 0) ? baseTm.createForSubscriptionId(subId) : baseTm;
        List<CellInfo> cells = tm.getAllCellInfo();
        JSONArray arr = new JSONArray();
        int registeredCount = 0;
        if (cells != null) {
            for (CellInfo ci : cells) {
                if (ci.isRegistered()) {
                    registeredCount++;
                }
                JSONObject item = new JSONObject();
                item.put("type", ci.getClass().getSimpleName());
                item.put("registered", ci.isRegistered());
                if (ci instanceof CellInfoLte) {
                    CellInfoLte lte = (CellInfoLte) ci;
                    item.put("pci", lte.getCellIdentity().getPci());
                    item.put("tac", lte.getCellIdentity().getTac());
                    item.put("earfcn", lte.getCellIdentity().getEarfcn());
                    item.put("rsrp", lte.getCellSignalStrength().getRsrp());
                } else if (ci instanceof CellInfoNr) {
                    CellInfoNr nr = (CellInfoNr) ci;
                    item.put("ssRsrp", nr.getCellSignalStrength().getDbm());
                }
                arr.put(item);
            }
        }
        resp.put("ok", true);
        resp.put("subId", subId);
        resp.put("totalCells", arr.length());
        resp.put("registeredCells", registeredCount);
        resp.put("cells", arr);
    }

    static JSONObject collectRadioJson(Context context, int slot) throws JSONException {
        JSONObject out = new JSONObject();
        int subId = resolveSubIdForSlot(context, slot);
        out.put("subId", subId);

        TelephonyManager baseTm = context.getSystemService(TelephonyManager.class);
        if (baseTm == null) {
            return out;
        }
        TelephonyManager tm = (subId >= 0) ? baseTm.createForSubscriptionId(subId) : baseTm;
        try {
            out.put("simState", tm.getSimState(slot));
            out.put("simOperator", safeStr(tm.getSimOperator()));
            out.put("simOperatorName", safeStr(tm.getSimOperatorName()));
            out.put("networkOperator", safeStr(tm.getNetworkOperator()));
            out.put("networkOperatorName", safeStr(tm.getNetworkOperatorName()));
            out.put("voiceNetworkType", tm.getVoiceNetworkType());
            out.put("dataNetworkType", tm.getDataNetworkType());
            ServiceState ss = tm.getServiceState();
            if (ss != null) {
                out.put("voiceRegState", ss.getState());
                out.put("dataRegState", ss.getDataRegState());
                out.put("nrState", ss.getNrState());
                out.put("roaming", ss.getRoaming());
            }
            SignalStrength sig = tm.getSignalStrength();
            if (sig != null) {
                out.put("signalLevel", sig.getLevel());
                for (CellSignalStrength css : sig.getCellSignalStrengths()) {
                    if (css instanceof CellSignalStrengthLte) {
                        CellSignalStrengthLte lte = (CellSignalStrengthLte) css;
                        out.put("lteRsrp", lte.getRsrp());
                        out.put("lteRsrq", lte.getRsrq());
                        out.put("lteRssnr", lte.getRssnr());
                    } else if (css instanceof CellSignalStrengthNr) {
                        CellSignalStrengthNr nr = (CellSignalStrengthNr) css;
                        out.put("nrSsRsrp", nr.getSsRsrp());
                        out.put("nrSsRsrq", nr.getSsRsrq());
                        out.put("nrSsSinr", nr.getSsSinr());
                    }
                }
            }
        } catch (RuntimeException e) {
            out.put("radioError", e.getMessage());
        }
        return out;
    }

    static int resolveSubIdForSlot(Context context, int slot) {
        SubscriptionManager sm = context.getSystemService(SubscriptionManager.class);
        if (sm == null) {
            return SubscriptionManager.INVALID_SUBSCRIPTION_ID;
        }
        try {
            SubscriptionInfo info = sm.getActiveSubscriptionInfoForSimSlotIndex(slot);
            if (info != null) {
                return info.getSubscriptionId();
            }
        } catch (RuntimeException ignored) {
        }
        return SubscriptionManager.INVALID_SUBSCRIPTION_ID;
    }

    static JSONObject parseKeyValues(String raw) throws JSONException {
        JSONObject obj = new JSONObject();
        if (raw == null || raw.isEmpty()) {
            return obj;
        }
        for (String token : raw.split(";")) {
            int eq = token.indexOf('=');
            if (eq > 0) {
                obj.put(token.substring(0, eq).trim(), token.substring(eq + 1).trim());
            }
        }
        return obj;
    }

    private void launchEngineeringUi(Context context, int slot) {
        Intent ui = new Intent(context, TelephonyEngineeringActivity.class);
        ui.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        ui.putExtra("slot", slot);
        context.startActivity(ui);
    }

    private void finishJson(PendingResult pending, JSONObject resp, int resultCode) {
        String json = resp.toString();
        Log.i(TAG, "Result(" + resultCode + "): " + json);
        try {
            pending.setResultCode(resultCode);
            pending.setResultData(json);
        } finally {
            pending.finish();
        }
    }

    private static int clampSlot(int slot) {
        return (slot == 1) ? 1 : 0;
    }

    private static String safeStr(String s) {
        return s != null ? s : "";
    }

    /**
     * Handles {@code *#*#9278#*#*} ("YASV") dialer secret code to launch
     * {@link TelephonyEngineeringActivity}. Protected by {@code MODIFY_PHONE_STATE}
     * in AndroidManifest.xml so only system telephony can invoke it.
     */
    public static final class SecretCodeReceiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (intent == null || !ACTION_SECRET_CODE.equals(intent.getAction())) {
                return;
            }
            Intent ui = new Intent(context, TelephonyEngineeringActivity.class);
            ui.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            ui.putExtra("slot", 0);
            context.startActivity(ui);
        }
    }
}
