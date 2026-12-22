// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 The Yasvara Project

package org.yasvara.ims;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.media.AudioManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.GridLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Iterator;
import java.util.function.Consumer;

/**
 * Built-in Telephony & IMS Engineering Mode for Yasvara OS.
 *
 * <p>Launch via dialer code {@code *#*#9278#*#*} or:
 * {@code adb shell am start -n org.yasvara.ims/.TelephonyEngineeringActivity}.
 */
public class TelephonyEngineeringActivity extends Activity {

    private static final int BG_DARK = 0xFF0E1117;
    private static final int CARD_BG = 0xFF161B22;
    private static final int CARD_BORDER = 0xFF30363D;
    private static final int ACCENT = 0xFF58A6FF;
    private static final int ACCENT_GREEN = 0xFF2EA043;
    private static final int ACCENT_RED = 0xFFDA3633;
    private static final int ACCENT_AMBER = 0xFFD29922;
    private static final int TEXT_PRIMARY = 0xFFF0F6FC;
    private static final int TEXT_SECONDARY = 0xFF8B949E;

    private final Handler mHandler = new Handler(Looper.getMainLooper());
    private int mSelectedSlot = 0;
    private boolean mAutoRefresh = true;
    private String mDtmfMode = "send";

    private Button mBtnSlot0;
    private Button mBtnSlot1;
    private TextView mRadioText;
    private TextView mImsText;
    private TextView mAudioText;
    private TextView mEventConsole;
    private EditText mEditCaller;
    private EditText mEditModemCallId;
    private EditText mEditDtmfCallId;
    private CheckBox mCheckVideo;
    private CheckBox mCheckMt;

    private final Runnable mRefreshTick = new Runnable() {
        @Override
        public void run() {
            refreshAll();
            if (mAutoRefresh) {
                mHandler.postDelayed(this, 2000);
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        mSelectedSlot = getIntent() != null ? getIntent().getIntExtra("slot", 0) : 0;
        if (mSelectedSlot != 1) {
            mSelectedSlot = 0;
        }

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG_DARK);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(14);
        root.setPadding(pad, dp(42), pad, dp(32));
        scroll.addView(root);

        root.addView(buildHeader());
        root.addView(buildRadioCard());
        root.addView(buildImsCard());
        root.addView(buildVoiceSimCard());
        root.addView(buildDtmfCard());
        root.addView(buildAudioCard());
        root.addView(buildSmsAndConsoleCard());

        setContentView(scroll);
        updateSlotButtons();
        refreshAll();
    }

    @Override
    protected void onResume() {
        super.onResume();
        mHandler.removeCallbacks(mRefreshTick);
        mHandler.post(mRefreshTick);
    }

    @Override
    protected void onPause() {
        super.onPause();
        mHandler.removeCallbacks(mRefreshTick);
    }

    private View buildHeader() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, 0, 0, dp(10));

        TextView title = new TextView(this);
        title.setText("Yasvara Telephony Engineering");
        title.setTextColor(TEXT_PRIMARY);
        title.setTextSize(20);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        box.addView(title);

        TextView sub = new TextView(this);
        sub.setText("Dial *#*#9278#*#*  |  ADB API: org.yasvara.ims.ACTION_ENG_CMD");
        sub.setTextColor(TEXT_SECONDARY);
        sub.setTextSize(12);
        box.addView(sub);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(10), 0, 0);

        mBtnSlot0 = makePillButton("SIM 1 (Slot 0)", ACCENT, v -> {
            mSelectedSlot = 0;
            updateSlotButtons();
            refreshAll();
        });
        mBtnSlot1 = makePillButton("SIM 2 (Slot 1)", CARD_BORDER, v -> {
            mSelectedSlot = 1;
            updateSlotButtons();
            refreshAll();
        });
        row.addView(mBtnSlot0, weightedParams(1, dp(6)));
        row.addView(mBtnSlot1, weightedParams(1, dp(6)));

        Switch sw = new Switch(this);
        sw.setText("Auto 2s ");
        sw.setTextColor(TEXT_SECONDARY);
        sw.setChecked(mAutoRefresh);
        sw.setOnCheckedChangeListener((btn, checked) -> {
            mAutoRefresh = checked;
            mHandler.removeCallbacks(mRefreshTick);
            if (checked) {
                mHandler.post(mRefreshTick);
            }
        });
        row.addView(sw);
        box.addView(row);
        return box;
    }

    private View buildRadioCard() {
        LinearLayout card = makeCard("Radio, 5G NR & Signal Telemetry");
        mRadioText = makeMonoText("Loading radio state...");
        card.addView(mRadioText);
        return card;
    }

    private View buildImsCard() {
        LinearLayout card = makeCard("IMS / QMI Native Stack (imsdaemon)");
        mImsText = makeMonoText("Querying imsdaemon...");
        card.addView(mImsText);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(8), 0, 0);
        row.addView(makePillButton("Query Diag", ACCENT, v -> queryNativeDiag()),
                weightedParams(1, dp(4)));
        row.addView(makePillButton("Force Re-Reg", ACCENT_AMBER, v -> sendEngCmd(
                "ims_rereg",
                i -> i.putExtra("mode", "full"),
                r -> toast(r.optBoolean("ok") ? "Triggered IMS full re-registration" : "Re-reg failed")
        )), weightedParams(1, dp(4)));
        row.addView(makePillButton("Reset IMS", ACCENT_RED, v -> sendEngCmd(
                "ims_rereg",
                i -> i.putExtra("mode", "reset"),
                r -> toast(r.optBoolean("ok") ? "Sent CMD_RESET_IMS" : "Reset failed")
        )), weightedParams(1, 0));
        card.addView(row);
        return card;
    }

    private View buildVoiceSimCard() {
        LinearLayout card = makeCard("VoLTE / ViLTE MT Call Simulator (Wire QMI_VOICE)");

        LinearLayout inputs = new LinearLayout(this);
        inputs.setOrientation(LinearLayout.HORIZONTAL);
        mEditCaller = makeInput("Caller (e.g. +6281234567890)", "+6281234567890",
                InputType.TYPE_CLASS_PHONE);
        mEditModemCallId = makeInput("Call ID", "1", InputType.TYPE_CLASS_NUMBER);
        inputs.addView(mEditCaller, weightedParams(2, dp(6)));
        inputs.addView(mEditModemCallId, weightedParams(1, 0));
        card.addView(inputs);

        LinearLayout checks = new LinearLayout(this);
        checks.setOrientation(LinearLayout.HORIZONTAL);
        checks.setPadding(0, dp(6), 0, dp(6));
        mCheckMt = new CheckBox(this);
        mCheckMt.setText("MT (Incoming)");
        mCheckMt.setTextColor(TEXT_PRIMARY);
        mCheckMt.setChecked(true);
        mCheckVideo = new CheckBox(this);
        mCheckVideo.setText("ViLTE (Video)");
        mCheckVideo.setTextColor(TEXT_PRIMARY);
        mCheckVideo.setChecked(false);
        checks.addView(mCheckMt);
        checks.addView(mCheckVideo);
        card.addView(checks);

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.addView(makePillButton("INCOMING", ACCENT_GREEN, v -> injectVoice("INCOMING", 0)),
                weightedParams(1, dp(4)));
        row1.addView(makePillButton("ALERTING", ACCENT, v -> injectVoice("ALERTING", 0)),
                weightedParams(1, dp(4)));
        row1.addView(makePillButton("ESTABLISHED", ACCENT_GREEN, v -> injectVoice("ESTABLISHED", 0)),
                weightedParams(1, 0));
        card.addView(row1);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        row2.setPadding(0, dp(6), 0, 0);
        row2.addView(makePillButton("HOLDING", ACCENT_AMBER, v -> injectVoice("HOLDING", 0)),
                weightedParams(1, dp(4)));
        row2.addView(makePillButton("TERMINATED", ACCENT_RED, v -> injectVoice("TERMINATED", 16)),
                weightedParams(1, dp(4)));
        row2.addView(makePillButton("Auto MT Flow", ACCENT, v -> runAutoMtFlow()),
                weightedParams(1, 0));
        card.addView(row2);
        return card;
    }

    private View buildDtmfCard() {
        LinearLayout card = makeCard("QMI_VOICE DTMF Keypad");

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        mEditDtmfCallId = makeInput("Call ID", "mt-0-1", InputType.TYPE_CLASS_TEXT);
        Button modeBtn = makePillButton("Mode: send", CARD_BORDER, v -> {
            if ("send".equals(mDtmfMode)) {
                mDtmfMode = "start";
            } else if ("start".equals(mDtmfMode)) {
                mDtmfMode = "stop";
            } else {
                mDtmfMode = "send";
            }
            ((Button) v).setText("Mode: " + mDtmfMode);
        });
        top.addView(mEditDtmfCallId, weightedParams(2, dp(6)));
        top.addView(modeBtn, weightedParams(1, 0));
        card.addView(top);

        GridLayout grid = new GridLayout(this);
        grid.setColumnCount(4);
        grid.setPadding(0, dp(8), 0, 0);
        String[] digits = {"1", "2", "3", "A", "4", "5", "6", "B", "7", "8", "9", "C", "*", "0", "#", "D"};
        for (String d : digits) {
            Button b = makePillButton(d, 0xFF21262D, v -> sendDtmfDigit(d.charAt(0)));
            GridLayout.LayoutParams lp = new GridLayout.LayoutParams();
            lp.width = 0;
            lp.columnSpec = GridLayout.spec(GridLayout.UNDEFINED, 1f);
            lp.setMargins(dp(3), dp(3), dp(3), dp(3));
            grid.addView(b, lp);
        }
        card.addView(grid);
        return card;
    }

    private View buildAudioCard() {
        LinearLayout card = makeCard("Qualcomm PAL Voice Audio HAL (VSID)");
        mAudioText = makeMonoText("Audio mode: -");
        card.addView(mAudioText);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(8), 0, 0);
        row.addView(makePillButton("VSID ACTIVE", ACCENT_GREEN, v -> setVsid(true)),
                weightedParams(1, dp(4)));
        row.addView(makePillButton("VSID INACTIVE", ACCENT_RED, v -> setVsid(false)),
                weightedParams(1, dp(4)));
        row.addView(makePillButton("Toggle Spkr", ACCENT, v -> {
            AudioManager am = getSystemService(AudioManager.class);
            if (am != null) {
                am.setSpeakerphoneOn(!am.isSpeakerphoneOn());
                refreshAll();
            }
        }), weightedParams(1, 0));
        card.addView(row);
        return card;
    }

    private View buildSmsAndConsoleCard() {
        LinearLayout card = makeCard("SMSoIP Injector & Live Event Console");

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, 0, 0, dp(8));
        row.addView(makePillButton("Inject MT SMSoIP", ACCENT_GREEN, v -> sendEngCmd(
                "inject_sms",
                null,
                r -> {
                    toast(r.optBoolean("ok") ? "Injected MT SMSoIP PDU" : "Bridge write failed");
                    mHandler.postDelayed(this::refreshAll, 250);
                }
        )), weightedParams(1, dp(4)));
        row.addView(makePillButton("Refresh Now", ACCENT, v -> refreshAll()),
                weightedParams(1, 0));
        card.addView(row);

        mEventConsole = makeMonoText("No events yet.");
        mEventConsole.setTextSize(11);
        card.addView(mEventConsole);
        return card;
    }

    private void injectVoice(String state, int reason) {
        int callId = 1;
        try {
            callId = Integer.parseInt(mEditModemCallId.getText().toString().trim());
        } catch (NumberFormatException ignored) {
        }
        final int finalCallId = callId;
        final String caller = mEditCaller.getText().toString().trim();
        final boolean video = mCheckVideo.isChecked();
        final boolean isMt = mCheckMt.isChecked();
        sendEngCmd("inject_voice", i -> {
            i.putExtra("modem_call_id", finalCallId);
            i.putExtra("state", state);
            i.putExtra("caller", caller);
            i.putExtra("video", video);
            i.putExtra("mt", isMt);
            i.putExtra("reason", reason);
        }, r -> {
            toast(r.optBoolean("ok") ? ("Injected " + state + " (id=" + finalCallId + ")") : "Bridge write failed");
            mHandler.postDelayed(this::refreshAll, 250);
        });
    }

    private void runAutoMtFlow() {
        injectVoice("INCOMING", 0);
        mHandler.postDelayed(() -> injectVoice("ESTABLISHED", 0), 1200);
        mHandler.postDelayed(() -> sendDtmfDigit('5'), 2200);
        mHandler.postDelayed(() -> injectVoice("TERMINATED", 16), 3400);
    }

    private void sendDtmfDigit(char digit) {
        String callId = mEditDtmfCallId.getText().toString().trim();
        if (callId.isEmpty()) {
            callId = "qmi-call-1";
        }
        final String finalCallId = callId;
        sendEngCmd("dtmf", i -> {
            i.putExtra("call_id", finalCallId);
            i.putExtra("digit", String.valueOf(digit));
            i.putExtra("mode", mDtmfMode);
        }, r -> {
            toast(r.optBoolean("ok") ? ("DTMF '" + digit + "' (" + mDtmfMode + ")") : "DTMF send failed");
            mHandler.postDelayed(this::refreshAll, 200);
        });
    }

    private void setVsid(boolean active) {
        sendEngCmd("vsid", i -> i.putExtra("active", active), r -> {
            if (r.optBoolean("ok")) {
                toast("Applied: " + r.optString("appliedParams"));
            } else {
                toast("VSID failed: " + r.optString("error"));
            }
            refreshAll();
        });
    }

    private void queryNativeDiag() {
        refreshAll();
    }

    private void refreshAll() {
        try {
            JSONObject radio = EngineeringCommandReceiver.collectRadioJson(this, mSelectedSlot);
            mRadioText.setText(formatJsonLines(radio));
        } catch (Exception e) {
            mRadioText.setText("Radio error: " + e.getMessage());
        }

        sendEngCmd("diag", i -> {
            i.putExtra("wait", true);
            i.putExtra("timeout_ms", 400);
        }, r -> {
            if (!r.optBoolean("ok")) {
                mImsText.setText("YasvaraImsService not bound yet (" + r.optString("error") + ")");
                return;
            }
            JSONObject ims = r.optJSONObject("ims");
            StringBuilder sb = new StringBuilder();
            sb.append("Registered: ").append(ims != null && ims.optBoolean("registered"))
                    .append("  |  RegTech: ")
                    .append(ims != null ? ims.optInt("regTech", -1) : -1).append('\n');
            String snap = r.optString("nativeDiagRaw", "");
            if (!snap.isEmpty()) {
                for (String kv : snap.split(";")) {
                    sb.append("  ").append(kv).append('\n');
                }
            } else {
                sb.append("  (awaiting EVT_DEBUG_DIAG_SNAPSHOT)");
            }
            mImsText.setText(sb.toString().trim());
        });

        sendEngCmd("events", i -> i.putExtra("limit", 16), r -> {
            JSONArray arr = r.optJSONArray("events");
            if (arr == null || arr.length() == 0) {
                mEventConsole.setText("(no engineering/IMS events recorded yet)");
                return;
            }
            StringBuilder ev = new StringBuilder();
            for (int idx = arr.length() - 1; idx >= 0; idx--) {
                ev.append("• ").append(arr.optString(idx)).append('\n');
            }
            mEventConsole.setText(ev.toString().trim());
        });

        AudioManager am = getSystemService(AudioManager.class);
        if (am != null) {
            long vsid = (mSelectedSlot == 1) ? 0x11DC5000L : 0x11C05000L;
            mAudioText.setText("Slot " + mSelectedSlot + " VSID: 0x" + Long.toHexString(vsid)
                    + " (" + vsid + ")\nAudioMode: " + am.getMode()
                    + "  |  Speaker: " + am.isSpeakerphoneOn()
                    + "  |  MicMute: " + am.isMicrophoneMute());
        }
    }

    private void updateSlotButtons() {
        styleButton(mBtnSlot0, mSelectedSlot == 0 ? ACCENT : 0xFF21262D);
        styleButton(mBtnSlot1, mSelectedSlot == 1 ? ACCENT : 0xFF21262D);
    }

    private void sendEngCmd(String cmd, Consumer<Intent> extraBuilder, Consumer<JSONObject> onResult) {
        Intent intent = new Intent(EngineeringCommandReceiver.ACTION_ENG_CMD);
        intent.setComponent(new ComponentName(this, EngineeringCommandReceiver.class));
        intent.putExtra("cmd", cmd);
        intent.putExtra("slot", mSelectedSlot);
        if (extraBuilder != null) {
            extraBuilder.accept(intent);
        }
        sendOrderedBroadcast(intent, null, new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent resultIntent) {
                if (isFinishing() || isDestroyed()) {
                    return;
                }
                JSONObject obj = new JSONObject();
                String raw = getResultData();
                if (raw != null && !raw.isEmpty()) {
                    try {
                        obj = new JSONObject(raw);
                    } catch (Exception ignored) {
                    }
                }
                if (onResult != null) {
                    onResult.accept(obj);
                }
            }
        }, mHandler, Activity.RESULT_CANCELED, null, null);
    }

    private LinearLayout makeCard(String titleText) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(CARD_BG);
        bg.setCornerRadius(dp(12));
        bg.setStroke(dp(1), CARD_BORDER);
        card.setBackground(bg);
        int p = dp(12);
        card.setPadding(p, p, p, p);

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(12);
        card.setLayoutParams(lp);

        TextView header = new TextView(this);
        header.setText(titleText);
        header.setTextColor(ACCENT);
        header.setTextSize(14);
        header.setTypeface(Typeface.DEFAULT_BOLD);
        header.setPadding(0, 0, 0, dp(6));
        card.addView(header);
        return card;
    }

    private TextView makeMonoText(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(TEXT_PRIMARY);
        tv.setTextSize(12);
        tv.setTypeface(Typeface.MONOSPACE);
        return tv;
    }

    private EditText makeInput(String hint, String initial, int inputType) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setHintTextColor(TEXT_SECONDARY);
        et.setText(initial);
        et.setTextColor(TEXT_PRIMARY);
        et.setTextSize(13);
        et.setInputType(inputType);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(BG_DARK);
        bg.setCornerRadius(dp(8));
        bg.setStroke(dp(1), CARD_BORDER);
        et.setBackground(bg);
        et.setPadding(dp(10), dp(8), dp(10), dp(8));
        return et;
    }

    private Button makePillButton(String label, int color, View.OnClickListener listener) {
        Button btn = new Button(this);
        btn.setText(label);
        btn.setAllCaps(false);
        btn.setTextColor(Color.WHITE);
        btn.setTextSize(12);
        btn.setPadding(dp(8), dp(6), dp(8), dp(6));
        btn.setMinimumHeight(dp(38));
        styleButton(btn, color);
        btn.setOnClickListener(listener);
        return btn;
    }

    private void styleButton(Button btn, int color) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(8));
        btn.setBackground(bg);
    }

    private LinearLayout.LayoutParams weightedParams(float weight, int rightMargin) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, weight);
        lp.rightMargin = rightMargin;
        return lp;
    }

    private String formatJsonLines(JSONObject obj) {
        StringBuilder sb = new StringBuilder();
        Iterator<String> keys = obj.keys();
        while (keys.hasNext()) {
            String k = keys.next();
            sb.append(k).append(": ").append(obj.opt(k)).append('\n');
        }
        return sb.toString().trim();
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
