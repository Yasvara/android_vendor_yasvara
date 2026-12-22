#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 The Yasvara Project
"""Automated end-to-end Telephony & IMS Engineering self-test suite.

Invokes the parameterized `org.yasvara.ims.ACTION_ENG_CMD` ADB JSON API on a
connected Yasvara OS device and asserts both JSON responses and logcat markers.
Zero hardcoded device serials, test numbers, or call IDs — all configurable via CLI.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any


RECEIVER = "org.yasvara.ims/.EngineeringCommandReceiver"
ACTION = "org.yasvara.ims.ACTION_ENG_CMD"
DATA_RE = re.compile(r'Broadcast completed: result=(-?\d+)(?:, data="(.*)")?', re.S)


@dataclass
class TestResult:
    name: str
    passed: bool
    detail: str
    elapsed_ms: int


class EngClient:
    def __init__(self, serial: str | None) -> None:
        self.serial = serial

    def _adb(self, *args: str, timeout: int = 30) -> str:
        cmd = ["adb"]
        if self.serial:
            cmd += ["-s", self.serial]
        cmd += list(args)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(f"adb failed ({proc.returncode}): {proc.stderr.strip()}")
        return proc.stdout

    def shell(self, shell_cmd: str, timeout: int = 30) -> str:
        return self._adb("shell", shell_cmd, timeout=timeout)

    def clear_logcat(self) -> None:
        self.shell("logcat -c")

    def dump_logcat(self) -> str:
        return self.shell("logcat -d", timeout=20)

    def cmd(self, name: str, slot: int = 0, **extras: Any) -> dict[str, Any]:
        parts = [
            "am", "broadcast",
            "-a", ACTION,
            "-n", RECEIVER,
            "--es", "cmd", name,
            "--ei", "slot", str(slot),
        ]
        for k, v in extras.items():
            if isinstance(v, bool):
                parts += ["--ez", k, "true" if v else "false"]
            elif isinstance(v, int):
                parts += ["--ei", k, str(v)]
            else:
                parts += ["--es", k, shlex.quote(str(v))]
        out = self.shell(" ".join(parts))
        m = DATA_RE.search(out)
        if not m:
            raise RuntimeError(f"Unexpected broadcast output: {out!r}")
        result_code = int(m.group(1))
        raw_data = m.group(2)
        if not raw_data:
            raise RuntimeError(f"Empty JSON resultData (code={result_code}): {out!r}")
        payload = json.loads(raw_data)
        payload["_resultCode"] = result_code
        return payload


def run_test(name: str, fn) -> TestResult:
    t0 = time.monotonic()
    try:
        detail = fn()
        return TestResult(name, True, detail or "OK", int((time.monotonic() - t0) * 1000))
    except Exception as exc:
        return TestResult(name, False, str(exc), int((time.monotonic() - t0) * 1000))


def main() -> int:
    ap = argparse.ArgumentParser(description="Yasvara Telephony Engineering self-test suite")
    ap.add_argument("-s", "--serial", default=None, help="ADB device serial")
    ap.add_argument("--slot", type=int, default=0, help="Primary SIM slot (0 or 1)")
    ap.add_argument("--caller", default="+6281234567890", help="Simulated caller number")
    ap.add_argument("--base-call-id", type=int, default=20, help="Base modemCallId for tests")
    ap.add_argument("--skip-rereg", action="store_true", help="Skip IMS full re-registration test")
    args = ap.parse_args()

    eng = EngClient(args.serial)
    eng.clear_logcat()
    results: list[TestResult] = []

    # 1. Diag snapshot (QMI + IMS + Radio/5G NR + Audio)
    def test_diag() -> str:
        r = eng.cmd("diag", slot=args.slot, wait=True, timeout_ms=800)
        assert r.get("ok") is True, f"diag failed: {r}"
        nd = r.get("nativeDiag", {})
        for svc in ("imsa", "imss", "wms", "voice"):
            assert nd.get(svc) == "true", f"QMI {svc} not ready: {nd}"
        ims = r.get("ims", {})
        assert ims.get("mmTelReady") is True, f"mmTelReady=false: {ims}"
        radio = r.get("radio", {})
        return (
            f"op={radio.get('networkOperatorName')}({radio.get('networkOperator')}) "
            f"nrState={radio.get('nrState')} rsrp={radio.get('lteRsrp')} "
            f"reg={nd.get('reg')} caps={nd.get('caps')} QMI=4/4"
        )

    results.append(run_test("1. Diag Snapshot (QMI/IMS/Radio/5G NR)", test_diag))

    # 2. Qualcomm PAL VSID Audio HAL toggle (Slot 0 + Slot 1)
    def test_vsid() -> str:
        r0_on = eng.cmd("vsid", slot=0, active=True)
        assert r0_on.get("ok") and r0_on.get("appliedParams") == "vsid=297816064;call_state=2", r0_on
        time.sleep(0.3)
        r0_off = eng.cmd("vsid", slot=0, active=False)
        assert r0_off.get("ok") and r0_off.get("appliedParams") == "vsid=297816064;call_state=1", r0_off
        r1_on = eng.cmd("vsid", slot=1, active=True)
        assert r1_on.get("ok") and r1_on.get("appliedParams") == "vsid=299651072;call_state=2", r1_on
        time.sleep(0.2)
        r1_off = eng.cmd("vsid", slot=1, active=False)
        assert r1_off.get("ok") and r1_off.get("appliedParams") == "vsid=299651072;call_state=1", r1_off
        logs = eng.dump_logcat()
        assert "AHAL_Telephony_QTI" in logs, "AHAL_Telephony_QTI did not receive VSID update"
        return "Slot0(0x11C05000) & Slot1(0x11DC5000) ACTIVE->INACTIVE verified in AHAL"

    results.append(run_test("2. Qualcomm PAL VSID Audio HAL (Slot 0 & 1)", test_vsid))

    # 3. MT VoLTE full lifecycle + Hold/Resume + DTMF (send/start/stop)
    def test_mt_volte_dtmf() -> str:
        cid = args.base_call_id
        for st, reason in [("INCOMING", 0), ("ESTABLISHED", 0), ("HOLDING", 0), ("ESTABLISHED", 0)]:
            r = eng.cmd(
                "inject_voice", slot=args.slot, modem_call_id=cid,
                state=st, caller=args.caller, video=False, mt=True, reason=reason,
            )
            assert r.get("ok") is True, f"inject_voice {st} failed: {r}"
            time.sleep(0.35)
        for digit, mode in [("1", "send"), ("5", "send"), ("*", "start"), ("*", "stop"), ("#", "send")]:
            rd = eng.cmd("dtmf", slot=args.slot, modem_call_id=cid, digit=digit, mode=mode)
            assert rd.get("ok") is True and rd.get("digit") == digit, f"dtmf failed: {rd}"
            time.sleep(0.15)
        rt = eng.cmd(
            "inject_voice", slot=args.slot, modem_call_id=cid,
            state="TERMINATED", caller=args.caller, video=False, mt=True, reason=16,
        )
        assert rt.get("ok") is True, f"terminate failed: {rt}"
        time.sleep(0.3)
        logs = eng.dump_logcat()
        assert "opcode=0x8101" in logs, "missing EVT_INCOMING_CALL (0x8101) in YasvaraImsService"
        return f"MT VoLTE id={cid} INCOMING->EST->HOLD->EST->DTMF(1,5,*,#)->TERM verified"

    results.append(run_test("3. MT VoLTE Lifecycle + Hold + DTMF (send/start/stop)", test_mt_volte_dtmf))

    # 4. MT ViLTE (Video) lifecycle
    def test_mt_vilte() -> str:
        cid = args.base_call_id + 1
        for st, reason in [("INCOMING", 0), ("ESTABLISHED", 0), ("TERMINATED", 16)]:
            r = eng.cmd(
                "inject_voice", slot=args.slot, modem_call_id=cid,
                state=st, caller=args.caller, video=True, mt=True, reason=reason,
            )
            assert r.get("ok") is True and r.get("video") is True, f"ViLTE {st} failed: {r}"
            time.sleep(0.3)
        return f"MT ViLTE (video=true) id={cid} INCOMING->ESTABLISHED->TERMINATED OK"

    results.append(run_test("4. MT ViLTE (Video Call) Lifecycle", test_mt_vilte))

    # 5. MO VoLTE lifecycle (DIALING -> ALERTING -> ESTABLISHED -> TERMINATED)
    def test_mo_volte() -> str:
        cid = args.base_call_id + 2
        for st, reason in [("DIALING", 0), ("ALERTING", 0), ("ESTABLISHED", 0), ("TERMINATED", 16)]:
            r = eng.cmd(
                "inject_voice", slot=args.slot, modem_call_id=cid,
                state=st, caller=args.caller, video=False, mt=False, reason=reason,
            )
            assert r.get("ok") is True and r.get("mt") is False, f"MO {st} failed: {r}"
            time.sleep(0.25)
        return f"MO VoLTE id={cid} DIALING->ALERTING->ESTABLISHED->TERMINATED OK"

    results.append(run_test("5. MO VoLTE Wire Lifecycle", test_mo_volte))

    # 6. Call control bridge actions (mute, hold, resume)
    def test_call_actions() -> str:
        cid = f"mt-{args.slot}-{args.base_call_id}"
        for action, extra in [("mute", {"muted": True}), ("mute", {"muted": False}), ("hold", {}), ("resume", {})]:
            r = eng.cmd("call_action", slot=args.slot, action=action, call_id=cid, **extra)
            assert r.get("ok") is True, f"call_action {action} failed: {r}"
        return "mute(true/false), hold, resume dispatched cleanly"

    results.append(run_test("6. Call Action Bridge (Mute/Hold/Resume)", test_call_actions))

    # 7. MT SMSoIP PDU injection
    def test_smsoip() -> str:
        r = eng.cmd("inject_sms", slot=args.slot)
        assert r.get("ok") is True, f"inject_sms failed: {r}"
        time.sleep(0.3)
        logs = eng.dump_logcat()
        assert "opcode=0x8302" in logs, "missing EVT_SMS_RECEIVED (0x8302) in logcat"
        return "3GPP TS 23.040 SMS-DELIVER injected -> EVT_SMS_RECEIVED (0x8302) delivered"

    results.append(run_test("7. MT SMSoIP PDU Injection", test_smsoip))

    # 8. IMS Re-registration trigger
    if not args.skip_rereg:
        def test_rereg() -> str:
            r = eng.cmd("ims_rereg", slot=args.slot, mode="full", sip_code=403, sip_reason="selftest")
            assert r.get("ok") is True, f"ims_rereg failed: {r}"
            time.sleep(0.5)
            d = eng.cmd("diag", slot=args.slot, wait=True, timeout_ms=800)
            assert d.get("ok") is True, d
            return f"CMD_TRIGGER_FULL_REG ok -> reg={d.get('nativeDiag', {}).get('reg')}"

        results.append(run_test("8. IMS Full Re-Registration Trigger", test_rereg))

    # 9. Events ring buffer + Engineering UI launch + Zero-Crash check
    def test_events_ui_and_stability() -> str:
        ev = eng.cmd("events", slot=args.slot, limit=32)
        assert ev.get("ok") is True and ev.get("count", 0) >= 5, f"events failed: {ev}"
        ui = eng.cmd("open_ui", slot=args.slot)
        assert ui.get("ok") is True, f"open_ui failed: {ui}"
        time.sleep(0.8)
        logs = eng.dump_logcat()
        assert "FATAL EXCEPTION" not in logs, "FATAL EXCEPTION detected in logcat!"
        return f"events={ev['count']}, TelephonyEngineeringActivity opened, 0 FATAL EXCEPTION"

    results.append(run_test("9. Event Ring Buffer + Engineering UI + Zero-Crash", test_events_ui_and_stability))

    # Print summary
    passed = sum(1 for r in results if r.passed)
    print(f"\n=== Yasvara Telephony Engineering Self-Test ({passed}/{len(results)} PASS) ===")
    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        print(f"  [{tag}] {r.name} ({r.elapsed_ms}ms) — {r.detail}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
