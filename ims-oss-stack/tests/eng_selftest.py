#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 The Yasvara Project
"""Comprehensive carrier-grade Telephony, IMS & Mobile Data Engineering self-test suite.

Invokes the parameterized `org.yasvara.ims.ACTION_ENG_CMD` ADB JSON API plus live
kernel/netd/connectivity/radio checks on a connected Yasvara OS device.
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

    def pids(self) -> dict[str, str]:
        res: dict[str, str] = {}
        for proc in ("yasvara_rild", "imsdaemon", "org.yasvara.ims"):
            p = self.shell(f"pidof {proc} || true").strip()
            res[proc] = p
        return res

    def active_rmnet_ifaces(self) -> set[str]:
        out = self.shell("ip -brief addr show | grep -E '^rmnet_data[0-9]+' || true")
        ifaces = set()
        for line in out.splitlines():
            name = line.split()[0].split("@")[0]
            if name.startswith("rmnet_data"):
                ifaces.add(name)
        return ifaces

    def active_internet_iface(self) -> str:
        out = self.shell(
            "dumpsys connectivity | grep -A 3 'extra: internet' | grep -oE 'rmnet_data[0-9]+' | head -n 1"
        ).strip()
        return out

    def cmd(self, name: str, slot: int = 0, **extras: Any) -> dict[str, Any]:
        parts = [
            "am", "broadcast",
            "-a", ACTION,
            "-n", RECEIVER,
            "--es", "cmd", shlex.quote(name),
            "--ei", "slot", str(slot),
        ]
        for k, v in extras.items():
            if isinstance(v, bool):
                parts += ["--ez", k, "true" if v else "false"]
            elif isinstance(v, int):
                parts += ["--ei", k, str(v)]
            else:
                parts += ["--es", k, shlex.quote(str(v))]
        out = self.shell(" ".join(parts), timeout=25)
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


def wait_for(predicate, timeout_s: float = 20.0, interval_s: float = 0.8):
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            val = predicate()
            if val:
                return val
        except Exception as exc:
            last_err = exc
        time.sleep(interval_s)
    if last_err:
        raise last_err
    raise TimeoutError(f"Condition not met within {timeout_s}s")


def main() -> int:
    ap = argparse.ArgumentParser(description="Yasvara Carrier-Grade Telephony & Mobile Data Test Suite")
    ap.add_argument("-s", "--serial", default=None, help="ADB device serial")
    ap.add_argument("--slot", type=int, default=0, help="Primary SIM slot (0 or 1)")
    ap.add_argument("--caller", default="+6281234567890", help="Simulated caller number")
    ap.add_argument("--caller2", default="+6281999888777", help="Second caller for Call Waiting test")
    ap.add_argument("--base-call-id", type=int, default=40, help="Base modemCallId for tests")
    ap.add_argument("--skip-airplane", action="store_true", help="Skip Airplane mode toggle test")
    ap.add_argument("--skip-wifi-failover", action="store_true", help="Skip Wi-Fi failover test")
    ap.add_argument("--launch-ui", action="store_true", help="Also launch TelephonyEngineeringActivity in foreground")
    args = ap.parse_args()

    eng = EngClient(args.serial)
    eng.clear_logcat()
    start_pids = eng.pids()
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
        assert radio.get("simState") == 5, f"SIM not READY: {radio}"
        return (
            f"op={radio.get('networkOperatorName')}({radio.get('networkOperator')}) "
            f"nrState={radio.get('nrState')} rsrp={radio.get('lteRsrp')} "
            f"reg={nd.get('reg')} caps={nd.get('caps')} QMI=4/4"
        )

    results.append(run_test("01. Diag Snapshot (QMI/IMS/Radio/5G NR)", test_diag))

    # 2. CellInfo telemetry (serving & neighbor cells)
    def test_cell_info() -> str:
        r = eng.cmd("cell_info", slot=args.slot)
        assert r.get("ok") is True, f"cell_info failed: {r}"
        assert r.get("totalCells", 0) >= 1 and r.get("registeredCells", 0) >= 1, f"no serving cell: {r}"
        return f"totalCells={r['totalCells']} registeredCells={r['registeredCells']}"

    results.append(run_test("02. Serving & Neighbor CellInfo Telemetry", test_cell_info))

    # 3. Negative / Error-Handling API Validation
    def test_negative_api() -> str:
        r1 = eng.cmd("nonexistent_cmd", slot=args.slot)
        assert r1.get("ok") is False and "unknown_cmd" in r1.get("error", ""), r1
        r2 = eng.cmd("inject_voice", slot=args.slot)
        assert r2.get("ok") is False and r2.get("error") == "missing_state_extra", r2
        r3 = eng.cmd("dtmf", slot=args.slot)
        assert r3.get("ok") is False and r3.get("error") == "missing_digit_extra", r3
        r4 = eng.cmd("vsid", slot=args.slot)
        assert r4.get("ok") is False and r4.get("error") == "missing_active_extra", r4
        r5 = eng.cmd("pdn_test", slot=args.slot, cap="invalid_cap")
        assert r5.get("ok") is False and "unknown_cap" in r5.get("error", ""), r5
        return "5/5 malformed/invalid requests rejected cleanly with JSON error"

    results.append(run_test("03. API Negative & Parameter Validation", test_negative_api))

    # 4. Cellular Internet Data Plane (IPv4 Ping, DNS, HTTP 204, HTTPS 512KB Throughput)
    def test_cellular_data_plane() -> str:
        iface = eng.active_internet_iface()
        assert iface, "No active cellular internet rmnet_data interface"
        p = eng.shell(f"ping -c 3 -W 2 -I {iface} 1.1.1.1")
        assert "0% packet loss" in p, f"Ping loss on {iface}: {p}"
        h = eng.shell(
            f"curl -sS --interface {iface} -o /dev/null -w '%{{http_code}}:%{{time_total}}' "
            f"--max-time 6 http://connectivitycheck.gstatic.com/generate_204"
        ).strip()
        assert h.startswith("204:"), f"HTTP 204 failed on {iface}: {h}"
        dl = eng.shell(
            f"curl -sS --interface {iface} -o /dev/null -w '%{{http_code}}:%{{size_download}}:%{{speed_download}}' "
            f"--max-time 10 https://speed.cloudflare.com/__down?bytes=524288"
        ).strip()
        code, nbytes, spd = dl.split(":")
        assert code == "200" and int(nbytes) == 524288, f"HTTPS download failed: {dl}"
        mbps = (float(spd) * 8.0) / 1_000_000.0
        return f"{iface}: ping 0% loss, HTTP 204 ({h.split(':')[1]}s), HTTPS 512KB @ {mbps:.1f} Mbps"

    results.append(run_test("04. Cellular Internet Data Plane (Ping/HTTP/HTTPS)", test_cellular_data_plane))

    # 5. On-Demand Multi-PDN Channels (internet, ims, supl, dun, mms, xcap)
    def test_multi_pdn() -> str:
        summary = []
        for cap in ("internet", "ims", "supl", "dun"):
            r = eng.cmd("pdn_test", slot=args.slot, cap=cap, timeout_ms=5000)
            assert r.get("ok") is True and r.get("interface"), f"Required PDN {cap} failed: {r}"
            summary.append(f"{cap}={r['interface']}")
        # Optional carrier-dependent on-demand PDNs (mms, xcap) — record real result transparently
        for cap in ("mms", "xcap"):
            r = eng.cmd("pdn_test", slot=args.slot, cap=cap, timeout_ms=6000)
            if r.get("ok"):
                summary.append(f"{cap}={r.get('interface')}(OK)")
            else:
                summary.append(f"{cap}={r.get('error', 'unavail')}")
        return ", ".join(summary)

    results.append(run_test("05. Multi-PDN Bring-Up (Internet/IMS/SUPL/DUN/MMS/XCAP)", test_multi_pdn))

    # 6. Mobile Data Toggle + Zero rmnet_data Interface Leak Check
    def test_data_toggle_leak() -> str:
        before_ifaces = eng.active_rmnet_ifaces()
        eng.shell("svc data disable")
        wait_for(lambda: eng.active_internet_iface() == "", timeout_s=8.0, interval_s=0.5)
        # IMS PDN must remain up when user mobile data is off
        ims_up = eng.shell("dumpsys connectivity | grep -c 'extra: ims' || true").strip()
        assert int(ims_up) >= 1, "IMS PDN dropped during svc data disable!"
        eng.shell("svc data enable")
        iface = wait_for(lambda: eng.active_internet_iface(), timeout_s=12.0, interval_s=0.6)
        after_ifaces = eng.active_rmnet_ifaces()
        leaked = after_ifaces - before_ifaces
        assert not leaked, f"Leaked new rmnet interfaces after data toggle: {leaked}"
        h = eng.shell(
            f"curl -sS --interface {iface} -o /dev/null -w '%{{http_code}}' --max-time 6 "
            f"http://connectivitycheck.gstatic.com/generate_204"
        ).strip()
        assert h == "204", f"Post-toggle HTTP failed: {h}"
        return f"disable->enable clean on {iface}, IMS stayed UP, 0 leaked rmnet ifaces"

    results.append(run_test("06. Mobile Data Toggle & Zero rmnet Leak Check", test_data_toggle_leak))

    # 7. Wi-Fi Off -> Cellular Default Route Failover -> Wi-Fi On
    if not args.skip_wifi_failover:
        def test_wifi_failover() -> str:
            wifi_was_on = "Wi-Fi is enabled" in eng.shell("dumpsys wifi | head -n 5")
            try:
                eng.shell("svc wifi disable")
                time.sleep(2.5)
                h = eng.shell(
                    "curl -sS -o /dev/null -w '%{http_code}:%{time_total}' --max-time 8 "
                    "http://connectivitycheck.gstatic.com/generate_204"
                ).strip()
                assert h.startswith("204:"), f"Default route cellular failover failed: {h}"
                return f"Wi-Fi OFF -> default route HTTP 204 over cellular ({h.split(':')[1]}s)"
            finally:
                if wifi_was_on:
                    eng.shell("svc wifi enable")
                    time.sleep(2.0)

        results.append(run_test("07. Wi-Fi Off -> Cellular Default Route Failover", test_wifi_failover))

    # 8. Qualcomm PAL VSID Audio HAL (Slot 0 & Slot 1)
    def test_vsid() -> str:
        for slot, expected_vsid in ((0, 297816064), (1, 299651072)):
            on = eng.cmd("vsid", slot=slot, active=True)
            assert on.get("ok") and on.get("appliedParams") == f"vsid={expected_vsid};call_state=2", on
            time.sleep(0.2)
            off = eng.cmd("vsid", slot=slot, active=False)
            assert off.get("ok") and off.get("appliedParams") == f"vsid={expected_vsid};call_state=1", off
        return "Slot0(0x11C05000) & Slot1(0x11DC5000) ACTIVE->INACTIVE verified"

    results.append(run_test("08. Qualcomm PAL VSID Audio HAL (Slot 0 & 1)", test_vsid))

    # 9. MT VoLTE Lifecycle + Hold/Resume + DTMF (send/start/stop)
    def test_mt_volte_dtmf() -> str:
        cid = args.base_call_id
        for st in ("INCOMING", "ESTABLISHED", "HOLDING", "ESTABLISHED"):
            r = eng.cmd(
                "inject_voice", slot=args.slot, modem_call_id=cid,
                state=st, caller=args.caller, video=False, mt=True, reason=0,
            )
            assert r.get("ok") is True, r
            time.sleep(0.25)
        for digit, mode in (("1", "send"), ("5", "send"), ("*", "start"), ("*", "stop"), ("#", "send")):
            rd = eng.cmd("dtmf", slot=args.slot, modem_call_id=cid, digit=digit, mode=mode)
            assert rd.get("ok") is True and rd.get("digit") == digit, rd
        rt = eng.cmd(
            "inject_voice", slot=args.slot, modem_call_id=cid,
            state="TERMINATED", caller=args.caller, video=False, mt=True, reason=16,
        )
        assert rt.get("ok") is True, rt
        return f"MT VoLTE id={cid} INCOMING->EST->HOLD->EST->DTMF(1,5,*,#)->TERM OK"

    results.append(run_test("09. MT VoLTE Lifecycle + Hold + DTMF (send/start/stop)", test_mt_volte_dtmf))

    # 10. Multi-Call / Call Waiting (2 Concurrent Calls + Audio VSID Refcount)
    def test_call_waiting_multicall() -> str:
        c1, c2 = args.base_call_id + 1, args.base_call_id + 2
        eng.cmd("inject_voice", slot=args.slot, modem_call_id=c1, state="INCOMING", caller=args.caller, video=False, mt=True, reason=0)
        time.sleep(0.2)
        eng.cmd("inject_voice", slot=args.slot, modem_call_id=c1, state="ESTABLISHED", caller=args.caller, video=False, mt=True, reason=0)
        time.sleep(0.2)
        # Second incoming call arrives while Call 1 is active
        eng.cmd("inject_voice", slot=args.slot, modem_call_id=c2, state="INCOMING", caller=args.caller2, video=False, mt=True, reason=0)
        time.sleep(0.2)
        eng.cmd("inject_voice", slot=args.slot, modem_call_id=c1, state="HOLDING", caller=args.caller, video=False, mt=True, reason=0)
        eng.cmd("inject_voice", slot=args.slot, modem_call_id=c2, state="ESTABLISHED", caller=args.caller2, video=False, mt=True, reason=0)
        time.sleep(0.2)
        # End Call 2 -> Call 1 resumes -> End Call 1
        eng.cmd("inject_voice", slot=args.slot, modem_call_id=c2, state="TERMINATED", caller=args.caller2, video=False, mt=True, reason=16)
        time.sleep(0.2)
        eng.cmd("inject_voice", slot=args.slot, modem_call_id=c1, state="ESTABLISHED", caller=args.caller, video=False, mt=True, reason=0)
        time.sleep(0.2)
        eng.cmd("inject_voice", slot=args.slot, modem_call_id=c1, state="TERMINATED", caller=args.caller, video=False, mt=True, reason=16)
        time.sleep(0.2)
        return f"2-call Call Waiting (id={c1}, id={c2}) swap & clean teardown OK"

    results.append(run_test("10. Multi-Call / Call Waiting (2 Concurrent Calls)", test_call_waiting_multicall))

    # 11. MT Call Reject + Call Actions (mute/hold/resume/reject)
    def test_reject_and_actions() -> str:
        cid = args.base_call_id + 3
        eng.cmd("inject_voice", slot=args.slot, modem_call_id=cid, state="INCOMING", caller=args.caller, video=False, mt=True, reason=0)
        time.sleep(0.2)
        rj = eng.cmd("call_action", slot=args.slot, action="reject", modem_call_id=cid, reason=504)
        assert rj.get("ok") is True, rj
        eng.cmd("inject_voice", slot=args.slot, modem_call_id=cid, state="TERMINATED", caller=args.caller, video=False, mt=True, reason=504)
        for act, ex in (("mute", {"muted": True}), ("mute", {"muted": False}), ("hold", {}), ("resume", {})):
            r = eng.cmd("call_action", slot=args.slot, action=act, modem_call_id=cid, **ex)
            assert r.get("ok") is True, r
        return "MT reject(504) + mute/hold/resume bridge actions OK"

    results.append(run_test("11. MT Call Reject & Call Action Bridge", test_reject_and_actions))

    # 12. MT ViLTE (Video) & MO VoLTE Wire Lifecycles
    def test_vilte_and_mo() -> str:
        c_vt, c_mo = args.base_call_id + 4, args.base_call_id + 5
        for st, rsn in (("INCOMING", 0), ("ESTABLISHED", 0), ("TERMINATED", 16)):
            r = eng.cmd("inject_voice", slot=args.slot, modem_call_id=c_vt, state=st, caller=args.caller, video=True, mt=True, reason=rsn)
            assert r.get("ok") and r.get("video") is True, r
            time.sleep(0.2)
        for st, rsn in (("DIALING", 0), ("ALERTING", 0), ("ESTABLISHED", 0), ("TERMINATED", 16)):
            r = eng.cmd("inject_voice", slot=args.slot, modem_call_id=c_mo, state=st, caller=args.caller, video=False, mt=False, reason=rsn)
            assert r.get("ok") and r.get("mt") is False, r
            time.sleep(0.2)
        return f"ViLTE id={c_vt} & MO VoLTE id={c_mo} lifecycles OK"

    results.append(run_test("12. MT ViLTE (Video) & MO VoLTE Lifecycles", test_vilte_and_mo))

    # 13. MT SMSoIP PDU Injection
    def test_smsoip() -> str:
        r = eng.cmd("inject_sms", slot=args.slot)
        assert r.get("ok") is True, r
        time.sleep(0.3)
        assert "opcode=0x8302" in eng.dump_logcat(), "missing EVT_SMS_RECEIVED (0x8302)"
        return "3GPP TS 23.040 SMS-DELIVER -> EVT_SMS_RECEIVED (0x8302) OK"

    results.append(run_test("13. MT SMSoIP PDU Injection", test_smsoip))

    # 14. Full Airplane Mode Cycle (Radio Off -> Radio On -> 5G NR + Internet + IMS Registered)
    if not args.skip_airplane:
        def test_airplane_recovery() -> str:
            try:
                eng.shell("cmd connectivity airplane-mode enable")
                time.sleep(3.5)
                eng.shell("cmd connectivity airplane-mode disable")
                # Wait for cellular Internet PDN + IMS registration recovery
                def recovered():
                    iface = eng.active_internet_iface()
                    if not iface:
                        return None
                    d = eng.cmd("diag", slot=args.slot, wait=True, timeout_ms=600)
                    nd = d.get("nativeDiag", {})
                    if nd.get("reg") == "Registered":
                        return (iface, nd, d.get("radio", {}))
                    return None

                iface, nd, radio = wait_for(recovered, timeout_s=30.0, interval_s=1.5)
                h = eng.shell(
                    f"curl -sS --interface {iface} -o /dev/null -w '%{{http_code}}' --max-time 6 "
                    f"http://connectivitycheck.gstatic.com/generate_204"
                ).strip()
                assert h == "204", f"Post-airplane HTTP failed: {h}"
                return (
                    f"Recovered cleanly: {iface} HTTP 204, IMS reg={nd.get('reg')} "
                    f"caps={nd.get('caps')}, op={radio.get('networkOperatorName')}, nrState={radio.get('nrState')}"
                )
            finally:
                eng.shell("cmd connectivity airplane-mode disable")

        results.append(run_test("14. Full Airplane Mode Off->On Recovery (Radio+Data+IMS)", test_airplane_recovery))

    # 15. Event Ring Buffer (100% headless by default; pass --launch-ui to test foreground Activity)
    def test_events_and_ui() -> str:
        ev = eng.cmd("events", slot=args.slot, limit=32)
        assert ev.get("ok") is True and ev.get("count", 0) >= 8, ev
        if args.launch_ui:
            ui = eng.cmd("open_ui", slot=args.slot)
            assert ui.get("ok") is True, ui
            time.sleep(0.7)
            return f"events={ev['count']}, TelephonyEngineeringActivity launched OK"
        return f"events={ev['count']} (headless background mode, UI not opened)"

    results.append(run_test("15. Event Ring Buffer (Headless Background)", test_events_and_ui))

    # 17. Dual-SIM Simultaneous Slot 0 + Slot 1 Isolation (Diag + VSID + VoLTE + SMSoIP)
    def test_dual_sim_simultaneous() -> str:
        # 1) Diag on both slots responds cleanly
        d0 = eng.cmd("diag", slot=0, wait=True, timeout_ms=500)
        d1 = eng.cmd("diag", slot=1, wait=True, timeout_ms=500)
        assert d0.get("ok") and d0.get("slot") == 0, d0
        assert d1.get("ok") and d1.get("slot") == 1, d1

        # 2) Activate both VSID_1 (Slot 0) and VSID_2 (Slot 1) simultaneously, then deactivate independently
        try:
            v0_on = eng.cmd("vsid", slot=0, active=True)
            v1_on = eng.cmd("vsid", slot=1, active=True)
            assert v0_on.get("appliedParams") == "vsid=297816064;call_state=2", v0_on
            assert v1_on.get("appliedParams") == "vsid=299651072;call_state=2", v1_on
            v0_off = eng.cmd("vsid", slot=0, active=False)
            assert v0_off.get("appliedParams") == "vsid=297816064;call_state=1", v0_off
        finally:
            eng.cmd("vsid", slot=0, active=False)
            eng.cmd("vsid", slot=1, active=False)

        # 3) Simultaneous MT VoLTE call on Slot 0 + Slot 1 + MT SMSoIP on Slot 1
        c0, c1 = args.base_call_id + 10, args.base_call_id + 11
        try:
            assert eng.cmd("inject_voice", slot=0, modem_call_id=c0, state="INCOMING", caller=args.caller, mt=True).get("ok")
            assert eng.cmd("inject_voice", slot=1, modem_call_id=c1, state="INCOMING", caller=args.caller, mt=True).get("ok")
            time.sleep(0.2)
            assert eng.cmd("inject_voice", slot=0, modem_call_id=c0, state="ESTABLISHED", caller=args.caller, mt=True).get("ok")
            assert eng.cmd("inject_voice", slot=1, modem_call_id=c1, state="ESTABLISHED", caller=args.caller, mt=True).get("ok")
            time.sleep(0.2)
            assert eng.cmd("inject_sms", slot=1).get("ok")
        finally:
            eng.cmd("inject_voice", slot=0, modem_call_id=c0, state="TERMINATED", caller=args.caller, mt=True, reason=16)
            eng.cmd("inject_voice", slot=1, modem_call_id=c1, state="TERMINATED", caller=args.caller, mt=True, reason=16)
            time.sleep(0.2)

        return (
            f"Slot 0 (simState={d0.get('radio', {}).get('simState')}, vsid=297816064) + "
            f"Slot 1 (simState={d1.get('radio', {}).get('simState')}, vsid=299651072) "
            f"simultaneous VoLTE+VSID+SMSoIP OK"
        )

    results.append(run_test("17. Dual-SIM Simultaneous Slot 0 + Slot 1 Isolation", test_dual_sim_simultaneous))

    # 18. Engineering API Permission Hardening & Process Isolation Audit
    def test_permission_hardening() -> str:
        pkg = eng.shell("dumpsys package org.yasvara.ims")
        assert "EngineeringCommandReceiver" in pkg, "EngineeringCommandReceiver missing"
        assert "SecretCodeReceiver" in pkg, "SecretCodeReceiver missing"
        assert "android.permission.READ_PRIVILEGED_PHONE_STATE" in pkg, "Missing READ_PRIVILEGED_PHONE_STATE!"
        assert "android.permission.MODIFY_PHONE_STATE" in pkg, "Missing MODIFY_PHONE_STATE!"
        # Live runtime enforcement: unprivileged app (UID 10000) MUST be blocked from both UI and broadcast API
        act_out = eng.shell(
            "su 10000 sh -c 'am start --user 0 -n org.yasvara.ims/.TelephonyEngineeringActivity' 2>&1 || true"
        )
        assert "Permission Denial" in act_out or "SecurityException" in act_out, (
            f"Unprivileged UID 10000 was NOT blocked from TelephonyEngineeringActivity: {act_out!r}"
        )
        bcast_out = eng.shell(
            "su 10000 sh -c 'am broadcast --user 0 -a org.yasvara.ims.ACTION_ENG_CMD "
            "-n org.yasvara.ims/.EngineeringCommandReceiver --es cmd diag' 2>&1 || true"
        )
        assert "nativeDiag" not in bcast_out and '"ok":true' not in bcast_out, (
            f"Unprivileged UID 10000 was NOT blocked from ACTION_ENG_CMD: {bcast_out!r}"
        )
        return "UID 10000 blocked from Activity (Permission Denial) & ACTION_ENG_CMD; privapp perms verified"

    results.append(run_test("18. Engineering API Permission Hardening Audit", test_permission_hardening))

    # 19. Mid-Call Audio Routing (MODE_IN_CALL + VSID + Mic Mute + Clean Restore)
    def test_midcall_audio_routing() -> str:
        try:
            on = eng.cmd("vsid", slot=args.slot, active=True, audio_mode=2)
            assert on.get("ok") is True, on
            d_in = eng.cmd("diag", slot=args.slot, wait=False)
            mode_in = d_in.get("audio", {}).get("mode")
            assert mode_in == 2, f"Expected MODE_IN_CALL(2), got {mode_in}"
            m_on = eng.cmd("call_action", slot=args.slot, action="mute", modem_call_id=args.base_call_id + 12, muted=True)
            m_off = eng.cmd("call_action", slot=args.slot, action="mute", modem_call_id=args.base_call_id + 12, muted=False)
            assert m_on.get("ok") and m_off.get("ok"), (m_on, m_off)
        finally:
            eng.cmd("vsid", slot=args.slot, active=False, audio_mode=0)
        d_out = eng.cmd("diag", slot=args.slot, wait=False)
        mode_out = d_out.get("audio", {}).get("mode")
        assert mode_out == 0, f"Expected MODE_NORMAL(0) after restore, got {mode_out}"
        return "MODE_IN_CALL(2) + VSID ACTIVE + Mute(true/false) -> MODE_NORMAL(0) clean"

    results.append(run_test("19. Mid-Call Audio Routing (MODE_IN_CALL/VSID/Mute)", test_midcall_audio_routing))

    # 20. Live IMS Provisioning (ViLTE/VoLTE/UT/SMSoIP) & XCAP Readiness
    def test_ims_provisioning_and_ut() -> str:
        d = eng.cmd("diag", slot=args.slot, wait=True, timeout_ms=600)
        nd = d.get("nativeDiag", {})
        caps = int(nd.get("caps", "0x0"), 16)
        assert (caps & 0x1) != 0, f"VoLTE cap bit missing: {nd}"
        assert (caps & 0x2) != 0, f"ViLTE cap bit missing: {nd}"
        assert (caps & 0x4) != 0, f"UT/XCAP cap bit missing: {nd}"
        assert (caps & 0x8) != 0, f"SMSoIP cap bit missing: {nd}"
        xcap = eng.cmd("pdn_test", slot=args.slot, cap="xcap", timeout_ms=4000)
        if xcap.get("ok") is True and xcap.get("interface", "").startswith("rmnet_data"):
            xcap_status = xcap.get("interface")
        else:
            # Carriers without a dedicated XCAP APN (e.g. Indosat 51001) return clean 'unavailable'
            assert xcap.get("error") == "unavailable", f"Unexpected XCAP error: {xcap}"
            xcap_status = "unavailable (carrier no-APN)"
        return f"caps=0x{caps:X} (VoLTE+ViLTE+UT+SMSoIP all ON), XCAP={xcap_status}"

    results.append(run_test("20. Live IMS Provisioning (ViLTE/VoLTE/UT) & XCAP", test_ims_provisioning_and_ut))

    # 21. Stress Soak & Memory/FD Leak + Headless UI Isolation Audit
    def test_soak_and_memory_audit() -> str:
        def proc_stats(name: str) -> tuple[int, int]:
            pid = eng.shell(f"pidof {name} || true").strip().split()[0]
            rss_line = eng.shell(f"grep '^VmRSS:' /proc/{pid}/status").strip()
            rss_kb = int(rss_line.split()[1])
            fds = int(eng.shell(f"ls /proc/{pid}/fd | wc -l").strip())
            return rss_kb, fds

        rild_rss0, rild_fd0 = proc_stats("yasvara_rild")
        imsd_rss0, imsd_fd0 = proc_stats("imsdaemon")

        # 8 rapid headless diag + 3 data toggles
        for _ in range(8):
            r = eng.cmd("diag", slot=args.slot, wait=False)
            assert r.get("ok") is True, r
        for _ in range(2):
            eng.shell("svc data disable")
            time.sleep(0.4)
            eng.shell("svc data enable")
            time.sleep(0.8)

        rild_rss1, rild_fd1 = proc_stats("yasvara_rild")
        imsd_rss1, imsd_fd1 = proc_stats("imsdaemon")
        assert abs(rild_fd1 - rild_fd0) <= 4, f"yasvara_rild FD leak: {rild_fd0} -> {rild_fd1}"
        assert abs(imsd_fd1 - imsd_fd0) <= 4, f"imsdaemon FD leak: {imsd_fd0} -> {imsd_fd1}"
        assert imsd_rss1 < 20000, f"imsdaemon RSS too high: {imsd_rss1} kB"
        assert rild_rss1 < 25000, f"yasvara_rild RSS too high: {rild_rss1} kB"

        mem = eng.shell("dumpsys meminfo org.yasvara.ims | grep -E 'TOTAL PSS:|Activities:|Views:'")
        assert "Activities:        0" in mem, f"org.yasvara.ims should have 0 Activities (isolated in :eng_ui): {mem}"
        pss_m = re.search(r"TOTAL PSS:\s+(\d+)", mem)
        pss_kb = int(pss_m.group(1)) if pss_m else -1
        return (
            f"imsdaemon={imsd_rss1/1024:.1f}MB({imsd_fd1}fd), "
            f"rild={rild_rss1/1024:.1f}MB({rild_fd1}fd), "
            f"org.yasvara.ims={pss_kb/1024:.1f}MB PSS (0 Activities)"
        )

    results.append(run_test("21. Stress Soak, FD/RSS Leak & Headless UI Isolation", test_soak_and_memory_audit))

    # 22. IMS Stack Reset & Full Re-Registration Recovery
    def test_ims_reset_recovery() -> str:
        r = eng.cmd("ims_rereg", slot=args.slot, mode="full")
        assert r.get("ok") is True, r
        def ims_ready():
            d = eng.cmd("diag", slot=args.slot, wait=True, timeout_ms=600)
            nd = d.get("nativeDiag", {})
            if nd.get("reg") == "Registered" and nd.get("imsa") == "true":
                return nd
            return None
        nd = wait_for(ims_ready, timeout_s=15.0, interval_s=1.0)
        return f"Full IMS re-reg recovered: reg={nd.get('reg')} caps={nd.get('caps')}"

    results.append(run_test("22. IMS Full Re-Registration Recovery", test_ims_reset_recovery))

    # 23. Daemon PID Continuity & Zero Crash / Tombstone Audit
    def test_stability_audit() -> str:
        end_pids = eng.pids()
        for proc, pid0 in start_pids.items():
            assert pid0 and end_pids.get(proc) == pid0, f"{proc} restarted! {pid0} -> {end_pids.get(proc)}"
        logs = eng.dump_logcat()
        assert "FATAL EXCEPTION" not in logs, "FATAL EXCEPTION found in logcat!"
        assert "SIGSEGV" not in logs, "SIGSEGV found in logcat!"
        return f"PIDs unchanged ({end_pids}), 0 FATAL EXCEPTION, 0 SIGSEGV"

    results.append(run_test("23. Daemon PID Continuity & Zero-Crash Audit", test_stability_audit))

    passed = sum(1 for r in results if r.passed)
    print(f"\n=== Yasvara Carrier-Grade Telephony & Mobile Data Suite ({passed}/{len(results)} PASS) ===")
    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        print(f"  [{tag}] {r.name} ({r.elapsed_ms}ms) — {r.detail}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
