"""Automated pytest suite for netprobe using simulated network, clock, and audio."""

from __future__ import annotations

import copy
import csv
import hashlib
import json
import sys
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from rich.console import Console

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import netprobe as np  # noqa: E402


class FakeClock:
    def __init__(self) -> None:
        self.mono = 100.0
        self.now = datetime(2026, 12, 21, 12, 0, 0)

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.now += timedelta(seconds=seconds)

    def monotonic(self) -> float:
        return self.mono

    def datetime_now(self) -> datetime:
        return self.now


class FakeAudio:
    def __init__(self) -> None:
        self.events: list[tuple[str, bool]] = []
        self.available = True

    def enqueue(self, event_name: str, is_pulse: bool = False) -> None:
        self.events.append((event_name, is_pulse))


def _read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_env(
    tmp_path: Path,
    checker_fn,
    dns_fn=None,
    custom_sites: list[dict] | None = None,
    alarm_mode: str = "continuity",
    continuity_pulse_s: float = 5.0,
    check_dns: bool = False,
):
    cfg = copy.deepcopy(np.DEFAULT_CONFIG)
    cfg["alarm_mode"] = alarm_mode
    cfg["continuity_pulse_s"] = continuity_pulse_s
    cfg["check_dns_resolution"] = check_dns
    cfg["language"] = "en"
    cfg["custom_sites"] = copy.deepcopy(custom_sites) if custom_sites else []
    cfg_path = tmp_path / "config.json"
    log_path = tmp_path / "outages.csv"
    np.save_config(cfg_path, cfg)
    clock = FakeClock()
    logger = np.OutageLogger(log_path, now_fn=clock.datetime_now)
    logger.initialize()
    audio = FakeAudio()
    if dns_fn is None:
        dns_fn = lambda _n, _t: np.CheckResult("OPEN", 12.0, "")
    monitor = np.ContinuityMonitor(
        cfg,
        cfg_path,
        logger,
        audio,  # type: ignore[arg-type]
        checker_fn=checker_fn,
        dns_checker_fn=dns_fn,
        clock_fn=clock.monotonic,
        now_fn=clock.datetime_now,
    )
    return monitor, audio, clock, cfg_path, log_path


def test_debounce_prevents_false_alarms(tmp_path: Path) -> None:
    state = {"raw": "OPEN"}

    def chk(_h, _p, _m, _t):
        return np.CheckResult(state["raw"], 10.0 if state["raw"] == "OPEN" else None)

    mon, audio, clock, _cfg, log_path = _make_env(tmp_path, chk)
    mon.run_cycle()
    assert mon.internet_status == "UP"

    # 1 and 2 consecutive failures must not declare DOWN or play sound (threshold = 3).
    state["raw"] = "NO_RESPONSE"
    for _ in range(2):
        clock.advance(2)
        mon.run_cycle()
    assert mon.internet_status == "UP"
    assert audio.events == []
    assert all(row["event"] != "INTERNET_DOWN" for row in _read_csv(log_path))

    # Recovers before the 3rd failure.
    state["raw"] = "OPEN"
    clock.advance(2)
    mon.run_cycle()
    assert mon.internet_status == "UP"
    assert audio.events == []

    # 3 failures -> DOWN; 1 success -> still DOWN (recovery threshold = 2).
    state["raw"] = "NO_RESPONSE"
    for _ in range(3):
        clock.advance(2)
        mon.run_cycle()
    assert mon.internet_status == "DOWN"
    state["raw"] = "OPEN"
    clock.advance(2)
    mon.run_cycle()
    assert mon.internet_status == "DOWN"


def test_internet_outage_recovery_log_and_summary(tmp_path: Path) -> None:
    state = {"raw": "OPEN"}

    def chk(_h, _p, _m, _t):
        return np.CheckResult(state["raw"], 10.0 if state["raw"] == "OPEN" else None)

    mon, audio, clock, _cfg, log_path = _make_env(tmp_path, chk, alarm_mode="events")
    mon.run_cycle()

    state["raw"] = "NO_RESPONSE"
    for _ in range(3):
        clock.advance(2)
        mon.run_cycle()
    assert mon.internet_status == "DOWN"
    assert mon.internet_outages == 1
    assert audio.events == [("INTERNET_DOWN", False)]

    # Wait 10 s and recover with 2 consecutive successes (total 14 s down).
    clock.advance(10)
    state["raw"] = "OPEN"
    clock.advance(2)
    mon.run_cycle()
    assert mon.internet_status == "DOWN"
    clock.advance(2)
    mon.run_cycle()

    assert mon.internet_status == "UP"
    assert mon.last_reconnect_summary == "Internet down for 14 s"
    assert audio.events == [("INTERNET_DOWN", False), ("INTERNET_RECOVERED", False)]
    rows = _read_csv(log_path)
    assert "INTERNET_DOWN" in [r["event"] for r in rows]
    rec = next(r for r in rows if r["event"] == "INTERNET_RECOVERED")
    assert float(rec["duration_s"]) == pytest.approx(14.0, abs=0.1)


def test_reference_redundancy_and_refused_counts_as_reachable(tmp_path: Path) -> None:
    def chk(host, _p, _m, _t):
        if host == "1.1.1.1":
            return np.CheckResult("REFUSED", 15.0, "port closed")
        return np.CheckResult("NO_RESPONSE", None, "no response")

    mon, audio, clock, _cfg, _log = _make_env(tmp_path, chk)
    for _ in range(5):
        clock.advance(2)
        mon.run_cycle()

    assert mon.internet_status == "UP"
    assert audio.events == []


def test_custom_site_refused_reports_port_closed(tmp_path: Path) -> None:
    site_state = {"raw": "OPEN"}
    sites = [{"name": "Billing", "host": "10.0.0.8", "method": "tcp", "port": 5001, "mute_when_internet_down": True}]

    def chk(host, _p, _m, _t):
        if host == "10.0.0.8":
            raw = site_state["raw"]
            return np.CheckResult(raw, 5.0 if raw == "OPEN" else None, "port closed" if raw == "REFUSED" else "")
        return np.CheckResult("OPEN", 10.0, "")

    mon, audio, clock, _cfg, log_path = _make_env(tmp_path, chk, custom_sites=sites, alarm_mode="events")
    mon.run_cycle()

    site_state["raw"] = "REFUSED"
    for _ in range(3):
        clock.advance(2)
        mon.run_cycle()

    assert mon.custom_sites[0].status == "DOWN"
    assert mon.custom_sites[0].detail == "port closed"
    assert audio.events == [("SITE_DOWN", False)]

    site_state["raw"] = "OPEN"
    for _ in range(2):
        clock.advance(2)
        mon.run_cycle()

    assert mon.custom_sites[0].status == "UP"
    assert audio.events == [("SITE_DOWN", False), ("SITE_RECOVERED", False)]
    events = [r["event"] for r in _read_csv(log_path)]
    assert "SITE_DOWN" in events and "SITE_RECOVERED" in events


def test_mute_custom_site_when_internet_down_vs_lan_server(tmp_path: Path) -> None:
    sites = [
        {"name": "Cloud API", "host": "203.0.113.10", "method": "tcp", "port": 443, "mute_when_internet_down": True},
        {"name": "LAN Server", "host": "10.0.0.9", "method": "tcp", "port": 5001, "mute_when_internet_down": False},
    ]
    state = {"net": "OPEN", "cloud": "OPEN", "lan": "OPEN"}

    def chk(host, _p, _m, _t):
        if host == "203.0.113.10":
            return np.CheckResult(state["cloud"], None)
        if host == "10.0.0.9":
            return np.CheckResult(state["lan"], None)
        return np.CheckResult(state["net"], None)

    mon, audio, clock, _cfg, log_path = _make_env(tmp_path, chk, custom_sites=sites, alarm_mode="events")
    mon.run_cycle()

    # Both internet and Cloud API drop simultaneously: only INTERNET_DOWN sounds.
    state["net"] = "NO_RESPONSE"
    state["cloud"] = "NO_RESPONSE"
    for _ in range(3):
        clock.advance(2)
        mon.run_cycle()
    assert mon.internet_status == "DOWN"
    assert mon.custom_sites[0].status == "DOWN"
    assert audio.events == [("INTERNET_DOWN", False)]

    # LAN server drops while internet is down: SITE_DOWN still sounds.
    state["lan"] = "NO_RESPONSE"
    for _ in range(3):
        clock.advance(2)
        mon.run_cycle()
    assert mon.custom_sites[1].status == "DOWN"
    assert audio.events == [("INTERNET_DOWN", False), ("SITE_DOWN", False)]

    logged_sites = [r["target"] for r in _read_csv(log_path) if r["event"] == "SITE_DOWN"]
    assert any("Cloud API" in s for s in logged_sites)
    assert any("LAN Server" in s for s in logged_sites)


def test_dns_failure_and_recovery(tmp_path: Path) -> None:
    state = {"net": "OPEN", "dns": "OPEN"}

    def chk(_h, _p, _m, _t):
        return np.CheckResult(state["net"], 10.0 if state["net"] == "OPEN" else None)

    def dns(_n, _t):
        return np.CheckResult(state["dns"], 10.0 if state["dns"] == "OPEN" else None, "dns failure")

    mon, audio, clock, _cfg, _log = _make_env(tmp_path, chk, dns_fn=dns, check_dns=True, alarm_mode="events")
    mon.run_cycle()

    state["dns"] = "NO_RESPONSE"
    for _ in range(3):
        clock.advance(2)
        mon.run_cycle()
    assert mon.internet_status == "UP"
    assert mon.dns_alert_active is True
    assert audio.events == [("DNS_FAILURE", False)]

    state["dns"] = "OPEN"
    for _ in range(2):
        clock.advance(2)
        mon.run_cycle()
    assert mon.dns_alert_active is False
    assert audio.events == [("DNS_FAILURE", False), ("DNS_RECOVERED", False)]


def test_dns_suppressed_when_internet_down(tmp_path: Path) -> None:
    state = {"raw": "OPEN"}

    def chk(_h, _p, _m, _t):
        return np.CheckResult(state["raw"], None)

    def dns(_n, _t):
        return np.CheckResult(state["raw"], None, "dns failure")

    mon, audio, clock, _cfg, _log = _make_env(tmp_path, chk, dns_fn=dns, check_dns=True, alarm_mode="events")
    mon.run_cycle()
    state["raw"] = "NO_RESPONSE"
    for _ in range(3):
        clock.advance(2)
        mon.run_cycle()

    assert mon.internet_status == "DOWN"
    assert mon.dns_alert_active is False
    assert audio.events == [("INTERNET_DOWN", False)]


def test_priority_and_continuity_vs_events_mode(tmp_path: Path) -> None:
    sites = [{"name": "Internal", "host": "10.0.0.5", "method": "tcp", "port": 8080, "mute_when_internet_down": False}]
    state = {"raw": "OPEN"}

    def chk(_h, _p, _m, _t):
        return np.CheckResult(state["raw"], None)

    def dns(_n, _t):
        return np.CheckResult(state["raw"], None)

    mon, audio, clock, _cfg, _log = _make_env(
        tmp_path, chk, dns_fn=dns, custom_sites=sites, check_dns=True, alarm_mode="continuity", continuity_pulse_s=5.0
    )
    mon.run_cycle()
    state["raw"] = "NO_RESPONSE"
    for _ in range(3):
        clock.advance(2)
        mon.run_cycle()

    # Only the highest-priority alert plays (internet > dns > site).
    assert audio.events == [("INTERNET_DOWN", False)]

    # After 5 s emit a single global continuity pulse.
    clock.advance(5)
    mon.run_cycle()
    assert audio.events == [("INTERNET_DOWN", False), ("CONTINUITY_PULSE", True)]

    # Switching to events mode suppresses periodic pulses.
    mon.toggle_alarm_mode()
    clock.advance(10)
    mon.run_cycle()
    assert audio.events == [("INTERNET_DOWN", False), ("CONTINUITY_PULSE", True)]


def test_concurrency_ten_targets_and_non_blocking_audio(tmp_path: Path) -> None:
    sites = [
        {"name": f"S{i}", "host": f"10.0.0.{i + 1}", "method": "tcp", "port": 80, "mute_when_internet_down": True}
        for i in range(7)
    ]

    def chk(host, _p, _m, _t):
        if host == "10.0.0.7":
            time.sleep(0.35)
            return np.CheckResult("NO_RESPONSE", None)
        time.sleep(0.02)
        return np.CheckResult("OPEN", 20.0)

    mon, _audio, _clock, _cfg, _log = _make_env(tmp_path, chk, custom_sites=sites)
    t0 = time.perf_counter()
    mon.run_cycle()
    assert (time.perf_counter() - t0) < 0.7

    def slow_player(_f, _d):
        time.sleep(0.3)
        return True

    engine = np.AudioEngine(player_fn=slow_player, check_on_init=False)
    engine.start()
    t1 = time.perf_counter()
    engine.enqueue("SITE_DOWN")
    assert (time.perf_counter() - t1) < 0.05
    engine.stop()


def test_key_commands_and_config_persistence(tmp_path: Path) -> None:
    mon, _audio, _clock, cfg_path, _log = _make_env(
        tmp_path, lambda _h, _p, _m, _t: np.CheckResult("OPEN", 5.0)
    )
    ui = np.UIState()

    # Add site without explicit port (defaults to 443).
    for ch in "a10.20.30.40\rMyAPI\r":
        assert np.handle_keypress(ch, mon, ui) is False
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert len(data["custom_sites"]) == 1
    assert data["custom_sites"][0]["host"] == "10.20.30.40"
    assert data["custom_sites"][0]["port"] == 443
    assert data["custom_sites"][0]["name"] == "MyAPI"

    # Toggle B, M, V.
    np.handle_keypress("b", mon, ui)
    np.handle_keypress("m", mon, ui)
    np.handle_keypress("v", mon, ui)
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert data["alarm_mode"] == "events"
    assert data["audio_enabled"] is False
    assert data["visual_mode"] is True

    # Delete site #1.
    for ch in "d1\r":
        np.handle_keypress(ch, mon, ui)
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert data["custom_sites"] == []

    # Q exits cleanly.
    assert np.handle_keypress("q", mon, ui) is True


def test_modify_site_and_separate_host_port_form(tmp_path: Path) -> None:
    mon, _audio, _clock, cfg_path, _log = _make_env(
        tmp_path, lambda _h, _p, _m, _t: np.CheckResult("OPEN", 5.0)
    )
    ui = np.UIState()

    # Pressing E opens unified edit_pick (Internet refs + DNS) even with no Service sites, Esc cancels.
    assert np.handle_keypress("e", mon, ui) is False
    assert ui.mode == "edit_pick"
    assert np.handle_keypress("\x1b", mon, ui) is False
    assert ui.mode == "normal"

    # Add site using separated Host/IP and Port fields: Host=10.10.10.50, Port=8443, Name=BillingAPI.
    assert np.handle_keypress("a", mon, ui) is False
    for ch in "10.10.10.50":
        assert np.handle_keypress(ch, mon, ui) is False
    assert np.handle_keypress("\t", mon, ui) is False  # Port field (pre-filled "443")
    for _ in range(3):
        assert np.handle_keypress("\x08", mon, ui) is False
    for ch in "8443":
        assert np.handle_keypress(ch, mon, ui) is False
    assert np.handle_keypress("\t", mon, ui) is False  # Name field
    for ch in "BillingAPI":
        assert np.handle_keypress(ch, mon, ui) is False
    assert np.handle_keypress("\r", mon, ui) is False
    assert ui.mode == "normal"
    assert len(mon.custom_sites) == 1
    assert mon.custom_sites[0].host == "10.10.10.50"
    assert mon.custom_sites[0].port == 8443
    assert mon.custom_sites[0].name == "BillingAPI"

    # Press E -> edit_pick -> Enter -> edit_site, render, then modify port, name, protocol, and mute.
    assert np.handle_keypress("e", mon, ui) is False
    assert ui.mode == "edit_pick"
    c_100 = Console(width=100, height=30, force_terminal=False)
    with c_100.capture() as cap_pick:
        c_100.print(np.build_view(mon.get_snapshot(), ui, console_size=(100, 30)))
    assert "Select Site to Modify" in cap_pick.get()

    assert np.handle_keypress("\r", mon, ui) is False
    assert ui.mode == "edit_site"
    with c_100.capture() as cap_edit:
        c_100.print(np.build_view(mon.get_snapshot(), ui, console_size=(100, 30)))
    edit_out = cap_edit.get()
    assert "Modify Custom Site" in edit_out
    assert "Port:" in edit_out
    assert "8443" in edit_out

    # Update Port to 9090, switch Protocol to ICMP, uncheck Mute, and save.
    assert np.handle_keypress("\t", mon, ui) is False  # cursor=1 (Port)
    for _ in range(4):
        assert np.handle_keypress("\x08", mon, ui) is False
    for ch in "9090":
        assert np.handle_keypress(ch, mon, ui) is False
    assert np.handle_keypress("\t", mon, ui) is False  # cursor=2 (Name)
    for _ in range(10):
        assert np.handle_keypress("\x08", mon, ui) is False
    for ch in "CoreGW":
        assert np.handle_keypress(ch, mon, ui) is False
    assert np.handle_keypress("\t", mon, ui) is False  # cursor=3 (Protocol)
    assert np.handle_keypress(" ", mon, ui) is False   # ICMP
    assert np.handle_keypress("\t", mon, ui) is False  # cursor=4 (Type)
    assert np.handle_keypress("\t", mon, ui) is False  # cursor=5 (Mute)
    assert np.handle_keypress(" ", mon, ui) is False   # False
    assert np.handle_keypress("\r", mon, ui) is False
    assert ui.mode == "normal"

    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert len(data["custom_sites"]) == 1
    assert data["custom_sites"][0]["name"] == "CoreGW"
    assert data["custom_sites"][0]["method"] == "icmp"
    assert data["custom_sites"][0]["mute_when_internet_down"] is False


def test_log_interrupted_recovery_and_rotation(tmp_path: Path) -> None:
    path = tmp_path / "outages.csv"
    path.write_text(
        "timestamp,event,target,duration_s\n"
        "2026-12-21 10:00:00,PROGRAM_START,SYSTEM,\n"
        "2026-12-21 10:01:00,INTERNET_DOWN,INTERNET,\n",
        encoding="utf-8",
    )
    logger = np.OutageLogger(path)
    assert logger.initialize() is None
    interrupted = [r for r in _read_csv(path) if r["event"] == "INTERRUPTED"]
    assert len(interrupted) == 1
    assert interrupted[0]["duration_s"] == "unknown"

    # A subsequent restart must not duplicate INTERRUPTED.
    assert logger.initialize() is None
    assert len([r for r in _read_csv(path) if r["event"] == "INTERRUPTED"]) == 1

    # Size-based rotation.
    rot_path = tmp_path / "rot.csv"
    rot_logger = np.OutageLogger(rot_path, max_bytes=120)
    rot_logger.initialize()
    for i in range(6):
        rot_logger.record("SITE_DOWN", f"Host{i}", "")
    assert rot_path.with_name("rot.csv.1").exists()


def test_validation_corrupt_config_and_visual_fallback(tmp_path: Path) -> None:
    assert not np.validate_host("999.999.999.999")
    assert not np.validate_host("-flag")
    assert not np.validate_host("https://google.com")
    assert not np.validate_port(True)
    assert not np.validate_port(70000)
    assert np.parse_host_port("10.0.0.5:8080") == ("10.0.0.5", 8080)
    assert np.parse_host_port("example.com") == ("example.com", 443)
    with pytest.raises(ValueError):
        np.parse_host_port("999.999.999.999:80")

    corrupt_path = tmp_path / "corrupt.json"
    corrupt_path.write_text("{invalid json", encoding="utf-8")
    cfg, warnings = np.load_config(corrupt_path)
    assert len(cfg["internet_references"]) == 3
    assert any("corrupt" in w.lower() for w in warnings)

    few_path = tmp_path / "few.json"
    few_path.write_text(
        json.dumps({"timeout_s": -1, "internet_references": [{"name": "OnlyOne", "host": "1.1.1.1", "method": "tcp", "port": 443}]}),
        encoding="utf-8",
    )
    cfg2, warnings2 = np.load_config(few_path)
    assert cfg2["timeout_s"] == 1.5
    assert any("timeout_s" in w for w in warnings2)
    assert any("fewer than 2" in w for w in warnings2)

    mon, _audio, _clock, _cfg_p, _log_p = _make_env(
        tmp_path, lambda _h, _p, _m, _t: np.CheckResult("OPEN", 10.0)
    )
    triggered = threading.Event()

    def on_fail():
        mon.enable_visual_fallback()
        triggered.set()

    engine = np.AudioEngine(player_fn=lambda _f, _d: False, on_audio_failure=on_fail, check_on_init=False)
    engine.start()
    engine.enqueue("INTERNET_DOWN")
    assert triggered.wait(timeout=1.5)
    engine.stop()
    assert mon.config["visual_mode"] is True

    # Rich rendering works cleanly in all banner states.
    console = Console(file=None, width=80, force_terminal=False)
    snap = mon.get_snapshot()
    for net_status, dns_flag, flash in [("UP", False, None), ("UP", True, None), ("DOWN", False, "DOWN")]:
        snap["internet_status"] = net_status
        snap["dns_alert"] = dns_flag
        snap["flash"] = flash
        with console.capture():
            console.print(np.build_view(snap, np.UIState()))


def test_audit_mode_verifies_ast_and_bytecode_parity() -> None:
    ok, details = np.verify_package_parity()
    assert ok is True
    assert details["verified"] is True
    assert details["modules_checked"] >= 10
    assert details["ast_functions"] > 0
    assert details["ast_classes"] > 0
    assert np.main(["--audit"]) == 0


def test_decompile_extracts_exact_source_bytecode_and_manifest(tmp_path: Path) -> None:
    pkg_dir = np.get_package_dir()
    out_dir = tmp_path / "decompiled"
    assert np.main(["--decompile", str(out_dir)]) == 0

    extracted_models = out_dir / "netprobe" / "models.py"
    extracted_engine = out_dir / "netprobe" / "core" / "engine.py"
    dis_file = out_dir / "netprobe.dis"
    mods_file = out_dir / "frozen_modules.txt"
    manifest_file = out_dir / "audit_manifest.json"

    assert extracted_models.is_file()
    assert extracted_engine.is_file()
    assert _sha256(extracted_models) == _sha256(pkg_dir / "models.py")
    assert _sha256(extracted_engine) == _sha256(pkg_dir / "core" / "engine.py")
    assert dis_file.is_file()
    dis_text = dis_file.read_text(encoding="utf-8")
    assert "LOAD_" in dis_text
    assert "RETURN_" in dis_text
    assert mods_file.is_file()

    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    assert manifest["source_verified"] is True
    assert manifest["license"] == "Apache-2.0"
    by_name = {item["file"]: item["sha256"] for item in manifest["extracted_files"]}
    assert by_name["netprobe/models.py"] == _sha256(extracted_models)
    assert by_name["netprobe/core/engine.py"] == _sha256(extracted_engine)
    assert by_name["netprobe.dis"] == _sha256(dis_file)

    # Confirm --extract alias works identically.
    alias_dir = tmp_path / "extracted"
    assert np.main(["--extract", str(alias_dir)]) == 0
    assert (alias_dir / "audit_manifest.json").is_file()


def test_zero_rich_imports_outside_tui() -> None:
    import ast

    pkg_dir = np.get_package_dir()
    tui_dir = (pkg_dir / "tui").resolve()
    violations: list[str] = []
    for py_file in sorted(pkg_dir.rglob("*.py")):
        if tui_dir in py_file.resolve().parents or py_file.resolve() == tui_dir:
            continue
        if py_file.name == "__init__.py" and py_file.parent.resolve() == pkg_dir.resolve():
            # Top-level __init__.py only performs optional guarded re-export for backwards compat.
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "rich" or alias.name.startswith("rich."):
                        violations.append(f"{py_file}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module == "rich" or node.module.startswith("rich."):
                    violations.append(f"{py_file}: from {node.module} import ...")
    assert violations == []


def test_engine_callback_and_event_queue_decoupled(tmp_path: Path) -> None:
    import queue as _q

    received: list[dict] = []
    ev_q: _q.Queue[dict] = _q.Queue()
    cfg = copy.deepcopy(np.DEFAULT_CONFIG)
    cfg_path = tmp_path / "config.json"
    log_path = tmp_path / "outages.csv"
    np.save_config(cfg_path, cfg)
    logger = np.OutageLogger(log_path)
    logger.initialize()
    mon = np.ContinuityMonitor(
        cfg,
        cfg_path,
        logger,
        FakeAudio(),  # type: ignore[arg-type]
        checker_fn=lambda _h, _p, _m, _t: np.CheckResult("OPEN", 12.0),
        dns_checker_fn=lambda _h, _t: np.CheckResult("OPEN", 8.0),
        on_update=received.append,
        event_queue=ev_q,
    )
    mon.run_cycle()
    assert len(received) == 1
    assert received[0]["internet_status"] == "UP"
    queued = ev_q.get_nowait()
    assert queued["latency_history"] == [12.0]


def test_audio_double_pulse_waveforms_and_smooth_fade() -> None:
    import io
    import struct
    import wave
    from netprobe import audio as np_audio

    assert np.TONES["INTERNET_DOWN"] == [(880, 120), (0, 80), (622, 160), (0, 450)]
    assert np.TONES["CONTINUITY_PULSE"] == [(880, 120), (0, 80), (622, 160), (0, 450)]
    assert np.TONES["INTERNET_RECOVERED"] == [(523, 100), (0, 60), (784, 180), (0, 600)]
    assert np_audio.EVENT_WAVEFORMS["INTERNET_DOWN"] == "triangle"
    assert np_audio.EVENT_WAVEFORMS["INTERNET_RECOVERED"] == "sine"

    tri_wav = np_audio._generate_tone_wav(880, 120, waveform="triangle", fade_ms=10.0)
    sine_wav = np_audio._generate_tone_wav(880, 120, waveform="sine", fade_ms=10.0)
    assert tri_wav != sine_wav

    with wave.open(io.BytesIO(tri_wav), "rb") as wf:
        assert wf.getnchannels() == 1
        assert wf.getsampwidth() == 2
        assert wf.getframerate() == 22050
        samples = struct.unpack(f"<{wf.getnframes()}h", wf.readframes(wf.getnframes()))
        # Fade-in/fade-out keeps endpoints at 0 while middle reaches full amplitude.
        assert abs(samples[0]) == 0
        assert abs(samples[-1]) < 200
        assert max(abs(s) for s in samples) > 15000

    seq_down = np_audio._generate_sequence_wav(np.TONES["INTERNET_DOWN"], waveform="triangle")
    with wave.open(io.BytesIO(seq_down), "rb") as wf:
        expected_ms = 120 + 80 + 160 + 450
        actual_ms = wf.getnframes() * 1000.0 / wf.getframerate()
        assert abs(actual_ms - expected_ms) < 2.0


def test_emit_version_info(tmp_path: Path) -> None:
    ver_file = tmp_path / "version_info.txt"
    assert np.main(["--emit-version-info", str(ver_file)]) == 0
    text = ver_file.read_text(encoding="utf-8")
    assert "VSVersionInfo" in text
    assert "Isora Cloud Group" in text
    assert "netprobe.exe" in text


def test_multilingual_tui_english_and_spanish_switching(tmp_path: Path) -> None:
    assert np.resolve_language("en") == "en"
    assert np.resolve_language("es") == "es"
    assert np.resolve_language("es-CO") == "es"
    assert np.resolve_language("en-US") == "en"
    assert np.resolve_language("fr") == "en"

    state = {"raw": "OPEN"}
    sites = [{"name": "Billing", "host": "10.0.0.8", "method": "tcp", "port": 5001, "mute_when_internet_down": False}]

    def chk(host, _p, _m, _t):
        if host == "10.0.0.8":
            return np.CheckResult("REFUSED", 5.0, "port closed")
        return np.CheckResult(state["raw"], 10.0 if state["raw"] == "OPEN" else None)

    mon, _audio, clock, cfg_path, _log = _make_env(tmp_path, chk, custom_sites=sites, alarm_mode="events")
    mon.run_cycle()

    # Trigger a quick internet outage + recovery so last_reconnect_summary is populated.
    state["raw"] = "NO_RESPONSE"
    for _ in range(3):
        clock.advance(2)
        mon.run_cycle()
    state["raw"] = "OPEN"
    for _ in range(2):
        clock.advance(2)
        mon.run_cycle()
    # One more cycle so Billing is confirmed DOWN with "port closed".
    clock.advance(2)
    mon.run_cycle()

    assert mon.language == "en"
    assert mon.last_reconnect_summary == "Internet down for 4 s"

    ui = np.UIState()
    # Toggle to Spanish with 'L'.
    assert np.handle_keypress("l", mon, ui) is False
    assert mon.language == "es"
    assert mon.last_reconnect_summary == "Sin internet durante 4 s"
    saved = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert saved["language"] == "es"

    console = Console(file=None, width=110, force_terminal=False)
    console_80 = Console(file=None, width=80, force_terminal=False)
    snap_es = mon.get_snapshot()
    with console_80.capture():
        console_80.print(np.build_view(snap_es, ui))
    with console.capture() as cap_es:
        console.print(np.build_view(snap_es, ui))
    out_es = cap_es.get()
    assert "puerto cerrado" in out_es
    assert "Sin internet durante 4 s" in out_es
    assert "Idioma: ES" in out_es
    assert "[L] Idioma" in out_es

    snap_es["internet_status"] = "DOWN"
    with console.capture() as cap_es_down:
        console.print(np.build_view(snap_es, ui))
    assert "SIN INTERNET" in cap_es_down.get()

    snap_es["internet_status"] = "UP"
    snap_es["dns_alert"] = True
    with console.capture() as cap_es_dns:
        console.print(np.build_view(snap_es, ui))
    assert "SIN RESOLUCIÓN DE NOMBRES" in cap_es_dns.get()

    # Toggle back to English with 'L'.
    assert np.handle_keypress("l", mon, ui) is False
    assert mon.language == "en"
    assert mon.last_reconnect_summary == "Internet down for 4 s"
    snap_en = mon.get_snapshot()
    with console.capture() as cap_en:
        console.print(np.build_view(snap_en, ui))
    out_en = cap_en.get()
    assert "port closed" in out_en
    assert "Lang: EN" in out_en
    assert "[L] Language" in out_en

    snap_en["internet_status"] = "DOWN"
    with console.capture() as cap_en_down:
        console.print(np.build_view(snap_en, ui))
    assert "INTERNET DOWN" in cap_en_down.get()

    snap_en["internet_status"] = "UP"
    snap_en["dns_alert"] = True
    with console.capture() as cap_en_dns:
        console.print(np.build_view(snap_en, ui))
    assert "DNS RESOLUTION FAILURE" in cap_en_dns.get()


def test_simultaneous_multi_interface_independent_states(tmp_path: Path) -> None:
    eth = np.NetworkInterface("Ethernet", "192.168.1.10", 10, "192.168.1.1", "1.1.1.1", 25, True)
    wifi = np.NetworkInterface("Wi-Fi", "192.168.2.20", 20, "192.168.2.1", "8.8.8.8", 35, True)
    live_ifaces = {"list": [eth, wifi]}
    link_state = {"Ethernet": "OPEN", "Wi-Fi": "OPEN"}

    def fake_discover() -> list[np.NetworkInterface]:
        return list(live_ifaces["list"])

    def fake_check(_h: str, _p: int, _m: str, _t: float, iface: np.NetworkInterface | None = None) -> np.CheckResult:
        assert iface is not None
        if not iface.connected:
            return np.CheckResult("NO_RESPONSE", None, "adapter disconnected")
        raw = link_state.get(iface.name, "NO_RESPONSE")
        return np.CheckResult(raw, 12.0 if raw == "OPEN" else None)

    cfg = copy.deepcopy(np.DEFAULT_CONFIG)
    cfg["language"] = "en"
    cfg["alarm_mode"] = "events"
    cfg["check_dns_resolution"] = False
    cfg["interfaces"] = ["Ethernet", "Wi-Fi"]
    cfg_path = tmp_path / "config.json"
    log_path = tmp_path / "outages.csv"
    np.save_config(cfg_path, cfg)
    clock = FakeClock()
    logger = np.OutageLogger(log_path, now_fn=clock.datetime_now)
    logger.initialize()
    audio = FakeAudio()

    mon = np.ContinuityMonitor(
        cfg, cfg_path, logger, audio,  # type: ignore[arg-type]
        checker_fn=fake_check,
        clock_fn=clock.monotonic,
        now_fn=clock.datetime_now,
        discover_fn=fake_discover,
    )
    assert len(mon.contexts) == 2
    mon.run_cycle()
    assert mon.contexts[0].internet_status == "UP"
    assert mon.contexts[1].internet_status == "UP"

    # Drop Ethernet only; Wi-Fi remains UP.
    link_state["Ethernet"] = "NO_RESPONSE"
    for _ in range(3):
        clock.advance(2)
        mon.run_cycle()

    assert mon.contexts[0].internet_status == "DOWN"
    assert mon.contexts[1].internet_status == "UP"
    assert mon.internet_status == "DOWN"
    assert audio.events == [("INTERNET_DOWN", False)]
    down_rows = [r for r in _read_csv(log_path) if r["event"] == "INTERNET_DOWN"]
    assert down_rows and down_rows[0]["target"] == "[Ethernet] INTERNET"

    # Verify bilingual multi-interface rendering (both 80-col safe and full phrases).
    ui = np.UIState()
    c_en = Console(file=None, width=110, force_terminal=False)
    c_80 = Console(file=None, width=80, force_terminal=False)
    snap_en = mon.get_snapshot()
    with c_80.capture():
        c_80.print(np.build_view(snap_en, ui))
    with c_en.capture() as cap_en:
        c_en.print(np.build_view(snap_en, ui))
    assert "NETWORK ALERT: 1/2 INTERFACES DOWN" in cap_en.get()

    np.handle_keypress("l", mon, ui)
    snap_es = mon.get_snapshot()
    with c_80.capture():
        c_80.print(np.build_view(snap_es, ui))
    with c_en.capture() as cap_es:
        c_en.print(np.build_view(snap_es, ui))
    assert "ALERTA DE RED: 1/2 INTERFACES CAÍDAS" in cap_es.get()

    # Simulate physical unplug of Ethernet -> reason becomes adapter disconnected.
    live_ifaces["list"] = [wifi]
    clock.advance(2)
    mon.run_cycle()
    assert mon.contexts[0].iface.connected is False
    assert mon.contexts[0].references[0].detail == "adapter disconnected"

    # Replug Ethernet and verify independent recovery.
    live_ifaces["list"] = [eth, wifi]
    link_state["Ethernet"] = "OPEN"
    for _ in range(2):
        clock.advance(2)
        mon.run_cycle()
    assert mon.contexts[0].internet_status == "UP"
    assert mon.contexts[1].internet_status == "UP"
    assert ("INTERNET_RECOVERED", False) in audio.events
    rec_rows = [r for r in _read_csv(log_path) if r["event"] == "INTERNET_RECOVERED"]
    assert rec_rows and rec_rows[0]["target"] == "[Ethernet] INTERNET"


def test_interactive_interface_selection_hotkey_and_cli(tmp_path: Path) -> None:
    eth = np.NetworkInterface("Ethernet", "192.168.1.10", 10, "192.168.1.1", "1.1.1.1", 25, True)
    wifi = np.NetworkInterface("Wi-Fi", "192.168.2.20", 20, "192.168.2.1", "8.8.8.8", 35, True)
    lan = np.NetworkInterface("LAN-Only", "10.0.0.1", 30, "", "", 50, True)

    cfg = copy.deepcopy(np.DEFAULT_CONFIG)
    cfg["language"] = "en"
    cfg_path = tmp_path / "config.json"
    log_path = tmp_path / "outages.csv"
    np.save_config(cfg_path, cfg)
    logger = np.OutageLogger(log_path)
    logger.initialize()
    mon = np.ContinuityMonitor(
        cfg, cfg_path, logger, FakeAudio(),  # type: ignore[arg-type]
        checker_fn=lambda _h, _p, _m, _t, _i=None: np.CheckResult("OPEN", 5.0),
        discover_fn=lambda: [eth, wifi, lan],
    )
    ui = np.UIState()

    # Navigate with arrows / j / k and verify Space toggles both row 0 and adapters on/off.
    assert np.handle_keypress("i", mon, ui) is False
    assert ui.mode == "interfaces"
    assert ui.iface_cursor == 0
    assert ui.iface_selected == {0}

    # Uncheck row 0 with Space, reject empty Enter with warning, then re-check row 0.
    assert np.handle_keypress(" ", mon, ui) is False
    assert ui.iface_selected == set()
    assert np.handle_keypress("\r", mon, ui) is False
    assert ui.mode == "interfaces"
    assert ui.message
    assert [c.iface.name for c in mon.contexts] == ["default"]
    assert np.handle_keypress(" ", mon, ui) is False
    assert ui.iface_selected == {0}
    assert ui.message == ""

    # Toggle row 1 on alongside row 0 (non-exclusive) and back off, then uncheck 0 and select 1 and 2.
    assert np.handle_keypress("DOWN", mon, ui) is False
    assert np.handle_keypress(" ", mon, ui) is False
    assert ui.iface_selected == {0, 1}
    assert np.handle_keypress(" ", mon, ui) is False
    assert ui.iface_selected == {0}
    assert np.handle_keypress("UP", mon, ui) is False
    assert np.handle_keypress(" ", mon, ui) is False
    assert ui.iface_selected == set()
    assert np.handle_keypress("\r", mon, ui) is False
    assert ui.mode == "interfaces"
    assert ui.message
    for k in ("DOWN", " ", "j", " "):
        assert np.handle_keypress(k, mon, ui) is False
    assert ui.iface_selected == {1, 2}
    assert ui.iface_cursor == 2

    assert np.handle_keypress("DOWN", mon, ui) is False
    assert ui.iface_cursor == 3
    assert np.handle_keypress("UP", mon, ui) is False
    assert ui.iface_cursor == 2
    assert np.handle_keypress("k", mon, ui) is False
    assert ui.iface_cursor == 1

    # Render selector panel cleanly at 80 and 110 cols in English and Spanish.
    c_80 = Console(file=None, width=80, force_terminal=False)
    c_110 = Console(file=None, width=110, force_terminal=False)
    snap_en = mon.get_snapshot()
    with c_80.capture():
        c_80.print(np.build_view(snap_en, ui))
    with c_110.capture() as cap_en:
        c_110.print(np.build_view(snap_en, ui))
    out_en = cap_en.get()
    assert "Select Network Interfaces" in out_en
    assert "NETWORK DIAGNOSTICS" not in out_en
    assert "[x]" in out_en and "[ ]" in out_en
    assert "[WAN]" in out_en and "[LAN]" in out_en and "[DEFAULT]" in out_en
    assert "[Space] Toggle" in out_en and "[W] WAN" in out_en and "[0/D] Default" in out_en

    snap_es = copy.deepcopy(snap_en)
    snap_es["language"] = "es"
    with c_80.capture():
        c_80.print(np.build_view(snap_es, ui))
    with c_110.capture() as cap_es:
        c_110.print(np.build_view(snap_es, ui))
    out_es = cap_es.get()
    assert "Seleccionar interfaces de red" in out_es
    assert "DIAGNÓSTICO DE RED" not in out_es
    assert "[x]" in out_es and "[ ]" in out_es
    assert "[WAN]" in out_es and "[LAN]" in out_es and "[DEFECTO]" in out_es
    assert "[Espacio] Marcar" in out_es and "[W] WAN" in out_es and "[0/D] Defecto" in out_es

    # Confirm manual checkbox selection with Enter returns to the main dashboard only.
    assert np.handle_keypress("\r", mon, ui) is False
    assert ui.mode == "normal"
    with c_110.capture() as cap_back:
        c_110.print(np.build_view(mon.get_snapshot(), ui))
    out_back = cap_back.get()
    assert "NETWORK DIAGNOSTICS" in out_back
    assert "Select Network Interfaces" not in out_back
    assert [c.iface.name for c in mon.contexts] == ["Ethernet", "Wi-Fi"]
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["interfaces"] == ["Ethernet", "Wi-Fi"]

    # Add-site submenu also renders exclusively without the main dashboard.
    assert np.handle_keypress("a", mon, ui) is False
    assert ui.mode == "add_host"
    with c_110.capture() as cap_add:
        c_110.print(np.build_view(mon.get_snapshot(), ui))
    out_add = cap_add.get()
    assert "Add Custom Site" in out_add
    assert "NETWORK DIAGNOSTICS" not in out_add
    assert np.handle_keypress("\x1b", mon, ui) is False
    assert ui.mode == "normal"

    # Switch to 'wan' shortcut.
    for ch in ("i", "w", "\r"):
        assert np.handle_keypress(ch, mon, ui) is False
    assert [c.iface.name for c in mon.contexts] == ["Ethernet", "Wi-Fi"]
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["interfaces"] == ["wan"]

    # Switch to 'all' shortcut.
    for ch in ("i", "a", "\r"):
        assert np.handle_keypress(ch, mon, ui) is False
    assert [c.iface.name for c in mon.contexts] == ["Ethernet", "Wi-Fi", "LAN-Only"]
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["interfaces"] == ["all"]

    # Reset to OS default routing with 0.
    for ch in ("i", "0", "\r"):
        assert np.handle_keypress(ch, mon, ui) is False
    assert [c.iface.name for c in mon.contexts] == ["default"]
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["interfaces"] == []

    # Switch to 'wan' then reset to OS default routing with D.
    for ch in ("i", "w", "\r", "i", "d", "\r"):
        assert np.handle_keypress(ch, mon, ui) is False
    assert [c.iface.name for c in mon.contexts] == ["default"]
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["interfaces"] == []

    # Cancel with Esc leaves active selection unchanged.
    for ch in ("i", "a", "\x1b"):
        assert np.handle_keypress(ch, mon, ui) is False
    assert ui.mode == "normal"
    assert [c.iface.name for c in mon.contexts] == ["default"]
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["interfaces"] == []

    # Confirm CLI --list-interfaces exits cleanly.
    assert np.main(["--list-interfaces", "--lang", "en"]) == 0


def test_corporate_tui_sparkline_and_recent_events(tmp_path: Path) -> None:
    results_seq = [
        np.CheckResult("OPEN", 14.0),
        np.CheckResult("OPEN", 125.0),
        np.CheckResult("OPEN", 280.0),
        np.CheckResult("NO_RESPONSE", None, "no response"),
    ]
    idx = {"i": 0}

    def chk(_h, _p, _m, _t):
        return results_seq[idx["i"]]

    mon, _audio, clock, _cfg_path, _log = _make_env(tmp_path, chk, alarm_mode="events")
    for step in range(len(results_seq)):
        idx["i"] = step
        clock.advance(2)
        mon.run_cycle()

    snap = mon.get_snapshot()
    assert snap["latency_history"] == [14.0, 125.0, 280.0, None]
    assert len(snap["recent_events"]) == 4
    assert any(lvl == "WARN" for _ts, lvl, _msg in snap["recent_events"])
    assert any(lvl == "FAIL" for _ts, lvl, _msg in snap["recent_events"])

    ui = np.UIState()
    c_80 = Console(file=None, width=80, force_terminal=False)
    c_110 = Console(file=None, width=110, force_terminal=False)

    with c_80.capture():
        c_80.print(np.build_view(snap, ui))
    with c_110.capture() as cap_en:
        c_110.print(np.build_view(snap, ui))
    out_en = cap_en.get()
    assert "NETWORK DIAGNOSTICS" in out_en
    assert f"[v{np.VERSION}]" in out_en
    assert "Interface:" in out_en
    assert "0ms" in out_en
    assert "[OK]" in out_en
    assert "Min:" in out_en and "Avg:" in out_en and "Loss:" in out_en
    assert any(ch in out_en for ch in np.SPARK_BLOCKS)

    # Verify unified WARN latency threshold between table status and recent activity.
    t_ok = np.TargetState("OkHost", "1.1.1.1", 443, "tcp", "reference", status="UP", last_raw="OPEN", latency_ms=14.0)
    t_warn = np.TargetState("WarnHost", "8.8.8.8", 443, "tcp", "reference", status="UP", last_raw="OPEN", latency_ms=125.0)
    assert np.THEME_OK in np._status_style(t_ok, "en")[1]
    assert np.THEME_WARN in np._status_style(t_warn, "en")[1]

    np.handle_keypress("l", mon, ui)
    snap_es = mon.get_snapshot()
    with c_80.capture():
        c_80.print(np.build_view(snap_es, ui))
    with c_110.capture() as cap_es:
        c_110.print(np.build_view(snap_es, ui))
    out_es = cap_es.get()
    assert "DIAGNÓSTICO DE RED" in out_es
    assert f"[v{np.VERSION}]" in out_es
    assert "Interfaz:" in out_es
    assert "0ms" in out_es
    assert "[OK]" in out_es
    assert "Mín:" in out_es and "Prom:" in out_es and "Pérdida:" in out_es
    assert any(ch in out_es for ch in np.SPARK_BLOCKS)
