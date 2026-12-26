"""Tests for v1.4.0 Paso A core fixes and Textual TUI / mouse support."""

from __future__ import annotations

import asyncio
import copy
import queue
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

import netprobe as np
from netprobe.audio import AudioEngine
from netprobe.core import probes
from netprobe.core.engine import ContinuityMonitor
from netprobe.core.logging_csv import OutageLogger, save_config
from netprobe.models import DEFAULT_CONFIG, CheckResult, NetworkInterface
from netprobe.tui.modals import ActiveInterfacesModal, HistoryModal, HostFormModal, QuickMenuModal
from netprobe.tui.textual_app import NetprobeApp


class _FakeAudio:
    def __init__(self) -> None:
        self.events: list[tuple[str, bool]] = []
        self.cleared: int = 0
        self.available: bool = True

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def enqueue(self, event_name: str, is_pulse: bool = False) -> None:
        self.events.append((event_name, is_pulse))

    def clear_active(self) -> None:
        self.cleared += 1


def _make_monitor(
    tmp_path: Path,
    checker_fn=None,
    config_overrides: dict | None = None,
    clock_fn=None,
    discover_fn=None,
) -> tuple[ContinuityMonitor, _FakeAudio]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg["failures_to_down"] = 1
    cfg["successes_to_up"] = 1
    cfg["check_dns_resolution"] = False
    cfg["detect_gateway"] = False
    cfg["continuity_pulse_s"] = 5
    if config_overrides:
        cfg.update(config_overrides)
    cfg_path = tmp_path / "config.json"
    log_path = tmp_path / "logs" / "outages.csv"
    save_config(cfg_path, cfg)
    logger = OutageLogger(log_path, mode_fn=lambda: "VPN" if cfg.get("vpn_mode") else "Directa")
    audio = _FakeAudio()
    mon = ContinuityMonitor(
        cfg,
        cfg_path,
        logger,
        audio,  # type: ignore[arg-type]
        checker_fn=checker_fn or (lambda h, p, m, t, iface=None: CheckResult("OPEN", 15.0, "")),
        clock_fn=clock_fn or time.monotonic,
        now_fn=lambda: datetime(2026, 12, 25, 19, 0, 0, tzinfo=timezone.utc),
        discover_fn=discover_fn or (lambda: [NetworkInterface(name="Ethernet 2", ipv4="192.168.1.10", gateway="192.168.1.1", connected=True)]),
    )
    return mon, audio


def test_atomic_save_config_leaves_no_tmp(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    err = save_config(cfg_path, DEFAULT_CONFIG)
    assert err is None
    assert cfg_path.exists()
    assert not list(tmp_path.glob("*.tmp"))


def test_audio_clear_active_preserves_shutdown_sentinel() -> None:
    engine = AudioEngine(player_fn=lambda f, d, w="sine": True, check_on_init=False)
    engine.enqueue("INTERNET_DOWN")
    engine.enqueue("SITE_DOWN")
    engine._queue.put(None)  # simulate concurrent stop sentinel
    engine.clear_active()
    remaining = []
    while not engine._queue.empty():
        remaining.append(engine._queue.get_nowait())
    assert remaining == [None]


def test_check_tcp_bound_literal_ipv4_skips_getaddrinfo() -> None:
    iface = NetworkInterface(name="Ethernet 2", ipv4="192.168.1.10", if_index=5, connected=True)
    fake_sock = type("FakeSock", (), {
        "settimeout": lambda self, t: None,
        "connect": lambda self, addr: None,
        "close": lambda self: None,
    })()
    with patch.object(socket, "getaddrinfo", side_effect=AssertionError("getaddrinfo must not be called")), \
         patch.object(socket, "socket", return_value=fake_sock), \
         patch.object(probes, "_apply_socket_interface_binding", lambda s, i: None):
        res = probes.check_tcp("1.1.1.1", 443, 1.0, iface=iface)
    assert res.raw_status == "OPEN"
    assert res.latency_ms is not None


def test_config_generation_discards_stale_in_flight_results(tmp_path: Path) -> None:
    started = threading.Event()
    release = threading.Event()

    def slow_fail(h, p, m, t, iface=None):
        started.set()
        release.wait(timeout=2.0)
        return CheckResult("NO_RESPONSE", None, "no response")

    mon, _audio = _make_monitor(tmp_path, checker_fn=slow_fail)
    t = threading.Thread(target=mon.run_cycle)
    t.start()
    assert started.wait(timeout=1.0)
    # Mutate config while probe is in flight; stale result must be discarded.
    mon.add_site("example.org", 443, "Example")
    release.set()
    t.join(timeout=2.0)
    # All references should still be STARTING because stale failure was dropped.
    assert all(r.status == "STARTING" for r in mon.references)


def test_vpn_redirected_suppresses_global_outage_alarm(tmp_path: Path) -> None:
    now_box = [100.0]

    def checker(h, p, m, t, iface=None):
        # Physical NIC fails; OS default (iface is None) succeeds!
        if iface is None or iface.name == "default":
            return CheckResult("OPEN", 22.0, "")
        return CheckResult("NO_RESPONSE", None, "no response")

    mon, audio = _make_monitor(
        tmp_path,
        checker_fn=checker,
        config_overrides={"vpn_mode": True, "interfaces": ["Ethernet 2"], "visual_mode": True},
        clock_fn=lambda: now_box[0],
    )
    mon.run_cycle()
    snap = mon.get_snapshot()
    assert snap["vpn_redirected"] is True
    assert snap["internet_status"] == "UP"
    assert snap["flash"] is None
    assert not any(ev == "INTERNET_DOWN" for ev, _p in audio.events)


def test_site_only_outage_emits_site_down_continuity_pulse(tmp_path: Path) -> None:
    now_box = [10.0]

    def checker(h, p, m, t, iface=None):
        if h == "internal.lan":
            return CheckResult("NO_RESPONSE", None, "no response")
        return CheckResult("OPEN", 10.0, "")

    mon, audio = _make_monitor(
        tmp_path,
        checker_fn=checker,
        config_overrides={
            "custom_sites": [
                {
                    "name": "LAN App",
                    "host": "internal.lan",
                    "port": 443,
                    "method": "tcp",
                    "mute_when_internet_down": False,
                    "interfaces": [],
                }
            ]
        },
        clock_fn=lambda: now_box[0],
    )
    mon.run_cycle()
    audio.events.clear()
    now_box[0] = 20.0
    mon.run_cycle()
    assert ("SITE_DOWN", True) in audio.events


def test_textual_dashboard_mouse_and_compact_mode(tmp_path: Path) -> None:
    async def _run() -> None:
        mon, _audio = _make_monitor(tmp_path)
        mon.run_cycle()
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            assert not app.has_class("compact-mode")
            assert app.query_one("#iface-card-0")
            assert app.query_one("#events-card")

            # Mouse click on bottom bar buttons
            await pilot.click("#hk-b")
            await pilot.pause()
            assert mon.config["alarm_mode"] == "events"

            await pilot.click("#hk-m")
            await pilot.pause()
            assert mon.config["audio_enabled"] is False

            await pilot.click("#hk-v")
            await pilot.pause()
            assert mon.config["visual_mode"] is True

            # Resize below 70 activates compact sidecar mode
            await pilot.resize_terminal(60, 22)
            await pilot.pause()
            assert app.has_class("compact-mode")

            # Click compact [?] menu button opens QuickMenuModal
            await pilot.click("#cmp-menu")
            await pilot.pause()
            assert isinstance(app.screen, QuickMenuModal)
            await pilot.press("escape")
            await pilot.pause()

    asyncio.run(_run())


def test_textual_history_sort_live_reload_and_archive(tmp_path: Path) -> None:
    async def _run() -> None:
        mon, _audio = _make_monitor(tmp_path)
        mon.logger.record("OK 12 ms", "Google", "", interface="Ethernet 2", mode="Directa", protocol="TCP", host="8.8.8.8", port="443")
        mon.logger.record("FAIL (no response)", "Alpha", "", interface="Ethernet 2", mode="VPN", protocol="TCP", host="1.1.1.1", port="443")

        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 36)) as pilot:
            await pilot.click("#hk-h")
            await pilot.pause()
            assert isinstance(app.screen, HistoryModal)
            modal = app.screen
            tbl = modal.query_one("#history-table")
            assert tbl.row_count == 2

            # Live reload detects new entry appended to CSV
            mon.logger.record("OK 19 ms", "Quad9", "", interface="Ethernet 2", mode="Directa", protocol="TCP", host="9.9.9.9", port="443")
            modal._reload_if_changed(force=False)
            await pilot.pause()
            assert tbl.row_count == 3

            # Sort by target column
            modal._sort_col = "target"
            modal._sort_reverse = False
            modal._render_rows()
            await pilot.pause()
            first_row_target = tbl.get_row_at(0)[5]
            assert first_row_target == "Alpha"

            # Archive & clear via [C] + confirm
            await pilot.click("#btn-clear")
            await pilot.pause()
            await pilot.click("#btn-yes")
            await pilot.pause()
            archived_files = list(mon.logger.path.parent.glob("outages_*_a_*.csv"))
            assert len(archived_files) == 1
            assert len(mon.logger.read_history()) == 0

    asyncio.run(_run())


def test_textual_host_form_strict_space_vs_enter(tmp_path: Path) -> None:
    async def _run() -> None:
        mon, _audio = _make_monitor(tmp_path)
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.click("#hk-a")
            await pilot.pause()
            assert isinstance(app.screen, HostFormModal)

            # Enter host & name
            await pilot.press("1", ".", "1", ".", "1", ".", "1")
            await pilot.click("#inp-name")
            await pilot.press("C", "F")

            # Focus Interfaces button: Space opens ActiveInterfacesModal
            app.screen.query_one("#btn-ifaces").focus()
            await pilot.pause()
            await pilot.press("space")
            await pilot.pause()
            assert isinstance(app.screen, ActiveInterfacesModal)
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, HostFormModal)

            # Pressing Enter while focused on Interfaces button SAVES the form immediately
            app.screen.query_one("#btn-ifaces").focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert len(mon.config["custom_sites"]) == 1
            assert mon.config["custom_sites"][0]["host"] == "1.1.1.1"
            assert mon.config["custom_sites"][0]["name"] == "CF"

    asyncio.run(_run())
