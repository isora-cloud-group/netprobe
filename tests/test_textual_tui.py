"""Tests for v1.6.0 user-space installer, Client/Server mode, and Textual TUI / mouse support."""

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
from netprobe.tui.modals import ActiveInterfacesModal, HistoryModal, HostFormModal, InterfacesModal, QuickMenuModal
from netprobe.tui.textual_app import HelpModal, NetprobeApp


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


def test_vpn_selected_interfaces_down_still_triggers_alarm_like_v1_3(tmp_path: Path) -> None:
    now_box = [100.0]

    def checker(h, p, m, t, iface=None):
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
    assert snap["internet_status"] == "DOWN"
    assert snap["flash"] == "DOWN"
    assert ("INTERNET_DOWN", False) in audio.events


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

            # Mouse click on [B] opens AlarmConfigModal (draft + Save/Cancel + mode help ⓘ); M/V still work as quick shortcuts
            from netprobe.tui.modals import AlarmConfigModal, AlarmModeHelpModal
            await pilot.click("#hk-b")
            await pilot.pause()
            assert isinstance(app.screen, AlarmConfigModal)
            assert app.screen.focused is not None and app.screen.focused.id == "btn-alarm-cancel"
            # Clicking ⓘ opens AlarmModeHelpModal explaining Events vs Continuity
            await pilot.click("#btn-alarm-mode-info")
            await pilot.pause()
            assert isinstance(app.screen, AlarmModeHelpModal)
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, AlarmConfigModal)
            # Draft changes are NOT applied until Save is pressed (Cancel discards)
            await pilot.click("#btn-alarm-mode")
            await pilot.click("#chk-alarm-audio")
            await pilot.pause()
            assert mon.config["alarm_mode"] == "continuity"
            assert mon.config["audio_enabled"] is True
            await pilot.click("#btn-alarm-cancel")
            await pilot.pause()
            assert mon.config["alarm_mode"] == "continuity"
            assert mon.config["audio_enabled"] is True
            # Re-open, edit draft and click Save to commit all changes at once
            await pilot.click("#hk-b")
            await pilot.pause()
            await pilot.click("#btn-alarm-mode")
            await pilot.click("#chk-alarm-audio")
            await pilot.click("#chk-alarm-visual")
            await pilot.click("#btn-alarm-save")
            await pilot.pause()
            assert mon.config["alarm_mode"] == "events"
            assert mon.config["audio_enabled"] is False
            assert mon.config["visual_mode"] is True

            await pilot.press("m")
            await pilot.pause()
            assert mon.config["audio_enabled"] is True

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
            assert "2 registros" in str(modal.query_one("#history-title").content)
            assert not any("Ordenar" in str(w.content) or "Sort" in str(w.content) for w in modal.query(".modal-hint"))

            # Live reload detects new entry appended to CSV
            mon.logger.record("OK 19 ms", "Quad9", "", interface="Ethernet 2", mode="Directa", protocol="TCP", host="9.9.9.9", port="443")
            modal._reload_if_changed(force=False)
            await pilot.pause()
            assert tbl.row_count == 3
            assert "3 registros" in str(modal.query_one("#history-title").content)

            # Sort by target column
            modal._sort_col = "target"
            modal._sort_reverse = False
            modal._render_rows()
            await pilot.pause()
            first_row_target = tbl.get_row_at(0)[modal._col_keys.index("target")]
            assert first_row_target == "Alpha"

            # Archive & clear via [C] + confirm
            await pilot.click("#btn-clear")
            await pilot.pause()
            await pilot.click("#btn-yes")
            await pilot.pause()
            archived_files = list(mon.logger.path.parent.glob("outages_*_a_*.csv"))
            assert len(archived_files) == 1
            assert len(mon.logger.read_history()) == 0
            assert "0 registros" in str(modal.query_one("#history-title").content)

            await pilot.press("escape")
            await pilot.pause()
            assert modal._poll_timer is None

    asyncio.run(_run())


def test_textual_host_form_strict_space_vs_enter(tmp_path: Path) -> None:
    async def _run() -> None:
        mon, _audio = _make_monitor(tmp_path)
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.click("#hk-t")
            await pilot.pause()
            await pilot.click("#btn-tgt-add")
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


def test_textual_rapid_interface_switch_no_duplicate_ids(tmp_path: Path) -> None:
    async def _run() -> None:
        mon, _audio = _make_monitor(
            tmp_path,
            discover_fn=lambda: [
                NetworkInterface(name="Ethernet 2", ipv4="192.168.1.10", gateway="192.168.1.1", connected=True),
                NetworkInterface(name="Wi-Fi", ipv4="192.168.1.20", gateway="192.168.1.1", connected=True),
            ],
        )
        mon.set_interfaces(["Ethernet 2", "Wi-Fi"])
        mon.run_cycle()
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            assert app.query_one("#iface-card-0").display is True
            assert app.query_one("#iface-card-1").display is True

            # Rapidly switch to 1 interface, back to 2, then 1 in the same tick (no DuplicateIds)
            mon.set_interfaces(["default"])
            app._snap = mon.get_snapshot()
            app._refresh_ui()
            mon.set_interfaces(["Ethernet 2", "Wi-Fi"])
            app._snap = mon.get_snapshot()
            app._refresh_ui()
            await pilot.pause()
            assert app.query_one("#iface-card-0").display is True
            assert app.query_one("#iface-card-1").display is True

            mon.set_interfaces(["default"])
            app._snap = mon.get_snapshot()
            app._refresh_ui()
            await pilot.pause()
            assert app.query_one("#iface-card-0").display is True
            assert app.query_one("#iface-card-1").display is False

    asyncio.run(_run())


def test_audio_gapless_sequence_wav_and_exact_duration() -> None:
    import io
    import wave
    from netprobe.audio import _generate_sequence_wav
    from netprobe.models import TONES

    steps = TONES["INTERNET_DOWN"]
    wav_bytes = _generate_sequence_wav(steps, waveform="triangle")
    with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
        dur_ms = (wf.getnframes() / wf.getframerate()) * 1000.0
    expected_ms = sum(d for _f, d in steps)
    assert abs(dur_ms - expected_ms) <= 5.0


def test_textual_vpn_selected_down_matches_v1_3_alert_and_visual_banner(tmp_path: Path) -> None:
    import io
    from rich.console import Console

    async def _run() -> None:
        now_box = [100.0]

        def checker_down(h, p, m, t, iface=None):
            if iface is None or iface.name == "default":
                return CheckResult("OPEN", 20.0, "")
            return CheckResult("NO_RESPONSE", None, "no response")

        mon, audio = _make_monitor(
            tmp_path,
            checker_fn=checker_down,
            config_overrides={"vpn_mode": True, "visual_mode": True, "interfaces": ["Ethernet 2", "Wi-Fi"], "language": "es"},
            clock_fn=lambda: now_box[0],
            discover_fn=lambda: [
                NetworkInterface(name="Ethernet 2", ipv4="192.168.0.67", gateway="192.168.0.1", connected=True),
                NetworkInterface(name="Wi-Fi", ipv4="192.168.0.88", gateway="192.168.0.1", connected=True),
            ],
        )
        mon.run_cycle()
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            # Selected interfaces down -> ALERTA DE RED + [FAIL] + alert-down banner + audio (v1.3.0 rule)
            buf = io.StringIO()
            Console(file=buf, width=112, force_terminal=False).print(app._build_diag_bar())
            diag_txt = buf.getvalue()
            assert "ALERTA DE RED: 2/2 INTERFACES CAÍDAS" in diag_txt
            assert "Ethernet 2, Wi-Fi" in diag_txt
            card_buf = io.StringIO()
            Console(file=card_buf, width=112, force_terminal=False).print(
                app._build_iface_renderable(mon.get_snapshot()["interfaces"][0])
            )
            assert "[FAIL]" in card_buf.getvalue()
            assert "[VPN]" not in diag_txt
            assert app.query_one("#shell-header").has_class("alert-down")
            assert "CAÍDA DE RED" in str(app.query_one("#header-alert-text").render())
            assert ("INTERNET_DOWN", False) in audio.events

            # No double '))' in chart title
            buf2 = io.StringIO()
            Console(file=buf2, width=112, force_terminal=False).print(app._iface_cards[0].render())
            assert "))" not in buf2.getvalue()

            # Continuity pulse fires on subsequent cycles
            now_box[0] = 110.0
            mon.run_cycle()
            assert ("CONTINUITY_PULSE", True) in audio.events

    asyncio.run(_run())


def test_textual_native_checkbox_and_selection_lists(tmp_path: Path) -> None:
    from textual.widgets import Checkbox, SelectionList

    async def _run() -> None:
        mon, _audio = _make_monitor(
            tmp_path,
            discover_fn=lambda: [
                NetworkInterface(name="Ethernet 2", ipv4="192.168.1.10", gateway="192.168.1.1", connected=True),
                NetworkInterface(name="Wi-Fi", ipv4="192.168.1.20", gateway="192.168.1.1", connected=True),
            ],
        )
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 36)) as pilot:
            # 1. InterfacesModal uses native SelectionList (#ifaces-sel)
            await pilot.click("#hk-i")
            await pilot.pause()
            assert isinstance(app.screen, InterfacesModal)
            sl = app.screen.query_one("#ifaces-sel", SelectionList)
            assert sl.option_count == 3
            await pilot.click("#btn-all")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert len(mon.contexts) == 2

            # 2. HostFormModal uses native Checkbox (#chk-mute) and ActiveInterfacesModal uses SelectionList (#si-list)
            await pilot.click("#hk-t")
            await pilot.pause()
            await pilot.click("#btn-tgt-add")
            await pilot.pause()
            assert isinstance(app.screen, HostFormModal)
            chk = app.screen.query_one("#chk-mute", Checkbox)
            assert chk.value is True
            await pilot.click("#chk-mute")
            await pilot.pause()
            assert chk.value is False

            await pilot.click("#inp-host")
            await pilot.press("1", ".", "1", ".", "1", ".", "1")
            await pilot.click("#btn-ifaces")
            await pilot.pause()
            assert isinstance(app.screen, ActiveInterfacesModal)
            si_list = app.screen.query_one("#si-list", SelectionList)
            assert si_list.option_count == 3
            await pilot.press("down", "space", "enter")
            await pilot.pause()
            assert isinstance(app.screen, HostFormModal)
            await pilot.click("#btn-save")
            await pilot.pause()
            assert mon.config["custom_sites"][0]["mute_when_internet_down"] is False
            assert mon.config["custom_sites"][0]["interfaces"] == ["Ethernet 2"]

    asyncio.run(_run())


def test_textual_braille_chart_and_edit_site_save(tmp_path: Path) -> None:
    import io
    from rich.console import Console
    from textual.widgets import Checkbox

    async def _run() -> None:
        mon, _audio = _make_monitor(
            tmp_path,
            config_overrides={
                "custom_sites": [
                    {
                        "name": "Web",
                        "host": "sandrapuerto.com",
                        "port": 443,
                        "method": "tcp",
                        "mute_when_internet_down": True,
                        "interfaces": [],
                    }
                ]
            },
        )
        mon.run_cycle()
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            # Verify Braille chart renders Unicode Braille characters and left-aligned stats
            chart = app._render_braille_chart([12.0, 150.0, None, 20.0], lang="es", chart_width=24, profile=mon.get_snapshot()["profile"])
            buf = io.StringIO()
            Console(file=buf, width=80, force_terminal=False).print(chart)
            rendered = buf.getvalue()
            assert any(0x2800 <= ord(ch) <= 0x28FF for ch in rendered)
            assert "Mínimo:" in rendered

            # Edit existing service via [T] -> TargetsModal -> TargetActionsModal -> HostFormModal -> Guardar
            await pilot.click("#hk-t")
            await pilot.pause()
            app.screen.query_one("#targets-table").focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, HostFormModal)
            assert app.screen.query_one("#chk-mute", Checkbox).value is True
            await pilot.click("#inp-name")
            await pilot.press("end", " ", "2")
            await pilot.click("#btn-save")
            await pilot.pause()
            assert mon.config["custom_sites"][0]["name"] == "Web 2"

    asyncio.run(_run())


def test_audio_cadence_single_tone_gap_and_interruptible_stop() -> None:
    from netprobe.audio import _split_cadence_steps
    from netprobe.models import TONES

    active, gap_ms = _split_cadence_steps(TONES["INTERNET_DOWN"])
    assert active == [(880, 120), (0, 80), (622, 160)]
    assert gap_ms == 60

    played: list[tuple[int, int]] = []
    engine = AudioEngine(player_fn=lambda f, d, w="sine": (played.append((f, d)) or True), check_on_init=False)
    engine.start()
    engine.enqueue("INTERNET_DOWN")
    time.sleep(0.15)
    t0 = time.monotonic()
    engine.stop()
    assert (time.monotonic() - t0) < 0.5
    assert (880, 120) in played
    assert (622, 160) in played


def test_textual_service_down_amber_banner_vs_network_down_red_banner(tmp_path: Path) -> None:
    async def _run() -> None:
        def checker_svc_down(h, p, m, t, iface=None):
            if h == "123.com":
                return CheckResult("NO_RESPONSE", None, "dns failure")
            return CheckResult("OPEN", 15.0, "")

        mon, _audio = _make_monitor(
            tmp_path,
            checker_fn=checker_svc_down,
            config_overrides={
                "visual_mode": True,
                "language": "es",
                "custom_sites": [
                    {
                        "name": "Example",
                        "host": "123.com",
                        "port": 443,
                        "method": "tcp",
                        "mute_when_internet_down": True,
                        "interfaces": [],
                    }
                ],
            },
        )
        mon.run_cycle()
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            hdr = app.query_one("#shell-header")
            alert_txt = str(app.query_one("#header-alert-text").render())
            assert hdr.has_class("alert-service-down")
            assert not hdr.has_class("alert-down")
            assert "SERVICIO CAÍDO" in alert_txt
            assert "Example (123.com:443)" in alert_txt
            assert hdr.region.height == 4

    asyncio.run(_run())


def test_textual_full_i18n_switching_and_ctrl_c_quit_toast(tmp_path: Path) -> None:
    async def _run() -> None:
        mon, _audio = _make_monitor(
            tmp_path,
            checker_fn=lambda h, p, m, t, iface=None: CheckResult("NO_RESPONSE", None, "no response"),
            config_overrides={"visual_mode": True, "language": "es"},
        )
        mon.run_cycle()
        app = NetprobeApp(mon, auto_start_worker=False)
        notified: list[tuple[str, str]] = []
        orig_notify = app.notify

        def _cap_notify(message: str, *, title: str | None = None, **kwargs):
            notified.append((title or "", message))
            return orig_notify(message, title=title, **kwargs)

        app.notify = _cap_notify  # type: ignore[method-assign]
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            assert "CAÍDA DE RED" in str(app.query_one("#header-alert-text").render())
            assert "Destinos" in str(app.query_one("#hk-t").render())

            # Ctrl+C triggers Spanish quit toast
            await pilot.press("ctrl+c")
            await pilot.pause()
            assert any("¿Deseas salir?" in t and "Ctrl+Q" in m for t, m in notified)

            # Switch to English via [L]
            notified.clear()
            await pilot.click("#hk-l")
            await pilot.pause()
            assert mon.language == "en"
            assert "NETWORK OUTAGE" in str(app.query_one("#header-alert-text").render())
            assert "Targets" in str(app.query_one("#hk-t").render())

            # Ctrl+C now triggers English quit toast
            await pilot.press("ctrl+c")
            await pilot.pause()
            assert any("Do you want to quit?" in t and "Ctrl+Q" in m for t, m in notified)

    asyncio.run(_run())


def test_textual_tooltips_help_modal_and_max_two_toasts(tmp_path: Path) -> None:
    async def _run() -> None:
        mon, _audio = _make_monitor(tmp_path, config_overrides={"language": "es"})
        mon.run_cycle()
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            # Native tooltips populated in Spanish and switch to English with [L]
            btn_b = app.query_one("#hk-b")
            btn_t = app.query_one("#hk-t")
            btn_l = app.query_one("#hk-l")
            assert "ⓘ" in str(btn_t.render())
            assert "ⓘ" in str(btn_b.render())
            assert "ⓘ" not in str(btn_l.render())
            assert "ⓘ" not in str(app.query_one("#hk-q").render())
            assert btn_b.tooltip and "Continuidad" in str(btn_b.tooltip)
            assert btn_t.tooltip and "destinos" in str(btn_t.tooltip)
            await pilot.click("#hk-l")
            await pilot.pause()
            assert btn_b.tooltip and "Continuity" in str(btn_b.tooltip)
            assert btn_t.tooltip and "targets" in str(btn_t.tooltip)

            # [?] / [F1] opens HelpModal in wide mode and Esc closes it
            await pilot.press("f1")
            await pilot.pause()
            assert isinstance(app.screen, HelpModal)
            await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, HelpModal)

            # show_toast caps active notifications to at most 2
            app.show_toast("Toast 1")
            app.show_toast("Toast 2")
            app.show_toast("Toast 3")
            app.show_toast("Toast 4")
            await pilot.pause()
            active = list(app._notifications)
            assert len(active) <= 2
            assert [n.message for n in active] == ["Toast 3", "Toast 4"]

    asyncio.run(_run())


def test_textual_scalable_diag_bar_breakpoints_and_compact_latency(tmp_path: Path) -> None:
    import io
    from rich.console import Console

    def _render_to_str(renderable: object, width: int) -> str:
        buf = io.StringIO()
        Console(file=buf, width=width, force_terminal=False).print(renderable)
        return buf.getvalue()

    async def _run() -> None:
        mon, _audio = _make_monitor(tmp_path, config_overrides={"language": "es"})
        mon.run_cycle()
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            diag_txt = _render_to_str(app._build_diag_bar(), 114)
            assert "DIAGNÓSTICO DE RED" in diag_txt
            assert "VPN: OFF" in diag_txt
            assert "Interfaz:" not in diag_txt
            assert "Disponibilidad:" in diag_txt

            # Medium breakpoint (70-109 cols)
            await pilot.resize_terminal(85, 30)
            await pilot.pause()
            diag_med = _render_to_str(app._build_diag_bar(), 79)
            assert "Disp.:" in diag_med
            card_med = _render_to_str(app._build_iface_renderable(mon.get_snapshot()["interfaces"][0]), 77)
            assert "Método" not in card_med
            assert "Latencia" in card_med

            # Narrow compact mode (< 70 cols): latency unit is never truncated
            await pilot.resize_terminal(50, 22)
            await pilot.pause()
            assert app.has_class("compact-mode")
            compact_children = list(app.query_one("#compact-body").children)
            assert compact_children
            compact_txt = _render_to_str(compact_children[0].content, 43)
            assert " ms" in compact_txt
            assert "..." not in compact_txt

    asyncio.run(_run())


def test_textual_credits_modal_links_and_default_focus_on_back(tmp_path: Path) -> None:
    from netprobe.tui.modals import CreditsModal

    async def _run() -> None:
        mon, _audio = _make_monitor(tmp_path, config_overrides={"language": "es"})
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.click("#hk-c")
            await pilot.pause()
            assert isinstance(app.screen, CreditsModal)
            modal = app.screen
            assert modal.focused is not None and modal.focused.id == "btn-close"

            rendered = "\n".join(str(w.content) for w in modal.query(".credits-line, .credits-muted"))
            assert "Website  |  LinkedIn" in rendered
            assert "https://sandrapuerto.com" not in rendered
            assert "© 2026 Sandra Gabriela Puerto Torres | Apache-2.0" in rendered

            # Enter closes without resetting
            await pilot.press("enter")
            await pilot.pause()
            assert not isinstance(app.screen, CreditsModal)

    asyncio.run(_run())


def test_textual_interfaces_modal_aligned_columns_and_two_row_buttons(tmp_path: Path) -> None:
    from netprobe.tui.modals import InterfacesModal

    async def _run() -> None:
        mon, _audio = _make_monitor(
            tmp_path,
            config_overrides={"language": "es"},
            discover_fn=lambda: [
                NetworkInterface(name="Ethernet 2", ipv4="192.168.0.67", gateway="192.168.0.1", connected=True),
                NetworkInterface(name="vEthernet (WSL (Hyper-V firewall))", ipv4="172.25.240.1", gateway="", connected=True),
            ],
        )
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(100, 32)) as pilot:
            await pilot.click("#hk-i")
            await pilot.pause()
            assert isinstance(app.screen, InterfacesModal)
            modal = app.screen

            # Columns aligned across Default(OS) and long NIC name
            lbl0 = modal._selection_label(0).plain
            lbl1 = modal._selection_label(1).plain
            lbl2 = modal._selection_label(2).plain
            assert lbl0.index("Alarma:") == lbl1.index("Alarma:") == lbl2.index("Alarma:")

            # Compact help line and 2-row button bar without clipping Cancel
            help_txt = str(modal.query_one(".modal-hint").content)
            assert "[↑/↓] Mover" in help_txt
            assert "[A] Todas" not in help_txt
            btn_cancel = modal.query_one("#btn-cancel")
            btn_apply = modal.query_one("#btn-apply")
            assert btn_cancel.region.right <= modal.query_one(".modal-box").region.right
            assert btn_apply.region.y == btn_cancel.region.y
            assert modal.query_one("#btn-all").region.y < btn_apply.region.y

            await pilot.press("escape")
            await pilot.pause()

    asyncio.run(_run())


def test_textual_delete_internet_site_and_localized_title(tmp_path: Path) -> None:
    from netprobe.tui.modals import DeleteTargetConfirmModal, TargetActionsModal, TargetsModal

    async def _run() -> None:
        mon, _audio = _make_monitor(tmp_path, config_overrides={"language": "es"})
        initial_refs = len(mon.config["internet_references"])
        assert initial_refs == 3
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.click("#hk-t")
            await pilot.pause()
            assert isinstance(app.screen, TargetsModal)
            assert str(app.screen.query_one("#tgt-mgr-title").content) == "Destinos"
            tbl = app.screen.query_one("#targets-table")
            assert tbl.row_count == initial_refs

            # Delete first Internet reference (Quad9) via TargetActionsModal -> DeleteTargetConfirmModal
            tbl.focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, TargetActionsModal)
            await pilot.press("down", "enter")
            await pilot.pause()
            assert isinstance(app.screen, DeleteTargetConfirmModal)
            await pilot.click("#btn-yes")
            await pilot.pause()
            assert len(mon.config["internet_references"]) == initial_refs - 1
            assert any("Eliminado" in n.message for n in app._notifications)

            # Cannot delete the last remaining Internet reference
            ok_2, _ = mon.remove_reference(0)
            assert ok_2 is True
            ok_last, msg_last = mon.remove_reference(0)
            assert ok_last is False
            assert "al menos un sitio" in msg_last

    asyncio.run(_run())


def test_textual_history_exceeds_500_records_and_updates_live(tmp_path: Path) -> None:
    async def _run() -> None:
        mon, _audio = _make_monitor(tmp_path, config_overrides={"language": "es"})
        lines = ["timestamp,tz,interface,mode,target,protocol,host,port,event,duration_s\n"]
        for i in range(505):
            lines.append(f"2026-12-26T01:00:00-05:00,UTC-05:00,Ethernet 2,Directa,Google,TCP,8.8.8.8,443,OK {i} ms,\n")
        mon.logger.path.parent.mkdir(parents=True, exist_ok=True)
        mon.logger.path.write_text("".join(lines), encoding="utf-8")

        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 36)) as pilot:
            await pilot.click("#hk-h")
            await pilot.pause()
            modal = app.screen
            assert isinstance(modal, HistoryModal)
            assert modal.query_one("#history-table").row_count == 500
            assert "505 registros (últimos 500)" in str(modal.query_one("#history-title").content)
            assert "tz" not in modal._col_keys

            # Home / End jump directly to last and first row
            await pilot.press("end")
            await pilot.pause()
            assert modal.query_one("#history-table").cursor_row == 499
            await pilot.press("home")
            await pilot.pause()
            assert modal.query_one("#history-table").cursor_row == 0

            mon.logger.record("OK 11 ms", "Quad9", "", interface="Ethernet 2", mode="Directa", protocol="TCP", host="9.9.9.9", port="443")
            modal._reload_if_changed(force=False)
            await pilot.pause()
            assert modal.query_one("#history-table").row_count == 500
            assert "506 registros (últimos 500)" in str(modal.query_one("#history-title").content)

    asyncio.run(_run())


def test_remote_token_encryption_bind_conflict_and_auth_endpoints(tmp_path: Path) -> None:
    import json
    import socket
    import urllib.error
    import urllib.request
    from netprobe.core.remote import decrypt_token, encrypt_token, fetch_remote_status, validate_server_bind

    key_p = tmp_path / ".netprobe.key"
    secret = "my-super-secret-token-123"
    enc = encrypt_token(secret, key_path=key_p)
    assert enc.startswith("enc:v1:")
    assert secret not in enc
    assert decrypt_token(enc, key_path=key_p) == secret
    assert decrypt_token(enc[:-4] + "AAAA", key_path=key_p) == ""

    # Start server on a free port with auto-generated token
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp_s:
        tmp_s.bind(("127.0.0.1", 0))
        free_port = int(tmp_s.getsockname()[1])

    srv_mon, _ = _make_monitor(tmp_path / "srv", config_overrides={"language": "es"})
    srv_mon.run_cycle()
    ok, msg, gen_tok = srv_mon.start_remote_server("127.0.0.1", free_port, True, "")
    assert ok is True and gen_tok
    assert srv_mon.remote_server is not None
    port = srv_mon.remote_server.port

    # Plaintext token must NOT exist in config.json
    raw_cfg = (tmp_path / "srv" / "config.json").read_text(encoding="utf-8")
    assert gen_tok not in raw_cfg
    assert "enc:v1:" in raw_cfg

    # Bind / network conflict detection on the active port
    ok_bind, err_key, _ = validate_server_bind("127.0.0.1", port)
    assert ok_bind is False
    assert err_key in ("srv_err_bind_conflict", "srv_err_net_conflict")

    # /api/v1/health returns 200 JSON
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/health", timeout=2.0) as resp:
        health = json.loads(resp.read().decode("utf-8"))
        assert health["status"] == "ok"
        assert health["auth_required"] is True

    # Invalid token -> 401; valid token -> 200 + deserialized snapshot
    ok_bad, key_bad, _, _ = fetch_remote_status("127.0.0.1", port, use_auth=True, token="wrong-token")
    assert ok_bad is False
    assert key_bad == "cli_err_auth"

    ok_good, _, _, snap = fetch_remote_status("127.0.0.1", port, use_auth=True, token=gen_tok)
    assert ok_good is True and snap is not None
    assert snap["internet_status"] == "UP"

    srv_mon.stop_remote_server()


def test_textual_client_connect_and_local_remote_view_toggle(tmp_path: Path) -> None:
    import io
    import socket
    from rich.console import Console
    from netprobe.tui.modals import ClientConnectModal

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp_s:
        tmp_s.bind(("127.0.0.1", 0))
        free_port = int(tmp_s.getsockname()[1])

    srv_mon, _ = _make_monitor(tmp_path / "srv", config_overrides={"language": "es"})
    srv_mon.run_cycle()
    ok, _msg, gen_tok = srv_mon.start_remote_server("127.0.0.1", free_port, True, "")
    assert ok and gen_tok and srv_mon.remote_server is not None
    srv_port = srv_mon.remote_server.port

    cli_mon, _ = _make_monitor(tmp_path / "cli", config_overrides={"language": "es"})
    cli_mon.run_cycle()

    async def _run() -> None:
        app = NetprobeApp(cli_mon, auto_start_worker=False)
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.click("#hk-k")
            await pilot.pause()
            assert isinstance(app.screen, ClientConnectModal)

            # Verify ↑/↓ arrow navigation across ClientConnectModal fields
            assert app.screen.focused is not None and app.screen.focused.id == "inp-cli-host"
            await pilot.press("down")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "inp-cli-port"
            await pilot.press("up")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "inp-cli-host"

            # Wrong token shows inline error and stays open
            app.screen.query_one("#inp-cli-host").value = "127.0.0.1"
            app.screen.query_one("#inp-cli-port").value = str(srv_port)
            app.screen.query_one("#inp-cli-token").value = "bad-token"
            await pilot.click("#btn-cli-conn")
            await pilot.pause()
            assert isinstance(app.screen, ClientConnectModal)
            assert app.screen.query_one("#cli-error").display is True

            # Valid token: sequential Enter advances token -> btn-cli-conn, then Enter on btn-cli-conn connects
            tok_inp = app.screen.query_one("#inp-cli-token")
            tok_inp.value = gen_tok
            tok_inp.focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "btn-cli-conn"
            await pilot.press("enter")
            await pilot.pause()
            assert not isinstance(app.screen, ClientConnectModal), f"err={app.screen.query_one('#cli-error').content!r} port={srv_port}"
            assert app._view_remote is True

            buf = io.StringIO()
            Console(file=buf, width=160, force_terminal=False).print(app._build_diag_bar())
            assert f"REMOTO · 127.0.0.1:{srv_port}" in buf.getvalue()

            # [R] opens ViewPickerModal to choose between Local and Remote servers
            from netprobe.tui.modals import ViewPickerModal
            await pilot.press("r")
            await pilot.pause()
            assert isinstance(app.screen, ViewPickerModal)
            await pilot.press("home")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert app._view_remote is False
            buf_loc = io.StringIO()
            Console(file=buf_loc, width=124, force_terminal=False).print(app._build_diag_bar())
            assert "[LOCAL]" in buf_loc.getvalue()

            await pilot.press("r")
            await pilot.pause()
            assert isinstance(app.screen, ViewPickerModal)
            await pilot.press("end")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert app._view_remote is True

    try:
        asyncio.run(_run())
    finally:
        srv_mon.stop_remote_server()


def test_textual_mode_label_dynamic_k_and_connections_history_clear(tmp_path: Path) -> None:
    import socket
    from netprobe.core.remote import fetch_remote_status
    from netprobe.tui.modals import (
        ClearConnectionsConfirmModal,
        ConnectedClientsModal,
        ConnectionsHistoryModal,
        GeneratedTokenModal,
        RunModeModal,
        ServerConfigModal,
        ServerManagerModal,
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp_s:
        tmp_s.bind(("127.0.0.1", 0))
        free_port = int(tmp_s.getsockname()[1])

    mon, _ = _make_monitor(tmp_path, config_overrides={"language": "es"})
    mon.run_cycle()

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        copied: list[str] = []
        app.copy_to_clipboard = lambda text: copied.append(text)  # type: ignore[method-assign]
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.pause()
            # [S] displays "Modo de ejecución" in ES and [K] displays "Conectar" in Client mode
            assert "Modo de ejecución" in str(app.query_one("#hk-s").render())
            assert "Conectar" in str(app.query_one("#hk-k").render())

            # [S] opens clean RunModeModal selector -> switch to Server Mode -> [R] "Servidores activos" opens ServerManagerModal
            await pilot.press("s")
            await pilot.pause()
            assert isinstance(app.screen, RunModeModal)
            await pilot.click("#btn-mode-server")
            await pilot.pause()
            assert "Servidores" in str(app.query_one("#hk-r").render())
            assert "Clientes conectados" in str(app.query_one("#hk-k").render())

            await pilot.press("r")
            await pilot.pause()
            assert isinstance(app.screen, ServerManagerModal)
            assert app.screen.focused is not None and app.screen.focused.id == "btn-srv-back"
            await pilot.click("#btn-srv-add")
            await pilot.pause()
            assert isinstance(app.screen, ServerConfigModal)
            assert "[Enter]" not in str(app.screen.query_one("#btn-srv-start").label)
            srv_tbl = app.screen.query_one("#srv-iface-table")
            srv_tbl.move_cursor(row=max(0, srv_tbl.row_count - 1))
            await pilot.press("down")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "inp-srv-port"
            # Enter on Port advances to Auth -> Enter on Auth advances to Token -> Enter on Token advances to Start button
            await pilot.press("enter")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "chk-srv-auth"
            await pilot.press("enter")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "inp-srv-token"
            await pilot.press("enter")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "btn-srv-start"
            # ←/→ navigate horizontally across footer .modal-btn buttons
            await pilot.press("right")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "btn-srv-cancel"
            await pilot.press("left")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "btn-srv-start"
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, ServerManagerModal)
            await pilot.press("escape")
            await pilot.pause()

            # GeneratedTokenModal is strictly read-only and pressing 'c' copies exact token without mutating it
            tok_sample = "AbCdEf123456_PZRw"
            app.push_screen(GeneratedTokenModal("es", tok_sample))
            await pilot.pause()
            assert isinstance(app.screen, GeneratedTokenModal)
            assert app.screen.focused is not None and app.screen.focused.id == "btn-close"
            await pilot.press("c")
            await pilot.pause()
            assert copied == [tok_sample]
            assert str(app.screen.query_one("#lbl-gen-token").content) == tok_sample
            await pilot.press("escape")
            await pilot.pause()

            # Start server -> [K] switches dynamically to "Conectados" and [R] is "Servidores activos" in Server Mode
            ok, _msg, gen_tok = mon.start_remote_server("127.0.0.1", free_port, True, "")
            assert ok and gen_tok
            app._update_labels_for_lang("es")
            await pilot.pause()
            assert "Clientes conectados" in str(app.query_one("#hk-k").render())
            assert app.query_one("#hk-r").disabled is False
            assert app.query_one("#hk-r").display is True
            assert "Servidores" in str(app.query_one("#hk-r").render())

            # Trigger 401 and valid 200 client hits
            fetch_remote_status("127.0.0.1", free_port, use_auth=True, token="bad")
            fetch_remote_status("127.0.0.1", free_port, use_auth=True, token=gen_tok)

            # [K] in Server mode opens ConnectedClientsModal (with Servidor + MAC columns) -> [J] opens ConnectionsHistoryModal
            await pilot.click("#hk-k")
            await pilot.pause()
            assert isinstance(app.screen, ConnectedClientsModal)
            clients_tbl = app.screen.query_one("#clients-table")
            col_labels = [str(col.label) for col in clients_tbl.columns.values()]
            assert any("Servidor" in lbl for lbl in col_labels)
            assert any("MAC" in lbl for lbl in col_labels)
            await pilot.click("#btn-conn-hist")
            await pilot.pause()
            assert isinstance(app.screen, ConnectionsHistoryModal)
            hist_modal = app.screen
            assert "tz" not in hist_modal._col_keys
            assert hist_modal.query_one("#conn-hist-table").row_count >= 3

            # [C] opens ClearConnectionsConfirmModal with safe default focus on Cancel (#btn-no)
            await pilot.click("#btn-conn-clear")
            await pilot.pause()
            assert isinstance(app.screen, ClearConnectionsConfirmModal)
            assert app.screen.focused is not None and app.screen.focused.id == "btn-no"

            # Confirm direct clear (no backup files created)
            await pilot.press("s")
            await pilot.pause()
            assert isinstance(app.screen, ConnectionsHistoryModal)
            assert "0 registros" in str(app.screen.query_one("#conn-hist-title").content)
            assert not list(mon.conn_logger.path.parent.glob("connections_history_*"))

    try:
        asyncio.run(_run())
    finally:
        mon.stop_remote_server()


def test_multi_server_instances_migration_and_conflicts(tmp_path: Path) -> None:
    import json
    import socket
    from netprobe.core.logging_csv import load_config
    from netprobe.core.remote import encrypt_token, fetch_remote_status

    # 1. Transparent migration from legacy single-server config
    key_path = tmp_path / ".netprobe.key"
    enc_tok = encrypt_token("legacy-secret-tok", key_path=key_path)
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps({
            "remote_server": {
                "enabled": True,
                "host": "127.0.0.1",
                "port": 18787,
                "use_auth": True,
                "token_enc": enc_tok,
            }
        }),
        encoding="utf-8",
    )
    loaded, _warnings = load_config(cfg_path)
    assert len(loaded["remote_servers"]) == 1
    assert loaded["remote_servers"][0]["id"] == "127.0.0.1:18787"
    assert loaded["remote_servers"][0]["token_enc"] == enc_tok
    assert loaded["remote_servers"][0]["enabled"] is True

    # 2. Two simultaneous independent server instances with isolated tokens
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1:
        s1.bind(("127.0.0.1", 0))
        p1 = int(s1.getsockname()[1])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2:
        s2.bind(("127.0.0.1", 0))
        p2 = int(s2.getsockname()[1])

    mon, _ = _make_monitor(tmp_path / "multi", config_overrides={"language": "es"})
    try:
        ok1, _m1, tok1 = mon.add_and_start_remote_server("127.0.0.1", p1, True, "", name="Loopback A")
        ok2, _m2, tok2 = mon.add_and_start_remote_server("127.0.0.1", p2, True, "", name="Loopback B")
        assert ok1 and tok1 and ok2 and tok2 and tok1 != tok2
        assert len(mon.remote_manager.running_servers()) == 2

        # Token isolation: tok1 works only on p1, tok2 works only on p2
        r1_ok, _, _, _ = fetch_remote_status("127.0.0.1", p1, use_auth=True, token=tok1)
        r1_bad, ek1, _, _ = fetch_remote_status("127.0.0.1", p1, use_auth=True, token=tok2)
        r2_ok, _, _, _ = fetch_remote_status("127.0.0.1", p2, use_auth=True, token=tok2)
        r2_bad, ek2, _, _ = fetch_remote_status("127.0.0.1", p2, use_auth=True, token=tok1)
        assert r1_ok is True and r1_bad is False and ek1 == "cli_err_auth"
        assert r2_ok is True and r2_bad is False and ek2 == "cli_err_auth"

        # 3. Validation checks: 0.0.0.0 rejected, internal conflict rejected, external OS bind conflict rejected
        ok_wild, msg_wild, _ = mon.add_and_start_remote_server("0.0.0.0", p1 + 10, False)
        assert ok_wild is False and "comodín" in msg_wild
        ok_dup, msg_dup, _ = mon.add_and_start_remote_server("127.0.0.1", p1, False)
        assert ok_dup is False and f"127.0.0.1:{p1}" in msg_dup

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ext_sock:
            ext_sock.bind(("127.0.0.1", 0))
            ext_sock.listen(1)
            ext_port = int(ext_sock.getsockname()[1])
            ok_os, _msg_os, _ = mon.add_and_start_remote_server("127.0.0.1", ext_port, False)
            assert ok_os is False

        # 4. Connected clients & ConnectionLogger include server ip:port; stop/start/remove one without affecting the other
        clients = mon.remote_manager.get_all_connected_clients()
        assert {c["server"] for c in clients} == {f"127.0.0.1:{p1}", f"127.0.0.1:{p2}"}
        entries = mon.conn_logger.read_entries(limit=50)
        assert any(e.get("server_addr") == f"127.0.0.1:{p1}" for e in entries)
        assert any(e.get("server_addr") == f"127.0.0.1:{p2}" for e in entries)

        mon.stop_remote_server_by_id(f"127.0.0.1:{p1}")
        assert [s.server_id for s in mon.remote_manager.running_servers()] == [f"127.0.0.1:{p2}"]
        ok_re, _ = mon.start_remote_server_by_id(f"127.0.0.1:{p1}")
        assert ok_re is True
        assert len(mon.remote_manager.running_servers()) == 2
        mon.remove_remote_server_by_id(f"127.0.0.1:{p1}")
        assert [s["id"] for s in mon.list_remote_servers()] == [f"127.0.0.1:{p2}"]
    finally:
        mon.remote_manager.stop_all()


def test_outage_source_ip_mac_traceability_and_server_edit_columns(tmp_path: Path) -> None:
    import csv
    import socket
    from netprobe.core.remote import fetch_remote_status
    from netprobe.models import CSV_HEADERS, NetworkInterface
    from netprobe.tui.modals import HistoryModal, ServerActionsModal, ServerConfigModal, ServerManagerModal

    # 1. CSV records source_ip and source_mac (and migrates 10-col -> 12-col cleanly)
    iface = NetworkInterface(name="Ethernet 2", ipv4="192.168.10.50", mac="AA:BB:CC:DD:EE:FF")
    mon, _ = _make_monitor(
        tmp_path / "trace",
        config_overrides={"language": "es", "interfaces": ["Ethernet 2"]},
        discover_fn=lambda: [iface],
    )
    mon.run_cycle()
    with mon.logger.path.open("r", newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    assert rows[0] == CSV_HEADERS
    assert "source_ip" in CSV_HEADERS and "source_mac" in CSV_HEADERS
    probe_rows = [r for r in rows[1:] if r[2] == "Ethernet 2"]
    assert probe_rows and probe_rows[0][3] == "192.168.10.50" and probe_rows[0][4] == "AA:BB:CC:DD:EE:FF"

    # 2. Edit active server preserving token when left empty, and separated 6 columns in ServerManagerModal
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1:
        s1.bind(("127.0.0.1", 0))
        p1 = int(s1.getsockname()[1])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2:
        s2.bind(("127.0.0.1", 0))
        p2 = int(s2.getsockname()[1])

    ok, _msg, orig_tok = mon.add_and_start_remote_server("127.0.0.1", p1, True, "", name="Loopback")
    assert ok and orig_tok
    ok_edit, _msg_e, gen_e = mon.edit_remote_server_by_id(f"127.0.0.1:{p1}", "127.0.0.1", p2, True, "", name="Loopback")
    assert ok_edit is True and gen_e == ""
    ok_fetch, _, _, _ = fetch_remote_status("127.0.0.1", p2, use_auth=True, token=orig_tok)
    assert ok_fetch is True

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.press("h")
            await pilot.pause()
            assert isinstance(app.screen, HistoryModal)
            hist_cols = [str(c.label) for c in app.screen.query_one("#history-table").columns.values()]
            assert any("IP origen" in lbl for lbl in hist_cols)
            await pilot.press("escape")
            await pilot.pause()

            await pilot.press("r")
            await pilot.pause()
            assert isinstance(app.screen, ServerManagerModal)
            mgr_cols = [str(c.label).strip() for c in app.screen.query_one("#srv-mgr-table").columns.values()]
            assert len(mgr_cols) == 6
            assert mgr_cols[:5] == ["Interfaz", "IP", "MAC", "Puerto", "Auth"]

            # Pressing Enter on the table row opens compact ServerActionsModal with focus on Editar (#act-srv-edit)
            app.screen.query_one("#srv-mgr-table").focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, ServerActionsModal)
            assert app.screen.focused is not None and app.screen.focused.id == "act-srv-edit"

            # ↑/↓ navigates the 3 options cleanly
            await pilot.press("down")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "act-srv-toggle"
            await pilot.press("up")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "act-srv-edit"

            # Pressing Enter on Editar opens ServerConfigModal without stopping the server
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, ServerConfigModal)
            assert app.screen.query_one("#inp-srv-port").value == str(p2)
            assert "conservar" in app.screen.query_one("#inp-srv-token").placeholder
            assert len(mon.remote_manager.running_servers()) == 1
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, ServerManagerModal)
            await pilot.press("escape")
            await pilot.pause()

    try:
        asyncio.run(_run())
    finally:
        mon.remote_manager.stop_all()


def test_connected_clients_drilldown_and_filtered_clear(tmp_path: Path) -> None:
    import socket
    from netprobe.core.remote import fetch_remote_status
    from netprobe.tui.modals import (
        ClearConnectionsConfirmModal,
        ConnectedClientsModal,
        ConnectionsHistoryModal,
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1:
        s1.bind(("127.0.0.1", 0))
        p1 = int(s1.getsockname()[1])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2:
        s2.bind(("127.0.0.1", 0))
        p2 = int(s2.getsockname()[1])

    mon, _ = _make_monitor(tmp_path / "drill", config_overrides={"language": "es"})
    ok1, _, tok1 = mon.add_and_start_remote_server("127.0.0.1", p1, True, "", name="Loopback 1")
    ok2, _, tok2 = mon.add_and_start_remote_server("127.0.0.1", p2, True, "", name="Loopback 2")
    assert ok1 and ok2 and tok1 and tok2

    fetch_remote_status("127.0.0.1", p1, use_auth=True, token=tok1)
    fetch_remote_status("127.0.0.1", p2, use_auth=True, token=tok2)

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.click("#hk-k")
            await pilot.pause()
            assert isinstance(app.screen, ConnectedClientsModal)
            cols = [str(c.label).strip() for c in app.screen.query_one("#clients-table").columns.values()]
            assert cols[:4] == ["Servidor (IP:Puerto)", "Cliente (IP)", "MAC Cliente", "Peticiones HTTP"]

            # Pressing Enter on the first row drills down into filtered Connection History
            tbl = app.screen.query_one("#clients-table")
            tbl.focus()
            await pilot.pause()
            selected_srv = app.screen._row_servers[0]
            other_srv = f"127.0.0.1:{p1}" if selected_srv != f"127.0.0.1:{p1}" else f"127.0.0.1:{p2}"
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, ConnectionsHistoryModal)
            assert app.screen.server_filter == selected_srv
            assert selected_srv in str(app.screen.query_one("#conn-hist-title").content)
            # Verify atomic JSONL fields on disk (server_ip, server_port, server_addr, client_ip, client_mac)
            import json
            raw_lines = [json.loads(ln) for ln in mon.conn_logger.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            cli_ev = next(r for r in raw_lines if r["event"] == "CLIENT_CONNECTED")
            assert cli_ev["server_ip"] == "127.0.0.1"
            assert cli_ev["server_port"] in (str(p1), str(p2))
            assert cli_ev["client_ip"] == "127.0.0.1"
            assert "(" not in cli_ev["client_ip"]

            # Filtered view hides Servidor and separates IP Cliente + MAC
            hist_cols = [str(c.label).strip() for c in app.screen.query_one("#conn-hist-table").columns.values()]
            assert hist_cols == ["Fecha", "Hora", "Rol / Evento", "IP Cliente", "MAC", "Detalle"]

            # [C] Clear in filtered view removes only selected_srv records, preserving other_srv
            await pilot.press("c")
            await pilot.pause()
            assert isinstance(app.screen, ClearConnectionsConfirmModal)
            await pilot.press("s")
            await pilot.pause()
            assert isinstance(app.screen, ConnectionsHistoryModal)
            assert mon.conn_logger.count_entries(server_filter=selected_srv) == 0
            assert mon.conn_logger.count_entries(server_filter=other_srv) >= 2

            # Return to ConnectedClientsModal and open Full History ([J]) -> condensed Servidor + Cliente / Origen
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, ConnectedClientsModal)
            await pilot.click("#btn-conn-hist")
            await pilot.pause()
            assert isinstance(app.screen, ConnectionsHistoryModal)
            assert app.screen.server_filter is None
            total_cols = [str(c.label).strip() for c in app.screen.query_one("#conn-hist-table").columns.values()]
            assert total_cols == ["Fecha", "Hora", "Rol / Evento", "Servidor", "Cliente / Origen", "Detalle"]

    try:
        asyncio.run(_run())
    finally:
        mon.remote_manager.stop_all()


def test_loading_modal_non_stacking_and_reconnect_cancel(tmp_path: Path) -> None:
    from textual.widgets import LoadingIndicator
    from netprobe.tui.modals import LoadingModal
    from netprobe.tui.textual_app import RemoteSnapshotUpdated

    mon, _ = _make_monitor(tmp_path / "load", config_overrides={"language": "es"})

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.pause()

            # Non-stacking: repeated show_loading updates the existing modal message
            m1 = app.show_loading("Cargando 1...")
            await pilot.pause()
            assert isinstance(app.screen, LoadingModal)
            assert app.screen.query_one("#loading-spinner", LoadingIndicator) is not None
            assert str(app.screen.query_one("#loading-message").content) == "Cargando 1..."

            m2 = app.show_loading("Cargando 2...")
            await pilot.pause()
            assert m2 is m1
            assert str(app.screen.query_one("#loading-message").content) == "Cargando 2..."

            app.hide_loading()
            await pilot.pause()
            assert not isinstance(app.screen, LoadingModal)

            # Active remote connection interrupted -> shows cancellable reconnecting modal; Esc returns to Local view
            r_key = ("127.0.0.1", 19999)
            app._active_remote_key = r_key
            app.post_message(RemoteSnapshotUpdated({r_key: (False, None)}))
            await pilot.pause()
            assert isinstance(app.screen, LoadingModal)
            assert "Reconectando" in str(app.screen.query_one("#loading-message").content)

            await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, LoadingModal)
            assert app._view_remote is False

    asyncio.run(_run())


def test_run_mode_switch_preserves_servers_with_safe_confirm(tmp_path: Path) -> None:
    import socket
    from netprobe.tui.modals import LoadingModal, RunModeModal, ServerManagerModal, StopServersConfirmModal

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1:
        s1.bind(("127.0.0.1", 0))
        p1 = int(s1.getsockname()[1])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2:
        s2.bind(("127.0.0.1", 0))
        p2 = int(s2.getsockname()[1])

    mon, _ = _make_monitor(tmp_path / "runmode", config_overrides={"language": "es"})
    ok1, _, _ = mon.add_and_start_remote_server("127.0.0.1", p1, True, "", name="Loopback 1")
    ok2, _, _ = mon.add_and_start_remote_server("127.0.0.1", p2, True, "", name="Loopback 2")
    assert ok1 and ok2
    saved_tokens = [s["token_enc"] for s in mon.config["remote_servers"]]

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.pause()
            assert app._is_server_mode() is True

            # Switching Server -> Client with 2 active servers shows safe confirmation focused on No
            await pilot.press("s")
            await pilot.pause()
            assert isinstance(app.screen, RunModeModal)
            await pilot.click("#btn-mode-client")
            await pilot.pause()
            assert isinstance(app.screen, StopServersConfirmModal)
            assert app.screen.focused is not None and app.screen.focused.id == "btn-no"
            assert "Actualmente hay 2 interfaz(ces) en modo servidor" in str(app.screen.query_one(".modal-body-text").content)

            # Pressing Enter on No cancels and keeps both servers running
            await pilot.press("enter")
            await pilot.pause()
            assert len(mon.remote_manager.running_servers()) == 2
            assert app._is_server_mode() is True

            # Confirming stops all servers cleanly while preserving saved configs & encrypted tokens
            await pilot.press("s")
            await pilot.pause()
            await pilot.click("#btn-mode-client")
            await pilot.pause()
            assert isinstance(app.screen, StopServersConfirmModal)
            await pilot.click("#btn-yes")
            for _ in range(30):
                await pilot.pause(0.05)
                if not isinstance(app.screen, LoadingModal):
                    break
            assert len(mon.remote_manager.running_servers()) == 0
            assert app._is_server_mode() is False
            assert len(mon.config["remote_servers"]) == 2
            assert [s["token_enc"] for s in mon.config["remote_servers"]] == saved_tokens

            # Switching back to Server Mode restores [R] Servidores activos with both saved servers intact
            await pilot.press("s")
            await pilot.pause()
            await pilot.click("#btn-mode-server")
            await pilot.pause()
            assert app._is_server_mode() is True
            await pilot.press("r")
            await pilot.pause()
            assert isinstance(app.screen, ServerManagerModal)
            assert app.screen.query_one("#srv-mgr-table").row_count == 2
            await pilot.press("escape")
            await pilot.pause()

            # Verify footer ⓘ icons are vertically aligned per column in vertical-fill 4-col layout (3·3·3·2)
            col0_offsets = [str(app.query_one(f"#hk-{a}").label).index("ⓘ") for a in ("t", "b", "i")]
            col1_offsets = [str(app.query_one(f"#hk-{a}").label).index("ⓘ") for a in ("p", "s")]
            col2_offsets = [str(app.query_one(f"#hk-{a}").label).index("ⓘ") for a in ("k", "r")]
            assert len(set(col0_offsets)) == 1
            assert len(set(col1_offsets)) == 1
            assert len(set(col2_offsets)) == 1
            assert "¿VPN activa?" in str(app.query_one("#hk-p").label)

    try:
        asyncio.run(_run())
    finally:
        mon.remote_manager.stop_all()


def test_nonblocking_server_boot_live_counters_and_failed_log(tmp_path: Path) -> None:
    import socket
    import time
    from netprobe.core.remote import encrypt_token
    from netprobe.tui.modals import ServerManagerModal

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_free:
        s_free.bind(("127.0.0.1", 0))
        p_free = int(s_free.getsockname()[1])

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_busy:
        s_busy.bind(("127.0.0.1", 0))
        s_busy.listen(1)
        p_busy = int(s_busy.getsockname()[1])

        key_path = tmp_path / ".netprobe.key"
        tok_enc = encrypt_token("tok-1234", key_path=key_path)
        t0 = time.monotonic()
        mon, _ = _make_monitor(
            tmp_path,
            config_overrides={
                "language": "es",
                "execution_mode": "server",
                "remote_servers": [
                    {"id": f"127.0.0.1:{p_free}", "name": "Loopback OK", "host": "127.0.0.1", "port": p_free, "use_auth": True, "token_enc": tok_enc, "enabled": True},
                    {"id": f"127.0.0.1:{p_busy}", "name": "Loopback Busy", "host": "127.0.0.1", "port": p_busy, "use_auth": True, "token_enc": tok_enc, "enabled": True},
                ],
            },
        )
        boot_elapsed = time.monotonic() - t0
        assert boot_elapsed < 0.5  # Instant non-blocking init

        # Wait for background startup threads to settle (<= 2.5s)
        for _ in range(50):
            active, starting, failed = mon.get_server_status_counts()
            if starting == 0 and active == 1 and failed == 1:
                break
            time.sleep(0.05)

        assert mon.get_server_status_counts() == (1, 0, 1)
        entries = mon.conn_logger.read_entries(limit=20)
        fail_ev = next((e for e in entries if e["event"] == "SERVER_START_FAILED"), None)
        assert fail_ev is not None
        assert fail_ev["server_ip"] == "127.0.0.1"
        assert fail_ev["server_port"] == str(p_busy)
        assert fail_ev["detail"]

        async def _run() -> None:
            app = NetprobeApp(mon, auto_start_worker=False)
            async with app.run_test(size=(130, 34)) as pilot:
                await pilot.pause()
                assert "Servidores activos" in str(app.query_one("#hk-r").render())
                assert "(" not in str(app.query_one("#hk-r").render())
                assert "Clientes conectados" in str(app.query_one("#hk-k").render())
                # Verify live system clock + TZ format and SERVIDORES header badge
                import io, re
                from rich.console import Console
                buf_hdr = io.StringIO()
                Console(file=buf_hdr, width=124, force_terminal=False).print(app._build_diag_bar())
                assert "SERVIDORES: 1 ACTIVO, 1 FALLIDO" in buf_hdr.getvalue()
                assert re.search(r"\d{2}:\d{2}:\d{2} \(UTC[+-]\d{2}:\d{2}\)", buf_hdr.getvalue())
                assert re.search(r"\d{2}:\d{2}:\d{2} \(UTC[+-]\d{2}:\d{2}\)", app._build_compact_header().plain)
                await pilot.press("r")
                await pilot.pause()
                assert isinstance(app.screen, ServerManagerModal)
                assert "(1 activo, 1 fallido)" in str(app.screen.query_one("#srv-mgr-title").content)
                tbl = app.screen.query_one("#srv-mgr-table")
                statuses = [str(tbl.get_row_at(r)[5]) for r in range(tbl.row_count)]
                assert "[ACTIVO]" in statuses and "[FALLIDO]" in statuses

        try:
            asyncio.run(_run())
        finally:
            mon.remote_manager.stop_all()


def test_client_auto_switch_and_local_alarm_precedence(tmp_path: Path) -> None:
    from netprobe.tui.textual_app import RemoteSnapshotUpdated

    # Client has sound alert ON, visual alert ON, events mode; remote server snap has them OFF/muted
    mon, audio = _make_monitor(
        tmp_path / "cli_alert",
        config_overrides={
            "language": "es",
            "execution_mode": "client",
            "audio_enabled": True,
            "visual_mode": True,
            "alarm_mode": "events",
        },
    )
    k1 = ("10.0.0.10", 8787)
    k2 = ("10.0.0.20", 8788)

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.pause()
            # 1) Remote k2 reports critical outage while remote's own audio/visual are False ->
            # client auto-switches to k2, fires local sound alert, and shows local red banner
            down_snap = dict(mon.get_snapshot())
            down_snap["internet_status"] = "DOWN"
            down_snap["audio_enabled"] = False
            down_snap["visual_mode"] = False
            down_snap["flash"] = None
            ok_snap = dict(mon.get_snapshot())
            ok_snap["internet_status"] = "UP"

            app.post_message(RemoteSnapshotUpdated({k1: (True, ok_snap), k2: (True, down_snap)}))
            await pilot.pause()
            assert app._active_remote_key == k2
            assert ("INTERNET_DOWN", False) in audio.events
            assert app.query_one("#shell-header").has_class("alert-down")

            # 2) Client muted locally -> even if remote has audio_enabled=True and goes server_down, no sound
            audio.events.clear()
            mon.toggle_audio()  # now False
            app._snap = mon.get_snapshot()
            app._active_remote_key = None
            app.post_message(RemoteSnapshotUpdated({k1: (False, None)}))
            await pilot.pause()
            assert app._active_remote_key == k1
            assert audio.events == []
            assert "SERVIDOR CAÍDO — 10.0.0.10:8787 no responde" in str(app.query_one("#header-alert-text").content)

    asyncio.run(_run())


def test_targets_modal_actions_edit_and_delete(tmp_path: Path) -> None:
    from netprobe.tui.modals import DeleteTargetConfirmModal, TargetActionsModal, TargetsModal

    mon, _ = _make_monitor(
        tmp_path / "targets_flow",
        config_overrides={
            "language": "es",
            "check_dns_resolution": True,
            "custom_sites": [
                {
                    "name": "API Local",
                    "host": "10.1.1.5",
                    "port": 8080,
                    "method": "tcp",
                    "mute_when_internet_down": False,
                    "interfaces": [],
                }
            ],
        },
    )

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.pause()
            await pilot.click("#hk-t")
            await pilot.pause()
            assert isinstance(app.screen, TargetsModal)
            assert app.screen.focused is not None and app.screen.focused.id == "btn-tgt-back"
            tbl = app.screen.query_one("#targets-table")
            assert tbl.row_count == 1 + len(mon.config["internet_references"]) + 1

            # Move to table row 0 ("API Local"), press Enter -> TargetActionsModal opens with safe focus on Edit
            tbl.focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, TargetActionsModal)
            assert app.screen.focused is not None and app.screen.focused.id == "act-tgt-edit"

            # Esc closes TargetActionsModal and returns to TargetsModal at same row
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, TargetsModal)
            assert app.screen.query_one("#targets-table").cursor_row == 0

            # Re-open TargetActionsModal -> down -> Delete -> DeleteTargetConfirmModal (safe focus on Cancel) -> Yes
            await pilot.press("enter")
            await pilot.pause()
            await pilot.press("down", "enter")
            await pilot.pause()
            assert isinstance(app.screen, DeleteTargetConfirmModal)
            assert app.screen.focused is not None and app.screen.focused.id == "btn-cancel"
            await pilot.click("#btn-yes")
            await pilot.pause()
            assert isinstance(app.screen, TargetsModal)
            assert len(mon.config["custom_sites"]) == 0

            # Also allow deleting System DNS from TargetsModal (and keep it deleted)
            tbl = app.screen.query_one("#targets-table")
            last_row = tbl.row_count - 1
            tbl.move_cursor(row=last_row)
            tbl.focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, TargetActionsModal)
            await pilot.press("down", "enter")
            await pilot.pause()
            assert isinstance(app.screen, DeleteTargetConfirmModal)
            await pilot.click("#btn-yes")
            await pilot.pause()
            assert mon.config["check_dns_resolution"] is False
            assert app.screen.query_one("#targets-table").row_count == len(mon.config["internet_references"])

    asyncio.run(_run())


def test_remote_client_label_and_down_header(tmp_path: Path) -> None:
    import io, socket
    from rich.console import Console
    from netprobe.tui.modals import ClientConnectModal
    from netprobe.tui.textual_app import RemoteSnapshotUpdated

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp_s:
        tmp_s.bind(("127.0.0.1", 0))
        free_port = int(tmp_s.getsockname()[1])

    srv_mon, _ = _make_monitor(tmp_path / "srv_lbl", config_overrides={"language": "es"})
    srv_mon.run_cycle()
    ok, _msg, _tok = srv_mon.start_remote_server("127.0.0.1", free_port, False, "")
    assert ok and srv_mon.remote_server is not None
    srv_port = srv_mon.remote_server.port

    cli_mon, _ = _make_monitor(tmp_path / "cli_lbl", config_overrides={"language": "es", "execution_mode": "client"})

    async def _run() -> None:
        app = NetprobeApp(cli_mon, auto_start_worker=False)
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.click("#hk-k")
            await pilot.pause()
            assert isinstance(app.screen, ClientConnectModal)
            await pilot.click("#inp-cli-host")
            app.screen.query_one("#inp-cli-host").value = "127.0.0.1"
            app.screen.query_one("#inp-cli-port").value = str(srv_port)
            app.screen.query_one("#inp-cli-name").value = "Oficina"
            await pilot.click("#chk-cli-auth")
            await pilot.click("#btn-cli-conn")
            for _ in range(30):
                await pilot.pause(0.1)
                if not isinstance(app.screen, ClientConnectModal):
                    break
            assert cli_mon.get_remote_client_name("127.0.0.1", srv_port) == "Oficina"

            # Remote goes down -> main header shows CAÍDA EN REMOTO: Oficina (127.0.0.1:port)
            app.post_message(RemoteSnapshotUpdated({("127.0.0.1", srv_port): (False, None)}))
            await pilot.pause()
            buf = io.StringIO()
            Console(file=buf, width=160, force_terminal=False).print(app._build_diag_bar())
            assert f"CAÍDA EN REMOTO: Oficina (127.0.0.1:{srv_port})" in buf.getvalue()

    try:
        asyncio.run(_run())
    finally:
        srv_mon.stop_remote_server()


def test_installer_backup_path_and_clean_uninstall(tmp_path: Path) -> None:
    from datetime import datetime
    from netprobe.core.installer import (
        add_to_path_string,
        get_install_status,
        install_netprobe,
        remove_from_path_string,
        uninstall_netprobe,
    )

    # 1) PATH string manipulation: preserves %USERPROFILE% and avoids duplicates
    raw = r"%USERPROFILE%\bin;C:\Tools"
    p1, added1 = add_to_path_string(raw, r"C:\Users\me\AppData\Local\Netprobe\bin", sep=";", case_insensitive=True)
    assert added1 is True
    assert r"%USERPROFILE%\bin" in p1
    p2, added2 = add_to_path_string(p1, "c:\\users\\me\\appdata\\local\\netprobe\\bin\\", sep=";", case_insensitive=True)
    assert added2 is False and p2 == p1
    p3, removed = remove_from_path_string(p1, r"C:\Users\me\AppData\Local\Netprobe\bin", sep=";", case_insensitive=True)
    assert removed is True and p3 == raw

    # 2) Install -> backup to releases/v1.4.0 -> timestamped backup -> clean uninstall preserving data/
    src_dir = tmp_path / "downloads" / "netprobe"
    (src_dir / "netprobe").mkdir(parents=True)
    (src_dir / "netprobe" / "__init__.py").write_text("# netprobe", encoding="utf-8")
    (src_dir / "requirements.txt").write_text("textual>=0.80.0\n", encoding="utf-8")

    inst_dir = tmp_path / "AppData" / "Local" / "Netprobe"
    (inst_dir / "netprobe").mkdir(parents=True)
    (inst_dir / ".netprobe_version").write_text("1.4.0", encoding="utf-8")
    (inst_dir / "data").mkdir(parents=True)
    hist_file = inst_dir / "data" / "connections_history.jsonl"
    hist_file.write_text('{"event":"TEST"}\n', encoding="utf-8")
    cfg_file = inst_dir / "data" / "config.json"
    cfg_file.write_text('{"language":"es"}\n', encoding="utf-8")

    st_before = get_install_status(base_dir=src_dir, install_dir=inst_dir, home=tmp_path)
    assert st_before["mode"] == "portable"
    assert st_before["installed"] is True
    assert st_before["installed_version"] == "1.4.0"

    res1 = install_netprobe(source_dir=src_dir, install_dir=inst_dir, home=tmp_path, create_venv=False, modify_path=False)
    assert res1["ok"] is True
    assert (inst_dir / "releases" / "v1.4.0").is_dir()
    assert (src_dir / "netprobe" / "__init__.py").is_file()  # source copied, not moved
    assert hist_file.read_text(encoding="utf-8") == '{"event":"TEST"}\n'
    assert cfg_file.read_text(encoding="utf-8") == '{"language":"es"}\n'

    # Second replacement with same old version creates timestamped releases/v1.6.0_YYYYMMDD_HHMMSS
    fixed_dt = datetime(2026, 12, 26, 10, 30, 0)
    res2 = install_netprobe(
        source_dir=src_dir,
        install_dir=inst_dir,
        home=tmp_path,
        create_venv=False,
        modify_path=False,
        now_fn=lambda: fixed_dt,
    )
    from netprobe.models import VERSION
    assert Path(res2["backup_dir"]).name == f"v{VERSION}"
    res3 = install_netprobe(
        source_dir=src_dir,
        install_dir=inst_dir,
        home=tmp_path,
        create_venv=False,
        modify_path=False,
        now_fn=lambda: fixed_dt,
    )
    assert Path(res3["backup_dir"]).name == f"v{VERSION}_20261226_103000"

    # Clean uninstall removes program files & launcher but strictly preserves data/
    u_res = uninstall_netprobe(install_dir=inst_dir, home=tmp_path, modify_path=False)
    assert u_res["ok"] is True
    assert not (inst_dir / "netprobe").exists()
    assert hist_file.is_file()
    assert cfg_file.is_file()


def test_tui_portable_install_hotkey_and_credits_uninstall(tmp_path: Path) -> None:
    from netprobe.tui.modals import CreditsModal, InstallConfirmModal

    mon, _ = _make_monitor(tmp_path / "tui_inst", config_overrides={"language": "es"})

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.pause()
            # Portable mode shows [N] Instalar right before [Q] Salir
            btn_n = app.query_one("#hk-n")
            assert "Instalar" in str(btn_n.label)
            await pilot.click("#hk-n")
            await pilot.pause()
            assert isinstance(app.screen, InstallConfirmModal)
            assert app.screen.focused is not None and app.screen.focused.id == "btn-cancel"
            await pilot.press("escape")
            await pilot.pause()

            # CreditsModal in installed mode shows Uninstall button while keeping safe focus on Back
            app.push_screen(
                CreditsModal(
                    "es",
                    install_status={"mode": "installed", "install_dir": "C:/Users/test/AppData/Local/Netprobe", "path_registered": True},
                )
            )
            await pilot.pause()
            assert isinstance(app.screen, CreditsModal)
            assert app.screen.focused is not None and app.screen.focused.id == "btn-close"
            assert app.screen.query_one("#btn-uninstall") is not None

    asyncio.run(_run())


def test_cli_install_status_flag(capsys: Any) -> None:
    from netprobe.cli import main

    rc = main(["--install-status"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "mode:" in out and "install_dir:" in out and "data_dir:" in out


def test_legacy_runtime_data_migration_to_data_dir(tmp_path: Path) -> None:
    from netprobe.core.installer import migrate_legacy_runtime_data

    base = tmp_path / "portable_root"
    base.mkdir()
    (base / "config.json").write_text('{"language":"es"}', encoding="utf-8")
    (base / ".netprobe.key").write_text("secret-key", encoding="utf-8")
    (base / "logs").mkdir()
    (base / "logs" / "outages.csv").write_text("header\nrow1\n", encoding="utf-8")
    (base / "logs" / "connections_history.jsonl").write_text('{"event":"OK"}\n', encoding="utf-8")

    data_dir = base / "data"
    warns = migrate_legacy_runtime_data(base, data_dir)
    assert warns == []
    assert not (base / "config.json").exists()
    assert not (base / ".netprobe.key").exists()
    assert not (base / "logs").exists()
    assert (data_dir / "config.json").read_text(encoding="utf-8") == '{"language":"es"}'
    assert (data_dir / ".netprobe.key").read_text(encoding="utf-8") == "secret-key"
    assert (data_dir / "logs" / "outages.csv").read_text(encoding="utf-8") == "header\nrow1\n"
    assert (data_dir / "logs" / "connections_history.jsonl").read_text(encoding="utf-8") == '{"event":"OK"}\n'

    # Must not overwrite newer files already present in data/
    (base / "config.json").write_text('{"language":"en"}', encoding="utf-8")
    migrate_legacy_runtime_data(base, data_dir)
    assert (data_dir / "config.json").read_text(encoding="utf-8") == '{"language":"es"}'


def test_daemon_pid_cleanup_ipc_and_antiloop(tmp_path: Path) -> None:
    from netprobe.core.daemon import (
        DaemonOutageWatcher,
        NetprobeDaemon,
        cleanup_stale_daemon_files,
        ipc_request,
        write_daemon_files,
    )

    data_dir = tmp_path / "data"
    # 1) Stale PID & daemon.json are cleaned up safely when process is dead
    write_daemon_files(data_dir, pid=999999, port=59999, token="stale-tok")
    assert (data_dir / "netprobe.pid").is_file()
    assert cleanup_stale_daemon_files(data_dir) is None
    assert not (data_dir / "netprobe.pid").exists()
    assert not (data_dir / "daemon.json").exists()

    # 2) Live NetprobeDaemon IPC: ping, get_state, attach_ui, detach_ui, unauthorized rejection, stop_daemon
    mon, _ = _make_monitor(tmp_path / "daemon_mon", config_overrides={"language": "es"})
    mon.run_cycle()
    reopen_calls: list[int] = []
    daemon = NetprobeDaemon(mon, data_dir, on_alert_reopen=lambda: reopen_calls.append(1))
    daemon.start()
    try:
        assert (data_dir / "netprobe.pid").is_file()
        assert (data_dir / "daemon.json").is_file()
        assert cleanup_stale_daemon_files(data_dir) is not None

        unauth = ipc_request(daemon.port, "wrong-token", "ping")
        assert unauth["ok"] is False

        st_resp = ipc_request(daemon.port, daemon.token, "get_state")
        assert st_resp["ok"] is True and st_resp["ui_attached"] is False

        att = ipc_request(daemon.port, daemon.token, "attach_ui")
        assert att["ok"] is True and daemon.ui_attached is True

        det = ipc_request(daemon.port, daemon.token, "detach_ui")
        assert det["ok"] is True and daemon.ui_attached is False
    finally:
        ipc_request(daemon.port, daemon.token, "stop_daemon")
        daemon.stop()

    assert not (data_dir / "netprobe.pid").exists()
    assert not (data_dir / "daemon.json").exists()

    # 3) Anti-loop watcher fires at most once per outage episode and resets on recovery
    watcher = DaemonOutageWatcher()
    down_snap = {"internet_status": "DOWN", "dns_alert": False, "interfaces": [], "custom_sites": []}
    up_snap = {"internet_status": "UP", "dns_alert": False, "interfaces": [], "custom_sites": []}
    assert watcher.evaluate(down_snap, ui_attached=False) is True
    assert watcher.evaluate(down_snap, ui_attached=False) is False  # same outage -> no loop
    assert watcher.evaluate(up_snap, ui_attached=False) is False    # recovered -> resets
    assert watcher.evaluate(down_snap, ui_attached=False) is True   # new outage -> fires again


def test_tui_background_and_daemon_quit_modals(tmp_path: Path) -> None:
    from netprobe.tui.modals import BackgroundConfirmModal, DaemonQuitModal

    mon, _ = _make_monitor(tmp_path / "bg_tui", config_overrides={"language": "es"})

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.pause()
            # [G] opens BackgroundConfirmModal with safe focus on Cancel
            assert "Segundo plano" in str(app.query_one("#hk-g").label)
            await pilot.click("#hk-g")
            await pilot.pause()
            assert isinstance(app.screen, BackgroundConfirmModal)
            assert app.screen.focused is not None and app.screen.focused.id == "btn-cancel"
            await pilot.press("escape")
            await pilot.pause()

            # Simulate daemon-attached client -> [Q] opens DaemonQuitModal (safe focus on Return to background)
            app._is_daemon_client = True
            await pilot.press("q")
            await pilot.pause()
            assert isinstance(app.screen, DaemonQuitModal)
            assert app.screen.focused is not None and app.screen.focused.id == "dq-bg"
            await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, DaemonQuitModal)

    asyncio.run(_run())
