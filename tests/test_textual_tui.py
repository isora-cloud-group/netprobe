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
            first_row_target = tbl.get_row_at(0)[4]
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
            await pilot.click("#hk-a")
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

            # Edit existing service via [E] -> EditPickerModal -> HostFormModal -> Guardar
            await pilot.click("#hk-e")
            await pilot.pause()
            await pilot.click("#btn-pick")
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
            assert "Agregar Host" in str(app.query_one("#hk-a").render())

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
            assert "Add Host" in str(app.query_one("#hk-a").render())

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
            btn_a = app.query_one("#hk-a")
            btn_l = app.query_one("#hk-l")
            assert "ⓘ" in str(btn_a.render())
            assert "ⓘ" in str(app.query_one("#hk-e").render())
            assert "ⓘ" in str(app.query_one("#hk-d").render())
            assert "ⓘ" in str(btn_b.render())
            assert "ⓘ" not in str(btn_l.render())
            assert "ⓘ" not in str(app.query_one("#hk-q").render())
            assert btn_b.tooltip and "Continuidad" in str(btn_b.tooltip)
            assert btn_a.tooltip and "Servicio" in str(btn_a.tooltip)
            await pilot.click("#hk-l")
            await pilot.pause()
            assert btn_b.tooltip and "Continuity" in str(btn_b.tooltip)
            assert btn_a.tooltip and "Service" in str(btn_a.tooltip)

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
    from netprobe.tui.modals import RemoveHostModal

    async def _run() -> None:
        mon, _audio = _make_monitor(tmp_path, config_overrides={"language": "es"})
        initial_refs = len(mon.config["internet_references"])
        assert initial_refs == 3
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.click("#hk-d")
            await pilot.pause()
            assert isinstance(app.screen, RemoveHostModal)
            modal = app.screen
            assert str(modal.query_one(".modal-title").content) == "Eliminar sitio"
            assert modal.query_one("#rm-table").row_count == initial_refs

            # Delete first Internet reference (Quad9)
            await pilot.click("#btn-del")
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
