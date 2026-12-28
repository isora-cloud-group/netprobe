"""Tests for v1.6.0 user-space installer, Client/Server mode, and Textual TUI / mouse support."""

from __future__ import annotations

import asyncio
import copy
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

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
        mon, _audio = _make_monitor(tmp_path, config_overrides={"language": "es"})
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
        mon, _audio = _make_monitor(tmp_path, config_overrides={"language": "es"})
        mon.logger.record("OK 12 ms", "Google", "", interface="Ethernet 2", mode="Directa", protocol="TCP", host="8.8.8.8", port="443")
        mon.logger.record("FAIL (no response)", "Alpha", "", interface="Ethernet 2", mode="VPN", protocol="TCP", host="1.1.1.1", port="443")

        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 36)) as pilot:
            await pilot.click("#hk-h")
            await pilot.pause()
            assert isinstance(app.screen, HistoryModal)
            modal = app.screen
            tbl = modal.query_one("#history-table")
            deadline = time.monotonic() + 5.0
            while tbl.row_count != 2 and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
                await pilot.pause()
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
        mon, _audio = _make_monitor(tmp_path, config_overrides={"language": "es"})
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

            # Pressing Enter while focused on Interfaces button opens ActiveInterfacesModal (does NOT save prematurely)
            app.screen.query_one("#btn-ifaces").focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, ActiveInterfacesModal)
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, HostFormModal)

            # Focusing Save button and pressing Enter saves the form
            app.screen.query_one("#btn-save").focus()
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
            assert "CAÍDA DE RED: 2/2 INTERFACES CAÍDAS (Ethernet 2, Wi-Fi)" in str(app.query_one("#header-alert-text").render())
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
            assert "CAÍDA DE SERVICIO: Example" in alert_txt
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
            assert "CAÍDA DE INTERFAZ:" in str(app.query_one("#header-alert-text").render())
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
            assert "INTERFACE DOWN:" in str(app.query_one("#header-alert-text").render())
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
            assert "Organización" in rendered
            assert "Isora Cloud Group" in rendered
            assert '"A problemas concretos, soluciones directas."' in rendered
            assert "Fundadora" in rendered
            assert "Sandra Gabriela Puerto Torres" in rendered
            assert "LinkedIn  |  Website" in rendered
            assert "Apache-2.0" not in rendered
            assert "https://sandrapuerto.com" not in rendered
            org_links = [
                w.content for w in modal.query(".credits-line")
                if hasattr(w.content, "spans") and any("https://isora.com.co" in str(sp.style) for sp in w.content.spans)
            ]
            assert len(org_links) == 1
            founder_links = [
                w.content for w in modal.query(".credits-line")
                if hasattr(w.content, "spans")
                and any("https://www.linkedin.com/in/sandra-puerto" in str(sp.style) for sp in w.content.spans)
                and any("https://sandrapuerto.com" in str(sp.style) for sp in w.content.spans)
            ]
            assert len(founder_links) == 1

            footer_txt = app._footer_renderable("es", 120)
            assert footer_txt.plain == "Isora Cloud Group (ICG) | Website"
            assert "Sandra Puerto" not in footer_txt.plain
            assert "Sandra Gabriela Puerto Torres" not in footer_txt.plain
            assert "©" not in footer_txt.plain
            assert "Apache-2.0" not in footer_txt.plain
            assert "LinkedIn" not in footer_txt.plain
            assert any("https://isora.com.co" in str(sp.style) for sp in footer_txt.spans)
            assert not any("https://sandrapuerto.com" in str(sp.style) for sp in footer_txt.spans)

            compact_footer_txt = app.query_one("#compact-author").content
            assert hasattr(compact_footer_txt, "plain")
            assert compact_footer_txt.plain == "Isora Cloud Group (ICG) | Website"
            assert any("https://isora.com.co" in str(sp.style) for sp in compact_footer_txt.spans)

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
            deadline = time.monotonic() + 5.0
            while modal.query_one("#history-table").row_count != 500 and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
                await pilot.pause()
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
    assert enc.startswith(("enc:dpapi:", "enc:keyring:", "enc:mid:", "enc:portable:"))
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
    assert any(p in raw_cfg for p in ("enc:dpapi:", "enc:keyring:", "enc:mid:", "enc:portable:"))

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
            for _ in range(15):
                await pilot.pause()
                if isinstance(app.screen, ClientConnectModal):
                    break
                await asyncio.sleep(0.05)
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
            deadline = time.monotonic() + 4.0
            while (isinstance(app.screen, ClientConnectModal) or not app._view_remote) and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
                await pilot.pause()
            assert not isinstance(app.screen, ClientConnectModal)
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
            for _ in range(15):
                await pilot.pause()
                if app._view_remote:
                    break
                await asyncio.sleep(0.05)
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
            deadline = time.monotonic() + 5.0
            while hist_modal.query_one("#conn-hist-table").row_count < 3 and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
                await pilot.pause()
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


def test_footer_strict_3row_columns_and_aligned_info_icons(tmp_path: Path) -> None:
    from collections import defaultdict
    from textual.widgets import Button

    async def _run() -> None:
        mon, _ = _make_monitor(tmp_path / "footer_align", config_overrides={"language": "es"})
        app = NetprobeApp(mon, auto_start_worker=False)
        app._is_portable = True
        app._is_daemon_client = False
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.pause()
            for lang in ("es", "en"):
                if mon.language != lang:
                    await pilot.click("#hk-l")
                    await pilot.pause()

                num_cols, rows_per_col, _ = app._hotkey_layout(lang, 130)
                defs = app._visible_hotkeys()
                assert len(defs) == 13
                assert num_cols == 5 and rows_per_col == 3

                # Group visible buttons by their column X coordinate
                cols_by_x: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
                for act, _kt, _kn, _tk in defs:
                    btn = app.query_one(f"#hk-{act}", Button)
                    line = "".join(s.text for s in btn.render_line(0))
                    info_pos = line.find("ⓘ")
                    cols_by_x[btn.region.x].append((btn.region.y, info_pos, line))

                ordered_cols = [cols_by_x[x] for x in sorted(cols_by_x)]
                assert [len(c) for c in ordered_cols] == [3, 3, 3, 3, 1]

                # Every ⓘ icon in the same column must share the exact same X offset
                for col_items in ordered_cols:
                    info_xs = {pos for _y, pos, _ln in col_items if pos >= 0}
                    assert len(info_xs) <= 1, f"Zigzag ⓘ in {lang}: {col_items}"

                q_btn = app.query_one("#hk-q", Button)
                q_line = "".join(s.text for s in q_btn.render_line(0))
                expected_q = "Salir" if lang == "es" else "Quit"
                assert expected_q in q_line

            # Installed mode (12 items): strict 3 · 3 · 3 · 3
            app._is_portable = False
            app._apply_responsive_classes(130)
            app._update_labels_for_lang("es", width=130)
            await pilot.pause()
            defs_inst = app._visible_hotkeys()
            assert len(defs_inst) == 12
            num_cols_i, rows_i, _ = app._hotkey_layout("es", 130)
            assert num_cols_i == 4 and rows_i == 3

    asyncio.run(_run())


def test_transparent_main_view_and_adaptive_dark_light_themes(tmp_path: Path, monkeypatch) -> None:
    from rich.color import ColorType
    from netprobe.tui.modals import CreditsModal
    from netprobe.tui.theme import detect_terminal_polarity, theme_color

    # 1. Terminal polarity detection (COLORFGBG + safe dark fallback)
    monkeypatch.delenv("NETPROBE_THEME", raising=False)
    monkeypatch.delenv("TERM_BACKGROUND", raising=False)
    monkeypatch.delenv("COLORFGBG", raising=False)
    assert detect_terminal_polarity() == "dark"
    monkeypatch.setenv("COLORFGBG", "0;15")
    assert detect_terminal_polarity() == "light"
    monkeypatch.setenv("COLORFGBG", "15;0")
    assert detect_terminal_polarity() == "dark"

    async def _run() -> None:
        # Start in auto mode with light terminal (COLORFGBG=0;15)
        monkeypatch.setenv("COLORFGBG", "0;15")
        mon, _ = _make_monitor(tmp_path / "theme_test", config_overrides={"language": "es"})
        mon.run_cycle()
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            assert app.theme == "netprobe-light"
            assert theme_color("text") == "#1f2328"
            assert theme_color("accent") == "#0969da"
            assert theme_color("ok") == "#1a7f37"
            assert theme_color("err") == "#cf222e"

            # Main Screen uses ansi_default and containers use transparent background
            assert app.screen.styles.background.rich_color.type == ColorType.DEFAULT
            for sel in ("#app-shell", "#shell-header", "#diag-bar", "#bottom-dock"):
                assert app.query_one(sel).styles.background.a == 0

            # Modals keep solid contrasted background in light mode (#ffffff)
            await pilot.click("#hk-c")
            await pilot.pause()
            assert isinstance(app.screen, CreditsModal)
            modal_bg = app.screen.query_one(".modal-box").styles.background
            assert modal_bg.a == 1.0 and modal_bg.hex == "#FFFFFF"
            await pilot.press("escape")
            await pilot.pause()

            # Ctrl+T toggles to netprobe-dark with dark solid modal background (#181818)
            await pilot.press("ctrl+t")
            await pilot.pause()
            assert app.theme == "netprobe-dark"
            assert theme_color("text") == "#e6edf3"
            assert theme_color("accent") == "#569cd6"
            await pilot.click("#hk-c")
            await pilot.pause()
            assert isinstance(app.screen, CreditsModal)
            dark_modal_bg = app.screen.query_one(".modal-box").styles.background
            assert dark_modal_bg.a == 1.0 and dark_modal_bg.hex == "#181818"
            await pilot.press("escape")
            await pilot.pause()

    asyncio.run(_run())


def test_daemon_attached_tui_live_updates_and_disconnect_indicator(tmp_path: Path) -> None:
    import io
    from rich.console import Console
    from netprobe.core.daemon import DaemonClientMonitor, NetprobeDaemon
    from netprobe.core.logging_csv import OutageLogger, load_config, save_config

    cfg_path = tmp_path / "data" / "config.json"
    cfg, _ = load_config(cfg_path)
    cfg["language"] = "es"
    cfg["interval_s"] = 0.5
    save_config(cfg_path, cfg)
    logger = OutageLogger(tmp_path / "data" / "logs" / "outages.csv")
    logger.initialize()
    mon = ContinuityMonitor(
        cfg,
        cfg_path,
        logger,
        AudioEngine(check_on_init=False),
        checker_fn=lambda h, p, m, t, iface=None: CheckResult("OPEN", 12.0, ""),
        discover_fn=lambda: [NetworkInterface(name="default", ipv4="127.0.0.1", gateway="", connected=True)],
    )
    daemon = NetprobeDaemon(mon, tmp_path / "data")
    daemon.start()

    async def _run() -> None:
        proxy = DaemonClientMonitor(
            daemon.port,
            daemon.token,
            cfg_path,
            logger,
            AudioEngine(check_on_init=False),
        )
        app = NetprobeApp(proxy, auto_start_worker=True)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            t0 = float(app._snap.get("uptime_s", 0.0))
            await asyncio.sleep(1.5)
            await pilot.pause()
            t1 = float(app._snap.get("uptime_s", 0.0))
            assert t1 > t0, f"Daemon-attached TUI froze: t0={t0}, t1={t1}"

            # Simulate IPC loss -> discreet disconnect indicator appears and error is logged
            daemon.stop()
            deadline = time.monotonic() + 4.0
            while proxy.ipc_connected and time.monotonic() < deadline:
                await asyncio.sleep(0.2)
            await pilot.pause()
            assert proxy.ipc_connected is False
            snap_deadline = time.monotonic() + 3.0
            while app._snap.get("daemon_ipc_connected", True) and time.monotonic() < snap_deadline:
                await asyncio.sleep(0.1)
                await pilot.pause()
            buf = io.StringIO()
            Console(file=buf, width=120, force_terminal=False).print(app._build_diag_bar())
            assert "DESCONECTADO DEL DAEMON" in buf.getvalue()
            assert (tmp_path / "data" / "logs" / "daemon.log").is_file()

    try:
        asyncio.run(_run())
    finally:
        daemon.stop()


def test_session_timer_updates_every_second_between_snapshots(tmp_path: Path) -> None:
    import io
    from rich.console import Console

    mon, _ = _make_monitor(tmp_path / "session_tick", config_overrides={"language": "es"})
    mon.run_cycle()

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            app._snap["uptime_s"] = 10.0
            app._snap_received_at = time.monotonic() - 1.2
            app._tick_clock()
            buf = io.StringIO()
            Console(file=buf, width=120, force_terminal=False).print(app._build_diag_bar())
            assert "Sesión: 11 s" in buf.getvalue()

    asyncio.run(_run())


def test_cli_all_flags_smoke_no_unbound_or_crash(tmp_path: Path, monkeypatch, capsys) -> None:
    import pytest
    import netprobe.cli as cli_mod

    data_dir = tmp_path / "data"
    cfg_path = data_dir / "config.json"
    log_path = data_dir / "logs" / "outages.csv"
    monkeypatch.setattr(cli_mod, "get_base_dir", lambda: tmp_path)
    monkeypatch.setattr(cli_mod, "get_data_dir", lambda _b=None: data_dir)
    monkeypatch.setattr(cli_mod, "migrate_legacy_runtime_data", lambda _b, _d: [])

    # 1. --help and --version
    for flag in ("--help", "--version"):
        with pytest.raises(SystemExit) as exc:
            cli_mod.main([flag])
        assert exc.value.code == 0

    # 2. --install-status / --status
    assert cli_mod.main(["--install-status"]) == 0
    assert cli_mod.main(["--status"]) == 0

    # 3. --install (installed=True replace confirm, cancel, EOFError, and fresh install)
    monkeypatch.setattr(
        cli_mod,
        "get_install_status",
        lambda base_dir=None: {
            "mode": "portable",
            "current_version": "1.7.0",
            "installed": True,
            "installed_version": "1.6.0",
            "install_dir": str(tmp_path / "inst"),
            "bin_dir": str(tmp_path / "inst" / "bin"),
            "path_registered": False,
            "data_dir": str(data_dir),
        },
    )
    monkeypatch.setattr(cli_mod, "install_netprobe", lambda source_dir=None: {"install_dir": str(tmp_path / "inst")})
    monkeypatch.setattr("builtins.input", lambda _p="": "n")
    assert cli_mod.main(["--install", "--lang", "es"]) == 0
    monkeypatch.setattr("builtins.input", lambda _p="": (_ for _ in ()).throw(EOFError()))
    assert cli_mod.main(["--install", "--lang", "en"]) == 0
    monkeypatch.setattr("builtins.input", lambda _p="": "s")
    assert cli_mod.main(["--install", "--lang", "es"]) == 0

    # 4. --uninstall (cancel, EOFError, confirm, error -> 1)
    monkeypatch.setattr(cli_mod, "uninstall_netprobe", lambda: {"data_dir": str(data_dir)})
    monkeypatch.setattr("builtins.input", lambda _p="": "n")
    assert cli_mod.main(["--uninstall", "--lang", "es"]) == 0
    monkeypatch.setattr("builtins.input", lambda _p="": (_ for _ in ()).throw(EOFError()))
    assert cli_mod.main(["--uninstall", "--lang", "en"]) == 0
    monkeypatch.setattr("builtins.input", lambda _p="": "y")
    assert cli_mod.main(["--uninstall", "--lang", "en"]) == 0
    monkeypatch.setattr(cli_mod, "uninstall_netprobe", lambda: (_ for _ in ()).throw(PermissionError("locked")))
    assert cli_mod.main(["--uninstall", "--lang", "es"]) == 1

    # 5. --reset (cancel, EOFError, confirm)
    monkeypatch.setattr("builtins.input", lambda _p="": "n")
    assert cli_mod.main(["--reset", "--config", str(cfg_path), "--lang", "es"]) == 0
    monkeypatch.setattr("builtins.input", lambda _p="": (_ for _ in ()).throw(EOFError()))
    assert cli_mod.main(["--reset", "--config", str(cfg_path), "--lang", "en"]) == 0
    monkeypatch.setattr("builtins.input", lambda _p="": "s")
    assert cli_mod.main(["--reset", "--config", str(cfg_path), "--lang", "es"]) == 0

    # 6. --stop-daemon, --attach, --attach-alert when daemon is not running -> clean exit 1
    assert cli_mod.main(["--stop-daemon", "--lang", "es"]) == 1
    assert cli_mod.main(["--attach", "--config", str(cfg_path), "--log", str(log_path), "--lang", "es"]) == 1
    assert cli_mod.main(["--attach-alert", "--config", str(cfg_path), "--log", str(log_path), "--lang", "en"]) == 1

    # 7. --stop-daemon when IPC fails mid-call -> clean exit 1
    monkeypatch.setattr(cli_mod, "cleanup_stale_daemon_files", lambda _d: {"port": 65000, "token": "t"})
    monkeypatch.setattr(cli_mod, "ipc_request", lambda *a, **kw: (_ for _ in ()).throw(ConnectionRefusedError()))
    assert cli_mod.main(["--stop-daemon", "--lang", "es"]) == 1
    # --daemon when already running -> clean exit 0
    assert cli_mod.main(["--daemon", "--config", str(cfg_path), "--log", str(log_path)]) == 0

    # 8. --list-interfaces, --audit, --decompile, --emit-version-info, --once
    assert cli_mod.main(["--list-interfaces", "--lang", "es"]) == 0
    assert cli_mod.main(["--audit"]) == 0
    assert cli_mod.main(["--decompile", str(tmp_path / "decomp")]) == 0
    assert cli_mod.main(["--emit-version-info", str(tmp_path / "ver.rc")]) == 0
    monkeypatch.setattr(cli_mod, "cleanup_stale_daemon_files", lambda _d: None)
    assert cli_mod.main(["--once", "--config", str(cfg_path), "--log", str(log_path), "--lang", "es"]) == 0
    capsys.readouterr()


def test_daemon_client_monitor_full_parity_and_security_hardening(tmp_path: Path) -> None:
    import ast
    import inspect
    import textwrap
    import pytest
    from netprobe.core.daemon import DaemonClientMonitor, NetprobeDaemon, ipc_request
    from netprobe.core.installer import backup_existing_installation, install_netprobe
    from netprobe.core.logging_csv import OutageLogger, load_config, save_config
    from netprobe.core.remote import lookup_arp_mac
    from netprobe.tui.modals import ClientConnectModal

    # 1. AST parity check: every ContinuityMonitor attribute used in netprobe/tui/*.py exists on DaemonClientMonitor
    tui_root = Path(__file__).resolve().parent.parent / "netprobe" / "tui"
    used: set[str] = set()
    for p in tui_root.glob("*.py"):
        tree = ast.parse(p.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                if isinstance(node.value, ast.Name) and node.value.id in ("monitor", "mon"):
                    used.add(node.attr)
                elif isinstance(node.value, ast.Attribute) and node.value.attr == "monitor":
                    used.add(node.attr)

    def _init_attrs(cls: type) -> set[str]:
        src = textwrap.dedent(inspect.getsource(cls.__init__))
        t = ast.parse(src)
        return {
            n.attr
            for n in ast.walk(t)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self"
        }

    cm_all = set(dir(ContinuityMonitor)) | _init_attrs(ContinuityMonitor)
    dcm_all = set(dir(DaemonClientMonitor)) | _init_attrs(DaemonClientMonitor)
    missing = sorted(a for a in used if a in cm_all and a not in dcm_all)
    assert not missing, f"Missing on DaemonClientMonitor: {missing}"

    # 2. Security checks: ARP injection, self-install guard, backup path traversal
    assert lookup_arp_mac("-a") == "—"

    inst_dir = tmp_path / "inst"
    (inst_dir / "data").mkdir(parents=True, exist_ok=True)
    (inst_dir / "marker.txt").write_text("keep", encoding="utf-8")
    with pytest.raises(ValueError):
        install_netprobe(source_dir=inst_dir, install_dir=inst_dir, create_venv=False, modify_path=False)
    assert (inst_dir / "marker.txt").is_file()

    bkp = backup_existing_installation(inst_dir, "../../evil")
    assert bkp.resolve().parent == (inst_dir / "releases").resolve()
    assert (bkp / "marker.txt").is_file()

    # 3. Live DaemonClientMonitor TUI test: pressing 'r' falls back to 'k' -> ClientConnectModal + set_config normalization
    data_dir = tmp_path / "data"
    cfg_path = data_dir / "config.json"
    cfg, _ = load_config(cfg_path)
    cfg["language"] = "es"
    cfg["execution_mode"] = "client"
    cfg["remote_clients"] = []
    cfg["remote_client"] = {"enabled": False, "host": "", "port": 8787, "name": "", "use_auth": True, "token_enc": ""}
    save_config(cfg_path, cfg)
    logger = OutageLogger(data_dir / "logs" / "outages.csv")
    logger.initialize()
    mon = ContinuityMonitor(
        cfg,
        cfg_path,
        logger,
        AudioEngine(check_on_init=False),
        checker_fn=lambda h, p, m, t, iface=None: CheckResult("OPEN", 10.0, ""),
        discover_fn=lambda: [NetworkInterface(name="default", ipv4="127.0.0.1", gateway="", connected=True)],
    )
    daemon = NetprobeDaemon(mon, data_dir)
    daemon.start()
    try:
        # Malformed/partial set_config normalizes via load_config without losing required defaults
        resp_cfg = ipc_request(daemon.port, daemon.token, "set_config", {"config": {"language": "es"}})
        assert resp_cfg.get("ok") is True
        assert "interval_s" in mon.config
        assert "internet_references" in mon.config and len(mon.config["internet_references"]) >= 1

        # Disallowed RPC method is rejected
        resp_bad = ipc_request(daemon.port, daemon.token, "rpc", {"method": "__init__", "args": [], "kwargs": {}})
        assert resp_bad.get("ok") is False

        proxy = DaemonClientMonitor(daemon.port, daemon.token, cfg_path, logger, AudioEngine(check_on_init=False))

        async def _run() -> None:
            app = NetprobeApp(proxy, auto_start_worker=False)
            async with app.run_test(size=(120, 34)) as pilot:
                await pilot.pause()
                await pilot.press("r")
                await pilot.pause()
                assert isinstance(app.screen, ClientConnectModal)
                await pilot.press("escape")
                await pilot.pause()
                assert not isinstance(app.screen, ClientConnectModal)

        asyncio.run(_run())
    finally:
        daemon.stop()


def test_daemon_rpc_start_server_and_localized_ipc_unavailable(tmp_path: Path, monkeypatch) -> None:
    import os
    import socket
    import netprobe.core.daemon as daemon_mod
    from netprobe.core.daemon import DaemonClientMonitor, NetprobeDaemon, cleanup_stale_daemon_files, write_daemon_files
    from netprobe.core.logging_csv import OutageLogger, load_config, save_config

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        free_port = int(s.getsockname()[1])

    data_dir = tmp_path / "data"
    cfg_path = data_dir / "config.json"
    cfg, _ = load_config(cfg_path)
    cfg["language"] = "es"
    save_config(cfg_path, cfg)
    logger = OutageLogger(data_dir / "logs" / "outages.csv")
    logger.initialize()
    mon = ContinuityMonitor(
        cfg,
        cfg_path,
        logger,
        AudioEngine(check_on_init=False),
        checker_fn=lambda h, p, m, t, iface=None: CheckResult("OPEN", 10.0, ""),
        discover_fn=lambda: [NetworkInterface(name="default", ipv4="127.0.0.1", gateway="", connected=True)],
    )
    daemon = NetprobeDaemon(mon, data_dir)
    daemon.start()
    try:
        # 1. Start HTTP/JSON server via DaemonClientMonitor RPC while attached
        proxy = DaemonClientMonitor(daemon.port, daemon.token, cfg_path, logger, AudioEngine(check_on_init=False))
        proxy.language = "es"
        ok, msg, tok = proxy.add_and_start_remote_server("127.0.0.1", free_port, True, "", name="Loopback")
        assert ok is True and tok and msg
        assert len(mon.remote_manager.running_servers()) == 1

        # 2. Stop daemon to simulate IPC failure -> localized ES & EN errors + port= in daemon.log
        daemon.stop()
        ok_es, msg_es, _ = proxy.add_and_start_remote_server("127.0.0.1", free_port, True, "", name="Loopback")
        assert ok_es is False
        assert "No hay conexión con el servicio en segundo plano (IPC no disponible)" in msg_es
        proxy.language = "en"
        ok_en, msg_en, _ = proxy.add_and_start_remote_server("127.0.0.1", free_port, True, "", name="Loopback")
        assert ok_en is False
        assert "Cannot connect to background service (IPC unavailable)" in msg_en
        log_txt = (data_dir / "logs" / "daemon.log").read_text(encoding="utf-8")
        assert f"port={daemon.port}" in log_txt
    finally:
        daemon.stop()

    # 3. cleanup_stale_daemon_files rejects an outdated daemon reporting ipc_protocol=1
    stale_dir = tmp_path / "stale"
    write_daemon_files(stale_dir, os.getpid(), 65001, "tok")
    stopped_cmds: list[str] = []

    def _fake_ipc(port, token, cmd, payload=None, *, timeout_s=2.0):
        stopped_cmds.append(cmd)
        if cmd == "ping":
            return {"ok": True, "version": "1.7.0", "pid": os.getpid(), "ipc_protocol": 1}
        return {"ok": True}

    monkeypatch.setattr(daemon_mod, "ipc_request", _fake_ipc)
    monkeypatch.setattr(daemon_mod, "is_pid_alive", lambda _pid: True)
    # Wait is skipped if process exits after stop_daemon; simulate process exiting on second check
    alive_seq = iter([True, False])
    monkeypatch.setattr(daemon_mod, "is_pid_alive", lambda _pid: next(alive_seq, False))
    assert cleanup_stale_daemon_files(stale_dir) is None
    assert "ping" in stopped_cmds and "stop_daemon" in stopped_cmds


def test_host_form_up_down_nav_and_enter_on_interfaces_vs_save(tmp_path: Path) -> None:
    from netprobe.tui.modals import ActiveInterfacesModal, HostFormModal

    async def _run() -> None:
        mon, _ = _make_monitor(
            tmp_path,
            config_overrides={
                "language": "es",
                "custom_sites": [
                    {
                        "name": "API",
                        "host": "10.0.0.5",
                        "port": 443,
                        "method": "tcp",
                        "mute_when_internet_down": True,
                        "interfaces": [],
                    }
                ],
            },
        )
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            # Open Modify target (HostFormModal in edit_service mode)
            app.push_screen(HostFormModal(mon, mode="edit_service", edit_index=0))
            await pilot.pause()
            assert isinstance(app.screen, HostFormModal)
            assert app.screen.focused is not None and app.screen.focused.id == "inp-host"

            # Enter on Input moves to next field without premature save
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, HostFormModal)
            assert app.screen.focused is not None and app.screen.focused.id == "inp-port"

            # Traverse down through all fields using ONLY 'down' until #btn-ifaces
            expected_ids = ["inp-name", "btn-method", "btn-type", "chk-mute", "btn-ifaces"]
            for eid in expected_ids:
                await pilot.press("down")
                await pilot.pause()
                assert app.screen.focused is not None and app.screen.focused.id == eid

            # Verify 'up' and 'down' return to #btn-ifaces
            await pilot.press("up")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "chk-mute"
            await pilot.press("down")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "btn-ifaces"

            # Pressing Enter on #btn-ifaces opens ActiveInterfacesModal instead of saving
            await pilot.press("enter")
            await pilot.pause()
            assert isinstance(app.screen, ActiveInterfacesModal)
            await pilot.press("escape")
            await pilot.pause()
            assert isinstance(app.screen, HostFormModal)

            # Move down to #btn-save and press Enter -> now it saves and closes
            await pilot.press("down")
            await pilot.pause()
            assert app.screen.focused is not None and app.screen.focused.id == "btn-save"
            await pilot.press("enter")
            await pilot.pause()
            assert not isinstance(app.screen, HostFormModal)

    asyncio.run(_run())


def test_launch_fullscreen_attach_terminal_windows_command_and_fallback(tmp_path: Path, monkeypatch) -> None:
    import subprocess
    import netprobe.core.daemon as daemon_mod

    monkeypatch.setattr(daemon_mod.os, "name", "nt")
    monkeypatch.setattr(daemon_mod.sys, "frozen", False, raising=False)

    # 1. pythonw.exe resolves to sibling python.exe (never pythonw.exe for interactive TUI)
    py_dir = tmp_path / "Scripts"
    py_dir.mkdir(parents=True)
    py_exe = py_dir / "python.exe"
    pyw_exe = py_dir / "pythonw.exe"
    py_exe.write_bytes(b"")
    pyw_exe.write_bytes(b"")
    monkeypatch.setattr(daemon_mod.sys, "executable", str(pyw_exe))
    argv, ps_str = daemon_mod._resolve_console_attach_command(tmp_path)
    assert "pythonw.exe" not in argv[0].lower()
    assert argv[0].lower().endswith("python.exe")
    assert argv[-1] == "--attach-alert"
    assert "--attach-alert" in ps_str and "pythonw.exe" not in ps_str.lower()

    # 2. Installed bin/netprobe.cmd falls back to cmd.exe /c (never powershell.exe)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True)
    cmd_file = bin_dir / "netprobe.cmd"
    cmd_file.write_text("@echo off\n", encoding="utf-8")
    argv2, _ps_str2 = daemon_mod._resolve_console_attach_command(tmp_path)
    assert argv2 == ["cmd.exe", "/c", str(cmd_file.resolve()), "--attach-alert"]

    # 2b. .venv/Scripts/python.exe takes direct precedence (zero shell wrapper)
    venv_scripts = tmp_path / ".venv" / "Scripts"
    venv_scripts.mkdir(parents=True)
    venv_py = venv_scripts / "python.exe"
    venv_py.write_bytes(b"")
    argv2b, _ = daemon_mod._resolve_console_attach_command(tmp_path)
    assert argv2b == [str(venv_py.resolve()), "-m", "netprobe", "--attach-alert"]

    # 3. wt.exe launch runs directly WITHOUT powershell.exe and logs to daemon.log
    calls: list[tuple[list[str], dict]] = []

    def _fake_popen(cmd, **kw):
        calls.append((list(cmd), dict(kw)))
        return object()

    log_file = tmp_path / "data" / "logs" / "daemon.log"
    monkeypatch.setattr(daemon_mod.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(daemon_mod.shutil, "which", lambda name: r"C:\Windows\wt.exe" if name == "wt.exe" else None)
    assert daemon_mod.launch_fullscreen_attach_terminal(base_dir=tmp_path, log_path=log_file) is True
    assert len(calls) == 1
    wt_cmd, wt_kw = calls[0]
    assert "--maximized" in wt_cmd and "-d" in wt_cmd and str(tmp_path.resolve()) in wt_cmd
    assert "powershell.exe" not in [c.lower() for c in wt_cmd]
    assert wt_cmd[-1] == "--attach-alert"
    assert wt_kw.get("cwd") == str(tmp_path.resolve())
    assert wt_kw.get("stdin") is None and wt_kw.get("stdout") is None and wt_kw.get("stderr") is None
    assert "alert_launch" in log_file.read_text(encoding="utf-8")

    # 4. Fallback without wt.exe runs directly with CREATE_NEW_CONSOLE + SW_MAXIMIZE (3), no powershell.exe
    calls.clear()
    monkeypatch.setattr(daemon_mod.shutil, "which", lambda _name: None)
    assert daemon_mod.launch_fullscreen_attach_terminal(base_dir=tmp_path, log_path=log_file) is True
    assert len(calls) == 1
    fb_cmd, fb_kw = calls[0]
    assert "powershell.exe" not in [c.lower() for c in fb_cmd]
    assert fb_cmd[-1] == "--attach-alert"
    assert fb_kw.get("creationflags") == getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
    assert fb_kw.get("stdin") is None and fb_kw.get("stdout") is None and fb_kw.get("stderr") is None
    if getattr(subprocess, "STARTUPINFO", None) is not None:
        assert fb_kw["startupinfo"].wShowWindow == 3
    assert "fallback_cmd" in log_file.read_text(encoding="utf-8")


def test_install_always_kills_active_daemon_and_client_processes(tmp_path: Path, monkeypatch) -> None:
    import os
    import netprobe.core.installer as inst_mod
    from netprobe.core.daemon import NetprobeDaemon
    from netprobe.core.logging_csv import OutageLogger, load_config

    src = tmp_path / "src"
    inst = tmp_path / "inst"
    src.mkdir(parents=True)
    (src / "netprobe").mkdir()
    (src / "netprobe" / "__init__.py").write_text("", encoding="utf-8")

    # 1. Never self-kill current or parent PID
    assert inst_mod._force_kill_pid(os.getpid()) is False
    assert inst_mod._force_kill_pid(os.getppid()) is False

    # 2. Live daemon in inst/data is stopped unconditionally during install_netprobe
    data_dir = inst / "data"
    cfg_path = data_dir / "config.json"
    cfg, _ = load_config(cfg_path)
    logger = OutageLogger(data_dir / "logs" / "outages.csv")
    logger.initialize()
    mon = ContinuityMonitor(
        cfg,
        cfg_path,
        logger,
        AudioEngine(check_on_init=False),
        checker_fn=lambda h, p, m, t, iface=None: CheckResult("OPEN", 10.0, ""),
        discover_fn=lambda: [NetworkInterface(name="default", ipv4="127.0.0.1", gateway="", connected=True)],
    )
    daemon = NetprobeDaemon(mon, data_dir)
    daemon.start()
    assert (data_dir / "daemon.json").is_file()

    # 3. Simulated active client PID running from inst is force-killed
    killed_calls: list[int] = []
    orig_kill = inst_mod._force_kill_pid
    monkeypatch.setattr(inst_mod, "_find_active_install_pids", lambda _d: [999999])
    monkeypatch.setattr(inst_mod, "_force_kill_pid", lambda pid: (killed_calls.append(pid) or True) if pid == 999999 else orig_kill(pid))

    try:
        res = inst_mod.install_netprobe(source_dir=src, install_dir=inst, home=tmp_path, create_venv=False, modify_path=False)
        assert res["ok"] is True
        assert 999999 in res["killed_pids"] and 999999 in killed_calls
        assert not (data_dir / "daemon.json").exists()
        assert not (data_dir / "netprobe.pid").exists()
    finally:
        daemon.stop()


def test_history_modal_preserves_horizontal_scroll_on_live_refresh(tmp_path: Path) -> None:
    from textual.widgets import DataTable

    async def _run() -> None:
        mon, _ = _make_monitor(tmp_path, config_overrides={"language": "es"})
        mon.logger.record("OK 12 ms", "Google", "", interface="vEthernet (Very Long Interface Name)", mode="Directa", protocol="TCP", host="dns.google.example.internal", port="443")
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(112, 30)) as pilot:
            await pilot.click("#hk-h")
            await pilot.pause()
            modal = app.screen
            assert isinstance(modal, HistoryModal)
            tbl = modal.query_one("#history-table", DataTable)
            deadline = time.monotonic() + 5.0
            while tbl.row_count < 1 and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
                await pilot.pause()
            tbl.scroll_to(x=20, animate=False)
            await pilot.pause()
            saved_x = float(tbl.scroll_x)
            assert saved_x > 0

            # Trigger multiple live refreshes while scrolled horizontally to the right
            for i in range(3):
                mon.logger.record(f"OK {10 + i} ms", "Quad9", "", interface="vEthernet (Very Long Interface Name)", mode="Directa", protocol="TCP", host="dns.quad9.net", port="443")
                modal._reload_if_changed(force=False)
                await pilot.pause()
                assert float(tbl.scroll_x) == saved_x

    asyncio.run(_run())


def test_spawn_detached_daemon_localized_error_and_crash_detail(tmp_path: Path, monkeypatch) -> None:
    import netprobe.core.daemon as daemon_mod

    ddir = tmp_path / "data"
    cleanup_calls = 0

    def _fake_cleanup(_d: Path):
        nonlocal cleanup_calls
        cleanup_calls += 1
        return None

    class _DeadProc:
        returncode = 1

        def poll(self):
            return 1

    def _fake_popen(_cmd, stdout=None, stderr=None, **_kw):
        if stdout is not None:
            stdout.write("ModuleNotFoundError: No module named 'fake_dep'\n")
            stdout.flush()
        return _DeadProc()

    monkeypatch.setattr(daemon_mod, "cleanup_stale_daemon_files", _fake_cleanup)
    monkeypatch.setattr(daemon_mod.subprocess, "Popen", _fake_popen)

    ok_es, err_es, st_es = daemon_mod.spawn_detached_daemon(base_dir=tmp_path, data_dir=ddir, wait_timeout_s=2.0, lang="es")
    assert ok_es is False and st_es is None
    assert "El servicio en segundo plano no respondió a tiempo en el IPC local" in err_es
    assert "ModuleNotFoundError: No module named 'fake_dep'" in err_es
    assert cleanup_calls == 1

    ok_en, err_en, st_en = daemon_mod.spawn_detached_daemon(base_dir=tmp_path, data_dir=ddir, wait_timeout_s=2.0, lang="en")
    assert ok_en is False and st_en is None
    assert "The background service did not become ready on local IPC in time" in err_en
    assert cleanup_calls == 2


def test_diag_header_and_window_title_switch_on_outage_and_recovery(tmp_path: Path) -> None:
    import io
    from rich.console import Console
    from netprobe.tui.textual_app import SnapshotUpdated

    is_down = [False]

    def _checker(h, p, m, t, iface=None):
        if is_down[0]:
            return CheckResult("NO_RESPONSE", None, "timeout")
        return CheckResult("OPEN", 10.0, "")

    mon, _ = _make_monitor(
        tmp_path,
        checker_fn=_checker,
        discover_fn=lambda: [
            NetworkInterface(name="Ethernet 2", ipv4="192.168.1.10", gateway="192.168.1.1", connected=True),
            NetworkInterface(name="vEthernet (WAN)", ipv4="10.0.0.2", gateway="10.0.0.1", connected=True),
        ],
        config_overrides={"language": "es", "debounce_failures": 1},
    )
    mon.run_cycle()

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(130, 34)) as pilot:
            await pilot.pause()
            buf0 = io.StringIO()
            Console(file=buf0, width=130, force_terminal=False).print(app._build_diag_bar())
            assert "DIAGNÓSTICO DE RED" in buf0.getvalue()
            assert app.title.endswith("— OK")

            # Simulate 2/2 interfaces down via SnapshotUpdated (same path as local & daemon --attach)
            is_down[0] = True
            mon.run_cycle()
            app.post_message(SnapshotUpdated(mon.get_snapshot()))
            await pilot.pause()
            buf1 = io.StringIO()
            Console(file=buf1, width=130, force_terminal=False).print(app._build_diag_bar())
            assert "CAÍDA DE INTERNET" in buf1.getvalue()
            assert "CAÍDA DE INTERNET" in app.title

            # Switch to English while in outage
            await pilot.click("#hk-l")
            await pilot.pause()
            buf_en = io.StringIO()
            Console(file=buf_en, width=130, force_terminal=False).print(app._build_diag_bar())
            assert "INTERNET OUTAGE" in buf_en.getvalue()
            assert "INTERNET OUTAGE" in app.title

            # Recover -> restores NETWORK DIAGNOSTICS and OK title
            is_down[0] = False
            mon.run_cycle()
            app.post_message(SnapshotUpdated(mon.get_snapshot()))
            await pilot.pause()
            buf2 = io.StringIO()
            Console(file=buf2, width=130, force_terminal=False).print(app._build_diag_bar())
            assert "NETWORK DIAGNOSTICS" in buf2.getvalue()
            assert app.title.endswith("— OK")
            assert app.query_one("#diag-bar").has_class("status-ok")

    asyncio.run(_run())


def test_attach_alert_instant_ansi_splash_banner(monkeypatch, capsys) -> None:
    import sys
    import netprobe as np_pkg

    monkeypatch.setattr(np_pkg, "_ATTACH_SPLASH_EMITTED", False)
    monkeypatch.setattr(sys, "argv", ["netprobe", "--attach-alert", "--lang", "es"])
    np_pkg._emit_attach_alert_splash()
    out_es = capsys.readouterr().out
    assert "ALERTA DE RED DETECTADA" not in out_es

    monkeypatch.setattr(np_pkg, "_ATTACH_SPLASH_EMITTED", False)
    monkeypatch.setattr(sys, "argv", ["netprobe", "--attach-alert", "--lang", "en"])
    np_pkg._emit_attach_alert_splash()
    out_en = capsys.readouterr().out
    assert "NETWORK ALERT DETECTED" not in out_en


def test_daemon_non_blocking_attach_renders_immediately_then_updates(tmp_path: Path) -> None:
    import io
    from rich.console import Console
    from netprobe.core.daemon import DaemonClientMonitor, NetprobeDaemon
    from netprobe.core.logging_csv import OutageLogger, load_config, save_config

    data_dir = tmp_path / "data"
    cfg_path = data_dir / "config.json"
    cfg, _ = load_config(cfg_path)
    cfg["language"] = "es"
    cfg["interval_s"] = 0.5
    cfg["failures_to_down"] = 1
    cfg["interfaces"] = ["Ethernet 2"]
    save_config(cfg_path, cfg)
    logger = OutageLogger(data_dir / "logs" / "outages.csv")
    logger.initialize()
    mon = ContinuityMonitor(
        cfg,
        cfg_path,
        logger,
        AudioEngine(check_on_init=False),
        checker_fn=lambda h, p, m, t, iface=None: CheckResult("NO_RESPONSE", None, "timeout"),
        discover_fn=lambda: [NetworkInterface(name="Ethernet 2", ipv4="192.168.1.10", gateway="192.168.1.1", connected=True)],
    )
    mon.run_cycle()
    daemon = NetprobeDaemon(mon, data_dir)
    daemon.start()
    try:
        # auto_attach=False returns immediately without blocking on IPC
        proxy = DaemonClientMonitor(
            daemon.port,
            daemon.token,
            cfg_path,
            logger,
            AudioEngine(check_on_init=False),
            auto_attach=False,
        )
        assert proxy._attached is False
        assert proxy.get_snapshot()["daemon_ipc_connecting"] is True

        async def _run() -> None:
            app = NetprobeApp(proxy, auto_start_worker=False, attach_alert=True)
            async with app.run_test(size=(120, 34)) as pilot:
                await pilot.pause()
                buf0 = io.StringIO()
                Console(file=buf0, width=120, force_terminal=False).print(app._build_diag_bar())
                assert "Conectando al servicio en segundo plano..." in buf0.getvalue()

                # First background cycle attaches and populates real outage state + header
                proxy.run_cycle()
                from netprobe.tui.textual_app import SnapshotUpdated
                app.post_message(SnapshotUpdated(proxy.get_snapshot()))
                await pilot.pause()
                assert proxy._attached is True
                buf1 = io.StringIO()
                Console(file=buf1, width=120, force_terminal=False).print(app._build_diag_bar())
                assert "CAÍDA DE INTERNET" in buf1.getvalue()
                assert "Conectando al servicio en segundo plano..." not in buf1.getvalue()

        asyncio.run(_run())
    finally:
        daemon.stop()


def test_credits_modal_installed_three_buttons_no_clip_and_fast_backdrop(tmp_path: Path) -> None:
    from textual.widgets import Button
    from netprobe.tui.modals import CreditsModal
    from netprobe.tui.theme import NETPROBE_DARK_THEME, NETPROBE_LIGHT_THEME

    # 1. Non-alpha backdrop avoids full-screen per-cell alpha compositing
    assert NETPROBE_DARK_THEME.variables["np-modal-backdrop"] == "transparent"
    assert NETPROBE_LIGHT_THEME.variables["np-modal-backdrop"] == "transparent"

    inst_status = {
        "mode": "installed",
        "installed": True,
        "installed_version": "1.7.0",
        "current_version": "1.7.0",
        "install_dir": r"C:\Users\demo\AppData\Local\Netprobe",
        "bin_dir": r"C:\Users\demo\AppData\Local\Netprobe\bin",
        "path_registered": True,
        "data_dir": r"C:\Users\demo\AppData\Local\Netprobe\data",
    }

    async def _run() -> None:
        mon, _ = _make_monitor(tmp_path, config_overrides={"language": "es"})
        for lang, expected_back in (("es", "Volver"), ("en", "Back")):
            for term_w in (80, 120):
                app = NetprobeApp(mon, auto_start_worker=False)
                async with app.run_test(size=(term_w, 30)) as pilot:
                    app.push_screen(CreditsModal(lang, install_status=inst_status))
                    await pilot.pause()
                    modal = app.screen
                    assert isinstance(modal, CreditsModal)
                    btn_close = modal.query_one("#btn-close", Button)
                    close_line = "".join(s.text for s in btn_close.render_line(0))
                    assert expected_back in close_line, f"Clipped at {term_w} ({lang}): {close_line!r}"
                    muted_txt = "\n".join(str(w.content) for w in modal.query(".credits-muted"))
                    assert "PATH:" in muted_txt
                    assert not any(ln.strip().endswith("·") for ln in muted_txt.splitlines())
                    await pilot.press("escape")
                    await pilot.pause()

        # Narrow terminal (< 68 cols) wraps 3 installed buttons into 2 rows without clipping
        app_narrow = NetprobeApp(mon, auto_start_worker=False)
        async with app_narrow.run_test(size=(60, 30)) as pilot:
            app_narrow.push_screen(CreditsModal("es", install_status=inst_status))
            await pilot.pause()
            modal = app_narrow.screen
            btn_reset = modal.query_one("#btn-reset", Button)
            btn_close = modal.query_one("#btn-close", Button)
            assert btn_reset.region.y < btn_close.region.y
            close_line = "".join(s.text for s in btn_close.render_line(0))
            assert "Volver" in close_line
            await pilot.press("escape")
            await pilot.pause()

        # BackgroundConfirmModal auto-expands to fit both wide Spanish buttons without clipping Cancelar
        from netprobe.tui.modals import BackgroundConfirmModal

        app_bg = NetprobeApp(mon, auto_start_worker=False)
        async with app_bg.run_test(size=(100, 30)) as pilot:
            app_bg.push_screen(BackgroundConfirmModal("es"))
            await pilot.pause()
            modal = app_bg.screen
            btn_cancel = modal.query_one("#btn-cancel", Button)
            cancel_line = "".join(s.text for s in btn_cancel.render_line(0))
            assert "Cancelar" in cancel_line, f"BackgroundConfirmModal clipped: {cancel_line!r}"
            await pilot.press("escape")
            await pilot.pause()

    asyncio.run(_run())


def test_visual_alert_banner_blink_priority_tokens_and_recovery(tmp_path: Path) -> None:
    from netprobe.models import TargetState
    from netprobe.tui.theme import NETPROBE_DARK_THEME, NETPROBE_LIGHT_THEME

    for th in (NETPROBE_DARK_THEME, NETPROBE_LIGHT_THEME):
        assert th.variables["np-alert-down-bg"] == "#ff3b30"
        assert th.variables["np-alert-down-dim-bg"] == "#c92a22"
        assert th.variables["np-alert-down-fg"] == "#000000"
        assert th.variables["np-alert-svc-bg"] == "#ffcc00"
        assert th.variables["np-alert-svc-dim-bg"] == "#d4a600"
        assert th.variables["np-alert-svc-fg"] == "#000000"

    mon, _ = _make_monitor(
        tmp_path / "visual_banner_blink",
        config_overrides={"language": "es", "visual_mode": True},
    )

    down_site = TargetState(
        group="custom",
        name="API Core",
        host="10.0.0.5",
        port=443,
        method="tcp",
        status="DOWN",
    )

    async def _run() -> None:
        app = NetprobeApp(mon, auto_start_worker=False)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause()
            header = app.query_one("#shell-header")
            alert_lbl = app.query_one("#header-alert-text")

            # 1) Normal state: logo visible, no alert classes
            assert not header.has_class("alert-down")
            assert not header.has_class("alert-service-down")
            assert not header.has_class("alert-blink")

            # 2) Service-only outage -> yellow banner
            app._snap = {
                "language": "es",
                "visual_mode": True,
                "internet_status": "UP",
                "interfaces": [
                    {"name": "Ethernet", "is_up": True, "internet_status": "UP", "custom_sites": [down_site]},
                    {"name": "Wi-Fi", "is_up": True, "internet_status": "UP", "custom_sites": []},
                ],
            }
            app._update_header_banner()
            await pilot.pause()
            assert header.has_class("alert-service-down")
            assert not header.has_class("alert-down")
            assert "CAÍDA DE SERVICIO: API Core (10.0.0.5:443)" in str(alert_lbl.content)

            # _tick_ui toggles .alert-blink when visual_mode is True
            before_blink = header.has_class("alert-blink")
            app._tick_ui()
            assert header.has_class("alert-blink") != before_blink
            app._tick_ui()
            assert header.has_class("alert-blink") == before_blink

            # 3) Single interface down + service down -> red interface banner takes priority
            app._snap = {
                "language": "es",
                "visual_mode": True,
                "internet_status": "UP",
                "interfaces": [
                    {"name": "Ethernet", "is_up": False, "internet_status": "DOWN", "custom_sites": [down_site]},
                    {"name": "Wi-Fi", "is_up": True, "internet_status": "UP", "custom_sites": []},
                ],
            }
            app._update_header_banner()
            await pilot.pause()
            assert header.has_class("alert-down")
            assert not header.has_class("alert-service-down")
            assert "CAÍDA DE INTERFAZ: Ethernet" in str(alert_lbl.content)

            # 4) Multiple interfaces down -> CAÍDA DE RED: 2/2 INTERFACES CAÍDAS
            app._snap = {
                "language": "es",
                "visual_mode": True,
                "internet_status": "DOWN",
                "interfaces": [
                    {"name": "Ethernet", "is_up": False, "internet_status": "DOWN", "custom_sites": []},
                    {"name": "Wi-Fi", "is_up": False, "internet_status": "DOWN", "custom_sites": []},
                ],
            }
            app._update_header_banner()
            await pilot.pause()
            assert header.has_class("alert-down")
            assert "CAÍDA DE RED: 2/2 INTERFACES CAÍDAS (Ethernet, Wi-Fi)" in str(alert_lbl.content)

            # 5) Disabling visual_mode restores logo and clears .alert-blink
            mon.config["visual_mode"] = False
            app._snap["visual_mode"] = False
            app._update_header_banner()
            app._tick_ui()
            await pilot.pause()
            assert not header.has_class("alert-down")
            assert not header.has_class("alert-service-down")
            assert not header.has_class("alert-blink")

            # 6) Re-enable visual_mode and recover -> logo restored
            mon.config["visual_mode"] = True
            app._snap = {
                "language": "es",
                "visual_mode": True,
                "internet_status": "UP",
                "interfaces": [
                    {"name": "Ethernet", "is_up": True, "internet_status": "UP", "custom_sites": []},
                    {"name": "Wi-Fi", "is_up": True, "internet_status": "UP", "custom_sites": []},
                ],
            }
            app._update_header_banner()
            app._tick_ui()
            await pilot.pause()
            assert not header.has_class("alert-down")
            assert not header.has_class("alert-service-down")
            assert not header.has_class("alert-blink")

    asyncio.run(_run())


def test_embeddable_runtime_daemon_resolution_and_pythonpath(tmp_path: Path) -> None:
    import os

    from netprobe.core import daemon as daemon_mod
    from netprobe.core.installer import get_data_dir

    app_root = tmp_path / "Netprobe"
    rt_dir = app_root / "runtime"
    sp_dir = app_root / "site-packages"
    rt_dir.mkdir(parents=True)
    sp_dir.mkdir(parents=True)
    py_exe = rt_dir / "python.exe"
    pyw_exe = rt_dir / "pythonw.exe"
    pth_file = rt_dir / "python313._pth"
    py_exe.write_bytes(b"")
    pyw_exe.write_bytes(b"")
    pth_content = "python313.zip\n.\n"
    pth_file.write_text(pth_content, encoding="utf-8")

    # _choose_windows_pythonw prefers runtime/pythonw.exe
    assert Path(daemon_mod._choose_windows_pythonw(app_root)) == pyw_exe

    # _build_pythonpath_env prepends APP_ROOT and site-packages while preserving existing PYTHONPATH
    env = {"PYTHONPATH": r"C:\custom\lib"}
    daemon_mod._build_pythonpath_env(app_root, env)
    parts = env["PYTHONPATH"].split(os.pathsep)
    assert parts[0] == str(app_root.resolve())
    assert parts[1] == str(sp_dir.resolve())
    assert parts[2] == r"C:\custom\lib"

    # _build_python_module_cmd uses inline bootstrap under embeddable layout so ._pth is untouched
    cmd = daemon_mod._build_python_module_cmd(str(py_exe), app_root, ["--daemon"])
    assert cmd[0] == str(py_exe)
    assert cmd[1] == "-c"
    assert "runpy.run_module('netprobe'" in cmd[2]
    assert cmd[3:] == ["--daemon"]

    if os.name == "nt":
        attach_argv, _ = daemon_mod._resolve_console_attach_command(app_root)
        assert attach_argv[0] == str(py_exe.resolve())
        assert attach_argv[1] == "-c"
        assert attach_argv[-1] == "--attach-alert"

    # Ensure python313._pth was never modified
    assert pth_file.read_text(encoding="utf-8") == pth_content

    # All-Users Program Files install falls back to per-user install data/ dir
    if os.name == "nt" and os.environ.get("ProgramFiles"):
        pf_install = Path(os.environ["ProgramFiles"]) / "Netprobe"
        user_inst = tmp_path / "LocalNetprobe"
        assert get_data_dir(base_dir=pf_install, install_dir=user_inst) == user_inst.resolve() / "data"


def test_v1_8_packaging_files_and_workflow_structure() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    launcher = repo_root / "packaging" / "netprobe.cmd"
    wxs = repo_root / "packaging" / "netprobe.wxs"
    legacy_iss = repo_root / "packaging" / "installer.iss"
    wf = repo_root / ".github" / "workflows" / "release.yml"
    gitignore = repo_root / ".gitignore"

    assert launcher.is_file()
    launcher_txt = launcher.read_text(encoding="utf-8")
    assert r"%APP_ROOT%\runtime\python.exe" in launcher_txt
    assert "PYTHONPATH" in launcher_txt
    assert "site-packages" in launcher_txt
    assert "runpy.run_module('netprobe'" in launcher_txt
    assert "> " not in launcher_txt  # never redirect/write files into runtime/

    assert not legacy_iss.exists()
    assert wxs.is_file()
    wxs_txt = wxs.read_text(encoding="utf-8")
    assert 'Name="Netprobe"' in wxs_txt
    assert 'Manufacturer="Isora Cloud Group"' in wxs_txt
    assert 'Scope="perUserOrMachine"' in wxs_txt
    assert 'Id="WixUI_Advanced"' in wxs_txt
    assert 'Id="WixUILicenseRtf" Value="license.rtf"' in wxs_txt
    assert 'Name="PATH"' in wxs_txt

    assert wf.is_file()
    wf_txt = wf.read_text(encoding="utf-8")
    assert "windows-latest" in wf_txt
    assert "workflow_dispatch" in wf_txt
    assert "embed-amd64.zip" in wf_txt
    assert "uv.lock" in wf_txt
    assert "uv export --frozen" in wf_txt
    assert "Netprobe-Setup.msi" in wf_txt
    assert "Netprobe-Setup.msi.sha256" in wf_txt
    assert "VT_API_KEY" in wf_txt
    assert "virustotal.com/api/v3/files" in wf_txt
    assert "generate_release_notes: true" in wf_txt

    gi_lines = [ln.strip() for ln in gitignore.read_text(encoding="utf-8").splitlines()]
    assert "uv.lock" not in gi_lines
