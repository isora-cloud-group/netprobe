"""Interactive Rich TUI lifecycle, keyboard reader, and event loop."""

from __future__ import annotations

import queue
import select
import sys
import threading
import time

from rich.console import Console
from rich.live import Live

if sys.platform == "win32":
    import msvcrt
else:
    import termios
    import tty

from netprobe.core.engine import ContinuityMonitor
from netprobe.models import LANGUAGE_LABELS, UIState, parse_host_port, tr, validate_host, validate_port
from netprobe.tui.theme import THEME_ACCENT, THEME_ERR, THEME_MUTED, THEME_OK, THEME_WARN
from netprobe.tui.widgets import build_view, render_shell

TOAST_DURATION_S = 3.0


def _set_toast(
    ui: UIState,
    message: str,
    style: str = THEME_ACCENT,
    ttl_s: float = TOAST_DURATION_S,
) -> None:
    """Set or clear a temporary non-shifting toast notification on UIState."""
    ui.message = message
    ui.message_style = style
    setattr(ui, "message_until", (time.monotonic() + ttl_s) if message else 0.0)

def _read_key_windows() -> str | None:
    if not msvcrt.kbhit():
        return None
    ch = msvcrt.getwch()
    if ch in ("\x00", "\xe0"):
        scan = msvcrt.getwch()
        if scan == "H":
            return "UP"
        if scan == "P":
            return "DOWN"
        if scan == "K":
            return "LEFT"
        if scan == "M":
            return "RIGHT"
        return None
    return ch


def _read_key_posix() -> str | None:
    ready, _, _ = select.select([sys.stdin], [], [], 0.05)
    if not ready:
        return None
    ch = sys.stdin.read(1)
    if ch == "\x1b":
        # Parse ANSI arrow keys while discarding other escape sequences (function keys, etc.).
        if select.select([sys.stdin], [], [], 0.03)[0]:
            seq1 = sys.stdin.read(1)
            seq2 = ""
            if seq1 in ("[", "O") and select.select([sys.stdin], [], [], 0.01)[0]:
                seq2 = sys.stdin.read(1)
            while select.select([sys.stdin], [], [], 0.01)[0]:
                sys.stdin.read(1)
            if seq1 in ("[", "O") and seq2 == "A":
                return "UP"
            if seq1 in ("[", "O") and seq2 == "B":
                return "DOWN"
            if seq1 in ("[", "O") and seq2 == "C":
                return "RIGHT"
            if seq1 in ("[", "O") and seq2 == "D":
                return "LEFT"
            return None
    return ch


class KeyReader:
    """Non-blocking single-key reader for Windows and Ubuntu terminals."""

    def __init__(self, key_queue: queue.Queue[str], stop_event: threading.Event) -> None:
        self._queue = key_queue
        self._stop = stop_event
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _loop(self) -> None:
        if sys.platform == "win32":
            while not self._stop.is_set():
                key = _read_key_windows()
                if key is not None:
                    self._queue.put(key)
                else:
                    time.sleep(0.04)
            return
        if not sys.stdin.isatty():
            return
        fd = sys.stdin.fileno()
        orig_attrs = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            while not self._stop.is_set():
                key = _read_key_posix()
                if key is not None:
                    self._queue.put(key)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, orig_attrs)


def handle_keypress(key: str, monitor: ContinuityMonitor, ui: UIState) -> bool:
    """Handle one keypress in the TUI. Return True if the user requested exit."""
    lang = monitor.language
    if ui.mode == "interfaces":
        total_rows = 1 + len(ui.available_interfaces)
        if key == "\x1b":
            ui.mode = "normal"
            ui.iface_preset = None
            _set_toast(ui, tr(lang, "msg_cancelled"), THEME_MUTED)
            return False
        if key == "UP" or key.lower() == "k":
            ui.iface_cursor = (ui.iface_cursor - 1) % total_rows
            return False
        if key == "DOWN" or key.lower() == "j":
            ui.iface_cursor = (ui.iface_cursor + 1) % total_rows
            return False
        if key == " ":
            ui.iface_preset = None
            _set_toast(ui, "")
            if ui.iface_cursor == 0:
                if 0 in ui.iface_selected:
                    ui.iface_selected.discard(0)
                else:
                    ui.iface_selected = {0}
            else:
                ui.iface_selected.discard(0)
                if ui.iface_cursor in ui.iface_selected:
                    ui.iface_selected.discard(ui.iface_cursor)
                else:
                    ui.iface_selected.add(ui.iface_cursor)
            return False
        if key.lower() == "a":
            if ui.available_interfaces:
                ui.iface_selected = set(range(1, total_rows))
                ui.iface_preset = "all"
                _set_toast(ui, "")
            return False
        if key.lower() == "w":
            wan_ids = {i for i, ifc in enumerate(ui.available_interfaces, start=1) if ifc.gateway}
            ui.iface_selected = wan_ids if wan_ids else set(range(1, total_rows))
            ui.iface_preset = "wan"
            _set_toast(ui, "")
            return False
        if key in ("0", "d", "D"):
            ui.iface_selected = {0}
            ui.iface_cursor = 0
            ui.iface_preset = "default"
            _set_toast(ui, "")
            return False
        if key in ("\r", "\n"):
            if not ui.iface_preset and not ui.iface_selected:
                _set_toast(ui, tr(lang, "msg_interfaces_none_selected"), f"bold {THEME_WARN}")
                return False
            if ui.iface_preset:
                specs = [ui.iface_preset]
            elif ui.iface_selected == {0}:
                specs = ["default"]
            else:
                specs = [
                    ui.available_interfaces[i - 1].name
                    for i in sorted(ui.iface_selected)
                    if 1 <= i <= len(ui.available_interfaces)
                ]
            ok, msg = monitor.set_interfaces(specs)
            ui.mode = "normal"
            ui.iface_preset = None
            _set_toast(ui, msg, THEME_OK if ok else f"bold {THEME_ERR}")
            return False
        return False

    if ui.mode == "credits":
        if key in ("\x1b", "\r", "\n") or key.lower() == "c":
            ui.mode = "normal"
        return False

    if ui.mode == "edit_pick":
        sites = monitor.get_snapshot()["custom_sites"]
        if not sites:
            ui.mode = "normal"
            return False
        pick_cursor = int(getattr(ui, "edit_pick_cursor", 0))
        if key == "\x1b":
            ui.mode = "normal"
            _set_toast(ui, tr(lang, "msg_cancelled"), THEME_MUTED)
            return False
        if key == "UP" or key.lower() == "k":
            setattr(ui, "edit_pick_cursor", (pick_cursor - 1) % len(sites))
            return False
        if key == "DOWN" or key.lower() == "j":
            setattr(ui, "edit_pick_cursor", (pick_cursor + 1) % len(sites))
            return False
        if key in ("\r", "\n"):
            chosen = sites[pick_cursor]
            setattr(ui, "edit_index", pick_cursor)
            setattr(ui, "add_cursor", 0)
            setattr(ui, "add_host", chosen.host)
            setattr(ui, "add_port", str(chosen.port))
            setattr(ui, "add_name", chosen.name)
            setattr(ui, "add_method", chosen.method)
            setattr(ui, "add_mute", chosen.mute_when_internet_down)
            setattr(ui, "add_error", "")
            ui.mode = "edit_site"
            return False
        if key.isdigit() and 1 <= int(key) <= len(sites):
            idx = int(key) - 1
            chosen = sites[idx]
            setattr(ui, "edit_index", idx)
            setattr(ui, "add_cursor", 0)
            setattr(ui, "add_host", chosen.host)
            setattr(ui, "add_port", str(chosen.port))
            setattr(ui, "add_name", chosen.name)
            setattr(ui, "add_method", chosen.method)
            setattr(ui, "add_mute", chosen.mute_when_internet_down)
            setattr(ui, "add_error", "")
            ui.mode = "edit_site"
            return False
        return False

    if ui.mode == "edit_ref_pick":
        refs = monitor.contexts[0].references
        total_items = 1 + len(refs)
        pick_cursor = int(getattr(ui, "ref_pick_cursor", 0))
        if key == "\x1b":
            ui.mode = "normal"
            _set_toast(ui, tr(lang, "msg_cancelled"), THEME_MUTED)
            return False
        if key == "UP" or key.lower() == "k":
            setattr(ui, "ref_pick_cursor", (pick_cursor - 1) % total_items)
            return False
        if key == "DOWN" or key.lower() == "j":
            setattr(ui, "ref_pick_cursor", (pick_cursor + 1) % total_items)
            return False
        chosen_idx: int | None = None
        if key in ("\r", "\n"):
            chosen_idx = pick_cursor
        elif key.isdigit() and 1 <= int(key) <= total_items:
            chosen_idx = int(key) - 1
        if chosen_idx is not None:
            if chosen_idx == 0:
                setattr(ui, "dns_cursor", 0)
                setattr(ui, "dns_enabled", bool(monitor.config.get("check_dns_resolution", True)))
                setattr(ui, "dns_domain", str(monitor.config.get("dns_test_hostname", "google.com")))
                setattr(ui, "dns_server", str(monitor.config.get("dns_server", "")))
                setattr(ui, "add_error", "")
                ui.mode = "edit_dns"
            else:
                ref_idx = chosen_idx - 1
                ref = refs[ref_idx]
                setattr(ui, "edit_index", ref_idx)
                setattr(ui, "add_cursor", 0)
                setattr(ui, "add_host", ref.host)
                setattr(ui, "add_port", str(ref.port))
                setattr(ui, "add_name", ref.name)
                setattr(ui, "add_method", ref.method)
                setattr(ui, "add_error", "")
                ui.mode = "edit_ref"
        return False

    if ui.mode == "edit_dns":
        cursor = int(getattr(ui, "dns_cursor", 0))
        if key == "\x1b":
            ui.mode = "normal"
            setattr(ui, "add_error", "")
            _set_toast(ui, tr(lang, "msg_cancelled"), THEME_MUTED)
            return False
        if key in ("\t", "DOWN"):
            setattr(ui, "dns_cursor", (cursor + 1) % 3)
            setattr(ui, "add_error", "")
            return False
        if key == "UP":
            setattr(ui, "dns_cursor", (cursor - 1) % 3)
            setattr(ui, "add_error", "")
            return False
        if cursor == 0 and key in (" ", "LEFT", "RIGHT"):
            setattr(ui, "dns_enabled", not bool(getattr(ui, "dns_enabled", True)))
            setattr(ui, "add_error", "")
            return False
        if key in ("\r", "\n"):
            enabled = bool(getattr(ui, "dns_enabled", True))
            domain_raw = str(getattr(ui, "dns_domain", "")).strip()
            server_raw = str(getattr(ui, "dns_server", "")).strip()
            ok, msg = monitor.update_dns_settings(enabled, domain_raw, server_raw)
            if not ok:
                setattr(ui, "add_error", msg)
                return False
            ui.mode = "normal"
            setattr(ui, "add_error", "")
            _set_toast(ui, msg, THEME_OK)
            return False
        if key in ("\x08", "\x7f"):
            if cursor == 1:
                setattr(ui, "dns_domain", str(getattr(ui, "dns_domain", ""))[:-1])
                setattr(ui, "add_error", "")
            elif cursor == 2:
                setattr(ui, "dns_server", str(getattr(ui, "dns_server", ""))[:-1])
                setattr(ui, "add_error", "")
            return False
        if len(key) == 1 and key.isprintable() and key != " ":
            if cursor == 1:
                setattr(ui, "dns_domain", str(getattr(ui, "dns_domain", "")) + key)
                setattr(ui, "add_error", "")
            elif cursor == 2:
                setattr(ui, "dns_server", str(getattr(ui, "dns_server", "")) + key)
                setattr(ui, "add_error", "")
        return False

    if ui.mode in ("add_host", "add_name", "edit_site", "edit_ref"):
        is_ref = ui.mode == "edit_ref"
        is_edit = ui.mode in ("edit_site", "edit_ref")
        num_fields = 4 if is_ref else 5
        cursor = int(getattr(ui, "add_cursor", 0))
        if key == "\x1b":
            ui.mode, ui.buffer = "normal", ""
            setattr(ui, "add_error", "")
            _set_toast(ui, tr(lang, "msg_cancelled"), THEME_MUTED)
            return False
        if key in ("\t", "DOWN"):
            cursor = (cursor + 1) % num_fields
            setattr(ui, "add_cursor", cursor)
            setattr(ui, "add_error", "")
            if not is_edit:
                ui.mode = "add_name" if cursor == 2 else "add_host"
            return False
        if key == "UP":
            cursor = (cursor - 1) % num_fields
            setattr(ui, "add_cursor", cursor)
            setattr(ui, "add_error", "")
            if not is_edit:
                ui.mode = "add_name" if cursor == 2 else "add_host"
            return False
        if cursor == 3 and key in (" ", "LEFT", "RIGHT"):
            cur_m = str(getattr(ui, "add_method", "tcp"))
            setattr(ui, "add_method", "icmp" if cur_m == "tcp" else "tcp")
            setattr(ui, "add_error", "")
            return False
        if (not is_ref) and cursor == 4 and key in (" ", "LEFT", "RIGHT"):
            setattr(ui, "add_mute", not bool(getattr(ui, "add_mute", True)))
            setattr(ui, "add_error", "")
            return False
        if key in ("\r", "\n"):
            host_raw = str(getattr(ui, "add_host", "")).strip()
            port_raw = str(getattr(ui, "add_port", "443")).strip()
            name_raw = str(getattr(ui, "add_name", "")).strip()
            method_val = str(getattr(ui, "add_method", "tcp")).lower()
            mute_val = bool(getattr(ui, "add_mute", True))
            try:
                if not validate_host(host_raw):
                    # Backwards compatibility if user pasted host:port into Host/IP
                    host, parsed_port = parse_host_port(host_raw, default_port=443)
                    if not port_raw or port_raw == "443":
                        port_raw = str(parsed_port)
                else:
                    host = host_raw
                if method_val == "icmp":
                    port = 443
                else:
                    if not port_raw.isdigit() or not validate_port(int(port_raw)):
                        raise ValueError(
                            f"Invalid port: '{port_raw}' (1-65535)."
                            if lang == "en"
                            else f"Puerto inválido: '{port_raw}' (1-65535)."
                        )
                    port = int(port_raw)
            except ValueError as exc:
                setattr(ui, "add_error", str(exc))
                setattr(ui, "add_cursor", 0 if not validate_host(host_raw) else 1)
                if not is_edit:
                    ui.mode = "add_host"
                return False
            if (not is_edit) and cursor == 0 and not name_raw:
                ui.pending_host, ui.pending_port = host, port
                setattr(ui, "add_cursor", 2)
                setattr(ui, "add_error", "")
                ui.mode = "add_name"
                return False
            if is_ref:
                edit_idx = int(getattr(ui, "edit_index", 0))
                ok, msg = monitor.update_reference(edit_idx, host, port, name_raw, method=method_val)
            elif is_edit:
                edit_idx = int(getattr(ui, "edit_index", 0))
                ok, msg = monitor.update_site(
                    edit_idx, host, port, name_raw, method=method_val, mute_when_internet_down=mute_val
                )
            else:
                ok, msg = monitor.add_site(
                    host, port, name_raw, method=method_val, mute_when_internet_down=mute_val
                )
            if not ok:
                setattr(ui, "add_error", msg)
                return False
            ui.mode, ui.buffer = "normal", ""
            setattr(ui, "add_error", "")
            _set_toast(ui, msg, THEME_OK)
            return False
        if key in ("\x08", "\x7f"):
            if cursor == 0:
                setattr(ui, "add_host", str(getattr(ui, "add_host", ""))[:-1])
                setattr(ui, "add_error", "")
            elif cursor == 1:
                setattr(ui, "add_port", str(getattr(ui, "add_port", ""))[:-1])
                setattr(ui, "add_error", "")
            elif cursor == 2:
                setattr(ui, "add_name", str(getattr(ui, "add_name", ""))[:-1])
                setattr(ui, "add_error", "")
            return False
        if len(key) == 1 and key.isprintable():
            if cursor == 0 and key != " ":
                setattr(ui, "add_host", str(getattr(ui, "add_host", "")) + key)
                setattr(ui, "add_error", "")
            elif cursor == 1 and key.isdigit():
                cur_p = str(getattr(ui, "add_port", ""))
                if len(cur_p) < 5:
                    setattr(ui, "add_port", cur_p + key)
                    setattr(ui, "add_error", "")
            elif cursor == 2:
                setattr(ui, "add_name", str(getattr(ui, "add_name", "")) + key)
                setattr(ui, "add_error", "")
        return False

    if ui.mode != "normal":
        if key == "\x1b":
            ui.mode, ui.buffer = "normal", ""
            _set_toast(ui, tr(lang, "msg_cancelled"), THEME_MUTED)
            return False
        if key in ("\r", "\n"):
            entry = ui.buffer.strip()
            ui.buffer = ""
            if ui.mode == "remove":
                if not entry.isdigit():
                    ui.mode = "normal"
                    _set_toast(ui, tr(lang, "msg_invalid_number"), f"bold {THEME_ERR}")
                else:
                    ok, msg = monitor.remove_site(int(entry) - 1)
                    ui.mode = "normal"
                    _set_toast(ui, msg, THEME_OK if ok else f"bold {THEME_ERR}")
            return False
        if key in ("\x08", "\x7f"):
            ui.buffer = ui.buffer[:-1]
            return False
        if len(key) == 1 and key.isprintable():
            ui.buffer += key
        return False

    cmd = key.lower()
    if cmd == "q":
        return True
    if cmd == "a":
        ui.mode, ui.buffer = "add_host", ""
        setattr(ui, "add_cursor", 0)
        setattr(ui, "add_host", "")
        setattr(ui, "add_port", "443")
        setattr(ui, "add_name", "")
        setattr(ui, "add_method", "tcp")
        setattr(ui, "add_mute", True)
        setattr(ui, "add_error", "")
        _set_toast(ui, "")
    elif cmd == "e":
        if not monitor.get_snapshot()["custom_sites"]:
            _set_toast(ui, tr(lang, "msg_no_sites_edit"), THEME_WARN)
        else:
            setattr(ui, "edit_pick_cursor", 0)
            ui.mode, ui.buffer = "edit_pick", ""
            _set_toast(ui, "")
    elif cmd == "r":
        setattr(ui, "ref_pick_cursor", 0)
        ui.mode, ui.buffer = "edit_ref_pick", ""
        _set_toast(ui, "")
    elif cmd == "d":
        if not monitor.get_snapshot()["custom_sites"]:
            _set_toast(ui, tr(lang, "msg_no_sites"), THEME_WARN)
        else:
            ui.mode, ui.buffer = "remove", ""
            _set_toast(ui, "")
    elif cmd == "i":
        ui.available_interfaces = monitor.list_available_interfaces()
        active_names = {c.iface.name.lower() for c in monitor.contexts}
        if active_names == {"default"}:
            ui.iface_selected = {0}
            ui.iface_cursor = 0
        else:
            matched = {
                idx
                for idx, ifc in enumerate(ui.available_interfaces, start=1)
                if ifc.name.lower() in active_names
            }
            ui.iface_selected = matched if matched else {0}
            ui.iface_cursor = min(ui.iface_selected)
        ui.iface_preset = None
        ui.mode, ui.buffer = "interfaces", ""
        _set_toast(ui, "")
    elif cmd == "b":
        mode = monitor.toggle_alarm_mode()
        mode_lbl = tr(lang, "mode_continuity" if mode == "continuity" else "mode_events").lower()
        _set_toast(ui, tr(lang, "msg_alarm_mode", mode=mode_lbl), THEME_ACCENT)
    elif cmd == "m":
        enabled = monitor.toggle_audio()
        _set_toast(ui, tr(lang, "msg_audio_on" if enabled else "msg_audio_off"), THEME_ACCENT)
    elif cmd == "v":
        visual = monitor.toggle_visual_mode()
        _set_toast(ui, tr(lang, "msg_visual_on" if visual else "msg_visual_off"), THEME_ACCENT)
    elif cmd == "l":
        new_lang = monitor.cycle_language()
        label = LANGUAGE_LABELS.get(new_lang, new_lang)
        _set_toast(ui, tr(new_lang, "msg_lang_changed", label=label, code=new_lang.upper()), THEME_ACCENT)
    elif cmd == "c":
        ui.mode, ui.buffer = "credits", ""
        _set_toast(ui, "")
    return False


def run_tui(monitor: ContinuityMonitor) -> None:
    """Start background monitoring, key capture, and the live Rich dashboard."""
    console = Console()
    ui = UIState()
    stop_event = threading.Event()
    key_queue: queue.Queue[str] = queue.Queue()

    def _monitor_loop() -> None:
        while not stop_event.is_set():
            start = time.monotonic()
            monitor.run_cycle()
            wait_s = max(0.05, float(monitor.config["interval_s"]) - (time.monotonic() - start))
            stop_event.wait(wait_s)

    mon_thread = threading.Thread(target=_monitor_loop, daemon=True)
    key_reader = KeyReader(key_queue, stop_event)
    monitor.audio.start()
    mon_thread.start()
    key_reader.start()

    def _frame() -> object:
        snap = monitor.get_snapshot()
        has_outage = bool(
            snap.get("internet_status") == "DOWN"
            or snap.get("dns_alert")
            or any(
                s.status == "DOWN"
                and not (ic.get("internet_status") == "DOWN" and s.mute_when_internet_down)
                for ic in snap.get("interfaces", [])
                for s in ic.get("custom_sites", [])
            )
        )
        was_outage = bool(getattr(ui, "_was_outage", False))
        if has_outage:
            setattr(ui, "recovery_banner_until", 0.0)
        elif was_outage and snap.get("visual_mode"):
            setattr(ui, "recovery_banner_until", time.monotonic() + 3.5)
        setattr(ui, "_was_outage", has_outage)
        return render_shell(
            build_view(snap, ui, console_size=console.size),
            console_size=console.size,
        )

    try:
        with Live(
            _frame(),
            console=console,
            refresh_per_second=6,
            screen=True,
            vertical_overflow="crop",
        ) as live:
            console.clear()
            prev_mode = ui.mode
            prev_size = console.size
            while not stop_event.is_set():
                try:
                    key = key_queue.get(timeout=0.15)
                    if handle_keypress(key, monitor, ui):
                        stop_event.set()
                        break
                except queue.Empty:
                    pass
                until = getattr(ui, "message_until", 0.0)
                if ui.message and until and time.monotonic() >= until:
                    _set_toast(ui, "")
                cur_size = console.size
                if ui.mode != prev_mode or cur_size != prev_size:
                    console.clear()
                    prev_mode = ui.mode
                    prev_size = cur_size
                    live.update(_frame(), refresh=True)
                else:
                    live.update(_frame())
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        mon_thread.join(timeout=2.0)
        monitor.audio.stop()
        monitor.logger.record("PROGRAM_STOP", "SYSTEM", "")


