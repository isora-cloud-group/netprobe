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
from netprobe.models import LANGUAGE_LABELS, UIState, parse_host_port, tr, validate_host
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

    if ui.mode in ("add_host", "add_name"):
        cursor = int(getattr(ui, "add_cursor", 0))
        if key == "\x1b":
            ui.mode, ui.buffer = "normal", ""
            setattr(ui, "add_error", "")
            _set_toast(ui, tr(lang, "msg_cancelled"), THEME_MUTED)
            return False
        if key in ("\t", "DOWN"):
            cursor = (cursor + 1) % 4
            setattr(ui, "add_cursor", cursor)
            setattr(ui, "add_error", "")
            ui.mode = "add_name" if cursor == 1 else "add_host"
            return False
        if key == "UP":
            cursor = (cursor - 1) % 4
            setattr(ui, "add_cursor", cursor)
            setattr(ui, "add_error", "")
            ui.mode = "add_name" if cursor == 1 else "add_host"
            return False
        if cursor == 2 and key in (" ", "LEFT", "RIGHT"):
            cur_m = str(getattr(ui, "add_method", "tcp"))
            setattr(ui, "add_method", "icmp" if cur_m == "tcp" else "tcp")
            setattr(ui, "add_error", "")
            return False
        if cursor == 3 and key in (" ", "LEFT", "RIGHT"):
            setattr(ui, "add_mute", not bool(getattr(ui, "add_mute", True)))
            setattr(ui, "add_error", "")
            return False
        if key in ("\r", "\n"):
            host_raw = str(getattr(ui, "add_host", "")).strip()
            name_raw = str(getattr(ui, "add_name", "")).strip()
            method_val = str(getattr(ui, "add_method", "tcp")).lower()
            mute_val = bool(getattr(ui, "add_mute", True))
            try:
                if method_val == "icmp":
                    if not validate_host(host_raw):
                        raise ValueError(f"Invalid host: '{host_raw}'." if lang == "en" else f"Host inválido: '{host_raw}'.")
                    host, port = host_raw, 443
                else:
                    host, port = parse_host_port(host_raw, default_port=443)
            except ValueError as exc:
                setattr(ui, "add_error", str(exc))
                setattr(ui, "add_cursor", 0)
                ui.mode = "add_host"
                return False
            if cursor == 0 and not name_raw:
                ui.pending_host, ui.pending_port = host, port
                setattr(ui, "add_cursor", 1)
                setattr(ui, "add_error", "")
                ui.mode = "add_name"
                return False
            ok, msg = monitor.add_site(host, port, name_raw, method=method_val, mute_when_internet_down=mute_val)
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
                setattr(ui, "add_name", str(getattr(ui, "add_name", ""))[:-1])
                setattr(ui, "add_error", "")
            return False
        if len(key) == 1 and key.isprintable():
            if cursor == 0 and key != " ":
                setattr(ui, "add_host", str(getattr(ui, "add_host", "")) + key)
                setattr(ui, "add_error", "")
            elif cursor == 1:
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
        setattr(ui, "add_name", "")
        setattr(ui, "add_method", "tcp")
        setattr(ui, "add_mute", True)
        setattr(ui, "add_error", "")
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
        return render_shell(
            build_view(monitor.get_snapshot(), ui, console_size=console.size),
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


