"""Interactive Rich TUI lifecycle, keyboard reader, and event loop."""

from __future__ import annotations

import os
import queue
import select
import subprocess
import sys
import threading
import time
from pathlib import Path

from rich.console import Console
from rich.live import Live

if sys.platform == "win32":
    import msvcrt
else:
    import termios
    import tty

from netprobe.core.engine import ContinuityMonitor
from netprobe.models import LANGUAGE_LABELS, UIState, parse_host_port, tr, validate_host, validate_port
from netprobe.tui.compact import render_compact
from netprobe.tui.theme import THEME_ACCENT, THEME_ERR, THEME_MUTED, THEME_OK, THEME_WARN
from netprobe.tui.widgets import build_view, render_shell

TOAST_DURATION_S = 3.0


def _open_log_file(path: Path) -> str | None:
    """Open the outage CSV log with the OS default text editor (non-blocking, no shell=True)."""
    if not path.exists():
        return "File not found"
    try:
        if sys.platform == "win32":
            try:
                subprocess.Popen(["notepad", str(path)])
            except OSError:
                os.startfile(str(path))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except OSError as exc:
        return str(exc)
    return None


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
        return {
            "H": "UP",
            "P": "DOWN",
            "K": "LEFT",
            "M": "RIGHT",
            "G": "HOME",
            "O": "END",
            "S": "DEL",
            "I": "PGUP",
            "Q": "PGDN",
        }.get(scan)
    return ch


def _read_key_posix() -> str | None:
    ready, _, _ = select.select([sys.stdin], [], [], 0.05)
    if not ready:
        return None
    ch = sys.stdin.read(1)
    if ch == "\x1b":
        # Parse ANSI navigation keys while discarding other escape sequences.
        if select.select([sys.stdin], [], [], 0.03)[0]:
            seq1 = sys.stdin.read(1)
            seq2 = ""
            seq3 = ""
            if seq1 in ("[", "O") and select.select([sys.stdin], [], [], 0.01)[0]:
                seq2 = sys.stdin.read(1)
                if seq1 == "[" and seq2.isdigit() and select.select([sys.stdin], [], [], 0.01)[0]:
                    seq3 = sys.stdin.read(1)
            while select.select([sys.stdin], [], [], 0.01)[0]:
                sys.stdin.read(1)
            if seq1 in ("[", "O"):
                if seq2 == "A":
                    return "UP"
                if seq2 == "B":
                    return "DOWN"
                if seq2 == "C":
                    return "RIGHT"
                if seq2 == "D":
                    return "LEFT"
                if seq2 == "H":
                    return "HOME"
                if seq2 == "F":
                    return "END"
                if seq3 == "~":
                    return {
                        "1": "HOME",
                        "3": "DEL",
                        "4": "END",
                        "5": "PGUP",
                        "6": "PGDN",
                        "7": "HOME",
                        "8": "END",
                    }.get(seq2)
            return None
    return ch


def _edit_text_field(
    ui: UIState,
    val_attr: str,
    pos_attr: str,
    key: str,
    char_filter: Any = None,
) -> bool:
    """Apply cursor-based text editing (LEFT/RIGHT/HOME/END/Backspace/DEL/insert) to a UIState field."""
    val = str(getattr(ui, val_attr, ""))
    pos = max(0, min(int(getattr(ui, pos_attr, len(val))), len(val)))
    if key == "LEFT":
        setattr(ui, pos_attr, max(0, pos - 1))
        return True
    if key == "RIGHT":
        setattr(ui, pos_attr, min(len(val), pos + 1))
        return True
    if key == "HOME":
        setattr(ui, pos_attr, 0)
        return True
    if key == "END":
        setattr(ui, pos_attr, len(val))
        return True
    if key in ("\x08", "\x7f"):
        if pos > 0:
            setattr(ui, val_attr, val[:pos - 1] + val[pos:])
            setattr(ui, pos_attr, pos - 1)
            setattr(ui, "add_error", "")
        return True
    if key == "DEL":
        if pos < len(val):
            setattr(ui, val_attr, val[:pos] + val[pos + 1:])
            setattr(ui, "add_error", "")
        return True
    if len(key) == 1 and key.isprintable():
        if char_filter is None or char_filter(key):
            setattr(ui, val_attr, val[:pos] + key + val[pos:])
            setattr(ui, pos_attr, pos + 1)
            setattr(ui, "add_error", "")
        return True
    return False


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
        if key.lower() == "n" or key == "\t":
            target_name = "default" if ui.iface_cursor == 0 else ui.available_interfaces[ui.iface_cursor - 1].name
            new_val = monitor.toggle_interface_alert(target_name)
            ui.iface_alerts[target_name] = new_val
            return False
        if key in ("\r", "\n"):
            if not ui.iface_preset and not ui.iface_selected:
                _set_toast(ui, tr(lang, "msg_interfaces_none_selected"), f"bold {THEME_WARN}")
                return False
            if ui.iface_preset:
                specs = [ui.iface_preset]
            else:
                specs = []
                for i in sorted(ui.iface_selected):
                    if i == 0:
                        specs.append("default")
                    elif 1 <= i <= len(ui.available_interfaces):
                        specs.append(ui.available_interfaces[i - 1].name)
            ok, msg = monitor.set_interfaces(specs)
            ui.mode = "normal"
            ui.iface_preset = None
            _set_toast(ui, msg, THEME_OK if ok else f"bold {THEME_ERR}")
            return False
        return False

    if ui.mode == "credits":
        if key.lower() == "x":
            ui.mode = "reset_confirm"
            return False
        if key in ("\x1b", "\r", "\n") or key.lower() == "c":
            ui.mode = "normal"
        return False

    if ui.mode == "edit_pick":
        items = list(getattr(ui, "edit_items", []))
        if not items:
            ui.mode = "normal"
            return False
        pick_cursor = int(getattr(ui, "edit_pick_cursor", 0))
        if key == "\x1b":
            ui.mode = "normal"
            _set_toast(ui, tr(lang, "msg_cancelled"), THEME_MUTED)
            return False
        if key == "UP" or key.lower() == "k":
            setattr(ui, "edit_pick_cursor", (pick_cursor - 1) % len(items))
            return False
        if key == "DOWN" or key.lower() == "j":
            setattr(ui, "edit_pick_cursor", (pick_cursor + 1) % len(items))
            return False
        chosen_pos: int | None = None
        if key in ("\r", "\n"):
            chosen_pos = pick_cursor
        elif key.isdigit() and 1 <= int(key) <= len(items):
            chosen_pos = int(key) - 1
        if chosen_pos is not None:
            kind, real_idx, _name, _dest, _method = items[chosen_pos]
            if kind == "dns":
                dom_v = str(monitor.config.get("dns_test_hostname", "google.com"))
                srv_v = str(monitor.config.get("dns_server", ""))
                setattr(ui, "dns_cursor", 0)
                setattr(ui, "dns_enabled", bool(monitor.config.get("check_dns_resolution", True)))
                setattr(ui, "dns_domain", dom_v)
                setattr(ui, "dns_server", srv_v)
                setattr(ui, "dns_domain_pos", len(dom_v))
                setattr(ui, "dns_server_pos", len(srv_v))
                setattr(ui, "add_error", "")
                ui.mode = "edit_dns"
            elif kind == "internet":
                ref = monitor.config["internet_references"][real_idx]
                setattr(ui, "edit_index", real_idx)
                setattr(ui, "add_cursor", 0)
                setattr(ui, "add_host", ref["host"])
                setattr(ui, "add_port", str(ref["port"]))
                setattr(ui, "add_name", ref["name"])
                setattr(ui, "add_host_pos", len(ref["host"]))
                setattr(ui, "add_port_pos", len(str(ref["port"])))
                setattr(ui, "add_name_pos", len(ref["name"]))
                setattr(ui, "add_method", ref["method"])
                setattr(ui, "add_target_type", "internet")
                setattr(ui, "add_interfaces", list(ref.get("interfaces", [])))
                setattr(ui, "add_iface_choices", [c.iface.name for c in monitor.contexts])
                setattr(ui, "add_error", "")
                ui.mode = "edit_ref"
            else:
                chosen = monitor.config["custom_sites"][real_idx]
                setattr(ui, "edit_index", real_idx)
                setattr(ui, "add_cursor", 0)
                setattr(ui, "add_host", chosen["host"])
                setattr(ui, "add_port", str(chosen["port"]))
                setattr(ui, "add_name", chosen["name"])
                setattr(ui, "add_host_pos", len(chosen["host"]))
                setattr(ui, "add_port_pos", len(str(chosen["port"])))
                setattr(ui, "add_name_pos", len(chosen["name"]))
                setattr(ui, "add_method", chosen["method"])
                setattr(ui, "add_target_type", "service")
                setattr(ui, "add_mute", chosen.get("mute_when_internet_down", True))
                setattr(ui, "add_interfaces", list(chosen.get("interfaces", [])))
                setattr(ui, "add_iface_choices", [c.iface.name for c in monitor.contexts])
                setattr(ui, "add_error", "")
                ui.mode = "edit_site"
            return False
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
        if cursor == 1:
            _edit_text_field(ui, "dns_domain", "dns_domain_pos", key, char_filter=lambda c: c != " ")
        elif cursor == 2:
            _edit_text_field(ui, "dns_server", "dns_server_pos", key, char_filter=lambda c: c != " ")
        return False

    if ui.mode in ("add_host", "add_name", "edit_site", "edit_ref"):
        is_ref = ui.mode == "edit_ref"
        is_edit = ui.mode in ("edit_site", "edit_ref")
        target_type = str(getattr(ui, "add_target_type", "internet" if is_ref else "service")).lower()
        num_fields = 6 if target_type == "internet" else 7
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
            if not is_edit:
                setattr(ui, "add_target_type", "internet" if target_type == "service" else "service")
            setattr(ui, "add_error", "")
            return False
        if (not is_ref) and target_type == "service" and cursor == 5 and key in (" ", "LEFT", "RIGHT"):
            setattr(ui, "add_mute", not bool(getattr(ui, "add_mute", True)))
            setattr(ui, "add_error", "")
            return False
        ifaces_cursor = 5 if target_type == "internet" else 6
        if cursor == ifaces_cursor and key == " ":
            setattr(ui, "site_ifaces_choices", [c.iface.name for c in monitor.contexts])
            setattr(ui, "site_ifaces_cursor", 0)
            setattr(ui, "site_ifaces_return_mode", ui.mode)
            ui.mode = "site_ifaces"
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
                sel_ifaces = list(getattr(ui, "add_interfaces", []))
                ok, msg = monitor.update_reference(
                    edit_idx, host, port, name_raw, method=method_val, interfaces=sel_ifaces
                )
            elif is_edit:
                edit_idx = int(getattr(ui, "edit_index", 0))
                sel_ifaces = list(getattr(ui, "add_interfaces", []))
                ok, msg = monitor.update_site(
                    edit_idx, host, port, name_raw, method=method_val,
                    mute_when_internet_down=mute_val, interfaces=sel_ifaces,
                )
            elif target_type == "internet":
                sel_ifaces = list(getattr(ui, "add_interfaces", []))
                ok, msg = monitor.add_reference(
                    host, port, name_raw, method=method_val, interfaces=sel_ifaces
                )
            else:
                sel_ifaces = list(getattr(ui, "add_interfaces", []))
                ok, msg = monitor.add_site(
                    host, port, name_raw, method=method_val,
                    mute_when_internet_down=mute_val, interfaces=sel_ifaces,
                )
            if not ok:
                setattr(ui, "add_error", msg)
                return False
            ui.mode, ui.buffer = "normal", ""
            setattr(ui, "add_error", "")
            _set_toast(ui, msg, THEME_OK)
            return False
        if cursor == 0:
            _edit_text_field(ui, "add_host", "add_host_pos", key, char_filter=lambda c: c != " ")
        elif cursor == 1:
            _edit_text_field(ui, "add_port", "add_port_pos", key, char_filter=str.isdigit)
        elif cursor == 2:
            _edit_text_field(ui, "add_name", "add_name_pos", key)
        return False

    if ui.mode == "site_ifaces":
        choices = list(getattr(ui, "site_ifaces_choices", []))
        total_rows = 1 + len(choices)
        cur_pos = int(getattr(ui, "site_ifaces_cursor", 0))
        if key in ("\x1b", "\r", "\n"):
            ui.mode = str(getattr(ui, "site_ifaces_return_mode", "add_host"))
            return False
        if key == "UP" or key.lower() == "k":
            setattr(ui, "site_ifaces_cursor", (cur_pos - 1) % total_rows)
            return False
        if key == "DOWN" or key.lower() == "j":
            setattr(ui, "site_ifaces_cursor", (cur_pos + 1) % total_rows)
            return False
        if key == " ":
            if cur_pos == 0:
                setattr(ui, "add_interfaces", [])
            elif 1 <= cur_pos <= len(choices):
                target_name = choices[cur_pos - 1]
                cur_list = list(getattr(ui, "add_interfaces", []))
                existing_idx = next((i for i, x in enumerate(cur_list) if x.lower() == target_name.lower()), None)
                if existing_idx is not None:
                    cur_list.pop(existing_idx)
                else:
                    cur_list.append(target_name)
                setattr(ui, "add_interfaces", cur_list)
            return False
        return False

    if ui.mode == "history":
        if bool(getattr(ui, "history_clear_confirm", False)):
            if key.lower() in ("s", "y") or key in ("\r", "\n"):
                archived, arc_name, err = monitor.logger.archive_and_clear()
                setattr(ui, "history_rows", monitor.logger.read_history(limit=500))
                setattr(ui, "history_offset", 0)
                setattr(ui, "history_clear_confirm", False)
                setattr(ui, "history_stat", None)
                setattr(ui, "history_path", str(monitor.logger.path.resolve()))
                if err:
                    _set_toast(ui, err, f"bold {THEME_ERR}")
                elif archived and arc_name:
                    _set_toast(
                        ui,
                        f"Archivado: {arc_name}" if lang == "es" else f"Archived: {arc_name}",
                        THEME_OK,
                    )
                else:
                    _set_toast(
                        ui,
                        "El historial ya está limpio." if lang == "es" else "History is already clean.",
                        THEME_MUTED,
                    )
            elif key.lower() == "n" or key == "\x1b":
                setattr(ui, "history_clear_confirm", False)
            return False
        rows: list[dict[str, str]] = list(getattr(ui, "history_rows", []))
        max_off = max(0, len(rows) - 3)
        offset = max(0, min(int(getattr(ui, "history_offset", 0)), max_off))
        if key in ("\x1b", "q", "Q", "\r", "\n"):
            ui.mode = "normal"
            return False
        if key.lower() == "o":
            err = _open_log_file(monitor.logger.path.resolve())
            if err:
                setattr(ui, "open_err_msg", err)
                setattr(ui, "open_err_path", str(monitor.logger.path.resolve()))
                ui.mode = "history_open_error"
            else:
                _set_toast(ui, tr(lang, "msg_file_opened", name=monitor.logger.path.name), THEME_OK)
            return False
        if key.lower() == "c":
            if not rows:
                _set_toast(
                    ui,
                    "El historial ya está limpio." if lang == "es" else "History is already clean.",
                    THEME_MUTED,
                )
            else:
                setattr(ui, "history_clear_confirm", True)
            return False
        if key == "UP" or key.lower() == "k":
            setattr(ui, "history_offset", max(0, offset - 1))
        elif key == "DOWN" or key.lower() == "j":
            setattr(ui, "history_offset", min(max_off, offset + 1))
        elif key == "PGUP":
            setattr(ui, "history_offset", max(0, offset - 10))
        elif key == "PGDN":
            setattr(ui, "history_offset", min(max_off, offset + 10))
        elif key == "HOME":
            setattr(ui, "history_offset", 0)
        elif key == "END":
            setattr(ui, "history_offset", max_off)
        return False

    if ui.mode == "history_open_error":
        if key in ("\x1b", "\r", "\n", "q", "Q"):
            ui.mode = "history"
        return False

    if ui.mode == "compact_menu":
        if key in ("\x1b", "\r", "\n", "?"):
            ui.mode = "normal"
        return False

    if ui.mode == "vpn_confirm":
        if key == "\x1b":
            ui.mode = "normal"
            _set_toast(ui, tr(lang, "msg_cancelled"), THEME_MUTED)
            return False
        if key.lower() in ("s", "y") or key in ("\r", "\n"):
            monitor.set_vpn_mode(True, use_temp_default=True)
            ui.mode = "normal"
            _set_toast(
                ui,
                "VPN: ON (Defecto SO temporal)" if lang == "es" else "VPN: ON (Temp OS Default)",
                THEME_ACCENT,
            )
            return False
        if key.lower() == "n":
            monitor.set_vpn_mode(True, use_temp_default=False)
            ui.mode = "normal"
            _set_toast(ui, "VPN: ON", THEME_ACCENT)
            return False
        return False

    if ui.mode == "reset_confirm":
        if key == "\x1b":
            ui.mode = "normal"
            _set_toast(ui, tr(lang, "msg_cancelled"), THEME_MUTED)
            return False
        if key.lower() in ("s", "y") or key in ("\r", "\n"):
            msg = monitor.reset_to_defaults()
            ui.mode = "normal"
            setattr(ui, "dash_scroll", 0)
            _set_toast(ui, msg, THEME_OK)
            return False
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

    if key in ("UP", "DOWN", "PGUP", "PGDN", "HOME", "END"):
        cur_scroll = int(getattr(ui, "dash_scroll", 0))
        max_scroll = getattr(ui, "dash_max_scroll", None)
        page_sz = max(1, int(getattr(ui, "dash_page_size", 10)) - 1)
        if key == "UP":
            setattr(ui, "dash_scroll", max(0, cur_scroll - 1))
        elif key == "DOWN":
            nxt = cur_scroll + 1
            setattr(ui, "dash_scroll", min(max_scroll, nxt) if max_scroll is not None else nxt)
        elif key == "PGUP":
            setattr(ui, "dash_scroll", max(0, cur_scroll - page_sz))
        elif key == "PGDN":
            nxt = cur_scroll + page_sz
            setattr(ui, "dash_scroll", min(max_scroll, nxt) if max_scroll is not None else nxt)
        elif key == "HOME":
            setattr(ui, "dash_scroll", 0)
        elif key == "END" and max_scroll is not None:
            setattr(ui, "dash_scroll", max_scroll)
        return False

    if key == "?":
        ui.mode = "compact_menu"
        _set_toast(ui, "")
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
        setattr(ui, "add_host_pos", 0)
        setattr(ui, "add_port_pos", 3)
        setattr(ui, "add_name_pos", 0)
        setattr(ui, "add_method", "tcp")
        setattr(ui, "add_target_type", "service")
        setattr(ui, "add_mute", True)
        setattr(ui, "add_interfaces", [])
        setattr(ui, "add_iface_choices", [c.iface.name for c in monitor.contexts])
        setattr(ui, "add_error", "")
        _set_toast(ui, "")
    elif cmd == "e":
        edit_items: list[tuple[str, int, str, str, str]] = []
        for i, s in enumerate(monitor.config["custom_sites"]):
            dest = s["host"] if s["method"] in ("icmp", "dns") else f"{s['host']}:{s['port']}"
            edit_items.append(("service", i, s["name"], dest, s["method"].upper()))
        for i, r in enumerate(monitor.config["internet_references"]):
            dest = r["host"] if r["method"] == "icmp" else f"{r['host']}:{r['port']}"
            edit_items.append(("internet", i, r["name"], dest, r["method"].upper()))
        dns_srv = str(monitor.config.get("dns_server", "")).strip()
        dns_lbl = f"DNS ({dns_srv})" if dns_srv else tr(lang, "name_system_dns")
        dns_host = str(monitor.config.get("dns_test_hostname", "google.com")) if monitor.config.get("check_dns_resolution", True) else "OFF"
        edit_items.append(("dns", 0, dns_lbl, dns_host, "DNS"))
        setattr(ui, "edit_items", edit_items)
        setattr(ui, "edit_pick_cursor", 0)
        ui.mode, ui.buffer = "edit_pick", ""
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
        matched = {
            idx
            for idx, ifc in enumerate(ui.available_interfaces, start=1)
            if ifc.name.lower() in active_names
        }
        if "default" in active_names:
            matched.add(0)
        ui.iface_selected = matched if matched else {0}
        ui.iface_cursor = min(ui.iface_selected)
        ui.iface_preset = None
        ui.iface_alerts = dict(monitor.config.get("interface_alerts", {}))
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
    elif cmd == "x":
        ui.mode, ui.buffer = "reset_confirm", ""
        _set_toast(ui, "")
    elif cmd == "h":
        p = monitor.logger.path
        setattr(ui, "history_rows", monitor.logger.read_history(limit=500))
        setattr(ui, "history_offset", 0)
        setattr(ui, "history_clear_confirm", False)
        setattr(ui, "history_path", str(p.resolve()))
        try:
            if p.exists():
                st = p.stat()
                setattr(ui, "history_stat", (st.st_mtime_ns, st.st_size, getattr(st, "st_ino", 0)))
            else:
                setattr(ui, "history_stat", None)
        except OSError:
            setattr(ui, "history_stat", None)
        ui.mode, ui.buffer = "history", ""
        _set_toast(ui, "")
    elif cmd == "p":
        if bool(monitor.config.get("vpn_mode", False)):
            monitor.set_vpn_mode(False)
            _set_toast(ui, "Modo VPN: OFF" if lang == "es" else "VPN Mode: OFF", THEME_MUTED)
        else:
            ifaces_cfg = monitor.config.get("interfaces", ["default"])
            if ifaces_cfg and ifaces_cfg != ["default"]:
                ui.mode, ui.buffer = "vpn_confirm", ""
                _set_toast(ui, "")
            else:
                monitor.set_vpn_mode(True, use_temp_default=False)
                _set_toast(ui, "Modo VPN: ON" if lang == "es" else "VPN Mode: ON", THEME_ACCENT)
    return False


def run_tui(monitor: ContinuityMonitor, *, attach_alert: bool = False) -> None:
    """Launch the Textual TUI application with full keyboard and mouse support."""
    from netprobe.tui.textual_app import NetprobeApp

    NetprobeApp(monitor, attach_alert=attach_alert).run()


def run_rich_tui(monitor: ContinuityMonitor) -> None:
    """Legacy Rich Live fallback dashboard (kept for diagnostics)."""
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
        if ui.mode == "history":
            p = monitor.logger.path
            try:
                if p.exists():
                    st = p.stat()
                    cur_stat = (st.st_mtime_ns, st.st_size, getattr(st, "st_ino", 0))
                else:
                    cur_stat = None
            except OSError:
                cur_stat = None
            if cur_stat != getattr(ui, "history_stat", None):
                old_len = len(getattr(ui, "history_rows", []))
                new_rows = monitor.logger.read_history(limit=500)
                setattr(ui, "history_rows", new_rows)
                setattr(ui, "history_stat", cur_stat)
                setattr(ui, "history_path", str(p.resolve()))
                cur_off = int(getattr(ui, "history_offset", 0))
                if cur_off > 0:
                    if len(new_rows) == 0:
                        setattr(ui, "history_offset", 0)
                    elif len(new_rows) > old_len:
                        setattr(ui, "history_offset", cur_off + (len(new_rows) - old_len))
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
        sz = console.size
        if sz.width < 70:
            return render_compact(snap, ui, sz.width, sz.height)
        return render_shell(
            build_view(snap, ui, console_size=sz),
            console_size=sz,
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


