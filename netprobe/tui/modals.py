"""Textual ModalScreen dialogs for forms, pickers, history, interfaces, and confirmations."""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, TypeVar

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, DataTable, Input, LoadingIndicator, OptionList, Select, SelectionList, Static
from textual.widgets.selection_list import Selection

from netprobe.core.engine import ContinuityMonitor
from netprobe.core.remote import generate_bearer_token
from netprobe.models import (
    AUTHOR,
    ISORA_URL,
    LICENSE_ID,
    ORGANIZATION,
    NetworkInterface,
    parse_host_port,
    tr,
    validate_host,
    validate_port,
)
from netprobe.tui.theme import THEME_ACCENT, THEME_ERR, THEME_MUTED, THEME_OK, THEME_TEXT, THEME_WARN


def open_log_file_os(path: Path) -> str | None:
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


def _btn_text(key_tag: str, desc: str = "") -> Text:
    """Build a Rich Text button label so bracketed hotkeys are never stripped as markup."""
    t = Text(no_wrap=True)
    t.append(key_tag, style=f"bold {THEME_ACCENT}")
    if desc:
        t.append(f" {desc}", style=THEME_TEXT)
    return t


def _split_iso_date_time(ts_raw: str) -> tuple[str, str]:
    raw = ts_raw.strip()
    if raw:
        try:
            iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is not None:
                dt = dt.astimezone()
            return dt.strftime("%Y-%m-%d"), dt.strftime("%H:%M:%S")
        except ValueError:
            pass
    if "T" in raw:
        date_p, rest = raw.split("T", 1)
    elif " " in raw:
        date_p, rest = raw.split(" ", 1)
    else:
        return raw, "—"
    time_p = rest
    if "+" in time_p:
        time_p = time_p.split("+", 1)[0]
    elif "-" in time_p:
        time_p = time_p.split("-", 1)[0]
    elif time_p.endswith("Z"):
        time_p = time_p[:-1]
    return date_p, time_p[:8]


def handle_modal_home_end(screen: ModalScreen[Any], key: str) -> bool:
    """Jump to first/last item in a scrollable modal unless an Input is focused."""
    if isinstance(screen.focused, Input):
        return False
    for tbl in screen.query(DataTable):
        if tbl.row_count > 0:
            tbl.move_cursor(row=0 if key == "home" else tbl.row_count - 1)
            return True
    for sl in screen.query(SelectionList):
        if sl.option_count > 0:
            sl.highlighted = 0 if key == "home" else sl.option_count - 1
            if key == "home":
                sl.scroll_home(animate=False)
            else:
                sl.scroll_end(animate=False)
            return True
    for vs in screen.query(VerticalScroll):
        if key == "home":
            vs.scroll_home(animate=False)
        else:
            vs.scroll_end(animate=False)
        return True
    return False


def handle_modal_btn_left_right(screen: ModalScreen[Any], key: str) -> bool:
    """Move focus horizontally across footer .modal-btn buttons without intercepting Input."""
    focused = screen.focused
    if isinstance(focused, Input) or not isinstance(focused, Button) or not focused.has_class("modal-btn"):
        return False
    buttons = [b for b in screen.query(".modal-btn") if isinstance(b, Button) and b.display and not b.disabled]
    if len(buttons) <= 1 or focused not in buttons:
        return False
    idx = buttons.index(focused)
    nxt = (idx + 1) % len(buttons) if key == "right" else (idx - 1) % len(buttons)
    buttons[nxt].focus()
    return True


_ModalT = TypeVar("_ModalT")


class ModalNavMixin(ModalScreen[_ModalT]):
    """Global keyboard navigation base class for all Netprobe ModalScreen dialogs.

    Provides:
    - Direct Home/End scrolling and table/list jumps (never intercepting Input).
    - Horizontal Left/Right focus cycling across footer `.modal-btn` buttons.
    - Continuous Up/Down focus navigation, exiting DataTable/SelectionList at boundaries.
    """

    BINDINGS = [
        Binding("home", "nav_home", show=False, priority=True),
        Binding("end", "nav_end", show=False, priority=True),
    ]

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in ("nav_home", "nav_end") and isinstance(self.focused, Input):
            return False
        return True

    def action_nav_home(self) -> None:
        handle_modal_home_end(self, "home")

    def action_nav_end(self) -> None:
        handle_modal_home_end(self, "end")

    def handle_common_nav(self, event: events.Key, *, vertical_nav: bool = True) -> bool:
        """Handle standard Left/Right footer cycling and Up/Down field traversal."""
        if event.key in ("left", "right") and handle_modal_btn_left_right(self, event.key):
            event.stop()
            return True
        if not vertical_nav or event.key not in ("up", "down"):
            return False
        focused = self.focused
        if isinstance(focused, (VerticalScroll, OptionList, Select)):
            return False
        if isinstance(focused, DataTable):
            if event.key == "down":
                if focused.row_count == 0 or (
                    focused.cursor_row is not None and focused.cursor_row >= max(0, focused.row_count - 1)
                ):
                    event.stop()
                    event.prevent_default()
                    self.focus_next()
                    return True
            elif event.key == "up":
                if focused.row_count == 0 or focused.cursor_row == 0:
                    event.stop()
                    event.prevent_default()
                    self.focus_previous()
                    return True
            return False
        if isinstance(focused, SelectionList):
            if event.key == "down":
                if focused.option_count == 0 or (
                    focused.highlighted is not None and focused.highlighted >= max(0, focused.option_count - 1)
                ):
                    event.stop()
                    event.prevent_default()
                    self.focus_next()
                    return True
            elif event.key == "up":
                if focused.option_count == 0 or focused.highlighted == 0:
                    event.stop()
                    event.prevent_default()
                    self.focus_previous()
                    return True
            return False
        event.stop()
        event.prevent_default()
        if event.key == "down":
            self.focus_next()
        else:
            self.focus_previous()
        return True


class RunModeModal(ModalNavMixin[str | None]):
    """Clean selector for [S] Execution Mode: Server Mode vs Client Mode."""

    def __init__(self, lang: str, current_mode: str = "client") -> None:
        super().__init__()
        self.lang = lang
        self.current_mode = current_mode

    def compose(self) -> ComposeResult:
        srv_lbl = tr(self.lang, "run_mode_server")
        cli_lbl = tr(self.lang, "run_mode_client")
        if self.current_mode == "server":
            srv_lbl = f"● {srv_lbl}"
        else:
            cli_lbl = f"● {cli_lbl}"
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "run_mode_title"), classes="modal-title", markup=False)
            with VerticalScroll(classes="modal-body"):
                with Vertical(classes="info-card"):
                    yield Static(tr(self.lang, "run_mode_client_title"), classes="info-card-title", markup=False)
                    yield Static(tr(self.lang, "run_mode_client_desc"), classes="info-card-body", markup=False)
                with Vertical(classes="info-card"):
                    yield Static(tr(self.lang, "run_mode_server_title"), classes="info-card-title", markup=False)
                    yield Static(tr(self.lang, "run_mode_server_desc"), classes="info-card-body", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(srv_lbl, id="btn-mode-server", classes="modal-btn btn-primary" if self.current_mode == "server" else "modal-btn")
                yield Button(cli_lbl, id="btn-mode-client", classes="modal-btn btn-primary" if self.current_mode == "client" else "modal-btn")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#btn-cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-mode-server":
            self.dismiss("server")
        elif bid == "btn-mode-client":
            self.dismiss("client")
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            focused = self.focused
            if isinstance(focused, Button):
                event.stop()
                if focused.id == "btn-mode-server":
                    self.dismiss("server")
                elif focused.id == "btn-mode-client":
                    self.dismiss("client")
                else:
                    self.dismiss(None)


class StopServersConfirmModal(ModalNavMixin[bool]):
    """Confirm stopping active servers when switching from Server Mode to Client Mode (safe focus on No)."""

    def __init__(self, lang: str, count: int) -> None:
        super().__init__()
        self.lang = lang
        self.count = count

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "stop_servers_confirm_title"), classes="modal-title", markup=False)
            yield Static(tr(self.lang, "stop_servers_confirm_body", count=self.count), classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text(tr(self.lang, "btn_key_yes"), tr(self.lang, "btn_yes")), id="btn-yes", classes="modal-btn btn-danger")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_no")), id="btn-no", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#btn-no", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-yes")

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("s", "y"):
            event.stop()
            self.dismiss(True)
        elif event.key in ("escape", "n"):
            event.stop()
            self.dismiss(False)
        elif event.key == "enter":
            focused = self.focused
            event.stop()
            self.dismiss(focused is not None and focused.id == "btn-yes")


class LoadingModal(ModalNavMixin[bool]):
    """Centered non-blocking loading overlay with native LoadingIndicator and dynamic message."""

    def __init__(
        self,
        lang: str,
        message: str = "",
        *,
        cancellable: bool = False,
        on_cancel: Any = None,
    ) -> None:
        super().__init__()
        self.lang = lang
        self._message = message or tr(lang, "loading_generic")
        self._cancellable = cancellable
        self._on_cancel = on_cancel

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box loading-modal-box"):
            yield LoadingIndicator(id="loading-spinner")
            yield Static(self._message, id="loading-message", classes="modal-body-text", markup=False)
            if self._cancellable:
                yield Static(tr(self.lang, "loading_esc_hint"), id="loading-hint", classes="modal-hint modal-hint-center", markup=False)

    def set_message(self, message: str) -> None:
        self._message = message
        if self.is_mounted:
            self.query_one("#loading-message", Static).update(message)

    def on_key(self, event: events.Key) -> None:
        if event.key == "escape" and self._cancellable:
            event.stop()
            if callable(self._on_cancel):
                self._on_cancel()
            self.dismiss(False)


class AlarmModeHelpModal(ModalNavMixin[None]):
    """Compact help dialog explaining Events vs. Continuity alarm modes."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        ev_lbl = tr(self.lang, "mode_events")
        cont_lbl = tr(self.lang, "mode_continuity")
        ev_text = Text()
        ev_text.append(f"{ev_lbl}: ", style=f"bold {THEME_ACCENT}")
        ev_text.append(tr(self.lang, "alarm_mode_help_events"), style=THEME_TEXT)
        cont_text = Text()
        cont_text.append(f"{cont_lbl}: ", style=f"bold {THEME_ACCENT}")
        cont_text.append(tr(self.lang, "alarm_mode_help_continuity"), style=THEME_TEXT)
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "alarm_mode_help_title"), classes="modal-title", markup=False)
            yield Static(ev_text, classes="modal-body-text", markup=False)
            yield Static(cont_text, classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_back")), id="btn-alarm-help-back", classes="modal-btn btn-primary")

    def on_mount(self) -> None:
        self.query_one("#btn-alarm-help-back", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "enter", "q"):
            event.stop()
            self.dismiss(None)


class AlarmConfigModal(ModalNavMixin[None]):
    """Compact modal to configure Alarm Mode, Audio, and Visual Alert as a draft."""

    def __init__(self, monitor: ContinuityMonitor, on_changed: Any = None) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self._on_changed = on_changed
        self._orig_mode = str(self.monitor.config.get("alarm_mode", "continuity"))
        self._orig_audio = bool(self.monitor.config.get("audio_enabled", True))
        self._orig_visual = bool(self.monitor.config.get("visual_mode", False))
        self._draft_mode = self._orig_mode
        self._draft_audio = self._orig_audio
        self._draft_visual = self._orig_visual

    def _mode_btn_label(self) -> str:
        lbl = tr(self.lang, "mode_continuity" if self._draft_mode == "continuity" else "mode_events")
        return f"◀ {lbl} ▶"

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "alarm_modal_title"), classes="modal-title", markup=False)
            with VerticalScroll(classes="modal-body"):
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "alarm_lbl_mode"), classes="form-label", markup=False)
                    yield Button(self._mode_btn_label(), id="btn-alarm-mode", classes="form-toggle-btn")
                    info_btn = Button(Text("ⓘ", style=f"bold {THEME_ACCENT}"), id="btn-alarm-mode-info", classes="inline-info-btn")
                    info_btn.tooltip = tr(self.lang, "alarm_mode_help_tip")
                    yield info_btn
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "alarm_lbl_audio"), classes="form-label", markup=False)
                    yield Checkbox(tr(self.lang, "alarm_chk_audio"), value=self._draft_audio, id="chk-alarm-audio", classes="form-checkbox")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "alarm_lbl_visual"), classes="form-label", markup=False)
                    yield Checkbox(tr(self.lang, "alarm_chk_visual"), value=self._draft_visual, id="chk-alarm-visual", classes="form-checkbox")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(tr(self.lang, "btn_save"), id="btn-alarm-save", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-alarm-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#btn-alarm-cancel", Button).focus()

    def _toggle_mode(self) -> None:
        self._draft_mode = "events" if self._draft_mode == "continuity" else "continuity"
        self.query_one("#btn-alarm-mode", Button).label = self._mode_btn_label()

    def _open_mode_help(self) -> None:
        self.app.push_screen(AlarmModeHelpModal(self.lang))

    def _save_and_close(self) -> None:
        changed = (
            self._draft_mode != self._orig_mode
            or self._draft_audio != self._orig_audio
            or self._draft_visual != self._orig_visual
        )
        if not changed:
            self.dismiss(None)
            return
        if self._draft_mode != str(self.monitor.config.get("alarm_mode", "continuity")):
            self.monitor.toggle_alarm_mode()
        if self._draft_audio != bool(self.monitor.config.get("audio_enabled", True)):
            self.monitor.toggle_audio()
        if self._draft_visual != bool(self.monitor.config.get("visual_mode", False)):
            self.monitor.toggle_visual_mode()
        if callable(self._on_changed):
            self._on_changed("")
        self.dismiss(None)

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        cid = event.checkbox.id or ""
        if cid == "chk-alarm-audio":
            self._draft_audio = bool(event.value)
        elif cid == "chk-alarm-visual":
            self._draft_visual = bool(event.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-alarm-mode":
            self._toggle_mode()
        elif bid == "btn-alarm-mode-info":
            self._open_mode_help()
        elif bid == "btn-alarm-save":
            self._save_and_close()
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        focused = self.focused
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)
        elif event.key in ("space", "left", "right") and isinstance(focused, Button) and focused.id == "btn-alarm-mode":
            event.stop()
            self._toggle_mode()
        elif event.key in ("space", "enter") and isinstance(focused, Button) and focused.id == "btn-alarm-mode-info":
            event.stop()
            self._open_mode_help()
        elif event.key == "enter" and isinstance(focused, Button) and focused.id == "btn-alarm-save":
            event.stop()
            self._save_and_close()
        elif event.key == "enter" and isinstance(focused, Button) and focused.id == "btn-alarm-cancel":
            event.stop()
            self.dismiss(None)
        elif event.key == "enter" and focused is not None and focused.id in ("btn-alarm-mode", "chk-alarm-audio", "chk-alarm-visual"):
            event.stop()
            self.focus_next()


class OpenErrorModal(ModalNavMixin[None]):
    """Fallback modal when OS cannot open logs/outages.csv automatically."""

    def __init__(self, lang: str, err_msg: str, file_path: str) -> None:
        super().__init__()
        self.lang = lang
        self.err_msg = err_msg
        self.file_path = file_path

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "open_err_title"), classes="modal-title", markup=False)
            yield Static(tr(self.lang, "open_err_body", err=self.err_msg), classes="modal-body-text", markup=False)
            yield Static(Text(self.file_path, style=f"bold {THEME_ACCENT}"), classes="modal-body-text")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text("[Enter / Esc]", tr(self.lang, "btn_back")),
                    id="btn-back",
                    classes="modal-btn btn-primary",
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "enter", "q"):
            event.stop()
            self.dismiss(None)


class ArchiveConfirmModal(ModalNavMixin[bool]):
    """Confirm safe archive-and-clear of logs/outages.csv."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "modal_archive_title"), classes="modal-title", markup=False)
            yield Static(tr(self.lang, "modal_archive_body"), classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text(tr(self.lang, "btn_key_yes"), tr(self.lang, "btn_archive")),
                    id="btn-yes",
                    classes="modal-btn btn-primary",
                )
                yield Button(
                    _btn_text("[N / Esc]", tr(self.lang, "btn_cancel")),
                    id="btn-no",
                    classes="modal-btn",
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-yes")

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("enter", "s", "y"):
            event.stop()
            self.dismiss(True)
        elif event.key in ("escape", "n"):
            event.stop()
            self.dismiss(False)


class VpnConfirmModal(ModalNavMixin[str]):
    """Non-destructive confirmation when enabling VPN mode with physical NICs selected."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        title = tr(self.lang, "modal_vpn_title")
        body = tr(self.lang, "modal_vpn_body")
        lbl_yes = _btn_text(tr(self.lang, "btn_key_yes"), tr(self.lang, "btn_use_default"))
        lbl_keep = _btn_text("[N]", tr(self.lang, "btn_keep_nics"))
        lbl_cancel = _btn_text("[Esc]", tr(self.lang, "btn_cancel"))
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(title, classes="modal-title", markup=False)
            yield Static(body, classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(lbl_yes, id="btn-default", classes="modal-btn btn-primary")
                yield Button(lbl_keep, id="btn-keep", classes="modal-btn")
                yield Button(lbl_cancel, id="btn-cancel", classes="modal-btn")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-default":
            self.dismiss("default")
        elif event.button.id == "btn-keep":
            self.dismiss("keep")
        else:
            self.dismiss("cancel")

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("enter", "s", "y"):
            event.stop()
            self.dismiss("default")
        elif event.key == "n":
            event.stop()
            self.dismiss("keep")
        elif event.key == "escape":
            event.stop()
            self.dismiss("cancel")


class ResetConfirmModal(ModalNavMixin[bool]):
    """Confirm resetting config.json to factory defaults (logs/outages.csv is preserved)."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "reset_title"), classes="modal-title", markup=False)
            yield Static(tr(self.lang, "reset_prompt"), classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text(tr(self.lang, "btn_key_yes"), tr(self.lang, "reset_label")),
                    id="btn-reset",
                    classes="modal-btn btn-danger",
                )
                yield Button(
                    _btn_text("[Esc]", tr(self.lang, "btn_cancel")),
                    id="btn-cancel",
                    classes="modal-btn",
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-reset")

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("enter", "s", "y"):
            event.stop()
            self.dismiss(True)
        elif event.key == "escape":
            event.stop()
            self.dismiss(False)


class BackgroundConfirmModal(ModalNavMixin[bool]):
    """Confirm detaching Netprobe to background daemon mode (safe default focus on Cancel)."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "bg_confirm_title"), classes="modal-title", markup=False)
            yield Static(tr(self.lang, "bg_confirm_body"), classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text(tr(self.lang, "btn_key_yes"), tr(self.lang, "bg_btn_confirm")), id="btn-yes", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#btn-cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-yes")

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("s", "y"):
            event.stop()
            self.dismiss(True)
        elif event.key in ("escape", "n"):
            event.stop()
            self.dismiss(False)
        elif event.key == "enter":
            focused = self.focused
            event.stop()
            self.dismiss(focused is not None and focused.id == "btn-yes")


class DaemonQuitModal(ModalNavMixin[str | None]):
    """3-option exit modal when attached to a background daemon (safe focus on Return to background)."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-actions"):
            yield Static(tr(self.lang, "daemon_quit_title"), classes="modal-title", markup=False)
            yield Static(tr(self.lang, "daemon_quit_body"), classes="modal-hint", markup=False)
            with Vertical(classes="action-menu-list"):
                yield Button(tr(self.lang, "daemon_quit_bg"), id="dq-bg", classes="action-menu-btn")
                yield Button(tr(self.lang, "daemon_quit_stop"), id="dq-stop", classes="action-menu-btn")
                yield Button(tr(self.lang, "btn_cancel"), id="dq-cancel", classes="action-menu-btn")

    def on_mount(self) -> None:
        self.query_one("#dq-bg", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "dq-bg":
            self.dismiss("bg")
        elif bid == "dq-stop":
            self.dismiss("stop")
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            focused = self.focused
            if isinstance(focused, Button):
                event.stop()
                if focused.id == "dq-bg":
                    self.dismiss("bg")
                elif focused.id == "dq-stop":
                    self.dismiss("stop")
                else:
                    self.dismiss(None)


class InstallConfirmModal(ModalNavMixin[bool]):
    """Confirm installing or replacing Netprobe in user space (safe default focus on Cancel)."""

    def __init__(self, lang: str, status: dict[str, Any]) -> None:
        super().__init__()
        self.lang = lang
        self.status = status

    def compose(self) -> ComposeResult:
        installed = bool(self.status.get("installed"))
        old_v = str(self.status.get("installed_version") or "unknown")
        new_v = str(self.status.get("current_version") or "")
        dest = str(self.status.get("install_dir") or "")
        data_dir = str(Path(dest) / "data") if dest else ""
        body = (
            tr(self.lang, "inst_confirm_replace", old=old_v, new=new_v)
            if installed
            else tr(self.lang, "inst_body_new", new=new_v, dest=dest, data_dir=data_dir)
        )
        ok_lbl = tr(self.lang, "inst_btn_replace" if installed else "inst_btn_install")
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "inst_title"), classes="modal-title", markup=False)
            yield Static(body, classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text(tr(self.lang, "btn_key_yes"), ok_lbl), id="btn-yes", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#btn-cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-yes")

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("s", "y"):
            event.stop()
            self.dismiss(True)
        elif event.key in ("escape", "n"):
            event.stop()
            self.dismiss(False)
        elif event.key == "enter":
            focused = self.focused
            event.stop()
            self.dismiss(focused is not None and focused.id == "btn-yes")


class UninstallConfirmModal(ModalNavMixin[bool]):
    """Confirm clean uninstall preserving data/ and logs (safe default focus on Cancel)."""

    def __init__(self, lang: str, status: dict[str, Any]) -> None:
        super().__init__()
        self.lang = lang
        self.status = status

    def compose(self) -> ComposeResult:
        body = tr(
            self.lang,
            "uninst_confirm",
            dest=str(self.status.get("install_dir") or ""),
            data_dir=str(self.status.get("data_dir") or ""),
        )
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "uninst_title"), classes="modal-title", markup=False)
            yield Static(body, classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text(tr(self.lang, "btn_key_yes"), tr(self.lang, "uninst_btn")),
                    id="btn-yes",
                    classes="modal-btn btn-danger",
                )
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#btn-cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-yes")

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("s", "y"):
            event.stop()
            self.dismiss(True)
        elif event.key in ("escape", "n"):
            event.stop()
            self.dismiss(False)
        elif event.key == "enter":
            focused = self.focused
            event.stop()
            self.dismiss(focused is not None and focused.id == "btn-yes")


class InstallResultModal(ModalNavMixin[None]):
    """Compact informational result dialog for install/uninstall completion."""

    def __init__(self, lang: str, title: str, message: str) -> None:
        super().__init__()
        self.lang = lang
        self.res_title = title
        self.res_message = message

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(self.res_title, classes="modal-title", markup=False)
            yield Static(self.res_message, classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[Esc / Enter]", tr(self.lang, "btn_back")), id="btn-ok", classes="modal-btn btn-primary")

    def on_mount(self) -> None:
        self.query_one("#btn-ok", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "enter", "q"):
            event.stop()
            self.dismiss(None)


class CreditsModal(ModalNavMixin[str | None]):
    """Full credits, links, license, install status (when installed), and factory reset trigger."""

    def __init__(self, lang: str, install_status: dict[str, Any] | None = None) -> None:
        super().__init__()
        self.lang = lang
        self.install_status = install_status

    def compose(self) -> ComposeResult:
        title = tr(self.lang, "modal_credits_title")
        is_installed = bool(self.install_status and self.install_status.get("mode") == "installed")
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(title, classes="modal-title", markup=False)
            with VerticalScroll(classes="modal-body"):
                is_es = self.lang == "es"
                org_heading = "Organización" if is_es else "Organization"
                org_slogan = (
                    '"A problemas concretos, soluciones directas."'
                    if is_es
                    else '"Direct solutions to concrete problems."'
                )
                founder_heading = "Fundadora" if is_es else "Founder"
                org_title = Text(org_heading, style=f"bold {THEME_ACCENT}", justify="center")
                yield Static(org_title, classes="credits-line", markup=False)
                yield Static(ORGANIZATION, classes="credits-line", markup=False)
                yield Static(org_slogan, classes="credits-muted", markup=False)
                org_links = Text(justify="center", no_wrap=True)
                org_links.append("Website", style=f"link {ISORA_URL} {THEME_ACCENT}")
                yield Static(org_links, classes="credits-line", markup=False)

                yield Static("", classes="credits-muted", markup=False)

                founder_title = Text(founder_heading, style=f"bold {THEME_ACCENT}", justify="center")
                yield Static(founder_title, classes="credits-line", markup=False)
                yield Static(AUTHOR, classes="credits-line", markup=False)
                founder_links = Text(justify="center", no_wrap=True)
                founder_links.append("LinkedIn", style=f"link https://www.linkedin.com/in/sandra-puerto {THEME_ACCENT}")
                founder_links.append("  |  ", style=THEME_MUTED)
                founder_links.append("Website", style=f"link https://sandrapuerto.com {THEME_ACCENT}")
                yield Static(founder_links, classes="credits-line", markup=False)

                if self.install_status is not None:
                    path_st = tr(
                        self.lang,
                        "path_registered" if self.install_status.get("path_registered") else "path_not_registered",
                    )
                    inst_dir = str(self.install_status.get("install_dir") or "").strip()
                    if is_installed:
                        mode_lbl = "Modo: Instalado" if is_es else "Mode: Installed"
                        info_txt = (
                            tr(self.lang, "credits_install_info", path=inst_dir, path_st=path_st)
                            if inst_dir
                            else f"{mode_lbl} · PATH: {path_st}"
                        )
                    else:
                        mode_lbl = "Modo: Portable" if is_es else "Mode: Portable"
                        info_txt = (
                            f"{mode_lbl} · {inst_dir} · PATH: {path_st}"
                            if inst_dir
                            else f"{mode_lbl} · PATH: {path_st}"
                        )
                    yield Static("", classes="credits-muted", markup=False)
                    yield Static(info_txt, classes="credits-muted", markup=False)
            if is_installed and (self.app.size.width or 80) < 68:
                with Vertical(classes="modal-footer-dock"):
                    with Horizontal(classes="modal-btn-bar modal-btn-row-top"):
                        yield Button(_btn_text("[X]", tr(self.lang, "reset_label")), id="btn-reset", classes="modal-btn btn-danger")
                        yield Button(tr(self.lang, "uninst_btn"), id="btn-uninstall", classes="modal-btn btn-danger")
                    with Horizontal(classes="modal-btn-bar modal-btn-row-bottom"):
                        yield Button(
                            _btn_text("[Esc / Enter]", tr(self.lang, "btn_back")),
                            id="btn-close",
                            classes="modal-btn btn-primary",
                        )
            else:
                with Horizontal(classes="modal-btn-bar"):
                    yield Button(_btn_text("[X]", tr(self.lang, "reset_label")), id="btn-reset", classes="modal-btn btn-danger")
                    if is_installed:
                        yield Button(tr(self.lang, "uninst_btn"), id="btn-uninstall", classes="modal-btn btn-danger")
                    yield Button(
                        _btn_text("[Esc / Enter]", tr(self.lang, "btn_back")),
                        id="btn-close",
                        classes="modal-btn btn-primary",
                    )

    def on_mount(self) -> None:
        self.query_one("#btn-close", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-reset":
            self.dismiss("reset")
        elif event.button.id == "btn-uninstall":
            self.dismiss("uninstall")
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key == "x":
            event.stop()
            self.dismiss("reset")
        elif event.key in ("escape", "c"):
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            focused = self.focused
            event.stop()
            if focused is not None and focused.id == "btn-reset":
                self.dismiss("reset")
            elif focused is not None and focused.id == "btn-uninstall":
                self.dismiss("uninstall")
            else:
                self.dismiss(None)


class QuickMenuModal(ModalNavMixin[str | None]):
    """Full clickable hotkey menu opened from [?] in compact sidecar mode."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        title = tr(self.lang, "modal_quick_menu_title")
        entries = [
            ("a", "[A]", tr(self.lang, "hk_a")),
            ("e", "[E]", tr(self.lang, "hk_e")),
            ("d", "[D]", tr(self.lang, "hk_d")),
            ("i", "[I]", tr(self.lang, "hk_i")),
            ("h", "[H]", tr(self.lang, "hk_h")),
            ("p", "[P]", tr(self.lang, "hk_p")),
            ("b", "[B]", tr(self.lang, "hk_b")),
            ("m", "[M]", tr(self.lang, "hk_m")),
            ("v", "[V]", tr(self.lang, "hk_v")),
            ("l", "[L]", tr(self.lang, "hk_l")),
            ("c", "[C]", tr(self.lang, "hk_c")),
            ("x", "[X]", tr(self.lang, "hk_x")),
            ("q", "[Q]", tr(self.lang, "hk_q")),
        ]
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(title, classes="modal-title", markup=False)
            with VerticalScroll(classes="picker-scroll"):
                for act, tag, desc in entries:
                    yield Button(_btn_text(tag, desc), id=f"qm-{act}", classes="picker-row")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text("[Esc]", tr(self.lang, "btn_back")),
                    id="qm-close",
                    classes="modal-btn btn-primary",
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid.startswith("qm-") and bid != "qm-close":
            self.dismiss(bid[3:])
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "question_mark"):
            event.stop()
            self.dismiss(None)
        elif event.key in ("a", "e", "d", "i", "h", "p", "b", "m", "v", "l", "c", "x", "q"):
            event.stop()
            self.dismiss(event.key)


class ActiveInterfacesModal(ModalNavMixin[list[str]]):
    """Non-destructive multi-select submenu using native SelectionList for active interfaces."""

    def __init__(self, lang: str, choices: list[str], selected: list[str]) -> None:
        super().__init__()
        self.lang = lang
        self.choices = list(choices)
        self.selected_set = {x.lower() for x in selected if x.strip()}
        self._initial = list(selected)
        self._syncing = False

    def compose(self) -> ComposeResult:
        title = tr(self.lang, "modal_site_ifaces_title")
        help_txt = tr(self.lang, "modal_site_ifaces_help")
        all_lbl = tr(self.lang, "modal_site_ifaces_all")
        selections: list[Selection[str]] = [
            Selection(all_lbl, "__ALL__", not bool(self.selected_set)),
        ]
        for raw in self.choices:
            disp = tr(self.lang, "iface_default_label") if raw == "default" else raw
            selections.append(Selection(disp, raw, raw.lower() in self.selected_set))

        with Vertical(classes="modal-box modal-narrow"):
            yield Static(title, classes="modal-title", markup=False)
            yield SelectionList(*selections, id="si-list", classes="modal-selection-list")
            yield Static(help_txt, classes="modal-hint", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text("[Enter]", tr(self.lang, "btn_apply")),
                    id="si-apply",
                    classes="modal-btn btn-primary",
                )
                yield Button(
                    _btn_text("[Esc]", tr(self.lang, "btn_cancel")),
                    id="si-cancel",
                    classes="modal-btn",
                )

    def on_mount(self) -> None:
        self.query_one("#si-list", SelectionList).focus()

    def on_selection_list_selection_toggled(self, event: SelectionList.SelectionToggled[str]) -> None:
        if self._syncing:
            return
        sl = self.query_one("#si-list", SelectionList)
        val = event.selection.value
        self._syncing = True
        try:
            if val == "__ALL__":
                if "__ALL__" in sl.selected:
                    for raw in self.choices:
                        sl.deselect(raw)
            elif val in sl.selected:
                sl.deselect("__ALL__")
            elif not sl.selected:
                sl.select("__ALL__")
        finally:
            self._syncing = False

    def _result_list(self) -> list[str]:
        sl = self.query_one("#si-list", SelectionList)
        picked = [x for x in sl.selected if x != "__ALL__"]
        if not picked:
            return []
        active_low = {c.lower() for c in self.choices}
        result = list(picked)
        for prev in self._initial:
            if prev.lower() not in active_low:
                result.append(prev)
        return result

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "si-apply":
            self.dismiss(self._result_list())
        elif event.button.id == "si-cancel":
            self.dismiss(list(self._initial))

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key == "escape":
            event.stop()
            self.dismiss(list(self._initial))
        elif event.key == "enter":
            event.stop()
            self.dismiss(self._result_list())


class HostFormModal(ModalNavMixin[tuple[bool, str] | None]):
    """Unified Add / Modify host modal with strict Space (toggle/open) vs Enter (always save)."""

    def __init__(
        self,
        monitor: ContinuityMonitor,
        mode: str = "add",  # "add", "edit_service", "edit_ref"
        edit_index: int = 0,
    ) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self.form_mode = mode
        self.edit_index = edit_index
        self.active_choices = [c.iface.name for c in monitor.contexts]

        if mode == "edit_ref":
            ref = monitor.config["internet_references"][edit_index]
            self.host_val = ref["host"]
            self.port_val = str(ref["port"])
            self.name_val = ref["name"]
            self.method_val = ref["method"]
            self.target_type = "internet"
            self.mute_val = True
            self.sel_ifaces: list[str] = list(ref.get("interfaces", []))
        elif mode == "edit_service":
            site = monitor.config["custom_sites"][edit_index]
            self.host_val = site["host"]
            self.port_val = str(site["port"])
            self.name_val = site["name"]
            self.method_val = site["method"]
            self.target_type = "service"
            self.mute_val = bool(site.get("mute_when_internet_down", True))
            self.sel_ifaces = list(site.get("interfaces", []))
        else:
            self.host_val = ""
            self.port_val = "443"
            self.name_val = ""
            self.method_val = "tcp"
            self.target_type = "service"
            self.mute_val = True
            self.sel_ifaces = []

    def _method_label(self) -> str:
        return f"◀ {self.method_val.upper()} ▶"

    def _type_label(self) -> str:
        lbl = tr(self.lang, "grp_ref" if self.target_type == "internet" else "grp_custom")
        if self.form_mode != "add":
            return f"  {lbl}"
        return f"◀ {lbl} ▶"

    def _mute_label(self) -> str:
        return tr(self.lang, "form_mute_label")

    def _ifaces_label(self) -> str:
        if not self.sel_ifaces:
            return tr(self.lang, "form_all_active")
        names = [tr(self.lang, "iface_default_label") if x == "default" else x for x in self.sel_ifaces]
        return f"{', '.join(names)}  [Espacio]" if self.lang == "es" else f"{', '.join(names)}  [Space]"

    def compose(self) -> ComposeResult:
        if self.form_mode == "edit_ref":
            title = tr(self.lang, "menu_edit_ref_title")
        elif self.form_mode == "edit_service":
            title = tr(self.lang, "menu_edit_title")
        else:
            title = tr(self.lang, "menu_add_title")

        with Vertical(classes="modal-box"):
            yield Static(title, classes="modal-title", markup=False)
            with VerticalScroll(classes="modal-body"):
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "form_host_ip"), classes="form-label", markup=False)
                    yield Input(value=self.host_val, placeholder="1.1.1.1 / erp.empresa.com", id="inp-host", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "form_port"), classes="form-label", markup=False)
                    yield Input(value=self.port_val, placeholder="443", id="inp-port", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "form_name"), classes="form-label", markup=False)
                    yield Input(value=self.name_val, placeholder=tr(self.lang, "form_optional"), id="inp-name", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "form_protocol"), classes="form-label", markup=False)
                    yield Button(self._method_label(), id="btn-method", classes="form-toggle-btn")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "form_type"), classes="form-label", markup=False)
                    yield Button(self._type_label(), id="btn-type", classes="form-toggle-btn")
                with Horizontal(classes="form-row", id="row-mute"):
                    yield Static(tr(self.lang, "form_alerting"), classes="form-label", markup=False)
                    yield Checkbox(self._mute_label(), value=self.mute_val, id="chk-mute", classes="form-checkbox")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "form_interfaces"), classes="form-label", markup=False)
                    yield Button(self._ifaces_label(), id="btn-ifaces", classes="form-toggle-btn")

                yield Static(tr(self.lang, "form_examples"), classes="modal-hint", markup=False)
                yield Static("", id="form-error", classes="modal-error", markup=False)
                yield Static(tr(self.lang, "form_help"), classes="modal-hint", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(tr(self.lang, "btn_save"), id="btn-save", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        self._refresh_mute_visibility()
        self.query_one("#inp-host", Input).focus()

    def _refresh_mute_visibility(self) -> None:
        row = self.query_one("#row-mute", Horizontal)
        row.display = self.target_type == "service"

    def _toggle_method(self) -> None:
        self.method_val = "icmp" if self.method_val == "tcp" else "tcp"
        self.query_one("#btn-method", Button).label = self._method_label()

    def _toggle_type(self) -> None:
        if self.form_mode != "add":
            return
        self.target_type = "internet" if self.target_type == "service" else "service"
        self.query_one("#btn-type", Button).label = self._type_label()
        self._refresh_mute_visibility()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id == "chk-mute":
            self.mute_val = bool(event.value)

    def _open_ifaces_picker(self) -> None:
        def _after_pick(picked: list[str] | None) -> None:
            if picked is not None:
                self.sel_ifaces = picked
                self.query_one("#btn-ifaces", Button).label = self._ifaces_label()

        self.app.push_screen(
            ActiveInterfacesModal(self.lang, self.active_choices, self.sel_ifaces),
            _after_pick,
        )

    def _save(self) -> None:
        host_raw = self.query_one("#inp-host", Input).value.strip()
        port_raw = self.query_one("#inp-port", Input).value.strip() or "443"
        name_raw = self.query_one("#inp-name", Input).value.strip()
        err_lbl = self.query_one("#form-error", Static)
        try:
            if not validate_host(host_raw):
                host, parsed_port = parse_host_port(host_raw, default_port=443)
                if port_raw == "443":
                    port_raw = str(parsed_port)
            else:
                host = host_raw
            if self.method_val == "icmp":
                port = 443
            else:
                if not port_raw.isdigit() or not validate_port(int(port_raw)):
                    raise ValueError(tr(self.lang, "form_err_port", port=port_raw))
                port = int(port_raw)
        except ValueError as exc:
            err_lbl.update(Text(f"{tr(self.lang, 'tag_fail')} {exc}", style=f"bold {THEME_ERR}"))
            return

        if self.form_mode == "edit_ref":
            ok, msg = self.monitor.update_reference(
                self.edit_index, host, port, name_raw, method=self.method_val, interfaces=self.sel_ifaces
            )
        elif self.form_mode == "edit_service":
            ok, msg = self.monitor.update_site(
                self.edit_index, host, port, name_raw, method=self.method_val,
                mute_when_internet_down=self.mute_val, interfaces=self.sel_ifaces,
            )
        elif self.target_type == "internet":
            ok, msg = self.monitor.add_reference(
                host, port, name_raw, method=self.method_val, interfaces=self.sel_ifaces
            )
        else:
            ok, msg = self.monitor.add_site(
                host, port, name_raw, method=self.method_val,
                mute_when_internet_down=self.mute_val, interfaces=self.sel_ifaces,
            )
        if not ok:
            err_lbl.update(Text(f"{tr(self.lang, 'tag_fail')} {msg}", style=f"bold {THEME_ERR}"))
            return
        self.dismiss((True, msg))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-method":
            self._toggle_method()
        elif bid == "btn-type":
            self._toggle_type()
        elif bid == "btn-ifaces":
            self._open_ifaces_picker()
        elif bid == "btn-save":
            self._save()
        elif bid == "btn-cancel":
            self.dismiss(None)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.focus_next()

    def on_key(self, event: events.Key) -> None:
        focused = self.focused
        if event.key in ("left", "right") and isinstance(focused, Button):
            bid = focused.id or ""
            if bid == "btn-method":
                event.stop()
                self._toggle_method()
                return
            elif bid == "btn-type":
                event.stop()
                self._toggle_type()
                return
        if self.handle_common_nav(event):
            return
        if event.key == "escape":
            event.stop()
            self.dismiss(None)
            return
        if event.key == "enter":
            if isinstance(focused, Checkbox):
                event.stop()
                focused.toggle()
            return
        if event.key == "space" and isinstance(focused, Button):
            bid = focused.id or ""
            if bid == "btn-method":
                event.stop()
                self._toggle_method()
            elif bid == "btn-type":
                event.stop()
                self._toggle_type()
            elif bid == "btn-ifaces":
                event.stop()
                self._open_ifaces_picker()


class DnsFormModal(ModalNavMixin[tuple[bool, str] | None]):
    """Modify DNS resolution monitoring settings."""

    def __init__(self, monitor: ContinuityMonitor) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self.dns_enabled = bool(monitor.config.get("check_dns_resolution", True))
        self.domain_val = str(monitor.config.get("dns_test_hostname", "google.com"))
        self.server_val = str(monitor.config.get("dns_server", ""))

    def _enabled_label(self) -> str:
        return tr(self.lang, "dns_enable_label")

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box"):
            yield Static(tr(self.lang, "menu_edit_dns_title"), classes="modal-title", markup=False)
            with VerticalScroll(classes="modal-body"):
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "dns_state"), classes="form-label", markup=False)
                    yield Checkbox(self._enabled_label(), value=self.dns_enabled, id="chk-dns-enabled", classes="form-checkbox")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "dns_domain"), classes="form-label", markup=False)
                    yield Input(value=self.domain_val, placeholder="google.com", id="inp-dns-domain", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "dns_server"), classes="form-label", markup=False)
                    yield Input(
                        value=self.server_val,
                        placeholder=tr(self.lang, "dns_server_ph"),
                        id="inp-dns-server",
                        classes="form-input",
                    )
                yield Static("", id="dns-error", classes="modal-error", markup=False)
                yield Static(tr(self.lang, "form_help"), classes="modal-hint", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(tr(self.lang, "btn_save"), id="btn-save", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cancel", classes="modal-btn")

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id == "chk-dns-enabled":
            self.dns_enabled = bool(event.value)

    def _save(self) -> None:
        dom = self.query_one("#inp-dns-domain", Input).value.strip()
        srv = self.query_one("#inp-dns-server", Input).value.strip()
        ok, msg = self.monitor.update_dns_settings(self.dns_enabled, dom, srv)
        if not ok:
            self.query_one("#dns-error", Static).update(Text(f"{tr(self.lang, 'tag_fail')} {msg}", style=f"bold {THEME_ERR}"))
            return
        self.dismiss((True, msg))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-save":
            self._save()
        elif bid == "btn-cancel":
            self.dismiss(None)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.focus_next()

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key == "escape":
            event.stop()
            self.dismiss(None)
        elif event.key == "enter" and isinstance(self.focused, Checkbox):
            event.stop()
            self.focused.toggle()


class DeleteTargetConfirmModal(ModalNavMixin[bool]):
    """Confirm deleting a configured target (safe default focus on Cancel)."""

    def __init__(self, lang: str, name: str, dest: str) -> None:
        super().__init__()
        self.lang = lang
        self.tgt_name = name
        self.tgt_dest = dest

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "tgt_act_del"), classes="modal-title", markup=False)
            yield Static(tr(self.lang, "tgt_del_prompt", name=self.tgt_name, dest=self.tgt_dest), classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text(tr(self.lang, "btn_key_yes"), tr(self.lang, "tgt_act_del")), id="btn-yes", classes="modal-btn btn-danger")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#btn-cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-yes")

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("s", "y"):
            event.stop()
            self.dismiss(True)
        elif event.key in ("escape", "n"):
            event.stop()
            self.dismiss(False)
        elif event.key == "enter":
            focused = self.focused
            event.stop()
            self.dismiss(focused is not None and focused.id == "btn-yes")


class TargetActionsModal(ModalNavMixin[str | None]):
    """Compact contextual action menu for a selected target."""

    def __init__(self, lang: str, name: str, dest: str, *, can_delete: bool = True) -> None:
        super().__init__()
        self.lang = lang
        self.tgt_name = name
        self.tgt_dest = dest
        self.can_delete = can_delete

    def compose(self) -> ComposeResult:
        subtitle = f"{self.tgt_name} · {self.tgt_dest}" if self.tgt_dest and self.tgt_dest != self.tgt_name else self.tgt_name
        with Vertical(classes="modal-box modal-actions"):
            yield Static(tr(self.lang, "tgt_actions_title"), classes="modal-title", markup=False)
            yield Static(subtitle, id="tgt-act-subtitle", classes="modal-hint", markup=False)
            with Vertical(classes="action-menu-list"):
                yield Button(tr(self.lang, "tgt_act_edit"), id="act-tgt-edit", classes="action-menu-btn")
                if self.can_delete:
                    yield Button(tr(self.lang, "tgt_act_del"), id="act-tgt-del", classes="action-menu-btn")

    def on_mount(self) -> None:
        self.query_one("#act-tgt-edit", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "act-tgt-edit":
            self.dismiss("edit")
        elif bid == "act-tgt-del":
            self.dismiss("delete")
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            focused = self.focused
            if isinstance(focused, Button):
                event.stop()
                if focused.id == "act-tgt-edit":
                    self.dismiss("edit")
                elif focused.id == "act-tgt-del":
                    self.dismiss("delete")


class TargetsModal(ModalNavMixin[None]):
    """Unified Targets manager with clean DataTable and contextual Edit/Delete popover."""

    def __init__(self, monitor: ContinuityMonitor, on_changed: Any = None) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self._on_changed = on_changed
        self.items: list[tuple[str, int, str, str, str]] = []

    def _collect_items(self) -> list[tuple[str, int, str, str, str]]:
        out: list[tuple[str, int, str, str, str]] = []
        for i, s in enumerate(self.monitor.config["custom_sites"]):
            dest = s["host"] if s["method"] in ("icmp", "dns") else f"{s['host']}:{s['port']}"
            out.append(("service", i, s["name"], dest, s["method"].upper()))
        for i, r in enumerate(self.monitor.config["internet_references"]):
            dest = r["host"] if r["method"] == "icmp" else f"{r['host']}:{r['port']}"
            out.append(("internet", i, r["name"], dest, r["method"].upper()))
        if monitor_dns_on(self.monitor):
            dns_srv = str(self.monitor.config.get("dns_server", "")).strip()
            dns_lbl = f"DNS ({dns_srv})" if dns_srv else tr(self.lang, "name_system_dns")
            dns_host = str(self.monitor.config.get("dns_test_hostname", "google.com"))
            out.append(("dns", 0, dns_lbl, dns_host, "DNS"))
        return out

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-wide"):
            yield Static(tr(self.lang, "tgt_mgr_title"), id="tgt-mgr-title", classes="modal-title", markup=False)
            yield DataTable(id="targets-table", classes="modal-table", cursor_type="row")
            yield Static("", id="tgt-mgr-error", classes="modal-error", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(tr(self.lang, "tgt_mgr_add"), id="btn-tgt-add", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_back")), id="btn-tgt-back", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#tgt-mgr-error", Static).display = False
        tbl = self.query_one("#targets-table", DataTable)
        tbl.clear(columns=True)
        tbl.add_columns("#", tr(self.lang, "col_group"), tr(self.lang, "col_name"), tr(self.lang, "col_host"), tr(self.lang, "col_method"))
        self._refresh_table()
        self.query_one("#btn-tgt-back", Button).focus()

    def _refresh_table(self, keep_row: int = 0) -> None:
        self.items = self._collect_items()
        tbl = self.query_one("#targets-table", DataTable)
        tbl.clear()
        if not self.items:
            tbl.add_row("—", "—", tr(self.lang, "tgt_mgr_empty"), "—", "—", key="empty")
            return
        for idx, (kind, _ridx, name, dest, method) in enumerate(self.items):
            grp = tr(self.lang, "grp_custom" if kind == "service" else "grp_ref")
            tbl.add_row(str(idx + 1), grp, name, dest, method, key=str(idx))
        target_row = min(max(0, keep_row), len(self.items) - 1)
        tbl.move_cursor(row=target_row)

    def _notify_changed(self, ok: bool, msg: str, severity: str | None = None) -> None:
        if callable(self._on_changed):
            sev = severity or ("information" if ok else "error")
            self._on_changed(msg, sev)

    def _open_add(self) -> None:
        def _after_add(res: tuple[bool, str] | None) -> None:
            if res:
                self._refresh_table(keep_row=len(self.items))
                self._notify_changed(res[0], res[1])
        self.app.push_screen(HostFormModal(self.monitor, mode="add"), _after_add)

    def _open_row_actions(self, idx: int) -> None:
        if idx < 0 or idx >= len(self.items):
            return
        kind, real_idx, name, dest, _method = self.items[idx]
        can_del = True

        def _after_action(act: str | None) -> None:
            if not act:
                return
            if act == "edit":
                def _after_edit(res: tuple[bool, str] | None) -> None:
                    if res:
                        self._refresh_table(keep_row=idx)
                        self._notify_changed(res[0], res[1])
                if kind == "dns":
                    self.app.push_screen(DnsFormModal(self.monitor), _after_edit)
                elif kind == "internet":
                    self.app.push_screen(HostFormModal(self.monitor, mode="edit_ref", edit_index=real_idx), _after_edit)
                else:
                    self.app.push_screen(HostFormModal(self.monitor, mode="edit_service", edit_index=real_idx), _after_edit)
            elif act == "delete":
                def _after_confirm(confirmed: bool) -> None:
                    if not confirmed:
                        return
                    if kind == "service":
                        ok, msg = self.monitor.remove_site(real_idx)
                    elif kind == "internet":
                        ok, msg = self.monitor.remove_reference(real_idx)
                    else:
                        dom = str(self.monitor.config.get("dns_test_hostname", "google.com"))
                        srv = str(self.monitor.config.get("dns_server", ""))
                        ok, msg = self.monitor.update_dns_settings(False, dom, srv)
                        if ok:
                            msg = tr(self.lang, "tgt_dns_removed")
                    self._refresh_table(keep_row=max(0, idx - 1))
                    self._notify_changed(ok, msg, severity="warning" if ok else "error")
                self.app.push_screen(DeleteTargetConfirmModal(self.lang, name, dest), _after_confirm)

        self.app.push_screen(TargetActionsModal(self.lang, name, dest, can_delete=can_del), _after_action)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key.value is not None and event.row_key.value.isdigit():
            self._open_row_actions(int(event.row_key.value))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-tgt-add":
            self._open_add()
        elif bid == "btn-tgt-back":
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)


def monitor_dns_on(monitor: ContinuityMonitor) -> bool:
    return bool(monitor.config.get("check_dns_resolution", True))


class InterfacesModal(ModalNavMixin[tuple[bool, str] | None]):
    """Multi-select network interface picker with non-exclusive Default(OS) and per-NIC alarm toggle."""

    def __init__(self, monitor: ContinuityMonitor) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self.available: list[NetworkInterface] = monitor.list_available_interfaces()
        active_names = {c.iface.name.lower() for c in monitor.contexts}
        self.selected: set[int] = {
            idx for idx, ifc in enumerate(self.available, start=1) if ifc.name.lower() in active_names
        }
        if "default" in active_names or not self.selected:
            self.selected.add(0)
        self.alerts_map: dict[str, bool] = dict(monitor.config.get("interface_alerts", {}))
        self.preset: str | None = None

    def _name_col_width(self) -> int:
        names = [tr(self.lang, "iface_default_label")] + [ifc.name for ifc in self.available]
        max_len = max((len(n) for n in names), default=20)
        term_cap = max(20, (self.app.size.width if self.is_mounted else 100) - 52)
        return min(max(20, max_len), term_cap, 44)

    def _selection_label(self, row_idx: int) -> Text:
        name_w = self._name_col_width()
        ip_w = max(16, len(tr(self.lang, "iface_default_ip")))
        if row_idx == 0:
            name = tr(self.lang, "iface_default_label")
            ip_txt = tr(self.lang, "iface_default_ip")
            kind = tr(self.lang, "iface_type_default")
            alert_on = bool(self.alerts_map.get("default", True))
        else:
            ifc = self.available[row_idx - 1]
            name = ifc.name
            ip_txt = ifc.ipv4 or "—"
            if not ifc.connected:
                kind = tr(self.lang, "iface_type_offline")
            elif ifc.gateway:
                kind = tr(self.lang, "iface_type_wan")
            else:
                kind = tr(self.lang, "iface_type_lan")
            alert_on = bool(self.alerts_map.get(ifc.name, True))
        disp_name = name if len(name) <= name_w else f"{name[:name_w - 3]}..."
        t = Text(no_wrap=True)
        t.append(f"{row_idx:>2}  ", style=THEME_MUTED)
        t.append(f"{disp_name:<{name_w}} ", style=THEME_TEXT)
        t.append(f"{ip_txt:<{ip_w}} ", style=THEME_MUTED)
        t.append(f"{kind:<11} ", style=THEME_OK if ("WAN" in kind or "DEF" in kind) else THEME_MUTED)
        t.append(tr(self.lang, "ifaces_alarm_prefix"), style=THEME_MUTED)
        t.append("ON" if alert_on else "OFF", style=f"bold {THEME_OK}" if alert_on else f"bold {THEME_WARN}")
        return t

    def _refresh_list(self, keep_row: int | None = None) -> None:
        sl = self.query_one("#ifaces-sel", SelectionList)
        cur = keep_row if keep_row is not None else (sl.highlighted or 0)
        sl.clear_options()
        for i in range(1 + len(self.available)):
            sl.add_option(Selection(self._selection_label(i), i, i in self.selected))
        if 0 <= cur < (1 + len(self.available)):
            sl.highlighted = cur

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-ifaces"):
            yield Static(tr(self.lang, "iface_selector_title"), classes="modal-title", markup=False)
            with Vertical(classes="modal-body"):
                yield SelectionList(id="ifaces-sel", classes="modal-selection-list")
                yield Static("", id="iface-error", classes="modal-error", markup=False)
                yield Static(tr(self.lang, "ifaces_legend"), classes="ifaces-legend", markup=False)
                yield Static(tr(self.lang, "ifaces_help"), classes="modal-hint modal-hint-center", markup=False)
            with Vertical(id="ifaces-footer"):
                with Horizontal(classes="modal-btn-bar modal-btn-row-top"):
                    yield Button(_btn_text("[A]", tr(self.lang, "btn_all")), id="btn-all", classes="modal-btn")
                    yield Button(_btn_text("[W]", "WAN"), id="btn-wan", classes="modal-btn")
                    yield Button(_btn_text("[0]", "Default"), id="btn-def", classes="modal-btn")
                    yield Button(_btn_text("[N]", tr(self.lang, "btn_alarm")), id="btn-alarm", classes="modal-btn")
                with Horizontal(classes="modal-btn-bar modal-btn-row-bottom"):
                    yield Button(_btn_text("[Enter]", tr(self.lang, "btn_apply")), id="btn-apply", classes="modal-btn btn-primary")
                    yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#iface-error", Static).display = False
        sl = self.query_one("#ifaces-sel", SelectionList)
        self._refresh_list(keep_row=min(self.selected) if self.selected else 0)
        sl.focus()

    def on_selection_list_selection_toggled(self, event: SelectionList.SelectionToggled[int]) -> None:
        self.preset = None
        err = self.query_one("#iface-error", Static)
        err.update("")
        err.display = False
        sl = self.query_one("#ifaces-sel", SelectionList)
        self.selected = set(sl.selected)

    def _toggle_alarm(self, row_idx: int) -> None:
        target_name = "default" if row_idx == 0 else self.available[row_idx - 1].name
        self.alerts_map[target_name] = self.monitor.toggle_interface_alert(target_name)
        self._refresh_list(keep_row=row_idx)

    def _apply(self) -> None:
        sl = self.query_one("#ifaces-sel", SelectionList)
        self.selected = set(sl.selected)
        if not self.preset and not self.selected:
            err = self.query_one("#iface-error", Static)
            err.update(tr(self.lang, "msg_interfaces_none_selected"))
            err.display = True
            return
        if self.preset:
            specs = [self.preset]
        else:
            specs = []
            for i in sorted(self.selected):
                if i == 0:
                    specs.append("default")
                elif 1 <= i <= len(self.available):
                    specs.append(self.available[i - 1].name)
        ok, msg = self.monitor.set_interfaces(specs)
        self.dismiss((ok, msg))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        sl = self.query_one("#ifaces-sel", SelectionList)
        cur = sl.highlighted or 0
        if bid == "btn-all" and self.available:
            self.selected = set(range(1, 1 + len(self.available)))
            self.preset = "all"
            self._refresh_list(keep_row=cur)
        elif bid == "btn-wan":
            wan_ids = {i for i, ifc in enumerate(self.available, start=1) if ifc.gateway}
            self.selected = wan_ids if wan_ids else set(range(1, 1 + len(self.available)))
            self.preset = "wan"
            self._refresh_list(keep_row=cur)
        elif bid == "btn-def":
            self.selected = {0}
            self.preset = "default"
            self._refresh_list(keep_row=0)
        elif bid == "btn-alarm":
            self._toggle_alarm(cur)
        elif bid == "btn-apply":
            self._apply()
        elif bid == "btn-cancel":
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        sl = self.query_one("#ifaces-sel", SelectionList)
        cur = sl.highlighted or 0
        if event.key == "escape":
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            event.stop()
            self._apply()
        elif event.key == "a" and self.available:
            event.stop()
            self.selected = set(range(1, 1 + len(self.available)))
            self.preset = "all"
            self._refresh_list(keep_row=cur)
        elif event.key == "w":
            event.stop()
            wan_ids = {i for i, ifc in enumerate(self.available, start=1) if ifc.gateway}
            self.selected = wan_ids if wan_ids else set(range(1, 1 + len(self.available)))
            self.preset = "wan"
            self._refresh_list(keep_row=cur)
        elif event.key in ("0", "d"):
            event.stop()
            self.selected = {0}
            self.preset = "default"
            self._refresh_list(keep_row=0)
        elif event.key in ("n", "tab"):
            event.stop()
            self._toggle_alarm(cur)


class HistoryModal(ModalNavMixin[None]):
    """Live-reloading DataTable view for logs/outages.csv with column-click sorting, [O] Open & [C] Clear."""

    def __init__(self, monitor: ContinuityMonitor) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self._rows: list[dict[str, str]] = []
        self._total_count: int = 0
        self._last_stat: tuple[int, int, int] | None = None
        self._sort_col: str | None = None
        self._sort_reverse: bool = False
        self._col_keys: list[str] = []
        self._col_labels: dict[str, str] = {}
        self._compact_cols: bool = False
        self._poll_timer: Any = None

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-wide"):
            yield Static(tr(self.lang, "history_title"), id="history-title", classes="modal-title", markup=False)
            yield DataTable(id="history-table", classes="modal-table", cursor_type="row")
            yield Static("", id="history-toast", classes="modal-hint", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[O]", tr(self.lang, "btn_open")), id="btn-open", classes="modal-btn btn-primary")
                yield Button(_btn_text("[J]", tr(self.lang, "conn_hist_btn")), id="btn-conn-hist", classes="modal-btn")
                yield Button(_btn_text("[C]", tr(self.lang, "btn_clear")), id="btn-clear", classes="modal-btn btn-danger")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_back")), id="btn-back", classes="modal-btn")

    def on_mount(self) -> None:
        self._compact_cols = self.app.size.width < 110
        self._setup_columns()
        self.call_after_refresh(lambda: self._reload_if_changed(force=True) if self.is_mounted else None)
        self._poll_timer = self.set_interval(0.5, self._poll_file)

    def on_unmount(self) -> None:
        if self._poll_timer is not None:
            self._poll_timer.stop()
            self._poll_timer = None

    def _setup_columns(self) -> None:
        tbl = self.query_one("#history-table", DataTable)
        tbl.clear(columns=True)
        if self._compact_cols:
            specs = [
                ("date", tr(self.lang, "history_col_date")),
                ("time", tr(self.lang, "history_col_time")),
                ("mode", tr(self.lang, "history_col_mode")),
                ("target", tr(self.lang, "history_col_target")),
                ("event", tr(self.lang, "history_col_event")),
            ]
        else:
            specs = [
                ("date", tr(self.lang, "history_col_date")),
                ("time", tr(self.lang, "history_col_time")),
                ("interface", tr(self.lang, "label_interface")),
                ("source_ip", tr(self.lang, "history_col_src_ip")),
                ("mode", tr(self.lang, "history_col_mode")),
                ("target", tr(self.lang, "history_col_target")),
                ("protocol", "Proto"),
                ("host", "Host"),
                ("port", tr(self.lang, "form_port").rstrip(":")),
                ("event", tr(self.lang, "history_col_event")),
            ]
        self._col_keys = [k for k, _ in specs]
        self._col_labels = dict(specs)
        for col_key, label in specs:
            indicator = ""
            if self._sort_col == col_key:
                indicator = " ▼" if self._sort_reverse else " ▲"
            tbl.add_column(f"{label}{indicator}", key=col_key)

    def _poll_file(self) -> None:
        if not self.is_mounted:
            return
        self._reload_if_changed(force=False)

    def _update_title(self) -> None:
        self.lang = self.monitor.language
        title_base = tr(self.lang, "history_title")
        total = max(self._total_count, len(self._rows))
        if total > 500:
            txt = tr(
                self.lang,
                "history_count_capped_title",
                title=title_base,
                total=f"{total:,}",
                shown=len(self._rows),
            )
        else:
            txt = tr(self.lang, "history_count_title", title=title_base, count=f"{total:,}")
        self.query_one("#history-title", Static).update(txt)

    def _stat_file(self) -> tuple[int, int, int] | None:
        p = self.monitor.logger.path
        try:
            if p.exists():
                st = p.stat()
                return (st.st_mtime_ns, st.st_size, getattr(st, "st_ino", 0))
        except OSError:
            pass
        return None

    def _reload_if_changed(self, force: bool = False) -> None:
        cur_stat = self._stat_file()
        if not force and cur_stat == self._last_stat:
            return
        self._last_stat = cur_stat
        self._total_count = self.monitor.logger.count_history()
        new_rows = self.monitor.logger.read_history(limit=500)
        if not force and new_rows == self._rows:
            self._update_title()
            return
        self._rows = new_rows
        self._render_rows()

    def _row_field(self, row: dict[str, str], col_key: str) -> str:
        date_p, time_p = _split_iso_date_time(row.get("timestamp", ""))
        if col_key == "date":
            return date_p
        if col_key == "time":
            return time_p
        if col_key == "event":
            ev = row.get("event", "")
            dur = row.get("duration_s", "")
            return f"{ev} ({dur}s)" if dur else ev
        return row.get(col_key, "—")

    def _format_row_cells(self, row: dict[str, str]) -> list[Any]:
        cells: list[Any] = []
        for col_key in self._col_keys:
            val = self._row_field(row, col_key)
            if col_key == "mode":
                style = f"bold {THEME_ACCENT}" if val == "VPN" else THEME_MUTED
                cells.append(Text(val, style=style))
            elif col_key == "event":
                if "FAIL" in val or "DOWN" in val:
                    style = f"bold {THEME_ERR}"
                elif "WARN" in val:
                    style = THEME_WARN
                elif "OK" in val or "RECOVERED" in val:
                    style = THEME_OK
                else:
                    style = THEME_TEXT
                cells.append(Text(val, style=style))
            else:
                cells.append(val)
        return cells

    def _render_rows(self) -> None:
        tbl = self.query_one("#history-table", DataTable)
        saved_scroll_x = float(tbl.scroll_x)
        saved_scroll_y = float(tbl.scroll_y)
        saved_cursor = tbl.cursor_row or 0
        saved_col = tbl.cursor_column or 0
        display_rows = list(self._rows)
        if self._sort_col:
            sort_k = self._sort_col
            display_rows.sort(
                key=lambda r: self._row_field(r, sort_k).lower(),
                reverse=self._sort_reverse,
            )
        tbl.clear()
        if not display_rows:
            empty_msg = tr(self.lang, "history_empty")
            empty_cells = [empty_msg] + ["—"] * (len(self._col_keys) - 1)
            tbl.add_row(*empty_cells)
        else:
            tbl.add_rows([self._format_row_cells(row) for row in display_rows])

        # Preserve vertical cursor/scroll and horizontal scroll_x across live refreshes.
        if saved_scroll_y > 0 and display_rows:
            tbl.move_cursor(row=min(saved_cursor, len(display_rows) - 1), column=saved_col, scroll=False)
        if saved_scroll_x > 0 or saved_scroll_y > 0:
            tx = saved_scroll_x if saved_scroll_x > 0 else None
            ty = saved_scroll_y if saved_scroll_y > 0 else None
            tbl.scroll_to(x=tx, y=ty, animate=False)

            def _restore_scroll() -> None:
                if self.is_mounted:
                    tbl.scroll_to(x=tx, y=ty, animate=False)

            self.call_after_refresh(_restore_scroll)

        self._update_title()

    def on_data_table_header_selected(self, event: DataTable.HeaderSelected) -> None:
        col_key = str(event.column_key.value)
        if col_key not in self._col_labels:
            return
        if self._sort_col == col_key:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_col = col_key
            self._sort_reverse = False
        self._setup_columns()
        self._render_rows()

    def _open_file(self) -> None:
        path = self.monitor.logger.path.resolve()
        err = open_log_file_os(path)
        if err:
            self.app.push_screen(OpenErrorModal(self.lang, err, str(path)))
        else:
            self.query_one("#history-toast", Static).update(
                tr(self.lang, "msg_file_opened", name=path.name)
            )

    def _clear_history(self) -> None:
        if not self._rows:
            self.query_one("#history-toast", Static).update(tr(self.lang, "history_clean"))
            return

        def _after_confirm(confirmed: bool | None) -> None:
            if not confirmed:
                return
            archived, arc_name, err = self.monitor.logger.archive_and_clear()
            self._last_stat = None
            self._reload_if_changed(force=True)
            toast = self.query_one("#history-toast", Static)
            if err:
                toast.update(Text(err, style=f"bold {THEME_ERR}"))
            elif archived and arc_name:
                toast.update(Text(tr(self.lang, "history_archived", name=arc_name), style=THEME_OK))
            else:
                toast.update(tr(self.lang, "history_clean"))

        self.app.push_screen(ArchiveConfirmModal(self.lang), _after_confirm)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-open":
            self._open_file()
        elif bid == "btn-conn-hist":
            self.app.push_screen(ConnectionsHistoryModal(self.monitor))
        elif bid == "btn-clear":
            self._clear_history()
        elif bid == "btn-back":
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)
        elif event.key == "o":
            event.stop()
            self._open_file()
        elif event.key == "j":
            event.stop()
            self.app.push_screen(ConnectionsHistoryModal(self.monitor))
        elif event.key == "c":
            event.stop()
            self._clear_history()


class GeneratedTokenModal(ModalNavMixin[None]):
    """Show an auto-generated Bearer token once (strictly read-only) with one-click copy."""

    def __init__(self, lang: str, token: str) -> None:
        super().__init__()
        self.lang = lang
        self.token = token

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "srv_token_title"), classes="modal-title", markup=False)
            yield Static(tr(self.lang, "srv_token_body"), classes="modal-body-text", markup=False)
            yield Static(Text(self.token, style=f"bold {THEME_ACCENT}"), id="lbl-gen-token", classes="modal-body-text")
            yield Static("", id="tok-copied-lbl", classes="modal-hint modal-hint-center", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[C]", tr(self.lang, "srv_token_copy")), id="btn-copy", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc / Enter]", tr(self.lang, "btn_back")), id="btn-close", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#tok-copied-lbl", Static).display = False
        self.query_one("#btn-close", Button).focus()

    def _copy(self) -> None:
        self.app.copy_to_clipboard(self.token)
        msg = tr(self.lang, "srv_token_copied")
        lbl = self.query_one("#tok-copied-lbl", Static)
        lbl.update(Text(msg, style=THEME_OK))
        lbl.display = True
        if hasattr(self.app, "show_toast"):
            self.app.show_toast(msg, severity="information")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-copy":
            self._copy()
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "enter"):
            event.stop()
            self.dismiss(None)
        elif event.key == "c":
            event.stop()
            self._copy()


class ServerConfigModal(ModalNavMixin[tuple[str, str, str] | None]):
    """Configure and add/edit a local netprobe HTTP/JSON server instance."""

    def __init__(self, monitor: ContinuityMonitor, edit_server: dict[str, Any] | None = None) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self._edit_server = edit_server
        self._regen_token: str = ""
        if edit_server is not None:
            self.cur_host = str(edit_server.get("host", "127.0.0.1")).strip() or "127.0.0.1"
            self.cur_port = str(edit_server.get("port", 8787))
            self.use_auth = bool(edit_server.get("use_auth", True))
        else:
            self.cur_host = "127.0.0.1"
            self.cur_port = "8787"
            self.use_auth = True

        self.listen_choices: list[tuple[str, str]] = [("Loopback (localhost)", "127.0.0.1")]
        seen_ips = {"127.0.0.1"}
        for ifc in monitor.list_available_interfaces():
            if ifc.ipv4 and ifc.ipv4 not in seen_ips and ifc.ipv4 not in ("0.0.0.0", "::"):
                seen_ips.add(ifc.ipv4)
                self.listen_choices.append((ifc.name, ifc.ipv4))
        if edit_server is not None and self.cur_host not in seen_ips:
            self.listen_choices.append((str(edit_server.get("name") or self.cur_host), self.cur_host))

    def compose(self) -> ComposeResult:
        is_edit = self._edit_server is not None
        ph_key = "srv_token_ph_keep" if (is_edit and self._edit_server and self._edit_server.get("use_auth")) else "srv_token_ph"
        with Vertical(classes="modal-box"):
            yield Static(tr(self.lang, "srv_edit_title" if is_edit else "srv_title"), classes="modal-title", markup=False)
            with VerticalScroll(classes="modal-body"):
                yield Static(tr(self.lang, "srv_iface_lbl"), classes="form-label", markup=False)
                tbl: DataTable[Any] = DataTable(id="srv-iface-table", classes="modal-table", cursor_type="row")
                tbl.add_columns(tr(self.lang, "col_name"), "IP")
                for idx, (lbl, ip) in enumerate(self.listen_choices):
                    tbl.add_row(lbl, ip, key=str(idx))
                yield tbl
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "srv_port_lbl"), classes="form-label", markup=False)
                    yield Input(value=self.cur_port, placeholder="8787", id="inp-srv-port", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "srv_auth_lbl"), classes="form-label", markup=False)
                    yield Checkbox(tr(self.lang, "srv_auth_chk"), value=self.use_auth, id="chk-srv-auth", classes="form-checkbox")
                with Horizontal(classes="form-row", id="row-srv-token"):
                    yield Static(tr(self.lang, "srv_token_lbl"), classes="form-label", markup=False)
                    yield Input(
                        value="",
                        password=True,
                        placeholder=tr(self.lang, ph_key),
                        id="inp-srv-token",
                        classes="form-input",
                    )
                    if is_edit:
                        yield Button(tr(self.lang, "srv_btn_regen"), id="btn-srv-regen", classes="modal-btn")
                yield Static("", id="srv-error", classes="modal-error", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    tr(self.lang, "btn_save" if is_edit else "srv_btn_start"),
                    id="btn-srv-start",
                    classes="modal-btn btn-primary",
                )
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-srv-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#srv-error", Static).display = False
        self.query_one("#row-srv-token", Horizontal).display = self.use_auth
        tbl = self.query_one("#srv-iface-table", DataTable)
        sel_idx = next((i for i, (_, ip) in enumerate(self.listen_choices) if ip == self.cur_host), 0)
        if tbl.row_count > sel_idx:
            tbl.move_cursor(row=sel_idx)
        tbl.focus()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id == "chk-srv-auth":
            self.use_auth = bool(event.value)
            if not self.use_auth:
                self._regen_token = ""
            self.query_one("#row-srv-token", Horizontal).display = self.use_auth

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "inp-srv-token" and event.value != self._regen_token:
            self._regen_token = ""

    def _start_server(self) -> None:
        tbl = self.query_one("#srv-iface-table", DataTable)
        row_idx = tbl.cursor_row if (tbl.cursor_row is not None and 0 <= tbl.cursor_row < len(self.listen_choices)) else 0
        listen_name, listen_ip = self.listen_choices[row_idx]
        port_raw = self.query_one("#inp-srv-port", Input).value.strip()
        err_lbl = self.query_one("#srv-error", Static)
        err_lbl.display = False
        if not port_raw.isdigit() or not validate_port(int(port_raw)):
            err_lbl.update(Text(f"{tr(self.lang, 'tag_fail')} {tr(self.lang, 'form_err_port', port=port_raw)}", style=f"bold {THEME_ERR}"))
            err_lbl.display = True
            return
        port_int = int(port_raw)
        raw_tok = self.query_one("#inp-srv-token", Input).value.strip() if self.use_auth else ""
        if self.use_auth and not raw_tok and self._regen_token:
            raw_tok = self._regen_token

        runtime_mode = "portable"
        if hasattr(self.monitor, "get_runtime_mode"):
            try:
                runtime_mode = str(self.monitor.get_runtime_mode())
            except Exception:
                runtime_mode = "portable"

        def _do_start() -> None:
            is_edit = self._edit_server is not None
            load_msg = tr(
                self.lang,
                "loading_restarting_server" if is_edit else "loading_starting_server",
                host=listen_ip,
                port=port_int,
            )
            if hasattr(self.app, "show_loading"):
                self.app.show_loading(load_msg)

            def _do_work() -> tuple[bool, str, str, str]:
                if self._edit_server is not None:
                    ok_w, msg_w, gen_w = self.monitor.edit_remote_server_by_id(
                        str(self._edit_server["id"]),
                        listen_ip,
                        port_int,
                        self.use_auth,
                        raw_tok,
                        name=listen_name,
                    )
                    return ok_w, msg_w, gen_w, "updated"
                ok_w, msg_w, gen_w = self.monitor.add_and_start_remote_server(
                    listen_ip,
                    port_int,
                    self.use_auth,
                    raw_tok,
                    name=listen_name,
                )
                return ok_w, msg_w, gen_w, "started"

            def _on_done(res: tuple[bool, str, str, str]) -> None:
                if hasattr(self.app, "hide_loading"):
                    self.app.hide_loading()
                if not self.is_mounted:
                    return
                ok, msg, gen_tok, kind = res
                if not ok:
                    err_lbl.update(Text(f"{tr(self.lang, 'tag_fail')} {msg}", style=f"bold {THEME_ERR}"))
                    err_lbl.display = True
                    return
                self.dismiss((kind, msg, gen_tok or (self._regen_token if self.use_auth else "")))

            self.app.run_worker(lambda: self.app.call_from_thread(_on_done, _do_work()), thread=True)

        if self.use_auth and runtime_mode == "portable":
            def _after_srv_warn(confirmed: bool | None) -> None:
                if confirmed:
                    _do_start()

            self.app.push_screen(PortableTokenWarningModal(self.lang), _after_srv_warn)
            return
        _do_start()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-srv-start":
            self._start_server()
        elif bid == "btn-srv-regen":
            self._regen_token = generate_bearer_token()
            inp = self.query_one("#inp-srv-token", Input)
            inp.value = self._regen_token
        else:
            self.dismiss(None)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        iid = event.input.id or ""
        if iid == "inp-srv-port":
            self.query_one("#chk-srv-auth", Checkbox).focus()
        elif iid == "inp-srv-token":
            self.query_one("#btn-srv-start", Button).focus()

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key == "escape":
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            focused = self.focused
            if isinstance(focused, DataTable) and focused.id == "srv-iface-table":
                event.stop()
                self.query_one("#inp-srv-port", Input).focus()
            elif isinstance(focused, Checkbox) and focused.id == "chk-srv-auth":
                event.stop()
                if self.use_auth:
                    self.query_one("#inp-srv-token", Input).focus()
                else:
                    self.query_one("#btn-srv-start", Button).focus()
            elif isinstance(focused, Button):
                event.stop()
                if focused.id == "btn-srv-start":
                    self._start_server()
                else:
                    self.dismiss(None)


class DeleteServerConfirmModal(ModalNavMixin[bool]):
    """Confirm removing a configured remote server instance (safe default focus on Cancel)."""

    def __init__(self, lang: str, server_id: str) -> None:
        super().__init__()
        self.lang = lang
        self.server_id = server_id

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "srv_del_title"), classes="modal-title", markup=False)
            yield Static(tr(self.lang, "srv_del_prompt", detail=self.server_id), classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text(tr(self.lang, "btn_key_yes"), tr(self.lang, "srv_mgr_btn_del")), id="btn-yes", classes="modal-btn btn-danger")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#btn-cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-yes")

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("s", "y"):
            event.stop()
            self.dismiss(True)
        elif event.key in ("escape", "n"):
            event.stop()
            self.dismiss(False)
        elif event.key == "enter":
            focused = self.focused
            event.stop()
            self.dismiss(focused is not None and focused.id == "btn-yes")


class ServerActionsModal(ModalNavMixin[str | None]):
    """Compact contextual action menu for a selected server instance."""

    def __init__(self, lang: str, server: dict[str, Any]) -> None:
        super().__init__()
        self.lang = lang
        self.server = server

    def compose(self) -> ComposeResult:
        name = str(self.server.get("name") or self.server.get("host", ""))
        sid = str(self.server.get("id") or f"{self.server.get('host', '')}:{self.server.get('port', '')}")
        subtitle = f"{name} · {sid}" if name and name != self.server.get("host") else sid
        toggle_lbl = tr(self.lang, "srv_mgr_btn_stop" if self.server.get("running") else "srv_mgr_btn_start")
        with Vertical(classes="modal-box modal-actions"):
            yield Static(tr(self.lang, "srv_mgr_actions_title"), classes="modal-title", markup=False)
            yield Static(subtitle, id="srv-act-subtitle", classes="modal-hint", markup=False)
            with Vertical(classes="action-menu-list"):
                yield Button(tr(self.lang, "srv_mgr_btn_edit"), id="act-srv-edit", classes="action-menu-btn")
                yield Button(toggle_lbl, id="act-srv-toggle", classes="action-menu-btn")
                yield Button(tr(self.lang, "srv_mgr_btn_del"), id="act-srv-del", classes="action-menu-btn")

    def on_mount(self) -> None:
        self.query_one("#act-srv-edit", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "act-srv-edit":
            self.dismiss("edit")
        elif bid == "act-srv-toggle":
            self.dismiss("toggle")
        elif bid == "act-srv-del":
            self.dismiss("delete")
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            focused = self.focused
            if isinstance(focused, Button):
                event.stop()
                if focused.id == "act-srv-edit":
                    self.dismiss("edit")
                elif focused.id == "act-srv-toggle":
                    self.dismiss("toggle")
                elif focused.id == "act-srv-del":
                    self.dismiss("delete")


class ServerManagerModal(ModalNavMixin[None]):
    """Multi-instance HTTP/JSON server manager with clean DataTable and contextual action menu."""

    def __init__(self, monitor: ContinuityMonitor, on_changed: Any = None) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self._on_changed = on_changed
        self._servers: list[dict[str, Any]] = []
        self._compact_cols: bool = False
        self._last_counts: tuple[int, int, int] | None = None
        self._poll_timer: Any = None

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-wide"):
            yield Static(tr(self.lang, "srv_mgr_title"), id="srv-mgr-title", classes="modal-title", markup=False)
            yield DataTable(id="srv-mgr-table", classes="modal-table", cursor_type="row")
            yield Static("", id="srv-mgr-error", classes="modal-error", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(tr(self.lang, "srv_mgr_btn_add"), id="btn-srv-add", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_back")), id="btn-srv-back", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#srv-mgr-error", Static).display = False
        self._compact_cols = self.app.size.width < 90
        tbl = self.query_one("#srv-mgr-table", DataTable)
        tbl.clear(columns=True)
        if self._compact_cols:
            tbl.add_columns(
                "IP",
                tr(self.lang, "srv_mgr_col_port"),
                tr(self.lang, "srv_mgr_col_status"),
            )
        else:
            tbl.add_columns(
                tr(self.lang, "srv_mgr_col_name"),
                "IP",
                "MAC",
                tr(self.lang, "srv_mgr_col_port"),
                tr(self.lang, "srv_mgr_col_auth"),
                tr(self.lang, "srv_mgr_col_status"),
            )
        self._refresh_table()
        self.query_one("#btn-srv-back", Button).focus()
        self._poll_timer = self.set_interval(0.5, self._poll_states)

    def on_unmount(self) -> None:
        if self._poll_timer is not None:
            self._poll_timer.stop()
            self._poll_timer = None

    def _poll_states(self) -> None:
        if not self.is_mounted:
            return
        cur = self.monitor.get_server_status_counts()
        if cur != self._last_counts:
            tbl = self.query_one("#srv-mgr-table", DataTable)
            self._refresh_table(keep_row=tbl.cursor_row or 0)

    def _selected_server(self) -> tuple[int, dict[str, Any]] | None:
        if not self._servers:
            return None
        tbl = self.query_one("#srv-mgr-table", DataTable)
        row = tbl.cursor_row if (tbl.cursor_row is not None and 0 <= tbl.cursor_row < len(self._servers)) else 0
        return row, self._servers[row]

    def _update_title_summary(self) -> None:
        active, starting, failed = self.monitor.get_server_status_counts()
        self._last_counts = (active, starting, failed)
        parts: list[str] = []
        if active > 0:
            parts.append(tr(self.lang, "srv_cnt_active_one" if active == 1 else "srv_cnt_active_many", n=active))
        if starting > 0:
            parts.append(tr(self.lang, "srv_cnt_starting", n=starting))
        if failed > 0:
            parts.append(tr(self.lang, "srv_cnt_failed_one" if failed == 1 else "srv_cnt_failed_many", n=failed))
        base = tr(self.lang, "srv_mgr_title")
        txt = f"{base} · ({', '.join(parts)})" if parts else base
        self.query_one("#srv-mgr-title", Static).update(txt)

    def _refresh_table(self, keep_row: int = 0) -> None:
        self._servers = self.monitor.list_remote_servers()
        self._update_title_summary()
        tbl = self.query_one("#srv-mgr-table", DataTable)
        tbl.clear()
        if not self._servers:
            if self._compact_cols:
                tbl.add_row(tr(self.lang, "srv_mgr_empty"), "—", "—", key="empty")
            else:
                tbl.add_row(tr(self.lang, "srv_mgr_empty"), "—", "—", "—", "—", "—", key="empty")
        else:
            for s in self._servers:
                st = str(s.get("state") or ("running" if s.get("running") else "stopped"))
                if st == "running":
                    st_key, st_style = "srv_mgr_status_running", f"bold {THEME_OK}"
                elif st == "starting":
                    st_key, st_style = "srv_mgr_status_starting", f"bold {THEME_ACCENT}"
                elif st == "failed":
                    st_key, st_style = "srv_mgr_status_failed", f"bold {THEME_ERR}"
                else:
                    st_key, st_style = "srv_mgr_status_stopped", THEME_MUTED
                st_txt = Text(tr(self.lang, st_key), style=st_style)
                if self._compact_cols:
                    tbl.add_row(str(s["host"]), str(s["port"]), st_txt, key=str(s["id"]))
                else:
                    raw_name = str(s.get("name") or s["host"])
                    iface_name = (raw_name[:21] + "...") if len(raw_name) > 24 else raw_name
                    auth_txt = "ON" if s.get("use_auth") else "OFF"
                    tbl.add_row(
                        iface_name,
                        str(s["host"]),
                        str(s.get("mac", "—")),
                        str(s["port"]),
                        auth_txt,
                        st_txt,
                        key=str(s["id"]),
                    )
            tbl.move_cursor(row=min(max(0, keep_row), len(self._servers) - 1))

    def _notify_parent(self, msg: str, severity: str = "information") -> None:
        if callable(self._on_changed):
            self._on_changed(msg, severity)
        elif hasattr(self.app, "show_toast"):
            self.app.show_toast(msg, severity=severity)

    def _open_add_server(self) -> None:
        def _after_add(res: tuple[str, str, str] | None) -> None:
            if not res:
                return
            kind, msg, gen_tok = res
            self._refresh_table(keep_row=max(0, len(self.monitor.list_remote_servers()) - 1))
            self._notify_parent(msg, "information" if kind in ("started", "updated") else "warning")
            if gen_tok:
                self.app.push_screen(GeneratedTokenModal(self.lang, gen_tok))
        self.app.push_screen(ServerConfigModal(self.monitor), _after_add)

    def _open_edit_server(self) -> None:
        picked = self._selected_server()
        if picked is None:
            return
        cur, sel = picked
        def _after_edit(res: tuple[str, str, str] | None) -> None:
            if not res:
                return
            kind, msg, gen_tok = res
            self._refresh_table(keep_row=cur)
            self._notify_parent(msg, "information" if kind in ("started", "updated") else "warning")
            if gen_tok:
                self.app.push_screen(GeneratedTokenModal(self.lang, gen_tok))
        self.app.push_screen(ServerConfigModal(self.monitor, edit_server=sel), _after_edit)

    def _toggle_selected(self) -> None:
        picked = self._selected_server()
        if picked is None:
            return
        cur, sel = picked
        err_lbl = self.query_one("#srv-mgr-error", Static)
        err_lbl.display = False
        sid = str(sel["id"])
        was_running = bool(sel.get("running"))
        load_msg = (
            tr(self.lang, "loading_stopping_server", detail=sid)
            if was_running
            else tr(self.lang, "loading_starting_server", host=sel.get("host", ""), port=sel.get("port", ""))
        )
        if hasattr(self.app, "show_loading"):
            self.app.show_loading(load_msg)

        def _do_toggle() -> tuple[bool, str, bool]:
            if was_running:
                return True, self.monitor.stop_remote_server_by_id(sid), True
            ok_s, msg_s = self.monitor.start_remote_server_by_id(sid)
            return ok_s, msg_s, False

        def _on_done(res: tuple[bool, str, bool]) -> None:
            if hasattr(self.app, "hide_loading"):
                self.app.hide_loading()
            if not self.is_mounted:
                return
            ok, msg, stopped = res
            if not ok:
                err_lbl.update(Text(f"{tr(self.lang, 'tag_fail')} {msg}", style=f"bold {THEME_ERR}"))
                err_lbl.display = True
                return
            self._refresh_table(keep_row=cur)
            self._notify_parent(msg, "warning" if stopped else "information")

        self.app.run_worker(lambda: self.app.call_from_thread(_on_done, _do_toggle()), thread=True)

    def _delete_selected(self) -> None:
        picked = self._selected_server()
        if picked is None:
            return
        cur, sel = picked
        sid = str(sel["id"])
        def _after_confirm(confirmed: bool | None) -> None:
            if not confirmed:
                return
            _ok, msg = self.monitor.remove_remote_server_by_id(sid)
            self._refresh_table(keep_row=max(0, cur - 1))
            self._notify_parent(msg, "warning")
        self.app.push_screen(DeleteServerConfirmModal(self.lang, sid), _after_confirm)

    def _open_actions_menu(self) -> None:
        picked = self._selected_server()
        if picked is None:
            return
        cur, sel = picked
        tbl = self.query_one("#srv-mgr-table", DataTable)

        def _after_action(act: str | None) -> None:
            if self.is_mounted and tbl.row_count > cur:
                tbl.move_cursor(row=cur)
                tbl.focus()
            if act == "edit":
                self._open_edit_server()
            elif act == "toggle":
                self._toggle_selected()
            elif act == "delete":
                self._delete_selected()

        self.app.push_screen(ServerActionsModal(self.lang, sel), _after_action)

    def on_data_table_row_selected(self, _event: DataTable.RowSelected) -> None:
        self._open_actions_menu()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-srv-add":
            self._open_add_server()
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)
        elif event.key == "a":
            event.stop()
            self._open_add_server()
        elif event.key == "e":
            event.stop()
            self._open_edit_server()
        elif event.key == "d":
            event.stop()
            self._delete_selected()
        elif event.key == "enter":
            focused = self.focused
            if isinstance(focused, DataTable):
                event.stop()
                self._open_actions_menu()
            elif isinstance(focused, Button) and focused.id == "btn-srv-back":
                event.stop()
                self.dismiss(None)


class RememberHelpModal(ModalNavMixin[None]):
    """Compact contextual help explaining Remember Token behavior for the active runtime mode."""

    def __init__(self, lang: str, runtime_mode: str) -> None:
        super().__init__()
        self.lang = lang
        self.runtime_mode = runtime_mode

    def compose(self) -> ComposeResult:
        key = "cli_remember_help_installed" if self.runtime_mode == "installed" else "cli_remember_help_portable"
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "cli_remember_help_title"), classes="modal-title", markup=False)
            yield Static(tr(self.lang, key), classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[Esc / Enter]", tr(self.lang, "btn_back")), id="btn-rem-help-back", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#btn-rem-help-back", Button).focus()

    def on_button_pressed(self, _event: Button.Pressed) -> None:
        self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "enter"):
            event.stop()
            self.dismiss(None)


class PortableTokenWarningModal(ModalNavMixin[bool]):
    """Explicit warning before persisting a token in Portable Mode without OS machine binding."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box"):
            yield Static(tr(self.lang, "portable_tok_warn_title"), classes="modal-title modal-title-warn", markup=False)
            yield Static(tr(self.lang, "portable_tok_warn_body"), classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    tr(self.lang, "portable_tok_warn_confirm"),
                    id="btn-portable-confirm",
                    classes="modal-btn btn-warn",
                )
                yield Button(
                    _btn_text("[Esc]", tr(self.lang, "btn_cancel")),
                    id="btn-portable-cancel",
                    classes="modal-btn",
                )

    def on_mount(self) -> None:
        # Safe default focus on Cancel.
        self.query_one("#btn-portable-cancel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-portable-confirm")

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key == "escape":
            event.stop()
            self.dismiss(False)


class ClientConnectModal(ModalNavMixin[tuple[str, str, dict[str, Any] | None] | None]):
    """Connect to (or disconnect from) a remote netprobe HTTP/JSON server."""

    def __init__(self, monitor: ContinuityMonitor, prefill_last: bool = True) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        enabled, host, port, use_auth, _tok = monitor.get_remote_client_credentials()
        self._cli_connected = enabled if prefill_last else False
        self.cur_host = host if prefill_last else ""
        self.cur_port = str(port or 8787) if prefill_last else "8787"
        self.cur_name = monitor.get_remote_client_name(host, port) if (prefill_last and host) else ""
        self.use_auth = use_auth if prefill_last else True
        saved_rem = False
        if prefill_last and host:
            cfg_rc = getattr(monitor, "config", {})
            if isinstance(cfg_rc, dict):
                rc = cfg_rc.get("remote_client") or {}
                if isinstance(rc, dict) and str(rc.get("host", "")).strip() == host and int(rc.get("port", 0)) == int(port or 0):
                    saved_rem = bool(rc.get("remember", bool(rc.get("token_enc"))))
        self.remember_token = saved_rem

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box"):
            yield Static(tr(self.lang, "cli_title"), classes="modal-title", markup=False)
            rt_mode = "portable"
            if hasattr(self.monitor, "get_runtime_mode"):
                try:
                    rt_mode = str(self.monitor.get_runtime_mode())
                except Exception:
                    rt_mode = "portable"
            with VerticalScroll(classes="modal-body"):
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "cli_host_lbl"), classes="form-label", markup=False)
                    yield Input(value=self.cur_host, placeholder="192.168.1.50", id="inp-cli-host", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "cli_port_lbl"), classes="form-label", markup=False)
                    yield Input(value=self.cur_port, placeholder="8787", id="inp-cli-port", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "cli_name_lbl"), classes="form-label", markup=False)
                    yield Input(value=self.cur_name, placeholder=tr(self.lang, "cli_name_ph"), id="inp-cli-name", classes="form-input")
                with Horizontal(classes="form-row"):
                    yield Static(tr(self.lang, "cli_auth_lbl"), classes="form-label", markup=False)
                    yield Checkbox(tr(self.lang, "cli_auth_chk"), value=self.use_auth, id="chk-cli-auth", classes="form-checkbox")
                with Horizontal(classes="form-row", id="row-cli-token"):
                    yield Static(tr(self.lang, "cli_token_lbl"), classes="form-label", markup=False)
                    yield Input(
                        value="",
                        password=True,
                        placeholder=tr(self.lang, "cli_token_ph"),
                        id="inp-cli-token",
                        classes="form-input",
                    )
                with Horizontal(classes="form-row", id="row-cli-remember"):
                    yield Static(tr(self.lang, "cli_remember_lbl"), classes="form-label", markup=False)
                    yield Checkbox(
                        tr(self.lang, "cli_remember_chk"),
                        value=self.remember_token,
                        id="chk-cli-remember",
                        classes="form-checkbox",
                    )
                    rem_info = Button(Text("ⓘ", style=f"bold {THEME_ACCENT}"), id="btn-cli-remember-info", classes="inline-info-btn")
                    rem_tip_key = "cli_remember_help_installed" if rt_mode == "installed" else "cli_remember_help_portable"
                    rem_info.tooltip = tr(self.lang, rem_tip_key)
                    yield rem_info
                sec_note_key = "cli_security_note_installed" if rt_mode == "installed" else "cli_security_note_portable"
                yield Static(tr(self.lang, sec_note_key), classes="ifaces-legend", markup=False)
                yield Static("", id="cli-error", classes="modal-error", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(tr(self.lang, "cli_btn_connect"), id="btn-cli-conn", classes="modal-btn btn-primary")
                if self._cli_connected:
                    yield Button(_btn_text("", tr(self.lang, "cli_btn_disconnect")), id="btn-cli-disc", classes="modal-btn btn-danger")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cli-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#cli-error", Static).display = False
        self.query_one("#row-cli-token", Horizontal).display = self.use_auth
        self.query_one("#row-cli-remember", Horizontal).display = self.use_auth
        self.query_one("#inp-cli-host", Input).focus()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id == "chk-cli-auth":
            self.use_auth = bool(event.value)
            self.query_one("#row-cli-token", Horizontal).display = self.use_auth
            self.query_one("#row-cli-remember", Horizontal).display = self.use_auth
        elif event.checkbox.id == "chk-cli-remember":
            self.remember_token = bool(event.value)

    def _run_connect_worker(self, host: str, port_int: int, cli_name: str, raw_tok: str, remember: bool) -> None:
        err_lbl = self.query_one("#cli-error", Static)
        if hasattr(self.app, "show_loading"):
            self.app.show_loading(tr(self.lang, "loading_connecting", host=host, port=port_int))

        def _do_connect() -> tuple[bool, str, dict[str, Any] | None]:
            return self.monitor.configure_remote_client(
                host, port_int, self.use_auth, raw_tok, cli_name, remember=remember
            )

        def _on_done(res: tuple[bool, str, dict[str, Any] | None]) -> None:
            if hasattr(self.app, "hide_loading"):
                self.app.hide_loading()
            if not self.is_mounted:
                return
            ok, msg, snap = res
            if not ok:
                err_lbl.update(Text(f"{tr(self.lang, 'tag_fail')} {msg}", style=f"bold {THEME_ERR}"))
                err_lbl.display = True
                return
            self.dismiss(("connected", msg, snap))

        self.app.run_worker(lambda: self.app.call_from_thread(_on_done, _do_connect()), thread=True)

    def _connect(self) -> None:
        host = self.query_one("#inp-cli-host", Input).value.strip()
        port_raw = self.query_one("#inp-cli-port", Input).value.strip()
        err_lbl = self.query_one("#cli-error", Static)
        err_lbl.display = False
        if not validate_host(host):
            err_lbl.update(Text(f"{tr(self.lang, 'tag_fail')} {tr(self.lang, 'msg_invalid_host_port')}", style=f"bold {THEME_ERR}"))
            err_lbl.display = True
            return
        if not port_raw.isdigit() or not validate_port(int(port_raw)):
            err_lbl.update(Text(f"{tr(self.lang, 'tag_fail')} {tr(self.lang, 'form_err_port', port=port_raw)}", style=f"bold {THEME_ERR}"))
            err_lbl.display = True
            return
        port_int = int(port_raw)
        cli_name = self.query_one("#inp-cli-name", Input).value.strip()
        raw_tok = self.query_one("#inp-cli-token", Input).value.strip() if self.use_auth else ""
        remember = bool(self.remember_token) if self.use_auth else False

        runtime_mode = "portable"
        if hasattr(self.monitor, "get_runtime_mode"):
            try:
                runtime_mode = str(self.monitor.get_runtime_mode())
            except Exception:
                runtime_mode = "portable"

        if self.use_auth and remember and runtime_mode == "portable":
            def _after_warn(confirmed: bool | None) -> None:
                if confirmed:
                    self._run_connect_worker(host, port_int, cli_name, raw_tok, True)

            self.app.push_screen(PortableTokenWarningModal(self.lang), _after_warn)
            return

        self._run_connect_worker(host, port_int, cli_name, raw_tok, remember)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-cli-conn":
            self._connect()
        elif bid == "btn-cli-remember-info":
            rt_mode = "portable"
            if hasattr(self.monitor, "get_runtime_mode"):
                try:
                    rt_mode = str(self.monitor.get_runtime_mode())
                except Exception:
                    rt_mode = "portable"
            self.app.push_screen(RememberHelpModal(self.lang, rt_mode))
        elif bid == "btn-cli-disc":
            port_disc = int(self.cur_port) if str(self.cur_port).isdigit() else 0
            msg = self.monitor.disconnect_remote_client(self.cur_host, port_disc) if self.cur_host else self.monitor.disconnect_remote_client()
            self.dismiss(("disconnected", msg, None))
        else:
            self.dismiss(None)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        iid = event.input.id or ""
        if iid == "inp-cli-host":
            self.query_one("#inp-cli-port", Input).focus()
        elif iid == "inp-cli-port":
            self.query_one("#inp-cli-name", Input).focus()
        elif iid == "inp-cli-name":
            self.query_one("#chk-cli-auth", Checkbox).focus()
        elif iid == "inp-cli-token":
            self.query_one("#btn-cli-conn", Button).focus()

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key == "escape":
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            focused = self.focused
            if isinstance(focused, Checkbox) and focused.id == "chk-cli-auth":
                event.stop()
                if self.use_auth:
                    self.query_one("#inp-cli-token", Input).focus()
                else:
                    self.query_one("#btn-cli-conn", Button).focus()
            elif isinstance(focused, Button):
                event.stop()
                if focused.id == "btn-cli-conn":
                    self._connect()
                elif focused.id == "btn-cli-disc":
                    port_disc = int(self.cur_port) if str(self.cur_port).isdigit() else 0
                    msg = self.monitor.disconnect_remote_client(self.cur_host, port_disc) if self.cur_host else self.monitor.disconnect_remote_client()
                    self.dismiss(("disconnected", msg, None))
                else:
                    self.dismiss(None)


class ViewActionsModal(ModalNavMixin[str | None]):
    """Compact contextual action menu for a configured remote view."""

    def __init__(self, lang: str, label: str) -> None:
        super().__init__()
        self.lang = lang
        self.label = label

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-actions"):
            yield Static(tr(self.lang, "view_actions_title"), classes="modal-title", markup=False)
            yield Static(self.label, id="view-act-subtitle", classes="modal-hint", markup=False)
            with Vertical(classes="action-menu-list"):
                yield Button(tr(self.lang, "view_btn_select"), id="act-view-sel", classes="action-menu-btn")
                yield Button(tr(self.lang, "view_btn_remove"), id="act-view-del", classes="action-menu-btn")

    def on_mount(self) -> None:
        self.query_one("#act-view-sel", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "act-view-sel":
            self.dismiss("select")
        elif bid == "act-view-del":
            self.dismiss("remove")
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            focused = self.focused
            if isinstance(focused, Button):
                event.stop()
                self.dismiss("select" if focused.id == "act-view-sel" else "remove")


class ViewPickerModal(ModalNavMixin[tuple[str, Any] | None]):
    """Compact selector to switch between Local view and configured remote servers."""

    def __init__(
        self,
        monitor: ContinuityMonitor,
        remote_snaps: dict[tuple[str, int], tuple[bool, dict[str, Any] | None]],
        active_key: tuple[str, int] | None,
    ) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self.remote_snaps = remote_snaps
        self.active_key = active_key
        self.clients = monitor.list_remote_clients()
        self.entries: list[tuple[str, tuple[str, int] | None]] = [("local", None)]
        for h, p, _ua, _tok in self.clients:
            self.entries.append(("remote", (h, p)))

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box"):
            yield Static(tr(self.lang, "view_picker_title"), classes="modal-title", markup=False)
            tbl: DataTable[Any] = DataTable(id="view-table", classes="modal-table", cursor_type="row")
            tbl.add_columns("#", tr(self.lang, "col_name"), tr(self.lang, "col_host"), tr(self.lang, "col_status"))
            local_marker = "● " if self.active_key is None else ""
            tbl.add_row("0", f"{local_marker}{tr(self.lang, 'view_local_label')}", "127.0.0.1", Text(tr(self.lang, "view_status_online"), style=f"bold {THEME_OK}"), key="0")
            for idx, (h, p, _ua, _tok) in enumerate(self.clients, start=1):
                key_t = (h, p)
                r_ok, r_snap = self.remote_snaps.get(key_t, (True, None))
                marker = "● " if self.active_key == key_t else ""
                cname = self.monitor.get_remote_client_name(h, p)
                hostname = str((r_snap or {}).get("remote_hostname", ""))
                disp_name = f"{marker}{cname}" if cname else (f"{marker}{hostname}" if hostname else f"{marker}{h}")
                st_txt = Text(
                    tr(self.lang, "view_status_online" if r_ok else "view_status_offline"),
                    style=f"bold {THEME_OK}" if r_ok else f"bold {THEME_WARN}",
                )
                tbl.add_row(str(idx), disp_name, f"{h}:{p}", st_txt, key=str(idx))
            yield tbl
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[Enter]", tr(self.lang, "view_btn_select")), id="btn-view-sel", classes="modal-btn btn-primary")
                yield Button(_btn_text("[A]", tr(self.lang, "view_btn_add")), id="btn-view-add", classes="modal-btn")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-view-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        tbl = self.query_one("#view-table", DataTable)
        sel_idx = next((i for i, (_k, kt) in enumerate(self.entries) if kt == self.active_key), 0)
        if tbl.row_count > sel_idx:
            tbl.move_cursor(row=sel_idx)
        tbl.focus()

    def _pick_row(self, idx: int) -> None:
        if not (0 <= idx < len(self.entries)):
            return
        kind, payload = self.entries[idx]
        if kind == "local" or payload is None:
            self.dismiss(("select", None))
            return
        r_host, r_port = payload
        cname = self.monitor.get_remote_client_name(r_host, r_port)
        lbl = f"{cname} · {r_host}:{r_port}" if cname else f"{r_host}:{r_port}"

        def _after_action(act: str | None) -> None:
            if act == "select":
                self.dismiss(("select", payload))
            elif act == "remove":
                self.dismiss(("remove", payload))

        self.app.push_screen(ViewActionsModal(self.lang, lbl), _after_action)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key.value is not None and event.row_key.value.isdigit():
            self._pick_row(int(event.row_key.value))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        tbl = self.query_one("#view-table", DataTable)
        row = tbl.cursor_row or 0
        if bid == "btn-view-sel":
            self._pick_row(row)
        elif bid == "btn-view-add":
            self.dismiss(("add", None))
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key == "escape":
            event.stop()
            self.dismiss(None)
        elif event.key == "a":
            event.stop()
            self.dismiss(("add", None))


class ClearConnectionsConfirmModal(ModalNavMixin[bool]):
    """Confirm direct truncation of connections_history.jsonl (safe default focus on Cancel)."""

    def __init__(self, lang: str, server_filter: str | None = None) -> None:
        super().__init__()
        self.lang = lang
        self.server_filter = server_filter

    def compose(self) -> ComposeResult:
        body = (
            tr(self.lang, "conn_clear_filtered_body", server=self.server_filter)
            if self.server_filter
            else tr(self.lang, "conn_clear_body")
        )
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "conn_clear_title"), classes="modal-title", markup=False)
            yield Static(body, classes="modal-body-text", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text(tr(self.lang, "btn_key_yes"), tr(self.lang, "btn_clear")), id="btn-yes", classes="modal-btn btn-danger")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-no", classes="modal-btn")

    def on_mount(self) -> None:
        self.query_one("#btn-no", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-yes")

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("s", "y"):
            event.stop()
            self.dismiss(True)
        elif event.key in ("escape", "n"):
            event.stop()
            self.dismiss(False)
        elif event.key == "enter":
            focused = self.focused
            event.stop()
            self.dismiss(focused is not None and focused.id == "btn-yes")


class ConnectionsHistoryModal(ModalNavMixin[None]):
    """Live-reloading viewer for logs/connections_history.jsonl (500-row render cap, optional server filter)."""

    def __init__(self, monitor: ContinuityMonitor, server_filter: str | None = None) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self.server_filter = (server_filter or "").strip() or None
        self._rows: list[dict[str, str]] = []
        self._total_count: int = 0
        self._last_stat: tuple[int, int, int] | None = None
        self._sort_col: str | None = None
        self._sort_reverse: bool = False
        self._col_keys: list[str] = []
        self._col_labels: dict[str, str] = {}
        self._compact_cols: bool = False
        self._poll_timer: Any = None

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-wide"):
            yield Static(tr(self.lang, "conn_hist_title"), id="conn-hist-title", classes="modal-title", markup=False)
            yield DataTable(id="conn-hist-table", classes="modal-table", cursor_type="row")
            yield Static("", id="conn-hist-toast", classes="modal-hint", markup=False)
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[C]", tr(self.lang, "btn_clear")), id="btn-conn-clear", classes="modal-btn btn-danger")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_back")), id="btn-conn-back", classes="modal-btn btn-primary")

    def on_mount(self) -> None:
        self.query_one("#conn-hist-toast", Static).display = False
        self._compact_cols = self.app.size.width < 110
        self._setup_columns()
        self.call_after_refresh(lambda: self._reload_if_changed(force=True) if self.is_mounted else None)
        self._poll_timer = self.set_interval(0.5, self._poll_file)

    def on_unmount(self) -> None:
        if self._poll_timer is not None:
            self._poll_timer.stop()
            self._poll_timer = None

    def _setup_columns(self) -> None:
        tbl = self.query_one("#conn-hist-table", DataTable)
        tbl.clear(columns=True)
        if self.server_filter:
            specs = [
                ("date", tr(self.lang, "history_col_date")),
                ("time", tr(self.lang, "history_col_time")),
                ("event", tr(self.lang, "conn_hist_col_event")),
                ("client_ip", tr(self.lang, "conn_hist_col_client_ip")),
                ("client_mac", "MAC"),
                ("detail", tr(self.lang, "conn_hist_col_detail")),
            ]
        elif self._compact_cols:
            specs = [
                ("date", tr(self.lang, "history_col_date")),
                ("time", tr(self.lang, "history_col_time")),
                ("event", tr(self.lang, "conn_hist_col_event")),
                ("host", tr(self.lang, "conn_hist_col_host")),
                ("detail", tr(self.lang, "conn_hist_col_detail")),
            ]
        else:
            specs = [
                ("date", tr(self.lang, "history_col_date")),
                ("time", tr(self.lang, "history_col_time")),
                ("event", tr(self.lang, "conn_hist_col_event")),
                ("server", tr(self.lang, "conn_hist_col_server")),
                ("host", tr(self.lang, "conn_hist_col_host")),
                ("detail", tr(self.lang, "conn_hist_col_detail")),
            ]
        self._col_keys = [k for k, _ in specs]
        self._col_labels = dict(specs)
        for col_key, label in specs:
            indicator = ""
            if self._sort_col == col_key:
                indicator = " ▼" if self._sort_reverse else " ▲"
            tbl.add_column(f"{label}{indicator}", key=col_key)

    def _poll_file(self) -> None:
        if not self.is_mounted:
            return
        self._reload_if_changed(force=False)

    def _update_title(self) -> None:
        self.lang = self.monitor.language
        title_base = tr(self.lang, "conn_hist_title")
        if self.server_filter:
            title_base = f"{title_base} · {self.server_filter}"
        total = max(self._total_count, len(self._rows))
        if total > 500:
            txt = tr(
                self.lang,
                "history_count_capped_title",
                title=title_base,
                total=f"{total:,}",
                shown=len(self._rows),
            )
        else:
            txt = tr(self.lang, "history_count_title", title=title_base, count=f"{total:,}")
        self.query_one("#conn-hist-title", Static).update(txt)

    def _stat_file(self) -> tuple[int, int, int] | None:
        p = self.monitor.conn_logger.path
        try:
            if p.exists():
                st = p.stat()
                return (st.st_mtime_ns, st.st_size, getattr(st, "st_ino", 0))
        except OSError:
            pass
        return None

    def _reload_if_changed(self, force: bool = False) -> None:
        cur_stat = self._stat_file()
        if not force and cur_stat == self._last_stat:
            return
        self._last_stat = cur_stat
        self._total_count = self.monitor.conn_logger.count_entries(server_filter=self.server_filter)
        new_rows = self.monitor.conn_logger.read_entries(limit=500, server_filter=self.server_filter)
        if not force and new_rows == self._rows:
            self._update_title()
            return
        self._rows = new_rows
        self._render_rows()

    @staticmethod
    def _extract_server(row: dict[str, str]) -> str:
        srv_addr = row.get("server_addr", "").strip()
        if srv_addr:
            return srv_addr
        sip = row.get("server_ip", "").strip()
        sport = row.get("server_port", "").strip()
        if sip and sport:
            return f"{sip}:{sport}"
        detail = row.get("detail", "")
        if "srv " in detail:
            part = detail.split("srv ", 1)[1].split()[0].strip()
            if part:
                return part
        ev = row.get("event", "")
        if ev in ("SERVER_STARTED", "SERVER_STOPPED"):
            return row.get("host", "—") or "—"
        return "—"

    def _row_field(self, row: dict[str, str], col_key: str) -> str:
        date_p, time_p = _split_iso_date_time(row.get("timestamp", ""))
        if col_key == "date":
            return date_p
        if col_key == "time":
            return time_p
        if col_key == "server":
            return self._extract_server(row)
        if col_key == "client_ip":
            cip = row.get("client_ip", "").strip()
            if cip:
                return cip
            ev = row.get("event", "")
            if ev in ("SERVER_STARTED", "SERVER_STOPPED"):
                return "—"
            return row.get("host", "—") or "—"
        if col_key == "client_mac":
            return (row.get("client_mac", "") or row.get("mac", "")).strip() or "—"
        if col_key == "event":
            ev = row.get("event", "")
            tr_key = f"conn_ev_{ev}"
            lbl = tr(self.lang, tr_key)
            return lbl if lbl != tr_key else ev
        if col_key == "host":
            ev = row.get("event", "")
            cip = row.get("client_ip", "").strip()
            if not cip and ev in ("SERVER_STARTED", "SERVER_STOPPED"):
                return "—"
            h = cip or row.get("host", "—")
            hn = row.get("hostname", "")
            mac = (row.get("client_mac", "") or row.get("mac", "")).strip()
            extra = " · ".join(x for x in (hn, mac) if x)
            return f"{h} ({extra})" if extra else h
        return row.get(col_key, "") or "—"

    def _format_row_cells(self, row: dict[str, str]) -> list[Any]:
        cells: list[Any] = []
        raw_ev = row.get("event", "")
        for col_key in self._col_keys:
            val = self._row_field(row, col_key)
            if col_key == "event":
                if "401" in raw_ev or "FAILED" in raw_ev:
                    style = f"bold {THEME_ERR}"
                elif "STOPPED" in raw_ev or "DISCONNECTED" in raw_ev:
                    style = THEME_WARN
                elif "STARTED" in raw_ev or "CONNECTED" in raw_ev:
                    style = f"bold {THEME_OK}"
                else:
                    style = THEME_TEXT
                cells.append(Text(val, style=style))
            else:
                cells.append(val)
        return cells

    def _render_rows(self) -> None:
        tbl = self.query_one("#conn-hist-table", DataTable)
        saved_scroll_x = float(tbl.scroll_x)
        saved_scroll_y = float(tbl.scroll_y)
        saved_cursor = tbl.cursor_row or 0
        saved_col = tbl.cursor_column or 0
        display_rows = list(self._rows)
        if self._sort_col:
            sort_k = self._sort_col
            display_rows.sort(
                key=lambda r: self._row_field(r, sort_k).lower(),
                reverse=self._sort_reverse,
            )
        tbl.clear()
        if not display_rows:
            empty_msg = tr(self.lang, "conn_hist_empty")
            tbl.add_row(*([empty_msg] + ["—"] * (len(self._col_keys) - 1)))
        else:
            tbl.add_rows([self._format_row_cells(r) for r in display_rows])

        if saved_scroll_y > 0 and display_rows:
            tbl.move_cursor(row=min(saved_cursor, len(display_rows) - 1), column=saved_col, scroll=False)
        if saved_scroll_x > 0 or saved_scroll_y > 0:
            tx = saved_scroll_x if saved_scroll_x > 0 else None
            ty = saved_scroll_y if saved_scroll_y > 0 else None
            tbl.scroll_to(x=tx, y=ty, animate=False)

            def _restore_scroll() -> None:
                if self.is_mounted:
                    tbl.scroll_to(x=tx, y=ty, animate=False)

            self.call_after_refresh(_restore_scroll)

        self._update_title()

    def on_data_table_header_selected(self, event: DataTable.HeaderSelected) -> None:
        col_key = str(event.column_key.value)
        if col_key not in self._col_labels:
            return
        if self._sort_col == col_key:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_col = col_key
            self._sort_reverse = False
        self._setup_columns()
        self._render_rows()

    def _clear_direct(self) -> None:
        def _after_confirm(confirmed: bool | None) -> None:
            if not confirmed:
                return
            if self.server_filter:
                self.monitor.conn_logger.clear_filtered(self.server_filter)
                toast_msg = tr(self.lang, "conn_hist_filtered_cleared", server=self.server_filter)
            else:
                self.monitor.conn_logger.clear_direct()
                toast_msg = tr(self.lang, "conn_hist_cleared")
            self._last_stat = None
            self._reload_if_changed(force=True)
            toast = self.query_one("#conn-hist-toast", Static)
            toast.update(Text(toast_msg, style=THEME_OK))
            toast.display = True

        self.app.push_screen(ClearConnectionsConfirmModal(self.lang, server_filter=self.server_filter), _after_confirm)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-conn-clear":
            self._clear_direct()
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)
        elif event.key == "c":
            event.stop()
            self._clear_direct()


class ConnectedClientsModal(ModalNavMixin[None]):
    """Show active clients connected to local server instances with drill-down to Connection History."""

    def __init__(self, monitor: ContinuityMonitor) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self._row_servers: list[str] = []

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-wide"):
            yield Static(tr(self.lang, "clients_title"), classes="modal-title", markup=False)
            tbl: DataTable[Any] = DataTable(id="clients-table", classes="modal-table", cursor_type="row")
            tbl.add_columns(
                tr(self.lang, "clients_col_server"),
                tr(self.lang, "clients_col_client"),
                tr(self.lang, "clients_col_mac"),
                tr(self.lang, "clients_col_reqs"),
                tr(self.lang, "clients_col_last"),
            )
            clients = self.monitor.remote_manager.get_all_connected_clients()
            self._row_servers = []
            if not clients:
                tbl.add_row("—", tr(self.lang, "clients_empty"), "—", "—", "—", key="empty")
            else:
                for idx, c in enumerate(clients):
                    srv_id = str(c.get("server", "—"))
                    self._row_servers.append(srv_id)
                    d_p, t_p = _split_iso_date_time(str(c.get("last_seen", "")))
                    tbl.add_row(
                        srv_id,
                        str(c.get("ip", "—")),
                        str(c.get("mac", "—")),
                        str(c.get("requests", 0)),
                        f"{d_p} {t_p}",
                        key=str(idx),
                    )
            yield tbl
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[J]", tr(self.lang, "conn_hist_btn_all")), id="btn-conn-hist", classes="modal-btn")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_back")), id="btn-back", classes="modal-btn btn-primary")

    def on_mount(self) -> None:
        self.query_one("#btn-back", Button).focus()

    def _open_selected_history(self) -> None:
        if not self._row_servers:
            return
        tbl = self.query_one("#clients-table", DataTable)
        row = tbl.cursor_row if (tbl.cursor_row is not None and 0 <= tbl.cursor_row < len(self._row_servers)) else 0
        srv_id = self._row_servers[row]
        if srv_id and srv_id != "—":
            self.app.push_screen(ConnectionsHistoryModal(self.monitor, server_filter=srv_id))

    def on_data_table_row_selected(self, _event: DataTable.RowSelected) -> None:
        self._open_selected_history()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-conn-hist":
            self.app.push_screen(ConnectionsHistoryModal(self.monitor))
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if self.handle_common_nav(event):
            return
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            focused = self.focused
            if isinstance(focused, DataTable):
                event.stop()
                self._open_selected_history()
            elif isinstance(focused, Button) and focused.id == "btn-conn-hist":
                event.stop()
                self.app.push_screen(ConnectionsHistoryModal(self.monitor))
            else:
                event.stop()
                self.dismiss(None)
        elif event.key == "j":
            event.stop()
            self.app.push_screen(ConnectionsHistoryModal(self.monitor))
