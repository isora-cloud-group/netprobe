"""Textual ModalScreen dialogs for forms, pickers, history, interfaces, and confirmations."""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, DataTable, Input, SelectionList, Static
from textual.widgets.selection_list import Selection

from netprobe.core.engine import ContinuityMonitor
from netprobe.models import (
    AUTHOR,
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


class OpenErrorModal(ModalScreen[None]):
    """Fallback modal when OS cannot open logs/outages.csv automatically."""

    def __init__(self, lang: str, err_msg: str, file_path: str) -> None:
        super().__init__()
        self.lang = lang
        self.err_msg = err_msg
        self.file_path = file_path

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "open_err_title"), classes="modal-title")
            yield Static(tr(self.lang, "open_err_body", err=self.err_msg), classes="modal-body-text")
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
        if event.key in ("escape", "enter", "q"):
            event.stop()
            self.dismiss(None)


class ArchiveConfirmModal(ModalScreen[bool]):
    """Confirm safe archive-and-clear of logs/outages.csv."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "modal_archive_title"), classes="modal-title")
            yield Static(tr(self.lang, "modal_archive_body"), classes="modal-body-text")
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
        if event.key in ("enter", "s", "y"):
            event.stop()
            self.dismiss(True)
        elif event.key in ("escape", "n"):
            event.stop()
            self.dismiss(False)


class VpnConfirmModal(ModalScreen[str]):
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
            yield Static(title, classes="modal-title")
            yield Static(body, classes="modal-body-text")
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
        if event.key in ("enter", "s", "y"):
            event.stop()
            self.dismiss("default")
        elif event.key == "n":
            event.stop()
            self.dismiss("keep")
        elif event.key == "escape":
            event.stop()
            self.dismiss("cancel")


class ResetConfirmModal(ModalScreen[bool]):
    """Confirm resetting config.json to factory defaults (logs/outages.csv is preserved)."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "reset_title"), classes="modal-title")
            yield Static(tr(self.lang, "reset_prompt"), classes="modal-body-text")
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
        if event.key in ("enter", "s", "y"):
            event.stop()
            self.dismiss(True)
        elif event.key == "escape":
            event.stop()
            self.dismiss(False)


class CreditsModal(ModalScreen[str | None]):
    """Full credits, links, license, and factory reset trigger."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        title = tr(self.lang, "modal_credits_title")
        arch_lbl = tr(self.lang, "modal_credits_arch")
        impl_lbl = tr(self.lang, "modal_credits_impl")
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(title, classes="modal-title")
            yield Static(f"{arch_lbl}: {AUTHOR}", classes="credits-line")
            yield Static(f"{impl_lbl}: Google Antigravity", classes="credits-muted")
            yield Static(f"{ORGANIZATION}", classes="credits-muted")
            links = Text(justify="center", no_wrap=True)
            links.append("Website", style=f"link https://sandrapuerto.com {THEME_ACCENT}")
            links.append("  |  ", style=THEME_MUTED)
            links.append("LinkedIn", style=f"link https://www.linkedin.com/in/sandra-puerto {THEME_ACCENT}")
            yield Static(links, classes="credits-line")
            yield Static(f"© 2026 {AUTHOR} | {LICENSE_ID}", classes="credits-muted")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[X]", tr(self.lang, "reset_label")), id="btn-reset", classes="modal-btn btn-danger")
                yield Button(
                    _btn_text("[Esc / Enter]", tr(self.lang, "btn_back")),
                    id="btn-close",
                    classes="modal-btn btn-primary",
                )

    def on_mount(self) -> None:
        self.query_one("#btn-close", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss("reset" if event.button.id == "btn-reset" else None)

    def on_key(self, event: events.Key) -> None:
        if event.key == "x":
            event.stop()
            self.dismiss("reset")
        elif event.key in ("escape", "c"):
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            focused = self.focused
            event.stop()
            self.dismiss("reset" if focused is not None and focused.id == "btn-reset" else None)


class QuickMenuModal(ModalScreen[str | None]):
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
            yield Static(title, classes="modal-title")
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
        if event.key in ("escape", "question_mark"):
            event.stop()
            self.dismiss(None)
        elif event.key in ("a", "e", "d", "i", "h", "p", "b", "m", "v", "l", "c", "x", "q"):
            event.stop()
            self.dismiss(event.key)


class ActiveInterfacesModal(ModalScreen[list[str]]):
    """Non-destructive multi-select submenu using native SelectionList for active interfaces."""

    BINDINGS = [
        Binding("home", "nav_home", show=False, priority=True),
        Binding("end", "nav_end", show=False, priority=True),
    ]

    def action_nav_home(self) -> None:
        handle_modal_home_end(self, "home")

    def action_nav_end(self) -> None:
        handle_modal_home_end(self, "end")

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
            yield Static(title, classes="modal-title")
            yield SelectionList(*selections, id="si-list", classes="modal-selection-list")
            yield Static(help_txt, classes="modal-hint")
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
        if event.key == "escape":
            event.stop()
            self.dismiss(list(self._initial))
        elif event.key == "enter":
            event.stop()
            self.dismiss(self._result_list())


class HostFormModal(ModalScreen[tuple[bool, str] | None]):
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
            yield Static(title, classes="modal-title")
            with Horizontal(classes="form-row"):
                yield Static("Host / IP:", classes="form-label")
                yield Input(value=self.host_val, placeholder="1.1.1.1 / erp.empresa.com", id="inp-host", classes="form-input")
            with Horizontal(classes="form-row"):
                yield Static(tr(self.lang, "form_port"), classes="form-label")
                yield Input(value=self.port_val, placeholder="443", id="inp-port", classes="form-input")
            with Horizontal(classes="form-row"):
                yield Static(tr(self.lang, "form_name"), classes="form-label")
                yield Input(value=self.name_val, placeholder=tr(self.lang, "form_optional"), id="inp-name", classes="form-input")
            with Horizontal(classes="form-row"):
                yield Static(tr(self.lang, "form_protocol"), classes="form-label")
                yield Button(self._method_label(), id="btn-method", classes="form-toggle-btn")
            with Horizontal(classes="form-row"):
                yield Static(tr(self.lang, "form_type"), classes="form-label")
                yield Button(self._type_label(), id="btn-type", classes="form-toggle-btn")
            with Horizontal(classes="form-row", id="row-mute"):
                yield Static(tr(self.lang, "form_alerting"), classes="form-label")
                yield Checkbox(self._mute_label(), value=self.mute_val, id="chk-mute", classes="form-checkbox")
            with Horizontal(classes="form-row"):
                yield Static("Interfaces:", classes="form-label")
                yield Button(self._ifaces_label(), id="btn-ifaces", classes="form-toggle-btn")

            yield Static(tr(self.lang, "form_examples"), classes="modal-hint")
            yield Static("", id="form-error", classes="modal-error")
            yield Static(tr(self.lang, "form_help"), classes="modal-hint")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[Enter]", tr(self.lang, "btn_save")), id="btn-save", classes="modal-btn btn-primary")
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
            err_lbl.update(Text(f"[FAIL] {exc}", style=f"bold {THEME_ERR}"))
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
            err_lbl.update(Text(f"[FAIL] {msg}", style=f"bold {THEME_ERR}"))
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
        self._save()

    def on_key(self, event: events.Key) -> None:
        if event.key == "escape":
            event.stop()
            self.dismiss(None)
            return
        if event.key == "enter":
            event.stop()
            if isinstance(self.focused, Button) and self.focused.id == "btn-cancel":
                self.dismiss(None)
            else:
                self._save()
            return
        focused = self.focused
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
        elif event.key in ("left", "right") and isinstance(focused, Button):
            bid = focused.id or ""
            if bid == "btn-method":
                event.stop()
                self._toggle_method()
            elif bid == "btn-type":
                event.stop()
                self._toggle_type()
        elif event.key == "down":
            event.stop()
            self.focus_next()
        elif event.key == "up":
            event.stop()
            self.focus_previous()


class DnsFormModal(ModalScreen[tuple[bool, str] | None]):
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
            yield Static(tr(self.lang, "menu_edit_dns_title"), classes="modal-title")
            with Horizontal(classes="form-row"):
                yield Static(tr(self.lang, "dns_state"), classes="form-label")
                yield Checkbox(self._enabled_label(), value=self.dns_enabled, id="chk-dns-enabled", classes="form-checkbox")
            with Horizontal(classes="form-row"):
                yield Static(tr(self.lang, "dns_domain"), classes="form-label")
                yield Input(value=self.domain_val, placeholder="google.com", id="inp-dns-domain", classes="form-input")
            with Horizontal(classes="form-row"):
                yield Static(tr(self.lang, "dns_server"), classes="form-label")
                yield Input(
                    value=self.server_val,
                    placeholder=tr(self.lang, "dns_server_ph"),
                    id="inp-dns-server",
                    classes="form-input",
                )
            yield Static("", id="dns-error", classes="modal-error")
            yield Static(tr(self.lang, "form_help"), classes="modal-hint")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[Enter]", tr(self.lang, "btn_save")), id="btn-save", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cancel", classes="modal-btn")

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id == "chk-dns-enabled":
            self.dns_enabled = bool(event.value)

    def _save(self) -> None:
        dom = self.query_one("#inp-dns-domain", Input).value.strip()
        srv = self.query_one("#inp-dns-server", Input).value.strip()
        ok, msg = self.monitor.update_dns_settings(self.dns_enabled, dom, srv)
        if not ok:
            self.query_one("#dns-error", Static).update(Text(f"[FAIL] {msg}", style=f"bold {THEME_ERR}"))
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
        self._save()

    def on_key(self, event: events.Key) -> None:
        if event.key == "escape":
            event.stop()
            self.dismiss(None)
        elif event.key == "enter":
            event.stop()
            if isinstance(self.focused, Button) and self.focused.id == "btn-cancel":
                self.dismiss(None)
            else:
                self._save()
        elif event.key == "down":
            event.stop()
            self.focus_next()
        elif event.key == "up":
            event.stop()
            self.focus_previous()


class EditPickerModal(ModalScreen[tuple[str, int] | None]):
    """Unified picker to choose any Service, Internet reference, or DNS target to modify."""

    BINDINGS = [
        Binding("home", "nav_home", show=False, priority=True),
        Binding("end", "nav_end", show=False, priority=True),
    ]

    def action_nav_home(self) -> None:
        handle_modal_home_end(self, "home")

    def action_nav_end(self) -> None:
        handle_modal_home_end(self, "end")

    def __init__(self, monitor: ContinuityMonitor) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self.items: list[tuple[str, int, str, str, str]] = []
        for i, s in enumerate(monitor.config["custom_sites"]):
            dest = s["host"] if s["method"] in ("icmp", "dns") else f"{s['host']}:{s['port']}"
            self.items.append(("service", i, s["name"], dest, s["method"].upper()))
        for i, r in enumerate(monitor.config["internet_references"]):
            dest = r["host"] if r["method"] == "icmp" else f"{r['host']}:{r['port']}"
            self.items.append(("internet", i, r["name"], dest, r["method"].upper()))
        dns_srv = str(monitor.config.get("dns_server", "")).strip()
        dns_lbl = f"DNS ({dns_srv})" if dns_srv else tr(self.lang, "name_system_dns")
        dns_host = (
            str(monitor.config.get("dns_test_hostname", "google.com"))
            if monitor.config.get("check_dns_resolution", True)
            else "OFF"
        )
        self.items.append(("dns", 0, dns_lbl, dns_host, "DNS"))

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box"):
            yield Static(tr(self.lang, "menu_edit_pick_title"), classes="modal-title")
            tbl: DataTable[Any] = DataTable(id="edit-table", classes="modal-table", cursor_type="row")
            tbl.add_columns("#", tr(self.lang, "col_group"), tr(self.lang, "col_name"), tr(self.lang, "col_host"), tr(self.lang, "col_method"))
            for idx, (kind, _ridx, name, dest, method) in enumerate(self.items):
                grp = tr(self.lang, "grp_custom" if kind == "service" else "grp_ref")
                tbl.add_row(str(idx + 1), grp, name, dest, method, key=str(idx))
            yield tbl
            yield Static(tr(self.lang, "edit_pick_help"), classes="modal-hint")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text("[Enter]", tr(self.lang, "btn_modify")),
                    id="btn-pick",
                    classes="modal-btn btn-primary",
                )
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_back")), id="btn-cancel", classes="modal-btn")

    def _select_current(self) -> None:
        tbl = self.query_one("#edit-table", DataTable)
        if tbl.cursor_row is not None and 0 <= tbl.cursor_row < len(self.items):
            kind, real_idx, _n, _d, _m = self.items[tbl.cursor_row]
            self.dismiss((kind, real_idx))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key.value is not None and event.row_key.value.isdigit():
            idx = int(event.row_key.value)
            kind, real_idx, _n, _d, _m = self.items[idx]
            self.dismiss((kind, real_idx))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-pick":
            self._select_current()
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if event.key == "escape":
            event.stop()
            self.dismiss(None)


class RemoveHostModal(ModalScreen[tuple[bool, str] | None]):
    """Select any Service or Internet site to remove (keyboard or mouse click)."""

    BINDINGS = [
        Binding("home", "nav_home", show=False, priority=True),
        Binding("end", "nav_end", show=False, priority=True),
    ]

    def action_nav_home(self) -> None:
        handle_modal_home_end(self, "home")

    def action_nav_end(self) -> None:
        handle_modal_home_end(self, "end")

    def __init__(self, monitor: ContinuityMonitor) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self.items: list[tuple[str, int, str, str, str]] = []
        for i, s in enumerate(monitor.config["custom_sites"]):
            dest = s["host"] if s["method"] in ("icmp", "dns") else f"{s['host']}:{s['port']}"
            self.items.append(("service", i, s["name"], dest, s["method"].upper()))
        for i, r in enumerate(monitor.config["internet_references"]):
            dest = r["host"] if r["method"] == "icmp" else f"{r['host']}:{r['port']}"
            self.items.append(("internet", i, r["name"], dest, r["method"].upper()))

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box"):
            yield Static(tr(self.lang, "menu_remove_title"), classes="modal-title")
            tbl: DataTable[Any] = DataTable(id="rm-table", classes="modal-table", cursor_type="row")
            tbl.add_columns("#", tr(self.lang, "col_group"), tr(self.lang, "col_name"), tr(self.lang, "col_host"), tr(self.lang, "col_method"))
            for idx, (kind, _ridx, name, dest, method) in enumerate(self.items):
                grp = tr(self.lang, "grp_custom" if kind == "service" else "grp_ref")
                tbl.add_row(str(idx + 1), grp, name, dest, method, key=str(idx))
            yield tbl
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text("[Enter]", tr(self.lang, "btn_delete")),
                    id="btn-del",
                    classes="modal-btn btn-danger",
                )
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_cancel")), id="btn-cancel", classes="modal-btn")

    def _delete_idx(self, idx: int) -> None:
        if 0 <= idx < len(self.items):
            kind, real_idx, _n, _d, _m = self.items[idx]
            if kind == "internet":
                ok, msg = self.monitor.remove_reference(real_idx)
            else:
                ok, msg = self.monitor.remove_site(real_idx)
            self.dismiss((ok, msg))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key.value is not None and event.row_key.value.isdigit():
            self._delete_idx(int(event.row_key.value))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-del":
            tbl = self.query_one("#rm-table", DataTable)
            if tbl.cursor_row is not None:
                self._delete_idx(tbl.cursor_row)
        else:
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if event.key == "escape":
            event.stop()
            self.dismiss(None)


class InterfacesModal(ModalScreen[tuple[bool, str] | None]):
    """Multi-select network interface picker with non-exclusive Default(OS) and per-NIC alarm toggle."""

    BINDINGS = [
        Binding("home", "nav_home", show=False, priority=True),
        Binding("end", "nav_end", show=False, priority=True),
    ]

    def action_nav_home(self) -> None:
        handle_modal_home_end(self, "home")

    def action_nav_end(self) -> None:
        handle_modal_home_end(self, "end")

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
            yield Static(tr(self.lang, "iface_selector_title"), classes="modal-title")
            yield SelectionList(id="ifaces-sel", classes="modal-selection-list")
            yield Static("", id="iface-error", classes="modal-error")
            yield Static(tr(self.lang, "ifaces_help"), classes="modal-hint modal-hint-center")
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


class HistoryModal(ModalScreen[None]):
    """Live-reloading DataTable view for logs/outages.csv with column-click sorting, [O] Open & [C] Clear."""

    BINDINGS = [
        Binding("home", "nav_home", show=False, priority=True),
        Binding("end", "nav_end", show=False, priority=True),
    ]

    def action_nav_home(self) -> None:
        handle_modal_home_end(self, "home")

    def action_nav_end(self) -> None:
        handle_modal_home_end(self, "end")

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
            yield Static(tr(self.lang, "history_title"), id="history-title", classes="modal-title")
            yield DataTable(id="history-table", classes="modal-table", cursor_type="row")
            yield Static("", id="history-toast", classes="modal-hint")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[O]", tr(self.lang, "btn_open")), id="btn-open", classes="modal-btn btn-primary")
                yield Button(_btn_text("[C]", tr(self.lang, "btn_clear")), id="btn-clear", classes="modal-btn btn-danger")
                yield Button(_btn_text("[Esc]", tr(self.lang, "btn_back")), id="btn-back", classes="modal-btn")

    def on_mount(self) -> None:
        self._compact_cols = self.app.size.width < 110
        self._setup_columns()
        self._reload_if_changed(force=True)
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
        saved_scroll_y = tbl.scroll_y
        saved_cursor = tbl.cursor_row or 0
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

        # Preserve scroll position when user has scrolled away from the top.
        if saved_scroll_y > 0 and display_rows:
            tbl.move_cursor(row=min(saved_cursor, len(display_rows) - 1))
            tbl.scroll_to(y=saved_scroll_y, animate=False)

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
        elif bid == "btn-clear":
            self._clear_history()
        elif bid == "btn-back":
            self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if event.key in ("escape", "q"):
            event.stop()
            self.dismiss(None)
        elif event.key == "o":
            event.stop()
            self._open_file()
        elif event.key == "c":
            event.stop()
            self._clear_history()
