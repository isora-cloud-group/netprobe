"""Textual ModalScreen dialogs for forms, pickers, history, interfaces, and confirmations."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from rich.text import Text
from textual import events
from textual.app import ComposeResult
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
                    _btn_text("[Enter / Esc]", "Volver" if self.lang == "es" else "Back"),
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
        msg = (
            "¿Archivar el historial actual en logs/ y dejar uno nuevo limpio?"
            if self.lang == "es"
            else "Archive current history in logs/ and start a fresh empty log?"
        )
        title = "Archivar Historial" if self.lang == "es" else "Archive History"
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(title, classes="modal-title")
            yield Static(msg, classes="modal-body-text")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text("[S / Enter]" if self.lang == "es" else "[Y / Enter]", "Archivar" if self.lang == "es" else "Archive"),
                    id="btn-yes",
                    classes="modal-btn btn-primary",
                )
                yield Button(
                    _btn_text("[N / Esc]", "Cancelar" if self.lang == "es" else "Cancel"),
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
        if self.lang == "es":
            title = "Modo VPN · Confirmación"
            body = (
                "Si tu VPN redirige todo el tráfico o usa kill switch, las interfaces físicas "
                "actuales podrían reportar falsos positivos.\n"
                "¿Cambiar temporalmente a Defecto(SO)?"
            )
            lbl_yes = _btn_text("[S / Enter]", "Usar Defecto(SO)")
            lbl_keep = _btn_text("[N]", "Mantener NICs")
            lbl_cancel = _btn_text("[Esc]", "Cancelar")
        else:
            title = "VPN Mode · Confirmation"
            body = (
                "If your VPN redirects all traffic or uses a kill switch, physical interfaces "
                "may report false positives.\n"
                "Switch temporarily to Default(OS)?"
            )
            lbl_yes = _btn_text("[Y / Enter]", "Use Default(OS)")
            lbl_keep = _btn_text("[N]", "Keep NICs")
            lbl_cancel = _btn_text("[Esc]", "Cancel")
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
                    _btn_text("[S / Enter]" if self.lang == "es" else "[Y / Enter]", "Restablecer" if self.lang == "es" else "Reset"),
                    id="btn-reset",
                    classes="modal-btn btn-danger",
                )
                yield Button(
                    _btn_text("[Esc]", "Cancelar" if self.lang == "es" else "Cancel"),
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
        title = "Créditos y Licencia" if self.lang == "es" else "Credits & License"
        arch_lbl = "Arquitectura y Diseño" if self.lang == "es" else "Architecture & Design"
        impl_lbl = "Implementado con" if self.lang == "es" else "Built with"
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(title, classes="modal-title")
            yield Static(f"{arch_lbl}: {AUTHOR}", classes="credits-line")
            yield Static(f"{impl_lbl}: Google Antigravity", classes="credits-muted")
            yield Static(f"{ORGANIZATION}", classes="credits-muted")
            links = Text(no_wrap=True)
            links.append("https://sandrapuerto.com", style=f"link https://sandrapuerto.com {THEME_ACCENT}")
            links.append("  ·  ", style=THEME_MUTED)
            links.append(
                "https://www.linkedin.com/in/sandra-puerto",
                style=f"link https://www.linkedin.com/in/sandra-puerto {THEME_ACCENT}",
            )
            yield Static(links, classes="credits-line")
            yield Static(f"© 2026 {AUTHOR}  ·  {LICENSE_ID}", classes="credits-muted")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[X]", tr(self.lang, "reset_label")), id="btn-reset", classes="modal-btn btn-danger")
                yield Button(
                    _btn_text("[Esc / Enter]", "Volver" if self.lang == "es" else "Back"),
                    id="btn-close",
                    classes="modal-btn btn-primary",
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss("reset" if event.button.id == "btn-reset" else None)

    def on_key(self, event: events.Key) -> None:
        if event.key == "x":
            event.stop()
            self.dismiss("reset")
        elif event.key in ("escape", "enter", "c"):
            event.stop()
            self.dismiss(None)


class QuickMenuModal(ModalScreen[str | None]):
    """Full clickable hotkey menu opened from [?] in compact sidecar mode."""

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        title = "Menú Rápido" if self.lang == "es" else "Quick Menu"
        if self.lang == "es":
            entries = [
                ("a", "[A] Agregar Host"),
                ("e", "[E] Editar Host"),
                ("d", "[D] Eliminar Host"),
                ("i", "[I] Interfaces"),
                ("h", "[H] Historial"),
                ("p", "[P] Modo VPN"),
                ("b", "[B] Modo Alarma"),
                ("m", "[M] Silenciar Audio"),
                ("v", "[V] Alerta Visual"),
                ("l", "[L] Idioma"),
                ("c", "[C] Créditos"),
                ("x", "[X] Restablecer"),
                ("q", "[Q] Salir"),
            ]
        else:
            entries = [
                ("a", "[A] Add Host"),
                ("e", "[E] Edit Host"),
                ("d", "[D] Delete Host"),
                ("i", "[I] Interfaces"),
                ("h", "[H] History"),
                ("p", "[P] VPN Mode"),
                ("b", "[B] Alarm Mode"),
                ("m", "[M] Mute Audio"),
                ("v", "[V] Visual Alert"),
                ("l", "[L] Language"),
                ("c", "[C] Credits"),
                ("x", "[X] Reset"),
                ("q", "[Q] Quit"),
            ]
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(title, classes="modal-title")
            with VerticalScroll(classes="picker-scroll"):
                for act, label in entries:
                    tag, desc = label.split(" ", 1)
                    yield Button(_btn_text(tag, desc), id=f"qm-{act}", classes="picker-row")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text("[Esc]", "Volver" if self.lang == "es" else "Back"),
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

    def __init__(self, lang: str, choices: list[str], selected: list[str]) -> None:
        super().__init__()
        self.lang = lang
        self.choices = list(choices)
        self.selected_set = {x.lower() for x in selected if x.strip()}
        self._initial = list(selected)
        self._syncing = False

    def compose(self) -> ComposeResult:
        es = self.lang == "es"
        title = "Asignar a Interfaces Activas" if es else "Assign to Active Interfaces"
        help_txt = (
            "[↑/↓] Mover  [Espacio/Clic] Marcar  [Enter] Aplicar  [Esc] Cancelar"
            if es
            else "[↑/↓] Move  [Space/Click] Toggle  [Enter] Apply  [Esc] Cancel"
        )
        all_lbl = "Todas las activas" if es else "All active interfaces"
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
                    _btn_text("[Enter]", "Aplicar" if es else "Apply"),
                    id="si-apply",
                    classes="modal-btn btn-primary",
                )
                yield Button(
                    _btn_text("[Esc]", "Cancelar" if es else "Cancel"),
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
        return (
            "Silenciar si cae Internet"
            if self.lang == "es"
            else "Mute when internet is down"
        )

    def _ifaces_label(self) -> str:
        if not self.sel_ifaces:
            return "Todas las activas  [Espacio]" if self.lang == "es" else "All active  [Space]"
        names = [tr(self.lang, "iface_default_label") if x == "default" else x for x in self.sel_ifaces]
        return f"{', '.join(names)}  [Espacio]" if self.lang == "es" else f"{', '.join(names)}  [Space]"

    def compose(self) -> ComposeResult:
        if self.form_mode == "edit_ref":
            title = tr(self.lang, "menu_edit_ref_title")
        elif self.form_mode == "edit_service":
            title = tr(self.lang, "menu_edit_title")
        else:
            title = tr(self.lang, "menu_add_title")

        es = self.lang == "es"
        with Vertical(classes="modal-box"):
            yield Static(title, classes="modal-title")
            with Horizontal(classes="form-row"):
                yield Static("Host / IP:", classes="form-label")
                yield Input(value=self.host_val, placeholder="1.1.1.1 / erp.empresa.com", id="inp-host", classes="form-input")
            with Horizontal(classes="form-row"):
                yield Static("Puerto:" if es else "Port:", classes="form-label")
                yield Input(value=self.port_val, placeholder="443", id="inp-port", classes="form-input")
            with Horizontal(classes="form-row"):
                yield Static("Nombre (alias):" if es else "Display Name:", classes="form-label")
                yield Input(value=self.name_val, placeholder=("Opcional" if es else "Optional"), id="inp-name", classes="form-input")
            with Horizontal(classes="form-row"):
                yield Static("Protocolo:" if es else "Protocol:", classes="form-label")
                yield Button(self._method_label(), id="btn-method", classes="form-toggle-btn")
            with Horizontal(classes="form-row"):
                yield Static("Tipo:" if es else "Type:", classes="form-label")
                yield Button(self._type_label(), id="btn-type", classes="form-toggle-btn")
            with Horizontal(classes="form-row", id="row-mute"):
                yield Static("Alerta:" if es else "Alerting:", classes="form-label")
                yield Checkbox(self._mute_label(), value=self.mute_val, id="chk-mute", classes="form-checkbox")
            with Horizontal(classes="form-row"):
                yield Static("Interfaces:", classes="form-label")
                yield Button(self._ifaces_label(), id="btn-ifaces", classes="form-toggle-btn")

            examples = (
                "Ejemplos: 1.1.1.1 · erp.empresa.com (8443) · 192.168.10.5 (ICMP)"
                if es
                else "Examples: 1.1.1.1 · erp.company.com (8443) · 192.168.10.5 (ICMP)"
            )
            help_txt = (
                "[Tab/↑↓] Mover  [Espacio] Alternar/Abrir  [Enter] Guardar  [Esc] Cancelar"
                if es
                else "[Tab/↑↓] Move  [Space] Toggle/Open  [Enter] Save  [Esc] Cancel"
            )
            yield Static(examples, classes="modal-hint")
            yield Static("", id="form-error", classes="modal-error")
            yield Static(help_txt, classes="modal-hint")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[Enter]", "Guardar" if es else "Save"), id="btn-save", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc]", "Cancelar" if es else "Cancel"), id="btn-cancel", classes="modal-btn")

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
                    raise ValueError(
                        f"Puerto inválido: '{port_raw}' (1-65535)."
                        if self.lang == "es"
                        else f"Invalid port: '{port_raw}' (1-65535)."
                    )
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
        return "Activar monitoreo DNS" if self.lang == "es" else "Enable DNS monitoring"

    def compose(self) -> ComposeResult:
        es = self.lang == "es"
        with Vertical(classes="modal-box"):
            yield Static(tr(self.lang, "menu_edit_dns_title"), classes="modal-title")
            with Horizontal(classes="form-row"):
                yield Static("Estado:" if es else "State:", classes="form-label")
                yield Checkbox(self._enabled_label(), value=self.dns_enabled, id="chk-dns-enabled", classes="form-checkbox")
            with Horizontal(classes="form-row"):
                yield Static("Dominio:" if es else "Domain:", classes="form-label")
                yield Input(value=self.domain_val, placeholder="google.com", id="inp-dns-domain", classes="form-input")
            with Horizontal(classes="form-row"):
                yield Static("Servidor DNS:" if es else "DNS Server:", classes="form-label")
                yield Input(
                    value=self.server_val,
                    placeholder=("Sistema / adaptador" if es else "OS / adapter default"),
                    id="inp-dns-server",
                    classes="form-input",
                )
            yield Static("", id="dns-error", classes="modal-error")
            help_txt = (
                "[Tab/↑↓] Mover  [Espacio] Alternar  [Enter] Guardar  [Esc] Cancelar"
                if es
                else "[Tab/↑↓] Move  [Space] Toggle  [Enter] Save  [Esc] Cancel"
            )
            yield Static(help_txt, classes="modal-hint")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[Enter]", "Guardar" if es else "Save"), id="btn-save", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc]", "Cancelar" if es else "Cancel"), id="btn-cancel", classes="modal-btn")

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
            help_txt = (
                "[↑/↓ / Clic] Seleccionar  [Enter] Modificar  [Esc] Volver"
                if self.lang == "es"
                else "[↑/↓ / Click] Select  [Enter] Modify  [Esc] Back"
            )
            yield Static(help_txt, classes="modal-hint")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text("[Enter]", "Modificar" if self.lang == "es" else "Modify"),
                    id="btn-pick",
                    classes="modal-btn btn-primary",
                )
                yield Button(_btn_text("[Esc]", "Volver" if self.lang == "es" else "Back"), id="btn-cancel", classes="modal-btn")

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
    """Select a custom Service host to remove (keyboard or mouse click)."""

    def __init__(self, monitor: ContinuityMonitor) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self.sites = list(monitor.config["custom_sites"])

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box modal-narrow"):
            yield Static(tr(self.lang, "menu_remove_title"), classes="modal-title")
            tbl: DataTable[Any] = DataTable(id="rm-table", classes="modal-table", cursor_type="row")
            tbl.add_columns("#", tr(self.lang, "col_name"), tr(self.lang, "col_host"))
            for idx, s in enumerate(self.sites):
                dest = s["host"] if s["method"] == "icmp" else f"{s['host']}:{s['port']}"
                tbl.add_row(str(idx + 1), s["name"], dest, key=str(idx))
            yield tbl
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    _btn_text("[Enter]", "Eliminar" if self.lang == "es" else "Delete"),
                    id="btn-del",
                    classes="modal-btn btn-danger",
                )
                yield Button(_btn_text("[Esc]", "Cancelar" if self.lang == "es" else "Cancel"), id="btn-cancel", classes="modal-btn")

    def _delete_idx(self, idx: int) -> None:
        if 0 <= idx < len(self.sites):
            ok, msg = self.monitor.remove_site(idx)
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

    def _selection_label(self, row_idx: int) -> Text:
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
        t = Text(no_wrap=True)
        t.append(f"{row_idx:>2}  ", style=THEME_MUTED)
        t.append(f"{name:<24} ", style=THEME_TEXT)
        t.append(f"{ip_txt:<16} ", style=THEME_MUTED)
        t.append(f"{kind:<11} ", style=THEME_OK if ("WAN" in kind or "DEF" in kind) else THEME_MUTED)
        t.append("Alarma:" if self.lang == "es" else "Alarm:", style=THEME_MUTED)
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
        es = self.lang == "es"
        help_txt = (
            "[↑/↓] Mover  [Espacio/Clic] Marcar  [A] Todas  [W] WAN  [0/D] Defecto  [N] Alarma  [Enter] Aplicar  [Esc] Cancelar"
            if es
            else "[↑/↓] Move  [Space/Click] Toggle  [A] All  [W] WAN  [0/D] Default  [N] Alarm  [Enter] Apply  [Esc] Cancel"
        )
        with Vertical(classes="modal-box"):
            yield Static(tr(self.lang, "iface_selector_title"), classes="modal-title")
            yield SelectionList(id="ifaces-sel", classes="modal-selection-list")
            yield Static("", id="iface-error", classes="modal-error")
            yield Static(help_txt, classes="modal-hint")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[A]", "Todas" if es else "All"), id="btn-all", classes="modal-btn")
                yield Button(_btn_text("[W]", "WAN"), id="btn-wan", classes="modal-btn")
                yield Button(_btn_text("[0]", "Default"), id="btn-def", classes="modal-btn")
                yield Button(_btn_text("[N]", "Alarma" if es else "Alarm"), id="btn-alarm", classes="modal-btn")
                yield Button(_btn_text("[Enter]", "Aplicar" if es else "Apply"), id="btn-apply", classes="modal-btn btn-primary")
                yield Button(_btn_text("[Esc]", "Cancelar" if es else "Cancel"), id="btn-cancel", classes="modal-btn")

    def on_mount(self) -> None:
        sl = self.query_one("#ifaces-sel", SelectionList)
        self._refresh_list(keep_row=min(self.selected) if self.selected else 0)
        sl.focus()

    def on_selection_list_selection_toggled(self, event: SelectionList.SelectionToggled[int]) -> None:
        self.preset = None
        self.query_one("#iface-error", Static).update("")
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
            self.query_one("#iface-error", Static).update(tr(self.lang, "msg_interfaces_none_selected"))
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

    def __init__(self, monitor: ContinuityMonitor) -> None:
        super().__init__()
        self.monitor = monitor
        self.lang = monitor.language
        self._rows: list[dict[str, str]] = []
        self._last_stat: tuple[int, int, int] | None = None
        self._sort_col: str | None = None
        self._sort_reverse: bool = False
        self._col_keys: list[str] = []
        self._col_labels: dict[str, str] = {}
        self._compact_cols: bool = False

    def compose(self) -> ComposeResult:
        es = self.lang == "es"
        title = "Historial de Eventos" if es else "Event History"
        help_txt = (
            "[↑/↓ PgUp/PgDn] Desplazar  [Clic cabecera] Ordenar  [O] Abrir  [C] Limpiar  [Esc] Volver"
            if es
            else "[↑/↓ PgUp/PgDn] Scroll  [Click header] Sort  [O] Open  [C] Clear  [Esc] Back"
        )
        with Vertical(classes="modal-box modal-wide"):
            yield Static(title, id="history-title", classes="modal-title")
            yield DataTable(id="history-table", classes="modal-table", cursor_type="row")
            yield Static("", id="history-toast", classes="modal-hint")
            yield Static(help_txt, classes="modal-hint")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(_btn_text("[O]", "Abrir" if es else "Open"), id="btn-open", classes="modal-btn btn-primary")
                yield Button(_btn_text("[C]", "Limpiar" if es else "Clear"), id="btn-clear", classes="modal-btn btn-danger")
                yield Button(_btn_text("[Esc]", "Volver" if es else "Back"), id="btn-back", classes="modal-btn")

    def on_mount(self) -> None:
        self._compact_cols = self.app.size.width < 110
        self._setup_columns()
        self._reload_if_changed(force=True)
        self.set_interval(0.5, self._poll_file)

    def _setup_columns(self) -> None:
        es = self.lang == "es"
        tbl = self.query_one("#history-table", DataTable)
        tbl.clear(columns=True)
        if self._compact_cols:
            specs = [
                ("date", "Fecha" if es else "Date"),
                ("time", "Hora" if es else "Time"),
                ("mode", "Modo" if es else "Mode"),
                ("target", "Objetivo" if es else "Target"),
                ("event", "Evento / Estado" if es else "Event / Status"),
            ]
        else:
            specs = [
                ("date", "Fecha" if es else "Date"),
                ("time", "Hora" if es else "Time"),
                ("tz", "TZ"),
                ("interface", "Interfaz" if es else "Interface"),
                ("mode", "Modo" if es else "Mode"),
                ("target", "Objetivo" if es else "Target"),
                ("protocol", "Proto"),
                ("host", "Host"),
                ("port", "Puerto" if es else "Port"),
                ("event", "Evento / Estado" if es else "Event / Status"),
            ]
        self._col_keys = [k for k, _ in specs]
        self._col_labels = dict(specs)
        for col_key, label in specs:
            indicator = ""
            if self._sort_col == col_key:
                indicator = " ▼" if self._sort_reverse else " ▲"
            tbl.add_column(f"{label}{indicator}", key=col_key)

    def _poll_file(self) -> None:
        self._reload_if_changed(force=False)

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
        self._rows = self.monitor.logger.read_history(limit=500)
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
            empty_msg = "No hay eventos registrados." if self.lang == "es" else "No events recorded."
            empty_cells = [empty_msg] + ["—"] * (len(self._col_keys) - 1)
            tbl.add_row(*empty_cells)
        else:
            for row in display_rows:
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
                tbl.add_row(*cells)

        # Preserve scroll position when user has scrolled away from the top.
        if saved_scroll_y > 0 and display_rows:
            tbl.move_cursor(row=min(saved_cursor, len(display_rows) - 1))
            tbl.scroll_to(y=saved_scroll_y, animate=False)

        title_base = "Historial de Eventos" if self.lang == "es" else "Event History"
        self.query_one("#history-title", Static).update(f"{title_base}  ({len(self._rows)})")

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
            self.query_one("#history-toast", Static).update(
                "El historial ya está limpio." if self.lang == "es" else "History is already clean."
            )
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
                lbl = f"Archivado: {arc_name}" if self.lang == "es" else f"Archived: {arc_name}"
                toast.update(Text(lbl, style=THEME_OK))
            else:
                toast.update("El historial ya está limpio." if self.lang == "es" else "History is already clean.")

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
