"""Minimalist sidecar TUI view for narrow terminals (< 70 columns)."""

from __future__ import annotations

from typing import Any

from rich.align import Align
from rich.console import Group
from rich.rule import Rule
from rich.text import Text

from netprobe.models import TargetState, tr
from netprobe.tui.theme import (
    THEME_ACCENT,
    THEME_BORDER,
    THEME_ERR,
    THEME_MUTED,
    THEME_OK,
    THEME_TEXT,
    THEME_WARN,
    _latency_style,
)
from netprobe.tui.widgets import build_view


def _short_status(obj: TargetState) -> tuple[str, str]:
    if obj.status == "UP":
        return "[OK]", THEME_OK
    if obj.status == "DOWN":
        return "[FAIL]", f"bold {THEME_ERR}"
    return "[WAIT]", THEME_MUTED


def _render_compact_menu(lang: str, width: int, height: int) -> Group:
    """Render centered compact hotkey list modal for narrow terminals."""
    title = "Menú Rápido" if lang == "es" else "Quick Menu"
    if lang == "es":
        entries = [
            ("[A]", "Agregar Host"),
            ("[E]", "Editar Host"),
            ("[D]", "Eliminar Host"),
            ("[I]", "Interfaces"),
            ("[H]", "Historial"),
            ("[P]", "Modo VPN"),
            ("[B]", "Modo Alarma"),
            ("[M]", "Silenciar Audio"),
            ("[V]", "Alerta Visual"),
            ("[L]", "Idioma"),
            ("[C]", "Créditos"),
            ("[X]", "Restablecer"),
            ("[Q]", "Salir"),
        ]
        back_txt = "[Esc / Enter] Volver"
    else:
        entries = [
            ("[A]", "Add Host"),
            ("[E]", "Edit Host"),
            ("[D]", "Delete Host"),
            ("[I]", "Interfaces"),
            ("[H]", "History"),
            ("[P]", "VPN Mode"),
            ("[B]", "Alarm Mode"),
            ("[M]", "Mute Audio"),
            ("[V]", "Visual Alert"),
            ("[L]", "Language"),
            ("[C]", "Credits"),
            ("[X]", "Reset"),
            ("[Q]", "Quit"),
        ]
        back_txt = "[Esc / Enter] Back"

    lines: list[Any] = [
        Align.center(Text(title, style=f"bold {THEME_ACCENT}")),
        Rule(style=THEME_BORDER),
    ]
    for k, desc in entries:
        row = Text(no_wrap=True, overflow="ellipsis")
        row.append(f"{k:<4}", style=f"bold {THEME_ACCENT}")
        row.append(desc, style=THEME_TEXT)
        lines.append(Align.center(row))

    max_body = max(1, height - 2)
    if len(lines) > max_body:
        lines = lines[:max_body]
    pad = max(0, height - len(lines) - 2)
    lines.extend(Text("") for _ in range(pad))
    lines.append(Rule(style=THEME_BORDER))
    lines.append(Align.center(Text(back_txt, style=THEME_MUTED, no_wrap=True, overflow="ellipsis")))
    return Group(*lines)


def render_compact(snap: dict[str, Any], ui: Any, width: int, height: int) -> Any:
    """Render minimalist 1-line-header sidecar view for narrow terminals (< 70 cols)."""
    lang = snap.get("language", "en")
    if ui.mode == "compact_menu":
        return _render_compact_menu(lang, width, height)
    if ui.mode != "normal":
        return build_view(snap, ui, console_size=(width, height))

    profile = snap.get("profile")
    vpn_mode = bool(snap.get("vpn_mode", False))
    iface_snaps = snap.get("interfaces") or [{
        "name": "default", "ipv4": "", "connected": True,
        "internet_status": snap["internet_status"], "dns_alert": snap["dns_alert"],
        "references": snap["references"], "custom_sites": snap["custom_sites"],
        "dns": snap["dns"], "gateway": snap["gateway"],
        "latency_history": snap.get("latency_history", []),
    }]

    total_if = len(iface_snaps)
    up_if = sum(1 for i in iface_snaps if i["internet_status"] != "DOWN")

    header = Text(no_wrap=True, overflow="ellipsis")
    header.append("NETPROBE", style=f"bold {THEME_ACCENT}")
    header.append(" · ", style=THEME_BORDER)
    header.append("VPN:ON" if vpn_mode else "VPN:OFF", style=f"bold {THEME_ACCENT}" if vpn_mode else THEME_MUTED)
    header.append(" · ", style=THEME_BORDER)
    ok_style = f"bold {THEME_OK}" if up_if == total_if else f"bold {THEME_ERR}"
    header.append(f"OK {up_if}/{total_if}", style=ok_style)

    body_lines: list[Text] = []
    avail_w = max(24, width - 2)
    name_w = max(8, avail_w - 15)

    for isnp in iface_snaps:
        disp_if = tr(lang, "iface_default_label") if isnp["name"] == "default" else isnp["name"]
        if isnp["internet_status"] == "DOWN":
            if_st, if_col = "[FAIL]", f"bold {THEME_ERR}"
        elif isnp["dns_alert"]:
            if_st, if_col = "[WARN]", f"bold {THEME_WARN}"
        else:
            if_st, if_col = "[OK]", f"bold {THEME_OK}"

        if_row = Text(no_wrap=True, overflow="crop")
        disp_lbl = disp_if if len(disp_if) <= name_w else f"{disp_if[:name_w - 1]}…"
        if_row.append(f"{disp_lbl:<{name_w}} ", style=f"bold {THEME_ACCENT}")
        if_row.append(f"{if_st:<6} ", style=if_col)
        if_row.append(f"{'—':>7}", style=THEME_MUTED)
        body_lines.append(if_row)

        targets: list[TargetState] = list(isnp["references"])
        if isnp["dns"] is not None:
            targets.append(isnp["dns"])
        if isnp["gateway"] is not None:
            targets.append(isnp["gateway"])
        targets.extend(isnp["custom_sites"])

        for obj in targets:
            t_name = obj.name
            if obj.group == "dns" and not t_name.startswith("DNS ("):
                t_name = tr(lang, "name_system_dns")
            elif obj.group == "gateway":
                t_name = tr(lang, "name_local_gw")
            st_lbl, st_col = _short_status(obj)
            lat_lbl = f"{obj.latency_ms:.0f} ms" if obj.latency_ms is not None else "-"
            lat_col = _latency_style(obj.latency_ms, is_dns=(obj.group == "dns"), profile=profile)
            row = Text(no_wrap=True, overflow="crop")
            max_t = max(6, name_w - 1)
            t_lbl = t_name if len(t_name) <= max_t else f"{t_name[:max_t - 1]}…"
            row.append(f" {t_lbl:<{max_t}} ", style=THEME_TEXT)
            row.append(f"{st_lbl:<6} ", style=st_col)
            row.append(f"{lat_lbl:>7}", style=lat_col)
            body_lines.append(row)

    body_budget = max(1, height - 5)
    total_body = len(body_lines)
    max_scroll = max(0, total_body - body_budget)
    scroll_off = max(0, min(int(ui.dash_scroll), max_scroll))
    ui.dash_scroll = scroll_off
    ui.dash_max_scroll = max_scroll
    ui.dash_page_size = body_budget
    visible = body_lines[scroll_off: scroll_off + body_budget]

    pad_count = max(0, body_budget - len(visible))
    footer_txt = "[?] Menú  [P] VPN  [Q] Salir" if lang == "es" else "[?] Menu  [P] VPN  [Q] Quit"

    return Group(
        Align.center(header),
        Rule(style=THEME_BORDER),
        *visible,
        *[Text("") for _ in range(pad_count)],
        Rule(style=THEME_BORDER),
        Align.center(Text("Sandra Gabriela Puerto Torres", style=THEME_MUTED, no_wrap=True, overflow="ellipsis")),
        Align.center(Text(footer_txt, style=THEME_MUTED, no_wrap=True, overflow="ellipsis")),
    )
