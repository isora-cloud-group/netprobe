"""Rich dashboard panels, sparkline latency chart, tables, and interactive submenus."""

from __future__ import annotations

import time
from typing import Any

from rich.align import Align
from rich.box import Box, ROUNDED, SQUARE
from rich.console import Console, ConsoleOptions, Group, RenderResult
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from netprobe.core.engine import ContinuityMonitor
from netprobe.core.interfaces import discover_network_interfaces
from netprobe.models import (
    LATENCY_HIGH_MS,
    LATENCY_WARN_MS,
    VERSION,
    TargetState,
    UIState,
    format_duration,
    tr,
)
from netprobe.tui.theme import (
    SPARK_BLOCKS,
    THEME_ACCENT,
    THEME_BORDER,
    THEME_ERR,
    THEME_MUTED,
    THEME_OK,
    THEME_TEXT,
    THEME_WARN,
    _latency_style,
    _status_style,
)

_URL_WEB = "https://sandrapuerto.com"
_URL_LINKEDIN = "https://www.linkedin.com/in/sandra-puerto"

_FLAT_TABLE_BOX = Box(
    "    \n"
    "    \n"
    "────\n"
    "    \n"
    "────\n"
    "────\n"
    "    \n"
    "    \n"
)


def _get_active_toast(ui: UIState) -> str:
    """Return ui.message only if present and not yet expired."""
    if not ui.message:
        return ""
    until = getattr(ui, "message_until", None)
    if until is not None and time.monotonic() >= float(until):
        return ""
    return ui.message


def _section_rule(title: str, title_style: str = THEME_ACCENT) -> Rule:
    """Subtle left-aligned horizontal divider replacing nested sub-panel boxes."""
    return Rule(
        title=Text(f" {title} ", style=title_style),
        align="left",
        style=THEME_BORDER,
    )


def _build_hotkeys_grid(lang: str) -> Table:
    """Render a symmetric 3x4 hotkey grid with vertically aligned key columns."""
    if lang == "es":
        rows = [
            (("[A]", "Agregar Host"), ("[B]", "Modo Alarma"), ("[I]", "Interfaces"), ("[Q]", "Salir")),
            (("[E]", "Editar Host"), ("[M]", "Silenciar Audio"), ("[L]", "Idioma"), ("[R]", "Refs / DNS")),
            (("[D]", "Eliminar Host"), ("[V]", "Alerta Visual"), ("[C]", "Créditos"), ("", "")),
        ]
    else:
        rows = [
            (("[A]", "Add Host"), ("[B]", "Alarm Mode"), ("[I]", "Interfaces"), ("[Q]", "Quit")),
            (("[E]", "Edit Host"), ("[M]", "Mute Audio"), ("[L]", "Language"), ("[R]", "Refs / DNS")),
            (("[D]", "Delete Host"), ("[V]", "Visual Alert"), ("[C]", "Credits"), ("", "")),
        ]

    grid = Table.grid(expand=True, padding=(0, 1))
    for _ in range(4):
        grid.add_column(ratio=1, no_wrap=True, overflow="ellipsis")

    for row in rows:
        cells: list[Text] = []
        for key_lbl, desc in row:
            cell = Text(no_wrap=True, overflow="ellipsis")
            if key_lbl:
                cell.append(key_lbl, style=f"bold {THEME_ACCENT}")
                cell.append(f" {desc}", style=THEME_MUTED)
            cells.append(cell)
        grid.add_row(*cells)
    return grid


def _build_interface_selector(ui: UIState, lang: str) -> Group:
    """Render a sober, keyboard-navigable vertical checkbox table for interface selection."""
    sel_table = Table(
        expand=True,
        box=_FLAT_TABLE_BOX,
        show_edge=False,
        collapse_padding=True,
        pad_edge=False,
        border_style=THEME_BORDER,
        padding=(0, 1),
        header_style=f"bold {THEME_MUTED}",
    )
    sel_table.add_column(tr(lang, "iface_sel_col_chk"), no_wrap=True, width=6)
    sel_table.add_column(tr(lang, "iface_sel_col_id"), justify="right", no_wrap=True, width=3)
    sel_table.add_column(tr(lang, "iface_sel_col_name"), ratio=3, overflow="fold")
    sel_table.add_column(tr(lang, "iface_sel_col_ip"), ratio=2, no_wrap=True)
    sel_table.add_column(tr(lang, "iface_sel_col_type"), ratio=1, justify="right", no_wrap=True)

    rows: list[tuple[int, str, str, str]] = [
        (0, tr(lang, "iface_default_label"), tr(lang, "iface_default_ip"), tr(lang, "iface_type_default"))
    ]
    for idx, ifc in enumerate(ui.available_interfaces, start=1):
        if not ifc.connected:
            type_lbl = tr(lang, "iface_type_offline")
        elif ifc.gateway:
            type_lbl = tr(lang, "iface_type_wan")
        else:
            type_lbl = tr(lang, "iface_type_lan")
        rows.append((idx, ifc.name, ifc.ipv4 or "-", type_lbl))

    for row_idx, name, ip_addr, type_lbl in rows:
        is_focused = row_idx == ui.iface_cursor
        is_selected = row_idx in ui.iface_selected
        marker = ">" if is_focused else " "
        box_txt = "[x]" if is_selected else "[ ]"
        if is_focused:
            chk_style = f"bold {THEME_ACCENT}"
            id_style = f"bold {THEME_ACCENT}"
            name_style = f"bold {THEME_ACCENT}"
            ip_style = THEME_TEXT
            type_style = THEME_ACCENT
        elif is_selected:
            chk_style = f"bold {THEME_ACCENT}"
            id_style = THEME_TEXT
            name_style = THEME_TEXT
            ip_style = THEME_TEXT
            type_style = THEME_ACCENT
        else:
            chk_style = THEME_BORDER
            id_style = THEME_MUTED
            name_style = THEME_MUTED
            ip_style = THEME_MUTED
            type_style = THEME_MUTED
        sel_table.add_row(
            Text(f"{marker} {box_txt}", style=chk_style),
            Text(str(row_idx), style=id_style),
            Text(name, style=name_style),
            Text(ip_addr, style=ip_style),
            Text(type_lbl, style=type_style),
        )

    footer_left = Text(tr(lang, "iface_selector_help"), style=THEME_MUTED, no_wrap=True, overflow="ellipsis")
    toast_msg = _get_active_toast(ui)
    if toast_msg:
        footer_bar: Any = Table.grid(expand=True, padding=(0, 1))
        footer_bar.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        footer_bar.add_column(justify="right", no_wrap=True, overflow="ellipsis", max_width=46)
        footer_bar.add_row(
            footer_left,
            Text(f"· {toast_msg}", style=ui.message_style or THEME_WARN, no_wrap=True, overflow="ellipsis"),
        )
    else:
        footer_bar = footer_left
    return Group(
        _section_rule(tr(lang, "iface_selector_title"), f"bold {THEME_ACCENT}"),
        sel_table,
        Rule(style=THEME_BORDER),
        footer_bar,
    )


def _print_interfaces_table(lang: str) -> int:
    """Print discovered local network interfaces in a formatted Rich table."""
    console = Console()
    ifaces = discover_network_interfaces()
    if not ifaces:
        console.print(tr(lang, "iface_none_found"), style="yellow")
        return 0
    table = Table(
        title=f"[bold {THEME_ACCENT}]{tr(lang, 'iface_list_title')}[/]",
        box=SQUARE,
        border_style=THEME_BORDER,
        header_style=f"bold {THEME_ACCENT}",
    )
    table.add_column("#", justify="right", no_wrap=True)
    table.add_column(tr(lang, "iface_col_name"), overflow="fold")
    table.add_column(tr(lang, "iface_col_ip"), no_wrap=True)
    table.add_column(tr(lang, "iface_col_idx"), justify="right", no_wrap=True)
    table.add_column(tr(lang, "iface_col_gw"), no_wrap=True)
    table.add_column(tr(lang, "iface_col_dns"), no_wrap=True)
    table.add_column(tr(lang, "iface_col_metric"), justify="right", no_wrap=True)
    for idx, iface in enumerate(ifaces, start=1):
        gw = iface.gateway if iface.gateway else "-"
        dns = iface.dns_server if iface.dns_server else "-"
        metric = str(iface.metric) if iface.metric < 9999 else "-"
        table.add_row(str(idx), iface.name, iface.ipv4 or "-", str(iface.if_index), gw, dns, metric)
    console.print(table)
    return 0


def _render_latency_sparkline(
    samples: list[float | None],
    lang: str,
    chart_width: int | None = None,
) -> Text:
    """Render a corporate block sparkline with min/0ms-max scale, full baseline, and stats."""
    out = Text()
    axis_w = 8
    valid = [s for s in samples if s is not None]
    ceiling = max(20.0, max(valid)) if valid else 20.0
    if chart_width is None:
        bar_w = max(20, len(samples))
    else:
        bar_w = max(10, chart_width)
    visible = samples[-bar_w:] if len(samples) > bar_w else samples

    max_lbl = f"{int(round(ceiling)):>4}ms "
    zero_lbl = f"{0:>4}ms "
    out.append(max_lbl, style=THEME_MUTED)
    out.append("│", style=THEME_BORDER)

    max_idx = len(SPARK_BLOCKS) - 1
    for sample in visible:
        if sample is None:
            out.append("×", style=THEME_ERR)
        else:
            ratio = max(0.0, min(1.0, sample / ceiling))
            ch = SPARK_BLOCKS[int(round(ratio * max_idx))]
            if sample >= LATENCY_HIGH_MS:
                color = THEME_ERR
            elif sample >= LATENCY_WARN_MS:
                color = THEME_WARN
            else:
                color = THEME_ACCENT
            out.append(ch, style=color)
    if len(visible) < bar_w:
        out.append(" " * (bar_w - len(visible)))
    out.append("\n")

    out.append(zero_lbl, style=THEME_MUTED)
    out.append("└" + ("─" * bar_w), style=THEME_BORDER)
    out.append("\n")

    indent = " " * axis_w
    loss_count = len(samples) - len(valid)
    loss_pct = (loss_count / len(samples)) * 100.0 if samples else 0.0
    loss_color = THEME_OK if loss_pct == 0.0 else (THEME_WARN if loss_pct < 50.0 else THEME_ERR)
    min_txt = f"{min(valid):.0f} ms" if valid else "-"
    avg_txt = f"{(sum(valid) / len(valid)):.0f} ms" if valid else "-"

    out.append(indent)
    out.append(f"{tr(lang, 'stat_min')}: ", style=THEME_MUTED)
    out.append(min_txt, style=THEME_TEXT)
    out.append("  |  ", style=THEME_BORDER)
    out.append(f"{tr(lang, 'stat_avg')}: ", style=THEME_MUTED)
    out.append(avg_txt, style=THEME_TEXT)
    out.append("  |  ", style=THEME_BORDER)
    out.append(f"{tr(lang, 'stat_loss')}: ", style=THEME_MUTED)
    out.append(f"{loss_pct:.1f}%", style=f"bold {loss_color}")
    return out


class _LatencyChart:
    """Responsive wrapper rendering the latency sparkline across the full panel width."""

    def __init__(self, samples: list[float | None], lang: str) -> None:
        self.samples = samples
        self.lang = lang

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        chart_w = max(10, options.max_width - 8)
        rendered = _render_latency_sparkline(self.samples, self.lang, chart_width=chart_w)
        yield from console.render(rendered, options)


def _build_credits_view(lang: str) -> Group:
    """Render the 4-line authorship, attribution, and OSC-8 hyperlink credits view."""
    credits_lines = Text(justify="center")
    credits_lines.append("Arquitectura y Diseño: ", style=THEME_MUTED)
    credits_lines.append("Sandra Gabriela Puerto Torres\n", style=THEME_TEXT)
    credits_lines.append("Implementado con: ", style=THEME_MUTED)
    credits_lines.append("Google Antigravity\n", style=THEME_TEXT)
    credits_lines.append("sandrapuerto.com", style=f"{THEME_ACCENT} link {_URL_WEB}")
    credits_lines.append("  ·  ", style=THEME_MUTED)
    credits_lines.append("linkedin.com/in/sandra-puerto\n", style=f"{THEME_ACCENT} link {_URL_LINKEDIN}")
    credits_lines.append("© 2026 Sandra Gabriela Puerto Torres  ·  Licencia Apache-2.0", style=THEME_MUTED)

    title = "Créditos" if lang == "es" else "Credits"
    return Group(
        _section_rule(title, f"bold {THEME_ACCENT}"),
        Text(""),
        Align.center(credits_lines),
        Text(""),
        Rule(style=THEME_BORDER),
        Text(tr(lang, "menu_back_help"), style=THEME_MUTED),
    )


def _build_site_form(ui: UIState, lang: str, is_edit: bool = False, is_ref: bool = False) -> Group:
    """Render a clean vertical form (Host/IP, Port, Name, Protocol, [Mute]) for add/edit."""
    cursor = int(getattr(ui, "add_cursor", 0))
    host_val = str(getattr(ui, "add_host", ""))
    port_val = str(getattr(ui, "add_port", "443"))
    name_val = str(getattr(ui, "add_name", ""))
    method_val = str(getattr(ui, "add_method", "tcp")).lower()
    mute_val = bool(getattr(ui, "add_mute", True))
    error_msg = str(getattr(ui, "add_error", ""))

    if lang == "es":
        labels = ("Host / IP", "Puerto", "Nombre (alias)", "Protocolo", "Silenciar si cae Internet")
        opt_name_ph = "(opcional: usa el host)"
        port_icmp_ph = "- (ICMP no usa puerto)"
        yes_no = "Sí" if mute_val else "No"
        examples = "Ejemplos: Host 1.1.1.1 + Puerto 443 · Host erp.empresa.com + Puerto 8443 · 192.168.10.5 (ICMP)"
        help_txt = "[Tab/↑↓] Mover  [Espacio] Alternar  [Enter] Guardar  [Esc] Cancelar"
    else:
        labels = ("Host / IP", "Port", "Name (alias)", "Protocol", "Mute when Internet down")
        opt_name_ph = "(optional: uses host)"
        port_icmp_ph = "- (ICMP uses no port)"
        yes_no = "Yes" if mute_val else "No"
        examples = "Examples: Host 1.1.1.1 + Port 443 · Host app.company.com + Port 8443 · 192.168.10.5 (ICMP)"
        help_txt = "[Tab/↑↓] Move  [Space] Toggle  [Enter] Save  [Esc] Cancel"

    form = Table.grid(expand=True, padding=(0, 1))
    form.add_column(no_wrap=True, width=28)
    form.add_column(ratio=1, overflow="ellipsis")

    def _lbl(idx: int) -> Text:
        prefix = "> " if cursor == idx else "  "
        style = f"bold {THEME_ACCENT}" if cursor == idx else THEME_MUTED
        return Text(f"{prefix}{labels[idx]}:", style=style)

    host_txt = Text(
        f"{host_val}_" if cursor == 0 else (host_val or "-"),
        style=f"bold {THEME_ACCENT}" if cursor == 0 else (THEME_TEXT if host_val else THEME_MUTED),
    )

    if method_val == "icmp":
        port_txt = Text(port_icmp_ph, style=THEME_MUTED)
    elif cursor == 1:
        port_txt = Text(f"{port_val}_", style=f"bold {THEME_ACCENT}")
    else:
        port_txt = Text(port_val or "443", style=THEME_TEXT)

    if cursor == 2:
        name_txt = Text(f"{name_val}_", style=f"bold {THEME_ACCENT}")
    elif name_val:
        name_txt = Text(name_val, style=THEME_TEXT)
    else:
        name_txt = Text(opt_name_ph, style=THEME_MUTED)

    proto_txt = Text()
    proto_txt.append("[TCP]" if method_val == "tcp" else " TCP ", style=f"bold {THEME_ACCENT}" if method_val == "tcp" else THEME_MUTED)
    proto_txt.append("  ", style=THEME_MUTED)
    proto_txt.append("[ICMP]" if method_val == "icmp" else " ICMP ", style=f"bold {THEME_ACCENT}" if method_val == "icmp" else THEME_MUTED)

    form.add_row(_lbl(0), host_txt)
    form.add_row(_lbl(1), port_txt)
    form.add_row(_lbl(2), name_txt)
    form.add_row(_lbl(3), proto_txt)
    if not is_ref:
        mute_box = "[x]" if mute_val else "[ ]"
        mute_txt = Text()
        mute_txt.append(f"{mute_box} ", style=f"bold {THEME_ACCENT}" if (mute_val or cursor == 4) else THEME_BORDER)
        mute_txt.append(yes_no, style=THEME_TEXT if cursor == 4 else THEME_MUTED)
        form.add_row(_lbl(4), mute_txt)

    title_key = "menu_edit_ref_title" if is_ref else ("menu_edit_title" if is_edit else "menu_add_title")
    items: list[Any] = [
        _section_rule(tr(lang, title_key), f"bold {THEME_ACCENT}"),
        form,
        Text(""),
        Text(f"  {examples}", style=THEME_MUTED, no_wrap=True, overflow="ellipsis"),
    ]
    if error_msg:
        items.append(Text(f"  [FAIL] {error_msg}", style=f"bold {THEME_ERR}", no_wrap=True, overflow="ellipsis"))
    items.extend([
        Rule(style=THEME_BORDER),
        Text(help_txt, style=THEME_MUTED, no_wrap=True, overflow="ellipsis"),
    ])
    return Group(*items)


def _build_dns_form(ui: UIState, lang: str) -> Group:
    """Render a clean 3-field vertical form for configuring DNS monitoring."""
    cursor = int(getattr(ui, "dns_cursor", 0))
    enabled = bool(getattr(ui, "dns_enabled", True))
    domain_val = str(getattr(ui, "dns_domain", "google.com"))
    server_val = str(getattr(ui, "dns_server", ""))
    error_msg = str(getattr(ui, "add_error", ""))

    if lang == "es":
        labels = ("Habilitar chequeo DNS", "Dominio a resolver", "Servidor DNS (vacío = SO)")
        yes_no = "Sí" if enabled else "No"
        srv_ph = "(resolver del SO / adaptador)"
        examples = "Ejemplos: Dominio intranet.empresa.local · Servidor DNS 10.0.0.53 (o vacío)"
        help_txt = "[Tab/↑↓] Mover  [Espacio] Alternar  [Enter] Guardar  [Esc] Cancelar"
    else:
        labels = ("Enable DNS check", "Domain to resolve", "DNS Server (blank = OS)")
        yes_no = "Yes" if enabled else "No"
        srv_ph = "(OS / adapter resolver)"
        examples = "Examples: Domain intranet.corp.local · DNS Server 10.0.0.53 (or blank)"
        help_txt = "[Tab/↑↓] Move  [Space] Toggle  [Enter] Save  [Esc] Cancel"

    form = Table.grid(expand=True, padding=(0, 1))
    form.add_column(no_wrap=True, width=28)
    form.add_column(ratio=1, overflow="ellipsis")

    def _lbl(idx: int) -> Text:
        prefix = "> " if cursor == idx else "  "
        style = f"bold {THEME_ACCENT}" if cursor == idx else THEME_MUTED
        return Text(f"{prefix}{labels[idx]}:", style=style)

    en_box = "[x]" if enabled else "[ ]"
    en_txt = Text()
    en_txt.append(f"{en_box} ", style=f"bold {THEME_ACCENT}" if (enabled or cursor == 0) else THEME_BORDER)
    en_txt.append(yes_no, style=THEME_TEXT if cursor == 0 else THEME_MUTED)

    dom_txt = Text(f"{domain_val}_" if cursor == 1 else (domain_val or "-"), style=f"bold {THEME_ACCENT}" if cursor == 1 else THEME_TEXT)
    if cursor == 2:
        srv_txt = Text(f"{server_val}_", style=f"bold {THEME_ACCENT}")
    elif server_val:
        srv_txt = Text(server_val, style=THEME_TEXT)
    else:
        srv_txt = Text(srv_ph, style=THEME_MUTED)

    form.add_row(_lbl(0), en_txt)
    form.add_row(_lbl(1), dom_txt)
    form.add_row(_lbl(2), srv_txt)

    items: list[Any] = [
        _section_rule(tr(lang, "menu_edit_dns_title"), f"bold {THEME_ACCENT}"),
        form,
        Text(""),
        Text(f"  {examples}", style=THEME_MUTED, no_wrap=True, overflow="ellipsis"),
    ]
    if error_msg:
        items.append(Text(f"  [FAIL] {error_msg}", style=f"bold {THEME_ERR}", no_wrap=True, overflow="ellipsis"))
    items.extend([
        Rule(style=THEME_BORDER),
        Text(help_txt, style=THEME_MUTED, no_wrap=True, overflow="ellipsis"),
    ])
    return Group(*items)


def _build_ref_dns_picker(snap: dict[str, Any], ui: UIState, lang: str) -> Group:
    """Render a vertical list to choose DNS or a Reference target to modify."""
    pick_cursor = int(getattr(ui, "ref_pick_cursor", 0))
    refs = snap["references"]
    dns_obj = snap.get("dns")

    site_table = Table(expand=True, box=None, padding=(0, 1), header_style=f"bold {THEME_MUTED}")
    site_table.add_column("#", justify="right", no_wrap=True, width=5)
    site_table.add_column(tr(lang, "col_group"), no_wrap=True, width=10)
    site_table.add_column(tr(lang, "col_name"), overflow="fold")
    site_table.add_column(tr(lang, "col_host"), no_wrap=True)

    rows: list[tuple[str, str, str]] = []
    if dns_obj is not None:
        dns_lbl = dns_obj.name if dns_obj.name.startswith("DNS (") else tr(lang, "name_system_dns")
        rows.append((tr(lang, "grp_dns"), dns_lbl, dns_obj.host))
    else:
        rows.append((tr(lang, "grp_dns"), tr(lang, "name_system_dns"), "OFF"))
    for ref in refs:
        dest = ref.host if ref.method == "icmp" else f"{ref.host}:{ref.port}"
        rows.append((tr(lang, "grp_ref"), ref.name, dest))

    for i, (grp, name, dest) in enumerate(rows):
        focused = i == pick_cursor
        prefix = ">" if focused else " "
        site_table.add_row(
            Text(f"{prefix} {i + 1}", style=f"bold {THEME_ACCENT}" if focused else THEME_MUTED),
            Text(grp, style=THEME_MUTED),
            Text(name, style=f"bold {THEME_ACCENT}" if focused else THEME_TEXT),
            Text(dest, style=THEME_TEXT if focused else THEME_MUTED),
        )

    help_txt = "[↑/↓] Mover  [Enter] Modificar  [Esc] Volver" if lang == "es" else "[↑/↓] Move  [Enter] Modify  [Esc] Back"
    return Group(
        _section_rule(tr(lang, "menu_edit_ref_pick_title"), f"bold {THEME_ACCENT}"),
        site_table,
        Text(""),
        Rule(style=THEME_BORDER),
        Text(help_txt, style=THEME_MUTED),
    )


def _build_edit_picker(snap: dict[str, Any], ui: UIState, lang: str) -> Group:
    """Render a vertical list to choose which custom site to modify."""
    pick_cursor = int(getattr(ui, "edit_pick_cursor", 0))
    site_table = Table(expand=True, box=None, padding=(0, 1), header_style=f"bold {THEME_MUTED}")
    site_table.add_column("#", justify="right", no_wrap=True, width=5)
    site_table.add_column(tr(lang, "col_name"), overflow="fold")
    site_table.add_column(tr(lang, "col_host"), no_wrap=True)
    site_table.add_column(tr(lang, "col_method"), no_wrap=True, width=6)

    for i, site in enumerate(snap["custom_sites"]):
        focused = i == pick_cursor
        prefix = ">" if focused else " "
        num_style = f"bold {THEME_ACCENT}" if focused else THEME_MUTED
        name_style = f"bold {THEME_ACCENT}" if focused else THEME_TEXT
        dest = site.host if site.method in ("icmp", "dns") else f"{site.host}:{site.port}"
        site_table.add_row(
            Text(f"{prefix} {i + 1}", style=num_style),
            Text(site.name, style=name_style),
            Text(dest, style=THEME_TEXT if focused else THEME_MUTED),
            Text(site.method.upper(), style=THEME_MUTED),
        )

    help_txt = (
        "[↑/↓] Mover  [Enter] Modificar  [Esc] Volver"
        if lang == "es"
        else "[↑/↓] Move  [Enter] Modify  [Esc] Back"
    )
    return Group(
        _section_rule(tr(lang, "menu_edit_pick_title"), f"bold {THEME_ACCENT}"),
        site_table,
        Text(""),
        Rule(style=THEME_BORDER),
        Text(help_txt, style=THEME_MUTED),
    )


def _build_submenu_view(snap: dict[str, Any], ui: UIState, lang: str) -> Group:
    """Render a dedicated submenu view inside the persistent App Shell."""
    parts: list[Any] = []
    if ui.mode == "interfaces":
        parts.append(_build_interface_selector(ui, lang))
    elif ui.mode in ("add_host", "add_name"):
        parts.append(_build_site_form(ui, lang, is_edit=False))
    elif ui.mode == "edit_pick":
        parts.append(_build_edit_picker(snap, ui, lang))
    elif ui.mode == "edit_site":
        parts.append(_build_site_form(ui, lang, is_edit=True, is_ref=False))
    elif ui.mode == "edit_ref_pick":
        parts.append(_build_ref_dns_picker(snap, ui, lang))
    elif ui.mode == "edit_ref":
        parts.append(_build_site_form(ui, lang, is_edit=True, is_ref=True))
    elif ui.mode == "edit_dns":
        parts.append(_build_dns_form(ui, lang))
    elif ui.mode == "remove":
        site_table = Table(expand=True, box=None, padding=(0, 1), header_style=f"bold {THEME_MUTED}")
        site_table.add_column("#", justify="right", no_wrap=True, width=4)
        site_table.add_column(tr(lang, "col_name"), overflow="fold")
        site_table.add_column(tr(lang, "col_host"), no_wrap=True)
        for i, site in enumerate(snap["custom_sites"], start=1):
            dest = site.host if site.method in ("icmp", "dns") else f"{site.host}:{site.port}"
            site_table.add_row(
                Text(str(i), style=THEME_ACCENT),
                Text(site.name, style=THEME_TEXT),
                Text(dest, style=THEME_MUTED),
            )
        choices = ", ".join(f"{i + 1}:{s.name}" for i, s in enumerate(snap["custom_sites"]))
        parts.append(Group(
            _section_rule(tr(lang, "menu_remove_title"), f"bold {THEME_ACCENT}"),
            site_table,
            Text(""),
            Text(tr(lang, "prompt_remove", choices=choices, buf=ui.buffer), style=f"bold {THEME_WARN}"),
            Rule(style=THEME_BORDER),
            Text(tr(lang, "menu_back_help"), style=THEME_MUTED),
        ))
    elif ui.mode == "credits":
        parts.append(_build_credits_view(lang))
    return Group(*parts)


def render_shell(
    body: Any,
    console_size: tuple[int, int] | None = None,
    bg_style: str = "",
    flash_alert: str | None = None,
    lang: str = "es",
) -> Panel:
    """Wrap any TUI view inside a persistent outer App Shell (centered header, body, 1-line footer)."""
    if getattr(body, "_is_netprobe_shell", False):
        return body

    if console_size is not None:
        width, height = int(console_size[0]), int(console_size[1])
    else:
        sz = Console().size
        width, height = int(sz.width), int(sz.height)

    show_icon = height >= 28 and width >= 54

    title_line = Text(justify="center", no_wrap=True, overflow="ellipsis")
    title_line.append("NETPROBE", style=f"bold {THEME_ACCENT}")
    title_line.append("  |  ", style=THEME_BORDER)
    title_line.append("Isora Cloud Group", style=f"bold {THEME_TEXT}")

    subtitle_line = Text(
        "Monitor de Continuidad y Diagnóstico de Red",
        style=THEME_MUTED,
        justify="center",
        no_wrap=True,
        overflow="ellipsis",
    )

    header_table = Table.grid(expand=False, padding=(0, 2))
    if show_icon:
        icon = Text(no_wrap=True)
        icon.append(" ╭───╮ \n", style=THEME_BORDER)
        icon.append("─┤ ", style=THEME_BORDER)
        icon.append("·", style=f"bold {THEME_ACCENT}")
        icon.append(" ├─\n", style=THEME_BORDER)
        icon.append(" ╰───╯ ", style=THEME_BORDER)
        mid_rule_w = max(len(title_line.plain), len(subtitle_line.plain))
        mid_divider = Text("─" * mid_rule_w, style=THEME_BORDER, justify="center", no_wrap=True, overflow="crop")
        header_table.add_column(no_wrap=True, vertical="middle")
        header_table.add_column(justify="center", no_wrap=True, overflow="ellipsis", vertical="middle")
        header_table.add_row(icon, Align.center(Group(title_line, mid_divider, subtitle_line)))
    else:
        header_table.add_column(justify="center", no_wrap=True, overflow="ellipsis", vertical="middle")
        header_table.add_row(Group(title_line, subtitle_line))

    footer_line = Text(justify="center", no_wrap=True, overflow="ellipsis")
    footer_line.append("© 2026 Sandra Gabriela Puerto Torres · Isora Cloud Group · Apache-2.0", style=THEME_MUTED)
    footer_line.append("  |  ", style=THEME_BORDER)
    footer_line.append("Website", style=f"{THEME_ACCENT} link {_URL_WEB}")
    footer_line.append(" · ", style=THEME_MUTED)
    footer_line.append("LinkedIn", style=f"{THEME_ACCENT} link {_URL_LINKEDIN}")

    if flash_alert in ("DOWN", "RECOVERY"):
        is_down = flash_alert == "DOWN"
        alert_bg = "bold white on red" if is_down else "bold white on green4"
        if lang == "es":
            alert_msg = "▲ ALERTA: CAÍDA DE RED DETECTADA" if is_down else "● CONEXIÓN RESTABLECIDA"
        else:
            alert_msg = "▲ ALERT: NETWORK OUTAGE DETECTED" if is_down else "● CONNECTION RESTORED"
        alert_table = Table.grid(expand=True, padding=0)
        alert_table.add_column(ratio=1, justify="center", no_wrap=True, overflow="ellipsis")
        if show_icon:
            alert_table.add_row(Text("", style=alert_bg))
        alert_table.add_row(Text(alert_msg, style=alert_bg, justify="center", no_wrap=True, overflow="ellipsis"))
        alert_table.add_row(Text("", style=alert_bg))
        header_area: Any = alert_table
    else:
        header_area = Align.center(header_table)

    shell_content = Group(
        header_area,
        Rule(style=THEME_BORDER),
        body,
        Rule(style=THEME_BORDER),
        footer_line,
    )
    shell_width = max(40, width) if console_size is not None else None
    panel = Panel(
        shell_content,
        title=Text(f" [v{VERSION}] ", style=THEME_MUTED),
        title_align="right",
        box=ROUNDED,
        border_style=THEME_BORDER,
        padding=(0, 1),
        width=shell_width,
        expand=True,
    )
    setattr(panel, "_is_netprobe_shell", True)
    return panel


def build_view(
    snap: dict[str, Any],
    ui: UIState,
    console_size: tuple[int, int] | None = None,
) -> Panel:
    """Render the flat corporate Rich dashboard wrapped in the persistent App Shell."""
    lang = snap.get("language", "en")
    flash: str | None = None
    if snap.get("visual_mode"):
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
        if has_outage or snap.get("flash") == "DOWN":
            flash = "DOWN"
        elif (
            time.monotonic() < float(getattr(ui, "recovery_banner_until", 0.0))
            or snap.get("flash") == "RECOVERY"
        ):
            flash = "RECOVERY"

    if ui.mode != "normal":
        return render_shell(
            _build_submenu_view(snap, ui, lang),
            console_size=console_size,
            flash_alert=flash,
            lang=lang,
        )

    height = int(console_size[1]) if console_size is not None else 30

    iface_snaps = snap.get("interfaces") or [{
        "name": "default", "ipv4": "", "connected": True,
        "internet_status": snap["internet_status"], "dns_alert": snap["dns_alert"],
        "internet_outages": snap["internet_outages"], "availability": snap["availability"],
        "last_reconnect": snap["last_reconnect"], "references": snap["references"],
        "custom_sites": snap["custom_sites"], "dns": snap["dns"], "gateway": snap["gateway"],
    }]
    is_multi = len(iface_snaps) > 1 or iface_snaps[0]["name"] != "default"

    status_left = Text()
    status_left.append(f"{tr(lang, 'panel_header_title')}", style=f"bold {THEME_ACCENT}")
    status_left.append("  ·  ", style=THEME_BORDER)
    status_left.append(f"{tr(lang, 'label_status')}: ", style=THEME_MUTED)
    header_extra: list[Any] = []

    if is_multi:
        total = len(iface_snaps)
        down_count = sum(1 for i in iface_snaps if i["internet_status"] == "DOWN")
        up_count = total - down_count
        any_dns = any(i["dns_alert"] for i in iface_snaps if i["internet_status"] == "UP")
        if down_count > 0:
            title = tr(lang, "banner_down") if total == 1 else tr(lang, "banner_multi_alert", down=down_count, total=total)
            status_left.append(f"[● {title}]", style=f"bold {THEME_ERR}")
        elif any_dns:
            title = tr(lang, "banner_dns") if total == 1 else tr(lang, "banner_multi_dns", up=up_count, total=total)
            status_left.append(f"[● {title}]", style=f"bold {THEME_WARN}")
        else:
            title = tr(lang, "banner_ok") if total == 1 else tr(lang, "banner_multi_ok", up=up_count, total=total)
            status_left.append(f"[● {title}]", style=f"bold {THEME_OK}")
        pills = Text()
        for idx, isnp in enumerate(iface_snaps):
            if idx > 0:
                pills.append("  |  ", style=THEME_BORDER)
            ip_lbl = isnp["ipv4"] if (isnp["connected"] and isnp["ipv4"]) else tr(lang, "iface_disconnected")
            if isnp["internet_status"] == "DOWN":
                badge, badge_style = "[FAIL]", f"bold {THEME_ERR}"
            elif isnp["dns_alert"]:
                badge, badge_style = "[WARN]", f"bold {THEME_WARN}"
            else:
                badge, badge_style = "[OK]", f"bold {THEME_OK}"
            pills.append(f"{badge} ", style=badge_style)
            pills.append(f"{isnp['name']} ", style=THEME_TEXT)
            pills.append(f"({ip_lbl})", style=THEME_MUTED)
        header_extra.append(pills)
    else:
        if snap["internet_status"] == "DOWN":
            status_left.append(f"[● {tr(lang, 'banner_down')}]", style=f"bold {THEME_ERR}")
            gw = snap["gateway"]
            if gw is not None:
                if gw.status == "UP":
                    header_extra.append(Text(tr(lang, "gw_isp_fail").lstrip("\n"), style=THEME_WARN))
                elif gw.status == "DOWN":
                    header_extra.append(Text(tr(lang, "gw_local_fail").lstrip("\n"), style=THEME_ERR))
        elif snap["dns_alert"]:
            status_left.append(f"[● {tr(lang, 'banner_dns')}]", style=f"bold {THEME_WARN}")
        else:
            status_left.append(f"[● {tr(lang, 'banner_ok')}]", style=f"bold {THEME_OK}")

    if len(iface_snaps) == 1:
        only_iface = iface_snaps[0]
        if only_iface["name"] == "default":
            iface_summary = tr(lang, "iface_default_label")
        elif only_iface["connected"] and only_iface["ipv4"]:
            iface_summary = f"{only_iface['name']} ({only_iface['ipv4']})"
        else:
            iface_summary = only_iface["name"]
    else:
        iface_summary = ", ".join(i["name"] for i in iface_snaps)

    iface_right = Text()
    iface_right.append(f"{tr(lang, 'label_interface')}: ", style=THEME_MUTED)
    iface_right.append(iface_summary, style=THEME_ACCENT)

    header_top = Table.grid(expand=True)
    header_top.add_column(ratio=1)
    header_top.add_column(justify="right", no_wrap=True)
    header_top.add_row(status_left, iface_right)

    stats = [
        tr(lang, "stat_outages", count=snap["internet_outages"]),
        tr(lang, "stat_avail", pct=snap["availability"]),
        tr(lang, "stat_session", dur=format_duration(snap["uptime_s"])),
    ]
    if snap["last_reconnect"]:
        stats.append(tr(lang, "stat_last_outage", summary=snap["last_reconnect"]))
    stats_line = Text("  |  ".join(stats), style=THEME_MUTED)

    last_col_title = "Hora" if lang == "es" else "Time"
    table = Table(
        expand=True,
        box=_FLAT_TABLE_BOX,
        show_edge=False,
        collapse_padding=True,
        pad_edge=False,
        border_style=THEME_BORDER,
        header_style=f"bold {THEME_ACCENT}",
        padding=(0, 1),
    )
    table.add_column(tr(lang, "col_group"), style=THEME_MUTED, ratio=1, no_wrap=True)
    table.add_column(tr(lang, "col_name"), style=THEME_TEXT, ratio=2, no_wrap=True, overflow="ellipsis")
    table.add_column(tr(lang, "col_host"), style=THEME_TEXT, ratio=2, no_wrap=True, overflow="ellipsis")
    table.add_column(tr(lang, "col_method"), style=THEME_MUTED, width=6, no_wrap=True)
    table.add_column(tr(lang, "col_status"), ratio=3, overflow="fold")
    table.add_column(tr(lang, "col_latency"), justify="right", width=9, no_wrap=True)
    table.add_column(tr(lang, "col_down"), style=THEME_TEXT, justify="right", width=6, no_wrap=True)
    table.add_column(last_col_title, style=THEME_MUTED, justify="right", width=8, no_wrap=True)

    def _add_row(group_key: str, obj: TargetState) -> None:
        display_name = obj.name
        if obj.group == "dns":
            display_name = obj.name if obj.name.startswith("DNS (") else tr(lang, "name_system_dns")
        elif obj.group == "gateway":
            display_name = tr(lang, "name_local_gw")
        dest = obj.host if obj.method in ("icmp", "dns") else f"{obj.host}:{obj.port}"
        status_txt, status_col = _status_style(obj, lang)
        lat_txt = f"{obj.latency_ms:.0f} ms" if obj.latency_ms is not None else "-"
        lat_col = _latency_style(obj.latency_ms)
        table.add_row(
            tr(lang, group_key), display_name, dest, obj.method.upper(),
            Text(status_txt, style=status_col), Text(lat_txt, style=lat_col), str(obj.outage_count), obj.last_check,
        )

    for idx, isnp in enumerate(iface_snaps):
        if is_multi:
            if idx > 0:
                table.add_section()
            ip_lbl = isnp["ipv4"] if (isnp["connected"] and isnp["ipv4"]) else tr(lang, "iface_disconnected")
            if isnp["internet_status"] == "DOWN":
                hdr_status, hdr_style = "[FAIL]", f"bold {THEME_ERR}"
            elif isnp["dns_alert"]:
                hdr_status, hdr_style = "[WARN]", f"bold {THEME_WARN}"
            else:
                hdr_status, hdr_style = "[OK]", f"bold {THEME_OK}"
            table.add_row(
                Text("NIC", style=f"bold {THEME_ACCENT}"),
                Text(isnp["name"], style=f"bold {THEME_TEXT}"),
                Text(ip_lbl, style=THEME_ACCENT),
                "-",
                Text(hdr_status, style=hdr_style),
                Text(f"{isnp['availability']:.0f}%", style=f"bold {THEME_TEXT}"),
                str(isnp["internet_outages"]),
                "-",
            )
            table.add_section()

        for ref in isnp["references"]:
            _add_row("grp_ref", ref)
        if isnp["dns"] is not None:
            _add_row("grp_dns", isnp["dns"])
        if isnp["gateway"] is not None:
            _add_row("grp_gw", isnp["gateway"])
        if isnp["custom_sites"]:
            if not is_multi:
                table.add_section()
            for site in isnp["custom_sites"]:
                _add_row("grp_custom", site)

    latency_samples: list[float | None] = snap.get("latency_history", [])
    parts: list[Any] = [
        header_top,
        *header_extra,
        stats_line,
        Rule(style="bright_black"),
        table,
        _section_rule(tr(lang, "panel_latency_title", n=len(latency_samples)), THEME_ACCENT),
        _LatencyChart(latency_samples, lang),
    ]

    max_events = 0 if height < 22 else (2 if height <= 29 else (3 if height == 30 else 4))
    if max_events > 0:
        recent_events: list[tuple[str, str, str]] = snap.get("recent_events", [])[-max_events:]
        events_text = Text()
        if not recent_events:
            events_text.append(tr(lang, "events_empty"), style=THEME_MUTED)
        else:
            level_colors = {"OK": THEME_OK, "WARN": THEME_WARN, "FAIL": THEME_ERR, "INFO": THEME_MUTED}
            for idx, (ts_lbl, level, msg) in enumerate(recent_events):
                if idx > 0:
                    events_text.append("\n")
                tag = f"[{level}]".ljust(6)
                events_text.append(f"> {ts_lbl} ", style=THEME_MUTED)
                events_text.append(f"{tag} ", style=f"bold {level_colors.get(level, THEME_MUTED)}")
                events_text.append(msg, style=THEME_TEXT)
        parts.append(_section_rule(tr(lang, "panel_events_title"), THEME_ACCENT))
        parts.append(events_text)

    for warning in snap["warnings"]:
        parts.append(Text(f"[WARN] {warning}", style=THEME_WARN))

    mode_lbl = tr(lang, "mode_continuity" if snap["alarm_mode"] == "continuity" else "mode_events")
    audio_lbl = tr(lang, "audio_on" if snap["audio_enabled"] else "audio_muted")
    visual_lbl = tr(lang, "visual_yes" if snap["visual_mode"] else "visual_no")
    status_line = tr(lang, "status_bar", mode=mode_lbl, audio=audio_lbl, visual=visual_lbl, lang_code=lang.upper())

    toast_msg = _get_active_toast(ui)
    status_left_txt = Text(status_line, style=THEME_TEXT, no_wrap=True, overflow="ellipsis")
    if toast_msg:
        status_row: Any = Table.grid(expand=True, padding=(0, 1))
        status_row.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        status_row.add_column(justify="right", no_wrap=True, overflow="ellipsis", max_width=40)
        toast_txt = Text(
            f"· {toast_msg}",
            style=ui.message_style or THEME_ACCENT,
            no_wrap=True,
            overflow="ellipsis",
        )
        status_row.add_row(status_left_txt, toast_txt)
    else:
        status_row = status_left_txt

    parts.append(Rule(style=THEME_BORDER))
    parts.append(status_row)
    parts.append(_build_hotkeys_grid(lang))

    return render_shell(Group(*parts), console_size=console_size, flash_alert=flash, lang=lang)


def print_once_view(monitor: ContinuityMonitor) -> None:
    """Render a single non-interactive dashboard frame to stdout."""
    console = Console()
    console.print(build_view(monitor.get_snapshot(), UIState(), console_size=console.size))
