"""Rich dashboard panels, sparkline latency chart, tables, and interactive submenus."""

from __future__ import annotations

import time
from typing import Any

from rich.align import Align
from rich.box import Box, ROUNDED, SQUARE
from rich.console import Console, ConsoleOptions, Group, RenderResult
from rich.panel import Panel
from rich.rule import Rule
from rich.segment import Segment
from rich.table import Table
from rich.text import Text

from netprobe.core.engine import ContinuityMonitor
from netprobe.core.interfaces import discover_network_interfaces
from netprobe.models import (
    VERSION,
    TargetState,
    UIState,
    format_duration,
    tr,
    tr_resp,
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


def _build_hotkeys_grid(lang: str, width: int = 100) -> Table:
    """Render a symmetric 4x3 (or 2x6 on narrow terminals) hotkey grid."""
    if lang == "es":
        items = [
            ("[A]", "Agregar Host"), ("[B]", "Modo Alarma"), ("[I]", "Interfaces"), ("[P]", "Modo VPN"),
            ("[E]", "Editar Host"), ("[M]", "Silenciar Audio"), ("[L]", "Idioma"), ("[H]", "Historial"),
            ("[D]", "Eliminar Host"), ("[V]", "Alerta Visual"), ("[C]", "Créditos"), ("[Q]", "Salir"),
        ]
    else:
        items = [
            ("[A]", "Add Host"), ("[B]", "Alarm Mode"), ("[I]", "Interfaces"), ("[P]", "VPN Mode"),
            ("[E]", "Edit Host"), ("[M]", "Mute Audio"), ("[L]", "Language"), ("[H]", "History"),
            ("[D]", "Delete Host"), ("[V]", "Visual Alert"), ("[C]", "Credits"), ("[Q]", "Quit"),
        ]

    if width < 95:
        rows = [
            (items[0], items[1]),
            (items[4], items[5]),
            (items[8], items[9]),
            (items[2], items[3]),
            (items[6], items[7]),
            (items[10], items[11]),
        ]
        cols = 2
    else:
        rows = [
            (items[0], items[1], items[2], items[3]),
            (items[4], items[5], items[6], items[7]),
            (items[8], items[9], items[10], items[11]),
        ]
        cols = 4

    grid = Table.grid(expand=True, padding=(0, 1))
    for _ in range(cols):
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
    sel_table.add_column("Alarma" if lang == "es" else "Alert", justify="center", no_wrap=True, width=13)
    sel_table.add_column(tr(lang, "iface_sel_col_type"), ratio=1, justify="right", no_wrap=True)

    alerts_map = getattr(ui, "iface_alerts", {})
    rows: list[tuple[int, str, str, str, str]] = [
        (0, tr(lang, "iface_default_label"), tr(lang, "iface_default_ip"), "default", tr(lang, "iface_type_default"))
    ]
    for idx, ifc in enumerate(ui.available_interfaces, start=1):
        if not ifc.connected:
            type_lbl = tr(lang, "iface_type_offline")
        elif ifc.gateway:
            type_lbl = tr(lang, "iface_type_wan")
        else:
            type_lbl = tr(lang, "iface_type_lan")
        rows.append((idx, ifc.name, ifc.ipv4 or "-", ifc.name, type_lbl))

    for row_idx, name, ip_addr, key_name, type_lbl in rows:
        is_focused = row_idx == ui.iface_cursor
        is_selected = row_idx in ui.iface_selected
        alert_on = bool(alerts_map.get(key_name, True))
        if lang == "es":
            alert_txt = "[Alarma: SÍ]" if alert_on else "[Alarma: NO]"
        else:
            alert_txt = "[Alert: YES]" if alert_on else "[Alert: NO]"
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
        alert_style = THEME_OK if alert_on else THEME_WARN
        sel_table.add_row(
            Text(f"{marker} {box_txt}", style=chk_style),
            Text(str(row_idx), style=id_style),
            Text(name, style=name_style),
            Text(ip_addr, style=ip_style),
            Text(alert_txt, style=alert_style),
            Text(type_lbl, style=type_style),
        )

    extra_alert_hint = "  [N] Alarma" if lang == "es" else "  [N] Alert"
    footer_left = Text(
        f"{tr(lang, 'iface_selector_help')}{extra_alert_hint}",
        style=THEME_MUTED,
        no_wrap=True,
        overflow="ellipsis",
    )
    toast_msg = _get_active_toast(ui)
    if toast_msg:
        footer_bar: Any = Table.grid(expand=True, padding=(0, 1))
        footer_bar.add_column(ratio=1, no_wrap=True, overflow="ellipsis", justify="center")
        footer_bar.add_column(justify="right", no_wrap=True, overflow="ellipsis", max_width=46)
        footer_bar.add_row(
            footer_left,
            Text(f"· {toast_msg}", style=ui.message_style or THEME_WARN, no_wrap=True, overflow="ellipsis"),
        )
    else:
        footer_bar = Align.center(footer_left)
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
    profile: dict[str, Any] | None = None,
    compact: bool = False,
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

    warn_ms = float(profile.get("tcp_warn_ms", 120.0)) if profile else 120.0
    high_ms = float(profile.get("tcp_high_ms", 250.0)) if profile else 250.0
    loss_warn_pct = float(profile.get("loss_warn_pct", 1.0)) if profile else 1.0
    loss_fail_pct = float(profile.get("loss_fail_pct", 10.0)) if profile else 10.0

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
            if sample >= high_ms:
                color = THEME_ERR
            elif sample >= warn_ms:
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
    if loss_pct < loss_warn_pct:
        loss_color = THEME_OK
    elif loss_pct < loss_fail_pct:
        loss_color = THEME_WARN
    else:
        loss_color = THEME_ERR
    min_txt = f"{min(valid):.0f} ms" if valid else "-"
    avg_txt = f"{(sum(valid) / len(valid)):.0f} ms" if valid else "-"

    out.append(indent)
    out.append(f"{tr_resp(lang, 'stat_min', compact=compact)}: ", style=THEME_MUTED)
    out.append(min_txt, style=THEME_TEXT)
    out.append("  |  ", style=THEME_BORDER)
    out.append(f"{tr_resp(lang, 'stat_avg', compact=compact)}: ", style=THEME_MUTED)
    out.append(avg_txt, style=THEME_TEXT)
    out.append("  |  ", style=THEME_BORDER)
    out.append(f"{tr_resp(lang, 'stat_loss', compact=(compact and chart_width is not None and chart_width < 80))}: ", style=THEME_MUTED)
    out.append(f"{loss_pct:.1f}%", style=f"bold {loss_color}")
    return out


class _SlicedLines:
    """Render pre-rendered Rich Segment lines for viewport-clipped vertical scrolling."""

    def __init__(self, lines: list[list[Segment]]) -> None:
        self._lines = lines

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        for idx, line in enumerate(self._lines):
            if idx > 0:
                yield Segment.line()
            yield from line


class _LatencyChart:
    """Responsive wrapper rendering the latency sparkline across the full panel width."""

    def __init__(
        self,
        samples: list[float | None],
        lang: str,
        profile: dict[str, Any] | None = None,
        compact: bool = False,
    ) -> None:
        self.samples = samples
        self.lang = lang
        self.profile = profile
        self.compact = compact

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        chart_w = max(10, options.max_width - 8)
        rendered = _render_latency_sparkline(
            self.samples,
            self.lang,
            chart_width=chart_w,
            profile=self.profile,
            compact=self.compact,
        )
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
    reset_hint = f"[X] {tr(lang, 'reset_label')}  ·  "
    return Group(
        _section_rule(title, f"bold {THEME_ACCENT}"),
        Text(""),
        Align.center(credits_lines),
        Text(""),
        Rule(style=THEME_BORDER),
        Align.center(Text(f"{reset_hint}{tr(lang, 'menu_back_help')}", style=THEME_MUTED)),
    )


def _render_editable_field(
    value: str,
    cursor_pos: int,
    focused: bool,
    max_width: int,
    placeholder: str = "",
    style_focused: str = f"bold {THEME_ACCENT}",
) -> Text:
    """Render a single-line text input with movable cursor and dynamic horizontal scrolling."""
    if not focused:
        if value:
            return Text(value, style=THEME_TEXT, no_wrap=True, overflow="ellipsis")
        return Text(placeholder, style=THEME_MUTED, no_wrap=True, overflow="ellipsis")

    pos = max(0, min(cursor_pos, len(value)))
    win = max(12, max_width)
    start = 0
    if pos >= win - 1:
        start = pos - (win - 2)
    end = start + win - 1
    visible = value[start:end]
    rel_pos = pos - start

    txt = Text(no_wrap=True)
    if start > 0:
        txt.append("‹", style=THEME_MUTED)
    left_part = visible[:rel_pos]
    cur_char = visible[rel_pos] if rel_pos < len(visible) else " "
    right_part = visible[rel_pos + 1:] if rel_pos < len(visible) else ""
    if left_part:
        txt.append(left_part, style=style_focused)
    txt.append(cur_char, style=f"reverse {style_focused}")
    if right_part:
        txt.append(right_part, style=style_focused)
    if end < len(value):
        txt.append("›", style=THEME_MUTED)
    return txt


def _build_site_form(
    ui: UIState,
    lang: str,
    is_edit: bool = False,
    is_ref: bool = False,
    console_size: tuple[int, int] | None = None,
) -> Group:
    """Render a clean vertical form (Host/IP, Port, Name, Protocol, [Mute]) for add/edit."""
    cursor = int(getattr(ui, "add_cursor", 0))
    host_val = str(getattr(ui, "add_host", ""))
    port_val = str(getattr(ui, "add_port", "443"))
    name_val = str(getattr(ui, "add_name", ""))
    method_val = str(getattr(ui, "add_method", "tcp")).lower()
    target_type = str(getattr(ui, "add_target_type", "internet" if is_ref else "service")).lower()
    mute_val = bool(getattr(ui, "add_mute", True))
    error_msg = str(getattr(ui, "add_error", ""))
    field_w = max(18, (int(console_size[0]) if console_size is not None else 100) - 38)

    if lang == "es":
        labels = ("Host / IP", "Puerto", "Nombre (alias)", "Protocolo", "Tipo", "Silenciar si cae Internet", "Interfaces")
        opt_name_ph = "(opcional: usa el host)"
        port_icmp_ph = "- (ICMP no usa puerto)"
        yes_no = "Sí" if mute_val else "No"
        all_ifaces_lbl = "Todas las activas"
        svc_lbl = "Servicio"
        examples = "Ejemplos: Host 1.1.1.1 + Puerto 443 · Host erp.empresa.com + Puerto 8443 · 192.168.10.5 (ICMP)"
        help_txt = "[Tab/↑↓] Mover  [←/→ Home/End] Cursor  [Espacio] Alternar/Abrir  [Enter] Guardar  [Esc] Cancelar"
    else:
        labels = ("Host / IP", "Port", "Name (alias)", "Protocol", "Type", "Mute when Internet down", "Interfaces")
        opt_name_ph = "(optional: uses host)"
        port_icmp_ph = "- (ICMP uses no port)"
        yes_no = "Yes" if mute_val else "No"
        all_ifaces_lbl = "All active"
        svc_lbl = "Service"
        examples = "Examples: Host 1.1.1.1 + Port 443 · Host app.company.com + Port 8443 · 192.168.10.5 (ICMP)"
        help_txt = "[Tab/↑↓] Move  [←/→ Home/End] Cursor  [Space] Toggle/Open  [Enter] Save  [Esc] Cancel"

    form = Table.grid(expand=True, padding=(0, 1))
    form.add_column(no_wrap=True, width=28)
    form.add_column(ratio=1, overflow="ellipsis")

    def _lbl(idx: int, focused: bool | None = None) -> Text:
        is_foc = (cursor == idx) if focused is None else focused
        prefix = "> " if is_foc else "  "
        style = f"bold {THEME_ACCENT}" if is_foc else THEME_MUTED
        return Text(f"{prefix}{labels[idx]}:", style=style)

    host_pos = int(getattr(ui, "add_host_pos", len(host_val)))
    port_pos = int(getattr(ui, "add_port_pos", len(port_val)))
    name_pos = int(getattr(ui, "add_name_pos", len(name_val)))

    host_txt = _render_editable_field(host_val, host_pos, cursor == 0, field_w, placeholder="-")

    if method_val == "icmp":
        port_txt = Text(port_icmp_ph, style=THEME_MUTED)
    else:
        port_txt = _render_editable_field(port_val, port_pos, cursor == 1, field_w, placeholder="443")

    name_txt = _render_editable_field(name_val, name_pos, cursor == 2, field_w, placeholder=opt_name_ph)

    proto_txt = Text()
    proto_txt.append("[TCP]" if method_val == "tcp" else " TCP ", style=f"bold {THEME_ACCENT}" if method_val == "tcp" else THEME_MUTED)
    proto_txt.append("  ", style=THEME_MUTED)
    proto_txt.append("[ICMP]" if method_val == "icmp" else " ICMP ", style=f"bold {THEME_ACCENT}" if method_val == "icmp" else THEME_MUTED)

    form.add_row(_lbl(0), host_txt)
    form.add_row(_lbl(1), port_txt)
    form.add_row(_lbl(2), name_txt)
    form.add_row(_lbl(3), proto_txt)

    if not is_ref or target_type == "internet":
        type_txt = Text()
        type_txt.append(f"[{svc_lbl}]" if target_type == "service" else f" {svc_lbl} ", style=f"bold {THEME_ACCENT}" if target_type == "service" else THEME_MUTED)
        type_txt.append("  ", style=THEME_MUTED)
        type_txt.append("[Internet]" if target_type == "internet" else " Internet ", style=f"bold {THEME_ACCENT}" if target_type == "internet" else THEME_MUTED)
        form.add_row(_lbl(4), type_txt)

        if target_type == "service":
            mute_box = "[x]" if mute_val else "[ ]"
            mute_txt = Text()
            mute_txt.append(f"{mute_box} ", style=f"bold {THEME_ACCENT}" if (mute_val or cursor == 5) else THEME_BORDER)
            mute_txt.append(yes_no, style=THEME_TEXT if cursor == 5 else THEME_MUTED)
            form.add_row(_lbl(5), mute_txt)

            sel_ifaces = list(getattr(ui, "add_interfaces", []))
            iface_lbl = ", ".join(sel_ifaces) if sel_ifaces else all_ifaces_lbl
            iface_txt = Text(f"[{iface_lbl}]", style=f"bold {THEME_ACCENT}" if cursor == 6 else THEME_TEXT)
            form.add_row(_lbl(6), iface_txt)
        else:
            sel_ifaces = list(getattr(ui, "add_interfaces", []))
            iface_lbl = ", ".join(sel_ifaces) if sel_ifaces else all_ifaces_lbl
            iface_txt = Text(f"[{iface_lbl}]", style=f"bold {THEME_ACCENT}" if cursor == 5 else THEME_TEXT)
            form.add_row(_lbl(6, focused=(cursor == 5)), iface_txt)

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
        Align.center(Text(help_txt, style=THEME_MUTED, no_wrap=True, overflow="ellipsis")),
    ])
    return Group(*items)


def _build_dns_form(
    ui: UIState,
    lang: str,
    console_size: tuple[int, int] | None = None,
) -> Group:
    """Render a clean 3-field vertical form for configuring DNS monitoring."""
    cursor = int(getattr(ui, "dns_cursor", 0))
    enabled = bool(getattr(ui, "dns_enabled", True))
    domain_val = str(getattr(ui, "dns_domain", "google.com"))
    server_val = str(getattr(ui, "dns_server", ""))
    error_msg = str(getattr(ui, "add_error", ""))
    field_w = max(18, (int(console_size[0]) if console_size is not None else 100) - 38)

    if lang == "es":
        labels = ("Habilitar chequeo DNS", "Dominio a resolver", "Servidor DNS (vacío = SO)")
        yes_no = "Sí" if enabled else "No"
        srv_ph = "(resolver del SO / adaptador)"
        examples = "Ejemplos: Dominio intranet.empresa.local · Servidor DNS 10.0.0.53 (o vacío)"
        help_txt = "[Tab/↑↓] Mover  [←/→ Home/End] Cursor  [Espacio] Alternar  [Enter] Guardar  [Esc] Cancelar"
    else:
        labels = ("Enable DNS check", "Domain to resolve", "DNS Server (blank = OS)")
        yes_no = "Yes" if enabled else "No"
        srv_ph = "(OS / adapter resolver)"
        examples = "Examples: Domain intranet.corp.local · DNS Server 10.0.0.53 (or blank)"
        help_txt = "[Tab/↑↓] Move  [←/→ Home/End] Cursor  [Space] Toggle  [Enter] Save  [Esc] Cancel"

    form = Table.grid(expand=True, padding=(0, 1))
    form.add_column(no_wrap=True, width=28)
    form.add_column(ratio=1, overflow="ellipsis")

    def _lbl(idx: int, focused: bool | None = None) -> Text:
        is_foc = (cursor == idx) if focused is None else focused
        prefix = "> " if is_foc else "  "
        style = f"bold {THEME_ACCENT}" if is_foc else THEME_MUTED
        return Text(f"{prefix}{labels[idx]}:", style=style)

    en_box = "[x]" if enabled else "[ ]"
    en_txt = Text()
    en_txt.append(f"{en_box} ", style=f"bold {THEME_ACCENT}" if (enabled or cursor == 0) else THEME_BORDER)
    en_txt.append(yes_no, style=THEME_TEXT if cursor == 0 else THEME_MUTED)

    dom_pos = int(getattr(ui, "dns_domain_pos", len(domain_val)))
    srv_pos = int(getattr(ui, "dns_server_pos", len(server_val)))
    dom_txt = _render_editable_field(domain_val, dom_pos, cursor == 1, field_w, placeholder="-")
    srv_txt = _render_editable_field(server_val, srv_pos, cursor == 2, field_w, placeholder=srv_ph)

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
        Align.center(Text(help_txt, style=THEME_MUTED, no_wrap=True, overflow="ellipsis")),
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
        Align.center(Text(help_txt, style=THEME_MUTED)),
    )


def _build_edit_picker(snap: dict[str, Any], ui: UIState, lang: str) -> Group:
    """Render a unified vertical list to choose any target (Service, Internet, or DNS) to modify."""
    pick_cursor = int(getattr(ui, "edit_pick_cursor", 0))
    site_table = Table(expand=True, box=None, padding=(0, 1), header_style=f"bold {THEME_MUTED}")
    site_table.add_column("#", justify="right", no_wrap=True, width=5)
    site_table.add_column(tr(lang, "col_group"), no_wrap=True, width=10)
    site_table.add_column(tr(lang, "col_name"), overflow="fold")
    site_table.add_column(tr(lang, "col_host"), no_wrap=True)
    site_table.add_column(tr(lang, "col_method"), no_wrap=True, width=6)

    items = list(getattr(ui, "edit_items", []))
    if not items:
        for i, site in enumerate(snap["custom_sites"]):
            dest = site.host if site.method in ("icmp", "dns") else f"{site.host}:{site.port}"
            items.append(("service", i, site.name, dest, site.method.upper()))
        for i, ref in enumerate(snap["references"]):
            dest = ref.host if ref.method == "icmp" else f"{ref.host}:{ref.port}"
            items.append(("internet", i, ref.name, dest, ref.method.upper()))

    for i, (kind, _idx, name, dest, method) in enumerate(items):
        focused = i == pick_cursor
        prefix = ">" if focused else " "
        num_style = f"bold {THEME_ACCENT}" if focused else THEME_MUTED
        name_style = f"bold {THEME_ACCENT}" if focused else THEME_TEXT
        grp_lbl = tr(lang, "grp_custom") if kind == "service" else tr(lang, "grp_ref")
        site_table.add_row(
            Text(f"{prefix} {i + 1}", style=num_style),
            Text(grp_lbl, style=THEME_MUTED),
            Text(name, style=name_style),
            Text(dest, style=THEME_TEXT if focused else THEME_MUTED),
            Text(method, style=THEME_MUTED),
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
        Align.center(Text(help_txt, style=THEME_MUTED)),
    )


def _build_history_view(
    ui: UIState,
    lang: str,
    console_size: tuple[int, int] | None = None,
) -> Group:
    """Render scrollable CSV outage history inside the persistent App Shell."""
    rows: list[dict[str, str]] = list(getattr(ui, "history_rows", []))
    term_h = int(console_size[1]) if console_size is not None else 28
    visible_rows = max(3, term_h - 15)
    total = len(rows)
    max_off = max(0, total - visible_rows)
    offset = max(0, min(int(getattr(ui, "history_offset", 0)), max_off))
    page = rows[offset: offset + visible_rows]
    toast_msg = _get_active_toast(ui)

    title = "Historial de Eventos" if lang == "es" else "Event History"
    if not rows:
        empty_msg = "No hay eventos registrados." if lang == "es" else "No events recorded."
        help_txt = "[O] Abrir  [Esc] Volver" if lang == "es" else "[O] Open  [Esc] Back"
        empty_items: list[Any] = [
            Text(f" {title}", style=f"bold {THEME_ACCENT}"),
            Rule(style=THEME_BORDER),
            Text(""),
            Align.center(Text(empty_msg, style=THEME_MUTED)),
            Text(""),
            Rule(style=THEME_BORDER),
            Align.center(Text(help_txt, style=THEME_MUTED, no_wrap=True, overflow="ellipsis")),
        ]
        if toast_msg:
            empty_items.append(
                Align.center(Text(toast_msg, style=ui.message_style or THEME_ACCENT, no_wrap=True, overflow="ellipsis"))
            )
        return Group(*empty_items)

    term_w = int(console_size[0]) if console_size is not None else 110
    is_compact_hist = term_w < 110

    hist_table = Table(
        expand=True,
        box=_FLAT_TABLE_BOX,
        show_edge=False,
        collapse_padding=True,
        pad_edge=True,
        border_style=THEME_BORDER,
        header_style=f"bold {THEME_ACCENT}",
        padding=(0, 1),
    )
    if is_compact_hist:
        hist_table.add_column("Fecha" if lang == "es" else "Date", style=THEME_MUTED, no_wrap=True, min_width=10)
        hist_table.add_column("Hora" if lang == "es" else "Time", style=THEME_MUTED, no_wrap=True, width=8, min_width=8, overflow="crop")
        hist_table.add_column("Modo" if lang == "es" else "Mode", width=7, min_width=7, no_wrap=True, overflow="crop")
        hist_table.add_column("Objetivo" if lang == "es" else "Target", style=THEME_TEXT, ratio=2, min_width=8, no_wrap=True, overflow="ellipsis")
        hist_table.add_column("Proto", style=THEME_MUTED, width=5, min_width=5, no_wrap=True, overflow="crop")
        hist_table.add_column("Host", style=THEME_TEXT, ratio=2, min_width=8, no_wrap=True, overflow="ellipsis")
        hist_table.add_column("Evento / Estado" if lang == "es" else "Event / Status", ratio=2, min_width=8, no_wrap=True, overflow="ellipsis")
    else:
        hist_table.add_column("Fecha" if lang == "es" else "Date", style=THEME_MUTED, no_wrap=True, min_width=10)
        hist_table.add_column("Hora" if lang == "es" else "Time", style=THEME_MUTED, no_wrap=True, width=8, min_width=8, overflow="crop")
        hist_table.add_column("TZ", style=THEME_MUTED, width=9, min_width=9, no_wrap=True, overflow="crop")
        hist_table.add_column("Interfaz" if lang == "es" else "Interface", style=THEME_TEXT, ratio=2, min_width=8, no_wrap=True, overflow="ellipsis")
        hist_table.add_column("Modo" if lang == "es" else "Mode", width=7, min_width=7, no_wrap=True, overflow="crop")
        hist_table.add_column("Objetivo" if lang == "es" else "Target", style=THEME_TEXT, ratio=2, min_width=8, no_wrap=True, overflow="ellipsis")
        hist_table.add_column("Proto", style=THEME_MUTED, width=5, min_width=5, no_wrap=True, overflow="crop")
        hist_table.add_column("Host", style=THEME_TEXT, ratio=2, min_width=8, no_wrap=True, overflow="ellipsis")
        hist_table.add_column("Puerto" if lang == "es" else "Port", style=THEME_MUTED, justify="right", width=6, min_width=6, no_wrap=True, overflow="crop")
        hist_table.add_column("Evento / Estado" if lang == "es" else "Event / Status", ratio=2, min_width=8, no_wrap=True, overflow="ellipsis")

    for r in page:
        ev = r.get("event", "")
        dur = r.get("duration_s", "").strip()
        ev_disp = f"{ev} ({dur}s)" if dur and dur != "unknown" else ev
        ev_upper = ev.upper()
        if "DOWN" in ev_upper or "FAIL" in ev_upper:
            ev_style = f"bold {THEME_ERR}"
        elif "RECOVER" in ev_upper or "UP" in ev_upper or "START" in ev_upper:
            ev_style = THEME_OK
        elif "VPN_MODE_ON" in ev_upper:
            ev_style = f"bold {THEME_ACCENT}"
        elif "VPN_MODE_OFF" in ev_upper:
            ev_style = THEME_MUTED
        else:
            ev_style = THEME_TEXT
        mode_val = r.get("mode", "—") or "—"
        mode_style = f"bold {THEME_ACCENT}" if mode_val.upper() == "VPN" else THEME_MUTED
        ts_val = r.get("timestamp", "—")
        if "T" in ts_val:
            d_part, t_part = ts_val.split("T", 1)
            date_lbl, time_lbl = d_part[:10], t_part[:8]
        elif " " in ts_val:
            d_part, t_part = ts_val.split(" ", 1)
            date_lbl, time_lbl = d_part[:10], t_part[:8]
        else:
            date_lbl, time_lbl = ts_val[:10], "—"
        if is_compact_hist:
            hist_table.add_row(
                date_lbl,
                time_lbl,
                Text(mode_val, style=mode_style),
                r.get("target", "—") or "—",
                r.get("protocol", "—") or "—",
                r.get("host", "—") or "—",
                Text(ev_disp, style=ev_style),
            )
        else:
            hist_table.add_row(
                date_lbl,
                time_lbl,
                r.get("tz", "—") or "—",
                r.get("interface", "—") or "—",
                Text(mode_val, style=mode_style),
                r.get("target", "—") or "—",
                r.get("protocol", "—") or "—",
                r.get("host", "—") or "—",
                r.get("port", "—") or "—",
                Text(ev_disp, style=ev_style),
            )

    start_idx = offset + 1
    end_idx = offset + len(page)
    if bool(getattr(ui, "history_clear_confirm", False)):
        confirm_txt = (
            "¿Archivar el historial actual e iniciar uno limpio?  [S / Enter] Sí, archivar   [N / Esc] Cancelar"
            if lang == "es"
            else "Archive current history and start a clean log?  [Y / Enter] Yes, archive   [N / Esc] Cancel"
        )
        bottom_bar = Align.center(Text(confirm_txt, style=f"bold {THEME_WARN}", no_wrap=True, overflow="ellipsis"))
    else:
        help_txt = (
            f"[↑/↓ PgUp/PgDn] Desplazar ({start_idx}-{end_idx}/{total})  [O] Abrir  [C] Limpiar  [Esc] Volver"
            if lang == "es"
            else f"[↑/↓ PgUp/PgDn] Scroll ({start_idx}-{end_idx}/{total})  [O] Open  [C] Clear  [Esc] Back"
        )
        bottom_bar = Align.center(Text(help_txt, style=THEME_MUTED, no_wrap=True, overflow="ellipsis"))
    hist_items: list[Any] = [
        Text(f" {title}", style=f"bold {THEME_ACCENT}"),
        Rule(style=THEME_BORDER),
        hist_table,
        Rule(style=THEME_BORDER),
        bottom_bar,
    ]
    if toast_msg:
        hist_items.append(
            Align.center(Text(toast_msg, style=ui.message_style or THEME_ACCENT, no_wrap=True, overflow="ellipsis"))
        )
    return Group(*hist_items)


def _build_open_error_view(ui: UIState, lang: str) -> Group:
    """Render centered fallback modal when the OS editor cannot open outages.csv."""
    err_msg = str(getattr(ui, "open_err_msg", "Error")).strip()
    path_str = str(getattr(ui, "open_err_path", "")).strip()
    return Group(
        _section_rule(tr(lang, "open_err_title"), f"bold {THEME_ERR}"),
        Text(""),
        Align.center(Text(tr(lang, "open_err_body", err=err_msg), style=THEME_TEXT)),
        Text(""),
        Align.center(Text(path_str, style=f"bold {THEME_ACCENT}")),
        Text(""),
        Rule(style=THEME_BORDER),
        Align.center(Text(tr(lang, "open_err_help"), style=THEME_MUTED)),
    )


def _build_vpn_confirm_view(lang: str) -> Group:
    """Render non-destructive confirmation modal when enabling VPN mode with physical NICs."""
    if lang == "es":
        title = "Modo VPN · Confirmación"
        body_msg = (
            "Si tu VPN redirige todo el tráfico o usa kill switch, las interfaces físicas "
            "actuales podrían reportar falsos positivos.\n"
            "¿Cambiar temporalmente a Defecto(SO)?"
        )
        note_msg = "Tus interfaces físicas guardadas en config.json se conservarán intactas."
        help_txt = "[S / Enter] Activar VPN con Defecto(SO)   [N] Activar VPN manteniendo NICs   [Esc] Cancelar"
    else:
        title = "VPN Mode · Confirmation"
        body_msg = (
            "If your VPN routes all traffic or uses a kill switch, current physical "
            "interfaces may report false positives.\n"
            "Temporarily switch to OS Default?"
        )
        note_msg = "Your saved physical interfaces in config.json will be preserved."
        help_txt = "[Y / Enter] Enable VPN with OS Default   [N] Enable VPN keeping NICs   [Esc] Cancel"

    return Group(
        _section_rule(title, f"bold {THEME_WARN}"),
        Text(""),
        Align.center(Text(body_msg, style=THEME_TEXT)),
        Text(""),
        Align.center(Text(note_msg, style=THEME_MUTED)),
        Text(""),
        Rule(style=THEME_BORDER),
        Align.center(Text(help_txt, style=THEME_MUTED, no_wrap=True, overflow="ellipsis")),
    )


def _build_site_ifaces_picker(ui: UIState, lang: str) -> Group:
    """Render compact active-interfaces checklist for assigning a Service host."""
    choices: list[str] = list(getattr(ui, "site_ifaces_choices", []))
    selected: list[str] = list(getattr(ui, "add_interfaces", []))
    cursor = int(getattr(ui, "site_ifaces_cursor", 0))

    title = "Asignar Interfaces Activas" if lang == "es" else "Assign Active Interfaces"
    all_lbl = "Todas las activas" if lang == "es" else "All active"
    help_txt = (
        "[↑/↓] Mover  [Espacio] Marcar/Desmarcar  [Enter/Esc] Volver al formulario"
        if lang == "es"
        else "[↑/↓] Move  [Space] Toggle  [Enter/Esc] Back to form"
    )

    tbl = Table(expand=True, box=None, padding=(0, 1), header_style=f"bold {THEME_MUTED}")
    tbl.add_column("", no_wrap=True, width=6)
    tbl.add_column("Interfaz" if lang == "es" else "Interface", ratio=1)

    all_checked = len(selected) == 0
    focused0 = cursor == 0
    tbl.add_row(
        Text(f"{'>' if focused0 else ' '} [{'x' if all_checked else ' '}]", style=f"bold {THEME_ACCENT}" if (focused0 or all_checked) else THEME_MUTED),
        Text(all_lbl, style=f"bold {THEME_ACCENT}" if focused0 else THEME_TEXT),
    )

    selected_low = {s.lower() for s in selected}
    for idx, name in enumerate(choices, start=1):
        focused = cursor == idx
        checked = name.lower() in selected_low
        disp = tr(lang, "iface_default_label") if name == "default" else name
        tbl.add_row(
            Text(f"{'>' if focused else ' '} [{'x' if checked else ' '}]", style=f"bold {THEME_ACCENT}" if (focused or checked) else THEME_MUTED),
            Text(disp, style=f"bold {THEME_ACCENT}" if focused else THEME_TEXT),
        )

    return Group(
        _section_rule(title, f"bold {THEME_ACCENT}"),
        tbl,
        Text(""),
        Rule(style=THEME_BORDER),
        Align.center(Text(help_txt, style=THEME_MUTED, no_wrap=True, overflow="ellipsis")),
    )


def _build_reset_confirm_view(lang: str) -> Group:
    """Render centered factory-reset confirmation modal."""
    return Group(
        _section_rule(tr(lang, "reset_title"), f"bold {THEME_WARN}"),
        Text(""),
        Align.center(Text(tr(lang, "reset_prompt"), style=THEME_TEXT)),
        Text(""),
        Rule(style=THEME_BORDER),
        Align.center(Text(tr(lang, "reset_help"), style=THEME_MUTED, no_wrap=True, overflow="ellipsis")),
    )


def _build_submenu_view(
    snap: dict[str, Any],
    ui: UIState,
    lang: str,
    console_size: tuple[int, int] | None = None,
) -> Group:
    """Render a dedicated submenu view inside the persistent App Shell."""
    parts: list[Any] = []
    if ui.mode == "interfaces":
        parts.append(_build_interface_selector(ui, lang))
    elif ui.mode == "site_ifaces":
        parts.append(_build_site_ifaces_picker(ui, lang))
    elif ui.mode in ("add_host", "add_name"):
        parts.append(_build_site_form(ui, lang, is_edit=False, console_size=console_size))
    elif ui.mode == "edit_pick":
        parts.append(_build_edit_picker(snap, ui, lang))
    elif ui.mode == "edit_site":
        parts.append(_build_site_form(ui, lang, is_edit=True, is_ref=False, console_size=console_size))
    elif ui.mode == "edit_ref":
        parts.append(_build_site_form(ui, lang, is_edit=True, is_ref=True, console_size=console_size))
    elif ui.mode == "edit_dns":
        parts.append(_build_dns_form(ui, lang, console_size=console_size))
    elif ui.mode == "history":
        parts.append(_build_history_view(ui, lang, console_size=console_size))
    elif ui.mode == "history_open_error":
        parts.append(_build_open_error_view(ui, lang))
    elif ui.mode == "vpn_confirm":
        parts.append(_build_vpn_confirm_view(lang))
    elif ui.mode == "reset_confirm":
        parts.append(_build_reset_confirm_view(lang))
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
            Align.center(Text(tr(lang, "menu_back_help"), style=THEME_MUTED)),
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
    if width >= 88:
        footer_line.append("© 2026 Sandra Gabriela Puerto Torres · Isora Cloud Group · Apache-2.0", style=THEME_MUTED)
        footer_line.append("  |  ", style=THEME_BORDER)
        footer_line.append("Website", style=f"{THEME_ACCENT} link {_URL_WEB}")
        footer_line.append(" · ", style=THEME_MUTED)
        footer_line.append("LinkedIn", style=f"{THEME_ACCENT} link {_URL_LINKEDIN}")
    elif width >= 50:
        footer_line.append("© 2026 Netprobe · ICG", style=THEME_MUTED)
        footer_line.append("  |  ", style=THEME_BORDER)
        footer_line.append("Website", style=f"{THEME_ACCENT} link {_URL_WEB}")
        footer_line.append(" · ", style=THEME_MUTED)
        footer_line.append("LinkedIn", style=f"{THEME_ACCENT} link {_URL_LINKEDIN}")
    else:
        footer_line.append("© 2026 Netprobe · ICG", style=THEME_MUTED)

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

    if console_size is not None:
        measure_con = Console(width=max(36, width - 4), color_system="truecolor", force_terminal=True)
        opts = measure_con.options
        hdr_h = len(measure_con.render_lines(header_area, opts, pad=False, new_lines=False))
        body_h = len(measure_con.render_lines(body, opts, pad=False, new_lines=False))
        ftr_h = len(measure_con.render_lines(footer_line, opts, pad=False, new_lines=False))
        inner_h = max(12, height - 2)
        pad_lines = max(0, inner_h - hdr_h - body_h - ftr_h - 2)
        shell_content = Group(
            header_area,
            Rule(style=THEME_BORDER),
            body,
            *[Text("") for _ in range(pad_lines)],
            Rule(style=THEME_BORDER),
            footer_line,
        )
    else:
        shell_content = Group(
            header_area,
            Rule(style=THEME_BORDER),
            body,
            Rule(style=THEME_BORDER),
            footer_line,
        )
    shell_width = max(40, width) if console_size is not None else None
    shell_height = max(14, height) if console_size is not None else None
    panel = Panel(
        shell_content,
        title=Text(f" [v{VERSION}] ", style=THEME_MUTED),
        title_align="right",
        box=ROUNDED,
        border_style=THEME_BORDER,
        padding=(0, 1),
        width=shell_width,
        height=shell_height,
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
                if ic.get("alert_enabled", True)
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
            _build_submenu_view(snap, ui, lang, console_size=console_size),
            console_size=console_size,
            flash_alert=flash,
            lang=lang,
        )

    width = int(console_size[0]) if console_size is not None else 100
    height = int(console_size[1]) if console_size is not None else 30
    compact = width < 100
    is_min_table = width < 65
    is_compact_table = 65 <= width < 100
    chart_compact = True if console_size is None else compact
    is_large = height >= 32
    is_small = (height < 22) or is_min_table
    profile = snap.get("profile")
    vpn_mode = bool(snap.get("vpn_mode", False))
    vpn_redirected = bool(snap.get("vpn_redirected", False))

    iface_snaps = snap.get("interfaces") or [{
        "name": "default", "ipv4": "", "connected": True,
        "internet_status": snap["internet_status"], "dns_alert": snap["dns_alert"],
        "internet_outages": snap["internet_outages"], "availability": snap["availability"],
        "last_reconnect": snap["last_reconnect"], "references": snap["references"],
        "custom_sites": snap["custom_sites"], "dns": snap["dns"], "gateway": snap["gateway"],
    }]
    is_multi = len(iface_snaps) > 1 or iface_snaps[0]["name"] != "default"

    title_left = Text(f"{tr(lang, 'panel_header_title')}", style=f"bold {THEME_ACCENT}")
    status_line_top = Text()
    status_line_top.append(f"{tr(lang, 'label_status')}: ", style=THEME_MUTED)
    header_extra: list[Any] = [status_line_top]

    def _iface_disp_name(isnp: dict[str, Any]) -> str:
        return tr(lang, "iface_default_label") if isnp["name"] == "default" else isnp["name"]

    def _iface_ip_label(isnp: dict[str, Any], for_table: bool = False) -> str:
        if isnp["name"] == "default" and not isnp["ipv4"]:
            return "auto" if for_table else tr(lang, "iface_default_ip")
        return isnp["ipv4"] if (isnp["connected"] and isnp["ipv4"]) else tr(lang, "iface_disconnected")

    if is_multi:
        total = len(iface_snaps)
        down_count = sum(1 for i in iface_snaps if i["internet_status"] == "DOWN")
        up_count = total - down_count
        any_dns = any(i["dns_alert"] for i in iface_snaps if i["internet_status"] == "UP")
        if down_count > 0:
            title = tr(lang, "banner_down") if total == 1 else tr(lang, "banner_multi_alert", down=down_count, total=total)
            status_line_top.append(f"[● {title}]", style=f"bold {THEME_ERR}")
        elif vpn_redirected:
            vpn_msg = "TRÁFICO POR VPN (DEFECTO SO OK)" if lang == "es" else "VPN ROUTED (OS DEFAULT OK)"
            status_line_top.append(f"[VPN · {vpn_msg}]", style=f"bold {THEME_ACCENT}")
        elif any_dns:
            title = tr(lang, "banner_dns") if total == 1 else tr(lang, "banner_multi_dns", up=up_count, total=total)
            status_line_top.append(f"[● {title}]", style=f"bold {THEME_WARN}")
        else:
            title = tr(lang, "banner_ok") if total == 1 else tr(lang, "banner_multi_ok", up=up_count, total=total)
            status_line_top.append(f"[● {title}]", style=f"bold {THEME_OK}")
        pills = Text()
        for idx, isnp in enumerate(iface_snaps):
            if idx > 0:
                pills.append("  |  ", style=THEME_BORDER)
            ip_lbl = _iface_ip_label(isnp)
            if isnp["internet_status"] == "DOWN":
                badge, badge_style = "[FAIL]", f"bold {THEME_ERR}"
            elif isnp["dns_alert"]:
                badge, badge_style = "[WARN]", f"bold {THEME_WARN}"
            else:
                badge, badge_style = "[OK]", f"bold {THEME_OK}"
            pills.append(f"{badge} ", style=badge_style)
            pills.append(f"{_iface_disp_name(isnp)} ", style=THEME_TEXT)
            pills.append(f"({ip_lbl})", style=THEME_MUTED)
        header_extra.append(pills)
    else:
        if snap["internet_status"] == "DOWN":
            status_line_top.append(f"[● {tr(lang, 'banner_down')}]", style=f"bold {THEME_ERR}")
            gw = snap["gateway"]
            if gw is not None:
                if gw.status == "UP":
                    header_extra.append(Text(tr(lang, "gw_isp_fail").lstrip("\n"), style=THEME_WARN))
                elif gw.status == "DOWN":
                    header_extra.append(Text(tr(lang, "gw_local_fail").lstrip("\n"), style=THEME_ERR))
        elif vpn_redirected:
            vpn_msg = "TRÁFICO POR VPN (DEFECTO SO OK)" if lang == "es" else "VPN ROUTED (OS DEFAULT OK)"
            status_line_top.append(f"[VPN · {vpn_msg}]", style=f"bold {THEME_ACCENT}")
        elif snap["dns_alert"]:
            status_line_top.append(f"[● {tr(lang, 'banner_dns')}]", style=f"bold {THEME_WARN}")
        else:
            status_line_top.append(f"[● {tr(lang, 'banner_ok')}]", style=f"bold {THEME_OK}")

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
    iface_right.append(f"{tr_resp(lang, 'label_interface', compact=compact)}: ", style=THEME_MUTED)
    iface_right.append(iface_summary, style=THEME_ACCENT)
    iface_right.append("  |  ", style=THEME_BORDER)
    iface_right.append("VPN: ON" if vpn_mode else "VPN: OFF", style=f"bold {THEME_ACCENT}" if vpn_mode else THEME_MUTED)

    header_top = Table.grid(expand=True)
    header_top.add_column(ratio=1)
    header_top.add_column(justify="right", no_wrap=True)
    header_top.add_row(title_left, iface_right)

    stats = [
        tr(lang, "stat_outages", count=snap["internet_outages"]),
        tr(lang, "stat_avail", pct=snap["availability"]),
        tr(lang, "stat_session", dur=format_duration(snap["uptime_s"])),
    ]
    if snap["last_reconnect"]:
        stats.append(tr(lang, "stat_last_outage", summary=snap["last_reconnect"]))
    stats_line = Text("  |  ".join(stats), style=THEME_MUTED)

    last_col_title = "Hora" if lang == "es" else "Time"

    def _make_targets_table() -> Table:
        tbl = Table(
            expand=True,
            box=_FLAT_TABLE_BOX,
            show_edge=False,
            collapse_padding=True,
            pad_edge=False,
            border_style=THEME_BORDER,
            header_style=f"bold {THEME_ACCENT}",
            padding=(0, 1),
        )
        if is_min_table:
            tbl.add_column(tr(lang, "col_name"), style=THEME_TEXT, ratio=2, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_status"), ratio=3, overflow="fold")
        elif is_compact_table:
            tbl.add_column(tr(lang, "col_name"), style=THEME_TEXT, ratio=2, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_status"), ratio=3, overflow="fold")
            tbl.add_column(tr(lang, "col_latency"), justify="right", width=9, no_wrap=True)
        else:
            tbl.add_column(tr(lang, "col_group"), style=THEME_MUTED, ratio=1, no_wrap=True)
            tbl.add_column(tr(lang, "col_name"), style=THEME_TEXT, ratio=2, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_host"), style=THEME_TEXT, ratio=2, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_method"), style=THEME_MUTED, width=6, no_wrap=True)
            tbl.add_column(tr(lang, "col_status"), ratio=4, overflow="fold")
            tbl.add_column(tr(lang, "col_latency"), justify="right", width=9, no_wrap=True)
            tbl.add_column(tr(lang, "col_down"), style=THEME_TEXT, justify="right", width=6, no_wrap=True)
            tbl.add_column(last_col_title, style=THEME_MUTED, justify="right", width=8, no_wrap=True)
        return tbl

    def _add_row(tbl: Table, group_key: str, obj: TargetState) -> None:
        display_name = obj.name
        if obj.group == "dns":
            display_name = obj.name if obj.name.startswith("DNS (") else tr(lang, "name_system_dns")
        elif obj.group == "gateway":
            display_name = tr(lang, "name_local_gw")
        dest = obj.host if obj.method in ("icmp", "dns") else f"{obj.host}:{obj.port}"
        status_txt, status_col = _status_style(obj, lang, profile=profile)
        lat_txt = f"{obj.latency_ms:.0f} ms" if obj.latency_ms is not None else "-"
        lat_col = _latency_style(obj.latency_ms, is_dns=(obj.group == "dns"), profile=profile)
        if is_min_table:
            tbl.add_row(display_name, Text(status_txt, style=status_col))
        elif is_compact_table:
            tbl.add_row(display_name, Text(status_txt, style=status_col), Text(lat_txt, style=lat_col))
        else:
            tbl.add_row(
                tr(lang, group_key), display_name, dest, obj.method.upper(),
                Text(status_txt, style=status_col), Text(lat_txt, style=lat_col), str(obj.outage_count), obj.last_check,
            )

    def _populate_iface_table(tbl: Table, isnp: dict[str, Any]) -> None:
        if is_multi:
            ip_lbl = _iface_ip_label(isnp, for_table=True)
            gw_ip = isnp.get("gateway_ip", "")
            if gw_ip and isnp["connected"] and isnp["ipv4"]:
                ip_lbl = f"{ip_lbl} (GW {gw_ip})"
            if isnp["internet_status"] == "DOWN":
                hdr_status, hdr_style = "[FAIL]", f"bold {THEME_ERR}"
            elif isnp["dns_alert"]:
                hdr_status, hdr_style = "[WARN]", f"bold {THEME_WARN}"
            else:
                hdr_status, hdr_style = "[OK]", f"bold {THEME_OK}"
            if is_min_table:
                tbl.add_row(
                    Text(f"NIC: {_iface_disp_name(isnp)}", style=f"bold {THEME_ACCENT}"),
                    Text(hdr_status, style=hdr_style),
                )
            elif is_compact_table:
                tbl.add_row(
                    Text(f"NIC: {_iface_disp_name(isnp)} ({ip_lbl})", style=f"bold {THEME_ACCENT}"),
                    Text(hdr_status, style=hdr_style),
                    Text("—", style=THEME_MUTED),
                )
            else:
                tbl.add_row(
                    Text("NIC", style=f"bold {THEME_ACCENT}"),
                    Text(_iface_disp_name(isnp), style=f"bold {THEME_TEXT}"),
                    Text(ip_lbl, style=THEME_ACCENT),
                    "-",
                    Text(hdr_status, style=hdr_style),
                    Text("—", style=THEME_MUTED),
                    str(isnp["internet_outages"]),
                    "-",
                )
            tbl.add_section()

        for ref in isnp["references"]:
            _add_row(tbl, "grp_ref", ref)
        if isnp["dns"] is not None:
            _add_row(tbl, "grp_dns", isnp["dns"])
        if isnp["gateway"] is not None:
            _add_row(tbl, "grp_gw", isnp["gateway"])
        if isnp["custom_sites"]:
            if not is_multi:
                tbl.add_section()
            for site in isnp["custom_sites"]:
                _add_row(tbl, "grp_custom", site)

    fixed_top: list[Any] = [
        header_top,
        *header_extra,
        stats_line,
    ]
    if is_large:
        fixed_top.append(Text(""))

    scroll_parts: list[Any] = []
    for idx, isnp in enumerate(iface_snaps):
        if idx > 0 and is_large:
            scroll_parts.append(Text(""))
        tbl = _make_targets_table()
        _populate_iface_table(tbl, isnp)
        iface_items: list[Any] = [tbl]
        if not is_small:
            if len(iface_snaps) >= 2:
                ip_lbl = _iface_ip_label(isnp)
                if_hist: list[float | None] = isnp.get("latency_history", [])
                title_lbl = f"{tr(lang, 'panel_latency_title', n=len(if_hist))} · {_iface_disp_name(isnp)} ({ip_lbl})"
            else:
                if_hist = snap.get("latency_history", [])
                title_lbl = tr(lang, "panel_latency_title", n=len(if_hist))
            iface_items.extend([
                Text(""),
                Rule(style="dim"),
                Text(title_lbl, style=THEME_ACCENT),
                _LatencyChart(if_hist, lang, profile=profile, compact=chart_compact),
            ])
        scroll_parts.append(
            Panel(
                Group(*iface_items),
                box=ROUNDED,
                border_style="dim",
                padding=(0, 1),
                expand=True,
            )
        )

    max_events = 0 if is_small else (2 if height < 32 else 4)
    if max_events > 0:
        if is_large:
            scroll_parts.append(Text(""))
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
        scroll_parts.append(
            Panel(
                Group(
                    Text(tr(lang, "panel_events_title"), style=f"bold {THEME_ACCENT}"),
                    Rule(style="dim"),
                    events_text,
                ),
                box=ROUNDED,
                border_style="dim",
                padding=(0, 1),
                expand=True,
            )
        )

    fixed_bottom: list[Any] = []
    for warning in snap["warnings"]:
        fixed_bottom.append(Text(f"[WARN] {warning}", style=THEME_WARN))

    mode_lbl = tr(lang, "mode_continuity" if snap["alarm_mode"] == "continuity" else "mode_events")
    audio_lbl = tr(lang, "audio_on" if snap["audio_enabled"] else "audio_muted")
    visual_lbl = tr(lang, "visual_yes" if snap["visual_mode"] else "visual_no")
    status_line = tr(lang, "status_bar", mode=mode_lbl, audio=audio_lbl, visual=visual_lbl, lang_code=lang.upper())

    toast_msg = _get_active_toast(ui)
    status_left_txt = Text(status_line, style=THEME_TEXT, no_wrap=True, overflow="ellipsis")
    if toast_msg:
        status_row: Any = Table.grid(expand=True, padding=(0, 1))
        status_row.add_column(ratio=1, no_wrap=True, overflow="ellipsis", justify="center")
        status_row.add_column(justify="right", no_wrap=True, overflow="ellipsis", max_width=40)
        toast_txt = Text(
            f"· {toast_msg}",
            style=ui.message_style or THEME_ACCENT,
            no_wrap=True,
            overflow="ellipsis",
        )
        status_row.add_row(status_left_txt, toast_txt)
    else:
        status_row = Align.center(status_left_txt)

    hotkeys_grid = _build_hotkeys_grid(lang, width=width)
    if console_size is not None:
        inner_w = max(36, width - 4)
        measure_con = Console(width=inner_w, color_system="truecolor", force_terminal=True)
        opts = measure_con.options
        top_lines = measure_con.render_lines(Group(*fixed_top), opts, pad=False, new_lines=False)
        bot_lines = measure_con.render_lines(Group(Text(""), *fixed_bottom, Rule(style=THEME_BORDER), status_row, hotkeys_grid), opts, pad=False, new_lines=False)
        body_lines = measure_con.render_lines(Group(*scroll_parts), opts, pad=False, new_lines=False)
        shell_chrome = 8 if height >= 28 else 6
        body_height = max(1, height - shell_chrome - len(top_lines) - len(bot_lines))
        total_lines = len(body_lines)
        max_scroll = max(0, total_lines - body_height)
        scroll_offset = max(0, min(int(getattr(ui, "dash_scroll", 0)), max_scroll))
        setattr(ui, "dash_scroll", scroll_offset)
        setattr(ui, "dash_max_scroll", max_scroll)
        setattr(ui, "dash_page_size", body_height)
        visible_body: Any = _SlicedLines(body_lines[scroll_offset: scroll_offset + body_height])
        if max_scroll > 0:
            end_line = min(total_lines, scroll_offset + body_height)
            scroll_lbl = f" ↕ ↑/↓ Scroll ({scroll_offset + 1}-{end_line}/{total_lines}) "
            sep_rule = Rule(title=Text(scroll_lbl, style=THEME_ACCENT), style=THEME_BORDER, align="right")
        else:
            sep_rule = Rule(style=THEME_BORDER)
        parts: list[Any] = [*fixed_top, visible_body, Text(""), *fixed_bottom, sep_rule, status_row, hotkeys_grid]
    else:
        parts = [*fixed_top, *scroll_parts, *fixed_bottom, Rule(style=THEME_BORDER), status_row, hotkeys_grid]

    return render_shell(Group(*parts), console_size=console_size, flash_alert=flash, lang=lang)


def print_once_view(monitor: ContinuityMonitor) -> None:
    """Render a single non-interactive dashboard frame to stdout."""
    console = Console()
    console.print(build_view(monitor.get_snapshot(), UIState(), console_size=console.size))
