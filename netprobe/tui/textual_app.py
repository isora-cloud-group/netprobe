"""Main Textual application for Netprobe v1.4.0 with full mouse and keyboard support."""

from __future__ import annotations

import threading
import time
from typing import Any

from rich.console import Group
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.containers import Container, Grid, Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.widgets import Button, Static

from netprobe.core.engine import ContinuityMonitor
from netprobe.models import (
    AUTHOR,
    LANGUAGE_LABELS,
    LICENSE_ID,
    ORGANIZATION,
    VERSION,
    TargetState,
    format_duration,
    tr,
    tr_resp,
)
from netprobe.tui.modals import (
    CreditsModal,
    DnsFormModal,
    EditPickerModal,
    HistoryModal,
    HostFormModal,
    InterfacesModal,
    QuickMenuModal,
    RemoveHostModal,
    ResetConfirmModal,
    VpnConfirmModal,
)
from netprobe.tui.theme import (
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

_BRAILLE_DOTS: tuple[tuple[int, int, int, int], tuple[int, int, int, int]] = (
    (0x01, 0x02, 0x04, 0x40),
    (0x08, 0x10, 0x20, 0x80),
)

_URL_WEB = "https://sandrapuerto.com"
_URL_LINKEDIN = "https://www.linkedin.com/in/sandra-puerto"

_HOTKEY_DEFS: tuple[tuple[str, str, str, str], ...] = (
    ("a", "[A]", "Agregar Host", "Add Host"),
    ("b", "[B]", "Modo Alarma", "Alarm Mode"),
    ("i", "[I]", "Interfaces", "Interfaces"),
    ("p", "[P]", "Modo VPN", "VPN Mode"),
    ("e", "[E]", "Editar Host", "Edit Host"),
    ("m", "[M]", "Silenciar Audio", "Mute Audio"),
    ("l", "[L]", "Idioma", "Language"),
    ("h", "[H]", "Historial", "History"),
    ("d", "[D]", "Eliminar Host", "Delete Host"),
    ("v", "[V]", "Alerta Visual", "Visual Alert"),
    ("c", "[C]", "Créditos", "Credits"),
    ("q", "[Q]", "Salir", "Quit"),
)


class SnapshotUpdated(Message):
    """Message posted from the background probe thread to the Textual event loop."""

    def __init__(self, snapshot: dict[str, Any]) -> None:
        super().__init__()
        self.snapshot = snapshot


class NetprobeApp(App[None]):
    """Corporate Textual TUI preserving Netprobe's visual design with full mouse support."""

    CSS_PATH = "netprobe.tcss"
    TITLE = f"Netprobe v{VERSION}"

    def __init__(
        self,
        monitor: ContinuityMonitor,
        auto_start_worker: bool = True,
    ) -> None:
        super().__init__()
        self.monitor = monitor
        self._auto_start_worker = auto_start_worker
        self._stop_event = threading.Event()
        self._mon_thread: threading.Thread | None = None
        self._snap: dict[str, Any] = monitor.get_snapshot()
        self._was_outage: bool = False
        self._recovery_banner_until: float = 0.0
        self._iface_cards: list[Static] = []
        self._events_card: Static | None = None

    @staticmethod
    def _hotkey_label(key_tag: str, desc: str) -> Text:
        t = Text(no_wrap=True, overflow="ellipsis")
        t.append(key_tag, style=f"bold {THEME_ACCENT}")
        t.append(f" {desc}", style=THEME_MUTED)
        return t

    @staticmethod
    def _header_icon_renderable() -> Text:
        icon = Text(no_wrap=True)
        icon.append(" ╭───╮ \n", style=THEME_BORDER)
        icon.append("─┤ ", style=THEME_BORDER)
        icon.append("·", style=f"bold {THEME_ACCENT}")
        icon.append(" ├─\n", style=THEME_BORDER)
        icon.append(" ╰───╯ ", style=THEME_BORDER)
        return icon

    def compose(self) -> ComposeResult:
        lang = self._snap.get("language", "en")
        shell = Vertical(id="app-shell")
        shell.border_title = f" [v{VERSION}] "
        with shell:
            with Container(id="shell-header"):
                with Horizontal(id="header-normal-row"):
                    yield Static(self._header_icon_renderable(), id="header-icon")
                    yield Static(self._header_titles_renderable(lang), id="header-titles")
                yield Static("", id="header-alert-text")

            yield Static("", id="diag-bar")
            yield VerticalScroll(id="dashboard-scroll")

            # Compact sidecar widgets (shown only when width < 70 via .compact-mode CSS)
            yield Static("", id="compact-header")
            yield VerticalScroll(id="compact-body")
            with Vertical(id="compact-footer"):
                yield Static(AUTHOR, id="compact-author")
                with Horizontal(id="compact-btn-row"):
                    yield Button(
                        self._hotkey_label("[?]", "Menú" if lang == "es" else "Menu"),
                        id="cmp-menu",
                        classes="compact-bar-btn",
                    )
                    yield Button(self._hotkey_label("[P]", "VPN"), id="cmp-vpn", classes="compact-bar-btn")
                    yield Button(
                        self._hotkey_label("[Q]", "Salir" if lang == "es" else "Quit"),
                        id="cmp-quit",
                        classes="compact-bar-btn",
                    )

            with Vertical(id="bottom-dock"):
                yield Static("", id="status-toast-row")
                with Grid(id="hotkeys-grid"):
                    for act, key_tag, lbl_es, lbl_en in _HOTKEY_DEFS:
                        desc = lbl_es if lang == "es" else lbl_en
                        yield Button(self._hotkey_label(key_tag, desc), id=f"hk-{act}", classes="hotkey-btn")
                yield Static(self._footer_renderable(lang, self.size.width), id="footer-bar")

    def _header_titles_renderable(self, lang: str) -> Group:
        title_line = Text(justify="center", no_wrap=True, overflow="ellipsis")
        title_line.append("NETPROBE", style=f"bold {THEME_ACCENT}")
        title_line.append("  |  ", style=THEME_BORDER)
        title_line.append(ORGANIZATION, style=f"bold {THEME_TEXT}")
        sub = (
            "Monitor de Continuidad y Diagnóstico de Red"
            if lang == "es"
            else "Network Continuity and Diagnostics Monitor"
        )
        subtitle_line = Text(sub, style=THEME_MUTED, justify="center", no_wrap=True, overflow="ellipsis")
        mid_rule_w = max(len(title_line.plain), len(subtitle_line.plain))
        mid_divider = Text("─" * mid_rule_w, style=THEME_BORDER, justify="center", no_wrap=True, overflow="crop")
        return Group(title_line, mid_divider, subtitle_line)

    def _footer_renderable(self, lang: str, width: int) -> Text:
        footer_line = Text(justify="center", no_wrap=True, overflow="ellipsis")
        if width >= 88:
            footer_line.append(f"© 2026 {AUTHOR} · {ORGANIZATION} · {LICENSE_ID}", style=THEME_MUTED)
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
        return footer_line

    def on_mount(self) -> None:
        self._apply_responsive_classes(self.size.width)
        self._refresh_ui()
        if self._auto_start_worker:
            self.monitor.audio.start()
            self._mon_thread = threading.Thread(target=self._monitor_loop, daemon=True)
            self._mon_thread.start()
        self.set_interval(0.5, self._tick_ui)

    def on_unmount(self) -> None:
        self._stop_event.set()
        if self._mon_thread is not None and self._mon_thread.is_alive():
            self._mon_thread.join(timeout=2.0)
        if self._auto_start_worker:
            self.monitor.audio.stop()
            self.monitor.logger.record("PROGRAM_STOP", "SYSTEM", "")

    def _monitor_loop(self) -> None:
        while not self._stop_event.is_set():
            start = time.monotonic()
            self.monitor.run_cycle()
            snap = self.monitor.get_snapshot()
            try:
                self.post_message(SnapshotUpdated(snap))
            except Exception:
                pass
            wait_s = max(0.05, float(self.monitor.config["interval_s"]) - (time.monotonic() - start))
            self._stop_event.wait(wait_s)

    def on_snapshot_updated(self, message: SnapshotUpdated) -> None:
        self._snap = message.snapshot
        self._refresh_ui()

    def _tick_ui(self) -> None:
        if self._recovery_banner_until and time.monotonic() >= self._recovery_banner_until:
            self._recovery_banner_until = 0.0
            self._update_header_banner()

    def _set_toast(self, msg: str, severity: str = "information", title: str = "") -> None:
        if msg:
            self.notify(msg, title=title or None, severity=severity, timeout=3.5)

    def _apply_responsive_classes(self, width: int) -> None:
        is_compact = width < 70
        self.set_class(is_compact, "compact-mode")
        grid = self.query_one("#hotkeys-grid", Grid)
        grid.set_class(not is_compact and width < 95, "cols-2")

    def on_resize(self, event: events.Resize) -> None:
        self._apply_responsive_classes(event.size.width)
        lang = self._snap.get("language", "en")
        self.query_one("#footer-bar", Static).update(self._footer_renderable(lang, event.size.width))
        self._refresh_ui()

    def _has_active_outage(self) -> bool:
        snap = self._snap
        return bool(
            snap.get("internet_status") == "DOWN"
            or snap.get("dns_alert")
            or any(
                s.status == "DOWN"
                and not (ic.get("internet_status") == "DOWN" and s.mute_when_internet_down)
                for ic in snap.get("interfaces", [])
                for s in ic.get("custom_sites", [])
            )
        )

    def _update_header_banner(self) -> None:
        header = self.query_one("#shell-header", Container)
        alert_lbl = self.query_one("#header-alert-text", Static)
        lang = self._snap.get("language", "en")
        has_outage = self._has_active_outage()
        if has_outage:
            self._recovery_banner_until = 0.0
        elif self._was_outage and self._snap.get("visual_mode"):
            self._recovery_banner_until = time.monotonic() + 3.5
        self._was_outage = has_outage

        header.remove_class("alert-down", "alert-recovery")
        if self._snap.get("visual_mode") and (has_outage or self._snap.get("flash") == "DOWN"):
            msg = "▲ ALERTA: CAÍDA DE RED DETECTADA" if lang == "es" else "▲ ALERT: NETWORK OUTAGE DETECTED"
            alert_lbl.update(msg)
            header.add_class("alert-down")
        elif self._snap.get("visual_mode") and (
            (self._recovery_banner_until and time.monotonic() < self._recovery_banner_until)
            or self._snap.get("flash") == "RECOVERY"
        ):
            msg = "● CONEXIÓN RESTABLECIDA" if lang == "es" else "● CONNECTION RESTORED"
            alert_lbl.update(msg)
            header.add_class("alert-recovery")

    def _update_labels_for_lang(self, lang: str) -> None:
        self.query_one("#header-titles", Static).update(self._header_titles_renderable(lang))
        for act, key_tag, lbl_es, lbl_en in _HOTKEY_DEFS:
            btn = self.query_one(f"#hk-{act}", Button)
            btn.label = self._hotkey_label(key_tag, lbl_es if lang == "es" else lbl_en)
        self.query_one("#cmp-menu", Button).label = self._hotkey_label("[?]", "Menú" if lang == "es" else "Menu")
        self.query_one("#cmp-vpn", Button).label = self._hotkey_label("[P]", "VPN")
        self.query_one("#cmp-quit", Button).label = self._hotkey_label("[Q]", "Salir" if lang == "es" else "Quit")
        self.query_one("#footer-bar", Static).update(self._footer_renderable(lang, self.size.width))

    def _update_status_row(self) -> None:
        snap = self._snap
        lang = snap.get("language", "en")
        mode_lbl = tr(lang, "mode_continuity" if snap["alarm_mode"] == "continuity" else "mode_events")
        audio_lbl = tr(lang, "audio_on" if snap["audio_enabled"] else "audio_muted")
        vis_lbl = tr(lang, "visual_yes" if snap["visual_mode"] else "visual_no")
        status_txt = tr(
            lang,
            "status_bar",
            mode=mode_lbl,
            audio=audio_lbl,
            visual=vis_lbl,
            lang_code=lang.upper(),
        )
        row = Text(no_wrap=True, overflow="ellipsis", justify="center")
        row.append(status_txt, style=THEME_MUTED)
        self.query_one("#status-toast-row", Static).update(row)

    def _build_diag_bar(self) -> Group:
        snap = self._snap
        lang = snap.get("language", "en")
        compact = self.size.width < 100
        iface_snaps = snap.get("interfaces") or []
        vpn_mode = bool(snap.get("vpn_mode", False))
        vpn_redirected = bool(snap.get("vpn_redirected", False))
        is_multi = len(iface_snaps) > 1 or (bool(iface_snaps) and iface_snaps[0]["name"] != "default")

        def _iface_disp_name(isnp: dict[str, Any]) -> str:
            return tr(lang, "iface_default_label") if isnp["name"] == "default" else isnp["name"]

        def _iface_ip_label(isnp: dict[str, Any]) -> str:
            if isnp["name"] == "default" and not isnp.get("ipv4"):
                return tr(lang, "iface_default_ip")
            return isnp["ipv4"] if (isnp.get("connected") and isnp.get("ipv4")) else tr(lang, "iface_disconnected")

        title_left = Text(tr(lang, "panel_header_title"), style=f"bold {THEME_ACCENT}")

        if len(iface_snaps) == 1:
            only_iface = iface_snaps[0]
            if only_iface["name"] == "default":
                iface_summary = tr(lang, "iface_default_label")
            elif only_iface.get("connected") and only_iface.get("ipv4"):
                iface_summary = f"{only_iface['name']} ({only_iface['ipv4']})"
            else:
                iface_summary = only_iface["name"]
        else:
            iface_summary = ", ".join(i["name"] for i in iface_snaps) or "—"

        iface_right = Text(no_wrap=True)
        iface_right.append(f"{tr_resp(lang, 'label_interface', compact=compact)}: ", style=THEME_MUTED)
        iface_right.append(iface_summary, style=THEME_ACCENT)
        iface_right.append("  |  ", style=THEME_BORDER)
        iface_right.append("VPN: ON" if vpn_mode else "VPN: OFF", style=f"bold {THEME_ACCENT}" if vpn_mode else THEME_MUTED)

        header_top = Table.grid(expand=True)
        header_top.add_column(ratio=1)
        header_top.add_column(justify="right", no_wrap=True)
        header_top.add_row(title_left, iface_right)

        status_line_top = Text(no_wrap=True, overflow="ellipsis")
        status_line_top.append(f"{tr(lang, 'label_status')}: ", style=THEME_MUTED)
        header_extra: list[Any] = [status_line_top]

        if is_multi:
            total = len(iface_snaps)
            down_count = sum(1 for i in iface_snaps if i["internet_status"] == "DOWN")
            up_count = total - down_count
            any_dns = any(i.get("dns_alert") for i in iface_snaps if i["internet_status"] == "UP")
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

            pills = Text(no_wrap=True, overflow="ellipsis")
            for idx, isnp in enumerate(iface_snaps):
                if idx > 0:
                    pills.append("  |  ", style=THEME_BORDER)
                ip_lbl = _iface_ip_label(isnp)
                if isnp["internet_status"] == "DOWN":
                    badge, badge_style = "[FAIL]", f"bold {THEME_ERR}"
                elif isnp.get("dns_alert"):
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
            elif vpn_redirected:
                vpn_msg = "TRÁFICO POR VPN (DEFECTO SO OK)" if lang == "es" else "VPN ROUTED (OS DEFAULT OK)"
                status_line_top.append(f"[VPN · {vpn_msg}]", style=f"bold {THEME_ACCENT}")
            elif snap["dns_alert"]:
                status_line_top.append(f"[● {tr(lang, 'banner_dns')}]", style=f"bold {THEME_WARN}")
            else:
                status_line_top.append(f"[● {tr(lang, 'banner_ok')}]", style=f"bold {THEME_OK}")

        summary_line = Text(no_wrap=True, overflow="ellipsis")
        summary_line.append(tr(lang, "stat_outages", count=snap["internet_outages"]), style=THEME_MUTED)
        summary_line.append("  |  ", style=THEME_BORDER)
        summary_line.append(tr_resp(lang, "stat_avail", compact=compact, pct=snap["availability"]), style=THEME_MUTED)
        summary_line.append("  |  ", style=THEME_BORDER)
        summary_line.append(tr(lang, "stat_session", dur=format_duration(snap["uptime_s"])), style=THEME_MUTED)
        if snap.get("last_reconnect"):
            summary_line.append("  |  ", style=THEME_BORDER)
            summary_line.append(tr(lang, "stat_last_outage", summary=snap["last_reconnect"]), style=THEME_WARN)

        return Group(header_top, *header_extra, summary_line)

    @staticmethod
    def _render_braille_chart(
        samples: list[float | None],
        lang: str,
        chart_width: int,
        profile: dict[str, float | int] | None = None,
        compact: bool = False,
    ) -> Text:
        """Render a continuous high-resolution Braille line chart with threshold colors."""
        bar_w = max(12, chart_width)
        dot_cols = bar_w * 2
        dot_rows = 8  # 2 character rows * 4 vertical Braille dots
        visible = samples[-dot_cols:] if len(samples) > dot_cols else samples
        valid = [s for s in samples if s is not None]
        ceiling = max(20.0, max(valid)) if valid else 20.0

        warn_ms = float(profile.get("tcp_warn_ms", 120.0)) if profile else 120.0
        high_ms = float(profile.get("tcp_high_ms", 250.0)) if profile else 250.0
        loss_warn_pct = float(profile.get("loss_warn_pct", 1.0)) if profile else 1.0
        loss_fail_pct = float(profile.get("loss_fail_pct", 10.0)) if profile else 10.0

        # Grid per character cell: 2 rows x bar_w cols of bitmasks + severity rank (0=ok, 1=warn, 2=err)
        masks = [[0] * bar_w for _ in range(2)]
        ranks = [[-1] * bar_w for _ in range(2)]

        def _plot_dot(x_dot: int, y_dot: int, rank: int) -> None:
            cx = x_dot // 2
            dx = x_dot % 2
            cy = y_dot // 4
            dy = y_dot % 4
            if 0 <= cx < bar_w and 0 <= cy < 2:
                masks[cy][cx] |= _BRAILLE_DOTS[dx][dy]
                if rank > ranks[cy][cx]:
                    ranks[cy][cx] = rank

        prev_y: int | None = None
        for idx, sample in enumerate(visible):
            if sample is None:
                _plot_dot(idx, dot_rows - 1, 2)
                _plot_dot(idx, dot_rows - 2, 2)
                prev_y = None
                continue
            ratio = max(0.0, min(1.0, sample / ceiling))
            y = int(round((1.0 - ratio) * (dot_rows - 1)))
            rank = 2 if sample >= high_ms else (1 if sample >= warn_ms else 0)
            if prev_y is not None:
                step = 1 if y >= prev_y else -1
                for yy in range(prev_y, y + step, step):
                    _plot_dot(idx, yy, rank)
            else:
                _plot_dot(idx, y, rank)
            prev_y = y

        out = Text()
        max_lbl = f"{int(round(ceiling)):>4}ms "
        zero_lbl = f"{0:>4}ms "
        rank_colors = {0: THEME_OK, 1: THEME_WARN, 2: THEME_ERR}

        for row_idx, lbl in ((0, max_lbl), (1, zero_lbl)):
            out.append(lbl, style=THEME_MUTED)
            out.append("│", style=THEME_BORDER)
            for cx in range(bar_w):
                mask = masks[row_idx][cx]
                if mask == 0:
                    out.append(" ", style=THEME_MUTED)
                else:
                    ch = chr(0x2800 + mask)
                    color = rank_colors.get(ranks[row_idx][cx], THEME_OK)
                    out.append(ch, style=color)
            out.append("\n")

        out.append("       └" + ("─" * bar_w) + "\n", style=THEME_BORDER)

        loss_count = len(samples) - len(valid)
        loss_pct = (loss_count / len(samples)) * 100.0 if samples else 0.0
        loss_color = THEME_OK if loss_pct < loss_warn_pct else (THEME_WARN if loss_pct < loss_fail_pct else THEME_ERR)
        min_txt = f"{min(valid):.0f} ms" if valid else "-"
        avg_txt = f"{(sum(valid) / len(valid)):.0f} ms" if valid else "-"

        out.append(f"{tr_resp(lang, 'stat_min', compact=compact)}: ", style=THEME_MUTED)
        out.append(min_txt, style=THEME_TEXT)
        out.append("  |  ", style=THEME_BORDER)
        out.append(f"{tr_resp(lang, 'stat_avg', compact=compact)}: ", style=THEME_MUTED)
        out.append(avg_txt, style=THEME_TEXT)
        out.append("  |  ", style=THEME_BORDER)
        out.append(f"{tr_resp(lang, 'stat_loss', compact=compact)}: ", style=THEME_MUTED)
        out.append(f"{loss_pct:.1f}%", style=f"bold {loss_color}")
        return out

    def _build_iface_renderable(self, isnp: dict[str, Any]) -> Group:
        snap = self._snap
        lang = snap.get("language", "en")
        profile = snap.get("profile")
        vpn_redirected = bool(snap.get("vpn_redirected", False))
        width = max(40, self.size.width - 8)
        compact = width < 96

        tbl = Table(expand=True, box=None, padding=(0, 1), header_style=f"bold {THEME_MUTED}")
        if compact:
            tbl.add_column(tr(lang, "col_name"), ratio=3, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_status"), ratio=3, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_latency"), justify="right", width=9, no_wrap=True)
        else:
            tbl.add_column(tr(lang, "col_group"), width=10, no_wrap=True)
            tbl.add_column(tr(lang, "col_name"), ratio=2, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_host"), ratio=3, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_method"), width=6, no_wrap=True)
            tbl.add_column(tr(lang, "col_status"), ratio=4, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_latency"), justify="right", width=9, no_wrap=True)
            tbl.add_column(tr(lang, "col_down"), justify="right", width=7, no_wrap=True)
            tbl.add_column("Hora" if lang == "es" else "Time", justify="right", width=8, no_wrap=True)

        disp_if = tr(lang, "iface_default_label") if isnp["name"] == "default" else isnp["name"]
        if isnp["name"] == "default":
            ip_lbl = tr(lang, "iface_default_ip")
            chart_ip_lbl = ip_lbl
        elif isnp.get("ipv4"):
            gw_ip = isnp.get("gateway_ip") or ""
            ip_lbl = f"{isnp['ipv4']} (GW {gw_ip})" if gw_ip else isnp["ipv4"]
            chart_ip_lbl = f"{isnp['ipv4']} · GW {gw_ip}" if gw_ip else isnp["ipv4"]
        else:
            ip_lbl = tr(lang, "iface_disconnected")
            chart_ip_lbl = ip_lbl

        if isnp["internet_status"] == "DOWN":
            if_st = Text("[FAIL]", style=f"bold {THEME_ERR}")
        elif isnp.get("dns_alert"):
            if_st = Text("[WARN]", style=f"bold {THEME_WARN}")
        else:
            if_st = Text("[OK]", style=f"bold {THEME_OK}")

        if compact:
            tbl.add_row(Text(disp_if, style=f"bold {THEME_ACCENT}"), if_st, Text("—", style=THEME_MUTED))
        else:
            tbl.add_row(
                Text("NIC", style=f"bold {THEME_ACCENT}"),
                Text(disp_if, style=f"bold {THEME_ACCENT}"),
                Text(ip_lbl, style=THEME_MUTED),
                Text("—", style=THEME_MUTED),
                if_st,
                Text("—", style=THEME_MUTED),
                Text(str(isnp.get("internet_outages", 0)), style=THEME_MUTED),
                Text("—", style=THEME_MUTED),
            )

        def _add_target(group_key: str, obj: TargetState) -> None:
            grp_lbl = tr(lang, group_key)
            t_name = obj.name
            if obj.group == "dns" and not t_name.startswith("DNS ("):
                t_name = tr(lang, "name_system_dns")
            elif obj.group == "gateway":
                t_name = tr(lang, "name_local_gw")
            st_lbl, st_col = _status_style(obj, lang=lang, profile=profile)
            lat_lbl = f"{obj.latency_ms:.0f} ms" if obj.latency_ms is not None else "—"
            lat_col = _latency_style(obj.latency_ms, is_dns=(obj.group == "dns"), profile=profile)
            dest = obj.host if obj.method in ("icmp", "dns") else f"{obj.host}:{obj.port}"
            if compact:
                tbl.add_row(Text(t_name, style=THEME_TEXT), Text(st_lbl, style=st_col), Text(lat_lbl, style=lat_col))
            else:
                tbl.add_row(
                    Text(grp_lbl, style=THEME_MUTED),
                    Text(t_name, style=THEME_TEXT),
                    Text(dest, style=THEME_MUTED),
                    Text(obj.method.upper(), style=THEME_MUTED),
                    Text(st_lbl, style=st_col),
                    Text(lat_lbl, style=lat_col),
                    Text(str(obj.outage_count), style=THEME_MUTED),
                    Text(obj.last_check, style=THEME_MUTED),
                )

        for ref in isnp["references"]:
            _add_target("grp_ref", ref)
        if isnp.get("dns") is not None:
            _add_target("grp_dns", isnp["dns"])
        if isnp.get("gateway") is not None:
            _add_target("grp_gw", isnp["gateway"])
        for site in isnp["custom_sites"]:
            _add_target("grp_custom", site)

        hist = isnp.get("latency_history", [])
        chart = self._render_braille_chart(
            hist,
            lang=lang,
            chart_width=max(16, width - 10),
            profile=profile,
            compact=self.size.width < 100,
        )
        chart_title = (
            f"Latencia (ms) · {disp_if} ({chart_ip_lbl})"
            if lang == "es"
            else f"Latency (ms) · {disp_if} ({chart_ip_lbl})"
        )
        return Group(
            tbl,
            Rule(style=THEME_BORDER),
            Text(chart_title, style=THEME_MUTED),
            chart,
        )

    def _build_events_renderable(self) -> Group:
        snap = self._snap
        lang = snap.get("language", "en")
        title = tr(lang, "panel_events_title")
        events_list = snap.get("recent_events", [])
        rows: list[Text] = []
        if not events_list:
            rows.append(Text(tr(lang, "events_empty"), style=THEME_MUTED))
        else:
            for ts_lbl, lvl, msg in reversed(events_list):
                t = Text(no_wrap=True, overflow="ellipsis")
                t.append(f"> {ts_lbl} ", style=THEME_MUTED)
                if lvl == "OK":
                    t.append("[OK]   ", style=f"bold {THEME_OK}")
                elif lvl == "WARN":
                    t.append("[WARN] ", style=f"bold {THEME_WARN}")
                else:
                    t.append("[FAIL] ", style=f"bold {THEME_ERR}")
                t.append(msg, style=THEME_TEXT)
                rows.append(t)
        return Group(Text(title, style=f"bold {THEME_ACCENT}"), Rule(style=THEME_BORDER), *rows)

    def _refresh_dashboard(self) -> None:
        self.query_one("#diag-bar", Static).update(self._build_diag_bar())
        scroll = self.query_one("#dashboard-scroll", VerticalScroll)
        if_list = self._snap.get("interfaces") or []
        if self._events_card is None:
            self._events_card = Static(self._build_events_renderable(), id="events-card")
            scroll.mount(self._events_card)
        else:
            self._events_card.update(self._build_events_renderable())

        for idx, isnp in enumerate(if_list):
            if idx < len(self._iface_cards):
                card = self._iface_cards[idx]
                card.update(self._build_iface_renderable(isnp))
                card.display = True
            else:
                card = Static(self._build_iface_renderable(isnp), id=f"iface-card-{idx}", classes="iface-card")
                self._iface_cards.append(card)
                scroll.mount(card, before=self._events_card)
            card.set_class(isnp["internet_status"] == "DOWN" and not self._snap.get("vpn_redirected"), "card-down")
            card.set_class(bool(isnp.get("dns_alert")), "card-warn")

        for idx in range(len(if_list), len(self._iface_cards)):
            self._iface_cards[idx].display = False

    def _refresh_compact(self) -> None:
        snap = self._snap
        lang = snap.get("language", "en")
        profile = snap.get("profile")
        vpn_mode = bool(snap.get("vpn_mode", False))
        if_list = snap.get("interfaces") or []
        total_if = len(if_list)
        up_if = sum(1 for i in if_list if i["internet_status"] != "DOWN")

        hdr = Text(no_wrap=True, overflow="ellipsis", justify="center")
        hdr.append("NETPROBE", style=f"bold {THEME_ACCENT}")
        hdr.append(" · ", style=THEME_BORDER)
        hdr.append("VPN:ON" if vpn_mode else "VPN:OFF", style=f"bold {THEME_ACCENT}" if vpn_mode else THEME_MUTED)
        hdr.append(" · ", style=THEME_BORDER)
        hdr.append(f"OK {up_if}/{total_if}", style=f"bold {THEME_OK}" if up_if == total_if else f"bold {THEME_ERR}")
        self.query_one("#compact-header", Static).update(hdr)

        body_scroll = self.query_one("#compact-body", VerticalScroll)
        body_scroll.remove_children()
        name_w = max(10, self.size.width - 20)
        lines: list[Text] = []
        for isnp in if_list:
            disp_if = tr(lang, "iface_default_label") if isnp["name"] == "default" else isnp["name"]
            if isnp["internet_status"] == "DOWN":
                if_st, if_col = "[FAIL]", f"bold {THEME_ERR}"
            elif isnp.get("dns_alert"):
                if_st, if_col = "[WARN]", f"bold {THEME_WARN}"
            else:
                if_st, if_col = "[OK]", f"bold {THEME_OK}"
            row = Text(no_wrap=True, overflow="ellipsis")
            row.append(f"{disp_if[:name_w]:<{name_w}} ", style=f"bold {THEME_ACCENT}")
            row.append(f"{if_st:<6} ", style=if_col)
            row.append("—", style=THEME_MUTED)
            lines.append(row)

            targets: list[TargetState] = list(isnp["references"])
            if isnp.get("dns") is not None:
                targets.append(isnp["dns"])
            if isnp.get("gateway") is not None:
                targets.append(isnp["gateway"])
            targets.extend(isnp["custom_sites"])
            for obj in targets:
                t_name = obj.name
                if obj.group == "dns" and not t_name.startswith("DNS ("):
                    t_name = tr(lang, "name_system_dns")
                elif obj.group == "gateway":
                    t_name = tr(lang, "name_local_gw")
                st_lbl = "[OK]" if obj.status == "UP" else ("[FAIL]" if obj.status == "DOWN" else "[WAIT]")
                st_col = THEME_OK if obj.status == "UP" else (f"bold {THEME_ERR}" if obj.status == "DOWN" else THEME_MUTED)
                lat_lbl = f"{obj.latency_ms:.0f} ms" if obj.latency_ms is not None else "-"
                lat_col = _latency_style(obj.latency_ms, is_dns=(obj.group == "dns"), profile=profile)
                trow = Text(no_wrap=True, overflow="ellipsis")
                trow.append(f" {t_name[:name_w - 1]:<{name_w - 1}} ", style=THEME_TEXT)
                trow.append(f"{st_lbl:<6} ", style=st_col)
                trow.append(f"{lat_lbl:>7}", style=lat_col)
                lines.append(trow)
        body_scroll.mount(Static(Group(*lines)))

    def _refresh_ui(self) -> None:
        self._update_header_banner()
        self._update_status_row()
        if self.size.width < 70:
            self._refresh_compact()
        else:
            self._refresh_dashboard()

    def _trigger_action(self, action: str) -> None:
        lang = self.monitor.language
        if action == "q":
            self.exit()
        elif action == "a":
            def _after_add(res: tuple[bool, str] | None) -> None:
                if res:
                    self._snap = self.monitor.get_snapshot()
                    self._refresh_ui()
                    self._set_toast(res[1], severity="information" if res[0] else "error")
            self.push_screen(HostFormModal(self.monitor, mode="add"), _after_add)
        elif action == "e":
            def _after_pick(choice: tuple[str, int] | None) -> None:
                if not choice:
                    return
                kind, real_idx = choice
                def _after_edit(res: tuple[bool, str] | None) -> None:
                    if res:
                        self._snap = self.monitor.get_snapshot()
                        self._refresh_ui()
                        self._set_toast(res[1], severity="information" if res[0] else "error")
                if kind == "dns":
                    self.push_screen(DnsFormModal(self.monitor), _after_edit)
                elif kind == "internet":
                    self.push_screen(HostFormModal(self.monitor, mode="edit_ref", edit_index=real_idx), _after_edit)
                else:
                    self.push_screen(HostFormModal(self.monitor, mode="edit_service", edit_index=real_idx), _after_edit)
            self.push_screen(EditPickerModal(self.monitor), _after_pick)
        elif action == "d":
            if not self.monitor.config["custom_sites"]:
                self._set_toast(tr(lang, "msg_no_sites"), severity="warning")
                return
            def _after_rm(res: tuple[bool, str] | None) -> None:
                if res:
                    self._snap = self.monitor.get_snapshot()
                    self._refresh_ui()
                    self._set_toast(res[1], severity="warning" if res[0] else "error")
            self.push_screen(RemoveHostModal(self.monitor), _after_rm)
        elif action == "i":
            def _after_ifaces(res: tuple[bool, str] | None) -> None:
                if res:
                    self._snap = self.monitor.get_snapshot()
                    self._refresh_ui()
                    self._set_toast(res[1], severity="information" if res[0] else "error")
            self.push_screen(InterfacesModal(self.monitor), _after_ifaces)
        elif action == "h":
            self.push_screen(HistoryModal(self.monitor))
        elif action == "p":
            if bool(self.monitor.config.get("vpn_mode", False)):
                self.monitor.set_vpn_mode(False)
                self._snap = self.monitor.get_snapshot()
                self._refresh_ui()
                self._set_toast("Modo VPN: OFF" if lang == "es" else "VPN Mode: OFF", severity="information")
            else:
                ifaces_cfg = self.monitor.config.get("interfaces", ["default"])
                if ifaces_cfg and ifaces_cfg != ["default"]:
                    def _after_vpn(choice: str | None) -> None:
                        if choice == "default":
                            self.monitor.set_vpn_mode(True, use_temp_default=True)
                            self._snap = self.monitor.get_snapshot()
                            self._refresh_ui()
                            self._set_toast("VPN: ON (Defecto SO)" if lang == "es" else "VPN: ON (OS Default)", severity="information")
                        elif choice == "keep":
                            self.monitor.set_vpn_mode(True, use_temp_default=False)
                            self._snap = self.monitor.get_snapshot()
                            self._refresh_ui()
                            self._set_toast("VPN: ON", severity="information")
                    self.push_screen(VpnConfirmModal(lang), _after_vpn)
                else:
                    self.monitor.set_vpn_mode(True, use_temp_default=False)
                    self._snap = self.monitor.get_snapshot()
                    self._refresh_ui()
                    self._set_toast("Modo VPN: ON" if lang == "es" else "VPN Mode: ON", severity="information")
        elif action == "b":
            mode = self.monitor.toggle_alarm_mode()
            mode_lbl = tr(lang, "mode_continuity" if mode == "continuity" else "mode_events").lower()
            self._snap = self.monitor.get_snapshot()
            self._set_toast(tr(lang, "msg_alarm_mode", mode=mode_lbl), severity="information")
        elif action == "m":
            enabled = self.monitor.toggle_audio()
            self._snap = self.monitor.get_snapshot()
            self._set_toast(tr(lang, "msg_audio_on" if enabled else "msg_audio_off"), severity="information")
        elif action == "v":
            vis = self.monitor.toggle_visual_mode()
            self._snap = self.monitor.get_snapshot()
            self._update_header_banner()
            self._set_toast(tr(lang, "msg_visual_on" if vis else "msg_visual_off"), severity="information")
        elif action == "l":
            new_lang = self.monitor.cycle_language()
            self._snap = self.monitor.get_snapshot()
            self._update_labels_for_lang(new_lang)
            self._refresh_ui()
            label = LANGUAGE_LABELS.get(new_lang, new_lang)
            self._set_toast(tr(new_lang, "msg_lang_changed", label=label, code=new_lang.upper()), severity="information")
        elif action == "c":
            def _after_credits(res: str | None) -> None:
                if res == "reset":
                    self._trigger_action("x")
            self.push_screen(CreditsModal(lang), _after_credits)
        elif action == "x":
            def _after_reset(confirmed: bool | None) -> None:
                if confirmed:
                    msg = self.monitor.reset_to_defaults()
                    self._snap = self.monitor.get_snapshot()
                    self._refresh_ui()
                    self._set_toast(msg, severity="information")
            self.push_screen(ResetConfirmModal(lang), _after_reset)
        elif action == "?":
            def _after_menu(choice: str | None) -> None:
                if choice:
                    self._trigger_action(choice)
            self.push_screen(QuickMenuModal(lang), _after_menu)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid.startswith("hk-"):
            self._trigger_action(bid[3:])
        elif bid == "cmp-menu":
            self._trigger_action("?")
        elif bid == "cmp-vpn":
            self._trigger_action("p")
        elif bid == "cmp-quit":
            self._trigger_action("q")

    def on_key(self, event: events.Key) -> None:
        if len(self.screen_stack) > 1:
            return
        key = event.key
        if key == "question_mark":
            event.stop()
            self._trigger_action("?")
        elif key in ("a", "e", "d", "i", "h", "p", "b", "m", "v", "l", "c", "x", "q"):
            event.stop()
            self._trigger_action(key)
        elif key in ("up", "down", "pageup", "pagedown", "home", "end"):
            target_id = "#compact-body" if self.size.width < 70 else "#dashboard-scroll"
            scroll = self.query_one(target_id, VerticalScroll)
            if key == "up":
                scroll.scroll_up(animate=False)
            elif key == "down":
                scroll.scroll_down(animate=False)
            elif key == "pageup":
                scroll.scroll_page_up(animate=False)
            elif key == "pagedown":
                scroll.scroll_page_down(animate=False)
            elif key == "home":
                scroll.scroll_home(animate=False)
            elif key == "end":
                scroll.scroll_end(animate=False)
