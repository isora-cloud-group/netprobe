"""Main Textual application for Netprobe v1.6.0 with full mouse and keyboard support."""

from __future__ import annotations

import threading
import time
from datetime import datetime
from typing import Any

from rich.console import Group
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Grid, Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from netprobe.core.daemon import spawn_detached_daemon
from netprobe.core.engine import ContinuityMonitor
from netprobe.core.installer import get_install_status, install_netprobe, uninstall_netprobe
from netprobe.core.remote import fetch_remote_status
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
    AlarmConfigModal,
    BackgroundConfirmModal,
    ClientConnectModal,
    ConnectedClientsModal,
    CreditsModal,
    DaemonQuitModal,
    DnsFormModal,
    GeneratedTokenModal,
    HistoryModal,
    HostFormModal,
    InstallConfirmModal,
    InstallResultModal,
    InterfacesModal,
    LoadingModal,
    ModalNavMixin,
    QuickMenuModal,
    ResetConfirmModal,
    RunModeModal,
    ServerConfigModal,
    ServerManagerModal,
    StopServersConfirmModal,
    TargetsModal,
    UninstallConfirmModal,
    ViewPickerModal,
    VpnConfirmModal,
    handle_modal_home_end,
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
    ("t", "[T]", "hk_t", "tip_t"),
    ("b", "[B]", "hk_b", "tip_b"),
    ("i", "[I]", "hk_i", "tip_i"),
    ("p", "[P]", "hk_p", "tip_p"),
    ("s", "[S]", "hk_s", "tip_s"),
    ("l", "[L]", "hk_l", "tip_l"),
    ("h", "[H]", "hk_h", "tip_h"),
    ("k", "[K]", "hk_k", "tip_k"),
    ("r", "[R]", "hk_r_local", "tip_r"),
    ("c", "[C]", "hk_c", "tip_c"),
    ("q", "[Q]", "hk_q", "tip_q"),
)

_TOOLTIP_BADGE_ACTIONS = frozenset({"t", "b", "p", "i", "s", "k", "r", "g", "n"})


class HelpModal(ModalNavMixin[None]):
    """Keyboard-accessible quick help modal listing all bottom-bar options and tooltips."""

    BINDINGS = [
        Binding("home", "nav_home", show=False, priority=True),
        Binding("end", "nav_end", show=False, priority=True),
    ]

    def action_nav_home(self) -> None:
        handle_modal_home_end(self, "home")

    def action_nav_end(self) -> None:
        handle_modal_home_end(self, "end")

    def __init__(self, lang: str) -> None:
        super().__init__()
        self.lang = lang

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-box"):
            yield Static(tr(self.lang, "help_modal_title"), classes="modal-title")
            with VerticalScroll(classes="picker-scroll"):
                for _act, key_tag, key_name, tip_key in _HOTKEY_DEFS:
                    row = Text(no_wrap=False)
                    row.append(f"{key_tag:<4} ", style=f"bold {THEME_ACCENT}")
                    row.append(f"{tr(self.lang, key_name):<18} ", style=THEME_TEXT)
                    row.append(tr(self.lang, tip_key), style=THEME_MUTED)
                    yield Static(row)
                x_row = Text(no_wrap=False)
                x_row.append("[X]  ", style=f"bold {THEME_ACCENT}")
                x_row.append(f"{tr(self.lang, 'hk_x'):<18} ", style=THEME_TEXT)
                x_row.append(tr(self.lang, "tip_x"), style=THEME_MUTED)
                yield Static(x_row)
            yield Static(tr(self.lang, "help_modal_hint"), classes="modal-hint")
            with Horizontal(classes="modal-btn-bar"):
                yield Button(
                    NetprobeApp._hotkey_label("[Esc / Enter]", tr(self.lang, "btn_back")),
                    id="help-close",
                    classes="modal-btn btn-primary",
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)

    def on_key(self, event: events.Key) -> None:
        if event.key in ("escape", "enter", "question_mark", "f1"):
            event.stop()
            self.dismiss(None)
        elif event.key == "down":
            event.stop()
            self.query_one(".picker-scroll", VerticalScroll).scroll_down(animate=False)
        elif event.key == "up":
            event.stop()
            self.query_one(".picker-scroll", VerticalScroll).scroll_up(animate=False)


class SnapshotUpdated(Message):
    """Message posted from the background probe thread to the Textual event loop."""

    def __init__(self, snapshot: dict[str, Any]) -> None:
        super().__init__()
        self.snapshot = snapshot


class RemoteSnapshotUpdated(Message):
    """Message posted from the background thread when polling configured remote servers."""

    def __init__(self, results: dict[tuple[str, int], tuple[bool, dict[str, Any] | None]]) -> None:
        super().__init__()
        self.results = results


class NetprobeApp(App[None]):
    """Corporate Textual TUI preserving Netprobe's visual design with full mouse support."""

    CSS_PATH = "netprobe.tcss"
    TITLE = f"Netprobe v{VERSION}"

    def __init__(
        self,
        monitor: ContinuityMonitor,
        auto_start_worker: bool = True,
        attach_alert: bool = False,
    ) -> None:
        super().__init__()
        self.monitor = monitor
        self._auto_start_worker = auto_start_worker
        self._attach_alert = attach_alert
        self._is_daemon_client = bool(getattr(monitor, "is_daemon_client", False))
        self._stop_event = threading.Event()
        self._mon_thread: threading.Thread | None = None
        self._snap: dict[str, Any] = monitor.get_snapshot()
        self._remote_snaps: dict[tuple[str, int], tuple[bool, dict[str, Any] | None]] = {}
        self._active_remote_key: tuple[str, int] | None = None
        self._remote_warned: bool = False
        self._remote_alert_states: dict[tuple[str, int], str] = {}
        self._loading_modal: LoadingModal | None = None
        self._last_srv_counts: tuple[int, int, int] = monitor.get_server_status_counts()
        self._was_outage: bool = False
        self._recovery_banner_until: float = 0.0
        self._iface_cards: list[Static] = []
        self._events_card: Static | None = None
        self._install_status: dict[str, Any] = get_install_status()
        self._is_portable: bool = self._install_status.get("mode") == "portable"

    @property
    def _view_remote(self) -> bool:
        return self._active_remote_key is not None

    def _is_server_mode(self) -> bool:
        return self.monitor.get_execution_mode() == "server"

    @staticmethod
    def _hotkey_label(
        key_tag: str,
        desc: str,
        show_help_badge: bool = False,
        pad_to: int = 0,
    ) -> Text:
        t = Text(no_wrap=True, overflow="ellipsis")
        t.append(key_tag, style=f"bold {THEME_ACCENT}")
        raw_len = len(key_tag) + 1 + len(desc)
        pad = max(0, pad_to - raw_len) if pad_to > 0 else 0
        t.append(f" {desc}{' ' * pad}", style=THEME_MUTED)
        if show_help_badge:
            t.append("  ⓘ", style=f"bold {THEME_ACCENT}")
        return t

    def _server_summary_text(self, lang: str) -> str:
        base = tr(lang, "hk_r_server")
        active, starting, failed = self.monitor.get_server_status_counts()
        parts: list[str] = []
        if active > 0:
            parts.append(tr(lang, "srv_cnt_active_one" if active == 1 else "srv_cnt_active_many", n=active))
        if starting > 0:
            parts.append(tr(lang, "srv_cnt_starting", n=starting))
        if failed > 0:
            parts.append(tr(lang, "srv_cnt_failed_one" if failed == 1 else "srv_cnt_failed_many", n=failed))
        return f"{base} ({', '.join(parts)})" if parts else base

    def _resolve_hotkey_label_text(self, lang: str, act: str, key_name: str, tip_key: str) -> tuple[str, str]:
        in_srv_mode = self._is_server_mode()
        if act == "r":
            if in_srv_mode:
                return tr(lang, "hk_r_server"), tr(lang, "tip_r_server")
            desc_key = "hk_r_remote" if self._view_remote else "hk_r_local"
            return tr(lang, desc_key), tr(lang, tip_key)
        if act == "k":
            desc_key = "hk_k_server" if in_srv_mode else "hk_k"
            eff_tip = "tip_k_server" if in_srv_mode else "tip_k"
            return tr(lang, desc_key), tr(lang, eff_tip)
        return tr(lang, key_name), tr(lang, tip_key)

    def _visible_hotkeys(self) -> tuple[tuple[str, str, str, str], ...]:
        items = list(_HOTKEY_DEFS[:-1])
        if not self._is_daemon_client:
            items.append(("g", "[G]", "hk_g", "tip_g"))
        if self._is_portable:
            items.append(("n", "[N]", "hk_n", "tip_n"))
        items.append(_HOTKEY_DEFS[-1])
        return tuple(items)

    def _hotkey_layout(self, lang: str, width: int) -> tuple[int, int, dict[int, int]]:
        """Compute vertical-fill columns (max 3 rows per col on wide/medium) and max width per column."""
        defs = self._visible_hotkeys()
        total = len(defs)
        if width < 95:
            num_cols = 2
            rows_per_col = (total + 1) // 2
        else:
            rows_per_col = 3
            num_cols = max(1, (total + rows_per_col - 1) // rows_per_col)
        widths: dict[int, int] = {}
        for idx, (act, key_tag, key_name, tip_key) in enumerate(defs):
            desc_txt, _ = self._resolve_hotkey_label_text(lang, act, key_name, tip_key)
            label_len = len(key_tag) + 1 + len(desc_txt)
            col = idx // rows_per_col
            if label_len > widths.get(col, 0):
                widths[col] = label_len
        return num_cols, rows_per_col, widths

    def _grid_ordered_hotkeys(self, num_cols: int, rows_per_col: int) -> list[tuple[int, tuple[str, str, str, str]]]:
        """Return (logical_idx, def) ordered row-by-row so Grid fills vertically by column."""
        defs = self._visible_hotkeys()
        ordered: list[tuple[int, tuple[str, str, str, str]]] = []
        total = len(defs)
        for r in range(rows_per_col):
            for c in range(num_cols):
                idx = c * rows_per_col + r
                if idx < total:
                    ordered.append((idx, defs[idx]))
        return ordered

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
                        self._hotkey_label("[?]", tr(lang, "cmp_menu")),
                        id="cmp-menu",
                        classes="compact-bar-btn",
                    )
                    yield Button(self._hotkey_label("[P]", "VPN"), id="cmp-vpn", classes="compact-bar-btn")
                    yield Button(
                        self._hotkey_label("[Q]", tr(lang, "hk_q")),
                        id="cmp-quit",
                        classes="compact-bar-btn",
                    )

            with Vertical(id="bottom-dock"):
                yield Static("", id="status-toast-row")
                with Grid(id="hotkeys-grid"):
                    num_cols, rows_per_col, col_widths = self._hotkey_layout(lang, self.size.width or 120)
                    for idx, (act, key_tag, key_name, tip_key) in self._grid_ordered_hotkeys(num_cols, rows_per_col):
                        desc_txt, tip_txt = self._resolve_hotkey_label_text(lang, act, key_name, tip_key)
                        btn = Button(
                            self._hotkey_label(
                                key_tag,
                                desc_txt,
                                show_help_badge=(act in _TOOLTIP_BADGE_ACTIONS),
                                pad_to=col_widths.get(idx // rows_per_col, 0),
                            ),
                            id=f"hk-{act}",
                            classes="hotkey-btn",
                        )
                        btn.tooltip = tip_txt
                        yield btn
                yield Static(self._footer_renderable(lang, self.size.width), id="footer-bar")

    def _header_titles_renderable(self, lang: str) -> Group:
        title_line = Text(justify="center", no_wrap=True, overflow="ellipsis")
        title_line.append("NETPROBE", style=f"bold {THEME_ACCENT}")
        title_line.append("  |  ", style=THEME_BORDER)
        title_line.append(ORGANIZATION, style=f"bold {THEME_TEXT}")
        sub = tr(lang, "app_subtitle")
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
            footer_line.append("© 2026 Sandra Puerto", style=THEME_MUTED)
            footer_line.append("  |  ", style=THEME_BORDER)
            footer_line.append("Website", style=f"{THEME_ACCENT} link {_URL_WEB}")
            footer_line.append(" · ", style=THEME_MUTED)
            footer_line.append("LinkedIn", style=f"{THEME_ACCENT} link {_URL_LINKEDIN}")
        else:
            footer_line.append("© 2026 Sandra Puerto", style=THEME_MUTED)
        return footer_line

    def on_mount(self) -> None:
        self._apply_responsive_classes(self.size.width)
        self._update_labels_for_lang(self.monitor.language)
        self._refresh_ui()
        if self._auto_start_worker:
            self.monitor.audio.start()
            self._mon_thread = threading.Thread(target=self._monitor_loop, daemon=True)
            self._mon_thread.start()
        self.set_interval(0.5, self._tick_ui)
        self.set_interval(1.0, self._tick_clock)
        if self._attach_alert:
            self._trigger_attach_alert_cue()

    def _trigger_attach_alert_cue(self) -> None:
        if not bool(self.monitor.config.get("audio_enabled", True)):
            return
        snap = self._snap
        if snap.get("internet_status") == "DOWN" or snap.get("dns_alert"):
            self.monitor.audio.enqueue("INTERNET_DOWN")
        elif self._down_custom_sites():
            self.monitor.audio.enqueue("SITE_DOWN")

    def on_unmount(self) -> None:
        self._stop_event.set()
        if self._mon_thread is not None and self._mon_thread.is_alive():
            self._mon_thread.join(timeout=2.0)
        self.monitor.remote_manager.stop_all()
        if self._auto_start_worker:
            self.monitor.audio.stop()
            if not self._is_daemon_client:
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
            srv_active = bool(self.monitor.remote_server and self.monitor.remote_server.running)
            if not srv_active:
                clients = self.monitor.list_remote_clients()
                if clients:
                    results: dict[tuple[str, int], tuple[bool, dict[str, Any] | None]] = {}
                    for cli_host, cli_port, cli_auth, cli_tok in clients:
                        ok, _ek, _det, r_snap = fetch_remote_status(
                            cli_host, cli_port, use_auth=cli_auth, token=cli_tok, timeout=1.5
                        )
                        results[(cli_host, cli_port)] = (ok, r_snap)
                    try:
                        self.post_message(RemoteSnapshotUpdated(results))
                    except Exception:
                        pass
            wait_s = max(0.05, float(self.monitor.config["interval_s"]) - (time.monotonic() - start))
            self._stop_event.wait(wait_s)

    def on_snapshot_updated(self, message: SnapshotUpdated) -> None:
        self._snap = message.snapshot
        if not self._view_remote:
            self._refresh_ui()

    @staticmethod
    def _remote_snap_severity(ok: bool, r_snap: dict[str, Any] | None) -> str:
        """Classify a remote server snapshot severity: OK, SITE_DOWN, DOWN, or SERVER_DOWN."""
        if not ok:
            return "SERVER_DOWN"
        if r_snap is None:
            return "OK"
        if r_snap.get("internet_status") == "DOWN" or r_snap.get("dns_alert") or r_snap.get("flash") == "DOWN":
            return "DOWN"
        for cs in r_snap.get("custom_sites") or []:
            if getattr(cs, "status", "") == "DOWN":
                return "SITE_DOWN"
        return "OK"

    def _evaluate_remote_audio(self, prev_states: dict[tuple[str, int], str]) -> None:
        """Trigger client-local audio exclusively from client alarm settings."""
        if self.monitor.get_execution_mode() != "client":
            return
        if not bool(self.monitor.config.get("audio_enabled", True)):
            return
        alarm_mode = str(self.monitor.config.get("alarm_mode", "continuity"))
        has_any_alert = False
        new_severe = False
        new_site = False
        any_recovered = False
        for key, sev in self._remote_alert_states.items():
            prev_sev = prev_states.get(key, "OK")
            if sev != "OK":
                has_any_alert = True
                if prev_sev == "OK":
                    if sev in ("SERVER_DOWN", "DOWN"):
                        new_severe = True
                    else:
                        new_site = True
            elif prev_sev != "OK":
                any_recovered = True

        if new_severe:
            self.monitor.audio.enqueue("INTERNET_DOWN")
        elif new_site:
            self.monitor.audio.enqueue("SITE_DOWN")
        elif alarm_mode == "continuity" and has_any_alert:
            self.monitor.audio.enqueue("CONTINUITY_PULSE", is_pulse=True)
        elif alarm_mode == "events" and any_recovered and not has_any_alert:
            self.monitor.audio.enqueue("RECOVERY")

    def on_remote_snapshot_updated(self, message: RemoteSnapshotUpdated) -> None:
        lang = self.monitor.language
        prev_key = self._active_remote_key
        prev_states = dict(self._remote_alert_states)
        first_new_alert: tuple[str, int] | None = None
        for key, (ok, r_snap) in message.results.items():
            prev = self._remote_snaps.get(key)
            kept_snap = r_snap if (ok and r_snap is not None) else (prev[1] if prev else None)
            self._remote_snaps[key] = (ok, kept_snap)
            cur_sev = self._remote_snap_severity(ok, kept_snap)
            prev_sev = prev_states.get(key, "OK")
            self._remote_alert_states[key] = cur_sev
            if first_new_alert is None and prev_sev == "OK" and cur_sev != "OK":
                first_new_alert = key

        # Auto-switch view to the first affected remote server on outage/server_down
        target_alert_key = first_new_alert
        if target_alert_key is None:
            active_sev = self._remote_alert_states.get(prev_key, "OK") if prev_key is not None else "OK"
            if prev_key is None or active_sev == "OK":
                for key, sev in self._remote_alert_states.items():
                    if sev != "OK":
                        target_alert_key = key
                        break

        auto_switched = False
        if target_alert_key is not None and target_alert_key != self._active_remote_key:
            self._active_remote_key = target_alert_key
            self._remote_warned = False
            auto_switched = True
            self.hide_loading()
            self._update_labels_for_lang(lang)

        self._evaluate_remote_audio(prev_states)

        if self._active_remote_key is not None:
            r_host, r_port = self._active_remote_key
            cur_ok, _ = self._remote_snaps.get(self._active_remote_key, (False, None))
            if cur_ok:
                self._remote_warned = False
                self.hide_loading()
            elif not auto_switched and prev_key == self._active_remote_key and not self._remote_warned:
                self._remote_warned = True
                self.show_loading(
                    tr(lang, "loading_reconnecting", host=r_host, port=r_port),
                    cancellable=True,
                    on_cancel=self._cancel_remote_reconnect,
                )
            self._refresh_ui()

    def show_loading(
        self,
        message: str = "",
        *,
        cancellable: bool = False,
        on_cancel: Any = None,
    ) -> LoadingModal:
        """Display a single centered LoadingModal without stacking duplicates."""
        if self._loading_modal is not None and self._loading_modal.is_mounted:
            self._loading_modal.set_message(message or tr(self.monitor.language, "loading_generic"))
            return self._loading_modal
        modal = LoadingModal(
            self.monitor.language,
            message,
            cancellable=cancellable,
            on_cancel=on_cancel,
        )
        self._loading_modal = modal
        self.push_screen(modal)
        return modal

    def hide_loading(self) -> None:
        """Close the active LoadingModal if mounted."""
        modal = self._loading_modal
        self._loading_modal = None
        if modal is not None and modal.is_mounted:
            try:
                modal.dismiss(True)
            except Exception:
                pass

    def _cancel_remote_reconnect(self) -> None:
        self._active_remote_key = None
        self._remote_warned = False
        self._loading_modal = None
        lang = self.monitor.language
        self._update_labels_for_lang(lang)
        self._refresh_ui()
        self._set_toast(tr(lang, "cli_view_local"), severity="information")

    def _active_snap(self) -> dict[str, Any]:
        if self._active_remote_key is not None:
            _ok, r_snap = self._remote_snaps.get(self._active_remote_key, (False, None))
            if r_snap is not None:
                snap = dict(r_snap)
                snap["language"] = self.monitor.language
                return snap
        return self._snap

    def _tick_clock(self) -> None:
        if not self.is_mounted:
            return
        if self.has_class("compact-mode"):
            self.query_one("#compact-header", Static).update(self._build_compact_header())
        else:
            self.query_one("#diag-bar", Static).update(self._build_diag_bar())

    @staticmethod
    def _format_local_clock() -> str:
        now_dt = datetime.now().astimezone()
        off = now_dt.utcoffset()
        if off is not None:
            total_mins = int(off.total_seconds() // 60)
            sign = "+" if total_mins >= 0 else "-"
            hh, mm = divmod(abs(total_mins), 60)
            tz_str = f"UTC{sign}{hh:02d}:{mm:02d}"
        else:
            tz_str = "UTC"
        return f"{now_dt.strftime('%H:%M:%S')} ({tz_str})"

    def _build_compact_header(self) -> Text:
        snap = self._active_snap()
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
        hdr.append("\n")
        hdr.append(self._format_local_clock(), style=THEME_MUTED)
        return hdr

    def _tick_ui(self) -> None:
        if self._recovery_banner_until and time.monotonic() >= self._recovery_banner_until:
            self._recovery_banner_until = 0.0
            self._update_header_banner()
        cur_counts = self.monitor.get_server_status_counts()
        if cur_counts != self._last_srv_counts:
            self._last_srv_counts = cur_counts
            self._update_labels_for_lang(self.monitor.language)
            self._refresh_ui()

    def _on_notify(self, event: Any) -> None:
        """Evict oldest notification so at most 2 toasts are ever visible at once."""
        while len(self._notifications) >= 2:
            oldest = next(iter(self._notifications))
            del self._notifications[oldest]
        super()._on_notify(event)

    def show_toast(self, msg: str, severity: str = "information", title: str = "", timeout: float = 3.5) -> None:
        """Display a native Textual toast while strictly capping visible toasts at 2."""
        if not msg:
            return
        lang = self.monitor.language
        default_title_key = (
            "notify_title_error"
            if severity == "error"
            else ("notify_title_warn" if severity == "warning" else "notify_title_info")
        )
        eff_title = title or tr(lang, default_title_key)
        self.notify(msg, title=eff_title, severity=severity, timeout=timeout)

    def _set_toast(self, msg: str, severity: str = "information", title: str = "") -> None:
        self.show_toast(msg, severity=severity, title=title)

    def action_help_quit(self) -> None:
        """Override Textual's built-in Ctrl+C toast so it respects the active language."""
        lang = self.monitor.language
        self.show_toast(
            tr(lang, "quit_toast_body"),
            title=tr(lang, "quit_toast_title"),
            severity="information",
        )

    def _apply_responsive_classes(self, width: int) -> None:
        is_compact = width < 70
        self.set_class(is_compact, "compact-mode")
        grid = self.query_one("#hotkeys-grid", Grid)
        num_cols, _rows, _widths = self._hotkey_layout(self.monitor.language, width)
        grid.set_class(not is_compact and width < 95, "cols-2")
        grid.set_class(not is_compact and width >= 95 and num_cols >= 5, "cols-5")

    def on_resize(self, event: events.Resize) -> None:
        self._apply_responsive_classes(event.size.width)
        lang = self._snap.get("language", "en")
        self._update_labels_for_lang(lang, width=event.size.width)
        self._refresh_ui(width=event.size.width)

    def _down_custom_sites(self) -> list[TargetState]:
        seen: set[tuple[str, str, int, str]] = set()
        down: list[TargetState] = []
        for ic in self._active_snap().get("interfaces", []):
            for s in ic.get("custom_sites", []):
                if s.status == "DOWN" and not (ic.get("internet_status") == "DOWN" and s.mute_when_internet_down):
                    key = (s.name, s.host, s.port, s.method)
                    if key not in seen:
                        seen.add(key)
                        down.append(s)
        return down

    def _has_active_outage(self) -> bool:
        snap = self._active_snap()
        return bool(
            snap.get("internet_status") == "DOWN"
            or snap.get("dns_alert")
            or self._down_custom_sites()
        )

    def _update_header_banner(self) -> None:
        header = self.query_one("#shell-header", Container)
        alert_lbl = self.query_one("#header-alert-text", Static)
        snap = self._active_snap()
        lang = snap.get("language", "en")
        # Client alarm settings always govern visual alerts (never remote server's setting)
        local_visual = bool(self._snap.get("visual_mode"))
        remote_down = False
        if self._active_remote_key is not None:
            r_ok, _ = self._remote_snaps.get(self._active_remote_key, (False, None))
            remote_down = not r_ok
        base_down = bool(
            remote_down
            or snap.get("internet_status") == "DOWN"
            or snap.get("dns_alert")
            or snap.get("flash") == "DOWN"
        )
        down_services = self._down_custom_sites()
        has_outage = base_down or bool(down_services)
        if has_outage:
            self._recovery_banner_until = 0.0
        elif self._was_outage and local_visual:
            self._recovery_banner_until = time.monotonic() + 3.5
        self._was_outage = has_outage

        header.remove_class("alert-down", "alert-service-down", "alert-recovery")
        if remote_down:
            r_host, r_port = self._active_remote_key  # type: ignore[misc]
            r_name = self.monitor.get_remote_client_name(r_host, r_port)
            if r_name:
                alert_lbl.update(tr(lang, "alert_banner_server_down_named", name=r_name, host=r_host, port=r_port))
            else:
                alert_lbl.update(tr(lang, "alert_banner_server_down", host=r_host, port=r_port))
            header.add_class("alert-down")
        elif local_visual and base_down:
            alert_lbl.update(tr(lang, "alert_banner_down"))
            header.add_class("alert-down")
        elif local_visual and down_services:
            if len(down_services) == 1:
                svc = down_services[0]
                dest = svc.host if svc.method in ("icmp", "dns") else f"{svc.host}:{svc.port}"
                msg = tr(lang, "alert_banner_service_one", name=svc.name, dest=dest)
            else:
                msg = tr(lang, "alert_banner_service_many", count=len(down_services))
            alert_lbl.update(msg)
            header.add_class("alert-service-down")
        elif local_visual and (
            (self._recovery_banner_until and time.monotonic() < self._recovery_banner_until)
            or snap.get("flash") == "RECOVERY"
        ):
            alert_lbl.update(tr(lang, "alert_banner_recovery"))
            header.add_class("alert-recovery")

    def _update_labels_for_lang(self, lang: str, width: int | None = None) -> None:
        self.query_one("#header-titles", Static).update(self._header_titles_renderable(lang))
        eff_w = width if width is not None else (self.size.width or 120)
        num_cols, rows_per_col, col_widths = self._hotkey_layout(lang, eff_w)
        grid = self.query_one("#hotkeys-grid", Grid)
        ordered = self._grid_ordered_hotkeys(num_cols, rows_per_col)
        for pos, (idx, (act, key_tag, key_name, tip_key)) in enumerate(ordered):
            btn = self.query_one(f"#hk-{act}", Button)
            desc_txt, tip_txt = self._resolve_hotkey_label_text(lang, act, key_name, tip_key)
            btn.label = self._hotkey_label(
                key_tag,
                desc_txt,
                show_help_badge=(act in _TOOLTIP_BADGE_ACTIONS),
                pad_to=col_widths.get(idx // rows_per_col, 0),
            )
            btn.tooltip = tip_txt
            if pos < len(grid.children) and grid.children[pos] is not btn:
                grid.move_child(btn, before=pos)
            if act == "r":
                btn.disabled = False
                btn.display = True
        self.query_one("#cmp-menu", Button).label = self._hotkey_label("[?]", tr(lang, "cmp_menu"))
        self.query_one("#cmp-vpn", Button).label = self._hotkey_label("[P]", "VPN")
        self.query_one("#cmp-quit", Button).label = self._hotkey_label("[Q]", tr(lang, "hk_q"))
        self.query_one("#footer-bar", Static).update(self._footer_renderable(lang, eff_w))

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
        snap = self._active_snap()
        lang = snap.get("language", "en")
        compact = self.size.width < 110
        iface_snaps = snap.get("interfaces") or []
        vpn_mode = bool(snap.get("vpn_mode", False))
        vpn_redirected = bool(snap.get("vpn_redirected", False))
        is_multi = len(iface_snaps) > 1 or (bool(iface_snaps) and iface_snaps[0]["name"] != "default")

        def _iface_disp_name(isnp: dict[str, Any]) -> str:
            return tr(lang, "iface_default_label") if isnp["name"] == "default" else isnp["name"]

        line1_left = Text(no_wrap=True, overflow="ellipsis")
        line1_left.append(tr(lang, "panel_header_title"), style=f"bold {THEME_ACCENT}")
        remote_down_hdr = False
        if self._active_remote_key is not None:
            rh, rp = self._active_remote_key
            rok, _ = self._remote_snaps.get(self._active_remote_key, (False, None))
            rname = self.monitor.get_remote_client_name(rh, rp)
            has_crit_down = (not rok) or snap.get("internet_status") == "DOWN" or any(
                i["internet_status"] == "DOWN" for i in iface_snaps
            )
            if has_crit_down:
                remote_down_hdr = True

        if self._active_remote_key is not None:
            r_host, r_port = self._active_remote_key
            r_ok, _ = self._remote_snaps.get(self._active_remote_key, (False, None))
            r_name = self.monitor.get_remote_client_name(r_host, r_port)
            line1_left.append("  [", style=THEME_BORDER)
            if remote_down_hdr:
                line1_left.append(tr(lang, "remote_offline_badge"), style=f"bold {THEME_WARN}")
            else:
                badge_key = "remote_badge" if r_ok else "remote_disconnected_badge"
                badge_style = f"bold {THEME_ACCENT}" if r_ok else f"bold {THEME_WARN}"
                disp_host = f"{r_name} · {r_host}" if r_name else r_host
                line1_left.append(tr(lang, badge_key, host=disp_host, port=r_port), style=badge_style)
            line1_left.append("]", style=THEME_BORDER)
        elif not self.monitor.remote_manager.has_running() and self.monitor.list_remote_clients():
            line1_left.append("  [", style=THEME_BORDER)
            line1_left.append(tr(lang, "view_badge_local"), style=THEME_MUTED)
            line1_left.append("]", style=THEME_BORDER)
        line1_left.append("  ·  ", style=THEME_BORDER)

        if remote_down_hdr:
            rh, rp = self._active_remote_key  # type: ignore[misc]
            rname = self.monitor.get_remote_client_name(rh, rp)
            r_msg = tr(lang, "remote_down_named", name=rname, host=rh, port=rp) if rname else tr(lang, "remote_down_unnamed", host=rh, port=rp)
            line1_left.append(f"● {r_msg}", style=f"bold {THEME_ERR}")

        if remote_down_hdr:
            pass
        elif is_multi:
            total = len(iface_snaps)
            down_ifaces = [i for i in iface_snaps if i["internet_status"] == "DOWN"]
            down_count = len(down_ifaces)
            up_count = total - down_count
            any_dns = any(i.get("dns_alert") for i in iface_snaps if i["internet_status"] == "UP")
            if down_count > 0:
                title = tr(lang, "banner_down") if total == 1 else tr(lang, "banner_multi_alert", down=down_count, total=total)
                line1_left.append(f"● {title}", style=f"bold {THEME_ERR}")
                if 0 < down_count <= 2:
                    names = ", ".join(_iface_disp_name(i) for i in down_ifaces)
                    line1_left.append(f" ({names})", style=THEME_ERR)
            elif vpn_redirected:
                line1_left.append(f"● VPN · {tr(lang, 'vpn_routed_ok')}", style=f"bold {THEME_ACCENT}")
            elif any_dns:
                title = tr(lang, "banner_dns") if total == 1 else tr(lang, "banner_multi_dns", up=up_count, total=total)
                line1_left.append(f"● {title}", style=f"bold {THEME_WARN}")
            else:
                title = tr(lang, "banner_ok") if total == 1 else tr(lang, "banner_multi_ok", up=up_count, total=total)
                line1_left.append(f"● {title}", style=f"bold {THEME_OK}")
        else:
            if snap["internet_status"] == "DOWN":
                line1_left.append(f"● {tr(lang, 'banner_down')}", style=f"bold {THEME_ERR}")
            elif vpn_redirected:
                line1_left.append(f"● VPN · {tr(lang, 'vpn_routed_ok')}", style=f"bold {THEME_ACCENT}")
            elif snap["dns_alert"]:
                line1_left.append(f"● {tr(lang, 'banner_dns')}", style=f"bold {THEME_WARN}")
            else:
                line1_left.append(f"● {tr(lang, 'banner_ok')}", style=f"bold {THEME_OK}")

        vpn_badge = Text(no_wrap=True)
        if not self._view_remote and self._is_server_mode():
            active, starting, failed = self.monitor.get_server_status_counts()
            parts: list[str] = []
            if active > 0:
                parts.append(tr(lang, "srv_cnt_active_one" if active == 1 else "srv_cnt_active_many", n=active).upper())
            if starting > 0:
                parts.append(tr(lang, "srv_cnt_starting", n=starting).upper())
            if failed > 0:
                parts.append(tr(lang, "srv_cnt_failed_one" if failed == 1 else "srv_cnt_failed_many", n=failed).upper())
            status_txt = ", ".join(parts) if parts else tr(lang, "server_badge_stopped")
            prefix = "SRV" if self.size.width < 70 else tr(lang, "server_badge_prefix")
            if failed > 0:
                badge_style = f"bold {THEME_ERR}" if active == 0 else f"bold {THEME_WARN}"
            elif starting > 0:
                badge_style = f"bold {THEME_ACCENT}"
            elif active > 0:
                badge_style = f"bold {THEME_OK}"
            else:
                badge_style = THEME_MUTED
            vpn_badge.append(f"{prefix}: {status_txt}", style=badge_style)
            vpn_badge.append("  |  ", style=THEME_BORDER)
        vpn_badge.append(
            "VPN: ON" if vpn_mode else "VPN: OFF",
            style=f"bold {THEME_ACCENT}" if vpn_mode else THEME_MUTED,
        )

        header_top = Table.grid(expand=True)
        header_top.add_column(ratio=1)
        header_top.add_column(justify="right", no_wrap=True)
        header_top.add_row(line1_left, vpn_badge)

        kpi_left = Text(no_wrap=True, overflow="ellipsis")
        kpi_left.append(tr(lang, "stat_outages", count=snap["internet_outages"]), style=THEME_MUTED)
        kpi_left.append("  |  ", style=THEME_BORDER)
        kpi_left.append(tr_resp(lang, "stat_avail", compact=compact, pct=snap["availability"]), style=THEME_MUTED)
        if snap.get("last_reconnect"):
            kpi_left.append("  |  ", style=THEME_BORDER)
            kpi_left.append(tr(lang, "stat_last_outage", summary=snap["last_reconnect"]), style=THEME_WARN)

        kpi_right = Text(no_wrap=True)
        kpi_right.append(tr(lang, "stat_session", dur=format_duration(snap["uptime_s"])), style=THEME_MUTED)
        kpi_right.append("  ·  ", style=THEME_BORDER)
        kpi_right.append(self._format_local_clock(), style=THEME_MUTED)

        kpi_grid = Table.grid(expand=True)
        kpi_grid.add_column(ratio=1)
        kpi_grid.add_column(justify="right", no_wrap=True)
        kpi_grid.add_row(kpi_left, kpi_right)

        return Group(header_top, kpi_grid)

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
        snap = self._active_snap()
        lang = snap.get("language", "en")
        profile = snap.get("profile")
        term_w = self.size.width
        width = max(40, term_w - 8)
        tier = "compact" if term_w < 70 else ("medium" if term_w < 110 else "wide")

        tbl = Table(expand=True, box=None, padding=(0, 1), header_style=f"bold {THEME_MUTED}")
        if tier == "compact":
            tbl.add_column(tr(lang, "col_name"), ratio=3, min_width=14, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_status"), ratio=3, min_width=14, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_latency"), justify="right", width=9, no_wrap=True)
        elif tier == "medium":
            tbl.add_column(tr(lang, "col_name"), ratio=3, min_width=16, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_host"), ratio=4, min_width=18, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_status"), ratio=3, min_width=16, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_latency"), justify="right", width=9, no_wrap=True)
            tbl.add_column(tr(lang, "col_down"), justify="right", width=6, no_wrap=True)
        else:
            tbl.add_column(tr(lang, "col_group"), width=8, no_wrap=True)
            tbl.add_column(tr(lang, "col_name"), ratio=3, min_width=15, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_host"), ratio=4, min_width=20, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_method"), width=6, no_wrap=True)
            tbl.add_column(tr(lang, "col_status"), ratio=3, min_width=16, no_wrap=True, overflow="ellipsis")
            tbl.add_column(tr(lang, "col_latency"), justify="right", width=9, no_wrap=True)
            tbl.add_column(tr(lang, "col_down"), justify="right", width=6, no_wrap=True)
            tbl.add_column(tr(lang, "col_time"), justify="right", width=8, no_wrap=True)

        disp_if = tr(lang, "iface_default_label") if isnp["name"] == "default" else isnp["name"]
        if isnp["name"] == "default":
            ip_lbl = tr(lang, "iface_default_ip")
        elif isnp.get("ipv4"):
            gw_ip = isnp.get("gateway_ip") or ""
            ip_lbl = f"{isnp['ipv4']} · GW {gw_ip}" if gw_ip else isnp["ipv4"]
        else:
            ip_lbl = tr(lang, "iface_disconnected")

        if isnp["internet_status"] == "DOWN":
            if_st = Text("[FAIL]", style=f"bold {THEME_ERR}")
        elif isnp.get("dns_alert"):
            if_st = Text("[WARN]", style=f"bold {THEME_WARN}")
        else:
            if_st = Text("[OK]", style=f"bold {THEME_OK}")

        nic_left = Text(no_wrap=True, overflow="ellipsis")
        nic_left.append("NIC  ", style=f"bold {THEME_ACCENT}")
        nic_left.append(disp_if, style=f"bold {THEME_TEXT}")
        nic_left.append("  ·  ", style=THEME_BORDER)
        nic_left.append(ip_lbl, style=THEME_MUTED)

        last_ts = next(
            (r.last_check for r in isnp["references"] if getattr(r, "last_check", "--:--:--") != "--:--:--"),
            "",
        )
        nic_right = Text(no_wrap=True)
        nic_right.append_text(if_st)
        nic_right.append("  |  ", style=THEME_BORDER)
        nic_right.append(tr(lang, "stat_outages", count=isnp.get("internet_outages", 0)), style=THEME_MUTED)
        if last_ts:
            nic_right.append("  |  ", style=THEME_BORDER)
            nic_right.append(last_ts, style=THEME_MUTED)

        nic_header = Table.grid(expand=True, padding=(0, 1))
        nic_header.add_column(ratio=1)
        nic_header.add_column(justify="right", no_wrap=True)
        nic_header.add_row(nic_left, nic_right)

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
            if tier == "compact":
                tbl.add_row(Text(t_name, style=THEME_TEXT), Text(st_lbl, style=st_col), Text(lat_lbl, style=lat_col))
            elif tier == "medium":
                tbl.add_row(
                    Text(t_name, style=THEME_TEXT),
                    Text(dest, style=THEME_MUTED),
                    Text(st_lbl, style=st_col),
                    Text(lat_lbl, style=lat_col),
                    Text(str(obj.outage_count), style=THEME_MUTED),
                )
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
            compact=self.size.width < 110,
        )
        chart_title = tr(lang, "chart_latency_iface", iface=disp_if)
        return Group(
            nic_header,
            Rule(style=THEME_BORDER),
            tbl,
            Rule(style=THEME_BORDER),
            Text(chart_title, style=THEME_MUTED),
            chart,
        )

    def _build_events_renderable(self) -> Group:
        snap = self._active_snap()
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
        active_snap = self._active_snap()
        if_list = active_snap.get("interfaces") or []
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
            card.set_class(isnp["internet_status"] == "DOWN" and not active_snap.get("vpn_redirected"), "card-down")
            card.set_class(bool(isnp.get("dns_alert")), "card-warn")

        for idx in range(len(if_list), len(self._iface_cards)):
            self._iface_cards[idx].display = False

    def _refresh_compact(self) -> None:
        hdr = self._build_compact_header()
        self.query_one("#compact-header", Static).update(hdr)

        snap = self._active_snap()
        lang = snap.get("language", "en")
        profile = snap.get("profile")
        if_list = snap.get("interfaces") or []
        body_scroll = self.query_one("#compact-body", VerticalScroll)
        body_scroll.remove_children()
        tbl = Table.grid(expand=True)
        tbl.add_column(ratio=1, min_width=8, no_wrap=True, overflow="ellipsis")
        tbl.add_column(width=7, no_wrap=True)
        tbl.add_column(width=7, justify="right", no_wrap=True)

        for isnp in if_list:
            disp_if = tr(lang, "iface_default_label") if isnp["name"] == "default" else isnp["name"]
            if isnp["internet_status"] == "DOWN":
                if_st, if_col = "[FAIL]", f"bold {THEME_ERR}"
            elif isnp.get("dns_alert"):
                if_st, if_col = "[WARN]", f"bold {THEME_WARN}"
            else:
                if_st, if_col = "[OK]", f"bold {THEME_OK}"
            tbl.add_row(
                Text(disp_if, style=f"bold {THEME_ACCENT}"),
                Text(if_st, style=if_col),
                Text("—", style=THEME_MUTED),
            )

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
                tbl.add_row(
                    Text(f" {t_name}", style=THEME_TEXT),
                    Text(st_lbl, style=st_col),
                    Text(lat_lbl, style=lat_col),
                )
        body_scroll.mount(Static(tbl))

    def _refresh_ui(self, width: int | None = None) -> None:
        eff_w = self.size.width if width is None else width
        self._update_header_banner()
        self._update_status_row()
        if eff_w < 70:
            self._refresh_compact()
        else:
            self._refresh_dashboard()

    def _trigger_action(self, action: str) -> None:
        lang = self.monitor.language
        if action == "q":
            if self._is_daemon_client:
                def _after_dq(choice: str | None) -> None:
                    if choice == "bg":
                        self.exit()
                    elif choice == "stop":
                        if hasattr(self.monitor, "stop_daemon"):
                            self.monitor.stop_daemon()
                        self.exit()
                self.push_screen(DaemonQuitModal(lang), _after_dq)
                return
            self.exit()
        elif action == "g" and not self._is_daemon_client:
            def _after_bg(confirmed: bool | None) -> None:
                if not confirmed:
                    return
                self.show_loading(tr(lang, "loading_generic"))
                def _do_spawn() -> tuple[bool, str]:
                    ok, err, _st = spawn_detached_daemon()
                    return ok, err
                def _on_spawned(res: tuple[bool, str]) -> None:
                    self.hide_loading()
                    if not self.is_mounted:
                        return
                    ok, err = res
                    if ok:
                        self.exit()
                    else:
                        self._set_toast(tr(lang, "bg_daemon_failed", detail=err), severity="error")
                self.run_worker(lambda: self.call_from_thread(_on_spawned, _do_spawn()), thread=True)
            self.push_screen(BackgroundConfirmModal(lang), _after_bg)
        elif action == "t":
            def _on_targets_changed(msg: str, severity: str = "information") -> None:
                self._snap = self.monitor.get_snapshot()
                self._refresh_ui()
                if msg:
                    self._set_toast(msg, severity=severity)
            self.push_screen(TargetsModal(self.monitor, on_changed=_on_targets_changed))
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
                self._set_toast(tr(lang, "msg_vpn_off"), severity="information")
            else:
                ifaces_cfg = self.monitor.config.get("interfaces", ["default"])
                if ifaces_cfg and ifaces_cfg != ["default"]:
                    def _after_vpn(choice: str | None) -> None:
                        if choice == "default":
                            self.monitor.set_vpn_mode(True, use_temp_default=True)
                            self._snap = self.monitor.get_snapshot()
                            self._refresh_ui()
                            self._set_toast(tr(lang, "msg_vpn_on_default"), severity="information")
                        elif choice == "keep":
                            self.monitor.set_vpn_mode(True, use_temp_default=False)
                            self._snap = self.monitor.get_snapshot()
                            self._refresh_ui()
                            self._set_toast(tr(lang, "msg_vpn_on"), severity="information")
                    self.push_screen(VpnConfirmModal(lang), _after_vpn)
                else:
                    self.monitor.set_vpn_mode(True, use_temp_default=False)
                    self._snap = self.monitor.get_snapshot()
                    self._refresh_ui()
                    self._set_toast(tr(lang, "msg_vpn_on"), severity="information")
        elif action == "b":
            def _on_alarm_changed(_msg: str = "") -> None:
                self._snap = self.monitor.get_snapshot()
                self._update_status_row()
                self._update_header_banner()
            self.push_screen(AlarmConfigModal(self.monitor, on_changed=_on_alarm_changed))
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
        elif action == "n" and self._is_portable:
            st = get_install_status()
            def _after_install_confirm(confirmed: bool | None) -> None:
                if not confirmed:
                    return
                self.show_loading(tr(lang, "inst_progress", new=VERSION))
                def _do_install() -> tuple[bool, str]:
                    try:
                        res = install_netprobe()
                        return True, tr(lang, "inst_done", new=VERSION, dest=res["install_dir"])
                    except Exception as exc:
                        return False, tr(lang, "inst_err", detail=exc)
                def _on_done(res: tuple[bool, str]) -> None:
                    self.hide_loading()
                    if not self.is_mounted:
                        return
                    self._install_status = get_install_status()
                    ok, msg = res
                    if ok:
                        self.push_screen(InstallResultModal(lang, tr(lang, "inst_title"), msg))
                    else:
                        self._set_toast(msg, severity="error")
                self.run_worker(lambda: self.call_from_thread(_on_done, _do_install()), thread=True)
            self.push_screen(InstallConfirmModal(lang, st), _after_install_confirm)
        elif action == "c":
            st = get_install_status()
            def _after_credits(res: str | None) -> None:
                if res == "reset":
                    self._trigger_action("x")
                elif res == "uninstall":
                    def _after_uninst(confirmed: bool | None) -> None:
                        if not confirmed:
                            return
                        u_res = uninstall_netprobe()
                        self._install_status = get_install_status()
                        msg = tr(lang, "uninst_done", data_path=u_res["data_dir"])
                        self.push_screen(InstallResultModal(lang, tr(lang, "uninst_title"), msg))
                    self.push_screen(UninstallConfirmModal(lang, st), _after_uninst)
            self.push_screen(CreditsModal(lang, install_status=st), _after_credits)
        elif action == "x":
            def _after_reset(confirmed: bool | None) -> None:
                if confirmed:
                    msg = self.monitor.reset_to_defaults()
                    self._snap = self.monitor.get_snapshot()
                    self._refresh_ui()
                    self._set_toast(msg, severity="information")
            self.push_screen(ResetConfirmModal(lang), _after_reset)
        elif action == "s":
            cur_mode = "server" if self._is_server_mode() else "client"

            def _after_run_mode(choice: str | None) -> None:
                if not choice:
                    return
                if choice == "server":
                    self.monitor.set_execution_mode("server")
                    self._active_remote_key = None
                    self._remote_warned = False
                    self._update_labels_for_lang(self.monitor.language)
                    self._refresh_ui()
                    self._set_toast(tr(self.monitor.language, "run_mode_switched_server"), severity="information")
                    return
                # Switching to Client Mode
                running_cnt = len(self.monitor.remote_manager.running_servers())
                if running_cnt == 0:
                    self.monitor.set_execution_mode("client")
                    self._update_labels_for_lang(self.monitor.language)
                    self._refresh_ui()
                    self._set_toast(tr(self.monitor.language, "run_mode_switched_client"), severity="information")
                    return

                def _after_stop_confirm(confirmed: bool | None) -> None:
                    if not confirmed:
                        return
                    self.show_loading(tr(self.monitor.language, "loading_stopping_servers"))

                    def _do_stop() -> None:
                        self.monitor.stop_remote_server()
                        self.monitor.set_execution_mode("client")

                    def _on_stopped() -> None:
                        self.hide_loading()
                        self._snap = self.monitor.get_snapshot()
                        self._update_labels_for_lang(self.monitor.language)
                        self._refresh_ui()
                        self._set_toast(tr(self.monitor.language, "run_mode_switched_client"), severity="warning")

                    self.run_worker(lambda: (_do_stop(), self.call_from_thread(_on_stopped)), thread=True)

                self.push_screen(StopServersConfirmModal(self.monitor.language, running_cnt), _after_stop_confirm)

            self.push_screen(RunModeModal(lang, current_mode=cur_mode), _after_run_mode)
        elif action == "k":
            if self._is_server_mode():
                self.push_screen(ConnectedClientsModal(self.monitor))
                return
            def _after_cli(res: tuple[str, str, dict[str, Any] | None] | None) -> None:
                if not res:
                    return
                kind, msg, r_snap = res
                if kind == "connected" and r_snap is not None:
                    clients = self.monitor.list_remote_clients()
                    if clients:
                        key = (clients[-1][0], clients[-1][1])
                        self._remote_snaps[key] = (True, r_snap)
                        self._active_remote_key = key
                    self._remote_warned = False
                elif kind == "disconnected":
                    if self._active_remote_key is not None:
                        self._remote_snaps.pop(self._active_remote_key, None)
                    self._active_remote_key = None
                self._update_labels_for_lang(self.monitor.language)
                self._refresh_ui()
                self._set_toast(msg, severity="information" if kind == "connected" else "warning")
            self.push_screen(ClientConnectModal(self.monitor), _after_cli)
        elif action == "r":
            if self._is_server_mode():
                def _on_srv_mgr_changed(msg: str, severity: str = "information") -> None:
                    if self.monitor.remote_manager.has_running():
                        self._active_remote_key = None
                    self._snap = self.monitor.get_snapshot()
                    self._update_labels_for_lang(self.monitor.language)
                    self._refresh_ui()
                    if msg:
                        self._set_toast(msg, severity=severity)
                self.push_screen(ServerManagerModal(self.monitor, on_changed=_on_srv_mgr_changed))
                return
            clients = self.monitor.list_remote_clients()
            if not clients:
                self._trigger_action("k")
                return
            def _after_view(choice: tuple[str, Any] | None) -> None:
                if not choice:
                    return
                act, payload = choice
                if act == "add":
                    def _after_add_srv(res: tuple[str, str, dict[str, Any] | None] | None) -> None:
                        if res and res[0] == "connected" and res[2] is not None:
                            cur_clients = self.monitor.list_remote_clients()
                            if cur_clients:
                                key = (cur_clients[-1][0], cur_clients[-1][1])
                                self._remote_snaps[key] = (True, res[2])
                                self._active_remote_key = key
                            self._remote_warned = False
                            self._update_labels_for_lang(self.monitor.language)
                            self._refresh_ui()
                            self._set_toast(res[1], severity="information")
                    self.push_screen(ClientConnectModal(self.monitor, prefill_last=False), _after_add_srv)
                    return
                if act == "remove" and isinstance(payload, tuple):
                    msg = self.monitor.disconnect_remote_client(payload[0], payload[1])
                    self._remote_snaps.pop(payload, None)
                    if self._active_remote_key == payload:
                        self._active_remote_key = None
                    self._update_labels_for_lang(self.monitor.language)
                    self._refresh_ui()
                    self._set_toast(msg, severity="warning")
                    return
                if act == "select":
                    if payload is None:
                        self._active_remote_key = None
                        self._remote_warned = False
                        self._update_labels_for_lang(lang)
                        self._refresh_ui()
                        self._set_toast(tr(lang, "cli_view_local"), severity="information")
                        return
                    r_host, r_port = payload
                    self.show_loading(tr(lang, "loading_connecting", host=r_host, port=r_port))
                    cli_match = next(
                        ((ua, tok) for h, p, ua, tok in self.monitor.list_remote_clients() if (h, p) == payload),
                        (False, ""),
                    )

                    def _do_switch() -> tuple[bool, dict[str, Any] | None]:
                        ok_f, _ek, _det, r_snap = fetch_remote_status(
                            r_host, r_port, use_auth=cli_match[0], token=cli_match[1], timeout=1.5
                        )
                        return ok_f, r_snap

                    def _on_switched(res_sw: tuple[bool, dict[str, Any] | None]) -> None:
                        self.hide_loading()
                        ok_f, r_snap = res_sw
                        if ok_f and r_snap is not None:
                            self._remote_snaps[payload] = (True, r_snap)
                        self._active_remote_key = payload
                        self._remote_warned = False
                        self._update_labels_for_lang(self.monitor.language)
                        self._refresh_ui()
                        self._set_toast(tr(self.monitor.language, "cli_view_remote", host=r_host, port=r_port), severity="information")

                    self.run_worker(lambda: self.call_from_thread(_on_switched, _do_switch()), thread=True)
            self.push_screen(ViewPickerModal(self.monitor, self._remote_snaps, self._active_remote_key), _after_view)
        elif action == "f1":
            self.push_screen(HelpModal(lang))
        elif action == "?":
            if self.size.width < 70:
                def _after_menu(choice: str | None) -> None:
                    if choice:
                        self._trigger_action(choice)
                self.push_screen(QuickMenuModal(lang), _after_menu)
            else:
                self.push_screen(HelpModal(lang))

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
        elif key == "f1":
            event.stop()
            self._trigger_action("f1")
        elif key in ("t", "i", "h", "p", "b", "m", "v", "l", "c", "x", "q", "s", "k", "r") or (key == "n" and self._is_portable) or (key == "g" and not self._is_daemon_client):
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
