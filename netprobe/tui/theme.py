"""Corporate Rich color palette, table box, and semantic styling helpers."""

from __future__ import annotations

import os
import re

from rich.box import Box
from rich.text import Text
from textual.theme import Theme

from netprobe.models import (
    LATENCY_HIGH_MS,
    LATENCY_WARN_MS,
    TargetState,
    _REASON_KEYS,
    tr,
)

DARK_PALETTE: dict[str, str] = {
    "text": "#e6edf3",
    "muted": "#8b949e",
    "border": "#555555",
    "accent": "#569cd6",
    "ok": "#6a9955",
    "warn": "#cca700",
    "err": "#f44747",
}

LIGHT_PALETTE: dict[str, str] = {
    "text": "#1f2328",
    "muted": "#57606a",
    "border": "#8c959f",
    "accent": "#0969da",
    "ok": "#1a7f37",
    "warn": "#9a6700",
    "err": "#cf222e",
}

NETPROBE_DARK_THEME = Theme(
    name="netprobe-dark",
    primary="#569cd6",
    secondary="#8b949e",
    warning="#cca700",
    error="#f44747",
    success="#6a9955",
    accent="#569cd6",
    foreground="#e6edf3",
    background="#121212",
    surface="#181818",
    panel="#151515",
    dark=True,
    variables={
        "np-fg": "#e6edf3",
        "np-muted": "#8b949e",
        "np-border": "#555555",
        "np-border-subtle": "#333333",
        "np-accent": "#569cd6",
        "np-ok": "#6a9955",
        "np-warn": "#cca700",
        "np-err": "#f44747",
        "np-hover-bg": "#252526",
        "np-focus-bg": "#1f4e7a",
        "np-focus-fg": "#ffffff",
        "np-field-focus-bg": "#1f4e7a",
        "np-field-focus-fg": "#ffffff",
        "np-focus-border": "#79c0ff",
        "np-modal-backdrop": "transparent",
        "np-modal-bg": "#181818",
        "np-modal-bg-alt": "#1e1e1e",
        "np-modal-field-bg": "#141414",
        "np-btn-bg": "#252526",
        "np-btn-hover": "#333333",
        "np-btn-focus": "#2b6cb0",
        "np-btn-danger": "#6b2222",
        "np-btn-danger-hover": "#8f2d2d",
        "np-input-focus": "#1f4e7a",
        "np-alert-down-bg": "#ff3b30",
        "np-alert-down-dim-bg": "#c92a22",
        "np-alert-down-fg": "#000000",
        "np-alert-svc-bg": "#ffcc00",
        "np-alert-svc-dim-bg": "#d4a600",
        "np-alert-svc-fg": "#000000",
        "np-alert-rec-bg": "#1f4d2a",
        "np-alert-rec-fg": "#e6ffe6",
        "np-toggle-on-bg": "#1f4d2a",
        "np-toggle-on-focus-bg": "#2e7d32",
        "np-sel-hi-bg": "#1b3a59",
    },
)

NETPROBE_LIGHT_THEME = Theme(
    name="netprobe-light",
    primary="#0969da",
    secondary="#57606a",
    warning="#9a6700",
    error="#cf222e",
    success="#1a7f37",
    accent="#0969da",
    foreground="#1f2328",
    background="#ffffff",
    surface="#f6f8fa",
    panel="#f6f8fa",
    dark=False,
    variables={
        "np-fg": "#1f2328",
        "np-muted": "#57606a",
        "np-border": "#8c959f",
        "np-border-subtle": "#d0d7de",
        "np-accent": "#0969da",
        "np-ok": "#1a7f37",
        "np-warn": "#9a6700",
        "np-err": "#cf222e",
        "np-hover-bg": "#eaeef2",
        "np-focus-bg": "#0969da",
        "np-focus-fg": "#ffffff",
        "np-field-focus-bg": "#cfe8ff",
        "np-field-focus-fg": "#0b2545",
        "np-focus-border": "#0969da",
        "np-modal-backdrop": "transparent",
        "np-modal-bg": "#ffffff",
        "np-modal-bg-alt": "#f6f8fa",
        "np-modal-field-bg": "#f6f8fa",
        "np-btn-bg": "#eaeef2",
        "np-btn-hover": "#d0d7de",
        "np-btn-focus": "#0550ae",
        "np-btn-danger": "#cf222e",
        "np-btn-danger-hover": "#a40e26",
        "np-input-focus": "#cfe8ff",
        "np-alert-down-bg": "#ff3b30",
        "np-alert-down-dim-bg": "#c92a22",
        "np-alert-down-fg": "#000000",
        "np-alert-svc-bg": "#ffcc00",
        "np-alert-svc-dim-bg": "#d4a600",
        "np-alert-svc-fg": "#000000",
        "np-alert-rec-bg": "#1a7f37",
        "np-alert-rec-fg": "#ffffff",
        "np-toggle-on-bg": "#dafbe1",
        "np-toggle-on-focus-bg": "#1a7f37",
        "np-sel-hi-bg": "#ddf4ff",
    },
)

_ACTIVE_POLARITY = "dark"

THEME_TEXT = DARK_PALETTE["text"]
THEME_MUTED = DARK_PALETTE["muted"]
THEME_BORDER = DARK_PALETTE["border"]
THEME_ACCENT = DARK_PALETTE["accent"]
THEME_OK = DARK_PALETTE["ok"]
THEME_WARN = DARK_PALETTE["warn"]
THEME_ERR = DARK_PALETTE["err"]


def detect_terminal_polarity() -> str:
    """Detect terminal background polarity ('light' or 'dark') with safe fallback to 'dark'."""
    override = os.environ.get("NETPROBE_THEME", "").strip().lower()
    if override in ("light", "dark"):
        return override
    term_bg = os.environ.get("TERM_BACKGROUND", "").strip().lower()
    if term_bg in ("light", "dark"):
        return term_bg
    colorfgbg = os.environ.get("COLORFGBG", "").strip()
    if colorfgbg:
        last_part = colorfgbg.split(";")[-1].strip()
        try:
            bg_idx = int(last_part)
            if bg_idx in (7, 15) or (8 < bg_idx <= 15):
                return "light"
            return "dark"
        except ValueError:
            pass
    return "dark"


def resolve_theme_polarity(mode: str | None = None) -> str:
    """Resolve explicit ('dark'/'light') or 'auto' mode into 'dark' or 'light'."""
    norm = str(mode or "auto").strip().lower()
    if norm in ("dark", "light"):
        return norm
    return detect_terminal_polarity()


def set_active_theme_polarity(polarity: str) -> dict[str, str]:
    """Set the active Rich palette polarity ('dark' or 'light') and refresh module tokens."""
    global _ACTIVE_POLARITY, THEME_TEXT, THEME_MUTED, THEME_BORDER, THEME_ACCENT, THEME_OK, THEME_WARN, THEME_ERR
    _ACTIVE_POLARITY = "light" if str(polarity).strip().lower() == "light" else "dark"
    pal = LIGHT_PALETTE if _ACTIVE_POLARITY == "light" else DARK_PALETTE
    THEME_TEXT = pal["text"]
    THEME_MUTED = pal["muted"]
    THEME_BORDER = pal["border"]
    THEME_ACCENT = pal["accent"]
    THEME_OK = pal["ok"]
    THEME_WARN = pal["warn"]
    THEME_ERR = pal["err"]
    return pal


def get_palette(polarity: str | None = None) -> dict[str, str]:
    """Return the active (or specified) color palette dictionary."""
    pol = polarity if polarity in ("dark", "light") else _ACTIVE_POLARITY
    return LIGHT_PALETTE if pol == "light" else DARK_PALETTE


def theme_color(key: str) -> str:
    """Return a semantic color hex string for the active theme polarity."""
    return get_palette()[key]
SPARK_BLOCKS = "▁▂▃▄▅▆▇"
_TABLE_BOX = Box(
    "┌──┐\n"
    "│  │\n"
    "├──┤\n"
    "│  │\n"
    "├──┤\n"
    "├──┤\n"
    "│  │\n"
    "└──┘\n"
)


def _status_style(
    obj: TargetState,
    lang: str = "en",
    profile: dict[str, float | int] | None = None,
) -> tuple[str, str]:
    pal = get_palette()
    if obj.status == "UP":
        label = tr(lang, "status_up_refused" if obj.last_raw == "REFUSED" else "status_up")
        warn_ms = float(
            (profile["dns_warn_ms"] if obj.group == "dns" else profile["tcp_warn_ms"])
            if profile
            else LATENCY_WARN_MS
        )
        if obj.latency_ms is not None and obj.latency_ms >= warn_ms:
            return label, f"bold {pal['warn']}"
        return label, f"bold {pal['ok']}"
    if obj.status == "DOWN":
        raw_reason = obj.detail if obj.detail else "no response"
        reason_key = _REASON_KEYS.get(raw_reason)
        reason = tr(lang, reason_key) if reason_key else raw_reason
        return tr(lang, "status_down", reason=reason), f"bold {pal['err']}"
    return tr(lang, "status_starting"), f"bold {pal['warn']}"


def _latency_style(
    latency_ms: float | None,
    is_dns: bool = False,
    profile: dict[str, float | int] | None = None,
) -> str:
    pal = get_palette()
    if latency_ms is None:
        return pal["muted"]
    warn_ms = float((profile["dns_warn_ms"] if is_dns else profile["tcp_warn_ms"]) if profile else LATENCY_WARN_MS)
    high_ms = float(profile["tcp_high_ms"] if profile else LATENCY_HIGH_MS)
    if latency_ms >= high_ms:
        return f"bold {pal['err']}"
    if latency_ms >= warn_ms:
        return f"bold {pal['warn']}"
    return pal["text"]


def _style_hotkeys(raw: str) -> Text:
    pal = get_palette()
    out = Text()
    for part in re.split(r"(\[[A-Z]\])", raw):
        if re.fullmatch(r"\[[A-Z]\]", part):
            out.append(part, style=f"bold {pal['accent']}")
        else:
            out.append(part, style=pal["muted"])
    return out


