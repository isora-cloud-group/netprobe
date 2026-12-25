"""Corporate Rich color palette, table box, and semantic styling helpers."""

from __future__ import annotations

import re

from rich.box import Box
from rich.text import Text

from netprobe.models import (
    LATENCY_HIGH_MS,
    LATENCY_WARN_MS,
    TargetState,
    _REASON_KEYS,
    tr,
)

THEME_TEXT = "#d4d4d4"
THEME_MUTED = "#808080"
THEME_BORDER = "#555555"
THEME_ACCENT = "#569cd6"
THEME_OK = "#6a9955"
THEME_WARN = "#cca700"
THEME_ERR = "#f44747"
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


def _status_style(obj: TargetState, lang: str = "en") -> tuple[str, str]:
    if obj.status == "UP":
        label = tr(lang, "status_up_refused" if obj.last_raw == "REFUSED" else "status_up")
        if obj.latency_ms is not None and obj.latency_ms >= LATENCY_WARN_MS:
            return label, f"bold {THEME_WARN}"
        return label, f"bold {THEME_OK}"
    if obj.status == "DOWN":
        raw_reason = obj.detail if obj.detail else "no response"
        reason_key = _REASON_KEYS.get(raw_reason)
        reason = tr(lang, reason_key) if reason_key else raw_reason
        return tr(lang, "status_down", reason=reason), f"bold {THEME_ERR}"
    return tr(lang, "status_starting"), f"bold {THEME_WARN}"


def _latency_style(latency_ms: float | None) -> str:
    if latency_ms is None:
        return THEME_MUTED
    if latency_ms >= LATENCY_HIGH_MS:
        return f"bold {THEME_ERR}"
    if latency_ms >= LATENCY_WARN_MS:
        return f"bold {THEME_WARN}"
    return THEME_TEXT


def _style_hotkeys(raw: str) -> Text:
    out = Text()
    for part in re.split(r"(\[[A-Z]\])", raw):
        if re.fullmatch(r"\[[A-Z]\]", part):
            out.append(part, style=f"bold {THEME_ACCENT}")
        else:
            out.append(part, style=THEME_MUTED)
    return out


