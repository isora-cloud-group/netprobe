"""Rich terminal user interface for netprobe."""

from __future__ import annotations

from netprobe.tui.app import KeyReader, handle_keypress, run_tui
from netprobe.tui.textual_app import NetprobeApp
from netprobe.tui.theme import (
    SPARK_BLOCKS,
    THEME_ACCENT,
    THEME_BORDER,
    THEME_ERR,
    THEME_MUTED,
    THEME_OK,
    THEME_TEXT,
    THEME_WARN,
    _status_style,
)
from netprobe.tui.widgets import (
    _build_interface_selector,
    _print_interfaces_table,
    build_view,
    print_once_view,
)

__all__ = [
    "KeyReader",
    "NetprobeApp",
    "SPARK_BLOCKS",
    "THEME_ACCENT",
    "THEME_BORDER",
    "THEME_ERR",
    "THEME_MUTED",
    "THEME_OK",
    "THEME_TEXT",
    "THEME_WARN",
    "_build_interface_selector",
    "_print_interfaces_table",
    "_status_style",
    "build_view",
    "handle_keypress",
    "print_once_view",
    "run_tui",
]
