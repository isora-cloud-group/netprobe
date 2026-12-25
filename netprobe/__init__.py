# Copyright 2026 Sandra Gabriela Puerto Torres
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""netprobe — Modular network continuity probe package."""

from __future__ import annotations

from typing import Any

from netprobe.audio import AudioEngine, is_audio_available, play_tone
from netprobe.audit import (
    collect_bundle_inventory,
    collect_frozen_modules,
    compute_sha256,
    disassemble_code_recursive,
    emit_windows_version_info,
    get_package_dir,
    run_audit,
    run_decompile,
    verify_package_parity,
    verify_source_parity,
)
from netprobe.cli import main
from netprobe.core.engine import ContinuityMonitor
from netprobe.core.interfaces import discover_network_interfaces, resolve_configured_interfaces
from netprobe.core.logging_csv import OutageLogger, load_config, save_config
from netprobe.core.probes import check_dns, check_icmp, check_tcp, detect_default_gateway, run_check
from netprobe.models import (
    APP_NAME,
    AUTHOR,
    BUNDLED_AUDIT_FILES,
    CONFIG_FILENAME,
    CSV_HEADERS,
    DEFAULT_CONFIG,
    DEFAULT_REFERENCES,
    EVENT_PRIORITY,
    FLASH_DURATION_S,
    LANGUAGE_LABELS,
    LATENCY_HIGH_MS,
    LATENCY_WARN_MS,
    LICENSE_ID,
    LOG_FILENAME,
    MAX_LOG_BYTES,
    ORGANIZATION,
    SUPPORTED_LANGUAGES,
    TONES,
    TRANSLATIONS,
    VERSION,
    CheckResult,
    InterfaceContext,
    NetworkInterface,
    TargetState,
    UIState,
    detect_system_language,
    format_duration,
    get_base_dir,
    get_bundle_dir,
    parse_host_port,
    resolve_language,
    tr,
    validate_host,
    validate_port,
)

__version__ = VERSION

_TUI_EXPORTS = frozenset({
    "SPARK_BLOCKS",
    "THEME_ACCENT",
    "THEME_BORDER",
    "THEME_ERR",
    "THEME_MUTED",
    "THEME_OK",
    "THEME_TEXT",
    "THEME_WARN",
    "KeyReader",
    "_build_interface_selector",
    "_print_interfaces_table",
    "_status_style",
    "build_view",
    "handle_keypress",
    "print_once_view",
    "render_shell",
    "run_tui",
})


def __getattr__(name: str) -> Any:
    """Lazily expose Rich TUI symbols so importing core/models/audio never loads rich."""
    if name in _TUI_EXPORTS:
        from netprobe import tui as _tui

        if hasattr(_tui, name):
            return getattr(_tui, name)
        from netprobe.tui import widgets as _widgets

        return getattr(_widgets, name)
    raise AttributeError(f"module 'netprobe' has no attribute {name!r}")
