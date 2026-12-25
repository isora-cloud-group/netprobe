"""JSON configuration persistence and rotating CSV outage logger (zero rich imports)."""

from __future__ import annotations

import copy
import csv
import json
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from netprobe.models import (
    CSV_HEADERS,
    DEFAULT_CONFIG,
    DEFAULT_REFERENCES,
    MAX_LOG_BYTES,
    validate_host,
    validate_port,
)

def _validate_target_dict(item: Any, is_custom: bool, warnings: list[str], idx: int) -> dict[str, Any] | None:
    """Validate a single reference or custom target entry from config.json."""
    section = "custom_sites" if is_custom else "internet_references"
    if not isinstance(item, dict):
        warnings.append(f"Entry #{idx + 1} in '{section}' is invalid (expected object); skipped.")
        return None
    host = str(item.get("host", "")).strip()
    if not validate_host(host):
        warnings.append(f"Invalid host in '{section}[{idx}]': '{host}'; skipped.")
        return None
    method = str(item.get("method", "tcp")).strip().lower()
    if method not in ("tcp", "icmp"):
        warnings.append(f"Invalid method for '{host}' ('{method}'); using 'tcp'.")
        method = "tcp"
    port = item.get("port", 443)
    if not validate_port(port):
        warnings.append(f"Invalid port for '{host}' ({port!r}); using 443.")
        port = 443
    name = str(item.get("name", "")).strip() or host
    entry: dict[str, Any] = {"name": name, "host": host, "method": method, "port": port}
    if is_custom:
        mute = item.get("mute_when_internet_down", True)
        if not isinstance(mute, bool):
            warnings.append(f"'mute_when_internet_down' invalid for '{name}'; using true.")
            mute = True
        entry["mute_when_internet_down"] = mute
    return entry


def _read_number(
    raw: dict[str, Any],
    key: str,
    default: float | int,
    minimum: float,
    warnings: list[str],
    is_int: bool = False,
) -> Any:
    """Read and bounds-check a numeric config field, falling back with a warning."""
    if key not in raw:
        return default
    val = raw[key]
    valid_type = isinstance(val, int) and not isinstance(val, bool) if is_int else isinstance(val, (int, float)) and not isinstance(val, bool)
    if not valid_type or val < minimum:
        warnings.append(f"Field '{key}' invalid in config.json ({val!r}); using {default}.")
        return default
    return val


def save_config(path: Path, config: dict[str, Any]) -> str | None:
    """Persist config.json and return None on success or an error message."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return None
    except OSError as exc:
        return f"Could not save {path.name}: {exc}"


def load_config(path: Path) -> tuple[dict[str, Any], list[str]]:
    """Load and validate config.json safely without crashing on corrupt input."""
    warnings: list[str] = []
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if not path.exists():
        err = save_config(path, cfg)
        if err:
            warnings.append(err)
        return cfg, warnings
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        warnings.append(f"config.json is corrupt or unreadable ({exc}); using defaults.")
        return cfg, warnings
    if not isinstance(raw, dict):
        warnings.append("config.json must contain a JSON object; using defaults.")
        return cfg, warnings

    cfg["interval_s"] = _read_number(raw, "interval_s", cfg["interval_s"], 0.5, warnings)
    cfg["timeout_s"] = _read_number(raw, "timeout_s", cfg["timeout_s"], 0.2, warnings)
    cfg["failures_to_down"] = _read_number(raw, "failures_to_down", cfg["failures_to_down"], 1, warnings, is_int=True)
    cfg["successes_to_up"] = _read_number(raw, "successes_to_up", cfg["successes_to_up"], 1, warnings, is_int=True)
    cfg["continuity_pulse_s"] = _read_number(raw, "continuity_pulse_s", cfg["continuity_pulse_s"], 1.0, warnings)

    alarm_mode = raw.get("alarm_mode", cfg["alarm_mode"])
    if alarm_mode not in ("continuity", "events"):
        warnings.append(f"Field 'alarm_mode' invalid ({alarm_mode!r}); using 'continuity'.")
        alarm_mode = "continuity"
    cfg["alarm_mode"] = alarm_mode

    if "language" in raw:
        lang_val = raw["language"]
        if isinstance(lang_val, str):
            norm_lang = lang_val.strip().lower()
            if norm_lang == "auto":
                cfg["language"] = "auto"
            elif norm_lang.startswith("es"):
                cfg["language"] = "es"
            elif norm_lang.startswith("en"):
                cfg["language"] = "en"
            else:
                warnings.append(f"Field 'language' invalid ({lang_val!r}); using 'auto'.")
        else:
            warnings.append(f"Field 'language' invalid ({lang_val!r}); using 'auto'.")

    for bool_key in ("audio_enabled", "visual_mode", "check_dns_resolution", "detect_gateway"):
        if bool_key in raw:
            if isinstance(raw[bool_key], bool):
                cfg[bool_key] = raw[bool_key]
            else:
                warnings.append(f"Field '{bool_key}' invalid ({raw[bool_key]!r}); using {cfg[bool_key]}.")

    if "dns_test_hostname" in raw:
        hostname = raw["dns_test_hostname"]
        if isinstance(hostname, str) and validate_host(hostname):
            cfg["dns_test_hostname"] = hostname.strip()
        else:
            warnings.append(f"Field 'dns_test_hostname' invalid ({hostname!r}); using '{cfg['dns_test_hostname']}'.")

    if "dns_server" in raw:
        dns_srv = raw["dns_server"]
        if isinstance(dns_srv, str):
            cleaned_srv = dns_srv.strip()
            if not cleaned_srv or validate_host(cleaned_srv):
                cfg["dns_server"] = cleaned_srv
            else:
                warnings.append(f"Field 'dns_server' invalid ({dns_srv!r}); using OS/adapter default.")
        else:
            warnings.append(f"Field 'dns_server' invalid ({dns_srv!r}); using OS/adapter default.")

    if "internet_references" in raw:
        raw_refs = raw["internet_references"]
        if isinstance(raw_refs, list):
            refs = [r for i, it in enumerate(raw_refs) if (r := _validate_target_dict(it, False, warnings, i))]
            if not refs:
                warnings.append("'internet_references' is empty; restoring the 3 default targets.")
                cfg["internet_references"] = copy.deepcopy(DEFAULT_REFERENCES)
            else:
                cfg["internet_references"] = refs
        else:
            warnings.append("Field 'internet_references' invalid (expected list); using defaults.")

    if len(cfg["internet_references"]) < 2:
        warnings.append("Warning: 'internet_references' has fewer than 2 targets; at least 2 are recommended.")

    if "custom_sites" in raw:
        raw_sites = raw["custom_sites"]
        if isinstance(raw_sites, list):
            cfg["custom_sites"] = [s for i, it in enumerate(raw_sites) if (s := _validate_target_dict(it, True, warnings, i))]
        else:
            warnings.append("Field 'custom_sites' invalid (expected list); using empty list.")

    if "interfaces" in raw:
        raw_ifaces = raw["interfaces"]
        if isinstance(raw_ifaces, list):
            cleaned_ifaces: list[str] = []
            for idx, item in enumerate(raw_ifaces):
                if isinstance(item, str) and item.strip():
                    cleaned_ifaces.append(item.strip())
                else:
                    warnings.append(f"Entry #{idx + 1} in 'interfaces' invalid ({item!r}); skipped.")
            cfg["interfaces"] = cleaned_ifaces
        else:
            warnings.append("Field 'interfaces' invalid (expected list); using OS default routing.")

    return cfg, warnings




class OutageLogger:
    """CSV outage log with size-based rotation and abrupt-shutdown detection."""

    def __init__(
        self,
        path: Path,
        max_bytes: int = MAX_LOG_BYTES,
        now_fn: Callable[[], datetime] = datetime.now,
    ) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self._now_fn = now_fn
        self._lock = threading.Lock()
        self.write_error: str | None = None

    def _timestamp(self) -> str:
        return self._now_fn().strftime("%Y-%m-%d %H:%M:%S")

    def _rotate_if_needed(self) -> None:
        if self.path.exists() and self.path.stat().st_size >= self.max_bytes:
            backup = self.path.with_name(f"{self.path.name}.1")
            os.replace(self.path, backup)

    def _write_row(self, event: str, target: str, duration_s: str | float = "") -> None:
        self._rotate_if_needed()
        is_new = not self.path.exists() or self.path.stat().st_size == 0
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            if is_new:
                writer.writerow(CSV_HEADERS)
            dur = f"{duration_s:.1f}" if isinstance(duration_s, (int, float)) else duration_s
            writer.writerow([self._timestamp(), event, target, dur])

    def _open_outages(self) -> list[str]:
        if not self.path.exists():
            return []
        open_items: dict[tuple[str, str], str] = {}
        with self.path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
            for row in csv.reader(fh):
                if len(row) < 3:
                    continue
                ev, tgt = row[1].strip(), row[2].strip()
                if ev == "INTERNET_DOWN":
                    open_items[("INTERNET", tgt)] = tgt
                elif ev == "INTERNET_RECOVERED":
                    open_items.pop(("INTERNET", tgt), None)
                elif ev == "SITE_DOWN":
                    open_items[("SITE", tgt)] = tgt
                elif ev == "SITE_RECOVERED":
                    open_items.pop(("SITE", tgt), None)
                elif ev == "DNS_FAILURE":
                    open_items[("DNS", tgt)] = tgt
                elif ev == "DNS_RECOVERED":
                    open_items.pop(("DNS", tgt), None)
                elif ev == "INTERRUPTED":
                    for key in [k for k in open_items if k[1] == tgt]:
                        open_items.pop(key, None)
        return list(open_items.values())

    def initialize(self) -> str | None:
        """Close any dangling outage with INTERRUPTED and append PROGRAM_START."""
        with self._lock:
            try:
                for tgt in self._open_outages():
                    self._write_row("INTERRUPTED", tgt, "unknown")
                self._write_row("PROGRAM_START", "SYSTEM", "")
                self.write_error = None
            except OSError as exc:
                self.write_error = f"Cannot write {self.path.name}: {exc}"
            return self.write_error

    def record(self, event: str, target: str, duration_s: str | float = "") -> str | None:
        """Append a single event row to outages.csv."""
        with self._lock:
            try:
                self._write_row(event, target, duration_s)
                self.write_error = None
            except OSError as exc:
                self.write_error = f"Error writing {self.path.name}: {exc}"
            return self.write_error


