"""JSON configuration persistence and rotating CSV outage logger (zero rich imports)."""

from __future__ import annotations

import copy
import csv
import json
import os
import tempfile
import threading
from collections import deque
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
    raw_ifaces = item.get("interfaces", [])
    if isinstance(raw_ifaces, list):
        entry["interfaces"] = [str(x).strip() for x in raw_ifaces if isinstance(x, str) and x.strip()]
    else:
        warnings.append(f"'interfaces' invalid for '{name}' (expected list); using all interfaces.")
        entry["interfaces"] = []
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
    """Persist config.json atomically (mkstemp + 0600 on POSIX + os.replace)."""
    tmp_path: Path | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        data = (json.dumps(config, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        if os.name != "nt":
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, path)
        if os.name != "nt":
            try:
                if not os.path.islink(path):
                    os.chmod(path, 0o600)
            except OSError:
                pass
        return None
    except OSError as exc:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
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

    for bool_key in ("audio_enabled", "visual_mode", "check_dns_resolution", "detect_gateway", "vpn_mode"):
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

    if "interface_alerts" in raw:
        raw_alerts = raw["interface_alerts"]
        if isinstance(raw_alerts, dict):
            cfg["interface_alerts"] = {
                str(k).strip(): bool(v)
                for k, v in raw_alerts.items()
                if isinstance(k, str) and k.strip() and isinstance(v, bool)
            }
        else:
            warnings.append("Field 'interface_alerts' invalid (expected object); using defaults.")

    for prof_key in ("dns_warn_ms", "tcp_warn_ms", "tcp_high_ms", "loss_warn_pct", "loss_fail_pct"):
        if prof_key in raw:
            val = raw[prof_key]
            if isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
                cfg[prof_key] = float(val)
            else:
                warnings.append(f"Field '{prof_key}' invalid ({val!r}); using profile default.")

    raw_rem_cli = raw.get("remote_client")
    if isinstance(raw_rem_cli, dict):
        base = cfg["remote_client"]
        if isinstance(raw_rem_cli.get("enabled"), bool):
            base["enabled"] = raw_rem_cli["enabled"]
        if isinstance(raw_rem_cli.get("host"), str):
            base["host"] = raw_rem_cli["host"].strip()
        port_v = raw_rem_cli.get("port")
        if isinstance(port_v, int) and not isinstance(port_v, bool) and 1 <= port_v <= 65535:
            base["port"] = port_v
        if isinstance(raw_rem_cli.get("use_auth"), bool):
            base["use_auth"] = raw_rem_cli["use_auth"]
        if isinstance(raw_rem_cli.get("remember"), bool):
            base["remember"] = raw_rem_cli["remember"]
        if isinstance(raw_rem_cli.get("name"), str):
            base["name"] = raw_rem_cli["name"].strip()
        if isinstance(raw_rem_cli.get("token_enc"), str):
            base["token_enc"] = raw_rem_cli["token_enc"].strip()

    seen_srv_ids: set[str] = set()
    raw_servers = raw.get("remote_servers")
    if isinstance(raw_servers, list):
        for item in raw_servers:
            if not isinstance(item, dict):
                continue
            shost = str(item.get("host", "")).strip()
            sport = item.get("port")
            if not shost or shost in ("0.0.0.0", "::") or not isinstance(sport, int) or isinstance(sport, bool) or not (1 <= sport <= 65535):
                continue
            sid = str(item.get("id") or f"{shost}:{sport}").strip()
            if sid in seen_srv_ids:
                continue
            seen_srv_ids.add(sid)
            cfg["remote_servers"].append({
                "id": sid,
                "name": str(item.get("name") or shost).strip() or shost,
                "host": shost,
                "port": sport,
                "use_auth": bool(item.get("use_auth", True)),
                "token_enc": str(item.get("token_enc", "")).strip(),
                "enabled": bool(item.get("enabled", False)),
            })

    # Transparent migration from legacy single-server `remote_server` object
    raw_legacy_srv = raw.get("remote_server")
    if isinstance(raw_legacy_srv, dict) and not isinstance(raw_servers, list):
        lhost = str(raw_legacy_srv.get("host", "")).strip()
        lport = raw_legacy_srv.get("port")
        lenabled = bool(raw_legacy_srv.get("enabled", False))
        ltok = str(raw_legacy_srv.get("token_enc", "")).strip()
        if (
            lhost
            and lhost not in ("0.0.0.0", "::")
            and isinstance(lport, int)
            and not isinstance(lport, bool)
            and 1 <= lport <= 65535
            and (lenabled or ltok or lhost != "127.0.0.1" or lport != 8787)
        ):
            lsid = f"{lhost}:{lport}"
            if lsid not in seen_srv_ids:
                cfg["remote_servers"].append({
                    "id": lsid,
                    "name": lhost,
                    "host": lhost,
                    "port": lport,
                    "use_auth": bool(raw_legacy_srv.get("use_auth", True)),
                    "token_enc": ltok,
                    "enabled": lenabled,
                })

    exec_mode = raw.get("execution_mode")
    if exec_mode in ("server", "client"):
        cfg["execution_mode"] = exec_mode
    elif any(bool(s.get("enabled")) for s in cfg["remote_servers"]):
        cfg["execution_mode"] = "server"

    raw_clients = raw.get("remote_clients")
    if isinstance(raw_clients, list):
        clean_clients: list[dict[str, Any]] = []
        for item in raw_clients:
            if not isinstance(item, dict):
                continue
            h = str(item.get("host", "")).strip()
            p = item.get("port", 8787)
            if h and isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535:
                clean_clients.append({
                    "host": h,
                    "port": p,
                    "name": str(item.get("name", "")).strip(),
                    "use_auth": bool(item.get("use_auth", True)),
                    "remember": bool(item.get("remember", bool(str(item.get("token_enc", "")).strip()))),
                    "token_enc": str(item.get("token_enc", "")).strip(),
                })
        cfg["remote_clients"] = clean_clients
    elif cfg["remote_client"].get("enabled") and cfg["remote_client"].get("host"):
        cfg["remote_clients"] = [{
            "host": cfg["remote_client"]["host"],
            "port": cfg["remote_client"]["port"],
            "name": str(cfg["remote_client"].get("name", "")).strip(),
            "use_auth": cfg["remote_client"]["use_auth"],
            "remember": bool(cfg["remote_client"].get("remember", bool(cfg["remote_client"]["token_enc"]))),
            "token_enc": cfg["remote_client"]["token_enc"],
        }]

    return cfg, warnings




class OutageLogger:
    """CSV outage log with size-based rotation and abrupt-shutdown detection."""

    def __init__(
        self,
        path: Path,
        max_bytes: int = MAX_LOG_BYTES,
        now_fn: Callable[[], datetime] = datetime.now,
        mode_fn: Callable[[], str] | None = None,
    ) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self._now_fn = now_fn
        self._mode_fn: Callable[[], str] = mode_fn or (lambda: "Directa")
        self._lock = threading.Lock()
        self.write_error: str | None = None

    def _timestamp_and_tz(self) -> tuple[str, str]:
        dt = self._now_fn()
        if dt.tzinfo is None:
            dt = dt.astimezone()
        offset = dt.utcoffset()
        if offset is None:
            tz_label = "UTC+00:00"
        else:
            total_mins = int(offset.total_seconds() // 60)
            sign = "+" if total_mins >= 0 else "-"
            hh, mm = divmod(abs(total_mins), 60)
            tz_label = f"UTC{sign}{hh:02d}:{mm:02d}"
        return dt.isoformat(timespec="seconds"), tz_label

    def _rotate_if_needed(self) -> None:
        if self.path.exists() and self.path.stat().st_size >= self.max_bytes:
            backup = self.path.with_name(f"{self.path.name}.1")
            os.replace(self.path, backup)

    def _migrate_header_if_needed(self) -> None:
        """Migrate legacy 4-col, 6-col, or 7-col outages.csv to the 10-col header cleanly."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return
        with self.path.open("r", newline="", encoding="utf-8", errors="replace") as rfh:
            all_rows = list(csv.reader(rfh))
        if not all_rows:
            return
        header = [c.strip() for c in all_rows[0]]
        if header == CSV_HEADERS:
            return
        migrated: list[list[str]] = [CSV_HEADERS]
        for row in all_rows:
            if not row or row[0] == "timestamp":
                continue
            if len(row) >= 12:
                migrated.append(row[:12])
            elif len(row) >= 10:
                migrated.append(row[:3] + ["—", "—"] + row[3:10])
            elif len(row) >= 7:
                migrated.append([row[0], row[1] or "—", row[2] or "SYSTEM", "—", "—", row[3] or "—", row[5], "", "", "", row[4], row[6]])
            elif len(row) >= 6:
                migrated.append([row[0], row[1] or "—", row[2] or "SYSTEM", "—", "—", "—", row[4], "", "", "", row[3], row[5]])
            elif len(row) >= 4:
                migrated.append([row[0], "—", "SYSTEM", "—", "—", "—", row[2], "", "", "", row[1], row[3]])
        tmp_path = self.path.with_name(f"{self.path.name}.{os.getpid()}.tmp")
        try:
            with tmp_path.open("w", newline="", encoding="utf-8") as wfh:
                csv.writer(wfh).writerows(migrated)
            os.replace(tmp_path, self.path)
        except OSError:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            raise

    def _write_row(
        self,
        event: str,
        target: str,
        duration_s: str | float = "",
        interface: str = "SYSTEM",
        mode: str | None = None,
        protocol: str = "",
        host: str = "",
        port: str = "",
        source_ip: str = "",
        source_mac: str = "",
    ) -> None:
        self._rotate_if_needed()
        self._migrate_header_if_needed()
        is_new = not self.path.exists() or self.path.stat().st_size == 0
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            if is_new:
                writer.writerow(CSV_HEADERS)
            ts_iso, tz_label = self._timestamp_and_tz()
            dur = f"{duration_s:.1f}" if isinstance(duration_s, (int, float)) else duration_s
            eff_mode = (mode or self._mode_fn() or "Directa").strip()
            eff_iface = (interface or "SYSTEM").strip()
            eff_src_ip = (source_ip or "—").strip()
            eff_src_mac = (source_mac or "—").strip()
            writer.writerow([
                ts_iso, tz_label, eff_iface, eff_src_ip, eff_src_mac,
                eff_mode, target, protocol, host, port, event, dur,
            ])

    def _open_outages(self) -> list[tuple[str, str]]:
        if not self.path.exists():
            return []
        open_items: dict[tuple[str, str], tuple[str, str]] = {}
        with self.path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
            for row in csv.reader(fh):
                if len(row) >= 12:
                    iface, tgt, ev = row[2].strip(), row[6].strip(), row[10].strip()
                elif len(row) >= 10:
                    iface, tgt, ev = row[2].strip(), row[4].strip(), row[8].strip()
                elif len(row) >= 7:
                    iface, ev, tgt = row[2].strip(), row[4].strip(), row[5].strip()
                elif len(row) >= 6:
                    iface, ev, tgt = row[2].strip(), row[3].strip(), row[4].strip()
                elif len(row) >= 3:
                    iface, ev, tgt = "SYSTEM", row[1].strip(), row[2].strip()
                else:
                    continue
                if ev == "INTERNET_DOWN":
                    open_items[("INTERNET", tgt)] = (tgt, iface)
                elif ev == "INTERNET_RECOVERED":
                    open_items.pop(("INTERNET", tgt), None)
                elif ev == "SITE_DOWN":
                    open_items[("SITE", tgt)] = (tgt, iface)
                elif ev == "SITE_RECOVERED":
                    open_items.pop(("SITE", tgt), None)
                elif ev == "DNS_FAILURE":
                    open_items[("DNS", tgt)] = (tgt, iface)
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
                for tgt, iface in self._open_outages():
                    self._write_row("INTERRUPTED", tgt, "unknown", interface=iface)
                self._write_row("PROGRAM_START", "SYSTEM", "", interface="SYSTEM")
                self.write_error = None
            except OSError as exc:
                self.write_error = f"Cannot write {self.path.name}: {exc}"
            return self.write_error

    def reset_log(self) -> str | None:
        """Delete outages.csv (and rotated .1) and start a fresh log."""
        with self._lock:
            try:
                for p in (self.path, self.path.with_name(f"{self.path.name}.1")):
                    if p.exists():
                        p.unlink()
                self._write_row("CONFIG_RESET", "SYSTEM", "", interface="SYSTEM")
                self.write_error = None
            except OSError as exc:
                self.write_error = f"Cannot reset {self.path.name}: {exc}"
            return self.write_error

    def archive_and_clear(self) -> tuple[bool, str | None, str | None]:
        """Archive outages.csv to outages_<start>_a_<end>.csv and create a clean header-only file."""
        with self._lock:
            try:
                if not self.path.exists():
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                    with self.path.open("w", newline="", encoding="utf-8") as fh:
                        csv.writer(fh).writerow(CSV_HEADERS)
                    self.write_error = None
                    return False, None, None

                with self.path.open("r", newline="", encoding="utf-8", errors="replace") as rfh:
                    all_rows = list(csv.reader(rfh))
                data_rows = [r for r in all_rows if r and r[0] != "timestamp"]
                if not data_rows:
                    self.write_error = None
                    return False, None, None

                parsed_dts: list[datetime] = []
                for r in data_rows:
                    ts_raw = r[0].strip()
                    try:
                        parsed_dts.append(datetime.fromisoformat(ts_raw))
                    except ValueError:
                        continue

                if parsed_dts:
                    min_dt = min(parsed_dts)
                    max_dt = max(parsed_dts)
                    if min_dt.date() == max_dt.date():
                        start_lbl = min_dt.strftime("%Y-%m-%d_%H-%M")
                        end_lbl = max_dt.strftime("%Y-%m-%d_%H-%M")
                    else:
                        start_lbl = min_dt.strftime("%Y-%m-%d")
                        end_lbl = max_dt.strftime("%Y-%m-%d")
                else:
                    today_lbl = self._now_fn().strftime("%Y-%m-%d_%H-%M")
                    start_lbl, end_lbl = today_lbl, today_lbl

                stem = f"outages_{start_lbl}_a_{end_lbl}"
                arc_path = self.path.with_name(f"{stem}.csv")
                suffix = 2
                while arc_path.exists():
                    arc_path = self.path.with_name(f"{stem}_{suffix}.csv")
                    suffix += 1

                os.replace(self.path, arc_path)
                with self.path.open("w", newline="", encoding="utf-8") as wfh:
                    csv.writer(wfh).writerow(CSV_HEADERS)
                self.write_error = None
                return True, arc_path.name, None
            except OSError as exc:
                self.write_error = f"Cannot archive {self.path.name}: {exc}"
                return False, None, self.write_error

    def record(
        self,
        event: str,
        target: str,
        duration_s: str | float = "",
        interface: str = "SYSTEM",
        mode: str | None = None,
        protocol: str = "",
        host: str = "",
        port: str = "",
        source_ip: str = "",
        source_mac: str = "",
    ) -> str | None:
        """Append a single event row to outages.csv."""
        return self.record_many([(event, target, duration_s, interface, mode, protocol, host, port, source_ip, source_mac)])

    def record_many(
        self,
        entries: list[tuple[Any, ...]],
    ) -> str | None:
        """Append multiple event rows atomically in a single file open."""
        if not entries:
            return None
        with self._lock:
            try:
                self._rotate_if_needed()
                self._migrate_header_if_needed()
                is_new = not self.path.exists() or self.path.stat().st_size == 0
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", newline="", encoding="utf-8") as fh:
                    writer = csv.writer(fh)
                    if is_new:
                        writer.writerow(CSV_HEADERS)
                    ts_iso, tz_label = self._timestamp_and_tz()
                    for item in entries:
                        event, target, duration_s, interface, mode = item[:5]
                        protocol = item[5] if len(item) > 5 else ""
                        host = item[6] if len(item) > 6 else ""
                        port = item[7] if len(item) > 7 else ""
                        src_ip = (item[8] if len(item) > 8 else "") or "—"
                        src_mac = (item[9] if len(item) > 9 else "") or "—"
                        dur = f"{duration_s:.1f}" if isinstance(duration_s, (int, float)) else duration_s
                        eff_mode = (mode or self._mode_fn() or "Directa").strip()
                        eff_iface = (interface or "SYSTEM").strip()
                        writer.writerow([
                            ts_iso, tz_label, eff_iface, src_ip, src_mac,
                            eff_mode, target, protocol, host, port, event, dur,
                        ])
                self.write_error = None
            except OSError as exc:
                self.write_error = f"Error writing {self.path.name}: {exc}"
            return self.write_error

    def count_history(self) -> int:
        """Count total non-header log entries across rotated and active CSV files."""
        total = 0
        paths = [self.path.with_name(f"{self.path.name}.1"), self.path]
        with self._lock:
            for p in paths:
                if not p.is_file():
                    continue
                try:
                    with p.open("r", encoding="utf-8", errors="replace") as fh:
                        for line in fh:
                            stripped = line.strip()
                            if not stripped or stripped.startswith("timestamp,"):
                                continue
                            total += 1
                except OSError:
                    continue
        return total

    def read_history(self, limit: int | None = 500) -> list[dict[str, str]]:
        """Read outage log entries (newest first). Defaults to the latest 500 entries."""
        tail: deque[dict[str, str]] | list[dict[str, str]] = (
            deque(maxlen=limit) if (limit is not None and limit > 0) else []
        )
        paths = [self.path.with_name(f"{self.path.name}.1"), self.path]
        with self._lock:
            for p in paths:
                if not p.is_file():
                    continue
                try:
                    with p.open("r", newline="", encoding="utf-8", errors="replace") as fh:
                        for row in csv.reader(fh):
                            if not row or row[0] == "timestamp":
                                continue
                            if len(row) >= 12:
                                tail.append({
                                    "timestamp": row[0],
                                    "tz": row[1] or "—",
                                    "interface": row[2] or "—",
                                    "source_ip": row[3] or "—",
                                    "source_mac": row[4] or "—",
                                    "mode": row[5] or "—",
                                    "target": row[6] or "—",
                                    "protocol": row[7] or "—",
                                    "host": row[8] or "—",
                                    "port": row[9] or "—",
                                    "event": row[10],
                                    "duration_s": row[11],
                                })
                            elif len(row) >= 10:
                                tail.append({
                                    "timestamp": row[0],
                                    "tz": row[1] or "—",
                                    "interface": row[2] or "—",
                                    "source_ip": "—",
                                    "source_mac": "—",
                                    "mode": row[3] or "—",
                                    "target": row[4] or "—",
                                    "protocol": row[5] or "—",
                                    "host": row[6] or "—",
                                    "port": row[7] or "—",
                                    "event": row[8],
                                    "duration_s": row[9],
                                })
                            elif len(row) >= 7:
                                tail.append({
                                    "timestamp": row[0],
                                    "tz": row[1] or "—",
                                    "interface": row[2] or "—",
                                    "source_ip": "—",
                                    "source_mac": "—",
                                    "mode": row[3] or "—",
                                    "target": row[5] or "—",
                                    "protocol": "—",
                                    "host": "—",
                                    "port": "—",
                                    "event": row[4],
                                    "duration_s": row[6],
                                })
                            elif len(row) >= 6:
                                tail.append({
                                    "timestamp": row[0],
                                    "tz": row[1] or "—",
                                    "interface": row[2] or "—",
                                    "source_ip": "—",
                                    "source_mac": "—",
                                    "mode": "—",
                                    "target": row[4] or "—",
                                    "protocol": "—",
                                    "host": "—",
                                    "port": "—",
                                    "event": row[3],
                                    "duration_s": row[5],
                                })
                            elif len(row) >= 4:
                                tail.append({
                                    "timestamp": row[0],
                                    "tz": "—",
                                    "interface": "SYSTEM",
                                    "source_ip": "—",
                                    "source_mac": "—",
                                    "mode": "—",
                                    "target": row[2] or "—",
                                    "protocol": "—",
                                    "host": "—",
                                    "port": "—",
                                    "event": row[1],
                                    "duration_s": row[3],
                                })
                except OSError:
                    continue
        rows = list(tail)
        rows.reverse()
        return rows


