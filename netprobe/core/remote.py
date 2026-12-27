"""Remote HTTP/JSON status server, client poller, and encrypted token storage (zero rich/textual imports)."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from netprobe.core.crypto import (
    ReplayGuard,
    TransitAuthError,
    TransitReplayError,
    decrypt_token_strict,
    decrypt_transit_payload,
    decrypt_transit_payload_with_jti,
    delete_keyring_token,
    encrypt_token_v2,
    encrypt_transit_payload,
    ensure_local_key,
)
from netprobe.models import VERSION, TargetState, validate_host, validate_port


_MAX_HTTP_BODY = 2 * 1024 * 1024
_MAX_REQ_BODY = 64 * 1024
_CLIENT_REPLAY_GUARD = ReplayGuard()
_AUTH_FAIL_LOG_INTERVAL_S = 5.0


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTP redirect handler that blocks redirects to prevent SSRF or token leakage."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        """Reject any HTTP redirect response by returning None.

        Args:
            req: Original outgoing urllib request.
            fp: File-like response body.
            code: HTTP redirect status code (3xx).
            msg: HTTP status reason phrase.
            headers: Response headers mapping.
            newurl: Target redirect Location URL.

        Returns:
            Always ``None`` so urllib raises ``HTTPError`` instead of following redirects.
        """
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())
CONNECTIONS_LOG_FILENAME = "connections_history.jsonl"
_RE_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")


def lookup_arp_mac(ip: str) -> str:
    """Best-effort local ARP lookup for LAN client MAC address (no shell=True); returns '—' if unavailable."""
    clean_ip = ip.strip()
    if not clean_ip or clean_ip in ("127.0.0.1", "::1", "localhost"):
        return "—"
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError:
        return "—"
    try:
        cmd = ["arp", "-a", clean_ip] if os.name == "nt" else ["arp", "-n", clean_ip]
        raw = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=0.6)
        out = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
        m = _RE_MAC.search(out) if out else None
        if m:
            return m.group(0).replace("-", ":").upper()
    except (OSError, subprocess.SubprocessError, UnicodeError, TypeError):
        pass
    return "—"


class ConnectionLogger:
    """Thread-safe JSONL logger for Client/Server connection and authentication events."""

    def __init__(self, path: Path, max_bytes: int = 5 * 1024 * 1024) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self._lock = threading.Lock()

    def record(
        self,
        event: str,
        host: str = "",
        detail: str = "",
        hostname: str = "",
        mac: str = "",
        *,
        server_ip: str = "",
        server_port: int | str = "",
        client_ip: str = "",
        client_mac: str = "",
    ) -> None:
        eff_srv_ip = server_ip.strip()
        eff_srv_port = str(server_port).strip() if server_port not in ("", None, 0) else ""
        eff_srv_addr = f"{eff_srv_ip}:{eff_srv_port}" if (eff_srv_ip and eff_srv_port) else (eff_srv_ip or "")
        eff_cli_ip = client_ip.strip()
        eff_cli_mac = (client_mac or mac or "").strip()
        if eff_cli_mac == "—":
            eff_cli_mac = ""
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": event,
            "server_ip": eff_srv_ip,
            "server_port": eff_srv_port,
            "server_addr": eff_srv_addr,
            "client_ip": eff_cli_ip,
            "client_mac": eff_cli_mac,
            "host": eff_cli_ip or host or eff_srv_addr or "—",
            "hostname": hostname,
            "mac": eff_cli_mac,
            "detail": detail,
        }
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                if self.path.is_file() and self.path.stat().st_size >= self.max_bytes:
                    rotated = self.path.with_name(f"{self.path.name}.1")
                    os.replace(self.path, rotated)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
            except OSError:
                pass

    @staticmethod
    def _matches_server(raw: dict[str, Any], server_filter: str) -> bool:
        if not server_filter:
            return True
        srv_addr = str(raw.get("server_addr", "")).strip()
        if srv_addr == server_filter:
            return True
        sip = str(raw.get("server_ip", "")).strip()
        sport = str(raw.get("server_port", "")).strip()
        if sip and sport and f"{sip}:{sport}" == server_filter:
            return True
        if str(raw.get("host", "")).strip() == server_filter:
            return True
        detail = str(raw.get("detail", ""))
        return f"srv {server_filter}" in detail

    def count_entries(self, server_filter: str | None = None) -> int:
        with self._lock:
            if not self.path.is_file():
                return 0
            try:
                with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                    if not server_filter:
                        return sum(1 for ln in fh if ln.strip())
                    cnt = 0
                    for ln in fh:
                        s = ln.strip()
                        if not s:
                            continue
                        try:
                            raw = json.loads(s)
                            if isinstance(raw, dict) and self._matches_server(raw, server_filter):
                                cnt += 1
                        except json.JSONDecodeError:
                            continue
                    return cnt
            except OSError:
                return 0

    def read_entries(self, limit: int = 500, server_filter: str | None = None) -> list[dict[str, str]]:
        tail: deque[dict[str, str]] = deque(maxlen=max(1, limit))
        with self._lock:
            if not self.path.is_file():
                return []
            try:
                with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                    for ln in fh:
                        s = ln.strip()
                        if not s:
                            continue
                        try:
                            raw = json.loads(s)
                            if isinstance(raw, dict):
                                if server_filter and not self._matches_server(raw, server_filter):
                                    continue
                                tail.append({
                                    "timestamp": str(raw.get("timestamp", "")),
                                    "event": str(raw.get("event", "")),
                                    "server_ip": str(raw.get("server_ip", "")),
                                    "server_port": str(raw.get("server_port", "")),
                                    "server_addr": str(raw.get("server_addr", "")),
                                    "client_ip": str(raw.get("client_ip", "")),
                                    "client_mac": str(raw.get("client_mac", "")),
                                    "host": str(raw.get("host", "—")),
                                    "hostname": str(raw.get("hostname", "")),
                                    "mac": str(raw.get("mac", "")),
                                    "detail": str(raw.get("detail", "")),
                                })
                        except json.JSONDecodeError:
                            continue
            except OSError:
                return []
        rows = list(tail)
        rows.reverse()
        return rows

    def clear_direct(self) -> None:
        """Truncate the connection history file directly without creating backups."""
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                if self.path.is_file() and self.path.stat().st_size >= self.max_bytes:
                    rotated = self.path.with_name(f"{self.path.name}.1")
                    os.replace(self.path, rotated)
                self.path.write_text("", encoding="utf-8")
            except OSError:
                pass

    def clear_filtered(self, server_filter: str) -> None:
        """Remove only entries belonging to server_filter, preserving all other records."""
        if not server_filter:
            self.clear_direct()
            return
        with self._lock:
            if not self.path.is_file():
                return
            kept: list[str] = []
            try:
                with self.path.open("r", encoding="utf-8", errors="replace") as fh:
                    for ln in fh:
                        s = ln.strip()
                        if not s:
                            continue
                        try:
                            raw = json.loads(s)
                            if isinstance(raw, dict) and self._matches_server(raw, server_filter):
                                continue
                        except json.JSONDecodeError:
                            pass
                        kept.append(s + "\n")
                import tempfile
                fd, tmp_name = tempfile.mkstemp(dir=str(self.path.parent), prefix=f".{self.path.name}.", suffix=".tmp")
                tmp = Path(tmp_name)
                try:
                    if os.name != "nt":
                        try:
                            os.fchmod(fd, 0o600)
                        except (AttributeError, OSError):
                            pass
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write("".join(kept))
                    os.replace(tmp, self.path)
                except Exception:
                    try:
                        tmp.unlink(missing_ok=True)
                    except OSError:
                        pass
                    raise
            except OSError:
                pass


def _default_key_path() -> Path:
    return Path.home() / ".netprobe.key"


def _get_or_create_master_key(key_path: Path | None = None) -> bytes:
    """Return a per-user 32-byte master key, creating it with restrictive permissions if needed."""
    return ensure_local_key(key_path or _default_key_path())


def encrypt_token(
    plaintext: str,
    key_path: Path | None = None,
    *,
    mode: str = "installed",
    account_id: str = "",
    backend_override: str | None = None,
    machine_id_override: str | None = None,
) -> str:
    """Encrypt a Bearer token at rest using the v2.0.0 multiplatform security matrix."""
    return encrypt_token_v2(
        plaintext,
        key_path=key_path or _default_key_path(),
        mode=mode,
        account_id=account_id,
        backend_override=backend_override,
        machine_id_override=machine_id_override,
    )


def decrypt_token(
    stored: str,
    key_path: Path | None = None,
    *,
    machine_id_override: str | None = None,
) -> str:
    """Decrypt a stored token (v2 DPAPI/keyring/machine-id/portable or legacy v1)."""
    pt, err = decrypt_token_strict(
        stored,
        key_path=key_path or _default_key_path(),
        machine_id_override=machine_id_override,
    )
    if err == "legacy_plaintext":
        return pt
    return pt if not err else ""


def generate_bearer_token() -> str:
    """Generate a cryptographically random URL-safe Bearer token."""
    return secrets.token_urlsafe(32)


def _target_to_dict(obj: TargetState | None) -> dict[str, Any] | None:
    if obj is None:
        return None
    return {
        "name": obj.name,
        "host": obj.host,
        "port": obj.port,
        "method": obj.method,
        "group": obj.group,
        "mute_when_internet_down": obj.mute_when_internet_down,
        "status": obj.status,
        "latency_ms": obj.latency_ms,
        "outage_count": obj.outage_count,
        "last_check": obj.last_check,
        "detail": obj.detail,
        "last_raw": obj.last_raw,
    }


def _target_from_dict(raw: dict[str, Any] | None) -> TargetState | None:
    if not isinstance(raw, dict):
        return None
    obj = TargetState(
        name=str(raw.get("name", "")),
        host=str(raw.get("host", "")),
        port=int(raw.get("port", 443)),
        method=str(raw.get("method", "tcp")),
        group=str(raw.get("group", "reference")),
        mute_when_internet_down=bool(raw.get("mute_when_internet_down", True)),
    )
    obj.status = str(raw.get("status", "STARTING"))
    lat = raw.get("latency_ms")
    obj.latency_ms = float(lat) if isinstance(lat, (int, float)) else None
    obj.outage_count = int(raw.get("outage_count", 0))
    obj.last_check = str(raw.get("last_check", "--:--:--"))
    obj.detail = str(raw.get("detail", ""))
    obj.last_raw = str(raw.get("last_raw", ""))
    return obj


def snapshot_to_json_dict(
    snap: dict[str, Any],
    server_host: str = "",
    server_port: int = 0,
) -> dict[str, Any]:
    """Serialize a ContinuityMonitor snapshot into a JSON-safe payload."""
    ifaces_out: list[dict[str, Any]] = []
    for isnp in snap.get("interfaces", []):
        ifaces_out.append({
            "name": isnp.get("name", ""),
            "ipv4": isnp.get("ipv4", ""),
            "gateway_ip": isnp.get("gateway_ip", ""),
            "connected": bool(isnp.get("connected", True)),
            "alert_enabled": bool(isnp.get("alert_enabled", True)),
            "internet_status": isnp.get("internet_status", "UP"),
            "dns_alert": bool(isnp.get("dns_alert", False)),
            "internet_outages": int(isnp.get("internet_outages", 0)),
            "availability": float(isnp.get("availability", 100.0)),
            "last_reconnect": isnp.get("last_reconnect", ""),
            "latency_history": list(isnp.get("latency_history", [])),
            "references": [_target_to_dict(r) for r in isnp.get("references", [])],
            "custom_sites": [_target_to_dict(s) for s in isnp.get("custom_sites", [])],
            "dns": _target_to_dict(isnp.get("dns")),
            "gateway": _target_to_dict(isnp.get("gateway")),
        })
    return {
        "version": VERSION,
        "hostname": socket.gethostname(),
        "server_host": server_host,
        "server_port": server_port,
        "interfaces": ifaces_out,
        "internet_status": snap.get("internet_status", "UP"),
        "dns_alert": bool(snap.get("dns_alert", False)),
        "references": [_target_to_dict(r) for r in snap.get("references", [])],
        "custom_sites": [_target_to_dict(s) for s in snap.get("custom_sites", [])],
        "dns": _target_to_dict(snap.get("dns")),
        "gateway": _target_to_dict(snap.get("gateway")),
        "last_reconnect": snap.get("last_reconnect", ""),
        "internet_outages": int(snap.get("internet_outages", 0)),
        "availability": float(snap.get("availability", 100.0)),
        "uptime_s": float(snap.get("uptime_s", 0.0)),
        "alarm_mode": snap.get("alarm_mode", "continuity"),
        "audio_enabled": bool(snap.get("audio_enabled", True)),
        "visual_mode": bool(snap.get("visual_mode", False)),
        "vpn_mode": bool(snap.get("vpn_mode", False)),
        "temp_default_active": bool(snap.get("temp_default_active", False)),
        "vpn_redirected": bool(snap.get("vpn_redirected", False)),
        "iface_fallback_missing": list(snap.get("iface_fallback_missing", [])),
        "profile": dict(snap.get("profile") or {}),
        "language": snap.get("language", "en"),
        "flash": snap.get("flash"),
        "warnings": list(snap.get("warnings", [])),
        "latency_history": list(snap.get("latency_history", [])),
        "recent_events": [list(ev) for ev in snap.get("recent_events", [])],
    }


def snapshot_from_json_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Deserialize a JSON status payload back into a TUI-compatible snapshot."""
    ifaces: list[dict[str, Any]] = []
    for raw_if in data.get("interfaces", []):
        ifaces.append({
            "name": str(raw_if.get("name", "")),
            "ipv4": str(raw_if.get("ipv4", "")),
            "gateway_ip": str(raw_if.get("gateway_ip", "")),
            "connected": bool(raw_if.get("connected", True)),
            "alert_enabled": bool(raw_if.get("alert_enabled", True)),
            "internet_status": str(raw_if.get("internet_status", "UP")),
            "dns_alert": bool(raw_if.get("dns_alert", False)),
            "internet_outages": int(raw_if.get("internet_outages", 0)),
            "availability": float(raw_if.get("availability", 100.0)),
            "last_reconnect": str(raw_if.get("last_reconnect", "")),
            "latency_history": list(raw_if.get("latency_history", [])),
            "references": [t for r in raw_if.get("references", []) if (t := _target_from_dict(r)) is not None],
            "custom_sites": [t for s in raw_if.get("custom_sites", []) if (t := _target_from_dict(s)) is not None],
            "dns": _target_from_dict(raw_if.get("dns")),
            "gateway": _target_from_dict(raw_if.get("gateway")),
        })
    if not ifaces:
        ifaces = [{
            "name": "default", "ipv4": "", "gateway_ip": "", "connected": True,
            "alert_enabled": True, "internet_status": str(data.get("internet_status", "UP")),
            "dns_alert": bool(data.get("dns_alert", False)),
            "internet_outages": int(data.get("internet_outages", 0)),
            "availability": float(data.get("availability", 100.0)),
            "last_reconnect": str(data.get("last_reconnect", "")),
            "latency_history": list(data.get("latency_history", [])),
            "references": [t for r in data.get("references", []) if (t := _target_from_dict(r)) is not None],
            "custom_sites": [t for s in data.get("custom_sites", []) if (t := _target_from_dict(s)) is not None],
            "dns": _target_from_dict(data.get("dns")),
            "gateway": _target_from_dict(data.get("gateway")),
        }]
    primary = ifaces[0]
    return {
        "interfaces": ifaces,
        "internet_status": str(data.get("internet_status", "UP")),
        "dns_alert": bool(data.get("dns_alert", False)),
        "references": primary["references"],
        "custom_sites": primary["custom_sites"],
        "dns": primary["dns"],
        "gateway": primary["gateway"],
        "last_reconnect": str(data.get("last_reconnect", "")),
        "internet_outages": int(data.get("internet_outages", 0)),
        "availability": float(data.get("availability", 100.0)),
        "uptime_s": float(data.get("uptime_s", 0.0)),
        "alarm_mode": str(data.get("alarm_mode", "continuity")),
        "audio_enabled": bool(data.get("audio_enabled", True)),
        "visual_mode": bool(data.get("visual_mode", False)),
        "vpn_mode": bool(data.get("vpn_mode", False)),
        "temp_default_active": bool(data.get("temp_default_active", False)),
        "vpn_redirected": bool(data.get("vpn_redirected", False)),
        "iface_fallback_missing": list(data.get("iface_fallback_missing", [])),
        "profile": dict(data.get("profile") or {}),
        "language": str(data.get("language", "en")),
        "flash": data.get("flash"),
        "warnings": list(data.get("warnings", [])),
        "latency_history": list(data.get("latency_history", [])),
        "recent_events": [tuple(ev) for ev in data.get("recent_events", []) if len(ev) >= 3],
        "remote_version": str(data.get("version", "")),
        "remote_hostname": str(data.get("hostname", "")),
    }


def validate_server_bind(
    ip: str,
    port: int,
    existing_ids: set[str] | None = None,
) -> tuple[bool, str, str]:
    """Validate that (ip, port) is specific (not 0.0.0.0/::), unique internally, and free on OS/network."""
    clean_ip = ip.strip()
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        return False, "msg_invalid_host_port", clean_ip
    if ip_obj.is_unspecified:
        return False, "srv_err_unspecified_ip", clean_ip
    if not validate_port(port):
        return False, "form_err_port", str(port)

    srv_id = f"{clean_ip}:{port}"
    # 1. Internal conflict check against configured/running servers in netprobe
    if existing_ids and srv_id in existing_ids:
        return False, "srv_err_internal_conflict", srv_id

    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    # 2. Local bind check (detects local OS process already bound to ip:port)
    bind_sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            bind_sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)  # type: ignore[attr-defined]
        bind_sock.bind((clean_ip, port))
        bind_sock.listen(1)
    except OSError as exc:
        return False, "srv_err_bind_conflict", f"{srv_id} ({exc})"
    finally:
        try:
            bind_sock.close()
        except OSError:
            pass

    # 3. Network TCP probe check (detects another instance/device answering on ip:port)
    try:
        conn = socket.create_connection((clean_ip, port), timeout=1.5)
        conn.close()
        return False, "srv_err_net_conflict", srv_id
    except OSError:
        return True, "", ""


class RemoteStatusServer:
    """Lightweight background HTTP/JSON server exposing /api/v1/health and /api/v1/status."""

    def __init__(
        self,
        host: str,
        port: int,
        snapshot_fn: Callable[[], dict[str, Any]],
        use_auth: bool = False,
        token: str = "",
        conn_logger: ConnectionLogger | None = None,
        name: str = "",
    ) -> None:
        self.host = host
        self.port = port
        self.name = name or host
        self.snapshot_fn = snapshot_fn
        self.use_auth = use_auth
        self.token = token
        self.conn_logger = conn_logger
        self._clients_lock = threading.Lock()
        self._clients: dict[str, dict[str, Any]] = {}
        self._mac_cache: dict[str, str] = {}
        self._auth_fail_log_ts: dict[str, float] = {}
        self._conn_sem = threading.Semaphore(32)
        self._replay_guard = ReplayGuard()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.running = False

    @property
    def server_id(self) -> str:
        return f"{self.host}:{self.port}"

    def get_connected_clients(self, ttl_s: float = 30.0) -> list[dict[str, Any]]:
        now = time.monotonic()
        with self._clients_lock:
            active = [
                dict(info)
                for info in self._clients.values()
                if (now - float(info.get("last_seen_mono", 0.0))) <= ttl_s
            ]
        active.sort(key=lambda x: float(x.get("last_seen_mono", 0.0)), reverse=True)
        return active

    def _resolve_mac(self, client_ip: str) -> str:
        with self._clients_lock:
            cached = self._mac_cache.get(client_ip)
            if cached is not None:
                return cached
        mac = lookup_arp_mac(client_ip)
        with self._clients_lock:
            if len(self._mac_cache) >= 512:
                self._mac_cache.pop(next(iter(self._mac_cache)), None)
            self._mac_cache[client_ip] = mac
        return mac

    def _record_client_hit(self, client_ip: str, ok: bool) -> None:
        now_mono = time.monotonic()
        now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if not ok:
            with self._clients_lock:
                prev_ts = self._auth_fail_log_ts.get(client_ip, 0.0)
                if (now_mono - prev_ts) < _AUTH_FAIL_LOG_INTERVAL_S:
                    return
                if len(self._auth_fail_log_ts) >= 512:
                    self._auth_fail_log_ts.pop(next(iter(self._auth_fail_log_ts)), None)
                self._auth_fail_log_ts[client_ip] = now_mono
                cached_mac = self._mac_cache.get(client_ip, "—")
            if self.conn_logger is not None:
                self.conn_logger.record(
                    "AUTH_FAILED_401",
                    client_ip,
                    f"auth={'ON' if self.use_auth else 'OFF'}",
                    mac="" if cached_mac == "—" else cached_mac,
                    server_ip=self.host,
                    server_port=self.port,
                    client_ip=client_ip,
                    client_mac="" if cached_mac == "—" else cached_mac,
                )
            return
        mac = self._resolve_mac(client_ip)
        is_new = False
        with self._clients_lock:
            if len(self._clients) > 256:
                stale_keys = [
                    k for k, v in self._clients.items()
                    if (now_mono - float(v.get("last_seen_mono", 0.0))) > 3600.0
                ]
                for k in stale_keys:
                    self._clients.pop(k, None)
            prev = self._clients.get(client_ip)
            if prev is None or (now_mono - float(prev.get("last_seen_mono", 0.0))) > 30.0:
                is_new = True
            reqs = int(prev.get("requests", 0)) + 1 if prev else 1
            self._clients[client_ip] = {
                "server": self.server_id,
                "ip": client_ip,
                "mac": mac,
                "last_seen": now_iso,
                "last_seen_mono": now_mono,
                "requests": reqs,
            }
        if is_new and self.conn_logger is not None:
            self.conn_logger.record(
                "CLIENT_CONNECTED",
                client_ip,
                f"auth={'ON' if self.use_auth else 'OFF'}",
                mac="" if mac == "—" else mac,
                server_ip=self.host,
                server_port=self.port,
                client_ip=client_ip,
                client_mac="" if mac == "—" else mac,
            )

    def start(self) -> None:
        if self.running:
            return
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            timeout = 5.0

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict[str, Any], *, close_conn: bool = False) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                if close_conn:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path == "/api/v1/health":
                    self._send_json(200, {
                        "status": "ok",
                        "version": VERSION,
                        "hostname": socket.gethostname(),
                        "auth_required": parent.use_auth,
                        "crypto_proto": "v2",
                    })
                    return
                if path == "/api/v1/status":
                    client_ip = str(self.client_address[0]) if self.client_address else "—"
                    if parent.use_auth:
                        # v2.0.0: never accept plaintext tokens over GET.
                        parent._record_client_hit(client_ip, False)
                        self._send_json(401, {"error": "unauthorized"})
                        return
                    parent._record_client_hit(client_ip, True)
                    snap = parent.snapshot_fn()
                    self._send_json(200, snapshot_to_json_dict(snap, parent.host, parent.port))
                    return
                self._send_json(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path != "/api/v1/status":
                    self._send_json(404, {"error": "not_found"})
                    return
                if True:
                    client_ip = str(self.client_address[0]) if self.client_address else "—"
                    if self.headers.get_all("Transfer-Encoding"):
                        self._send_json(400, {"error": "invalid_encoding"})
                        return
                    cl_vals = self.headers.get_all("Content-Length") or []
                    if len(cl_vals) != 1:
                        self._send_json(400, {"error": "invalid_length"})
                        return
                    cl_str = cl_vals[0].strip()
                    if not cl_str or len(cl_str) > 10 or not (cl_str.isascii() and cl_str.isdigit()):
                        self._send_json(400, {"error": "invalid_length"})
                        return
                    cl = int(cl_str)
                    if cl <= 0:
                        self._send_json(400, {"error": "invalid_length"})
                        return
                    if cl > _MAX_REQ_BODY:
                        # Drain a bounded chunk to prevent Windows TCP RST before client reads 413.
                        self._send_json(413, {"error": "payload_too_large"}, close_conn=True)
                        try:
                            self.connection.shutdown(socket.SHUT_WR)
                            self.connection.settimeout(0.2)
                            drained = 0
                            while drained < 256 * 1024:
                                chunk = self.connection.recv(16384)
                                if not chunk:
                                    break
                                drained += len(chunk)
                        except OSError:
                            pass
                        return
                    deadline = time.monotonic() + 5.0
                    chunks: list[bytes] = []
                    remaining = cl
                    while remaining > 0:
                        left = deadline - time.monotonic()
                        if left <= 0:
                            self._send_json(408, {"error": "request_timeout"}, close_conn=True)
                            return
                        try:
                            self.connection.settimeout(min(left, 2.0))
                            chunk = self.rfile.read1(min(remaining, 16384)) if hasattr(self.rfile, "read1") else self.rfile.read(remaining)
                        except OSError:
                            self._send_json(408, {"error": "request_timeout"}, close_conn=True)
                            return
                        if not chunk:
                            break
                        chunks.append(chunk)
                        remaining -= len(chunk)
                    raw_body = b"".join(chunks)
                    if len(raw_body) != cl:
                        self._send_json(400, {"error": "incomplete_body"})
                        return
                    try:
                        env = json.loads(raw_body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
                        self._send_json(400, {"error": "invalid_json"})
                        return
                    if not isinstance(env, dict):
                        self._send_json(400, {"error": "invalid_json"})
                        return

                    if parent.use_auth:
                        try:
                            _req_data, req_jti = decrypt_transit_payload_with_jti(
                                env,
                                parent.token,
                                aad=b"POST:/api/v1/status",
                                replay_cache=parent._replay_guard,
                            )
                        except (TransitAuthError, TransitReplayError):
                            parent._record_client_hit(client_ip, False)
                            self._send_json(401, {"error": "unauthorized"})
                            return
                        parent._record_client_hit(client_ip, True)
                        snap = parent.snapshot_fn()
                        snap_dict = snapshot_to_json_dict(snap, parent.host, parent.port)
                        resp_aad = f"RESP:/api/v1/status:{req_jti}".encode("utf-8")
                        resp_env = encrypt_transit_payload(
                            snap_dict,
                            parent.token,
                            aad=resp_aad,
                        )
                        self._send_json(200, resp_env)
                        return

                    parent._record_client_hit(client_ip, True)
                    snap = parent.snapshot_fn()
                    self._send_json(200, snapshot_to_json_dict(snap, parent.host, parent.port))

        class _Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

            def process_request(self, request: Any, client_address: Any) -> None:
                if not parent._conn_sem.acquire(blocking=False):
                    try:
                        request.close()
                    except OSError:
                        pass
                    return
                try:
                    super().process_request(request, client_address)
                except BaseException:
                    parent._conn_sem.release()
                    raise

            def process_request_thread(self, request: Any, client_address: Any) -> None:
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    parent._conn_sem.release()

        self._httpd = _Server((self.host, self.port), _Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        self.running = True

    def stop(self) -> None:
        self.running = False
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
            except OSError:
                pass
            try:
                self._httpd.server_close()
            except OSError:
                pass
            self._httpd = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None


class RemoteServerManager:
    """Thread-safe manager for multiple simultaneous independent RemoteStatusServer instances."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._servers: dict[str, RemoteStatusServer] = {}
        self._states: dict[str, str] = {}
        self._errors: dict[str, str] = {}

    def set_state(self, server_id: str, state: str, error: str = "") -> None:
        with self._lock:
            self._states[server_id] = state
            if error:
                self._errors[server_id] = error
            elif state != "failed":
                self._errors.pop(server_id, None)

    def get_state(self, server_id: str) -> tuple[str, str]:
        with self._lock:
            srv = self._servers.get(server_id)
            if srv is not None and srv.running:
                return "running", ""
            st = self._states.get(server_id, "stopped")
            err = self._errors.get(server_id, "")
            return st, err

    def clear_state(self, server_id: str) -> None:
        with self._lock:
            self._states.pop(server_id, None)
            self._errors.pop(server_id, None)

    def add(self, srv: RemoteStatusServer) -> None:
        with self._lock:
            self._servers[srv.server_id] = srv
            self._states[srv.server_id] = "running"
            self._errors.pop(srv.server_id, None)

    def get(self, server_id: str) -> RemoteStatusServer | None:
        with self._lock:
            return self._servers.get(server_id)

    def remove(self, server_id: str) -> RemoteStatusServer | None:
        with self._lock:
            return self._servers.pop(server_id, None)

    def running_servers(self) -> list[RemoteStatusServer]:
        with self._lock:
            return [s for s in self._servers.values() if s.running]

    def has_running(self) -> bool:
        with self._lock:
            return any(s.running for s in self._servers.values())

    def has_starting(self) -> bool:
        with self._lock:
            return any(st == "starting" for st in self._states.values())

    def status_counts(self) -> tuple[int, int, int]:
        """Return (active_count, starting_count, failed_count)."""
        with self._lock:
            active = sum(1 for s in self._servers.values() if s.running)
            starting = sum(
                1
                for sid, st in self._states.items()
                if st == "starting" and not (sid in self._servers and self._servers[sid].running)
            )
            failed = sum(
                1
                for sid, st in self._states.items()
                if st == "failed" and not (sid in self._servers and self._servers[sid].running)
            )
            return active, starting, failed

    def stop(self, server_id: str) -> RemoteStatusServer | None:
        srv = self.remove(server_id)
        if srv is not None:
            srv.stop()
        with self._lock:
            self._states[server_id] = "stopped"
            self._errors.pop(server_id, None)
        return srv

    def stop_all(self) -> list[RemoteStatusServer]:
        with self._lock:
            srvs = list(self._servers.values())
            self._servers.clear()
            for sid in list(self._states.keys()):
                self._states[sid] = "stopped"
            self._errors.clear()
        for srv in srvs:
            srv.stop()
        return srvs

    def get_all_connected_clients(self, ttl_s: float = 30.0) -> list[dict[str, Any]]:
        srvs = self.running_servers()
        combined: list[dict[str, Any]] = []
        for srv in srvs:
            for c in srv.get_connected_clients(ttl_s=ttl_s):
                item = dict(c)
                item.setdefault("server", srv.server_id)
                combined.append(item)
        combined.sort(key=lambda x: float(x.get("last_seen_mono", 0.0)), reverse=True)
        return combined


def _format_url_host(host: str) -> str:
    try:
        if ipaddress.ip_address(host).version == 6:
            return f"[{host}]"
    except ValueError:
        pass
    return host


def fetch_remote_status(
    host: str,
    port: int,
    use_auth: bool = False,
    token: str = "",
    timeout: float = 2.5,
) -> tuple[bool, str, str, dict[str, Any] | None]:
    """Fetch status from a remote netprobe server (AEAD POST in auth mode, GET when unauthenticated)."""
    clean_host = host.strip()
    if not validate_host(clean_host):
        return False, "msg_invalid_host_port", clean_host, None
    if not validate_port(port):
        return False, "form_err_port", str(port), None

    url = f"http://{_format_url_host(clean_host)}:{port}/api/v1/status"
    headers = {"Accept": "application/json"}
    req_jti = ""
    if use_auth:
        if not token:
            return False, "cli_err_auth", "missing token", None
        try:
            env = encrypt_transit_payload(
                {"op": "status", "client_version": VERSION},
                token,
                aad=b"POST:/api/v1/status",
            )
            _req_pt, req_jti = decrypt_transit_payload_with_jti(
                env, token, aad=b"POST:/api/v1/status"
            )
        except (TransitAuthError, TransitReplayError):
            return False, "cli_err_auth", "missing token", None
        req_body = json.dumps(env).encode("utf-8")
        headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=req_body, headers=headers, method="POST")
    else:
        req = urllib.request.Request(url, headers=headers, method="GET")

    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:
            raw_bytes = resp.read(_MAX_HTTP_BODY + 1)
            if len(raw_bytes) > _MAX_HTTP_BODY:
                return False, "cli_err_invalid", "payload too large", None
            raw = raw_bytes.decode("utf-8", errors="replace")
            data = json.loads(raw)
            if not isinstance(data, dict):
                return False, "cli_err_invalid", "invalid payload", None
            if use_auth:
                try:
                    resp_aad = f"RESP:/api/v1/status:{req_jti}".encode("utf-8")
                    data = decrypt_transit_payload(
                        data,
                        token,
                        aad=resp_aad,
                        replay_cache=_CLIENT_REPLAY_GUARD,
                    )
                except (TransitAuthError, TransitReplayError):
                    return False, "cli_err_auth", "decrypt_failed", None
                # Prevent live cross-server reflection when two servers share a token (fail closed).
                resp_host = str(data.get("server_host", "")).strip()
                resp_port = data.get("server_port")
                if not resp_host or not isinstance(resp_port, int) or isinstance(resp_port, bool) or resp_port <= 0:
                    return False, "cli_err_auth", "server_mismatch", None
                if int(resp_port) != int(port):
                    return False, "cli_err_auth", "server_mismatch", None
                try:
                    ipaddress.ip_address(clean_host)
                    if resp_host != clean_host:
                        return False, "cli_err_auth", "server_mismatch", None
                except ValueError:
                    try:
                        resolved_ips = {info[4][0] for info in socket.getaddrinfo(clean_host, None)}
                    except OSError:
                        resolved_ips = set()
                    if resp_host.lower() != clean_host.lower() and resp_host not in resolved_ips:
                        return False, "cli_err_auth", "server_mismatch", None
            if "interfaces" not in data:
                return False, "cli_err_invalid", "invalid payload", None
            return True, "", "", snapshot_from_json_dict(data)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return False, "cli_err_auth", str(exc.code), None
        return False, "cli_err_http", str(exc.code), None
    except (socket.timeout, TimeoutError):
        return False, "cli_err_timeout", f"{clean_host}:{port}", None
    except (urllib.error.URLError, OSError) as exc:
        return False, "cli_err_network", str(getattr(exc, "reason", exc)), None
    except (json.JSONDecodeError, ValueError, RecursionError):
        return False, "cli_err_invalid", "invalid payload", None
