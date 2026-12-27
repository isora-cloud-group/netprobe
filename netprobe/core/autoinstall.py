# Copyright 2026 Sandra Gabriela Puerto Torres
# Licensed under the Apache License, Version 2.0
"""Unattended / sysadmin autoinstall seed loader for Netprobe (zero rich/textual)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from netprobe.core.installer import get_data_dir, get_runtime_mode
from netprobe.core.logging_csv import load_config, save_config
from netprobe.core.remote import encrypt_token
from netprobe.models import (
    CONFIG_FILENAME,
    DEFAULT_CONFIG,
    SUPPORTED_LANGUAGES,
    get_base_dir,
    validate_host,
    validate_port,
)


def _parse_autoinstall_file(seed_path: Path) -> dict[str, Any]:
    """Load a JSON (or optional YAML if PyYAML is available) autoinstall seed file."""
    raw = seed_path.read_text(encoding="utf-8-sig").strip()
    if not raw:
        raise ValueError(f"Autoinstall file is empty: {seed_path}")
    suffix = seed_path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore[import-not-found]

            data = yaml.safe_load(raw)
            if not isinstance(data, dict):
                raise ValueError("YAML root must be a mapping/object")
            return data
        except ImportError as exc:
            # Allow JSON-compatible YAML even without PyYAML installed
            try:
                data = json.loads(raw)
                if isinstance(data, dict):
                    return data
            except json.JSONDecodeError:
                pass
            raise RuntimeError(
                "PyYAML is not installed; use JSON (.json) for netprobe-autoinstall"
            ) from exc
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Autoinstall JSON root must be an object")
    return data


def _normalize_target(item: Any) -> dict[str, Any] | None:
    """Normalize a target entry from dict or 'host[:port]' string."""
    if isinstance(item, str):
        raw = item.strip()
        if not raw:
            return None
        host = raw
        port = 443
        if ":" in raw and raw.count(":") == 1:
            h_part, p_part = raw.split(":", 1)
            if p_part.isdigit() and validate_port(int(p_part)):
                host = h_part.strip()
                port = int(p_part)
        if not validate_host(host):
            return None
        return {"name": host, "host": host, "port": port, "method": "tcp"}
    if isinstance(item, dict):
        host = str(item.get("host", "")).strip()
        if not validate_host(host):
            return None
        port_raw = item.get("port", 443)
        port = int(port_raw) if str(port_raw).isdigit() and validate_port(int(port_raw)) else 443
        method = str(item.get("method", "tcp")).strip().lower()
        if method not in ("tcp", "icmp", "dns"):
            method = "tcp"
        name = str(item.get("name", "")).strip() or host
        return {"name": name, "host": host, "port": port, "method": method}
    return None


def apply_autoinstall(
    seed_path: Path,
    *,
    config_path: Path | None = None,
    overwrite_config: bool = False,
    runtime_mode: str | None = None,
) -> tuple[str, str]:
    """Apply an unattended autoinstall seed file to ``data/config.json`` without touching ``logs/``.

    Designed for sysadmin mass deployments (GPO, Intune, SCCM, PowerShell) via MSI
    ``AUTOINSTALL_CONFIG`` or CLI ``--autoinstall``. Any provisioning ``token`` with
    ``remember=True`` is encrypted immediately via the OS vault (Windows DPAPI in installed mode).

    Args:
        seed_path: Local or UNC path to the JSON/YAML autoinstall seed file.
        config_path: Optional override path for ``config.json`` (defaults to ``data/config.json``).
        overwrite_config: If ``False`` (default) and ``config.json`` already exists, preserves
            the existing config. If ``True``, merges/applies the seed while keeping ``logs/``.
        runtime_mode: Optional override for ``"installed"`` vs ``"portable"`` encryption mode.

    Returns:
        Tuple of ``(status, message)`` where ``status`` is ``"applied"`` or ``"skipped"``.

    Raises:
        FileNotFoundError: If ``seed_path`` does not exist or is unreachable.
        ValueError: If the seed file is empty or malformed.
    """
    if not seed_path.exists():
        raise FileNotFoundError(f"Autoinstall file not found: {seed_path}")

    base_dir = get_base_dir()
    data_dir = config_path.parent if config_path is not None else get_data_dir(base_dir)
    target_cfg = config_path if config_path is not None else (data_dir / CONFIG_FILENAME)
    data_dir.mkdir(parents=True, exist_ok=True)

    if target_cfg.exists() and not overwrite_config:
        return "skipped", f"Existing config preserved (OVERWRITE_CONFIG=0): {target_cfg}"

    seed = _parse_autoinstall_file(seed_path)
    cfg = copy.deepcopy(load_config(target_cfg)[0]) if target_cfg.exists() else copy.deepcopy(DEFAULT_CONFIG)
    mode = runtime_mode or get_runtime_mode(base_dir)
    key_path = data_dir / ".netprobe.key"

    # Language
    lang = str(seed.get("language", "")).strip().lower()
    if lang in ("auto", *SUPPORTED_LANGUAGES):
        cfg["language"] = lang

    # Alarm / alert preferences
    alarm_mode = str(seed.get("alarm_mode", "")).strip().lower()
    if alarm_mode in ("continuity", "events"):
        cfg["alarm_mode"] = alarm_mode
    if "audio_enabled" in seed:
        cfg["audio_enabled"] = bool(seed["audio_enabled"])
    if "visual_mode" in seed:
        cfg["visual_mode"] = bool(seed["visual_mode"])

    # Initial network interface(s)
    iface_val = seed.get("interfaces", seed.get("interface"))
    if iface_val is not None:
        if isinstance(iface_val, str):
            iv = iface_val.strip()
            cfg["interfaces"] = [] if iv.lower() in ("", "default", "auto") else [iv]
        elif isinstance(iface_val, list):
            cleaned = [str(x).strip() for x in iface_val if str(x).strip()]
            cfg["interfaces"] = [] if (len(cleaned) == 1 and cleaned[0].lower() in ("default", "auto")) else cleaned

    # Initial targets (merged into custom_sites without duplicating host:port)
    raw_targets = seed.get("targets", seed.get("custom_sites"))
    if isinstance(raw_targets, list):
        existing_sites = [dict(s) for s in (cfg.get("custom_sites") or []) if isinstance(s, dict)]
        seen_keys = {(str(s.get("host", "")).strip().lower(), int(s.get("port", 443))) for s in existing_sites}
        for item in raw_targets:
            norm = _normalize_target(item)
            if norm is None:
                continue
            k = (norm["host"].lower(), int(norm["port"]))
            if k not in seen_keys:
                existing_sites.append(norm)
                seen_keys.add(k)
        cfg["custom_sites"] = existing_sites

    # Execution mode: local | client | server
    exec_mode = str(seed.get("execution_mode", "")).strip().lower()
    if exec_mode in ("local", "client"):
        cfg["execution_mode"] = "client"
    elif exec_mode == "server":
        cfg["execution_mode"] = "server"

    # Remote server provisioning (never store plaintext token)
    raw_servers = seed.get("remote_servers")
    if raw_servers is None and isinstance(seed.get("remote_server"), dict):
        raw_servers = [seed["remote_server"]]
    if isinstance(raw_servers, list):
        srv_list = [dict(s) for s in (cfg.get("remote_servers") or []) if isinstance(s, dict)]
        for srv in raw_servers:
            if not isinstance(srv, dict):
                continue
            host = str(srv.get("host", "0.0.0.0")).strip() or "0.0.0.0"
            port_raw = srv.get("port", 8787)
            port = int(port_raw) if str(port_raw).isdigit() and validate_port(int(port_raw)) else 8787
            srv_id = f"{host}:{port}"
            use_auth = bool(srv.get("use_auth", True))
            plain_tok = str(srv.get("token", "") or "").strip()
            tok_enc = ""
            if use_auth and plain_tok:
                tok_enc = encrypt_token(plain_tok, key_path=key_path, mode=mode, account_id=f"server:{srv_id}")
            entry = {
                "id": srv_id,
                "name": str(srv.get("name", "")).strip() or host,
                "host": host,
                "port": port,
                "use_auth": use_auth,
                "token_enc": tok_enc,
                "enabled": bool(srv.get("enabled", True)),
            }
            srv_list = [s for s in srv_list if str(s.get("id")) != srv_id]
            srv_list.append(entry)
        cfg["remote_servers"] = srv_list

    # Remote client provisioning (encrypt token with OS vault when remember=True)
    rc_seed = seed.get("remote_client")
    if isinstance(rc_seed, dict):
        rc_host = str(rc_seed.get("host", "")).strip()
        rc_port_raw = rc_seed.get("port", 8787)
        rc_port = int(rc_port_raw) if str(rc_port_raw).isdigit() and validate_port(int(rc_port_raw)) else 8787
        rc_name = str(rc_seed.get("name", "")).strip()
        rc_auth = bool(rc_seed.get("use_auth", True))
        rc_rem = bool(rc_seed.get("remember", False))
        rc_tok = str(rc_seed.get("token", "") or "").strip()
        rc_enabled = bool(rc_seed.get("enabled", bool(rc_host))) and exec_mode != "local"
        tok_enc = ""
        if rc_auth and rc_rem and rc_tok and rc_host:
            tok_enc = encrypt_token(
                rc_tok,
                key_path=key_path,
                mode=mode,
                account_id=f"client:{rc_host}:{rc_port}",
            )
        cfg["remote_client"] = {
            "enabled": rc_enabled,
            "host": rc_host,
            "port": rc_port,
            "use_auth": rc_auth,
            "remember": rc_rem,
            "token_enc": tok_enc,
        }
        if rc_host:
            clients = [dict(c) for c in (cfg.get("remote_clients") or []) if isinstance(c, dict)]
            clients = [
                c for c in clients
                if not (str(c.get("host", "")).strip() == rc_host and int(c.get("port", 0) or 0) == rc_port)
            ]
            clients.append({
                "host": rc_host,
                "port": rc_port,
                "name": rc_name,
                "use_auth": rc_auth,
                "remember": rc_rem,
                "token_enc": tok_enc,
                "enabled": rc_enabled,
            })
            cfg["remote_clients"] = clients
    elif exec_mode == "local" and isinstance(cfg.get("remote_client"), dict):
        cfg["remote_client"]["enabled"] = False

    save_config(target_cfg, cfg)
    return "applied", f"Autoinstall config applied: {target_cfg}"
