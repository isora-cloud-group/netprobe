# Copyright 2026 Sandra Gabriela Puerto Torres
# Licensed under the Apache License, Version 2.0
"""Decoupled background monitoring daemon, local authenticated IPC, and TUI proxy (zero rich/textual)."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from netprobe.audio import AudioEngine
from netprobe.core.engine import ContinuityMonitor
from netprobe.core.installer import get_data_dir
from netprobe.core.logging_csv import OutageLogger, load_config, save_config
from netprobe.core.remote import RemoteServerManager, snapshot_from_json_dict, snapshot_to_json_dict
from netprobe.models import (
    CONFIG_FILENAME,
    LOG_DIR,
    LOG_FILENAME,
    TargetState,
    VERSION,
    get_base_dir,
    resolve_language,
)

PID_FILENAME = "netprobe.pid"
DAEMON_STATE_FILENAME = "daemon.json"
DAEMON_LOG_FILENAME = "daemon.log"


def is_pid_alive(pid: int) -> bool:
    """Return True if a process with the given PID currently exists."""
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        SYNCHRONIZE = 0x00100000
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        handle = ctypes.windll.kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            False,
            int(pid),
        )
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong(0)
            if ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return int(exit_code.value) == STILL_ACTIVE
            return True
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _pid_path(data_dir: Path) -> Path:
    return data_dir / PID_FILENAME


def _state_path(data_dir: Path) -> Path:
    return data_dir / DAEMON_STATE_FILENAME


def read_daemon_state(data_dir: Path) -> dict[str, Any] | None:
    """Read data/daemon.json if valid, otherwise return None."""
    sp = _state_path(data_dir)
    if not sp.is_file():
        return None
    try:
        raw = json.loads(sp.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and isinstance(raw.get("port"), int) and raw.get("token"):
            return raw
    except (OSError, ValueError):
        pass
    return None


def write_daemon_files(data_dir: Path, pid: int, port: int, token: str) -> None:
    """Atomically write data/netprobe.pid and data/daemon.json."""
    data_dir.mkdir(parents=True, exist_ok=True)
    pp = _pid_path(data_dir)
    sp = _state_path(data_dir)
    tmp_p = pp.with_suffix(".pid.tmp")
    tmp_s = sp.with_suffix(".json.tmp")
    tmp_p.write_text(str(pid), encoding="utf-8")
    os.replace(tmp_p, pp)
    tmp_s.write_text(json.dumps({"pid": pid, "port": port, "token": token}, indent=2), encoding="utf-8")
    os.replace(tmp_s, sp)


def remove_daemon_files(data_dir: Path) -> None:
    """Remove data/netprobe.pid and data/daemon.json if present."""
    for p in (_pid_path(data_dir), _state_path(data_dir)):
        try:
            if p.exists():
                p.unlink()
        except OSError:
            pass


def ipc_request(
    port: int,
    token: str,
    cmd: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout_s: float = 2.0,
) -> dict[str, Any]:
    """Send a single authenticated JSON-line IPC command to 127.0.0.1:port."""
    req = {"token": token, "cmd": cmd, "payload": payload or {}}
    raw_line = (json.dumps(req, separators=(",", ":")) + "\n").encode("utf-8")
    with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout_s) as sock:
        sock.settimeout(timeout_s)
        sock.sendall(raw_line)
        buf = bytearray()
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in buf:
                break
    line = bytes(buf).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
    if not line:
        return {"ok": False, "error": "empty_response"}
    return json.loads(line)


def cleanup_stale_daemon_files(data_dir: Path) -> dict[str, Any] | None:
    """Validate existing PID/daemon.json via live IPC ping; clean up stale files if dead."""
    pp = _pid_path(data_dir)
    state = read_daemon_state(data_dir)
    pid = 0
    if pp.is_file():
        try:
            pid = int(pp.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pid = 0
    if pid <= 0 and state is not None:
        pid = int(state.get("pid", 0))

    if state is not None and pid > 0 and is_pid_alive(pid):
        try:
            resp = ipc_request(int(state["port"]), str(state["token"]), "ping", timeout_s=1.0)
            if resp.get("ok"):
                return state
        except (OSError, ValueError):
            pass

    if pp.exists() or _state_path(data_dir).exists():
        remove_daemon_files(data_dir)
    return None


def _snapshot_has_outage(snap: dict[str, Any]) -> bool:
    """Return True if a serialized snapshot has any active network, DNS, or unmuted service outage."""
    if snap.get("internet_status") == "DOWN" or snap.get("dns_alert"):
        return True
    for iface in snap.get("interfaces") or []:
        if isinstance(iface, dict):
            if iface.get("internet_status") == "DOWN" or iface.get("dns_alert"):
                return True
            for cs in iface.get("custom_sites") or []:
                st = cs.get("status") if isinstance(cs, dict) else getattr(cs, "status", "")
                muted = cs.get("mute_when_internet_down", False) if isinstance(cs, dict) else getattr(cs, "mute_when_internet_down", False)
                if st == "DOWN" and not muted:
                    return True
    for cs in snap.get("custom_sites") or []:
        st = cs.get("status") if isinstance(cs, dict) else getattr(cs, "status", "")
        if st == "DOWN":
            return True
    return False


class DaemonOutageWatcher:
    """Anti-loop state tracker that fires terminal reopen at most once per outage episode."""

    def __init__(self) -> None:
        self.alert_dispatched: bool = False

    def evaluate(self, snap: dict[str, Any], *, ui_attached: bool) -> bool:
        """Return True only when a new outage requires launching --attach-alert."""
        has_outage = _snapshot_has_outage(snap)
        if not has_outage:
            self.alert_dispatched = False
            return False
        if ui_attached:
            self.alert_dispatched = True
            return False
        if not self.alert_dispatched:
            self.alert_dispatched = True
            return True
        return False


def _netprobe_cli_command(base_dir: Path) -> str:
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    return f'"{sys.executable}" -m netprobe'


def launch_fullscreen_attach_terminal(base_dir: Path | None = None, log_path: Path | None = None) -> bool:
    """Open a maximized/fullscreen terminal running `netprobe --attach-alert`."""
    bdir = (base_dir or get_base_dir()).resolve()
    cmd_str = _netprobe_cli_command(bdir)
    if os.name == "nt":
        wt = shutil.which("wt.exe")
        try:
            if wt:
                subprocess.Popen(
                    [wt, "--maximized", "powershell.exe", "-NoExit", "-Command", f"& {cmd_str} --attach-alert"],
                    cwd=str(bdir),
                )
            else:
                subprocess.Popen(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-Command",
                        f"Start-Process powershell.exe -WindowStyle Maximized -ArgumentList '-NoExit','-Command','& {cmd_str} --attach-alert'",
                    ],
                    cwd=str(bdir),
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            return True
        except OSError:
            return False

    # Linux / macOS fallback
    if sys.platform == "darwin":
        try:
            subprocess.Popen(["open", "-a", "Terminal", str(bdir)], cwd=str(bdir))
            return True
        except OSError:
            return False
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        for term, args in (
            ("gnome-terminal", ["--full-screen", "--", "sh", "-c", f"{cmd_str} --attach-alert; exec sh"]),
            ("xterm", ["-fullscreen", "-e", f"{cmd_str} --attach-alert"]),
        ):
            exe = shutil.which(term)
            if exe:
                try:
                    subprocess.Popen([exe, *args], cwd=str(bdir), start_new_session=True)
                    return True
                except OSError:
                    continue
    if log_path is not None:
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write("Outage detected in headless mode; no GUI terminal emulator available.\n")
        except OSError:
            pass
    return False


def _choose_windows_pythonw() -> str:
    if getattr(sys, "frozen", False):
        return sys.executable
    py = Path(sys.executable)
    pw = py.with_name("pythonw.exe")
    return str(pw if pw.is_file() else py)


def spawn_detached_daemon(
    *,
    base_dir: Path | None = None,
    data_dir: Path | None = None,
    wait_timeout_s: float = 5.0,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Launch `netprobe --daemon` completely detached from the current console and wait for IPC readiness."""
    bdir = (base_dir or get_base_dir()).resolve()
    ddir = (data_dir or get_data_dir(bdir)).resolve()
    ddir.mkdir(parents=True, exist_ok=True)
    log_dir = ddir / LOG_DIR
    log_dir.mkdir(parents=True, exist_ok=True)
    dlog = log_dir / DAEMON_LOG_FILENAME

    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "--daemon"]
    else:
        cmd = [_choose_windows_pythonw() if os.name == "nt" else sys.executable, "-m", "netprobe", "--daemon"]

    with open(dlog, "a", encoding="utf-8") as log_fh:
        kwargs: dict[str, Any] = {
            "cwd": str(bdir),
            "stdin": subprocess.DEVNULL,
            "stdout": log_fh,
            "stderr": log_fh,
        }
        if os.name == "nt":
            DETACHED_PROCESS = 0x00000008
            CREATE_NEW_PROCESS_GROUP = 0x00000200
            CREATE_NO_WINDOW = 0x08000000
            kwargs["creationflags"] = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen(cmd, **kwargs)

    deadline = time.monotonic() + wait_timeout_s
    while time.monotonic() < deadline:
        st = cleanup_stale_daemon_files(ddir)
        if st is not None:
            return True, "", st
        time.sleep(0.1)
    return False, "Daemon did not become ready on local IPC in time.", None


class NetprobeDaemon:
    """Headless monitoring daemon exposing authenticated localhost JSON-lines TCP IPC."""

    def __init__(
        self,
        monitor: ContinuityMonitor,
        data_dir: Path,
        *,
        on_alert_reopen: Callable[[], None] | None = None,
    ) -> None:
        self.monitor = monitor
        self.data_dir = data_dir
        self.token = secrets.token_urlsafe(32)
        self.port: int = 0
        self._stop_event = threading.Event()
        self._attached_clients: int = 0
        self._attach_lock = threading.Lock()
        self._watcher = DaemonOutageWatcher()
        self._on_alert_reopen = on_alert_reopen or (
            lambda: launch_fullscreen_attach_terminal(
                base_dir=get_base_dir(),
                log_path=self.data_dir / LOG_DIR / DAEMON_LOG_FILENAME,
            )
        )
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ipc_thread: threading.Thread | None = None
        self._probe_thread: threading.Thread | None = None
        self._ready_event = threading.Event()

    @property
    def ui_attached(self) -> bool:
        with self._attach_lock:
            return self._attached_clients > 0

    def _serialize_state(self) -> dict[str, Any]:
        snap = self.monitor.get_snapshot()
        return snapshot_to_json_dict(snap)

    async def _handle_ipc_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not raw:
                return
            req = json.loads(raw.decode("utf-8", errors="replace"))
            tok = str(req.get("token", ""))
            if not hmac.compare_digest(tok, self.token):
                resp: dict[str, Any] = {"ok": False, "error": "unauthorized"}
            else:
                cmd = str(req.get("cmd", ""))
                payload = req.get("payload") or {}
                resp = self._dispatch_command(cmd, payload)
            writer.write((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
            await writer.drain()
        except Exception as exc:
            try:
                writer.write((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode("utf-8"))
                await writer.drain()
            except Exception:
                pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def _dispatch_command(self, cmd: str, payload: dict[str, Any]) -> dict[str, Any]:
        if cmd == "ping":
            return {"ok": True, "version": VERSION, "pid": os.getpid()}
        if cmd == "get_state":
            return {"ok": True, "state": self._serialize_state(), "ui_attached": self.ui_attached}
        if cmd == "attach_ui":
            with self._attach_lock:
                self._attached_clients += 1
            return {"ok": True, "state": self._serialize_state(), "ui_attached": True}
        if cmd == "detach_ui":
            with self._attach_lock:
                self._attached_clients = max(0, self._attached_clients - 1)
            return {"ok": True, "ui_attached": self.ui_attached}
        if cmd == "reload_config":
            cfg, _w = load_config(self.monitor.config_path)
            with self.monitor._lock:
                self.monitor.config = cfg
                self.monitor.language = resolve_language(cfg.get("language", "auto"))
                self.monitor._config_generation += 1
            return {"ok": True}
        if cmd == "set_config":
            if isinstance(payload.get("config"), dict):
                save_config(self.monitor.config_path, payload["config"])
                with self.monitor._lock:
                    self.monitor.config = payload["config"]
                    self.monitor.language = resolve_language(payload["config"].get("language", "auto"))
                    self.monitor._config_generation += 1
            return {"ok": True}
        if cmd == "stop_daemon":
            self._stop_event.set()
            return {"ok": True}
        return {"ok": False, "error": f"unknown_cmd:{cmd}"}

    def start(self) -> None:
        """Start the local asyncio IPC server and background probe loop."""
        self._ipc_thread = threading.Thread(target=self._run_ipc_loop, daemon=True)
        self._ipc_thread.start()
        self._ready_event.wait(timeout=5.0)
        self._probe_thread = threading.Thread(target=self._run_probe_loop, daemon=True)
        self._probe_thread.start()

    def _run_ipc_loop(self) -> None:
        async def _serve() -> None:
            server = await asyncio.start_server(self._handle_ipc_client, "127.0.0.1", 0)
            sock = server.sockets[0]
            self.port = int(sock.getsockname()[1])
            write_daemon_files(self.data_dir, os.getpid(), self.port, self.token)
            self._ready_event.set()
            try:
                while not self._stop_event.is_set():
                    await asyncio.sleep(0.15)
            finally:
                server.close()
                await server.wait_closed()

        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(_serve())
        finally:
            loop.close()

    def _run_probe_loop(self) -> None:
        while not self._stop_event.is_set():
            start = time.monotonic()
            self.monitor.run_cycle()
            snap = self._serialize_state()
            if self._watcher.evaluate(snap, ui_attached=self.ui_attached):
                try:
                    self._on_alert_reopen()
                except Exception:
                    pass
            wait_s = max(0.1, float(self.monitor.config.get("interval_s", 2.0)) - (time.monotonic() - start))
            self._stop_event.wait(wait_s)

    def run_forever(self) -> None:
        """Block until stop_daemon is received, then clean up resources."""
        self.start()
        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(0.5)
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop_event.set()
        if self._probe_thread is not None and self._probe_thread.is_alive():
            self._probe_thread.join(timeout=2.0)
        if self._ipc_thread is not None and self._ipc_thread.is_alive():
            self._ipc_thread.join(timeout=2.0)
        self.monitor.remote_manager.stop_all()
        self.monitor.logger.record("PROGRAM_STOP", "SYSTEM", "")
        remove_daemon_files(self.data_dir)


class DaemonClientMonitor:
    """Lightweight TUI-compatible proxy backed by a running NetprobeDaemon via localhost IPC."""

    def __init__(
        self,
        port: int,
        token: str,
        config_path: Path,
        logger: OutageLogger,
        audio: AudioEngine,
    ) -> None:
        self.daemon_port = int(port)
        self.daemon_token = str(token)
        self.config_path = config_path
        self.logger = logger
        self.audio = audio
        self.remote_manager = RemoteServerManager()
        self.is_daemon_client = True

        cfg, _w = load_config(config_path)
        self.config: dict[str, Any] = cfg
        self.language: str = resolve_language(cfg.get("language", "auto"))
        self._last_snap: dict[str, Any] = {}
        self.contexts: list[Any] = []
        self._attached = False
        self.attach()

    def attach(self) -> None:
        resp = ipc_request(self.daemon_port, self.daemon_token, "attach_ui")
        if resp.get("ok") and isinstance(resp.get("state"), dict):
            self._attached = True
            self._last_snap = snapshot_from_json_dict(resp["state"])

    def detach(self) -> None:
        if self._attached:
            try:
                ipc_request(self.daemon_port, self.daemon_token, "detach_ui", timeout_s=1.0)
            except OSError:
                pass
            self._attached = False

    def stop_daemon(self) -> bool:
        try:
            resp = ipc_request(self.daemon_port, self.daemon_token, "stop_daemon", timeout_s=1.5)
            self._attached = False
            return bool(resp.get("ok"))
        except OSError:
            return False

    def run_cycle(self) -> None:
        """Fetch latest state from the daemon (never runs duplicate probes locally)."""
        try:
            resp = ipc_request(self.daemon_port, self.daemon_token, "get_state", timeout_s=2.0)
            if resp.get("ok") and isinstance(resp.get("state"), dict):
                self._last_snap = snapshot_from_json_dict(resp["state"])
        except OSError:
            pass

    def get_snapshot(self) -> dict[str, Any]:
        snap = dict(self._last_snap) if self._last_snap else {
            "language": self.language,
            "alarm_mode": self.config.get("alarm_mode", "continuity"),
            "audio_enabled": self.config.get("audio_enabled", True),
            "visual_mode": self.config.get("visual_mode", False),
            "vpn_mode": self.config.get("vpn_mode", False),
            "vpn_redirected": False,
            "internet_status": "UP",
            "dns_alert": False,
            "flash": None,
            "interfaces": [],
            "custom_sites": [],
            "recent_events": [],
            "outages": 0,
            "uptime_pct": 100.0,
            "session_s": 0.0,
            "last_outage_ts": None,
            "profile": {},
        }
        # Enforce local client alarm & language preferences
        snap["language"] = self.language
        snap["alarm_mode"] = str(self.config.get("alarm_mode", "continuity"))
        snap["audio_enabled"] = bool(self.config.get("audio_enabled", True))
        snap["visual_mode"] = bool(self.config.get("visual_mode", False))
        return snap

    def _push_config(self) -> None:
        save_config(self.config_path, self.config)
        try:
            ipc_request(self.daemon_port, self.daemon_token, "set_config", {"config": self.config}, timeout_s=1.5)
        except OSError:
            pass

    def toggle_alarm_mode(self) -> str:
        new_mode = "events" if self.config.get("alarm_mode", "continuity") == "continuity" else "continuity"
        self.config["alarm_mode"] = new_mode
        self._push_config()
        return new_mode

    def toggle_audio(self) -> bool:
        enabled = not bool(self.config.get("audio_enabled", True))
        self.config["audio_enabled"] = enabled
        self._push_config()
        if not enabled and hasattr(self.audio, "clear_active"):
            self.audio.clear_active()
        return enabled

    def toggle_visual_mode(self) -> bool:
        vis = not bool(self.config.get("visual_mode", False))
        self.config["visual_mode"] = vis
        self._push_config()
        return vis

    def enable_visual_fallback(self) -> None:
        self.config["visual_mode"] = True
        self._push_config()

    def cycle_language(self) -> str:
        self.language = "es" if self.language == "en" else "en"
        self.config["language"] = self.language
        self._push_config()
        return self.language

    def set_vpn_mode(self, enabled: bool, use_temp_default: bool = False) -> None:
        self.config["vpn_mode"] = bool(enabled)
        self._push_config()

    def get_execution_mode(self) -> str:
        return str(self.config.get("execution_mode", "client"))

    def set_execution_mode(self, mode: str) -> str:
        self.config["execution_mode"] = mode
        self._push_config()
        return mode

    def get_server_status_counts(self) -> tuple[int, int, int]:
        return (0, 0, 0)

    def list_remote_clients(self) -> list[tuple[str, int, bool, str]]:
        return []

    def get_remote_client_name(self, host: str, port: int) -> str:
        return ""

    def stop_remote_server(self) -> str:
        return ""
