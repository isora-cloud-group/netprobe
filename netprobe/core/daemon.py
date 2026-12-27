# Copyright 2026 Sandra Gabriela Puerto Torres
# Licensed under the Apache License, Version 2.0
"""Decoupled background monitoring daemon, local authenticated IPC, and TUI proxy (zero rich/textual)."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from netprobe.audio import AudioEngine
from netprobe.core.engine import ContinuityMonitor
from netprobe.core.installer import get_data_dir
from netprobe.core.interfaces import discover_network_interfaces
from netprobe.core.logging_csv import OutageLogger, load_config, save_config
from netprobe.core.remote import (
    CONNECTIONS_LOG_FILENAME,
    ConnectionLogger,
    RemoteServerManager,
    snapshot_from_json_dict,
    snapshot_to_json_dict,
)
from netprobe.models import (
    LOG_DIR,
    VERSION,
    get_base_dir,
    resolve_language,
    tr,
)

PID_FILENAME = "netprobe.pid"
DAEMON_STATE_FILENAME = "daemon.json"
DAEMON_LOG_FILENAME = "daemon.log"
IPC_PROTOCOL_VERSION = 2
_MAX_IPC_BYTES = 4 * 1024 * 1024

_ALLOWED_RPC_METHODS = frozenset({
    "add_site",
    "update_site",
    "remove_site",
    "add_reference",
    "update_reference",
    "remove_reference",
    "update_dns_settings",
    "set_interfaces",
    "toggle_interface_alert",
    "reset_to_defaults",
    "get_remote_client_credentials",
    "configure_remote_client",
    "get_runtime_mode",
    "disconnect_remote_client",
    "list_remote_clients",
    "get_remote_client_name",
    "list_remote_servers",
    "add_and_start_remote_server",
    "edit_remote_server_by_id",
    "start_remote_server_by_id",
    "stop_remote_server_by_id",
    "remove_remote_server_by_id",
    "get_server_status_counts",
    "stop_remote_server",
    "set_execution_mode",
    "set_vpn_mode",
})


def _log_daemon_error(data_dir: Path, context: str, exc: BaseException | str) -> None:
    """Append a timestamped error entry to data/logs/daemon.log without raising."""
    try:
        log_path = data_dir / LOG_DIR / DAEMON_LOG_FILENAME
        log_path.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().astimezone().isoformat(timespec="seconds")
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(f"[{ts}] [{context}] {exc}\n")
            if isinstance(exc, BaseException) and exc.__traceback__ is not None:
                traceback.print_exception(type(exc), exc, exc.__traceback__, file=fh)
    except OSError:
        pass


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
    """Atomically write data/netprobe.pid and data/daemon.json with restrictive permissions."""
    import tempfile

    data_dir.mkdir(parents=True, exist_ok=True)
    pp = _pid_path(data_dir)
    sp = _state_path(data_dir)

    def _atomic_write(target: Path, data: bytes, *, restrict: bool) -> None:
        fd, tmp_name = tempfile.mkstemp(dir=str(data_dir), prefix=f".{target.name}.", suffix=".tmp")
        tmp_path = Path(tmp_name)
        try:
            if restrict and os.name != "nt":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp_path, target)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    _atomic_write(pp, str(pid).encode("utf-8"), restrict=False)
    payload = json.dumps({"pid": pid, "port": port, "token": token}, indent=2).encode("utf-8")
    _atomic_write(sp, payload, restrict=True)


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
            if len(buf) > _MAX_IPC_BYTES:
                return {"ok": False, "error": "response_too_large"}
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
                proto = int(resp.get("ipc_protocol", 1))
                if proto >= IPC_PROTOCOL_VERSION:
                    return state
                _log_daemon_error(
                    data_dir,
                    "stale_protocol",
                    f"Stopping outdated daemon pid={pid} port={state['port']} ipc_protocol={proto} < {IPC_PROTOCOL_VERSION}",
                )
                try:
                    ipc_request(int(state["port"]), str(state["token"]), "stop_daemon", timeout_s=1.5)
                except (OSError, ValueError):
                    pass
                deadline = time.monotonic() + 2.0
                while is_pid_alive(pid) and time.monotonic() < deadline:
                    time.sleep(0.1)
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


def _ps_quote(value: str) -> str:
    return value.replace("'", "''")


_EMBED_BOOTSTRAP_CODE = (
    "import os,runpy,sys; "
    "[sys.path.insert(0,p) for p in reversed(os.environ.get('PYTHONPATH','').split(os.pathsep)) "
    "if p and p not in sys.path]; "
    "sys.argv=['netprobe',*sys.argv[1:]]; "
    "runpy.run_module('netprobe',run_name='__main__',alter_sys=True)"
)


def _is_embeddable_python(py_exe: str | Path, base_dir: Path) -> bool:
    """Return True when launching from an unmodified Python Embeddable layout."""
    if (base_dir / "site-packages").is_dir():
        return True
    py_dir = Path(py_exe).resolve().parent
    return any(py_dir.glob("python*._pth"))


def _build_pythonpath_env(base_dir: Path, env: dict[str, str]) -> dict[str, str]:
    """Prepend base_dir and (if present) base_dir/site-packages to PYTHONPATH."""
    bdir = base_dir.resolve()
    entries = [str(bdir)]
    sp = bdir / "site-packages"
    if sp.is_dir():
        entries.append(str(sp))
    prev = env.get("PYTHONPATH", "")
    if prev:
        entries.append(prev)
    env["PYTHONPATH"] = os.pathsep.join(entries)
    return env


def _build_python_module_cmd(py_exe: str, base_dir: Path, extra_args: list[str]) -> list[str]:
    """Build a python invocation that respects PYTHONPATH even under python3xx._pth."""
    if _is_embeddable_python(py_exe, base_dir):
        return [py_exe, "-c", _EMBED_BOOTSTRAP_CODE, *extra_args]
    return [py_exe, "-m", "netprobe", *extra_args]


def _resolve_console_attach_command(base_dir: Path) -> tuple[list[str], str]:
    """Return (argv, shell_command_str) for launching interactive `netprobe --attach-alert`."""
    bdir = base_dir.resolve()
    if os.name == "nt":
        bin_exe = bdir / "bin" / "netprobe.exe"
        if bin_exe.is_file():
            exe = str(bin_exe)
            return [exe, "--attach-alert"], f"& '{_ps_quote(exe)}' --attach-alert"
        venv_py = bdir / ".venv" / "Scripts" / "python.exe"
        if venv_py.is_file():
            py_exe = str(venv_py)
            return [py_exe, "-m", "netprobe", "--attach-alert"], f"& '{_ps_quote(py_exe)}' -m netprobe --attach-alert"
        runtime_py = bdir / "runtime" / "python.exe"
        if runtime_py.is_file():
            py_exe = str(runtime_py)
            argv = _build_python_module_cmd(py_exe, bdir, ["--attach-alert"])
            return argv, f"& '{_ps_quote(py_exe)}' -m netprobe --attach-alert"
        bin_cmd = bdir / "bin" / "netprobe.cmd"
        if bin_cmd.is_file():
            cmd_path = str(bin_cmd)
            return ["cmd.exe", "/c", cmd_path, "--attach-alert"], f"cmd.exe /c \"{cmd_path}\" --attach-alert"
        if getattr(sys, "frozen", False):
            exe = str(Path(sys.executable).resolve())
            return [exe, "--attach-alert"], f"& '{_ps_quote(exe)}' --attach-alert"
        py_path = Path(sys.executable).resolve()
        if py_path.name.lower() == "pythonw.exe":
            console_py = py_path.with_name("python.exe")
            if console_py.is_file():
                py_path = console_py
        py_exe = str(py_path)
        argv = _build_python_module_cmd(py_exe, bdir, ["--attach-alert"])
        return argv, f"& '{_ps_quote(py_exe)}' -m netprobe --attach-alert"

    if getattr(sys, "frozen", False):
        exe = str(Path(sys.executable).resolve())
        return [exe, "--attach-alert"], f"{shlex.quote(exe)} --attach-alert"
    py_exe = str(Path(sys.executable).resolve())
    return [py_exe, "-m", "netprobe", "--attach-alert"], f"{shlex.quote(py_exe)} -m netprobe --attach-alert"


def _log_launch_event(data_dir: Path, log_path: Path | None, msg: str) -> None:
    target = log_path or (data_dir / LOG_DIR / DAEMON_LOG_FILENAME)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().astimezone().isoformat(timespec="seconds")
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(f"[{ts}] [alert_launch] {msg}\n")
    except OSError:
        pass


def launch_fullscreen_attach_terminal(base_dir: Path | None = None, log_path: Path | None = None) -> bool:
    """Open a maximized/fullscreen terminal running `netprobe --attach-alert` directly (no PowerShell delay)."""
    bdir = (base_dir or get_base_dir()).resolve()
    ddir = get_data_dir(bdir)
    argv, cmd_str = _resolve_console_attach_command(bdir)

    if os.name == "nt":
        env = os.environ.copy()
        if not getattr(sys, "frozen", False):
            _build_pythonpath_env(bdir, env)

        wt = shutil.which("wt.exe")
        if wt:
            wt_cmd = [wt, "--maximized", "-d", str(bdir), "--", *argv]
            _log_launch_event(ddir, log_path, f"cwd={bdir} cmd={wt_cmd!r}")
            try:
                subprocess.Popen(
                    wt_cmd,
                    cwd=str(bdir),
                    env=env,
                    stdin=None,
                    stdout=None,
                    stderr=None,
                    close_fds=True,
                )
                return True
            except OSError as exc:
                _log_launch_event(ddir, log_path, f"wt.exe failed: {exc}")

        _log_launch_event(ddir, log_path, f"cwd={bdir} fallback_cmd={argv!r}")
        kwargs: dict[str, Any] = {
            "cwd": str(bdir),
            "env": env,
            "stdin": None,
            "stdout": None,
            "stderr": None,
            "creationflags": getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
            "close_fds": True,
        }
        startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
        if startupinfo_cls is not None:
            si = startupinfo_cls()
            si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 1)
            si.wShowWindow = 3  # SW_MAXIMIZE
            kwargs["startupinfo"] = si
        try:
            subprocess.Popen(argv, **kwargs)
            return True
        except OSError as exc:
            _log_launch_event(ddir, log_path, f"direct console fallback failed: {exc}")
            return False

    # Linux / macOS fallback
    if sys.platform == "darwin":
        mac_cmd = ["open", "-a", "Terminal", str(bdir)]
        _log_launch_event(ddir, log_path, f"cwd={bdir} cmd={mac_cmd!r}")
        try:
            subprocess.Popen(mac_cmd, cwd=str(bdir))
            return True
        except OSError as exc:
            _log_launch_event(ddir, log_path, f"Terminal launch failed: {exc}")
            return False
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        for term, args in (
            ("gnome-terminal", ["--full-screen", "--", "sh", "-c", f"{cmd_str}; exec sh"]),
            ("xterm", ["-fullscreen", "-e", shlex.quote(cmd_str)]),
        ):
            exe = shutil.which(term)
            if exe:
                full_cmd = [exe, *args]
                _log_launch_event(ddir, log_path, f"cwd={bdir} cmd={full_cmd!r}")
                try:
                    subprocess.Popen(full_cmd, cwd=str(bdir), start_new_session=True)
                    return True
                except OSError as exc:
                    _log_launch_event(ddir, log_path, f"{term} failed: {exc}")
                    continue
    _log_launch_event(ddir, log_path, "Outage detected in headless mode; no GUI terminal emulator available.")
    return False


def _choose_windows_pythonw(base_dir: Path | None = None) -> str:
    if getattr(sys, "frozen", False):
        return sys.executable
    if base_dir is not None:
        rt_dir = base_dir.resolve() / "runtime"
        rt_pw = rt_dir / "pythonw.exe"
        if rt_pw.is_file():
            return str(rt_pw)
        rt_py = rt_dir / "python.exe"
        if rt_py.is_file():
            return str(rt_py)
    py = Path(sys.executable)
    pw = py.with_name("pythonw.exe")
    return str(pw if pw.is_file() else py)


def spawn_detached_daemon(
    *,
    base_dir: Path | None = None,
    data_dir: Path | None = None,
    wait_timeout_s: float = 10.0,
    lang: str = "en",
) -> tuple[bool, str, dict[str, Any] | None]:
    """Launch `netprobe --daemon` completely detached from the current console and wait for IPC readiness."""
    bdir = (base_dir or get_base_dir()).resolve()
    ddir = (data_dir or get_data_dir(bdir)).resolve()
    ddir.mkdir(parents=True, exist_ok=True)
    log_dir = ddir / LOG_DIR
    log_dir.mkdir(parents=True, exist_ok=True)
    dlog = log_dir / DAEMON_LOG_FILENAME

    # Clean stale PID/IPC files ONCE before spawning (never inside the wait loop)
    existing = cleanup_stale_daemon_files(ddir)
    if existing is not None:
        return True, "", existing

    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "--daemon"]
    else:
        py_exe = _choose_windows_pythonw(bdir) if os.name == "nt" else sys.executable
        cmd = _build_python_module_cmd(py_exe, bdir, ["--daemon"])

    env = os.environ.copy()
    if not getattr(sys, "frozen", False):
        _build_pythonpath_env(bdir, env)

    log_start_pos = dlog.stat().st_size if dlog.is_file() else 0
    with open(dlog, "a", encoding="utf-8") as log_fh:
        kwargs: dict[str, Any] = {
            "cwd": str(bdir),
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": log_fh,
            "stderr": log_fh,
        }
        if os.name == "nt":
            CREATE_NEW_PROCESS_GROUP = 0x00000200
            CREATE_NO_WINDOW = 0x08000000
            kwargs["creationflags"] = CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        else:
            kwargs["start_new_session"] = True
        try:
            proc = subprocess.Popen(cmd, **kwargs)
        except OSError as exc:
            _log_daemon_error(ddir, "spawn_daemon", exc)
            return False, tr(lang, "daemon_start_timeout_detail", detail=str(exc)), None

    deadline = time.monotonic() + wait_timeout_s
    while time.monotonic() < deadline:
        st = read_daemon_state(ddir)
        if st is not None:
            try:
                resp = ipc_request(int(st["port"]), str(st["token"]), "ping", timeout_s=1.0)
                if resp.get("ok") and int(resp.get("ipc_protocol", 1)) >= IPC_PROTOCOL_VERSION:
                    return True, "", st
            except (OSError, ValueError):
                pass
        if proc.poll() is not None:
            break
        time.sleep(0.15)

    detail = ""
    try:
        if dlog.is_file():
            with open(dlog, "rb") as fh:
                fh.seek(log_start_pos)
                new_text = fh.read().decode("utf-8", errors="replace")
            lines = [ln.strip() for ln in new_text.splitlines() if ln.strip()]
            if lines:
                detail = lines[-1]
    except OSError:
        pass
    if not detail and proc.poll() is not None:
        detail = f"exit code {proc.returncode}"
    err_msg = (
        tr(lang, "daemon_start_timeout_detail", detail=detail)
        if detail
        else tr(lang, "daemon_start_timeout")
    )
    return False, err_msg, None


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
            if not isinstance(req, dict):
                resp: dict[str, Any] = {"ok": False, "error": "invalid_request"}
            else:
                tok = str(req.get("token", ""))
                if not hmac.compare_digest(tok.encode("utf-8"), self.token.encode("utf-8")):
                    resp = {"ok": False, "error": "unauthorized"}
                else:
                    cmd = str(req.get("cmd", ""))
                    payload = req.get("payload")
                    if not isinstance(payload, dict):
                        payload = {}
                    resp = self._dispatch_command(cmd, payload)
            writer.write((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
            await writer.drain()
        except Exception as exc:
            _log_daemon_error(self.data_dir, "ipc_client", exc)
            try:
                writer.write((json.dumps({"ok": False, "error": "ipc_error"}) + "\n").encode("utf-8"))
                await writer.drain()
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def _dispatch_command(self, cmd: str, payload: dict[str, Any]) -> dict[str, Any]:
        if cmd == "ping":
            return {"ok": True, "version": VERSION, "pid": os.getpid(), "ipc_protocol": IPC_PROTOCOL_VERSION}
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
                new_cfg = dict(payload["config"])
                # Never allow IPC set_config to overwrite encrypted tokens with "[redacted]" or plaintext.
                cur_cfg = self.monitor.config
                cur_cli = cur_cfg.get("remote_client") or {}
                new_cli = new_cfg.get("remote_client")
                if isinstance(new_cli, dict):
                    nt = str(new_cli.get("token_enc", "")).strip()
                    if nt == "[redacted]" or (nt and not nt.startswith("enc:")):
                        new_cli = dict(new_cli)
                        same_target = (
                            str(new_cli.get("host", "")).strip() == str(cur_cli.get("host", "")).strip()
                            and int(new_cli.get("port", 0) or 0) == int(cur_cli.get("port", 0) or 0)
                        )
                        new_cli["token_enc"] = str(cur_cli.get("token_enc", "")) if same_target else ""
                        new_cfg["remote_client"] = new_cli
                cur_clients_map = {
                    (str(c.get("host", "")).strip(), int(c.get("port", 0))): str(c.get("token_enc", ""))
                    for c in (cur_cfg.get("remote_clients") or [])
                    if isinstance(c, dict)
                }
                if isinstance(new_cfg.get("remote_clients"), list):
                    sanitized_clients = []
                    for c in new_cfg["remote_clients"]:
                        if not isinstance(c, dict):
                            continue
                        cd = dict(c)
                        nt = str(cd.get("token_enc", "")).strip()
                        ck = (str(cd.get("host", "")).strip(), int(cd.get("port", 0) or 0))
                        if nt == "[redacted]" or (nt and not nt.startswith("enc:")):
                            cd["token_enc"] = cur_clients_map.get(ck, "")
                        sanitized_clients.append(cd)
                    new_cfg["remote_clients"] = sanitized_clients
                cur_srvs_map = {
                    str(s.get("id") or f"{s.get('host', '')}:{s.get('port', '')}"): str(s.get("token_enc", ""))
                    for s in (cur_cfg.get("remote_servers") or [])
                    if isinstance(s, dict)
                }
                if isinstance(new_cfg.get("remote_servers"), list):
                    sanitized_srvs = []
                    for s in new_cfg["remote_servers"]:
                        if not isinstance(s, dict):
                            continue
                        sd = dict(s)
                        nt = str(sd.get("token_enc", "")).strip()
                        hp_id = f"{str(sd.get('host', '')).strip()}:{int(sd.get('port', 0) or 0)}"
                        sid = str(sd.get("id") or hp_id).strip()
                        if nt == "[redacted]" or (nt and not nt.startswith("enc:")):
                            sd["token_enc"] = cur_srvs_map.get(sid, "") if sid == hp_id else ""
                        sanitized_srvs.append(sd)
                    new_cfg["remote_servers"] = sanitized_srvs
                if isinstance(new_cfg.get("remote_server"), dict):
                    leg = dict(new_cfg["remote_server"])
                    lnt = str(leg.get("token_enc", "")).strip()
                    if lnt == "[redacted]" or (lnt and not lnt.startswith("enc:")):
                        leg["token_enc"] = ""
                    new_cfg["remote_server"] = leg
                save_config(self.monitor.config_path, new_cfg)
                cfg, _w = load_config(self.monitor.config_path)
                with self.monitor._lock:
                    self.monitor.config = cfg
                    self.monitor.language = resolve_language(cfg.get("language", "auto"))
                    self.monitor._config_generation += 1
            return {"ok": True}
        if cmd == "rpc":
            method = str(payload.get("method", ""))
            if method not in _ALLOWED_RPC_METHODS:
                return {"ok": False, "error": f"disallowed_rpc:{method}"}
            args = payload.get("args", [])
            kwargs = payload.get("kwargs", {})
            if not isinstance(args, list) or not isinstance(kwargs, dict):
                return {"ok": False, "error": "invalid_rpc_params"}
            fn = getattr(self.monitor, method)
            res = fn(*args, **kwargs)
            if method == "configure_remote_client" and isinstance(res, tuple) and len(res) == 3 and isinstance(res[2], dict):
                res = (res[0], res[1], snapshot_to_json_dict(res[2]))
            elif method == "get_remote_client_credentials" and isinstance(res, tuple) and len(res) >= 5:
                # Never expose decrypted plaintext remote tokens over plaintext localhost IPC.
                res = (res[0], res[1], res[2], res[3], "")
            elif method == "list_remote_clients" and isinstance(res, list):
                res = [
                    (it[0], it[1], it[2], "") if (isinstance(it, (list, tuple)) and len(it) >= 4) else it
                    for it in res
                ]
            safe_cfg = dict(self.monitor.config)
            if isinstance(safe_cfg.get("remote_client"), dict):
                rc = dict(safe_cfg["remote_client"])
                if rc.get("token_enc"):
                    rc["token_enc"] = "[redacted]"
                safe_cfg["remote_client"] = rc
            if isinstance(safe_cfg.get("remote_clients"), list):
                safe_cfg["remote_clients"] = [
                    {**dict(c), "token_enc": "[redacted]"} if (isinstance(c, dict) and c.get("token_enc")) else c
                    for c in safe_cfg["remote_clients"]
                ]
            if isinstance(safe_cfg.get("remote_servers"), list):
                safe_cfg["remote_servers"] = [
                    {**dict(s), "token_enc": "[redacted]"} if (isinstance(s, dict) and s.get("token_enc")) else s
                    for s in safe_cfg["remote_servers"]
                ]
            if isinstance(safe_cfg.get("remote_server"), dict):
                rs = dict(safe_cfg["remote_server"])
                if rs.get("token_enc"):
                    rs["token_enc"] = "[redacted]"
                safe_cfg["remote_server"] = rs
            return {
                "ok": True,
                "result": res,
                "state": self._serialize_state(),
                "config": safe_cfg,
            }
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
            try:
                self.monitor.run_cycle()
                snap = self._serialize_state()
                if self._watcher.evaluate(snap, ui_attached=self.ui_attached):
                    try:
                        self._on_alert_reopen()
                    except Exception as exc:
                        _log_daemon_error(self.data_dir, "alert_reopen", exc)
            except Exception as exc:
                _log_daemon_error(self.data_dir, "probe_loop", exc)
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
        *,
        auto_attach: bool = True,
    ) -> None:
        self.daemon_port = int(port)
        self.daemon_token = str(token)
        self.config_path = config_path
        self.logger = logger
        self.audio = audio
        self.remote_manager = RemoteServerManager()
        self.is_daemon_client = True
        self.ipc_connected = False
        self.ipc_error = ""
        self._last_rpc_error = ""
        self.ipc_reconnect_attempts = 0
        self._data_dir = logger.path.parent.parent if logger.path.parent.name == LOG_DIR else logger.path.parent
        self.conn_logger = ConnectionLogger(self._data_dir / LOG_DIR / CONNECTIONS_LOG_FILENAME)

        cfg, _w = load_config(config_path)
        self.config: dict[str, Any] = cfg
        self.language: str = resolve_language(cfg.get("language", "auto"))
        self._last_snap: dict[str, Any] = {}
        self.contexts: list[Any] = []
        self._attached = False
        self._connecting = not auto_attach
        if auto_attach:
            self.attach()

    @property
    def remote_server(self) -> Any:
        return None

    def attach(self) -> None:
        resp = ipc_request(self.daemon_port, self.daemon_token, "attach_ui")
        if resp.get("ok") and isinstance(resp.get("state"), dict):
            self._attached = True
            self._connecting = False
            self.ipc_connected = True
            self.ipc_error = ""
            self.ipc_reconnect_attempts = 0
            self._last_snap = snapshot_from_json_dict(resp["state"])

    def detach(self) -> None:
        if self._attached:
            try:
                ipc_request(self.daemon_port, self.daemon_token, "detach_ui", timeout_s=1.0)
            except (OSError, ValueError):
                pass
            self._attached = False

    def stop_daemon(self) -> bool:
        try:
            resp = ipc_request(self.daemon_port, self.daemon_token, "stop_daemon", timeout_s=1.5)
            self._attached = False
            self.ipc_connected = False
            return bool(resp.get("ok"))
        except (OSError, ValueError):
            return False

    def run_cycle(self) -> None:
        """Fetch latest state from the daemon with automatic reconnect and error logging."""
        try:
            if not self._attached:
                self.attach()
                if self._attached:
                    return
            resp = ipc_request(self.daemon_port, self.daemon_token, "get_state", timeout_s=2.0)
            if resp.get("ok") and isinstance(resp.get("state"), dict):
                self._last_snap = snapshot_from_json_dict(resp["state"])
                self._connecting = False
                self.ipc_connected = True
                self.ipc_error = ""
                self.ipc_reconnect_attempts = 0
                return
            raise RuntimeError(str(resp.get("error") or "invalid_ipc_response"))
        except (OSError, ValueError, RuntimeError) as exc:
            self._connecting = False
            self.ipc_connected = False
            self.ipc_error = str(exc)
            self.ipc_reconnect_attempts += 1
            _log_daemon_error(self._data_dir, "client_ipc", exc)
            # Attempt transparent reconnect in case daemon restarted on a new port
            st = read_daemon_state(self._data_dir)
            if st is not None:
                new_port = int(st.get("port", 0))
                new_tok = str(st.get("token", ""))
                if new_port > 0 and new_tok and (new_port != self.daemon_port or new_tok != self.daemon_token):
                    self.daemon_port = new_port
                    self.daemon_token = new_tok
                    try:
                        self.attach()
                    except (OSError, ValueError, RuntimeError) as rec_exc:
                        _log_daemon_error(self._data_dir, "client_reconnect", rec_exc)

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
            "internet_outages": 0,
            "availability": 100.0,
            "uptime_s": 0.0,
            "session_s": 0.0,
            "last_outage_ts": None,
            "profile": {},
        }
        # Enforce local client alarm & language preferences
        snap["language"] = self.language
        snap["alarm_mode"] = str(self.config.get("alarm_mode", "continuity"))
        snap["audio_enabled"] = bool(self.config.get("audio_enabled", True))
        snap["visual_mode"] = bool(self.config.get("visual_mode", False))
        snap["daemon_ipc_connecting"] = self._connecting
        snap["daemon_ipc_connected"] = self.ipc_connected
        snap["daemon_ipc_error"] = self.ipc_error
        return snap

    def _push_config(self) -> None:
        # Never write the redacted client-side config dict directly to config.json;
        # let the daemon (which holds the real encrypted token_enc values) persist atomically.
        try:
            ipc_request(self.daemon_port, self.daemon_token, "set_config", {"config": self.config}, timeout_s=1.5)
        except OSError:
            pass

    def _ipc_unavailable_msg(self, detail: str = "") -> str:
        if detail:
            return tr(self.language, "daemon_ipc_unavailable_detail", detail=detail)
        return tr(self.language, "daemon_ipc_unavailable")

    def _rpc(self, method: str, *args: Any, default: Any = None, **kwargs: Any) -> Any:
        self._last_rpc_error = ""
        try:
            resp = ipc_request(
                self.daemon_port,
                self.daemon_token,
                "rpc",
                {"method": method, "args": list(args), "kwargs": kwargs},
                timeout_s=5.0,
            )
            if not resp.get("ok"):
                err_str = str(resp.get("error") or "rpc_failed")
                self._last_rpc_error = err_str
                _log_daemon_error(
                    self._data_dir,
                    f"client_rpc:{method}",
                    f"host=127.0.0.1 port={self.daemon_port} error={err_str}",
                )
                return default
            if isinstance(resp.get("state"), dict):
                self._last_snap = snapshot_from_json_dict(resp["state"])
            if isinstance(resp.get("config"), dict):
                self.config = resp["config"]
            self.ipc_connected = True
            self.ipc_error = ""
            self.ipc_reconnect_attempts = 0
            return resp.get("result")
        except (OSError, ValueError, RuntimeError) as exc:
            err_str = str(exc)
            self._last_rpc_error = err_str
            self.ipc_connected = False
            self.ipc_error = err_str
            self.ipc_reconnect_attempts += 1
            _log_daemon_error(
                self._data_dir,
                f"client_rpc:{method}",
                f"host=127.0.0.1 port={self.daemon_port} error={err_str}",
            )
            return default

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
        self._rpc("set_vpn_mode", bool(enabled), bool(use_temp_default))

    def get_execution_mode(self) -> str:
        return str(self.config.get("execution_mode", "client"))

    def set_execution_mode(self, mode: str) -> None:
        self.config["execution_mode"] = mode
        self._rpc("set_execution_mode", mode)

    def list_available_interfaces(self) -> list[Any]:
        return discover_network_interfaces()

    def add_site(
        self,
        host: str,
        port: int,
        name: str = "",
        method: str = "tcp",
        mute_when_internet_down: bool = True,
        interfaces: list[str] | None = None,
    ) -> tuple[bool, str]:
        res = self._rpc(
            "add_site",
            host,
            port,
            name=name,
            method=method,
            mute_when_internet_down=mute_when_internet_down,
            interfaces=interfaces,
            default=None,
        )
        return (bool(res[0]), str(res[1])) if isinstance(res, (list, tuple)) and len(res) >= 2 else (False, self._ipc_unavailable_msg(self._last_rpc_error))

    def update_site(
        self,
        index: int,
        host: str,
        port: int,
        name: str = "",
        method: str = "tcp",
        mute_when_internet_down: bool = True,
        interfaces: list[str] | None = None,
    ) -> tuple[bool, str]:
        res = self._rpc(
            "update_site",
            index,
            host,
            port,
            name=name,
            method=method,
            mute_when_internet_down=mute_when_internet_down,
            interfaces=interfaces,
            default=None,
        )
        return (bool(res[0]), str(res[1])) if isinstance(res, (list, tuple)) and len(res) >= 2 else (False, self._ipc_unavailable_msg(self._last_rpc_error))

    def remove_site(self, index: int) -> tuple[bool, str]:
        res = self._rpc("remove_site", index, default=None)
        return (bool(res[0]), str(res[1])) if isinstance(res, (list, tuple)) and len(res) >= 2 else (False, self._ipc_unavailable_msg(self._last_rpc_error))

    def add_reference(
        self,
        host: str,
        port: int,
        name: str = "",
        method: str = "tcp",
        interfaces: list[str] | None = None,
    ) -> tuple[bool, str]:
        res = self._rpc(
            "add_reference",
            host,
            port,
            name=name,
            method=method,
            interfaces=interfaces,
            default=None,
        )
        return (bool(res[0]), str(res[1])) if isinstance(res, (list, tuple)) and len(res) >= 2 else (False, self._ipc_unavailable_msg(self._last_rpc_error))

    def update_reference(
        self,
        index: int,
        host: str,
        port: int,
        name: str = "",
        method: str = "tcp",
        interfaces: list[str] | None = None,
    ) -> tuple[bool, str]:
        res = self._rpc(
            "update_reference",
            index,
            host,
            port,
            name=name,
            method=method,
            interfaces=interfaces,
            default=None,
        )
        return (bool(res[0]), str(res[1])) if isinstance(res, (list, tuple)) and len(res) >= 2 else (False, self._ipc_unavailable_msg(self._last_rpc_error))

    def remove_reference(self, index: int) -> tuple[bool, str]:
        res = self._rpc("remove_reference", index, default=None)
        return (bool(res[0]), str(res[1])) if isinstance(res, (list, tuple)) and len(res) >= 2 else (False, self._ipc_unavailable_msg(self._last_rpc_error))

    def update_dns_settings(self, enabled: bool, hostname: str, dns_server: str = "") -> tuple[bool, str]:
        res = self._rpc("update_dns_settings", enabled, hostname, dns_server=dns_server, default=None)
        return (bool(res[0]), str(res[1])) if isinstance(res, (list, tuple)) and len(res) >= 2 else (False, self._ipc_unavailable_msg(self._last_rpc_error))

    def set_interfaces(self, specs: list[str]) -> tuple[bool, str]:
        res = self._rpc("set_interfaces", specs, default=None)
        return (bool(res[0]), str(res[1])) if isinstance(res, (list, tuple)) and len(res) >= 2 else (False, self._ipc_unavailable_msg(self._last_rpc_error))

    def toggle_interface_alert(self, iface_name: str) -> bool:
        return bool(self._rpc("toggle_interface_alert", iface_name, default=True))

    def reset_to_defaults(self) -> str:
        res = self._rpc("reset_to_defaults", default="")
        return str(res or "")

    def get_remote_client_credentials(self) -> tuple[bool, str, int, bool, str]:
        res = self._rpc("get_remote_client_credentials", default=[False, "", 8787, True, ""])
        if isinstance(res, (list, tuple)) and len(res) >= 5:
            return bool(res[0]), str(res[1]), int(res[2]), bool(res[3]), str(res[4])
        return (False, "", 8787, True, "")

    def get_runtime_mode(self) -> str:
        from netprobe.core.installer import get_runtime_mode as _get_rm
        return str(self._rpc("get_runtime_mode", default=_get_rm()) or "portable")

    def configure_remote_client(
        self,
        host: str,
        port: int,
        use_auth: bool,
        raw_token: str = "",
        name: str = "",
        remember: bool = True,
    ) -> tuple[bool, str, dict[str, Any] | None]:
        res = self._rpc(
            "configure_remote_client",
            host,
            port,
            use_auth,
            raw_token=raw_token,
            name=name,
            remember=remember,
            default=None,
        )
        if isinstance(res, (list, tuple)) and len(res) >= 3:
            snap = snapshot_from_json_dict(res[2]) if isinstance(res[2], dict) else None
            return bool(res[0]), str(res[1]), snap
        return (False, self._ipc_unavailable_msg(self._last_rpc_error), None)

    def disconnect_remote_client(self, host: str = "", port: int = 0) -> str:
        return str(self._rpc("disconnect_remote_client", host=host, port=port, default="") or "")

    def list_remote_clients(self) -> list[tuple[str, int, bool, str]]:
        res = self._rpc("list_remote_clients", default=[])
        if not isinstance(res, list):
            return []
        out: list[tuple[str, int, bool, str]] = []
        for item in res:
            if isinstance(item, (list, tuple)) and len(item) >= 4:
                out.append((str(item[0]), int(item[1]), bool(item[2]), str(item[3])))
        return out

    def get_remote_client_name(self, host: str, port: int) -> str:
        return str(self._rpc("get_remote_client_name", host, port, default="") or "")

    def list_remote_servers(self) -> list[dict[str, Any]]:
        res = self._rpc("list_remote_servers", default=[])
        return [dict(item) for item in res if isinstance(item, dict)] if isinstance(res, list) else []

    def add_and_start_remote_server(
        self,
        ip: str,
        port: int,
        use_auth: bool,
        raw_token: str = "",
        name: str = "",
    ) -> tuple[bool, str, str]:
        res = self._rpc(
            "add_and_start_remote_server",
            ip,
            port,
            use_auth,
            raw_token=raw_token,
            name=name,
            default=None,
        )
        if isinstance(res, (list, tuple)) and len(res) >= 3:
            return bool(res[0]), str(res[1]), str(res[2])
        return (False, self._ipc_unavailable_msg(self._last_rpc_error), "")

    def edit_remote_server_by_id(
        self,
        old_id: str,
        ip: str,
        port: int,
        use_auth: bool,
        raw_token: str = "",
        name: str = "",
    ) -> tuple[bool, str, str]:
        res = self._rpc(
            "edit_remote_server_by_id",
            old_id,
            ip,
            port,
            use_auth,
            raw_token=raw_token,
            name=name,
            default=None,
        )
        if isinstance(res, (list, tuple)) and len(res) >= 3:
            return bool(res[0]), str(res[1]), str(res[2])
        return (False, self._ipc_unavailable_msg(self._last_rpc_error), "")

    def start_remote_server_by_id(self, server_id: str) -> tuple[bool, str]:
        res = self._rpc("start_remote_server_by_id", server_id, default=None)
        return (bool(res[0]), str(res[1])) if isinstance(res, (list, tuple)) and len(res) >= 2 else (False, self._ipc_unavailable_msg(self._last_rpc_error))

    def stop_remote_server_by_id(self, server_id: str) -> str:
        return str(self._rpc("stop_remote_server_by_id", server_id, default="") or "")

    def remove_remote_server_by_id(self, server_id: str) -> tuple[bool, str]:
        res = self._rpc("remove_remote_server_by_id", server_id, default=None)
        return (bool(res[0]), str(res[1])) if isinstance(res, (list, tuple)) and len(res) >= 2 else (False, self._ipc_unavailable_msg(self._last_rpc_error))

    def get_server_status_counts(self) -> tuple[int, int, int]:
        if not self.ipc_connected:
            return (0, 0, 0)
        res = self._rpc("get_server_status_counts", default=[0, 0, 0])
        if isinstance(res, (list, tuple)) and len(res) >= 3:
            return int(res[0]), int(res[1]), int(res[2])
        return (0, 0, 0)

    def stop_remote_server(self) -> str:
        return str(self._rpc("stop_remote_server", default="") or "")
