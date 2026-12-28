# Copyright 2026 Sandra Gabriela Puerto Torres
# Licensed under the Apache License, Version 2.0
"""User-space installation, portable mode detection, PATH management, and safe uninstall (zero rich/textual)."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from netprobe.models import VERSION, get_base_dir

VERSION_MARKER_FILE = ".netprobe_version"
_POSIX_BLOCK_START = "# >>> netprobe PATH >>>"
_POSIX_BLOCK_END = "# <<< netprobe PATH <<<"

_IGNORE_NAMES = {
    ".git",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    "logs",
    "data",
    "backups",
    "releases",
    "build",
    "dist",
    "config.json",
    "connections_history.jsonl",
    ".netprobe.key",
    ".remote.key",
}


def get_user_install_dir(
    *,
    is_windows: bool | None = None,
    home: Path | None = None,
    local_appdata: str | None = None,
) -> Path:
    """Return the fixed per-user installation directory (no admin privileges required)."""
    win = (os.name == "nt") if is_windows is None else is_windows
    base_home = (home or Path.home()).resolve()
    if win:
        la = local_appdata if local_appdata is not None else os.environ.get("LOCALAPPDATA", "")
        root = Path(la).resolve() if la.strip() else (base_home / "AppData" / "Local")
        return root / "Netprobe"
    return base_home / ".local" / "share" / "netprobe"


def get_bin_dir(
    install_dir: Path,
    *,
    is_windows: bool | None = None,
    home: Path | None = None,
) -> Path:
    """Return the user-space bin directory holding the netprobe launcher."""
    win = (os.name == "nt") if is_windows is None else is_windows
    if win:
        return install_dir / "bin"
    base_home = (home or Path.home()).resolve()
    return base_home / ".local" / "bin"


def get_launcher_path(
    install_dir: Path,
    *,
    is_windows: bool | None = None,
    home: Path | None = None,
) -> Path:
    """Return the launcher script/binary path inside the user-space bin directory."""
    win = (os.name == "nt") if is_windows is None else is_windows
    bdir = get_bin_dir(install_dir, is_windows=win, home=home)
    return bdir / ("netprobe.cmd" if win else "netprobe")


def _win_msi_install_dirs() -> list[Path]:
    """Return active Windows MSI / per-user WixAppFolder install directories if present."""
    if os.name != "nt":
        return []
    candidates: list[Path] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        s = raw.strip().strip('"').rstrip("\\/")
        if not s:
            return
        try:
            p = Path(s).resolve()
        except OSError:
            return
        key = str(p).lower()
        if key not in seen and p.is_dir():
            seen.add(key)
            candidates.append(p)

    try:
        import winreg  # type: ignore[import-not-found]

        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for reg_subkey in (r"Software\IsoraCloudGroup\Netprobe", r"Software\SandraPuerto\Netprobe"):
                try:
                    with winreg.OpenKey(hive, reg_subkey) as k:
                        val, _ = winreg.QueryValueEx(k, "InstallLocation")
                        if isinstance(val, str):
                            _add(val)
                except OSError:
                    pass
            try:
                with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Uninstall") as uk:
                    idx = 0
                    while True:
                        try:
                            sub_name = winreg.EnumKey(uk, idx)
                            idx += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(uk, sub_name) as sk:
                                dname, _ = winreg.QueryValueEx(sk, "DisplayName")
                                if str(dname).strip() == "Netprobe":
                                    iloc, _ = winreg.QueryValueEx(sk, "InstallLocation")
                                    if isinstance(iloc, str):
                                        _add(iloc)
                        except OSError:
                            continue
            except OSError:
                pass
    except Exception:
        pass

    la = os.environ.get("LOCALAPPDATA", "").strip()
    if la:
        wix_per_user = Path(la) / "Apps" / "Netprobe"
        if (wix_per_user / "netprobe").is_dir() and (wix_per_user / "bin" / "netprobe.cmd").is_file():
            _add(str(wix_per_user))
    return candidates


def is_installed_runtime(
    base_dir: Path | None = None,
    install_dir: Path | None = None,
) -> bool:
    """Return True when the currently running process lives inside a user-space or MSI install directory."""
    cur = (base_dir or get_base_dir()).resolve()
    inst = (install_dir or get_user_install_dir()).resolve()
    try:
        cur.relative_to(inst)
        return True
    except ValueError:
        pass
    if install_dir is None and os.name == "nt":
        if _is_under_program_files(cur):
            return True
        if (cur / "netprobe.ico").is_file() and (cur / "netprobe").is_dir():
            return True
        for msi_dir in _win_msi_install_dirs():
            try:
                cur.relative_to(msi_dir)
                return True
            except ValueError:
                continue
    return False


def get_runtime_mode(
    base_dir: Path | None = None,
    install_dir: Path | None = None,
) -> str:
    """Return 'installed' when running from user-space install, MSI dir, or Program Files, else 'portable'."""
    return "installed" if is_installed_runtime(base_dir, install_dir) else "portable"


def _is_under_program_files(path: Path) -> bool:
    """Return True when path lives inside Windows Program Files directories."""
    norm = str(path.resolve()).rstrip("\\/").lower()
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        root = os.environ.get(var, "").strip()
        if not root:
            continue
        r_norm = str(Path(root).resolve()).rstrip("\\/").lower()
        if norm == r_norm or norm.startswith(r_norm + "\\"):
            return True
    return False


def get_data_dir(
    base_dir: Path | None = None,
    install_dir: Path | None = None,
) -> Path:
    """Return the centralized runtime data directory (<install_dir>/data or <base_dir>/data).

    For All-Users Windows installs under Program Files (or non-writable base dirs),
    fall back to the per-user install data directory (%LOCALAPPDATA%\\Netprobe\\data).
    """
    cur = (base_dir or get_base_dir()).resolve()
    inst = (install_dir or get_user_install_dir()).resolve()
    if os.name == "nt" and _is_under_program_files(cur):
        return inst / "data"
    if install_dir is not None and is_installed_runtime(cur, inst):
        return inst / "data"
    candidate = cur / "data"
    try:
        candidate.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        return inst / "data"
    except OSError:
        return candidate
    return candidate


def migrate_legacy_runtime_data(base_dir: Path, data_dir: Path) -> list[str]:
    """Safely migrate legacy root runtime files (config.json, .netprobe.key, logs/) into data/ without overwriting."""
    warnings: list[str] = []
    src_root = base_dir.resolve()
    dst_root = data_dir.resolve()
    if src_root == dst_root:
        return warnings
    try:
        dst_root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return [f"Could not create data directory {dst_root}: {exc}"]

    for fname in ("config.json", ".netprobe.key"):
        old_f = src_root / fname
        new_f = dst_root / fname
        if old_f.is_file() and not new_f.exists():
            try:
                shutil.move(str(old_f), str(new_f))
                if fname == ".netprobe.key" and os.name != "nt":
                    try:
                        os.chmod(new_f, 0o600)
                    except OSError:
                        pass
            except OSError as exc:
                warnings.append(f"Could not migrate {fname} to {new_f}: {exc}")

    old_logs = src_root / "logs"
    new_logs = dst_root / "logs"
    if old_logs.is_dir():
        try:
            new_logs.mkdir(parents=True, exist_ok=True)
            for item in list(old_logs.iterdir()):
                if item.is_file():
                    dest_item = new_logs / item.name
                    if not dest_item.exists():
                        shutil.move(str(item), str(dest_item))
            if not any(old_logs.iterdir()):
                old_logs.rmdir()
        except OSError as exc:
            warnings.append(f"Could not migrate logs/ to {new_logs}: {exc}")

    legacy_csv = src_root / "outages.csv"
    new_csv = new_logs / "outages.csv"
    if legacy_csv.is_file() and not new_csv.exists():
        try:
            new_logs.mkdir(parents=True, exist_ok=True)
            shutil.move(str(legacy_csv), str(new_csv))
        except OSError as exc:
            warnings.append(f"Could not migrate outages.csv to {new_csv}: {exc}")

    return warnings


def read_installed_version(install_dir: Path) -> str:
    """Read the installed Netprobe version from marker or models.py if present."""
    marker = install_dir / VERSION_MARKER_FILE
    if marker.is_file():
        try:
            ver = marker.read_text(encoding="utf-8").strip()
            if ver:
                return ver
        except OSError:
            pass
    models_py = install_dir / "netprobe" / "models.py"
    if models_py.is_file():
        try:
            m = re.search(r'VERSION\s*=\s*["\']([^"\']+)["\']', models_py.read_text(encoding="utf-8"))
            if m:
                return m.group(1).strip()
        except OSError:
            pass
    return ""


def has_existing_installation(install_dir: Path) -> bool:
    """Return True if install_dir already contains a previous Netprobe installation."""
    if not install_dir.exists():
        return False
    return any(
        (install_dir / p).exists()
        for p in (VERSION_MARKER_FILE, "netprobe", "bin", "pyproject.toml", ".venv")
    )


def normalize_path_entry(entry: str, *, case_insensitive: bool | None = None) -> str:
    """Normalize a PATH entry (strip quotes/trailing slashes) for duplicate-free comparison."""
    cleaned = entry.strip().strip('"').strip()
    if not cleaned:
        return ""
    ci = (os.name == "nt") if case_insensitive is None else case_insensitive
    # Preserve drive root like C:\ while trimming trailing slashes on subdirectories
    if len(cleaned) > 3 or (len(cleaned) == 3 and cleaned[1:] not in (":\\", ":/")):
        cleaned = cleaned.rstrip("\\/")
    elif cleaned == "/":
        pass
    else:
        cleaned = cleaned.rstrip("\\/") or cleaned
    if ci:
        cleaned = cleaned.replace("/", "\\").lower()
    return cleaned


def add_to_path_string(
    raw_path: str,
    target_dir: str,
    sep: str = os.pathsep,
    *,
    case_insensitive: bool | None = None,
) -> tuple[str, bool]:
    """Append target_dir to raw_path without expanding variables or creating duplicates."""
    norm_target = normalize_path_entry(target_dir, case_insensitive=case_insensitive)
    if not norm_target:
        return raw_path, False
    parts = [p for p in raw_path.split(sep) if p.strip()]
    for p in parts:
        if normalize_path_entry(p, case_insensitive=case_insensitive) == norm_target:
            return raw_path, False
    parts.append(target_dir.strip())
    return sep.join(parts), True


def remove_from_path_string(
    raw_path: str,
    target_dir: str,
    sep: str = os.pathsep,
    *,
    case_insensitive: bool | None = None,
) -> tuple[str, bool]:
    """Remove all matching occurrences of target_dir from raw_path without altering other entries."""
    norm_target = normalize_path_entry(target_dir, case_insensitive=case_insensitive)
    if not norm_target:
        return raw_path, False
    parts = [p for p in raw_path.split(sep) if p.strip()]
    kept: list[str] = []
    removed = False
    for p in parts:
        if normalize_path_entry(p, case_insensitive=case_insensitive) == norm_target:
            removed = True
        else:
            kept.append(p)
    if not removed:
        return raw_path, False
    return sep.join(kept), True


def _win_read_user_path() -> tuple[str, int]:
    import winreg  # type: ignore[import-not-found]

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ) as key:
            val, rtype = winreg.QueryValueEx(key, "Path")
            return str(val or ""), int(rtype)
    except FileNotFoundError:
        return "", winreg.REG_EXPAND_SZ
    except OSError:
        return "", winreg.REG_EXPAND_SZ


def _win_write_user_path(new_val: str, reg_type: int | None = None) -> None:
    import ctypes
    import winreg  # type: ignore[import-not-found]

    eff_type = winreg.REG_EXPAND_SZ if reg_type is None else reg_type
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "Path", 0, eff_type, new_val)
    try:
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 2000, None)
    except Exception:
        pass


def is_bin_in_user_path(bin_dir: Path, *, home: Path | None = None) -> bool:
    """Check whether bin_dir is registered in the user's persistent PATH."""
    if os.name == "nt":
        raw, _ = _win_read_user_path()
        norm_target = normalize_path_entry(str(bin_dir), case_insensitive=True)
        return any(
            normalize_path_entry(p, case_insensitive=True) == norm_target
            for p in raw.split(";")
            if p.strip()
        )
    base_home = (home or Path.home()).resolve()
    for rc_name in (".bashrc", ".zshrc"):
        rc = base_home / rc_name
        if rc.is_file():
            try:
                txt = rc.read_text(encoding="utf-8", errors="ignore")
                if _POSIX_BLOCK_START in txt or str(bin_dir) in txt:
                    return True
            except OSError:
                pass
    norm_target = normalize_path_entry(str(bin_dir), case_insensitive=False)
    return any(
        normalize_path_entry(p, case_insensitive=False) == norm_target
        for p in os.environ.get("PATH", "").split(os.pathsep)
        if p.strip()
    )


def register_user_path(bin_dir: Path, *, home: Path | None = None) -> bool:
    """Add bin_dir to the user-level PATH (HKCU\\Environment on Windows, shell rc on POSIX)."""
    if os.name == "nt":
        raw, rtype = _win_read_user_path()
        import winreg  # type: ignore[import-not-found]
        eff_type = rtype if rtype in (winreg.REG_EXPAND_SZ, winreg.REG_SZ) else winreg.REG_EXPAND_SZ
        new_val, changed = add_to_path_string(raw, str(bin_dir), sep=";", case_insensitive=True)
        if changed:
            _win_write_user_path(new_val, eff_type)
        return changed
    base_home = (home or Path.home()).resolve()
    block = f'\n{_POSIX_BLOCK_START}\nexport PATH="$HOME/.local/bin:$PATH"\n{_POSIX_BLOCK_END}\n'
    targets = [base_home / n for n in (".bashrc", ".zshrc") if (base_home / n).is_file()]
    if not targets:
        targets = [base_home / ".bashrc"]
    changed_any = False
    for rc in targets:
        existing = rc.read_text(encoding="utf-8", errors="ignore") if rc.is_file() else ""
        if _POSIX_BLOCK_START not in existing:
            rc.write_text(existing.rstrip() + block, encoding="utf-8")
            changed_any = True
    return changed_any


def unregister_user_path(bin_dir: Path, *, home: Path | None = None) -> bool:
    """Remove bin_dir from the user-level PATH without touching unrelated entries."""
    if os.name == "nt":
        raw, rtype = _win_read_user_path()
        import winreg  # type: ignore[import-not-found]
        eff_type = rtype if rtype in (winreg.REG_EXPAND_SZ, winreg.REG_SZ) else winreg.REG_EXPAND_SZ
        new_val, changed = remove_from_path_string(raw, str(bin_dir), sep=";", case_insensitive=True)
        if changed:
            _win_write_user_path(new_val, eff_type)
        return changed
    base_home = (home or Path.home()).resolve()
    changed_any = False
    pattern = re.compile(
        r"\n?" + re.escape(_POSIX_BLOCK_START) + r".*?" + re.escape(_POSIX_BLOCK_END) + r"\n?",
        re.DOTALL,
    )
    for rc_name in (".bashrc", ".zshrc"):
        rc = base_home / rc_name
        if rc.is_file():
            txt = rc.read_text(encoding="utf-8", errors="ignore")
            new_txt, n_sub = pattern.subn("\n", txt)
            if n_sub > 0:
                rc.write_text(new_txt, encoding="utf-8")
                changed_any = True
    return changed_any


def get_install_status(
    *,
    base_dir: Path | None = None,
    install_dir: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Return current mode ('portable'|'installed'), install path, version, PATH status, and data path."""
    cur = (base_dir or get_base_dir()).resolve()
    inst = (install_dir or get_user_install_dir(home=home)).resolve()
    mode = "installed" if is_installed_runtime(cur, install_dir=install_dir) else "portable"
    eff_inst = inst
    if install_dir is None and os.name == "nt":
        if mode == "installed":
            try:
                cur.relative_to(inst)
            except ValueError:
                eff_inst = cur
        elif not has_existing_installation(inst):
            msi_dirs = _win_msi_install_dirs()
            if msi_dirs:
                eff_inst = msi_dirs[0]

    bdir = get_bin_dir(eff_inst, home=home)
    launcher = get_launcher_path(eff_inst, home=home)
    installed = has_existing_installation(eff_inst) or (mode == "installed")
    inst_ver = read_installed_version(eff_inst) if installed else ""
    if mode == "installed" and not inst_ver:
        inst_ver = VERSION
    data_dir = get_data_dir(cur, install_dir)
    path_ok = is_bin_in_user_path(bdir, home=home)
    if not path_ok and os.name == "nt":
        norm_b = normalize_path_entry(str(bdir), case_insensitive=True)
        path_ok = any(
            normalize_path_entry(p, case_insensitive=True) == norm_b
            for p in os.environ.get("PATH", "").split(os.pathsep)
            if p.strip()
        )
    return {
        "mode": mode,
        "base_dir": str(cur),
        "install_dir": str(eff_inst),
        "bin_dir": str(bdir),
        "launcher_path": str(launcher),
        "installed": installed,
        "installed_version": inst_ver,
        "current_version": VERSION,
        "path_registered": path_ok,
        "data_dir": str(data_dir),
    }


def backup_existing_installation(
    install_dir: Path,
    old_version: str,
    *,
    now_fn: Callable[[], datetime] = datetime.now,
) -> Path:
    """Move only previous program/binary/venv files to releases/v{old}, preserving data/, logs/, config.json."""
    releases_root = install_dir / "releases"
    releases_root.mkdir(parents=True, exist_ok=True)
    safe_ver = re.sub(r"[^A-Za-z0-9._-]", "_", old_version or "unknown").strip("._") or "unknown"
    tag = f"v{safe_ver}"
    backup_dir = releases_root / tag
    if backup_dir.exists():
        backup_dir = releases_root / f"{tag}_{now_fn().strftime('%Y%m%d_%H%M%S')}"
    backup_dir.mkdir(parents=True, exist_ok=True)

    preserve = {"data", "releases", "backups"}
    for child in list(install_dir.iterdir()):
        if child.name in preserve:
            continue
        shutil.move(str(child), str(backup_dir / child.name))
    return backup_dir


def _copy_project_tree(source_dir: Path, install_dir: Path) -> None:
    install_dir.mkdir(parents=True, exist_ok=True)
    for item in source_dir.iterdir():
        if item.name in _IGNORE_NAMES or item.name.endswith(".pyc") or item.name.endswith(".zip"):
            continue
        dest = install_dir / item.name
        if item.is_dir():
            shutil.copytree(
                item,
                dest,
                ignore=shutil.ignore_patterns(*_IGNORE_NAMES, "*.pyc", "*.pyo"),
                dirs_exist_ok=True,
            )
        elif item.is_file():
            shutil.copy2(item, dest)


def _write_launchers(
    install_dir: Path,
    bin_dir: Path,
    *,
    is_frozen: bool,
    exe_path: Path | None,
    is_windows: bool | None = None,
    home: Path | None = None,
) -> Path:
    win = (os.name == "nt") if is_windows is None else is_windows
    bin_dir.mkdir(parents=True, exist_ok=True)
    launcher = get_launcher_path(install_dir, is_windows=win, home=home)
    if is_frozen and exe_path is not None:
        target_exe = bin_dir / exe_path.name
        shutil.copy2(exe_path, target_exe)
        if win:
            launcher.write_text(f'@echo off\r\n"{target_exe}" %*\r\n', encoding="utf-8")
        else:
            import shlex

            launcher.write_text(f'#!/usr/bin/env sh\nexec {shlex.quote(str(target_exe))} "$@"\n', encoding="utf-8")
            launcher.chmod(0o755)
        return launcher

    if win:
        py_exe = install_dir / ".venv" / "Scripts" / "python.exe"
        if not py_exe.exists():
            py_exe = Path(sys.executable)
        launcher.write_text(
            f'@echo off\r\nset "PYTHONPATH={install_dir}"\r\n"{py_exe}" -m netprobe %*\r\n',
            encoding="utf-8",
        )
    else:
        import shlex

        py_exe = install_dir / ".venv" / "bin" / "python"
        if not py_exe.exists():
            py_exe = Path(sys.executable)
        launcher.write_text(
            f'#!/usr/bin/env sh\nexport PYTHONPATH={shlex.quote(str(install_dir))}\nexec {shlex.quote(str(py_exe))} -m netprobe "$@"\n',
            encoding="utf-8",
        )
        launcher.chmod(0o755)
    return launcher


def _force_kill_pid(pid: int) -> bool:
    """Forcefully terminate a process by PID, never killing self or parent."""
    if pid <= 0 or pid in (os.getpid(), os.getppid()):
        return False
    if os.name == "nt":
        import ctypes

        PROCESS_TERMINATE = 0x0001
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_TERMINATE, False, int(pid))
        if handle:
            try:
                if ctypes.windll.kernel32.TerminateProcess(handle, 1):
                    return True
            finally:
                ctypes.windll.kernel32.CloseHandle(handle)
        try:
            res = subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
            )
            return res.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    try:
        os.kill(pid, signal.SIGTERM)
        time.sleep(0.2)
        os.kill(pid, 0)
        os.kill(pid, signal.SIGKILL)
        return True
    except ProcessLookupError:
        return True
    except OSError:
        return False


def _find_active_install_pids(install_dir: Path) -> list[int]:
    """Return PIDs of any running Netprobe client/daemon processes inside install_dir."""
    inst_norm = str(install_dir.resolve()).lower()
    self_pids = {os.getpid(), os.getppid()}
    found: list[int] = []
    if os.name == "nt":
        try:
            ps_script = (
                "Get-CimInstance Win32_Process | "
                "Select-Object ProcessId,ExecutablePath,CommandLine | "
                "ConvertTo-Json -Compress"
            )
            raw = subprocess.check_output(
                ["powershell.exe", "-NoProfile", "-Command", ps_script],
                stderr=subprocess.DEVNULL,
                timeout=5.0,
            )
            text = raw.decode("utf-8", errors="replace").strip()
            if text:
                rows = json.loads(text)
                if isinstance(rows, dict):
                    rows = [rows]
                for row in rows if isinstance(rows, list) else []:
                    pid = int(row.get("ProcessId") or 0)
                    if pid <= 0 or pid in self_pids:
                        continue
                    exe = str(row.get("ExecutablePath") or "").lower().replace("/", "\\")
                    cmd = str(row.get("CommandLine") or "").lower().replace("/", "\\")
                    prefix = inst_norm.rstrip("\\/") + "\\"
                    if (exe == inst_norm or exe.startswith(prefix)) or (prefix in cmd and "netprobe" in cmd):
                        found.append(pid)
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    else:
        try:
            raw = subprocess.check_output(["ps", "-eo", "pid=,args="], stderr=subprocess.DEVNULL, timeout=3.0)
            for line in raw.decode("utf-8", errors="replace").splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) < 2 or not parts[0].isdigit():
                    continue
                pid = int(parts[0])
                if pid <= 0 or pid in self_pids:
                    continue
                prefix = inst_norm.rstrip("/") + "/"
                args_low = parts[1].lower()
                if prefix in args_low and "netprobe" in args_low:
                    found.append(pid)
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    return found


def _terminate_active_netprobe_processes(install_dir: Path, source_dir: Path | None = None) -> list[int]:
    """Always check for and kill any running Netprobe daemon or client processes before install."""
    killed: list[int] = []
    data_dirs = [install_dir / "data"]
    if source_dir is not None and source_dir.resolve() != install_dir.resolve():
        data_dirs.append(source_dir.resolve() / "data")

    try:
        from netprobe.core.daemon import (
            cleanup_stale_daemon_files,
            ipc_request,
            is_pid_alive,
            read_daemon_state,
            remove_daemon_files,
        )

        for ddir in data_dirs:
            pid_file = ddir / "netprobe.pid"
            file_pid = 0
            if pid_file.is_file():
                try:
                    file_pid = int(pid_file.read_text(encoding="utf-8").strip())
                except (OSError, ValueError):
                    file_pid = 0
            state = read_daemon_state(ddir)
            if state is not None and file_pid <= 0:
                file_pid = int(state.get("pid", 0))

            running = cleanup_stale_daemon_files(ddir)
            if running is not None:
                try:
                    ipc_request(int(running["port"]), str(running["token"]), "stop_daemon", timeout_s=1.5)
                except (OSError, ValueError):
                    pass
                rpid = int(running.get("pid", 0))
                deadline = time.monotonic() + 1.5
                while rpid > 0 and is_pid_alive(rpid) and time.monotonic() < deadline:
                    time.sleep(0.1)
                if rpid > 0 and is_pid_alive(rpid) and _force_kill_pid(rpid):
                    killed.append(rpid)
            elif file_pid > 0 and is_pid_alive(file_pid):
                if _force_kill_pid(file_pid):
                    killed.append(file_pid)
            remove_daemon_files(ddir)
    except Exception:
        pass

    for pid in _find_active_install_pids(install_dir):
        if pid not in killed and _force_kill_pid(pid):
            killed.append(pid)

    return killed


def _win_uninstall_existing_packages() -> list[str]:
    """Uninstall any pre-existing Windows MSI / Inno Setup Netprobe registrations silently."""
    if os.name != "nt":
        return []
    removed: list[str] = []
    try:
        import winreg  # type: ignore[import-not-found]

        hives = (
            winreg.HKEY_CURRENT_USER,
            winreg.HKEY_LOCAL_MACHINE,
        )
        subkeys = (
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        )
        cmds: list[tuple[str, list[str]]] = []
        seen_cmds: set[str] = set()
        for hive in hives:
            for sub in subkeys:
                try:
                    with winreg.OpenKey(hive, sub) as uk:
                        idx = 0
                        while True:
                            try:
                                item_key = winreg.EnumKey(uk, idx)
                                idx += 1
                            except OSError:
                                break
                            try:
                                with winreg.OpenKey(uk, item_key) as sk:
                                    dname, _ = winreg.QueryValueEx(sk, "DisplayName")
                                    if "netprobe" not in str(dname).lower():
                                        continue
                                    ustr, _ = winreg.QueryValueEx(sk, "UninstallString")
                                    u = str(ustr or "").strip()
                                    if not u:
                                        continue
                                    m = re.search(r"\{[0-9A-Fa-f-]{36}\}", u)
                                    if "msiexec" in u.lower() and m:
                                        guid = m.group(0)
                                        if guid not in seen_cmds:
                                            seen_cmds.add(guid)
                                            cmds.append((guid, ["msiexec.exe", "/x", guid, "/qn", "/norestart"]))
                                    elif u.lower().strip('"').endswith(".exe") and Path(u.strip('"')).is_file():
                                        exe_p = u.strip('"')
                                        if exe_p.lower() not in seen_cmds:
                                            seen_cmds.add(exe_p.lower())
                                            cmds.append((exe_p, [exe_p, "/VERYSILENT", "/NORESTART"]))
                            except OSError:
                                continue
                except OSError:
                    continue
        for label, cmd in cmds:
            try:
                subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60, check=False)
                removed.append(label)
            except (OSError, subprocess.SubprocessError):
                pass
    except Exception:
        pass
    return removed


def install_netprobe(
    *,
    source_dir: Path | None = None,
    install_dir: Path | None = None,
    home: Path | None = None,
    create_venv: bool = True,
    modify_path: bool = True,
    now_fn: Callable[[], datetime] = datetime.now,
) -> dict[str, Any]:
    """Copy Netprobe to user-space install_dir, backing up any prior install to releases/v{old}."""
    src = (source_dir or get_base_dir()).resolve()
    inst = (install_dir or get_user_install_dir(home=home)).resolve()
    if src == inst:
        raise ValueError("Cannot install Netprobe from its own active installation directory.")
    bdir = get_bin_dir(inst, home=home)
    is_frozen = bool(getattr(sys, "frozen", False))

    backup_dir: Path | None = None
    old_ver = ""
    killed_pids = _terminate_active_netprobe_processes(inst, src)
    if install_dir is None and home is None:
        _win_uninstall_existing_packages()
    if has_existing_installation(inst):
        old_ver = read_installed_version(inst) or "unknown"
        backup_dir = backup_existing_installation(inst, old_ver, now_fn=now_fn)

    (inst / "data").mkdir(parents=True, exist_ok=True)
    if not is_frozen:
        _copy_project_tree(src, inst)
        if create_venv:
            venv_dir = inst / ".venv"
            subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True)
            v_py = venv_dir / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")
            req = inst / "requirements.txt"
            if req.is_file():
                subprocess.run([str(v_py), "-m", "pip", "install", "--quiet", "-r", str(req)], check=True)

    (inst / VERSION_MARKER_FILE).write_text(VERSION, encoding="utf-8")
    launcher = _write_launchers(
        inst,
        bdir,
        is_frozen=is_frozen,
        exe_path=Path(sys.executable) if is_frozen else None,
        home=home,
    )
    path_updated = register_user_path(bdir, home=home) if modify_path else False
    return {
        "ok": True,
        "install_dir": str(inst),
        "bin_dir": str(bdir),
        "launcher_path": str(launcher),
        "data_dir": str(inst / "data"),
        "backup_dir": str(backup_dir) if backup_dir else "",
        "old_version": old_ver,
        "version": VERSION,
        "path_updated": path_updated,
        "killed_pids": killed_pids,
    }


def uninstall_netprobe(
    *,
    install_dir: Path | None = None,
    home: Path | None = None,
    modify_path: bool = True,
) -> dict[str, Any]:
    """Remove program files, .venv, launcher, and user PATH entry while strictly preserving data/ and logs."""
    inst = (install_dir or get_user_install_dir(home=home)).resolve()
    bdir = get_bin_dir(inst, home=home)
    launcher = get_launcher_path(inst, home=home)
    data_dir = inst / "data"

    path_removed = unregister_user_path(bdir, home=home) if modify_path else False

    if launcher.is_file():
        try:
            launcher.unlink()
        except OSError:
            pass

    preserve = {"data", "releases", "backups"}
    if inst.exists():
        for child in list(inst.iterdir()):
            if child.name in preserve:
                continue
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                try:
                    child.unlink()
                except OSError:
                    pass

    return {
        "ok": True,
        "install_dir": str(inst),
        "data_dir": str(data_dir),
        "path_removed": path_removed,
    }
