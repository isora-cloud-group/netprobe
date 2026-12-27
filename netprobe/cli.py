"""CLI entry point for netprobe (zero top-level rich imports)."""

from __future__ import annotations

import argparse
import copy
import os
from pathlib import Path

from netprobe.audio import AudioEngine
from netprobe.core.daemon import (
    DaemonClientMonitor,
    NetprobeDaemon,
    cleanup_stale_daemon_files,
    ipc_request,
)
from netprobe.core.engine import ContinuityMonitor
from netprobe.core.installer import (
    get_data_dir,
    get_install_status,
    install_netprobe,
    migrate_legacy_runtime_data,
    uninstall_netprobe,
)
from netprobe.core.logging_csv import OutageLogger, load_config, save_config
from netprobe.models import (
    APP_NAME,
    CONFIG_FILENAME,
    DEFAULT_CONFIG,
    LOG_DIR,
    LOG_FILENAME,
    SUPPORTED_LANGUAGES,
    VERSION,
    detect_system_language,
    get_base_dir,
    resolve_language,
    tr,
)


def _confirm_prompt(prompt: str, cli_lang: str) -> bool:
    """Ask a Y/N confirmation prompt safely, returning False on EOF or Ctrl+C."""
    suffix = " [s/N]: " if cli_lang == "es" else " [y/N]: "
    try:
        ans = input(prompt + suffix).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return ans in ("s", "si", "sí", "y", "yes")


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and dispatch Netprobe commands or launch the Textual TUI.

    Supports single-cycle probing (``--once``), AST/bytecode audit (``--audit``),
    background daemon lifecycle (``--daemon``, ``--attach``, ``--stop-daemon``),
    user-space installation (``--install``, ``--uninstall``, ``--install-status``),
    and unattended sysadmin provisioning (``--autoinstall``, ``--overwrite-config``).

    Args:
        argv: Optional argument list (defaults to ``sys.argv[1:]`` when ``None``).

    Returns:
        Process exit code (``0`` on success, non-zero on validation or runtime failure).
    """
    base = get_base_dir()
    data_dir = get_data_dir(base)
    mig_warnings = migrate_legacy_runtime_data(base, data_dir)
    parser = argparse.ArgumentParser(description=f"{APP_NAME} - Network continuity multimeter")
    parser.add_argument("--config", type=Path, default=data_dir / CONFIG_FILENAME, help="Path to config.json")
    parser.add_argument("--log", type=Path, default=data_dir / LOG_DIR / LOG_FILENAME, help="Path to logs/outages.csv")
    parser.add_argument("--once", action="store_true", help="Run a single probe cycle, print status, and exit")
    parser.add_argument(
        "--audit",
        action="store_true",
        help="Run in-memory static integrity and AST/bytecode parity audit (zero disk writes)",
    )
    parser.add_argument(
        "--decompile",
        "--extract",
        dest="decompile_dir",
        type=Path,
        metavar="DIR",
        help="Extract embedded package sources, live bytecode disassembly (.dis), module list, and SHA-256 manifest to DIR",
    )
    parser.add_argument(
        "--emit-version-info",
        dest="version_info_path",
        type=Path,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List detected local IPv4 network interfaces and exit",
    )
    parser.add_argument(
        "-i",
        "--interfaces",
        type=str,
        default=None,
        metavar="SPEC",
        help="Comma-separated interfaces to probe simultaneously (e.g. 'wan', 'all', 'Ethernet 2,Wi-Fi', or 'default')",
    )
    parser.add_argument(
        "--lang",
        choices=["auto", *SUPPORTED_LANGUAGES],
        default=None,
        help="UI language override (auto, en, es)",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Reset config.json to factory defaults (keeps outages.csv) and exit",
    )
    parser.add_argument(
        "--install",
        action="store_true",
        help="Install or update Netprobe in user space (backs up prior version to releases/)",
    )
    parser.add_argument(
        "--uninstall",
        action="store_true",
        help="Uninstall Netprobe from user space and PATH (preserves data/ and logs)",
    )
    parser.add_argument(
        "--install-status",
        "--status",
        dest="install_status",
        action="store_true",
        help="Print installation mode (portable/installed), paths, version, and PATH status",
    )
    parser.add_argument(
        "--daemon",
        action="store_true",
        help="Run the headless monitoring backend daemon without opening the TUI",
    )
    parser.add_argument(
        "--attach",
        action="store_true",
        help="Attach the TUI to a running background daemon",
    )
    parser.add_argument(
        "--attach-alert",
        action="store_true",
        help="Attach the TUI to a running daemon focused on the active alert",
    )
    parser.add_argument(
        "--stop-daemon",
        action="store_true",
        help="Stop the running background monitoring daemon and exit",
    )
    parser.add_argument(
        "--autoinstall",
        dest="autoinstall_file",
        type=Path,
        metavar="FILE",
        help="Apply an unattended autoinstall seed file (JSON/YAML) to data/config.json and exit",
    )
    parser.add_argument(
        "--overwrite-config",
        action="store_true",
        help="With --autoinstall, overwrite/merge into an existing data/config.json (logs/ is preserved)",
    )
    parser.add_argument("--version", action="version", version=f"netprobe {VERSION}")
    args = parser.parse_args(argv)
    cli_lang = resolve_language(args.lang) if args.lang is not None else detect_system_language()

    if args.version_info_path is not None:
        from netprobe.audit import emit_windows_version_info

        return emit_windows_version_info(args.version_info_path)
    if args.autoinstall_file is not None:
        from netprobe.core.autoinstall import apply_autoinstall

        try:
            _st, msg = apply_autoinstall(
                args.autoinstall_file,
                config_path=args.config if args.config != (data_dir / CONFIG_FILENAME) else None,
                overwrite_config=bool(args.overwrite_config),
            )
        except Exception as exc:
            print(f"[FAIL] {exc}")
            return 1
        print(msg)
        return 0
    if args.audit:
        from netprobe.audit import run_audit

        return run_audit()
    if args.decompile_dir is not None:
        from netprobe.audit import run_decompile

        return run_decompile(args.decompile_dir)
    if args.install_status:
        st = get_install_status(base_dir=base)
        print(f"mode: {st['mode']}")
        print(f"version: {st['current_version']}")
        print(f"installed: {st['installed']} ({st['installed_version'] or 'none'})")
        print(f"install_dir: {st['install_dir']}")
        print(f"bin_dir: {st['bin_dir']}")
        print(f"path_registered: {st['path_registered']}")
        print(f"data_dir: {st['data_dir']}")
        return 0
    if args.install:
        st = get_install_status(base_dir=base)
        if st["installed"]:
            old_v = st["installed_version"] or "unknown"
            prompt = tr(cli_lang, "inst_confirm_replace", old=old_v, new=VERSION)
            if not _confirm_prompt(prompt, cli_lang):
                print(tr(cli_lang, "msg_cancelled"))
                return 0
        try:
            res = install_netprobe(source_dir=base)
        except Exception as exc:
            print(tr(cli_lang, "inst_err", detail=exc))
            return 1
        print(tr(cli_lang, "inst_done", new=VERSION, dest=res["install_dir"]))
        return 0
    if args.uninstall:
        st = get_install_status(base_dir=base)
        prompt = tr(cli_lang, "uninst_confirm", dest=st["install_dir"], data_dir=st["data_dir"])
        if not _confirm_prompt(prompt, cli_lang):
            print(tr(cli_lang, "msg_cancelled"))
            return 0
        try:
            res = uninstall_netprobe()
        except Exception as exc:
            print(tr(cli_lang, "inst_err", detail=exc))
            return 1
        print(tr(cli_lang, "uninst_done", data_path=res["data_dir"]))
        return 0
    if args.stop_daemon:
        st = cleanup_stale_daemon_files(data_dir)
        if st is None:
            print(tr(cli_lang, "daemon_not_running"))
            return 1
        try:
            resp = ipc_request(int(st["port"]), str(st["token"]), "stop_daemon", timeout_s=2.0)
        except (OSError, ValueError):
            print(tr(cli_lang, "daemon_not_running"))
            return 1
        if not resp.get("ok"):
            print(tr(cli_lang, "daemon_not_running"))
            return 1
        print(tr(cli_lang, "daemon_stopped_msg"))
        return 0
    if args.reset:
        prompt_cfg = (
            "¿Restablecer config.json a los valores de fábrica?"
            if cli_lang == "es"
            else "Reset config.json to factory defaults?"
        )
        if not _confirm_prompt(prompt_cfg, cli_lang):
            print(tr(cli_lang, "msg_cancelled"))
            return 0
        err = save_config(args.config, copy.deepcopy(DEFAULT_CONFIG))
        if err:
            print(err)
            return 1
        print(tr(cli_lang, "msg_reset_config"))
        return 0
    if args.list_interfaces:
        from netprobe.tui.widgets import _print_interfaces_table

        return _print_interfaces_table(cli_lang)

    config, warnings = load_config(args.config)
    if mig_warnings:
        warnings = mig_warnings + warnings
    if args.interfaces is not None:
        config["interfaces"] = [s.strip() for s in args.interfaces.split(",") if s.strip()]
    legacy_log = base / LOG_FILENAME
    if args.log == data_dir / LOG_DIR / LOG_FILENAME and not args.log.exists() and legacy_log.exists():
        try:
            args.log.parent.mkdir(parents=True, exist_ok=True)
            os.replace(legacy_log, args.log)
        except OSError as exc:
            warnings.append(f"Could not migrate legacy {LOG_FILENAME} to {args.log}: {exc}")
    logger = OutageLogger(args.log, mode_fn=lambda: "VPN" if config.get("vpn_mode", False) else "Directa")
    logger.initialize()

    if args.daemon:
        existing = cleanup_stale_daemon_files(data_dir)
        if existing is not None:
            return 0
        monitor_ref_d: list[ContinuityMonitor] = []
        audio_d = AudioEngine(
            on_audio_failure=lambda: monitor_ref_d[0].enable_visual_fallback() if monitor_ref_d else None,
            check_on_init=False,
        )
        mon_d = ContinuityMonitor(config, args.config, logger, audio_d, initial_warnings=warnings)
        if args.lang is not None:
            mon_d.language = resolve_language(args.lang)
        monitor_ref_d.append(mon_d)
        NetprobeDaemon(mon_d, data_dir).run_forever()
        return 0

    active_daemon = cleanup_stale_daemon_files(data_dir) if not args.once else None
    if (args.attach or args.attach_alert) and active_daemon is None:
        print(tr(cli_lang, "daemon_not_running"))
        return 1

    if active_daemon is not None and not args.once:
        audio_cli = AudioEngine(check_on_init=True)
        try:
            proxy = DaemonClientMonitor(
                int(active_daemon["port"]),
                str(active_daemon["token"]),
                args.config,
                logger,
                audio_cli,
                auto_attach=False,
            )
        except (OSError, ValueError, RuntimeError):
            print(tr(cli_lang, "daemon_not_running"))
            return 1
        if args.lang is not None:
            proxy.language = resolve_language(args.lang)
        from netprobe.tui.app import run_tui

        try:
            run_tui(proxy, attach_alert=bool(args.attach_alert))  # type: ignore[arg-type]
        finally:
            proxy.detach()
        return 0

    monitor_ref: list[ContinuityMonitor] = []
    audio = AudioEngine(
        on_audio_failure=lambda: monitor_ref[0].enable_visual_fallback() if monitor_ref else None,
        check_on_init=not args.once,
    )
    monitor = ContinuityMonitor(config, args.config, logger, audio, initial_warnings=warnings)
    if args.lang is not None:
        monitor.language = resolve_language(args.lang)
    monitor_ref.append(monitor)
    if not audio.available:
        monitor.enable_visual_fallback()

    if args.once:
        from netprobe.tui.widgets import print_once_view

        monitor.run_cycle()
        print_once_view(monitor)
        logger.record("PROGRAM_STOP", "SYSTEM", "")
        return 0

    from netprobe.tui.app import run_tui

    run_tui(monitor)
    return 0
