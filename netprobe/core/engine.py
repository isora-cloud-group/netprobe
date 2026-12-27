"""Parallel continuity monitoring engine and debounce state machine (zero rich imports)."""

from __future__ import annotations

import copy
import inspect
import queue
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from netprobe.audio import AudioEngine
from netprobe.core.installer import get_runtime_mode
from netprobe.core.interfaces import (
    discover_network_interfaces,
    get_local_interface_mac,
    resolve_configured_interfaces,
    resolve_configured_interfaces_with_fallback,
)
from netprobe.core.logging_csv import OutageLogger, save_config
from netprobe.core.probes import check_dns, detect_default_gateway, run_check
from netprobe.core.remote import (
    CONNECTIONS_LOG_FILENAME,
    ConnectionLogger,
    RemoteServerManager,
    RemoteStatusServer,
    decrypt_token_strict,
    delete_keyring_token,
    encrypt_token,
    fetch_remote_status,
    generate_bearer_token,
    validate_server_bind,
)
from netprobe.models import (
    DEFAULT_CONFIG,
    EVENT_PRIORITY,
    FLASH_DURATION_S,
    SUPPORTED_LANGUAGES,
    CheckResult,
    InterfaceContext,
    NetworkInterface,
    TargetState,
    format_duration,
    get_active_profile,
    _REASON_KEYS,
    resolve_language,
    tr,
    validate_host,
    validate_port,
)
from collections import deque

def _accepts_extra_arg(fn: Callable[..., Any], positional_count: int) -> bool:
    """Return True if fn accepts at least positional_count positional args (or *args)."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    count = 0
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_POSITIONAL:
            return True
        if param.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD):
            count += 1
    return count >= positional_count




class ContinuityMonitor:
    """Coordinate simultaneous parallel probes across one or more network interfaces."""

    def __init__(
        self,
        config: dict[str, Any],
        config_path: Path,
        logger: OutageLogger,
        audio: AudioEngine,
        initial_warnings: list[str] | None = None,
        checker_fn: Callable[..., CheckResult] = run_check,
        dns_checker_fn: Callable[..., CheckResult] = check_dns,
        clock_fn: Callable[[], float] = time.monotonic,
        now_fn: Callable[[], datetime] = datetime.now,
        discover_fn: Callable[[], list[NetworkInterface]] = discover_network_interfaces,
        on_update: Callable[[dict[str, Any]], None] | None = None,
        event_queue: queue.Queue[dict[str, Any]] | None = None,
        runtime_mode: str | None = None,
    ) -> None:
        self.config = config
        self.config_path = config_path
        self.logger = logger
        self.logger._mode_fn = lambda: "VPN" if self.config.get("vpn_mode", False) else "Directa"
        self.audio = audio
        self._checker_fn = checker_fn
        self._dns_checker_fn = dns_checker_fn
        self._checker_takes_iface = _accepts_extra_arg(checker_fn, 5)
        self._dns_takes_iface = _accepts_extra_arg(dns_checker_fn, 3)
        self._clock_fn = clock_fn
        self._now_fn = now_fn
        self._discover_fn = discover_fn
        self._on_update = on_update
        self._event_queue = event_queue
        self._lock = threading.Lock()

        self.language: str = resolve_language(config.get("language", "auto"))
        self.warnings: list[str] = list(initial_warnings or [])
        self._recent_events: deque[tuple[str, str, str]] = deque(maxlen=4)
        self._latency_history: deque[float | None] = deque(maxlen=60)
        if logger.write_error:
            self._add_warning(logger.write_error)

        self._runtime_mode_override: str | None = runtime_mode
        self._session_tokens: dict[tuple[str, int], str] = {}
        self._machine_binding_warnings: list[str] = []
        self._fallback_missing_interfaces: list[str] = []

        specs = list(config.get("interfaces", []))
        discovered = self._discover_fn() if (self._uses_explicit_interfaces(specs) or config.get("detect_gateway", False)) else []
        resolved, missing = resolve_configured_interfaces_with_fallback(specs, discovered)
        self._fallback_missing_interfaces = list(missing)
        if missing:
            self._add_warning(tr(self.language, "iface_fallback_notice", ifaces=", ".join(missing)))
        self.contexts: list[InterfaceContext] = [self._build_context(spec, iface) for spec, iface in resolved]

        now = self._clock_fn()
        self._last_pulse_ts: float = now
        self._pulse_rotation_idx: int = 0
        self._session_start_ts: float = now
        self._last_cycle_ts: float = now
        self.flash_type: str | None = None
        self.flash_until_ts: float = 0.0
        self._temp_default_routing: bool = False
        self._vpn_redirected: bool = False
        self._config_generation: int = 0
        self.conn_logger = ConnectionLogger(self.logger.path.parent / CONNECTIONS_LOG_FILENAME)
        self.remote_manager = RemoteServerManager()
        enabled_servers = [
            dict(srv_cfg)
            for srv_cfg in (self.config.get("remote_servers") or [])
            if isinstance(srv_cfg, dict) and srv_cfg.get("enabled")
        ]
        if enabled_servers:
            for srv_cfg in enabled_servers:
                h = str(srv_cfg.get("host", "")).strip()
                p = int(srv_cfg.get("port", 8787))
                sid = str(srv_cfg.get("id") or f"{h}:{p}")
                self.remote_manager.set_state(sid, "starting")
            threading.Thread(
                target=self._start_enabled_servers_bg,
                args=(enabled_servers,),
                daemon=True,
            ).start()

    @property
    def remote_server(self) -> RemoteStatusServer | None:
        """Backward-compatible accessor returning the first active RemoteStatusServer, if any."""
        running = self.remote_manager.running_servers()
        return running[0] if running else None

    @staticmethod
    def _uses_explicit_interfaces(specs: list[str]) -> bool:
        cleaned = [s.strip().lower() for s in specs if s.strip()]
        return bool(cleaned) and cleaned != ["default"]

    def _build_context(self, spec: str, iface: NetworkInterface) -> InterfaceContext:
        refs = [
            TargetState(r["name"], r["host"], r["port"], r["method"], "reference")
            for r in self.config["internet_references"]
            if not r.get("interfaces")
            or iface.name.lower() in [str(x).strip().lower() for x in r.get("interfaces", [])]
        ]
        sites = [
            TargetState(
                s["name"], s["host"], s["port"], s["method"], "custom",
                mute_when_internet_down=s.get("mute_when_internet_down", True),
            )
            for s in self.config["custom_sites"]
            if not s.get("interfaces")
            or iface.name.lower() in [str(x).strip().lower() for x in s.get("interfaces", [])]
        ]
        dns_srv = str(self.config.get("dns_server", "")).strip()
        dns_label = f"DNS ({dns_srv})" if dns_srv else "System DNS"
        dns_obj = (
            TargetState(dns_label, self.config["dns_test_hostname"], 53, "dns", "dns")
            if self.config.get("check_dns_resolution", True)
            else None
        )
        gw_ip = ""
        if self.config.get("detect_gateway", False):
            gw_ip = iface.gateway if iface.name != "default" else (detect_default_gateway() or "")
        gw_obj = TargetState("Local Gateway", gw_ip, 0, "icmp", "gateway") if gw_ip else None
        alerts_map = self.config.get("interface_alerts", {})
        alert_enabled = bool(alerts_map.get(iface.name, True)) if isinstance(alerts_map, dict) else True
        return InterfaceContext(
            spec=spec, iface=iface, references=refs, custom_sites=sites,
            dns_target=dns_obj, gateway_target=gw_obj, alert_enabled=alert_enabled,
        )

    # Backward-compatible properties for single-interface callers & unit tests.
    @property
    def references(self) -> list[TargetState]:
        return self.contexts[0].references

    @property
    def custom_sites(self) -> list[TargetState]:
        return self.contexts[0].custom_sites

    @property
    def dns_target(self) -> TargetState | None:
        return self.contexts[0].dns_target

    @property
    def gateway_target(self) -> TargetState | None:
        return self.contexts[0].gateway_target

    @property
    def internet_status(self) -> str:
        return "DOWN" if any(c.internet_status == "DOWN" for c in self.contexts) else "UP"

    @property
    def internet_outages(self) -> int:
        return sum(c.internet_outages for c in self.contexts)

    @property
    def dns_alert_active(self) -> bool:
        return any(c.dns_alert_active for c in self.contexts)

    @property
    def last_outage_duration_s(self) -> float | None:
        return self.contexts[0].last_outage_duration_s

    @property
    def last_reconnect_summary(self) -> str:
        for ctx in self.contexts:
            if ctx.last_reconnect_summary:
                return ctx.last_reconnect_summary
        return ""

    def _add_warning(self, message: str) -> None:
        if message and message not in self.warnings:
            self.warnings.append(message)
            if len(self.warnings) > 4:
                self.warnings = self.warnings[-4:]
            self._push_event(self._now_fn().strftime("%H:%M:%S"), "WARN", message)

    def _push_event(self, time_label: str, level: str, message: str) -> None:
        self._recent_events.append((time_label, level, message))

    def enable_visual_fallback(self) -> None:
        with self._lock:
            self.config["visual_mode"] = True
            self._add_warning(tr(self.language, "warn_no_audio"))

    def list_available_interfaces(self) -> list[NetworkInterface]:
        return self._discover_fn()

    def _refresh_contexts_from_os(self) -> None:
        """Refresh adapter IPv4/gateway/connection state while preserving debounce history and fallback safety."""
        if self._temp_default_routing:
            return
        specs = list(self.config.get("interfaces", []))
        if not self._uses_explicit_interfaces(specs):
            self._fallback_missing_interfaces = []
            return
        discovered = self._discover_fn()
        resolved, missing = resolve_configured_interfaces_with_fallback(specs, discovered)
        self._fallback_missing_interfaces = list(missing)
        existing = {ctx.iface.name.lower(): ctx for ctx in self.contexts}
        updated: list[InterfaceContext] = []
        for spec, iface in resolved:
            prev = existing.get(iface.name.lower())
            if prev is not None:
                prev.spec = spec
                prev.iface = iface
                if self.config.get("detect_gateway", False) and iface.gateway:
                    if prev.gateway_target is None or prev.gateway_target.host != iface.gateway:
                        prev.gateway_target = TargetState("Local Gateway", iface.gateway, 0, "icmp", "gateway")
                updated.append(prev)
            else:
                updated.append(self._build_context(spec, iface))
        if updated:
            self.contexts = updated

    def set_interfaces(self, specs: list[str]) -> tuple[bool, str]:
        """Update monitored interfaces live, preserving state for adapters kept active."""
        cleaned = [s.strip() for s in specs if s.strip()]
        with self._lock:
            self._config_generation += 1
            self._temp_default_routing = False
            self._fallback_missing_interfaces = []
            discovered = self._discover_fn() if self._uses_explicit_interfaces(cleaned) else []
            resolved = resolve_configured_interfaces(cleaned, discovered)
            existing = {ctx.iface.name.lower(): ctx for ctx in self.contexts}
            new_contexts: list[InterfaceContext] = []
            for spec, iface in resolved:
                prev = existing.get(iface.name.lower())
                if prev is not None:
                    prev.spec = spec
                    prev.iface = iface
                    new_contexts.append(prev)
                else:
                    new_contexts.append(self._build_context(spec, iface))
            self.contexts = new_contexts
            self.config["interfaces"] = [] if cleaned == ["default"] else cleaned
            self._persist()
            lang = self.language
            labels = ", ".join(
                tr(lang, "iface_default_label") if c.iface.name == "default" else c.iface.name
                for c in self.contexts
            )
        return True, tr(lang, "msg_interfaces_set", items=labels)

    def toggle_interface_alert(self, iface_name: str) -> bool:
        """Toggle and persist alert_enabled for a specific network interface."""
        with self._lock:
            alerts = self.config.setdefault("interface_alerts", {})
            if not isinstance(alerts, dict):
                alerts = {}
                self.config["interface_alerts"] = alerts
            cur = bool(alerts.get(iface_name, True))
            new_val = not cur
            alerts[iface_name] = new_val
            for ctx in self.contexts:
                if ctx.iface.name.lower() == iface_name.lower():
                    ctx.alert_enabled = new_val
            self._persist()
            return new_val

    def set_vpn_mode(self, enabled: bool, use_temp_default: bool = False) -> None:
        """Toggle VPN profile thresholds and optionally switch temporarily to OS default routing."""
        with self._lock:
            self._config_generation += 1
            self.config["vpn_mode"] = bool(enabled)
            if enabled and int(self.config.get("failures_to_down", 3)) == 3:
                self.config["failures_to_down"] = 5
            elif (not enabled) and int(self.config.get("failures_to_down", 5)) == 5:
                self.config["failures_to_down"] = 3

            if enabled and use_temp_default:
                self._temp_default_routing = True
                self.contexts = [self._build_context("default", NetworkInterface(name="default"))]
            elif not enabled:
                self._temp_default_routing = False
                self._vpn_redirected = False
                specs = list(self.config.get("interfaces", []))
                discovered = self._discover_fn() if (self._uses_explicit_interfaces(specs) or self.config.get("detect_gateway", False)) else []
                resolved, missing = resolve_configured_interfaces_with_fallback(specs, discovered)
                self._fallback_missing_interfaces = list(missing)
                self.contexts = [self._build_context(spec, iface) for spec, iface in resolved]
            self._persist()
            mode_lbl = "VPN" if bool(enabled) else "Directa"
            err = self.logger.record(
                "VPN_MODE_ON" if enabled else "VPN_MODE_OFF",
                "SYSTEM",
                "",
                interface="SYSTEM",
                mode=mode_lbl,
            )
            if err:
                self._add_warning(err)

    def _submit_probe(self, pool: ThreadPoolExecutor, obj: TargetState, iface: NetworkInterface, timeout_s: float) -> Any:
        if self._checker_takes_iface:
            return pool.submit(self._checker_fn, obj.host, obj.port, obj.method, timeout_s, iface)
        return pool.submit(self._checker_fn, obj.host, obj.port, obj.method, timeout_s)

    def _submit_dns(self, pool: ThreadPoolExecutor, obj: TargetState, iface: NetworkInterface, timeout_s: float) -> Any:
        dns_srv = str(self.config.get("dns_server", "")).strip()
        if dns_srv and self._dns_checker_fn is check_dns:
            return pool.submit(self._dns_checker_fn, obj.host, timeout_s, iface, dns_srv)
        if self._dns_takes_iface:
            return pool.submit(self._dns_checker_fn, obj.host, timeout_s, iface)
        return pool.submit(self._dns_checker_fn, obj.host, timeout_s)

    def _execute_probes(
        self,
    ) -> tuple[int, list[tuple[InterfaceContext, TargetState, CheckResult]], bool, bool, float, int, int]:
        """Collect all probe results and optional VPN OS-default check outside self._lock."""
        with self._lock:
            self._refresh_contexts_from_os()
            generation = self._config_generation
            work_items: list[tuple[InterfaceContext, list[TargetState], list[TargetState], TargetState | None, TargetState | None]] = [
                (ctx, list(ctx.references), list(ctx.custom_sites), ctx.dns_target, ctx.gateway_target)
                for ctx in self.contexts
            ]
            timeout_s = float(self.config["timeout_s"])
            fail_threshold = int(self.config["failures_to_down"])
            ok_threshold = int(self.config["successes_to_up"])
            vpn_check_eligible = bool(self.config.get("vpn_mode", False)) and not self._temp_default_routing
            first_ref = work_items[0][1][0] if (work_items and work_items[0][1]) else None

        total_tasks = sum(
            len(refs) + len(sites) + (1 if dns_obj else 0) + (1 if gw_obj else 0)
            for _ctx, refs, sites, dns_obj, gw_obj in work_items
        )
        futures: list[tuple[InterfaceContext, TargetState, Any]] = []
        with ThreadPoolExecutor(max_workers=max(1, total_tasks)) as pool:
            for ctx, refs, sites, dns_obj, gw_obj in work_items:
                for obj in refs + sites + ([gw_obj] if gw_obj else []):
                    futures.append((ctx, obj, self._submit_probe(pool, obj, ctx.iface, timeout_s)))
                if dns_obj:
                    futures.append((ctx, dns_obj, self._submit_dns(pool, dns_obj, ctx.iface, timeout_s)))
            results = [(ctx, obj, fut.result()) for ctx, obj, fut in futures]

        # Run VPN OS-default check outside self._lock whenever any physical NIC fails all refs or is down.
        os_default_checked = False
        os_default_ok = False
        if vpn_check_eligible and first_ref is not None:
            ref_results_by_ctx: dict[int, list[CheckResult]] = {}
            for ctx, obj, res in results:
                if obj.group == "reference":
                    ref_results_by_ctx.setdefault(id(ctx), []).append(res)
            needs_vpn_check = any(
                ctx.iface.name != "default"
                and (
                    ctx.internet_status == "DOWN"
                    or (
                        ref_results_by_ctx.get(id(ctx))
                        and all(r.raw_status not in ("OPEN", "REFUSED") for r in ref_results_by_ctx[id(ctx)])
                    )
                )
                for ctx, _refs, _sites, _dns, _gw in work_items
            )
            if needs_vpn_check:
                os_default_checked = True
                if self._checker_takes_iface:
                    os_res = self._checker_fn(first_ref.host, first_ref.port, first_ref.method, timeout_s, None)
                else:
                    os_res = self._checker_fn(first_ref.host, first_ref.port, first_ref.method, timeout_s)
                os_default_ok = os_res.raw_status in ("OPEN", "REFUSED")

        return generation, results, os_default_checked, os_default_ok, timeout_s, fail_threshold, ok_threshold

    def _apply_transitions(
        self,
        results: list[tuple[InterfaceContext, TargetState, CheckResult]],
        os_default_checked: bool,
        os_default_ok: bool,
        fail_threshold: int,
        ok_threshold: int,
        now: float,
        time_label: str,
    ) -> list[tuple[int, str]]:
        """Apply debounced target transitions, update history/CSV logs, and collect audio candidates."""
        audio_candidates: list[tuple[int, str]] = []
        profile = get_active_profile(self.config)
        tcp_warn_ms = float(profile["tcp_warn_ms"])
        elapsed = max(0.0, now - self._last_cycle_ts)
        self._last_cycle_ts = now
        for ctx in self.contexts:
            if ctx.internet_status == "DOWN":
                ctx.downtime_accum_s += elapsed

        transitions: dict[tuple[int, int], tuple[str | None, float | None]] = {}
        for ctx, obj, res in results:
            transitions[(id(ctx), id(obj))] = obj.apply_result(res, fail_threshold, ok_threshold, now, time_label)

        for ctx in self.contexts:
            ctx_lats = [
                r.latency_ms
                for r in ctx.references
                if r.last_raw in ("OPEN", "REFUSED") and r.latency_ms is not None
            ]
            ctx.latency_history.append(sum(ctx_lats) / len(ctx_lats) if ctx_lats else None)

        valid_lats = [
            r.latency_ms
            for ctx in self.contexts
            for r in ctx.references
            if r.last_raw in ("OPEN", "REFUSED") and r.latency_ms is not None
        ]
        self._latency_history.append(sum(valid_lats) / len(valid_lats) if valid_lats else None)
        cycle_logged_transition = False

        vpn_active = bool(self.config.get("vpn_mode", False)) and not self._temp_default_routing
        mode_lbl = "VPN" if self.config.get("vpn_mode", False) else "Directa"

        # Evaluate _vpn_redirected BEFORE firing global WAN outage alarms/flash.
        phys_down_after = any(
            c.iface.name != "default"
            and (
                (c.internet_status == "DOWN" and not any(r.status == "UP" for r in c.references))
                or (c.internet_status == "UP" and bool(c.references) and all(r.status == "DOWN" for r in c.references))
            )
            for c in self.contexts
        )
        if vpn_active and os_default_checked and phys_down_after:
            self._vpn_redirected = os_default_ok
        elif not vpn_active or not phys_down_after:
            self._vpn_redirected = False

        for ctx in self.contexts:
            prefix = ctx.log_prefix()
            # 1. Per-interface internet rule
            all_down = bool(ctx.references) and all(r.status == "DOWN" for r in ctx.references)
            any_up = any(r.status == "UP" for r in ctx.references)
            if ctx.internet_status == "UP" and all_down:
                ctx.internet_status = "DOWN"
                ctx.internet_outages += 1
                ctx.internet_down_since = now
                err = self.logger.record(
                    "INTERNET_DOWN",
                    f"{prefix}INTERNET",
                    "",
                    interface=ctx.iface.name,
                    mode=mode_lbl,
                    source_ip=ctx.iface.ipv4 or "—",
                    source_mac=ctx.iface.mac or "—",
                )
                if err:
                    self._add_warning(err)
                self._push_event(time_label, "FAIL", f"{prefix}INTERNET_DOWN")
                cycle_logged_transition = True
                if ctx.alert_enabled:
                    audio_candidates.append((EVENT_PRIORITY["INTERNET_DOWN"], "INTERNET_DOWN"))
                    self.flash_type = "DOWN"
                    self.flash_until_ts = now + FLASH_DURATION_S
            elif ctx.internet_status == "DOWN" and any_up:
                dur = (now - ctx.internet_down_since) if ctx.internet_down_since is not None else 0.0
                ctx.internet_status = "UP"
                ctx.internet_down_since = None
                ctx.last_outage_duration_s = dur
                ctx.last_reconnect_summary = tr(self.language, "reconnect_summary", dur=format_duration(dur))
                err = self.logger.record(
                    "INTERNET_RECOVERED",
                    f"{prefix}INTERNET",
                    dur,
                    interface=ctx.iface.name,
                    mode=mode_lbl,
                    source_ip=ctx.iface.ipv4 or "—",
                    source_mac=ctx.iface.mac or "—",
                )
                if err:
                    self._add_warning(err)
                self._push_event(time_label, "OK", f"{prefix}INTERNET_RECOVERED ({format_duration(dur)})")
                cycle_logged_transition = True
                if ctx.alert_enabled:
                    audio_candidates.append((EVENT_PRIORITY["INTERNET_RECOVERED"], "INTERNET_RECOVERED"))
                    self.flash_type = "RECOVERY"
                    self.flash_until_ts = now + FLASH_DURATION_S

            # 2. Per-interface DNS resolution rule
            if ctx.dns_target is not None:
                if not ctx.dns_alert_active and ctx.internet_status == "UP" and ctx.dns_target.status == "DOWN":
                    ctx.dns_alert_active = True
                    ctx.dns_down_since = now
                    err = self.logger.record(
                        "DNS_FAILURE",
                        f"{prefix}{ctx.dns_target.host}",
                        "",
                        interface=ctx.iface.name,
                        mode=mode_lbl,
                        protocol="DNS",
                        host=ctx.dns_target.host,
                        source_ip=ctx.iface.ipv4 or "—",
                        source_mac=ctx.iface.mac or "—",
                    )
                    if err:
                        self._add_warning(err)
                    self._push_event(time_label, "WARN", f"{prefix}DNS {ctx.dns_target.host} timeout")
                    cycle_logged_transition = True
                    if ctx.alert_enabled:
                        audio_candidates.append((EVENT_PRIORITY["DNS_FAILURE"], "DNS_FAILURE"))
                elif ctx.dns_alert_active and ctx.dns_target.status == "UP":
                    dur = (now - ctx.dns_down_since) if ctx.dns_down_since is not None else 0.0
                    ctx.dns_alert_active = False
                    ctx.dns_down_since = None
                    err = self.logger.record(
                        "DNS_RECOVERED",
                        f"{prefix}{ctx.dns_target.host}",
                        dur,
                        interface=ctx.iface.name,
                        mode=mode_lbl,
                        protocol="DNS",
                        host=ctx.dns_target.host,
                        source_ip=ctx.iface.ipv4 or "—",
                        source_mac=ctx.iface.mac or "—",
                    )
                    if err:
                        self._add_warning(err)
                    self._push_event(time_label, "OK", f"{prefix}DNS {ctx.dns_target.host} recovered ({format_duration(dur)})")
                    cycle_logged_transition = True
                    if ctx.alert_enabled:
                        audio_candidates.append((EVENT_PRIORITY["DNS_RECOVERED"], "DNS_RECOVERED"))

            # 3. Per-interface custom sites
            for site in ctx.custom_sites:
                trans, dur = transitions.get((id(ctx), id(site)), (None, None))
                if trans == "DOWN":
                    err = self.logger.record(
                        "SITE_DOWN",
                        f"{prefix}{site.log_key()}",
                        "",
                        interface=ctx.iface.name,
                        mode=mode_lbl,
                        protocol=site.method.upper(),
                        host=site.host,
                        port=str(site.port) if site.method == "tcp" else "",
                        source_ip=ctx.iface.ipv4 or "—",
                        source_mac=ctx.iface.mac or "—",
                    )
                    if err:
                        self._add_warning(err)
                    self._push_event(time_label, "FAIL", f"{prefix}{site.log_key()} ({site.detail})")
                    cycle_logged_transition = True
                    if (not ctx.alert_enabled) or (ctx.internet_status == "DOWN" and site.mute_when_internet_down):
                        site.muted_during_outage = True
                    else:
                        site.muted_during_outage = False
                        audio_candidates.append((EVENT_PRIORITY["SITE_DOWN"], "SITE_DOWN"))
                elif trans == "RECOVERY":
                    err = self.logger.record(
                        "SITE_RECOVERED",
                        f"{prefix}{site.log_key()}",
                        dur or 0.0,
                        interface=ctx.iface.name,
                        mode=mode_lbl,
                        protocol=site.method.upper(),
                        host=site.host,
                        port=str(site.port) if site.method == "tcp" else "",
                        source_ip=ctx.iface.ipv4 or "—",
                        source_mac=ctx.iface.mac or "—",
                    )
                    if err:
                        self._add_warning(err)
                    self._push_event(time_label, "OK", f"{prefix}{site.log_key()} recovered ({format_duration(dur or 0.0)})")
                    cycle_logged_transition = True
                    suppressed = (not ctx.alert_enabled) or site.muted_during_outage or (
                        ctx.internet_status == "DOWN" and site.mute_when_internet_down
                    )
                    site.muted_during_outage = False
                    if not suppressed:
                        audio_candidates.append((EVENT_PRIORITY["SITE_RECOVERED"], "SITE_RECOVERED"))

        probe_entries: list[tuple[Any, ...]] = []
        for ctx, obj, res in results:
            iface_lbl = tr(self.language, "iface_default_label") if ctx.iface.name == "default" else ctx.iface.name
            target_lbl = obj.name or obj.host
            proto_lbl = obj.method.upper()
            host_lbl = obj.host
            port_lbl = str(obj.port) if (obj.method == "tcp" and obj.port) else ""
            src_ip = ctx.iface.ipv4 or "—"
            src_mac = ctx.iface.mac or "—"
            if res.raw_status in ("OPEN", "REFUSED"):
                lat_str = f"{res.latency_ms:.0f} ms" if res.latency_ms is not None else "—"
                tag = "OK*" if res.raw_status == "REFUSED" else "OK"
                ev_lbl = f"{tag} {lat_str}"
            else:
                raw_reason = res.detail or "no response"
                reason_txt = tr(self.language, _REASON_KEYS.get(raw_reason, raw_reason))
                ev_lbl = f"FAIL ({reason_txt})"
            probe_entries.append((ev_lbl, target_lbl, "", iface_lbl, mode_lbl, proto_lbl, host_lbl, port_lbl, src_ip, src_mac))
        if probe_entries:
            err = self.logger.record_many(probe_entries)
            if err:
                self._add_warning(err)

        if not cycle_logged_transition and self.contexts and self.contexts[0].references:
            multi = len(self.contexts) > 1
            for ctx in (self.contexts if multi else [self.contexts[0]]):
                if not ctx.references:
                    continue
                p_prefix = ctx.log_prefix() if multi else ""
                reachable = next(
                    (r for r in ctx.references if r.last_raw in ("OPEN", "REFUSED") and r.latency_ms is not None),
                    None,
                )
                if reachable is not None and reachable.latency_ms is not None:
                    dest = reachable.host if reachable.method == "icmp" else f"{reachable.host}:{reachable.port}"
                    level = "WARN" if reachable.latency_ms >= tcp_warn_ms else "OK"
                    self._push_event(time_label, level, f"{p_prefix}{reachable.method.upper()} {dest}  {reachable.latency_ms:.0f} ms")
                else:
                    ref = ctx.references[0]
                    dest = ref.host if ref.method == "icmp" else f"{ref.host}:{ref.port}"
                    self._push_event(time_label, "FAIL", f"{p_prefix}{ref.method.upper()} {dest}  {ref.detail or 'no response'}")

        return audio_candidates

    def _emit_audio(self, audio_candidates: list[tuple[int, str]], now: float) -> None:
        """Emit highest-priority transition tones or continuity pulses with base/site differentiation."""
        if not self.config["audio_enabled"]:
            return
        if audio_candidates:
            audio_candidates.sort(key=lambda item: item[0])
            self.audio.enqueue(audio_candidates[0][1])
            self._last_pulse_ts = now
            return
        if (
            self.config["alarm_mode"] == "continuity"
            and (now - self._last_pulse_ts) >= (float(self.config["continuity_pulse_s"]) / 2.0)
        ):
            base_outage = any(
                c.alert_enabled and (c.internet_status == "DOWN" or c.dns_alert_active)
                for c in self.contexts
            )
            site_outage = any(
                c.alert_enabled
                and s.status == "DOWN"
                and not (c.internet_status == "DOWN" and s.mute_when_internet_down)
                for c in self.contexts
                for s in c.custom_sites
            )
            if base_outage and site_outage:
                ev = "CONTINUITY_PULSE" if self._pulse_rotation_idx == 0 else "SITE_DOWN"
                self._pulse_rotation_idx = 1 - self._pulse_rotation_idx
                self.audio.enqueue(ev, is_pulse=True)
                self._last_pulse_ts = now
            elif base_outage:
                self.audio.enqueue("CONTINUITY_PULSE", is_pulse=True)
                self._last_pulse_ts = now
            elif site_outage:
                self.audio.enqueue("SITE_DOWN", is_pulse=True)
                self._last_pulse_ts = now

    def run_cycle(self) -> None:
        """Probe all targets across all active interfaces simultaneously in one pool."""
        generation, results, os_default_checked, os_default_ok, _timeout_s, fail_threshold, ok_threshold = (
            self._execute_probes()
        )
        now = self._clock_fn()
        time_label = self._now_fn().strftime("%H:%M:%S")

        with self._lock:
            if generation != self._config_generation:
                return
            audio_candidates = self._apply_transitions(
                results, os_default_checked, os_default_ok, fail_threshold, ok_threshold, now, time_label
            )
            self._emit_audio(audio_candidates, now)

        if self._on_update is not None or self._event_queue is not None:
            snap = self.get_snapshot()
            if self._on_update is not None:
                self._on_update(snap)
            if self._event_queue is not None:
                try:
                    self._event_queue.put_nowait(snap)
                except queue.Full:
                    pass

    def _persist(self) -> None:
        err = save_config(self.config_path, self.config)
        if err:
            self._add_warning(err)

    def _sync_custom_sites_to_contexts(self) -> None:
        """Rebuild each context's custom_sites from config, preserving existing TargetState metrics."""
        for ctx in self.contexts:
            existing = {(t.host, t.port, t.method): t for t in ctx.custom_sites}
            iface_low = ctx.iface.name.lower()
            new_list: list[TargetState] = []
            for s in self.config["custom_sites"]:
                ifaces = [str(x).strip().lower() for x in s.get("interfaces", []) if str(x).strip()]
                if ifaces and iface_low not in ifaces:
                    continue
                key = (s["host"], s["port"], s["method"])
                prev = existing.get(key)
                if prev is not None:
                    prev.name = s["name"]
                    prev.mute_when_internet_down = s.get("mute_when_internet_down", True)
                    new_list.append(prev)
                else:
                    new_list.append(
                        TargetState(
                            s["name"], s["host"], s["port"], s["method"], "custom",
                            mute_when_internet_down=s.get("mute_when_internet_down", True),
                        )
                    )
            ctx.custom_sites = new_list

    def add_site(
        self,
        host: str,
        port: int,
        name: str = "",
        method: str = "tcp",
        mute_when_internet_down: bool = True,
        interfaces: list[str] | None = None,
    ) -> tuple[bool, str]:
        if not validate_host(host) or not validate_port(port):
            return False, tr(self.language, "msg_invalid_host_port")
        final_name = name.strip() or host
        clean_ifaces = [str(x).strip() for x in (interfaces or []) if str(x).strip()]
        with self._lock:
            if any(s["host"] == host and s["port"] == port for s in self.config["custom_sites"]):
                return False, tr(self.language, "msg_site_exists", host=host, port=port)
            self.config["custom_sites"].append(
                {
                    "name": final_name,
                    "host": host,
                    "method": method,
                    "port": port,
                    "mute_when_internet_down": mute_when_internet_down,
                    "interfaces": clean_ifaces,
                }
            )
            self._config_generation += 1
            self._sync_custom_sites_to_contexts()
            self._persist()
            lang = self.language
        return True, tr(lang, "msg_site_added", name=final_name, host=host, port=port)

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
        if not validate_host(host) or not validate_port(port):
            return False, tr(self.language, "msg_invalid_host_port")
        final_name = name.strip() or host
        clean_ifaces = [str(x).strip() for x in (interfaces or []) if str(x).strip()]
        with self._lock:
            if index < 0 or index >= len(self.config["custom_sites"]):
                return False, tr(self.language, "msg_invalid_index")
            if any(
                i != index and s["host"] == host and s["port"] == port
                for i, s in enumerate(self.config["custom_sites"])
            ):
                return False, tr(self.language, "msg_site_exists", host=host, port=port)
            self.config["custom_sites"][index] = {
                "name": final_name,
                "host": host,
                "method": method,
                "port": port,
                "mute_when_internet_down": mute_when_internet_down,
                "interfaces": clean_ifaces,
            }
            self._config_generation += 1
            self._sync_custom_sites_to_contexts()
            self._persist()
            lang = self.language
        return True, tr(lang, "msg_site_updated", name=final_name, host=host, port=port)

    def _sync_references_to_contexts(self) -> None:
        """Rebuild each context's references from config, preserving existing TargetState metrics."""
        for ctx in self.contexts:
            existing = {(t.host, t.port, t.method): t for t in ctx.references}
            iface_low = ctx.iface.name.lower()
            new_list: list[TargetState] = []
            for r in self.config["internet_references"]:
                ifaces = [str(x).strip().lower() for x in r.get("interfaces", []) if str(x).strip()]
                if ifaces and iface_low not in ifaces:
                    continue
                key = (r["host"], r["port"], r["method"])
                prev = existing.get(key)
                if prev is not None:
                    prev.name = r["name"]
                    new_list.append(prev)
                else:
                    new_list.append(TargetState(r["name"], r["host"], r["port"], r["method"], "reference"))
            ctx.references = new_list

    def add_reference(
        self,
        host: str,
        port: int,
        name: str = "",
        method: str = "tcp",
        interfaces: list[str] | None = None,
    ) -> tuple[bool, str]:
        if not validate_host(host) or not validate_port(port):
            return False, tr(self.language, "msg_invalid_host_port")
        final_name = name.strip() or host
        clean_ifaces = [str(x).strip() for x in (interfaces or []) if str(x).strip()]
        with self._lock:
            if any(r["host"] == host and r["port"] == port for r in self.config["internet_references"]):
                return False, tr(self.language, "msg_site_exists", host=host, port=port)
            self.config["internet_references"].append(
                {
                    "name": final_name,
                    "host": host,
                    "method": method,
                    "port": port,
                    "interfaces": clean_ifaces,
                }
            )
            self._config_generation += 1
            self._sync_references_to_contexts()
            self._persist()
            lang = self.language
        return True, tr(lang, "msg_site_added", name=final_name, host=host, port=port)

    def update_reference(
        self,
        index: int,
        host: str,
        port: int,
        name: str = "",
        method: str = "tcp",
        interfaces: list[str] | None = None,
    ) -> tuple[bool, str]:
        if not validate_host(host) or not validate_port(port):
            return False, tr(self.language, "msg_invalid_host_port")
        final_name = name.strip() or host
        clean_ifaces = [str(x).strip() for x in (interfaces or []) if str(x).strip()]
        with self._lock:
            if index < 0 or index >= len(self.config["internet_references"]):
                return False, tr(self.language, "msg_invalid_index")
            self.config["internet_references"][index] = {
                "name": final_name,
                "host": host,
                "method": method,
                "port": port,
                "interfaces": clean_ifaces,
            }
            self._config_generation += 1
            self._sync_references_to_contexts()
            self._persist()
            lang = self.language
        return True, tr(lang, "msg_site_updated", name=final_name, host=host, port=port)

    def update_dns_settings(
        self,
        enabled: bool,
        hostname: str,
        dns_server: str = "",
    ) -> tuple[bool, str]:
        clean_host = hostname.strip()
        clean_srv = dns_server.strip()
        if enabled and not validate_host(clean_host):
            return False, tr(self.language, "msg_invalid_host_port")
        if clean_srv and not validate_host(clean_srv):
            return False, tr(self.language, "msg_invalid_host_port")
        with self._lock:
            self.config["check_dns_resolution"] = bool(enabled)
            if clean_host:
                self.config["dns_test_hostname"] = clean_host
            self.config["dns_server"] = clean_srv
            dns_label = f"DNS ({clean_srv})" if clean_srv else "System DNS"
            for ctx in self.contexts:
                if enabled:
                    ctx.dns_target = TargetState(dns_label, self.config["dns_test_hostname"], 53, "dns", "dns")
                else:
                    ctx.dns_target = None
                ctx.dns_alert_active = False
                ctx.dns_down_since = None
            self._config_generation += 1
            self._persist()
            lang = self.language
        return True, tr(lang, "msg_dns_updated")

    def remove_site(self, index: int) -> tuple[bool, str]:
        with self._lock:
            if index < 0 or index >= len(self.config["custom_sites"]):
                return False, tr(self.language, "msg_invalid_index")
            removed = self.config["custom_sites"].pop(index)
            self._config_generation += 1
            self._sync_custom_sites_to_contexts()
            self._persist()
            lang = self.language
        return True, tr(lang, "msg_site_removed", name=removed["name"], host=removed["host"], port=removed["port"])

    def remove_reference(self, index: int) -> tuple[bool, str]:
        with self._lock:
            if index < 0 or index >= len(self.config["internet_references"]):
                return False, tr(self.language, "msg_invalid_index")
            if len(self.config["internet_references"]) <= 1:
                return False, tr(self.language, "msg_ref_keep_one")
            removed = self.config["internet_references"].pop(index)
            self._config_generation += 1
            self._sync_references_to_contexts()
            self._persist()
            lang = self.language
        return True, tr(lang, "msg_site_removed", name=removed["name"], host=removed["host"], port=removed["port"])

    def toggle_alarm_mode(self) -> str:
        with self._lock:
            new_mode = "events" if self.config["alarm_mode"] == "continuity" else "continuity"
            self.config["alarm_mode"] = new_mode
            self._persist()
            return new_mode

    def toggle_audio(self) -> bool:
        with self._lock:
            self.config["audio_enabled"] = not self.config["audio_enabled"]
            enabled = self.config["audio_enabled"]
            self._persist()
        if not enabled and hasattr(self.audio, "clear_active"):
            self.audio.clear_active()
        return enabled

    def toggle_visual_mode(self) -> bool:
        with self._lock:
            self.config["visual_mode"] = not self.config["visual_mode"]
            self._persist()
            return self.config["visual_mode"]

    def reset_to_defaults(self) -> str:
        """Reset config.json to factory defaults in-place without deleting outages.csv."""
        removed_tokens: list[str] = []
        with self._lock:
            self._config_generation += 1
            for s in self.config.get("remote_servers") or []:
                if isinstance(s, dict):
                    removed_tokens.append(str(s.get("token_enc", "")))
            for c in self.config.get("remote_clients") or []:
                if isinstance(c, dict):
                    removed_tokens.append(str(c.get("token_enc", "")))
            cli_old = self.config.get("remote_client")
            if isinstance(cli_old, dict):
                removed_tokens.append(str(cli_old.get("token_enc", "")))
            self._session_tokens.clear()
            self.config = copy.deepcopy(DEFAULT_CONFIG)
            self._temp_default_routing = False
            self._vpn_redirected = False
            self._fallback_missing_interfaces = []
            self._persist()
            self.contexts = [self._build_context("default", NetworkInterface(name="default"))]
            self._latency_history.clear()
            self._recent_events.clear()
            self.flash_type = None
            self.flash_until_ts = 0.0
            if hasattr(self.audio, "clear_active"):
                self.audio.clear_active()
            self.remote_manager.stop_all()
            lang = self.language
        for te in set(removed_tokens):
            if te:
                delete_keyring_token(te)
        return tr(lang, "msg_reset_config")

    def _remote_key_path(self) -> Path:
        return self.config_path.parent / ".netprobe.key"

    def get_runtime_mode(self) -> str:
        """Return 'installed' or 'portable' for the active Netprobe process."""
        if self._runtime_mode_override in ("installed", "portable"):
            return self._runtime_mode_override
        return get_runtime_mode()

    def _decrypt_stored_token(self, stored: str) -> str:
        """Decrypt a stored token strictly, surfacing machine-binding mismatch warnings safely."""
        if not stored:
            return ""
        pt, err = decrypt_token_strict(
            stored,
            key_path=self._remote_key_path(),
            mode=self.get_runtime_mode(),
        )
        if err == "machine_mismatch":
            msg = tr(self.language, "sec_machine_mismatch")
            if msg not in self._machine_binding_warnings:
                self._machine_binding_warnings.append(msg)
            self._add_warning(msg)
            return ""
        if err == "legacy_plaintext":
            msg = tr(self.language, "sec_machine_mismatch")
            if self.get_runtime_mode() == "installed":
                self._add_warning(msg)
                return ""
            return pt
        return pt if not err else ""

    def get_execution_mode(self) -> str:
        """Return 'server' if active/starting servers exist or execution_mode is 'server', else 'client'."""
        if self.remote_manager.has_running() or self.remote_manager.has_starting():
            return "server"
        mode = str(self.config.get("execution_mode", "client")).strip().lower()
        return "server" if mode == "server" else "client"

    def get_server_status_counts(self) -> tuple[int, int, int]:
        """Return (active, starting, failed) server counts."""
        return self.remote_manager.status_counts()

    def set_execution_mode(self, mode: str) -> None:
        """Persist execution_mode ('server' or 'client') without altering saved server configs."""
        norm = "server" if str(mode).strip().lower() == "server" else "client"
        with self._lock:
            self.config["execution_mode"] = norm
            self._persist()

    def _configured_server_ids(self) -> set[str]:
        return {
            str(s.get("id") or f"{s.get('host', '')}:{s.get('port', '')}")
            for s in (self.config.get("remote_servers") or [])
            if isinstance(s, dict)
        }

    def list_remote_servers(self) -> list[dict[str, Any]]:
        """Return all configured server instances with live running state and local MAC."""
        with self._lock:
            entries = [dict(s) for s in (self.config.get("remote_servers") or []) if isinstance(s, dict)]
        discovered = self._discover_fn() if entries else []
        out: list[dict[str, Any]] = []
        for s in entries:
            host = str(s.get("host", "")).strip()
            port = int(s.get("port", 8787))
            sid = str(s.get("id") or f"{host}:{port}")
            live = self.remote_manager.get(sid)
            st, err = self.remote_manager.get_state(sid)
            out.append({
                "id": sid,
                "name": str(s.get("name") or host),
                "host": host,
                "mac": get_local_interface_mac(host, discovered),
                "port": port,
                "use_auth": bool(s.get("use_auth", True)),
                "enabled": bool(s.get("enabled", False)),
                "running": bool(live and live.running),
                "state": st,
                "error": err,
            })
        return out

    def _start_enabled_servers_bg(self, enabled_servers: list[dict[str, Any]]) -> None:
        """Start all enabled servers concurrently in background threads without blocking app boot."""
        threads: list[threading.Thread] = []
        for srv_cfg in enabled_servers:
            t = threading.Thread(target=self._auto_start_remote_server, args=(srv_cfg,), daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout=5.0)

    def _auto_start_remote_server(self, srv_cfg: dict[str, Any]) -> None:
        host = str(srv_cfg.get("host", "")).strip()
        port = int(srv_cfg.get("port", 8787))
        sid = str(srv_cfg.get("id") or f"{host}:{port}")
        name = str(srv_cfg.get("name") or host)
        use_auth = bool(srv_cfg.get("use_auth", True))
        token = self._decrypt_stored_token(str(srv_cfg.get("token_enc", ""))) if use_auth else ""
        if not host or (use_auth and not token):
            err_msg = tr(self.language, "srv_err_missing_token", detail=sid)
            self.remote_manager.set_state(sid, "failed", err_msg)
            self.conn_logger.record("SERVER_START_FAILED", sid, err_msg, server_ip=host, server_port=port)
            return
        active_ids = {s.server_id for s in self.remote_manager.running_servers()}
        ok, err_key, detail = validate_server_bind(host, port, existing_ids=active_ids)
        if not ok:
            err_msg = tr(self.language, err_key, detail=detail, port=detail)
            self.remote_manager.set_state(sid, "failed", err_msg)
            self.conn_logger.record("SERVER_START_FAILED", sid, err_msg, server_ip=host, server_port=port)
            self._add_warning(err_msg)
            return
        srv = RemoteStatusServer(
            host,
            port,
            self.get_snapshot,
            use_auth=use_auth,
            token=token,
            conn_logger=self.conn_logger,
            name=name,
        )
        try:
            srv.start()
            self.remote_manager.add(srv)
            self.conn_logger.record(
                "SERVER_STARTED",
                srv.server_id,
                f"auth={'ON' if use_auth else 'OFF'}",
                server_ip=srv.host,
                server_port=srv.port,
            )
        except OSError as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            self.remote_manager.set_state(sid, "failed", err_msg)
            self.conn_logger.record("SERVER_START_FAILED", sid, err_msg, server_ip=host, server_port=port)
            self._add_warning(err_msg)

    def add_and_start_remote_server(
        self,
        ip: str,
        port: int,
        use_auth: bool,
        raw_token: str = "",
        name: str = "",
    ) -> tuple[bool, str, str]:
        """Validate internal/OS/network conflicts, encrypt token, save and start a new server instance."""
        clean_ip = ip.strip()
        existing_ids = self._configured_server_ids() | {s.server_id for s in self.remote_manager.running_servers()}
        ok, err_key, detail = validate_server_bind(clean_ip, port, existing_ids=existing_ids)
        if not ok:
            return False, tr(self.language, err_key, detail=detail, port=detail), ""

        generated_token = ""
        effective_token = raw_token.strip()
        if use_auth and not effective_token:
            generated_token = generate_bearer_token()
            effective_token = generated_token

        srv = RemoteStatusServer(
            clean_ip,
            port,
            self.get_snapshot,
            use_auth=use_auth,
            token=effective_token,
            conn_logger=self.conn_logger,
            name=name or clean_ip,
        )
        try:
            srv.start()
        except OSError as exc:
            return False, tr(self.language, "srv_err_bind_conflict", detail=f"{clean_ip}:{port} ({exc})"), ""

        self.remote_manager.add(srv)
        self.conn_logger.record("SERVER_STARTED", srv.server_id, f"srv {srv.server_id} (auth={'ON' if use_auth else 'OFF'})")

        with self._lock:
            servers = [dict(s) for s in (self.config.get("remote_servers") or []) if isinstance(s, dict)]
            servers.append({
                "id": srv.server_id,
                "name": name or clean_ip,
                "host": clean_ip,
                "port": srv.port,
                "use_auth": bool(use_auth),
                "token_enc": encrypt_token(
                    effective_token,
                    key_path=self._remote_key_path(),
                    mode=self.get_runtime_mode(),
                    account_id=f"server:{srv.server_id}",
                ) if use_auth else "",
                "enabled": True,
            })
            self.config["remote_servers"] = servers
            self._persist()
            lang = self.language
        return True, tr(lang, "srv_started", host=clean_ip, port=srv.port), generated_token

    def start_remote_server_by_id(self, server_id: str) -> tuple[bool, str]:
        """Start an existing stopped server instance by its id (ip:port)."""
        with self._lock:
            servers = [dict(s) for s in (self.config.get("remote_servers") or []) if isinstance(s, dict)]
            target = next((s for s in servers if str(s.get("id") or f"{s.get('host')}:{s.get('port')}") == server_id), None)
            lang = self.language
        if target is None:
            return False, server_id
        live = self.remote_manager.get(server_id)
        if live is not None and live.running:
            return True, tr(lang, "srv_started", host=live.host, port=live.port)
        host = str(target.get("host", "")).strip()
        port = int(target.get("port", 8787))
        name = str(target.get("name") or host)
        use_auth = bool(target.get("use_auth", True))
        token = self._decrypt_stored_token(str(target.get("token_enc", ""))) if use_auth else ""
        if use_auth and not token:
            return False, tr(lang, "srv_err_missing_token", detail=server_id)
        active_ids = {s.server_id for s in self.remote_manager.running_servers()}
        ok, err_key, detail = validate_server_bind(host, port, existing_ids=active_ids)
        if not ok:
            err_msg = tr(lang, err_key, detail=detail, port=detail)
            self.remote_manager.set_state(server_id, "failed", err_msg)
            self.conn_logger.record("SERVER_START_FAILED", server_id, err_msg, server_ip=host, server_port=port)
            return False, err_msg
        srv = RemoteStatusServer(
            host,
            port,
            self.get_snapshot,
            use_auth=use_auth,
            token=token,
            conn_logger=self.conn_logger,
            name=name,
        )
        try:
            srv.start()
        except OSError as exc:
            err_msg = tr(lang, "srv_err_bind_conflict", detail=f"{server_id} ({type(exc).__name__}: {exc})")
            self.remote_manager.set_state(server_id, "failed", err_msg)
            self.conn_logger.record("SERVER_START_FAILED", server_id, err_msg, server_ip=host, server_port=port)
            return False, err_msg
        self.remote_manager.add(srv)
        self.conn_logger.record("SERVER_STARTED", srv.server_id, f"srv {srv.server_id} (auth={'ON' if use_auth else 'OFF'})")
        with self._lock:
            for s in self.config.get("remote_servers", []):
                if isinstance(s, dict) and str(s.get("id") or f"{s.get('host')}:{s.get('port')}") == server_id:
                    s["enabled"] = True
            self._persist()
        return True, tr(lang, "srv_started", host=host, port=srv.port)

    def stop_remote_server_by_id(self, server_id: str) -> str:
        """Stop a specific running server instance by id and persist disabled state."""
        srv = self.remote_manager.stop(server_id)
        if srv is not None:
            self.conn_logger.record("SERVER_STOPPED", srv.server_id, "", server_ip=srv.host, server_port=srv.port)
        with self._lock:
            for s in self.config.get("remote_servers", []):
                if isinstance(s, dict) and str(s.get("id") or f"{s.get('host')}:{s.get('port')}") == server_id:
                    s["enabled"] = False
            self._persist()
            lang = self.language
        return tr(lang, "srv_stopped_id", detail=server_id)

    def remove_remote_server_by_id(self, server_id: str) -> tuple[bool, str]:
        """Stop (if active) and remove a configured server instance by id."""
        srv = self.remote_manager.stop(server_id)
        self.remote_manager.clear_state(server_id)
        if srv is not None:
            self.conn_logger.record("SERVER_STOPPED", srv.server_id, "", server_ip=srv.host, server_port=srv.port)
        with self._lock:
            old_list = [s for s in (self.config.get("remote_servers") or []) if isinstance(s, dict)]
            removed_entries = [s for s in old_list if str(s.get("id") or f"{s.get('host')}:{s.get('port')}") == server_id]
            servers = [
                dict(s)
                for s in old_list
                if str(s.get("id") or f"{s.get('host')}:{s.get('port')}") != server_id
            ]
            self.config["remote_servers"] = servers
            self._persist()
            lang = self.language
        for rem in removed_entries:
            delete_keyring_token(str(rem.get("token_enc", "")))
        return True, tr(lang, "srv_removed", detail=server_id)

    def edit_remote_server_by_id(
        self,
        old_id: str,
        ip: str,
        port: int,
        use_auth: bool,
        raw_token: str = "",
        name: str = "",
    ) -> tuple[bool, str, str]:
        """Edit an existing server instance, preserving encrypted token if left blank, with full validation."""
        clean_ip = ip.strip()
        new_id = f"{clean_ip}:{port}"
        with self._lock:
            servers = [dict(s) for s in (self.config.get("remote_servers") or []) if isinstance(s, dict)]
            idx = next(
                (i for i, s in enumerate(servers) if str(s.get("id") or f"{s.get('host')}:{s.get('port')}") == old_id),
                -1,
            )
            lang = self.language
        if idx < 0:
            return False, old_id, ""

        old_entry = servers[idx]
        old_live = self.remote_manager.get(old_id)
        was_running = bool(old_live and old_live.running)

        other_ids = (self._configured_server_ids() | {s.server_id for s in self.remote_manager.running_servers()}) - {old_id}
        if new_id != old_id:
            ok, err_key, detail = validate_server_bind(clean_ip, port, existing_ids=other_ids)
            if not ok:
                return False, tr(lang, err_key, detail=detail, port=detail), ""

        # Resolve effective token: preserve existing encrypted token if left empty while auth stays enabled.
        generated_token = ""
        raw_tok_clean = raw_token.strip()
        token_enc = ""
        plain_tok = ""
        old_server_tok_enc = str(old_entry.get("token_enc", "")).strip()
        if use_auth:
            if raw_tok_clean:
                plain_tok = raw_tok_clean
                token_enc = encrypt_token(
                    plain_tok,
                    key_path=self._remote_key_path(),
                    mode=self.get_runtime_mode(),
                    account_id=f"server:{new_id}",
                )
            else:
                prev_enc = old_server_tok_enc
                prev_plain = self._decrypt_stored_token(prev_enc) if prev_enc else ""
                if prev_plain:
                    plain_tok = prev_plain
                    needs_rekey = (
                        prev_enc.startswith("enc:v1:")
                        or not prev_enc.startswith("enc:")
                        or (new_id != old_id and prev_enc.startswith("enc:keyring:"))
                    )
                    if needs_rekey:
                        token_enc = encrypt_token(
                            plain_tok,
                            key_path=self._remote_key_path(),
                            mode=self.get_runtime_mode(),
                            account_id=f"server:{new_id}",
                        )
                    else:
                        token_enc = prev_enc
                else:
                    generated_token = generate_bearer_token()
                    plain_tok = generated_token
                    token_enc = encrypt_token(
                        plain_tok,
                        key_path=self._remote_key_path(),
                        mode=self.get_runtime_mode(),
                        account_id=f"server:{new_id}",
                    )
        deferred_delete_tok = old_server_tok_enc if (old_server_tok_enc and old_server_tok_enc != token_enc) else ""

        if was_running:
            stopped = self.remote_manager.stop(old_id)
            if stopped is not None:
                self.conn_logger.record("SERVER_STOPPED", stopped.server_id, "", server_ip=stopped.host, server_port=stopped.port)
            if new_id == old_id:
                ok, err_key, detail = validate_server_bind(clean_ip, port, existing_ids=other_ids)
                if not ok:
                    return False, tr(lang, err_key, detail=detail, port=detail), ""

        eff_name = name or clean_ip
        if was_running:
            srv = RemoteStatusServer(
                clean_ip,
                port,
                self.get_snapshot,
                use_auth=use_auth,
                token=plain_tok,
                conn_logger=self.conn_logger,
                name=eff_name,
            )
            try:
                srv.start()
            except OSError as exc:
                return False, tr(lang, "srv_err_bind_conflict", detail=f"{new_id} ({exc})"), ""
            self.remote_manager.add(srv)
            self.conn_logger.record(
                "SERVER_STARTED",
                srv.server_id,
                f"auth={'ON' if use_auth else 'OFF'}",
                server_ip=srv.host,
                server_port=srv.port,
            )

        with self._lock:
            servers[idx] = {
                "id": new_id,
                "name": eff_name,
                "host": clean_ip,
                "port": port,
                "use_auth": bool(use_auth),
                "token_enc": token_enc,
                "enabled": was_running,
            }
            self.config["remote_servers"] = servers
            self._persist()

        if deferred_delete_tok:
            delete_keyring_token(deferred_delete_tok)

        if was_running:
            return True, tr(lang, "srv_updated_restarted", host=clean_ip, port=port), generated_token
        return True, tr(lang, "srv_updated", detail=new_id), generated_token

    def start_remote_server(
        self,
        ip: str,
        port: int,
        use_auth: bool,
        raw_token: str = "",
    ) -> tuple[bool, str, str]:
        """Backward-compatible helper to add and start a server instance."""
        return self.add_and_start_remote_server(ip, port, use_auth, raw_token)

    def stop_remote_server(self) -> str:
        """Stop all running remote servers and persist disabled state."""
        stopped = self.remote_manager.stop_all()
        for srv in stopped:
            self.conn_logger.record("SERVER_STOPPED", srv.server_id, "", server_ip=srv.host, server_port=srv.port)
        with self._lock:
            for s in self.config.get("remote_servers", []):
                if isinstance(s, dict):
                    s["enabled"] = False
            self._persist()
            lang = self.language
        return tr(lang, "srv_stopped")

    def configure_remote_client(
        self,
        host: str,
        port: int,
        use_auth: bool,
        raw_token: str = "",
        name: str = "",
        remember: bool = True,
    ) -> tuple[bool, str, dict[str, Any] | None]:
        """Test AEAD POST /api/v1/status against the remote server and save credentials according to remember/mode."""
        clean_host = host.strip()
        clean_name = name.strip()
        token = raw_token.strip()
        key = (clean_host, int(port))
        if use_auth and not token:
            with self._lock:
                token = self._session_tokens.get(key, "")
        if use_auth and not token:
            # Strict (host, port) match to prevent cross-host credential reuse.
            for c in self.config.get("remote_clients") or []:
                if (
                    isinstance(c, dict)
                    and str(c.get("host", "")).strip() == clean_host
                    and int(c.get("port", 0)) == int(port)
                    and c.get("token_enc")
                ):
                    token = self._decrypt_stored_token(str(c.get("token_enc", "")))
                    break
        if use_auth and not token:
            prev_cfg = self.config.get("remote_client", {})
            if (
                isinstance(prev_cfg, dict)
                and str(prev_cfg.get("host", "")).strip() == clean_host
                and int(prev_cfg.get("port", 0)) == int(port)
                and prev_cfg.get("token_enc")
            ):
                token = self._decrypt_stored_token(str(prev_cfg.get("token_enc", "")))
        ok, err_key, detail, remote_snap = fetch_remote_status(clean_host, port, use_auth=use_auth, token=token)
        if not ok:
            if err_key == "cli_err_auth":
                self.conn_logger.record("AUTH_FAILED_401", clean_host, "HTTP 401", server_ip=clean_host, server_port=port)
            return False, tr(self.language, err_key, detail=detail, port=detail), None

        r_hostname = str((remote_snap or {}).get("remote_hostname", ""))
        self.conn_logger.record("CLIENT_CONNECTED", clean_host, f"auth={'ON' if use_auth else 'OFF'}", hostname=r_hostname, server_ip=clean_host, server_port=port)
        if use_auth and remember:
            enc_tok = encrypt_token(
                token,
                key_path=self._remote_key_path(),
                mode=self.get_runtime_mode(),
                account_id=f"client:{clean_host}:{int(port)}",
            )
            with self._lock:
                self._session_tokens.pop(key, None)
        elif use_auth and not remember:
            prev_cfg = self.config.get("remote_client") or {}
            prev_stored = str(prev_cfg.get("token_enc", ""))
            for c in self.config.get("remote_clients") or []:
                if str(c.get("host", "")).strip() == clean_host and int(c.get("port", 0)) == int(port):
                    delete_keyring_token(str(c.get("token_enc", "")))
            if (
                prev_stored
                and str(prev_cfg.get("host", "")).strip() == clean_host
                and int(prev_cfg.get("port", 0)) == int(port)
            ):
                delete_keyring_token(prev_stored)
            enc_tok = ""
            with self._lock:
                self._session_tokens[key] = token
        else:
            prev_cfg = self.config.get("remote_client") or {}
            prev_stored = str(prev_cfg.get("token_enc", ""))
            for c in self.config.get("remote_clients") or []:
                if str(c.get("host", "")).strip() == clean_host and int(c.get("port", 0)) == int(port):
                    delete_keyring_token(str(c.get("token_enc", "")))
            if (
                prev_stored
                and str(prev_cfg.get("host", "")).strip() == clean_host
                and int(prev_cfg.get("port", 0)) == int(port)
            ):
                delete_keyring_token(prev_stored)
            enc_tok = ""
            with self._lock:
                self._session_tokens.pop(key, None)
        with self._lock:
            self.config["remote_client"] = {
                "enabled": True,
                "host": clean_host,
                "port": int(port),
                "name": clean_name,
                "use_auth": bool(use_auth),
                "remember": bool(remember),
                "token_enc": enc_tok,
            }
            clients = list(self.config.get("remote_clients") or [])
            updated = False
            for idx, item in enumerate(clients):
                if item.get("host") == clean_host and int(item.get("port", 0)) == int(port):
                    eff_name = clean_name or str(item.get("name", "")).strip()
                    clients[idx] = {
                        "host": clean_host,
                        "port": int(port),
                        "name": eff_name,
                        "use_auth": bool(use_auth),
                        "remember": bool(remember),
                        "token_enc": enc_tok,
                    }
                    updated = True
                    break
            if not updated:
                clients.append({
                    "host": clean_host,
                    "port": int(port),
                    "name": clean_name,
                    "use_auth": bool(use_auth),
                    "remember": bool(remember),
                    "token_enc": enc_tok,
                })
            self.config["remote_clients"] = clients
            self._persist()
            lang = self.language
        return True, tr(lang, "cli_connected", host=clean_host, port=port), remote_snap

    def disconnect_remote_client(self, host: str = "", port: int = 0) -> str:
        """Disable/remove a remote client connection (or all if host is empty) and persist state."""
        removed_tokens: list[str] = []
        with self._lock:
            cli_cfg = dict(self.config.get("remote_client") or {})
            old_host = host or str(cli_cfg.get("host", "")).strip()
            old_port = port or int(cli_cfg.get("port", 8787))
            clients = list(self.config.get("remote_clients") or [])
            if host:
                for c in clients:
                    if c.get("host") == host and int(c.get("port", 0)) == int(port):
                        removed_tokens.append(str(c.get("token_enc", "")))
                if str(cli_cfg.get("host", "")).strip() == host and int(cli_cfg.get("port", 0) or 0) == int(port):
                    removed_tokens.append(str(cli_cfg.get("token_enc", "")))
                clients = [c for c in clients if not (c.get("host") == host and int(c.get("port", 0)) == int(port))]
                self._session_tokens.pop((host, int(port)), None)
            else:
                removed_tokens.extend(str(c.get("token_enc", "")) for c in clients)
                removed_tokens.append(str(cli_cfg.get("token_enc", "")))
                clients = []
                self._session_tokens.clear()
            self.config["remote_clients"] = clients
            if clients:
                nxt = clients[-1]
                self.config["remote_client"] = {
                    "enabled": True,
                    "host": nxt["host"],
                    "port": nxt["port"],
                    "name": str(nxt.get("name", "")).strip(),
                    "use_auth": bool(nxt.get("use_auth", True)),
                    "remember": bool(nxt.get("remember", bool(str(nxt.get("token_enc", "")).strip()))),
                    "token_enc": str(nxt.get("token_enc", "")),
                }
            else:
                cli_cfg["enabled"] = False
                cli_cfg["token_enc"] = ""
                self.config["remote_client"] = cli_cfg
            self._persist()
            lang = self.language
        for te in removed_tokens:
            delete_keyring_token(te)
        if old_host:
            self.conn_logger.record("CLIENT_DISCONNECTED", old_host, "", server_ip=old_host, server_port=old_port)
        return tr(lang, "cli_disconnected")

    def list_remote_clients(self) -> list[tuple[str, int, bool, str]]:
        """Return all configured remote servers as (host, port, use_auth, decrypted_token)."""
        with self._lock:
            raw_list = list(self.config.get("remote_clients") or [])
            if not raw_list:
                cli_cfg = self.config.get("remote_client", {})
                if isinstance(cli_cfg, dict) and cli_cfg.get("enabled") and cli_cfg.get("host"):
                    raw_list = [cli_cfg]
        out: list[tuple[str, int, bool, str]] = []
        for item in raw_list:
            h = str(item.get("host", "")).strip()
            p = int(item.get("port", 8787))
            ua = bool(item.get("use_auth", True))
            te = str(item.get("token_enc", ""))
            if ua:
                if te:
                    tok = self._decrypt_stored_token(te)
                else:
                    with self._lock:
                        tok = self._session_tokens.get((h, p), "")
            else:
                tok = ""
            if h:
                out.append((h, p, ua, tok))
        return out

    def get_remote_client_name(self, host: str, port: int) -> str:
        """Return optional user-assigned label for a configured remote server."""
        with self._lock:
            for item in self.config.get("remote_clients") or []:
                if str(item.get("host", "")).strip() == host and int(item.get("port", 0)) == int(port):
                    return str(item.get("name", "")).strip()
            cli_cfg = self.config.get("remote_client", {})
            if isinstance(cli_cfg, dict) and str(cli_cfg.get("host", "")).strip() == host and int(cli_cfg.get("port", 0)) == int(port):
                return str(cli_cfg.get("name", "")).strip()
        return ""

    def get_remote_client_credentials(self) -> tuple[bool, str, int, bool, str]:
        """Return (enabled, host, port, use_auth, decrypted_token) for the remote client."""
        with self._lock:
            cli_cfg = self.config.get("remote_client", {})
            if not isinstance(cli_cfg, dict):
                return False, "", 8787, True, ""
            enabled = bool(cli_cfg.get("enabled", False))
            host = str(cli_cfg.get("host", "")).strip()
            port = int(cli_cfg.get("port", 8787))
            use_auth = bool(cli_cfg.get("use_auth", True))
            token_enc = str(cli_cfg.get("token_enc", ""))
        if use_auth:
            if token_enc:
                token = self._decrypt_stored_token(token_enc)
            else:
                with self._lock:
                    token = self._session_tokens.get((host, port), "")
        else:
            token = ""
        return enabled, host, port, use_auth, token

    def cycle_language(self) -> str:
        """Switch to the next supported UI language and persist preference."""
        with self._lock:
            idx = SUPPORTED_LANGUAGES.index(self.language) if self.language in SUPPORTED_LANGUAGES else 0
            new_lang = SUPPORTED_LANGUAGES[(idx + 1) % len(SUPPORTED_LANGUAGES)]
            self.language = new_lang
            self.config["language"] = new_lang
            for ctx in self.contexts:
                if ctx.last_outage_duration_s is not None:
                    ctx.last_reconnect_summary = tr(
                        new_lang, "reconnect_summary", dur=format_duration(ctx.last_outage_duration_s)
                    )
            self._persist()
            return new_lang

    def get_snapshot(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of all monitored interfaces for TUI rendering."""
        now = self._clock_fn()
        with self._lock:
            total_s = max(0.001, now - self._session_start_ts)
            iface_snaps: list[dict[str, Any]] = []
            for ctx in self.contexts:
                avail = max(0.0, min(100.0, (1.0 - ctx.downtime_accum_s / total_s) * 100.0))
                iface_snaps.append({
                    "name": ctx.iface.name,
                    "ipv4": ctx.iface.ipv4,
                    "gateway_ip": ctx.iface.gateway,
                    "connected": ctx.iface.connected,
                    "alert_enabled": ctx.alert_enabled,
                    "internet_status": ctx.internet_status,
                    "dns_alert": ctx.dns_alert_active,
                    "internet_outages": ctx.internet_outages,
                    "availability": avail,
                    "last_reconnect": ctx.last_reconnect_summary,
                    "latency_history": list(ctx.latency_history),
                    "references": [copy.copy(r) for r in ctx.references],
                    "custom_sites": [copy.copy(s) for s in ctx.custom_sites],
                    "dns": copy.copy(ctx.dns_target) if ctx.dns_target else None,
                    "gateway": copy.copy(ctx.gateway_target) if ctx.gateway_target else None,
                })
            flash = None
            if self.config["visual_mode"] and now < self.flash_until_ts:
                if int((self.flash_until_ts - now) * 5) % 2 == 0:
                    flash = self.flash_type
            primary = iface_snaps[0]
            alert_ifaces = [i for i in iface_snaps if i["alert_enabled"]]
            agg_status = "DOWN" if any(i["internet_status"] == "DOWN" for i in alert_ifaces) else "UP"
            agg_dns = any(i["dns_alert"] for i in alert_ifaces)
            agg_outages = sum(i["internet_outages"] for i in iface_snaps)
            min_avail = min(i["availability"] for i in iface_snaps)
            return {
                "interfaces": iface_snaps,
                "internet_status": agg_status,
                "dns_alert": agg_dns,
                "references": primary["references"],
                "custom_sites": primary["custom_sites"],
                "dns": primary["dns"],
                "gateway": primary["gateway"],
                "last_reconnect": next((i["last_reconnect"] for i in iface_snaps if i["last_reconnect"]), ""),
                "internet_outages": agg_outages,
                "availability": min_avail,
                "uptime_s": total_s,
                "alarm_mode": self.config["alarm_mode"],
                "audio_enabled": self.config["audio_enabled"],
                "visual_mode": self.config["visual_mode"],
                "vpn_mode": bool(self.config.get("vpn_mode", False)),
                "temp_default_active": self._temp_default_routing,
                "vpn_redirected": self._vpn_redirected,
                "iface_fallback_missing": list(self._fallback_missing_interfaces),
                "profile": get_active_profile(self.config),
                "language": self.language,
                "flash": flash,
                "warnings": list(self.warnings),
                "latency_history": list(self._latency_history),
                "recent_events": list(self._recent_events),
            }


