"""Core network continuity engine, probes, interfaces, and logging (zero rich imports)."""

from __future__ import annotations

from netprobe.core.engine import ContinuityMonitor
from netprobe.core.interfaces import discover_network_interfaces, resolve_configured_interfaces
from netprobe.core.logging_csv import OutageLogger, load_config, save_config
from netprobe.core.probes import check_dns, check_icmp, check_tcp, detect_default_gateway, run_check

__all__ = [
    "ContinuityMonitor",
    "OutageLogger",
    "check_dns",
    "check_icmp",
    "check_tcp",
    "detect_default_gateway",
    "discover_network_interfaces",
    "load_config",
    "resolve_configured_interfaces",
    "run_check",
    "save_config",
]
