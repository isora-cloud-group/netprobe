"""Local network interface discovery and socket binding (zero rich imports)."""

from __future__ import annotations

import ctypes
import ipaddress
import socket
import struct
import sys
from pathlib import Path
from typing import Any

if sys.platform != "win32":
    import fcntl

from netprobe.models import NetworkInterface, validate_host

_WIN_IP_UNICAST_IF = 31
_LINUX_SO_BINDTODEVICE = 25
_LINUX_SIOCGIFADDR = 0x8915




class _IpAddrString(ctypes.Structure):
    pass


if sys.platform == "win32":
    _IpAddrString._fields_ = [
        ("Next", ctypes.POINTER(_IpAddrString)),
        ("IpAddress", ctypes.c_char * 16),
        ("IpMask", ctypes.c_char * 16),
        ("Context", ctypes.c_ulong),
    ]

    class _PerAdapterInfo(ctypes.Structure):
        _fields_ = [
            ("AutoconfigEnabled", ctypes.c_uint),
            ("AutoconfigActive", ctypes.c_uint),
            ("CurrentDnsServer", ctypes.POINTER(_IpAddrString)),
            ("DnsServerList", _IpAddrString),
        ]


def _win_get_adapter_mac(iphlp: Any, if_index: int) -> str:
    """Read the physical MAC address for a Windows interface index via GetIfEntry."""
    try:
        row_buf = ctypes.create_string_buffer(1024)
        struct.pack_into("<I", row_buf, 512, if_index)
        if iphlp.GetIfEntry(row_buf) != 0:
            return "—"
        addr_len = struct.unpack_from("<I", row_buf.raw, 528)[0]
        if addr_len != 6:
            return "—"
        mac_bytes = row_buf.raw[532:538]
        if not any(mac_bytes):
            return "—"
        return ":".join(f"{b:02X}" for b in mac_bytes)
    except (AttributeError, OSError, ValueError, struct.error):
        return "—"


def _win_get_adapter_dns(iphlp: Any, if_index: int) -> str:
    """Read the primary configured IPv4 DNS server for a Windows interface index."""
    try:
        size = ctypes.c_ulong(0)
        iphlp.GetPerAdapterInfo(if_index, None, ctypes.byref(size))
        if not size.value:
            return ""
        buf = ctypes.create_string_buffer(size.value)
        if iphlp.GetPerAdapterInfo(if_index, buf, ctypes.byref(size)) != 0:
            return ""
        info = _PerAdapterInfo.from_buffer_copy(buf)
        dns_ip = info.DnsServerList.IpAddress.decode("ascii", "ignore").strip("\x00 ")
        return dns_ip if dns_ip and dns_ip != "0.0.0.0" and validate_host(dns_ip) else ""
    except (AttributeError, OSError, ValueError):
        return ""


def _discover_interfaces_windows() -> list[NetworkInterface]:
    """Discover active IPv4 adapters via Windows iphlpapi with zero subprocesses."""
    try:
        iphlp = ctypes.windll.iphlpapi
    except (AttributeError, OSError):
        return []

    gateways: dict[int, tuple[str, int]] = {}
    try:
        fwd_size = ctypes.c_ulong(0)
        iphlp.GetIpForwardTable(None, ctypes.byref(fwd_size), 0)
        if fwd_size.value >= 4:
            fwd_buf = ctypes.create_string_buffer(fwd_size.value)
            if iphlp.GetIpForwardTable(fwd_buf, ctypes.byref(fwd_size), 0) == 0:
                count = struct.unpack_from("<I", fwd_buf.raw, 0)[0]
                offset = 4
                for _ in range(count):
                    if offset + 56 > len(fwd_buf.raw):
                        break
                    fields = struct.unpack_from("<14I", fwd_buf.raw, offset)
                    offset += 56
                    dest, mask, _policy, nexthop, if_idx, _ftype, _proto, _age, _asn, metric1 = fields[:10]
                    if dest == 0 and mask == 0:
                        gw_ip = socket.inet_ntoa(struct.pack("<I", nexthop))
                        if gw_ip != "0.0.0.0":
                            prev = gateways.get(if_idx)
                            if prev is None or metric1 < prev[1]:
                                gateways[if_idx] = (gw_ip, int(metric1))
    except (OSError, ValueError, struct.error):
        pass

    interfaces: list[NetworkInterface] = []
    seen_ips: set[str] = set()
    try:
        addr_size = ctypes.c_ulong(0)
        iphlp.GetIpAddrTable(None, ctypes.byref(addr_size), 0)
        if addr_size.value < 4:
            return []
        addr_buf = ctypes.create_string_buffer(addr_size.value)
        if iphlp.GetIpAddrTable(addr_buf, ctypes.byref(addr_size), 0) != 0:
            return []
        count = struct.unpack_from("<I", addr_buf.raw, 0)[0]
        offset = 4
        for _ in range(count):
            if offset + 24 > len(addr_buf.raw):
                break
            addr, if_idx, _mask, _bcast, _reasm, _unused = struct.unpack_from("<IIIIII", addr_buf.raw, offset)
            offset += 24
            ip = socket.inet_ntoa(struct.pack("<I", addr))
            if ip == "0.0.0.0" or ip.startswith("127.") or ip in seen_ips:
                continue
            seen_ips.add(ip)
            alias = f"if{if_idx}"
            luid = ctypes.c_uint64(0)
            alias_buf = ctypes.create_unicode_buffer(256)
            if iphlp.ConvertInterfaceIndexToLuid(if_idx, ctypes.byref(luid)) == 0:
                if iphlp.ConvertInterfaceLuidToAlias(ctypes.byref(luid), alias_buf, 256) == 0 and alias_buf.value:
                    alias = alias_buf.value
            gw_ip, metric = gateways.get(if_idx, ("", 9999))
            dns_ip = _win_get_adapter_dns(iphlp, if_idx)
            mac_addr = _win_get_adapter_mac(iphlp, int(if_idx))
            interfaces.append(NetworkInterface(
                name=alias, ipv4=ip, if_index=int(if_idx),
                gateway=gw_ip, dns_server=dns_ip, metric=metric, connected=True, mac=mac_addr,
            ))
    except (OSError, ValueError, struct.error):
        return []
    return interfaces


def _discover_interfaces_posix() -> list[NetworkInterface]:
    """Discover active IPv4 adapters on Linux using /proc, /sys, and SIOCGIFADDR."""
    gateways: dict[str, tuple[str, int]] = {}
    try:
        for line in Path("/proc/net/route").read_text(encoding="utf-8").splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 7 and cols[1] == "00000000" and (int(cols[3], 16) & 0x2):
                iface_name = cols[0]
                gw_ip = str(ipaddress.IPv4Address(bytes.fromhex(cols[2])[::-1]))
                metric = int(cols[6])
                prev = gateways.get(iface_name)
                if prev is None or metric < prev[1]:
                    gateways[iface_name] = (gw_ip, metric)
    except (OSError, ValueError):
        pass

    dns_default = ""
    try:
        for line in Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0] == "nameserver" and not parts[1].startswith("127.") and validate_host(parts[1]):
                try:
                    if isinstance(ipaddress.ip_address(parts[1]), ipaddress.IPv4Address):
                        dns_default = parts[1]
                        break
                except ValueError:
                    continue
    except OSError:
        pass

    interfaces: list[NetworkInterface] = []
    sys_net = Path("/sys/class/net")
    if not sys_net.is_dir():
        return []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for entry in sorted(sys_net.iterdir()):
                name = entry.name
                if name == "lo":
                    continue
                if_idx = 0
                try:
                    if_idx = int((entry / "ifindex").read_text(encoding="utf-8").strip())
                except (OSError, ValueError):
                    pass
                try:
                    ifreq = struct.pack("256s", name[:15].encode("utf-8"))
                    res = fcntl.ioctl(sock.fileno(), _LINUX_SIOCGIFADDR, ifreq)
                    ip = socket.inet_ntoa(res[20:24])
                except OSError:
                    continue
                if ip == "0.0.0.0" or ip.startswith("127."):
                    continue
                gw_ip, metric = gateways.get(name, ("", 9999))
                mac_addr = "—"
                try:
                    raw_mac = (entry / "address").read_text(encoding="utf-8").strip().upper()
                    if raw_mac and raw_mac != "00:00:00:00:00:00" and len(raw_mac) == 17:
                        mac_addr = raw_mac
                except OSError:
                    pass
                interfaces.append(NetworkInterface(
                    name=name, ipv4=ip, if_index=if_idx,
                    gateway=gw_ip, dns_server=dns_default if gw_ip else "", metric=metric, connected=True, mac=mac_addr,
                ))
    except OSError:
        return []
    return interfaces


def discover_network_interfaces() -> list[NetworkInterface]:
    """Return active non-loopback IPv4 interfaces sorted with WAN adapters first."""
    items = _discover_interfaces_windows() if sys.platform == "win32" else _discover_interfaces_posix()
    items.sort(key=lambda it: (0 if it.gateway else 1, it.metric, it.name.lower()))
    return items


def get_local_interface_mac(ip: str, discovered: list[NetworkInterface] | None = None) -> str:
    """Return the MAC address for a local interface IPv4, or '—' if loopback/unavailable."""
    clean_ip = ip.strip()
    if not clean_ip or clean_ip.startswith("127.") or clean_ip == "::1":
        return "—"
    items = discovered if discovered is not None else discover_network_interfaces()
    for it in items:
        if it.ipv4 == clean_ip and it.mac and it.mac != "—":
            return it.mac
    return "—"


def resolve_configured_interfaces(
    specs: list[str],
    discovered: list[NetworkInterface],
) -> list[tuple[str, NetworkInterface]]:
    """Expand configured interface specs ('wan', 'all', names, IPv4s) into active targets."""
    if not specs or [s.strip().lower() for s in specs if s.strip()] == ["default"]:
        return [("default", NetworkInterface(name="default"))]

    resolved: list[tuple[str, NetworkInterface]] = []
    seen_names: set[str] = set()

    def _append(spec_label: str, iface: NetworkInterface) -> None:
        key = iface.name.lower()
        if key not in seen_names:
            seen_names.add(key)
            resolved.append((spec_label, iface))

    for raw_spec in specs:
        token = raw_spec.strip()
        if not token:
            continue
        low = token.lower()
        if low == "default":
            _append("default", NetworkInterface(name="default"))
        elif low in ("wan", "all-wan", "auto-wan"):
            wan_list = [it for it in discovered if it.gateway]
            for it in (wan_list if wan_list else discovered):
                _append(it.name, it)
        elif low == "all":
            for it in discovered:
                _append(it.name, it)
        else:
            match = next(
                (it for it in discovered if it.name.lower() == low or it.ipv4 == token),
                None,
            )
            if match is not None:
                _append(token, match)
            else:
                # Keep explicit adapter visible as disconnected so unplugging triggers an outage alert.
                _append(token, NetworkInterface(name=token, ipv4="", connected=False))

    return resolved if resolved else [("default", NetworkInterface(name="default"))]


def resolve_configured_interfaces_with_fallback(
    specs: list[str],
    discovered: list[NetworkInterface],
) -> tuple[list[tuple[str, NetworkInterface]], list[str]]:
    """Resolve configured interfaces, falling back in-memory to OS default when none exist.

    Returns (resolved_contexts, missing_interface_names).
    Partial multi-NIC disconnects are preserved so per-NIC outage alerts still fire.
    """
    cleaned = [s.strip() for s in specs if s.strip()]
    if not cleaned or [s.lower() for s in cleaned] == ["default"]:
        return [("default", NetworkInterface(name="default"))], []

    resolved = resolve_configured_interfaces(cleaned, discovered)
    explicit_tokens = [s for s in cleaned if s.lower() not in ("default", "wan", "all-wan", "auto-wan", "all")]
    if explicit_tokens and all((not iface.connected) and iface.name != "default" for _sp, iface in resolved):
        missing = [iface.name for _sp, iface in resolved]
        return [("default", NetworkInterface(name="default"))], missing
    return resolved, []


def _apply_socket_interface_binding(sock: socket.socket, iface: NetworkInterface) -> None:
    """Bind a socket to a specific local adapter on Windows (IP_UNICAST_IF) or Linux."""
    if sys.platform == "win32" and iface.if_index > 0:
        sock.setsockopt(socket.IPPROTO_IP, _WIN_IP_UNICAST_IF, struct.pack("!I", iface.if_index))
    elif sys.platform != "win32" and iface.name and iface.name != "default":
        try:
            sock.setsockopt(socket.SOL_SOCKET, _LINUX_SO_BINDTODEVICE, iface.name.encode("utf-8")[:15] + b"\x00")
        except OSError:
            pass
    sock.bind((iface.ipv4, 0))


