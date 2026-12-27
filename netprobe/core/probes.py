"""Network probe implementations: TCP, ICMP, DNS, and gateway detection (zero rich imports)."""

from __future__ import annotations

import ipaddress
import math
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any

from netprobe.core.interfaces import _apply_socket_interface_binding, discover_network_interfaces
from netprobe.models import CheckResult, NetworkInterface, validate_host

_INFLIGHT_DNS_LOCK = threading.Lock()
_INFLIGHT_OS_DNS: set[str] = set()
_SYSTEM_DNS_CACHE: tuple[float, str] = (0.0, "")
_SYSTEM_DNS_TTL_S = 30.0


def _detect_system_dns_fallback() -> str:
    """Return the first OS-detected adapter DNS server (cached), falling back to 1.1.1.1."""
    global _SYSTEM_DNS_CACHE
    now = time.monotonic()
    cached_ts, cached_ip = _SYSTEM_DNS_CACHE
    if cached_ip and (now - cached_ts) < _SYSTEM_DNS_TTL_S:
        return cached_ip
    detected = ""
    try:
        for discovered in discover_network_interfaces():
            if discovered.dns_server:
                detected = discovered.dns_server.strip()
                break
    except OSError:
        detected = ""
    result = detected or "1.1.1.1"
    _SYSTEM_DNS_CACHE = (now, result)
    return result


def _skip_dns_name(resp: bytes, offset: int) -> int:
    """Advance offset past an RFC 1035 domain name (including compression pointers)."""
    length = len(resp)
    while offset < length:
        label_len = resp[offset]
        if label_len == 0:
            return offset + 1
        if (label_len & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + label_len
    return length


def _extract_a_record_ip(txid: int, resp: bytes) -> str | None:
    """Extract the first IPv4 A record address from a valid RFC 1035 response."""
    if not _is_valid_dns_response(txid, resp):
        return None
    _rid, _flags, qdcount, ancount = struct.unpack("!HHHH", resp[:8])
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(resp, offset)
        offset += 4
        if offset > len(resp):
            return None
    for _ in range(ancount):
        offset = _skip_dns_name(resp, offset)
        if offset + 10 > len(resp):
            return None
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", resp[offset : offset + 10])
        offset += 10
        if offset + rdlen > len(resp):
            return None
        if rtype == 1 and rclass == 1 and rdlen == 4:
            return socket.inet_ntop(socket.AF_INET, resp[offset : offset + 4])
        offset += rdlen
    return None


def _resolve_ipv4_bound(
    hostname: str,
    timeout_s: float,
    iface: NetworkInterface,
    dns_server_override: str = "",
) -> str | None:
    """Resolve hostname to an IPv4 string using literal parse or an adapter-bound DNS query."""
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return str(ip_obj)
    except ValueError:
        pass
    bind_iface = iface.name != "default"
    dns_server = dns_server_override.strip() or iface.dns_server or _detect_system_dns_fallback()
    txid, packet = _build_dns_query(hostname)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
            udp_sock.settimeout(timeout_s)
            if bind_iface:
                _apply_socket_interface_binding(udp_sock, iface)
            udp_sock.sendto(packet, (dns_server, 53))
            resp, _ = udp_sock.recvfrom(4096)
            resolved = _extract_a_record_ip(txid, resp)
            if resolved:
                return resolved
    except (TimeoutError, socket.timeout, OSError):
        pass
    return None

def _build_dns_query(hostname: str) -> tuple[int, bytes]:
    """Build a minimal RFC 1035 A-record DNS query packet."""
    txid = int.from_bytes(os.urandom(2), "big")
    pkt = bytearray(struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0))
    for label in hostname.strip(".").split("."):
        encoded = label.encode("ascii", "ignore")[:63]
        if encoded:
            pkt.append(len(encoded))
            pkt.extend(encoded)
    pkt.extend(b"\x00\x00\x01\x00\x01")
    return txid, bytes(pkt)


def _is_valid_dns_response(txid: int, resp: bytes) -> bool:
    """Validate an RFC 1035 DNS UDP response packet.

    Args:
        txid: Expected 16-bit transaction identifier from the query.
        resp: Raw UDP response bytes.

    Returns:
        ``True`` if packet length >= 12, transaction ID matches, QR=1, RCODE=0, and ANCOUNT >= 1.
    """
    if len(resp) < 12:
        return False
    resp_id, flags, _qd, ancount = struct.unpack("!HHHH", resp[:8])
    is_response = bool(flags & 0x8000)
    rcode = flags & 0x000F
    return resp_id == txid and is_response and rcode == 0 and ancount >= 1




def check_tcp(host: str, port: int, timeout_s: float, iface: NetworkInterface | None = None) -> CheckResult:
    """Open a TCP connection distinguishing OPEN, REFUSED, and NO_RESPONSE."""
    if iface is None or iface.name == "default":
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout_s):
                return CheckResult("OPEN", (time.perf_counter() - start) * 1000.0, "")
        except ConnectionRefusedError:
            return CheckResult("REFUSED", (time.perf_counter() - start) * 1000.0, "port closed")
        except (TimeoutError, socket.timeout, OSError):
            return CheckResult("NO_RESPONSE", None, "no response")

    if not iface.connected or not iface.ipv4:
        return CheckResult("NO_RESPONSE", None, "adapter disconnected")

    target_ip = _resolve_ipv4_bound(host, timeout_s, iface)
    if not target_ip:
        return CheckResult("NO_RESPONSE", None, "dns failure")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    try:
        _apply_socket_interface_binding(sock, iface)
        start = time.perf_counter()
        sock.connect((target_ip, port))
        return CheckResult("OPEN", (time.perf_counter() - start) * 1000.0, "")
    except ConnectionRefusedError:
        return CheckResult("REFUSED", (time.perf_counter() - start) * 1000.0, "port closed")
    except (TimeoutError, socket.timeout, OSError):
        return CheckResult("NO_RESPONSE", None, "no response")
    finally:
        sock.close()


def check_icmp(host: str, timeout_s: float, iface: NetworkInterface | None = None) -> CheckResult:
    """Invoke system ping using only its exit code (never shell=True)."""
    if not validate_host(host):
        return CheckResult("NO_RESPONSE", None, "invalid host")
    if iface is not None and iface.name != "default":
        if not iface.connected or not iface.ipv4:
            return CheckResult("NO_RESPONSE", None, "adapter disconnected")
    if sys.platform == "win32":
        cmd = ["ping", "-n", "1", "-w", str(max(200, int(timeout_s * 1000)))]
        if iface is not None and iface.name != "default" and iface.ipv4:
            cmd.extend(["-S", iface.ipv4])
        cmd.append(host)
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, math.ceil(timeout_s)))]
        if iface is not None and iface.name != "default" and iface.ipv4:
            cmd.extend(["-I", iface.ipv4])
        cmd.append(host)
        flags = 0
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_s + 1.0,
            shell=False,
            creationflags=flags,
        )
        latency_ms = (time.perf_counter() - start) * 1000.0
        if proc.returncode == 0:
            return CheckResult("OPEN", latency_ms, "")
        return CheckResult("NO_RESPONSE", None, "no response")
    except (subprocess.TimeoutExpired, OSError):
        return CheckResult("NO_RESPONSE", None, "no response")


def _query_dns_bound(
    hostname: str,
    timeout_s: float,
    iface: NetworkInterface,
    dns_server_override: str = "",
) -> CheckResult:
    """Send an RFC 1035 DNS A query using an explicit server or adapter-bound socket."""
    bind_iface = iface.name != "default"
    if bind_iface and (not iface.connected or not iface.ipv4):
        return CheckResult("NO_RESPONSE", None, "adapter disconnected")
    dns_server = dns_server_override.strip() or iface.dns_server or _detect_system_dns_fallback()
    txid, packet = _build_dns_query(hostname)
    start = time.perf_counter()
    truncated = False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
            udp_sock.settimeout(timeout_s)
            if bind_iface:
                _apply_socket_interface_binding(udp_sock, iface)
            udp_sock.sendto(packet, (dns_server, 53))
            resp, _ = udp_sock.recvfrom(4096)
            if _is_valid_dns_response(txid, resp):
                return CheckResult("OPEN", (time.perf_counter() - start) * 1000.0, "")
            if len(resp) >= 12 and (resp[2] & 0x02):
                truncated = True
    except (TimeoutError, socket.timeout, OSError):
        pass

    remaining = timeout_s - (time.perf_counter() - start)
    if truncated or remaining > 0.25:
        tcp_timeout = max(0.25, remaining if remaining > 0 else timeout_s)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_sock:
                tcp_sock.settimeout(tcp_timeout)
                if bind_iface:
                    _apply_socket_interface_binding(tcp_sock, iface)
                tcp_sock.connect((dns_server, 53))
                tcp_sock.sendall(struct.pack("!H", len(packet)) + packet)
                hdr = tcp_sock.recv(2)
                if len(hdr) == 2:
                    msg_len = struct.unpack("!H", hdr)[0]
                    data = bytearray()
                    while len(data) < msg_len:
                        chunk = tcp_sock.recv(msg_len - len(data))
                        if not chunk:
                            break
                        data.extend(chunk)
                    if _is_valid_dns_response(txid, bytes(data)):
                        return CheckResult("OPEN", (time.perf_counter() - start) * 1000.0, "")
        except (TimeoutError, socket.timeout, OSError):
            pass
    return CheckResult("NO_RESPONSE", None, "dns failure")


def check_dns(
    hostname: str,
    timeout_s: float,
    iface: NetworkInterface | None = None,
    dns_server: str = "",
) -> CheckResult:
    """Resolve hostname via OS resolver or explicit/adapter-bound RFC 1035 query."""
    clean_server = dns_server.strip()
    if clean_server or (iface is not None and iface.name != "default"):
        return _query_dns_bound(
            hostname,
            timeout_s,
            iface or NetworkInterface(name="default"),
            dns_server_override=clean_server,
        )

    with _INFLIGHT_DNS_LOCK:
        if hostname in _INFLIGHT_OS_DNS:
            return CheckResult("NO_RESPONSE", None, "dns failure")
        _INFLIGHT_OS_DNS.add(hostname)

    box: dict[str, Any] = {"ok": False, "latency_ms": None}
    start = time.perf_counter()

    def _resolve() -> None:
        try:
            socket.getaddrinfo(hostname, None)
            box["ok"] = True
            box["latency_ms"] = (time.perf_counter() - start) * 1000.0
        except OSError:
            box["ok"] = False
        finally:
            with _INFLIGHT_DNS_LOCK:
                _INFLIGHT_OS_DNS.discard(hostname)

    thread = threading.Thread(target=_resolve, daemon=True)
    thread.start()
    thread.join(timeout=timeout_s)
    if thread.is_alive() or not box["ok"]:
        return CheckResult("NO_RESPONSE", None, "dns failure")
    return CheckResult("OPEN", box["latency_ms"], "")


def detect_default_gateway() -> str | None:
    """Auto-detect the primary default IPv4 gateway on Windows or Linux."""
    ifaces = discover_network_interfaces()
    for iface in ifaces:
        if iface.gateway:
            return iface.gateway
    return None


def run_check(
    host: str,
    port: int,
    method: str,
    timeout_s: float,
    iface: NetworkInterface | None = None,
) -> CheckResult:
    """Dispatch a single probe according to the configured method and optional adapter."""
    if method == "icmp":
        return check_icmp(host, timeout_s, iface=iface)
    return check_tcp(host, port, timeout_s, iface=iface)


