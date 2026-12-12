"""Target input normalization, DNS resolution, reverse lookup, and reachability check."""

from __future__ import annotations

import socket
import time
from typing import Any
from urllib.parse import urlparse


def normalize_host(raw_target: str) -> str:
    """Extract a clean hostname or IP from a URL, scheme, path, or host:port input."""
    cleaned = raw_target.strip()
    if not cleaned:
        raise ValueError("Target cannot be empty.")

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = parsed.hostname or ""
    else:
        candidate = cleaned.split("/", 1)[0]
        if candidate.startswith("[") and "]" in candidate:
            host = candidate[1 : candidate.index("]")]
        elif candidate.count(":") == 1 and not candidate.replace(":", "").isalnum():
            host = candidate.split(":", 1)[0]
        elif candidate.count(":") == 1:
            maybe_host, maybe_port = candidate.split(":", 1)
            host = maybe_host if maybe_port.isdigit() else candidate
        else:
            host = candidate

    host = host.strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"Could not extract a valid hostname from '{raw_target}'.")
    return host


def measure_tcp_latency(host: str, port: int = 443, timeout: float = 2.0) -> float | None:
    """Measure TCP handshake latency in milliseconds for reachability check."""
    for test_port in (port, 80):
        start = time.perf_counter()
        try:
            with socket.create_connection((host, test_port), timeout=timeout):
                return (time.perf_counter() - start) * 1000.0
        except OSError:
            continue
    return None


def inspect_target(raw_target: str, timeout: float = 2.5) -> dict[str, Any]:
    """Resolve target host details including IPv4, IPv6, PTR record, and TCP latency."""
    host = normalize_host(raw_target)
    ipv4: str | None = None
    ipv6_list: list[str] = []
    ptr: str | None = None

    try:
        addr_info = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        for family, _, _, _, sockaddr in addr_info:
            ip_str = str(sockaddr[0])
            if family == socket.AF_INET and ipv4 is None:
                ipv4 = ip_str
            elif family == socket.AF_INET6 and ip_str not in ipv6_list:
                ipv6_list.append(ip_str)
    except socket.gaierror:
        pass

    lookup_ip = ipv4 or (ipv6_list[0] if ipv6_list else None)
    if lookup_ip:
        try:
            ptr_name, _, _ = socket.gethostbyaddr(lookup_ip)
            ptr = ptr_name
        except OSError:
            ptr = None

    latency_ms = measure_tcp_latency(host, port=443, timeout=timeout)

    return {
        "raw_input": raw_target,
        "host": host,
        "ipv4": ipv4,
        "ipv6_list": ipv6_list,
        "ptr": ptr,
        "latency_ms": latency_ms,
        "reachable": ipv4 is not None or bool(ipv6_list),
    }
