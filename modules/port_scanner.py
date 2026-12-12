"""Multi-threaded TCP port scanner with service identification and banner grabbing."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

TOP_20_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
]

TOP_100_PORTS = sorted(
    set(
        TOP_20_PORTS
        + [
            7, 9, 13, 17, 19, 20, 37, 49, 79, 81, 88, 102, 106, 113, 119, 123,
            144, 161, 162, 179, 199, 264, 389, 427, 465, 512, 513, 514, 515,
            543, 544, 548, 554, 587, 631, 636, 646, 873, 902, 990, 1025, 1026,
            1027, 1028, 1029, 1080, 1194, 1433, 1521, 2049, 2082, 2083, 2086,
            2087, 2121, 2222, 2375, 2376, 3000, 3128, 3268, 3307, 3690, 4443,
            4567, 5000, 5001, 5432, 5601, 5672, 5984, 6379, 6443, 7001, 7077,
            7443, 8000, 8008, 8081, 8088, 8181, 8443, 8500, 8888, 9000, 9090,
            9200, 9300, 11211, 27017,
        ]
    )
)

HIGH_RISK_EXPOSED_PORTS = {21, 23, 445, 1433, 2375, 3306, 3389, 5432, 6379, 9200, 11211, 27017}


def parse_ports(port_spec: str) -> list[int]:
    """Parse 'top20', 'top100', or comma-separated ports/ranges like '22,80,8000-8005'."""
    cleaned = port_spec.strip().lower()
    if cleaned == "top20":
        return list(TOP_20_PORTS)
    if cleaned == "top100":
        return list(TOP_100_PORTS)

    ports: set[int] = set()
    for part in cleaned.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start_p, end_p = int(start_s), int(end_s)
            if not (1 <= start_p <= 65535 and 1 <= end_p <= 65535 and start_p <= end_p):
                raise ValueError(f"Invalid port range '{token}'.")
            if end_p - start_p > 5000:
                raise ValueError("Port range exceeds maximum of 5,000 ports per scan.")
            ports.update(range(start_p, end_p + 1))
        else:
            p = int(token)
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid port number '{p}'.")
            ports.add(p)

    if not ports:
        raise ValueError("No valid ports specified.")
    return sorted(ports)


def _guess_service(port: int) -> str:
    """Resolve a common service name for a TCP port."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        common = {
            2375: "docker",
            3306: "mysql",
            5432: "postgresql",
            6379: "redis",
            8080: "http-alt",
            8443: "https-alt",
            9200: "elasticsearch",
            27017: "mongodb",
        }
        return common.get(port, "unknown")


def _grab_banner(conn: socket.socket, host: str, port: int) -> str:
    """Attempt a non-intrusive banner read or HTTP HEAD probe."""
    try:
        conn.settimeout(1.2)
        if port in {80, 8000, 8008, 8080, 8081, 8888}:
            probe = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: NetVanguard/1.0\r\n\r\n".encode()
            conn.sendall(probe)
        data = conn.recv(256)
        if not data:
            return ""
        decoded = data.decode("utf-8", errors="ignore").replace("\r", " ").replace("\n", " | ").strip()
        return decoded[:110]
    except OSError:
        return ""


def _scan_single_port(host: str, port: int, timeout: float) -> dict[str, Any] | None:
    """Connect to a single TCP port and grab a banner if open."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((host, port))
        if result != 0:
            return None
        banner = _grab_banner(sock, host, port)
        service = _guess_service(port)
        severity = "MEDIUM" if port in HIGH_RISK_EXPOSED_PORTS else "INFO"
        return {
            "port": port,
            "state": "open",
            "service": service,
            "severity": severity,
            "banner": banner,
        }
    except OSError:
        return None
    finally:
        sock.close()


def scan_ports(
    host: str,
    ports: list[int],
    threads: int = 50,
    timeout: float = 1.5,
    progress_callback: Any = None,
) -> dict[str, Any]:
    """Scan a list of TCP ports concurrently."""
    open_ports: list[dict[str, Any]] = []
    worker_count = max(1, min(threads, len(ports) if ports else 1))

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {executor.submit(_scan_single_port, host, p, timeout): p for p in ports}
        for future in as_completed(futures):
            try:
                res = future.result()
                if res is not None:
                    open_ports.append(res)
            finally:
                if progress_callback:
                    progress_callback()

    open_ports.sort(key=lambda item: item["port"])
    return {
        "host": host,
        "scanned_count": len(ports),
        "open_count": len(open_ports),
        "open_ports": open_ports,
    }
