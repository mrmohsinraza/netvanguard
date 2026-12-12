"""Passive subdomain discovery via Certificate Transparency (crt.sh) logs."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import requests


def _resolve_ipv4(domain: str, timeout: float = 1.5) -> str | None:
    """Resolve a single subdomain to an IPv4 address if possible."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        info = socket.getaddrinfo(domain, None, family=socket.AF_INET, proto=socket.IPPROTO_TCP)
        sock.close()
        if info:
            return str(info[0][4][0])
    except OSError:
        pass
    return None


def discover_subdomains(
    domain: str,
    timeout: float = 8.0,
    resolve_live: bool = True,
    max_resolve: int = 40,
) -> dict[str, Any]:
    """Query crt.sh passively for subdomains matching *.<domain>."""
    url = "https://crt.sh/"
    params = {"q": f"%.{domain}", "output": "json"}
    headers = {"User-Agent": "NetVanguard/1.0 (+https://github.com/netvanguard-cli)"}

    discovered: set[str] = set()
    note = "Source: crt.sh Certificate Transparency logs"

    try:
        resp = requests.get(url, params=params, headers=headers, timeout=timeout)
        resp.raise_for_status()
        payload = resp.json()
        if isinstance(payload, list):
            for entry in payload:
                name_val = str(entry.get("name_value", ""))
                for line in name_val.splitlines():
                    candidate = line.strip().lower()
                    if candidate.startswith("*."):
                        candidate = candidate[2:]
                    candidate = candidate.rstrip(".")
                    if candidate == domain or candidate.endswith(f".{domain}"):
                        if all(ch.isalnum() or ch in ".-" for ch in candidate):
                            discovered.add(candidate)
    except requests.RequestException as exc:
        note = f"CT lookup unavailable/timed out ({type(exc).__name__}); passive results may be partial."
    except ValueError:
        note = "CT response could not be parsed as JSON."

    sorted_domains = sorted(discovered)
    results: list[dict[str, str | None]] = []

    if resolve_live and sorted_domains:
        subset = sorted_domains[:max_resolve]
        ip_map: dict[str, str | None] = {}
        with ThreadPoolExecutor(max_workers=12) as pool:
            futures = {pool.submit(_resolve_ipv4, d): d for d in subset}
            for fut in as_completed(futures):
                sub = futures[fut]
                try:
                    ip_map[sub] = fut.result()
                except Exception:
                    ip_map[sub] = None

        for d in sorted_domains:
            results.append({"domain": d, "ip": ip_map.get(d)})
    else:
        for d in sorted_domains:
            results.append({"domain": d, "ip": None})

    return {
        "domain": domain,
        "count": len(results),
        "subdomains": results,
        "note": note,
    }
